#include "features.h"

#include <algorithm>
#include <cmath>

namespace iotguard {

// ------ Bộ đếm và 32 đặc trưng ------------------------------------------------------------------------------

void compute_features(const SecondCounters& c, float pcap[kNumPcapFeatures], float ct[kNumCtFeatures]) {
    // Mẫu số max(·, 1) chứ không phải +1, giống pcap_features() của notebook.
    const double p = std::max<double>(c.pkts_out, 1.0);
    auto clip2 = [](double v) { return std::min(v, 2.0); };
    pcap[0] = float(std::log1p(double(c.pkts_out)));
    pcap[1] = float(std::log1p(double(c.bytes_out)));
    pcap[2] = float(std::log1p(double(c.pkts_in)));
    pcap[3] = float((c.pkts_out > 0 ? double(c.bytes_out) / p : 0.0) / 1500.0);
    pcap[4] = float(std::log1p(double(c.syn_out)));
    pcap[5] = float(c.syn_out / p);
    pcap[6] = float(c.rst_out / p);
    pcap[7] = float(clip2(c.synack_in / std::max<double>(c.syn_out, 1.0)));
    pcap[8] = float(std::log1p(double(c.icmp_echo_out)));
    pcap[9] = float(c.icmp_echo_out / p);
    pcap[10] = float(clip2(c.icmp_reply_in / std::max<double>(c.icmp_echo_out, 1.0)));
    pcap[11] = float(std::log1p(double(c.udp_out)));
    pcap[12] = float(clip2(c.udp_in / std::max<double>(c.udp_out, 1.0)));
    pcap[13] = float(c.top1_dst_pkts / p);
    pcap[14] = float(std::log1p(double(c.n_dst_ip)));
    pcap[15] = float(c.new_flows_out / p);
    // Tỉ lệ từ chối chia cho ít nhất 5 đích: gõ một đích rồi bị từ chối là chuyện thường, không phải quét
    pcap[16] = float(std::log1p(double(c.lan_targets_60)));
    pcap[17] = float(std::log1p(double(c.lan_refused_60)));
    pcap[18] = float(std::min(c.lan_refused_60 / std::max<double>(c.lan_targets_60, 5.0), 1.0));
    pcap[19] = float(std::log1p(double(c.lan_arp_60)));
    pcap[20] = float(std::log1p(double(c.lan_udp_60)));
    pcap[21] = float(std::log1p(double(c.lan_udp_refused_60)));
    pcap[22] = float(std::log1p(double(c.lan_raw_syn_60)));
    pcap[23] = float(std::log1p(double(c.login_same_600)));
    pcap[24] = float(std::log1p(double(c.login_all_600)));

    ct[0] = float(std::log1p(double(c.ct_udp_unrep_pkts)));
    ct[1] = float(std::log1p(double(c.ct_udp_unrep_flows)));
    ct[2] = float(c.ct_udp_top1_pkts / std::max<double>(c.ct_udp_unrep_pkts, 1.0));
    ct[3] = float(std::log1p(double(c.ct_udp_new_flows)));
    ct[4] = float(std::log1p(double(c.ct_udp_oneway_pkts)));
    ct[5] = float(std::log1p(double(c.ct_udp_out_pkts)));
    ct[6] = float(clip2(c.ct_udp_in_pkts / std::max<double>(c.ct_udp_out_pkts, 1.0)));
}

// ------ Đếm gói theo (thiết bị, giây) -----------------------------------------------------------------------

FeatureExtractor::FeatureExtractor(ExtractorConfig cfg) : cfg_(std::move(cfg)) {
    for (const Mac& m : cfg_.not_device) not_device_.insert(mac_key(m));
    for (const Mac& m : cfg_.drop_mac) drop_mac_.insert(mac_key(m));
}

bool FeatureExtractor::is_local(uint32_t ip) const {
    // ip_scope() trong notebook: LAN, multicast (224–239.x) hoặc 255.x là "local", còn lại là "ext".
    const uint32_t first = ip >> 24;
    return (ip & cfg_.lan_mask) == cfg_.lan_net || (first >= 224 && first <= 239) || first == 255;
}

bool FeatureExtractor::is_lan_host(uint32_t ip) const {
    return (ip & cfg_.lan_mask) == cfg_.lan_net && ip != (cfg_.lan_net | ~cfg_.lan_mask);
}

FeatureExtractor::Device& FeatureExtractor::device(const Mac& mac, int64_t sec) {
    Device& d = devices_[mac_key(mac)];
    d.mac = mac;
    d.first_sec = std::min(d.first_sec, sec);
    d.last_seen_sec = sec;
    return d;
}

void FeatureExtractor::touch_device(const Mac& mac, uint32_t ip, int64_t sec) {
    if (cur_sec_ == INT64_MIN) cur_sec_ = sec;
    const uint64_t key = mac_key(mac);
    if (not_device_.count(key) || drop_mac_.count(key)) return;
    device(mac, cur_sec_).ip = ip;
}

void FeatureExtractor::on_packet(const PacketInfo& p, const EmitFn& emit) {
    const int64_t sec = static_cast<int64_t>(std::floor(p.ts));
    if (cur_sec_ == INT64_MIN) cur_sec_ = sec;
    if (sec > cur_sec_) advance_to(sec, emit);

    const uint64_t src = mac_key(p.eth_src), dst = mac_key(p.eth_dst);
    if (p.arp_request) {
        if (not_device_.count(src) || drop_mac_.count(src)) return;
        Device& d = devices_[src];  // không qua device(): notebook chỉ coi là thiết bị khi đã có gói IPv4
        d.mac = p.eth_src;
        d.last_seen_sec = cur_sec_;
        d.lan_arp[p.ip_dst] = cur_sec_;
        return;
    }

    // split_directions(): bỏ traffic của máy điều khiển và phiên SSH vào router
    if (drop_mac_.count(src) || drop_mac_.count(dst)) return;
    if (cfg_.drop_router_ssh && p.proto == 6 && (p.sport == 22 || p.dport == 22) &&
        (p.ip_src == cfg_.router_ip || p.ip_dst == cfg_.router_ip))
        return;

    // Chiều đi: MAC nguồn là thiết bị. Các bản sao do router chuyển tiếp mang MAC router nên tự bị loại.
    if (!not_device_.count(src)) {
        Device& d = device(p.eth_src, cur_sec_);
        if ((p.ip_src & cfg_.lan_mask) == cfg_.lan_net) {
            ip_to_mac_[p.ip_src] = p.eth_src;
            d.ip = p.ip_src;
        }
        if (!is_local(p.ip_dst)) count_out(d, p);
        else if (is_lan_host(p.ip_dst) && (p.proto == 17 || (p.proto == 6 && (p.tcp_flags & 0x12) == 0x02)))
            probe_lan(d, p);
    }
    // Chiều về: MAC đích là thiết bị (unicast, không phải router/hạ tầng)
    const bool unicast = (p.eth_dst[0] & 0x01) == 0;
    if (unicast && !not_device_.count(dst)) {
        Device& d = device(p.eth_dst, cur_sec_);
        if (!is_local(p.ip_src)) count_in(d, p);
        else if (is_lan_host(p.ip_src)) {
            if (p.proto == 6 && (p.tcp_flags & 0x04)) d.refused_now.insert(lan_key(p.ip_src, 6, p.sport));
            // Cổng trong gói ICMP unreachable là của gói gốc nằm bên trong (TCP hoặc UDP)
            if (p.proto == 1 && p.icmp_type == 3)
                for (uint8_t proto : {17, 6}) d.refused_now.insert(lan_key(p.ip_src, proto, p.dport));
        }
    }
}

void FeatureExtractor::count_out(Device& d, const PacketInfo& p) {
    SecondCounters& c = d.cur;
    c.pkts_out += 1;
    c.bytes_out += p.length;
    if (p.proto == 6) {
        if ((p.tcp_flags & 0x12) == 0x02) c.syn_out += 1;
        if (p.tcp_flags & 0x04) c.rst_out += 1;
    } else if (p.proto == 1) {
        if (p.icmp_type == 8) c.icmp_echo_out += 1;
    } else if (p.proto == 17) {
        c.udp_out += 1;
    }
    d.dst_pkts[p.ip_dst] += 1;

    // Luồng = (thiết bị, IP đích, giao thức, cổng nguồn, cổng đích); mới nếu im lặng > FLOW_TIMEOUT
    const FlowKey key{p.ip_dst, p.sport, p.dport, p.proto};
    FlowState& f = d.flows[key];
    const bool is_new = f.last_out < 0 || p.ts - f.last_out > cfg_.flow_timeout;
    if (is_new) c.new_flows_out += 1;
    f.last_out = p.ts;
    f.last_seen = p.ts;

    if (p.proto == 17) {
        // ct_from_pcap(): gói UDP đi ra khi luồng chưa có gói chiều ngược lại = [UNREPLIED]
        if (is_new) c.ct_udp_new_flows += 1;
        d.udp_sec[key].out += 1;
        if (!f.replied) {
            c.ct_udp_unrep_pkts += 1;
            d.unrep[key] += 1;
        }
    }
}

void FeatureExtractor::count_in(Device& d, const PacketInfo& p) {
    SecondCounters& c = d.cur;
    c.pkts_in += 1;
    if (p.proto == 6) {
        if ((p.tcp_flags & 0x12) == 0x12) c.synack_in += 1;
    } else if (p.proto == 1) {
        if (p.icmp_type == 0) c.icmp_reply_in += 1;
    } else if (p.proto == 17) {
        c.udp_in += 1;
        // Gói trả lời: đảo chiều IP và cổng để ra khóa của luồng đi
        const FlowKey key{p.ip_src, p.dport, p.sport, 17};
        d.udp_sec[key].in += 1;
        FlowState& f = d.flows[key];
        f.replied = true;
        f.last_seen = p.ts;
    }
}

// LOGIN_PORTS trong notebook: FTP, SSH, telnet, RDP, VNC và hai cổng phụ hay gặp của SSH, telnet
static bool is_login_port(int32_t port) {
    for (int32_t p : {21, 22, 23, 2222, 2323, 3389, 5900})
        if (port == p) return true;
    return false;
}

void FeatureExtractor::probe_lan(Device& d, const PacketInfo& p) {
    const uint64_t key = lan_key(p.ip_dst, p.proto, p.dport);
    d.lan_probed[key] = cur_sec_;
    if (p.proto != 6) return;
    if (p.tcp_header_len < kRawSynHeader) d.lan_raw_syn[key] = cur_sec_;
    if (!is_login_port(p.dport)) return;
    // Mỗi cổng nguồn là một kết nối; SYN gửi lại dùng cổng cũ nên không tính thêm
    const uint64_t login = login_key(p);
    if (d.logins.size() < kMaxLogins || d.logins.count(login)) d.logins[login] = cur_sec_;
}

// lan_counters() cho một giây: cập nhật các bảng "đích -> giây gần nhất" rồi đếm số mục còn trong bộ nhớ.
void FeatureExtractor::update_lan(Device& d, int64_t sec) {
    auto age = [sec](auto& table, int64_t memory = kLanMemory) {
        for (auto it = table.begin(); it != table.end();)
            it = sec - it->second >= memory ? table.erase(it) : std::next(it);
        return static_cast<uint32_t>(table.size());
    };
    auto count_udp = [](const auto& table) {
        return static_cast<uint32_t>(
            std::count_if(table.begin(), table.end(), [](const auto& kv) { return is_udp_key(kv.first); }));
    };
    d.cur.lan_targets_60 = age(d.lan_probed);
    d.cur.lan_udp_60 = count_udp(d.lan_probed);
    d.cur.lan_raw_syn_60 = age(d.lan_raw_syn);
    // Chỉ tính là từ chối khi thiết bị vừa gõ vào đúng đích đó. Nếu không, máy BỊ quét cũng nhận nhiều RST
    // từ máy quét và trông như đang đi quét.
    for (uint64_t key : d.refused_now)
        if (d.lan_probed.count(key)) d.lan_refused[key] = sec;
    d.refused_now.clear();
    d.cur.lan_refused_60 = age(d.lan_refused);
    d.cur.lan_udp_refused_60 = count_udp(d.lan_refused);
    d.cur.lan_arp_60 = age(d.lan_arp);
    d.cur.login_all_600 = age(d.logins, kLoginMemory);
    d.cur.login_same_600 = 0;
    std::unordered_map<uint64_t, uint32_t> per_target;  // (IP, cổng) đích -> số kết nối
    for (const auto& kv : d.logins)
        d.cur.login_same_600 = std::max(d.cur.login_same_600, ++per_target[kv.first >> 16]);
}

void FeatureExtractor::close_second(int64_t sec, const EmitFn& emit) {
    rows_.clear();
    const bool gc = (sec % 64) == 0;
    for (auto it = devices_.begin(); it != devices_.end();) {
        Device& d = it->second;
        if (sec - d.last_seen_sec > cfg_.device_idle_evict) {
            it = devices_.erase(it);
            continue;
        }
        update_lan(d, sec);
        if (sec >= d.first_sec) {
            SecondCounters& c = d.cur;
            c.n_dst_ip = static_cast<uint32_t>(d.dst_pkts.size());
            for (const auto& kv : d.dst_pkts) c.top1_dst_pkts = std::max(c.top1_dst_pkts, kv.second);
            c.ct_udp_unrep_flows = static_cast<uint32_t>(d.unrep.size());
            for (const auto& kv : d.unrep) c.ct_udp_top1_pkts = std::max(c.ct_udp_top1_pkts, kv.second);
            c.ct_udp_out_pkts = c.udp_out;
            c.ct_udp_in_pkts = c.udp_in;
            for (const auto& kv : d.udp_sec) {
                FlowWindow& w = d.udp_win[kv.first];
                w.add(sec, kv.second.out, kv.second.in);
                if (kv.second.out > 0 && w.one_way()) c.ct_udp_oneway_pkts += kv.second.out;
            }
            rows_.push_back(DeviceSecond{d.mac, sec, c, d.ip});
            c = SecondCounters{};
            d.dst_pkts.clear();
            d.unrep.clear();
            d.udp_sec.clear();
        }
        if (gc) {
            const double horizon = double(sec) - cfg_.flow_state_ttl;
            for (auto f = d.flows.begin(); f != d.flows.end();)
                f = f->second.last_seen < horizon ? d.flows.erase(f) : std::next(f);
            for (auto w = d.udp_win.begin(); w != d.udp_win.end();)
                w = sec - w->second.last() >= FlowWindow::kWindow ? d.udp_win.erase(w) : std::next(w);
        }
        ++it;
    }
    if (rows_.empty()) return;
    std::sort(rows_.begin(), rows_.end(),
              [](const DeviceSecond& a, const DeviceSecond& b) { return mac_key(a.mac) < mac_key(b.mac); });
    emit(sec, rows_);
}

void FeatureExtractor::advance_to(int64_t sec, const EmitFn& emit) {
    if (cur_sec_ == INT64_MIN) {
        cur_sec_ = sec;
        return;
    }
    while (cur_sec_ < sec) {
        if (devices_.empty()) {  // không còn thiết bị nào: nhảy thẳng tới giây mới
            cur_sec_ = sec;
            break;
        }
        close_second(cur_sec_, emit);
        ++cur_sec_;
    }
}

void FeatureExtractor::flush(const EmitFn& emit) {
    if (cur_sec_ == INT64_MIN) return;
    close_second(cur_sec_, emit);
    ++cur_sec_;
}

}  // namespace iotguard

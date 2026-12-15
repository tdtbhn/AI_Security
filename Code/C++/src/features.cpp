#include "features.h"

#include <algorithm>
#include <cmath>

namespace iotguard {

const char* const kPcapFeatureNames[kNumPcapFeatures] = {
    "pkts_out", "bytes_out", "pkts_in", "avg_size_out", "syn_out", "syn_share", "rst_share", "synack_per_syn",
    "icmp_echo_out", "echo_share", "reply_per_echo", "udp_out", "udp_reply_ratio", "top1_share", "n_dst_ip",
    "newflow_share"};
const char* const kCtFeatureNames[kNumCtFeatures] = {"ct_unrep_pps", "ct_unrep_flows", "ct_top1_share",
                                                     "ct_new_flows"};

void compute_features(const SecondCounters& c, float pcap[kNumPcapFeatures], float ct[kNumCtFeatures]) {
    // Mẫu số max(·, 1) chứ không phải +1, giống notebook feature_extraction.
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

    ct[0] = float(std::log1p(double(c.ct_udp_unrep_pkts)));
    ct[1] = float(std::log1p(double(c.ct_udp_unrep_flows)));
    ct[2] = float(c.ct_udp_top1_pkts / std::max<double>(c.ct_udp_unrep_pkts, 1.0));
    ct[3] = float(std::log1p(double(c.ct_udp_new_flows)));
}

FeatureExtractor::FeatureExtractor(ExtractorConfig cfg) : cfg_(std::move(cfg)) {
    for (const Mac& m : cfg_.not_device) not_device_.insert(mac_key(m));
    for (const Mac& m : cfg_.drop_mac) drop_mac_.insert(mac_key(m));
}

bool FeatureExtractor::is_local(uint32_t ip) const {
    // ip_scope() trong notebook: LAN, multicast (224–239.x) hoặc 255.x là "local", còn lại là "ext".
    const uint32_t first = ip >> 24;
    return (ip & cfg_.lan_mask) == cfg_.lan_net || (first >= 224 && first <= 239) || first == 255;
}

FeatureExtractor::Device& FeatureExtractor::device(const Mac& mac, int64_t sec) {
    auto [it, inserted] = devices_.try_emplace(mac_key(mac));
    Device& d = it->second;
    if (inserted) {
        d.mac = mac;
        d.first_sec = sec;
    }
    d.last_seen_sec = sec;
    return d;
}

void FeatureExtractor::touch_device(const Mac& mac, int64_t sec) {
    if (cur_sec_ == INT64_MIN) cur_sec_ = sec;
    if (not_device_.count(mac_key(mac))) return;
    device(mac, cur_sec_);
}

void FeatureExtractor::on_packet(const PacketInfo& p, const EmitFn& emit) {
    const int64_t sec = static_cast<int64_t>(std::floor(p.ts));
    if (cur_sec_ == INT64_MIN) cur_sec_ = sec;
    if (sec > cur_sec_) advance_to(sec, emit);

    // clean_packets(): bỏ traffic của máy điều khiển và phiên SSH vào router
    const uint64_t src = mac_key(p.eth_src), dst = mac_key(p.eth_dst);
    if (drop_mac_.count(src) || drop_mac_.count(dst)) return;
    if (cfg_.drop_router_ssh && p.proto == 6 && (p.sport == 22 || p.dport == 22) &&
        (p.ip_src == cfg_.router_ip || p.ip_dst == cfg_.router_ip))
        return;

    // Chiều đi: MAC nguồn là thiết bị. Các bản sao do router chuyển tiếp mang MAC router nên tự bị loại.
    if (!not_device_.count(src)) {
        Device& d = device(p.eth_src, cur_sec_);
        if ((p.ip_src & cfg_.lan_mask) == cfg_.lan_net) ip_to_mac_[p.ip_src] = p.eth_src;
        if (!is_local(p.ip_dst)) count_out(d, p);
    }
    // Chiều về: MAC đích là thiết bị (unicast, không phải router/hạ tầng)
    const bool unicast = (p.eth_dst[0] & 0x01) == 0;
    if (unicast && !not_device_.count(dst)) {
        Device& d = device(p.eth_dst, cur_sec_);
        if (!is_local(p.ip_src)) count_in(d, p);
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

    if (p.proto == 17 && cfg_.ct_from_packets) {
        // ct_udp_from_pcap(): gói UDP đi ra khi luồng chưa có gói chiều ngược lại = [UNREPLIED]
        if (is_new) c.ct_udp_new_flows += 1;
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
        FlowState& f = d.flows[FlowKey{p.ip_src, p.dport, p.sport, 17}];
        f.replied = true;
        f.last_seen = p.ts;
    }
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
        if (sec >= d.first_sec) {
            SecondCounters& c = d.cur;
            c.n_dst_ip = static_cast<uint32_t>(d.dst_pkts.size());
            for (const auto& kv : d.dst_pkts) c.top1_dst_pkts = std::max(c.top1_dst_pkts, kv.second);
            if (cfg_.ct_from_packets) {
                c.ct_udp_unrep_flows = static_cast<uint32_t>(d.unrep.size());
                for (const auto& kv : d.unrep) c.ct_udp_top1_pkts = std::max(c.ct_udp_top1_pkts, kv.second);
            }
            rows_.push_back(DeviceSecond{d.mac, sec, c});
            c = SecondCounters{};
            d.dst_pkts.clear();
            d.unrep.clear();
        }
        if (gc) {
            const double horizon = double(sec) - cfg_.flow_state_ttl;
            for (auto f = d.flows.begin(); f != d.flows.end();)
                f = f->second.last_seen < horizon ? d.flows.erase(f) : std::next(f);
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

#include "conntrack.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <sstream>

namespace iotguard {

// ------ Số gói mới giữa hai bản chụp ------------------------------------------------------------------------

bool ConntrackPoller::is_local(uint32_t ip) const {
    const uint32_t first = ip >> 24;
    return (ip & lan_mask_) == lan_net_ || (first >= 224 && first <= 239) || first == 255 || first == 127;
}

std::unordered_map<uint32_t, CtCounters> ConntrackPoller::update(const std::vector<CtEntry>& table) {
    const bool baseline = generation_ == 0;
    ++generation_;
    std::unordered_map<uint32_t, CtCounters> out;

    for (const CtEntry& t : table) {
        if ((t.src & lan_mask_) != lan_net_ || is_local(t.dst)) continue;  // chỉ luồng thiết bị LAN -> ngoài

        const Key key{t.src, t.dst, t.sport, t.dport};
        auto [it, inserted] = flows_.try_emplace(key);
        Entry& e = it->second;
        // Bộ đếm nhỏ hơn lần trước: luồng đã hết hạn rồi được tạo lại, đếm lại từ 0
        const uint64_t delta = t.packets >= e.packets ? t.packets - e.packets : t.packets;
        const uint64_t delta_in =
            t.reply_packets >= e.reply_packets ? t.reply_packets - e.reply_packets : t.reply_packets;
        e.packets = t.packets;
        e.reply_packets = t.reply_packets;
        e.generation = generation_;
        if (baseline) continue;

        CtCounters& c = out[t.src];
        const uint32_t d = static_cast<uint32_t>(std::min<uint64_t>(delta, UINT32_MAX));
        if (inserted) c.new_flows += 1;
        e.win.add(static_cast<int64_t>(generation_), delta, delta_in);
        c.out_pkts += d;
        c.in_pkts += static_cast<uint32_t>(std::min<uint64_t>(delta_in, UINT32_MAX));
        if (d > 0 && e.win.one_way()) c.oneway_pkts += d;
        if (t.unreplied && d > 0) {
            c.unrep_pkts += d;
            c.unrep_flows += 1;
            c.top1_pkts = std::max(c.top1_pkts, d);
        }
    }
    // Một lần đọc bảng conntrack có thể sót luồng vẫn còn sống. Nếu quên luồng ngay, lúc nó hiện lại
    // cả tổng tích lũy packets= sẽ bị tính là số gói của một giây. Vì vậy chỉ xóa khi đã vắng mặt đủ lâu.
    for (auto it = flows_.begin(); it != flows_.end();)
        it = generation_ - it->second.generation > kKeepMissing ? flows_.erase(it) : std::next(it);
    return out;
}

// ------ Bảng conntrack và bảng ARP dạng văn bản -------------------------------------------------------------

// Cũng là định dạng conntrack_*.txt trong dataset:
// ipv4 2 udp 17 27 src=A dst=B sport=x dport=y packets=n bytes=m [UNREPLIED] src=B dst=A sport=y dport=x packets=0 ...
bool parse_ct_line(const std::string& line, CtEntry& out) {
    out = CtEntry{};
    std::istringstream ss(line);
    std::string tok;
    bool udp = false, have_packets = false;
    int seen_src = 0;
    long sport = -1, dport = -1;
    while (ss >> tok) {
        if (tok == "udp") udp = true;
        else if (tok == "[UNREPLIED]") out.unreplied = true;
        else if (tok.compare(0, 4, "src=") == 0) {
            if (++seen_src == 1) parse_ipv4(tok.substr(4), out.src);
        } else if (seen_src == 1) {  // bộ (tuple) đầu là chiều đi, bộ thứ hai là chiều về
            if (tok.compare(0, 4, "dst=") == 0) parse_ipv4(tok.substr(4), out.dst);
            else if (tok.compare(0, 6, "sport=") == 0) sport = std::strtol(tok.c_str() + 6, nullptr, 10);
            else if (tok.compare(0, 6, "dport=") == 0) dport = std::strtol(tok.c_str() + 6, nullptr, 10);
            else if (tok.compare(0, 8, "packets=") == 0) {
                out.packets = std::strtoull(tok.c_str() + 8, nullptr, 10);
                have_packets = true;
            }
        } else if (seen_src == 2 && tok.compare(0, 8, "packets=") == 0) {
            out.reply_packets = std::strtoull(tok.c_str() + 8, nullptr, 10);
        }
    }
    if (!udp || !have_packets || sport < 0 || dport < 0) return false;
    out.sport = uint16_t(sport);
    out.dport = uint16_t(dport);
    return true;
}

bool parse_arp_line(const std::string& line, std::pair<uint32_t, Mac>& out) {
    std::istringstream ss(line);
    std::string ip, hw_type, flags, mac;
    return (ss >> ip >> hw_type >> flags >> mac) && parse_ipv4(ip, out.first) && mac != "00:00:00:00:00:00" &&
           parse_mac(mac, out.second);
}

void CtLogParser::drop_partial() {
    if (mode_ != kNone) ++incomplete_;
    mode_ = kNone;
    entries_.clear();
    arp_.clear();
}

namespace {

// Số đứng ngay sau khóa, ví dụ "t=" trong "#BEGIN seq=1 t=1797851165.00 uptime=...". 0 nếu không có.
double number_after(const std::string& line, const char* key) {
    const size_t p = line.find(key);
    return p == std::string::npos ? 0.0 : std::strtod(line.c_str() + p + std::strlen(key), nullptr);
}

}  // namespace

void CtLogParser::begin(Mode m, double ts) {
    drop_partial();  // khối trước chưa có #END
    if (ts <= 0) {   // không đọc được thời điểm chụp: bỏ cả khối, nếu không mọi giây sau đó sẽ lệch
        ++incomplete_;
        return;
    }
    mode_ = m;
    ts_ = ts;
}

bool CtLogParser::feed(const std::string& line, CtSnapshot& out) {
    if (line.rfind("#BEGIN", 0) == 0) { begin(kCt, number_after(line, " t=")); return false; }
    if (line.rfind("#TS", 0) == 0) { begin(kCt, number_after(line, " ")); return false; }
    if (line.rfind("#ARP", 0) == 0) { begin(kArp, number_after(line, " ")); return false; }
    if (line.rfind("#END", 0) == 0) {
        if (mode_ == kNone) return false;
        out = CtSnapshot{};
        out.ts = ts_;
        if (mode_ == kCt) {
            out.counters = poller_.update(entries_);
            out.baseline = ct_blocks_ == 0;
            out.prev_ts = out.baseline ? ts_ : prev_ts_;
            prev_ts_ = ts_;
            ++ct_blocks_;
        } else {
            out.is_arp = true;
            out.arp.swap(arp_);
        }
        mode_ = kNone;
        entries_.clear();
        arp_.clear();
        return true;
    }
    switch (mode_) {
        case kCt: {
            CtEntry e;
            if (parse_ct_line(line, e)) entries_.push_back(e);
            break;
        }
        case kArp: {
            std::pair<uint32_t, Mac> a;
            if (parse_arp_line(line, a)) arp_.push_back(a);
            break;
        }
        case kNone:
            break;
    }
    return false;
}

}  // namespace iotguard

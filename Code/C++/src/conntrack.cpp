#include "conntrack.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <sstream>

#include "types.h"

namespace iotguard {

bool ConntrackPoller::is_local(uint32_t ip) const {
    const uint32_t first = ip >> 24;
    return (ip & lan_mask_) == lan_net_ || (first >= 224 && first <= 239) || first == 255 || first == 127;
}

// Một dòng /proc/net/nf_conntrack (cũng là định dạng conntrack_*.txt trong dataset):
// ipv4 2 udp 17 27 src=A dst=B sport=x dport=y packets=n bytes=m [UNREPLIED] src=B dst=A sport=y dport=x packets=0 ...
std::unordered_map<uint32_t, CtCounters> ConntrackPoller::poll_stream(std::istream& in) {
    const bool baseline = generation_ == 0;
    ++generation_;
    std::unordered_map<uint32_t, CtCounters> out;
    std::string line, tok;

    while (std::getline(in, line)) {
        std::istringstream ss(line);
        bool udp = false, unreplied = false;
        int seen_src = 0;
        uint32_t src = 0, dst = 0;
        long sport = -1, dport = -1;
        uint64_t packets = 0, reply_packets = 0;
        bool have_packets = false;
        while (ss >> tok) {
            if (tok == "udp") udp = true;
            else if (tok == "[UNREPLIED]") unreplied = true;
            else if (tok.compare(0, 4, "src=") == 0) {
                if (++seen_src == 1) parse_ipv4(tok.substr(4), src);
            } else if (seen_src == 1) {  // bộ (tuple) đầu là chiều đi, bộ thứ hai là chiều về
                if (tok.compare(0, 4, "dst=") == 0) parse_ipv4(tok.substr(4), dst);
                else if (tok.compare(0, 6, "sport=") == 0) sport = std::strtol(tok.c_str() + 6, nullptr, 10);
                else if (tok.compare(0, 6, "dport=") == 0) dport = std::strtol(tok.c_str() + 6, nullptr, 10);
                else if (tok.compare(0, 8, "packets=") == 0) {
                    packets = std::strtoull(tok.c_str() + 8, nullptr, 10);
                    have_packets = true;
                }
            } else if (seen_src == 2 && tok.compare(0, 8, "packets=") == 0) {
                reply_packets = std::strtoull(tok.c_str() + 8, nullptr, 10);
            }
        }
        if (!udp || !have_packets || sport < 0 || dport < 0) continue;
        if ((src & lan_mask_) != lan_net_ || is_local(dst)) continue;  // chỉ luồng thiết bị LAN -> ngoài

        const Key key{src, dst, uint16_t(sport), uint16_t(dport)};
        auto [it, inserted] = flows_.try_emplace(key);
        Entry& e = it->second;
        // Bộ đếm nhỏ hơn lần trước: luồng đã hết hạn rồi được tạo lại, đếm lại từ 0
        const uint64_t delta = packets >= e.packets ? packets - e.packets : packets;
        const uint64_t delta_in = reply_packets >= e.reply_packets ? reply_packets - e.reply_packets : reply_packets;
        e.packets = packets;
        e.reply_packets = reply_packets;
        e.generation = generation_;
        if (baseline) continue;

        CtCounters& c = out[src];
        const uint32_t d = static_cast<uint32_t>(std::min<uint64_t>(delta, UINT32_MAX));
        if (inserted) c.new_flows += 1;
        e.win.add(static_cast<int64_t>(generation_), delta, delta_in);
        c.out_pkts += d;
        c.in_pkts += static_cast<uint32_t>(std::min<uint64_t>(delta_in, UINT32_MAX));
        if (d > 0 && e.win.one_way()) c.oneway_pkts += d;
        if (unreplied && d > 0) {
            c.unrep_pkts += d;
            c.unrep_flows += 1;
            c.top1_pkts = std::max(c.top1_pkts, d);
        }
    }
    // Một lần đọc /proc/net/nf_conntrack có thể sót luồng vẫn còn sống. Nếu quên luồng ngay, lúc nó hiện lại
    // cả tổng tích lũy packets= sẽ bị tính là số gói của một giây. Vì vậy chỉ xóa khi đã vắng mặt đủ lâu.
    for (auto it = flows_.begin(); it != flows_.end();)
        it = generation_ - it->second.generation > kKeepMissing ? flows_.erase(it) : std::next(it);
    return out;
}

}  // namespace iotguard

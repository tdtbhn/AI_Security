#include "conntrack.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

#include "types.h"

namespace iotguard {

bool ConntrackPoller::is_local(uint32_t ip) const {
    const uint32_t first = ip >> 24;
    return (ip & lan_mask_) == lan_net_ || (first >= 224 && first <= 239) || first == 255 || first == 127;
}

std::unordered_map<uint32_t, CtCounters> ConntrackPoller::poll_file(const std::string& path) {
    std::ifstream in(path);
    if (!in) return {};
    return poll_stream(in);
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
        uint64_t packets = 0;
        bool have_packets = false;
        while (ss >> tok) {
            if (tok == "udp") udp = true;
            else if (tok == "[UNREPLIED]") unreplied = true;
            else if (tok.compare(0, 4, "src=") == 0) {
                if (++seen_src == 1) parse_ipv4(tok.substr(4), src);
            } else if (seen_src == 1) {  // chỉ lấy bộ (tuple) chiều đi, bộ thứ hai là chiều về
                if (tok.compare(0, 4, "dst=") == 0) parse_ipv4(tok.substr(4), dst);
                else if (tok.compare(0, 6, "sport=") == 0) sport = std::strtol(tok.c_str() + 6, nullptr, 10);
                else if (tok.compare(0, 6, "dport=") == 0) dport = std::strtol(tok.c_str() + 6, nullptr, 10);
                else if (tok.compare(0, 8, "packets=") == 0) {
                    packets = std::strtoull(tok.c_str() + 8, nullptr, 10);
                    have_packets = true;
                }
            }
        }
        if (!udp || !have_packets || sport < 0 || dport < 0) continue;
        if ((src & lan_mask_) != lan_net_ || is_local(dst)) continue;  // chỉ luồng thiết bị LAN -> ngoài

        const Key key{src, dst, uint16_t(sport), uint16_t(dport)};
        auto [it, inserted] = flows_.try_emplace(key);
        Entry& e = it->second;
        const uint64_t delta = inserted ? packets : (packets >= e.packets ? packets - e.packets : packets);
        e.packets = packets;
        e.generation = generation_;
        if (baseline) continue;

        CtCounters& c = out[src];
        if (inserted) c.new_flows += 1;
        if (unreplied && delta > 0) {
            const uint32_t d = static_cast<uint32_t>(std::min<uint64_t>(delta, UINT32_MAX));
            c.unrep_pkts += d;
            c.unrep_flows += 1;
            c.top1_pkts = std::max(c.top1_pkts, d);
        }
    }
    // Luồng đã hết hạn trong kernel thì xóa khỏi bảng của ta
    for (auto it = flows_.begin(); it != flows_.end();)
        it = it->second.generation != generation_ ? flows_.erase(it) : std::next(it);
    return out;
}

std::unordered_map<uint32_t, std::string> read_arp_table(const std::string& path) {
    std::unordered_map<uint32_t, std::string> out;
    std::ifstream in(path);
    std::string line;
    std::getline(in, line);  // dòng tiêu đề
    while (std::getline(in, line)) {
        std::istringstream ss(line);
        std::string ip, hw_type, flags, mac;
        if (!(ss >> ip >> hw_type >> flags >> mac)) continue;
        uint32_t a;
        if (parse_ipv4(ip, a) && mac != "00:00:00:00:00:00") out[a] = mac;
    }
    return out;
}

}  // namespace iotguard

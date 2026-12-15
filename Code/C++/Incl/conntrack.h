// Nhánh conntrack khi chạy trên router thật.
//
// Trên router có PPE (hardware offload), luồng UDP flood đi thẳng qua phần cứng nên tcpdump
// không thấy. Bảng conntrack vẫn thấy luồng và bộ đếm packets= (cần bật nf_conntrack_acct=1).
// Lớp này đọc bảng mỗi giây, lấy hiệu số packets= của từng luồng UDP đi ra ngoài LAN và
// tính 4 bộ đếm ct_* giống ct_udp_from_pcap() trong data_processing.ipynb:
//   ct_udp_unrep_pkts   số gói mới của các luồng còn [UNREPLIED]
//   ct_udp_unrep_flows  số luồng [UNREPLIED] có gói mới
//   ct_udp_top1_pkts    số gói mới của luồng [UNREPLIED] lớn nhất
//   ct_udp_new_flows    số luồng UDP mới xuất hiện
// CHƯA kiểm tra trên router thật: xem README, mục "Những điểm chưa kiểm chứng".
#pragma once

#include <cstdint>
#include <istream>
#include <string>
#include <unordered_map>

namespace iotguard {

struct CtCounters {
    uint32_t unrep_pkts = 0;
    uint32_t unrep_flows = 0;
    uint32_t top1_pkts = 0;
    uint32_t new_flows = 0;
};

class ConntrackPoller {
public:
    ConntrackPoller(uint32_t lan_net, uint32_t lan_mask) : lan_net_(lan_net), lan_mask_(lan_mask) {}

    // Đọc file (thường là /proc/net/nf_conntrack). Trả về bộ đếm theo IP nguồn trong LAN cho
    // khoảng thời gian từ lần đọc trước. Lần đọc đầu chỉ ghi nhận mốc và trả về rỗng.
    std::unordered_map<uint32_t, CtCounters> poll_file(const std::string& path);
    std::unordered_map<uint32_t, CtCounters> poll_stream(std::istream& in);

    size_t num_flows() const { return flows_.size(); }

private:
    struct Key {
        uint32_t src, dst;
        uint16_t sport, dport;
        bool operator==(const Key& o) const {
            return src == o.src && dst == o.dst && sport == o.sport && dport == o.dport;
        }
    };
    struct KeyHash {
        size_t operator()(const Key& k) const {
            uint64_t h = (uint64_t(k.src) << 32 | k.dst) ^ (uint64_t(k.sport) << 16 | k.dport) * 0x9E3779B97F4A7C15ull;
            return std::hash<uint64_t>()(h);
        }
    };
    struct Entry {
        uint64_t packets = 0;
        uint64_t generation = 0;
    };

    bool is_local(uint32_t ip) const;

    uint32_t lan_net_, lan_mask_;
    std::unordered_map<Key, Entry, KeyHash> flows_;
    uint64_t generation_ = 0;
};

// Bảng ARP của kernel (/proc/net/arp): IP -> MAC, để gán luồng conntrack cho thiết bị.
std::unordered_map<uint32_t, std::string> read_arp_table(const std::string& path);

}  // namespace iotguard

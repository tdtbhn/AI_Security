// Đọc log conntrack mà router gửi về laptop mỗi giây (conntrack_snapshots.txt của bộ dữ liệu, hoặc log #TS).
//
// Định dạng (mỗi khối kết thúc bằng #END; khối thiếu #END bị bỏ, coi như mất bản chụp đó):
//
//   #BEGIN seq=1 t=1797851165.00 uptime=13938.24   <- thời điểm chụp t= theo đồng hồ router
//   (hoặc dạng ngắn: #TS 1765080478)
//   ipv4 2 udp 17 29 src=... dst=... sport=... dport=... packets=... bytes=... [UNREPLIED] src=... ...
//   ...                            <- nguyên văn /proc/net/nf_conntrack (nên lọc chỉ giữ dòng udp)
//   #END                           <- có thể có thêm chữ phía sau, ví dụ "#END seq=1 t=..."
//   #ARP 1765080478                <- tùy chọn, ví dụ mỗi 10 s: nguyên văn /proc/net/arp
//   IP address  HW type  Flags  HW address  Mask  Device
//   192.168.1.27  0x1  0x2  c4:2c:7b:14:3e:15  *  br-lan
//   #END
//
// Router có thể sinh log này bằng:
//   while true; do echo "#TS $(date +%s)"; grep ' udp ' /proc/net/nf_conntrack; echo "#END"; sleep 1; done
#pragma once
#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "conntrack.h"
#include "types.h"

namespace iotguard {

struct CtSnapshot {
    bool is_arp = false;
    double ts = 0;         // thời điểm chụp
    double prev_ts = 0;    // thời điểm bản chụp conntrack trước đó (khoảng mà counters bao phủ)
    bool baseline = false; // bản chụp đầu tiên: chỉ lấy mốc, counters rỗng
    std::unordered_map<uint32_t, CtCounters> counters;  // phần tăng theo IP nguồn LAN
    std::vector<std::pair<uint32_t, Mac>> arp;          // khi is_arp
};

class CtLogParser {
public:
    CtLogParser(uint32_t lan_net, uint32_t lan_mask) : poller_(lan_net, lan_mask) {}
    // Đưa từng dòng vào. Trả về true khi vừa đọc xong một khối (#END); kết quả ghi vào out.
    bool feed(const std::string& line, CtSnapshot& out);
    // Sang file mới: bỏ khối đang đọc dở (nếu có).
    void drop_partial();

    uint64_t ct_blocks() const { return ct_blocks_; }
    uint64_t arp_blocks() const { return arp_blocks_; }
    uint64_t incomplete_blocks() const { return incomplete_; }
    uint64_t stray_lines() const { return stray_; }

private:
    enum Mode { kNone, kCt, kArp };
    void begin(Mode m, double ts);
    Mode mode_ = kNone;
    double ts_ = 0, prev_ts_ = 0;
    std::string text_;
    std::vector<std::pair<uint32_t, Mac>> arp_;
    ConntrackPoller poller_;
    uint64_t ct_blocks_ = 0, arp_blocks_ = 0, incomplete_ = 0, stray_ = 0;
};

}  // namespace iotguard

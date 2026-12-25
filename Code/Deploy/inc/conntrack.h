/**
 * @file conntrack.h
 * @brief Nhánh conntrack: từ các bản chụp bảng conntrack, tính số gói mới của từng luồng UDP.
 *
 * Khi router bật tăng tốc (offload: SFE bằng phần mềm, hoặc PPE bằng phần cứng), luồng UDP flood đi đường tắt nên
 * bắt gói trên br-lan không thấy. Bảng conntrack vẫn thấy luồng và bộ đếm `packets=` (cần bật nf_conntrack_acct=1).
 * Module này nhận bảng mỗi giây, lấy hiệu số `packets=` (cả hai chiều) của từng luồng UDP đi ra ngoài LAN và
 * tính 7 bộ đếm `ct_*`, giống hệt read_conntrack() trong Code/NoteBook/data_processing.ipynb:
 * @verbatim
   ct_udp_unrep_pkts   số gói mới của các luồng còn [UNREPLIED]
   ct_udp_unrep_flows  số luồng [UNREPLIED] có gói mới
   ct_udp_top1_pkts    số gói mới của luồng [UNREPLIED] lớn nhất
   ct_udp_new_flows    số luồng UDP mới xuất hiện
   ct_udp_oneway_pkts  số gói mới của các luồng gần như một chiều (xem FlowWindow)
   ct_udp_out_pkts     số gói đi ra mới của mọi luồng, kể cả luồng đã có trả lời (stream, video)
   ct_udp_in_pkts      số gói trả lời mới của mọi luồng
   @endverbatim
 * Bảng lấy từ log văn bản (CtLogParser) hoặc đọc trực tiếp qua netlink (CtNetlink trong live_input.h).
 */
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "packet.h"

namespace iotguard {

// ------ Luồng UDP một chiều ---------------------------------------------------------------------------------

/**
 * @brief Cửa sổ trượt đếm gói ra/vào của một luồng UDP.
 *
 * Một nhịp là một bản chụp conntrack (khoảng 1 giây), hoặc một giây khi đếm từ pcap.
 *
 * Khác với cờ [UNREPLIED]: cờ này mất ngay khi có MỘT gói trả lời, còn tỷ lệ thì không. Vì vậy flood vào
 * một máy chủ thỉnh thoảng có trả lời vẫn được đếm, trong khi stream camera, video, họp trực tuyến thì không.
 */
class FlowWindow {
public:
    static constexpr int kWindow = 10;
    static constexpr uint64_t kMaxReplyInv = 10;  ///< một chiều: gói vào < 1/10 gói ra

    /**
     * @brief Cộng số gói của một nhịp; các nhịp bị bỏ qua từ lần gọi trước tính là 0 gói.
     * @param[in] tick Số thứ tự nhịp, từ 0 trở lên, không giảm giữa các lần gọi.
     * @param[in] out Số gói đi ra trong nhịp.
     * @param[in] in Số gói đi vào trong nhịp.
     */
    void add(int64_t tick, uint64_t out, uint64_t in) {
        if (tick - last_ >= kWindow) {
            out_.fill(0);
            in_.fill(0);
        } else {
            for (int64_t t = last_ + 1; t <= tick; ++t) out_[t % kWindow] = in_[t % kWindow] = 0;
        }
        last_ = tick;
        out_[tick % kWindow] += out;
        in_[tick % kWindow] += in;
    }

    /**
     * @brief Luồng có gần như một chiều (chỉ có gói đi ra) trong cửa sổ không. Gọi sau add() của nhịp hiện tại.
     * @return true nếu số gói vào < 1/kMaxReplyInv số gói ra; false nếu cửa sổ không có gói ra nào.
     */
    bool one_way() const {
        uint64_t o = 0, i = 0;
        for (int k = 0; k < kWindow; ++k) {
            o += out_[k];
            i += in_[k];
        }
        return i * kMaxReplyInv < o;
    }

    /** @brief Nhịp gần nhất đã add(). @return Số thứ tự nhịp; -kWindow nếu chưa add() lần nào. */
    int64_t last() const { return last_; }

private:
    int64_t last_ = -kWindow;
    std::array<uint64_t, kWindow> out_{}, in_{};
};

// ------ Số gói mới giữa hai bản chụp ------------------------------------------------------------------------

/** @brief Một luồng UDP trong bảng conntrack. */
struct CtEntry {
    uint32_t src = 0, dst = 0;       ///< chiều đi (trước NAT)
    uint16_t sport = 0, dport = 0;
    uint64_t packets = 0;            ///< tổng tích lũy chiều đi
    uint64_t reply_packets = 0;      ///< tổng tích lũy chiều về
    bool unreplied = false;          ///< [UNREPLIED]
};

/** @brief 7 bộ đếm của một IP nguồn trong LAN giữa hai bản chụp; mỗi trường ứng với một bộ đếm `ct_*` ở đầu file. */
struct CtCounters {
    uint32_t unrep_pkts = 0;
    uint32_t unrep_flows = 0;
    uint32_t top1_pkts = 0;
    uint32_t new_flows = 0;
    uint32_t oneway_pkts = 0;
    uint32_t out_pkts = 0;
    uint32_t in_pkts = 0;
};

/** @brief So từng bản chụp với bản trước để ra số gói mới. Nhớ trạng thái của mọi luồng UDP từ LAN đi ra ngoài. */
class ConntrackPoller {
public:
    /**
     * @brief Tạo bộ đếm cho một mạng LAN.
     * @param[in] lan_net Địa chỉ mạng LAN (host order).
     * @param[in] lan_mask Mặt nạ mạng LAN (host order).
     */
    ConntrackPoller(uint32_t lan_net, uint32_t lan_mask) : lan_net_(lan_net), lan_mask_(lan_mask) {}

    /**
     * @brief Nhận một bản chụp và tính bộ đếm cho khoảng thời gian từ bản chụp trước.
     *
     * Bản chụp đầu chỉ ghi nhận mốc và trả về rỗng. Một luồng xuất hiện hai lần trong cùng bản chụp chỉ được tính
     * phần tăng một lần. Bộ đếm của luồng nhỏ hơn lần trước nghĩa là luồng đã hết hạn rồi được tạo lại: đếm lại từ 0.
     *
     * @param[in] table Các luồng UDP trong bảng; luồng không phải từ LAN ra ngoài bị bỏ qua.
     * @return Bộ đếm theo IP nguồn trong LAN; IP có luồng nhưng không có gói mới vẫn có mặt với bộ đếm 0.
     */
    std::unordered_map<uint32_t, CtCounters> update(const std::vector<CtEntry>& table);

private:
    /** @brief Khóa của một luồng UDP: IP và cổng của chiều đi. */
    struct Key {
        uint32_t src, dst;
        uint16_t sport, dport;
        /** @brief So sánh mọi trường. @param[in] o Khóa kia. @return true nếu trùng nhau. */
        bool operator==(const Key& o) const {
            return src == o.src && dst == o.dst && sport == o.sport && dport == o.dport;
        }
    };
    /** @brief Hàm băm của Key. */
    struct KeyHash {
        /** @brief Băm một khóa. @param[in] k Khóa cần băm. @return Giá trị băm. */
        size_t operator()(const Key& k) const {
            uint64_t h = (uint64_t(k.src) << 32 | k.dst) ^ (uint64_t(k.sport) << 16 | k.dport) * 0x9E3779B97F4A7C15ull;
            return std::hash<uint64_t>()(h);
        }
    };
    /** @brief Trạng thái đã nhớ của một luồng. */
    struct Entry {
        uint64_t packets = 0;        ///< tổng tích lũy chiều đi ở lần thấy gần nhất
        uint64_t reply_packets = 0;  ///< tổng tích lũy chiều về
        uint64_t generation = 0;
        FlowWindow win;
    };

    static constexpr uint64_t kKeepMissing = 60;  ///< số bản chụp liên tiếp vẫn nhớ một luồng không thấy

    /**
     * @brief IP có thuộc phạm vi "local" không: trong LAN, multicast (224–239.x), 255.x hoặc 127.x.
     * @param[in] ip Địa chỉ cần xét (host order).
     * @return true nếu là local, tức là luồng tới đó không phải traffic ra ngoài.
     */
    bool is_local(uint32_t ip) const;

    uint32_t lan_net_, lan_mask_;
    std::unordered_map<Key, Entry, KeyHash> flows_;
    uint64_t generation_ = 0;
};

// ------ Bảng conntrack và bảng ARP dạng văn bản -------------------------------------------------------------

/** @brief Một bản chụp conntrack đã đổi thành bộ đếm, hoặc một bảng ARP. */
struct CtSnapshot {
    bool is_arp = false;
    double ts = 0;         ///< thời điểm chụp
    double prev_ts = 0;    ///< thời điểm bản chụp conntrack trước đó (khoảng mà counters bao phủ)
    bool baseline = false; ///< bản chụp đầu tiên: chỉ lấy mốc, counters rỗng
    std::unordered_map<uint32_t, CtCounters> counters;  ///< phần tăng theo IP nguồn LAN
    std::vector<std::pair<uint32_t, Mac>> arp;          ///< khi is_arp
};

/**
 * @brief Tách một dòng /proc/net/nf_conntrack.
 * @param[in] line Dòng văn bản.
 * @param[out] out Luồng UDP đọc được; không dùng khi hàm trả về false.
 * @return false nếu không phải luồng UDP có đủ cổng và bộ đếm `packets=`.
 */
bool parse_ct_line(const std::string& line, CtEntry& out);

/**
 * @brief Tách một dòng /proc/net/arp.
 * @param[in] line Dòng văn bản.
 * @param[out] out Cặp IP (host order) và MAC; không dùng khi hàm trả về false.
 * @return false với dòng tiêu đề và mục chưa có MAC (00:00:00:00:00:00).
 */
bool parse_arp_line(const std::string& line, std::pair<uint32_t, Mac>& out);

/**
 * @brief Ghép các dòng log thành khối và tính bộ đếm conntrack giữa hai khối liên tiếp.
 *
 * Định dạng (mỗi khối kết thúc bằng `#END`; khối thiếu `#END` bị bỏ, coi như mất bản chụp đó):
 * @verbatim
   #BEGIN seq=1 t=1797851165.00 uptime=13938.24   <- thời điểm chụp t= theo đồng hồ router
   (hoặc dạng ngắn: #TS 1765080478)
   ipv4 2 udp 17 29 src=... dst=... sport=... dport=... packets=... bytes=... [UNREPLIED] src=... ...
   ...                            <- nguyên văn /proc/net/nf_conntrack (nên lọc chỉ giữ dòng udp)
   #END                           <- có thể có thêm chữ phía sau, ví dụ "#END seq=1 t=..."
   #ARP 1765080478                <- tùy chọn, ví dụ mỗi 10 s: nguyên văn /proc/net/arp
   IP address  HW type  Flags  HW address  Mask  Device
   192.168.1.50  0x1  0x2  aa:bb:cc:dd:ee:01  *  br-lan
   #END
   @endverbatim
 *
 * Router có thể sinh log này bằng:
 * @verbatim
   while true; do echo "#TS $(date +%s)"; grep ' udp ' /proc/net/nf_conntrack; echo "#END"; sleep 1; done
   @endverbatim
 */
class CtLogParser {
public:
    /**
     * @brief Tạo bộ tách cho một mạng LAN.
     * @param[in] lan_net Địa chỉ mạng LAN (host order).
     * @param[in] lan_mask Mặt nạ mạng LAN (host order).
     */
    CtLogParser(uint32_t lan_net, uint32_t lan_mask) : poller_(lan_net, lan_mask) {}

    /**
     * @brief Đưa từng dòng vào, theo đúng thứ tự trong log.
     * @param[in] line Một dòng, không có ký tự xuống dòng.
     * @param[out] out Kết quả của khối vừa đọc xong; không bị đụng tới khi hàm trả về false.
     * @return true khi vừa đọc xong một khối (`#END`).
     */
    bool feed(const std::string& line, CtSnapshot& out);

    /** @brief Bỏ khối đang đọc dở (nếu có) và đếm vào incomplete_blocks(). Gọi khi sang file mới hoặc hết dữ liệu. */
    void drop_partial();

    /** @brief Số khối bị bỏ vì thiếu `#END` hoặc không đọc được thời điểm chụp. @return Số khối. */
    uint64_t incomplete_blocks() const { return incomplete_; }

private:
    /** @brief Đang ở ngoài mọi khối, trong khối conntrack, hay trong khối ARP. */
    enum Mode { kNone, kCt, kArp };

    /**
     * @brief Mở một khối mới; khối trước chưa có `#END` thì bị bỏ.
     * @param[in] m Loại khối.
     * @param[in] ts Thời điểm chụp; không dương (không đọc được) thì bỏ cả khối mới này.
     */
    void begin(Mode m, double ts);

    Mode mode_ = kNone;
    double ts_ = 0, prev_ts_ = 0;
    std::vector<CtEntry> entries_;
    std::vector<std::pair<uint32_t, Mac>> arp_;
    ConntrackPoller poller_;
    uint64_t ct_blocks_ = 0, incomplete_ = 0;
};

}  // namespace iotguard

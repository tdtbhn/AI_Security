/**
 * @file features.h
 * @brief Từ dòng gói tin tới 32 đặc trưng của mô hình: đếm theo (thiết bị, giây), rồi đổi bộ đếm thành đặc trưng.
 *
 * Cùng cách tính với Code/NoteBook/data_processing.ipynb (pcap_features, ct_features).
 */
#pragma once

#include <cstdint>
#include <functional>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "conntrack.h"
#include "packet.h"

namespace iotguard {

// ------ Bộ đếm và 32 đặc trưng ------------------------------------------------------------------------------

constexpr int kNumPcapFeatures = 25;  ///< nhánh A: 16 đặc trưng ra ngoài + 7 đặc trưng LAN + 2 đăng nhập
constexpr int kNumCtFeatures = 7;     ///< nhánh B
// Mô hình cũ nhận ít đặc trưng hơn, luôn là các cột đầu
constexpr int kNumPcapFeaturesV4 = 20;  ///< mô hình v3, v4: 4 đặc trưng LAN, không có đặc trưng đăng nhập
constexpr int kNumPcapFeaturesV2 = 16;  ///< mô hình cũ: không có đặc trưng LAN
constexpr int kNumCtFeaturesV1 = 4;     ///< mô hình cũ: chỉ UDP chưa có trả lời

/** @brief Bộ đếm thô của một thiết bị trong một giây. Trừ nhóm `lan_*`, `login_*`, chỉ tính traffic phạm vi "ext". */
struct SecondCounters {
    uint32_t pkts_out = 0;
    uint64_t bytes_out = 0;
    uint32_t syn_out = 0;
    uint32_t rst_out = 0;
    uint32_t icmp_echo_out = 0;
    uint32_t udp_out = 0;
    uint32_t new_flows_out = 0;
    uint32_t n_dst_ip = 0;
    uint32_t top1_dst_pkts = 0;
    uint32_t pkts_in = 0;
    uint32_t synack_in = 0;
    uint32_t icmp_reply_in = 0;
    uint32_t udp_in = 0;
    // Nhánh conntrack (UDP chưa có trả lời)
    uint32_t ct_udp_unrep_pkts = 0;
    uint32_t ct_udp_unrep_flows = 0;
    uint32_t ct_udp_top1_pkts = 0;
    uint32_t ct_udp_new_flows = 0;
    // Nhánh conntrack (mọi luồng UDP, hai chiều)
    uint32_t ct_udp_oneway_pkts = 0;
    uint32_t ct_udp_out_pkts = 0;
    uint32_t ct_udp_in_pkts = 0;
    // Traffic trong LAN, để nhận ra quét mạng: số thứ khác nhau trong 60 giây gần nhất, kể cả giây này
    uint32_t lan_targets_60 = 0;  ///< (IP, giao thức, cổng) mà thiết bị gửi SYN hoặc UDP tới
    uint32_t lan_refused_60 = 0;  ///< đích trong số đó đã từ chối: TCP RST hoặc ICMP unreachable
    uint32_t lan_arp_60 = 0;      ///< IP mà thiết bị hỏi bằng ARP
    // Để phân biệt các kiểu quét
    uint32_t lan_udp_60 = 0;          ///< phần UDP của lan_targets_60
    uint32_t lan_udp_refused_60 = 0;  ///< phần UDP của lan_refused_60
    uint32_t lan_raw_syn_60 = 0;      ///< (IP, cổng) nhận SYN thô: công cụ quét tự dựng gói (nmap -sS)
    // Dò mật khẩu: số kết nối khác nhau tới cổng đăng nhập của máy trong LAN, trong 600 giây gần nhất
    uint32_t login_same_600 = 0;  ///< tới đích (IP, cổng) được gõ nhiều nhất
    uint32_t login_all_600 = 0;   ///< tới mọi đích
};

/**
 * @brief Tính 32 đặc trưng của một giây: pcap_features() + ct_features() của notebook.
 *
 * Kết quả là đặc trưng thô (log1p của số đếm và các tỷ lệ), chưa chuẩn hóa: lớp chuẩn hóa nằm trong mô hình.
 *
 * @param[in] c Bộ đếm của một thiết bị trong một giây.
 * @param[out] pcap kNumPcapFeatures đặc trưng của nhánh A.
 * @param[out] ct kNumCtFeatures đặc trưng của nhánh B.
 */
void compute_features(const SecondCounters& c, float pcap[kNumPcapFeatures], float ct[kNumCtFeatures]);

/** @brief Bộ đếm của một thiết bị trong một giây, kèm thiết bị nào và giây nào. */
struct DeviceSecond {
    Mac mac{};
    int64_t sec = 0;
    SecondCounters c;
    uint32_t ip = 0;  ///< IP LAN gần nhất, chỉ để in ra log; 0 nếu chưa biết
};

// ------ Đếm gói theo (thiết bị, giây) -----------------------------------------------------------------------

/** @brief Mạng LAN, thiết bị bỏ qua và các thời hạn của FeatureExtractor. */
struct ExtractorConfig {
    uint32_t lan_net = 0xC0A80100;   ///< 192.168.1.0
    uint32_t lan_mask = 0xFFFFFF00;  ///< /24
    uint32_t router_ip = 0xC0A80101; ///< 192.168.1.1
    bool drop_router_ssh = true;     ///< bỏ phiên SSH vào router (traffic quản trị)
    std::vector<Mac> not_device;     ///< MAC không bao giờ coi là thiết bị: router, máy điều khiển...
    std::vector<Mac> drop_mac;       ///< bỏ hẳn mọi gói tới/từ các MAC này
    double flow_timeout = 30.0;      ///< FLOW_TIMEOUT trong notebook: khoảng lặng > 30 s thì tính là luồng mới
    double flow_state_ttl = 600.0;   ///< quên trạng thái một luồng sau chừng này giây im lặng (giới hạn bộ nhớ)
    int64_t device_idle_evict = 3600;///< thiết bị im lặng quá chừng này giây thì ngừng theo dõi
};

/**
 * @brief Đếm gói của từng thiết bị theo từng giây. Không an toàn đa luồng: chỉ dùng trong luồng T3.
 *
 * Cùng cách tính với Code/NoteBook/data_processing.ipynb:
 * split_directions, count_per_second, ct_from_pcap, lan_counters.
 *
 * Khác biệt duy nhất: ở đây mọi thứ được tính theo dòng thời gian (chỉ nhìn quá khứ),
 * còn notebook tính trên cả phiên. Kết quả trùng nhau, vì các bộ đếm chỉ phụ thuộc quá khứ.
 */
class FeatureExtractor {
public:
    /**
     * @brief Được gọi mỗi khi một giây kết thúc, với một dòng cho MỖI thiết bị đang theo dõi, sắp theo MAC.
     *
     * Có cả thiết bị không có gói nào trong giây đó: bộ đếm bằng 0, giống notebook điền 0. Không được gọi khi chưa
     * theo dõi thiết bị nào. rows chỉ hợp lệ trong lúc hàm này chạy.
     */
    using EmitFn = std::function<void(int64_t sec, const std::vector<DeviceSecond>& rows)>;

    /** @brief Tạo bộ đếm rỗng. @param[in] cfg Mạng LAN, thiết bị bỏ qua và các thời hạn. */
    explicit FeatureExtractor(ExtractorConfig cfg);

    /**
     * @brief Đếm một gói. Gói của giây mới sẽ đóng các giây trước đó.
     *
     * Gói phải đến theo thứ tự thời gian (gói trễ được cộng vào giây đang mở).
     *
     * @param[in] pkt Gói IPv4 hoặc gói hỏi ARP.
     * @param[in] emit Nhận các giây vừa đóng.
     */
    void on_packet(const PacketInfo& pkt, const EmitFn& emit);

    /**
     * @brief Đóng mọi giây < sec. Gọi định kỳ khi chạy trực tiếp, để giây vẫn đóng dù không có gói.
     * @param[in] sec Giây sẽ thành giây đang mở.
     * @param[in] emit Nhận các giây vừa đóng.
     */
    void advance_to(int64_t sec, const EmitFn& emit);

    /** @brief Đóng giây đang mở (cuối file pcap). @param[in] emit Nhận giây vừa đóng. */
    void flush(const EmitFn& emit);

    /**
     * @brief Bắt đầu theo dõi một thiết bị dù chưa thấy gói (ví dụ chỉ thấy nó trong conntrack).
     *
     * Thiết bị được ghi nhận vào giây đang mở. MAC trong not_device và drop_mac bị bỏ qua.
     *
     * @param[in] mac MAC của thiết bị.
     * @param[in] ip IP LAN của thiết bị (host order), chỉ để in ra log.
     * @param[in] sec Giây thấy thiết bị; chỉ dùng khi chưa có giây nào đang mở.
     */
    void touch_device(const Mac& mac, uint32_t ip, int64_t sec);

    /** @brief IP LAN -> MAC học được từ gói đi ra; dùng để gán dòng conntrack cho thiết bị. @return Bảng tra. */
    const std::unordered_map<uint32_t, Mac>& ip_to_mac() const { return ip_to_mac_; }
    /** @brief Số thiết bị đang nhớ. @return Số thiết bị, kể cả thiết bị mới chỉ thấy gói hỏi ARP. */
    size_t num_devices() const { return devices_.size(); }
    /** @brief Giây đang mở. @return Giây; INT64_MIN nếu chưa có gói nào. */
    int64_t current_sec() const { return cur_sec_; }

private:
    /** @brief Khóa của một luồng, nhìn từ phía thiết bị. */
    struct FlowKey {
        uint32_t peer_ip;
        int32_t sport;  ///< cổng phía thiết bị
        int32_t dport;  ///< cổng phía ngoài
        uint8_t proto;
        /** @brief So sánh mọi trường. @param[in] o Khóa kia. @return true nếu trùng nhau. */
        bool operator==(const FlowKey& o) const {
            return peer_ip == o.peer_ip && sport == o.sport && dport == o.dport && proto == o.proto;
        }
    };
    /** @brief Hàm băm của FlowKey. */
    struct FlowKeyHash {
        /** @brief Băm một khóa. @param[in] k Khóa cần băm. @return Giá trị băm. */
        size_t operator()(const FlowKey& k) const {
            uint64_t h = (uint64_t(k.peer_ip) << 32) ^ (uint64_t(uint16_t(k.sport)) << 16) ^ uint16_t(k.dport);
            h ^= uint64_t(k.proto) << 56;
            h ^= (uint64_t(k.sport < 0) << 60) ^ (uint64_t(k.dport < 0) << 61);
            return std::hash<uint64_t>()(h * 0x9E3779B97F4A7C15ull);
        }
    };
    /** @brief Trạng thái của một luồng qua nhiều giây. */
    struct FlowState {
        double last_out = -1.0;   ///< thời điểm gói đi ra gần nhất (để tính luồng mới)
        double last_seen = 0.0;   ///< để xóa trạng thái cũ
        bool replied = false;     ///< UDP: đã có gói chiều ngược lại (giống trạng thái conntrack)
    };
    static constexpr int64_t kLanMemory = 60;     ///< MEMORY trong data_processing.ipynb
    static constexpr int64_t kLoginMemory = 600;  ///< LOGIN_MEMORY
    static constexpr uint8_t kRawSynHeader = 32;  ///< RAW_SYN_HDR: hệ điều hành gửi SYN với header TCP từ 32 byte
    /**
     * @brief Số kết nối đăng nhập nhớ tối đa cho mỗi thiết bị, để một máy không chiếm hết RAM của router.
     *
     * 4096 mục chiếm khoảng 170 KB. Dữ liệu đã thu tới 28/12/2026 nhiều nhất 46 mục (quét cổng chậm cứ 14 giây lại
     * thử cổng 22), dò mật khẩu 10 mục; quét mọi cổng đăng nhập của cả mạng /24, mỗi cổng hai lần, cũng chỉ 3556 mục.
     * Khi đầy, kết nối mới bị bỏ qua: login_* dừng tăng ở 4096, vẫn là mức của máy đang dò mật khẩu.
     */
    static constexpr size_t kMaxLogins = 4096;

    /**
     * @brief Gói một đích trong LAN (IP, giao thức, cổng) thành khóa 64 bit.
     * @param[in] ip IP đích (host order).
     * @param[in] proto Số giao thức IP.
     * @param[in] port Cổng; -1 nếu không có (được lưu thành 0).
     * @return Khóa dùng cho lan_probed, lan_refused, lan_raw_syn, refused_now.
     */
    static uint64_t lan_key(uint32_t ip, uint8_t proto, int32_t port) {
        return (uint64_t(ip) << 32) | (uint64_t(proto) << 24) | uint32_t(port + 1);
    }
    /**
     * @brief Khóa này là đích UDP hay không.
     * @param[in] key Khóa do lan_key() tạo ra.
     * @return true nếu là UDP.
     */
    static bool is_udp_key(uint64_t key) { return uint8_t(key >> 24) == 17; }
    /**
     * @brief Gói một kết nối đăng nhập (IP đích, cổng đích, cổng nguồn) thành khóa 64 bit.
     * @param[in] p Gói SYN mở kết nối.
     * @return Khóa dùng cho logins; bỏ 16 bit cuối thì còn khóa của đích (IP, cổng).
     */
    static uint64_t login_key(const PacketInfo& p) {
        return (uint64_t(p.ip_dst) << 32) | (uint64_t(uint16_t(p.dport)) << 16) | uint16_t(p.sport);
    }
    /** @brief Mọi thứ đang nhớ về một thiết bị. */
    struct Device {
        Mac mac{};
        uint32_t ip = 0;
        int64_t first_sec = INT64_MAX;  ///< giây đầu tiên có gói IPv4; trước đó chỉ nhớ ARP, chưa xuất dòng nào
        int64_t last_seen_sec = 0;
        SecondCounters cur;
        std::unordered_map<uint32_t, uint32_t> dst_pkts;          ///< gói tới từng IP đích trong giây
        std::unordered_map<FlowKey, uint32_t, FlowKeyHash> unrep; ///< gói UDP chưa trả lời theo luồng, trong giây
        std::unordered_map<FlowKey, FlowState, FlowKeyHash> flows;
        // Riêng luồng UDP (không để trong FlowState: SYN flood tạo hàng trăm nghìn luồng TCP)
        /** @brief Số gói ra/vào của một luồng UDP trong giây đang mở. */
        struct UdpSecond { uint32_t out = 0, in = 0; };
        std::unordered_map<FlowKey, UdpSecond, FlowKeyHash> udp_sec;  ///< gói ra/vào trong giây
        std::unordered_map<FlowKey, FlowWindow, FlowKeyHash> udp_win;
        // Đích trong LAN -> giây gần nhất gõ vào / bị từ chối / nhận SYN thô / hỏi ARP. Mục cũ hơn kLanMemory giây
        // bị xóa.
        std::unordered_map<uint64_t, int64_t> lan_probed, lan_refused, lan_raw_syn;
        std::unordered_map<uint32_t, int64_t> lan_arp;
        std::unordered_map<uint64_t, int64_t> logins;  ///< như trên cho login_key(), nhớ kLoginMemory giây
        std::unordered_set<uint64_t> refused_now;  ///< đích từ chối trong giây đang mở, chưa xét đã gõ hay chưa
    };

    /**
     * @brief ip_scope() trong notebook: LAN, multicast (224–239.x) hoặc 255.x là "local", còn lại là "ext".
     * @param[in] ip Địa chỉ cần xét (host order).
     * @return true nếu là "local".
     */
    bool is_local(uint32_t ip) const;

    /**
     * @brief IP có phải một máy trong LAN không (trong dải LAN, trừ địa chỉ broadcast).
     * @param[in] ip Địa chỉ cần xét (host order).
     * @return true nếu là một máy trong LAN.
     */
    bool is_lan_host(uint32_t ip) const;

    /**
     * @brief Lấy thiết bị theo MAC, tạo mới nếu chưa có, và ghi nhận nó vừa hoạt động.
     * @param[in] mac MAC của thiết bị.
     * @param[in] sec Giây đang mở.
     * @return Tham chiếu tới thiết bị trong devices_.
     */
    Device& device(const Mac& mac, int64_t sec);

    /**
     * @brief Đóng một giây: tính các bộ đếm cuối, gọi emit, xóa bộ đếm của giây, dọn thiết bị và luồng im lặng lâu.
     * @param[in] sec Giây cần đóng.
     * @param[in] emit Nhận các dòng của giây; không được gọi nếu không có dòng nào.
     */
    void close_second(int64_t sec, const EmitFn& emit);

    /** @brief Đếm một gói thiết bị gửi ra ngoài LAN. @param[in,out] d Thiết bị gửi. @param[in] p Gói đi ra. */
    void count_out(Device& d, const PacketInfo& p);
    /** @brief Đếm một gói từ ngoài LAN gửi tới thiết bị. @param[in,out] d Thiết bị nhận. @param[in] p Gói đi vào. */
    void count_in(Device& d, const PacketInfo& p);

    /** @brief Nhớ một gói SYN hoặc UDP gửi tới máy trong LAN. @param[in,out] d Thiết bị gửi. @param[in] p Gói đó. */
    void probe_lan(Device& d, const PacketInfo& p);

    /**
     * @brief lan_counters() cho một giây: bỏ các mục đã quá thời gian nhớ rồi đếm số mục còn lại.
     *
     * Chỉ tính là từ chối khi thiết bị đã gõ vào đúng đích đó, để máy BỊ quét không trông như đang đi quét.
     *
     * @param[in,out] d Thiết bị; kết quả ghi vào d.cur (nhóm `lan_*`, `login_*`).
     * @param[in] sec Giây đang đóng.
     */
    static void update_lan(Device& d, int64_t sec);

    ExtractorConfig cfg_;
    std::unordered_set<uint64_t> not_device_, drop_mac_;
    std::unordered_map<uint64_t, Device> devices_;
    std::unordered_map<uint32_t, Mac> ip_to_mac_;
    int64_t cur_sec_ = INT64_MIN;
    std::vector<DeviceSecond> rows_;
};

}  // namespace iotguard

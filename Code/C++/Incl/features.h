// Bộ đếm theo (thiết bị, giây) và 32 đặc trưng của mô hình.
//
// Cùng cách tính với Code/NoteBook/data_processing.ipynb: split_directions, count_per_second, ct_from_pcap,
// lan_counters (đếm), pcap_features, ct_features (đổi bộ đếm thành đặc trưng).
// Khác biệt duy nhất: ở đây mọi thứ được tính theo dòng thời gian (chỉ nhìn quá khứ),
// còn notebook tính trên cả phiên. Kết quả trùng nhau, vì các bộ đếm chỉ phụ thuộc quá khứ.
#pragma once

#include <cstdint>
#include <functional>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "flow_window.h"
#include "types.h"

namespace iotguard {

constexpr int kNumPcapFeatures = 25;  // nhánh A: 16 đặc trưng ra ngoài + 9 đặc trưng LAN
constexpr int kNumCtFeatures = 7;     // nhánh B
// Mô hình cũ nhận ít đặc trưng hơn, luôn là các cột đầu
constexpr int kNumPcapFeaturesV4 = 20;  // v3, v4: chỉ 4 đặc trưng LAN đầu
constexpr int kNumPcapFeaturesV2 = 16;  // không có đặc trưng LAN
constexpr int kNumCtFeaturesV1 = 4;     // chỉ UDP chưa có trả lời

// Các bộ đếm thô của một thiết bị trong một giây. Trừ nhóm lan_*, chỉ tính traffic phạm vi "ext".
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
    uint32_t lan_targets_60 = 0;  // (IP, giao thức, cổng) mà thiết bị gửi SYN hoặc UDP tới
    uint32_t lan_refused_60 = 0;  // đích trong số đó đã từ chối: TCP RST hoặc ICMP unreachable
    uint32_t lan_arp_60 = 0;      // IP mà thiết bị hỏi bằng ARP
    // Để phân biệt các kiểu quét
    uint32_t lan_udp_60 = 0;          // đích UDP trong lan_targets_60
    uint32_t lan_udp_refused_60 = 0;  // đích UDP trong lan_refused_60
    uint32_t lan_raw_syn_60 = 0;      // (IP, cổng) nhận SYN "thô" (header ngắn hơn hệ điều hành gửi: nmap -sS)
    // Để nhận ra dò mật khẩu: số kết nối tới cổng đăng nhập trong LAN trong 600 giây gần nhất
    uint32_t login_same_600 = 0;  // tới đích (IP, cổng) được gõ nhiều nhất
    uint32_t login_all_600 = 0;   // tới mọi đích
};

// pcap_features() + ct_features() của notebook, cho một giây.
void compute_features(const SecondCounters& c, float pcap[kNumPcapFeatures], float ct[kNumCtFeatures]);

struct DeviceSecond {
    Mac mac{};
    int64_t sec = 0;
    SecondCounters c;
};

struct ExtractorConfig {
    uint32_t lan_net = 0xC0A80100;   // 192.168.1.0
    uint32_t lan_mask = 0xFFFFFF00;  // /24
    uint32_t router_ip = 0xC0A80101; // 192.168.1.1
    bool drop_router_ssh = true;     // bỏ phiên SSH vào router (traffic quản trị)
    std::vector<Mac> not_device;     // MAC không bao giờ coi là thiết bị: router, máy điều khiển...
    std::vector<Mac> drop_mac;       // bỏ hẳn mọi gói tới/từ các MAC này
    double flow_timeout = 30.0;      // FLOW_TIMEOUT trong notebook: khoảng lặng > 30 s thì tính là luồng mới
    double flow_state_ttl = 600.0;   // quên trạng thái một luồng sau chừng này giây im lặng (giới hạn bộ nhớ)
    int64_t device_idle_evict = 3600;// thiết bị im lặng quá lâu thì ngừng theo dõi
};

class FeatureExtractor {
public:
    // Được gọi mỗi khi một giây kết thúc, với một dòng cho MỖI thiết bị đang theo dõi
    // (kể cả thiết bị không có gói nào trong giây đó: bộ đếm bằng 0, giống notebook điền 0).
    using EmitFn = std::function<void(int64_t sec, const std::vector<DeviceSecond>& rows)>;

    explicit FeatureExtractor(ExtractorConfig cfg);

    // Gói phải đến theo thứ tự thời gian (gói trễ vài mili giây được cộng vào giây đang mở).
    void on_packet(const PacketInfo& pkt, const EmitFn& emit);
    // Đóng mọi giây < sec. Gọi định kỳ khi chạy trực tiếp, để giây vẫn đóng dù không có gói.
    void advance_to(int64_t sec, const EmitFn& emit);
    // Đóng giây đang mở (cuối file pcap).
    void flush(const EmitFn& emit);
    // Bắt đầu theo dõi một thiết bị dù chưa thấy gói (ví dụ chỉ thấy nó trong conntrack).
    void touch_device(const Mac& mac, int64_t sec);

    // IP LAN -> MAC học được từ gói đi ra; dùng để gán dòng conntrack cho thiết bị.
    const std::unordered_map<uint32_t, Mac>& ip_to_mac() const { return ip_to_mac_; }
    size_t num_devices() const { return devices_.size(); }
    int64_t current_sec() const { return cur_sec_; }

private:
    struct FlowKey {
        uint32_t peer_ip;
        int32_t sport;  // cổng phía thiết bị
        int32_t dport;  // cổng phía ngoài
        uint8_t proto;
        bool operator==(const FlowKey& o) const {
            return peer_ip == o.peer_ip && sport == o.sport && dport == o.dport && proto == o.proto;
        }
    };
    struct FlowKeyHash {
        size_t operator()(const FlowKey& k) const {
            uint64_t h = (uint64_t(k.peer_ip) << 32) ^ (uint64_t(uint16_t(k.sport)) << 16) ^ uint16_t(k.dport);
            h ^= uint64_t(k.proto) << 56;
            h ^= (uint64_t(k.sport < 0) << 60) ^ (uint64_t(k.dport < 0) << 61);
            return std::hash<uint64_t>()(h * 0x9E3779B97F4A7C15ull);
        }
    };
    struct FlowState {
        double last_out = -1.0;   // thời điểm gói đi ra gần nhất (để tính luồng mới)
        double last_seen = 0.0;   // để xóa trạng thái cũ
        bool replied = false;     // UDP: đã có gói chiều ngược lại (giống trạng thái conntrack)
    };
    // MEMORY, LOGIN_MEMORY, RAW_SYN_HDR trong data_processing.ipynb
    static constexpr int64_t kLanMemory = 60;
    static constexpr int64_t kLoginMemory = 600;
    static constexpr uint8_t kRawSynHeader = 32;  // SYN của hệ điều hành có option, header 32-40 byte; nmap -sS: 24
    // Một đích trong LAN: IP, giao thức, cổng (cổng -1 thành 0)
    static uint64_t lan_key(uint32_t ip, uint8_t proto, int32_t port) {
        return (uint64_t(ip) << 32) | (uint64_t(proto) << 24) | uint32_t(port + 1);
    }
    static uint8_t lan_key_proto(uint64_t key) { return uint8_t(key >> 24); }
    static bool is_login_port(int32_t port);
    // Một kết nối đăng nhập: IP, cổng đích, cổng nguồn. Bỏ 16 bit cuối thì còn đích (IP, cổng đích).
    static uint64_t login_key(uint32_t ip, int32_t dport, int32_t sport) {
        return (uint64_t(ip) << 32) | (uint64_t(uint16_t(dport)) << 16) | uint16_t(sport);
    }
    struct Device {
        Mac mac{};
        int64_t first_sec = INT64_MAX;  // giây đầu tiên có gói IPv4; trước đó chỉ nhớ ARP, chưa xuất dòng nào
        int64_t last_seen_sec = 0;
        SecondCounters cur;
        std::unordered_map<uint32_t, uint32_t> dst_pkts;         // gói tới từng IP đích trong giây
        std::unordered_map<FlowKey, uint32_t, FlowKeyHash> unrep; // gói UDP chưa trả lời theo luồng, trong giây
        std::unordered_map<FlowKey, FlowState, FlowKeyHash> flows;
        // Riêng luồng UDP (không để trong FlowState: SYN flood tạo hàng trăm nghìn luồng TCP)
        struct UdpSecond { uint32_t out = 0, in = 0; };
        std::unordered_map<FlowKey, UdpSecond, FlowKeyHash> udp_sec;  // gói ra/vào trong giây
        std::unordered_map<FlowKey, FlowWindow, FlowKeyHash> udp_win;
        // Đích trong LAN -> giây gần nhất gõ vào / bị từ chối / nhận SYN thô / hỏi ARP. Mục cũ hơn kLanMemory
        // giây bị xóa.
        std::unordered_map<uint64_t, int64_t> lan_probed, lan_refused, lan_raw_syn;
        std::unordered_map<uint32_t, int64_t> lan_arp;
        std::unordered_set<uint64_t> refused_now;  // đích từ chối trong giây đang mở, chưa xét đã gõ hay chưa
        // Kết nối đăng nhập -> giây gần nhất có SYN (mục cũ hơn kLoginMemory giây bị xóa), và số kết nối còn
        // lại theo đích, cập nhật cùng lúc với bảng trên để khỏi đếm lại từ đầu mỗi giây
        std::unordered_map<uint64_t, int64_t> logins;
        std::unordered_map<uint64_t, uint32_t> logins_per_target;
    };

    bool is_local(uint32_t ip) const;
    bool is_lan_host(uint32_t ip) const;
    Device& device(const Mac& mac, int64_t sec);
    void close_second(int64_t sec, const EmitFn& emit);
    void count_out(Device& d, const PacketInfo& p);
    void count_in(Device& d, const PacketInfo& p);
    void count_lan_out(Device& d, const PacketInfo& p);
    static void update_lan(Device& d, int64_t sec);

    ExtractorConfig cfg_;
    std::unordered_set<uint64_t> not_device_, drop_mac_;
    std::unordered_map<uint64_t, Device> devices_;
    std::unordered_map<uint32_t, Mac> ip_to_mac_;
    int64_t cur_sec_ = INT64_MIN;
    std::vector<DeviceSecond> rows_;
};

}  // namespace iotguard

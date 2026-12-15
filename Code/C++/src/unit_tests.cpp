// Kiểm thử đơn vị.  unit_tests [MODEL.tflite] [conntrack_end.txt]   (mặc định: Model/, Data/)
#include <cmath>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

#include "conntrack.h"
#include "detector.h"
#include "features.h"
#include "model.h"
#include "packet_parser.h"

using namespace iotguard;

static int g_fail = 0, g_pass = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (cond) ++g_pass;                                                      \
        else { ++g_fail; std::fprintf(stderr, "SAI %s:%d  %s\n", __FILE__, __LINE__, #cond); } \
    } while (0)

static const Mac kDev = {0xc4, 0x2c, 0x7b, 0x14, 0x3e, 0x15};
static const Mac kRouter = {0xa4, 0xf4, 0xc2, 0x0b, 0x93, 0x05};
static uint32_t ip(const char* s) { uint32_t v = 0; parse_ipv4(s, v); return v; }

static PacketInfo out_pkt(double ts, const char* dst, uint8_t proto, int sport, int dport, uint16_t flags = 0, int icmp = -1) {
    PacketInfo p;
    p.ts = ts; p.eth_src = kDev; p.eth_dst = kRouter; p.ip_src = ip("192.168.1.20"); p.ip_dst = ip(dst);
    p.proto = proto; p.sport = sport; p.dport = dport; p.tcp_flags = flags; p.icmp_type = int16_t(icmp); p.length = 60;
    return p;
}
static PacketInfo in_pkt(double ts, const char* src, uint8_t proto, int sport, int dport, uint16_t flags = 0, int icmp = -1) {
    PacketInfo p = out_pkt(ts, "192.168.1.20", proto, sport, dport, flags, icmp);
    p.eth_src = kRouter; p.eth_dst = kDev; p.ip_src = ip(src);
    return p;
}

static void test_types() {
    Mac m;
    CHECK(parse_mac("c4:2c:7b:14:3e:15", m) && m == kDev);
    CHECK(mac_to_string(kDev) == "c4:2c:7b:14:3e:15");
    uint32_t net, mask;
    CHECK(parse_cidr("192.168.1.77/24", net, mask) && net == ip("192.168.1.0") && mask == 0xFFFFFF00u);
    CHECK(ip_to_string(ip("10.20.0.2")) == "10.20.0.2");
}

static void test_parser() {
    // Ethernet + IPv4 + TCP SYN
    uint8_t f[64] = {0};
    std::memcpy(f, kRouter.data(), 6); std::memcpy(f + 6, kDev.data(), 6);
    f[12] = 0x08; f[13] = 0x00;
    uint8_t* iph = f + 14;
    iph[0] = 0x45; iph[9] = 6;
    const uint8_t src[4] = {192, 168, 1, 20}, dst[4] = {10, 20, 0, 2};
    std::memcpy(iph + 12, src, 4); std::memcpy(iph + 16, dst, 4);
    uint8_t* tcp = iph + 20;
    tcp[0] = 0xC3; tcp[1] = 0x50; tcp[2] = 0x1F; tcp[3] = 0x90; tcp[13] = 0x02;  // 50000 -> 8080, SYN
    PacketInfo p;
    CHECK(parse_ethernet_frame(f, 54, 60, 1.5, p));
    CHECK(p.eth_src == kDev && p.ip_dst == ip("10.20.0.2") && p.proto == 6);
    CHECK(p.sport == 50000 && p.dport == 8080 && p.tcp_flags == 0x02 && p.length == 60);

    // ICMP port unreachable mang theo header UDP gốc: cổng lấy từ header bên trong (giống tshark)
    uint8_t g[80] = {0};
    std::memcpy(g, f, 34);
    g[14 + 9] = 1;
    uint8_t* icmp = g + 34;
    icmp[0] = 3; icmp[1] = 3;
    uint8_t* inner = icmp + 8;
    inner[0] = 0x45; inner[9] = 17;
    inner[20] = 0x00; inner[21] = 0x35; inner[22] = 0x13; inner[23] = 0x88;  // 53 -> 5000
    CHECK(parse_ethernet_frame(g, 34 + 8 + 28, 70, 2.0, p));
    CHECK(p.proto == 1 && p.icmp_type == 3 && p.sport == 53 && p.dport == 5000);

    // ARP: không phải IPv4
    uint8_t arp[42] = {0};
    arp[12] = 0x08; arp[13] = 0x06;
    CHECK(!parse_ethernet_frame(arp, 42, 42, 0, p));
}

static void test_extractor() {
    ExtractorConfig cfg;
    cfg.not_device = {kRouter};
    FeatureExtractor ex(cfg);
    std::vector<DeviceSecond> rows;
    auto emit = [&](int64_t, const std::vector<DeviceSecond>& r) { rows.insert(rows.end(), r.begin(), r.end()); };

    // Giây 100: 4 SYN tới 2 IP, 1 SYN-ACK về, 1 ping + reply, 3 gói UDP chưa trả lời rồi có trả lời
    ex.on_packet(out_pkt(100.1, "10.20.0.2", 6, 40000, 80, 0x02), emit);
    ex.on_packet(out_pkt(100.2, "10.20.0.2", 6, 40001, 80, 0x02), emit);
    ex.on_packet(out_pkt(100.3, "10.20.0.2", 6, 40002, 80, 0x02), emit);
    ex.on_packet(out_pkt(100.4, "8.8.8.8", 6, 40003, 443, 0x02), emit);
    ex.on_packet(in_pkt(100.45, "8.8.8.8", 6, 443, 40003, 0x12), emit);
    ex.on_packet(out_pkt(100.5, "1.1.1.1", 1, -1, -1, 0, 8), emit);
    ex.on_packet(in_pkt(100.55, "1.1.1.1", 1, -1, -1, 0, 0), emit);
    ex.on_packet(out_pkt(100.6, "9.9.9.9", 17, 5000, 53), emit);
    ex.on_packet(out_pkt(100.7, "9.9.9.9", 17, 5000, 53), emit);
    ex.on_packet(in_pkt(100.8, "9.9.9.9", 17, 53, 5000), emit);   // trả lời -> luồng hết UNREPLIED
    ex.on_packet(out_pkt(100.9, "9.9.9.9", 17, 5000, 53), emit);
    ex.on_packet(out_pkt(100.95, "192.168.1.50", 17, 5000, 53), emit);  // LAN: chỉ đánh dấu có mặt
    // Giây 101, 102 không có gói; giây 103: gói UDP cùng luồng (chưa quá 30 s -> không phải luồng mới)
    ex.on_packet(out_pkt(103.0, "9.9.9.9", 17, 5000, 53), emit);
    // Giây 140: cùng luồng sau 37 s im lặng -> luồng mới
    ex.on_packet(out_pkt(140.0, "9.9.9.9", 17, 5000, 53), emit);
    ex.flush(emit);

    CHECK(rows.size() == 41);  // giây 100..140, điền 0 cho giây không có gói
    const SecondCounters& c = rows[0].c;
    CHECK(rows[0].sec == 100 && rows[0].mac == kDev);
    CHECK(c.pkts_out == 8 && c.syn_out == 4 && c.icmp_echo_out == 1 && c.udp_out == 3);
    CHECK(c.pkts_in == 3 && c.synack_in == 1 && c.icmp_reply_in == 1 && c.udp_in == 1);
    CHECK(c.n_dst_ip == 4 && c.top1_dst_pkts == 3);
    CHECK(c.new_flows_out == 6);  // 4 luồng TCP + 1 ICMP + 1 UDP
    CHECK(c.ct_udp_unrep_pkts == 2 && c.ct_udp_unrep_flows == 1 && c.ct_udp_top1_pkts == 2 && c.ct_udp_new_flows == 1);
    CHECK(rows[1].c.pkts_out == 0 && rows[2].c.pkts_out == 0);
    CHECK(rows[3].c.udp_out == 1 && rows[3].c.new_flows_out == 0 && rows[3].c.ct_udp_unrep_pkts == 0);
    CHECK(rows[40].sec == 140 && rows[40].c.new_flows_out == 1);

    float a[kNumPcapFeatures], b[kNumCtFeatures];
    compute_features(c, a, b);
    CHECK(std::fabs(a[0] - std::log1p(8.0)) < 1e-6);          // pkts_out
    CHECK(std::fabs(a[3] - 60.0 / 1500.0) < 1e-6);            // avg_size_out
    CHECK(std::fabs(a[5] - 0.5) < 1e-6);                      // syn_share
    CHECK(std::fabs(a[7] - 0.25) < 1e-6);                     // synack_per_syn
    CHECK(std::fabs(a[10] - 1.0) < 1e-6);                     // reply_per_echo
    CHECK(std::fabs(b[2] - 1.0) < 1e-6);                      // ct_top1_share
    SecondCounters z;
    compute_features(z, a, b);
    bool all_zero = true; 
    for (float x : a) all_zero &= x == 0.f;
    for (float x : b) all_zero &= x == 0.f; 
    CHECK(all_zero);
}

static void test_conntrack(const char* real_file) {
    ConntrackPoller ct(ip("192.168.1.0"), 0xFFFFFF00u);
    std::istringstream s1(
        "ipv4 2 udp 17 29 src=192.168.1.20 dst=10.20.0.2 sport=4000 dport=9 packets=100 bytes=1 [UNREPLIED] src=10.20.0.2 dst=192.168.1.20 sport=9 dport=4000 packets=0 bytes=0 mark=0 use=2\n"
        "ipv4 2 udp 17 29 src=192.168.1.20 dst=8.8.8.8 sport=4001 dport=53 packets=2 bytes=1 src=8.8.8.8 dst=192.168.138.160 sport=53 dport=4001 packets=2 bytes=1 mark=0 use=2\n");
    CHECK(ct.poll_stream(s1).empty());  // lần đầu chỉ lấy mốc
    std::istringstream s2(
        "ipv4 2 udp 17 29 src=192.168.1.20 dst=10.20.0.2 sport=4000 dport=9 packets=180 bytes=1 [UNREPLIED] src=10.20.0.2 dst=192.168.1.20 sport=9 dport=4000 packets=0 bytes=0 mark=0 use=2\n"
        "ipv4 2 udp 17 29 src=192.168.1.20 dst=10.20.0.2 sport=4002 dport=9 packets=30 bytes=1 [UNREPLIED] src=10.20.0.2 dst=192.168.1.20 sport=9 dport=4002 packets=0 bytes=0 mark=0 use=2\n"
        "ipv4 2 udp 17 29 src=192.168.1.20 dst=8.8.8.8 sport=4001 dport=53 packets=5 bytes=1 src=8.8.8.8 dst=192.168.138.160 sport=53 dport=4001 packets=5 bytes=1 mark=0 use=2\n"
        "ipv4 2 tcp 6 100 ESTABLISHED src=192.168.1.20 dst=1.2.3.4 sport=1 dport=2 packets=9 bytes=1 src=1.2.3.4 dst=192.168.1.20 sport=2 dport=1 packets=9 bytes=1 mark=0 use=2\n");
    auto r = ct.poll_stream(s2);
    const CtCounters& c = r[ip("192.168.1.20")];
    CHECK(c.unrep_pkts == 110 && c.unrep_flows == 2 && c.top1_pkts == 80 && c.new_flows == 1);
    CHECK(ct.num_flows() == 3);

    if (real_file) {  // file conntrack thật trong dataset: chỉ cần đọc được, không lỗi
        ConntrackPoller real(ip("192.168.1.0"), 0xFFFFFF00u);
        real.poll_file(real_file);
        std::printf("  conntrack thật: %zu luồng UDP LAN -> ngoài\n", real.num_flows());
        CHECK(real.num_flows() > 0);
    }
}

static void test_model(const char* path) {
    std::string err;
    auto m = TfliteModel::load(path, ModelOptions{}, &err);
    CHECK(m != nullptr);
    if (!m) { std::fprintf(stderr, "  %s\n", err.c_str()); return; }
    CHECK(m->T() == 10 && m->F() == 16 && m->T_ct() == 30 && m->F_ct() == 4 && m->num_classes() == 4);
    std::vector<float> a(3 * 10 * 16, 0.f), b(3 * 30 * 4, 0.f), p(3 * 4);
    // cửa sổ 2: SYN flood 100 gói/giây trong 30 giây
    for (int t = 0; t < 10; ++t) {
        SecondCounters c;
        c.pkts_out = c.syn_out = 100; c.bytes_out = 6000; c.n_dst_ip = 1; c.top1_dst_pkts = 100; c.new_flows_out = 100;
        compute_features(c, &a[(1 * 10 + t) * 16], &b[(1 * 30 + 20 + t) * 4]);
    }
    CHECK(m->predict(3, a.data(), b.data(), p.data()));
    for (int i = 0; i < 3; ++i) {
        float s = 0;
        for (int k = 0; k < 4; ++k) s += p[i * 4 + k];
        // softmax int8 có bước 1/256 nên tổng chỉ gần 1 (giá trị lớn nhất là 255/256)
        CHECK(std::fabs(s - 1.f) < (m->is_quantized() ? 1e-2f : 1e-3f));
    }
    std::printf("  cửa sổ toàn 0:      [%.3f %.3f %.3f %.3f]\n", p[0], p[1], p[2], p[3]);
    std::printf("  SYN 100 gói/giây:   [%.3f %.3f %.3f %.3f]\n", p[4], p[5], p[6], p[7]);
    CHECK(p[0] > 0.5f);  // toàn 0 -> normal
    CHECK(p[5] > 0.5f);  // SYN flood -> syn

    // Detector: SYN flood kéo dài -> cảnh báo bật đúng ở giây thứ k = 3 kể từ khi đủ 30 s lịch sử
    Detector det(*m, DetectorConfig{3});
    int first_alarm = -1;
    for (int s = 0; s < 40; ++s) {
        DeviceSecond r;
        r.mac = kDev;
        r.sec = 1000 + s;
        if (s >= 25) { r.c.pkts_out = r.c.syn_out = 100; r.c.bytes_out = 6000; r.c.n_dst_ip = 1; r.c.top1_dst_pkts = 100; r.c.new_flows_out = 100; }
        for (const Prediction& pr : det.process_second(r.sec, {r}))
            if (pr.alarm_start && first_alarm < 0) first_alarm = s;
    }
    std::printf("  cảnh báo bật ở giây %d (flood bắt đầu ở giây 25, đủ cửa sổ từ giây 29)\n", first_alarm);
    CHECK(first_alarm >= 29 && first_alarm <= 33);
}

int main(int argc, char** argv) {
    std::printf("types\n");     test_types();
    std::printf("packet_parser\n"); test_parser();
    std::printf("features\n");  test_extractor();
    // Không truyền tham số: dùng Model/ và Data/ của thư mục dự án (IOTGUARD_DIR do CMake đặt)
    const std::string model = argc > 1 ? argv[1] : std::string(IOTGUARD_DIR) + "/Model/holdout_int8.tflite";
    const std::string ct_file =
        argc > 2 ? argv[2] : std::string(IOTGUARD_DIR) + "/Data/sessions/A4_ddos_udp_rep1_2026-12-07/conntrack_end.txt";
    std::printf("conntrack\n"); test_conntrack(ct_file.c_str());
    std::printf("model: %s\n", model.c_str()); test_model(model.c_str());
    std::printf("\n%d kiểm tra đạt, %d sai\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}

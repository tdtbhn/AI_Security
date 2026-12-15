// iot_guard: phát hiện thiết bị IoT trong LAN đang flood ra ngoài (SYN / ICMP / UDP).
//
//   Đọc file pcap (thử nghiệm, phát lại dữ liệu):
//     iot_guard --model holdout_int8.tflite -r capture.pcap --not-device <MAC router> ...
//   Chạy trực tiếp trên router (chưa thử trên thiết bị thật):
//     iot_guard --model holdout_int8.tflite -i br-lan --not-device <MAC router> --conntrack /proc/net/nf_conntrack
//
// Mỗi giây: đếm gói theo thiết bị -> 20 đặc trưng -> cửa sổ 10 s / 30 s -> TFLite -> luật k giây.
#include <pcap/pcap.h>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "conntrack.h"
#include "detector.h"
#include "features.h"
#include "model.h"
#include "packet_parser.h"

using namespace iotguard;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

struct Options {
    std::string model, pcap_file, iface, conntrack, arp = "/proc/net/arp";
    std::string dump_counters, dump_pred;
    ModelOptions model_opt;
    DetectorConfig det;
    ExtractorConfig ex;
    bool quiet = false;
};

void usage() {
    std::fprintf(stderr,
        "Cách dùng: iot_guard --model FILE.tflite (-r FILE.pcap | -i IFACE) [tùy chọn]\n"
        "  --threads N           số luồng TFLite (mặc định 1)\n"
        "  --no-xnnpack          không dùng delegate XNNPACK\n"
        "  --k N                 số giây tấn công liên tiếp để bật cảnh báo (mặc định 3)\n"
        "  --lan CIDR            mạng LAN (mặc định 192.168.1.0/24)\n"
        "  --router-ip IP        IP router (mặc định 192.168.1.1)\n"
        "  --not-device MAC      MAC không phải thiết bị: router, máy điều khiển... (lặp lại được)\n"
        "  --drop-mac MAC        bỏ mọi gói tới/từ MAC này (lặp lại được)\n"
        "  --keep-router-ssh     không bỏ phiên SSH vào router\n"
        "  --flow-state-ttl S    quên trạng thái luồng sau S giây im lặng (mặc định 600)\n"
        "  --device-idle S       ngừng theo dõi thiết bị im lặng quá S giây (mặc định 3600)\n"
        "  --conntrack PATH      (chỉ khi -i) lấy nhánh conntrack từ PATH, vd /proc/net/nf_conntrack\n"
        "  --arp PATH            bảng ARP để đổi IP -> MAC (mặc định /proc/net/arp)\n"
        "  --dump-counters CSV   ghi bộ đếm + đặc trưng theo (thiết bị, giây)\n"
        "  --dump-pred CSV       ghi xác suất dự đoán theo (thiết bị, giây)\n"
        "  --quiet               không in từng cảnh báo\n");
}

bool parse_args(int argc, char** argv, Options& o) {
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](std::string& dst) {
            if (i + 1 >= argc) return false;
            dst = argv[++i];
            return true;
        };
        std::string v;
        Mac mac;
        if (a == "--model") { if (!next(o.model)) return false; }
        else if (a == "-r") { if (!next(o.pcap_file)) return false; }
        else if (a == "-i") { if (!next(o.iface)) return false; }
        else if (a == "--threads") { if (!next(v)) return false; o.model_opt.num_threads = std::atoi(v.c_str()); }
        else if (a == "--no-xnnpack") o.model_opt.use_xnnpack = false;
        else if (a == "--k") { if (!next(v)) return false; o.det.alarm_k = std::atoi(v.c_str()); }
        else if (a == "--lan") { if (!next(v) || !parse_cidr(v, o.ex.lan_net, o.ex.lan_mask)) return false; }
        else if (a == "--router-ip") { if (!next(v) || !parse_ipv4(v, o.ex.router_ip)) return false; }
        else if (a == "--not-device") { if (!next(v) || !parse_mac(v, mac)) return false; o.ex.not_device.push_back(mac); }
        else if (a == "--drop-mac") { if (!next(v) || !parse_mac(v, mac)) return false; o.ex.drop_mac.push_back(mac); }
        else if (a == "--keep-router-ssh") o.ex.drop_router_ssh = false;
        else if (a == "--flow-state-ttl") { if (!next(v)) return false; o.ex.flow_state_ttl = std::atof(v.c_str()); }
        else if (a == "--device-idle") { if (!next(v)) return false; o.ex.device_idle_evict = std::atoll(v.c_str()); }
        else if (a == "--conntrack") { if (!next(o.conntrack)) return false; }
        else if (a == "--arp") { if (!next(o.arp)) return false; }
        else if (a == "--dump-counters") { if (!next(o.dump_counters)) return false; }
        else if (a == "--dump-pred") { if (!next(o.dump_pred)) return false; }
        else if (a == "--quiet") o.quiet = true;
        else { std::fprintf(stderr, "Tùy chọn không hợp lệ: %s\n", a.c_str()); return false; }
    }
    if (o.model.empty() || o.pcap_file.empty() == o.iface.empty()) return false;
    if (!o.conntrack.empty() && o.iface.empty()) {
        std::fprintf(stderr, "--conntrack chỉ dùng khi chạy trực tiếp (-i)\n");
        return false;
    }
    return true;
}

std::string utc(int64_t sec) {
    std::time_t t = static_cast<std::time_t>(sec);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

// Toàn bộ trạng thái của một lần chạy
struct App {
    Options opt;
    std::unique_ptr<TfliteModel> model;
    std::unique_ptr<FeatureExtractor> ex;
    std::unique_ptr<Detector> det;
    std::unique_ptr<ConntrackPoller> ct;
    std::unordered_map<uint32_t, CtCounters> ct_last;  // bộ đếm conntrack của giây vừa đọc
    std::unordered_map<uint32_t, Mac> ct_ip_mac;       // IP -> MAC: bảng ARP, ghi đè bằng IP học từ gói
    int64_t ct_sec = INT64_MIN;
    FILE* f_counters = nullptr;
    FILE* f_pred = nullptr;
    uint64_t n_frames = 0, n_ipv4 = 0, n_seconds = 0, n_alarms = 0;
    std::vector<DeviceSecond> rows_ct;

    void on_second(int64_t sec, const std::vector<DeviceSecond>& rows_in) {
        const std::vector<DeviceSecond>* rows = &rows_in;
        if (ct) {  // thay 4 bộ đếm ct_* bằng số liệu thật từ conntrack
            rows_ct = rows_in;
            std::unordered_map<uint64_t, const CtCounters*> by_mac;
            if (sec == ct_sec)
                for (const auto& kv : ct_last) {
                    auto it = ct_ip_mac.find(kv.first);
                    if (it != ct_ip_mac.end()) by_mac[mac_key(it->second)] = &kv.second;
                }
            for (DeviceSecond& r : rows_ct) {
                auto it = by_mac.find(mac_key(r.mac));
                const CtCounters z{};
                const CtCounters& c = it == by_mac.end() ? z : *it->second;
                r.c.ct_udp_unrep_pkts = c.unrep_pkts;
                r.c.ct_udp_unrep_flows = c.unrep_flows;
                r.c.ct_udp_top1_pkts = c.top1_pkts;
                r.c.ct_udp_new_flows = c.new_flows;
            }
            rows = &rows_ct;
        }
        ++n_seconds;
        if (f_counters) write_counters(*rows);
        const auto& preds = det->process_second(sec, *rows);
        for (const Prediction& p : preds) {
            if (f_pred)
                std::fprintf(f_pred, "%lld,%s,%.7g,%.7g,%.7g,%.7g,%d,%d,%d\n", (long long)p.sec, mac_to_string(p.mac).c_str(),
                             p.prob[0], p.prob[1], p.prob[2], p.prob[3], p.cls, p.run, int(p.alarm));
            if (p.alarm_start) ++n_alarms;
            if (opt.quiet) continue;
            if (p.alarm_start)
                std::printf("%s CANH_BAO_BAT  thiet_bi=%s  loai=%s  p=%.3f  (%d giay lien tiep)\n", utc(p.sec).c_str(),
                            mac_to_string(p.mac).c_str(), kClassNames[p.cls], p.prob[p.cls], p.run);
            else if (p.alarm_end)
                std::printf("%s CANH_BAO_TAT  thiet_bi=%s\n", utc(p.sec).c_str(), mac_to_string(p.mac).c_str());
        }
        if (!det->ok()) std::fprintf(stderr, "Lỗi khi chạy TFLite ở giây %lld\n", (long long)sec);
    }

    void write_counters(const std::vector<DeviceSecond>& rows) {
        float a[kNumPcapFeatures], b[kNumCtFeatures];
        for (const DeviceSecond& r : rows) {
            const SecondCounters& c = r.c;
            std::fprintf(f_counters, "%lld,%s,%u,%llu,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u",
                         (long long)r.sec, mac_to_string(r.mac).c_str(), c.pkts_out, (unsigned long long)c.bytes_out,
                         c.syn_out, c.rst_out, c.icmp_echo_out, c.udp_out, c.new_flows_out, c.n_dst_ip,
                         c.top1_dst_pkts, c.pkts_in, c.synack_in, c.icmp_reply_in, c.udp_in, c.ct_udp_unrep_pkts,
                         c.ct_udp_unrep_flows, c.ct_udp_top1_pkts, c.ct_udp_new_flows);
            compute_features(c, a, b);
            for (float x : a) std::fprintf(f_counters, ",%.7g", x);
            for (float x : b) std::fprintf(f_counters, ",%.7g", x);
            std::fputc('\n', f_counters);
        }
    }
};

App* g_app = nullptr;

void on_frame(u_char*, const struct pcap_pkthdr* h, const u_char* bytes) {
    App& app = *g_app;
    ++app.n_frames;
    PacketInfo p;
    const double ts = double(h->ts.tv_sec) + double(h->ts.tv_usec) * 1e-6;
    if (!parse_ethernet_frame(bytes, h->caplen, h->len, ts, p)) return;
    ++app.n_ipv4;
    app.ex->on_packet(p, [&](int64_t s, const std::vector<DeviceSecond>& r) { app.on_second(s, r); });
}

}  // namespace

int main(int argc, char** argv) {
    App app;
    g_app = &app;
    if (!parse_args(argc, argv, app.opt)) {
        usage();
        return 2;
    }
    Options& o = app.opt;
    if (!o.conntrack.empty()) o.ex.ct_from_packets = false;

    std::string err;
    app.model = TfliteModel::load(o.model, o.model_opt, &err);
    if (!app.model) {
        std::fprintf(stderr, "%s\n", err.c_str());
        return 1;
    }
    std::fprintf(stderr, "Mô hình %s: pcap %dx%d, conntrack %dx%d, %d lớp, %s\n", o.model.c_str(), app.model->T(),
                 app.model->F(), app.model->T_ct(), app.model->F_ct(), app.model->num_classes(),
                 app.model->is_quantized() ? "int8" : "float32");
    if (app.model->F() != kNumPcapFeatures || app.model->F_ct() != kNumCtFeatures || app.model->num_classes() != kNumClasses) {
        std::fprintf(stderr, "Mô hình không khớp số đặc trưng/lớp của chương trình\n");
        return 1;
    }
    app.ex = std::make_unique<FeatureExtractor>(o.ex);
    app.det = std::make_unique<Detector>(*app.model, o.det);
    if (!o.conntrack.empty()) app.ct = std::make_unique<ConntrackPoller>(o.ex.lan_net, o.ex.lan_mask);

    if (!o.dump_counters.empty()) {
        app.f_counters = std::fopen(o.dump_counters.c_str(), "w");
        if (!app.f_counters) { std::perror(o.dump_counters.c_str()); return 1; }
        std::fprintf(app.f_counters, "sec,mac,pkts_out,bytes_out,syn_out,rst_out,icmp_echo_out,udp_out,new_flows_out,"
                                     "n_dst_ip,top1_dst_pkts,pkts_in,synack_in,icmp_reply_in,udp_in,ct_udp_unrep_pkts,"
                                     "ct_udp_unrep_flows,ct_udp_top1_pkts,ct_udp_new_flows");
        for (const char* n : kPcapFeatureNames) std::fprintf(app.f_counters, ",f_%s", n);
        for (const char* n : kCtFeatureNames) std::fprintf(app.f_counters, ",f_%s", n);
        std::fputc('\n', app.f_counters);
    }
    if (!o.dump_pred.empty()) {
        app.f_pred = std::fopen(o.dump_pred.c_str(), "w");
        if (!app.f_pred) { std::perror(o.dump_pred.c_str()); return 1; }
        std::fprintf(app.f_pred, "sec,mac,p_normal,p_syn,p_icmp,p_udp,cls,run,alarm\n");
    }

    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t* pc = nullptr;
    auto emit = [&](int64_t s, const std::vector<DeviceSecond>& r) { app.on_second(s, r); };

    if (!o.pcap_file.empty()) {
        pc = pcap_open_offline(o.pcap_file.c_str(), errbuf);
        if (!pc) { std::fprintf(stderr, "pcap: %s\n", errbuf); return 1; }
        if (pcap_datalink(pc) != DLT_EN10MB) { std::fprintf(stderr, "Chỉ hỗ trợ link-type Ethernet\n"); return 1; }
        pcap_loop(pc, -1, on_frame, nullptr);
        app.ex->flush(emit);
    } else {
        // Chạy trực tiếp: snaplen 256 là đủ cho mọi header cần dùng
        pc = pcap_create(o.iface.c_str(), errbuf);
        if (!pc) { std::fprintf(stderr, "pcap: %s\n", errbuf); return 1; }
        pcap_set_snaplen(pc, 256);
        pcap_set_promisc(pc, 0);
        pcap_set_timeout(pc, 100);
        pcap_set_buffer_size(pc, 4 << 20);
        if (pcap_activate(pc) < 0) { std::fprintf(stderr, "pcap: %s\n", pcap_geterr(pc)); return 1; }
        struct bpf_program prog;
        if (pcap_compile(pc, &prog, "ip or (vlan and ip)", 1, PCAP_NETMASK_UNKNOWN) == 0) {
            pcap_setfilter(pc, &prog);
            pcap_freecode(&prog);
        }
        std::signal(SIGINT, on_signal);
        std::signal(SIGTERM, on_signal);
        std::fprintf(stderr, "Đang nghe trên %s (Ctrl+C để dừng)\n", o.iface.c_str());
        while (!g_stop) {
            const int rc = pcap_dispatch(pc, -1, on_frame, nullptr);
            if (rc < 0) { std::fprintf(stderr, "pcap: %s\n", pcap_geterr(pc)); break; }
            const int64_t now = static_cast<int64_t>(std::time(nullptr));
            if (now <= app.ex->current_sec()) continue;
            if (app.ct) {  // đọc conntrack một lần cho giây vừa kết thúc
                app.ct_last = app.ct->poll_file(o.conntrack);
                app.ct_sec = now - 1;
                app.ct_ip_mac.clear();
                for (const auto& kv : read_arp_table(o.arp)) {
                    Mac m;
                    if (parse_mac(kv.second, m)) app.ct_ip_mac[kv.first] = m;
                }
                for (const auto& kv : app.ex->ip_to_mac()) app.ct_ip_mac[kv.first] = kv.second;
                // Thiết bị chỉ thấy trong conntrack (mọi gói đều bị offload) vẫn được theo dõi
                for (const auto& kv : app.ct_last) {
                    auto it = app.ct_ip_mac.find(kv.first);
                    if (it != app.ct_ip_mac.end()) app.ex->touch_device(it->second, now - 1);
                }
            }
            app.ex->advance_to(now, emit);
        }
    }
    pcap_close(pc);
    if (app.f_counters) std::fclose(app.f_counters);
    if (app.f_pred) std::fclose(app.f_pred);

    const double per_batch = app.det->num_batches() ? app.det->total_infer_ms() / app.det->num_batches() : 0.0;
    const double per_win = app.det->num_windows() ? 1000.0 * app.det->total_infer_ms() / app.det->num_windows() : 0.0;
    std::fprintf(stderr,
                 "Tổng kết: %llu frame, %llu gói IPv4, %llu giây, %zu cửa sổ đã dự đoán, %llu đợt cảnh báo\n"
                 "Thời gian suy luận: %.3f ms mỗi giây (cả lô thiết bị), %.1f µs mỗi cửa sổ\n",
                 (unsigned long long)app.n_frames, (unsigned long long)app.n_ipv4, (unsigned long long)app.n_seconds,
                 app.det->num_windows(), (unsigned long long)app.n_alarms, per_batch, per_win);
    return 0;
}

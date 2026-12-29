// iot_guard: phát hiện thiết bị IoT trong LAN đang flood ra ngoài (SYN / ICMP / UDP), quét mạng LAN hoặc dò mật khẩu.
//
// Đầu vào là file lấy từ router: pcap (tcpdump) và log conntrack (định dạng trong ct_log.h).
//   iot_guard --model Model/holdout_float32.onnx --pcap capture/ --ct-log ct/ --follow
//             --not-device <MAC router> --drop-mac <MAC máy điều khiển>
//
// Mỗi giây: đếm gói theo thiết bị -> 32 đặc trưng -> cửa sổ 10 s / 30 s -> mô hình -> luật k giây và min_pps.
// Mô hình nhận được: v5 (25 đặc trưng pcap, 9 lớp), v3/v4 (20, 5 lớp), v1/v2 (16, 4 lớp).
// Việc xử lý chạy trên 5 luồng pthread (pipeline.h); luồng chính chỉ chờ Ctrl+C và in thống kê.
//
// stdout: mỗi dòng một sự kiện cảnh báo
//   2026-12-14T03:48:29Z BAT c4:2c:7b:14:3e:15 udp p=0.996
//   2026-12-14T03:52:10Z TAT c4:2c:7b:14:3e:15
// Loại: syn, icmp, udp, ping_sweep, scan_syn, scan_connect, scan_udp, brute. Mô hình v3/v4 chỉ có một loại quét
// là scan, và không có brute.
// Đang cảnh báo mà đổi loại (ví dụ scan_syn sang syn): thêm một dòng BAT với loại mới, không có TAT ở giữa.
// stderr: dòng khởi động, thống kê định kỳ (--stats), tổng kết và cảnh báo về dữ liệu đầu vào.
#include <pthread.h>
#include <signal.h>

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <memory>
#include <string>

#include "detector.h"
#include "features.h"
#include "model.h"
#include "pipeline.h"

using namespace iotguard;

namespace {

struct Options {
    std::string model;
    ModelOptions model_opt;
    PipelineConfig pl;
    double stats_every = 0;
};

void usage() {
    std::fprintf(stderr,
        "Cách dùng: iot_guard --model FILE --pcap FILE|DIR [tùy chọn]\n"
        "  --model FILE          mô hình: .onnx chạy bằng ONNX Runtime, .tflite chạy bằng TensorFlow Lite\n"
        "  --pcap FILE|DIR       file pcap, hoặc thư mục: đọc mọi file *.pcap* theo thứ tự tên\n"
        "  --ct-log FILE|DIR     log conntrack từ router; không có thì nhánh conntrack đếm từ pcap\n"
        "  --follow              file vẫn đang được ghi: chờ dữ liệu mới, tự sang file mới (Ctrl+C để dừng)\n"
        "  --idle-exit S         follow: dừng khi pcap không có dữ liệu mới trong S giây\n"
        "  --latest              thư mục: bỏ các file cũ, bắt đầu từ file mới nhất\n"
        "  --ct-timeout S        follow: chờ conntrack của một giây tối đa S giây (mặc định 3)\n"
        "  --stats S             follow: in thống kê mỗi S giây (mặc định 0 = tắt)\n"
        "  --k N                 số giây tấn công liên tiếp để bật cảnh báo (mặc định 3)\n"
        "  --min-pps N           chỉ bật cảnh báo khi flood từ N gói/giây trở lên (mặc định 10, 0 = tắt);\n"
        "                        không áp dụng cho quét mạng và dò mật khẩu\n"
        "  --lan CIDR            mạng LAN (mặc định 192.168.1.0/24)\n"
        "  --router-ip IP        IP router (mặc định 192.168.1.1)\n"
        "  --not-device MAC      MAC không phải thiết bị: router, máy điều khiển... (lặp lại được)\n"
        "  --drop-mac MAC        bỏ mọi gói tới/từ MAC này (lặp lại được)\n"
        "  --keep-router-ssh     không bỏ phiên SSH vào router\n"
        "  --flow-state-ttl S    quên trạng thái luồng sau S giây im lặng (mặc định 600)\n"
        "  --device-idle S       ngừng theo dõi thiết bị im lặng quá S giây (mặc định 3600)\n"
        "  --threads N           số luồng chạy mô hình (mặc định 1)\n"
        "  --no-xnnpack          TFLite không dùng delegate XNNPACK\n");
}

bool parse_args(int argc, char** argv, Options& o) {
    ExtractorConfig& ex = o.pl.ex;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        std::string v;
        auto next = [&] {
            if (i + 1 >= argc) return false;
            v = argv[++i];
            return true;
        };
        Mac mac;
        if (a == "--model") { if (!next()) return false; o.model = v; }
        else if (a == "--pcap") { if (!next()) return false; o.pl.pcap_path = v; }
        else if (a == "--ct-log") { if (!next()) return false; o.pl.ct_path = v; }
        else if (a == "--follow") o.pl.follow = true;
        else if (a == "--idle-exit") { if (!next()) return false; o.pl.idle_exit_s = std::atof(v.c_str()); }
        else if (a == "--latest") o.pl.start_latest = true;
        else if (a == "--ct-timeout") { if (!next()) return false; o.pl.ct_timeout = std::atof(v.c_str()); }
        else if (a == "--stats") { if (!next()) return false; o.stats_every = std::atof(v.c_str()); }
        else if (a == "--k") { if (!next()) return false; o.pl.det.alarm_k = std::atoi(v.c_str()); }
        else if (a == "--min-pps") { if (!next()) return false; o.pl.det.min_pps = std::atof(v.c_str()); }
        else if (a == "--lan") { if (!next() || !parse_cidr(v, ex.lan_net, ex.lan_mask)) return false; }
        else if (a == "--router-ip") { if (!next() || !parse_ipv4(v, ex.router_ip)) return false; }
        else if (a == "--not-device") { if (!next() || !parse_mac(v, mac)) return false; ex.not_device.push_back(mac); }
        else if (a == "--drop-mac") { if (!next() || !parse_mac(v, mac)) return false; ex.drop_mac.push_back(mac); }
        else if (a == "--keep-router-ssh") ex.drop_router_ssh = false;
        else if (a == "--flow-state-ttl") { if (!next()) return false; ex.flow_state_ttl = std::atof(v.c_str()); }
        else if (a == "--device-idle") { if (!next()) return false; ex.device_idle_evict = std::atoll(v.c_str()); }
        else if (a == "--threads") { if (!next()) return false; o.model_opt.num_threads = std::atoi(v.c_str()); }
        else if (a == "--no-xnnpack") o.model_opt.use_xnnpack = false;
        else { std::fprintf(stderr, "Tùy chọn không hợp lệ: %s\n", a.c_str()); return false; }
    }
    return !o.model.empty() && !o.pl.pcap_path.empty();
}

std::string utc(int64_t sec) {
    const std::time_t t = static_cast<std::time_t>(sec);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

// Chạy trên luồng output (T5): luồng duy nhất ghi stdout.
struct Reporter {
    int num_classes;
    uint64_t alarms = 0;
    void operator()(const SecondResult& r) {
        bool printed = false;
        for (const Prediction& p : r.preds) {
            if (p.alarm_start) {
                ++alarms;
                std::printf("%s BAT %s %s p=%.3f\n", utc(p.sec).c_str(), mac_to_string(p.mac).c_str(),
                            class_name(p.cls, num_classes), p.prob[p.cls]);
                printed = true;
            } else if (p.alarm_end) {
                std::printf("%s TAT %s\n", utc(p.sec).c_str(), mac_to_string(p.mac).c_str());
                printed = true;
            }
        }
        if (printed) std::fflush(stdout);
    }
};

}  // namespace

int main(int argc, char** argv) {
    Options o;
    if (!parse_args(argc, argv, o)) {
        usage();
        return 2;
    }

    std::string err;
    std::unique_ptr<Model> model = Model::load(o.model, o.model_opt, &err);
    if (!model) {
        std::fprintf(stderr, "%s\n", err.c_str());
        return 1;
    }
    // Nhận ra bản của mô hình từ số đặc trưng pcap và số lớp; bản cũ chỉ nhận các cột đầu.
    auto is = [&model](int features, int classes) { return model->F() == features && model->num_classes() == classes; };
    const bool v5 = is(kNumPcapFeatures, kNumClasses), v4 = is(kNumPcapFeaturesV4, kNumClassesV4);
    const bool v2 = is(kNumPcapFeaturesV2, kNumClassesV2);
    const bool ct_ok = model->F_ct() == kNumCtFeatures || (v2 && model->F_ct() == kNumCtFeaturesV1);
    if (!(v5 || v4 || v2) || !ct_ok) {
        std::fprintf(stderr,
                     "%s: mô hình có %d đặc trưng pcap, %d đặc trưng conntrack, %d lớp, không khớp chương trình.\n"
                     "Chạy được: v5 (%d, %d, %d lớp), v3/v4 (%d, %d, %d lớp), v2 (%d, %d, %d lớp), v1 (%d, %d, %d lớp)\n",
                     o.model.c_str(), model->F(), model->F_ct(), model->num_classes(),
                     kNumPcapFeatures, kNumCtFeatures, kNumClasses, kNumPcapFeaturesV4, kNumCtFeatures, kNumClassesV4,
                     kNumPcapFeaturesV2, kNumCtFeatures, kNumClassesV2, kNumPcapFeaturesV2, kNumCtFeaturesV1, kNumClassesV2);
        return 1;
    }

    // SIGINT/SIGTERM bị chặn ở mọi luồng (các luồng tạo sau kế thừa mặt nạ) và chỉ luồng chính nhận,
    // bằng sigtimedwait: không có hàm xử lý tín hiệu chạy chen vào giữa luồng khác.
    sigset_t sigs;
    sigemptyset(&sigs);
    sigaddset(&sigs, SIGINT);
    sigaddset(&sigs, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &sigs, nullptr);

    Reporter rep{model->num_classes()};
    Pipeline pl(o.pl, *model, [&rep](const SecondResult& r) { rep(r); });
    if (!pl.start(&err)) {
        std::fprintf(stderr, "%s\n", err.c_str());
        return 1;
    }
    const bool use_ct = !o.pl.ct_path.empty();
    std::fprintf(stderr, "iot_guard: mô hình %s (%s), pcap %s%s, conntrack %s\n",
                 model->is_quantized() ? "int8" : "float32", model->engine(), o.pl.pcap_path.c_str(),
                 o.pl.follow ? " (follow)" : "", use_ct ? o.pl.ct_path.c_str() : "đếm từ pcap");

    const double t0 = mono_now();
    double next_stats = t0 + o.stats_every;
    bool stopping = false;
    while (!pl.finished()) {
        const timespec wait{0, 200 * 1000000L};
        const int sig = sigtimedwait(&sigs, nullptr, &wait);
        if (sig == SIGINT || sig == SIGTERM) {
            if (stopping) std::_Exit(130);  // lần 2: thoát ngay
            stopping = true;
            std::fprintf(stderr, "Dừng: xử lý nốt dữ liệu đã đọc (Ctrl+C lần nữa để thoát ngay)\n");
            pl.request_stop();
        }
        if (o.pl.follow && o.stats_every > 0 && mono_now() >= next_stats) {
            next_stats += o.stats_every;
            const PipelineStats s = pl.stats();
            if (s.last_out_sec)
                std::fprintf(stderr, "[stats] %s, trễ %.1f s, %zu thiết bị\n", utc(s.last_out_sec).c_str(),
                             s.last_pkt_ts - double(s.last_out_sec), s.devices);
        }
    }
    pl.join();

    const PipelineStats s = pl.stats();
    std::fprintf(stderr, "Xong: %llu giây, %llu gói IPv4, %llu cảnh báo, suy luận %.2f ms/giây, chạy %.1f s\n",
                 (unsigned long long)s.seconds, (unsigned long long)s.ipv4, (unsigned long long)rep.alarms,
                 s.batches ? s.infer_ms / double(s.batches) : 0.0, mono_now() - t0);
    // Chỉ in khi dữ liệu đầu vào có vấn đề
    if (use_ct && s.sec_fallback)
        std::fprintf(stderr, "Chú ý: %llu/%llu giây thiếu conntrack, đã dùng số đếm từ pcap\n",
                     (unsigned long long)s.sec_fallback, (unsigned long long)s.seconds);
    if (s.ct_incomplete || s.ct_late)
        std::fprintf(stderr, "Chú ý: log conntrack có %llu khối thiếu #END, %llu bản chụp đến trễ\n",
                     (unsigned long long)s.ct_incomplete, (unsigned long long)s.ct_late);
    if (s.pcap_truncated_bytes)
        std::fprintf(stderr, "Chú ý: bỏ %llu byte pcap không trọn bản ghi\n", (unsigned long long)s.pcap_truncated_bytes);
    const std::string e = pl.error();
    if (!e.empty()) {
        std::fprintf(stderr, "Lỗi: %s\n", e.c_str());
        return 1;
    }
    return 0;
}

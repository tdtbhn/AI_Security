#include "log.h"

#include <cmath>
#include <cstdio>
#include <ctime>
#include <iterator>

namespace iotguard {

// ------ Cách viết chung của mọi dòng log --------------------------------------------------------------------

std::string log_prefix(int64_t sec, const char* tag) {
    const std::time_t t = static_cast<std::time_t>(sec);
    std::tm tm{};
    localtime_r(&t, &tm);
    char when[32];
    std::strftime(when, sizeof(when), "%d/%m %H:%M:%S", &tm);

    constexpr size_t kWidth = 15;  // "[ĐANG TẤN CÔNG]", tag dài nhất
    std::string text = std::string("[") + tag + "]";
    size_t width = 0;
    for (char c : text) width += (c & 0xC0) != 0x80;  // UTF-8: đếm ký tự chứ không đếm byte
    if (width < kWidth) text.append(kWidth - width, ' ');
    return std::string(when) + "  " + text + "  ";
}

std::string device_name(const Mac& mac, uint32_t ip) {
    return ip ? mac_to_string(mac) + " (" + ip_to_string(ip) + ")" : mac_to_string(mac);
}

std::string duration_text(int64_t s) {
    std::string t;
    if (s >= 3600) t += std::to_string(s / 3600) + " giờ ";
    if (s >= 60) t += std::to_string(s / 60 % 60) + " phút ";
    return t + std::to_string(s % 60) + " giây";
}

// ------ Sự kiện tấn công (stdout) ---------------------------------------------------------------------------

namespace {

// Cùng thứ tự với kClassNames
const char* const kAttackNames[kNumClasses] = {
    "bình thường", "flood SYN", "flood ICMP", "flood UDP", "quét ping LAN",
    "quét cổng LAN (SYN)", "quét cổng LAN (connect)", "quét cổng LAN (UDP)", "dò mật khẩu"};

}  // namespace

const char* AlarmPrinter::attack_name(int cls) const {
    return cls == kFirstScan && num_classes_ == kNumClassesV4 ? "quét mạng LAN" : kAttackNames[cls];
}

void AlarmPrinter::print(const SecondResult& r) {
    const int64_t now = r.sec + (clock_ ? std::llround(clock_->shift()) : 0);
    bool printed = false;
    LockGuard g(mu_);
    for (const Prediction& p : r.preds) {
        if (!p.alarm) continue;
        const auto [it, is_new] = active_.try_emplace(mac_key(p.mac));
        Attack& a = it->second;
        if (is_new) a.start = r.sec;
        a.last = r.sec;
        a.mac = p.mac;
        if (p.ip) a.ip = p.ip;
        if (!p.alarm_start) continue;
        a.cls = p.cls;
        ++alarms_;
        std::printf("%s%s %s", log_prefix(now, "TẤN CÔNG").c_str(), device_name(a.mac, a.ip).c_str(),
                    attack_name(p.cls));
        if (p.pps > 0) std::printf(", %.0f gói/giây", p.pps);  // quét mạng, dò mật khẩu không có tốc độ
        std::printf(", độ tin cậy %.0f%%\n", 100 * p.prob[p.cls]);
        printed = true;
    }
    for (auto it = active_.begin(); it != active_.end();) {
        const Attack& a = it->second;
        if (a.last == r.sec) {
            ++it;
            continue;
        }
        std::printf("%s%s %s, kéo dài %s\n", log_prefix(now, "HẾT TẤN CÔNG").c_str(),
                    device_name(a.mac, a.ip).c_str(), attack_name(a.cls), duration_text(r.sec - a.start).c_str());
        printed = true;
        it = active_.erase(it);
    }
    if (printed) std::fflush(stdout);
}

uint64_t AlarmPrinter::alarms() {
    LockGuard g(mu_);
    return alarms_;
}

std::string AlarmPrinter::active() {
    LockGuard g(mu_);
    std::string text;
    for (const auto& kv : active_) {
        const Attack& a = kv.second;
        text += (text.empty() ? "" : "; ") + device_name(a.mac, a.ip) + " " + attack_name(a.cls);
    }
    return text;
}

// ------ Dòng trạng thái (stderr) ----------------------------------------------------------------------------

namespace {

using ull = unsigned long long;

// Bình thường một giây dữ liệu được xử lý xong trong khoảng 1 giây sau khi nó kết thúc, hoặc 4–5 giây nếu phải
// chờ conntrack (ct_timeout). Lâu hơn nữa là router xử lý không kịp.
constexpr double kSlowSeconds = 6;

}  // namespace

StatusLog::StatusLog(const Options& o, const LiveClock& clock, const Pipeline& pl, AlarmPrinter& alarms,
                     bool quantized_model)
    : o_(o), clock_(clock), alarms_(alarms), t0_(mono_now()), last_stats_(t0_) {
    const std::string kind = std::string(quantized_model ? "int8" : "float32") + " (" + Model::engine() + ")";
    const std::string model = o.model.empty() ? "có sẵn trong chương trình" : o.model;
    if (o.pl.live()) {
        std::fprintf(stderr,
                     "Đang theo dõi mạng %s để tìm thiết bị tấn công. Nhấn Ctrl+C một lần để dừng.\n"
                     "Cần khoảng 30 giây gom dữ liệu rồi mới bắt đầu phát hiện.\n"
                     "Model %s: %s. Không theo dõi chính router (%s).\n\n",
                     o.pl.iface.c_str(), kind.c_str(), model.c_str(), mac_to_string(pl.own_mac()).c_str());
    } else {
        std::fprintf(stderr, "Đọc gói tin từ %s%s, conntrack: %s\nModel %s: %s\n\n", o.pl.pcap_path.c_str(),
                     o.pl.follow ? " (chờ dữ liệu mới)" : "",
                     o.pl.ct_path.empty() ? "không có, đếm từ gói tin" : o.pl.ct_path.c_str(), kind.c_str(), model.c_str());
    }
}

void StatusLog::tick(const Pipeline& pl) {
    if (o_.pl.live()) {
        const double shift = clock_.shift();
        if (std::fabs(shift - shift_) >= 1) {
            std::fprintf(stderr, "%sgiờ của router vừa đổi %+.0f giây, việc phát hiện không bị gián đoạn\n",
                         log_prefix(std::llround(clock_.now() + shift), "CHÚ Ý").c_str(), shift - shift_);
            shift_ = shift;
        }
    }
    const double elapsed = mono_now() - last_stats_;
    if (!o_.pl.follow || o_.stats_every <= 0 || elapsed < o_.stats_every) return;
    last_stats_ += o_.stats_every;
    const PipelineStats s = pl.stats();
    if (s.last_out_sec) {
        // Model lỗi suốt từ lần in trước thì không biết mạng có bình thường không: chỉ in [CHÚ Ý]
        if (s.infer_failed == prev_.infer_failed || s.windows > prev_.windows) print_status(s, elapsed);
        print_problems(s);
    } else if (o_.pl.live() && !s.ipv4) {
        std::fprintf(stderr, "%schưa nhận được gói tin nào trên %s\n",
                     log_prefix(std::llround(clock_.now() + shift_), "CHÚ Ý").c_str(), o_.pl.iface.c_str());
    }
    prev_ = s;
}

void StatusLog::print_status(const PipelineStats& s, double elapsed) {
    const std::string attacks = alarms_.active();
    const char* tag = !attacks.empty() ? "ĐANG TẤN CÔNG" : s.windows ? "BÌNH THƯỜNG" : "GOM DỮ LIỆU";
    std::fprintf(stderr, "%s%s%stheo dõi %zu thiết bị, %.0f gói/giây\n",
                 log_prefix(s.last_out_sec + std::llround(shift_), tag).c_str(), attacks.c_str(),
                 attacks.empty() ? "" : " | ", s.devices, double(s.ipv4 - prev_.ipv4) / elapsed);
}

void StatusLog::print_problems(const PipelineStats& s) {
    const std::string note = log_prefix(s.last_out_sec + std::llround(shift_), "CHÚ Ý");
    if (s.kernel_drops > prev_.kernel_drops)
        std::fprintf(stderr, "%srơi %llu gói vì router đọc không kịp, có thể bỏ sót tấn công\n", note.c_str(),
                     ull(s.kernel_drops - prev_.kernel_drops));
    if (s.ct_failed > prev_.ct_failed)
        std::fprintf(stderr, "%s%llu lần không đọc được bảng conntrack, có thể bỏ sót flood UDP\n", note.c_str(),
                     ull(s.ct_failed - prev_.ct_failed));
    if (s.infer_failed > prev_.infer_failed)
        std::fprintf(stderr, "%smodel bị lỗi trong %llu giây, không phát hiện được tấn công lúc đó\n",
                     note.c_str(), ull(s.infer_failed - prev_.infer_failed));
    // Thời gian từ lúc giây dữ liệu mới nhất đã xử lý kết thúc tới bây giờ
    const double behind = (o_.pl.live() ? clock_.now() : s.last_pkt_ts) - double(s.last_out_sec + 1);
    if (behind > kSlowSeconds)
        std::fprintf(stderr, "%sđang xử lý chậm %.0f giây so với thực tế, cảnh báo sẽ đến muộn\n", note.c_str(),
                     behind);
}

void StatusLog::summary(const PipelineStats& s) {
    std::fprintf(stderr, "\nXong. Chạy %s, phân tích %llu giây dữ liệu, %llu gói tin, báo tấn công %llu lần.\n",
                 duration_text(std::llround(mono_now() - t0_)).c_str(), ull(s.seconds), ull(s.ipv4),
                 ull(alarms_.alarms()));
    const std::string attacks = alarms_.active();
    if (!attacks.empty()) std::fprintf(stderr, "Lúc kết thúc vẫn đang tấn công: %s\n", attacks.c_str());
    if (s.batches)
        std::fprintf(stderr, "Model mất trung bình %.2f ms cho mỗi giây dữ liệu.\n", s.infer_ms / double(s.batches));
    // Chỉ in khi dữ liệu đầu vào có vấn đề. Giây đầu và giây cuối luôn thiếu conntrack:
    // số đếm của một giây cần bản chụp ở cả hai đầu giây đó.
    if (o_.pl.use_ct() && s.sec_fallback > 2)
        std::fprintf(stderr, "Chú ý: %llu/%llu giây thiếu conntrack, đã đếm từ gói tin để thay\n", ull(s.sec_fallback),
                     ull(s.seconds));
    if (s.ct_incomplete || s.ct_late)
        std::fprintf(stderr, "Chú ý: dữ liệu conntrack có %llu khối bị cắt ngang, %llu bản chụp đến trễ\n",
                     ull(s.ct_incomplete), ull(s.ct_late));
    if (s.kernel_drops)
        std::fprintf(stderr, "Chú ý: rơi tổng cộng %llu gói vì đọc không kịp, số đếm thấp hơn thực tế\n",
                     ull(s.kernel_drops));
    if (s.ct_failed) std::fprintf(stderr, "Chú ý: %llu lần không đọc được bảng conntrack\n", ull(s.ct_failed));
    if (s.infer_failed)
        std::fprintf(stderr, "Chú ý: model bị lỗi trong %llu/%llu giây, không phát hiện được tấn công lúc đó\n",
                     ull(s.infer_failed), ull(s.seconds));
    if (s.pcap_truncated_bytes)
        std::fprintf(stderr, "Chú ý: bỏ %llu byte cuối file pcap vì gói bị cắt ngang\n", ull(s.pcap_truncated_bytes));
}

}  // namespace iotguard

#include "options.h"

#include <charconv>
#include <cmath>
#include <cstdio>
#include <type_traits>

namespace iotguard {
namespace {

// Đọc cả chuỗi thành một số từ min trở lên. "abc", "3s", chuỗi rỗng, "inf" đều sai; khi sai thì out giữ nguyên.
template <typename T>
bool parse_number(const std::string& text, T min, T& out) {
    const char* end = text.data() + text.size();
    T v{};
    const auto [stop, ec] = std::from_chars(text.data(), end, v);
    if (ec != std::errc{} || stop != end || !std::isfinite(double(v)) || v < min) return false;
    out = v;
    return true;
}

}  // namespace

void print_usage() {
    std::fprintf(stderr,
        "Cách dùng: iot_guard [tùy chọn]\n"
        "Không cần tùy chọn nào: chạy trên router, theo dõi br-lan bằng model float32 có sẵn. Ctrl+C để dừng.\n"
        "\nHay dùng:\n"
        "  --drop-mac MAC        bỏ qua máy này, ví dụ máy điều khiển thử nghiệm (lặp lại được)\n"
        "  --stats S             in trạng thái mỗi S giây (mặc định 10, 0 = chỉ in khi có tấn công)\n"
        "  --iface TÊN           theo dõi interface khác (mặc định br-lan)\n"
        "  --model FILE          dùng model khác: .onnx, hoặc .tflite nếu build với ENGINE=tflite\n"
        "  --k N                 số giây tấn công liên tiếp để báo (mặc định 3)\n"
        "  --min-pps N           chỉ báo flood từ N gói/giây trở lên (mặc định 10, 0 = tắt); không áp dụng\n"
        "                        cho quét mạng và dò mật khẩu\n"
        "\nMạng LAN khác mặc định:\n"
        "  --lan CIDR            mạng LAN (mặc định 192.168.1.0/24)\n"
        "  --router-ip IP        IP router (mặc định 192.168.1.1)\n"
        "  --not-device MAC      MAC không phải thiết bị (lặp lại được); MAC của router được tự thêm\n"
        "  --keep-router-ssh     tính cả phiên SSH vào router\n"
        "\nĐọc file đã thu thay vì chạy trực tiếp:\n"
        "  --pcap FILE|DIR       file pcap, hoặc thư mục: đọc mọi file *.pcap* theo thứ tự tên\n"
        "  --ct-log FILE|DIR     log conntrack đi kèm; không có thì đếm UDP từ pcap\n"
        "  --follow              file vẫn đang được ghi: chờ dữ liệu mới, tự sang file mới\n"
        "  --idle-exit S         follow: dừng khi không có dữ liệu mới trong S giây\n"
        "  --latest              thư mục: bỏ các file cũ, bắt đầu từ file mới nhất\n"
        "  --ct-timeout S        follow: chờ conntrack của một giây tối đa S giây (mặc định 3)\n"
        "\nÍt dùng:\n"
        "  --flow-state-ttl S    quên trạng thái luồng sau S giây im lặng (mặc định 600)\n"
        "  --device-idle S       ngừng theo dõi thiết bị im lặng quá S giây (mặc định 3600)\n"
        "  --threads N           số luồng chạy model (mặc định 1)\n"
        "  --no-xnnpack          bản TFLite: không dùng delegate XNNPACK\n");
}

bool parse_args(int argc, char** argv, Options& o) {
    ExtractorConfig& ex = o.pl.ex;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        std::string v;
        auto next = [&] {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "%s: thiếu giá trị\n\n", a.c_str());
                return false;
            }
            v = argv[++i];
            return true;
        };
        auto bad = [&](const char* expected) {
            std::fprintf(stderr, "%s: giá trị \"%s\" không hợp lệ, cần %s\n\n", a.c_str(), v.c_str(), expected);
            return false;
        };
        auto number = [&](auto min, auto& out) {
            if (!next()) return false;
            const char* expected = !std::is_integral_v<decltype(min)> ? "số từ 0 trở lên"
                                   : min > 0                          ? "số nguyên từ 1 trở lên"
                                                                      : "số nguyên từ 0 trở lên";
            return parse_number(v, min, out) || bad(expected);
        };
        auto mac_list = [&](std::vector<Mac>& out) {
            Mac mac;
            if (!next()) return false;
            if (!parse_mac(v, mac)) return bad("địa chỉ MAC, ví dụ aa:bb:cc:dd:ee:ff");
            out.push_back(mac);
            return true;
        };
        if (a == "--model") { if (!next()) return false; o.model = v; }
        else if (a == "--pcap") { if (!next()) return false; o.pl.pcap_path = v; }
        else if (a == "--ct-log") { if (!next()) return false; o.pl.ct_path = v; }
        else if (a == "--iface") {
            const bool named = i + 1 < argc && argv[i + 1][0] != '-';
            o.pl.iface = named ? argv[++i] : "br-lan";
        }
        else if (a == "--ct-live") o.pl.ct_live = true;  // đã là mặc định; giữ lại cho lệnh cũ
        else if (a == "--help" || a == "-h") return false;
        else if (a == "--follow") o.pl.follow = true;
        else if (a == "--idle-exit") { if (!number(0.0, o.pl.idle_exit_s)) return false; }
        else if (a == "--latest") o.pl.start_latest = true;
        else if (a == "--ct-timeout") { if (!number(0.0, o.pl.ct_timeout)) return false; }
        else if (a == "--stats") { if (!number(0.0, o.stats_every)) return false; }
        else if (a == "--k") { if (!number(1, o.pl.det.alarm_k)) return false; }
        else if (a == "--min-pps") { if (!number(0.0, o.pl.det.min_pps)) return false; }
        else if (a == "--lan") {
            if (!next()) return false;
            if (!parse_cidr(v, ex.lan_net, ex.lan_mask)) return bad("dải địa chỉ, ví dụ 192.168.1.0/24");
        }
        else if (a == "--router-ip") {
            if (!next()) return false;
            if (!parse_ipv4(v, ex.router_ip)) return bad("địa chỉ IP, ví dụ 192.168.1.1");
        }
        else if (a == "--not-device") { if (!mac_list(ex.not_device)) return false; }
        else if (a == "--drop-mac") { if (!mac_list(ex.drop_mac)) return false; }
        else if (a == "--keep-router-ssh") ex.drop_router_ssh = false;
        else if (a == "--flow-state-ttl") { if (!number(0.0, ex.flow_state_ttl)) return false; }
        else if (a == "--device-idle") { if (!number(int64_t{0}, ex.device_idle_evict)) return false; }
        else if (a == "--threads") { if (!number(1, o.model_opt.num_threads)) return false; }
        else if (a == "--no-xnnpack") o.model_opt.use_xnnpack = false;
        else { std::fprintf(stderr, "Tùy chọn không hợp lệ: %s\n\n", a.c_str()); return false; }
    }
    if (!o.pl.pcap_path.empty()) {
        if (!o.pl.live() && !o.pl.ct_live) return true;
        std::fprintf(stderr, "--pcap không đi cùng --iface, --ct-live\n\n");
        return false;
    }
    if (!o.pl.ct_path.empty()) {
        std::fprintf(stderr, "--ct-log phải đi cùng --pcap\n\n");
        return false;
    }
    // Mặc định: chạy trực tiếp. Luôn đọc conntrack, vì router giấu phần lớn UDP khỏi br-lan (offload).
    if (o.pl.iface.empty()) o.pl.iface = "br-lan";
    o.pl.ct_live = true;
    o.pl.follow = true;  // giây vẫn phải đóng khi không có gói
    return true;
}

}  // namespace iotguard

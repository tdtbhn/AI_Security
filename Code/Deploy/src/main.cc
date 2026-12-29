// iot_guard: phát hiện thiết bị IoT trong LAN đang flood ra ngoài (SYN / ICMP / UDP), quét mạng LAN
// hoặc dò mật khẩu của máy khác trong LAN.
//
// Chạy trên router, lấy đầu vào trực tiếp: bắt gói trên br-lan và đọc bảng conntrack của kernel.
//   iot_guard             (không cần tham số: br-lan, model float32 có sẵn; iot_guard --help để xem tùy chọn)
// Hoặc đọc file lấy từ router: pcap (tcpdump) và log conntrack (định dạng ở CtLogParser, conntrack.h).
//   iot_guard --pcap capture/ --ct-log ct/ --follow --not-device <MAC router> --drop-mac <MAC máy điều khiển>
//
// Mỗi giây: đếm gói theo thiết bị -> 32 đặc trưng -> cửa sổ 10 s / 30 s -> mô hình -> luật k giây và min_pps.
// Việc xử lý chạy trên 5 luồng pthread (pipeline.h); luồng chính chỉ chờ Ctrl+C và in thống kê.
//
// stdout: sự kiện tấn công. stderr: các dòng trạng thái (log.h).
#include <cstdio>
#include <memory>
#include <string>

#include "detector.h"
#include "live_input.h"
#include "log.h"
#include "model.h"
#include "options.h"
#include "pipeline.h"
#include "threading.h"

using namespace iotguard;

int main(int argc, char** argv) {
    Options o;
    if (!parse_args(argc, argv, o)) {
        print_usage();
        return 2;
    }

    std::string err;
    std::unique_ptr<Model> model = Model::load(o.model, o.model_opt, &err);
    if (!model) {
        std::fprintf(stderr, "%s\n", err.c_str());
        return 1;
    }
    if (!Detector::supports(*model)) {
        std::fprintf(stderr, "%s: số đặc trưng/lớp không khớp chương trình\n", o.model.c_str());
        return 1;
    }

    StopSignal stop;
    LiveClock clock;
    AlarmPrinter alarms(o.pl.live() ? &clock : nullptr, model->num_classes());
    Pipeline pl(o.pl, clock, *model, [&alarms](const SecondResult& r) { alarms.print(r); });
    if (!pl.start(&err)) {
        std::fprintf(stderr, "%s\n", err.c_str());
        return 1;
    }

    StatusLog log(o, clock, pl, alarms, model->is_quantized());
    while (!pl.finished()) {
        if (stop.wait(200)) pl.request_stop();
        log.tick(pl);
    }
    pl.join();
    log.summary(pl.stats());

    const std::string e = pl.error();
    if (!e.empty()) {
        std::fprintf(stderr, "Lỗi: %s\n", e.c_str());
        return 1;
    }
    return 0;
}

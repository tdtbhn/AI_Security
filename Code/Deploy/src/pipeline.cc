#include "pipeline.h"

#include <sys/stat.h>

#include <utility>

#include "aggregator.h"
#include "file_input.h"

namespace iotguard {

Pipeline::Pipeline(PipelineConfig cfg, const LiveClock& clock, TfliteModel& model, OutputFn out)
    : cfg_(std::move(cfg)),
      clock_(clock),
      model_(model),
      out_(std::move(out)),
      q_in_(cfg_.queue_capacity),
      q_ct_(cfg_.queue_capacity),
      q_rows_(cfg_.queue_capacity),
      q_out_(cfg_.queue_capacity) {}

Pipeline::~Pipeline() {
    request_stop();
    join();
}

void Pipeline::request_stop() {
    stop_ = true;
    ct_stop_ = true;
}

void Pipeline::join() {
    t_pcap_.join();
    t_ct_.join();
    t_agg_.join();
    t_inf_.join();
    t_out_.join();
}

bool Pipeline::start_thread(Thread& t, const char* name, std::function<void()> body) {
    return t.start(name, [this, body = std::move(body)] {
        body();
        done_threads_.fetch_add(1);
    });
}

bool Pipeline::open_files(std::string* err) {
    // Đường dẫn phải có sẵn (kể cả khi follow) để biết là file hay thư mục; thư mục được phép còn rỗng.
    struct stat st;
    if (::stat(cfg_.pcap_path.c_str(), &st) != 0) {
        if (err) *err = "không thấy " + cfg_.pcap_path;
        return false;
    }
    if (!cfg_.ct_path.empty() && ::stat(cfg_.ct_path.c_str(), &st) != 0) {
        if (err) *err = "không thấy " + cfg_.ct_path;
        return false;
    }
    return true;
}

bool Pipeline::open_live(std::string* err) {
    if (!sock_.open(cfg_.iface, err)) return false;
    // Gói do router chuyển tiếp mang MAC của router: không phải thiết bị IoT
    cfg_.ex.not_device.push_back(sock_.mac());
    return !cfg_.ct_live || netlink_.open(err);
}

void Pipeline::read_packets() {
    if (cfg_.live()) run_live_packets(cfg_, sock_, clock_, stop_, q_in_, status_);
    else run_pcap_reader(cfg_, stop_, q_in_, status_);
    if (cfg_.follow) ct_stop_ = true;  // hết pcap thì thôi chờ conntrack
}

void Pipeline::read_conntrack() {
    if (cfg_.ct_live) run_live_conntrack(cfg_, netlink_, clock_, ct_stop_, q_in_, status_);
    else run_ct_reader(cfg_, ct_stop_, cfg_.follow ? q_in_ : q_ct_, status_);
}

void Pipeline::infer() {
    Detector det(model_, cfg_.det);
    RowsMsg r;
    while (q_rows_.pop(r) == RowsQueue::kItem) {
        SecondResult res;
        res.sec = r.sec;
        res.preds = det.process_second(r.sec, r.rows);
        if (det.num_failures()) status_.set_error("TFLite lỗi ở giây " + std::to_string(r.sec));
        status_.windows.store(det.num_windows(), std::memory_order_relaxed);
        status_.batches.store(det.num_batches(), std::memory_order_relaxed);
        status_.infer_ms.store(det.total_infer_ms(), std::memory_order_relaxed);
        status_.infer_failed.store(det.num_failures(), std::memory_order_relaxed);
        q_out_.push(std::move(res));
    }
    q_out_.close();
}

void Pipeline::deliver() {
    SecondResult r;
    while (q_out_.pop(r) == ResultQueue::kItem) {
        if (out_) out_(r);
        status_.last_out_sec.store(r.sec, std::memory_order_relaxed);
    }
}

bool Pipeline::start(std::string* err) {
    if (!(cfg_.live() ? open_live(err) : open_files(err))) return false;
    started_threads_ = cfg_.use_ct() ? 5 : 4;
    // Khởi động từ cuối đường ống lên đầu
    bool ok = start_thread(t_out_, "ig_output", [this] { deliver(); }) &&
              start_thread(t_inf_, "ig_inference", [this] { infer(); }) &&
              start_thread(t_agg_, "ig_aggregator", [this] { run_aggregator(cfg_, q_in_, q_ct_, q_rows_, status_); }) &&
              start_thread(t_pcap_, "ig_pcap_reader", [this] { read_packets(); });
    if (ok && cfg_.use_ct()) ok = start_thread(t_ct_, "ig_ct_reader", [this] { read_conntrack(); });
    if (!ok) {
        if (err) *err = "không tạo được luồng";
        request_stop();
        q_in_.close();
        q_ct_.close();
        q_rows_.close();
        q_out_.close();
        join();
        return false;
    }
    return true;
}

}  // namespace iotguard

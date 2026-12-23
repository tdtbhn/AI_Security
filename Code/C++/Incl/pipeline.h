// Đường ống nhiều luồng (pthread) cho đầu vào là file: pcap và log conntrack lấy từ router.
//
//   T1 pcap_reader  ─┐ lô PacketInfo
//                    ├──► q_in ──► T3 aggregator ──► q_rows ──► T4 inference ──► q_out ──► T5 output
//   T2 ct_reader    ─┘ CtSnapshot     (FeatureExtractor,         (Detector +             (in cảnh báo,
//                                      ghép conntrack            TFLite, chỉ luồng        ghi CSV)
//                                      vào đúng giây)            này dùng interpreter)
//
// Thời gian lấy từ timestamp của router có trong dữ liệu (gói pcap, dòng #BEGIN/#TS), không dùng đồng hồ
// laptop. Vì vậy phát lại nhanh, giả lập thời gian thực và dữ liệu thật đi cùng một đường code, và
// khi không có conntrack thì kết quả trùng với notebook (đã đối chiếu từng giây).
//
// Ghép conntrack: bản chụp lúc ts_k cho phần tăng từ bản chụp trước (ts_{k-1}); phần tăng được gán
// cho các giây floor(ts_{k-1}) .. floor(ts_k)-1 (chia đều nếu khoảng dài hơn 1 giây). Giây S được
// đẩy sang suy luận khi đã có conntrack bao phủ S. Nếu không có (bản chụp mất, conntrack trễ quá
// ct_timeout giây, hoặc log conntrack đã hết), các bộ đếm ct_* lấy từ gói UDP trong pcap như khi phát lại.
// Khi không follow (phát lại file đã ghi xong), giây chỉ được đóng khi đã có conntrack hoặc log conntrack
// đã hết, nên kết quả không phụ thuộc tốc độ tương đối giữa các luồng.
#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "blocking_queue.h"
#include "ct_log.h"
#include "detector.h"
#include "features.h"
#include "file_follower.h"
#include "model.h"
#include "pthread_util.h"

namespace iotguard {

struct PipelineConfig {
    std::string pcap_path;            // file hoặc thư mục pcap
    std::string ct_path;              // file hoặc thư mục log conntrack (rỗng = không dùng)
    bool follow = false;              // chờ dữ liệu mới (file vẫn đang được ghi)
    double idle_exit_s = 0;           // follow: pcap không có byte mới trong chừng này giây thì kết thúc
    bool start_latest = false;        // thư mục: bắt đầu từ file mới nhất
    int poll_ms = 50;
    double ct_timeout = 3;            // follow: chờ conntrack của một giây tối đa chừng này giây
                                      // (phải quá cả theo thời gian dữ liệu lẫn theo đồng hồ máy)
    double idle_advance = 2;          // follow: không có gói trong chừng này giây (đồng hồ máy) thì tự đóng giây
    size_t batch = 1024;              // số gói mỗi lô T1 -> T3
    size_t queue_capacity = 256;      // số phần tử tối đa mỗi hàng đợi
    ExtractorConfig ex;
    DetectorConfig det;
};

struct SecondResult {
    int64_t sec = 0;
    std::vector<Prediction> preds;    // dự đoán của các thiết bị đã đủ 30 giây lịch sử
};

struct PipelineStats {
    uint64_t ipv4 = 0, pcap_files = 0, pcap_truncated_bytes = 0;
    uint64_t ct_incomplete = 0, ct_late = 0;
    uint64_t seconds = 0, sec_ct = 0, sec_fallback = 0;
    uint64_t windows = 0, batches = 0;
    double infer_ms = 0;
    double last_pkt_ts = 0;           // timestamp gói mới nhất đã đọc
    int64_t last_out_sec = 0;         // giây mới nhất đã ra kết quả
    size_t devices = 0;
};

class Pipeline {
public:
    using OutputFn = std::function<void(const SecondResult&)>;  // chạy trên luồng T5

    // model phải sống lâu hơn Pipeline và chỉ được dùng bởi luồng T4 trong lúc chạy.
    Pipeline(PipelineConfig cfg, TfliteModel& model, OutputFn out);
    ~Pipeline();

    bool start(std::string* err);
    // Dừng đọc đầu vào; dữ liệu đã đọc vẫn được xử lý hết rồi các luồng mới kết thúc.
    void request_stop();
    bool finished() const { return done_threads_.load() == started_threads_; }
    void join();
    PipelineStats stats();
    std::string error();             // lỗi đọc đầu vào (rỗng nếu không có)

private:
    struct InMsg {
        enum Kind { kPackets, kCt, kPcapEnd, kCtEnd } kind = kPackets;
        std::vector<PacketInfo> pkts;
        CtSnapshot ct;
    };
    struct RowsMsg {
        int64_t sec = 0;
        std::vector<DeviceSecond> rows;
    };

    void run_pcap_reader();
    void run_ct_reader();
    void run_aggregator();
    void run_inference();
    void run_output();
    void set_error(const std::string& e);

    PipelineConfig cfg_;
    TfliteModel& model_;
    OutputFn out_;

    BlockingQueue<InMsg> q_in_;
    BlockingQueue<RowsMsg> q_rows_;
    BlockingQueue<SecondResult> q_out_;

    std::atomic<bool> stop_{false};     // dừng cả hai luồng đọc
    std::atomic<bool> ct_stop_{false};  // dừng luồng conntrack (khi pcap đã hết)
    std::atomic<int> done_threads_{0};
    int started_threads_ = 0;

    // Thống kê: luồng nào ghi thì luồng đó sở hữu; đọc từ luồng chính qua atomic.
    std::atomic<uint64_t> ipv4_{0}, pcap_files_{0}, pcap_trunc_{0};
    std::atomic<uint64_t> ct_incomplete_{0}, ct_late_{0};
    std::atomic<uint64_t> seconds_{0}, sec_ct_{0}, sec_fallback_{0}, windows_{0}, batches_{0};
    std::atomic<double> infer_ms_{0}, last_pkt_ts_{0};
    std::atomic<int64_t> last_out_sec_{0};
    std::atomic<size_t> devices_{0};

    Mutex err_mu_;
    std::string error_;

    Thread t_pcap_, t_ct_, t_agg_, t_inf_, t_out_;
};

}  // namespace iotguard

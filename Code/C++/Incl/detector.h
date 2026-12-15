// Ghép bộ đếm theo giây thành cửa sổ, chạy mô hình và áp luật cảnh báo.
//
// Cửa sổ: nhánh A lấy 10 giây cuối, nhánh B lấy 30 giây cuối. Giống feature_extraction.ipynb,
// chỉ dự đoán khi thiết bị đã có đủ 30 giây LIÊN TIẾP.
// Cảnh báo: bật khi k giây liên tiếp đều bị dự đoán là tấn công (argmax khác normal),
// giống alarm_table() trong evaluate_model.ipynb (mặc định k = 3).
#pragma once

#include <array>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "features.h"
#include "model.h"

namespace iotguard {

constexpr int kNumClasses = 4;
extern const char* const kClassNames[kNumClasses];  // normal, syn, icmp, udp

struct DetectorConfig {
    int alarm_k = 3;
};

struct Prediction {
    Mac mac{};
    int64_t sec = 0;
    std::array<float, kNumClasses> prob{};
    int cls = 0;              // argmax
    int run = 0;              // số giây tấn công liên tiếp tính tới giây này
    bool alarm = false;       // run >= k
    bool alarm_start = false; // giây đầu tiên của một đợt cảnh báo
    bool alarm_end = false;   // đợt cảnh báo vừa kết thúc ở giây này
};

class Detector {
public:
    Detector(TfliteModel& model, DetectorConfig cfg);

    // Nhận mọi dòng của một giây đã đóng. Trả về dự đoán của những thiết bị đã đủ lịch sử.
    // Tham chiếu trả về có hiệu lực tới lần gọi kế tiếp.
    const std::vector<Prediction>& process_second(int64_t sec, const std::vector<DeviceSecond>& rows);

    size_t num_windows() const { return n_windows_; }
    double total_infer_ms() const { return infer_ms_; }
    size_t num_batches() const { return n_batches_; }
    bool ok() const { return ok_; }

private:
    struct History {
        int64_t last_sec = INT64_MIN;
        int filled = 0;            // số giây liên tiếp đã có
        std::vector<float> pcap;   // L x F (L = max(T, T_ct)), dòng cuối là giây mới nhất
        std::vector<float> ct;     // L x F_ct
        int run = 0;
        bool alarm = false;
    };

    TfliteModel& model_;
    DetectorConfig cfg_;
    int L_;
    std::unordered_map<uint64_t, History> hist_;
    std::vector<float> batch_pcap_, batch_ct_, batch_prob_;
    std::vector<History*> batch_hist_;
    std::vector<Prediction> out_;
    size_t n_windows_ = 0, n_batches_ = 0;
    double infer_ms_ = 0.0;
    bool ok_ = true;
};

}  // namespace iotguard

// Ghép bộ đếm theo giây thành cửa sổ, chạy mô hình và áp luật cảnh báo.
//
// Cửa sổ: nhánh A lấy 10 giây cuối, nhánh B lấy 30 giây cuối. Giống feature_extraction.ipynb,
// chỉ dự đoán khi thiết bị đã có đủ 30 giây LIÊN TIẾP.
// Cảnh báo: bật khi k giây liên tiếp đều bị dự đoán là tấn công (argmax khác normal), giống
// alarm_table() trong evaluate_model.ipynb (mặc định k = 3), VÀ thỏa điều kiện của lớp đang dự đoán
// (notebook không có điều kiện này):
//   syn, icmp, udp: tốc độ flood từ min_pps trở lên;
//   scan:           cả k giây đều là scan. Quét mạng chỉ 0,2–4 gói/giây nên không xét tốc độ.
// Đã bật thì giữ tới khi mô hình trả về normal, dù tốc độ tụt xuống dưới min_pps. Nếu trong lúc đó thiết bị
// chuyển sang loại tấn công khác (ví dụ quét xong rồi flood) đủ k giây và thỏa điều kiện trên, báo lại loại mới.
#pragma once

#include <array>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "features.h"
#include "model.h"

namespace iotguard {

constexpr int kNumClasses = 5;
constexpr int kNumClassesV2 = 4;  // mô hình cũ, không có scan
constexpr int kScan = 4;
extern const char* const kClassNames[kNumClasses];  // normal, syn, icmp, udp, scan

struct DetectorConfig {
    int alarm_k = 3;
    double min_pps = 10.0;  // gói/giây tối thiểu để bật cảnh báo flood; 0 = tắt điều kiện này
};

struct Prediction {
    Mac mac{};
    int64_t sec = 0;
    std::array<float, kNumClasses> prob{};
    int cls = 0;              // argmax
    int run = 0;              // số giây tấn công liên tiếp tính tới giây này
    double pps = 0.0;         // tốc độ của đúng loại gói cls, trung bình kRateSeconds giây cuối (scan: 0)
    bool alarm = false;       // đang trong một đợt cảnh báo
    bool alarm_start = false; // cảnh báo loại cls bắt đầu ở giây này (bật mới, hoặc đổi loại)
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
    static constexpr int kRateSeconds = 3;

    struct History {
        int64_t last_sec = INT64_MIN;
        int filled = 0;            // số giây liên tiếp đã có
        std::vector<float> pcap;   // L x kNumPcapFeatures (L = max(T, T_ct)), dòng cuối là giây mới nhất
        std::vector<float> ct;     // L x kNumCtFeatures
        // Số gói flood theo lớp trong kRateSeconds giây cuối: [giây][lớp], ghi đè vòng tròn
        std::array<std::array<uint32_t, kNumClasses>, kRateSeconds> flood{};
        int run = 0;        // số giây tấn công liên tiếp
        int cls = 0;        // lớp dự đoán ở giây trước
        int cls_run = 0;    // số giây liên tiếp cùng lớp cls
        int alarm_cls = 0;  // loại đang cảnh báo; 0 = không có cảnh báo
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

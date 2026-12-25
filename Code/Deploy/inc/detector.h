/**
 * @file detector.h
 * @brief Ghép bộ đếm theo giây thành cửa sổ, chạy mô hình và áp luật cảnh báo.
 *
 * Cửa sổ: nhánh A lấy 10 giây cuối, nhánh B lấy 30 giây cuối. Giống feature_extraction.ipynb,
 * chỉ dự đoán khi thiết bị đã có đủ 30 giây LIÊN TIẾP.
 *
 * Cảnh báo: bật khi k giây liên tiếp đều bị dự đoán là tấn công (argmax khác normal), giống
 * alarm_table() trong evaluate_model.ipynb (mặc định k = 3), VÀ thỏa điều kiện của lớp đang dự đoán
 * (notebook không có điều kiện này):
 * - syn, icmp, udp: tốc độ flood từ min_pps trở lên;
 * - scan: cả k giây đều là scan. Quét mạng chỉ 0,2–4 gói/giây nên không xét tốc độ.
 *
 * Đã bật thì giữ tới khi mô hình trả về normal, dù tốc độ tụt xuống dưới min_pps. Nếu trong lúc đó thiết bị
 * chuyển sang loại tấn công khác (ví dụ quét xong rồi flood) đủ k giây và thỏa điều kiện trên, báo lại loại mới.
 */
#pragma once

#include <array>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "features.h"
#include "model.h"

namespace iotguard {

constexpr int kNumClasses = 5;
constexpr int kNumClassesV2 = 4;  ///< mô hình cũ, không có scan
constexpr int kScan = 4;
extern const char* const kClassNames[kNumClasses];  ///< normal, syn, icmp, udp, scan

/** @brief Luật cảnh báo. */
struct DetectorConfig {
    int alarm_k = 3;
    double min_pps = 10.0;  ///< gói/giây tối thiểu để bật cảnh báo flood; 0 = tắt điều kiện này
};

/** @brief Kết quả của một thiết bị ở một giây: dự đoán của mô hình và trạng thái cảnh báo. */
struct Prediction {
    Mac mac{};
    uint32_t ip = 0;          ///< như DeviceSecond::ip
    int64_t sec = 0;
    std::array<float, kNumClasses> prob{};
    int cls = 0;              ///< argmax
    int run = 0;              ///< số giây tấn công liên tiếp tính tới giây này
    double pps = 0.0;         ///< tốc độ của đúng loại gói cls, trung bình kRateSeconds giây cuối (scan: 0)
    bool alarm = false;       ///< đang trong một đợt cảnh báo
    bool alarm_start = false; ///< cảnh báo loại cls bắt đầu ở giây này (bật mới, hoặc đổi loại)
    bool alarm_end = false;   ///< đợt cảnh báo vừa kết thúc ở giây này
};

/** @brief Giữ lịch sử từng thiết bị, chạy mô hình mỗi giây và quyết định cảnh báo. Chỉ dùng trong luồng T4. */
class Detector {
public:
    /**
     * @brief Tạo bộ phát hiện chưa có lịch sử.
     * @param[in,out] model Mô hình đã nạp và đã qua supports(); phải sống lâu hơn Detector.
     * @param[in] cfg Luật cảnh báo.
     */
    Detector(TfliteModel& model, DetectorConfig cfg);

    /**
     * @brief Mô hình có đúng số đặc trưng và số lớp mà chương trình dùng không (v3, hoặc mô hình cũ v1/v2).
     * @param[in] model Mô hình đã nạp.
     * @return false nếu không dùng được với chương trình này.
     */
    static bool supports(const TfliteModel& model);

    /**
     * @brief Nhận mọi dòng của một giây đã đóng, chạy mô hình một lần cho mọi thiết bị đã đủ lịch sử.
     *
     * Giây của một thiết bị không liền với lần trước thì lịch sử và cảnh báo của nó bắt đầu lại từ đầu.
     *
     * @param[in] sec Giây đã đóng.
     * @param[in] rows Các dòng của giây đó, mỗi thiết bị một dòng.
     * @return Dự đoán của những thiết bị đã đủ lịch sử; có hiệu lực tới lần gọi kế tiếp.
     * @note TFLite lỗi thì num_failures() tăng, và giây đó không có dự đoán: cảnh báo đang bật được giữ nguyên, không
     *       cảnh báo nào bật mới, các thiết bị phải đủ lại k giây liên tiếp. Khi đó chỉ mac, ip, sec, alarm có nghĩa.
     */
    const std::vector<Prediction>& process_second(int64_t sec, const std::vector<DeviceSecond>& rows);

    /** @brief Tổng số cửa sổ đã suy luận thành công. @return Số cửa sổ (một cửa sổ = một thiết bị ở một giây). */
    size_t num_windows() const { return n_windows_; }
    /** @brief Tổng thời gian của các lần chạy mô hình thành công. @return Mili giây. */
    double total_infer_ms() const { return infer_ms_; }
    /** @brief Số lần chạy mô hình thành công. @return Số lần, mỗi giây có thiết bị đủ lịch sử là một lần. */
    size_t num_batches() const { return n_batches_; }
    /** @brief Số lần chạy mô hình bị lỗi. @return Số lần, cũng là số giây không phát hiện được. */
    size_t num_failures() const { return n_failures_; }

private:
    static constexpr int kRateSeconds = 3;

    /** @brief Lịch sử và trạng thái cảnh báo của một thiết bị. */
    struct History {
        int64_t last_sec = INT64_MIN;
        int filled = 0;            ///< số giây liên tiếp đã có
        std::vector<float> pcap;   ///< L x kNumPcapFeatures (L = max(T, T_ct)), dòng cuối là giây mới nhất
        std::vector<float> ct;     ///< L x kNumCtFeatures
        /// Số gói flood theo lớp trong kRateSeconds giây cuối: [giây][lớp], ghi đè vòng tròn
        std::array<std::array<uint32_t, kNumClasses>, kRateSeconds> flood{};
        int run = 0;        ///< số giây tấn công liên tiếp
        int cls = 0;        ///< lớp dự đoán ở giây trước
        int cls_run = 0;    ///< số giây liên tiếp cùng lớp cls
        int alarm_cls = 0;  ///< loại đang cảnh báo; 0 = không có cảnh báo
    };

    TfliteModel& model_;
    DetectorConfig cfg_;
    int L_;
    std::unordered_map<uint64_t, History> hist_;
    std::vector<float> batch_pcap_, batch_ct_, batch_prob_;
    std::vector<History*> batch_hist_;
    std::vector<Prediction> out_;
    size_t n_windows_ = 0, n_batches_ = 0, n_failures_ = 0;
    double infer_ms_ = 0.0;
};

}  // namespace iotguard

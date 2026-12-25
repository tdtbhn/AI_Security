/**
 * @file aggregator.h
 * @brief T3: gom gói và conntrack thành từng giây, quyết định khi nào một giây được đóng hẳn.
 *
 * Giây S được đẩy sang suy luận khi đã có conntrack bao phủ S. Nếu không có (bản chụp mất, conntrack trễ quá
 * ct_timeout giây, hoặc log conntrack đã hết), các bộ đếm `ct_*` lấy từ gói UDP trong pcap như khi phát lại.
 * Khi không follow (phát lại file đã ghi xong), T3 đọc conntrack tới hết giây S rồi mới đóng giây S, nên kết quả
 * không phụ thuộc tốc độ tương đối giữa các luồng: chạy lại cùng dữ liệu luôn cho cùng kết quả.
 */
#pragma once

#include <cstdint>
#include <map>
#include <unordered_map>
#include <vector>

#include "conntrack.h"
#include "features.h"
#include "packet.h"
#include "pipeline_data.h"

namespace iotguard {

// ------ Gán số liệu conntrack vào từng giây -----------------------------------------------------------------

/**
 * @brief Giữ số liệu conntrack theo giây cho tới khi giây đó được ghép với số đếm từ gói. Chỉ dùng trong luồng T3.
 *
 * Bản chụp lúc ts_k cho phần tăng từ bản chụp trước (lúc ts_{k-1}); phần tăng được gán cho các giây
 * floor(ts_{k-1}) .. floor(ts_k)-1. Nếu khoảng dài hơn 1 giây (tối đa lấy 60 giây cuối): số gói
 * chia đều cho các giây, số luồng [UNREPLIED] ghi vào mọi giây, số luồng mới dồn vào giây đầu.
 */
class CtTimeline {
public:
    /**
     * @brief Nhận một bản chụp conntrack hoặc một bảng ARP.
     * @param[in] s Bản chụp hoặc bảng ARP.
     * @return false nếu bản chụp đến trễ: có giây nó bao phủ đã đóng mất rồi. Các giây còn lại vẫn được ghi.
     */
    bool add(const CtSnapshot& s);

    /**
     * @brief Giây cuối cùng mà các bản chụp đã nhận bao phủ tới, tính cả bản chụp mốc (không có số liệu).
     * @return Giây; INT64_MIN nếu chưa có bản chụp nào.
     */
    int64_t watermark() const { return watermark_; }

    /** @brief Đã có số liệu conntrack của một giây chưa. @param[in] sec Giây cần hỏi. @return true nếu có. */
    bool has(int64_t sec) const { return by_sec_.count(sec) != 0; }

    /**
     * @brief Ghi đè 7 bộ đếm `ct_*` của giây sec vào rows; thiết bị không có trong conntrack nhận 0.
     * @param[in] sec Giây cần ghi; chỉ gọi khi has(sec).
     * @param[in] ex Nơi tra IP ra MAC (bảng ARP chỉ dùng khi ex không biết IP đó).
     * @param[in,out] rows Các dòng của giây sec, mỗi thiết bị một dòng.
     */
    void fill(int64_t sec, const FeatureExtractor& ex, std::vector<DeviceSecond>& rows) const;

    /**
     * @brief Báo giây sec đã đóng hẳn: bỏ số liệu tới hết giây đó.
     * @param[in] sec Giây vừa được đẩy sang suy luận.
     */
    void release(int64_t sec);

    /**
     * @brief Đăng ký với ex các thiết bị có gói UDP hoặc luồng mới trong conntrack tới hết giây upto.
     *
     * Thiết bị chỉ thấy trong conntrack (mọi gói đều bị offload) vẫn phải được theo dõi. IP chưa biết MAC bị bỏ qua.
     *
     * @param[in] upto Giây cuối cùng cần đăng ký.
     * @param[in,out] ex Nơi nhận thiết bị.
     * @note Gọi ngay trước khi ex đóng giây upto, để thiết bị có mặt trong các dòng của giây đó.
     */
    void apply_touches(int64_t upto, FeatureExtractor& ex);

private:
    using CtMap = std::unordered_map<uint32_t, CtCounters>;  ///< theo IP nguồn LAN

    /**
     * @brief Tìm MAC của một IP trong LAN. IP học từ gói đáng tin hơn bảng ARP nên được tra trước.
     * @param[in] ip IP cần tra (host order).
     * @param[in] ex Nơi giữ bảng IP học từ gói.
     * @param[out] m MAC tìm được; giữ nguyên nếu không thấy.
     * @return false nếu không biết MAC của IP này.
     */
    bool mac_of(uint32_t ip, const FeatureExtractor& ex, Mac& m) const;

    std::map<int64_t, CtMap> by_sec_;                    ///< có khóa = giây đã được bao phủ
    std::map<int64_t, std::vector<uint32_t>> touch_at_;  ///< IP thấy trong conntrack, chờ đăng ký thiết bị
    std::unordered_map<uint32_t, Mac> arp_;              ///< từ bảng ARP
    int64_t watermark_ = INT64_MIN;
    int64_t released_ = INT64_MIN;                       ///< giây mới nhất đã đóng hẳn
};

// ------ T3: đóng từng giây ----------------------------------------------------------------------------------

/**
 * @brief Thân của luồng T3. Chạy tới khi mọi luồng đọc đã báo hết (hoặc in bị đóng), đẩy nốt các giây còn chờ
 *        conntrack, rồi đóng out.
 *
 * Khi follow mà không có gói nào quá idle_advance giây, tự đóng các giây đã qua: thời gian vẫn trôi dù mạng im lặng.
 *
 * @param[in] cfg Cấu hình đường ống; dùng ex, follow, ct_timeout, idle_advance và use_ct().
 * @param[in,out] in Hàng đợi từ T1 (gói); khi follow có cả conntrack từ T2.
 * @param[in,out] ct_in Hàng đợi từ T2 khi không follow; khi follow không dùng tới.
 * @param[in,out] out Hàng đợi sang T4, mỗi phần tử một giây, theo thứ tự thời gian.
 * @param[in,out] st Nơi ghi số liệu: devices, seconds, sec_ct, sec_fallback, ct_late.
 */
void run_aggregator(const PipelineConfig& cfg, InQueue& in, InQueue& ct_in, RowsQueue& out, PipelineStatus& st);

}  // namespace iotguard

/**
 * @file log.h
 * @brief Mọi dòng log: sự kiện tấn công ra stdout, trạng thái và tổng kết ra stderr.
 */
#pragma once

#include <cstdint>
#include <map>
#include <string>

#include "live_input.h"
#include "options.h"
#include "packet.h"
#include "pipeline.h"
#include "pipeline_data.h"
#include "threading.h"

namespace iotguard {

// ------ Cách viết chung của mọi dòng log --------------------------------------------------------------------

/**
 * @brief Phần đầu dòng log: ngày giờ theo múi giờ của máy đang chạy (trên router: /etc/TZ), rồi [tag].
 * @param[in] sec Thời điểm cần in, giây Unix.
 * @param[in] tag Nhãn UTF-8, không kèm ngoặc vuông; được đệm cho thẳng cột với nhãn dài nhất.
 * @return Chuỗi dạng "25/12 11:01:18  [TẤN CÔNG]       ", đã có khoảng trắng ở cuối để viết tiếp nội dung.
 */
std::string log_prefix(int64_t sec, const char* tag);
/**
 * @brief Tên thiết bị để in ra log.
 * @param[in] mac MAC của thiết bị.
 * @param[in] ip IP LAN (host order); 0: chưa biết, chỉ in MAC.
 * @return Chuỗi dạng "aa:bb:cc:dd:ee:01 (192.168.1.50)".
 */
std::string device_name(const Mac& mac, uint32_t ip);
/**
 * @brief Viết một khoảng thời gian bằng chữ.
 * @param[in] seconds Số giây, không âm.
 * @return Chuỗi dạng "1 phút 49 giây"; từ 1 giờ trở lên có thêm phần giờ.
 */
std::string duration_text(int64_t seconds);

// ------ Sự kiện tấn công (stdout) ---------------------------------------------------------------------------

/**
 * @brief In cảnh báo và nhớ các đợt tấn công đang diễn ra.
 *
 * @verbatim
   25/12 11:01:18  [TẤN CÔNG]       aa:bb:cc:dd:ee:01 (192.168.1.50) flood ICMP, 150 gói/giây, độ tin cậy 100%
   25/12 11:01:49  [HẾT TẤN CÔNG]   aa:bb:cc:dd:ee:01 (192.168.1.50) flood ICMP, kéo dài 31 giây
   @endverbatim
 *
 * Đang tấn công mà đổi kiểu (ví dụ quét xong rồi flood, hoặc đổi kiểu quét): thêm một dòng [TẤN CÔNG] với kiểu mới,
 * không có [HẾT TẤN CÔNG] ở giữa. Giờ in ra là giờ của giây dữ liệu, sớm hơn lúc dòng hiện ra khoảng 1 giây.
 */
class AlarmPrinter {
public:
    /**
     * @brief Tạo bộ in, chưa có đợt tấn công nào.
     * @param[in] live_clock Đồng hồ của chế độ trực tiếp, để in đúng giờ hệ thống; nullptr khi đọc file.
     *                       Phải sống lâu hơn đối tượng này.
     * @param[in] num_classes Số lớp của mô hình: mô hình v3, v4 gộp mọi kiểu quét vào một lớp nên in tên chung.
     */
    AlarmPrinter(const LiveClock* live_clock, int num_classes) : clock_(live_clock), num_classes_(num_classes) {}
    /**
     * @brief In các đợt tấn công bắt đầu, đổi kiểu hoặc kết thúc ở một giây.
     *
     * Đợt tấn công kết thúc khi giây này không còn cảnh báo cho thiết bị đó, kể cả khi thiết bị không có dự đoán.
     * @param[in] r Kết quả của một giây; các giây phải đưa vào theo thứ tự thời gian.
     * @note Chỉ gọi trên luồng output (T5): luồng duy nhất ghi stdout.
     */
    void print(const SecondResult& r);

    /**
     * @brief Số lần báo tấn công từ lúc chạy. Gọi được từ luồng khác.
     * @return Số dòng [TẤN CÔNG] đã in, tính cả lần đổi kiểu.
     */
    uint64_t alarms();
    /**
     * @brief Các thiết bị đang tấn công. Gọi được từ luồng khác.
     * @return Chuỗi dạng "MAC (IP) flood ICMP; ..."; rỗng nếu không có.
     */
    std::string active();

private:
    /** @brief Một đợt tấn công đang diễn ra của một thiết bị. */
    struct Attack {
        Mac mac{};
        uint32_t ip = 0;
        int cls = 0;
        int64_t start = 0, last = 0;  ///< giây đầu và giây mới nhất còn cảnh báo
    };

    /** @brief Tên kiểu tấn công để in ra. @param[in] cls Lớp mô hình dự đoán. @return Ví dụ "flood ICMP". */
    const char* attack_name(int cls) const;

    const LiveClock* clock_;
    int num_classes_;
    Mutex mu_;
    std::map<uint64_t, Attack> active_;
    uint64_t alarms_ = 0;
};

// ------ Dòng trạng thái (stderr) ----------------------------------------------------------------------------

/**
 * @brief In trạng thái của đường ống. Mọi hàm chỉ gọi trên luồng chính.
 *
 * @verbatim
   25/12 11:00:54  [GOM DỮ LIỆU]    theo dõi 9 thiết bị, 444 gói/giây
   25/12 11:01:14  [BÌNH THƯỜNG]    theo dõi 11 thiết bị, 408 gói/giây
   25/12 11:01:24  [ĐANG TẤN CÔNG]  aa:bb:cc:dd:ee:01 (192.168.1.50) flood ICMP | theo dõi 11 thiết bị, 475 gói/giây
   25/12 11:01:24  [CHÚ Ý]          rơi 12 gói vì router đọc không kịp, có thể bỏ sót tấn công
   @endverbatim
 *
 * [CHÚ Ý] chỉ có khi rơi gói, xử lý chậm, không đọc được conntrack, model bị lỗi, chưa nhận được gói tin nào, hoặc
 * đồng hồ router vừa nhảy. Model lỗi suốt từ lần in trước thì không có dòng trạng thái, chỉ có [CHÚ Ý].
 */
class StatusLog {
public:
    /**
     * @brief In các dòng khởi động và bắt đầu tính thời gian chạy.
     * @param[in] o Tùy chọn dòng lệnh.
     * @param[in] clock Đồng hồ của chế độ trực tiếp.
     * @param[in] pl Đường ống đã start() thành công; chỉ đọc MAC của interface, không giữ lại.
     * @param[in,out] alarms Nơi hỏi các đợt tấn công đang diễn ra và số lần cảnh báo.
     * @param[in] quantized_model Model là int8 (true) hay float32 (false), chỉ để in ra.
     * @note o, clock, alarms được giữ dưới dạng tham chiếu, nên phải sống lâu hơn đối tượng này.
     */
    StatusLog(const Options& o, const LiveClock& clock, const Pipeline& pl, AlarmPrinter& alarms, bool quantized_model);
    /**
     * @brief Tự in trạng thái khi tới hạn, và một dòng khi đồng hồ router nhảy từ 1 giây trở lên (chế độ trực tiếp).
     *
     * Trạng thái định kỳ chỉ có khi follow (gồm cả chế độ trực tiếp) và `--stats` lớn hơn 0.
     * @param[in] pl Đường ống đang chạy.
     * @note Gọi thường xuyên (chương trình gọi khoảng 200 ms một lần); chưa tới hạn thì không in gì.
     */
    void tick(const Pipeline& pl);
    /**
     * @brief In tổng kết: thời gian chạy, số giây và số gói đã phân tích, số lần cảnh báo, các vấn đề của đầu vào.
     * @param[in] s Số liệu cuối cùng, lấy sau Pipeline::join().
     */
    void summary(const PipelineStats& s);

private:
    /**
     * @brief In một dòng [GOM DỮ LIỆU], [BÌNH THƯỜNG] hoặc [ĐANG TẤN CÔNG].
     * @param[in] s Số liệu hiện tại.
     * @param[in] elapsed Thời gian từ lần in trước (giây), để tính số gói mỗi giây.
     */
    void print_status(const PipelineStats& s, double elapsed);
    /**
     * @brief In các dòng [CHÚ Ý] nếu từ lần in trước có rơi gói, lỗi đọc conntrack hoặc lỗi model, hay đang xử lý chậm.
     * @param[in] s Số liệu hiện tại.
     */
    void print_problems(const PipelineStats& s);

    const Options& o_;
    const LiveClock& clock_;
    AlarmPrinter& alarms_;
    double t0_, last_stats_;
    double shift_ = 0;    ///< trực tiếp: phần đồng hồ đã nhảy, tính tới lần tick trước
    PipelineStats prev_;  ///< số liệu ở lần in trước
};

}  // namespace iotguard

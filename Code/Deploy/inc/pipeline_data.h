/**
 * @file pipeline_data.h
 * @brief Những thứ các luồng của đường ống dùng chung: cấu hình, dữ liệu trong hàng đợi, số liệu thống kê và lỗi.
 */
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "conntrack.h"
#include "detector.h"
#include "features.h"
#include "packet.h"
#include "threading.h"

namespace iotguard {

// ------ Cấu hình --------------------------------------------------------------------------------------------

/** @brief Đầu vào là file (pcap_path, ct_path) hoặc lấy trực tiếp trên router (iface, ct_live). */
struct PipelineConfig {
    std::string pcap_path;            ///< file hoặc thư mục pcap
    std::string ct_path;              ///< file hoặc thư mục log conntrack (rỗng = không dùng)
    std::string iface;                ///< bắt gói trên interface này thay cho pcap_path; luôn đi kèm follow
    bool ct_live = false;             ///< đọc bảng conntrack của kernel mỗi giây thay cho ct_path
    bool follow = false;              ///< chờ dữ liệu mới (file vẫn đang được ghi)
    double idle_exit_s = 0;           ///< follow: pcap không có byte mới (trực tiếp: không có gói nào) trong
                                      ///< chừng này giây thì kết thúc; 0 = không tự kết thúc
    bool start_latest = false;        ///< thư mục: bắt đầu từ file mới nhất
    int poll_ms = 50;
    double ct_timeout = 3;            ///< follow: chờ conntrack của một giây tối đa chừng này giây
                                      ///< (phải quá cả theo thời gian dữ liệu lẫn theo đồng hồ máy)
    double idle_advance = 2;          ///< follow: không có gói trong chừng này giây (đồng hồ máy) thì tự đóng giây
    size_t batch = 1024;              ///< số gói mỗi lô T1 -> T3
    size_t queue_capacity = 256;      ///< số phần tử tối đa mỗi hàng đợi
    ExtractorConfig ex;
    DetectorConfig det;

    /** @brief Có bắt gói trực tiếp trên interface không. @return true nếu iface khác rỗng. */
    bool live() const { return !iface.empty(); }
    /** @brief Có dùng conntrack không (trực tiếp hoặc từ log). @return true nếu ct_live hoặc có ct_path. */
    bool use_ct() const { return ct_live || !ct_path.empty(); }
};

// ------ Dữ liệu trong các hàng đợi --------------------------------------------------------------------------

/** @brief T1, T2 -> T3: một lô gói, một bản chụp conntrack (hoặc bảng ARP), hoặc báo một luồng đọc đã hết. */
struct InMsg {
    /** @brief Loại phần tử: kPackets dùng pkts, kCt dùng ct; kPcapEnd, kCtEnd báo T1, T2 đã đọc xong. */
    enum Kind { kPackets, kCt, kPcapEnd, kCtEnd } kind = kPackets;
    std::vector<PacketInfo> pkts;
    CtSnapshot ct;
};

/** @brief T3 -> T4: một giây đã đóng hẳn, đã ghép conntrack. */
struct RowsMsg {
    int64_t sec = 0;
    std::vector<DeviceSecond> rows;
};

/** @brief T4 -> T5: kết quả suy luận của một giây. */
struct SecondResult {
    int64_t sec = 0;
    std::vector<Prediction> preds;    ///< dự đoán của các thiết bị đã đủ 30 giây lịch sử
};

using InQueue = BlockingQueue<InMsg>;
using RowsQueue = BlockingQueue<RowsMsg>;
using ResultQueue = BlockingQueue<SecondResult>;
using OutputFn = std::function<void(const SecondResult&)>;  ///< chạy trên luồng T5

// ------ Số liệu và lỗi dùng chung ---------------------------------------------------------------------------

/** @brief Bản sao số liệu tại một thời điểm; mọi số đếm tính từ lúc chạy. */
struct PipelineStats {
    uint64_t ipv4 = 0, pcap_files = 0, pcap_truncated_bytes = 0;
    uint64_t ct_incomplete = 0, ct_late = 0;
    uint64_t kernel_drops = 0;        ///< trực tiếp: số gói kernel bỏ vì chương trình đọc không kịp
    uint64_t ct_failed = 0;           ///< trực tiếp: số lần đọc bảng conntrack bị lỗi
    uint64_t seconds = 0, sec_ct = 0, sec_fallback = 0;
    uint64_t windows = 0, batches = 0;
    double infer_ms = 0;
    uint64_t infer_failed = 0;        ///< số giây model bị lỗi: không phát hiện được gì trong các giây đó
    double last_pkt_ts = 0;           ///< timestamp gói mới nhất đã đọc
    int64_t last_out_sec = 0;         ///< giây mới nhất đã ra kết quả
    size_t devices = 0;
};

/** @brief Số liệu do các luồng ghi. Mỗi số liệu chỉ do một luồng ghi; luồng chính đọc bằng snapshot(). */
struct PipelineStatus {
    std::atomic<uint64_t> ipv4{0}, pcap_files{0}, pcap_trunc{0};
    std::atomic<uint64_t> ct_incomplete{0}, ct_late{0}, kernel_drops{0}, ct_failed{0};
    std::atomic<uint64_t> seconds{0}, sec_ct{0}, sec_fallback{0}, windows{0}, batches{0}, infer_failed{0};
    std::atomic<double> infer_ms{0}, last_pkt_ts{0};
    std::atomic<int64_t> last_out_sec{0};
    std::atomic<size_t> devices{0};

    /**
     * @brief Chép mọi số liệu hiện tại. Gọi được từ mọi luồng.
     * @return Bản sao; các trường được đọc lần lượt nên có thể lệch nhau chút ít khi các luồng đang chạy.
     */
    PipelineStats snapshot() const;
    /**
     * @brief Ghi lại một lỗi; chỉ giữ lỗi đầu tiên. Gọi được từ mọi luồng.
     * @param[in] e Mô tả lỗi để in cho người dùng.
     */
    void set_error(const std::string& e);
    /** @brief Lỗi đầu tiên đã ghi. Gọi được từ mọi luồng. @return Mô tả lỗi; rỗng nếu không có lỗi. */
    std::string error();

private:
    Mutex err_mu_;
    std::string error_;
};

// ------ Gom gói thành lô (T1) -------------------------------------------------------------------------------

/** @brief Gom gói thành lô cho luồng T1; dùng chung cho đọc file và bắt gói trực tiếp. */
class PacketBatcher {
public:
    /**
     * @brief Tạo bộ gom rỗng.
     * @param[in] size Số gói của một lô đầy.
     * @param[in,out] out Hàng đợi nhận lô (phần tử kPackets).
     * @param[in,out] st Nơi ghi timestamp của gói mới nhất đã đẩy đi.
     */
    PacketBatcher(size_t size, InQueue& out, PipelineStatus& st);
    /**
     * @brief Tách trường một frame và thêm vào lô; đủ lô thì tự đẩy.
     * @param[in] fr Frame vừa đọc. Frame không phải IPv4 hay gói hỏi ARP bị bỏ qua.
     */
    void add(const PcapFrame& fr);
    /** @brief Đẩy lô đang gom dở (nếu có). Chờ khi hàng đợi đầy. */
    void flush();
    /** @brief Số gói IPv4 đã nhận, không tính gói hỏi ARP. @return Tổng từ lúc tạo. */
    uint64_t ipv4() const { return ipv4_; }

private:
    const size_t size_;
    InQueue& out_;
    PipelineStatus& st_;
    std::vector<PacketInfo> batch_;
    uint64_t ipv4_ = 0;
};

}  // namespace iotguard

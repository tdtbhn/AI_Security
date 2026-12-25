/**
 * @file pipeline.h
 * @brief Đường ống nhiều luồng (pthread): tạo, nối và dừng các luồng.
 *
 * @verbatim
   T1 đọc gói       ─┐ lô PacketInfo
                     ├──► q_in ──► T3 aggregator ──► q_rows ──► T4 infer ──► q_out ──► T5 deliver
   T2 đọc conntrack ─┘ CtSnapshot     (FeatureExtractor,         (Detector +          (in cảnh báo)
                                       ghép conntrack            TFLite)
                                       vào đúng giây)
   @endverbatim
 *
 * T1, T2 lấy từ live_input.h khi chạy trực tiếp trên router, từ file_input.h khi đọc file. Không dùng conntrack
 * thì không có T2. Khi đọc file đã ghi xong (không follow), T2 dùng hàng đợi riêng q_ct để T3 đọc hai bên theo
 * đúng thứ tự thời gian.
 *
 * Khi đọc file, thời gian lấy từ timestamp của router có trong dữ liệu (gói pcap, dòng `#BEGIN`/`#TS`), không
 * dùng đồng hồ máy đang chạy; đồng hồ máy chỉ dùng để tính thời gian chờ khi follow. Vì vậy phát lại nhanh, giả
 * lập thời gian thực và dữ liệu thật đi cùng một đường code, và khi không có conntrack thì kết quả trùng với
 * notebook (đã đối chiếu từng giây). Chế độ trực tiếp dùng dòng thời gian của LiveClock.
 */
#pragma once
#include <atomic>
#include <string>

#include "live_input.h"
#include "model.h"
#include "pipeline_data.h"
#include "threading.h"

namespace iotguard {

/** @brief Đường ống xử lý từ đầu vào tới cảnh báo. Mỗi đối tượng chỉ start() một lần. */
class Pipeline {
public:
    /**
     * @brief Giữ cấu hình và tạo các hàng đợi; chưa mở đầu vào, chưa tạo luồng nào.
     * @param[in] cfg Cấu hình đầu vào, bộ đếm và luật cảnh báo.
     * @param[in] clock Đồng hồ của chế độ trực tiếp.
     * @param[in,out] model Model đã nạp; chỉ được dùng bởi luồng T4 trong lúc chạy.
     * @param[in] out Hàm nhận kết quả từng giây, chạy trên luồng T5.
     * @note clock, model phải sống lâu hơn Pipeline.
     */
    Pipeline(PipelineConfig cfg, const LiveClock& clock, TfliteModel& model, OutputFn out);
    /** @brief Yêu cầu dừng rồi chờ các luồng kết thúc. */
    ~Pipeline();

    /**
     * @brief Mở đầu vào rồi tạo các luồng, từ cuối đường ống lên đầu.
     * @param[out] err Lý do nếu thất bại; có thể là nullptr.
     * @return false nếu không mở được đầu vào hoặc không tạo được luồng; khi đó không còn luồng nào chạy.
     */
    bool start(std::string* err);
    /**
     * @brief Dừng đọc đầu vào; dữ liệu đã đọc vẫn được xử lý hết rồi các luồng mới kết thúc.
     *
     * Trả về ngay, không chờ. Gọi được từ luồng khác, gọi nhiều lần cũng được.
     */
    void request_stop();
    /** @brief Mọi luồng đã chạy xong chưa. @return true khi đã xong hết; khi đó gọi join() để dọn dẹp. */
    bool finished() const { return done_threads_.load() == started_threads_; }
    /** @brief Chờ mọi luồng kết thúc. Không tự yêu cầu dừng. */
    void join();
    /** @brief Số liệu hiện tại. Gọi được trong lúc chạy. @return Bản sao số liệu. */
    PipelineStats stats() const { return status_.snapshot(); }
    /** @brief Lỗi đầu tiên trong lúc chạy (đọc đầu vào, TFLite). @return Mô tả lỗi; rỗng nếu không có. */
    std::string error() { return status_.error(); }
    /** @brief Trực tiếp: MAC của interface, không tính là thiết bị. @return MAC, chỉ có nghĩa sau start(). */
    const Mac& own_mac() const { return sock_.mac(); }

private:
    /**
     * @brief Kiểm tra đầu vào là file: đường dẫn pcap và log conntrack (nếu có) phải tồn tại.
     * @param[out] err Lý do nếu thất bại; có thể là nullptr.
     * @return false nếu không thấy một trong hai.
     */
    bool open_files(std::string* err);
    /**
     * @brief Mở các socket của chế độ trực tiếp, và thêm MAC của interface vào danh sách không phải thiết bị.
     * @param[out] err Lý do nếu thất bại.
     * @return false nếu không mở được socket bắt gói hoặc netlink conntrack.
     */
    bool open_live(std::string* err);
    /** @brief Thân của T1: đọc gói từ file hoặc interface. Khi follow, đọc xong thì dừng luôn T2. */
    void read_packets();
    /** @brief Thân của T2: đọc conntrack từ log hoặc từ kernel. */
    void read_conntrack();
    /**
     * @brief Thân của T4: đưa từng giây trong q_rows_ qua Detector, tới khi hàng đợi đóng và hết phần tử.
     *
     * Chỉ luồng này đụng tới TFLite interpreter (interpreter không an toàn đa luồng). Mỗi giây cho đúng một kết quả,
     * kể cả khi chưa thiết bị nào đủ lịch sử (preds rỗng). TFLite lỗi thì ghi lỗi vào status_ và chạy tiếp.
     */
    void infer();
    /** @brief Thân của T5: gọi out_ cho từng giây trong q_out_, theo thứ tự, tới khi hàng đợi đóng và hết phần tử. */
    void deliver();
    /**
     * @brief Tạo một luồng của đường ống; khi thân luồng chạy xong thì tăng done_threads_.
     * @param[in,out] t Đối tượng luồng, chưa chạy.
     * @param[in] name Tên luồng.
     * @param[in] body Thân luồng.
     * @return false nếu không tạo được luồng.
     */
    bool start_thread(Thread& t, const char* name, std::function<void()> body);

    PipelineConfig cfg_;
    const LiveClock& clock_;
    TfliteModel& model_;
    OutputFn out_;

    InQueue q_in_;
    InQueue q_ct_;                      ///< T2 -> T3 khi không follow; khi follow T2 dùng chung q_in_
    RowsQueue q_rows_;
    ResultQueue q_out_;
    PipelineStatus status_;
    PacketSocket sock_;
    CtNetlink netlink_;

    std::atomic<bool> stop_{false};     ///< dừng cả hai luồng đọc
    std::atomic<bool> ct_stop_{false};  ///< dừng luồng conntrack (khi pcap đã hết)
    std::atomic<int> done_threads_{0};
    int started_threads_ = 0;

    Thread t_pcap_, t_ct_, t_agg_, t_inf_, t_out_;
};

}  // namespace iotguard

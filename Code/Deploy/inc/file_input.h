/**
 * @file file_input.h
 * @brief Đầu vào từ file đã thu: T1 đọc pcap, T2 đọc log conntrack. File vẫn đang được ghi cũng đọc được (follow).
 */
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "packet.h"
#include "pipeline_data.h"

namespace iotguard {

// ------ Đọc file kiểu "tail -f" -----------------------------------------------------------------------------

/** @brief Cách đọc và cách chờ của FileFollower. */
struct FollowOptions {
    bool follow = false;        ///< chờ dữ liệu mới thay vì dừng khi hết file
    int poll_ms = 50;           ///< chu kỳ kiểm tra dữ liệu mới
    int switch_grace_ms = 300;  ///< có file mới hơn: chờ chừng này mà file cũ không lớn thêm thì chuyển
    double idle_exit_s = 0;     ///< follow: không có byte mới trong chừng này giây thì kết thúc (0 = không)
    bool start_latest = false;  ///< thư mục: bỏ các file cũ, bắt đầu từ file mới nhất
    std::string name_filter;    ///< thư mục: chỉ lấy file có tên chứa chuỗi này (rỗng = mọi file)
};

/**
 * @brief Nguồn byte hoặc dòng văn bản, đọc nối tiếp qua nhiều file.
 *
 * Dùng cho đầu vào lấy từ router về laptop: tcpdump và vòng lặp conntrack vẫn đang ghi thêm vào
 * file trong lúc chương trình đọc. Lớp này chỉ lo lấy byte và dòng; PcapStreamReader tách bản ghi pcap.
 *
 * @verbatim
   path là file:      đọc file đó; follow thì chờ file lớn thêm.
   path là thư mục:   đọc lần lượt các file (sắp theo tên, số so theo giá trị: cap_2 < cap_10).
                      Khi đọc hết một file mà đã có file mới hơn thì chuyển sang file mới
                      (follow: chờ thêm switch_grace_ms để chắc file cũ không còn được ghi).
   @endverbatim
 * Bản ghi bị cắt ở cuối file cũ (người ghi chuyển file giữa chừng) bị bỏ, đếm vào truncated_bytes().
 *
 * @note Mỗi đối tượng chỉ dùng từ một luồng; luồng khác chỉ được bật cờ stop.
 */
class FileFollower {
public:
    /** @brief Kết quả của một lần đọc. */
    enum Status {
        kOk,       ///< đã đọc đủ dữ liệu
        kNewFile,  ///< vừa mở file mới (kể cả file đầu tiên); chưa đọc gì, gọi lại để đọc từ đầu file đó
        kEnd,      ///< hết dữ liệu: không follow, hết thời gian chờ, đọc lỗi, hoặc được yêu cầu dừng
    };

    /**
     * @brief Ghi nhận nguồn đọc. Chưa mở file nào; file đầu tiên được mở ở lần đọc đầu.
     * @param[in] path File hoặc thư mục. Loại nào được quyết định ngay lúc này, nên path phải có sẵn.
     * @param[in] opt Cách đọc và cách chờ.
     * @param[in] stop Cờ dừng dùng chung; nullptr nếu không cần.
     * @param[in] on_wait Gọi ngay trước mỗi lần ngủ chờ dữ liệu, để luồng gọi đẩy nốt lô dữ liệu đang gom dở
     *                    đi trước khi chờ; để rỗng nếu không cần.
     */
    FileFollower(std::string path, FollowOptions opt, const std::atomic<bool>* stop = nullptr,
                 std::function<void()> on_wait = {});
    /** @brief Đóng file đang mở. */
    ~FileFollower();
    FileFollower(const FileFollower&) = delete;
    FileFollower& operator=(const FileFollower&) = delete;

    /**
     * @brief Đọc đúng n byte, chờ thêm dữ liệu nếu đang follow.
     * @param[out] dst Nơi ghi, đủ chỗ cho n byte. Chỉ được ghi khi trả về kOk.
     * @param[in] n Số byte cần đọc.
     * @return kOk, kNewFile hoặc kEnd. Phần chưa đủ n byte ở cuối file bị bỏ, đếm vào truncated_bytes().
     */
    Status read(void* dst, size_t n);
    /**
     * @brief Đọc một dòng, chờ thêm dữ liệu nếu đang follow.
     * @param[out] line Nội dung dòng, đã bỏ ký tự xuống dòng (`\n` hoặc `\r\n`). Chỉ được ghi khi trả về kOk.
     * @return kOk, kNewFile hoặc kEnd. Dòng cuối cùng thiếu ký tự xuống dòng vẫn được trả về với kOk; phần dòng dở ở
     *         cuối một file mà sau đó còn file mới hơn thì bị bỏ.
     */
    Status read_line(std::string& line);

    /** @brief Đường dẫn file đang đọc. @return Đường dẫn, rỗng nếu chưa mở file nào. */
    const std::string& current_file() const { return cur_path_; }
    /** @brief Số byte bị bỏ vì bản ghi bị cắt ở cuối file. @return Tổng của mọi file. */
    uint64_t truncated_bytes() const { return truncated_; }

private:
    /** @brief Phần đã đọc vào bộ đệm nhưng chưa dùng. @return Số byte. */
    size_t avail() const { return len_ - pos_; }
    /**
     * @brief Đọc thêm một đoạn của file đang mở vào bộ đệm, nới bộ đệm nếu đã đầy.
     * @return Lớn hơn 0: số byte mới; 0: đang ở cuối file; nhỏ hơn 0: lỗi (xem errno).
     */
    long read_chunk();
    /**
     * @brief Chờ có thêm byte, hoặc chuyển file, hoặc kết thúc.
     * @return kOk khi bộ đệm có thêm byte, kNewFile khi vừa mở file khác, kEnd khi không còn gì để đọc.
     */
    Status wait_more();
    /**
     * @brief Đóng file đang mở và mở file khác, bỏ phần còn lại trong bộ đệm.
     * @param[in] name Tên file trong thư mục, hoặc cả đường dẫn khi path là một file.
     * @return false nếu không mở được (lý do in ra stderr).
     */
    bool open_file(const std::string& name);
    /** @brief Liệt kê các file thường qua được name_filter, trừ file ẩn. @return Tên file, sắp theo natural_less(). */
    std::vector<std::string> list_dir() const;
    /** @brief File đọc đầu tiên, theo start_latest. @return Tên file, rỗng nếu chưa có file nào. */
    std::string first_file() const;
    /** @brief File mới hơn file hiện tại (theo tên). @return Tên file, rỗng nếu chưa có hoặc path là một file. */
    std::string next_file() const;
    /** @brief Đã được yêu cầu dừng chưa. @return true nếu cờ stop đã bật. */
    bool stopped() const { return stop_ && stop_->load(std::memory_order_relaxed); }

    std::string path_;
    FollowOptions opt_;
    const std::atomic<bool>* stop_;
    std::function<void()> on_wait_;
    bool is_dir_ = false;
    int fd_ = -1;
    std::string cur_name_, cur_path_;
    std::vector<char> buf_;
    size_t pos_ = 0, len_ = 0;
    double last_data_ = 0;
    uint64_t truncated_ = 0;
};

/**
 * @brief So tên file, phần số so theo giá trị: "cap_2.pcap" < "cap_10.pcap", "cap.pcap" < "cap.pcap1".
 * @param[in] a Tên thứ nhất.
 * @param[in] b Tên thứ hai.
 * @return true nếu a đứng trước b. Hai tên chỉ khác số 0 ở đầu ("cap_1", "cap_01") được coi là bằng nhau.
 */
bool natural_less(const std::string& a, const std::string& b);

// ------ Tách bản ghi pcap -----------------------------------------------------------------------------------

/**
 * @brief Tách bản ghi từ luồng byte pcap (định dạng libpcap cổ điển, micro- hoặc nano-giây, cả hai thứ tự byte).
 *
 * Mỗi file mới phải bắt đầu bằng header pcap 24 byte, link-type Ethernet. Không hỗ trợ pcapng
 * (tcpdump -w mặc định ra pcap).
 *
 * libpcap không đọc tiếp được file pcap đang lớn dần, nên ở đây tự tách bản ghi.
 */
class PcapStreamReader {
public:
    /**
     * @brief Tạo bộ đọc trên một FileFollower.
     * @param[in,out] f Nguồn byte; phải sống lâu hơn đối tượng này.
     */
    explicit PcapStreamReader(FileFollower& f) : f_(f) {}
    /**
     * @brief Đọc frame kế tiếp, tự sang file mới khi cần. Chờ dữ liệu nếu FileFollower đang ở chế độ follow.
     * @param[out] fr Frame đọc được; data trỏ vào bộ đệm bên trong, chỉ hợp lệ tới lần gọi next() sau.
     * @return false khi hết dữ liệu hoặc có lỗi (xem error()).
     */
    bool next(PcapFrame& fr);
    /** @brief Lỗi định dạng làm next() dừng. @return Mô tả lỗi, rỗng nếu chỉ là hết dữ liệu. */
    const std::string& error() const { return error_; }
    /** @brief Số file pcap có header hợp lệ đã đọc. @return Số file. */
    uint64_t files() const { return files_; }

private:
    /**
     * @brief Đọc và kiểm tra header 24 byte ở đầu file.
     * @return false nếu hết dữ liệu, hoặc file là pcapng, không phải pcap, không phải link-type Ethernet.
     */
    bool read_global_header();
    FileFollower& f_;
    bool have_header_ = false, swap_ = false, nsec_ = false;
    uint64_t files_ = 0;
    std::vector<uint8_t> pkt_;
    std::string error_;
};

// ------ T1: gói tin -----------------------------------------------------------------------------------------

/**
 * @brief Thân của luồng T1 khi đầu vào là file: đọc cfg.pcap_path và đẩy gói theo lô vào out.
 *
 * Nếu cfg.pcap_path là thư mục thì đọc lần lượt các file có tên chứa ".pcap".
 * Chạy tới khi hết dữ liệu, file sai định dạng (ghi lỗi vào st), hoặc stop bật.
 * Phần tử cuối cùng đẩy vào out là kPcapEnd.
 *
 * @param[in] cfg Cấu hình; dùng pcap_path, batch, follow, poll_ms, idle_exit_s, start_latest.
 * @param[in] stop Cờ dừng; được kiểm tra mỗi khi cần đọc thêm dữ liệu từ file.
 * @param[in,out] out Hàng đợi vào của aggregator.
 * @param[in,out] st Nơi ghi số gói IPv4, số file, số byte bị cắt và lỗi.
 */
void run_pcap_reader(const PipelineConfig& cfg, const std::atomic<bool>& stop, InQueue& out, PipelineStatus& st);

// ------ T2: conntrack ---------------------------------------------------------------------------------------

/**
 * @brief Thân của luồng T2 khi đầu vào là file: đọc cfg.ct_path, mỗi khối đọc xong gửi một CtSnapshot.
 *
 * Chạy tới khi hết dữ liệu hoặc stop bật; phần tử cuối cùng đẩy vào out là kCtEnd.
 * Định dạng log xem ở CtLogParser.
 *
 * @param[in] cfg Cấu hình; dùng ct_path, follow, poll_ms, start_latest, ex.lan_net, ex.lan_mask.
 * @param[in] stop Cờ dừng; được kiểm tra mỗi khi cần đọc thêm dữ liệu từ file.
 * @param[in,out] out Hàng đợi vào của aggregator.
 * @param[in,out] st Nơi ghi số khối bị thiếu phần kết thúc.
 */
void run_ct_reader(const PipelineConfig& cfg, const std::atomic<bool>& stop, InQueue& out, PipelineStatus& st);

}  // namespace iotguard

// Đọc một file hoặc một thư mục file theo kiểu "tail -f".
//
// Dùng cho đầu vào lấy từ router về laptop: tcpdump và vòng lặp conntrack vẫn đang ghi thêm vào
// file trong lúc chương trình đọc. libpcap không đọc tiếp được file pcap đang lớn dần, nên ở đây tự
// đọc byte và tự tách bản ghi pcap.
//
//   path là file:      đọc file đó; follow thì chờ file lớn thêm.
//   path là thư mục:   đọc lần lượt các file (sắp theo tên, số so theo giá trị: cap_2 < cap_10).
//                      Khi đọc hết một file mà đã có file mới hơn thì chuyển sang file mới
//                      (follow: chờ thêm switch_grace_ms để chắc file cũ không còn được ghi).
//   Bản ghi bị cắt ở cuối file cũ (người ghi chuyển file giữa chừng) bị bỏ, đếm vào truncated_bytes.
#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace iotguard {

struct FollowOptions {
    bool follow = false;        // chờ dữ liệu mới thay vì dừng khi hết file
    int poll_ms = 50;           // chu kỳ kiểm tra dữ liệu mới
    int switch_grace_ms = 300;  // có file mới hơn: chờ chừng này mà file cũ không lớn thêm thì chuyển
    double idle_exit_s = 0;     // follow: không có byte mới trong chừng này giây thì kết thúc (0 = không)
    bool start_latest = false;  // thư mục: bỏ các file cũ, bắt đầu từ file mới nhất
    std::string name_filter;    // thư mục: chỉ lấy file có tên chứa chuỗi này (rỗng = mọi file)
};

class FileFollower {
public:
    enum Status {
        kOk,       // đã đọc đủ dữ liệu
        kNewFile,  // vừa mở file mới (kể cả file đầu tiên); chưa đọc gì, gọi lại để đọc từ đầu file đó
        kEnd,      // hết dữ liệu: không follow, hết thời gian chờ, hoặc được yêu cầu dừng
    };

    // stop: cờ dừng dùng chung (có thể nullptr). on_wait: gọi ngay trước mỗi lần ngủ chờ dữ liệu,
    // để luồng gọi đẩy nốt lô dữ liệu đang gom dở đi trước khi chờ.
    FileFollower(std::string path, FollowOptions opt, const std::atomic<bool>* stop = nullptr,
                 std::function<void()> on_wait = {});
    ~FileFollower();
    FileFollower(const FileFollower&) = delete;
    FileFollower& operator=(const FileFollower&) = delete;

    Status read(void* dst, size_t n);        // đọc đúng n byte
    Status read_line(std::string& line);     // một dòng, bỏ '\n' (và '\r')

    const std::string& current_file() const { return cur_path_; }
    uint64_t files_opened() const { return files_opened_; }
    uint64_t bytes_read() const { return bytes_read_; }
    uint64_t truncated_bytes() const { return truncated_; }

private:
    size_t avail() const { return len_ - pos_; }
    long read_chunk();                    // > 0: số byte mới; 0: đang ở cuối file; < 0: lỗi
    Status wait_more();                   // chờ có thêm byte, hoặc chuyển file, hoặc kết thúc
    bool open_file(const std::string& name);
    std::vector<std::string> list_dir() const;
    std::string first_file() const;
    std::string next_file() const;        // file mới hơn file hiện tại, rỗng nếu chưa có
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
    uint64_t files_opened_ = 0, bytes_read_ = 0, truncated_ = 0;
};

// So tên file, phần số so theo giá trị: "cap_2.pcap" < "cap_10.pcap", "cap.pcap" < "cap.pcap1".
bool natural_less(const std::string& a, const std::string& b);

// Một frame trong file pcap. data trỏ vào bộ đệm của reader, hợp lệ tới lần next() sau.
struct PcapFrame {
    double ts = 0;
    uint32_t caplen = 0, wirelen = 0;
    const uint8_t* data = nullptr;
};

// Tách bản ghi từ luồng byte pcap (định dạng libpcap cổ điển, micro- hoặc nano-giây, cả hai thứ tự byte).
// Mỗi file mới phải bắt đầu bằng header pcap 24 byte. Không hỗ trợ pcapng (tcpdump -w mặc định ra pcap).
class PcapStreamReader {
public:
    explicit PcapStreamReader(FileFollower& f) : f_(f) {}
    // false: hết dữ liệu hoặc lỗi (xem error()).
    bool next(PcapFrame& fr);
    const std::string& error() const { return error_; }
    uint64_t files() const { return files_; }

private:
    bool read_global_header();
    FileFollower& f_;
    bool have_header_ = false, swap_ = false, nsec_ = false;
    uint64_t files_ = 0;
    std::vector<uint8_t> pkt_;
    std::string error_;
};

}  // namespace iotguard

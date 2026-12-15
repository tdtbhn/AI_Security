#include "file_follower.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>

#include "pthread_util.h"

namespace iotguard {

namespace {
constexpr size_t kChunk = 1 << 20;          // đọc mỗi lần tối đa 1 MB
constexpr uint32_t kMaxRecord = 1u << 18;   // bản ghi pcap > 256 KB coi là hỏng
}  // namespace

bool natural_less(const std::string& a, const std::string& b) {
    size_t i = 0, j = 0;
    while (i < a.size() && j < b.size()) {
        if (std::isdigit((unsigned char)a[i]) && std::isdigit((unsigned char)b[j])) {
            size_t i2 = i, j2 = j;
            while (i2 < a.size() && a[i2] == '0') ++i2;
            while (j2 < b.size() && b[j2] == '0') ++j2;
            size_t ie = i2, je = j2;
            while (ie < a.size() && std::isdigit((unsigned char)a[ie])) ++ie;
            while (je < b.size() && std::isdigit((unsigned char)b[je])) ++je;
            if (ie - i2 != je - j2) return ie - i2 < je - j2;
            const int c = a.compare(i2, ie - i2, b, j2, je - j2);
            if (c != 0) return c < 0;
            i = ie;
            j = je;
        } else {
            if (a[i] != b[j]) return (unsigned char)a[i] < (unsigned char)b[j];
            ++i;
            ++j;
        }
    }
    return a.size() - i < b.size() - j;
}

FileFollower::FileFollower(std::string path, FollowOptions opt, const std::atomic<bool>* stop,
                           std::function<void()> on_wait)
    : path_(std::move(path)), opt_(std::move(opt)), stop_(stop), on_wait_(std::move(on_wait)) {
    struct stat st;
    is_dir_ = ::stat(path_.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
    buf_.resize(kChunk);
    last_data_ = mono_now();
}

FileFollower::~FileFollower() {
    if (fd_ >= 0) ::close(fd_);
}

std::vector<std::string> FileFollower::list_dir() const {
    std::vector<std::string> names;
    DIR* d = ::opendir(path_.c_str());
    if (!d) return names;
    while (dirent* e = ::readdir(d)) {
        const std::string n = e->d_name;
        if (n.empty() || n[0] == '.') continue;
        if (!opt_.name_filter.empty() && n.find(opt_.name_filter) == std::string::npos) continue;
        struct stat st;
        if (::stat((path_ + "/" + n).c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;
        names.push_back(n);
    }
    ::closedir(d);
    std::sort(names.begin(), names.end(), natural_less);
    return names;
}

std::string FileFollower::first_file() const {
    if (!is_dir_) {
        struct stat st;
        return ::stat(path_.c_str(), &st) == 0 ? path_ : std::string();
    }
    const auto names = list_dir();
    if (names.empty()) return {};
    return opt_.start_latest ? names.back() : names.front();
}

std::string FileFollower::next_file() const {
    if (!is_dir_) return {};
    for (const std::string& n : list_dir())
        if (natural_less(cur_name_, n)) return n;
    return {};
}

bool FileFollower::open_file(const std::string& name) {
    if (fd_ >= 0) ::close(fd_);
    const std::string p = is_dir_ ? path_ + "/" + name : name;
    fd_ = ::open(p.c_str(), O_RDONLY);
    if (fd_ < 0) {
        std::fprintf(stderr, "[follow] không mở được %s: %s\n", p.c_str(), std::strerror(errno));
        return false;
    }
    cur_name_ = name;
    cur_path_ = p;
    pos_ = len_ = 0;
    ++files_opened_;
    last_data_ = mono_now();
    return true;
}

long FileFollower::read_chunk() {
    if (pos_ > 0) {  // dồn phần chưa dùng về đầu bộ đệm
        std::memmove(buf_.data(), buf_.data() + pos_, avail());
        len_ -= pos_;
        pos_ = 0;
    }
    if (len_ == buf_.size()) buf_.resize(buf_.size() * 2);
    for (;;) {
        const ssize_t n = ::read(fd_, buf_.data() + len_, buf_.size() - len_);
        if (n < 0 && errno == EINTR) continue;
        if (n > 0) {
            len_ += size_t(n);
            bytes_read_ += uint64_t(n);
            last_data_ = mono_now();
        }
        return long(n);
    }
}

FileFollower::Status FileFollower::wait_more() {
    for (;;) {
        if (stopped()) return kEnd;
        if (fd_ < 0) {  // chưa có file nào
            const std::string f = first_file();
            if (!f.empty() && open_file(f)) return kNewFile;
            if (!opt_.follow) return kEnd;
        } else {
            const long n = read_chunk();
            if (n > 0) return kOk;
            if (n < 0) {
                std::fprintf(stderr, "[follow] lỗi đọc %s: %s\n", cur_path_.c_str(), std::strerror(errno));
                return kEnd;
            }
            const std::string nxt = next_file();
            if (!nxt.empty()) {
                if (opt_.follow) {  // người ghi có thể vừa chuyển file: cho file cũ một chút thời gian ghi nốt
                    sleep_ms(opt_.switch_grace_ms);
                    if (read_chunk() > 0) return kOk;
                }
                truncated_ += avail();
                if (open_file(nxt)) return kNewFile;
                return kEnd;
            }
            if (!opt_.follow) return kEnd;
        }
        if (opt_.idle_exit_s > 0 && mono_now() - last_data_ >= opt_.idle_exit_s) return kEnd;
        if (on_wait_) on_wait_();
        sleep_ms(opt_.poll_ms);
    }
}

FileFollower::Status FileFollower::read(void* dst, size_t n) {
    while (fd_ < 0 || avail() < n) {
        if (fd_ >= 0 && buf_.size() < n) buf_.resize(n);
        const Status s = wait_more();
        if (s == kOk) continue;
        if (s == kEnd && avail()) truncated_ += avail(), pos_ = len_;
        return s;
    }
    std::memcpy(dst, buf_.data() + pos_, n);
    pos_ += n;
    return kOk;
}

FileFollower::Status FileFollower::read_line(std::string& line) {
    size_t scanned = 0;
    for (;;) {
        if (fd_ >= 0) {
            const char* b = buf_.data() + pos_;
            const void* nl = std::memchr(b + scanned, '\n', avail() - scanned);
            if (nl) {
                size_t len = size_t(static_cast<const char*>(nl) - b);
                line.assign(b, len);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                pos_ += len + 1;
                return kOk;
            }
            scanned = avail();
        }
        const Status s = wait_more();
        if (s == kOk) continue;
        if (s == kEnd && avail()) {  // dòng cuối không có '\n'
            line.assign(buf_.data() + pos_, avail());
            pos_ = len_;
            return kOk;
        }
        return s;  // kNewFile: phần dòng dở của file cũ đã bị bỏ trong wait_more()
    }
}

// ---------------------------------------------------------------------------------------------
static uint32_t rd32(const uint8_t* p, bool swap) {
    uint32_t v;
    std::memcpy(&v, p, 4);
    return swap ? __builtin_bswap32(v) : v;
}

bool PcapStreamReader::read_global_header() {
    uint8_t h[24];
    for (;;) {
        const FileFollower::Status s = f_.read(h, sizeof(h));
        if (s == FileFollower::kNewFile) continue;
        if (s == FileFollower::kEnd) return false;
        break;
    }
    uint32_t magic;
    std::memcpy(&magic, h, 4);
    switch (magic) {
        case 0xa1b2c3d4: swap_ = false; nsec_ = false; break;
        case 0xd4c3b2a1: swap_ = true;  nsec_ = false; break;
        case 0xa1b23c4d: swap_ = false; nsec_ = true;  break;
        case 0x4d3cb2a1: swap_ = true;  nsec_ = true;  break;
        case 0x0a0d0d0a:
            error_ = f_.current_file() + ": là pcapng, cần pcap thường (tcpdump -w, hoặc editcap -F pcap)";
            return false;
        default:
            error_ = f_.current_file() + ": không phải file pcap";
            return false;
    }
    const uint32_t linktype = rd32(h + 20, swap_) & 0x0FFFFFFF;
    if (linktype != 1) {
        error_ = f_.current_file() + ": chỉ hỗ trợ link-type Ethernet (1), file có " + std::to_string(linktype);
        return false;
    }
    have_header_ = true;
    ++files_;
    return true;
}

bool PcapStreamReader::next(PcapFrame& fr) {
    for (;;) {
        if (!have_header_ && !read_global_header()) return false;
        uint8_t rh[16];
        FileFollower::Status s = f_.read(rh, sizeof(rh));
        if (s == FileFollower::kNewFile) { have_header_ = false; continue; }
        if (s == FileFollower::kEnd) return false;
        const uint32_t sec = rd32(rh, swap_), frac = rd32(rh + 4, swap_);
        const uint32_t incl = rd32(rh + 8, swap_), orig = rd32(rh + 12, swap_);
        if (incl > kMaxRecord) {
            error_ = f_.current_file() + ": bản ghi dài " + std::to_string(incl) + " byte, file hỏng";
            return false;
        }
        if (pkt_.size() < incl) pkt_.resize(incl);
        s = f_.read(pkt_.data(), incl);
        if (s == FileFollower::kNewFile) { have_header_ = false; continue; }
        if (s == FileFollower::kEnd) return false;
        fr.ts = double(sec) + double(frac) * (nsec_ ? 1e-9 : 1e-6);
        fr.caplen = incl;
        fr.wirelen = orig;
        fr.data = pkt_.data();
        return true;
    }
}

}  // namespace iotguard

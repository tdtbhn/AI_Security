/**
 * @file threading.h
 * @brief Công cụ đa luồng: lớp bọc mỏng quanh pthread, hàng đợi giữa các luồng, và chờ Ctrl+C.
 *
 * Dùng thẳng API POSIX (pthread_create, pthread_mutex_t, pthread_cond_t). Các lớp chỉ lo
 * khởi tạo/giải phóng đúng lúc (RAII) để không rò tài nguyên khi hàm thoát giữa chừng.
 */
#pragma once

#include <pthread.h>
#include <signal.h>

#include <cstddef>
#include <deque>
#include <functional>
#include <string>
#include <utility>

namespace iotguard {

// ------ Mutex, condition variable, luồng, đồng hồ -----------------------------------------------------------

/** @brief Mutex thường (không đệ quy): cùng một luồng khóa hai lần sẽ tự treo. */
class Mutex {
public:
    /** @brief Khởi tạo mutex ở trạng thái mở. */
    Mutex() { pthread_mutex_init(&m_, nullptr); }
    /** @brief Giải phóng mutex; lúc này không luồng nào được giữ nó. */
    ~Mutex() { pthread_mutex_destroy(&m_); }
    Mutex(const Mutex&) = delete;
    Mutex& operator=(const Mutex&) = delete;
    /** @brief Khóa, chờ nếu luồng khác đang giữ. Nên dùng LockGuard thay vì gọi trực tiếp. */
    void lock() { pthread_mutex_lock(&m_); }
    /** @brief Mở khóa; phải do chính luồng đã khóa gọi. */
    void unlock() { pthread_mutex_unlock(&m_); }
    /** @brief Mutex pthread bên trong, để dùng với CondVar. @return Con trỏ tới đối tượng bên trong. */
    pthread_mutex_t* native() { return &m_; }

private:
    pthread_mutex_t m_;
};

/** @brief Giữ khóa một Mutex trong phạm vi khối lệnh: khóa khi tạo, mở khi ra khỏi khối. */
class LockGuard {
public:
    /**
     * @brief Khóa mutex, chờ nếu luồng khác đang giữ.
     * @param[in,out] m Mutex cần khóa; phải sống lâu hơn đối tượng này.
     */
    explicit LockGuard(Mutex& m) : m_(m) { m_.lock(); }
    /** @brief Mở khóa mutex. */
    ~LockGuard() { m_.unlock(); }
    LockGuard(const LockGuard&) = delete;
    LockGuard& operator=(const LockGuard&) = delete;

private:
    Mutex& m_;
};

/**
 * @brief Condition variable dùng đồng hồ CLOCK_MONOTONIC, để chờ có hạn không bị ảnh hưởng khi đổi giờ hệ thống.
 *
 * Có thể thức dậy dù chưa ai báo, nên nơi gọi phải kiểm tra lại điều kiện trong vòng lặp.
 */
class CondVar {
public:
    /** @brief Khởi tạo với đồng hồ CLOCK_MONOTONIC. */
    CondVar();
    /** @brief Giải phóng condition variable; lúc này không luồng nào được chờ trên nó. */
    ~CondVar() { pthread_cond_destroy(&c_); }
    CondVar(const CondVar&) = delete;
    CondVar& operator=(const CondVar&) = delete;
    /**
     * @brief Chờ không có hạn tới khi được đánh thức.
     * @param[in,out] m Mutex mà luồng gọi đang giữ; được mở trong lúc chờ và khóa lại trước khi trả về.
     */
    void wait(Mutex& m) { pthread_cond_wait(&c_, m.native()); }
    /**
     * @brief Chờ có hạn tới khi được đánh thức.
     * @param[in,out] m Mutex mà luồng gọi đang giữ; được mở trong lúc chờ và khóa lại trước khi trả về.
     * @param[in] timeout_ms Thời gian chờ tối đa (mili giây), không âm.
     * @return false nếu hết thời gian chờ, true nếu được đánh thức trước đó.
     */
    bool wait_for(Mutex& m, int timeout_ms);
    /** @brief Đánh thức ít nhất một luồng đang chờ (nếu có). */
    void signal() { pthread_cond_signal(&c_); }
    /** @brief Đánh thức mọi luồng đang chờ. */
    void broadcast() { pthread_cond_broadcast(&c_); }

private:
    pthread_cond_t c_;
};

/** @brief Một luồng pthread chạy một hàm. Không sao chép, không di chuyển được (pthread giữ con trỏ tới đối tượng). */
class Thread {
public:
    Thread() = default;
    /** @brief Chờ luồng kết thúc (nếu đã chạy); không tự ra lệnh cho luồng dừng. */
    ~Thread() { join(); }
    Thread(const Thread&) = delete;
    Thread& operator=(const Thread&) = delete;
    /**
     * @brief Tạo luồng mới và chạy fn trên đó.
     * @param[in] name Tên luồng hiện trong `top -H`, gdb; chỉ dùng 15 ký tự đầu (giới hạn của Linux).
     * @param[in] fn Hàm cần chạy; được giữ trong đối tượng tới khi luồng xong.
     * @return false nếu đối tượng đang có luồng chưa join(), hoặc pthread_create() lỗi (lý do in ra stderr).
     */
    bool start(const std::string& name, std::function<void()> fn);
    /** @brief Chờ luồng kết thúc; trả về ngay nếu chưa start() hoặc đã join(). */
    void join();

private:
    /**
     * @brief Hàm C mà pthread_create() gọi trên luồng mới; chuyển tiếp sang fn_.
     * @param[in] self Con trỏ tới Thread đang chạy.
     * @return Luôn là nullptr.
     */
    static void* trampoline(void* self);
    pthread_t tid_{};
    bool started_ = false;
    std::string name_;
    std::function<void()> fn_;
};

/** @brief Đọc đồng hồ CLOCK_MONOTONIC (không đổi khi chỉnh giờ hệ thống). @return Thời điểm hiện tại, giây. */
double mono_now();
/**
 * @brief Ngủ đủ thời gian yêu cầu, kể cả khi bị tín hiệu ngắt giữa chừng.
 * @param[in] ms Thời gian ngủ (mili giây).
 */
void sleep_ms(int ms);

// ------ Hàng đợi giữa các luồng -----------------------------------------------------------------------------

/**
 * @brief Hàng đợi FIFO có giới hạn số phần tử; mọi hàm gọi được từ nhiều luồng.
 *
 * Bên đẩy phải chờ khi hàng đợi đầy, nên luồng đọc file không chạy quá xa luồng xử lý. Sau close(), bên lấy
 * vẫn nhận hết các phần tử còn lại rồi mới được báo kết thúc.
 *
 * @tparam T Kiểu phần tử; phải di chuyển (move) được.
 */
template <class T>
class BlockingQueue {
public:
    /** @brief Kết quả của pop(): lấy được phần tử, hết thời gian chờ, hoặc hàng đợi đã đóng và đã rỗng. */
    enum PopResult { kItem = 1, kTimeout = 0, kClosed = -1 };

    /**
     * @brief Tạo hàng đợi rỗng, đang mở.
     * @param[in] capacity Số phần tử tối đa; 0 được coi là 1.
     */
    explicit BlockingQueue(size_t capacity) : cap_(capacity ? capacity : 1) {}

    /**
     * @brief Thêm một phần tử vào cuối, chờ nếu hàng đợi đang đầy.
     * @param[in] v Phần tử cần thêm.
     * @return true nếu đã thêm; false nếu hàng đợi đã đóng (kể cả đóng trong lúc chờ), phần tử bị bỏ.
     */
    bool push(T v) {
        LockGuard g(m_);
        while (q_.size() >= cap_ && !closed_) not_full_.wait(m_);
        if (closed_) return false;
        q_.push_back(std::move(v));
        not_empty_.signal();
        return true;
    }

    /**
     * @brief Lấy phần tử đầu hàng, chờ nếu hàng đợi đang rỗng.
     * @param[out] out Nhận phần tử lấy ra; chỉ thay đổi khi trả về kItem.
     * @param[in] timeout_ms Thời gian chờ tối đa (mili giây); < 0: chờ tới khi có phần tử hoặc hàng đợi đóng.
     * @return kItem nếu lấy được; kTimeout nếu hết thời gian chờ; kClosed nếu hàng đợi đã đóng và không còn
     *         phần tử nào.
     */
    PopResult pop(T& out, int timeout_ms = -1) {
        LockGuard g(m_);
        while (q_.empty() && !closed_) {
            if (timeout_ms < 0) not_empty_.wait(m_);
            else if (!not_empty_.wait_for(m_, timeout_ms) && q_.empty()) return closed_ ? kClosed : kTimeout;
        }
        if (q_.empty()) return kClosed;
        out = std::move(q_.front());
        q_.pop_front();
        not_full_.signal();
        return kItem;
    }

    /** @brief Đóng hàng đợi: đánh thức mọi luồng đang chờ, từ đó push() luôn trả về false. */
    void close() {
        LockGuard g(m_);
        closed_ = true;
        not_empty_.broadcast();
        not_full_.broadcast();
    }

private:
    Mutex m_;
    CondVar not_empty_, not_full_;
    std::deque<T> q_;
    const size_t cap_;
    bool closed_ = false;
};

// ------ Ctrl+C ----------------------------------------------------------------------------------------------

/**
 * @brief Chờ yêu cầu dừng từ người dùng (Ctrl+C) hoặc từ hệ thống (SIGTERM).
 *
 * Hai tín hiệu này bị chặn ở mọi luồng (các luồng tạo sau kế thừa mặt nạ) và chỉ luồng chính nhận,
 * bằng sigtimedwait: không có hàm xử lý tín hiệu chạy chen vào giữa luồng khác.
 */
class StopSignal {
public:
    /**
     * @brief Chặn SIGINT và SIGTERM ở luồng gọi.
     * @warning Phải tạo trên luồng chính, trước khi tạo các luồng khác, để chúng kế thừa mặt nạ tín hiệu.
     */
    StopSignal();
    /**
     * @brief Chờ một trong hai tín hiệu. Lần đầu in thông báo đang dừng ra stderr; lần 2 thoát ngay với mã 130.
     * @param[in] timeout_ms Thời gian chờ tối đa (mili giây).
     * @return true khi nhận tín hiệu lần đầu; false nếu hết thời gian chờ.
     */
    bool wait(int timeout_ms);

private:
    sigset_t sigs_;
    bool stopping_ = false;
};

}  // namespace iotguard

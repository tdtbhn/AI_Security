// Lớp bọc mỏng quanh pthread: mutex, condition variable, luồng.
//
// Dùng thẳng API POSIX (pthread_create, pthread_mutex_t, pthread_cond_t). Các lớp chỉ lo
// khởi tạo/giải phóng đúng lúc (RAII) để không rò tài nguyên khi hàm thoát giữa chừng.
#pragma once
#include <pthread.h>

#include <functional>
#include <string>

namespace iotguard {

class Mutex {
public:
    Mutex() { pthread_mutex_init(&m_, nullptr); }
    ~Mutex() { pthread_mutex_destroy(&m_); }
    Mutex(const Mutex&) = delete;
    Mutex& operator=(const Mutex&) = delete;
    void lock() { pthread_mutex_lock(&m_); }
    void unlock() { pthread_mutex_unlock(&m_); }
    pthread_mutex_t* native() { return &m_; }

private:
    pthread_mutex_t m_;
};

class LockGuard {
public:
    explicit LockGuard(Mutex& m) : m_(m) { m_.lock(); }
    ~LockGuard() { m_.unlock(); }
    LockGuard(const LockGuard&) = delete;
    LockGuard& operator=(const LockGuard&) = delete;

private:
    Mutex& m_;
};

// Condition variable dùng đồng hồ CLOCK_MONOTONIC, để chờ có hạn không bị ảnh hưởng khi đổi giờ hệ thống.
class CondVar {
public:
    CondVar();
    ~CondVar() { pthread_cond_destroy(&c_); }
    CondVar(const CondVar&) = delete;
    CondVar& operator=(const CondVar&) = delete;
    void wait(Mutex& m) { pthread_cond_wait(&c_, m.native()); }
    // Trả về false nếu hết thời gian chờ.
    bool wait_for(Mutex& m, int timeout_ms);
    void signal() { pthread_cond_signal(&c_); }
    void broadcast() { pthread_cond_broadcast(&c_); }

private:
    pthread_cond_t c_;
};

// Một luồng pthread chạy một hàm. Không sao chép, không di chuyển được (pthread giữ con trỏ tới đối tượng).
class Thread {
public:
    Thread() = default;
    ~Thread() { join(); }
    Thread(const Thread&) = delete;
    Thread& operator=(const Thread&) = delete;
    // name: tên luồng (tối đa 15 ký tự) hiện trong top -H, gdb.
    bool start(const std::string& name, std::function<void()> fn);
    void join();
    bool started() const { return started_; }

private:
    static void* trampoline(void* self);
    pthread_t tid_{};
    bool started_ = false;
    std::string name_;
    std::function<void()> fn_;
};

double mono_now();       // giây, CLOCK_MONOTONIC
void sleep_ms(int ms);

}  // namespace iotguard

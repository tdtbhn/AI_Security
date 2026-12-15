// Hàng đợi có giới hạn giữa các luồng (pthread mutex + 2 condition variable).
//
//   push(): chờ khi đầy (giữ cho luồng đọc file không chạy quá xa luồng xử lý); false nếu đã close().
//   pop():  chờ khi rỗng; vẫn trả hết phần tử còn lại sau close(), rồi mới báo kết thúc.
#pragma once
#include <cstddef>
#include <deque>
#include <utility>

#include "pthread_util.h"

namespace iotguard {

template <class T>
class BlockingQueue {
public:
    enum PopResult { kItem = 1, kTimeout = 0, kClosed = -1 };

    explicit BlockingQueue(size_t capacity) : cap_(capacity ? capacity : 1) {}

    bool push(T v) {
        LockGuard g(m_);
        while (q_.size() >= cap_ && !closed_) not_full_.wait(m_);
        if (closed_) return false;
        q_.push_back(std::move(v));
        not_empty_.signal();
        return true;
    }

    // timeout_ms < 0: chờ tới khi có phần tử hoặc hàng đợi đóng.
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

    void close() {
        LockGuard g(m_);
        closed_ = true;
        not_empty_.broadcast();
        not_full_.broadcast();
    }

    size_t size() { LockGuard g(m_); return q_.size(); }

private:
    Mutex m_;
    CondVar not_empty_, not_full_;
    std::deque<T> q_;
    const size_t cap_;
    bool closed_ = false;
};

}  // namespace iotguard

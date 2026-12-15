#include "pthread_util.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace iotguard {

CondVar::CondVar() {
    pthread_condattr_t a;
    pthread_condattr_init(&a);
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    pthread_cond_init(&c_, &a);
    pthread_condattr_destroy(&a);
}

bool CondVar::wait_for(Mutex& m, int timeout_ms) {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += long(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    return pthread_cond_timedwait(&c_, m.native(), &ts) != ETIMEDOUT;
}

void* Thread::trampoline(void* self) {
    static_cast<Thread*>(self)->fn_();
    return nullptr;
}

bool Thread::start(const std::string& name, std::function<void()> fn) {
    if (started_) return false;
    name_ = name;
    fn_ = std::move(fn);
    const int rc = pthread_create(&tid_, nullptr, &Thread::trampoline, this);
    if (rc != 0) {
        std::fprintf(stderr, "pthread_create(%s): %s\n", name.c_str(), std::strerror(rc));
        return false;
    }
    started_ = true;
#if defined(__linux__)
    pthread_setname_np(tid_, name_.substr(0, 15).c_str());
#endif
    return true;
}

void Thread::join() {
    if (!started_) return;
    pthread_join(tid_, nullptr);
    started_ = false;
}

double mono_now() {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return double(ts.tv_sec) + double(ts.tv_nsec) * 1e-9;
}

void sleep_ms(int ms) {
    timespec ts{ms / 1000, long(ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

}  // namespace iotguard

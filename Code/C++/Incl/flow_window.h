// Số gói ra/vào của một luồng UDP trong kWindow nhịp gần nhất, để biết luồng có gần như một chiều không.
// Một nhịp là một bản chụp conntrack (khoảng 1 giây), hoặc một giây khi đếm từ pcap.
//
// Khác với cờ [UNREPLIED]: cờ này mất ngay khi có MỘT gói trả lời, còn tỷ lệ thì không. Vì vậy flood vào
// một máy chủ thỉnh thoảng có trả lời vẫn được đếm, trong khi stream camera, video, họp trực tuyến thì không.
#pragma once

#include <array>
#include <cstdint>

namespace iotguard {

class FlowWindow {
public:
    static constexpr int kWindow = 10;
    static constexpr uint64_t kMaxReplyInv = 10;  // một chiều: gói vào < 1/10 gói ra

    // tick phải không giảm giữa các lần gọi.
    void add(int64_t tick, uint64_t out, uint64_t in) {
        if (tick - last_ >= kWindow) {
            out_.fill(0);
            in_.fill(0);
        } else {
            for (int64_t t = last_ + 1; t <= tick; ++t) out_[t % kWindow] = in_[t % kWindow] = 0;
        }
        last_ = tick;
        out_[tick % kWindow] += out;
        in_[tick % kWindow] += in;
    }
    // Gọi sau add() của nhịp hiện tại.
    bool one_way() const {
        uint64_t o = 0, i = 0;
        for (int k = 0; k < kWindow; ++k) {
            o += out_[k];
            i += in_[k];
        }
        return i * kMaxReplyInv < o;
    }
    int64_t last() const { return last_; }

private:
    int64_t last_ = -kWindow;
    std::array<uint64_t, kWindow> out_{}, in_{};
};

}  // namespace iotguard

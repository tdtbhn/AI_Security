#include "detector.h"

#include <algorithm>
#include <chrono>
#include <cstring>

namespace iotguard
{

    const char *const kClassNames[kNumClasses] = {"normal", "syn", "icmp", "udp"};

    Detector::Detector(TfliteModel &model, DetectorConfig cfg)
        : model_(model), cfg_(cfg), L_(std::max(model.T(), model.T_ct())) {}

    const std::vector<Prediction> &Detector::process_second(int64_t sec, const std::vector<DeviceSecond> &rows)
    {
        const int F = kNumPcapFeatures, Fc = kNumCtFeatures;
        const int T = model_.T(), Tc = model_.T_ct();
        out_.clear();
        batch_hist_.clear();
        batch_pcap_.clear();
        batch_ct_.clear();

        for (const DeviceSecond &r : rows)
        {
            History &h = hist_[mac_key(r.mac)];
            if (h.pcap.empty())
            {
                h.pcap.assign(size_t(L_) * F, 0.f);
                h.ct.assign(size_t(L_) * Fc, 0.f);
            }
            if (r.sec != h.last_sec + 1)
            { // có khoảng trống: bắt đầu lại, giống "không vắt cửa sổ qua khoảng trống"
                h.filled = 0;
                h.run = 0;
                h.alarm = false;
            }
            h.last_sec = r.sec;
            // Dịch bộ đệm lên một giây rồi ghi giây mới vào dòng cuối
            std::memmove(h.pcap.data(), h.pcap.data() + F, sizeof(float) * F * (L_ - 1));
            std::memmove(h.ct.data(), h.ct.data() + Fc, sizeof(float) * Fc * (L_ - 1));
            compute_features(r.c, h.pcap.data() + size_t(L_ - 1) * F, h.ct.data() + size_t(L_ - 1) * Fc);
            h.filled = std::min(h.filled + 1, L_);
            if (h.filled < L_)
                continue;

            batch_pcap_.insert(batch_pcap_.end(), h.pcap.end() - size_t(T) * F, h.pcap.end());
            batch_ct_.insert(batch_ct_.end(), h.ct.end() - size_t(Tc) * Fc, h.ct.end());
            batch_hist_.push_back(&h);
            Prediction p;
            p.mac = r.mac;
            p.sec = r.sec;
            out_.push_back(p);
        }

        // Dọn thiết bị đã biến mất khỏi bộ trích đặc trưng
        if (sec % 64 == 0)
        {
            for (auto it = hist_.begin(); it != hist_.end();)
                it = it->second.last_sec < sec - 1 ? hist_.erase(it) : std::next(it);
        }

        const int n = static_cast<int>(out_.size());
        if (n == 0)
            return out_;
        batch_prob_.resize(size_t(n) * model_.num_classes());
        const auto t0 = std::chrono::steady_clock::now();
        ok_ = model_.predict(n, batch_pcap_.data(), batch_ct_.data(), batch_prob_.data()) && ok_;
        infer_ms_ += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        n_windows_ += n;
        n_batches_ += 1;

        for (int i = 0; i < n; ++i)
        {
            Prediction &p = out_[i];
            History &h = *batch_hist_[i];
            const float *pr = batch_prob_.data() + size_t(i) * model_.num_classes();
            for (int k = 0; k < kNumClasses && k < model_.num_classes(); ++k)
                p.prob[k] = pr[k];
            p.cls = int(std::max_element(p.prob.begin(), p.prob.end()) - p.prob.begin());
            h.run = p.cls != 0 ? h.run + 1 : 0;
            const bool was = h.alarm;
            h.alarm = h.run >= cfg_.alarm_k;
            p.run = h.run;
            p.alarm = h.alarm;
            p.alarm_start = h.alarm && !was;
            p.alarm_end = was && !h.alarm;
        }
        return out_;
    }

} // namespace iotguard

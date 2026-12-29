#include "detector.h"

#include <algorithm>
#include <chrono>
#include <cstring>

namespace iotguard
{

    const char *const kClassNames[kNumClasses] = {"normal", "syn", "icmp", "udp", "ping_sweep",
                                                 "scan_syn", "scan_connect", "scan_udp", "brute"};

    // Lớp đại diện cho nhóm của một lớp: ba lớp flood chung một nhóm, bốn lớp quét chung một nhóm.
    static int group_of(int cls)
    {
        if (cls >= kFirstScan && cls <= kLastScan)
            return kFirstScan;
        return cls >= 1 && cls < kFirstScan ? 1 : cls;
    }

    Detector::Detector(Model &model, DetectorConfig cfg)
        : model_(model), cfg_(cfg), L_(std::max(model.T(), model.T_ct())) {}

    bool Detector::supports(const Model &model)
    {
        // v5: 25 đặc trưng pcap, 9 lớp. v3, v4 (20 đặc trưng, 5 lớp) và v1, v2 (16 đặc trưng, 4 lớp) vẫn chạy được.
        const bool v5 = model.F() == kNumPcapFeatures && model.num_classes() == kNumClasses;
        const bool v4 = model.F() == kNumPcapFeaturesV4 && model.num_classes() == kNumClassesV4;
        const bool v2 = model.F() == kNumPcapFeaturesV2 && model.num_classes() == kNumClassesV2;
        const bool ct_ok = model.F_ct() == kNumCtFeatures || (v2 && model.F_ct() == kNumCtFeaturesV1);
        return (v5 || v4 || v2) && ct_ok;
    }

    // Chép các cột đầu mà mô hình nhận (mô hình cũ nhận ít đặc trưng hơn) của `rows` giây cuối.
    static void append_window(std::vector<float> &batch, const std::vector<float> &hist, int rows, int cols, int used)
    {
        for (auto row = hist.end() - size_t(rows) * cols; row != hist.end(); row += cols)
            batch.insert(batch.end(), row, row + used);
    }

    const std::vector<Prediction> &Detector::process_second(int64_t sec, const std::vector<DeviceSecond> &rows)
    {
        const int F = kNumPcapFeatures, Fc = kNumCtFeatures;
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
                h.run = h.cls = h.cls_run = h.group_run = h.alarm_cls = 0;
            }
            h.last_sec = r.sec;
            // Dịch bộ đệm lên một giây rồi ghi giây mới vào dòng cuối
            std::memmove(h.pcap.data(), h.pcap.data() + F, sizeof(float) * F * (L_ - 1));
            std::memmove(h.ct.data(), h.ct.data() + Fc, sizeof(float) * Fc * (L_ - 1));
            compute_features(r.c, h.pcap.data() + size_t(L_ - 1) * F, h.ct.data() + size_t(L_ - 1) * Fc);
            // Cùng thứ tự với kClassNames, quét và brute để 0.
            // UDP lấy từ conntrack vì router có thể offload luồng khỏi pcap
            h.flood[size_t(r.sec % kRateSeconds)] = {0, r.c.syn_out, r.c.icmp_echo_out, r.c.ct_udp_oneway_pkts};
            h.filled = std::min(h.filled + 1, L_);
            if (h.filled < L_)
                continue;

            append_window(batch_pcap_, h.pcap, model_.T(), F, model_.F());
            append_window(batch_ct_, h.ct, model_.T_ct(), Fc, model_.F_ct());
            batch_hist_.push_back(&h);
            Prediction p;
            p.mac = r.mac;
            p.ip = r.ip;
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
        if (!model_.predict(n, batch_pcap_.data(), batch_ct_.data(), batch_prob_.data()))
        {
            // Không biết giây này có tấn công hay không: không bật, không tắt cảnh báo nào, và đếm lại k giây từ đầu
            n_failures_ += 1;
            for (int i = 0; i < n; ++i)
            {
                History &h = *batch_hist_[i];
                h.run = h.cls_run = h.group_run = 0;
                out_[i].alarm = h.alarm_cls != 0;
            }
            return out_;
        }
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
            h.cls_run = p.cls == h.cls ? h.cls_run + 1 : 1;
            h.group_run = group_of(p.cls) == group_of(h.cls) ? h.group_run + 1 : 1;
            h.cls = p.cls;
            for (const auto &s : h.flood)
                p.pps += double(s[p.cls]) / kRateSeconds;

            const int was = h.alarm_cls;
            const bool steady = h.cls_run >= cfg_.alarm_k;
            bool fire = p.cls != 0 && p.cls != was && h.run >= cfg_.alarm_k;
            if (was != 0)
                fire = fire && steady; // đổi loại: cần đủ k giây cùng lớp
            if (p.cls >= kFirstScan)
                fire = fire && h.group_run >= cfg_.alarm_k; // quét, brute: k giây cùng nhóm, không xét tốc độ
            else
                fire = fire && p.pps >= cfg_.min_pps;
            if (p.cls == 0)
                h.alarm_cls = 0;
            else if (fire)
                h.alarm_cls = p.cls;
            p.run = h.run;
            p.alarm = h.alarm_cls != 0;
            p.alarm_start = p.alarm && h.alarm_cls != was;
            p.alarm_end = was != 0 && !p.alarm;
        }
        return out_;
    }

} // namespace iotguard

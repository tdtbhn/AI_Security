#include "aggregator.h"

#include <algorithm>
#include <cmath>
#include <utility>

#include "threading.h"

namespace iotguard {

// ------ Gán số liệu conntrack vào từng giây -----------------------------------------------------------------

bool CtTimeline::add(const CtSnapshot& s) {
    if (s.is_arp) {
        for (const auto& kv : s.arp) arp_[kv.first] = kv.second;
        return true;
    }
    bool late = false;
    const int64_t end = int64_t(std::floor(s.ts)) - 1;  // giây cuối cùng bản chụp bao phủ
    if (!s.baseline) {
        int64_t start = std::min(int64_t(std::floor(s.prev_ts)), end);
        constexpr int64_t kMaxSpread = 60;  // mất conntrack lâu hơn: chỉ chia cho 60 giây cuối
        start = std::max(start, end - kMaxSpread + 1);
        const uint32_t g = uint32_t(end - start + 1);
        for (int64_t sec = start; sec <= end; ++sec) {
            if (sec <= released_) { late = true; continue; }
            CtMap& dst = by_sec_[sec];
            const uint32_t k = uint32_t(sec - start);
            for (const auto& kv : s.counters) {
                const CtCounters& c = kv.second;
                CtCounters& d = dst[kv.first];
                d.unrep_pkts += c.unrep_pkts / g + (k < c.unrep_pkts % g ? 1 : 0);
                d.top1_pkts += c.top1_pkts / g + (k < c.top1_pkts % g ? 1 : 0);
                d.oneway_pkts += c.oneway_pkts / g + (k < c.oneway_pkts % g ? 1 : 0);
                d.out_pkts += c.out_pkts / g + (k < c.out_pkts % g ? 1 : 0);
                d.in_pkts += c.in_pkts / g + (k < c.in_pkts % g ? 1 : 0);
                d.unrep_flows = std::max(d.unrep_flows, c.unrep_flows);
                if (k == 0) d.new_flows += c.new_flows;
            }
        }
        for (const auto& kv : s.counters)
            if (kv.second.out_pkts || kv.second.new_flows) touch_at_[end].push_back(kv.first);
    }
    watermark_ = std::max(watermark_, end);
    return !late;
}

bool CtTimeline::mac_of(uint32_t ip, const FeatureExtractor& ex, Mac& m) const {
    auto it = ex.ip_to_mac().find(ip);  // IP học từ gói đáng tin hơn ARP
    if (it != ex.ip_to_mac().end()) { m = it->second; return true; }
    auto a = arp_.find(ip);
    if (a != arp_.end()) { m = a->second; return true; }
    return false;
}

void CtTimeline::fill(int64_t sec, const FeatureExtractor& ex, std::vector<DeviceSecond>& rows) const {
    std::unordered_map<uint64_t, const CtCounters*> by_mac;
    for (const auto& kv : by_sec_.at(sec)) {
        Mac m;
        if (mac_of(kv.first, ex, m)) by_mac[mac_key(m)] = &kv.second;
    }
    const CtCounters zero{};
    for (DeviceSecond& d : rows) {
        auto it = by_mac.find(mac_key(d.mac));
        const CtCounters& c = it == by_mac.end() ? zero : *it->second;
        d.c.ct_udp_unrep_pkts = c.unrep_pkts;
        d.c.ct_udp_unrep_flows = c.unrep_flows;
        d.c.ct_udp_top1_pkts = c.top1_pkts;
        d.c.ct_udp_new_flows = c.new_flows;
        d.c.ct_udp_oneway_pkts = c.oneway_pkts;
        d.c.ct_udp_out_pkts = c.out_pkts;
        d.c.ct_udp_in_pkts = c.in_pkts;
    }
}

void CtTimeline::release(int64_t sec) {
    released_ = sec;
    while (!by_sec_.empty() && by_sec_.begin()->first <= sec) by_sec_.erase(by_sec_.begin());
}

void CtTimeline::apply_touches(int64_t upto, FeatureExtractor& ex) {
    while (!touch_at_.empty() && touch_at_.begin()->first <= upto) {
        for (uint32_t ip : touch_at_.begin()->second) {
            Mac m;
            if (mac_of(ip, ex, m)) ex.touch_device(m, ip, touch_at_.begin()->first);
        }
        touch_at_.erase(touch_at_.begin());
    }
}

// ------ T3: đóng từng giây ----------------------------------------------------------------------------------

namespace {

enum class CtSource : uint8_t {
    kPcap,          // không dùng log conntrack: ct_* đếm từ gói UDP trong pcap
    kConntrack,     // ct_* lấy từ log conntrack
    kPcapFallback,  // có dùng log conntrack nhưng giây này không có số liệu: dùng số đếm từ pcap
};

class Aggregator {
public:
    Aggregator(const PipelineConfig& cfg, InQueue& in, InQueue& ct_in, RowsQueue& out, PipelineStatus& st)
        : cfg_(cfg), in_(in), ct_in_(ct_in), out_(out), st_(st), use_ct_(cfg.use_ct()),
          in_order_(use_ct_ && !cfg.follow), ex_(cfg.ex), ct_end_(!use_ct_) {}

    void run() {
        for (;;) {
            InMsg m;
            const auto rc = in_.pop(m, 200);
            if (rc == InQueue::kClosed) break;
            if (rc == InQueue::kItem) handle(m);
            advance_when_idle();
            release(false);
            st_.devices.store(ex_.num_devices(), std::memory_order_relaxed);
            if (pcap_end_ && ct_end_) break;
        }
        release(true);
        out_.close();
    }

private:
    struct Pending {
        std::vector<DeviceSecond> rows;
        double since = 0;  // đồng hồ máy lúc giây này đóng phía pcap
    };

    void handle(const InMsg& m) {
        switch (m.kind) {
            case InMsg::kPackets:
                on_packets(m.pkts);
                break;
            case InMsg::kCt:
                if (!ct_.add(m.ct)) st_.ct_late.fetch_add(1, std::memory_order_relaxed);
                break;
            case InMsg::kPcapEnd:
                pcap_end_ = true;
                read_ct_until(INT64_MAX);  // đọc tới hết log
                if (ex_.current_sec() != INT64_MIN) {
                    ct_.apply_touches(ex_.current_sec(), ex_);
                    ex_.flush(emit_);
                }
                break;
            case InMsg::kCtEnd:
                ct_end_ = true;
                break;
        }
    }

    // Đọc file đã thu: lấy conntrack tới khi nó bao phủ giây sec (hoặc hết log). Số phần tử lấy ra chỉ phụ
    // thuộc dữ liệu, nên thứ tự xử lý không phụ thuộc luồng đọc nào nhanh hơn.
    void read_ct_until(int64_t sec) {
        InMsg m;
        while (in_order_ && !ct_end_ && ct_.watermark() < sec) {
            if (ct_in_.pop(m) == InQueue::kItem) handle(m);
            else ct_end_ = true;
        }
    }

    // Thiết bị chỉ thấy trong conntrack được đăng ký theo thời gian của dữ liệu: ngay trước khi pcap đóng
    // giây tương ứng.
    void on_packets(const std::vector<PacketInfo>& pkts) {
        for (const PacketInfo& p : pkts) {
            const int64_t sec = int64_t(std::floor(p.ts));
            if (ex_.current_sec() != INT64_MIN && sec > ex_.current_sec()) {
                read_ct_until(sec - 1);
                ct_.apply_touches(sec - 1, ex_);
            }
            ex_.on_packet(p, emit_);
        }
        if (!pkts.empty()) {
            last_pkt_ts_ = pkts.back().ts;
            last_pkt_wall_ = mono_now();
        }
    }

    void advance(int64_t sec) {  // đóng mọi giây < sec
        if (ex_.current_sec() == INT64_MIN || sec <= ex_.current_sec()) return;
        ct_.apply_touches(sec - 1, ex_);
        ex_.advance_to(sec, emit_);
    }

    // pcap im lặng quá idle_advance giây (đồng hồ máy): thời gian vẫn trôi, tự đóng các giây đã qua.
    // Giây hiện tại lấy theo giờ router trong log conntrack nếu có, không thì ngoại suy từ gói cuối.
    // Chỉ khi follow: lúc phát lại file, luồng đọc pcap có thể chỉ đơn giản là chậm hơn luồng conntrack.
    void advance_when_idle() {
        if (!cfg_.follow || pcap_end_ || cfg_.idle_advance <= 0 || last_pkt_ts_ < 0) return;
        const double idle = mono_now() - last_pkt_wall_;
        if (idle <= cfg_.idle_advance) return;
        const int64_t wm = ct_.watermark();
        if (use_ct_ && wm != INT64_MIN && wm > int64_t(last_pkt_ts_)) advance(wm);
        else advance(int64_t(std::floor(last_pkt_ts_ + idle - cfg_.idle_advance)));
    }

    // Lấy số liệu ct_* của giây s từ đâu. Trả về false nếu còn phải chờ conntrack.
    bool choose_source(int64_t s, double since, bool flush_all, CtSource& src) const {
        src = CtSource::kPcap;
        if (!use_ct_) return true;
        if (ct_.watermark() >= s) src = ct_.has(s) ? CtSource::kConntrack : CtSource::kPcapFallback;
        else if (ct_end_ || flush_all) src = CtSource::kPcapFallback;
        // Hết chờ: quá ct_timeout theo thời gian dữ liệu VÀ đã chờ ct_timeout theo đồng hồ máy (khi phát
        // nhanh gấp N lần, chỉ xét thời gian dữ liệu thì độ giật nhỏ của người ghi cũng thành quá hạn)
        else if (cfg_.follow && double(ex_.current_sec() - s) > cfg_.ct_timeout && mono_now() - since > cfg_.ct_timeout)
            src = CtSource::kPcapFallback;
        else return false;
        return true;
    }

    // Đẩy các giây đã đủ dữ liệu sang suy luận, theo thứ tự thời gian.
    void release(bool flush_all) {
        while (!pending_.empty()) {
            const int64_t s = pending_.begin()->first;
            CtSource src;
            if (!choose_source(s, pending_.begin()->second.since, flush_all, src)) break;
            RowsMsg r;
            r.sec = s;
            r.rows = std::move(pending_.begin()->second.rows);
            pending_.erase(pending_.begin());
            if (src == CtSource::kConntrack) {
                ct_.fill(s, ex_, r.rows);
                st_.sec_ct.fetch_add(1, std::memory_order_relaxed);
            } else if (src == CtSource::kPcapFallback) {
                st_.sec_fallback.fetch_add(1, std::memory_order_relaxed);
            }
            ct_.release(s);
            st_.seconds.fetch_add(1, std::memory_order_relaxed);
            out_.push(std::move(r));
        }
    }

    const PipelineConfig& cfg_;
    InQueue& in_;
    InQueue& ct_in_;
    RowsQueue& out_;
    PipelineStatus& st_;
    const bool use_ct_;
    const bool in_order_;  // đọc file đã thu, có conntrack: conntrack tới theo ct_in_

    FeatureExtractor ex_;
    CtTimeline ct_;
    std::map<int64_t, Pending> pending_;  // giây đã đóng phía pcap, chờ conntrack
    const FeatureExtractor::EmitFn emit_ = [this](int64_t s, const std::vector<DeviceSecond>& rows) {
        pending_[s] = Pending{rows, mono_now()};
    };
    bool pcap_end_ = false, ct_end_;
    double last_pkt_wall_ = mono_now(), last_pkt_ts_ = -1;
};

}  // namespace

void run_aggregator(const PipelineConfig& cfg, InQueue& in, InQueue& ct_in, RowsQueue& out, PipelineStatus& st) {
    Aggregator(cfg, in, ct_in, out, st).run();
}

}  // namespace iotguard

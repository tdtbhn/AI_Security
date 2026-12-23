#include "pipeline.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <sys/stat.h>

#include "packet_parser.h"

namespace iotguard {

namespace {

using CtMap = std::unordered_map<uint32_t, CtCounters>;

enum class CtSource : uint8_t {
    kPcap,          // không dùng log conntrack: ct_* đếm từ gói UDP trong pcap
    kConntrack,     // ct_* lấy từ log conntrack
    kPcapFallback,  // có dùng log conntrack nhưng giây này không có số liệu: dùng số đếm từ pcap
};

}  // namespace

Pipeline::Pipeline(PipelineConfig cfg, TfliteModel& model, OutputFn out)
    : cfg_(std::move(cfg)),
      model_(model),
      out_(std::move(out)),
      q_in_(cfg_.queue_capacity),
      q_rows_(cfg_.queue_capacity),
      q_out_(cfg_.queue_capacity) {}

Pipeline::~Pipeline() {
    request_stop();
    join();
}

void Pipeline::set_error(const std::string& e) {
    LockGuard g(err_mu_);
    if (error_.empty()) error_ = e;
}

std::string Pipeline::error() {
    LockGuard g(err_mu_);
    return error_;
}

void Pipeline::request_stop() {
    stop_ = true;
    ct_stop_ = true;
}

void Pipeline::join() {
    t_pcap_.join();
    t_ct_.join();
    t_agg_.join();
    t_inf_.join();
    t_out_.join();
}

bool Pipeline::start(std::string* err) {
    // Đường dẫn phải có sẵn (kể cả khi follow) để biết là file hay thư mục; thư mục được phép còn rỗng.
    struct stat st;
    if (::stat(cfg_.pcap_path.c_str(), &st) != 0) {
        if (err) *err = "không thấy " + cfg_.pcap_path;
        return false;
    }
    if (!cfg_.ct_path.empty() && ::stat(cfg_.ct_path.c_str(), &st) != 0) {
        if (err) *err = "không thấy " + cfg_.ct_path;
        return false;
    }
    started_threads_ = cfg_.ct_path.empty() ? 4 : 5;
    auto wrap = [this](void (Pipeline::*fn)()) {
        return [this, fn] {
            (this->*fn)();
            done_threads_.fetch_add(1);
        };
    };
    // Khởi động từ cuối đường ống lên đầu
    bool ok = t_out_.start("ig_output", wrap(&Pipeline::run_output)) &&
              t_inf_.start("ig_inference", wrap(&Pipeline::run_inference)) &&
              t_agg_.start("ig_aggregator", wrap(&Pipeline::run_aggregator)) &&
              t_pcap_.start("ig_pcap_reader", wrap(&Pipeline::run_pcap_reader));
    if (ok && !cfg_.ct_path.empty()) ok = t_ct_.start("ig_ct_reader", wrap(&Pipeline::run_ct_reader));
    if (!ok) {
        if (err) *err = "không tạo được luồng";
        request_stop();
        q_in_.close();
        q_rows_.close();
        q_out_.close();
        join();
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------------------------
// T1: đọc pcap, tách trường, gom lô gửi cho aggregator
void Pipeline::run_pcap_reader() {
    std::vector<PacketInfo> batch;
    batch.reserve(cfg_.batch);
    auto flush = [&] {
        if (batch.empty()) return;
        last_pkt_ts_.store(batch.back().ts, std::memory_order_relaxed);
        InMsg m;
        m.kind = InMsg::kPackets;
        m.pkts.swap(batch);
        q_in_.push(std::move(m));
        batch.reserve(cfg_.batch);
    };
    FollowOptions fo;
    fo.follow = cfg_.follow;
    fo.poll_ms = cfg_.poll_ms;
    fo.idle_exit_s = cfg_.idle_exit_s;
    fo.start_latest = cfg_.start_latest;
    fo.name_filter = ".pcap";
    FileFollower f(cfg_.pcap_path, fo, &stop_, flush);  // trước khi ngủ chờ dữ liệu: đẩy lô đang gom dở
    PcapStreamReader reader(f);
    PcapFrame fr;
    uint64_t frames = 0, ipv4 = 0;
    while (reader.next(fr)) {
        ++frames;
        PacketInfo p;
        if (parse_ethernet_frame(fr.data, fr.caplen, fr.wirelen, fr.ts, p)) {
            if (!p.arp_request) ++ipv4;
            batch.push_back(p);
            if (batch.size() >= cfg_.batch) flush();
        }
        if ((frames & 4095) == 0) {
            ipv4_.store(ipv4, std::memory_order_relaxed);
            pcap_files_.store(reader.files(), std::memory_order_relaxed);
        }
    }
    flush();
    ipv4_ = ipv4;
    pcap_files_ = reader.files();
    pcap_trunc_ = f.truncated_bytes();
    if (!reader.error().empty()) set_error(reader.error());
    InMsg end;
    end.kind = InMsg::kPcapEnd;
    q_in_.push(std::move(end));
    if (cfg_.follow) ct_stop_ = true;  // hết pcap thì thôi chờ conntrack
}

// ---------------------------------------------------------------------------------------------
// T2: đọc log conntrack, tính phần tăng giữa các bản chụp
void Pipeline::run_ct_reader() {
    FollowOptions fo;
    fo.follow = cfg_.follow;
    fo.poll_ms = cfg_.poll_ms;
    fo.start_latest = cfg_.start_latest;
    FileFollower f(cfg_.ct_path, fo, &ct_stop_);
    CtLogParser parser(cfg_.ex.lan_net, cfg_.ex.lan_mask);
    std::string line;
    CtSnapshot snap;
    for (;;) {
        const FileFollower::Status s = f.read_line(line);
        if (s == FileFollower::kNewFile) { parser.drop_partial(); continue; }
        if (s == FileFollower::kEnd) break;
        if (!parser.feed(line, snap)) continue;
        InMsg m;
        m.kind = InMsg::kCt;
        m.ct = std::move(snap);
        q_in_.push(std::move(m));
        ct_incomplete_ = parser.incomplete_blocks();
    }
    parser.drop_partial();
    ct_incomplete_ = parser.incomplete_blocks();
    InMsg end;
    end.kind = InMsg::kCtEnd;
    q_in_.push(std::move(end));
}

// ---------------------------------------------------------------------------------------------
// T3: bộ đếm theo (thiết bị, giây), ghép conntrack, quyết định khi nào một giây được đóng hẳn
void Pipeline::run_aggregator() {
    FeatureExtractor ex(cfg_.ex);
    const bool use_ct = !cfg_.ct_path.empty();
    bool pcap_end = false, ct_end = !use_ct;

    struct Pending {
        std::vector<DeviceSecond> rows;
        double since = 0;  // đồng hồ máy lúc giây này đóng phía pcap
    };
    std::map<int64_t, Pending> pending;                    // giây đã đóng phía pcap, chờ conntrack
    std::map<int64_t, CtMap> ct_by_sec;                    // conntrack theo giây (có khóa = đã được bao phủ)
    std::map<int64_t, std::vector<uint32_t>> touch_at;     // IP thấy trong conntrack, chờ đăng ký thiết bị
    std::unordered_map<uint32_t, Mac> arp;                 // từ khối #ARP
    int64_t ct_wm = INT64_MIN;                             // giây mới nhất đã có bản chụp conntrack
    int64_t released = INT64_MIN;                          // giây mới nhất đã đẩy sang suy luận
    double last_pkt_wall = mono_now(), last_pkt_ts = -1;

    auto emit = [&](int64_t s, const std::vector<DeviceSecond>& rows) { pending[s] = Pending{rows, mono_now()}; };
    auto mac_of = [&](uint32_t ip, Mac& m) {
        auto it = ex.ip_to_mac().find(ip);  // IP học từ gói đáng tin hơn ARP
        if (it != ex.ip_to_mac().end()) { m = it->second; return true; }
        auto a = arp.find(ip);
        if (a != arp.end()) { m = a->second; return true; }
        return false;
    };
    // Thiết bị chỉ thấy trong conntrack (mọi gói đều bị offload) vẫn phải được theo dõi. Đăng ký
    // theo thời gian của dữ liệu: ngay trước khi pcap đóng giây tương ứng.
    auto apply_touches = [&](int64_t upto) {
        while (!touch_at.empty() && touch_at.begin()->first <= upto) {
            for (uint32_t ip : touch_at.begin()->second) {
                Mac m;
                if (mac_of(ip, m)) ex.touch_device(m, touch_at.begin()->first);
            }
            touch_at.erase(touch_at.begin());
        }
    };
    auto advance = [&](int64_t sec) {  // đóng mọi giây < sec
        if (ex.current_sec() == INT64_MIN || sec <= ex.current_sec()) return;
        apply_touches(sec - 1);
        ex.advance_to(sec, emit);
    };
    auto on_ct = [&](const CtSnapshot& s) {
        if (s.is_arp) {
            for (const auto& kv : s.arp) arp[kv.first] = kv.second;
            return;
        }
        const int64_t end = int64_t(std::floor(s.ts)) - 1;  // giây cuối cùng bản chụp bao phủ
        if (!s.baseline) {
            int64_t start = std::min(int64_t(std::floor(s.prev_ts)), end);
            constexpr int64_t kMaxSpread = 60;  // mất conntrack lâu hơn: chỉ chia cho 60 giây cuối
            start = std::max(start, end - kMaxSpread + 1);
            const uint32_t g = uint32_t(end - start + 1);
            bool late = false;
            for (int64_t sec = start; sec <= end; ++sec) {
                if (sec <= released) { late = true; continue; }
                CtMap& dst = ct_by_sec[sec];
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
            if (late) ct_late_.fetch_add(1, std::memory_order_relaxed);
            for (const auto& kv : s.counters)
                if (kv.second.out_pkts || kv.second.new_flows) touch_at[end].push_back(kv.first);
        }
        ct_wm = std::max(ct_wm, end);
    };
    auto release = [&](bool flush_all) {
        while (!pending.empty()) {
            const int64_t s = pending.begin()->first;
            CtSource src = CtSource::kPcap;
            if (use_ct) {
                if (ct_wm >= s) src = ct_by_sec.count(s) ? CtSource::kConntrack : CtSource::kPcapFallback;
                else if (ct_end || flush_all) src = CtSource::kPcapFallback;
                // Hết chờ: quá ct_timeout theo thời gian dữ liệu VÀ đã chờ ct_timeout theo đồng hồ máy (khi phát
                // nhanh gấp N lần, chỉ xét thời gian dữ liệu thì độ giật nhỏ của người ghi cũng thành quá hạn)
                else if (cfg_.follow && double(ex.current_sec() - s) > cfg_.ct_timeout &&
                         mono_now() - pending.begin()->second.since > cfg_.ct_timeout)
                    src = CtSource::kPcapFallback;
                else break;  // chờ conntrack
            }
            RowsMsg r;
            r.sec = s;
            r.rows = std::move(pending.begin()->second.rows);
            pending.erase(pending.begin());
            if (src == CtSource::kConntrack) {
                const CtMap& cm = ct_by_sec[s];
                std::unordered_map<uint64_t, const CtCounters*> by_mac;
                for (const auto& kv : cm) {
                    Mac m;
                    if (mac_of(kv.first, m)) by_mac[mac_key(m)] = &kv.second;
                }
                const CtCounters zero{};
                for (DeviceSecond& d : r.rows) {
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
                sec_ct_.fetch_add(1, std::memory_order_relaxed);
            } else if (src == CtSource::kPcapFallback) {
                sec_fallback_.fetch_add(1, std::memory_order_relaxed);
            }
            released = s;
            while (!ct_by_sec.empty() && ct_by_sec.begin()->first <= s) ct_by_sec.erase(ct_by_sec.begin());
            seconds_.fetch_add(1, std::memory_order_relaxed);
            q_rows_.push(std::move(r));
        }
    };

    for (;;) {
        InMsg m;
        const auto rc = q_in_.pop(m, 200);
        if (rc == BlockingQueue<InMsg>::kClosed) break;
        if (rc == BlockingQueue<InMsg>::kItem) {
            switch (m.kind) {
                case InMsg::kPackets:
                    for (const PacketInfo& p : m.pkts) {
                        const int64_t sec = int64_t(std::floor(p.ts));
                        if (ex.current_sec() != INT64_MIN && sec > ex.current_sec()) apply_touches(sec - 1);
                        ex.on_packet(p, emit);
                    }
                    if (!m.pkts.empty()) {
                        last_pkt_ts = m.pkts.back().ts;
                        last_pkt_wall = mono_now();
                    }
                    break;
                case InMsg::kCt:
                    on_ct(m.ct);
                    break;
                case InMsg::kPcapEnd:
                    pcap_end = true;
                    if (ex.current_sec() != INT64_MIN) {
                        apply_touches(ex.current_sec());
                        ex.flush(emit);
                    }
                    break;
                case InMsg::kCtEnd:
                    ct_end = true;
                    break;
            }
        }
        // pcap im lặng quá idle_advance giây (đồng hồ máy): thời gian vẫn trôi, tự đóng các giây đã qua.
        // Giây hiện tại lấy theo giờ router trong log conntrack nếu có, không thì ngoại suy từ gói cuối.
        // Chỉ khi follow: lúc phát lại file, luồng đọc pcap có thể chỉ đơn giản là chậm hơn luồng conntrack.
        if (cfg_.follow && !pcap_end && cfg_.idle_advance > 0 && last_pkt_ts >= 0) {
            const double idle = mono_now() - last_pkt_wall;
            if (idle > cfg_.idle_advance) {
                if (use_ct && ct_wm != INT64_MIN && ct_wm > int64_t(last_pkt_ts)) advance(ct_wm);
                else advance(int64_t(std::floor(last_pkt_ts + idle - cfg_.idle_advance)));
            }
        }
        release(false);
        devices_.store(ex.num_devices(), std::memory_order_relaxed);
        if (pcap_end && ct_end) break;
    }
    release(true);
    q_rows_.close();
}

// ---------------------------------------------------------------------------------------------
// T4: suy luận. Chỉ luồng này đụng tới TFLite interpreter (interpreter không an toàn đa luồng).
void Pipeline::run_inference() {
    Detector det(model_, cfg_.det);
    RowsMsg r;
    while (q_rows_.pop(r) == BlockingQueue<RowsMsg>::kItem) {
        SecondResult out;
        out.sec = r.sec;
        out.preds = det.process_second(r.sec, r.rows);
        if (!det.ok()) set_error("TFLite lỗi ở giây " + std::to_string(r.sec));
        windows_.store(det.num_windows(), std::memory_order_relaxed);
        batches_.store(det.num_batches(), std::memory_order_relaxed);
        infer_ms_.store(det.total_infer_ms(), std::memory_order_relaxed);
        q_out_.push(std::move(out));
    }
    q_out_.close();
}

// ---------------------------------------------------------------------------------------------
// T5: in cảnh báo
void Pipeline::run_output() {
    SecondResult r;
    while (q_out_.pop(r) == BlockingQueue<SecondResult>::kItem) {
        if (out_) out_(r);
        last_out_sec_.store(r.sec, std::memory_order_relaxed);
    }
}

PipelineStats Pipeline::stats() {
    PipelineStats s;
    s.ipv4 = ipv4_;
    s.pcap_files = pcap_files_;
    s.pcap_truncated_bytes = pcap_trunc_;
    s.ct_incomplete = ct_incomplete_;
    s.ct_late = ct_late_;
    s.seconds = seconds_;
    s.sec_ct = sec_ct_;
    s.sec_fallback = sec_fallback_;
    s.windows = windows_;
    s.batches = batches_;
    s.infer_ms = infer_ms_;
    s.last_pkt_ts = last_pkt_ts_;
    s.last_out_sec = last_out_sec_;
    s.devices = devices_;
    return s;
}

}  // namespace iotguard

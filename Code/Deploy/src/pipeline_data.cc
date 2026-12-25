#include "pipeline_data.h"

#include <utility>

namespace iotguard {

// ------ Số liệu và lỗi dùng chung ---------------------------------------------------------------------------

PipelineStats PipelineStatus::snapshot() const {
    PipelineStats s;
    s.ipv4 = ipv4;
    s.pcap_files = pcap_files;
    s.pcap_truncated_bytes = pcap_trunc;
    s.ct_incomplete = ct_incomplete;
    s.ct_late = ct_late;
    s.kernel_drops = kernel_drops;
    s.ct_failed = ct_failed;
    s.seconds = seconds;
    s.sec_ct = sec_ct;
    s.sec_fallback = sec_fallback;
    s.windows = windows;
    s.batches = batches;
    s.infer_ms = infer_ms;
    s.infer_failed = infer_failed;
    s.last_pkt_ts = last_pkt_ts;
    s.last_out_sec = last_out_sec;
    s.devices = devices;
    return s;
}

void PipelineStatus::set_error(const std::string& e) {
    LockGuard g(err_mu_);
    if (error_.empty()) error_ = e;
}

std::string PipelineStatus::error() {
    LockGuard g(err_mu_);
    return error_;
}

// ------ Gom gói thành lô (T1) -------------------------------------------------------------------------------

PacketBatcher::PacketBatcher(size_t size, InQueue& out, PipelineStatus& st) : size_(size), out_(out), st_(st) {
    batch_.reserve(size_);
}

void PacketBatcher::add(const PcapFrame& fr) {
    PacketInfo p;
    if (!parse_ethernet_frame(fr.data, fr.caplen, fr.wirelen, fr.ts, p)) return;
    if (!p.arp_request) ++ipv4_;
    batch_.push_back(p);
    if (batch_.size() >= size_) flush();
}

void PacketBatcher::flush() {
    if (batch_.empty()) return;
    st_.last_pkt_ts.store(batch_.back().ts, std::memory_order_relaxed);
    InMsg m;
    m.kind = InMsg::kPackets;
    m.pkts.swap(batch_);
    out_.push(std::move(m));
    batch_.reserve(size_);
}

}  // namespace iotguard

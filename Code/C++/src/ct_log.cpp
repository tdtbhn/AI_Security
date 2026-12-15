#include "ct_log.h"

#include <cstdlib>
#include <sstream>

namespace iotguard {

void CtLogParser::drop_partial() {
    if (mode_ != kNone) ++incomplete_;
    mode_ = kNone;
    text_.clear();
    arp_.clear();
}

void CtLogParser::begin(Mode m, const std::string& line) {
    drop_partial();  // khối trước chưa có #END
    mode_ = m;
    const size_t sp = line.find(' ');
    ts_ = sp == std::string::npos ? 0.0 : std::strtod(line.c_str() + sp + 1, nullptr);
}

bool CtLogParser::feed(const std::string& line, CtSnapshot& out) {
    if (line.rfind("#TS", 0) == 0) { begin(kCt, line); return false; }
    if (line.rfind("#ARP", 0) == 0) { begin(kArp, line); return false; }
    if (line.rfind("#END", 0) == 0) {
        if (mode_ == kNone) { ++stray_; return false; }
        out = CtSnapshot{};
        out.ts = ts_;
        if (mode_ == kCt) {
            std::istringstream in(text_);
            out.counters = poller_.poll_stream(in);
            out.baseline = ct_blocks_ == 0;
            out.prev_ts = out.baseline ? ts_ : prev_ts_;
            prev_ts_ = ts_;
            ++ct_blocks_;
        } else {
            out.is_arp = true;
            out.arp.swap(arp_);
            ++arp_blocks_;
        }
        mode_ = kNone;
        text_.clear();
        arp_.clear();
        return true;
    }
    switch (mode_) {
        case kCt:
            text_ += line;
            text_ += '\n';
            break;
        case kArp: {
            std::istringstream ss(line);
            std::string ip, hw_type, flags, mac;
            uint32_t a;
            Mac m;
            if ((ss >> ip >> hw_type >> flags >> mac) && parse_ipv4(ip, a) && mac != "00:00:00:00:00:00" &&
                parse_mac(mac, m))
                arp_.emplace_back(a, m);
            break;
        }
        case kNone:
            if (!line.empty()) ++stray_;
            break;
    }
    return false;
}

}  // namespace iotguard

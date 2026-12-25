#include "live_input.h"

#include <arpa/inet.h>
#include <endian.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <utility>

#include "threading.h"

namespace iotguard {

// ------ Dòng thời gian không bao giờ nhảy -------------------------------------------------------------------

namespace {

constexpr double kMinStep = 0.1;   // lệch ít hơn: coi là sai số đo, không phải đồng hồ nhảy
constexpr double kMaxLag = 10.0;   // gói nằm trong bộ đệm lâu nhất chừng này giây

double system_now() {
    timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return double(ts.tv_sec) + double(ts.tv_nsec) * 1e-9;
}

double measure_offset() {
    for (int i = 0;; ++i) {
        const double a = mono_now(), sys = system_now(), b = mono_now();
        if (b - a < 1e-3 || i == 9) return sys - (a + b) / 2;  // bị ngắt giữa chừng thì đo lại
    }
}

}  // namespace

LiveClock::LiveClock() : offset_(measure_offset()) {}

double LiveClock::now() const { return mono_now() + offset_; }

double LiveClock::shift() const {
    const double d = measure_offset() - offset_;
    return std::fabs(d) < kMinStep ? 0.0 : d;
}

double LiveClock::from_system(double ts, double shift, double now) {
    const double t = ts - shift;
    return t > now + kMinStep || t < now - kMaxLag ? now : t;
}

// ------ Bắt gói bằng AF_PACKET ------------------------------------------------------------------------------

namespace {

constexpr uint32_t kSnaplen = 256;           // như lúc thu dữ liệu train
constexpr size_t kBlockSize = 128 * 1024;
constexpr size_t kBlocks = 64;               // 8 MB, khoảng 24.000 gói
constexpr unsigned kRetireMs = 100;          // khối chưa đầy vẫn được giao sau chừng này
constexpr uint32_t kVlanTag = 4;

// IPv4, ARP và frame còn nguyên thẻ VLAN: giữ kSnaplen byte đầu. Loại khác: bỏ.
bool attach_filter(int fd) {
    sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, uint32_t(SKF_AD_OFF + SKF_AD_PROTOCOL)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IP, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_ARP, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_8021Q, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_8021AD, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),
        BPF_STMT(BPF_RET | BPF_K, kSnaplen),
    };
    const sock_fprog prog{sizeof(code) / sizeof(code[0]), code};
    return setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) == 0;
}

}  // namespace

PacketSocket::~PacketSocket() {
    if (ring_) munmap(ring_, kBlockSize * kBlocks);
    if (fd_ >= 0) ::close(fd_);
}

bool PacketSocket::open(const std::string& iface, std::string* err) {
    auto fail = [&](const char* what) {
        if (err) *err = "bắt gói trên " + iface + ": " + what + ": " + std::strerror(errno);
        return false;
    };
    iface_ = iface;
    ifindex_ = if_nametoindex(iface.c_str());
    if (ifindex_ == 0) return fail("không thấy interface");
    // Giao thức 0: chưa nhận gói nào cho tới khi vòng đệm và bộ lọc sẵn sàng (bind ở dưới)
    fd_ = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (fd_ < 0) return fail("socket (cần quyền root)");
    if (!attach_filter(fd_)) return fail("SO_ATTACH_FILTER");

    const int version = TPACKET_V3;
    if (setsockopt(fd_, SOL_PACKET, PACKET_VERSION, &version, sizeof(version)) != 0) return fail("TPACKET_V3");
    tpacket_req3 req{};
    req.tp_block_size = kBlockSize;
    req.tp_block_nr = kBlocks;
    req.tp_frame_size = 2048;  // V3 xếp gói sát nhau; giá trị này chỉ cần hợp lệ
    req.tp_frame_nr = kBlockSize / req.tp_frame_size * kBlocks;
    req.tp_retire_blk_tov = kRetireMs;
    if (setsockopt(fd_, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req)) != 0) return fail("PACKET_RX_RING");
    void* p = mmap(nullptr, kBlockSize * kBlocks, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
    if (p == MAP_FAILED) return fail("mmap");
    ring_ = static_cast<uint8_t*>(p);

    sockaddr_ll addr{};
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex = int(ifindex_);
    if (bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return fail("bind");
    packet_mreq mr{};
    mr.mr_ifindex = int(ifindex_);
    mr.mr_type = PACKET_MR_PROMISC;
    if (setsockopt(fd_, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr)) != 0) return fail("promiscuous");

    socklen_t len = sizeof(addr);
    if (getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len) != 0) return fail("getsockname");
    std::memcpy(mac_.data(), addr.sll_addr, mac_.size());
    return true;
}

bool PacketSocket::ready() const {
    const auto* bd = reinterpret_cast<const tpacket_block_desc*>(ring_ + block_ * kBlockSize);
    return __atomic_load_n(&bd->hdr.bh1.block_status, __ATOMIC_ACQUIRE) & TP_STATUS_USER;
}

bool PacketSocket::wait(int timeout_ms) {
    if (ready()) return true;
    pollfd pfd{fd_, POLLIN | POLLERR, 0};
    poll(&pfd, 1, timeout_ms);
    if (pfd.revents & POLLERR) {  // interface vừa bị tắt; khi bật lại thì socket tự nhận tiếp
        int e = 0;
        socklen_t len = sizeof(e);
        getsockopt(fd_, SOL_SOCKET, SO_ERROR, &e, &len);  // đọc để xóa lỗi, nếu không poll sẽ quay vòng
    }
    return ready();
}

void PacketSocket::read(const std::function<void(const PcapFrame&)>& fn) {
    auto* bd = reinterpret_cast<tpacket_block_desc*>(ring_ + block_ * kBlockSize);
    const uint8_t* p = reinterpret_cast<const uint8_t*>(bd) + bd->hdr.bh1.offset_to_first_pkt;
    for (uint32_t i = 0; i < bd->hdr.bh1.num_pkts; ++i) {
        const auto* h = reinterpret_cast<const tpacket3_hdr*>(p);
        PcapFrame fr;
        fr.ts = double(h->tp_sec) + double(h->tp_nsec) * 1e-9;
        fr.caplen = h->tp_snaplen;
        fr.wirelen = h->tp_len + (h->tp_status & TP_STATUS_VLAN_VALID ? kVlanTag : 0);
        fr.data = p + h->tp_mac;
        fn(fr);
        p += h->tp_next_offset;
    }
    __atomic_store_n(&bd->hdr.bh1.block_status, uint32_t(TP_STATUS_KERNEL), __ATOMIC_RELEASE);  // trả khối cho kernel
    block_ = (block_ + 1) % kBlocks;
}

bool PacketSocket::alive() const { return if_nametoindex(iface_.c_str()) == ifindex_; }

uint64_t PacketSocket::drops() {
    tpacket_stats_v3 s{};
    socklen_t len = sizeof(s);
    if (getsockopt(fd_, SOL_PACKET, PACKET_STATISTICS, &s, &len) == 0) drops_ += s.tp_drops;  // kernel xóa sau khi đọc
    return drops_;
}

// ------ T1: gói tin -----------------------------------------------------------------------------------------

void run_live_packets(const PipelineConfig& cfg, PacketSocket& sock, const LiveClock& clock,
                      const std::atomic<bool>& stop, InQueue& out, PipelineStatus& st) {
    PacketBatcher batch(cfg.batch, out, st);
    double shift = 0, now = 0;
    const auto on_frame = [&](const PcapFrame& raw) {
        PcapFrame fr = raw;
        fr.ts = LiveClock::from_system(raw.ts, shift, now);
        batch.add(fr);
    };
    double last_data = mono_now();
    while (!stop.load(std::memory_order_relaxed)) {
        if (!sock.wait(100)) {
            if (!sock.alive()) {
                st.set_error("interface " + cfg.iface + " không còn hoặc vừa được tạo lại");
                break;
            }
            if (cfg.idle_exit_s > 0 && mono_now() - last_data >= cfg.idle_exit_s) break;
            continue;
        }
        shift = clock.shift();
        now = clock.now();
        sock.read(on_frame);
        batch.flush();
        last_data = mono_now();
        st.ipv4 = batch.ipv4();
        st.kernel_drops = sock.drops();
    }
    st.kernel_drops = sock.drops();
    InMsg end;
    end.kind = InMsg::kPcapEnd;
    out.push(std::move(end));
}

// ------ Đọc bảng conntrack qua netlink ----------------------------------------------------------------------

namespace {

constexpr uint8_t kUdp = 17;
// Bit "so khớp CTA_PROTO_NUM" trong CTA_FILTER_ORIG_FLAGS (net/netfilter/nf_internals.h, không có trong uapi)
constexpr uint32_t kFilterProtoNum = 1u << 3;

// Duyệt các thuộc tính nằm trong [p, p + len).
template <class Fn>
void each_attr(const void* p, int len, Fn fn) {
    const auto* a = static_cast<const nlattr*>(p);
    while (len >= int(sizeof(nlattr)) && a->nla_len >= sizeof(nlattr) && a->nla_len <= len) {
        fn(a->nla_type & NLA_TYPE_MASK, reinterpret_cast<const char*>(a) + NLA_HDRLEN, a->nla_len - NLA_HDRLEN);
        const int step = NLA_ALIGN(a->nla_len);
        len -= step;
        a = reinterpret_cast<const nlattr*>(reinterpret_cast<const char*>(a) + step);
    }
}

template <class T>
T load(const char* p, int len) {
    T v{};
    if (len >= int(sizeof(T))) std::memcpy(&v, p, sizeof(T));
    return v;
}

// Chiều đi của luồng: IP, giao thức, cổng.
void parse_tuple(const char* p, int len, CtEntry& e, uint8_t& proto) {
    each_attr(p, len, [&](int type, const char* q, int n) {
        if (type == CTA_TUPLE_IP) {
            each_attr(q, n, [&](int t, const char* v, int l) {
                if (t == CTA_IP_V4_SRC) e.src = ntohl(load<uint32_t>(v, l));
                else if (t == CTA_IP_V4_DST) e.dst = ntohl(load<uint32_t>(v, l));
            });
        } else if (type == CTA_TUPLE_PROTO) {
            each_attr(q, n, [&](int t, const char* v, int l) {
                if (t == CTA_PROTO_NUM) proto = load<uint8_t>(v, l);
                else if (t == CTA_PROTO_SRC_PORT) e.sport = ntohs(load<uint16_t>(v, l));
                else if (t == CTA_PROTO_DST_PORT) e.dport = ntohs(load<uint16_t>(v, l));
            });
        }
    });
}

bool parse_counters(const char* p, int len, uint64_t& packets) {
    bool found = false;
    each_attr(p, len, [&](int type, const char* v, int l) {
        if (type == CTA_COUNTERS_PACKETS) { packets = be64toh(load<uint64_t>(v, l)); found = true; }
    });
    return found;
}

// Trả về false nếu không phải luồng IPv4 UDP có bộ đếm.
bool parse_entry(const nlmsghdr* h, CtEntry& e) {
    const auto* g = static_cast<const nfgenmsg*>(NLMSG_DATA(h));
    if (g->nfgen_family != AF_INET) return false;
    uint8_t proto = 0;
    uint32_t status = 0;
    bool counted = false;
    e = CtEntry{};
    each_attr(reinterpret_cast<const char*>(g) + NLMSG_ALIGN(sizeof(*g)), int(NLMSG_PAYLOAD(h, sizeof(*g))),
              [&](int type, const char* v, int l) {
                  if (type == CTA_TUPLE_ORIG) parse_tuple(v, l, e, proto);
                  else if (type == CTA_STATUS) status = ntohl(load<uint32_t>(v, l));
                  else if (type == CTA_COUNTERS_ORIG) counted = parse_counters(v, l, e.packets);
                  else if (type == CTA_COUNTERS_REPLY) parse_counters(v, l, e.reply_packets);
              });
    e.unreplied = !(status & IPS_SEEN_REPLY);
    return proto == kUdp && counted;
}

}  // namespace

CtNetlink::~CtNetlink() {
    if (fd_ >= 0) ::close(fd_);
}

bool CtNetlink::open(std::string* err) {
    auto fail = [&](const std::string& msg) {
        if (err) *err = "đọc conntrack trực tiếp: " + msg;
        return false;
    };
    if (FILE* f = std::fopen("/proc/sys/net/netfilter/nf_conntrack_acct", "r")) {
        const int c = std::fgetc(f);
        std::fclose(f);
        if (c == '0') return fail("bộ đếm gói đang tắt, bật bằng: sysctl -w net.netfilter.nf_conntrack_acct=1");
    }
    fd_ = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd_ < 0) return fail(std::string("socket: ") + std::strerror(errno));
    const timeval tv{2, 0};  // kernel trả lời ngay; hạn chờ chỉ để không bao giờ treo
    setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    buf_.resize(64 * 1024);
    std::vector<CtEntry> probe;
    if (!dump(probe)) return fail(std::strerror(errno));
    return true;
}

bool CtNetlink::request(bool kernel_filter) {
    alignas(NLMSG_ALIGNTO) char msg[128] = {};
    auto* h = reinterpret_cast<nlmsghdr*>(msg);
    h->nlmsg_type = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    h->nlmsg_seq = ++seq_;
    auto* g = static_cast<nfgenmsg*>(NLMSG_DATA(h));
    g->nfgen_family = AF_INET;
    g->version = NFNETLINK_V0;
    size_t len = NLMSG_LENGTH(sizeof(*g));
    auto put = [&](uint16_t type, const void* data, size_t n) {
        auto* a = reinterpret_cast<nlattr*>(msg + len);
        a->nla_type = type;
        a->nla_len = uint16_t(NLA_HDRLEN + n);
        if (n) std::memcpy(msg + len + NLA_HDRLEN, data, n);
        len += NLA_ALIGN(a->nla_len);
        return a;
    };
    auto close_nest = [&](nlattr* a) { a->nla_len = uint16_t(msg + len - reinterpret_cast<char*>(a)); };
    if (kernel_filter) {
        nlattr* tuple = put(CTA_TUPLE_ORIG | NLA_F_NESTED, nullptr, 0);
        nlattr* proto = put(CTA_TUPLE_PROTO | NLA_F_NESTED, nullptr, 0);
        put(CTA_PROTO_NUM, &kUdp, sizeof(kUdp));
        close_nest(proto);
        close_nest(tuple);
        nlattr* filter = put(CTA_FILTER | NLA_F_NESTED, nullptr, 0);
        put(CTA_FILTER_ORIG_FLAGS, &kFilterProtoNum, sizeof(kFilterProtoNum));
        const uint32_t none = 0;
        put(CTA_FILTER_REPLY_FLAGS, &none, sizeof(none));
        close_nest(filter);
    }
    h->nlmsg_len = uint32_t(len);
    return send(fd_, msg, len, 0) == ssize_t(len);
}

bool CtNetlink::receive(std::vector<CtEntry>& out, int& error) {
    for (;;) {
        const ssize_t n = recv(fd_, buf_.data(), buf_.size(), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { error = n < 0 ? errno : EIO; return false; }
        int left = int(n);
        for (auto* h = reinterpret_cast<nlmsghdr*>(buf_.data()); NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
            if (h->nlmsg_seq != seq_) continue;  // phần còn lại của lần đọc hỏng trước đó
            if (h->nlmsg_type == NLMSG_DONE) return true;
            if (h->nlmsg_type == NLMSG_ERROR) {
                error = -static_cast<const nlmsgerr*>(NLMSG_DATA(h))->error;
                return false;
            }
            CtEntry e;
            if (parse_entry(h, e)) out.push_back(e);
        }
    }
}

bool CtNetlink::dump(std::vector<CtEntry>& out) {
    for (;;) {
        out.clear();
        int error = 0;
        if (!request(kernel_filter_)) return false;
        if (receive(out, error)) return true;
        errno = error;
        if (!kernel_filter_ || (error != EINVAL && error != EOPNOTSUPP)) return false;
        kernel_filter_ = false;  // kernel không hỗ trợ lọc: lấy cả bảng, parse_entry tự bỏ luồng khác
    }
}

// ------ T2: conntrack ---------------------------------------------------------------------------------------

namespace {

constexpr double kPhase = 0.02;       // chụp ngay sau khi sang giây mới: phần tăng khớp trọn giây vừa qua
constexpr double kArpInterval = 10;

// Thiết bị bị offload hoàn toàn có thể không có gói nào trong br-lan, nên IP -> MAC phải lấy từ bảng ARP.
CtSnapshot read_arp() {
    CtSnapshot s;
    s.is_arp = true;
    std::ifstream f("/proc/net/arp");
    std::string line;
    std::pair<uint32_t, Mac> a;
    while (std::getline(f, line))
        if (parse_arp_line(line, a)) s.arp.push_back(a);
    return s;
}

}  // namespace

void run_live_conntrack(const PipelineConfig& cfg, CtNetlink& nl, const LiveClock& clock,
                        const std::atomic<bool>& stop, InQueue& out, PipelineStatus& st) {
    auto push = [&out](CtSnapshot s) {
        InMsg m;
        m.kind = InMsg::kCt;
        m.ct = std::move(s);
        out.push(std::move(m));
    };
    ConntrackPoller poller(cfg.ex.lan_net, cfg.ex.lan_mask);
    std::vector<CtEntry> table;
    double prev_ts = 0, next_arp = 0;
    while (!stop.load(std::memory_order_relaxed)) {
        const double ts = clock.now();
        if (ts >= next_arp) {
            push(read_arp());
            next_arp = ts + kArpInterval;
        }
        if (nl.dump(table)) {
            CtSnapshot s;
            s.ts = ts;
            s.baseline = prev_ts == 0;
            s.prev_ts = s.baseline ? ts : prev_ts;
            s.counters = poller.update(table);
            prev_ts = ts;
            push(std::move(s));
        } else {
            st.ct_failed.fetch_add(1, std::memory_order_relaxed);  // lần sau sẽ bao phủ cả khoảng này
        }
        // Đọc lâu hơn 1 giây thì bỏ các nhịp đã qua; phần tăng được chia đều cho các giây ở giữa (CtTimeline)
        const double next = std::floor(clock.now()) + 1 + kPhase;
        for (double left; !stop.load(std::memory_order_relaxed) && (left = next - clock.now()) > 0;)
            sleep_ms(std::min(50, int(left * 1000) + 1));
    }
    InMsg end;
    end.kind = InMsg::kCtEnd;
    out.push(std::move(end));
}

}  // namespace iotguard

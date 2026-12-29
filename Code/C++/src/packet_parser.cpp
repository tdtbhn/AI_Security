#include "packet_parser.h"

namespace iotguard {
namespace {

inline uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
inline uint32_t be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

// Đọc cổng từ header TCP/UDP. Trả về false nếu không đủ byte.
bool read_ports(const uint8_t* l4, const uint8_t* end, int32_t& sport, int32_t& dport) {
    if (end - l4 < 4) return false;
    sport = be16(l4);
    dport = be16(l4 + 2);
    return true;
}

}  // namespace

bool parse_ethernet_frame(const uint8_t* data, uint32_t caplen, uint32_t wirelen, double ts, PacketInfo& out) {
    const uint8_t* end = data + caplen;
    if (caplen < 14) return false;

    out = PacketInfo{};
    out.ts = ts;
    out.length = wirelen;
    for (int i = 0; i < 6; ++i) {
        out.eth_dst[i] = data[i];
        out.eth_src[i] = data[6 + i];
    }

    const uint8_t* p = data + 12;
    uint16_t ethertype = be16(p);
    p += 2;
    while (ethertype == 0x8100 || ethertype == 0x88A8) {  // bỏ qua thẻ VLAN
        if (end - p < 4) return false;
        ethertype = be16(p + 2);
        p += 4;
    }
    if (ethertype == 0x0806) {  // ARP cho IPv4 trên Ethernet, opcode 1 = hỏi "IP này là của ai"
        if (end - p < 28 || be16(p + 2) != 0x0800 || p[4] != 6 || p[5] != 4 || be16(p + 6) != 1) return false;
        out.arp_request = true;
        out.ip_dst = be32(p + 24);
        return true;
    }
    if (ethertype != 0x0800) return false;

    // Header IPv4
    if (end - p < 20 || (p[0] >> 4) != 4) return false;
    const unsigned ihl = (p[0] & 0x0F) * 4u;
    if (ihl < 20) return false;
    out.proto = p[9];
    out.ip_src = be32(p + 12);
    out.ip_dst = be32(p + 16);
    const uint16_t frag_offset = be16(p + 6) & 0x1FFF;
    const uint8_t* l4 = p + ihl;
    if (l4 > end) return true;  // header bị cắt: vẫn giữ các trường IP
    if (frag_offset != 0) return true;  // mảnh sau của gói bị phân mảnh: không có header tầng 4

    switch (out.proto) {
        case 6:  // TCP
            if (read_ports(l4, end, out.sport, out.dport) && end - l4 >= 14) {
                out.tcp_header_len = static_cast<uint8_t>((l4[12] >> 4) * 4);
                out.tcp_flags = static_cast<uint16_t>(((l4[12] & 0x01) << 8) | l4[13]);
            }
            break;
        case 17:  // UDP
            read_ports(l4, end, out.sport, out.dport);
            break;
        case 1: {  // ICMP
            if (end - l4 < 1) break;
            out.icmp_type = l4[0];
            // Gói lỗi ICMP (unreachable, time exceeded...) mang theo header IP + 8 byte của gói gốc.
            // tshark điền tcp/udp.srcport từ header bên trong này, nên ta làm giống vậy.
            const uint8_t t = l4[0];
            if (t == 3 || t == 4 || t == 5 || t == 11 || t == 12) {
                const uint8_t* inner = l4 + 8;
                if (end - inner >= 20 && (inner[0] >> 4) == 4) {
                    const uint8_t inner_proto = inner[9];
                    const uint8_t* inner_l4 = inner + (inner[0] & 0x0F) * 4u;
                    if ((inner_proto == 6 || inner_proto == 17) && inner_l4 <= end)
                        read_ports(inner_l4, end, out.sport, out.dport);
                }
            }
            break;
        }
        default:
            break;
    }
    return true;
}

}  // namespace iotguard

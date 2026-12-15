// Tách trường từ một frame Ethernet (link-type EN10MB, như tcpdump trên br-lan).
#pragma once

#include <cstdint>

#include "types.h"

namespace iotguard {

// Trả về false nếu frame không phải IPv4 (ARP, IPv6...): notebook cũng bỏ các gói này.
// caplen: số byte đã chụp (snaplen 256 là đủ); wirelen: độ dài thật của frame (frame.len).
bool parse_ethernet_frame(const uint8_t* data, uint32_t caplen, uint32_t wirelen, double ts, PacketInfo& out);

}  // namespace iotguard

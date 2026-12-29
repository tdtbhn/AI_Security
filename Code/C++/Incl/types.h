// Kiểu dữ liệu dùng chung: địa chỉ MAC, IPv4 và thông tin rút gọn của một gói tin.
#pragma once

#include <array>
#include <cstdint>
#include <string>

namespace iotguard {

using Mac = std::array<uint8_t, 6>;

std::string mac_to_string(const Mac& mac);
bool parse_mac(const std::string& text, Mac& out);
uint64_t mac_key(const Mac& mac);  // 48 bit MAC gói vào uint64 để làm khóa map

// IPv4 lưu ở thứ tự byte của máy (host order): 192.168.1.1 = 0xC0A80101
std::string ip_to_string(uint32_t ip);
bool parse_ipv4(const std::string& text, uint32_t& out);
bool parse_cidr(const std::string& text, uint32_t& net, uint32_t& mask);  // "192.168.1.0/24"

// Các trường giống hệt những gì notebook data_processing lấy bằng tshark.
struct PacketInfo {
    double ts = 0.0;          // frame.time_epoch
    Mac eth_src{};            // eth.src
    Mac eth_dst{};            // eth.dst
    uint32_t ip_src = 0;      // ip.src (header IP đầu tiên)
    uint32_t ip_dst = 0;      // ip.dst
    uint8_t proto = 0;        // ip.proto
    int32_t sport = -1;       // tcp.srcport hoặc udp.srcport, -1 nếu không có
    int32_t dport = -1;
    uint16_t tcp_flags = 0;   // tcp.flags, 0 nếu không phải TCP
    uint8_t tcp_header_len = 0;  // tcp.hdr_len (byte, gồm cả option), 0 nếu không phải TCP
    int16_t icmp_type = -1;   // icmp.type, -1 nếu không phải ICMP
    uint32_t length = 0;      // frame.len (độ dài thật trên dây, không phải độ dài đã chụp)
    bool arp_request = false; // gói hỏi ARP: chỉ có ts, eth_*, length và ip_dst (IP được hỏi)
};

}  // namespace iotguard

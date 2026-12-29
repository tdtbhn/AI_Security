/**
 * @file packet.h
 * @brief Gói tin: địa chỉ MAC, IPv4, và tách các trường cần dùng từ một frame Ethernet.
 *
 * IPv4 luôn lưu ở thứ tự byte của máy (host order): 192.168.1.1 = 0xC0A80101.
 */
#pragma once

#include <array>
#include <cstdint>
#include <string>

namespace iotguard {

// ------ Địa chỉ MAC, IPv4 và thông tin một gói tin ----------------------------------------------------------

using Mac = std::array<uint8_t, 6>;

/**
 * @brief Viết địa chỉ MAC thành chuỗi chữ thường.
 * @param[in] mac Địa chỉ MAC.
 * @return Chuỗi dạng "aa:bb:cc:dd:ee:ff".
 */
std::string mac_to_string(const Mac& mac);

/**
 * @brief Đọc địa chỉ MAC từ chuỗi 6 số hex cách nhau bằng dấu hai chấm.
 * @param[in] text Chuỗi dạng "aa:bb:cc:dd:ee:ff", chữ hoa hay chữ thường đều được.
 * @param[out] out MAC đọc được. Khi trả về false thì nội dung không dùng được.
 * @return false nếu không đủ 6 số, hoặc có số lớn hơn 0xff.
 */
bool parse_mac(const std::string& text, Mac& out);

/**
 * @brief Gói 48 bit của MAC vào một uint64, để làm khóa của map.
 * @param[in] mac Địa chỉ MAC.
 * @return Khóa, byte đầu của MAC nằm ở phần cao.
 */
uint64_t mac_key(const Mac& mac);

/**
 * @brief Viết địa chỉ IPv4 thành chuỗi.
 * @param[in] ip Địa chỉ IPv4 (host order).
 * @return Chuỗi dạng "192.168.1.1".
 */
std::string ip_to_string(uint32_t ip);

/**
 * @brief Đọc địa chỉ IPv4 từ chuỗi.
 * @param[in] text Chuỗi dạng "192.168.1.1", không có ký tự thừa phía sau.
 * @param[out] out Địa chỉ đọc được (host order). Giữ nguyên khi trả về false.
 * @return false nếu sai định dạng, hoặc có số lớn hơn 255.
 */
bool parse_ipv4(const std::string& text, uint32_t& out);

/**
 * @brief Đọc một mạng con viết theo kiểu CIDR.
 * @param[in] text Chuỗi dạng "192.168.1.0/24".
 * @param[out] net Địa chỉ mạng (host order), phần host đã được xóa về 0.
 * @param[out] mask Mặt nạ mạng (host order), ví dụ /24 cho 0xFFFFFF00.
 * @return false nếu thiếu dấu "/", sau dấu "/" không phải một số trong 0..32, hoặc địa chỉ sai định dạng.
 */
bool parse_cidr(const std::string& text, uint32_t& net, uint32_t& mask);

/** @brief Thông tin rút gọn của một gói: các trường giống hệt những gì notebook data_processing lấy bằng tshark. */
struct PacketInfo {
    double ts = 0.0;          ///< frame.time_epoch
    Mac eth_src{};            ///< eth.src
    Mac eth_dst{};            ///< eth.dst
    uint32_t ip_src = 0;      ///< ip.src (header IP đầu tiên)
    uint32_t ip_dst = 0;      ///< ip.dst
    uint8_t proto = 0;        ///< ip.proto
    int32_t sport = -1;       ///< tcp.srcport hoặc udp.srcport, -1 nếu không có
    int32_t dport = -1;
    uint16_t tcp_flags = 0;   ///< tcp.flags, 0 nếu không phải TCP
    uint8_t tcp_header_len = 0; ///< tcp.hdr_len (byte, tính cả tùy chọn), 0 nếu không phải TCP
    int16_t icmp_type = -1;   ///< icmp.type, -1 nếu không phải ICMP
    uint32_t length = 0;      ///< frame.len (độ dài thật trên dây, không phải độ dài đã chụp)
    bool arp_request = false; ///< gói hỏi ARP: chỉ có ts, eth_*, length và ip_dst (IP được hỏi)
};

/**
 * @brief Một frame Ethernet đọc từ file pcap hoặc bắt trực tiếp.
 * @warning data trỏ vào bộ đệm của nơi đọc, chỉ hợp lệ tới lần đọc sau.
 */
struct PcapFrame {
    double ts = 0;
    uint32_t caplen = 0, wirelen = 0;
    const uint8_t* data = nullptr;
};

// ------ Tách trường từ frame Ethernet -----------------------------------------------------------------------

/**
 * @brief Tách các trường của gói IPv4 hoặc gói hỏi ARP.
 *
 * Gói hỏi ARP (arp_request = true) dùng để nhận ra quét ping. Mọi frame khác (trả lời ARP, IPv6...) bị bỏ:
 * notebook cũng bỏ các gói này. Thẻ VLAN được bỏ qua.
 *
 * Gói IPv4 bị cắt sau 20 byte đầu của header IP, hoặc là mảnh sau của gói phân mảnh, vẫn được nhận nhưng có thể
 * thiếu cổng, cờ và độ dài header TCP.
 * Với gói lỗi ICMP (unreachable, time exceeded...), sport và dport lấy từ gói gốc nằm bên trong, giống tshark.
 *
 * @param[in] data Byte đầu của frame, tính từ header Ethernet.
 * @param[in] caplen Số byte đã chụp (snaplen 256 là đủ).
 * @param[in] wirelen Độ dài thật của frame trên dây (frame.len).
 * @param[in] ts Thời điểm của gói, giây; được chép nguyên vào out.
 * @param[out] out Các trường tách được. Khi trả về false thì nội dung không dùng được.
 * @return false nếu frame không phải hai loại trên, header IPv4 không hợp lệ, hoặc frame bị cắt trước khi hết
 *         20 byte đầu của header IPv4 hay hết gói ARP.
 */
bool parse_ethernet_frame(const uint8_t* data, uint32_t caplen, uint32_t wirelen, double ts, PacketInfo& out);

}  // namespace iotguard

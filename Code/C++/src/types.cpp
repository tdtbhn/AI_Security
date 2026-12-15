#include "types.h"

#include <cstdio>
#include <cstdlib>

namespace iotguard {

std::string mac_to_string(const Mac& m) {
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return buf;
}

bool parse_mac(const std::string& text, Mac& out) {
    unsigned v[6];
    if (std::sscanf(text.c_str(), "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) return false;
    for (int i = 0; i < 6; ++i) {
        if (v[i] > 255) return false;
        out[i] = static_cast<uint8_t>(v[i]);
    }
    return true;
}

uint64_t mac_key(const Mac& m) {
    uint64_t k = 0;
    for (uint8_t b : m) k = (k << 8) | b;
    return k;
}

std::string ip_to_string(uint32_t ip) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
    return buf;
}

bool parse_ipv4(const std::string& text, uint32_t& out) {
    unsigned a, b, c, d;
    char tail;
    if (std::sscanf(text.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    out = (a << 24) | (b << 16) | (c << 8) | d;
    return true;
}

bool parse_cidr(const std::string& text, uint32_t& net, uint32_t& mask) {
    auto slash = text.find('/');
    if (slash == std::string::npos) return false;
    int bits = std::atoi(text.c_str() + slash + 1);
    if (bits < 0 || bits > 32 || !parse_ipv4(text.substr(0, slash), net)) return false;
    mask = bits == 0 ? 0u : (0xFFFFFFFFu << (32 - bits));
    net &= mask;
    return true;
}

}  // namespace iotguard

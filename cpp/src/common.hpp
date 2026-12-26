// common.hpp - types shared by every part of the engine.
//
// Your v1 project had one struct: Packet (readable strings). In AI-NIDS the
// packet travels through two forms:
//   RawPacket : the exact bytes libpcap gave us (this is what the ring buffer stores)
//   Packet    : the same packet after the parser has read its headers (your v1 Packet, upgraded)
#pragma once
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

// TCP flag bits (byte 13 of the TCP header).
enum : uint8_t {
    TCP_FIN = 0x01,
    TCP_SYN = 0x02,
    TCP_RST = 0x04,
    TCP_PSH = 0x08,
    TCP_ACK = 0x10,
    TCP_URG = 0x20
};

struct RawPacket {
    double ts = 0.0;             // capture time, seconds since 1970
    uint32_t wireLen = 0;        // length of the packet on the wire
    int link = 1;                // link-layer type of THIS packet (1 = Ethernet), see parser.hpp
    std::vector<uint8_t> bytes;  // bytes actually captured (can be shorter than wireLen)
};

struct Packet {
    double ts = 0.0;
    uint32_t wireLen = 0;
    uint32_t srcAddr = 0, dstAddr = 0;  // IPv4 addresses as numbers (host byte order)
    uint16_t srcPort = 0, dstPort = 0;  // 0 for ICMP / fragments
    uint8_t protoNum = 0;               // 6 = TCP, 17 = UDP, 1 = ICMP
    std::string protocol;               // "TCP", "UDP", "ICMP", "OTHER"
    uint8_t tcpFlags = 0;
    uint32_t payloadLen = 0;            // application bytes on the wire
    std::string payload;                // application bytes we captured (may be shorter)
    std::string layers;                 // e.g. "Ethernet -> IPv4 -> TCP -> Application"
};

inline std::string ipToString(uint32_t a) {
    char buf[20];
    std::snprintf(buf, sizeof buf, "%u.%u.%u.%u", (a >> 24) & 255, (a >> 16) & 255,
                  (a >> 8) & 255, a & 255);
    return buf;
}

// Escape text for JSON. Non-printable bytes become '.', so output is always valid ASCII JSON.
inline std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20 || c >= 0x7f) out += '.';
                else out += static_cast<char>(c);
        }
    }
    return out;
}

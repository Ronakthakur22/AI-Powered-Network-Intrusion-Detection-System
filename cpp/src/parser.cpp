// parser.cpp - Ethernet -> IPv4 -> TCP/UDP/ICMP header parsing.
//
// The stack from your v1 project is used for real here: it holds the layers that
// still have to be decoded. We pop one layer, decode its header from the bytes,
// and push the next layer we discover. (Network headers are big-endian, so
// every multi-byte number is assembled by hand with be16/be32.)
//
// SECURITY NOTE: packet bytes come from the network and can be malformed or
// hostile. Before reading any field we check that enough bytes exist.
#include "parser.hpp"

#include <algorithm>
#include <stack>

namespace {

enum class Layer { Ethernet, LinuxCooked, LoopbackNull, IPv4, TCP, UDP, ICMP };

inline uint16_t be16(const uint8_t* q) { return static_cast<uint16_t>((q[0] << 8) | q[1]); }
inline uint32_t be32(const uint8_t* q) {
    return (uint32_t(q[0]) << 24) | (uint32_t(q[1]) << 16) | (uint32_t(q[2]) << 8) | q[3];
}

std::string joinLayers(const std::vector<std::string>& names) {
    std::string out;
    for (size_t i = 0; i < names.size(); ++i) {
        if (i) out += " -> ";
        out += names[i];
    }
    return out;
}

}  // namespace

ParseResult parsePacket(const RawPacket& raw, Packet& out) {
    out = Packet();
    out.ts = raw.ts;
    out.wireLen = raw.wireLen;

    const uint8_t* p = raw.bytes.data();
    const size_t caplen = raw.bytes.size();
    size_t off = 0;           // where the next header starts
    size_t end = caplen;      // where the IP packet ends (drops Ethernet padding)
    size_t ipPayloadLen = 0;  // IP payload size according to the IP header
    uint16_t etherType = 0;
    std::vector<std::string> seen;

    std::stack<Layer> todo;  // layers still to decode
    const int linkType = raw.link;
    if (linkType == LINK_ETHERNET) todo.push(Layer::Ethernet);
    else if (linkType == LINK_LINUX_SLL) todo.push(Layer::LinuxCooked);
    else if (linkType == LINK_NULL) todo.push(Layer::LoopbackNull);
    else if (linkType == LINK_RAW || linkType == LINK_RAW_ALT) todo.push(Layer::IPv4);  // no link header at all
    else return ParseResult::UnsupportedLink;

    while (!todo.empty()) {
        Layer layer = todo.top();
        todo.pop();

        switch (layer) {
            case Layer::Ethernet: {
                if (caplen - off < 14) return ParseResult::Truncated;
                etherType = be16(p + off + 12);
                off += 14;
                while (etherType == 0x8100 || etherType == 0x88A8) {  // skip VLAN tags
                    if (caplen - off < 4) return ParseResult::Truncated;
                    etherType = be16(p + off + 2);
                    off += 4;
                }
                seen.push_back("Ethernet");
                if (etherType != 0x0800) return ParseResult::NotIPv4;  // ARP, IPv6, ...
                todo.push(Layer::IPv4);
                break;
            }
            case Layer::LinuxCooked: {
                if (caplen - off < 16) return ParseResult::Truncated;
                etherType = be16(p + off + 14);
                off += 16;
                seen.push_back("LinuxCooked");
                if (etherType != 0x0800) return ParseResult::NotIPv4;
                todo.push(Layer::IPv4);
                break;
            }
            case Layer::LoopbackNull: {
                // 4-byte "address family" written in the capturing machine's byte order; IPv4 is 2.
                if (caplen - off < 4) return ParseResult::Truncated;
                const uint32_t fam = be32(p + off);
                const uint32_t famLE = (uint32_t(p[off + 3]) << 24) | (uint32_t(p[off + 2]) << 16) |
                                       (uint32_t(p[off + 1]) << 8) | p[off];
                off += 4;
                seen.push_back("Loopback");
                if (fam != 2 && famLE != 2) return ParseResult::NotIPv4;  // IPv6 etc.
                todo.push(Layer::IPv4);
                break;
            }
            case Layer::IPv4: {
                if (caplen - off < 20) return ParseResult::Truncated;
                uint8_t version = p[off] >> 4;
                size_t ihl = static_cast<size_t>(p[off] & 0x0F) * 4;  // header length in bytes
                if (version != 4 || ihl < 20) return ParseResult::NotIPv4;
                if (caplen - off < ihl) return ParseResult::Truncated;
                size_t totalLen = be16(p + off + 2);
                if (totalLen == 0) totalLen = caplen - off;  // some NIC offloads leave 0 here
                if (totalLen < ihl) return ParseResult::Truncated;
                uint16_t fragField = be16(p + off + 6);
                out.protoNum = p[off + 9];
                out.srcAddr = be32(p + off + 12);
                out.dstAddr = be32(p + off + 16);
                ipPayloadLen = totalLen - ihl;
                end = std::min(caplen, off + totalLen);
                off += ihl;
                seen.push_back("IPv4");

                if ((fragField & 0x1FFF) != 0) {  // not the first fragment: no transport header
                    out.protocol = "OTHER";
                    break;
                }
                if (out.protoNum == 6) todo.push(Layer::TCP);
                else if (out.protoNum == 17) todo.push(Layer::UDP);
                else if (out.protoNum == 1) todo.push(Layer::ICMP);
                else out.protocol = "OTHER";
                break;
            }
            case Layer::TCP: {
                if (end - off < 20) return ParseResult::Truncated;
                size_t dataOff = static_cast<size_t>(p[off + 12] >> 4) * 4;  // TCP header length
                if (dataOff < 20 || ipPayloadLen < dataOff) return ParseResult::Truncated;
                out.srcPort = be16(p + off);
                out.dstPort = be16(p + off + 2);
                out.tcpFlags = p[off + 13];
                out.protocol = "TCP";
                out.payloadLen = static_cast<uint32_t>(ipPayloadLen - dataOff);
                size_t start = off + dataOff;
                if (start < end) out.payload.assign(reinterpret_cast<const char*>(p + start), end - start);
                seen.push_back("TCP");
                if (out.payloadLen > 0) seen.push_back("Application");
                break;
            }
            case Layer::UDP: {
                if (end - off < 8) return ParseResult::Truncated;
                out.srcPort = be16(p + off);
                out.dstPort = be16(p + off + 2);
                out.protocol = "UDP";
                out.payloadLen = ipPayloadLen >= 8 ? static_cast<uint32_t>(ipPayloadLen - 8) : 0;
                size_t start = off + 8;
                if (start < end) out.payload.assign(reinterpret_cast<const char*>(p + start), end - start);
                seen.push_back("UDP");
                if (out.payloadLen > 0) seen.push_back("Application");
                break;
            }
            case Layer::ICMP: {
                if (end - off < 4) return ParseResult::Truncated;
                out.protocol = "ICMP";
                seen.push_back("ICMP");
                break;
            }
        }
    }

    out.layers = joinLayers(seen);
    return ParseResult::Ok;
}

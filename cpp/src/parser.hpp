// parser.hpp - turns raw bytes into a Packet by peeling headers layer by layer.
#pragma once
#include "common.hpp"

// libpcap "data link types" we understand (same numbers as DLT_EN10MB / DLT_LINUX_SLL).
constexpr int LINK_NULL = 0;         // BSD/Windows loopback (Npcap loopback adapter): 4-byte header
constexpr int LINK_ETHERNET = 1;
constexpr int LINK_RAW = 12;         // raw IP packets, no link header
constexpr int LINK_RAW_ALT = 101;    // same thing, other number used by some systems
constexpr int LINK_LINUX_SLL = 113;  // used when capturing on the "any" interface

inline bool linkSupported(int link) {
    return link == LINK_NULL || link == LINK_ETHERNET || link == LINK_RAW || link == LINK_RAW_ALT ||
           link == LINK_LINUX_SLL;
}

enum class ParseResult { Ok, NotIPv4, Truncated, UnsupportedLink };

// The link type is taken from raw.link (it can differ per packet in a pcapng file).
ParseResult parsePacket(const RawPacket& raw, Packet& out);

// pcap_file.cpp
#include "pcap_file.hpp"

#include <cmath>

namespace {
constexpr uint32_t MAX_PACKET = 16u * 1024 * 1024;  // refuse absurd lengths from corrupt files
constexpr uint32_t MAX_BLOCK = 64u * 1024 * 1024;
}  // namespace

uint32_t PcapFileReader::u32(const uint8_t* p) const {
    return little_ ? (uint32_t(p[3]) << 24 | uint32_t(p[2]) << 16 | uint32_t(p[1]) << 8 | p[0])
                   : (uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3]);
}
uint16_t PcapFileReader::u16(const uint8_t* p) const {
    return little_ ? static_cast<uint16_t>(p[1] << 8 | p[0]) : static_cast<uint16_t>(p[0] << 8 | p[1]);
}

bool PcapFileReader::readBytes(void* dst, size_t n) {
    in_.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(n));
    return static_cast<size_t>(in_.gcount()) == n;
}

bool PcapFileReader::open(const std::string& path, std::string& err) {
    in_.open(path, std::ios::binary);
    if (!in_) { err = "cannot open file: " + path; return false; }
    uint8_t m[4];
    if (!readBytes(m, 4)) { err = "file is empty or too short to be a capture: " + path; return false; }
    const uint32_t le = uint32_t(m[3]) << 24 | uint32_t(m[2]) << 16 | uint32_t(m[1]) << 8 | m[0];

    if (le == 0x0A0D0D0A) {  // pcapng: the file starts with a Section Header Block
        ng_ = true;
        in_.seekg(0);
        return true;         // the section header is processed in nextNg()
    }
    // classic pcap: magic number tells byte order and timestamp precision
    if (le == 0xA1B2C3D4) { little_ = true; tsDiv_ = 1e6; }
    else if (le == 0xA1B23C4D) { little_ = true; tsDiv_ = 1e9; }
    else if (le == 0xD4C3B2A1) { little_ = false; tsDiv_ = 1e6; }
    else if (le == 0x4D3CB2A1) { little_ = false; tsDiv_ = 1e9; }
    else { err = "not a pcap/pcapng file (unknown magic number): " + path; return false; }
    uint8_t h[20];  // version(4) thiszone(4) sigfigs(4) snaplen(4) network(4)
    if (!readBytes(h, 20)) { err = "truncated pcap header: " + path; return false; }
    snaplen_ = u32(h + 12);
    link_ = static_cast<int>(u32(h + 16) & 0x0FFFFFFF);  // upper bits can hold FCS information
    return true;
}

bool PcapFileReader::next(RawPacket& out) { return ng_ ? nextNg(out) : nextClassic(out); }

bool PcapFileReader::nextClassic(RawPacket& out) {
    uint8_t h[16];
    in_.read(reinterpret_cast<char*>(h), 16);
    const std::streamsize got = in_.gcount();
    if (got == 0) return false;                          // clean end of file
    if (got != 16) { warning_ = "file ends in the middle of a packet header (truncated capture)"; return false; }
    const uint32_t caplen = u32(h + 8), origlen = u32(h + 12);
    if (caplen > MAX_PACKET) { warning_ = "corrupt packet length; stopped reading"; return false; }
    out.bytes.resize(caplen);
    if (caplen && !readBytes(out.bytes.data(), caplen)) {
        warning_ = "file ends in the middle of a packet (truncated capture)";
        return false;
    }
    out.ts = double(u32(h)) + double(u32(h + 4)) / tsDiv_;
    out.wireLen = origlen;
    out.link = link_;
    return true;
}

void PcapFileReader::parseInterface(const std::vector<uint8_t>& body) {
    Iface f{1, 1e6, 65535};
    if (body.size() >= 8) {
        f.link = u16(body.data());
        f.snaplen = u32(body.data() + 4);
        size_t off = 8;
        while (off + 4 <= body.size()) {                // options: code, length, value (padded to 4)
            const uint16_t code = u16(&body[off]), len = u16(&body[off + 2]);
            if (code == 0) break;
            if (code == 9 && len >= 1 && off + 4 + 1 <= body.size()) {  // if_tsresol
                const uint8_t v = body[off + 4];
                const int exp = v & 0x7F;
                f.tsDiv = (v & 0x80) ? std::pow(2.0, exp) : std::pow(10.0, exp);
            }
            off += 4 + ((size_t(len) + 3) & ~size_t(3));
        }
    }
    ifaces_.push_back(f);
}

bool PcapFileReader::nextNg(RawPacket& out) {
    for (;;) {
        uint8_t hdr[8];
        in_.read(reinterpret_cast<char*>(hdr), 8);
        const std::streamsize got = in_.gcount();
        if (got == 0) return false;
        if (got != 8) { warning_ = "file ends in the middle of a block header (truncated capture)"; return false; }

        if (hdr[0] == 0x0A && hdr[1] == 0x0D && hdr[2] == 0x0D && hdr[3] == 0x0A) {  // Section Header Block
            uint8_t bom[4];
            if (!readBytes(bom, 4)) { warning_ = "truncated section header"; return false; }
            little_ = true;
            if (u32(bom) != 0x1A2B3C4D) {
                little_ = false;
                if (u32(bom) != 0x1A2B3C4D) { warning_ = "bad pcapng byte-order magic"; return false; }
            }
            const uint32_t total = u32(hdr + 4);
            if (total < 28 || total > MAX_BLOCK) { warning_ = "corrupt section header length"; return false; }
            std::vector<uint8_t> rest(total - 12);
            if (!readBytes(rest.data(), rest.size())) { warning_ = "truncated section header"; return false; }
            ifaces_.clear();                              // interface ids restart in every section
            continue;
        }

        const uint32_t type = u32(hdr), total = u32(hdr + 4);
        if (total < 12 || (total % 4) != 0 || total > MAX_BLOCK) { warning_ = "corrupt block length; stopped reading"; return false; }
        std::vector<uint8_t> body(total - 8);              // block body + trailing length
        if (!readBytes(body.data(), body.size())) { warning_ = "file ends in the middle of a block (truncated capture)"; return false; }
        body.resize(total - 12);

        if (type == 1) {                                   // Interface Description Block
            parseInterface(body);
        } else if (type == 6 && body.size() >= 20) {       // Enhanced Packet Block
            const uint32_t ifid = u32(body.data());
            const uint64_t ticks = (uint64_t(u32(&body[4])) << 32) | u32(&body[8]);
            const uint32_t caplen = u32(&body[12]), origlen = u32(&body[16]);
            if (ifid >= ifaces_.size() || caplen > body.size() - 20 || caplen > MAX_PACKET) {
                warning_ = "skipped a packet with an unknown interface or bad length";
                continue;
            }
            out.bytes.assign(body.begin() + 20, body.begin() + 20 + caplen);
            out.ts = double(ticks) / ifaces_[ifid].tsDiv;
            out.wireLen = origlen;
            out.link = ifaces_[ifid].link;
            return true;
        } else if (type == 3 && body.size() >= 4 && !ifaces_.empty()) {  // Simple Packet Block (no timestamp)
            const uint32_t origlen = u32(body.data());
            uint32_t caplen = static_cast<uint32_t>(body.size() - 4);
            if (origlen < caplen) caplen = origlen;
            out.bytes.assign(body.begin() + 4, body.begin() + 4 + caplen);
            out.ts = 0.0;
            out.wireLen = origlen;
            out.link = ifaces_[0].link;
            return true;
        }
        // any other block type (name resolution, statistics, custom...) is skipped
    }
}

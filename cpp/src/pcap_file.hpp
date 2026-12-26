// pcap_file.hpp - reads capture files WITHOUT libpcap/Npcap, so replay works on any computer.
//   * classic .pcap (both byte orders, microsecond and nanosecond timestamps)
//   * .pcapng (Wireshark's default format): section/interface/enhanced/simple packet blocks;
//     other blocks are skipped; per-interface timestamp resolution is honoured
// Corrupt or truncated files stop reading with a warning instead of crashing.
#pragma once
#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

#include "common.hpp"

class PcapFileReader {
public:
    bool open(const std::string& path, std::string& err);
    bool next(RawPacket& out);                       // false at end of file (or on corruption)
    const std::string& warning() const { return warning_; }

private:
    bool readBytes(void* dst, size_t n);             // exact read; false if the file ends early
    uint32_t u32(const uint8_t* p) const;
    uint16_t u16(const uint8_t* p) const;
    bool nextClassic(RawPacket& out);
    bool nextNg(RawPacket& out);
    void parseInterface(const std::vector<uint8_t>& body);

    struct Iface { int link; double tsDiv; uint32_t snaplen; };

    std::ifstream in_;
    bool ng_ = false;
    bool little_ = true;       // byte order of the file / current pcapng section
    double tsDiv_ = 1e6;       // classic: fraction units per second
    int link_ = 1;
    uint32_t snaplen_ = 65535;
    std::vector<Iface> ifaces_;
    std::string warning_;
};

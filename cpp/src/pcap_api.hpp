// pcap_api.hpp - ONE way to call libpcap (Linux/macOS) or Npcap (Windows).
//
// Linux/macOS: libpcap is linked normally (-lpcap) and we just store its functions here.
// Windows:     Npcap's wpcap.dll is loaded AT RUN TIME. Two benefits:
//                * the .exe builds without the Npcap SDK (we only need the header "types",
//                  a copy of libpcap's BSD-licensed headers lives in cpp/third_party/pcap)
//                * the .exe still starts on a PC without Npcap; only LIVE capture needs it,
//                  replaying .pcap/.pcapng files never touches this code.
#pragma once
#include <string>

#ifdef _WIN32
#include "pcap/pcap.h"  // vendored header (types only; functions come from wpcap.dll)
#else
#include <pcap/pcap.h>
#endif

struct PcapApi {
    pcap_t* (*open_live)(const char*, int, int, int, char*) = nullptr;
    pcap_t* (*open_offline)(const char*, char*) = nullptr;
    int (*datalink)(pcap_t*) = nullptr;
    int (*loop)(pcap_t*, int, pcap_handler, unsigned char*) = nullptr;
    void (*breakloop)(pcap_t*) = nullptr;
    void (*close)(pcap_t*) = nullptr;
    int (*stats)(pcap_t*, struct pcap_stat*) = nullptr;
    int (*compile)(pcap_t*, struct bpf_program*, const char*, int, bpf_u_int32) = nullptr;
    int (*setfilter)(pcap_t*, struct bpf_program*) = nullptr;
    void (*freecode)(struct bpf_program*) = nullptr;
    char* (*geterr)(pcap_t*) = nullptr;
    int (*findalldevs)(pcap_if_t**, char*) = nullptr;
    void (*freealldevs)(pcap_if_t*) = nullptr;
};

// Fills `api`. Returns false and sets `err` (a message for humans) if the library is missing.
bool loadPcap(PcapApi& api, std::string& err);

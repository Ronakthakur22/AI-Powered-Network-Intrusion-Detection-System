// pcap_api.cpp
#include "pcap_api.hpp"

#ifdef _WIN32
#include <windows.h>

namespace {
template <typename F>
bool symbol(HMODULE lib, const char* name, F& out) {
    FARPROC p = GetProcAddress(lib, name);
    out = reinterpret_cast<F>(reinterpret_cast<void*>(p));
    return p != nullptr;
}
}  // namespace

bool loadPcap(PcapApi& a, std::string& err) {
    // Npcap installs wpcap.dll in <Windows>\System32\Npcap (or directly in System32 when it was
    // installed in "WinPcap API-compatible mode"). Look in the Npcap folder first.
    char sysDir[MAX_PATH] = {0};
    if (GetSystemDirectoryA(sysDir, MAX_PATH) > 0) SetDllDirectoryA((std::string(sysDir) + "\\Npcap").c_str());
    HMODULE lib = LoadLibraryA("wpcap.dll");
    if (!lib) {
        err = "Npcap is not installed, so live capture is unavailable. Install it from https://npcap.com "
              "(free for personal use), then try again. Replaying .pcap/.pcapng files needs no Npcap.";
        return false;
    }
    bool ok = symbol(lib, "pcap_open_live", a.open_live) && symbol(lib, "pcap_open_offline", a.open_offline) &&
              symbol(lib, "pcap_datalink", a.datalink) && symbol(lib, "pcap_loop", a.loop) &&
              symbol(lib, "pcap_breakloop", a.breakloop) && symbol(lib, "pcap_close", a.close) &&
              symbol(lib, "pcap_stats", a.stats) && symbol(lib, "pcap_compile", a.compile) &&
              symbol(lib, "pcap_setfilter", a.setfilter) && symbol(lib, "pcap_freecode", a.freecode) &&
              symbol(lib, "pcap_geterr", a.geterr) && symbol(lib, "pcap_findalldevs", a.findalldevs) &&
              symbol(lib, "pcap_freealldevs", a.freealldevs);
    if (!ok) {
        err = "wpcap.dll was found but is missing expected functions (very old WinPcap?). Install Npcap.";
        return false;
    }
    return true;
}

#else  // Linux / macOS: libpcap is linked in

bool loadPcap(PcapApi& a, std::string&) {
    a.open_live = pcap_open_live;
    a.open_offline = pcap_open_offline;
    a.datalink = pcap_datalink;
    a.loop = pcap_loop;
    a.breakloop = pcap_breakloop;
    a.close = pcap_close;
    a.stats = pcap_stats;
    a.compile = pcap_compile;
    a.setfilter = pcap_setfilter;
    a.freecode = pcap_freecode;
    a.geterr = pcap_geterr;
    a.findalldevs = pcap_findalldevs;
    a.freealldevs = pcap_freealldevs;
    return true;
}
#endif

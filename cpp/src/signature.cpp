// signature.cpp - case-insensitive substring signatures, with URL-decoding.
//
// Improvements over v1 detectThreat():
//   * rules live in data (id, name, severity), not in a function
//   * the payload is lowercased ONCE, not once per signature
//   * ALL matching rules are reported, not just the first
//   * URL-encoded attacks (%27%20OR%201=1) are decoded before matching
//   * extra rules can be loaded from a text file
// Still naive substring search: O(n*m) per rule. Aho-Corasick is a future upgrade.
#include "signature.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>

namespace {

std::string toLower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Printable excerpt (max ~60 chars) around position pos.
std::string snippetAround(const std::string& text, size_t pos, size_t len) {
    size_t from = pos > 20 ? pos - 20 : 0;
    size_t to = std::min(text.size(), pos + len + 20);
    std::string s = text.substr(from, to - from);
    for (char& c : s)
        if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) >= 0x7f) c = '.';
    return s;
}

}  // namespace

std::string percentDecode(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size() && hexVal(s[i + 1]) >= 0 && hexVal(s[i + 2]) >= 0) {
            out += static_cast<char>(hexVal(s[i + 1]) * 16 + hexVal(s[i + 2]));
            i += 2;
        } else if (s[i] == '+') {
            out += ' ';
        } else {
            out += s[i];
        }
    }
    return out;
}

SignatureChecker::SignatureChecker() {
    rules_ = {
        {"SIG-SQLI-001", "SQL injection: always-true condition (' OR 1=1)", "high", "' or 1=1"},
        {"SIG-SQLI-002", "SQL injection: UNION SELECT", "high", "union select"},
        {"SIG-SQLI-003", "SQL injection: DROP TABLE", "high", "drop table"},
        {"SIG-XSS-001", "Cross-site scripting: <script> tag", "medium", "<script"},
        {"SIG-XSS-002", "Cross-site scripting: javascript: URI", "medium", "javascript:"},
        {"SIG-TRAV-001", "Path traversal: ../../etc/passwd", "high", "../../etc/passwd"},
        {"SIG-CMD-001", "Command execution: /bin/sh", "medium", "/bin/sh"},
        {"SIG-CMD-002", "Command execution: cmd.exe", "medium", "cmd.exe"},
        {"SIG-TOOL-001", "Scanner fingerprint: Nmap Scripting Engine", "low", "nmap scripting engine"},
        {"SIG-TOOL-002", "Scanner fingerprint: sqlmap", "low", "sqlmap/"},
    };
}

bool SignatureChecker::loadFile(const std::string& path, std::string& err) {
    std::ifstream in(path);
    if (!in) { err = "cannot open " + path; return false; }
    std::string line;
    int lineNo = 0;
    while (std::getline(in, line)) {
        ++lineNo;
        // Files edited on Windows: skip a UTF-8 byte-order mark and the "\r" of "\r\n" line endings.
        if (lineNo == 1 && line.size() >= 3 && static_cast<unsigned char>(line[0]) == 0xEF &&
            static_cast<unsigned char>(line[1]) == 0xBB && static_cast<unsigned char>(line[2]) == 0xBF)
            line.erase(0, 3);
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (line.find_first_not_of(" \t") == std::string::npos || line[0] == '#') continue;  // blank or comment
        std::vector<std::string> parts;
        size_t start = 0;
        for (int i = 0; i < 3; ++i) {  // split on the first three '|' only (pattern may contain '|')
            size_t bar = line.find('|', start);
            if (bar == std::string::npos) break;
            parts.push_back(line.substr(start, bar - start));
            start = bar + 1;
        }
        parts.push_back(line.substr(start));
        if (parts.size() != 4 || parts[3].empty()) {
            err = path + ":" + std::to_string(lineNo) + ": expected ID|name|severity|pattern";
            return false;
        }
        rules_.push_back({parts[0], parts[1], parts[2], toLower(parts[3])});
    }
    return true;
}

std::vector<SigMatch> SignatureChecker::scan(const std::string& payload) const {
    std::vector<SigMatch> hits;
    if (payload.empty()) return hits;
    const std::string lower = toLower(payload);          // lowercase once
    const std::string decoded = toLower(percentDecode(payload));

    for (const Rule& r : rules_) {
        size_t pos = lower.find(r.pattern);
        if (pos != std::string::npos) {
            hits.push_back({&r, snippetAround(lower, pos, r.pattern.size()), false});
            continue;
        }
        pos = decoded.find(r.pattern);
        if (pos != std::string::npos) hits.push_back({&r, snippetAround(decoded, pos, r.pattern.size()), true});
    }
    return hits;
}

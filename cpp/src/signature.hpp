// signature.hpp - SignatureChecker: your v1 detectThreat(), grown into a class.
#pragma once
#include <string>
#include <vector>

struct Rule {
    std::string id;       // e.g. "SIG-SQLI-001"
    std::string name;     // human readable
    std::string severity; // "low" | "medium" | "high"
    std::string pattern;  // stored in lowercase
};

struct SigMatch {
    const Rule* rule;
    std::string snippet;  // short printable excerpt around the match
    bool viaDecoded;      // true if the match only appeared after URL-decoding
};

std::string percentDecode(const std::string& s);  // "%27%20OR" -> "' OR", '+' -> ' '

class SignatureChecker {
public:
    SignatureChecker();                                        // loads the built-in rules
    bool loadFile(const std::string& path, std::string& err);  // adds rules: ID|name|severity|pattern
    std::vector<SigMatch> scan(const std::string& payload) const;
    std::size_t ruleCount() const { return rules_.size(); }

private:
    std::vector<Rule> rules_;
};

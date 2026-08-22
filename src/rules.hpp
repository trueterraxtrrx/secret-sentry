#pragma once

#include <regex>
#include <string>
#include <vector>

namespace sentry {

struct Rule {
    std::string name;
    std::regex pattern;
    // When true, the captured group is validated with an entropy threshold
    // and a placeholder denylist before being reported (needed for rules
    // that match on variable-name context rather than a fixed key prefix).
    bool needs_entropy_check = false;
    // Index of the regex group that holds the secret value itself. 0 means
    // "the whole match is the secret" (fixed-prefix token formats).
    int capture_group = 0;
};

inline std::regex make_regex(const std::string& pattern, bool icase = false) {
    auto flags = std::regex::ECMAScript;
    if (icase) flags |= std::regex::icase;
    return std::regex(pattern, flags);
}

inline const std::vector<Rule>& builtin_rules() {
    static const std::vector<Rule> rules = {
        {"AWS Access Key ID",
         make_regex(R"((?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16})"),
         false, 0},
        {"AWS Secret Access Key",
         make_regex(R"(aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?)", true),
         true, 1},
        {"GitHub Personal Access Token",
         make_regex(R"(ghp_[A-Za-z0-9]{36})"), false, 0},
        {"GitHub Fine-Grained PAT",
         make_regex(R"(github_pat_[A-Za-z0-9_]{60,})"), false, 0},
        {"GitHub OAuth Token",
         make_regex(R"(gho_[A-Za-z0-9]{36})"), false, 0},
        {"GitLab Personal Access Token",
         make_regex(R"(glpat-[A-Za-z0-9\-_]{20})"), false, 0},
        {"Slack Token",
         make_regex(R"(xox[baprs]-[A-Za-z0-9-]{10,48})"), false, 0},
        {"Stripe Live Secret Key",
         make_regex(R"(sk_live_[0-9a-zA-Z]{24,})"), false, 0},
        {"Google API Key",
         make_regex(R"(AIza[0-9A-Za-z\-_]{35})"), false, 0},
        {"JSON Web Token",
         make_regex(R"(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"), false, 0},
        {"Private Key Block",
         make_regex(R"(-----BEGIN\s?(RSA|EC|OPENSSH|DSA|)\s?PRIVATE KEY-----)"), false, 0},
        {"Generic Secret Assignment",
         make_regex(R"((?:api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*['\"]([A-Za-z0-9\-_/+=]{16,})['\"])", true),
         true, 1},
    };
    return rules;
}

} // namespace sentry

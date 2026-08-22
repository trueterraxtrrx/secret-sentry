#pragma once

#include <array>
#include <cmath>
#include <string>

namespace sentry {

// Shannon entropy in bits/char. Random API keys and tokens sit well above
// ~4.0; English words, placeholders and repeated characters sit well below.
// Used to cut false positives on the generic "key = ..." style rules, which
// have no fixed prefix to anchor on.
inline double shannon_entropy(const std::string& s) {
    if (s.empty()) return 0.0;
    std::array<int, 256> counts{};
    for (unsigned char c : s) counts[static_cast<size_t>(c)]++;
    double entropy = 0.0;
    const double len = static_cast<double>(s.size());
    for (int count : counts) {
        if (count == 0) continue;
        double p = count / len;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

} // namespace sentry

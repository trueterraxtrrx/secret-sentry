#pragma once

#include <optional>
#include <string>
#include <vector>

namespace sentry {

struct Finding {
    std::string file;
    int line = 0;
    std::string rule_name;
    std::string redacted;
    std::optional<std::string> commit; // set only for git-history findings
};

// Scans the working tree rooted at `root`. Honors a `.secretsentryignore`
// file at `root` (one path-substring exclusion per line, '#' comments
// allowed) in addition to a small built-in list of vendor/build directories.
std::vector<Finding> scan_tree(const std::string& root, double min_entropy);

// Walks `git log -p --all` under `root` and scans every added line in every
// commit, so a secret that was pushed and later removed still gets caught.
// Returns an empty vector (not an error) if `root` isn't a git repository.
std::vector<Finding> scan_git_history(const std::string& root, double min_entropy);

} // namespace sentry

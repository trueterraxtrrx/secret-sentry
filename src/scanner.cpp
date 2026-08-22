#include "scanner.hpp"
#include "entropy.hpp"
#include "rules.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>

#ifdef _WIN32
#define SENTRY_POPEN _popen
#define SENTRY_PCLOSE _pclose
#else
#define SENTRY_POPEN popen
#define SENTRY_PCLOSE pclose
#endif

namespace fs = std::filesystem;

namespace sentry {

namespace {

const std::array<const char*, 11> kExcludedDirs = {
    ".git", "node_modules", ".venv", "venv", "dist", "build",
    "__pycache__", ".idea", ".vscode", "target", ".next",
};

// Values that trip the generic "key = <entropy-ish string>" rule but are
// obviously not real secrets. Substring match, case-insensitive.
const std::array<const char*, 9> kPlaceholderNeedles = {
    "changeme", "example", "xxxxxxxx", "your_api_key",
    "insert_key", "placeholder", "dummy", "<your", "todo",
};

bool is_excluded_dir(const std::string& name) {
    return std::find(kExcludedDirs.begin(), kExcludedDirs.end(), name) != kExcludedDirs.end();
}

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

bool looks_like_placeholder(const std::string& value) {
    const std::string lowered = to_lower(value);
    for (const char* needle : kPlaceholderNeedles) {
        if (lowered.find(needle) != std::string::npos) return true;
    }
    // All-one-character strings ("aaaaaaaaaaaa") are never real secrets.
    return std::all_of(value.begin(), value.end(), [&](char c) { return c == value.front(); });
}

std::string redact(const std::string& value) {
    if (value.size() <= 8) return std::string(value.size(), '*');
    return value.substr(0, 4) + std::string(value.size() - 8, '*') + value.substr(value.size() - 4);
}

std::vector<std::string> load_ignore_patterns(const std::string& root) {
    std::vector<std::string> patterns;
    std::ifstream in(fs::path(root) / ".secretsentryignore");
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        patterns.push_back(line);
    }
    return patterns;
}

bool is_ignored(const std::string& rel_path, const std::vector<std::string>& patterns) {
    for (const auto& pattern : patterns) {
        if (rel_path.find(pattern) != std::string::npos) return true;
    }
    return false;
}

bool is_binary_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return true;
    std::array<char, 8000> buffer{};
    in.read(buffer.data(), buffer.size());
    const std::streamsize read = in.gcount();
    for (std::streamsize i = 0; i < read; ++i) {
        if (buffer[static_cast<size_t>(i)] == '\0') return true;
    }
    return false;
}

// Applies every built-in rule to a single line of text and appends any
// findings. Shared between the working-tree scan and the git-history scan
// so both paths reject placeholders/low-entropy matches identically.
void evaluate_line(const std::string& line, const std::string& file, int line_no,
                    double min_entropy, std::optional<std::string> commit,
                    std::vector<Finding>& findings) {
    for (const auto& rule : builtin_rules()) {
        auto begin = std::sregex_iterator(line.begin(), line.end(), rule.pattern);
        auto end = std::sregex_iterator();
        for (auto it = begin; it != end; ++it) {
            const std::smatch& match = *it;
            const std::string secret = match[static_cast<size_t>(rule.capture_group)].str();

            if (rule.needs_entropy_check) {
                if (looks_like_placeholder(secret)) continue;
                if (shannon_entropy(secret) < min_entropy) continue;
            }

            findings.push_back(Finding{file, line_no, rule.name, redact(secret), commit});
        }
    }
}

} // namespace

std::vector<Finding> scan_tree(const std::string& root, double min_entropy) {
    std::vector<Finding> findings;
    const fs::path root_path(root);
    const auto ignore_patterns = load_ignore_patterns(root);

    std::error_code ec;
    for (auto it = fs::recursive_directory_iterator(root_path, fs::directory_options::skip_permission_denied, ec);
         it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (ec) break;
        const auto& entry = *it;

        if (entry.is_directory(ec)) {
            if (is_excluded_dir(entry.path().filename().string())) {
                it.disable_recursion_pending();
            }
            continue;
        }
        if (!entry.is_regular_file(ec)) continue;

        std::error_code size_ec;
        if (fs::file_size(entry.path(), size_ec) > 5 * 1024 * 1024) continue; // skip >5MB blobs

        const std::string rel_path = fs::relative(entry.path(), root_path, ec).generic_string();
        if (ec || is_ignored(rel_path, ignore_patterns)) continue;
        if (is_binary_file(entry.path())) continue;

        std::ifstream in(entry.path());
        std::string line;
        int line_no = 0;
        while (std::getline(in, line)) {
            ++line_no;
            evaluate_line(line, rel_path, line_no, min_entropy, std::nullopt, findings);
        }
    }
    return findings;
}

std::vector<Finding> scan_git_history(const std::string& root, double min_entropy) {
    std::vector<Finding> findings;

    const std::string cmd = "git -C \"" + root + "\" log -p --all --no-color -- . 2>NUL";
    std::unique_ptr<FILE, decltype(&SENTRY_PCLOSE)> pipe(SENTRY_POPEN(cmd.c_str(), "r"), SENTRY_PCLOSE);
    if (!pipe) return findings;

    std::string current_commit;
    std::string current_file;
    int synthetic_line = 0; // git diff line numbers are per-hunk; we report position within the diff instead
    std::array<char, 4096> buffer{};

    while (fgets(buffer.data(), static_cast<int>(buffer.size()), pipe.get())) {
        std::string line(buffer.data());
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();

        if (line.rfind("commit ", 0) == 0) {
            current_commit = line.substr(7, 12);
            synthetic_line = 0;
            continue;
        }
        if (line.rfind("+++ b/", 0) == 0) {
            current_file = line.substr(6);
            synthetic_line = 0;
            continue;
        }
        if (line.rfind("@@", 0) == 0) {
            continue;
        }
        if (line.rfind("+++", 0) == 0 || line.rfind("---", 0) == 0) {
            continue;
        }
        if (!line.empty() && line[0] == '+') {
            ++synthetic_line;
            evaluate_line(line.substr(1), current_file.empty() ? "(unknown)" : current_file,
                          synthetic_line, min_entropy, current_commit, findings);
        }
    }
    return findings;
}

} // namespace sentry

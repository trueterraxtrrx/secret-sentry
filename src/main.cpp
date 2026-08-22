#include "scanner.hpp"

#include <iostream>
#include <string>
#include <vector>

namespace {

void print_usage() {
    std::cout <<
        "secret-sentry - scan a directory (and optionally its full git history) for hardcoded secrets\n\n"
        "Usage:\n"
        "  secret-sentry scan <path> [options]\n\n"
        "Options:\n"
        "  --history          also scan every commit in git history, not just the working tree\n"
        "  --min-entropy N    entropy threshold (bits/char) for generic key=value matches (default 3.5)\n"
        "  --json             emit findings as a JSON array instead of a table\n"
        "  -h, --help         show this message\n\n"
        "Exit code is 1 if any secret is found (for CI gating), 0 otherwise.\n";
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '"' || c == '\\') out += '\\';
        out += c;
    }
    return out;
}

void print_json(const std::vector<sentry::Finding>& findings) {
    std::cout << "[\n";
    for (size_t i = 0; i < findings.size(); ++i) {
        const auto& f = findings[i];
        std::cout << "  {\"file\": \"" << json_escape(f.file) << "\", \"line\": " << f.line
                   << ", \"rule\": \"" << json_escape(f.rule_name) << "\", \"redacted\": \""
                   << json_escape(f.redacted) << "\"";
        if (f.commit) std::cout << ", \"commit\": \"" << json_escape(*f.commit) << "\"";
        std::cout << "}" << (i + 1 < findings.size() ? "," : "") << "\n";
    }
    std::cout << "]\n";
}

void print_table(const std::vector<sentry::Finding>& findings) {
    for (const auto& f : findings) {
        if (f.commit) {
            std::cout << "[" << *f.commit << "] " << f.file << ":" << f.line
                       << "  " << f.rule_name << "  " << f.redacted << "\n";
        } else {
            std::cout << f.file << ":" << f.line << "  " << f.rule_name << "  " << f.redacted << "\n";
        }
    }
}

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);

    if (args.empty() || args[0] == "-h" || args[0] == "--help") {
        print_usage();
        return args.empty() ? 2 : 0;
    }
    if (args[0] != "scan" || args.size() < 2) {
        print_usage();
        return 2;
    }

    const std::string path = args[1];
    bool scan_history = false;
    bool json_output = false;
    double min_entropy = 3.5;

    for (size_t i = 2; i < args.size(); ++i) {
        if (args[i] == "--history") {
            scan_history = true;
        } else if (args[i] == "--json") {
            json_output = true;
        } else if (args[i] == "--min-entropy" && i + 1 < args.size()) {
            min_entropy = std::stod(args[++i]);
        } else {
            std::cerr << "Unknown option: " << args[i] << "\n";
            return 2;
        }
    }

    std::vector<sentry::Finding> findings = sentry::scan_tree(path, min_entropy);
    if (scan_history) {
        auto history_findings = sentry::scan_git_history(path, min_entropy);
        findings.insert(findings.end(), history_findings.begin(), history_findings.end());
    }

    if (json_output) {
        print_json(findings);
    } else {
        print_table(findings);
        std::cerr << "\n" << findings.size() << " potential secret(s) found.\n";
    }

    return findings.empty() ? 0 : 1;
}

# secret-sentry

A small, dependency-free C++17 CLI that scans a directory — and optionally its
entire git history — for hardcoded secrets. Single static binary, no
interpreter or package manager required, drops straight into CI.

```
secret-sentry scan . --history
```

```
config.py:1  AWS Access Key ID  AKIA************MPLE
config.py:2  AWS Secret Access Key  wJal********************************K7WQ
[41b28e11bcbc] secrets.env:1  Generic Secret Assignment  AIza******************************FMBc

3 potential secret(s) found.
```

Exit code is `1` when anything is found, `0` otherwise — wire it into a
pre-commit hook or a CI job and it gates the build.

## Why another secret scanner

- **Single native binary.** No `pip install`, no `npm install`, no JVM. Build
  once, drop the executable anywhere.
- **Actually scans history.** `--history` walks `git log -p --all` so a key
  that was committed and later "removed" still gets flagged — deleting a line
  from HEAD doesn't delete it from the repo.
- **Findings are always redacted.** The report never prints the real secret
  value, only the first/last 4 characters — a security tool that leaks what it
  finds in its own log output is a bug, not a feature.

## Build

Requires a C++17 compiler and CMake.

```bash
cmake -B build
cmake --build build --config Release
```

On Windows without CMake, compiling directly also works from a Developer
Command Prompt:

```
cl /std:c++17 /EHsc /O2 /Isrc src\main.cpp src\scanner.cpp /Fe:secret-sentry.exe
```

## Usage

```
secret-sentry scan <path> [options]

  --history          also scan every commit in git history, not just the working tree
  --min-entropy N    entropy threshold (bits/char) for generic key=value matches (default 3.5)
  --json             emit findings as a JSON array instead of a table
```

## Detection rules

Fixed-prefix formats (AWS access key IDs, GitHub/GitLab/Slack/Stripe/Google
tokens, JWTs, PEM private key blocks) are matched directly — no ambiguity, no
placeholder filtering needed.

Two rules (`aws_secret_access_key = ...` and the generic
`api_key`/`secret`/`token`/`password` = `"..."` pattern) have no fixed
prefix, so every match is additionally checked against:

- **Shannon entropy** — the captured value must exceed `--min-entropy`
  bits/char (default 3.5), which real random secrets clear easily and English
  words or short placeholders don't.
- **A placeholder denylist** — values containing things like `changeme`,
  `example`, `your_api_key`, `placeholder`, or made of one repeated character
  are skipped regardless of entropy.

## Excluding paths

Drop a `.secretsentryignore` file at the scan root, one path substring per
line (`#` comments allowed):

```
# .secretsentryignore
legacy/
vendor/
*.snap
```

`.git`, `node_modules`, `.venv`/`venv`, `dist`, `build`, `__pycache__`,
`.idea`, `.vscode`, `target`, and `.next` are excluded by default. Binary
files and anything over 5MB are skipped automatically.

## Limitations

- `.secretsentryignore` matches are plain substrings, not full glob patterns.
- `--history` re-scans every added line in every commit on every run — fine
  for CI on a single repo, but not incremental; there's no cache of
  already-scanned commits yet.
- Detection rules are regex + entropy heuristics, not a secrets database —
  expect occasional false positives on genuinely high-entropy non-secret
  strings (hashes, generated IDs), and tune `--min-entropy` or
  `.secretsentryignore` accordingly.

## Roadmap

### Already implemented

- Working-tree scan plus full git-history scan (`--history`), so a secret
  removed from HEAD but still in a past commit gets caught.
- 11 built-in detection rules (AWS, GitHub, GitLab, Slack, Stripe, Google,
  JWTs, PEM private keys) plus entropy-checked generic `key = value` matching.
- Placeholder denylist and Shannon-entropy threshold to cut false positives
  on the generic rules.
- `.secretsentryignore` path exclusions, JSON/table output, CI-friendly exit
  codes.

### Will be implemented

- Full glob support in `.secretsentryignore` (currently plain substrings).
- Incremental history scanning — cache already-scanned commits instead of
  re-walking full history on every CI run.
- Pluggable custom rules via a config file, instead of only the 11 built-ins.
- A ready-made pre-commit hook script.

## License

MIT

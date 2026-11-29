# keyhound

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.75%2B-orange.svg)](https://www.rust-lang.org)

A fast, parallel secret, PII, and payment card scanner written in Rust with in-memory archive support and an interactive TUI — built by [legit\[biz\]](https://legitbiz.xyz).

## Features

- **Two-stage fast matching:** Single-pass `RegexSet` pre-filtering + targeted capture extraction, parallelized across CPU cores with `rayon`.
- **27+ built-in secret rules:** Detects AWS, GCP, Azure, GitHub, GitLab, npm, PyPI, Docker, HuggingFace, OpenAI, Anthropic, Stripe, Slack, Discord, SendGrid, Twilio, Shopify, and Telegram tokens, PEM private keys, database connection URIs, JWTs, Bearer tokens, plus generic high-entropy secret assignments.
- **PII & payment card detection (`--pii` / `--only-pii`):** Detects credit/debit cards (with Luhn validation), SSNs, IBANs, emails, phone numbers, and dates of birth.
- **Interactive TUI dashboard (`keyhound tui`):** Explore, filter, and triage secret, PII, card, and archive findings directly in your terminal with `ratatui`.
- **In-memory archive scanning (`-a` / `--scan-archives`):** Scans inside `.tar.gz`, `.tgz`, `.tar`, `.zip`, `.whl`, `.jar`, and `.crate` archives without extracting to disk, with built-in zip-bomb guards (`--max-file-size`, `--max-archive-size`).
- **Git history & pre-commit scanning:** Streams `git log -p` (catches secrets that were committed and later deleted) and `git diff --cached` (`--staged`), with `--rev`, `--since`, and `-n` filters.
- **Low false positives:** Shannon entropy and character-class checks, placeholder/env-var filtering, inline suppressions (`keyhound:ignore`, `gitleaks:allow`, `nosec`), binary/lockfile/minified-asset skipping, and `.gitignore` awareness.
- **CI-ready outputs:** Colored terminal (`pretty`), `json`, `ndjson`, and `sarif` (SARIF 2.1.0 for GitHub Code Scanning), plus `--baseline` support and `--fail-on-findings`.
- **Extensible:** Add custom rules and path/secret allowlists via TOML (`--config`).

## Installation

### From crates.io
```bash
cargo install keyhound
```

### From GitHub
```bash
cargo install --git https://github.com/legitbizxyz/keyhound
```

### From source
```bash
git clone https://github.com/legitbizxyz/keyhound.git
cd keyhound
cargo build --release
# Binary is at ./target/release/keyhound
```

### Arch Linux (AUR)
A `PKGBUILD` is included in [`aur/`](aur/PKGBUILD).

## Quick Start

```bash
# Launch the interactive TUI dashboard (scans secrets, PII, cards, and archives)
keyhound tui /path/to/repo

# Scan a directory for secrets
keyhound scan /path/to/repo

# Scan a directory for secrets + PII/cards + inside archives
keyhound scan /path/to/artifacts --pii --scan-archives

# Scan git history (last 500 commits)
keyhound git /path/to/repo -n 500

# Pre-commit hook check on staged changes
keyhound git . --staged --fail-on-findings

# Export SARIF 2.1.0 for GitHub Code Scanning
keyhound scan . --format sarif -o results.sarif

# Create a baseline and ignore existing findings on future runs
keyhound scan . --format json -o baseline.json
keyhound scan . --baseline baseline.json --fail-on-findings

# List all detection rules (including PII rules)
keyhound rules --pii
```

## CLI Reference

| Subcommand | Description |
| :--- | :--- |
| `keyhound scan [PATH]` | Scan a file or directory for hardcoded secrets, PII, and archives |
| `keyhound git [PATH]` | Scan git commit history or staged changes (`--staged`) |
| `keyhound tui [PATH]` | Launch the interactive terminal dashboard |
| `keyhound rules` | List all built-in (and optional custom) detection rules |

Common flags:
- `-f, --format <pretty|json|ndjson|sarif>` — Output format (default: `pretty`)
- `-o, --output <FILE>` — Write report to a file instead of stdout
- `-s, --min-severity <low|medium|high|critical>` — Minimum severity threshold
- `--pii` / `--only-pii` — Enable (or restrict to) PII & payment card detection
- `-a, --scan-archives` — Scan inside `.tar.gz`, `.tgz`, `.tar`, `.zip`, `.whl`, `.jar`, `.crate` in memory
- `-c, --config <FILE>` — Load custom TOML rules and allowlists
- `-b, --baseline <FILE>` — Ignore findings already present in a previous JSON report
- `--fail-on-findings` — Exit with code `1` when findings are detected
- `--no-entropy` — Disable generic high-entropy assignment detection
- `--no-redact` — Print full unredacted secrets (use with caution)

## Custom Configuration (`keyhound.toml`)

```toml
[[rules]]
id = "internal-api-token"
description = "Internal Service Token"
severity = "high"
pattern = '\b(INT_[A-Za-z0-9]{24})\b'
secret_group = 1
min_entropy = 3.5

[allowlist]
paths = ['^tests/fixtures/', '\.snap$']
secrets = ['^TEST_']
```

## Inline Suppressions

To suppress a known-safe line, add any of the following comments to that line:
- `keyhound:ignore`
- `gitleaks:allow`
- `nosec`

## License

MIT — see [LICENSE](LICENSE).

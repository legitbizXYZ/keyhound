<div align="center">

# keyhound

**v0.4.0**

**Your repo remembers every key you ever pasted into it. Your machine remembers even more. `keyhound` finds all of it.**

[![License: MIT](https://img.shields.io/badge/license-MIT-10b981?style=flat-square&labelColor=050505)](LICENSE)
[![AUR](https://img.shields.io/aur/version/keyhound?style=flat-square&color=10b981&labelColor=050505)](https://aur.archlinux.org/packages/keyhound)
[![Rust](https://img.shields.io/badge/rust-1.88%2B-34d399?style=flat-square&labelColor=050505)](https://www.rust-lang.org)
[![Zero Telemetry](https://img.shields.io/badge/network-none%20%C2%B7%20100%25%20local-0ea5e9?style=flat-square&labelColor=050505)](#scope--security)
[![legitbiz[research]](https://img.shields.io/badge/legitbiz%5Bresearch%5D-research.legitbiz.xyz-71717a?style=flat-square&labelColor=050505)](https://research.legitbiz.xyz)

</div>

> [!CAUTION]
> **legal notice**
>
> **we have been advised by our legal counsel not to release this binary.**
>
> keyhound is published as source code only. `legitbiz[research]` does not distribute, host, sign, or endorse any compiled keyhound executable. any binary you run, whether you built it yourself, installed it through `cargo`, or pulled it from a third-party package or mirror, was produced by you or by someone other than us, and is outside our control.
>
> **what this means for you**
>
> - **no official builds.** there are no release binaries attached to this repository and none will be provided. a prebuilt `keyhound` offered anywhere else is unofficial and unverified. treat it as untrusted.
> - **you build it, you own it.** compiling and running keyhound is your decision and your responsibility. read the source before you build it.
> - **authorized use only.** run keyhound only against code, repositories, artifacts, and data you own or have explicit written permission to examine. scanning systems or data without authorization may violate computer misuse, privacy, and data-protection laws where you are.
> - **you will handle sensitive data.** keyhound is designed to surface credentials, payment card numbers, government identifiers, and other personal information. whatever it finds is now in your hands, along with any legal duties to protect it, report it, or notify people. keyhound prints what it finds in plaintext unless you pass `--redact`, and terminal output, logs, and exported reports (`-o`, `e`) are copies of that data. store, transmit, and delete them accordingly.
> - **findings are not conclusions.** results may be incomplete or wrong. a clean scan does not mean a codebase is free of secrets or personal data, and a finding does not prove a credential is live or was exposed. don't rely on keyhound alone for compliance, audit, incident-response, or legal decisions.
> - **in-place redaction is destructive.** the TUI's `r` action rewrites files on disk. it does not revoke or rotate anything, and it does not touch git history, archives, backups, or copies elsewhere. back up first.
> - **no warranty, no liability.** keyhound is provided "as is" under the [MIT license](LICENSE), without warranty of any kind. to the maximum extent permitted by law, the authors and contributors are not liable for any claim, damage, data loss, or other liability arising from its use or misuse.
> - **not legal advice.** nothing in this repository is legal advice. if you are unsure whether you may scan something, or what to do with what you find, ask your own lawyer before you run it.
>
> by building, installing, or running keyhound you acknowledge that you have read this notice and accept these terms.

---

**`keyhound`** is a high-speed, parallel secret, PII, and payment-card scanner written in Rust. It hunts across working trees, multiple directories simultaneously, every commit in git history, in-memory archives (`.zip`, `.tar.gz`, `.whl`, `.jar`, `.crate`), and raw or multi-GB email mailboxes (`.eml`, `.emlx`, `.mbox`, Maildir — MIME attachments decoded on the fly) without writing a single temporary file to disk.

Run `keyhound` with no arguments to drop straight into its **interactive TUI**, pick high-value directories (`~/.ssh`, `~/.aws`, `~/.config`, `/etc`, `~/Downloads`, …), watch live progress and streaming findings roll in, and triage, baseline, or redact in place. **One binary. Zero network calls. Zero telemetry.**

<p align="center">
  <img src="https://raw.githubusercontent.com/legitbizXYZ/keyhound/main/assets/demo.gif" alt="keyhound scanning a working tree, git history, and gating CI with a baseline" width="900" />
</p>

## Why `keyhound`?

| | |
| :--- | :--- |
| **Interactive TUI by default** | Launch straight into a clean menu with OS-aware high-value directory presets, live progress bar, streaming results, full-screen inspection, in-place redaction, undo, and built-in workflows (`?`). |
| **True parallel multi-directory scanning** | Walk and scan multiple directories simultaneously across every CPU core—scanning begins immediately before traversal finishes. |
| **Sees where other scanners stop** | Reads `.env` and dotfiles, full git history (even UTF-16 blobs, commit messages, and `.gitattributes`-hidden diffs), nested archives in memory, and multi-GB mailboxes with decoded MIME attachments. |
| **High signal, low noise** | 84 curated rules backed by `RegexSet` prefiltering, per-rule Shannon entropy floors, placeholder rejection, cryptographic/checksum validators (Luhn, mod-97, SSA, ABA, BIP-39), and one-secret-one-finding deduplication. |
| **100% local & honest about blind spots** | Zero outbound traffic. Anything skipped due to permissions, size limits, or encrypted archives is explicitly reported in **not scanned** (`stats.unscanned`) rather than silently called clean. |

---

## Quick Start

Build from source (see [Install](#install) for all options):

```bash
git clone https://github.com/legitbizXYZ/keyhound.git
cd keyhound && cargo install --path .
```

Then run `keyhound`:

```bash
# Open the interactive TUI launch menu (default)
keyhound

# Parallel multi-directory sweep across high-value locations
keyhound scan ~/.ssh ~/.aws ~/.config ~/Downloads /etc --pii -a

# Audit an entire git repository's commit history
keyhound git . --all

# Gate CI on any new unbaselined secret (exit 1 on findings)
keyhound scan . --fail-on-findings --redact
```

---

## The Workflow: Find → Triage → Baseline → Gate

`keyhound` is built around one tight security loop: sweep everything, review what's real in the TUI, freeze accepted fingerprints into a baseline, and block regressions in pre-commit hooks and CI.

```text
  ┌──────────────────┐    ┌──────────────────┐    ┌──────────────────┐    ┌──────────────────┐
  │ 1. FIND          │ -> │ 2. TRIAGE        │ -> │ 3. BASELINE      │ -> │ 4. GATE          │
  │ parallel scan /  │    │ interactive TUI  │    │ fingerprint lock │    │ pre-commit + CI  │
  │ git / mail / zip │    │ redact & ignore  │    │ (-b baseline)    │    │ (--fail / SARIF) │
  └──────────────────┘    └──────────────────┘    └──────────────────┘    └──────────────────┘
```

### 1. Find

Sweep one or more directories in parallel. Hidden dotfiles like `.env` are scanned by default; `.gitignore` is respected for untracked files while committed files are always checked (and ignored `.env` files are flagged—pass `--include-ignored` to scan them too).

```bash
keyhound scan .                                       # current working tree (secrets)
keyhound scan ~/.ssh ~/.aws ~/.config /etc            # multiple directories in parallel
keyhound scan . --pii -a                              # + PII, payment cards & in-memory archives
keyhound scan ./dist -a -s high                       # release artifacts, high & critical only
keyhound scan ~/Mail -a --pii                         # mailboxes, decoded MIME parts & zip attachments
```

Run `keyhound scan` bare on a terminal and it asks where to scan, with the shortcuts you'd expect from a shell: `.` for the current directory, `..` for the parent, `~` for home, `-` for the previous directory, or any file or directory path. An empty answer notes that nothing was entered and scans `.`; `q` quits. Piped runs (CI, scripts) skip the prompt and scan `.` as before.

Then sweep git history—deleting a file never deletes the commit that leaked it:

```bash
keyhound git .                                        # full commit history, deduped by fingerprint
keyhound git . --staged                               # only staged changes (pre-commit check)
keyhound git . -n 500                                 # last 500 commits
keyhound git . --since "90 days ago"                  # recent history window
keyhound git . --rev main..feature                    # changes introduced by a branch
```

Every git finding carries its commit SHA, author, date, and subject so you know **which** key to rotate and **when** it leaked. Commit messages and UTF-16 files (common in Windows/PowerShell `.ps1`, `.reg`, `.config`, and `.env` exports, whose NUL bytes cause `git diff` to mark them binary and blind diff-based scanners) are scanned automatically, and repository git config tricks (`log.showRoot`, `diff.relative`, `.gitattributes` `-diff`/`binary`) cannot blind the scanner.

> **Plaintext by default, transparent about gaps:** `keyhound` shows matched values in full—and for whole-file secrets (private keys, password-manager exports, crypto wallets, service-account JSON), displays the full contents. Pass `--redact` to mask all output. Unreadable files, oversized text files (`--max-file-size`), and encrypted/corrupt archives are explicitly listed under **not scanned** (`stats.unscanned`), never quietly counted as clean.

### 2. Triage (Interactive TUI)

Run bare **`keyhound`** (or pass `-i` to any `scan` / `git` command) to enter the interactive terminal UI:

- **Single-pane Launch Menu:** Choose working tree, high-value directories, git history, staged changes, custom target path (`t`), **Settings** (`6`), or the styled **Help & Example Workflows** guide (`?` or `7`). Scan toggles stay on the menu (`p` PII, `a` archives, `e` email, `h` ignored, `u` masked); Settings is for configuration such as the rules browser and target path. Press `m` from triage, view, settings, rules, unscanned, or help to return to the menu.
- **High-Value Directories Picker (`2` or `d`):** Auto-detects sensitive locations on your machine (`~/.ssh`, `~/.aws`, `~/.config`, `~/.kube`, `~/.docker`, `~/Downloads`, `~/Desktop`, `~/Documents`, Mail, shell histories, `/etc`). Press `Space` to multi-select (or `a` for all) and `Enter` to scan them all in parallel.
- **Live Two-Pane Active Scan View:** The moment a scan starts, the left pane tracks your active targets and real-time `CRIT / HIGH / MED / LOW` totals while the **second pane** displays a live progress bar, throughput counters, active file path, and **live streaming results** as findings are discovered—then drops seamlessly into full triage.

<p align="center">
  <img src="https://raw.githubusercontent.com/legitbizXYZ/keyhound/main/assets/tui.gif" alt="keyhound TUI: filtering by category and severity, searching, ignoring a finding, saving a baseline" width="900" />
</p>

| Key | Action |
| :--- | :--- |
| `enter` | Open full-screen view (`j`/`k` scroll, `space`/`b` page, `n`/`p` next/prev finding, `esc` back) |
| `j` / `k`, `d` / `b`, `g` / `G` | Move / page / jump to top or bottom |
| `/` | Live search across path, rule ID, value, and commit metadata |
| `f` / `c` / `o` / `S` | Cycle severity / category / triage status / sort order (`severity`, `path`, `rule`) |
| `u` | Toggle hiding / showing secret values (redacts every known value visible in the source pane) |
| `i` / `I` / `z` | Ignore finding & advance / bulk ignore current view / undo last ignore |
| `r` | Redact inline value on disk (confirms first; works in full-screen view too) |
| `v` | Open the file in `$VISUAL` / `$EDITOR` at the exact line |
| `y` / `Y` | Copy `path:line` / displayed value to the system clipboard |
| `C` | Send the selected file to the host: `KEYHOUND_HANDOFF_DIR` (or `~/Downloads/keyhound`) when mounted, else the terminal clipboard over SSH |
| `U` | Inspect all unscanned files and why they were skipped |
| `m` / `R` | Return to the launch menu / rescan while preserving triage state |
| `s` / `e` | Save ignored fingerprints to baseline / export current view to `keyhound-report.json` |
| `?` / `q` | Open styled Help & Example Workflows guide / quit (guards unsaved baseline changes) |

> Accepted baseline findings load as ignored and stay out of your way—press `o` to review them or `i` to un-ignore. In-place redaction (`r`) only edits local files on disk; rotate keys found in git history, archives, or emails.

### 3. Baseline

A baseline stores stable fingerprints (`rule + project path + value`, independent of line numbers) so refactoring doesn't re-trigger accepted findings—while a *different* secret at the same path still alerts.

```bash
# Freeze everything currently present (ideal for adopting keyhound on a legacy repo)
keyhound scan . --save-baseline

# Or interactively ignore only accepted fixtures in the TUI (`i`, then `s`)
keyhound tui .
```

Inside a git repository, `keyhound.toml` and `keyhound-baseline.json` are discovered automatically from the scanned path up to the repo root (`--no-config` / `--no-baseline` to disable). One baseline covers `scan`, `git`, and `tui`. Any prior `keyhound` JSON report also works directly as a baseline (`-b report.json`).

### 4. Gate (Pre-Commit & CI)

Block new leaks before they ever leave a laptop or merge to `main`:

```bash
# Exit 1 on any new finding not in baseline (exit 2 on runtime errors)
keyhound scan . --fail-on-findings --redact
```

**Git pre-commit hook** (scans staged changes; never overwrites custom hooks without `--force`):

```bash
keyhound hook install                 # add --pii to include PII & cards
keyhound hook status                  # inspect hook state
keyhound hook uninstall               # cleanly remove
```

**GitHub Actions + Code Scanning (SARIF is always redacted):**

```yaml
- run: cargo install --git https://github.com/legitbizXYZ/keyhound
- run: keyhound scan . --fail-on-findings -f sarif -o keyhound.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: keyhound.sarif
```

---

## Red-Team Collection: `exfil`

After a host is compromised, the hard part is not finding one key: it is quickly
deciding what is worth taking, avoiding duplicate collection, and keeping a defensible
record of what left the machine. `keyhound exfil` stages those artifacts into a
hash-manifested bundle:

```bash
# Stage credentials, browser stores and shell history, then package and split it
keyhound exfil /home/operator -p creds,browser,history --archive --split 5M -o ./exfil

# Include documents too, but keep the bundle under 500 MB
keyhound exfil ~ -p all --max-total-size 500M -o ./exfil

# Encrypt to a GPG recipient, split the ciphertext, and keep CSV/JSONL manifests
keyhound exfil /home/operator -p creds --archive --gpg-recipient ops@example.com \
  --split 5M --manifest-formats jsonl,csv

# Resume an interrupted collection from its existing manifest
keyhound exfil /home/operator --resume -o ./exfil

# Preview without writing anything
keyhound exfil / --profile system --dry-run
```

Profiles are path-aware (`creds`, `browser`, `cloud`, `dev`, `history`, `vpn`,
`wallet`, `system`, `docs`, `all`) so a browser cookie database or a WireGuard
config is collected even when no regex calls it a "secret". Every collected file is
also scanned, and the manifest records the matched rule IDs and severity without
storing the secret itself:

- `manifest.json` — source path, bundle path, SHA-256, size, mode, mtime, profiles,
  matched rules, and duplicate aliases. `--manifest-formats jsonl,csv` adds
  line-oriented and spreadsheet renderings.
- `files/<root>/<original path>` — a mode-`0600` copy, never a symlink.
- `keyhound-exfil.tar.gz` (or `.gpg` / `.age` with `--gpg-recipient` /
  `--age-recipient`) and numbered parts plus a hashed parts index when
  `--archive` / `--split` are used. Encrypted archives are split as ciphertext,
  and the plaintext archive is removed after successful encryption.
- `--resume` continues from an existing `staging/manifest.json`, deduplicating by
  content hash instead of starting over.

`exfil` never opens a network connection, installs persistence, or modifies the
source tree. Transport is left to the operator's infrastructure. Use it only on
hosts you own or are explicitly authorized to assess.

---

## What It Detects

**84 built-in rules** (**72 secret**, **6 financial**, **6 PII**). Secrets, private keys, password-manager exports, 2FA URIs, BIP-39 seed phrases, and crypto wallets run **by default**; add `--pii` to enable payment cards, IBANs, routing numbers, and personal data, or `--only-pii` to audit data dumps and logs exclusively. Run `keyhound rules --pii` (or press `6` in the TUI) to inspect every rule, severity, and entropy threshold.

| Category | Coverage |
| :--- | :--- |
| **Cloud & Data** | AWS access key ID + secret, GCP API key + OAuth token + service-account JSON, Azure storage connection strings, DigitalOcean, Cloudflare API token + Origin CA key, Fly.io, Heroku, Supabase, PlanetScale, Databricks |
| **Code & Registries** | GitHub classic + fine-grained PATs, GitLab PATs, npm, PyPI, Docker Hub, Hugging Face, Netlify, Vercel Blob |
| **AI Providers** | OpenAI, Anthropic API + admin keys + OAuth tokens, Groq, xAI, Replicate, Perplexity |
| **SaaS & Dev Tools** | Stripe live/restricted, Square, Slack tokens + webhooks, Discord webhooks, SendGrid, Mailchimp, Twilio, Shopify, Telegram bot, Sentry DSN, Linear, Notion, Datadog API + app keys, New Relic, Postman, Figma, Airtable |
| **Infra & Secrets Managers** | Terraform Cloud, Pulumi, 1Password service accounts, Doppler |
| **Crypto Wallets** | BIP-39 seed phrases (any formatting: wrapped, numbered, comma/quoted, uppercase), Ethereum keystore JSON, MetaMask vaults |
| **Keys, Auth & Dotfiles** | PEM, PGP & PuTTY private keys, `otpauth://` TOTP/HOTP secrets, `.netrc`, `.git-credentials`, `.npmrc`, `.htpasswd`, HTTP `Basic` auth headers |
| **Web Roots & CLI** | PHP `define()` credentials (`wp-config.php`), ODBC/ADO.NET/JDBC connection strings, XML config passwords (`web.config`, `settings.xml`, `tomcat-users.xml`), CLI inline passwords (`sshpass`, `mysql -p`, `curl -u`, `wget`, `PGPASSWORD`) |
| **Password Exports** | Plaintext CSV & JSON exports from Chrome, Firefox, Safari, Bitwarden, LastPass, 1Password, KeePassXC |
| **Generic Credentials** | Database connection URIs (`postgresql+psycopg2://`, `redis://`, etc.), JWTs, hardcoded `Bearer` headers, high-entropy & hex credential assignments |
| **Financial (`--pii`)** | Payment card numbers (Luhn-validated), IBANs (mod-97), US ABA routing numbers (checksum-validated) |
| **PII (`--pii`)** | US SSNs (SSA-validated + contextual), passport numbers, dates of birth, phone numbers, email addresses |

### Built for Speed

1. **Single-pass `RegexSet` prefilter:** One pass decides which specific rules can match a file; only matching rules extract captures. Multi-line and whole-buffer rules run separately with literal prefilters intact.
2. **Work-stealing parallel walk:** Directory traversal and scanning execute concurrently on the same thread pool via `ignore`, even across multiple root directories at once.
3. **Smart default excludes:** Binaries, media, lockfiles, minified bundles, and source maps are skipped automatically (`--no-default-excludes` overrides).

### Built for Signal, Not Noise

- **One secret, one finding:** A provider token inside a database URL, `Bearer` header, or `.npmrc` line is reported once by its specific provider rule.
- **Mathematical validation:** Luhn, IBAN mod-97, SSA area/group ranges, ABA routing checksums, and full BIP-39 wordlist verification eliminate false positives on random numbers and prose.
- **Entropy & placeholder filtering:** Per-rule Shannon entropy floors, character-class checks, and placeholder rejection (`${VAR}`, `{{token}}`, `process.env.*`, `your_api_key`, `EXAMPLE`, `changeme`, repeated characters).
- **Standard inline suppressions:** Honors `keyhound:ignore`, `gitleaks:allow`, `nosec`, `pragma: allowlist secret`, and `secret-scan:ignore` on the offending line.

---

## Deep Inspection: Mailboxes & Archives

### Email Mailboxes (On by Default)

`.eml`, `.emlx`, `.mbox`, and extension-less Maildir messages are parsed automatically on every `scan` and `tui` run (`--no-mail` disables):

- Raw messages are scanned with exact line numbers (`inbox.mbox:4812`).
- Base64 and quoted-printable MIME parts are decoded in memory—catching keys hidden in attached `.env` files or split across soft line breaks (`inbox.mbox::msg-37::prod.env:2`).
- Nested forwarded messages (`message/rfc822`) are followed recursively, and zipped/tarred attachments open automatically when `-a` is enabled.
- Multi-GB exports (Google Takeout `.mbox`, Apple Mail, Thunderbird `Inbox`) stream one message at a time under `--max-archive-size` and `--max-file-size` memory budgets.

### In-Memory Archives (`-a` / `--scan-archives`)

Inspects `.tar.gz`, `.tgz`, `.tar`, `.zip`, `.whl`, `.jar`, and `.crate` completely in memory—nothing is ever extracted to disk. Findings pinpoint exact inner paths (`dist/release.zip::settings.py:3`). Built-in zip-bomb protection enforces `--max-file-size` (default `2 MiB` per entry) and `--max-archive-size` (default `64 MiB` uncompressed per archive; both accept human units like `10M`).

---

## Install

Requires **Rust 1.88+**. Because `keyhound` is distributed strictly as source code, build it locally:

```bash
# Build and install directly from source (recommended)
git clone https://github.com/legitbizXYZ/keyhound.git
cd keyhound && cargo install --path .

# Or install directly via git / crates.io / AUR / BlackArch
cargo install --git https://github.com/legitbizXYZ/keyhound
cargo install keyhound
yay -S keyhound                                       # Arch Linux (AUR)
sudo pacman -S keyhound                               # BlackArch Linux
```

To compile without installing globally:

```bash
cargo build --release                                 # outputs ./target/release/keyhound
```

### Update & Uninstall

`keyhound` detects whether this copy came from Cargo, Homebrew, pacman, or a
manual build, then uses the right command:

```bash
keyhound update --dry-run      # show what would run
keyhound update --yes          # update without prompting
keyhound uninstall --yes       # remove via the owning package manager
```

A manual copy has no update source to infer, so `update` asks you to rebuild from
source (or pass `--method cargo`). `uninstall` removes a manual binary directly.
Use `--method <cargo|homebrew|pacman|manual>` to override detection. The scanner
itself still makes no network calls; only the explicit `update` command does.

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `keyhound` | Launch the interactive TUI menu (default) |
| `keyhound tui [PATHS...]` | Open the interactive TUI launch menu for one or more paths (use `scan -i` or `git -i` to jump straight into triage) |
| `keyhound scan [PATHS...]` | Scan one or more files or directories in parallel (prompts for a target on a terminal when omitted) |
| `keyhound git [PATH]` | Scan commit history (or staged index with `--staged`) |
| `keyhound exfil [PATHS...]` | Stage high-value host files into a hash-manifested, optionally archived/split bundle |
| `keyhound update [--dry-run] [--yes]` | Update via the detected package manager (`--method` overrides) |
| `keyhound uninstall [--dry-run] [--yes]` | Uninstall via the detected package manager, or remove a manual binary |
| `keyhound hook <install\|uninstall\|status>` | Manage the git pre-commit hook |
| `keyhound rules` | List active built-in & custom detection rules (`--pii`, `--only-pii`, `-c`) |

### Shared Flags (`scan` & `git`)

| Flag | Description |
| :--- | :--- |
| `-f, --format <pretty\|json\|ndjson\|sarif\|grep>` | Output format (default: `pretty`; `grep` emits `path:line:preview` in file order, one line per match) |
| `-o, --output <FILE>` | Write report to file instead of stdout (owner-only `0600` when unredacted) |
| `-s, --min-severity <low\|medium\|high\|critical>` | Filter findings below threshold |
| `--pii` / `--only-pii` | Include PII & card rules / run PII & card rules exclusively |
| `-c, --config <FILE>` | Load custom rules & allowlists from TOML |
| `-b, --baseline <FILE>` | Suppress fingerprints from a baseline or previous JSON report |
| `--save-baseline` | Write all reported fingerprints to the baseline |
| `-i, --interactive` | Open scan results directly in the TUI |
| `--fail-on-findings` | Exit `1` on findings (with `-i`, exit `1` if findings remain open) |
| `--no-entropy` | Disable generic high-entropy secret detection |
| `--loose-passwords` | Enable relaxed `grep -rni password`-style matching for short/low-entropy assignments (only reports values no other rule finds) |
| `-k, --keyword <TERM>` | Ad-hoc case-insensitive keyword hunt (repeatable, like `grep -rni <term>`); adds findings, never hides others, and the term itself is not masked by `--redact` |
| `-q, --quiet` | Suppress stderr warnings, progress output, and tips (like `2>/dev/null`) |
| `--redact` | Mask all secret/PII values in output and reports |

- **`scan`-only flags:** `-a` / `--scan-archives`, `--no-mail`, `--include-ignored`, `--skip-hidden`, `--max-file-size`, `--max-archive-size`, `-j <threads>`.
- **`git`-only flags:** `--staged`, `-n <commits>`, `--rev <range>`, `--since <date>`, `--all`, `--all-occurrences`, `-j <threads>`.

### Custom Rules & Allowlists (`keyhound.toml`)

Drop a `keyhound.toml` in your project root (loaded automatically, or pass `-c <file>`):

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

Unknown config keys and out-of-range `secret_group` indices are caught immediately at startup.

---

## Scope & Security

`keyhound` is intended strictly for auditing code, workstations, artifacts, and data you own or have explicit written authorization to inspect. Values are displayed in plaintext by default so you can verify and rotate real leaks quickly—always pass `--redact` in CI pipelines or whenever logs and reports may be stored or shared. SARIF output is always redacted.

Found a vulnerability or bug in `keyhound` itself? Report it privately to **`research@legitbiz.xyz`** ([PGP key](https://research.legitbiz.xyz/research-legitbiz.asc)).

## License

MIT — see [LICENSE](LICENSE).

---

## More from [`legit{biz} —research`](https://research.legitbiz.xyz)

| Tool | What it does | Install |
| :--- | :--- | :--- |
| **[doxxx](https://github.com/legitbizXYZ/doxxx)** | Local-first username, email & phone OSINT CLI + MCP server (3,158 modules, 5-hop pivots) | `uv tool install doxxx` · `brew install legitbizXYZ/tap/doxxx` · `yay -S doxxx` |
| **[govint](https://github.com/legitbizXYZ/govint)** | Public-records OSINT across 20 US databases into one entity graph & sourced dossier | `uv tool install govint` · `brew install legitbizXYZ/tap/govint` · `yay -S govint` |
| **[unredact.tools](https://github.com/legitbizXYZ/unredact.tools)** | Inspect & scrub leaking metadata, failed PDF redactions, hidden layers & tracking dots | `uv tool install unredact-tools` · `brew install legitbizXYZ/tap/unredact-tools` · `yay -S unredact-tools` |
| **[bettertui](https://github.com/legitbizXYZ/bettertui)** | Textual TUI & local web dashboard driving `bettercap` over its REST/WebSocket API | `uv tool install bettercaptui` · `brew install legitbizXYZ/tap/bettertui` · `yay -S bettertui` |
| **[amass-wizard](https://github.com/legitbizXYZ/amass-wizard)** | Interactive OWASP Amass v5 configurator with key import & parallel 22-API validation | `brew install legitbizXYZ/tap/amass-wizard` · `yay -S amass-wizard` |
| **[hydra-onion](https://github.com/legitbizXYZ/hydra-onion)** | Hardened loopback-only Tor v3 onion service wrapper with x25519 client auth | `git clone https://github.com/legitbizXYZ/hydra-onion` |

---

<div align="center">
  <sub>Built by <a href="https://research.legitbiz.xyz"><strong><code>legitbiz[research]</code></strong></a> · <a href="https://research.legitbiz.xyz">research.legitbiz.xyz</a> · Take back your stack.</sub>
</div>

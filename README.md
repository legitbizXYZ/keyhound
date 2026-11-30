# keyhound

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
> - **you will handle sensitive data.** keyhound is designed to surface credentials, payment card numbers, government identifiers, and other personal information. whatever it finds is now in your hands, along with any legal duties to protect it, report it, or notify people. disabling redaction (`--no-redact`, `u` in the TUI) and exporting reports (`-o`, `e`) creates copies of that data. store, transmit, and delete them accordingly.
> - **findings are not conclusions.** results may be incomplete or wrong. a clean scan does not mean a codebase is free of secrets or personal data, and a finding does not prove a credential is live or was exposed. don't rely on keyhound alone for compliance, audit, incident-response, or legal decisions.
> - **in-place redaction is destructive.** the TUI's `r` action rewrites files on disk. it does not revoke or rotate anything, and it does not touch git history, archives, backups, or copies elsewhere. back up first.
> - **no warranty, no liability.** keyhound is provided "as is" under the [MIT license](LICENSE), without warranty of any kind. to the maximum extent permitted by law, the authors and contributors are not liable for any claim, damage, data loss, or other liability arising from its use or misuse.
> - **not legal advice.** nothing in this repository is legal advice. if you are unsure whether you may scan something, or what to do with what you find, ask your own lawyer before you run it.
>
> by building, installing, or running keyhound you acknowledge that you have read this notice and accept these terms.

[![License: MIT](https://img.shields.io/badge/license-MIT-10b981?style=flat-square&labelColor=050505)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.75%2B-34d399?style=flat-square&labelColor=050505)](https://www.rust-lang.org)
[![web](https://img.shields.io/badge/web-research.legitbiz.xyz-71717a?style=flat-square&labelColor=050505)](https://research.legitbiz.xyz)

**your repo remembers every key you ever pasted into it. keyhound finds them.**

a parallel secret, PII, and payment card scanner written in rust. it reads the working tree, every commit in git history, the inside of archives, and email (`.eml` / `.mbox`, attachments decoded), all in memory with nothing extracted to disk, then hands you a TUI to triage what it found. one static binary. no network calls. no telemetry.

<p align="center">
  <img src="assets/demo.gif" alt="keyhound scanning a working tree, git history, and gating CI with a baseline" width="900" />
</p>

---

## workflow

keyhound is built around one loop: **find → triage → baseline → gate**. sweep once, decide what's real, freeze what's accepted, and fail the build on anything new.

```
  ┌────────────┐    ┌────────────┐    ┌────────────┐    ┌────────────┐
  │ 1. find    │ -> │ 2. triage  │ -> │ 3. baseline│ -> │ 4. gate    │
  │ scan / git │    │ tui        │    │ -b file    │    │ ci + hook  │
  └────────────┘    └────────────┘    └────────────┘    └────────────┘
```

### 1. find

sweep the working tree. hidden files like `.env` are scanned by default; `.gitignore` is respected.

```bash
keyhound scan .                       # secrets only
keyhound scan . --pii -a              # + PII/cards + inside archives
keyhound scan ./dist -a -s high       # release artifacts, high+ only
keyhound scan ~/Mail -a               # mailboxes, attachments, zipped attachments
```

then dig through history. deleting a file doesn't delete the commit that added it.

```bash
keyhound git .                        # full history, deduped by fingerprint
keyhound git . -n 500                 # last 500 commits
keyhound git . --since "90 days ago"
keyhound git . --rev main..feature    # just this branch
```

history findings carry the commit, author, date, and subject so you know which key to rotate and when it leaked.

### 2. triage

open the results in the TUI: `keyhound tui .`, or add `-i` to any `scan` / `git` run.

<p align="center">
  <img src="assets/tui.gif" alt="keyhound TUI: filtering by category and severity, searching, ignoring a finding, saving a baseline" width="900" />
</p>

| key | action |
| :--- | :--- |
| `j` / `k`, `d` / `b`, `g` / `G` | move / page / jump to top or bottom |
| `/` | live search across path, rule, and snippet |
| `f` | cycle severity filter (all / crit / high+ / med+) |
| `c` | cycle category filter (all / secret / financial / PII) |
| `u` | toggle the unredacted value preview |
| `i` | mark a finding as ignored (accepted risk, test fixture, false positive) |
| `r` | redact the value in place in the local file (asks first) |
| `s` | save ignored fingerprints to `keyhound-baseline.json` |
| `e` | export the current filtered view to `keyhound-report.json` |
| `?` / `q` | help / quit |

in-place redaction only applies to files on disk. archive entries, email attachments, and git history can't be rewritten from the TUI: rotate the key.

the source pane redacts every known value on screen, not just the selected one, until you press `u`.

### 3. baseline

a baseline is a list of fingerprints keyhound should stop reporting. fingerprints hash rule + path + value, not line number, so moving code around doesn't break them.

```bash
# accept everything currently present (legacy repo, first rollout)
keyhound scan . -f json -o baseline.json

# or only what you explicitly ignored in the TUI (`i`, then `s`)
keyhound tui . -b keyhound-baseline.json
```

any previous keyhound JSON report works as a baseline too.

### 4. gate

fail on anything not in the baseline:

```bash
keyhound scan . -b baseline.json --fail-on-findings   # exit 1 on new findings
```

**pre-commit hook** (`.git/hooks/pre-commit`):

```bash
#!/bin/sh
exec keyhound git . --staged --fail-on-findings
```

**github actions** with code scanning:

```yaml
- run: cargo install keyhound
- run: keyhound scan . -b baseline.json -f sarif -o keyhound.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: keyhound.sarif
```

---

## install

```bash
cargo install keyhound                                         # crates.io
cargo install --git https://github.com/legitbizXYZ/keyhound    # latest main
yay -S keyhound                                                # arch (AUR)
```

from source:

```bash
git clone https://github.com/legitbizXYZ/keyhound.git
cd keyhound && cargo build --release    # ./target/release/keyhound
```

the AUR `PKGBUILD` lives in [`aur/`](aur/PKGBUILD).

---

## what it detects

78 built-in rules (66 secret, 6 financial, 6 PII). the card/IBAN/routing and PII rules need `--pii`; everything else — including crypto seed phrases and wallets — is found by a plain `keyhound scan`. run `keyhound rules --pii` for the full table with severities and entropy floors.

| category | rules |
| :--- | :--- |
| **cloud** | AWS access key id + secret, GCP API key + OAuth token, Azure storage connection string, Google service-account JSON, DigitalOcean, Cloudflare API token + Origin CA key, Fly.io, Heroku, Supabase, PlanetScale, Databricks |
| **code hosting / registries** | GitHub classic + fine-grained PAT, GitLab PAT, npm, PyPI, Docker Hub, Hugging Face, Netlify, Vercel Blob |
| **AI** | OpenAI, Anthropic API + admin keys, Groq, xAI, Replicate, Perplexity |
| **SaaS / dev tools** | Stripe live/restricted, Square, Slack token + webhook, Discord webhook, SendGrid, Mailchimp, Twilio, Shopify, Telegram bot, Sentry DSN, Linear, Notion, Datadog API + app keys, New Relic, Postman, Figma, Airtable |
| **infra / secrets management** | Terraform Cloud, Pulumi, 1Password service account, Doppler |
| **crypto wallets** | BIP-39 seed phrases, Ethereum keystore JSON, MetaMask vault |
| **2FA** | `otpauth://` TOTP/HOTP secrets |
| **SSH / keys** | PEM private keys, PuTTY private key files |
| **password manager exports** | plaintext browser/manager CSV and JSON exports with credential columns |
| **credential dotfiles** | `.netrc` passwords, `.git-credentials` URLs, `.npmrc` auth tokens |
| **generic** | DB connection URIs with credentials, JWTs, hardcoded `Bearer` headers, high-entropy assignments |
| **financial** (`--pii`) | card numbers (Luhn), IBAN (mod-97), US ABA routing (checksum) |
| **PII** (`--pii`) | US SSN (SSA-validated + contextual), passport, date of birth, phone, email |

the seed phrase, 2FA, wallet, password-export, and dotfile rules are found by a plain `keyhound scan` without `--pii` (seed phrases and crypto wallets are labeled *financial* but still scanned by default).

`--only-pii` drops the secret rules entirely, for auditing data exports, logs, and support dumps.

### how it stays fast

1. a single `RegexSet` pass over each file decides which rules could match at all.
2. only those rules run capture extraction.
3. the directory walk and the scan run in parallel across cores (`ignore`'s parallel walker), so scanning starts before the walk finishes.

binaries, images, lockfiles, minified bundles, and source maps are skipped by default (`--no-default-excludes` to include them).

### how it stays quiet

- per-rule Shannon entropy floors and character-class checks
- placeholder filtering: `${VAR}`, `{{token}}`, `process.env.*`, `your_api_key`, `EXAMPLE`, `changeme`, repeated characters
- validators for structured data: Luhn, mod-97, SSA ranges, ABA checksums
- inline suppressions on the offending line: `keyhound:ignore`, `gitleaks:allow`, `nosec`, `pragma: allowlist secret`, `secret-scan:ignore`

### email

`.eml`, `.emlx`, and `.mbox` files (plus extension-less Maildir messages, detected by their headers) are parsed on every `scan` and `tui` run. `--no-mail` turns it off.

- the raw message is scanned with real line numbers, so headers and plain bodies point at `inbox.mbox:4812`
- base64 and quoted-printable parts are decoded and scanned too: a key in an attached `.env`, or one split across a quoted-printable soft line break, is found at `inbox.mbox::msg-37::prod.env:2`
- forwarded messages are followed; zip / tar attachments are opened with `-a`
- images, audio, video, and fonts are skipped; a value seen in the raw text isn't reported again from its decoded part
- mailboxes are streamed one message at a time, so a multi-GB Takeout `.mbox` is fine. each message is capped at `--max-archive-size`, each decoded part at `--max-file-size`

pair it with `--pii` to also flag the addresses, phone numbers, and card numbers people email around.

### archives

`-a` / `--scan-archives` reads `.tar.gz`, `.tgz`, `.tar`, `.zip`, `.whl`, `.jar`, and `.crate` in memory. findings point inside the archive (`dist/release.zip::settings.py:3`). zip-bomb guards: `--max-file-size` (default 2 MiB per entry) and `--max-archive-size` (default 64 MiB uncompressed per archive).

---

## reference

| subcommand | does |
| :--- | :--- |
| `keyhound scan [PATH]` | scan a file or directory |
| `keyhound git [PATH]` | scan commit history, or staged changes with `--staged` |
| `keyhound tui [PATH]` | scan and open the triage dashboard (PII + archives + email on; `--no-pii`, `--no-archives`, `--no-mail`, `--git`) |
| `keyhound rules` | list detection rules (`--pii`, `--only-pii`, `-c`) |

shared flags for `scan` and `git`:

| flag | does |
| :--- | :--- |
| `-f, --format <pretty\|json\|ndjson\|sarif>` | output format (default `pretty`) |
| `-o, --output <FILE>` | write to a file instead of stdout |
| `-s, --min-severity <low\|medium\|high\|critical>` | drop findings below this |
| `--pii` / `--only-pii` | add PII + card rules / use only them |
| `-c, --config <FILE>` | custom rules and allowlists (TOML) |
| `-b, --baseline <FILE>` | ignore fingerprints from a baseline or prior JSON report |
| `-i, --interactive` | open results in the TUI |
| `--fail-on-findings` | exit `1` if anything is reported |
| `--no-entropy` | disable the generic high-entropy rule |
| `--no-redact` | print full values. don't pipe this into CI logs |

`scan` only: `-a`, `--no-mail`, `--include-ignored`, `--skip-hidden`, `--max-file-size`, `--max-archive-size`, `-j <threads>`.
`git` only: `--staged`, `-n <commits>`, `--rev <range>`, `--since <date>`, `--all-occurrences`.

### custom rules (`keyhound.toml`)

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

```bash
keyhound scan . -c keyhound.toml
```

---

## scope

keyhound is for auditing code, artifacts, and data you own or are authorized to test. output is redacted by default. treat `--no-redact`, `u`, and exported reports as sensitive.

found a bug in keyhound itself? report it privately: `research@legitbiz.xyz` ([PGP](https://research.legitbiz.xyz/research-legitbiz.asc)).

## license

MIT. see [LICENSE](LICENSE).

<sub>part of <a href="https://research.legitbiz.xyz"><code>legitbiz[research]</code></a>. take back your stack.</sub>

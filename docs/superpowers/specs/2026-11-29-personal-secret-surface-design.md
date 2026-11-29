# keyhound: personal secret-surface expansion

Status: approved-pending
Date: 2026-11-29

## Intent & why

keyhound today answers "what secrets did I leak into code, git history, and
archives?" This work broadens it to "what sensitive material is sitting on my
machine, anywhere?" — the credentials, keys, wallets, and 2FA material a person
accumulates across their filesystem, browser exports, documents, and even
screenshots. The user's attack surface is bigger than their repos, and keyhound
should audit all of it with the same find → triage → baseline → gate loop.

## Goals

- Detect many more secret *types*: crypto seed phrases, 2FA/TOTP material, SSH
  keys, crypto wallets, password-manager/browser exports, dotfile credential
  stores, and ~30 more API providers.
- Scan more *places*: a `home` preset that sweeps the usual sensitive locations
  on the machine.
- Scan more *media*: office documents, and images (QR codes always; OCR for
  screenshots/photos of seed phrases and codes).
- Keep the existing engine's quietness (validators, entropy floors, placeholder
  filtering) and the redact-by-default, no-network, no-telemetry guarantees.
- Image scanning must stay usable on large photo libraries (thousands of files).

## Non-goals

- A background agent, watcher, or anything that runs unattended.
- Any network call or exfiltration. Everything stays local; output stays
  redacted by default.

## Anti-goals (would make this a failure even if it "worked")

- **Decrypting live browser or OS credential stores** (Chrome `Login Data`,
  Firefox `key4.db`/`logins.json`, Keychain, DPAPI, GNOME Keyring). This is the
  infostealer technique and the stores are encrypted at rest. keyhound detects
  only the *plaintext exports* a user creates and leaves behind. This line is
  not crossed.
- OCR'ing every image by default (would make a scan take hours).
- Turning keyhound into a password manager or wallet tool. It finds and
  triages; it does not store, decrypt, or use what it finds.

## Constraints

- "OCR is core" (user decision): native deps for OCR are sanctioned. A
  `--features ocr` cargo flag still produces a lean binary without libtesseract
  for people who want it; QR decoding is pure-Rust and always present.
- Reuse the existing scan engine (rules, validators, fingerprints, baseline,
  TUI, output) unchanged in behavior. One addition to the engine is sanctioned:
  a **whole-buffer (multi-line) scan mode** for rules that can't be matched one
  line at a time (see Engine note). Per-line scanning stays the default and
  keeps its current behavior.
- Findings from any new source flow through the same `Finding` model, so the
  TUI, JSON/SARIF output, and baselining work with no per-source special-casing.

## Approaches considered

- **A — Unified extractor layer (chosen).** Generalize what `archive.rs` and
  `mail.rs` already do into one concept: a *content extractor* turns a file (or
  an in-memory buffer) into zero or more `(virtual_path, text)` scannable
  buffers; the core scans buffers. Archives, mail, office docs, and images all
  become extractors behind one dispatch point, which owns budget, nesting depth,
  and cross-source dedup. Costs an up-front refactor of two working modules;
  every later media type is then a small, isolated addition. Chosen because
  images *and* office docs *and* the home preset are all in scope, so ≥4 content
  types are certain, and this is the only approach where each is additive rather
  than a new silo.
- **B — Bolt-on subcommand.** `keyhound images` as a separate path like `git`.
  Rejected: photos wouldn't be covered by a normal `scan .`/`home` sweep without
  duplicating the parallel walk, and each media type repeats itself.
- **C — Inline each case.** Add image/office branches next to the archive/mail
  branches in `scan_candidate`. Rejected: `scan_candidate` becomes unmaintainable
  by the 4th media type and budget/dedup logic gets copy-pasted.

## Architecture (approach A)

A content extractor has the shape (final trait/enum form left to the builder):

```
fn extract(input: Source, ctx: &ExtractCtx) -> ExtractOutput
//   Source       = on-disk path, or in-memory (bytes, virtual_path)
//   ExtractOutput = text buffers to scan, nested sources to recurse into,
//                   plus scanned/skipped/bytes counters
```

- The core scanner picks an extractor by sniffing (extension + content), calls
  it, and runs `scan_text` on each returned buffer under its virtual path.
- One dispatcher owns: per-entry size cap (`--max-file-size`), per-container
  budget (`--max-archive-size`), nesting depth, and the existing
  `(rule_id, raw_secret)` dedup within a container (already in mail.rs).
- `archive.rs` and `mail.rs` are refactored to *be* extractors. Their current
  behavior and tests must stay green — this refactor is behavior-preserving.
- `ScanStats` gains counters already started in prior work (`emails_scanned`);
  add `images_scanned`, `ocr_images`, `documents_scanned` as needed.

This keeps `Finding` and everything downstream untouched.

### Engine note: per-line vs whole-buffer rules (resolves builder gaps 1, 2)

The current engine is strictly line-oriented: `scan_text` isolates each line and
no regex can span `\n`. That's fine for every existing rule and most new ones,
but **seed phrases are routinely multi-line** (one word per line, numbered, or
wrapped). So:

- A rule carries a scan mode: **per-line** (default, unchanged) or
  **whole-buffer**. Whole-buffer rules run once against the normalized buffer
  (collapse runs of whitespace/newlines to single spaces) so a mnemonic laid out
  vertically still matches. Column/line reported is the match's start.
- **Seed-phrase and password-export signatures are whole-buffer rules.**
- **Validator-only gating for low-diversity rules:** a valid BIP-39 mnemonic is
  all-lowercase words (one char class, low entropy), so the seed-phrase and
  otpauth-base32 rules set **no `min_entropy` and no `min_char_classes`** — the
  checksum/base32 validator is the whole filter. Builder must also confirm the
  validator runs effectively (today `is_likely_placeholder` and generic-overlap
  suppression run before the validator in `scan_line`; a whole-buffer wordlist
  phrase won't trip the placeholder heuristic, but verify).

## Stage 1 — detection rules

Additions to `builtin_*_rules()` and `validators.rs`. Standard
regex+entropy+char-class gating as existing rules, **except** the validator-only
rules called out above.

- **BIP-39 seed phrase** (whole-buffer, new validator, no entropy/char floor):
  12/15/18/21/24 lowercase words from the embedded 2048-word BIP-39 English
  wordlist, validated by the mnemonic checksum so false positives are near zero.
  Category: reuse `Financial` (builder may introduce `Wallet` only if it reads
  wrong in the TUI category filter). Critical. Redaction: show first+last word
  only.
- **otpauth URI** (per-line, validator-only): `otpauth://totp/...?secret=<BASE32>`
  (authenticator exports, decoded QR payloads). Validate the base32 secret. High.
- **SSH private keys**: broaden `private-key-pem`; detect PuTTY `.ppk` bodies;
  flag passphrase-less OpenSSH keys (no `ENCRYPTED`). Critical.
- **Password-export signatures** (whole-buffer, content not filename) —
  **report = flag the file** (user decision): emit exactly **one** finding per
  file whose content matches a known export shape (Chrome/Edge/Firefox CSV header
  `name,url,username,password,...`; Bitwarden/LastPass/1Password CSV/JSON export
  shapes). The finding's `secret`/`line_preview` is the matched header/shape, not
  any row; severity Critical; message makes clear it's a plaintext credential
  export. It does **not** enumerate individual rows. Firefox `logins.json` yields
  a finding only if it contains plaintext (normally it doesn't → nothing, by
  design).
- **Crypto wallets**: Ethereum keystore JSON (`crypto.ciphertext`+`kdf`),
  MetaMask vault blob, `wallet.dat` magic. High/Critical.
- **Dotfile credential stores**: `.netrc`, `.git-credentials`,
  `.npmrc _authToken`, `.pypirc`, `.aws/credentials`, `.docker/config.json`
  `auth`, kubeconfig tokens, Google service-account JSON (`private_key` +
  `type: service_account`).
- **~30 more providers**: Linear, Notion, Vercel, Netlify, Cloudflare, Datadog,
  New Relic, Sentry DSN, Supabase, PlanetScale, Fly.io, Railway, DigitalOcean,
  Heroku, Algolia, Mailgun, Mailchimp, Square, Coinbase, Groq, xAI, Replicate,
  Cohere, Perplexity, DeepSeek, Postman, Figma, Airtable, Terraform Cloud,
  1Password service-account. Standard regex+entropy rules.

Deliverable: `keyhound rules` grows; `--pii` unaffected; every rule has a test.

## Stage 2 — `home` preset + office documents

- **`keyhound home`** (new subcommand): scans a curated set of sensitive
  locations with the full rule set on. `home` scans N curated roots and
  merges + re-dedups their reports (a thin wrapper over `scan_path` run per root;
  factor the merge out of `scan_git`'s existing dedup). Default targets
  (OS-aware): `~/.ssh`, `~/.aws`, `~/.config`, `~/.kube`, shell history
  (`~/.bash_history`, `~/.zsh_history`), `~/Downloads`, `~/Desktop`, and `.env`
  files under `$HOME` to a **depth of 3**. `~/.gnupg` is **dropped** — keyrings
  are binary/encrypted, nothing a text scanner can read (consistent with the
  no-decryption anti-goal). Respects the same flags as `scan`. Prints what it
  will sweep first; `--list-targets` shows the list without scanning. Does
  **not** silently traverse the whole home dir — the target list is explicit.
- **Office documents** (resolves builder gap 5): add `.docx`/`.xlsx`/`.pptx` to
  `detect_archive_kind` as zip. The zip extractor scans **all text entries** as
  it does for any zip (no part-selection logic needed — scanning the extra XML
  parts is still correct, just a little more text). `.pdf` text extraction via a
  pure-Rust crate (builder picks `lopdf`/`pdf-extract`).

## Stage 3 — image extractor (QR, then gated OCR)

**Dispatch (resolves builder gap 4):** images and PDFs are in
`SKIPPED_EXTENSIONS` and fail the binary check in `decode_text`, so image
dispatch must be inserted in `scan_candidate` *ahead of* the
`is_default_skipped_path`/`scan_file` rejection — exactly as the archive branch
already bypasses it — and gated behind `--images`. Without `--images`, images
stay skipped as today.

- **QR decode** (pure-Rust `rqrr`): runs on *every* image; cheap. Decoded
  payloads (often `otpauth://`, wallet URIs, or raw secrets) go through the
  engine. This alone catches screenshotted 2FA QR codes.
- **OCR** (`leptess`/libtesseract, behind `--features ocr`): extracts text from
  images, then runs the engine — targets screenshots of seed phrases, backup
  codes, keys.
- **Performance gate (critical):** OCR is ~100–500 ms/image; libraries hold
  thousands. Default: OCR runs only on *likely-text* images — heuristic over
  dimensions, aspect ratio, format (PNG screenshots), and filename hints
  (`Screenshot`, `IMG_`…). `--ocr-all` forces OCR on every image; `--no-ocr`
  disables it (QR still runs). OCR disabled entirely in a build without the
  feature. Document expected throughput.
- New flags on `scan`/`home`: `--images` (enable image extractor; off by default
  so normal scans stay fast), `--ocr-all`, `--no-ocr`.

## What's left to the builder

- Final form of the extractor abstraction (trait object vs enum dispatch) and
  how `archive.rs`/`mail.rs` are reshaped into it — behavior-preserving.
- Whether seed-phrase/wallet findings get a new `Wallet` category or reuse
  `Secret`/`Financial` (affects TUI category filter; prefer reuse unless it
  reads wrong).
- Exact OCR candidate heuristic thresholds and the PDF/office text-extraction
  crates (must remain pure-Rust).
- Per-rule regex/entropy/validator tuning to keep false positives low.

## Verification

Each stage ships with unit + integration tests (synthetic fixtures only — no
real secrets): BIP-39 checksum valid/invalid, otpauth base32, each new provider,
password-export signatures, an Ethereum keystore, office-doc descent, a QR image
decoded to a finding, and (feature-gated) an OCR image. `cargo test`, `cargo
clippy`, and the existing archive/mail suites must stay green after the Stage-0
refactor.
```

# Personal Secret-Surface — Stage 1 (Detection Rules) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Detect seed phrases, 2FA/TOTP material, more SSH keys, crypto wallets, plaintext password exports, credential dotfiles, and ~30 more API providers, as pure additions to keyhound's rule engine.

**Architecture:** Mostly new entries in `builtin_secret_rules()` / `builtin_pii_and_financial_rules()` plus new validators in `validators.rs`. One engine addition: a per-rule **scan mode** (`PerLine` default, unchanged; `WholeBuffer` for rules that must match across line breaks — seed phrases, password-export signatures). Whole-buffer rules run once against a whitespace-normalized copy of the buffer.

**Tech Stack:** Rust, `regex`, existing `RuleEngine`/`ScanConfig`/`Finding`. No new crates in this stage (BIP-39 wordlist is embedded as a static array; base32 decoded by hand).

**Spec:** `docs/superpowers/specs/2026-11-29-personal-secret-surface-design.md`

## Global Constraints

- Edition 2021; keep `cargo clippy --all-targets` warning-free and existing tests green.
- Redact by default; never emit a raw secret in `secret`/`line_preview` when `cfg.redact` is on. Reuse `redact_sensitive` / `redact_secret`.
- No network, no telemetry. Tests use synthetic secrets only — never a real credential.
- Validator-only rules (BIP-39, otpauth base32) set `min_entropy: None` and `min_char_classes: None`.
- Rule IDs are unique (the engine already bails on duplicates) and kebab-case.
- Fingerprints for `Financial`/`Pii` rules stay keyed/redacted-only per existing `compute_finding_fingerprint`.

## Review Focus

- **Vertically-laid-out mnemonic (one word per line, numbered, CRLF):** must still be found by the whole-buffer rule — exercised in Task 2.
- **24 common English words that aren't a valid mnemonic (checksum fails):** must NOT be reported — exercised in Task 2.
- **`otpauth://` URI with no `secret=` param, or non-base32 secret:** must NOT be reported — exercised in Task 3.
- **A legitimate CSV that happens to have `name,url,username,password` columns but isn't an export dump:** accept that this is reported (flag-the-file is intentionally broad); the test pins exactly ONE finding per file, never one per row — exercised in Task 5.
- **Whole-buffer rule on a multi-MB file:** normalization must be single-pass and bounded, not quadratic — exercised in Task 1 (large-input test) .

---

## Task 1: Per-rule scan mode (engine)

**Files:**
- Modify: `src/rules.rs` (add `scan_mode` to `RuleSpec` + `CustomRuleToml`, default `PerLine`)
- Modify: `src/scanner.rs` (`scan_text` routes whole-buffer rules; new `normalize_buffer`)
- Test: `src/scanner.rs` (`#[cfg(test)]`)

**Interfaces:**
- Produces: `pub enum ScanMode { PerLine, WholeBuffer }` (in `rules.rs`), `RuleSpec.scan_mode: ScanMode`. Rule constructors default to `PerLine`; a new `secret_rule_wb(...)` or a builder tweak sets `WholeBuffer`. Later tasks set `scan_mode: ScanMode::WholeBuffer` on their specs.
- Consumes: existing `scan_line`, `collect_candidates`, `RuleEngine`.

- [ ] **Step 1: Write the failing test** — a `WholeBuffer` test rule matching `A-B` where the hyphen is a newline in the source is found; the same rule in `PerLine` mode is not.

```rust
#[test]
fn test_whole_buffer_rule_matches_across_newlines() {
    // rule: whole-buffer regex r"(SEED [a-z]+ [a-z]+ [a-z]+)", normalized spaces
    let text = "SEED\nalpha\nbravo\ncharlie\n";
    // build engine with one WholeBuffer rule; assert exactly one finding,
    // line == line of the match start (1).
}
#[test]
fn test_whole_buffer_normalize_is_linear_on_large_input() {
    let big = "word ".repeat(2_000_000); // ~10 MB
    // normalize_buffer(&big) returns in well under a second; no panic.
}
```

- [ ] **Step 2: Run tests to verify they fail** — `cargo test --lib scanner::tests::test_whole_buffer` → FAIL (type `ScanMode` missing).
- [ ] **Step 3: Implement.** Add `ScanMode` enum + `scan_mode` field (serde default `PerLine`). In `scan_text`, after the `RegexSet` prefilter, split matched rules by mode: per-line rules keep the current `candidate_lines` path untouched; whole-buffer rules run against `normalize_buffer(text)` (collapse each run of ASCII whitespace to a single space, single pass) producing findings whose `line`/`column` map back to the original via the first match byte. Keep per-line behavior byte-identical to today.
- [ ] **Step 4: Run tests to verify they pass** — plus `cargo test` (whole suite stays green).
- [ ] **Step 5: Commit** — `feat(engine): per-rule whole-buffer scan mode`.

---

## Task 2: BIP-39 seed-phrase rule

**Files:**
- Create: `src/wordlists/bip39_english.rs` (static `pub const BIP39: [&str; 2048]`)
- Modify: `src/validators.rs` (`ValidatorKind::Bip39Mnemonic` + `validate_bip39`)
- Modify: `src/rules.rs` (rule in `builtin_pii_and_financial_rules`, category `Financial`, `WholeBuffer`, no floors)
- Modify: `src/model.rs` (seed-phrase redaction: first + last word only)
- Test: `src/validators.rs`, `tests/integration.rs`

**Interfaces:**
- Consumes: `ScanMode::WholeBuffer` (Task 1).
- Produces: rule id `crypto-seed-phrase`, severity `Critical`.

- [ ] **Step 1: Write failing tests.** `validate_bip39`: a known-valid 12-word and 24-word test vector → true; same 12 words with the last word swapped (checksum break) → false; 12 arbitrary in-wordlist words that fail checksum → false; 11 words → false. Integration: a `.txt` fixture with a valid mnemonic laid out one-word-per-line yields exactly one `crypto-seed-phrase` finding; redacted `secret` shows only first+last word.
- [ ] **Step 2: Run → FAIL** (`Bip39Mnemonic` missing).
- [ ] **Step 3: Implement.** Wordlist as embedded array. `validate_bip39`: tokenize candidate on whitespace, require len ∈ {12,15,18,21,24}, map each to its 11-bit index (reject if any word absent), concatenate to ENT+CS bits, SHA-256 the entropy, verify the checksum bits (reuse `sha2`). Rule regex matches a run of 12–24 lowercase words separated by single spaces (post-normalization); validator does the real filtering. Redaction branch keyed off `rule_id == "crypto-seed-phrase"`.
- [ ] **Step 4: Run → PASS**, plus `cargo test`.
- [ ] **Step 5: Commit** — `feat(rules): BIP-39 seed-phrase detection`.

---

## Task 3: otpauth / TOTP rule

**Files:**
- Modify: `src/validators.rs` (`ValidatorKind::Base32Secret` + `validate_base32`)
- Modify: `src/rules.rs` (rule `otpauth-totp-uri`, `PerLine`, validator-only, High)
- Test: `src/validators.rs`, `tests/integration.rs`

**Interfaces:**
- Produces: rule id `otpauth-totp-uri`.

- [ ] **Step 1: Write failing tests.** `validate_base32`: valid RFC 4648 base32 (`JBSWY3DPEHPK3PXP`) → true; contains `0`/`1`/`8`/`9` or padding mid-string → false; too short → false. Integration: `otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&issuer=Acme` → one finding; `otpauth://totp/Acme:alice?issuer=Acme` (no secret) → none.
- [ ] **Step 2: Run → FAIL.**
- [ ] **Step 3: Implement.** Regex captures the `secret=` value from an `otpauth://` URI; `validate_base32` checks the alphabet/length. No entropy/char floor.
- [ ] **Step 4: Run → PASS**, plus `cargo test`.
- [ ] **Step 5: Commit** — `feat(rules): otpauth/TOTP secret detection`.

---

## Task 4: SSH private-key broadening

**Files:**
- Modify: `src/rules.rs` (extend `private-key-pem`; add `putty-private-key`)
- Test: `tests/integration.rs`

**Interfaces:**
- Produces: rule id `putty-private-key` (High); `private-key-pem` unchanged id, widened pattern.

- [ ] **Step 1: Write failing tests.** A PuTTY `PuTTY-User-Key-File-3:` header fixture → `putty-private-key` finding. An unencrypted `-----BEGIN OPENSSH PRIVATE KEY-----` still → `private-key-pem` (no regression). (Passphrase-less distinction: keep severity Critical for all private keys; do not downgrade — note only.) <!-- gitleaks:allow -->
- [ ] **Step 2: Run → FAIL.**
- [ ] **Step 3: Implement** the PuTTY header rule; confirm existing PEM rule already covers OpenSSH/RSA/EC/DSA (it does).
- [ ] **Step 4: Run → PASS**, plus `cargo test`.
- [ ] **Step 5: Commit** — `feat(rules): detect PuTTY private keys`.

---

## Task 5: Password-export signatures (flag-the-file)

**Files:**
- Modify: `src/rules.rs` (rules `password-export-csv`, `password-export-json`, `WholeBuffer`, Critical)
- Test: `tests/integration.rs`

**Interfaces:**
- Produces: rule ids `password-export-csv`, `password-export-json`.

- [ ] **Step 1: Write failing tests.** A Chrome export CSV (`name,url,username,password,note` header + 3 rows) yields **exactly one** `password-export-csv` finding (not one per row). A Bitwarden JSON export (`"folders"`/`"items"` with `"login":{"password":` ) yields exactly one `password-export-json`. A source file mentioning the word `password` in prose yields none.
- [ ] **Step 2: Run → FAIL.**
- [ ] **Step 3: Implement.** Whole-buffer regexes anchored on the known header/shape; because the rule is whole-buffer and matches once, it produces a single finding whose `secret`/`line_preview` is the matched signature, not a credential. Message/description makes the "plaintext password export" meaning clear. No validator.
- [ ] **Step 4: Run → PASS**, plus `cargo test`.
- [ ] **Step 5: Commit** — `feat(rules): flag plaintext password-manager exports`.

---

## Task 6: Crypto wallet files

**Files:**
- Modify: `src/rules.rs` (rules `eth-keystore-json`, `metamask-vault`; `WholeBuffer` where needed)
- Test: `tests/integration.rs`

**Interfaces:**
- Produces: rule ids `eth-keystore-json` (High), `metamask-vault` (High).

- [ ] **Step 1: Write failing tests.** An Ethereum V3 keystore JSON (`"crypto":{"ciphertext":...,"kdf":"scrypt",...}` + `"version":3`) → one `eth-keystore-json`. A MetaMask vault blob (`{"data":"...","iv":"...","salt":"..."}`) → one `metamask-vault`.
- [ ] **Step 2: Run → FAIL.**
- [ ] **Step 3: Implement** the two structural regexes (whole-buffer so the JSON keys may be on separate lines).
- [ ] **Step 4: Run → PASS**, plus `cargo test`.
- [ ] **Step 5: Commit** — `feat(rules): detect Ethereum keystore and MetaMask vault`.

---

## Task 7: Credential dotfiles

**Files:**
- Modify: `src/rules.rs` (rules below)
- Test: `tests/integration.rs`

**Interfaces:**
- Produces: rule ids `netrc-password`, `git-credentials-url`, `npmrc-authtoken`, `gcp-service-account-json`.

- [ ] **Step 1: Write failing tests.** `.netrc` `machine x login y password SECRET` → `netrc-password`. A `.git-credentials` line `https://user:tok@github.com` → `git-credentials-url`. `.npmrc` `//registry.npmjs.org/:_authToken=...` → `npmrc-authtoken`. A Google service-account JSON (`"type":"service_account"` + `"private_key":"-----BEGIN PRIVATE KEY-----..."`) → `gcp-service-account-json` (whole-buffer). <!-- gitleaks:allow -->
- [ ] **Step 2: Run → FAIL.**
- [ ] **Step 3: Implement** the four rules; service-account one is whole-buffer + validator-free (two structural keys).
- [ ] **Step 4: Run → PASS**, plus `cargo test`.
- [ ] **Step 5: Commit** — `feat(rules): detect credential dotfiles and service-account JSON`.

---

## Task 8: ~30 additional API providers

**Files:**
- Modify: `src/rules.rs` (append provider rules to `builtin_secret_rules`)
- Test: `tests/integration.rs`

**Interfaces:**
- Produces: ~30 new secret rule ids (kebab-case per provider).

- [ ] **Step 1: Write failing tests.** Table-driven: for a representative set (Sentry DSN, Linear, Notion, Cloudflare, Datadog, Supabase, Groq, xAI, DigitalOcean, Postman) assert the synthetic key is detected with the expected rule id. Assert `RuleEngine::build(true, vec![]).unwrap().rules.len()` increased by the number of new secret rules (pins "no rule silently dropped / no dup id").
- [ ] **Step 2: Run → FAIL.**
- [ ] **Step 3: Implement** the provider rules via the existing `secret_rule(...)` helper — prefix/shape regex + entropy floor + char-class floor consistent with neighbours. No per-rule code beyond the spec list; DRY over the helper.
- [ ] **Step 4: Run → PASS**, plus `cargo test` and `cargo clippy --all-targets` (0 warnings).
- [ ] **Step 5: Commit** — `feat(rules): add ~30 more API-provider rules`.

---

## Task 9: Docs

**Files:**
- Modify: `README.md` (detection table + rule count), `src/main.rs` (nothing if `rules` listing is generated)

- [ ] **Step 1:** Update the "what it detects" table with the new categories/providers and refresh the rule count. Run `keyhound rules --pii` and confirm the new rules list under the right categories.
- [ ] **Step 2: Commit** — `docs: document stage-1 detection rules`.

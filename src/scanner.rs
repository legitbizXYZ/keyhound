use crate::archive::{detect_archive_kind, scan_archive};
use crate::content::{whole_file_span, Confirm};
use crate::entropy::{char_class_count, is_hex, shannon_entropy};
use crate::filter::{
    decode_text, has_inline_ignore, is_default_skipped_path, is_likely_placeholder_full,
    is_loose_password_noise, Allowlist,
};
use crate::git::tracked_but_ignored;
use crate::mail::{is_mail_path, looks_like_mail, scan_mail_reader, MailScanResult};
use crate::model::{
    compute_finding_fingerprint, content_digest, redact_email, redact_seed_phrase,
    redact_sensitive, Baseline, CommitInfo, Finding, RuleCategory, ScanProgress, ScanReport,
    ScanStats, Severity, Unscanned,
};
use crate::output::human_size;
use crate::preview::{
    collapse_whitespace, find_copies, head, merge_redactions, render_around, tail, Redaction,
};
use crate::rules::{is_keyword_rule, RuleEngine, RuleSpec, ScanMode, LOOSE_PASSWORD_RULE_ID};
use crate::validators;
use anyhow::Result;
use ignore::{WalkBuilder, WalkState};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub struct ScanConfig {
    pub min_severity: Severity,
    pub redact: bool,
    pub include_ignored: bool,
    pub include_hidden: bool,
    pub skip_default_excludes: bool,
    pub scan_archives: bool,
    /// Parse `.eml` / `.mbox` files and decode their MIME parts and attachments.
    pub scan_mail: bool,
    pub max_file_size: u64,
    pub max_archive_bytes: u64,
    pub threads: Option<usize>,
    pub allowlist: Allowlist,
    pub baseline: Baseline,
    /// Optional key for HMAC fingerprints of PII / financial findings.
    pub fingerprint_key: Option<Vec<u8>>,
    /// Maps displayed paths to project-root-relative ones (see [`PathRemap`]).
    pub path_remap: Option<PathRemap>,
    /// Report baselined findings instead of dropping them (the TUI shows them as
    /// ignored so they can be reviewed).
    pub keep_baselined: bool,
    /// What the current scan saw but did not report.
    pub tally: Tally,
    /// Optional live progress sink for CLI/TUI progress bars.
    pub progress: Option<Arc<ScanProgress>>,
}

/// Per-file `(raw, redacted)` pairs for suppressed or allowlisted values.
pub type HiddenValues = HashMap<String, Vec<(String, String)>>;

/// What a scan recognised but did not report, so that a clean verdict can say so.
/// Entries are unique per finding / file, however often they are met in history.
/// In TUI mode (`keep_baselined`), also retains suppressed/allowlisted values so the
/// masked source pane hides them instead of displaying them in plaintext.
#[derive(Debug, Default)]
pub struct Tally {
    suppressed: Mutex<HashSet<String>>,
    allowlisted: Mutex<HashSet<String>>,
    hidden_values: Mutex<HiddenValues>,
    hidden_sensitive_files: Mutex<HashSet<String>>,
}

impl Tally {
    pub(crate) fn reset(&self) {
        self.suppressed.lock().unwrap().clear();
        self.allowlisted.lock().unwrap().clear();
        self.hidden_values.lock().unwrap().clear();
        self.hidden_sensitive_files.lock().unwrap().clear();
    }

    /// Findings silenced by an inline marker.
    pub fn suppressed(&self) -> usize {
        self.suppressed.lock().unwrap().len()
    }

    /// Files and values skipped by the allowlist.
    pub fn allowlisted(&self) -> usize {
        self.allowlisted.lock().unwrap().len()
    }

    /// Drains suppressed/allowlisted `(raw, redacted)` pairs per file and any files
    /// with a suppressed/allowlisted signature-only secret (populated when
    /// `ScanConfig::keep_baselined` is true).
    pub fn take_hidden(&self) -> (HiddenValues, HashSet<String>) {
        (
            std::mem::take(&mut *self.hidden_values.lock().unwrap()),
            std::mem::take(&mut *self.hidden_sensitive_files.lock().unwrap()),
        )
    }

    fn record_hidden(&self, path: &str, spec: &RuleSpec, raw: &str, redacted: &str) {
        if is_signature_rule(spec) {
            self.hidden_sensitive_files
                .lock()
                .unwrap()
                .insert(path.to_string());
        } else if !is_keyword(spec) && raw.len() >= 4 {
            let mut map = self.hidden_values.lock().unwrap();
            let entry = map.entry(path.to_string()).or_default();
            if !entry.iter().any(|(r, _)| r == raw) {
                entry.push((raw.to_string(), redacted.to_string()));
            }
        }
    }
}

/// Rewrites a displayed path to its project-root-relative form. Fingerprints and
/// path allowlists use that form, so `scan .`, `scan src`, `scan src/a.rs` and
/// `git` all agree on the same finding and share one baseline.
#[derive(Debug, Clone)]
pub struct PathRemap {
    pub strip: String,
    pub prepend: String,
}

impl ScanConfig {
    /// The project-root-relative form of a displayed path.
    pub fn canonical_path<'p>(&self, display: &'p str) -> Cow<'p, str> {
        match &self.path_remap {
            Some(m) => {
                // Never prepend a relative subdirectory onto an absolute or `..` path.
                let file_part = display.split("::").next().unwrap_or(display);
                if m.strip.is_empty()
                    && (Path::new(file_part).is_absolute()
                        || file_part == ".."
                        || file_part.starts_with("../")
                        || file_part.starts_with("..\\"))
                {
                    return Cow::Borrowed(display);
                }
                match display.strip_prefix(m.strip.as_str()) {
                    Some(rest) => Cow::Owned(format!("{}{rest}", m.prepend)),
                    None => Cow::Borrowed(display),
                }
            }
            None => Cow::Borrowed(display),
        }
    }

    /// True when an allowlist path pattern matches either form of the path. Recorded
    /// in the tally.
    pub fn is_path_allowed(&self, display: &str) -> bool {
        let allowed = self.allowlist.is_path_allowed(display)
            || (self.path_remap.is_some()
                && self
                    .allowlist
                    .is_path_allowed(&self.canonical_path(display)));
        if allowed {
            self.tally_allowed_path(display);
        }
        allowed
    }

    pub(crate) fn tally_allowed_path(&self, display: &str) {
        self.tally
            .allowlisted
            .lock()
            .unwrap()
            .insert(format!("path:{display}"));
    }

    /// Pre-remapping (displayed-path) fingerprint for baselines written before paths
    /// were normalised to the project root, or `None` when not applicable.
    pub fn legacy_fingerprint(&self, f: &Finding) -> Option<String> {
        (self.path_remap.is_some() && f.raw_content.is_none()).then(|| {
            compute_finding_fingerprint(
                &f.rule_id,
                &f.path,
                &f.raw_secret,
                &f.redacted_secret,
                f.category,
                self.fingerprint_key.as_deref(),
            )
        })
    }

    /// True when the baseline accepts this finding.
    pub fn is_baselined(&self, f: &Finding) -> bool {
        if self.baseline.fingerprints.is_empty() {
            return false;
        }
        if self.baseline.contains(&f.fingerprint) {
            return true;
        }
        // Baselines written before paths were project-relative hashed the displayed path.
        // They also accepted any content for whole-file findings, which is not carried over.
        self.legacy_fingerprint(f)
            .is_some_and(|fp| self.baseline.contains(&fp))
    }

    /// Drops baselined findings, returning how many were dropped. Runs last, after
    /// all deduplication: filtering earlier would let a duplicate of an accepted
    /// finding (e.g. the decoded copy of an email body) resurface as a new one.
    pub(crate) fn apply_baseline(&self, findings: &mut Vec<Finding>) -> usize {
        if self.keep_baselined {
            return 0;
        }
        let before = findings.len();
        findings.retain(|f| !self.is_baselined(f));
        before - findings.len()
    }
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            min_severity: Severity::Low,
            redact: true,
            include_ignored: false,
            include_hidden: true,
            skip_default_excludes: false,
            scan_archives: false,
            scan_mail: true,
            max_file_size: 2 * 1024 * 1024, // 2 MiB per file/entry
            max_archive_bytes: 64 * 1024 * 1024, // 64 MiB uncompressed per archive
            threads: None,
            allowlist: Allowlist::default(),
            baseline: Baseline::default(),
            fingerprint_key: None,
            path_remap: None,
            keep_baselined: false,
            tally: Tally::default(),
            progress: None,
        }
    }
}

/// A rule match that passed its validators.
struct Candidate<'a> {
    rule_idx: usize,
    start: usize,
    end: usize,
    secret: &'a str,
    entropy: f64,
    /// Accepted by the config's secret allowlist.
    allowlisted: bool,
}

/// A [`Candidate`] located in the original text. Every hit takes part in redaction
/// and in deciding which of several overlapping hits is the precise one; only some
/// are reported.
struct Hit<'a> {
    cand: Candidate<'a>,
    whole_buffer: bool,
    /// On a line carrying an inline suppression: never reported.
    suppressed: bool,
}

pub(crate) fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// The part of a candidate that is actually secret. For connection URIs that is the
/// `user:password` userinfo: words like "example" in the host or database name must
/// not suppress a real credential, and a long dull name must not dilute its entropy.
fn secret_part<'a>(rule_id: &str, secret: &'a str) -> &'a str {
    if rule_id == "database-connection-uri" {
        if let Some((_, after_scheme)) = secret.split_once("://") {
            let authority = after_scheme
                .split(['/', '?', '#'])
                .next()
                .unwrap_or(after_scheme);
            if let Some((userinfo, _)) = authority.rsplit_once('@') {
                return userinfo;
            }
        }
    }
    secret
}

/// What the built-in generic rule accepts besides its fixed entropy floor and
/// character classes, both of which are out of reach for these shapes:
/// * hex keys (at most 4.0 bits, two classes),
/// * 16-18 character passwords (at most `log2(len)`, about 4.0-4.2 bits), judged
///   relative to their length and only when no dictionary word gives them away.
fn generic_exception(spec: &RuleSpec, secret: &str, entropy: f64) -> bool {
    const WORDS: &[&str] = &[
        "pass", "secret", "test", "admin", "qwerty", "welcome", "sample", "default", "user",
        "login", "token", "key",
    ];
    if spec.id != "generic-high-entropy-secret" {
        return false;
    }
    if is_hex(secret) && secret.len() >= 32 {
        return entropy >= 3.0;
    }
    let lower = secret.to_ascii_lowercase();
    secret.len() <= 18
        && entropy >= 0.9 * (secret.len() as f64).log2()
        && spec
            .min_char_classes
            .is_none_or(|n| char_class_count(secret) >= n)
        && !WORDS.iter().any(|w| lower.contains(w))
}

/// Rules that recognise a credential by where it stands rather than by what it looks
/// like. When a provider rule recognises the same value, that finding is the precise
/// one, and the only one reported.
fn is_contextual_rule(spec: &RuleSpec) -> bool {
    matches!(
        spec.id.as_str(),
        "git-credentials-url" | "npmrc-authtoken" | "bearer-token-header" | "netrc-password"
    )
}

/// True for rules whose captured value is a file/format header or signature
/// rather than an inline secret token (PEM/PuTTY headers, password exports,
/// keystores, MetaMask vaults, GCP service-account JSON).
pub(crate) fn is_signature_rule(spec: &RuleSpec) -> bool {
    spec.preview_match_only || matches!(spec.id.as_str(), "private-key-pem" | "putty-private-key")
}

/// A `-k` search-term rule (see [`is_keyword_rule`]).
fn is_keyword(spec: &RuleSpec) -> bool {
    is_keyword_rule(&spec.id, &spec.description)
}

/// Rules that only add to what the others report: keyword hits (search terms) and
/// the loose password guess. They never take another rule's finding away.
fn is_fallback_rule(spec: &RuleSpec) -> bool {
    is_keyword(spec) || spec.id == LOOSE_PASSWORD_RULE_ID
}

/// Collects the candidates of the given rules (indices into `engine.rules`) that
/// apply to `mode`.
///
/// Candidates below `--min-severity` and allowlisted ones are kept: they are not
/// reported, but they still decide what a reported finding may show.
fn collect_matched<'a>(
    segment: &'a str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    mode: ScanMode,
    rule_indices: impl Iterator<Item = usize>,
    out: &mut Vec<Candidate<'a>>,
) {
    let confirm = Confirm::new(segment);
    for idx in rule_indices {
        let compiled = &engine.rules[idx];
        let spec = &compiled.spec;

        if spec.scan_mode != mode {
            continue;
        }

        for caps in compiled.regex.captures_iter(segment) {
            let m = match caps
                .get(spec.secret_group)
                .or_else(|| (1..caps.len()).find_map(|i| caps.get(i)))
            {
                Some(m) => m,
                None => continue,
            };
            let secret = m.as_str();
            let (match_start, match_end) = caps
                .get(0)
                .map_or((m.start(), m.end()), |whole| (whole.start(), whole.end()));
            if !confirm.confirms(&spec.id, match_start, match_end) {
                continue;
            }

            // Seed phrases: the match is only a run of lowercase words; emit one
            // candidate per valid mnemonic found inside it (exact sub-span).
            if spec.validator == Some(validators::ValidatorKind::Bip39Mnemonic) {
                for (s, e) in validators::find_bip39(secret) {
                    let sub = &secret[s..e];
                    out.push(Candidate {
                        rule_idx: idx,
                        start: m.start() + s,
                        end: m.start() + e,
                        secret: sub,
                        entropy: shannon_entropy(sub),
                        allowlisted: cfg.allowlist.is_secret_allowed(sub),
                    });
                }
                continue;
            }

            let subject = secret_part(&spec.id, secret);
            if spec.id == LOOSE_PASSWORD_RULE_ID && is_loose_password_noise(subject) {
                continue;
            }
            // A keyword hunt reports its term wherever it is, placeholder or not.
            if !is_signature_rule(spec) && !is_keyword(spec) {
                let reject_plain_urls = spec.is_generic
                    || is_contextual_rule(spec)
                    || spec.id == LOOSE_PASSWORD_RULE_ID;
                let checksum_numeric = matches!(
                    spec.validator,
                    Some(
                        validators::ValidatorKind::Iban
                            | validators::ValidatorKind::UsRouting
                            | validators::ValidatorKind::LuhnCard
                    )
                );
                if is_likely_placeholder_full(subject, reject_plain_urls, checksum_numeric) {
                    continue;
                }
            }
            // `sk-ant-...` keys also satisfy the broad OpenAI `sk-` pattern.
            if spec.id == "openai-api-key" && secret.starts_with("sk-ant-") {
                continue;
            }
            if let Some(validator_kind) = spec.validator {
                if !validators::validate(validator_kind, secret) {
                    continue;
                }
            }
            let entropy = shannon_entropy(secret);
            let random_enough = spec
                .min_entropy
                .is_none_or(|min| entropy.max(shannon_entropy(subject)) >= min)
                && spec
                    .min_char_classes
                    .is_none_or(|min| char_class_count(secret) >= min);
            if !random_enough && !generic_exception(spec, secret, entropy) {
                continue;
            }
            out.push(Candidate {
                rule_idx: idx,
                start: m.start(),
                end: m.end(),
                secret,
                entropy,
                allowlisted: cfg.allowlist.is_secret_allowed(secret),
            });
        }
    }
}

/// Byte offsets of line starts, plus per-line slicing without the line terminator.
struct LineIndex<'t> {
    text: &'t str,
    starts: Vec<usize>,
}

impl<'t> LineIndex<'t> {
    fn new(text: &'t str) -> Self {
        Self {
            text,
            starts: compute_line_starts(text),
        }
    }

    fn line_of(&self, offset: usize) -> usize {
        match self.starts.binary_search(&offset) {
            Ok(i) => i,
            Err(i) => i - 1,
        }
    }

    /// `(start, end)` of line `i`, excluding its `\n` / `\r\n`.
    fn bounds(&self, i: usize) -> (usize, usize) {
        let start = self.starts[i];
        let end = self
            .starts
            .get(i + 1)
            .map_or(self.text.len(), |&n| n - 1)
            .max(start);
        let line = &self.text[start..end];
        let line = line.strip_suffix('\n').unwrap_or(line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        (start, start + line.len())
    }
}

/// Scans a single line of text with the per-line rules and appends any matching
/// findings to `out`.
pub fn scan_line(
    line: &str,
    line_num: usize,
    path_str: &str,
    commit: Option<&CommitInfo>,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    out: &mut Vec<Finding>,
) {
    let mut hits = Vec::new();
    collect_line_hits(line, 0, engine, cfg, &mut hits);
    emit_findings(
        hits,
        line,
        None,
        Some(&[line_num]),
        path_str,
        commit,
        engine,
        cfg,
        out,
    );
}

/// Collects the per-line hits of one line that starts at byte `base` of the buffer.
fn collect_line_hits<'a>(
    line: &'a str,
    base: usize,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    hits: &mut Vec<Hit<'a>>,
) {
    if line.is_empty() {
        return;
    }
    let mut cands: Vec<Candidate> = Vec::new();
    let matched = engine.regex_set.matches(line);
    let rules = matched
        .iter()
        .map(|i| engine.per_line_indices[i])
        .chain(engine.solo_indices.iter().copied());
    collect_matched(line, engine, cfg, ScanMode::PerLine, rules, &mut cands);
    // Checked only once something matched: it lowercases the line, which is far
    // more expensive than the regex prefilter on the (overwhelmingly common)
    // lines without hits.
    let suppressed = !cands.is_empty() && has_inline_ignore(line);
    hits.extend(cands.into_iter().map(|mut c| {
        c.start += base;
        c.end += base;
        Hit {
            cand: c,
            whole_buffer: false,
            suppressed,
        }
    }));
}

/// What a finding shows instead of its value.
fn redacted_form(spec: &RuleSpec, secret: &str) -> String {
    // A keyword is the user's own search term (and already in the rule id), not a value.
    if is_signature_rule(spec) || is_keyword(spec) {
        secret.to_string()
    } else if spec.validator == Some(validators::ValidatorKind::Bip39Mnemonic) {
        redact_seed_phrase(secret)
    } else if spec.validator == Some(validators::ValidatorKind::Email) {
        redact_email(secret)
    } else {
        redact_sensitive(secret, spec.category)
    }
}

/// Cap on same-line fallback key-body scanning when no validated block was found.
const PEM_BODY_LIMIT: usize = 16 * 1024;

/// Key material following a PEM or PuTTY header that should be hidden in previews.
/// Uses the validated `block` from `whole_file_span` when available (handling
/// multi-line, truncated, `\n`-escaped, and `.ppk` bodies without over-redacting
/// unrelated code), falling back to same-line material for short inline PEM pastes.
fn key_body_span(
    rule_id: &str,
    text: &str,
    header_end: usize,
    block: Option<(usize, usize)>,
) -> Option<(usize, usize)> {
    let end = match block {
        Some((_, block_end)) if block_end > header_end => {
            if rule_id == "private-key-pem" {
                text[header_end..block_end]
                    .rfind("-----END")
                    .map_or(block_end, |i| header_end + i)
            } else {
                block_end
            }
        }
        _ if rule_id == "private-key-pem" => {
            let limit = floor_char_boundary(text, header_end + PEM_BODY_LIMIT);
            let tail = &text[header_end..limit];
            let stop = tail.find("-----").unwrap_or(tail.len());
            let end_rel = tail[..stop].find('\n').unwrap_or(stop);
            header_end + end_rel
        }
        _ => return None,
    };
    let body = &text[header_end..end];
    let start = header_end + (body.len() - body.trim_start().len());
    (start < end).then_some((start, end))
}

/// Builds merged redaction spans for every recognised value, its copies anywhere in
/// `text`, and any inline/multi-line PEM or PuTTY key bodies.
fn build_redaction_spans<'a>(
    text: &str,
    hits: &[Hit<'a>],
    redacted: &'a [String],
    blocks: &[Option<(usize, usize)>],
    engine: &RuleEngine,
) -> Vec<Redaction<'a>> {
    let spec_of = |h: &Hit| &engine.rules[h.cand.rule_idx].spec;
    let hidden = || {
        hits.iter().zip(redacted).filter(|(h, _)| {
            let spec = spec_of(h);
            !is_signature_rule(spec) && !is_keyword(spec) && !h.cand.allowlisted
        })
    };
    let matches = hidden().map(|(h, r)| Redaction {
        start: h.cand.start,
        end: h.cand.end,
        with: r.as_str(),
    });
    // Copies of any of these values, anywhere in the buffer. Very short ones (only
    // possible with custom rules) would match everywhere.
    let mut seen = HashSet::new();
    let values: Vec<(&str, &str)> = hidden()
        .filter(|(h, _)| h.cand.secret.len() >= 4 && seen.insert(h.cand.secret))
        .map(|(h, r)| (h.cand.secret, r.as_str()))
        .collect();
    let copies = find_copies(text, &values);
    let key_bodies = hits
        .iter()
        .zip(blocks)
        .filter(|(h, _)| {
            !h.cand.allowlisted
                && matches!(
                    spec_of(h).id.as_str(),
                    "private-key-pem" | "putty-private-key"
                )
        })
        .filter_map(|(h, &block)| key_body_span(&spec_of(h).id, text, h.cand.end, block))
        .map(|(start, end)| Redaction {
            start,
            end,
            with: "****",
        });
    merge_redactions(matches.chain(copies).chain(key_bodies).collect())
}

/// Sorted, merged byte ranges supporting overlap queries.
struct Intervals(Vec<(usize, usize)>);

impl Intervals {
    fn new(mut v: Vec<(usize, usize)>) -> Self {
        v.sort_unstable();
        let mut out: Vec<(usize, usize)> = Vec::with_capacity(v.len());
        for (s, e) in v {
            match out.last_mut() {
                Some(last) if s <= last.1 => last.1 = last.1.max(e),
                _ => out.push((s, e)),
            }
        }
        Self(out)
    }

    fn overlaps(&self, s: usize, e: usize) -> bool {
        let i = self.0.partition_point(|&(_, end)| end <= s);
        self.0.get(i).is_some_and(|&(start, _)| start < e)
    }
}

/// Decides which of several rules recognising the same value reports it: one secret is
/// one finding, from the most precise rule.
struct Precedence {
    specific: Intervals,
    secrets: Intervals,
    providers: Intervals,
    accounts: Intervals,
}

impl Precedence {
    fn new(
        engine: &RuleEngine,
        cfg: &ScanConfig,
        hits: &[Hit],
        blocks: &[Option<(usize, usize)>],
        include_filtered: bool,
    ) -> Self {
        let spec_of = |h: &Hit| &engine.rules[h.cand.rule_idx].spec;
        let counts = |h: &Hit| {
            (include_filtered || (!h.suppressed && !h.cand.allowlisted))
                && spec_of(h).severity >= cfg.min_severity
                && !is_fallback_rule(spec_of(h))
        };
        let spans = |want: &dyn Fn(&RuleSpec) -> bool| {
            Intervals::new(
                hits.iter()
                    .filter(|h| counts(h) && want(spec_of(h)))
                    .map(|h| (h.cand.start, h.cand.end))
                    .collect(),
            )
        };
        let value = |s: &RuleSpec| s.category == RuleCategory::Secret && !is_signature_rule(s);
        Self {
            // PII rules never supersede generic secret assignments (prevents mutual
            // annihilation with email-address and avoids PII hiding real passwords).
            specific: spans(&|s| !s.is_generic && s.category != RuleCategory::Pii),
            secrets: spans(&value),
            providers: spans(&|s| value(s) && !s.is_generic && !is_contextual_rule(s)),
            accounts: Intervals::new(
                hits.iter()
                    .zip(blocks)
                    .filter(|(h, _)| counts(h) && spec_of(h).id == "gcp-service-account-json")
                    .filter_map(|(_, block)| *block)
                    .collect(),
            ),
        }
    }

    fn supersedes(&self, spec: &RuleSpec, (s, e): (usize, usize)) -> bool {
        let is_email = spec.category == RuleCategory::Pii
            && spec.validator == Some(validators::ValidatorKind::Email);
        // A generic match overlapping a specific one is noise; `user:pass@host` is not
        // an email address; a provider rule beats a guess from context; a service
        // account's private key is part of it; the loose guess yields to every rule.
        (spec.is_generic && self.specific.overlaps(s, e))
            || (is_email && self.secrets.overlaps(s, e))
            || (is_contextual_rule(spec) && self.providers.overlaps(s, e))
            || (spec.id == "private-key-pem" && self.accounts.overlaps(s, e))
            || (spec.id == LOOSE_PASSWORD_RULE_ID
                && (self.specific.overlaps(s, e) || self.secrets.overlaps(s, e)))
    }
}

/// Longest per-line preview, in characters.
const LINE_PREVIEW_MAX: usize = 160;
/// Context kept on each side of a whole-buffer match in its preview, in characters.
const PREVIEW_CONTEXT: usize = 60;

/// Turns hits into findings.
///
/// Redaction is computed once, from every hit in the buffer (all severities, all
/// scan modes, suppressed and superseded ones included), and filtering happens
/// afterwards: a preview must never show a value keyhound recognised.
#[allow(clippy::too_many_arguments)]
fn emit_findings(
    mut hits: Vec<Hit>,
    text: &str,
    lines: Option<&LineIndex>,
    line_numbers: Option<&[usize]>,
    path_str: &str,
    commit: Option<&CommitInfo>,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    out: &mut Vec<Finding>,
) {
    if hits.is_empty() {
        return;
    }
    hits.sort_by_key(|h| (h.cand.start, h.cand.rule_idx));
    let spec_of = |h: &Hit| &engine.rules[h.cand.rule_idx].spec;
    let span_of = |h: &Hit| (h.cand.start, h.cand.end);
    let reportable = |h: &Hit| spec_of(h).severity >= cfg.min_severity;
    // What each whole-file finding stands for. A signature inside the previous block of
    // the same rule (a repeated header row, a nested object) is part of that finding.
    let mut block_end: HashMap<usize, usize> = HashMap::new();
    let mut blocks: Vec<Option<(usize, usize)>> = Vec::with_capacity(hits.len());
    let mut nested: Vec<bool> = Vec::with_capacity(hits.len());
    for h in &hits {
        let inside = block_end
            .get(&h.cand.rule_idx)
            .is_some_and(|&end| h.cand.start < end);
        let block = if inside || !is_signature_rule(spec_of(h)) {
            None
        } else {
            whole_file_span(&spec_of(h).id, text, h.cand.start, h.cand.end)
        };
        if let Some((_, end)) = block {
            block_end.insert(h.cand.rule_idx, end);
        }
        blocks.push(block);
        nested.push(inside);
    }

    // A reported hit only yields to other reported hits; a suppressed or allowlisted
    // one yields to any hit so it is counted once.
    let among_reported = Precedence::new(engine, cfg, &hits, &blocks, false);
    let among_all = Precedence::new(engine, cfg, &hits, &blocks, true);
    let superseded = |h: &Hit| {
        let p = if h.suppressed || h.cand.allowlisted {
            &among_all
        } else {
            &among_reported
        };
        p.supersedes(spec_of(h), span_of(h))
    };

    let redacted: Vec<String> = hits
        .iter()
        .map(|h| redacted_form(spec_of(h), h.cand.secret))
        .collect();
    let spans = if cfg.redact {
        build_redaction_spans(text, &hits, &redacted, &blocks, engine)
    } else {
        Vec::new()
    };
    // Password exports, wallets, service-account keys: the rows around any other
    // finding in such a file are themselves secrets no rule matches individually.
    let sensitive_file = hits.iter().any(|h| spec_of(h).preview_match_only);

    let mut column_cache = (0usize, 0usize, 0usize); // (line start, offset, chars before it)
    for (i, h) in hits.iter().enumerate() {
        let spec = spec_of(h);
        if !reportable(h) || nested[i] || superseded(h) {
            continue;
        }
        let (start, end) = span_of(h);
        let raw_content = blocks[i].map(|(s, e)| text[s..e].to_string());
        let fingerprint = finding_fingerprint(
            spec,
            cfg,
            path_str,
            h.cand.secret,
            &redacted[i],
            raw_content.as_deref(),
        );
        if h.suppressed {
            cfg.tally.suppressed.lock().unwrap().insert(fingerprint);
            if cfg.keep_baselined {
                cfg.tally
                    .record_hidden(path_str, spec, h.cand.secret, &redacted[i]);
            }
            continue;
        }
        if h.cand.allowlisted {
            cfg.tally.allowlisted.lock().unwrap().insert(fingerprint);
            if cfg.keep_baselined {
                cfg.tally
                    .record_hidden(path_str, spec, h.cand.secret, &redacted[i]);
            }
            continue;
        }
        let (li, (ls, le)) = match lines {
            Some(l) => {
                let li = l.line_of(start);
                (li, l.bounds(li))
            }
            None => (0, (0, text.len())),
        };
        // Incremental so many findings on one huge line don't rescan it each time.
        let (from, base) = if column_cache.0 == ls && (ls..=start).contains(&column_cache.1) {
            (column_cache.1, column_cache.2)
        } else {
            (ls, 0)
        };
        let before = base + text[from..start].chars().count();
        column_cache = (ls, start, before);

        let preview = |redact: bool| -> String {
            if spec.preview_match_only {
                return h.cand.secret.to_string();
            }
            if redact && sensitive_file && !is_signature_rule(spec) {
                return redacted[i].clone();
            }
            let spans: &[Redaction] = if redact { &spans } else { &[] };
            if h.whole_buffer {
                // Generous, because collapsing whitespace shortens it.
                let r = render_around(
                    text,
                    (0, text.len()),
                    (start, end),
                    spans,
                    8 * PREVIEW_CONTEXT,
                );
                let (left, right) = (collapse_whitespace(&r.left), collapse_whitespace(&r.right));
                return format!(
                    "{}{}{}",
                    tail(&left, PREVIEW_CONTEXT),
                    collapse_whitespace(&r.value),
                    head(&right, PREVIEW_CONTEXT)
                )
                .trim()
                .to_string();
            }
            let (rs, re) = trim_region(text, (ls, le));
            let region = (rs.min(start), re.max(end));
            let mut r = render_around(text, region, (start, end), spans, LINE_PREVIEW_MAX);
            let len = |s: &str| s.chars().count();
            let whole = !r.more_left && !r.more_right;
            if !whole || len(&r.left) + len(&r.value) + len(&r.right) > LINE_PREVIEW_MAX {
                let ctx = LINE_PREVIEW_MAX.saturating_sub(len(&r.value)) / 2;
                r.more_left |= len(&r.left) > ctx;
                r.more_right |= len(&r.right) > ctx;
                r.left = tail(&r.left, ctx).to_string();
                r.right = head(&r.right, ctx).to_string();
            }
            let dots = |more: bool| if more { "..." } else { "" };
            format!(
                "{}{}{}{}{}",
                dots(r.more_left),
                r.left,
                r.value,
                r.right,
                dots(r.more_right)
            )
        };
        let raw_preview = preview(false);
        let line_preview = if cfg.redact {
            preview(true)
        } else {
            raw_preview.clone()
        };

        out.push(Finding {
            rule_id: spec.id.clone(),
            category: spec.category,
            description: spec.description.clone(),
            severity: spec.severity,
            path: path_str.to_string(),
            line: line_numbers
                .and_then(|nums| nums.get(li).copied())
                .unwrap_or(li + 1),
            column: before + 1,
            secret: if cfg.redact {
                redacted[i].clone()
            } else {
                h.cand.secret.to_string()
            },
            redacted_secret: redacted[i].clone(),
            raw_secret: h.cand.secret.to_string(),
            signature_only: is_signature_rule(spec),
            line_preview,
            raw_preview,
            content: raw_content.clone().filter(|_| !cfg.redact),
            raw_content,
            entropy: (h.cand.entropy * 100.0).round() / 100.0,
            fingerprint,
            commit: commit.cloned(),
        });
    }
}

/// The fingerprint of a finding. For keys and wallets it covers the content as well as
/// the signature, so a baseline accepts that key and not whatever replaces it. Rows of
/// a password export are low-entropy text a shared fingerprint could be brute-forced
/// back to, so they only count under a fingerprint key.
fn finding_fingerprint(
    spec: &RuleSpec,
    cfg: &ScanConfig,
    path: &str,
    secret: &str,
    redacted: &str,
    content: Option<&str>,
) -> String {
    let is_export = spec.id.starts_with("password-export-");
    let digest = content
        .filter(|_| !is_export || cfg.fingerprint_key.is_some())
        .map(content_digest);
    let with_digest = |s: &str| match &digest {
        Some(d) => format!("{s}:{d}"),
        None => s.to_string(),
    };
    let key = cfg.fingerprint_key.as_deref();
    let category = match key {
        Some(_) if is_export => RuleCategory::Financial, // keyed, never a plain hash
        _ => spec.category,
    };
    compute_finding_fingerprint(
        &spec.id,
        &cfg.canonical_path(path),
        &with_digest(secret),
        &with_digest(redacted),
        category,
        key,
    )
}

/// Shrinks `(from, to)` past leading and trailing whitespace.
fn trim_region(text: &str, (from, to): (usize, usize)) -> (usize, usize) {
    let r = &text[from..to];
    let lead = r.len() - r.trim_start().len();
    let trail = r.len() - r.trim_end().len();
    if lead == r.len() {
        (from, from)
    } else {
        (from + lead, to - trail)
    }
}

fn compute_line_starts(text: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    std::iter::once(0)
        .chain(
            bytes
                .iter()
                .enumerate()
                .filter(|(_, &b)| b == b'\n')
                .map(|(i, _)| i + 1),
        )
        .filter(|&i| i < bytes.len() || i == 0)
        .collect()
}

/// Scans an in-memory text buffer.
///
/// Two passes. Pass 1 runs the whole buffer through the per-line `RegexSet`; each
/// matching PerLine rule locates its candidates and only the lines those
/// candidates touch are scanned with the full per-line logic. Pass 2 (only when
/// the engine has `ScanMode::WholeBuffer` rules) normalizes whitespace and runs
/// those rules one by one. Both feed one list of hits, so previews from either pass
/// hide what the other one found.
pub fn scan_text(
    text: &str,
    path_str: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    out: &mut Vec<Finding>,
) {
    scan_buffer(text, None, path_str, None, engine, cfg, out);
}

/// [`scan_text`] with commit metadata and, for git hunks, `line_numbers` mapping
/// 0-based line indices in `text` to real file line numbers.
pub(crate) fn scan_buffer(
    text: &str,
    line_numbers: Option<&[usize]>,
    path_str: &str,
    commit: Option<&CommitInfo>,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    out: &mut Vec<Finding>,
) {
    if text.is_empty() {
        return;
    }
    let norm = normalized_for(text, engine);
    let (hits, lines) = collect_hits(text, norm.as_ref(), engine, cfg);
    emit_findings(
        hits,
        text,
        lines.as_ref(),
        line_numbers,
        path_str,
        commit,
        engine,
        cfg,
        out,
    );
}

/// `text` (a commit subject) with every value the rules recognise in it hidden.
pub(crate) fn redact_text(text: &str, engine: &RuleEngine, cfg: &ScanConfig) -> String {
    let norm = normalized_for(text, engine);
    let (hits, _) = collect_hits(text, norm.as_ref(), engine, cfg);
    if hits.is_empty() {
        return text.to_string();
    }
    let blocks: Vec<Option<(usize, usize)>> = hits
        .iter()
        .map(|h| {
            let spec = &engine.rules[h.cand.rule_idx].spec;
            is_signature_rule(spec)
                .then(|| whole_file_span(&spec.id, text, h.cand.start, h.cand.end))
                .flatten()
        })
        .collect();
    let redacted: Vec<String> = hits
        .iter()
        .map(|h| redacted_form(&engine.rules[h.cand.rule_idx].spec, h.cand.secret))
        .collect();
    let mut spans = build_redaction_spans(text, &hits, &redacted, &blocks, engine);
    // Also hide the full block of inline whole-file exports/wallets (password-export-*,
    // eth-keystore-json, metamask-vault, gcp-service-account-json) in commit subjects.
    let block_redactions: Vec<Redaction> = hits
        .iter()
        .zip(&blocks)
        .filter(|(h, _)| {
            !h.cand.allowlisted && engine.rules[h.cand.rule_idx].spec.preview_match_only
        })
        .filter_map(|(_, &block)| {
            block.map(|(start, end)| Redaction {
                start,
                end,
                with: "****",
            })
        })
        .collect();
    if !block_redactions.is_empty() {
        spans.extend(block_redactions);
        spans = merge_redactions(spans);
    }
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    for r in spans {
        out.push_str(&text[pos..r.start]);
        out.push_str(r.with);
        pos = r.end;
    }
    out.push_str(&text[pos..]);
    out
}

type Normalized = (String, Vec<(usize, usize)>);

/// The whitespace-normalized text and its offset map, when any rule needs it.
fn normalized_for(text: &str, engine: &RuleEngine) -> Option<Normalized> {
    (!engine.whole_buffer_indices.is_empty()).then(|| normalize_with_map(text))
}

/// Every rule match in `text`, per-line and whole-buffer.
fn collect_hits<'a>(
    text: &'a str,
    norm: Option<&'a Normalized>,
    engine: &RuleEngine,
    cfg: &ScanConfig,
) -> (Vec<Hit<'a>>, Option<LineIndex<'a>>) {
    let mut hits: Vec<Hit> = Vec::new();
    let mut lines: Option<LineIndex> = None;

    let matched = engine.regex_set.matches(text);
    let mut candidate_lines: Vec<usize> = Vec::new();
    for idx in matched
        .iter()
        .map(|i| engine.per_line_indices[i])
        .chain(engine.solo_indices.iter().copied())
    {
        for m in engine.rules[idx].regex.find_iter(text) {
            let index = lines.get_or_insert_with(|| LineIndex::new(text));
            let first = index.line_of(m.start());
            let last = index.line_of(m.end().saturating_sub(1).max(m.start()));
            candidate_lines.extend(first..=last);
        }
    }
    if let Some(index) = &lines {
        candidate_lines.sort_unstable();
        candidate_lines.dedup();
        for li in candidate_lines {
            let (s, e) = index.bounds(li);
            collect_line_hits(&text[s..e], s, engine, cfg, &mut hits);
        }
    }

    if let Some((norm_text, shifts)) = norm {
        let mut cands: Vec<Candidate> = Vec::new();
        collect_matched(
            norm_text,
            engine,
            cfg,
            ScanMode::WholeBuffer,
            engine.whole_buffer_indices.iter().copied(),
            &mut cands,
        );
        if !cands.is_empty() {
            let index = lines.get_or_insert_with(|| LineIndex::new(text));
            // Cached: checking lowercases the line, which may be the whole file.
            let mut ignored: HashMap<usize, bool> = HashMap::new();
            hits.extend(cands.into_iter().map(|mut c| {
                c.start = map_norm_to_orig(c.start, shifts);
                c.end = map_norm_to_orig(c.end, shifts).min(text.len());
                // The match's start line alone decides the inline-ignore for
                // whole-buffer rules, even when the match spans further lines.
                let line = index.line_of(c.start);
                let suppressed = *ignored.entry(line).or_insert_with(|| {
                    let (s, e) = index.bounds(line);
                    has_inline_ignore(&text[s..e])
                });
                Hit {
                    suppressed,
                    whole_buffer: true,
                    cand: c,
                }
            }));
        }
    }
    (hits, lines)
}

/// Maps a byte offset in the normalized buffer back to the corresponding byte
/// offset in the original text.
pub(crate) fn map_norm_to_orig(norm_pos: usize, shifts: &[(usize, usize)]) -> usize {
    norm_pos
        + shifts
            .partition_point(|&(p, _)| p <= norm_pos)
            .checked_sub(1)
            .map_or(0, |i| shifts[i].1)
}

/// Collapses every run of ASCII whitespace (newlines included) to a single space
/// in one linear pass.
pub fn normalize_buffer(text: &str) -> String {
    normalize_with_map(text).0
}

/// Like [`normalize_buffer`], also returning offset shifts: sorted
/// `(normalized_offset, bytes_removed_so_far)` entries, one per collapsed run of
/// two or more bytes. A normalized offset `o` maps back to the original offset
/// `o + removed` of the last entry with `normalized_offset <= o` (0 if none).
/// A match that starts on a collapsed space maps to the start of its whitespace
/// run, which is the one approximation here.
pub(crate) fn normalize_with_map(text: &str) -> (String, Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut shifts = Vec::new();
    let mut removed = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            let run_start = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push(b' ');
            if i - run_start > 1 {
                removed += i - run_start - 1;
                shifts.push((out.len(), removed));
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    // Only ASCII bytes were replaced or dropped, so UTF-8 validity is preserved.
    let norm = String::from_utf8(out).expect("normalization preserves UTF-8");
    (norm, shifts)
}

/// Scans a single file on disk. Returns `(bytes_scanned, findings)` or `None` if skipped.
fn scan_file(
    path: &Path,
    display_path: &str,
    explicit_file: bool,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    c: &Counters,
) -> Option<(u64, Vec<Finding>)> {
    if cfg.is_path_allowed(display_path) {
        return None;
    }
    if !explicit_file && !cfg.skip_default_excludes && is_default_skipped_path(path) {
        return None;
    }

    // One open + fstat instead of stat + open + fstat (`fs::read` re-stats).
    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            c.not_scanned(display_path, unreadable(&e));
            return None;
        }
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            c.not_scanned(display_path, unreadable(&e));
            return None;
        }
    };
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    if meta.len() > cfg.max_file_size {
        return scan_oversized_file(file, meta.len(), display_path, engine, cfg, c);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    // Bounded in case the file grows between fstat and read.
    let limit = cfg.max_file_size.saturating_add(1);
    if let Err(e) = (&mut file).take(limit).read_to_end(&mut bytes) {
        c.not_scanned(display_path, unreadable(&e));
        return None;
    }
    if bytes.len() as u64 > cfg.max_file_size {
        c.not_scanned(display_path, too_large(bytes.len() as u64));
        return None;
    }
    if cfg.scan_mail && looks_like_mail(&bytes) {
        let res = scan_mail_reader(&bytes[..], display_path, engine, cfg, 0);
        return Some((
            bytes.len() as u64,
            c.absorb_mail(res, cfg.progress.as_deref()),
        ));
    }
    let text = decode_text(&bytes)?;
    let report_kind = if explicit_file {
        None
    } else {
        own_report(&text)
    };
    if report_kind == Some(true) {
        // Everything in it was found elsewhere already, but it must not go unnoticed;
        // check before scanning so its entries do not pollute suppression tallies.
        c.not_scanned(display_path, "keyhound report containing plaintext values");
        return None;
    }
    let mut findings = Vec::new();
    scan_text(&text, display_path, engine, cfg, &mut findings);
    if report_kind == Some(false) {
        // Only bare signature headers of whole-file findings belong in a redacted
        // report; keep anything carrying an actual body (e.g. an injected key).
        findings.retain(|f| !(f.signature_only && f.raw_content.is_none()));
    }
    Some((bytes.len() as u64, findings))
}

/// Whether `text` is a report keyhound wrote (JSON or NDJSON), and if so whether it
/// contains plaintext values. Only consulted for files with findings.
fn own_report(text: &str) -> Option<bool> {
    if !text.trim_start().starts_with('{') || !text.contains("\"redacted_secret\"") {
        return None;
    }
    let reveals = |f: &Finding| f.secret != f.redacted_secret || f.content.is_some();
    if let Ok(report) = serde_json::from_str::<ScanReport>(text) {
        return Some(report.findings.iter().any(reveals));
    }
    let mut any = false;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        any |= reveals(&serde_json::from_str::<Finding>(line).ok()?);
    }
    Some(any)
}

/// A file over `--max-file-size`: extension-less mailboxes (Thunderbird `Inbox`,
/// Apple Mail `mbox`) are streamed like any other mailbox, binaries are skipped as
/// usual, and any other text file is reported as not scanned rather than silently
/// counted as clean.
fn scan_oversized_file(
    mut file: fs::File,
    len: u64,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    c: &Counters,
) -> Option<(u64, Vec<Finding>)> {
    let mut head = Vec::with_capacity(SNIFF_LEN as usize);
    if let Err(e) = (&mut file).take(SNIFF_LEN).read_to_end(&mut head) {
        c.not_scanned(display_path, unreadable(&e));
        return None;
    }
    if cfg.scan_mail && looks_like_mail(&head) {
        if let Err(e) = file.seek(SeekFrom::Start(0)) {
            c.not_scanned(display_path, unreadable(&e));
            return None;
        }
        let res = scan_mail_reader(file, display_path, engine, cfg, 0);
        let bytes = res.bytes_scanned;
        return Some((bytes, c.absorb_mail(res, cfg.progress.as_deref())));
    }
    if is_text(&head) {
        c.not_scanned(display_path, too_large(len));
    }
    None
}

/// How much of an oversized file is read to decide what it is.
pub(crate) const SNIFF_LEN: u64 = 8 * 1024;

pub(crate) fn is_text(head: &[u8]) -> bool {
    !head.is_empty() && decode_text(head).is_some()
}

pub(crate) fn too_large(len: u64) -> String {
    format!("{}, over --max-file-size", human_size(len))
}

fn unreadable(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => "permission denied".into(),
        _ => format!("unreadable: {e}"),
    }
}

#[derive(Default)]
struct Counters {
    files_scanned: AtomicUsize,
    files_skipped: AtomicUsize,
    archives_scanned: AtomicUsize,
    emails_scanned: AtomicUsize,
    bytes_scanned: AtomicU64,
    unscanned: Mutex<Vec<Unscanned>>,
}

impl Counters {
    /// Records content that could hold secrets but was not looked at.
    fn not_scanned(&self, path: &str, reason: impl Into<String>) {
        self.unscanned.lock().unwrap().push(Unscanned {
            path: path.to_string(),
            reason: reason.into(),
        });
    }

    fn absorb_mail(&self, res: MailScanResult, progress: Option<&ScanProgress>) -> Vec<Finding> {
        self.emails_scanned
            .fetch_add(res.messages, Ordering::Relaxed);
        self.files_skipped
            .fetch_add(res.parts_skipped, Ordering::Relaxed);
        if let Some(p) = progress {
            p.files_skipped
                .fetch_add(res.parts_skipped, Ordering::Relaxed);
        }
        self.unscanned.lock().unwrap().extend(res.unscanned);
        res.findings
    }
}

/// Scans one candidate path (regular file or archive), updating counters.
#[allow(clippy::too_many_arguments)]
fn scan_candidate(
    path: &Path,
    display: &str,
    allow_archive: bool,
    explicit_file: bool,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    c: &Counters,
) -> Vec<Finding> {
    if cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
        return Vec::new();
    }
    let skip = || {
        c.files_skipped.fetch_add(1, Ordering::Relaxed);
        if let Some(p) = &cfg.progress {
            p.files_skipped.fetch_add(1, Ordering::Relaxed);
        }
        Vec::new()
    };
    if let Some(p) = &cfg.progress {
        let seen =
            c.files_scanned.load(Ordering::Relaxed) + c.files_skipped.load(Ordering::Relaxed);
        if seen.is_multiple_of(8) {
            p.set_current(display);
        }
    }
    if allow_archive {
        if let Some(kind) = detect_archive_kind(path) {
            if cfg.is_path_allowed(display) {
                return skip();
            }
            return match scan_archive(path, display, kind, engine, cfg) {
                Ok(res) => {
                    c.archives_scanned.fetch_add(1, Ordering::Relaxed);
                    c.emails_scanned.fetch_add(res.messages, Ordering::Relaxed);
                    c.files_scanned
                        .fetch_add(res.entries_scanned, Ordering::Relaxed);
                    c.files_skipped
                        .fetch_add(res.entries_skipped, Ordering::Relaxed);
                    c.bytes_scanned
                        .fetch_add(res.bytes_scanned, Ordering::Relaxed);
                    c.unscanned.lock().unwrap().extend(res.unscanned);
                    if let Some(p) = &cfg.progress {
                        p.files_scanned
                            .fetch_add(res.entries_scanned, Ordering::Relaxed);
                        p.files_skipped
                            .fetch_add(res.entries_skipped, Ordering::Relaxed);
                        p.bytes_scanned
                            .fetch_add(res.bytes_scanned, Ordering::Relaxed);
                        p.record_findings(&res.findings);
                    }
                    res.findings
                }
                Err(reason) => {
                    c.not_scanned(display, reason);
                    skip()
                }
            };
        }
    }
    if cfg.scan_mail && is_mail_path(path) {
        if cfg.is_path_allowed(display) {
            return skip();
        }
        let file = match fs::File::open(path) {
            Ok(f) => f,
            Err(e) => {
                c.not_scanned(display, unreadable(&e));
                return skip();
            }
        };
        let res = scan_mail_reader(file, display, engine, cfg, 0);
        let mail_bytes = res.bytes_scanned;
        c.files_scanned.fetch_add(1, Ordering::Relaxed);
        c.bytes_scanned.fetch_add(mail_bytes, Ordering::Relaxed);
        let findings = c.absorb_mail(res, cfg.progress.as_deref());
        if let Some(p) = &cfg.progress {
            p.files_scanned.fetch_add(1, Ordering::Relaxed);
            p.bytes_scanned.fetch_add(mail_bytes, Ordering::Relaxed);
            p.record_findings(&findings);
        }
        return findings;
    }
    match scan_file(path, display, explicit_file, engine, cfg, c) {
        Some((bytes, findings)) => {
            c.files_scanned.fetch_add(1, Ordering::Relaxed);
            c.bytes_scanned.fetch_add(bytes, Ordering::Relaxed);
            if let Some(p) = &cfg.progress {
                p.files_scanned.fetch_add(1, Ordering::Relaxed);
                p.bytes_scanned.fetch_add(bytes, Ordering::Relaxed);
                p.record_findings(&findings);
            }
            findings
        }
        None => skip(),
    }
}

/// Walks `target` (file or directory) and scans all eligible files in parallel.
/// Directory traversal and scanning run together on the same worker threads, so
/// scanning starts immediately instead of waiting for the full walk.
pub fn scan_path(target: &Path, engine: &RuleEngine, cfg: &ScanConfig) -> Result<ScanReport> {
    let start = Instant::now();
    cfg.tally.reset();
    let counters = Counters::default();

    let mut findings: Vec<Finding> = if target.is_file() {
        let raw_display = target.to_string_lossy();
        let display = raw_display.strip_prefix("./").unwrap_or(&raw_display);
        scan_candidate(target, display, true, true, engine, cfg, &counters)
    } else if target.is_dir() {
        let threads = cfg
            .threads
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()))
            .max(1);
        let mut builder = WalkBuilder::new(target);
        builder
            .threads(threads)
            .hidden(!cfg.include_hidden)
            .git_ignore(!cfg.include_ignored)
            .git_global(!cfg.include_ignored)
            .git_exclude(!cfg.include_ignored)
            .ignore(!cfg.include_ignored)
            .filter_entry(|e| {
                // Never traverse into .git internals during filesystem scan
                !(e.file_type().map(|ft| ft.is_dir()).unwrap_or(false) && e.file_name() == ".git")
            });

        // .gitignore does not apply to files git tracks. Collect them upfront so files
        // re-included by `.ignore` are not scanned twice.
        let tracked: HashSet<PathBuf> = if cfg.include_ignored {
            HashSet::new()
        } else {
            tracked_but_ignored(target).into_iter().collect()
        };
        let seen_tracked: Mutex<HashSet<PathBuf>> = Mutex::new(HashSet::new());

        let results: Mutex<Vec<Finding>> = Mutex::new(Vec::new());
        builder.build_parallel().run(|| {
            let counters = &counters;
            let results = &results;
            let tracked = &tracked;
            let seen_tracked = &seen_tracked;
            Box::new(move |entry| {
                if cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
                    return WalkState::Quit;
                }
                match entry {
                    Ok(dent) => {
                        if dent.file_type().is_some_and(|ft| ft.is_file()) {
                            let p = dent.path();
                            let rel = p.strip_prefix(target).unwrap_or(p);
                            if !tracked.is_empty() && tracked.contains(rel) {
                                seen_tracked.lock().unwrap().insert(rel.to_path_buf());
                            }
                            let display = rel.to_string_lossy().into_owned();
                            let found = scan_candidate(
                                p,
                                &display,
                                cfg.scan_archives,
                                false,
                                engine,
                                cfg,
                                counters,
                            );
                            if !found.is_empty() {
                                results.lock().unwrap().extend(found);
                            }
                        }
                    }
                    Err(e) => {
                        counters.files_skipped.fetch_add(1, Ordering::Relaxed);
                        if let Some(p) = &cfg.progress {
                            p.files_skipped.fetch_add(1, Ordering::Relaxed);
                        }
                        record_walk_error(&e, target, counters);
                    }
                }
                WalkState::Continue
            })
        });
        let mut found = results.into_inner().unwrap();
        let seen_tracked = seen_tracked.into_inner().unwrap();
        if !tracked.is_empty() {
            for rel in tracked {
                if cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
                    break;
                }
                if seen_tracked.contains(&rel) {
                    continue;
                }
                let hidden = rel
                    .components()
                    .any(|c| c.as_os_str().to_string_lossy().starts_with('.'));
                let path = target.join(&rel);
                let is_file = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
                if is_file && (cfg.include_hidden || !hidden) {
                    let display = rel.to_string_lossy();
                    found.extend(scan_candidate(
                        &path,
                        &display,
                        cfg.scan_archives,
                        false,
                        engine,
                        cfg,
                        &counters,
                    ));
                }
            }
        }
        found
    } else if target.exists() {
        anyhow::bail!("not a regular file or directory: {}", target.display());
    } else {
        anyhow::bail!("target path does not exist: {}", target.display());
    };

    sort_and_dedup_findings(&mut findings);
    let baselined_count = cfg.apply_baseline(&mut findings);

    let mut unscanned = counters.unscanned.into_inner().unwrap();
    sort_and_dedup_unscanned(&mut unscanned);

    let stats = ScanStats {
        files_scanned: counters.files_scanned.load(Ordering::Relaxed),
        files_skipped: counters.files_skipped.load(Ordering::Relaxed),
        archives_scanned: counters.archives_scanned.load(Ordering::Relaxed),
        emails_scanned: counters.emails_scanned.load(Ordering::Relaxed),
        bytes_scanned: counters.bytes_scanned.load(Ordering::Relaxed),
        commits_scanned: 0,
        findings_count: findings.len(),
        baselined_count,
        suppressed_count: cfg.tally.suppressed(),
        allowlisted_count: cfg.tally.allowlisted(),
        unscanned,
        duration_ms: start.elapsed().as_millis(),
    };

    Ok(ScanReport { stats, findings })
}

/// Scans multiple files and/or directories in parallel using a single shared worker
/// pool across all roots (via `ignore::WalkBuilder::add`), merging findings and stats.
///
/// When given a single path, delegates directly to [`scan_path`] so displayed paths
/// remain relative to that target. For multiple targets, displayed paths retain their
/// root prefix so every finding resolves unambiguously on disk.
pub fn scan_paths(
    targets: &[PathBuf],
    engine: &RuleEngine,
    cfg: &ScanConfig,
) -> Result<ScanReport> {
    if targets.is_empty() {
        anyhow::bail!("no scan target specified");
    }
    if targets.len() == 1 {
        return scan_path(&targets[0], engine, cfg);
    }

    let start = Instant::now();
    cfg.tally.reset();
    let counters = Counters::default();

    let mut dirs: Vec<&Path> = Vec::new();
    let mut files: Vec<&Path> = Vec::new();
    for target in targets {
        if target.is_dir() {
            dirs.push(target.as_path());
        } else if target.is_file() {
            files.push(target.as_path());
        } else if target.exists() {
            anyhow::bail!("not a regular file or directory: {}", target.display());
        } else {
            anyhow::bail!("target path does not exist: {}", target.display());
        }
    }

    if let Some(p) = &cfg.progress {
        p.targets_total.store(targets.len(), Ordering::Relaxed);
    }

    let results: Mutex<Vec<Finding>> = Mutex::new(Vec::new());
    let threads = cfg
        .threads
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()))
        .max(1);

    std::thread::scope(|scope| {
        // Explicit regular file targets run concurrently alongside the parallel directory walker.
        if !files.is_empty() {
            let counters = &counters;
            let results = &results;
            scope.spawn(move || {
                for f in files {
                    if cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
                        break;
                    }
                    let raw_display = f.to_string_lossy();
                    let display = raw_display.strip_prefix("./").unwrap_or(&raw_display);
                    let found = scan_candidate(f, display, true, true, engine, cfg, counters);
                    if !found.is_empty() {
                        results.lock().unwrap().extend(found);
                    }
                    if let Some(p) = &cfg.progress {
                        p.targets_done.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }

        if !dirs.is_empty() {
            let mut builder = WalkBuilder::new(dirs[0]);
            for &extra in &dirs[1..] {
                builder.add(extra);
            }
            builder
                .threads(threads)
                .hidden(!cfg.include_hidden)
                .git_ignore(!cfg.include_ignored)
                .git_global(!cfg.include_ignored)
                .git_exclude(!cfg.include_ignored)
                .ignore(!cfg.include_ignored)
                .filter_entry(|e| {
                    !(e.file_type().map(|ft| ft.is_dir()).unwrap_or(false)
                        && e.file_name() == ".git")
                });

            let tracked_entries: Vec<(PathBuf, PathBuf)> = if cfg.include_ignored {
                Vec::new()
            } else {
                dirs.iter()
                    .flat_map(|&dir| {
                        tracked_but_ignored(dir)
                            .into_iter()
                            .map(move |rel| (dir.join(&rel), rel))
                    })
                    .collect()
            };
            let tracked: HashSet<&Path> =
                tracked_entries.iter().map(|(p, _)| p.as_path()).collect();
            let seen_tracked: Mutex<HashSet<PathBuf>> = Mutex::new(HashSet::new());

            builder.build_parallel().run(|| {
                let counters = &counters;
                let results = &results;
                let tracked = &tracked;
                let seen_tracked = &seen_tracked;
                Box::new(move |entry| {
                    if cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
                        return WalkState::Quit;
                    }
                    match entry {
                        Ok(dent) => {
                            if dent.file_type().is_some_and(|ft| ft.is_file()) {
                                let p = dent.path();
                                if !tracked.is_empty() && tracked.contains(p) {
                                    seen_tracked.lock().unwrap().insert(p.to_path_buf());
                                }
                                let raw = p.to_string_lossy();
                                let display = raw.strip_prefix("./").unwrap_or(&raw);
                                let found = scan_candidate(
                                    p,
                                    display,
                                    cfg.scan_archives,
                                    false,
                                    engine,
                                    cfg,
                                    counters,
                                );
                                if !found.is_empty() {
                                    results.lock().unwrap().extend(found);
                                }
                            }
                        }
                        Err(e) => {
                            counters.files_skipped.fetch_add(1, Ordering::Relaxed);
                            if let Some(p) = &cfg.progress {
                                p.files_skipped.fetch_add(1, Ordering::Relaxed);
                            }
                            record_walk_error(&e, Path::new(""), counters);
                        }
                    }
                    WalkState::Continue
                })
            });

            let seen_tracked = seen_tracked.into_inner().unwrap();
            for (path, rel) in &tracked_entries {
                if cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
                    break;
                }
                if seen_tracked.contains(path) {
                    continue;
                }
                let hidden = rel
                    .components()
                    .any(|c| c.as_os_str().to_string_lossy().starts_with('.'));
                let is_file = fs::symlink_metadata(path).is_ok_and(|m| m.is_file());
                if is_file && (cfg.include_hidden || !hidden) {
                    let raw = path.to_string_lossy();
                    let display = raw.strip_prefix("./").unwrap_or(&raw);
                    let found = scan_candidate(
                        path,
                        display,
                        cfg.scan_archives,
                        false,
                        engine,
                        cfg,
                        &counters,
                    );
                    if !found.is_empty() {
                        results.lock().unwrap().extend(found);
                    }
                }
            }
            if let Some(p) = &cfg.progress {
                p.targets_done.fetch_add(dirs.len(), Ordering::Relaxed);
            }
        }
    });

    let mut findings = results.into_inner().unwrap();
    sort_and_dedup_findings(&mut findings);
    let baselined_count = cfg.apply_baseline(&mut findings);

    let mut unscanned = counters.unscanned.into_inner().unwrap();
    sort_and_dedup_unscanned(&mut unscanned);

    let stats = ScanStats {
        files_scanned: counters.files_scanned.load(Ordering::Relaxed),
        files_skipped: counters.files_skipped.load(Ordering::Relaxed),
        archives_scanned: counters.archives_scanned.load(Ordering::Relaxed),
        emails_scanned: counters.emails_scanned.load(Ordering::Relaxed),
        bytes_scanned: counters.bytes_scanned.load(Ordering::Relaxed),
        commits_scanned: 0,
        findings_count: findings.len(),
        baselined_count,
        suppressed_count: cfg.tally.suppressed(),
        allowlisted_count: cfg.tally.allowlisted(),
        unscanned,
        duration_ms: start.elapsed().as_millis(),
    };

    Ok(ScanReport { stats, findings })
}

/// A directory that could not be listed hides everything below it.
fn record_walk_error(e: &ignore::Error, target: &Path, c: &Counters) {
    let Some(io) = e.io_error() else {
        return; // malformed ignore-file pattern, symlink loop, ...
    };
    if io.kind() == std::io::ErrorKind::NotFound {
        return; // vanished while walking
    }
    let mut inner = e;
    let path = loop {
        match inner {
            ignore::Error::WithPath { path, .. } => break path.clone(),
            ignore::Error::WithDepth { err, .. } | ignore::Error::WithLineNumber { err, .. } => {
                inner = err
            }
            _ => break target.to_path_buf(),
        }
    };
    let shown = path.strip_prefix(target).unwrap_or(&path);
    c.not_scanned(&shown.to_string_lossy(), unreadable(io));
}

fn sort_and_dedup_unscanned(unscanned: &mut Vec<Unscanned>) {
    unscanned.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.reason.cmp(&b.reason)));
    unscanned.dedup();
}

pub fn sort_and_dedup_findings(findings: &mut Vec<Finding>) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
            .then_with(|| {
                a.commit
                    .as_ref()
                    .map(|c| c.sha.as_str())
                    .cmp(&b.commit.as_ref().map(|c| c.sha.as_str()))
            })
    });
    findings.dedup_by(|a, b| {
        a.rule_id == b.rule_id
            && a.path == b.path
            && a.line == b.line
            && a.column == b.column
            && a.fingerprint == b.fingerprint
            && a.commit.as_ref().map(|c| &c.sha) == b.commit.as_ref().map(|c| &c.sha)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RuleCategory;
    use crate::rules::{RuleSpec, ScanMode};

    fn engine_with(mode: ScanMode) -> RuleEngine {
        let spec = RuleSpec {
            id: "test-seed".into(),
            category: RuleCategory::Secret,
            description: "test".into(),
            severity: Severity::High,
            pattern: r"(SEED [a-z]+ [a-z]+ [a-z]+)".into(),
            secret_group: 1,
            min_entropy: None,
            is_generic: false,
            min_char_classes: None,
            validator: None,
            scan_mode: mode,
            preview_match_only: false,
        };
        RuleEngine::build_with_options(
            crate::rules::RuleBuildOptions {
                include_secrets: false,
                include_pii: false,
                include_generic: false,
            },
            vec![spec],
        )
        .unwrap()
    }

    #[test]
    fn test_whole_buffer_rule_matches_across_newlines() {
        let text = "first line\nSEED\nalpha\r\n  bravo\ncharlie\n";
        let cfg = ScanConfig {
            redact: false,
            ..ScanConfig::default()
        };
        let mut out = Vec::new();
        scan_text(
            text,
            "t.txt",
            &engine_with(ScanMode::WholeBuffer),
            &cfg,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].line, 2);
        assert_eq!(out[0].column, 1);
        assert_eq!(out[0].raw_secret, "SEED alpha bravo charlie");

        // Redaction must also hold in the preview.
        let red = ScanConfig::default();
        let mut out = Vec::new();
        scan_text(
            text,
            "t.txt",
            &engine_with(ScanMode::WholeBuffer),
            &red,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        for w in ["alpha", "bravo", "charlie"] {
            assert!(
                !out[0].line_preview.contains(w),
                "leak: {}",
                out[0].line_preview
            );
        }

        let mut out = Vec::new();
        scan_text(
            text,
            "t.txt",
            &engine_with(ScanMode::PerLine),
            &cfg,
            &mut out,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn test_whole_buffer_offset_map_after_whitespace_run() {
        let cfg = ScanConfig {
            redact: false,
            ..ScanConfig::default()
        };
        let mut out = Vec::new();
        scan_text(
            "x\n\n\nab SEED a b c",
            "t.txt",
            &engine_with(ScanMode::WholeBuffer),
            &cfg,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].line, out[0].column), (4, 4));
    }

    #[test]
    fn test_whole_buffer_normalize_is_linear_on_large_input() {
        let big = "word ".repeat(2_000_000);
        let t = Instant::now();
        let n = normalize_buffer(&big);
        assert_eq!(n.len(), big.len());
        assert!(t.elapsed().as_secs_f64() < 2.0);
        assert_eq!(normalize_buffer("a \n\t b\r\n"), "a b ");
    }
}

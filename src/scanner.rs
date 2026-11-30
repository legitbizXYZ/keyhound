use crate::archive::{detect_archive_kind, scan_archive};
use crate::entropy::{char_class_count, shannon_entropy};
use crate::mail::{is_mail_path, looks_like_mail, scan_mail_reader};
use crate::filter::{
    decode_text, has_inline_ignore, is_default_skipped_path, is_likely_placeholder, Allowlist,
};
use crate::model::{
    compute_finding_fingerprint, make_line_preview, redact_seed_phrase, redact_sensitive, Baseline, CommitInfo,
    Finding, ScanReport, ScanStats, Severity,
};
use crate::rules::{RuleEngine, ScanMode};
use crate::validators;
use anyhow::Result;
use ignore::{WalkBuilder, WalkState};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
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
            max_file_size: 2 * 1024 * 1024,      // 2 MiB per file/entry
            max_archive_bytes: 64 * 1024 * 1024, // 64 MiB uncompressed per archive
            threads: None,
            allowlist: Allowlist::default(),
            baseline: Baseline::default(),
            fingerprint_key: None,
        }
    }
}

/// Lines longer than this are scanned in overlapping windows instead of whole.
const LINE_CHUNK_LEN: usize = 32_768;
/// Overlap between consecutive windows; secrets shorter than this that straddle a
/// window boundary are still found in full.
const LINE_CHUNK_OVERLAP: usize = 4_096;

struct Candidate<'a> {
    rule_idx: usize,
    start: usize,
    end: usize,
    secret: &'a str,
    entropy: f64,
}

fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Returns the slice of a candidate that placeholder heuristics should inspect.
/// For connection URIs only the `user:password` userinfo matters: words like
/// "example" or "todo" in the host or database name must not suppress a real
/// credential.
fn placeholder_subject<'a>(rule_id: &str, secret: &'a str) -> &'a str {
    if rule_id == "database-connection-uri" {
        if let Some(after_scheme) = secret.split_once("://").map(|(_, r)| r) {
            if let Some((userinfo, _)) = after_scheme.rsplit_once('@') {
                return userinfo;
            }
        }
    }
    secret
}

/// `offset` is where `segment` starts in the full line; `more_after` is true when
/// the line continues past the segment's end. A match touching a window edge that
/// is not a real line edge may be a truncated token; the overlapping neighbouring
/// window sees it whole, so it is dropped here.
fn collect_candidates<'a>(
    segment: &'a str,
    offset: usize,
    more_after: bool,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    mode: ScanMode,
    out: &mut Vec<Candidate<'a>>,
) {
    let matched_indices = engine.regex_set.matches(segment);
    if !matched_indices.matched_any() {
        return;
    }
    collect_matched(segment, offset, more_after, engine, cfg, mode, matched_indices.iter(), out);
}

/// Collects candidates for the given matched rule indices (indices into `engine.rules`).
#[allow(clippy::too_many_arguments)]
fn collect_matched<'a>(
    segment: &'a str,
    offset: usize,
    more_after: bool,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    mode: ScanMode,
    rule_indices: impl Iterator<Item = usize>,
    out: &mut Vec<Candidate<'a>>,
) {
    for idx in rule_indices {
        let compiled = &engine.rules[idx];
        let spec = &compiled.spec;

        if spec.severity < cfg.min_severity || spec.scan_mode != mode {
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
            let whole = caps.get(0).expect("group 0 always participates");
            if (offset > 0 && whole.start() == 0) || (more_after && whole.end() == segment.len()) {
                continue;
            }
            let secret = m.as_str();

            // Seed phrases: the match is only a run of lowercase words; emit one
            // candidate per valid mnemonic found inside it (exact sub-span).
            if spec.validator == Some(validators::ValidatorKind::Bip39Mnemonic) {
                for (s, e) in validators::find_bip39(secret) {
                    let sub = &secret[s..e];
                    if cfg.allowlist.is_secret_allowed(sub) {
                        continue;
                    }
                    out.push(Candidate {
                        rule_idx: idx,
                        start: offset + m.start() + s,
                        end: offset + m.start() + e,
                        secret: sub,
                        entropy: shannon_entropy(sub),
                    });
                }
                continue;
            }

            if spec.id != "private-key-pem"
                && spec.id != "crypto-seed-phrase"
                && is_likely_placeholder(placeholder_subject(&spec.id, secret))
            {
                continue;
            }
            // `sk-ant-...` keys also satisfy the broad OpenAI `sk-` pattern.
            if spec.id == "openai-api-key" && secret.starts_with("sk-ant-") {
                continue;
            }
            if cfg.allowlist.is_secret_allowed(secret) {
                continue;
            }
            if let Some(validator_kind) = spec.validator {
                if !validators::validate(validator_kind, secret) {
                    continue;
                }
            }
            let entropy = shannon_entropy(secret);
            if let Some(min_ent) = spec.min_entropy {
                if entropy < min_ent {
                    continue;
                }
            }
            if let Some(min_classes) = spec.min_char_classes {
                if char_class_count(secret) < min_classes {
                    continue;
                }
            }
            out.push(Candidate {
                rule_idx: idx,
                start: offset + m.start(),
                end: offset + m.end(),
                secret,
                entropy,
            });
        }
    }
}

/// Scans a single line of text and appends any matching findings to `out`.
pub fn scan_line(
    line: &str,
    line_num: usize,
    path_str: &str,
    commit: Option<&CommitInfo>,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    out: &mut Vec<Finding>,
) {
    if line.is_empty() {
        return;
    }

    let mut cands: Vec<Candidate> = Vec::new();
    if line.len() <= LINE_CHUNK_LEN {
        collect_candidates(line, 0, false, engine, cfg, ScanMode::PerLine, &mut cands);
    } else {
        let mut start = 0;
        loop {
            let end = floor_char_boundary(line, start + LINE_CHUNK_LEN);
            collect_candidates(&line[start..end], start, end < line.len(), engine, cfg, ScanMode::PerLine, &mut cands);
            if end >= line.len() {
                break;
            }
            let next = floor_char_boundary(line, end - LINE_CHUNK_OVERLAP);
            start = if next > start { next } else { end };
        }
        // Windows overlap, so the same match can be seen twice.
        let mut seen = HashSet::new();
        cands.retain(|c| seen.insert((c.rule_idx, c.start, c.end)));
    }
    // Checked only once something matched: it lowercases the line, which is far
    // more expensive than the regex prefilter on the (overwhelmingly common)
    // lines without hits.
    if cands.is_empty() || has_inline_ignore(line) {
        return;
    }

    emit_findings(cands, path_str, commit, engine, cfg, out, |c| {
        Some((line_num, line[..c.start].chars().count() + 1, line))
    });
}

/// Turns candidates into findings. `locate` maps a candidate to
/// `(line number, column, line text used for the preview)`, or `None` to drop it.
fn emit_findings<'t>(
    mut cands: Vec<Candidate>,
    path_str: &str,
    commit: Option<&CommitInfo>,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    out: &mut Vec<Finding>,
    locate: impl Fn(&Candidate) -> Option<(usize, usize, &'t str)>,
) {
    // A generic heuristic match that overlaps a specific rule's match on the same
    // span is noise: keep only the specific one.
    let specific_spans: Vec<(usize, usize)> = cands
        .iter()
        .filter(|c| !engine.rules[c.rule_idx].spec.is_generic)
        .map(|c| (c.start, c.end))
        .collect();
    cands.retain(|c| {
        !engine.rules[c.rule_idx].spec.is_generic
            || !specific_spans
                .iter()
                .any(|&(s, e)| c.start < e && s < c.end)
    });

    let redactions: Vec<String> = cands
        .iter()
        .map(|c| {
            let spec = &engine.rules[c.rule_idx].spec;
            if spec.id == "private-key-pem" {
                c.secret.to_string()
            } else if spec.id == "crypto-seed-phrase" {
                redact_seed_phrase(c.secret)
            } else {
                redact_sensitive(c.secret, spec.category)
            }
        })
        .collect();
    let replacement_pairs: Vec<(&str, &str)> = if cfg.redact {
        cands
            .iter()
            .zip(&redactions)
            .map(|(c, r)| (c.secret, r.as_str()))
            .collect()
    } else {
        Vec::new()
    };

    for (c, redacted) in cands.iter().zip(redactions.iter()) {
        let spec = &engine.rules[c.rule_idx].spec;
        let fingerprint = compute_finding_fingerprint(
            &spec.id,
            path_str,
            c.secret,
            redacted,
            spec.category,
            cfg.fingerprint_key.as_deref(),
        );
        if cfg.baseline.contains(&fingerprint) {
            continue;
        }
        let Some((line_num, column, line)) = locate(c) else {
            continue;
        };
        let line_preview = make_line_preview(line, c.secret, &replacement_pairs);
        out.push(Finding {
            rule_id: spec.id.clone(),
            category: spec.category,
            description: spec.description.clone(),
            severity: spec.severity,
            path: path_str.to_string(),
            line: line_num,
            column,
            secret: if cfg.redact {
                redacted.clone()
            } else {
                c.secret.to_string()
            },
            redacted_secret: redacted.clone(),
            raw_secret: c.secret.to_string(),
            line_preview,
            entropy: (c.entropy * 100.0).round() / 100.0,
            fingerprint,
            commit: commit.cloned(),
        });
    }
}

/// Scans an in-memory text buffer.
///
/// Two passes. Pass 1 runs the whole buffer through the full `RegexSet`; each
/// matching PerLine rule locates its candidates and only the lines those
/// candidates touch are scanned with the full per-line logic. Pass 2 (only when
/// the engine has `ScanMode::WholeBuffer` rules) normalizes whitespace and runs a
/// dedicated whole-buffer-only `RegexSet`; the normalized copy is built only if
/// the raw buffer isn't rejected up front, and only the WholeBuffer rules are
/// evaluated against it. Files with no match in either pass yield no findings.
///
/// This is exact: any per-line match is also a whole-buffer match (`\n` is a
/// non-word character, so boundaries agree), and every line a whole-buffer match
/// spans is re-scanned, so a multi-line match can't hide a single-line one.
pub fn scan_text(
    text: &str,
    path_str: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    out: &mut Vec<Finding>,
) {
    let matched = engine.regex_set.matches(text);
    // Whole-buffer rules are matched against the normalized text, so they cannot
    // be rejected by the prefilter on the raw buffer.
    if !matched.matched_any() && !engine.has_whole_buffer {
        return;
    }
    // (Pass 2 below uses its own small RegexSet, so clean files cost one full pass
    // plus one cheap pass over the whole-buffer rules only.)

    let bytes = text.as_bytes();
    let line_starts: Vec<usize> = std::iter::once(0)
        .chain(
            bytes
                .iter()
                .enumerate()
                .filter(|(_, &b)| b == b'\n')
                .map(|(i, _)| i + 1),
        )
        .filter(|&i| i < bytes.len() || i == 0)
        .collect();
    let line_of = |offset: usize| match line_starts.binary_search(&offset) {
        Ok(i) => i,
        Err(i) => i - 1,
    };

    let mut candidate_lines: Vec<usize> = Vec::new();
    for idx in matched.iter() {
        let spec = &engine.rules[idx].spec;
        if spec.severity < cfg.min_severity || spec.scan_mode != ScanMode::PerLine {
            continue;
        }
        for m in engine.rules[idx].regex.find_iter(text) {
            let first = line_of(m.start());
            let last = line_of(m.end().saturating_sub(1).max(m.start()));
            candidate_lines.extend(first..=last);
        }
    }
    candidate_lines.sort_unstable();
    candidate_lines.dedup();

    for li in candidate_lines {
        let start = line_starts[li];
        let end = line_starts.get(li + 1).map_or(bytes.len(), |&n| n - 1);
        let line = &text[start..end];
        let line = line.strip_suffix('\n').unwrap_or(line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        scan_line(line, li + 1, path_str, None, engine, cfg, out);
    }

    if engine.has_whole_buffer {
        scan_whole_buffer(text, &line_starts, path_str, engine, cfg, out);
    }
}

/// Bytes of normalized context kept on each side of a whole-buffer match in its preview.
const PREVIEW_CONTEXT: usize = 60;

/// Runs the `ScanMode::WholeBuffer` rules over the whitespace-normalized buffer.
///
/// Findings are reported at the line/column of the match's first byte, mapped back
/// into the original text. The preview is taken from the normalized text: the match
/// plus up to `PREVIEW_CONTEXT` bytes either side, or the match span only for
/// `preview_match_only` rules.
fn scan_whole_buffer(
    text: &str,
    line_starts: &[usize],
    path_str: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    out: &mut Vec<Finding>,
) {
    if engine.whole_buffer_indices.is_empty() {
        return;
    }
    let (norm, shifts) = normalize_with_map(text);
    let wb_matched = engine.whole_buffer_regex_set.matches(&norm);
    if !wb_matched.matched_any() {
        return;
    }
    let mut cands: Vec<Candidate> = Vec::new();
    collect_matched(
        &norm,
        0,
        false,
        engine,
        cfg,
        ScanMode::WholeBuffer,
        wb_matched.iter().map(|i| engine.whole_buffer_indices[i]),
        &mut cands,
    );
    if cands.is_empty() {
        return;
    }
    emit_findings(cands, path_str, None, engine, cfg, out, |c| {
        let orig = c.start
            + shifts
                .partition_point(|&(p, _)| p <= c.start)
                .checked_sub(1)
                .map_or(0, |i| shifts[i].1);
        let li = match line_starts.binary_search(&orig) {
            Ok(i) => i,
            Err(i) => i - 1,
        };
        let start = line_starts[li];
        let end = line_starts.get(li + 1).map_or(text.len(), |&n| n - 1);
        let line = &text[start..end.max(start)];
        let line = line.strip_suffix('\n').unwrap_or(line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        // The match's start line alone decides the inline-ignore for whole-buffer
        // rules, even when the match spans further lines.
        if has_inline_ignore(line) {
            return None;
        }
        // Preview from the normalized text: `c.secret` is the normalized form, so
        // redaction only works if the preview contains that exact form.
        let ctx = if engine.rules[c.rule_idx].spec.preview_match_only {
            0
        } else {
            PREVIEW_CONTEXT
        };
        let from = floor_char_boundary(&norm, c.start.saturating_sub(ctx));
        let mut to = (c.end + ctx).min(norm.len());
        while !norm.is_char_boundary(to) {
            to += 1;
        }
        Some((li + 1, text[start..orig].chars().count() + 1, &norm[from..to]))
    });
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
fn normalize_with_map(text: &str) -> (String, Vec<(usize, usize)>) {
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
    engine: &RuleEngine,
    cfg: &ScanConfig,
    c: &Counters,
) -> Option<(u64, Vec<Finding>)> {
    if cfg.allowlist.is_path_allowed(display_path) {
        return None;
    }
    if !cfg.skip_default_excludes && is_default_skipped_path(path) {
        return None;
    }

    // One open + fstat instead of stat + open + fstat (`fs::read` re-stats).
    let file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > cfg.max_file_size {
        return None;
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    // Bounded in case the file grows between fstat and read.
    file.take(cfg.max_file_size + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > cfg.max_file_size {
        return None;
    }
    if cfg.scan_mail && looks_like_mail(&bytes) {
        let res = scan_mail_reader(&bytes[..], display_path, engine, cfg, 0);
        c.emails_scanned.fetch_add(res.messages, Ordering::Relaxed);
        return Some((bytes.len() as u64, res.findings));
    }
    let text = decode_text(&bytes)?;
    let mut findings = Vec::new();
    scan_text(&text, display_path, engine, cfg, &mut findings);

    Some((bytes.len() as u64, findings))
}

#[derive(Default)]
struct Counters {
    files_scanned: AtomicUsize,
    files_skipped: AtomicUsize,
    archives_scanned: AtomicUsize,
    emails_scanned: AtomicUsize,
    bytes_scanned: AtomicU64,
}

/// Scans one candidate path (regular file or archive), updating counters.
fn scan_candidate(
    path: &Path,
    display: &str,
    allow_archive: bool,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    c: &Counters,
) -> Vec<Finding> {
    if allow_archive {
        if let Some(kind) = detect_archive_kind(path) {
            return match scan_archive(path, display, kind, engine, cfg) {
                Some(res) => {
                    c.archives_scanned.fetch_add(1, Ordering::Relaxed);
                    c.emails_scanned.fetch_add(res.messages, Ordering::Relaxed);
                    c.files_scanned.fetch_add(res.entries_scanned, Ordering::Relaxed);
                    c.files_skipped.fetch_add(res.entries_skipped, Ordering::Relaxed);
                    c.bytes_scanned.fetch_add(res.bytes_scanned, Ordering::Relaxed);
                    res.findings
                }
                None => {
                    c.files_skipped.fetch_add(1, Ordering::Relaxed);
                    Vec::new()
                }
            };
        }
    }
    if cfg.scan_mail && is_mail_path(path) {
        if cfg.allowlist.is_path_allowed(display) {
            c.files_skipped.fetch_add(1, Ordering::Relaxed);
            return Vec::new();
        }
        let Ok(file) = fs::File::open(path) else {
            c.files_skipped.fetch_add(1, Ordering::Relaxed);
            return Vec::new();
        };
        let res = scan_mail_reader(file, display, engine, cfg, 0);
        c.files_scanned.fetch_add(1, Ordering::Relaxed);
        c.emails_scanned.fetch_add(res.messages, Ordering::Relaxed);
        c.files_skipped.fetch_add(res.parts_skipped, Ordering::Relaxed);
        c.bytes_scanned.fetch_add(res.bytes_scanned, Ordering::Relaxed);
        return res.findings;
    }
    match scan_file(path, display, engine, cfg, c) {
        Some((bytes, findings)) => {
            c.files_scanned.fetch_add(1, Ordering::Relaxed);
            c.bytes_scanned.fetch_add(bytes, Ordering::Relaxed);
            findings
        }
        None => {
            c.files_skipped.fetch_add(1, Ordering::Relaxed);
            Vec::new()
        }
    }
}

/// Walks `target` (file or directory) and scans all eligible files in parallel.
/// Directory traversal and scanning run together on the same worker threads, so
/// scanning starts immediately instead of waiting for the full walk.
pub fn scan_path(target: &Path, engine: &RuleEngine, cfg: &ScanConfig) -> Result<ScanReport> {
    let start = Instant::now();
    let counters = Counters::default();

    let mut findings: Vec<Finding> = if target.is_file() {
        let display = target.to_string_lossy().to_string();
        scan_candidate(target, &display, true, engine, cfg, &counters)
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
                !(e.file_type().map(|ft| ft.is_dir()).unwrap_or(false)
                    && e.file_name() == ".git")
            });

        let results: Mutex<Vec<Finding>> = Mutex::new(Vec::new());
        builder.build_parallel().run(|| {
            let counters = &counters;
            let results = &results;
            Box::new(move |entry| {
                match entry {
                    Ok(dent) => {
                        if dent.file_type().is_some_and(|ft| ft.is_file()) {
                            let p = dent.path();
                            let display = p
                                .strip_prefix(target)
                                .unwrap_or(p)
                                .to_string_lossy()
                                .into_owned();
                            let found = scan_candidate(
                                p,
                                &display,
                                cfg.scan_archives,
                                engine,
                                cfg,
                                counters,
                            );
                            if !found.is_empty() {
                                results.lock().unwrap().extend(found);
                            }
                        }
                    }
                    Err(_) => {
                        counters.files_skipped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                WalkState::Continue
            })
        });
        results.into_inner().unwrap()
    } else {
        anyhow::bail!("target path does not exist: {}", target.display());
    };

    sort_and_dedup_findings(&mut findings);

    let stats = ScanStats {
        files_scanned: counters.files_scanned.load(Ordering::Relaxed),
        files_skipped: counters.files_skipped.load(Ordering::Relaxed),
        archives_scanned: counters.archives_scanned.load(Ordering::Relaxed),
        emails_scanned: counters.emails_scanned.load(Ordering::Relaxed),
        bytes_scanned: counters.bytes_scanned.load(Ordering::Relaxed),
        commits_scanned: 0,
        findings_count: findings.len(),
        duration_ms: start.elapsed().as_millis(),
    };

    Ok(ScanReport { stats, findings })
}

pub fn sort_and_dedup_findings(findings: &mut Vec<Finding>) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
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
        scan_text(text, "t.txt", &engine_with(ScanMode::WholeBuffer), &red, &mut out);
        assert_eq!(out.len(), 1);
        for w in ["alpha", "bravo", "charlie"] {
            assert!(!out[0].line_preview.contains(w), "leak: {}", out[0].line_preview);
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
        let cfg = ScanConfig { redact: false, ..ScanConfig::default() };
        let mut out = Vec::new();
        scan_text("x\n\n\nab SEED a b c", "t.txt", &engine_with(ScanMode::WholeBuffer), &cfg, &mut out);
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

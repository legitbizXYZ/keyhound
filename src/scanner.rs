use crate::archive::{detect_archive_kind, scan_archive};
use crate::entropy::{char_class_count, shannon_entropy};
use crate::filter::{
    has_inline_ignore, is_default_skipped_path, is_likely_binary, is_likely_placeholder, Allowlist,
};
use crate::model::{
    compute_fingerprint, make_line_preview, redact_sensitive, Baseline, CommitInfo, Finding,
    ScanReport, ScanStats, Severity,
};
use crate::rules::RuleEngine;
use crate::validators;
use anyhow::{Context, Result};
use ignore::WalkBuilder;
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

const MAX_LINE_LEN: usize = 32_768;

pub struct ScanConfig {
    pub min_severity: Severity,
    pub redact: bool,
    pub include_ignored: bool,
    pub include_hidden: bool,
    pub skip_default_excludes: bool,
    pub scan_archives: bool,
    pub max_file_size: u64,
    pub max_archive_bytes: u64,
    pub threads: Option<usize>,
    pub allowlist: Allowlist,
    pub baseline: Baseline,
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
            max_file_size: 2 * 1024 * 1024,      // 2 MiB per file/entry
            max_archive_bytes: 64 * 1024 * 1024, // 64 MiB uncompressed per archive
            threads: None,
            allowlist: Allowlist::default(),
            baseline: Baseline::default(),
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
    if line.is_empty() || line.len() > MAX_LINE_LEN {
        return;
    }
    if has_inline_ignore(line) {
        return;
    }

    let matched_indices = engine.regex_set.matches(line);
    if !matched_indices.matched_any() {
        return;
    }

    let mut line_findings: Vec<(bool, Finding)> = Vec::new();

    for idx in matched_indices.iter() {
        let compiled = &engine.rules[idx];
        let spec = &compiled.spec;

        if spec.severity < cfg.min_severity {
            continue;
        }

        for caps in compiled.regex.captures_iter(line) {
            let m = match caps.get(spec.secret_group).or_else(|| {
                (1..caps.len()).find_map(|i| caps.get(i))
            }) {
                Some(m) => m,
                None => continue,
            };
            let secret = m.as_str();

            if spec.id != "private-key-pem" && is_likely_placeholder(secret) {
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

            let fingerprint = compute_fingerprint(&spec.id, path_str, secret);
            if cfg.baseline.contains(&fingerprint) {
                continue;
            }

            let column = line[..m.start()].chars().count() + 1;
            let is_pem_header = spec.id == "private-key-pem";
            let redacted = if is_pem_header {
                secret.to_string()
            } else {
                redact_sensitive(secret, spec.category)
            };
            let line_preview = make_line_preview(
                line,
                secret,
                if cfg.redact && !is_pem_header {
                    Some(redacted.as_str())
                } else {
                    None
                },
            );
            let finding = Finding {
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
                    secret.to_string()
                },
                redacted_secret: redacted,
                raw_secret: secret.to_string(),
                line_preview,
                entropy: (entropy * 100.0).round() / 100.0,
                fingerprint,
                commit: commit.cloned(),
            };
            line_findings.push((spec.is_generic, finding));
        }
    }

    // If a specific (non-generic) rule matched a secret on this line, suppress any generic rule
    // that matched the exact same secret (or overlapping redacted secret) on the same line.
    let specific_secrets: HashSet<String> = line_findings
        .iter()
        .filter(|(is_generic, _)| !*is_generic)
        .map(|(_, f)| f.redacted_secret.clone())
        .collect();

    for (is_generic, finding) in line_findings {
        if is_generic && specific_secrets.contains(&finding.redacted_secret) {
            continue;
        }
        out.push(finding);
    }
}

/// Scans a single file on disk. Returns `(bytes_scanned, findings)` or `None` if skipped.
fn scan_file(
    path: &Path,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
) -> Option<(u64, Vec<Finding>)> {
    if cfg.allowlist.is_path_allowed(display_path) {
        return None;
    }
    if !cfg.skip_default_excludes && is_default_skipped_path(path) {
        return None;
    }

    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > cfg.max_file_size {
        return None;
    }

    let bytes = fs::read(path).ok()?;
    if is_likely_binary(&bytes) {
        return None;
    }

    let text = String::from_utf8_lossy(&bytes);
    let mut findings = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        scan_line(line, idx + 1, display_path, None, engine, cfg, &mut findings);
    }

    Some((bytes.len() as u64, findings))
}

/// Walks `target` (file or directory) and scans all eligible files in parallel.
pub fn scan_path(target: &Path, engine: &RuleEngine, cfg: &ScanConfig) -> Result<ScanReport> {
    let start = Instant::now();
    let canonical_root = target.to_path_buf();

    let mut candidate_files: Vec<(PathBuf, String)> = Vec::new();
    let mut skipped_during_walk = 0usize;

    if target.is_file() {
        let display = target.to_string_lossy().to_string();
        candidate_files.push((target.to_path_buf(), display));
    } else if target.is_dir() {
        let mut builder = WalkBuilder::new(target);
        builder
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

        for entry in builder.build() {
            match entry {
                Ok(dent) => {
                    if dent.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
                        let p = dent.path().to_path_buf();
                        let display = p
                            .strip_prefix(&canonical_root)
                            .unwrap_or(&p)
                            .to_string_lossy()
                            .to_string();
                        candidate_files.push((p, display));
                    }
                }
                Err(_) => skipped_during_walk += 1,
            }
        }
    } else {
        anyhow::bail!("target path does not exist: {}", target.display());
    }

    let files_scanned = AtomicUsize::new(0);
    let files_skipped = AtomicUsize::new(skipped_during_walk);
    let archives_scanned = AtomicUsize::new(0);
    let bytes_scanned = AtomicU64::new(0);
    let is_single_target = target.is_file();

    let run_scan = || -> Vec<Finding> {
        candidate_files
            .par_iter()
            .flat_map(|(path, display)| {
                if cfg.scan_archives || is_single_target {
                    if let Some(kind) = detect_archive_kind(path) {
                        return match scan_archive(path, display, kind, engine, cfg) {
                            Some(res) => {
                                archives_scanned.fetch_add(1, Ordering::Relaxed);
                                files_scanned.fetch_add(res.entries_scanned, Ordering::Relaxed);
                                files_skipped.fetch_add(res.entries_skipped, Ordering::Relaxed);
                                bytes_scanned.fetch_add(res.bytes_scanned, Ordering::Relaxed);
                                res.findings
                            }
                            None => {
                                files_skipped.fetch_add(1, Ordering::Relaxed);
                                Vec::new()
                            }
                        };
                    }
                }
                match scan_file(path, display, engine, cfg) {
                    Some((bytes, findings)) => {
                        files_scanned.fetch_add(1, Ordering::Relaxed);
                        bytes_scanned.fetch_add(bytes, Ordering::Relaxed);
                        findings
                    }
                    None => {
                        files_skipped.fetch_add(1, Ordering::Relaxed);
                        Vec::new()
                    }
                }
            })
            .collect()
    };

    let mut findings = if let Some(n) = cfg.threads {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(n.max(1))
            .build()
            .context("failed to build rayon thread pool")?;
        pool.install(run_scan)
    } else {
        run_scan()
    };

    sort_and_dedup_findings(&mut findings);

    let stats = ScanStats {
        files_scanned: files_scanned.load(Ordering::Relaxed),
        files_skipped: files_skipped.load(Ordering::Relaxed),
        archives_scanned: archives_scanned.load(Ordering::Relaxed),
        bytes_scanned: bytes_scanned.load(Ordering::Relaxed),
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
}

use anyhow::Context;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitInfo {
    pub sha: String,
    pub author: String,
    pub date: String,
    /// As output shows it: values in it are hidden when redaction is on.
    pub subject: String,
    /// The subject with nothing / with every value hidden, whatever `subject` shows.
    #[serde(skip)]
    pub raw_subject: String,
    #[serde(skip)]
    pub safe_subject: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum RuleCategory {
    Secret,
    Financial,
    Pii,
}

impl RuleCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleCategory::Secret => "secret",
            RuleCategory::Financial => "financial",
            RuleCategory::Pii => "pii",
        }
    }
}

impl fmt::Display for RuleCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub category: RuleCategory,
    pub description: String,
    pub severity: Severity,
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub secret: String,
    pub redacted_secret: String,
    #[serde(skip)]
    pub raw_secret: String,
    /// True for file-level structural signature rules (PEM/PuTTY headers,
    /// password exports, wallets, GCP service-account JSON) whose match is a
    /// non-secret header rather than an inline token safe to line-redact.
    #[serde(skip)]
    pub signature_only: bool,
    pub line_preview: String,
    /// The preview with nothing hidden (the TUI switches between the two).
    #[serde(skip)]
    pub raw_preview: String,
    /// Everything a whole-file finding stands for (key body, export rows, wallet
    /// JSON), in plaintext. Absent when values are redacted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// `content` regardless of redaction, for the TUI.
    #[serde(skip)]
    pub raw_content: Option<String>,
    pub entropy: f64,
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<CommitInfo>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanStats {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub archives_scanned: usize,
    /// Email messages parsed (`.eml` / `.mbox`, including those inside archives).
    #[serde(default)]
    pub emails_scanned: usize,
    pub bytes_scanned: u64,
    pub commits_scanned: usize,
    pub findings_count: usize,
    /// Findings suppressed by an active baseline.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub baselined_count: usize,
    /// Findings silenced by an inline marker such as `keyhound:ignore`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub suppressed_count: usize,
    /// Files and values skipped because the config allowlists them.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub allowlisted_count: usize,
    /// Content that may hold secrets but was not looked at (too large, unreadable).
    /// Deliberate skips (binaries, default excludes, allowlists) are not listed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unscanned: Vec<Unscanned>,
    pub duration_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Unscanned {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub stats: ScanStats,
    pub findings: Vec<Finding>,
}

/// Lightweight snapshot of a finding discovered while a scan is still running.
#[derive(Debug, Clone)]
pub struct LiveFinding {
    pub severity: Severity,
    pub rule_id: String,
    pub path: String,
    pub line: usize,
    pub preview: String,
}

const MAX_LIVE_FINDINGS: usize = 200;

/// Lock-free (mostly) live progress counters updated by worker threads during a scan.
#[derive(Debug, Default)]
pub struct ScanProgress {
    pub files_scanned: AtomicUsize,
    pub files_skipped: AtomicUsize,
    pub findings: AtomicUsize,
    pub critical: AtomicUsize,
    pub high: AtomicUsize,
    pub medium: AtomicUsize,
    pub low: AtomicUsize,
    pub bytes_scanned: AtomicU64,
    pub commits_scanned: AtomicUsize,
    pub commits_total: AtomicUsize,
    pub targets_done: AtomicUsize,
    pub targets_total: AtomicUsize,
    /// Set by the TUI when the user interrupts an active scan (`Ctrl-C` / `Esc` / `q`).
    pub cancelled: AtomicBool,
    current_label: Mutex<String>,
    recent_findings: Mutex<std::collections::VecDeque<LiveFinding>>,
}

impl ScanProgress {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub fn set_current(&self, label: &str) {
        // Non-blocking: never stall a scanner thread for UI display updates.
        if let Ok(mut cur) = self.current_label.try_lock() {
            cur.clear();
            cur.push_str(label);
        }
    }

    pub fn current(&self) -> String {
        self.current_label
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    /// Records newly discovered findings for live progress counters and the streaming results feed.
    pub fn record_findings(&self, found: &[Finding]) {
        if found.is_empty() {
            return;
        }
        self.findings
            .fetch_add(found.len(), std::sync::atomic::Ordering::Relaxed);
        let (mut crit, mut high, mut med, mut low) = (0usize, 0usize, 0usize, 0usize);
        for f in found {
            match f.severity {
                Severity::Critical => crit += 1,
                Severity::High => high += 1,
                Severity::Medium => med += 1,
                Severity::Low => low += 1,
            }
        }
        if crit > 0 {
            self.critical
                .fetch_add(crit, std::sync::atomic::Ordering::Relaxed);
        }
        if high > 0 {
            self.high
                .fetch_add(high, std::sync::atomic::Ordering::Relaxed);
        }
        if med > 0 {
            self.medium
                .fetch_add(med, std::sync::atomic::Ordering::Relaxed);
        }
        if low > 0 {
            self.low
                .fetch_add(low, std::sync::atomic::Ordering::Relaxed);
        }
        if let Ok(mut recent) = self.recent_findings.lock() {
            for f in found {
                if recent.len() >= MAX_LIVE_FINDINGS {
                    recent.pop_front();
                }
                recent.push_back(LiveFinding {
                    severity: f.severity,
                    rule_id: f.rule_id.clone(),
                    path: f.path.clone(),
                    line: f.line,
                    preview: f.redacted_secret.clone(),
                });
            }
        }
    }

    /// Returns up to `max` most recent findings (newest first).
    pub fn recent_findings(&self, max: usize) -> Vec<LiveFinding> {
        let Ok(recent) = self.recent_findings.lock() else {
            return Vec::new();
        };
        recent.iter().rev().take(max).cloned().collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Baseline {
    /// Written sorted so a committed baseline diffs cleanly between saves.
    #[serde(serialize_with = "serialize_sorted")]
    pub fingerprints: HashSet<String>,
}

fn serialize_sorted<S: serde::Serializer>(set: &HashSet<String>, s: S) -> Result<S::Ok, S::Error> {
    let mut v: Vec<&String> = set.iter().collect();
    v.sort_unstable();
    serde::Serialize::serialize(&v, s)
}

fn without_bom(s: &str) -> &str {
    s.strip_prefix('\u{feff}').unwrap_or(s)
}

impl Baseline {
    /// Accepts a baseline, a keyhound JSON report, or a report that accepted
    /// fingerprints were later saved into.
    pub fn from_report_json(raw: &str) -> anyhow::Result<Self> {
        let value: serde_json::Value = serde_json::from_str(without_bom(raw))?;
        let listed = value.get("fingerprints").and_then(|v| v.as_array());
        let found = value.get("findings").and_then(|v| v.as_array());
        if listed.is_none() && found.is_none() {
            anyhow::bail!("neither a keyhound baseline nor a keyhound JSON report");
        }
        let mut fingerprints = HashSet::new();
        for fp in listed.into_iter().flatten() {
            let fp = fp
                .as_str()
                .context("baseline fingerprints must be strings")?;
            fingerprints.insert(fp.to_string());
        }
        for finding in found.into_iter().flatten() {
            let fp = finding.get("fingerprint").and_then(|v| v.as_str());
            fingerprints.insert(
                fp.context("report finding without a fingerprint")?
                    .to_string(),
            );
        }
        Ok(Self { fingerprints })
    }

    /// Loads the baseline at `path`, or an empty one when the file does not exist.
    pub fn load_or_default(path: &Path) -> anyhow::Result<Self> {
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to read baseline {}", path.display()))
            }
        };
        Self::from_report_json(&raw)
            .with_context(|| format!("failed to parse baseline {}", path.display()))
    }

    pub fn contains(&self, fingerprint: &str) -> bool {
        self.fingerprints.contains(fingerprint)
    }

    /// Saves the baseline atomically as sorted pretty JSON (`0600` on Unix for
    /// newly created files, preserving existing permissions otherwise).
    ///
    /// Any other content of an existing file is kept: saving into a report that is
    /// being used as a baseline leaves its findings in place. A file that is not a
    /// baseline (merge conflict, wrong path) is an error, never overwritten.
    pub fn save_to_path(&self, path: &Path) -> anyhow::Result<()> {
        let mut doc = match std::fs::read_to_string(path) {
            Ok(raw) => {
                Self::from_report_json(&raw).with_context(|| {
                    format!(
                        "refusing to overwrite {}: not a valid baseline",
                        path.display()
                    )
                })?;
                serde_json::from_str(without_bom(&raw))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
            Err(e) => return Err(e.into()),
        };
        let mut rest = self.fingerprints.clone();
        let mut new_findings_len = None;
        if let Some(findings) = doc.get_mut("findings").and_then(|v| v.as_array_mut()) {
            findings.retain(|f| {
                let fp = f
                    .get("fingerprint")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let keep = self.fingerprints.contains(fp);
                rest.remove(fp);
                keep
            });
            new_findings_len = Some(findings.len());
        }
        if let Some(len) = new_findings_len {
            if let Some(stats) = doc.get_mut("stats").and_then(|s| s.as_object_mut()) {
                if stats.contains_key("findings_count") {
                    stats.insert("findings_count".to_string(), serde_json::json!(len));
                }
            }
        }
        let own = Baseline { fingerprints: rest };
        doc["fingerprints"] = serde_json::to_value(&own)?["fingerprints"].take();
        let mut json = serde_json::to_string_pretty(&doc)?;
        json.push('\n');
        write_file_atomic(path, json.as_bytes())
    }
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Resolves `path` through existing or dangling symlinks so atomic writes update
/// the symlink's target instead of replacing the link itself.
fn resolve_symlink_target(path: &Path) -> std::path::PathBuf {
    use std::fs;
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut cur = path.to_path_buf();
    for _ in 0..32 {
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let Ok(target) = fs::read_link(&cur) else {
                    break;
                };
                cur = if target.is_absolute() {
                    target
                } else {
                    cur.parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."))
                        .join(target)
                };
                if let Ok(canon) = fs::canonicalize(&cur) {
                    return canon;
                }
            }
            _ => break,
        }
    }
    cur
}

/// Writes `data` to a `0600` temp file beside `path`, syncs it, copies any
/// pre-existing permissions from `path`, and renames it atomically into place.
///
/// A symlink is followed first: renaming over it would replace the link and leave
/// the file it points to unchanged.
pub fn write_file_atomic(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    write_file_atomic_inner(path, data, false)
}

/// Like [`write_file_atomic`], but enforces owner-only `0600` permissions on Unix
/// even when overwriting an existing file with wider permissions (used for plaintext
/// report exports).
pub fn write_file_atomic_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    write_file_atomic_inner(path, data, true)
}

fn write_file_atomic_inner(path: &Path, data: &[u8], private: bool) -> anyhow::Result<()> {
    use std::fs;
    use std::io::Write;
    let resolved = resolve_symlink_target(path);
    let path = resolved.as_path();
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let raw_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    // Keep the temp name comfortably within NAME_MAX (255 bytes) for long filenames.
    let mut name_end = raw_name.len().min(180);
    while name_end > 0 && !raw_name.is_char_boundary(name_end) {
        name_end -= 1;
    }
    let name = &raw_name[..name_end];
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{name}.keyhound-{}-{seq}.tmp", std::process::id()));
    let result = (|| -> anyhow::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        if !private {
            if let Ok(meta) = fs::metadata(path) {
                fs::set_permissions(&tmp, meta.permissions())?;
            }
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Computes a stable SHA-256 fingerprint for deduplication and baselining.
/// Uses rule_id, path, and the secret value (intentionally omitting line number
/// so shifting lines in a file doesn't invalidate a baseline).
///
/// Only suitable for high-entropy secrets: for low-entropy values (SSNs, card
/// numbers, phone numbers) an unkeyed hash can be brute-forced back to the
/// value, so use [`compute_finding_fingerprint`] instead.
pub fn compute_fingerprint(rule_id: &str, path: &str, secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b":");
    hasher.update(path.as_bytes());
    hasher.update(b":");
    hasher.update(secret.as_bytes());
    hex16(&hasher.finalize())
}

/// Short digest of a whole-file finding's content, ignoring whitespace so line
/// endings and indentation do not matter.
pub(crate) fn content_digest(content: &str) -> String {
    let mut hasher = Sha256::new();
    for part in content.split_ascii_whitespace() {
        hasher.update(part.as_bytes());
    }
    hex16(&hasher.finalize())
}

/// Category-aware fingerprint.
///
/// * `Secret` findings hash the raw value (high entropy, infeasible to reverse).
/// * `Pii` / `Financial` findings never hash the raw value unkeyed, because the
///   value space (~10^9 for SSNs and BIN-prefixed cards) is trivially
///   brute-forceable from a shared report. With a `key` (from
///   `KEYHOUND_FINGERPRINT_KEY` or `fingerprint_key` in the config) the full value
///   is HMAC-SHA256'd; without one, only the already-public redacted form is used.
pub fn compute_finding_fingerprint(
    rule_id: &str,
    path: &str,
    secret: &str,
    redacted: &str,
    category: RuleCategory,
    key: Option<&[u8]>,
) -> String {
    match category {
        RuleCategory::Secret => compute_fingerprint(rule_id, path, secret),
        RuleCategory::Pii | RuleCategory::Financial => match key {
            Some(k) => {
                let msg = format!("{rule_id}:{path}:{secret}");
                hex16(&hmac_sha256(k, msg.as_bytes()))
            }
            None => compute_fingerprint(rule_id, path, &format!("redacted:{redacted}")),
        },
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = Sha256::new()
        .chain_update(ipad)
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize()
        .into()
}

fn hex16(digest: &[u8]) -> String {
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Redacts a secret while keeping a short prefix and suffix for identification.
pub fn redact_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let len = chars.len();
    if len <= 8 {
        return "*".repeat(len.max(4));
    }
    // Never reveal more than ~1/3 of a short secret.
    let keep = match len {
        0..=15 => 2,
        16..=23 => 3,
        _ => 4,
    };
    let prefix: String = chars[..keep].iter().collect();
    let suffix: String = chars[len - keep..].iter().collect();
    format!("{prefix}****{suffix}")
}

/// Redacts a seed phrase down to its first and last word, ignoring list
/// numbering, quotes and punctuation between words.
pub fn redact_seed_phrase(phrase: &str) -> String {
    let mut words = phrase
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|w| !w.is_empty());
    match (words.next(), words.next_back()) {
        (Some(first), Some(last)) => format!("{first} **** {last}"),
        _ => "****".to_string(),
    }
}

/// Redacts sensitive PII/financial data (cards, SSNs, IBANs) keeping only the last 4 characters.
pub fn redact_sensitive(value: &str, category: RuleCategory) -> String {
    match category {
        RuleCategory::Secret => redact_secret(value),
        RuleCategory::Financial | RuleCategory::Pii => {
            let chars: Vec<char> = value.chars().collect();
            if chars.len() <= 6 {
                return "*".repeat(chars.len().max(4));
            }
            let suffix: String = chars[chars.len() - 4..].iter().collect();
            format!("****{suffix}")
        }
    }
}

/// Masks an email address, keeping the first character and the domain. The last
/// four characters alone (`****.com`) are the same for almost every address, which
/// makes findings indistinguishable and their unkeyed fingerprints collide.
pub fn redact_email(value: &str) -> String {
    match value.split_once('@') {
        Some((local, domain)) if !local.is_empty() && !domain.is_empty() => {
            let first: String = local.chars().take(1).collect();
            format!("{first}****@{domain}")
        }
        _ => redact_sensitive(value, RuleCategory::Pii),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_secret() {
        assert_eq!(redact_secret("short"), "*****");
        assert_eq!(redact_secret("AKIAIOSFODNN7EXAMPLE"), "AKI****PLE");
        assert_eq!(redact_secret("hunter2pw"), "hu****pw");
        assert_eq!(
            redact_secret("ghp_1234567890abcdefghijklmnopqrstuv"),
            "ghp_****stuv"
        );
    }

    #[test]
    fn test_fingerprint_stability() {
        let a = compute_fingerprint("aws-access-key-id", "src/cfg.rs", "AKIA1234567890ABCDEF");
        let b = compute_fingerprint("aws-access-key-id", "src/cfg.rs", "AKIA1234567890ABCDEF");
        let c = compute_fingerprint("aws-access-key-id", "src/other.rs", "AKIA1234567890ABCDEF");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 16);
    }

    #[test]
    fn test_pii_fingerprint_does_not_hash_raw_value_unkeyed() {
        let a = compute_finding_fingerprint(
            "us-ssn",
            "p",
            "412-89-3421",
            "****3421",
            RuleCategory::Pii,
            None,
        );
        let b = compute_finding_fingerprint(
            "us-ssn",
            "p",
            "512-11-3421",
            "****3421",
            RuleCategory::Pii,
            None,
        );
        assert_eq!(
            a, b,
            "unkeyed PII fingerprint must depend only on redacted form"
        );
        assert_ne!(a, compute_fingerprint("us-ssn", "p", "412-89-3421"));
        let k1 = compute_finding_fingerprint(
            "us-ssn",
            "p",
            "412-89-3421",
            "****3421",
            RuleCategory::Pii,
            Some(b"k"),
        );
        let k2 = compute_finding_fingerprint(
            "us-ssn",
            "p",
            "512-11-3421",
            "****3421",
            RuleCategory::Pii,
            Some(b"k"),
        );
        assert_ne!(k1, k2);
    }

    #[test]
    fn test_hmac_sha256_rfc4231_case2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn test_redact_email_keeps_findings_distinguishable() {
        assert_eq!(redact_email("jane.doe@acme.com"), "j****@acme.com");
        assert_ne!(redact_email("a@x.com"), redact_email("a@y.com"));
    }
}

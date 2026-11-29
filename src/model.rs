use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitInfo {
    pub sha: String,
    pub author: String,
    pub date: String,
    pub subject: String,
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
    pub line_preview: String,
    pub entropy: f64,
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<CommitInfo>,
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
    pub duration_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub stats: ScanStats,
    pub findings: Vec<Finding>,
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

impl Baseline {
    pub fn from_report_json(raw: &str) -> anyhow::Result<Self> {
        // Accepts either a ScanReport JSON or a plain Baseline JSON
        if let Ok(report) = serde_json::from_str::<ScanReport>(raw) {
            let fingerprints = report.findings.into_iter().map(|f| f.fingerprint).collect();
            return Ok(Self { fingerprints });
        }
        let baseline: Baseline = serde_json::from_str(raw)?;
        Ok(baseline)
    }

    pub fn contains(&self, fingerprint: &str) -> bool {
        self.fingerprints.contains(fingerprint)
    }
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
    let inner = Sha256::new().chain_update(ipad).chain_update(msg).finalize();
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

/// Redacts a seed phrase down to its first and last word.
pub fn redact_seed_phrase(phrase: &str) -> String {
    let mut words = phrase.split_ascii_whitespace();
    match (words.next(), words.last()) {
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

/// Produces a bounded single-line preview with the matched value optionally redacted.
/// `replacements` lists every `(raw, redacted)` pair found on the line so that one
/// finding's preview never leaks another finding's unredacted value. The preview
/// is windowed around `secret` so matches deep inside long lines stay visible.
pub fn make_line_preview(line: &str, secret: &str, replacements: &[(&str, &str)]) -> String {
    const MAX_LEN: usize = 160;
    let trimmed = line.trim();

    // Window the raw line around the match first (in chars), then redact.
    let chars: Vec<char> = trimmed.chars().collect();
    let (window, prefix_cut, suffix_cut) = if chars.len() > MAX_LEN {
        let byte_pos = trimmed.find(secret).unwrap_or(0);
        let char_pos = trimmed[..byte_pos].chars().count();
        let secret_chars = secret.chars().count();
        let ctx = MAX_LEN.saturating_sub(secret_chars) / 2;
        let start = char_pos.saturating_sub(ctx);
        let end = (char_pos + secret_chars + ctx).min(chars.len()).max(start);
        let w: String = chars[start..end].iter().collect();
        (w, start > 0, end < chars.len())
    } else {
        (trimmed.to_string(), false, false)
    };

    let mut rendered = window;
    // Replace longest values first so overlapping matches redact fully.
    let mut reps: Vec<&(&str, &str)> = replacements.iter().filter(|(r, _)| !r.is_empty()).collect();
    reps.sort_by_key(|(r, _)| std::cmp::Reverse(r.len()));
    for (raw, red) in reps {
        rendered = rendered.replace(raw, red);
    }
    if prefix_cut {
        rendered.insert_str(0, "...");
    }
    if suffix_cut {
        rendered.push_str("...");
    }
    rendered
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
        let a = compute_finding_fingerprint("us-ssn", "p", "412-89-3421", "****3421", RuleCategory::Pii, None);
        let b = compute_finding_fingerprint("us-ssn", "p", "512-11-3421", "****3421", RuleCategory::Pii, None);
        assert_eq!(a, b, "unkeyed PII fingerprint must depend only on redacted form");
        assert_ne!(a, compute_fingerprint("us-ssn", "p", "412-89-3421"));
        let k1 = compute_finding_fingerprint("us-ssn", "p", "412-89-3421", "****3421", RuleCategory::Pii, Some(b"k"));
        let k2 = compute_finding_fingerprint("us-ssn", "p", "512-11-3421", "****3421", RuleCategory::Pii, Some(b"k"));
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
    fn test_preview_redacts_all_and_windows_long_lines() {
        let p = make_line_preview("a=SECRETONE b=SECRETTWO", "SECRETONE", &[("SECRETONE", "S1**"), ("SECRETTWO", "S2**")]);
        assert_eq!(p, "a=S1** b=S2**");
        let long = format!("{}TOKEN123{}", "x".repeat(1000), "y".repeat(1000));
        let p = make_line_preview(&long, "TOKEN123", &[("TOKEN123", "TO**")]);
        assert!(p.contains("TO**") && p.starts_with("...") && p.ends_with("..."));
    }
}

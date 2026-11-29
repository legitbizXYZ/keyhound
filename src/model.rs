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
    pub fingerprints: HashSet<String>,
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
pub fn compute_fingerprint(rule_id: &str, path: &str, secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b":");
    hasher.update(path.as_bytes());
    hasher.update(b":");
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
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
    let keep = if len >= 24 { 4 } else { 3 };
    let prefix: String = chars[..keep].iter().collect();
    let suffix: String = chars[len - keep..].iter().collect();
    format!("{prefix}****{suffix}")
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
pub fn make_line_preview(line: &str, secret: &str, replacement: Option<&str>) -> String {
    let trimmed = line.trim();
    let rendered = if let Some(rep) = replacement {
        trimmed.replace(secret, rep)
    } else {
        trimmed.to_string()
    };
    const MAX_LEN: usize = 160;
    if rendered.chars().count() > MAX_LEN {
        let truncated: String = rendered.chars().take(MAX_LEN - 3).collect();
        format!("{truncated}...")
    } else {
        rendered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_secret() {
        assert_eq!(redact_secret("short"), "*****");
        assert_eq!(redact_secret("AKIAIOSFODNN7EXAMPLE"), "AKI****PLE");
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
}

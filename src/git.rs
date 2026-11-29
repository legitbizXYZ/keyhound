use crate::filter::is_default_skipped_path;
use crate::model::{CommitInfo, Finding, ScanReport, ScanStats};
use crate::rules::RuleEngine;
use crate::scanner::{scan_line, sort_and_dedup_findings, ScanConfig};
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

const COMMIT_MARKER: &str = "KEYHOUND_COMMIT\x1f";

#[derive(Debug, Default)]
pub struct GitScanOptions {
    pub max_commits: Option<usize>,
    pub rev: Option<String>,
    pub since: Option<String>,
    pub staged: bool,
    pub all_occurrences: bool,
}

/// Parses the starting new-file line number from a unified diff hunk header
/// like `@@ -10,0 +42,3 @@ fn main()`.
fn parse_hunk_new_start(header: &str) -> Option<usize> {
    let plus_pos = header.find('+')?;
    let after_plus = &header[plus_pos + 1..];
    let end = after_plus
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(after_plus.len());
    after_plus[..end].parse::<usize>().ok()
}

/// Scans git commit history (or staged changes when `opts.staged` is true)
/// by streaming `git log -p` / `git diff --cached` line-by-line.
pub fn scan_git(
    repo_path: &Path,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    opts: &GitScanOptions,
) -> Result<ScanReport> {
    let start = Instant::now();

    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_path);

    if opts.staged {
        cmd.args(["diff", "--cached", "--no-color", "-U0", "--no-ext-diff"]);
    } else {
        cmd.args([
            "log",
            "--no-color",
            "-U0",
            "-p",
            "--no-ext-diff",
            "--format=KEYHOUND_COMMIT%x1f%H%x1f%an%x1f%aI%x1f%s",
        ]);
        if let Some(n) = opts.max_commits {
            cmd.arg("-n").arg(n.to_string());
        }
        if let Some(ref since) = opts.since {
            cmd.arg(format!("--since={since}"));
        }
        if let Some(ref rev) = opts.rev {
            cmd.arg(rev);
        }
    }

    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed to spawn `git`; ensure git is installed and on PATH")?;

    let stdout = child.stdout.take().context("failed to capture git stdout")?;
    let mut reader = BufReader::with_capacity(64 * 1024, stdout);

    let mut current_commit: Option<CommitInfo> = None;
    let mut current_file = String::new();
    let mut skip_current_file = false;
    let mut current_line: usize = 0;

    let mut commits_scanned: usize = 0;
    let mut bytes_scanned: u64 = 0;
    let mut files_seen: HashSet<String> = HashSet::new();
    let mut seen_fingerprints: HashSet<String> = HashSet::new();
    let mut findings: Vec<Finding> = Vec::new();

    let mut raw_buf: Vec<u8> = Vec::with_capacity(1024);
    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf)?;
        if n == 0 {
            break;
        }
        bytes_scanned += n as u64;

        // Strip trailing CR/LF
        while matches!(raw_buf.last(), Some(b'\n' | b'\r')) {
            raw_buf.pop();
        }
        let line = String::from_utf8_lossy(&raw_buf);

        if let Some(rest) = line.strip_prefix(COMMIT_MARKER) {
            let mut parts = rest.splitn(4, '\x1f');
            let sha = parts.next().unwrap_or_default().to_string();
            let author = parts.next().unwrap_or_default().to_string();
            let date = parts.next().unwrap_or_default().to_string();
            let subject = parts.next().unwrap_or_default().to_string();
            current_commit = Some(CommitInfo {
                sha,
                author,
                date,
                subject,
            });
            commits_scanned += 1;
            current_file.clear();
            skip_current_file = false;
            continue;
        }

        if let Some(path_part) = line.strip_prefix("+++ b/") {
            current_file = path_part.to_string();
            files_seen.insert(current_file.clone());
            skip_current_file = cfg.allowlist.is_path_allowed(&current_file)
                || (!cfg.skip_default_excludes
                    && is_default_skipped_path(Path::new(&current_file)));
            current_line = 0;
            continue;
        }

        if line.starts_with("+++ /dev/null") {
            current_file.clear();
            skip_current_file = true;
            continue;
        }

        if line.starts_with("@@ ") {
            if let Some(start_line) = parse_hunk_new_start(&line) {
                current_line = start_line;
            }
            continue;
        }

        // Only scan added lines (lines starting with '+' but not '+++ ')
        if let Some(added) = line.strip_prefix('+') {
            if !skip_current_file && !current_file.is_empty() {
                let mut line_hits = Vec::new();
                scan_line(
                    added,
                    current_line,
                    &current_file,
                    current_commit.as_ref(),
                    engine,
                    cfg,
                    &mut line_hits,
                );
                for hit in line_hits {
                    if opts.all_occurrences || seen_fingerprints.insert(hit.fingerprint.clone()) {
                        findings.push(hit);
                    }
                }
            }
            current_line = current_line.saturating_add(1);
        }
    }

    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("git command failed: {}", stderr.trim());
    }

    sort_and_dedup_findings(&mut findings);

    let stats = ScanStats {
        files_scanned: files_seen.len(),
        files_skipped: 0,
        archives_scanned: 0,
        bytes_scanned,
        commits_scanned,
        findings_count: findings.len(),
        duration_ms: start.elapsed().as_millis(),
    };

    Ok(ScanReport { stats, findings })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_hunk_new_start() {
        assert_eq!(parse_hunk_new_start("@@ -0,0 +1,5 @@"), Some(1));
        assert_eq!(parse_hunk_new_start("@@ -12,3 +45,7 @@ fn foo()"), Some(45));
        assert_eq!(parse_hunk_new_start("@@ -1 +99 @@"), Some(99));
    }
}

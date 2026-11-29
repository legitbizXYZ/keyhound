use crate::filter::is_default_skipped_path;
use crate::model::{CommitInfo, Finding, ScanReport, ScanStats};
use crate::rules::RuleEngine;
use crate::scanner::{scan_line, sort_and_dedup_findings, ScanConfig};
use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::io::{BufRead, BufReader, Read};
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
    /// Scan every ref (all branches, tags, stashes) instead of only HEAD's history.
    pub all_refs: bool,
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

/// Undoes git's C-style path quoting (`"b/caf\303\251 \"x\".env"`).
fn unquote_c_path(quoted: &str) -> String {
    let inner = quoted
        .strip_prefix('"')
        .and_then(|q| q.strip_suffix('"'))
        .unwrap_or(quoted);
    let bytes = inner.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' || i + 1 >= bytes.len() {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let c = bytes[i + 1];
        i += 2;
        match c {
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'r' => out.push(b'\r'),
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'v' => out.push(0x0b),
            b'0'..=b'7' => {
                let mut v = (c - b'0') as u32;
                let mut k = 0;
                while k < 2 && i < bytes.len() && (b'0'..=b'7').contains(&bytes[i]) {
                    v = v * 8 + (bytes[i] - b'0') as u32;
                    i += 1;
                    k += 1;
                }
                out.push(v as u8);
            }
            other => out.push(other),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Extracts the new-side path from a `+++ ` header line, or `None` for `/dev/null`.
fn parse_new_file_header(rest: &str) -> Option<String> {
    let rest = rest.trim_end_matches('\t');
    if rest == "/dev/null" {
        return None;
    }
    let path = if rest.starts_with('"') {
        unquote_c_path(rest)
    } else {
        rest.to_string()
    };
    Some(path.strip_prefix("b/").unwrap_or(&path).to_string())
}

const DIFF_ARGS: [&str; 7] = [
    "--no-color",
    "-U0",
    "--no-ext-diff",
    "--no-textconv",
    "--no-renames",
    "--src-prefix=a/",
    "--dst-prefix=b/",
];
const LOG_FORMAT: &str = "--format=KEYHOUND_COMMIT%x1f%H%x1f%an%x1f%aI%x1f%s";

/// Below this many commits a single `git log` process is used; above it commits
/// are distributed across parallel `git diff-tree` workers.
const PARALLEL_COMMIT_THRESHOLD: usize = 64;

/// Base git command. User/repo diff config (noprefix, mnemonicPrefix, quotePath,
/// textconv, external diff, pager) is neutralised so the output format is exactly
/// what the parser expects.
fn base_git_command(repo_path: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo_path)
        .args(["-c", "core.quotePath=false"])
        .args(["-c", "diff.noprefix=false"])
        .args(["-c", "diff.mnemonicPrefix=false"])
        .args(["-c", "core.pager=cat"])
        .env("GIT_PAGER", "cat")
        .env("GIT_EXTERNAL_DIFF", "")
        .env_remove("GIT_DIFF_OPTS");
    cmd
}

/// Appends commit-selection arguments shared by `git log` and `git rev-list`.
fn push_rev_selection(cmd: &mut Command, opts: &GitScanOptions) {
    if let Some(n) = opts.max_commits {
        cmd.arg("-n").arg(n.to_string());
    }
    if let Some(ref since) = opts.since {
        cmd.arg(format!("--since={since}"));
    }
    if opts.all_refs {
        cmd.arg("--all");
    }
    // Everything after this is a revision, never an option (prevents e.g.
    // `--rev=--output=/path` from writing files).
    cmd.arg("--end-of-options");
    if let Some(ref rev) = opts.rev {
        cmd.arg(rev);
    }
}

/// Single-process command: `git diff --cached` or a full `git log -p`.
fn build_git_command(repo_path: &Path, opts: &GitScanOptions) -> Command {
    let mut cmd = base_git_command(repo_path);
    if opts.staged {
        cmd.args(["diff", "--cached"]).args(DIFF_ARGS);
    } else {
        cmd.args(["log", "-p", "--reverse"])
            .args(DIFF_ARGS)
            // Show the merge result vs. its first parent so content introduced
            // only while resolving a merge ("evil merges") is scanned.
            .arg("--diff-merges=first-parent")
            .arg(LOG_FORMAT);
        push_rev_selection(&mut cmd, opts);
    }
    cmd
}

/// Worker command: a long-lived `git diff-tree --stdin` that diffs one commit
/// per input line (`<sha> [<first-parent>]`) and flushes after each, so commits
/// can be handed out one at a time. Diffing against the first parent matches
/// `git log --diff-merges=first-parent`; `--always` emits a header even for empty
/// diffs so every commit is acknowledged.
fn build_worker_command(repo_path: &Path) -> Command {
    let mut cmd = base_git_command(repo_path);
    cmd.args(["diff-tree", "-r", "--stdin", "-p", "--root", "--always"])
        .args(DIFF_ARGS)
        .arg(LOG_FORMAT);
    cmd
}

/// Lists the commits to scan, oldest first, as `diff-tree --stdin` input lines
/// (`<sha>` for root commits, `<sha> <first-parent>` otherwise).
fn list_commits(repo_path: &Path, opts: &GitScanOptions) -> Result<Vec<String>> {
    let mut cmd = base_git_command(repo_path);
    cmd.args(["rev-list", "--reverse", "--parents"]);
    push_rev_selection(&mut cmd, opts);
    // `git log` defaults to HEAD; `git rev-list` requires an explicit revision.
    if opts.rev.is_none() && !opts.all_refs {
        cmd.arg("HEAD");
    }
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .context("failed to spawn `git`; ensure git is installed and on PATH")?;
    if !out.status.success() {
        bail!(
            "git command failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.split(' ').take(2).collect::<Vec<_>>().join(" "))
        .collect())
}

#[derive(Default)]
struct StreamResult {
    findings: Vec<Finding>,
    commits: usize,
    bytes: u64,
    files: HashSet<String>,
}

/// Added lines of one file within one commit, scanned as a batch so a single
/// `RegexSet` pass can reject the whole file-diff (the common case).
struct PendingLines {
    text: String,
    lines: Vec<(usize, usize, usize)>, // (start, end, line number)
}

impl PendingLines {
    fn new() -> Self {
        Self {
            text: String::new(),
            lines: Vec::new(),
        }
    }

    fn push(&mut self, line: &str, line_num: usize) {
        let start = self.text.len();
        self.text.push_str(line);
        self.lines.push((start, self.text.len(), line_num));
        self.text.push('\n');
    }

    #[allow(clippy::too_many_arguments)]
    fn flush(
        &mut self,
        path: &str,
        commit: Option<&CommitInfo>,
        engine: &RuleEngine,
        cfg: &ScanConfig,
        out: &mut Vec<Finding>,
    ) {
        if !self.lines.is_empty() && engine.regex_set.is_match(&self.text) {
            for &(s, e, n) in &self.lines {
                scan_line(&self.text[s..e], n, path, commit, engine, cfg, out);
            }
        }
        self.text.clear();
        self.lines.clear();
    }
}

/// Parses a `git log -p` / `git diff` stream and scans every added line.
fn scan_diff_stream<R: Read>(
    stdout: R,
    staged: bool,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    on_commit: &mut dyn FnMut(),
) -> Result<StreamResult> {
    let mut reader = BufReader::with_capacity(256 * 1024, stdout);
    let mut res = StreamResult::default();

    let mut current_commit: Option<CommitInfo> = None;
    let mut current_file = String::new();
    let mut skip_current_file = true;
    let mut current_line: usize = 0;
    // True between a `diff --git` line and the first `@@` hunk header: only there
    // are `+++ ` lines file headers rather than added content starting with "++".
    let mut in_file_header = staged;
    let mut pending = PendingLines::new();

    let mut raw_buf: Vec<u8> = Vec::with_capacity(1024);
    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf)?;
        if n == 0 {
            break;
        }
        res.bytes += n as u64;

        while matches!(raw_buf.last(), Some(b'\n' | b'\r')) {
            raw_buf.pop();
        }
        let line = String::from_utf8_lossy(&raw_buf);

        // Fast path: added content is by far the most common line kind.
        if !in_file_header {
            if let Some(added) = line.strip_prefix('+') {
                if !skip_current_file {
                    pending.push(added, current_line);
                }
                current_line = current_line.saturating_add(1);
                continue;
            }
        }

        if let Some(rest) = line.strip_prefix(COMMIT_MARKER) {
            pending.flush(&current_file, current_commit.as_ref(), engine, cfg, &mut res.findings);
            let mut parts = rest.splitn(4, '\x1f');
            current_commit = Some(CommitInfo {
                sha: parts.next().unwrap_or_default().to_string(),
                author: parts.next().unwrap_or_default().to_string(),
                date: parts.next().unwrap_or_default().to_string(),
                subject: parts.next().unwrap_or_default().to_string(),
            });
            res.commits += 1;
            on_commit();
            current_file.clear();
            skip_current_file = true;
            in_file_header = false;
            continue;
        }

        if line.starts_with("diff --git ") || line.starts_with("diff --cc ") {
            pending.flush(&current_file, current_commit.as_ref(), engine, cfg, &mut res.findings);
            in_file_header = true;
            current_file.clear();
            skip_current_file = true;
            continue;
        }

        if in_file_header {
            if let Some(rest) = line.strip_prefix("+++ ") {
                match parse_new_file_header(rest) {
                    Some(path) => {
                        res.files.insert(path.clone());
                        skip_current_file = cfg.allowlist.is_path_allowed(&path)
                            || (!cfg.skip_default_excludes
                                && is_default_skipped_path(Path::new(&path)));
                        current_file = path;
                    }
                    None => {
                        current_file.clear();
                        skip_current_file = true;
                    }
                }
                current_line = 0;
                continue;
            }
            if line.starts_with("@@") {
                in_file_header = false;
            } else {
                continue;
            }
        }

        if line.starts_with("@@") {
            if let Some(start_line) = parse_hunk_new_start(&line) {
                current_line = start_line;
            }
        }
    }
    pending.flush(&current_file, current_commit.as_ref(), engine, cfg, &mut res.findings);
    Ok(res)
}

/// Runs a single git process and scans its stdout.
fn run_and_scan(
    mut cmd: Command,
    staged: bool,
    engine: &RuleEngine,
    cfg: &ScanConfig,
) -> Result<StreamResult> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed to spawn `git`; ensure git is installed and on PATH")?;

    // Drain stderr on its own thread so a chatty git can't fill the pipe and
    // deadlock against our stdout reader.
    let mut stderr_pipe = child.stderr.take().context("failed to capture git stderr")?;
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });

    let stdout = child.stdout.take().context("failed to capture git stdout")?;
    let result = scan_diff_stream(stdout, staged, engine, cfg, &mut || {});
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let stderr = stderr_thread.join().unwrap_or_default();
    let result = result?;
    if !status.success() {
        bail!(
            "git command failed: {}",
            String::from_utf8_lossy(&stderr).trim()
        );
    }
    Ok(result)
}

/// Commits each worker keeps queued in its `git diff-tree` beyond the one being
/// diffed. Small, so one huge commit can't strand a backlog behind it.
const WORKER_IN_FLIGHT: usize = 2;

/// One work-stealing worker: claims commits from the shared cursor one at a time
/// and feeds them to its own `git diff-tree --stdin`, claiming the next only after
/// git acknowledges an earlier one.
fn run_worker(
    repo_path: &Path,
    commits: &[String],
    next: &AtomicUsize,
    engine: &RuleEngine,
    cfg: &ScanConfig,
) -> Result<StreamResult> {
    use std::io::Write;
    use std::sync::mpsc;

    let mut cmd = build_worker_command(repo_path);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .context("failed to spawn `git`; ensure git is installed and on PATH")?;
    let mut stdin = child.stdin.take().context("failed to capture git stdin")?;
    let stdout = child.stdout.take().context("failed to capture git stdout")?;
    let mut stderr_pipe = child.stderr.take().context("failed to capture git stderr")?;

    let (ack_tx, ack_rx) = mpsc::channel::<()>();
    let (result, stderr) = std::thread::scope(|scope| {
        let stderr_reader = scope.spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr_pipe.read_to_end(&mut buf);
            buf
        });
        scope.spawn(move || {
            let mut in_flight = 0usize;
            loop {
                if in_flight > WORKER_IN_FLIGHT {
                    if ack_rx.recv().is_err() {
                        break; // reader finished early (error)
                    }
                    in_flight -= 1;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(line) = commits.get(i) else { break };
                if writeln!(stdin, "{line}").and_then(|_| stdin.flush()).is_err() {
                    break;
                }
                in_flight += 1;
            }
            drop(stdin); // EOF: git finishes the queued commits and exits
        });
        let result = scan_diff_stream(stdout, false, engine, cfg, &mut || {
            let _ = ack_tx.send(());
        });
        drop(ack_tx);
        if result.is_err() {
            let _ = child.kill();
        }
        (result, stderr_reader.join().unwrap_or_default())
    });

    let status = child.wait()?;
    let result = result?;
    if !status.success() {
        bail!(
            "git command failed: {}",
            String::from_utf8_lossy(&stderr).trim()
        );
    }
    Ok(result)
}

/// Scans git commit history (or staged changes when `opts.staged` is true)
/// by streaming `git log -p` / `git diff --cached`.
///
/// Diff generation in git is single-threaded and is the bottleneck, so large
/// histories are diffed by one `git diff-tree --stdin` per core, handing out
/// commits one at a time (work stealing) so a few huge commits can't serialise
/// the scan. Results are re-ordered oldest-first before deduplication, so the
/// reported commit for a fingerprint is the one that *introduced* the secret.
pub fn scan_git(
    repo_path: &Path,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    opts: &GitScanOptions,
) -> Result<ScanReport> {
    let start = Instant::now();

    let threads = cfg
        .threads
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()))
        .max(1);

    let results: Vec<StreamResult> = if opts.staged {
        vec![run_and_scan(build_git_command(repo_path, opts), true, engine, cfg)?]
    } else {
        let commits = if threads > 1 {
            list_commits(repo_path, opts)?
        } else {
            Vec::new()
        };
        if threads > 1 && commits.len() >= PARALLEL_COMMIT_THRESHOLD {
            let next = AtomicUsize::new(0);
            let worker_results: Vec<Result<StreamResult>> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = (0..threads.min(commits.len()))
                        .map(|_| {
                            scope.spawn(|| run_worker(repo_path, &commits, &next, engine, cfg))
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("git worker panicked"))
                        .collect()
                });
            // Workers interleave commits, so restore global oldest-first order
            // (stable, keeping file/line order within a commit) before dedup.
            let order: HashMap<&str, usize> = commits
                .iter()
                .enumerate()
                .map(|(i, l)| (l.split(' ').next().unwrap_or(l.as_str()), i))
                .collect();
            let mut merged = StreamResult::default();
            for r in worker_results {
                let r = r?;
                merged.commits += r.commits;
                merged.bytes += r.bytes;
                merged.files.extend(r.files);
                merged.findings.extend(r.findings);
            }
            merged.findings.sort_by_key(|f| {
                f.commit
                    .as_ref()
                    .and_then(|c| order.get(c.sha.as_str()).copied())
                    .unwrap_or(usize::MAX)
            });
            vec![merged]
        } else {
            vec![run_and_scan(build_git_command(repo_path, opts), false, engine, cfg)?]
        }
    };

    let mut commits_scanned = 0;
    let mut bytes_scanned = 0;
    let mut files_seen: HashSet<String> = HashSet::new();
    let mut seen_fingerprints: HashSet<String> = HashSet::new();
    let mut findings: Vec<Finding> = Vec::new();
    // Chunks are contiguous and processed results are kept in chunk order, so this
    // walk is oldest-first across the whole history.
    for r in results {
        commits_scanned += r.commits;
        bytes_scanned += r.bytes;
        files_seen.extend(r.files);
        for hit in r.findings {
            if opts.all_occurrences || seen_fingerprints.insert(hit.fingerprint.clone()) {
                findings.push(hit);
            }
        }
    }

    sort_and_dedup_findings(&mut findings);

    let stats = ScanStats {
        files_scanned: files_seen.len(),
        files_skipped: 0,
        archives_scanned: 0,
        emails_scanned: 0,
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

    #[test]
    fn test_parse_new_file_header() {
        assert_eq!(parse_new_file_header("b/src/a.rs").as_deref(), Some("src/a.rs"));
        assert_eq!(parse_new_file_header("/dev/null"), None);
        assert_eq!(
            parse_new_file_header(r#""b/my cfg \303\251 \"q\".env""#).as_deref(),
            Some("my cfg \u{e9} \"q\".env")
        );
        assert_eq!(parse_new_file_header("b/with space.env\t").as_deref(), Some("with space.env"));
    }
}

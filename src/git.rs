use crate::filter::{decode_text, is_default_skipped_path};
use crate::model::{CommitInfo, Finding, RuleCategory, ScanReport, ScanStats, Unscanned};
use crate::rules::RuleEngine;
use crate::scanner::{
    is_text, redact_text, scan_buffer, sort_and_dedup_findings, too_large, ScanConfig, SNIFF_LEN,
};
use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const COMMIT_MARKER: &str = "KEYHOUND_COMMIT\x1f";

/// Path under which findings in commit messages are reported.
const COMMIT_MESSAGE: &str = "(commit message)";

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

/// The path in the rest of a `diff --git ` line. Without renames both sides name the
/// same file, so the line splits in the middle even when the name contains spaces.
fn diff_git_path(rest: &str) -> Option<String> {
    let mid = rest.len() / 2;
    if rest.as_bytes().get(mid) != Some(&b' ') {
        return None;
    }
    let old = match &rest[..mid] {
        quoted if quoted.starts_with('"') => unquote_c_path(quoted),
        plain => plain.to_string(),
    };
    let new = parse_new_file_header(&rest[mid + 1..])?;
    (old.strip_prefix("a/") == Some(&new)).then_some(new)
}

/// Commit trailers such as `Signed-off-by: A <a@b.c>` or `Co-Authored-By: ...`
/// name people, not secrets.
fn is_trailer(line: &str) -> bool {
    line.split_once(": ").is_some_and(|(key, _)| {
        key.len() > 3
            && key.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-')
            && key[key.len() - 3..].eq_ignore_ascii_case("-by")
    })
}

const DIFF_ARGS: [&str; 8] = [
    "--no-color",
    // Full object ids, so binary files can be fetched by id.
    "--full-index",
    "-U0",
    "--no-ext-diff",
    "--no-textconv",
    "--no-renames",
    "--src-prefix=a/",
    "--dst-prefix=b/",
];
/// Header line, then the message with every line indented by one space, so nothing in
/// it can be mistaken for a header or a diff.
const LOG_FORMAT: &str = "--format=KEYHOUND_COMMIT%x1f%H%x1f%an%x1f%aI%x1f%s%n%w(0,1,1)%B";

/// Below this many commits a single `git log` process is used; above it commits
/// are distributed across parallel `git diff-tree` workers.
const PARALLEL_COMMIT_THRESHOLD: usize = 64;

/// The repository being scanned.
struct Repo<'a> {
    path: &'a Path,
    /// Object id of the empty tree, used as the attribute source (see `command`).
    empty_tree: Option<&'static str>,
}

impl<'a> Repo<'a> {
    fn open(path: &'a Path) -> Result<Self> {
        let out = Command::new("git")
            .arg("-C")
            .arg(path)
            .args(["rev-parse", "--show-object-format"])
            .stdin(Stdio::null())
            .output()
            .context("failed to spawn `git`; ensure git is installed and on PATH")?;
        if !out.status.success() {
            bail!(
                "git command failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let empty_tree = match String::from_utf8_lossy(&out.stdout).trim() {
            "sha1" => Some("4b825dc642cb6eb9a060e54bf8d69288fbee4904"),
            "sha256" => Some("6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"),
            _ => None,
        };
        Ok(Self { path, empty_tree })
    }

    /// Base git command. User and repo configuration that changes what a diff shows
    /// or how it is formatted is neutralised, so the output is exactly what the
    /// parser expects and nothing can hide content from a scan.
    fn command(&self) -> Command {
        let mut cmd = Command::new("git");
        cmd.arg("-C").arg(self.path);
        for setting in [
            "core.quotePath=false",
            "core.pager=cat",
            "diff.noprefix=false",
            "diff.mnemonicPrefix=false",
            // Would restrict the diff to the current subdirectory.
            "diff.relative=false",
            // Would add context lines between hunks and shift line numbers.
            "diff.interHunkContext=0",
            "diff.submodule=short",
            // `false` omits the root commit's diff entirely.
            "log.showRoot=true",
            "log.showSignature=false",
            "i18n.logOutputEncoding=UTF-8",
        ] {
            cmd.args(["-c", setting]);
        }
        cmd.env("GIT_PAGER", "cat")
            .env("GIT_EXTERNAL_DIFF", "")
            // Workers wait for each commit's output; `GIT_FLUSH=0` would make git hold
            // it back and both sides wait forever.
            .env("GIT_FLUSH", "1")
            .env_remove("GIT_DIFF_OPTS");
        // `-diff` / `binary` in a committed .gitattributes makes git print "Binary
        // files differ" instead of the content. Reading attributes from the empty
        // tree disables them (git >= 2.41; older versions ignore the variable).
        if let Some(tree) = self.empty_tree {
            cmd.env("GIT_ATTR_SOURCE", tree);
        }
        cmd
    }

    fn has_head(&self) -> bool {
        self.command()
            .args(["rev-parse", "--verify", "-q", "HEAD"])
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success())
    }
}

/// True when `path` is a git repository whose current branch has no commits.
pub fn is_unborn(path: &Path) -> bool {
    Repo::open(path).is_ok_and(|r| !r.has_head())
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
    } else if !opts.all_refs {
        cmd.arg("HEAD");
    }
    // Keeps a revision that is also a file name from being ambiguous.
    cmd.arg("--");
}

/// Single-process command: `git diff --cached` or a full `git log -p`.
fn build_git_command(repo: &Repo, opts: &GitScanOptions) -> Command {
    let mut cmd = repo.command();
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
fn build_worker_command(repo: &Repo) -> Command {
    let mut cmd = repo.command();
    cmd.args(["diff-tree", "-r", "--stdin", "-p", "--root", "--always"])
        .args(DIFF_ARGS)
        .arg(LOG_FORMAT);
    cmd
}

/// Lists the commits to scan, oldest first, as `diff-tree --stdin` input lines
/// (`<sha>` for root commits, `<sha> <first-parent>` otherwise).
fn list_commits(repo: &Repo, opts: &GitScanOptions) -> Result<Vec<String>> {
    let mut cmd = repo.command();
    cmd.args(["rev-list", "--reverse", "--parents"]);
    push_rev_selection(&mut cmd, opts);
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

/// Returns the top-level working tree directory of the git repository
/// containing `path`, or `None` if `path` is not inside a git work tree.
pub fn git_toplevel(path: &Path) -> Option<PathBuf> {
    let dir = if path.is_file() {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    } else {
        path
    };
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--show-toplevel"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(PathBuf::from(s))
    }
}

/// Files below `dir` that are tracked by git although an ignore rule matches them,
/// relative to `dir`. Empty outside a work tree.
pub(crate) fn tracked_but_ignored(dir: &Path) -> Vec<PathBuf> {
    let in_work_tree = dir
        .canonicalize()
        .is_ok_and(|d| d.ancestors().any(|a| a.join(".git").exists()));
    if !in_work_tree {
        return Vec::new();
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--ignored",
            "--exclude-standard",
        ])
        .stdin(Stdio::null())
        .output();
    let Ok(out) = out else { return Vec::new() };
    if !out.status.success() {
        return Vec::new();
    }
    out.stdout
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(path_from_bytes)
        .collect()
}

#[cfg(unix)]
fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}

/// `.env*` files directly in `dir` that git ignores, so a scan leaves them out.
pub fn ignored_env_files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with(".env"))
        .collect();
    if names.is_empty() {
        return names;
    }
    names.sort();
    let ignored = check_ignore(dir, &names).unwrap_or_default();
    names.retain(|n| ignored.contains(n.as_bytes()));
    names
}

/// The names git ignores in `dir`.
fn check_ignore(dir: &Path, names: &[String]) -> Option<HashSet<Vec<u8>>> {
    use std::io::Write;
    let mut child = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["check-ignore", "-z", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let input = names.join("\0");
    child.stdin.take()?.write_all(input.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    Some(out.stdout.split(|&b| b == 0).map(<[u8]>::to_vec).collect())
}

/// Resolved git hooks directory and whether it comes from a global/system
/// `core.hooksPath` setting (outside this repository).
pub struct GitHooksLocation {
    pub dir: PathBuf,
    pub is_global: bool,
}

/// Resolves the hooks directory for the git repository at `repo_path`
/// (honoring worktrees, submodules, and `core.hooksPath`).
pub fn git_hooks_dir(repo_path: &Path) -> Result<GitHooksLocation> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["rev-parse", "--git-path", "hooks"])
        .stdin(Stdio::null())
        .output()
        .context("failed to spawn `git`; ensure git is installed and on PATH")?;
    if !out.status.success() {
        bail!(
            "not a git repository (or git failed): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let rel = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let p = PathBuf::from(rel);
    let raw_dir = if p.is_absolute() {
        p
    } else {
        repo_path.join(p)
    };
    let dir = raw_dir.canonicalize().unwrap_or(raw_dir);

    let scope_out = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["config", "--show-scope", "--get", "core.hooksPath"])
        .stdin(Stdio::null())
        .output()
        .ok();
    let is_global = scope_out.is_some_and(|o| {
        if !o.status.success() {
            return false;
        }
        let s = String::from_utf8_lossy(&o.stdout);
        s.starts_with("global\t") || s.starts_with("system\t")
    });

    Ok(GitHooksLocation { dir, is_global })
}

#[derive(Default)]
struct StreamResult {
    findings: Vec<Finding>,
    commits: usize,
    bytes: u64,
    /// Files git shows no diff for because they look binary.
    binary: Vec<BinaryFile>,
    files: HashSet<String>,
    unscanned: Vec<Unscanned>,
}

/// A file added or changed in a commit (or staged) that git considers binary. UTF-16
/// text is among them.
struct BinaryFile {
    path: String,
    oid: String,
    commit: Option<CommitInfo>,
}

/// Added lines of one contiguous diff hunk within one commit, scanned as a batch
/// so a single `RegexSet` pass rejects clean hunks and `WholeBuffer` rules can
/// match multi-line secrets (seed phrases, `.netrc`, wallets, password exports).
#[derive(Default)]
struct PendingLines {
    text: String,
    line_numbers: Vec<usize>,
}

impl PendingLines {
    fn push(&mut self, line: &str, line_num: usize) {
        self.text.push_str(line);
        self.text.push('\n');
        self.line_numbers.push(line_num);
    }

    /// Scans the batch. With `more_follows` its last lines are kept and scanned again
    /// with what comes next, so a value spanning the split is seen whole.
    #[allow(clippy::too_many_arguments)]
    fn flush(
        &mut self,
        more_follows: bool,
        path: &str,
        commit: Option<&CommitInfo>,
        engine: &RuleEngine,
        cfg: &ScanConfig,
        out: &mut Vec<Finding>,
    ) {
        let mut found = Vec::new();
        scan_buffer(
            &self.text,
            Some(&self.line_numbers),
            path,
            commit,
            engine,
            cfg,
            &mut found,
        );
        let keep_from = if more_follows {
            self.tail_start()
        } else {
            self.line_numbers.len()
        };
        match self.line_numbers.get(keep_from) {
            Some(&first_kept) => {
                found.retain(|f| f.line < first_kept);
                let cut = self.text.len()
                    - self
                        .text
                        .split_inclusive('\n')
                        .skip(keep_from)
                        .map(str::len)
                        .sum::<usize>();
                self.text.drain(..cut);
                self.line_numbers.drain(..keep_from);
            }
            None => {
                self.text.clear();
                self.line_numbers.clear();
            }
        }
        out.extend(found);
    }

    /// Index of the first of the last lines that together fit [`KEPT_TAIL`].
    fn tail_start(&self) -> usize {
        let mut size = 0;
        let kept = self
            .text
            .split_inclusive('\n')
            .rev()
            .take_while(|l| {
                size += l.len();
                size <= KEPT_TAIL
            })
            .count();
        self.line_numbers.len() - kept
    }
}

/// How much of a full batch is scanned again with the next one.
const KEPT_TAIL: usize = 8 * 1024;
/// Most bytes retained from a single diff line so a huge single-line blob cannot OOM.
const MAX_DIFF_LINE: usize = 64 * 1024 * 1024;
/// Most oversized git blobs sniffed individually for UTF-16 per scan.
const MAX_OVERSIZED_SNIFFS: usize = 64;

/// Reads one `\n`-terminated line into `buf`, keeping at most `cap` bytes and draining
/// any remainder without growing `buf`. Returns `(total_bytes_consumed, truncated)`.
fn read_diff_line_capped<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    cap: usize,
) -> std::io::Result<(u64, bool)> {
    buf.clear();
    let mut total = reader.by_ref().take(cap as u64).read_until(b'\n', buf)? as u64;
    if buf.last() == Some(&b'\n') || (total as usize) < cap {
        return Ok((total, false));
    }
    let mut scratch = Vec::new();
    loop {
        scratch.clear();
        let n = reader
            .by_ref()
            .take(64 * 1024)
            .read_until(b'\n', &mut scratch)? as u64;
        total += n;
        if n == 0 || scratch.last() == Some(&b'\n') {
            return Ok((total, true));
        }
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
    let flush_limit = (cfg.max_file_size as usize).max(64 * 1024);

    let mut current_commit: Option<CommitInfo> = None;
    let mut current_file = String::new();
    let mut skip_current_file = true;
    let mut current_line: usize = 0;
    // True between a `diff --git` line and the first `@@` hunk header: only there
    // are `+++ ` lines file headers rather than added content starting with "++".
    let mut in_file_header = staged;
    // True between a commit header and its first diff, where the message is.
    let mut in_message = false;
    // True inside a 2-parent combined diff (`diff --cc` during an unresolved merge).
    let mut in_combined = false;
    let mut truncated_current = false;
    // 1-based lines in the current commit message that are `*-by:` trailers: PII on
    // those lines is suppressed while secret rules still apply.
    let mut trailer_lines: HashSet<usize> = HashSet::new();
    let mut git_path: Option<String> = None;
    let mut new_oid = String::new();
    let mut pending = PendingLines::default();
    macro_rules! flush {
        ($more_follows:expr) => {{
            let before = res.findings.len();
            pending.flush(
                $more_follows,
                &current_file,
                current_commit.as_ref(),
                engine,
                cfg,
                &mut res.findings,
            );
            if current_file == COMMIT_MESSAGE && !trailer_lines.is_empty() {
                let mut i = before;
                while i < res.findings.len() {
                    let f = &res.findings[i];
                    if f.category == RuleCategory::Pii && trailer_lines.contains(&f.line) {
                        res.findings.remove(i);
                    } else {
                        i += 1;
                    }
                }
            }
            if !$more_follows {
                trailer_lines.clear();
            }
            if let Some(p) = &cfg.progress {
                if res.findings.len() > before {
                    p.record_findings(&res.findings[before..]);
                }
            }
        }};
    }

    let mut raw_buf: Vec<u8> = Vec::with_capacity(1024);
    loop {
        if cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
            bail!("scan cancelled");
        }
        let (n, line_truncated) = read_diff_line_capped(&mut reader, &mut raw_buf, MAX_DIFF_LINE)?;
        if n == 0 {
            break;
        }
        res.bytes += n;
        if let Some(p) = &cfg.progress {
            p.bytes_scanned.fetch_add(n, Ordering::Relaxed);
        }

        while matches!(raw_buf.last(), Some(b'\n' | b'\r')) {
            raw_buf.pop();
        }
        let line = String::from_utf8_lossy(&raw_buf);

        // Fast path: added content is by far the most common line kind.
        if !in_file_header {
            let added = if in_combined {
                let b = line.as_bytes();
                if b.len() >= 2
                    && matches!(b[0], b'+' | b' ' | b'-')
                    && matches!(b[1], b'+' | b' ' | b'-')
                {
                    if b[0] == b'-' || b[1] == b'-' {
                        continue;
                    } else if b[0] == b'+' || b[1] == b'+' {
                        Some(&line[2..])
                    } else {
                        current_line = current_line.saturating_add(1);
                        continue;
                    }
                } else {
                    None
                }
            } else {
                line.strip_prefix('+')
            };
            if let Some(added) = added {
                if !skip_current_file {
                    if line_truncated && !truncated_current {
                        truncated_current = true;
                        res.unscanned.push(Unscanned {
                            path: current_file.clone(),
                            reason: "line exceeds 64 MiB limit, truncated".into(),
                        });
                    }
                    pending.push(added, current_line);
                    // Keep memory bounded on huge committed dumps / generated files.
                    if pending.text.len() >= flush_limit {
                        flush!(true);
                    }
                }
                current_line = current_line.saturating_add(1);
                continue;
            }
        }

        if let Some(rest) = line.strip_prefix(COMMIT_MARKER) {
            flush!(false);
            let mut parts = rest.splitn(4, '\x1f').map(str::to_string);
            let mut next = || parts.next().unwrap_or_default();
            let (sha, author, date, raw_subject) = (next(), next(), next(), next());
            let safe_subject = redact_text(&raw_subject, engine, cfg);
            current_commit = Some(CommitInfo {
                sha,
                author,
                date,
                subject: if cfg.redact {
                    &safe_subject
                } else {
                    &raw_subject
                }
                .clone(),
                raw_subject,
                safe_subject,
            });
            res.commits += 1;
            if let Some(p) = &cfg.progress {
                p.commits_scanned.fetch_add(1, Ordering::Relaxed);
                p.set_current(
                    current_commit
                        .as_ref()
                        .map_or("", |c| &c.sha[..c.sha.len().min(10)]),
                );
            }
            on_commit();
            current_file = COMMIT_MESSAGE.to_string();
            skip_current_file = cfg.is_path_allowed(COMMIT_MESSAGE);
            current_line = 1;
            in_message = true;
            in_file_header = false;
            in_combined = false;
            truncated_current = false;
            continue;
        }

        if in_message {
            if let Some(text) = line.strip_prefix(' ') {
                if !skip_current_file {
                    if is_trailer(text) {
                        trailer_lines.insert(current_line);
                    }
                    pending.push(text, current_line);
                }
                current_line += 1;
                continue;
            }
        }

        if line.starts_with("diff --git ") || line.starts_with("diff --cc ") {
            flush!(false);
            in_combined = line.starts_with("diff --cc ");
            git_path = line.strip_prefix("diff --git ").and_then(diff_git_path);
            new_oid.clear();
            in_message = false;
            in_file_header = true;
            truncated_current = false;
            current_file.clear();
            skip_current_file = true;
            continue;
        }

        if in_file_header {
            if let Some(rest) = line.strip_prefix("+++ ") {
                match parse_new_file_header(rest) {
                    Some(path) => {
                        skip_current_file = cfg.is_path_allowed(&path)
                            || (!cfg.skip_default_excludes
                                && is_default_skipped_path(Path::new(&path)));
                        if !skip_current_file {
                            res.files.insert(path.clone());
                        }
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
                if let Some(ids) = line.strip_prefix("index ") {
                    let new = ids.split_once("..").map_or("", |(_, new)| new);
                    new_oid = new.split(' ').next().unwrap_or_default().to_string();
                } else if line.starts_with("Binary files ") {
                    let deleted = new_oid.bytes().all(|b| b == b'0');
                    if let Some(path) = git_path.take().filter(|_| !deleted) {
                        res.binary.push(BinaryFile {
                            path,
                            oid: std::mem::take(&mut new_oid),
                            commit: current_commit.clone(),
                        });
                    }
                }
                continue;
            }
        }

        if line.starts_with("@@") {
            flush!(false);
            if let Some(start_line) = parse_hunk_new_start(&line) {
                current_line = start_line;
            }
        }
    }
    flush!(false);
    Ok(res)
}

/// Most bytes of binary files read from the object database per scan.
const BINARY_BUDGET: u64 = 512 * 1024 * 1024;

/// What became of the files git shows no diff for.
#[derive(Default)]
struct BinaryResult {
    findings: Vec<Finding>,
    scanned: HashSet<String>,
    skipped: usize,
    unscanned: Vec<Unscanned>,
}

/// Scans files git considers binary that are in fact text: UTF-16 has a NUL in every
/// other byte, so git never shows a diff for it.
fn scan_binary_files(
    repo: &Repo,
    files: Vec<BinaryFile>,
    all_occurrences: bool,
    engine: &RuleEngine,
    cfg: &ScanConfig,
) -> Result<BinaryResult> {
    let mut res = BinaryResult::default();
    let mut group_idx: HashMap<(String, String), Option<usize>> = HashMap::new();
    let mut wanted: Vec<BinaryFile> = Vec::new();
    let mut extra_commits: Vec<Vec<Option<CommitInfo>>> = Vec::new();
    for f in files {
        let key = (f.oid.clone(), f.path.clone());
        if let Some(&slot) = group_idx.get(&key) {
            if all_occurrences {
                if let Some(i) = slot {
                    extra_commits[i].push(f.commit);
                }
            }
            continue;
        }
        let excluded = cfg.is_path_allowed(&f.path)
            || (!cfg.skip_default_excludes && is_default_skipped_path(Path::new(&f.path)));
        if excluded {
            group_idx.insert(key, None);
            res.skipped += 1;
        } else {
            let idx = wanted.len();
            group_idx.insert(key, Some(idx));
            wanted.push(f);
            extra_commits.push(Vec::new());
        }
    }
    if wanted.is_empty() {
        return Ok(res);
    }

    // Sizes first, so nothing huge is read only to be thrown away.
    let mut sizes: Vec<u64> = Vec::with_capacity(wanted.len());
    cat_file(repo, "--batch-check=%(objectsize)", &wanted, |reader| {
        let mut line = String::new();
        for _ in &wanted {
            line.clear();
            reader.read_line(&mut line)?;
            sizes.push(line.trim().parse().unwrap_or(u64::MAX)); // missing object
        }
        Ok(())
    })?;
    let mut budget = BINARY_BUDGET;
    let mut sniffs = 0usize;
    let mut selected = Vec::new();
    let mut selected_extras = Vec::new();
    for ((file, extras), size) in wanted.into_iter().zip(extra_commits).zip(sizes) {
        if cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
            bail!("scan cancelled");
        }
        if size <= cfg.max_file_size && size <= budget {
            budget -= size;
            selected.push(file);
            selected_extras.push(extras);
        } else if size == u64::MAX || size <= cfg.max_file_size {
            res.unscanned.push(Unscanned {
                path: file.path,
                reason: "binary file not read".into(),
            });
        } else if sniffs < MAX_OVERSIZED_SNIFFS {
            sniffs += 1;
            match sniff_blob(repo, &file.oid) {
                BlobKind::Text => res.unscanned.push(Unscanned {
                    path: file.path,
                    reason: too_large(size),
                }),
                BlobKind::Binary => res.skipped += 1,
                BlobKind::Unreadable => res.unscanned.push(Unscanned {
                    path: file.path,
                    reason: "binary file not read".into(),
                }),
            }
        } else {
            res.unscanned.push(Unscanned {
                path: file.path,
                reason: "binary file not read".into(),
            });
        }
    }

    cat_file(repo, "--batch", &selected, |reader| {
        let mut buf = Vec::new();
        for (file, extras) in selected.iter().zip(&selected_extras) {
            if cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "scan cancelled",
                ));
            }
            let mut header = String::new();
            if reader.read_line(&mut header)? == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "git cat-file exited early",
                ));
            }
            let size = header
                .trim()
                .rsplit(' ')
                .next()
                .and_then(|s| s.parse::<u64>().ok());
            let Some(size) = size else {
                res.skipped += 1;
                continue;
            };
            buf.clear();
            reader.by_ref().take(size).read_to_end(&mut buf)?;
            reader.read_exact(&mut [0])?; // newline after the object
            match decode_text(&buf) {
                Some(text) => {
                    res.scanned.insert(file.path.clone());
                    let mut found = Vec::new();
                    scan_buffer(
                        &text,
                        None,
                        &file.path,
                        file.commit.as_ref(),
                        engine,
                        cfg,
                        &mut found,
                    );
                    let before = res.findings.len();
                    if !extras.is_empty() && !found.is_empty() {
                        for commit in extras {
                            for f in &found {
                                let mut dup = f.clone();
                                dup.commit = commit.clone();
                                res.findings.push(dup);
                            }
                        }
                    }
                    res.findings.extend(found);
                    if let Some(p) = &cfg.progress {
                        if res.findings.len() > before {
                            p.record_findings(&res.findings[before..]);
                        }
                    }
                }
                None => res.skipped += 1,
            }
        }
        Ok(())
    })?;
    Ok(res)
}

/// Runs `git cat-file` over the given objects and hands its output to `read`.
fn cat_file(
    repo: &Repo,
    mode: &str,
    files: &[BinaryFile],
    read: impl FnOnce(&mut BufReader<std::process::ChildStdout>) -> std::io::Result<()>,
) -> Result<()> {
    use std::io::Write;
    if files.is_empty() {
        return Ok(());
    }
    let mut child = repo
        .command()
        // Missing objects of a partial clone are reported, not downloaded.
        .env("GIT_NO_LAZY_FETCH", "1")
        .args(["cat-file", mode])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("failed to spawn `git`; ensure git is installed and on PATH")?;
    let mut stdin = child.stdin.take().context("failed to capture git stdin")?;
    let stdout = child
        .stdout
        .take()
        .context("failed to capture git stdout")?;
    let result = std::thread::scope(|scope| {
        // Separate thread: git blocks writing output while we would block writing ids.
        scope.spawn(move || {
            for f in files {
                if writeln!(stdin, "{}", f.oid).is_err() {
                    break;
                }
            }
        });
        let mut reader = BufReader::with_capacity(256 * 1024, stdout);
        read(&mut reader)
        // Dropping the reader closes the pipe, so git cannot keep the writer waiting.
    });
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().context("failed to wait for `git cat-file`")?;
    result.context("failed to read objects from git")?;
    if !status.success() {
        bail!("git cat-file failed (exit {status})");
    }
    Ok(())
}

enum BlobKind {
    Text,
    Binary,
    Unreadable,
}

/// Reads the first [`SNIFF_LEN`] bytes of an oversized (non-empty) blob to distinguish
/// UTF-16/text from true binary data, without masking unreadable/missing promisor blobs.
fn sniff_blob(repo: &Repo, oid: &str) -> BlobKind {
    let Ok(mut child) = repo
        .command()
        .env("GIT_NO_LAZY_FETCH", "1")
        .args(["cat-file", "blob", oid])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return BlobKind::Unreadable;
    };
    let mut head = Vec::with_capacity(SNIFF_LEN as usize);
    let read_ok = match child.stdout.take() {
        Some(stdout) => stdout.take(SNIFF_LEN).read_to_end(&mut head).is_ok(),
        None => false,
    };
    let _ = child.kill();
    let _ = child.wait();
    if !read_ok || head.is_empty() {
        BlobKind::Unreadable
    } else if is_text(&head) {
        BlobKind::Text
    } else {
        BlobKind::Binary
    }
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
    let mut stderr_pipe = child
        .stderr
        .take()
        .context("failed to capture git stderr")?;
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });

    let stdout = child
        .stdout
        .take()
        .context("failed to capture git stdout")?;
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
    repo: &Repo,
    commits: &[String],
    next: &AtomicUsize,
    engine: &RuleEngine,
    cfg: &ScanConfig,
) -> Result<StreamResult> {
    use std::io::Write;
    use std::sync::mpsc;

    let mut cmd = build_worker_command(repo);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .context("failed to spawn `git`; ensure git is installed and on PATH")?;
    let mut stdin = child.stdin.take().context("failed to capture git stdin")?;
    let stdout = child
        .stdout
        .take()
        .context("failed to capture git stdout")?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .context("failed to capture git stderr")?;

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
                if cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
                    break;
                }
                if in_flight > WORKER_IN_FLIGHT {
                    if ack_rx.recv().is_err() {
                        break; // reader finished early (error)
                    }
                    in_flight -= 1;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(line) = commits.get(i) else { break };
                if writeln!(stdin, "{line}")
                    .and_then(|_| stdin.flush())
                    .is_err()
                {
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
    let repo = Repo::open(repo_path)?;
    cfg.tally.reset();

    let threads = cfg
        .threads
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()))
        .max(1);

    let mut commit_order: Vec<String> = Vec::new();
    let results: Vec<StreamResult> = if opts.staged {
        vec![run_and_scan(
            build_git_command(&repo, opts),
            true,
            engine,
            cfg,
        )?]
    } else if opts.rev.is_none() && !opts.all_refs && !repo.has_head() {
        Vec::new() // no commits yet
    } else {
        let commits = list_commits(&repo, opts)?;
        if let Some(p) = &cfg.progress {
            p.commits_total.store(commits.len(), Ordering::Relaxed);
        }
        commit_order = commits
            .iter()
            .map(|l| l.split(' ').next().unwrap_or_default().to_string())
            .collect();
        if threads > 1 && commits.len() >= PARALLEL_COMMIT_THRESHOLD {
            let next = AtomicUsize::new(0);
            let worker_results: Vec<Result<StreamResult>> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..threads.min(commits.len()))
                    .map(|_| scope.spawn(|| run_worker(&repo, &commits, &next, engine, cfg)))
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("git worker panicked"))
                    .collect()
            });
            // Workers interleave commits, so restore global oldest-first order
            // (stable, keeping file/line order within a commit) before dedup.
            let order: HashMap<&str, usize> = commit_order
                .iter()
                .enumerate()
                .map(|(i, sha)| (sha.as_str(), i))
                .collect();
            let mut merged = StreamResult::default();
            for r in worker_results {
                let r = r?;
                merged.commits += r.commits;
                merged.bytes += r.bytes;
                merged.binary.extend(r.binary);
                merged.files.extend(r.files);
                merged.unscanned.extend(r.unscanned);
                merged.findings.extend(r.findings);
            }
            merged.findings.sort_by_key(|f| {
                f.commit
                    .as_ref()
                    .and_then(|c| order.get(c.sha.as_str()).copied())
                    .unwrap_or(usize::MAX)
            });
            merged.binary.sort_by_key(|b| {
                b.commit
                    .as_ref()
                    .and_then(|c| order.get(c.sha.as_str()).copied())
                    .unwrap_or(usize::MAX)
            });
            vec![merged]
        } else {
            vec![run_and_scan(
                build_git_command(&repo, opts),
                false,
                engine,
                cfg,
            )?]
        }
    };

    let mut commits_scanned = 0;
    let mut bytes_scanned = 0;
    let mut files_seen: HashSet<String> = HashSet::new();
    // Unkeyed PII fingerprints hash only the redacted form, so the value is part of
    // the key: two different cards ending in the same digits are two findings.
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut hits: Vec<Finding> = Vec::new();
    let mut binary: Vec<BinaryFile> = Vec::new();
    let mut unscanned: Vec<Unscanned> = Vec::new();
    // Chunks are contiguous and processed results are kept in chunk order, so this
    // walk is oldest-first across the whole history.
    for r in results {
        commits_scanned += r.commits;
        bytes_scanned += r.bytes;
        files_seen.extend(r.files);
        binary.extend(r.binary);
        unscanned.extend(r.unscanned);
        hits.extend(r.findings);
    }
    let binary = scan_binary_files(&repo, binary, opts.all_occurrences, engine, cfg)?;
    files_seen.extend(binary.scanned);
    unscanned.extend(binary.unscanned);
    unscanned.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.reason.cmp(&b.reason)));
    unscanned.dedup();
    if !binary.findings.is_empty() {
        // Merge by commit, oldest first (stable: order within a commit is kept).
        hits.extend(binary.findings);
        let order: HashMap<&str, usize> = commit_order
            .iter()
            .enumerate()
            .map(|(i, sha)| (sha.as_str(), i))
            .collect();
        hits.sort_by_key(|f| {
            f.commit
                .as_ref()
                .and_then(|c| order.get(c.sha.as_str()).copied())
                .unwrap_or(usize::MAX)
        });
    }
    for hit in hits {
        if opts.all_occurrences || seen.insert((hit.fingerprint.clone(), hit.raw_secret.clone())) {
            findings.push(hit);
        }
    }

    sort_and_dedup_findings(&mut findings);
    let baselined_count = cfg.apply_baseline(&mut findings);

    let stats = ScanStats {
        files_scanned: files_seen.len(),
        files_skipped: binary.skipped,
        archives_scanned: 0,
        emails_scanned: 0,
        bytes_scanned,
        commits_scanned,
        findings_count: findings.len(),
        baselined_count,
        suppressed_count: cfg.tally.suppressed(),
        allowlisted_count: cfg.tally.allowlisted(),
        unscanned,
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
    fn test_diff_git_path() {
        for (rest, want) in [
            ("a/x b/x", Some("x")),
            ("a/with and space b/with and space", Some("with and space")),
            ("a/a b/b b/a b/b", Some("a b/b")),
            (
                r#""a/caf\303\251.bin" "b/caf\303\251.bin""#,
                Some("café.bin"),
            ),
            ("a/x b/y", None),
            ("", None),
            ("é", None),
        ] {
            assert_eq!(diff_git_path(rest).as_deref(), want, "{rest}");
        }
    }

    #[test]
    fn test_is_trailer() {
        assert!(is_trailer("Signed-off-by: A <a@b.c>") && is_trailer("Co-authored-by: X"));
        for line in ["leaked by: me", "-by: x y", "token=abc -by: x", "by: x"] {
            assert!(!is_trailer(line), "{line}");
        }
    }

    #[test]
    fn test_parse_new_file_header() {
        assert_eq!(
            parse_new_file_header("b/src/a.rs").as_deref(),
            Some("src/a.rs")
        );
        assert_eq!(parse_new_file_header("/dev/null"), None);
        assert_eq!(
            parse_new_file_header(r#""b/my cfg \303\251 \"q\".env""#).as_deref(),
            Some("my cfg \u{e9} \"q\".env")
        );
        assert_eq!(
            parse_new_file_header("b/with space.env\t").as_deref(),
            Some("with space.env")
        );
    }

    #[test]
    fn test_combined_diff_cc_scans_added_lines_and_keeps_line_numbers() {
        let tok1 = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
        let tok2 = format!("{}{}", "ghp_", "8zA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1vW");
        let diff = format!(
            "diff --cc secrets.env\n\
             index 1111111,2222222..3333333\n\
             --- a/secrets.env\n\
             +++ b/secrets.env\n\
             @@@ -1,2 -1,2 +10,3 @@@\n\
             \x20\x20ok=1\n\
             - removed=1\n\
             \x20+A={tok1}\n\
             ++B={tok2}\n"
        );
        let engine = RuleEngine::build(false, vec![]).unwrap();
        let cfg = ScanConfig::default();
        let mut commits = 0usize;
        let res =
            scan_diff_stream(diff.as_bytes(), true, &engine, &cfg, &mut || commits += 1).unwrap();
        assert_eq!(res.findings.len(), 2, "{:?}", res.findings);
        assert_eq!(res.findings[0].path, "secrets.env");
        assert_eq!(res.findings[0].line, 11);
        assert_eq!(res.findings[0].raw_secret, tok1);
        assert_eq!(res.findings[1].line, 12);
        assert_eq!(res.findings[1].raw_secret, tok2);
    }

    #[test]
    fn test_sniff_blob_reports_unreadable_for_missing_object() {
        let dir = tempfile::tempdir().unwrap();
        let status = Command::new("git")
            .arg("-C")
            .arg(dir.path())
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(status.success());
        let repo = Repo::open(dir.path()).unwrap();
        assert!(matches!(
            sniff_blob(&repo, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
            BlobKind::Unreadable
        ));
    }
}

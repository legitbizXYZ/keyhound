use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use colored::*;
use keyhound::exfil::{collect_exfil, ExfilOptions, ExfilProfile, ManifestFormat};
use keyhound::filter::Allowlist;
use keyhound::git::{
    git_hooks_dir, git_toplevel, ignored_env_files, is_unborn, scan_git, GitScanOptions,
};
use keyhound::maintenance::{detect_channel, uninstall_action, update_action, InstallChannel};
use keyhound::model::{Baseline, RuleCategory, ScanProgress, ScanReport, ScanStats, Severity};
use keyhound::output::{human_size, printable, printable_block, render_report, OutputFormat};
use keyhound::rules::{
    keyword_rules, load_custom_config, loose_password_rule, RuleBuildOptions, RuleEngine, RuleSpec,
};
use keyhound::scanner::{scan_paths, HiddenValues, PathRemap, ScanConfig};
use keyhound::tui::{
    run_tui, target_base_dir, MenuScanMode, MenuScanOutcome, MenuScanRequest, RescanOutcome,
    TuiOptions, DEFAULT_BASELINE_FILE,
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CONFIG_CANDIDATES: &[&str] = &["keyhound.toml", ".keyhound.toml"];
const BASELINE_CANDIDATES: &[&str] = &[DEFAULT_BASELINE_FILE, ".keyhound-baseline.json"];
const HOOK_MARKER: &str = "# keyhound-managed pre-commit hook";

/// `eprintln!` that tolerates a closed stderr instead of panicking.
macro_rules! note {
    ($($arg:tt)*) => {{
        let _ = writeln!(io::stderr(), $($arg)*);
    }};
}

/// Parses a byte count, optionally with a unit: `2097152`, `512K`, `10M`, `1GiB`.
fn parse_size(s: &str) -> Result<u64, String> {
    let expected = || format!("expected a size such as 10M, got '{s}'");
    let digits = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (number, unit) = s.split_at(digits);
    let number: u64 = number.parse().map_err(|_| expected())?;
    let scale: u64 = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1 << 10,
        "m" | "mb" | "mib" => 1 << 20,
        "g" | "gb" | "gib" => 1 << 30,
        _ => return Err(expected()),
    };
    number.checked_mul(scale).ok_or_else(expected)
}

const DEFAULT_MAX_FILE_SIZE: &str = "2M";
const DEFAULT_MAX_ARCHIVE_SIZE: &str = "64M";

#[derive(Parser)]
#[command(
    name = "keyhound",
    version,
    about = "High-speed secret & credential scanner for directories and git history (launches TUI by default)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan one or more directories or files in parallel for hardcoded secrets and credentials
    Scan {
        /// Target file(s) or directory(ies) to scan in parallel (prompts on a terminal when omitted)
        paths: Vec<PathBuf>,

        #[command(flatten)]
        common: CommonScanArgs,

        /// Scan files ignored by .gitignore / .ignore
        #[arg(long)]
        include_ignored: bool,

        /// Skip hidden files and directories (by default hidden files like .env ARE scanned)
        #[arg(long)]
        skip_hidden: bool,

        /// Scan inside archives (.tar.gz, .tgz, .tar, .zip, .whl, .jar, .crate) in memory
        #[arg(short = 'a', long)]
        scan_archives: bool,

        /// Don't parse .eml / .mbox files or decode their attachments
        #[arg(long)]
        no_mail: bool,

        /// Largest file or archive entry to scan, e.g. 500K, 10M
        #[arg(long, default_value = DEFAULT_MAX_FILE_SIZE, value_parser = parse_size)]
        max_file_size: u64,

        /// Most uncompressed data to read per archive or email (zip-bomb guard)
        #[arg(long, default_value = DEFAULT_MAX_ARCHIVE_SIZE, value_parser = parse_size)]
        max_archive_size: u64,

        /// Number of worker threads (defaults to CPU count)
        #[arg(short = 'j', long)]
        threads: Option<usize>,
    },

    /// Scan git commit history or staged changes for leaked secrets
    Git {
        /// Path to the git repository
        #[arg(default_value = ".")]
        path: PathBuf,

        #[command(flatten)]
        common: CommonScanArgs,

        /// Scan only staged changes (ideal for pre-commit hooks)
        #[arg(long, conflicts_with_all = ["max_commits", "rev", "since", "all"])]
        staged: bool,

        /// Limit the number of commits scanned
        #[arg(short = 'n', long)]
        max_commits: Option<usize>,

        /// Git revision or range to scan (e.g. HEAD~50..HEAD, main)
        #[arg(long)]
        rev: Option<String>,

        /// Only scan commits more recent than a specific date (e.g. "30 days ago", "2025-01-01")
        #[arg(long)]
        since: Option<String>,

        /// Report every commit occurrence instead of deduplicating by fingerprint
        #[arg(long)]
        all_occurrences: bool,

        /// Scan all refs (every branch, tag and stash), not just HEAD's history
        #[arg(long)]
        all: bool,

        /// Number of worker threads (defaults to CPU count)
        #[arg(short = 'j', long)]
        threads: Option<usize>,
    },

    /// Launch the interactive TUI dashboard (default when run with no subcommand)
    Tui {
        /// Target file(s) or directory(ies) to audit interactively
        #[arg(default_value = ".")]
        paths: Vec<PathBuf>,

        /// Scan git history instead of working tree
        #[arg(long)]
        git: bool,

        /// Scan only staged git changes (implies --git)
        #[arg(long, conflicts_with_all = ["max_commits", "rev", "since", "all"])]
        staged: bool,

        /// Scan all git refs (branches, tags, stashes; implies --git)
        #[arg(long)]
        all: bool,

        /// Limit the number of git commits scanned (implies --git)
        #[arg(short = 'n', long)]
        max_commits: Option<usize>,

        /// Git revision or range to scan (implies --git)
        #[arg(long)]
        rev: Option<String>,

        /// Only scan git commits more recent than a date (implies --git)
        #[arg(long)]
        since: Option<String>,

        /// Minimum severity to include
        #[arg(short = 's', long, value_enum, default_value_t = Severity::Low)]
        min_severity: Severity,

        /// Disable PII & payment card rules in TUI mode
        #[arg(long)]
        no_pii: bool,

        /// Scan ONLY for PII & payment card data
        #[arg(long)]
        only_pii: bool,

        /// Disable generic high-entropy assignment detection
        #[arg(long)]
        no_entropy: bool,

        /// Disable in-memory archive scanning in TUI mode
        #[arg(long)]
        no_archives: bool,

        /// Don't parse .eml / .mbox files or decode their attachments
        #[arg(long)]
        no_mail: bool,

        /// Scan files ignored by .gitignore / .ignore
        #[arg(long)]
        include_ignored: bool,

        /// Skip hidden files and directories
        #[arg(long)]
        skip_hidden: bool,

        /// Also scan default-excluded lockfiles and minified assets
        #[arg(long)]
        no_default_excludes: bool,

        /// Start with values hidden (`u` shows them)
        #[arg(long)]
        redact: bool,

        /// Largest file or archive entry to scan, e.g. 500K, 10M
        #[arg(long, default_value = DEFAULT_MAX_FILE_SIZE, value_parser = parse_size)]
        max_file_size: u64,

        /// Most uncompressed data to read per archive or email (zip-bomb guard)
        #[arg(long, default_value = DEFAULT_MAX_ARCHIVE_SIZE, value_parser = parse_size)]
        max_archive_size: u64,

        /// Optional TOML config file for custom rules and allowlists
        #[arg(short = 'c', long, conflicts_with = "no_config")]
        config: Option<PathBuf>,

        /// Don't auto-load keyhound.toml from the project
        #[arg(long)]
        no_config: bool,

        /// Path to a JSON baseline to ignore known findings
        #[arg(short = 'b', long, conflicts_with = "no_baseline")]
        baseline: Option<PathBuf>,

        /// Don't auto-load keyhound-baseline.json from the project
        #[arg(long)]
        no_baseline: bool,

        /// Number of worker threads (defaults to CPU count)
        #[arg(short = 'j', long)]
        threads: Option<usize>,
    },

    /// Collect high-value files from a host into a hash-manifested, exfil-ready bundle
    Exfil(ExfilArgs),

    /// Update keyhound using the package manager that installed it
    Update(MaintenanceArgs),

    /// Uninstall keyhound using the package manager that installed it
    Uninstall(MaintenanceArgs),

    /// Install, remove, or inspect the git pre-commit secret-scanning hook
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },

    /// List all built-in (and optional custom) detection rules
    Rules {
        /// Optional TOML config file with custom rules (auto-loads keyhound.toml if present)
        #[arg(short = 'c', long, conflicts_with = "no_config")]
        config: Option<PathBuf>,

        /// Don't auto-load keyhound.toml from the current project
        #[arg(long)]
        no_config: bool,

        /// Exclude generic high-entropy rules
        #[arg(long)]
        no_entropy: bool,

        /// Include PII and payment card rules in the listing
        #[arg(long)]
        pii: bool,

        /// Show only PII and payment card rules
        #[arg(long)]
        only_pii: bool,

        /// Include the loose grep-style password assignment rule
        #[arg(long)]
        loose_passwords: bool,
    },
}

#[derive(Subcommand)]
enum HookAction {
    /// Install a git pre-commit hook that blocks commits with new secrets
    Install {
        /// Path to the git repository
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Also scan for PII and payment cards in the pre-commit hook
        #[arg(long)]
        pii: bool,

        /// Overwrite an existing non-keyhound pre-commit hook
        #[arg(long)]
        force: bool,
    },

    /// Remove the keyhound-managed git pre-commit hook
    Uninstall {
        /// Path to the git repository
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Remove the pre-commit hook even if it wasn't created by keyhound
        #[arg(long)]
        force: bool,
    },

    /// Check whether the git pre-commit hook is installed
    Status {
        /// Path to the git repository
        #[arg(default_value = ".")]
        path: PathBuf,
    },
}

#[derive(Args, Clone)]
struct CommonScanArgs {
    /// Output format
    #[arg(short = 'f', long, value_enum, default_value_t = OutputFormat::Pretty)]
    format: OutputFormat,

    /// Write output to a file instead of stdout
    #[arg(short = 'o', long)]
    output: Option<PathBuf>,

    /// Minimum severity to report
    #[arg(short = 's', long, value_enum, default_value_t = Severity::Low)]
    min_severity: Severity,

    /// Enable PII & payment card detection (credit cards, SSNs, IBANs, emails, phones, DOB)
    #[arg(long)]
    pii: bool,

    /// Scan ONLY for PII & payment card data (disables API-key/secret rules)
    #[arg(long)]
    only_pii: bool,

    /// Hide values in output (they are shown in plaintext by default)
    #[arg(long)]
    redact: bool,

    /// Already the default; kept so existing scripts keep working
    #[arg(long, hide = true, conflicts_with = "redact")]
    no_redact: bool,

    /// Disable generic high-entropy assignment detection
    #[arg(long)]
    no_entropy: bool,

    /// Enable loose grep-style password assignment matching (catches short/low-entropy passwords)
    #[arg(long)]
    loose_passwords: bool,

    /// Ad-hoc case-insensitive keyword hunt (repeatable, like `grep -rni <term>`)
    #[arg(short = 'k', long = "keyword", value_name = "TERM")]
    keywords: Vec<String>,

    /// Suppress stderr warnings, progress output, and tips (like `2>/dev/null`)
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Also scan default-excluded lockfiles and minified assets
    #[arg(long)]
    no_default_excludes: bool,

    /// Optional TOML config file for custom rules and allowlists (auto-loads keyhound.toml if present)
    #[arg(short = 'c', long, conflicts_with = "no_config")]
    config: Option<PathBuf>,

    /// Don't auto-load keyhound.toml from the project
    #[arg(long)]
    no_config: bool,

    /// Path to a JSON baseline (or previous keyhound JSON report) to ignore known findings (auto-loads keyhound-baseline.json if present)
    #[arg(short = 'b', long, conflicts_with = "no_baseline")]
    baseline: Option<PathBuf>,

    /// Don't auto-load keyhound-baseline.json from the project
    #[arg(long)]
    no_baseline: bool,

    /// Save all reported findings to the baseline file (default: keyhound-baseline.json)
    #[arg(long, conflicts_with = "fail_on_findings")]
    save_baseline: bool,

    /// Open results in the interactive TUI for live triage, filtering, and in-place redaction
    #[arg(short = 'i', long, conflicts_with_all = ["output", "format", "save_baseline"])]
    interactive: bool,

    /// Exit with code 1 if any findings are detected (with -i: if any are left open)
    #[arg(long)]
    fail_on_findings: bool,
}

#[derive(Args)]
struct ExfilArgs {
    /// Files or directories to collect from
    #[arg(default_value = ".")]
    paths: Vec<PathBuf>,

    /// Collection profile(s): creds, browser, cloud, dev, history, vpn, wallet, system, docs, all
    #[arg(short = 'p', long = "profile", value_enum, value_delimiter = ',')]
    profiles: Vec<ExfilProfile>,

    /// Directory to write the staging bundle into
    #[arg(short = 'o', long, default_value = "keyhound-exfil")]
    output: PathBuf,

    /// Additional glob pattern to collect, even without a profile match (repeatable)
    #[arg(long)]
    include: Vec<String>,

    /// Glob pattern to exclude (repeatable)
    #[arg(long)]
    exclude: Vec<String>,

    /// Largest file to collect, e.g. 10M, 256M
    #[arg(long, default_value = "32M", value_parser = parse_size)]
    max_file_size: u64,

    /// Stop collecting after this many bytes, e.g. 500M, 4G
    #[arg(long, default_value = "2G", value_parser = parse_size)]
    max_total_size: u64,

    /// Don't run the secret scanner over collected files (path profiles only)
    #[arg(long)]
    no_scan: bool,

    /// Package the staging directory as keyhound-exfil.tar.gz
    #[arg(long)]
    archive: bool,

    /// Split the archive into chunks of this size, e.g. 5M (implies --archive)
    #[arg(long, value_parser = parse_size)]
    split: Option<u64>,

    /// Encrypt the archive to this GPG recipient before splitting
    #[arg(long, conflicts_with = "age_recipient", requires = "archive")]
    gpg_recipient: Option<String>,

    /// Encrypt the archive to this age recipient before splitting
    #[arg(long, conflicts_with = "gpg_recipient", requires = "archive")]
    age_recipient: Option<String>,

    /// Extra manifest format(s): json, jsonl, csv (JSON is always written)
    #[arg(long, value_enum, value_delimiter = ',')]
    manifest_formats: Vec<ManifestFormat>,

    /// Continue an interrupted collection from an existing manifest
    #[arg(long)]
    resume: bool,

    /// Remove the staging directory after creating the archive
    #[arg(long, requires = "archive")]
    clean_staging: bool,

    /// Show what would be collected without writing anything
    #[arg(long)]
    dry_run: bool,

    /// Walk into node_modules, target, vendor, build, dist and cache directories
    #[arg(long)]
    no_prune: bool,

    /// Engagement identifier recorded in the manifest
    #[arg(long)]
    engagement: Option<String>,

    /// Print the manifest as JSON after collecting
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct MaintenanceArgs {
    /// Print the command that would run, without running it
    #[arg(long)]
    dry_run: bool,

    /// Don't ask for confirmation
    #[arg(short = 'y', long)]
    yes: bool,

    /// Override the detected install channel
    #[arg(long, value_enum)]
    method: Option<InstallChannel>,
}

/// Walk / archive / mail settings that only `scan` and `tui` expose.
#[derive(Clone)]
struct WalkOpts {
    include_ignored: bool,
    skip_hidden: bool,
    scan_archives: bool,
    scan_mail: bool,
    max_file_size: u64,
    max_archive_bytes: u64,
    threads: Option<usize>,
    /// A missing baseline file is fine (the TUI or `--save-baseline` creates it).
    baseline_may_not_exist: bool,
}

impl Default for WalkOpts {
    fn default() -> Self {
        Self {
            include_ignored: false,
            skip_hidden: false,
            scan_archives: false,
            scan_mail: true,
            max_file_size: 2 * 1024 * 1024,
            max_archive_bytes: 64 * 1024 * 1024,
            threads: None,
            baseline_may_not_exist: false,
        }
    }
}

struct BuiltScan {
    engine: RuleEngine,
    scan_cfg: ScanConfig,
    /// The config file that was loaded, if any.
    config_path: Option<PathBuf>,
    /// Whether `baseline_path` exists and was applied.
    baseline_loaded: bool,
    /// Where TUI `s` or `--save-baseline` saves fingerprints.
    baseline_path: PathBuf,
}

/// Where a scan's project files live and how its paths relate to them.
#[derive(Clone)]
struct Project {
    /// Directories searched for config / baseline files, nearest first.
    search: Vec<PathBuf>,
    /// Where a new baseline goes when none exists yet.
    root: PathBuf,
    remap: Option<PathRemap>,
}

impl Project {
    /// The project containing `target`: the enclosing git work tree, or just the
    /// target's own directory outside one.
    fn containing(target: &Path) -> Self {
        let base = target_base_dir(target);
        let standalone = |base: PathBuf| Project {
            search: vec![base.clone()],
            root: base,
            remap: None,
        };
        let Ok(canon) = base.canonicalize() else {
            return standalone(base);
        };
        let Some(root) = canon.ancestors().find(|d| d.join(".git").exists()) else {
            return standalone(base);
        };
        let rel = canon.strip_prefix(root).unwrap_or(Path::new(""));
        let remap = if target.is_file() {
            // Mirrors how `scan_path` displays an explicit file.
            let shown = target.to_string_lossy();
            let shown = shown.strip_prefix("./").unwrap_or(&shown).to_string();
            let name = target.file_name().unwrap_or_default();
            let canonical = rel.join(name).to_string_lossy().into_owned();
            (shown != canonical).then_some(PathRemap {
                strip: shown,
                prepend: canonical,
            })
        } else if rel.as_os_str().is_empty() {
            None
        } else {
            Some(PathRemap {
                strip: String::new(),
                prepend: format!("{}/", rel.to_string_lossy()),
            })
        };
        let mut search = vec![base.clone()];
        search.extend(
            canon
                .ancestors()
                .skip(1)
                .take_while(|d| d.starts_with(root))
                .map(Path::to_path_buf),
        );
        Project {
            search,
            root: if rel.as_os_str().is_empty() {
                base
            } else {
                root.to_path_buf()
            },
            remap,
        }
    }

    /// The project for one or more filesystem targets.
    ///
    /// Multiple targets only inherit a git repository's config, baseline, and path
    /// remapping when every target lies inside that same repository; otherwise an
    /// unrelated sweep run from inside a repo stays standalone and never prepends
    /// the repo subdirectory onto external paths.
    fn for_paths(paths: &[PathBuf]) -> Self {
        if paths.len() <= 1 {
            return Self::containing(
                paths
                    .first()
                    .map(PathBuf::as_path)
                    .unwrap_or(Path::new(".")),
            );
        }
        let git_root_of = |p: &Path| -> Option<PathBuf> {
            let canon = target_base_dir(p).canonicalize().ok()?;
            canon
                .ancestors()
                .find(|d| d.join(".git").exists())
                .map(Path::to_path_buf)
        };
        let roots: Vec<Option<PathBuf>> = paths.iter().map(|p| git_root_of(p)).collect();
        let first_root = roots.first().cloned().flatten();
        if let Some(root) = first_root.filter(|r| roots.iter().all(|x| x.as_ref() == Some(r))) {
            let displayed = |p: &Path| {
                let s = p.to_string_lossy();
                s.strip_prefix("./").unwrap_or(&s).to_string()
            };
            // Match the repository root in the callers' un-canonicalized spelling too so
            // absolute paths passed through a symlinked prefix (e.g. /var -> /private/var)
            // still remap to root-relative paths for baseline matching.
            let common_abs_root = if paths.iter().all(|p| p.is_absolute()) {
                let raw_roots: Vec<Option<PathBuf>> = paths
                    .iter()
                    .map(|p| {
                        p.ancestors()
                            .find(|d| d.canonicalize().ok().as_deref() == Some(root.as_path()))
                            .map(Path::to_path_buf)
                    })
                    .collect();
                raw_roots
                    .first()
                    .cloned()
                    .flatten()
                    .filter(|r| raw_roots.iter().all(|x| x.as_ref() == Some(r)))
            } else {
                None
            };
            let all_plain_rel = paths.iter().all(|p| {
                let d = displayed(p);
                !p.is_absolute() && d != ".." && !d.starts_with("../") && !d.starts_with("..\\")
            });
            let cwd_canon = std::env::current_dir().and_then(|d| d.canonicalize()).ok();
            let cwd_rel = cwd_canon
                .as_deref()
                .and_then(|c| c.strip_prefix(&root).ok());
            let remap = if let Some(abs_root) = common_abs_root {
                Some(PathRemap {
                    strip: format!("{}/", abs_root.to_string_lossy().trim_end_matches('/')),
                    prepend: String::new(),
                })
            } else if all_plain_rel {
                cwd_rel
                    .filter(|r| !r.as_os_str().is_empty())
                    .map(|r| PathRemap {
                        strip: String::new(),
                        prepend: format!("{}/", r.to_string_lossy()),
                    })
            } else {
                None
            };
            let mut search = Vec::new();
            if let Some(cwd) = cwd_canon.as_deref().filter(|c| c.starts_with(&root)) {
                search.extend(
                    cwd.ancestors()
                        .take_while(|d| d.starts_with(&root))
                        .map(Path::to_path_buf),
                );
            } else {
                search.push(root.clone());
            }
            return Project {
                search,
                root,
                remap,
            };
        }
        let any_abs_or_parent = paths.iter().any(|p| {
            let s = p.to_string_lossy();
            p.is_absolute() || s == ".." || s.starts_with("../") || s.starts_with("..\\")
        });
        let search = if !any_abs_or_parent && git_root_of(Path::new(".")).is_none() {
            vec![PathBuf::from(".")]
        } else {
            Vec::new()
        };
        Project {
            search,
            root: PathBuf::from("."),
            remap: None,
        }
    }

    /// The project for a git scan, whose paths are always root-relative already.
    fn git(path: &Path) -> Self {
        let root = git_toplevel(path).unwrap_or_else(|| target_base_dir(path));
        Project {
            search: vec![root.clone()],
            root,
            remap: None,
        }
    }

    fn find(&self, names: &[&str]) -> Option<PathBuf> {
        self.search
            .iter()
            .flat_map(|dir| names.iter().map(move |n| dir.join(n)))
            .find(|p| p.is_file())
    }
}

/// `path` relative to the current directory when that is shorter to read.
fn shown(path: &Path) -> String {
    let rel = std::env::current_dir()
        .and_then(|d| d.canonicalize())
        .ok()
        .and_then(|cwd| path.strip_prefix(cwd).ok().map(Path::to_path_buf));
    rel.unwrap_or_else(|| path.to_path_buf())
        .display()
        .to_string()
}

fn warn_unknown_keys(cfg_path: &Path, keys: &[String]) {
    for k in keys {
        note!(
            "{} {}: unknown key `{}` ignored",
            "warning:".yellow().bold(),
            printable(&shown(cfg_path)),
            printable(k)
        );
    }
}

fn build_engine_and_config(
    common: &CommonScanArgs,
    project: &Project,
    w: WalkOpts,
) -> Result<BuiltScan> {
    let mut extra_rules: Vec<RuleSpec> = Vec::new();
    let mut allowlist = Allowlist::default();
    let mut fingerprint_key = std::env::var("KEYHOUND_FINGERPRINT_KEY")
        .ok()
        .filter(|k| !k.is_empty())
        .map(String::into_bytes);

    let cfg_path = if let Some(ref explicit) = common.config {
        Some(explicit.clone())
    } else if !common.no_config {
        project.find(CONFIG_CANDIDATES)
    } else {
        None
    };

    if let Some(ref cfg_path) = cfg_path {
        let custom = load_custom_config(cfg_path)?;
        if !common.quiet {
            warn_unknown_keys(cfg_path, &custom.unknown_keys);
        }
        if fingerprint_key.is_none() {
            fingerprint_key = custom
                .fingerprint_key
                .filter(|k| !k.is_empty())
                .map(String::into_bytes);
        }
        extra_rules.extend(custom.rules.into_iter().map(RuleSpec::from));
        for p in custom.allowlist.paths {
            allowlist.path_patterns.push(
                Regex::new(&p).with_context(|| {
                    format!("{}: invalid allowlist path regex", shown(cfg_path))
                })?,
            );
        }
        for s in custom.allowlist.secrets {
            allowlist.secret_patterns.push(
                Regex::new(&s).with_context(|| {
                    format!("{}: invalid allowlist secret regex", shown(cfg_path))
                })?,
            );
        }
    }

    let found_baseline = if let Some(ref explicit) = common.baseline {
        Some(explicit.clone())
    } else if !common.no_baseline {
        project.find(BASELINE_CANDIDATES)
    } else {
        None
    };
    let baseline = match &found_baseline {
        // A mistyped -b must not silently gate against nothing.
        Some(p) if !p.exists() && !w.baseline_may_not_exist => {
            bail!("baseline {} does not exist", p.display())
        }
        Some(p) => Baseline::load_or_default(p)?,
        None => Baseline::default(),
    };

    if common.loose_passwords {
        extra_rules.push(loose_password_rule());
    }
    if !common.keywords.is_empty() {
        let mut used_ids: HashSet<String> = extra_rules.iter().map(|r| r.id.clone()).collect();
        for mut rule in keyword_rules(&common.keywords) {
            let base = rule.id.clone();
            let mut n = 2usize;
            while !used_ids.insert(rule.id.clone()) {
                rule.id = format!("{base}-{n}");
                n += 1;
            }
            extra_rules.push(rule);
        }
    }

    let engine = RuleEngine::build_with_options(
        RuleBuildOptions {
            include_secrets: !common.only_pii,
            include_pii: common.pii || common.only_pii,
            include_generic: !common.no_entropy,
        },
        extra_rules,
    )
    .with_context(|| rules_context(cfg_path.as_deref()))?;
    let scan_cfg = ScanConfig {
        // The TUI applies -s as a filter instead, so hiding values also covers those below it.
        min_severity: if common.interactive {
            Severity::Low
        } else {
            common.min_severity
        },
        // The TUI needs both forms: `u` switches between them.
        redact: common.redact || common.interactive,
        include_ignored: w.include_ignored,
        include_hidden: !w.skip_hidden,
        skip_default_excludes: common.no_default_excludes,
        scan_archives: w.scan_archives,
        scan_mail: w.scan_mail,
        max_file_size: w.max_file_size,
        max_archive_bytes: w.max_archive_bytes,
        threads: w.threads,
        allowlist,
        baseline,
        fingerprint_key,
        path_remap: project.remap.clone(),
        keep_baselined: common.interactive,
        tally: Default::default(),
        progress: None,
    };

    Ok(BuiltScan {
        engine,
        scan_cfg,
        config_path: cfg_path,
        baseline_loaded: found_baseline.as_ref().is_some_and(|p| p.exists()),
        baseline_path: found_baseline.unwrap_or_else(|| project.root.join(DEFAULT_BASELINE_FILE)),
    })
}

/// Where a rule that does not build must have come from.
fn rules_context(cfg_path: Option<&Path>) -> String {
    match cfg_path {
        Some(p) => format!("invalid rules in {}", shown(p)),
        None => "invalid rules".into(),
    }
}

fn plural(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// Creates a report file; one holding plaintext values is readable by its owner only.
fn create_report_file(path: &Path, private: bool) -> Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("failed to create output file {}", path.display()))?;
    #[cfg(unix)]
    if private && file.metadata()?.is_file() {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn write_report(report: &ScanReport, common: &CommonScanArgs, engine: &RuleEngine) -> Result<()> {
    let specs: Vec<RuleSpec> = engine.rules.iter().map(|r| r.spec.clone()).collect();
    let stdout_is_tty = io::stdout().is_terminal();
    // Never write ANSI escapes into files or pipes.
    if common.output.is_some() || !stdout_is_tty {
        colored::control::set_override(false);
    }
    let un = &report.stats.unscanned;
    if !common.quiet
        && !un.is_empty()
        && (common.output.is_some() || common.format != OutputFormat::Pretty)
    {
        note!(
            "{} {} not scanned, e.g. {} ({})",
            "warning:".yellow().bold(),
            plural(un.len(), "file"),
            printable(&un[0].path),
            printable(&un[0].reason)
        );
    }
    if let Some(ref out_path) = common.output {
        // SARIF is made for upload and never carries plaintext.
        let plaintext = !common.redact && common.format != OutputFormat::Sarif;
        let file = create_report_file(out_path, plaintext)?;
        let mut writer = BufWriter::new(file);
        render_report(report, common.format, &specs, &mut writer)?;
        writer.flush()?;
        if !common.quiet {
            note!(
                "wrote {} → {}",
                plural(report.findings.len(), "finding"),
                printable(&out_path.display().to_string())
            );
        }
    } else {
        let stdout = io::stdout();
        let mut handle = BufWriter::new(stdout.lock());
        render_report(report, common.format, &specs, &mut handle)?;
        if !common.quiet
            && stdout_is_tty
            && common.format == OutputFormat::Pretty
            && !report.findings.is_empty()
            && !common.save_baseline
            && !common.fail_on_findings
        {
            writeln!(
                handle,
                "{}",
                "  tip: rerun with -i to triage in the TUI, or --save-baseline to accept".dimmed()
            )?;
        }
        handle.flush()?;
    }
    Ok(())
}

fn save_report_to_baseline(
    report: &ScanReport,
    existing: &Baseline,
    target_path: &Path,
    print_summary: bool,
) -> Result<()> {
    // Merged with what is on disk even under --no-baseline: saving only ever adds.
    let mut merged = Baseline::load_or_default(target_path)?;
    merged
        .fingerprints
        .extend(existing.fingerprints.iter().cloned());
    let before = merged.fingerprints.len();
    merged
        .fingerprints
        .extend(report.findings.iter().map(|f| f.fingerprint.clone()));
    merged
        .save_to_path(target_path)
        .with_context(|| format!("failed to write baseline {}", target_path.display()))?;
    if print_summary {
        let total = merged.fingerprints.len();
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "{} saved {} new · {total} total → {}",
            "✓".green().bold(),
            total - before,
            printable(&shown(target_path))
        )?;
    }
    Ok(())
}

/// What the user ran, for messages that suggest the next command.
#[derive(Clone, Copy, PartialEq)]
enum Source {
    Files,
    History,
    Staged,
}

#[derive(Clone)]
struct MenuBaseSettings {
    min_severity: Severity,
    no_entropy: bool,
    no_default_excludes: bool,
    skip_hidden: bool,
    max_file_size: u64,
    max_archive_size: u64,
    config: Option<PathBuf>,
    no_config: bool,
    baseline: Option<PathBuf>,
    no_baseline: bool,
    threads: Option<usize>,
    max_commits: Option<usize>,
    rev: Option<String>,
    since: Option<String>,
    all_refs: bool,
    all_occurrences: bool,
    loose_passwords: bool,
    keywords: Vec<String>,
}

impl Default for MenuBaseSettings {
    fn default() -> Self {
        Self {
            min_severity: Severity::Low,
            no_entropy: false,
            no_default_excludes: false,
            skip_hidden: false,
            max_file_size: 2 * 1024 * 1024,
            max_archive_size: 64 * 1024 * 1024,
            config: None,
            no_config: false,
            baseline: None,
            no_baseline: false,
            threads: None,
            max_commits: None,
            rev: None,
            since: None,
            all_refs: false,
            all_occurrences: false,
            loose_passwords: false,
            keywords: Vec::new(),
        }
    }
}

struct ScanRun {
    report: ScanReport,
    hidden_values: HiddenValues,
    hidden_sensitive_files: HashSet<String>,
}

fn clone_scan_cfg(src: &ScanConfig, progress: Arc<ScanProgress>) -> ScanConfig {
    ScanConfig {
        min_severity: src.min_severity,
        redact: src.redact,
        include_ignored: src.include_ignored,
        include_hidden: src.include_hidden,
        skip_default_excludes: src.skip_default_excludes,
        scan_archives: src.scan_archives,
        scan_mail: src.scan_mail,
        max_file_size: src.max_file_size,
        max_archive_bytes: src.max_archive_bytes,
        threads: src.threads,
        allowlist: Allowlist {
            path_patterns: src.allowlist.path_patterns.clone(),
            secret_patterns: src.allowlist.secret_patterns.clone(),
        },
        baseline: src.baseline.clone(),
        fingerprint_key: src.fingerprint_key.clone(),
        path_remap: src.path_remap.clone(),
        keep_baselined: src.keep_baselined,
        tally: Default::default(),
        progress: Some(progress),
    }
}

/// Collects accepted baseline fingerprints plus a map from canonical finding
/// fingerprints to any legacy (displayed-path) fingerprints that accepted them,
/// so unignoring a legacy-baselined finding removes the legacy entry too.
fn collect_accepted_and_aliases(
    cfg: &ScanConfig,
    findings: &[keyhound::model::Finding],
) -> (HashSet<String>, HashMap<String, Vec<String>>) {
    let mut accepted = cfg.baseline.fingerprints.clone();
    let mut aliases: HashMap<String, Vec<String>> = HashMap::new();
    for f in findings {
        if let Some(legacy) = cfg.legacy_fingerprint(f) {
            if cfg.baseline.contains(&legacy) && legacy != f.fingerprint {
                accepted.insert(f.fingerprint.clone());
                let entry = aliases.entry(f.fingerprint.clone()).or_default();
                if !entry.contains(&legacy) {
                    entry.push(legacy);
                }
            }
        }
    }
    (accepted, aliases)
}

/// True when `a` and `b` name the same file, even when one or both do not exist yet.
fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| -> PathBuf {
        if let Ok(c) = p.canonicalize() {
            return c;
        }
        let parent = p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match (parent.canonicalize(), p.file_name()) {
            (Ok(cp), Some(name)) => cp.join(name),
            _ => p.to_path_buf(),
        }
    };
    norm(a) == norm(b)
}

fn execute_menu_scan(
    req: &MenuScanRequest,
    base: &MenuBaseSettings,
    progress: Arc<ScanProgress>,
) -> Result<MenuScanOutcome> {
    let primary = req
        .paths
        .first()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("."));
    let project = match req.mode {
        MenuScanMode::Files => Project::for_paths(&req.paths),
        MenuScanMode::GitHistory | MenuScanMode::GitStaged => Project::git(&primary),
    };
    let common = CommonScanArgs {
        format: OutputFormat::Pretty,
        output: None,
        min_severity: base.min_severity,
        pii: req.include_pii,
        only_pii: req.only_pii,
        redact: req.redact,
        no_redact: false,
        no_entropy: base.no_entropy,
        loose_passwords: base.loose_passwords,
        keywords: base.keywords.clone(),
        // Never write warnings straight to stderr while the TUI owns the alternate screen.
        quiet: true,
        no_default_excludes: base.no_default_excludes,
        config: base.config.clone(),
        no_config: base.no_config,
        baseline: base.baseline.clone(),
        no_baseline: base.no_baseline,
        save_baseline: false,
        interactive: true,
        fail_on_findings: false,
    };
    let mut built = build_engine_and_config(
        &common,
        &project,
        WalkOpts {
            include_ignored: req.include_ignored,
            skip_hidden: base.skip_hidden,
            scan_archives: req.scan_archives,
            scan_mail: req.scan_mail,
            max_file_size: base.max_file_size,
            max_archive_bytes: base.max_archive_size,
            threads: base.threads,
            baseline_may_not_exist: true,
        },
    )?;
    built.scan_cfg.progress = Some(progress);

    let (report, root_path, staged) = match req.mode {
        MenuScanMode::Files => {
            let report = scan_paths(&req.paths, &built.engine, &built.scan_cfg)?;
            let root = if req.paths.len() == 1 {
                primary
            } else {
                PathBuf::from(format!("{} targets", req.paths.len()))
            };
            (report, root, false)
        }
        MenuScanMode::GitHistory | MenuScanMode::GitStaged => {
            let staged = req.mode == MenuScanMode::GitStaged;
            let opts = GitScanOptions {
                max_commits: if staged { None } else { base.max_commits },
                rev: if staged { None } else { base.rev.clone() },
                since: if staged { None } else { base.since.clone() },
                staged,
                all_occurrences: !staged && base.all_occurrences,
                all_refs: !staged && base.all_refs,
            };
            let report = scan_git(&primary, &built.engine, &built.scan_cfg, &opts)?;
            (report, project.root, staged)
        }
    };

    let (accepted, fingerprint_aliases) =
        collect_accepted_and_aliases(&built.scan_cfg, &report.findings);
    let (hidden_values, hidden_sensitive_files) = built.scan_cfg.tally.take_hidden();
    let rules = built.engine.rules.iter().map(|r| r.spec.clone()).collect();
    Ok(MenuScanOutcome {
        report,
        root_path,
        baseline_path: built.baseline_path,
        accepted,
        fingerprint_aliases,
        hidden_values,
        hidden_sensitive_files,
        staged,
        rules,
    })
}

/// Everything after a scan: triage, baseline, or report, and the exit code.
#[allow(clippy::too_many_arguments)]
fn finish(
    common: &CommonScanArgs,
    mut built: BuiltScan,
    tui_root: PathBuf,
    paths: &[PathBuf],
    source: Source,
    menu_base: MenuBaseSettings,
    initial_menu: MenuScanRequest,
    scan: &(dyn Fn(&BuiltScan, Arc<ScanProgress>) -> Result<ScanRun> + Sync),
) -> Result<ExitCode> {
    if let Some(out) = common
        .output
        .as_deref()
        .filter(|_| built.baseline_loaded || common.save_baseline)
    {
        if same_path(out, &built.baseline_path) {
            if common.save_baseline {
                bail!(
                    "{} is the baseline destination; write the report to a different -o path when using --save-baseline",
                    out.display()
                );
            }
            // The report leaves out what that baseline accepts, so it would be lost.
            bail!(
                "{} is the active baseline; add to it with --save-baseline, or replace it with --no-baseline -o",
                out.display()
            );
        }
    }
    let primary = paths
        .first()
        .map(PathBuf::as_path)
        .unwrap_or(Path::new("."));
    let notice_label = match source {
        Source::Files if paths.len() > 1 => format!("{} targets in parallel", paths.len()),
        Source::Files => primary.display().to_string(),
        Source::History => format!("git history of {}", primary.display()),
        Source::Staged => "staged git changes".into(),
    };
    let run = {
        let progress = Arc::new(ScanProgress::new());
        built.scan_cfg.progress = Some(Arc::clone(&progress));
        let _notice =
            (!common.quiet).then(|| ScanNotice::show(&notice_label, Arc::clone(&progress)));
        scan(&built, progress)?
    };
    built.scan_cfg.progress = None;
    let report = run.report;

    if common.interactive {
        if report.findings.is_empty() {
            // Nothing to triage: say so instead of opening an empty screen.
            print_report(&report, common, &built.engine)?;
            if paths.len() == 1 {
                print_ignored_env_tip(common, primary, source, &built.scan_cfg);
            }
            return Ok(ExitCode::SUCCESS);
        }
        let (accepted, fingerprint_aliases) =
            collect_accepted_and_aliases(&built.scan_cfg, &report.findings);
        let rules = built.engine.rules.iter().map(|r| r.spec.clone()).collect();
        let reload_common = common.clone();
        let reload_paths = paths.to_vec();
        let reload_source = source;
        let reload_base = menu_base.clone();
        let reload_menu = initial_menu.clone();
        let reload_rules = move || -> Result<Vec<RuleSpec>> {
            let project = match reload_source {
                Source::Files => Project::for_paths(&reload_paths),
                _ => Project::git(
                    reload_paths
                        .first()
                        .map(PathBuf::as_path)
                        .unwrap_or(Path::new(".")),
                ),
            };
            let built = build_engine_and_config(
                &reload_common,
                &project,
                WalkOpts {
                    include_ignored: reload_menu.include_ignored,
                    skip_hidden: reload_base.skip_hidden,
                    scan_archives: reload_menu.scan_archives,
                    scan_mail: reload_menu.scan_mail,
                    max_file_size: reload_base.max_file_size,
                    max_archive_bytes: reload_base.max_archive_size,
                    threads: reload_base.threads,
                    baseline_may_not_exist: true,
                },
            )?;
            Ok(built.engine.rules.iter().map(|r| r.spec.clone()).collect())
        };
        let open = run_tui(TuiOptions {
            report,
            root_path: tui_root,
            baseline_path: built.baseline_path.clone(),
            accepted,
            fingerprint_aliases,
            hidden_values: run.hidden_values,
            hidden_sensitive_files: run.hidden_sensitive_files,
            min_severity: common.min_severity,
            staged: source == Source::Staged,
            plaintext: !common.redact,
            start_in_menu: false,
            initial_menu,
            rules,
            config_path: built.config_path.clone(),
            reload_rules: &reload_rules,
            rescan: &|progress| {
                let run = scan(&built, progress)?;
                let (_, fingerprint_aliases) =
                    collect_accepted_and_aliases(&built.scan_cfg, &run.report.findings);
                Ok(RescanOutcome {
                    report: run.report,
                    fingerprint_aliases,
                    hidden_values: run.hidden_values,
                    hidden_sensitive_files: run.hidden_sensitive_files,
                })
            },
            run_menu_scan: &|req, progress| execute_menu_scan(req, &menu_base, progress),
        })?;
        let failed = common.fail_on_findings && open > 0;
        return Ok(ExitCode::from(failed as u8));
    }

    if common.save_baseline {
        let machine = common.format != OutputFormat::Pretty;
        if common.output.is_some() || machine {
            print_report(&report, common, &built.engine)?;
        } else if !common.quiet && !report.stats.unscanned.is_empty() {
            let un = &report.stats.unscanned;
            note!(
                "{} {} not scanned, e.g. {} ({})",
                "warning:".yellow().bold(),
                plural(un.len(), "file"),
                printable(&un[0].path),
                printable(&un[0].reason)
            );
        }
        save_report_to_baseline(
            &report,
            &built.scan_cfg.baseline,
            &built.baseline_path,
            !machine || common.output.is_some(),
        )?;
        return Ok(ExitCode::SUCCESS);
    }

    print_report(&report, common, &built.engine)?;
    if paths.len() == 1 {
        print_ignored_env_tip(common, primary, source, &built.scan_cfg);
    }
    if !common.fail_on_findings || report.findings.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    if !common.quiet && common.format == OutputFormat::Pretty && common.output.is_none() {
        print_failure_hint(common, primary, source, report.findings.len());
    }
    Ok(ExitCode::from(1))
}

/// Points out `.env` files a directory scan left alone because git ignores them: the
/// first place anyone expects secrets to be found.
fn print_ignored_env_tip(common: &CommonScanArgs, path: &Path, source: Source, cfg: &ScanConfig) {
    let on_screen =
        !common.quiet && common.format == OutputFormat::Pretty && common.output.is_none();
    if source != Source::Files || !on_screen || cfg.include_ignored || !cfg.include_hidden {
        return;
    }
    let names = ignored_env_files(path);
    if !names.is_empty() {
        let line = format!(
            "  {} not scanned: gitignored (--include-ignored scans them)",
            printable(&names.join(", "))
        );
        let _ = writeln!(io::stdout(), "{}", line.dimmed());
    }
}

/// [`write_report`], for which a reader that stops early (`| head`) is the end of the
/// output and not an error: the verdict must not depend on it.
fn print_report(report: &ScanReport, common: &CommonScanArgs, engine: &RuleEngine) -> Result<()> {
    match write_report(report, common, engine) {
        Err(e) if is_broken_pipe(&e) => Ok(()),
        done => done,
    }
}

/// Tells someone whose commit or build was just blocked how to proceed.
fn print_failure_hint(common: &CommonScanArgs, path: &Path, source: Source, n: usize) {
    let pii = if common.only_pii {
        " --only-pii"
    } else if common.pii {
        " --pii"
    } else {
        ""
    };
    let p = shell_quote(&path.to_string_lossy());
    let triage = match source {
        Source::Files => format!("keyhound scan {p}{pii} -i"),
        Source::History => format!("keyhound git {p}{pii} -i"),
        Source::Staged => format!("keyhound git {p} --staged{pii} -i"),
    };
    let what = if source == Source::Staged {
        "commit blocked"
    } else {
        "failed"
    };
    note!("\n{what}: {}", plural(n, "new finding"));
    note!("  triage     {}", printable(&triage));
    note!("  one line   add a `keyhound:ignore` comment to it");
    if source == Source::Staged {
        note!("  bypass     git commit --no-verify");
    }
}

/// `s` as one word for a POSIX shell.
fn shell_quote(s: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+=:,@%".contains(c);
    if !s.is_empty() && s.chars().all(plain) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// Shows a live progress bar on interactive stderr and clears it cleanly when
/// dropped (never touches stdout or non-TTY streams).
struct ScanNotice {
    done: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ScanNotice {
    fn show(msg: &str, progress: Arc<ScanProgress>) -> Self {
        let active = io::stderr().is_terminal();
        let done = Arc::new(AtomicBool::new(false));
        if !active {
            return Self { done, handle: None };
        }
        let label = printable(msg).into_owned();
        let done_bg = Arc::clone(&done);
        let handle = std::thread::spawn(move || {
            const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
            const BAR_W: usize = 16;
            let started = Instant::now();
            let mut tick = 0usize;
            while !done_bg.load(Ordering::Acquire) {
                let spin = SPINNER[tick % SPINNER.len()];
                let files = progress.files_scanned.load(Ordering::Relaxed);
                let findings = progress.findings.load(Ordering::Relaxed);
                let bytes = progress.bytes_scanned.load(Ordering::Relaxed);
                let commits = progress.commits_scanned.load(Ordering::Relaxed);
                let commits_total = progress.commits_total.load(Ordering::Relaxed);

                let bar = if commits_total > 0 {
                    let filled = (commits.min(commits_total) * BAR_W) / commits_total;
                    let pct = (commits.min(commits_total) * 100) / commits_total;
                    format!(
                        "[{}{}] {:>3}%",
                        "━".repeat(filled),
                        "─".repeat(BAR_W - filled),
                        pct
                    )
                } else {
                    let seg = 4usize;
                    let travel = BAR_W - seg;
                    let phase = tick % (travel * 2);
                    let pos = if phase <= travel {
                        phase
                    } else {
                        travel * 2 - phase
                    };
                    format!(
                        "[{}{}{}]",
                        "─".repeat(pos),
                        "━".repeat(seg),
                        "─".repeat(BAR_W - pos - seg)
                    )
                };
                let count_part = if commits_total > 0 {
                    format!("{commits}/{commits_total} commits")
                } else if commits > 0 {
                    format!("{commits} commits")
                } else {
                    format!("{files} files")
                };
                let line = format!(
                    "{spin} {bar} {count_part} · {findings} findings · {} · {:.1}s  {label}",
                    human_size(bytes),
                    started.elapsed().as_secs_f64()
                );
                let mut err = io::stderr().lock();
                let _ = write!(err, "\r\x1b[2K{}", line.dimmed());
                let _ = err.flush();
                drop(err);
                tick = tick.wrapping_add(1);
                std::thread::sleep(Duration::from_millis(75));
            }
        });
        Self {
            done,
            handle: Some(handle),
        }
    }
}

impl Drop for ScanNotice {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
            let mut err = io::stderr().lock();
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
        }
    }
}

/// The pre-commit script. Falls back to the binary that installed it, because GUI
/// git clients often run hooks without the user's PATH.
fn hook_script(pii: bool) -> String {
    let installed = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "keyhound".into())
        .replace('\'', r"'\''");
    let pii_flag = if pii { " --pii" } else { "" };
    format!(
        "#!/bin/sh\n\
         {HOOK_MARKER}\n\
         kh=$(command -v keyhound) || kh='{installed}'\n\
         if [ ! -x \"$kh\" ]; then\n\
         \x20 echo 'keyhound not found: install it, or remove this hook ('\"$0\"')' >&2\n\
         \x20 exit 1\n\
         fi\n\
         exec \"$kh\" git . --staged{pii_flag} --fail-on-findings\n"
    )
}

/// True when a managed hook contains only lines keyhound writes (this version or an
/// earlier one). Anything else was added by hand and must not be lost.
fn is_pristine_hook(script: &str) -> bool {
    const FLAGS: &[&str] = &[" --fail-on-findings", " --pii --fail-on-findings"];
    script.lines().all(|line| {
        let runs = |prefix: &str| {
            line.strip_prefix(prefix)
                .is_some_and(|rest| FLAGS.contains(&rest))
        };
        matches!(line, "" | "#!/bin/sh" | HOOK_MARKER | "  exit 1" | "fi")
            || line == "if [ ! -x \"$kh\" ]; then"
            || (line.starts_with("kh=$(command -v keyhound) || kh='") && line.ends_with('\''))
            || line.starts_with("  echo 'keyhound not found: ")
            || runs("exec keyhound git . --staged")
            || runs("exec \"$kh\" git . --staged")
    })
}

/// Asks before running a command that changes the installation.
fn confirm(prompt: &str) -> Result<bool> {
    if !io::stdin().is_terminal() {
        bail!("refusing to run without --yes in a non-interactive session");
    }
    print!("{prompt} [y/N] ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Expands a leading `~` to the user's home directory. The shell already does
/// this for unquoted arguments; quoted ones reach us literally.
fn expand_tilde(path: PathBuf) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path;
    };
    let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
        return path;
    };
    if text == "~" {
        return PathBuf::from(home);
    }
    match text.strip_prefix("~/") {
        Some(rest) => PathBuf::from(home).join(rest),
        None => path,
    }
}

/// Resolves the scan targets, prompting on a terminal when none were given.
///
/// Returns `None` when the user asked to quit at the prompt.
fn resolve_scan_targets(
    paths: Vec<PathBuf>,
    interactive_tui: bool,
) -> Result<Option<Vec<PathBuf>>> {
    if !paths.is_empty() {
        return Ok(Some(paths.into_iter().map(expand_tilde).collect()));
    }
    // `-i` opens the TUI, which has its own target picker, and piped runs
    // (CI, tests, `keyhound scan | jq`) keep the historical default of `.`.
    if interactive_tui || !io::stdin().is_terminal() {
        return Ok(Some(vec![PathBuf::from(".")]));
    }
    prompt_scan_target()
}

/// Asks for a scan target, accepting shell-style shortcuts.
fn prompt_scan_target() -> Result<Option<Vec<PathBuf>>> {
    loop {
        {
            let mut err = io::stderr();
            write!(
                err,
                "{} ",
                "path to scan [. here · .. up · ~ home · - previous · q quit]:".bold()
            )?;
            err.flush()?;
        }
        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 {
            // Ctrl-D: treat it like an empty answer.
            note!("no path entered; scanning the current directory (.)");
            return Ok(Some(vec![PathBuf::from(".")]));
        }
        let input = line.trim();
        if input.is_empty() {
            note!("no path entered; scanning the current directory (.)");
            return Ok(Some(vec![PathBuf::from(".")]));
        }
        if matches!(input.to_ascii_lowercase().as_str(), "q" | "quit" | "exit") {
            note!("nothing to scan");
            return Ok(None);
        }
        let path = match input {
            // `cd -` semantics: the directory the shell was in before.
            "-" => std::env::var_os("OLDPWD")
                .filter(|p| !p.is_empty())
                .map(PathBuf::from),
            other => Some(expand_tilde(PathBuf::from(other))),
        };
        let Some(path) = path else {
            note!("no previous directory is known (- needs a shell OLDPWD)");
            continue;
        };
        if !path.exists() {
            note!("{}: no such file or directory", path.display());
            continue;
        }
        let shown = path.canonicalize().unwrap_or_else(|_| path.clone());
        note!("scanning {}", shown.display());
        return Ok(Some(vec![path]));
    }
}

fn run_maintenance(update: bool, args: MaintenanceArgs) -> Result<()> {
    let exe = std::env::current_exe().context("failed to locate the running executable")?;
    let channel = args.method.unwrap_or_else(|| detect_channel(&exe));
    let action = if update {
        update_action(channel, &exe)?
    } else {
        uninstall_action(channel, &exe)
    };

    let verb = if update { "update" } else { "uninstall" };
    println!(
        "keyhound {} · {} install",
        env!("CARGO_PKG_VERSION"),
        channel.as_str()
    );
    println!("  {verb}: {}", action.describe());
    if args.dry_run {
        return Ok(());
    }
    if !args.yes && !confirm(&format!("really {verb}?"))? {
        println!("aborted");
        return Ok(());
    }
    action.run()?;
    println!("{verb} complete");
    Ok(())
}

fn run_hook(action: HookAction) -> Result<()> {
    let mut out = io::stdout().lock();
    match action {
        HookAction::Install { path, pii, force } => {
            let loc = git_hooks_dir(&path)?;
            if loc.is_global && !force {
                bail!(
                    "git core.hooksPath is set globally to {}; installing there would affect all repos\n\
                     configure a repo-local hooks path (`git config core.hooksPath .git/hooks`) or pass --force",
                    loc.dir.display()
                );
            }
            fs::create_dir_all(&loc.dir).with_context(|| {
                format!("failed to create hooks directory {}", loc.dir.display())
            })?;
            let dir = loc.dir.canonicalize().unwrap_or(loc.dir);
            let hook_path = dir.join("pre-commit");
            let hook_present = fs::symlink_metadata(&hook_path).is_ok();
            if hook_present {
                let existing = fs::read_to_string(&hook_path).unwrap_or_default();
                if !existing.contains(HOOK_MARKER) && !force {
                    bail!(
                        "existing pre-commit hook at {} is not managed by keyhound\n\
                         add `keyhound git . --staged --fail-on-findings` to it, or rerun with --force",
                        hook_path.display()
                    );
                }
                if !is_pristine_hook(&existing) && !force {
                    bail!(
                        "{} has local changes, which installing would overwrite (pass --force to do it anyway)",
                        hook_path.display()
                    );
                }
            }
            // Replace a symlinked hook itself, not the shared script it points to.
            if fs::symlink_metadata(&hook_path).is_ok_and(|m| m.file_type().is_symlink()) {
                fs::remove_file(&hook_path)
                    .with_context(|| format!("failed to replace {}", hook_path.display()))?;
            }
            fs::write(&hook_path, hook_script(pii))
                .with_context(|| format!("failed to write {}", hook_path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755))?;
            }
            writeln!(
                out,
                "{} installed pre-commit hook → {}",
                "✓".green().bold(),
                printable(&hook_path.display().to_string())
            )?;
        }
        HookAction::Uninstall { path, force } => {
            let loc = git_hooks_dir(&path)?;
            if loc.is_global && !force {
                bail!(
                    "git core.hooksPath is set globally to {} (pass --force to modify global hooks)",
                    loc.dir.display()
                );
            }
            let hook_path = loc.dir.join("pre-commit");
            let hook_shown = printable(&hook_path.display().to_string()).into_owned();
            if fs::symlink_metadata(&hook_path).is_err() {
                writeln!(out, "no pre-commit hook installed at {hook_shown}")?;
                return Ok(());
            }
            let existing = fs::read_to_string(&hook_path).unwrap_or_default();
            if !existing.contains(HOOK_MARKER) && !force {
                bail!(
                    "refusing to remove non-keyhound hook at {} (pass --force to remove)",
                    hook_path.display()
                );
            }
            if !is_pristine_hook(&existing) && !force {
                bail!(
                    "{} has local changes; remove keyhound's lines by hand, or pass --force to delete it",
                    hook_path.display()
                );
            }
            fs::remove_file(&hook_path)
                .with_context(|| format!("failed to remove {}", hook_path.display()))?;
            writeln!(
                out,
                "{} removed pre-commit hook {hook_shown}",
                "✓".green().bold()
            )?;
        }
        HookAction::Status { path } => {
            let loc = git_hooks_dir(&path)?;
            let hook_path = loc.dir.join("pre-commit");
            let hook_shown = printable(&hook_path.display().to_string()).into_owned();
            let scope_note = if loc.is_global {
                " (global core.hooksPath)"
            } else {
                ""
            };
            if fs::symlink_metadata(&hook_path).is_err() {
                writeln!(
                    out,
                    "not installed  {}",
                    format!("(run `keyhound hook install` to create {hook_shown}{scope_note})")
                        .dimmed()
                )?;
                return Ok(());
            }
            if !hook_path.exists() {
                writeln!(
                    out,
                    "broken symlink pre-commit hook at {hook_shown}{scope_note} (not managed by keyhound)"
                )?;
                return Ok(());
            }
            let existing = fs::read_to_string(&hook_path).unwrap_or_default();
            if existing.contains(HOOK_MARKER) {
                let modified = if is_pristine_hook(&existing) {
                    ""
                } else {
                    " (modified)"
                };
                writeln!(
                    out,
                    "{} installed{modified}  {}",
                    "✓".green().bold(),
                    format!("{hook_shown}{scope_note}").dimmed()
                )?;
            } else {
                writeln!(
                    out,
                    "custom pre-commit hook present at {hook_shown}{scope_note} (not managed by keyhound)"
                )?;
            }
        }
    }
    Ok(())
}

fn launch_tui_menu(
    paths: Vec<PathBuf>,
    initial_menu: MenuScanRequest,
    menu_base: MenuBaseSettings,
) -> Result<ExitCode> {
    ensure_tty()?;
    let primary = paths.first().cloned().unwrap_or_else(|| PathBuf::from("."));
    let project = match initial_menu.mode {
        MenuScanMode::Files => Project::for_paths(&paths),
        MenuScanMode::GitHistory | MenuScanMode::GitStaged => Project::git(&primary),
    };
    let preview_common = CommonScanArgs {
        format: OutputFormat::Pretty,
        output: None,
        min_severity: menu_base.min_severity,
        pii: initial_menu.include_pii,
        only_pii: initial_menu.only_pii,
        redact: initial_menu.redact,
        no_redact: false,
        no_entropy: menu_base.no_entropy,
        loose_passwords: menu_base.loose_passwords,
        keywords: menu_base.keywords.clone(),
        quiet: false,
        no_default_excludes: menu_base.no_default_excludes,
        config: menu_base.config.clone(),
        no_config: menu_base.no_config,
        baseline: menu_base.baseline.clone(),
        no_baseline: menu_base.no_baseline,
        save_baseline: false,
        interactive: true,
        fail_on_findings: false,
    };
    let preview_walk = WalkOpts {
        include_ignored: initial_menu.include_ignored,
        skip_hidden: menu_base.skip_hidden,
        scan_archives: initial_menu.scan_archives,
        scan_mail: initial_menu.scan_mail,
        max_file_size: menu_base.max_file_size,
        max_archive_bytes: menu_base.max_archive_size,
        threads: menu_base.threads,
        baseline_may_not_exist: true,
    };
    let built = build_engine_and_config(&preview_common, &project, preview_walk.clone())?;
    let rules = built.engine.rules.iter().map(|r| r.spec.clone()).collect();
    let empty = ScanReport {
        stats: ScanStats::default(),
        findings: Vec::new(),
    };
    let default_req = initial_menu.clone();
    let reload_common = preview_common.clone();
    let reload_project = project.clone();
    let reload_walk = preview_walk;
    let reload_rules = move || -> Result<Vec<RuleSpec>> {
        let built = build_engine_and_config(&reload_common, &reload_project, reload_walk.clone())?;
        Ok(built.engine.rules.iter().map(|r| r.spec.clone()).collect())
    };
    run_tui(TuiOptions {
        report: empty,
        root_path: primary,
        baseline_path: built.baseline_path,
        accepted: built.scan_cfg.baseline.fingerprints,
        fingerprint_aliases: HashMap::new(),
        hidden_values: HashMap::new(),
        hidden_sensitive_files: HashSet::new(),
        min_severity: menu_base.min_severity,
        staged: initial_menu.mode == MenuScanMode::GitStaged,
        plaintext: !initial_menu.redact,
        start_in_menu: true,
        initial_menu,
        rules,
        config_path: built.config_path,
        reload_rules: &reload_rules,
        rescan: &|progress| {
            execute_menu_scan(&default_req, &menu_base, progress).map(RescanOutcome::from)
        },
        run_menu_scan: &|req, progress| execute_menu_scan(req, &menu_base, progress),
    })?;
    Ok(ExitCode::SUCCESS)
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    let Some(command) = cli.command else {
        return launch_tui_menu(
            vec![PathBuf::from(".")],
            MenuScanRequest::default(),
            MenuBaseSettings::default(),
        );
    };

    match command {
        Commands::Scan {
            paths,
            common,
            include_ignored,
            skip_hidden,
            scan_archives,
            no_mail,
            max_file_size,
            max_archive_size,
            threads,
        } => {
            if common.interactive {
                ensure_tty()?;
            }
            let Some(paths) = resolve_scan_targets(paths, common.interactive)? else {
                return Ok(ExitCode::SUCCESS);
            };
            let primary = paths.first().cloned().unwrap_or_else(|| PathBuf::from("."));
            let project = Project::for_paths(&paths);
            let built = build_engine_and_config(
                &common,
                &project,
                WalkOpts {
                    include_ignored,
                    skip_hidden,
                    scan_archives,
                    scan_mail: !no_mail,
                    max_file_size,
                    max_archive_bytes: max_archive_size,
                    threads,
                    baseline_may_not_exist: common.interactive || common.save_baseline,
                },
            )?;
            let tui_root = if paths.len() == 1 {
                primary
            } else {
                PathBuf::from(format!("{} targets", paths.len()))
            };
            let menu_base = MenuBaseSettings {
                min_severity: common.min_severity,
                no_entropy: common.no_entropy,
                no_default_excludes: common.no_default_excludes,
                skip_hidden,
                max_file_size,
                max_archive_size,
                config: common.config.clone(),
                no_config: common.no_config,
                baseline: common.baseline.clone(),
                no_baseline: common.no_baseline,
                threads,
                loose_passwords: common.loose_passwords,
                keywords: common.keywords.clone(),
                ..MenuBaseSettings::default()
            };
            let initial_menu = MenuScanRequest {
                paths: paths.clone(),
                mode: MenuScanMode::Files,
                include_pii: common.pii || common.only_pii,
                only_pii: common.only_pii,
                scan_archives,
                scan_mail: !no_mail,
                include_ignored,
                redact: common.redact,
            };
            return finish(
                &common,
                built,
                tui_root,
                &paths,
                Source::Files,
                menu_base,
                initial_menu,
                &|b, progress| {
                    let cfg = clone_scan_cfg(&b.scan_cfg, progress);
                    let report = scan_paths(&paths, &b.engine, &cfg)?;
                    let (hidden_values, hidden_sensitive_files) = cfg.tally.take_hidden();
                    Ok(ScanRun {
                        report,
                        hidden_values,
                        hidden_sensitive_files,
                    })
                },
            );
        }
        Commands::Git {
            path,
            common,
            staged,
            max_commits,
            rev,
            since,
            all_occurrences,
            all,
            threads,
        } => {
            if common.interactive {
                ensure_tty()?;
            }
            let project = Project::git(&path);
            let built = build_engine_and_config(
                &common,
                &project,
                WalkOpts {
                    threads,
                    baseline_may_not_exist: common.interactive || common.save_baseline,
                    ..WalkOpts::default()
                },
            )?;
            let opts = GitScanOptions {
                max_commits,
                rev: rev.clone(),
                since: since.clone(),
                staged,
                all_occurrences,
                all_refs: all,
            };
            let menu_base = MenuBaseSettings {
                min_severity: common.min_severity,
                no_entropy: common.no_entropy,
                no_default_excludes: common.no_default_excludes,
                config: common.config.clone(),
                no_config: common.no_config,
                baseline: common.baseline.clone(),
                no_baseline: common.no_baseline,
                threads,
                max_commits,
                rev,
                since,
                all_refs: all,
                all_occurrences,
                loose_passwords: common.loose_passwords,
                keywords: common.keywords.clone(),
                ..MenuBaseSettings::default()
            };
            let initial_menu = MenuScanRequest {
                paths: vec![path.clone()],
                mode: if staged {
                    MenuScanMode::GitStaged
                } else {
                    MenuScanMode::GitHistory
                },
                include_pii: common.pii || common.only_pii,
                only_pii: common.only_pii,
                scan_archives: true,
                scan_mail: true,
                include_ignored: false,
                redact: common.redact,
            };
            return finish_git(
                &common,
                built,
                project.root,
                &path,
                opts,
                menu_base,
                initial_menu,
            );
        }
        Commands::Tui {
            paths,
            git,
            staged,
            all,
            max_commits,
            rev,
            since,
            min_severity,
            no_pii,
            only_pii,
            no_entropy,
            no_archives,
            no_mail,
            include_ignored,
            skip_hidden,
            no_default_excludes,
            redact,
            max_file_size,
            max_archive_size,
            config,
            no_config,
            baseline,
            no_baseline,
            threads,
        } => {
            let git_mode =
                git || staged || all || max_commits.is_some() || rev.is_some() || since.is_some();
            if git_mode && paths.len() > 1 {
                bail!("git mode accepts a single repository path");
            }
            let initial_menu = MenuScanRequest {
                paths: paths.clone(),
                mode: if staged {
                    MenuScanMode::GitStaged
                } else if git_mode {
                    MenuScanMode::GitHistory
                } else {
                    MenuScanMode::Files
                },
                include_pii: !no_pii || only_pii,
                only_pii,
                scan_archives: !no_archives,
                scan_mail: !no_mail,
                include_ignored,
                redact,
            };
            let menu_base = MenuBaseSettings {
                min_severity,
                no_entropy,
                no_default_excludes,
                skip_hidden,
                max_file_size,
                max_archive_size,
                config,
                no_config,
                baseline,
                no_baseline,
                threads,
                max_commits,
                rev,
                since,
                all_refs: all,
                ..MenuBaseSettings::default()
            };
            return launch_tui_menu(paths, initial_menu, menu_base);
        }
        Commands::Exfil(args) => {
            let engine = RuleEngine::build(true, vec![])?;
            let scan_cfg = ScanConfig {
                max_file_size: args.max_file_size,
                scan_archives: false,
                scan_mail: false,
                include_ignored: true,
                ..ScanConfig::default()
            };
            let opts = ExfilOptions {
                targets: args.paths,
                output: args.output,
                profiles: args.profiles,
                include: args.include,
                exclude: args.exclude,
                max_file_size: args.max_file_size,
                max_total_size: args.max_total_size,
                scan: !args.no_scan,
                archive: args.archive || args.split.is_some(),
                split: args.split,
                gpg_recipient: args.gpg_recipient,
                age_recipient: args.age_recipient,
                manifest_formats: args.manifest_formats,
                resume: args.resume,
                dry_run: args.dry_run,
                keep_staging: !args.clean_staging,
                no_prune: args.no_prune,
                engagement: args.engagement,
            };
            let result = collect_exfil(&opts, Some(&engine), Some(&scan_cfg))?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&result.manifest)?);
            } else {
                let s = &result.manifest.stats;
                println!(
                    "{} {} · {} · {} findings{}",
                    if args.dry_run {
                        "would collect"
                    } else {
                        "✓ collected"
                    }
                    .green()
                    .bold(),
                    plural(s.collected, "artifact"),
                    human_size(s.bytes_collected),
                    s.findings_total,
                    if s.truncated {
                        " · truncated at --max-total-size"
                    } else {
                        ""
                    }
                );
                if s.duplicates > 0 {
                    println!(
                        "  {} duplicate files folded into manifest entries",
                        s.duplicates
                    );
                }
                if !args.dry_run {
                    println!(
                        "  manifest  {}",
                        printable(&result.manifest_path.display().to_string()).dimmed()
                    );
                    if let Some(archive) = &result.archive_path {
                        println!(
                            "  archive   {}",
                            printable(&archive.display().to_string()).dimmed()
                        );
                    }
                    for chunk in &result.chunks {
                        println!(
                            "  chunk     {}",
                            printable(&chunk.display().to_string()).dimmed()
                        );
                    }
                }
            }
        }
        Commands::Update(args) => run_maintenance(true, args)?,
        Commands::Uninstall(args) => run_maintenance(false, args)?,
        Commands::Hook { action } => {
            run_hook(action)?;
        }
        Commands::Rules {
            config,
            no_config,
            no_entropy,
            pii,
            only_pii,
            loose_passwords,
        } => {
            let mut extra_rules = Vec::new();
            let config = config.or_else(|| {
                let project = Project::containing(Path::new("."));
                (!no_config)
                    .then(|| project.find(CONFIG_CANDIDATES))
                    .flatten()
            });
            if let Some(ref cfg_path) = config {
                let custom = load_custom_config(cfg_path)?;
                warn_unknown_keys(cfg_path, &custom.unknown_keys);
                extra_rules.extend(custom.rules.into_iter().map(RuleSpec::from));
            }
            if loose_passwords {
                extra_rules.push(loose_password_rule());
            }
            let engine = RuleEngine::build_with_options(
                RuleBuildOptions {
                    include_secrets: !only_pii,
                    include_pii: pii || only_pii,
                    include_generic: !no_entropy,
                },
                extra_rules,
            )
            .with_context(|| rules_context(config.as_deref()))?;
            print_rules(&engine)?;
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn finish_git(
    common: &CommonScanArgs,
    built: BuiltScan,
    root: PathBuf,
    path: &Path,
    opts: GitScanOptions,
    menu_base: MenuBaseSettings,
    initial_menu: MenuScanRequest,
) -> Result<ExitCode> {
    let source = if opts.staged {
        Source::Staged
    } else {
        Source::History
    };
    if !common.quiet
        && source == Source::History
        && opts.rev.is_none()
        && !opts.all_refs
        && is_unborn(path)
    {
        note!(
            "{} has no commits yet",
            printable(&path.display().to_string())
        );
    }
    let paths = vec![path.to_path_buf()];
    finish(
        common,
        built,
        root,
        &paths,
        source,
        menu_base,
        initial_menu,
        &|b, progress| {
            let cfg = clone_scan_cfg(&b.scan_cfg, progress);
            let report = scan_git(path, &b.engine, &cfg, &opts)?;
            let (hidden_values, hidden_sensitive_files) = cfg.tally.take_hidden();
            Ok(ScanRun {
                report,
                hidden_values,
                hidden_sensitive_files,
            })
        },
    )
}

fn ensure_tty() -> Result<()> {
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        bail!("the TUI needs an interactive terminal (drop -i / use `scan` for pipes and CI)");
    }
    Ok(())
}

fn print_rules(engine: &RuleEngine) -> Result<()> {
    use keyhound::output::severity_badge;
    if !io::stdout().is_terminal() {
        colored::control::set_override(false);
    }
    let id_w = engine
        .rules
        .iter()
        .map(|r| r.spec.id.chars().count())
        .max()
        .unwrap_or(10);
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());

    // Group cleanly into one section per category regardless of rule order.
    for cat in [
        RuleCategory::Secret,
        RuleCategory::Financial,
        RuleCategory::Pii,
    ] {
        let group: Vec<_> = engine
            .rules
            .iter()
            .filter(|r| r.spec.category == cat)
            .collect();
        if group.is_empty() {
            continue;
        }
        writeln!(
            out,
            "\n{}",
            cat.as_str().to_ascii_uppercase().dimmed().bold()
        )?;
        for r in group {
            let pad = " ".repeat(id_w.saturating_sub(r.spec.id.chars().count()));
            let floor = r
                .spec
                .min_entropy
                .map(|e| format!("  H≥{e:.1}"))
                .unwrap_or_default();
            writeln!(
                out,
                "  {}  {}{}  {}{}",
                severity_badge(r.spec.severity),
                printable(&r.spec.id).bold(),
                pad,
                printable(&r.spec.description),
                floor.dimmed(),
            )?;
        }
    }
    writeln!(out, "\n{} rules", engine.rules.len().to_string().bold())?;
    out.flush()?;
    Ok(())
}

fn is_broken_pipe(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        let kind = cause
            .downcast_ref::<io::Error>()
            .map(io::Error::kind)
            // serde_json wraps the error without exposing it as its source.
            .or_else(|| cause.downcast_ref::<serde_json::Error>()?.io_error_kind());
        kind == Some(io::ErrorKind::BrokenPipe)
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) if is_broken_pipe(&err) => ExitCode::SUCCESS,
        Err(err) => {
            // May quote a scanned project's own config.
            note!(
                "{} {}",
                "error:".red().bold(),
                printable_block(&format!("{err:#}"))
            );
            ExitCode::from(2)
        }
    }
}

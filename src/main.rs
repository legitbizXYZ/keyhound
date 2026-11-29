use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use colored::*;
use keyhound::filter::Allowlist;
use keyhound::git::{scan_git, GitScanOptions};
use keyhound::model::{Baseline, Severity};
use keyhound::output::{render_report, OutputFormat};
use keyhound::rules::{load_custom_config, RuleBuildOptions, RuleEngine, RuleSpec};
use keyhound::scanner::{scan_path, ScanConfig};
use keyhound::tui::run_tui;
use regex::Regex;
use std::fs::File;
use std::io::{self, BufWriter};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "keyhound",
    version,
    about = "High-speed secret & credential scanner for directories and git history"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a directory or file for hardcoded secrets and credentials
    Scan {
        /// Target file or directory to scan
        #[arg(default_value = ".")]
        path: PathBuf,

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

        /// Maximum file or archive-entry size in bytes to scan (default: 2 MiB)
        #[arg(long, default_value_t = 2 * 1024 * 1024)]
        max_file_size: u64,

        /// Maximum total uncompressed bytes to read per archive (zip-bomb guard, default: 64 MiB)
        #[arg(long, default_value_t = 64 * 1024 * 1024)]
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
        #[arg(long)]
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
    },

    /// Launch the interactive TUI dashboard (scans secrets, PII, cards, and archives)
    Tui {
        /// Target file or directory to audit interactively
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Include git history instead of working tree
        #[arg(long)]
        git: bool,

        /// Disable PII & payment card rules in TUI mode
        #[arg(long)]
        no_pii: bool,

        /// Disable in-memory archive scanning in TUI mode
        #[arg(long)]
        no_archives: bool,

        /// Don't parse .eml / .mbox files or decode their attachments
        #[arg(long)]
        no_mail: bool,

        /// Optional TOML config file for custom rules and allowlists
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,

        /// Path to a JSON baseline to ignore known findings
        #[arg(short = 'b', long)]
        baseline: Option<PathBuf>,
    },

    /// List all built-in (and optional custom) detection rules
    Rules {
        /// Optional TOML config file with custom rules
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,

        /// Exclude generic high-entropy rules
        #[arg(long)]
        no_entropy: bool,

        /// Include PII and payment card rules in the listing
        #[arg(long)]
        pii: bool,

        /// Show only PII and payment card rules
        #[arg(long)]
        only_pii: bool,
    },
}

#[derive(Args)]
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

    /// Show full unredacted matches in output (USE WITH CAUTION)
    #[arg(long)]
    no_redact: bool,

    /// Disable generic high-entropy assignment detection
    #[arg(long)]
    no_entropy: bool,

    /// Also scan default-excluded lockfiles and minified assets
    #[arg(long)]
    no_default_excludes: bool,

    /// Optional TOML config file for custom rules and allowlists
    #[arg(short = 'c', long)]
    config: Option<PathBuf>,

    /// Path to a JSON baseline (or previous keyhound JSON report) to ignore known findings
    #[arg(short = 'b', long)]
    baseline: Option<PathBuf>,

    /// Open results in the interactive TUI for live triage, filtering, and in-place redaction
    #[arg(short = 'i', long)]
    interactive: bool,

    /// Exit with code 1 if any findings are detected (useful in CI / pre-commit)
    #[arg(long)]
    fail_on_findings: bool,
}

/// Walk / archive / mail settings that only `scan` and `tui` expose.
struct WalkOpts {
    include_ignored: bool,
    skip_hidden: bool,
    scan_archives: bool,
    scan_mail: bool,
    max_file_size: u64,
    max_archive_bytes: u64,
    threads: Option<usize>,
    /// A missing baseline file is fine (the TUI creates it on `s`).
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

fn build_engine_and_config(common: &CommonScanArgs, w: WalkOpts) -> Result<(RuleEngine, ScanConfig)> {
    let mut extra_rules: Vec<RuleSpec> = Vec::new();
    let mut allowlist = Allowlist::default();
    let mut fingerprint_key = std::env::var("KEYHOUND_FINGERPRINT_KEY")
        .ok()
        .filter(|k| !k.is_empty())
        .map(String::into_bytes);

    if let Some(ref cfg_path) = common.config {
        let custom = load_custom_config(cfg_path)?;
        if fingerprint_key.is_none() {
            fingerprint_key = custom
                .fingerprint_key
                .filter(|k| !k.is_empty())
                .map(String::into_bytes);
        }
        extra_rules.extend(custom.rules.into_iter().map(RuleSpec::from));
        for p in custom.allowlist.paths {
            allowlist.path_patterns.push(
                Regex::new(&p).with_context(|| format!("invalid allowlist path regex: {p}"))?,
            );
        }
        for s in custom.allowlist.secrets {
            allowlist.secret_patterns.push(
                Regex::new(&s).with_context(|| format!("invalid allowlist secret regex: {s}"))?,
            );
        }
    }

    let baseline_path = common
        .baseline
        .as_ref()
        .filter(|p| !w.baseline_may_not_exist || p.exists());
    let baseline = if let Some(b_path) = baseline_path {
        let raw = std::fs::read_to_string(b_path)
            .with_context(|| format!("failed to read baseline {}", b_path.display()))?;
        Baseline::from_report_json(&raw)
            .with_context(|| format!("failed to parse baseline {}", b_path.display()))?
    } else {
        Baseline::default()
    };

    let engine = RuleEngine::build_with_options(
        RuleBuildOptions {
            include_secrets: !common.only_pii,
            include_pii: common.pii || common.only_pii,
            include_generic: !common.no_entropy,
        },
        extra_rules,
    )?;
    let scan_cfg = ScanConfig {
        min_severity: common.min_severity,
        redact: !common.no_redact,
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
    };

    Ok((engine, scan_cfg))
}

fn write_report(
    report: &keyhound::model::ScanReport,
    common: &CommonScanArgs,
    engine: &RuleEngine,
) -> Result<()> {
    use std::io::IsTerminal;
    let specs: Vec<RuleSpec> = engine.rules.iter().map(|r| r.spec.clone()).collect();
    // Never write ANSI escapes into files or pipes.
    if common.output.is_some() || !io::stdout().is_terminal() {
        colored::control::set_override(false);
    }
    if let Some(ref out_path) = common.output {
        let file = File::create(out_path)
            .with_context(|| format!("failed to create output file {}", out_path.display()))?;
        let mut writer = BufWriter::new(file);
        render_report(report, common.format, &specs, &mut writer)?;
    } else {
        let stdout = io::stdout();
        let mut handle = BufWriter::new(stdout.lock());
        render_report(report, common.format, &specs, &mut handle)?;
    }
    Ok(())
}

fn launch_tui(
    report: keyhound::model::ScanReport,
    path: PathBuf,
    common: &CommonScanArgs,
    scan_cfg: ScanConfig,
) -> Result<()> {
    run_tui(
        report,
        path,
        common.baseline.clone(),
        scan_cfg.baseline.fingerprints,
    )
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            path,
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
            let (engine, scan_cfg) = build_engine_and_config(
                &common,
                WalkOpts {
                    include_ignored,
                    skip_hidden,
                    scan_archives,
                    scan_mail: !no_mail,
                    max_file_size,
                    max_archive_bytes: max_archive_size,
                    threads,
                    baseline_may_not_exist: common.interactive,
                },
            )?;
            let report = scan_path(&path, &engine, &scan_cfg)?;
            if common.interactive {
                launch_tui(report, path, &common, scan_cfg)?;
            } else {
                write_report(&report, &common, &engine)?;
                if common.fail_on_findings && !report.findings.is_empty() {
                    return Ok(ExitCode::from(1));
                }
            }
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
        } => {
            if common.interactive {
                ensure_tty()?;
            }
            let (engine, scan_cfg) = build_engine_and_config(
                &common,
                WalkOpts {
                    baseline_may_not_exist: common.interactive,
                    ..WalkOpts::default()
                },
            )?;
            let opts = GitScanOptions {
                max_commits,
                rev,
                since,
                staged,
                all_occurrences,
                all_refs: all,
            };
            let report = scan_git(&path, &engine, &scan_cfg, &opts)?;
            if common.interactive {
                launch_tui(report, path, &common, scan_cfg)?;
            } else {
                write_report(&report, &common, &engine)?;
                if common.fail_on_findings && !report.findings.is_empty() {
                    return Ok(ExitCode::from(1));
                }
            }
        }
        Commands::Tui {
            path,
            git,
            no_pii,
            no_archives,
            no_mail,
            config,
            baseline,
        } => {
            ensure_tty()?;
            let common = CommonScanArgs {
                format: OutputFormat::Pretty,
                output: None,
                min_severity: Severity::Low,
                pii: !no_pii,
                only_pii: false,
                no_redact: false,
                no_entropy: false,
                no_default_excludes: false,
                config,
                baseline,
                interactive: true,
                fail_on_findings: false,
            };
            let (engine, scan_cfg) = build_engine_and_config(
                &common,
                WalkOpts {
                    scan_archives: !no_archives,
                    scan_mail: !no_mail,
                    baseline_may_not_exist: true,
                    ..WalkOpts::default()
                },
            )?;
            let report = if git {
                scan_git(&path, &engine, &scan_cfg, &GitScanOptions::default())?
            } else {
                scan_path(&path, &engine, &scan_cfg)?
            };
            launch_tui(report, path, &common, scan_cfg)?;
        }
        Commands::Rules {
            config,
            no_entropy,
            pii,
            only_pii,
        } => {
            let mut extra_rules = Vec::new();
            if let Some(ref cfg_path) = config {
                let custom = load_custom_config(cfg_path)?;
                extra_rules.extend(custom.rules.into_iter().map(RuleSpec::from));
            }
            let engine = RuleEngine::build_with_options(
                RuleBuildOptions {
                    include_secrets: !only_pii,
                    include_pii: pii || only_pii,
                    include_generic: !no_entropy,
                },
                extra_rules,
            )?;
            print_rules(&engine);
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn ensure_tty() -> Result<()> {
    use std::io::IsTerminal;
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        anyhow::bail!("the TUI needs an interactive terminal (drop -i / use `scan` for pipes and CI)");
    }
    Ok(())
}

fn print_rules(engine: &RuleEngine) {
    use keyhound::output::severity_badge;
    let id_w = engine.rules.iter().map(|r| r.spec.id.len()).max().unwrap_or(10);
    let mut last_cat = None;
    for r in &engine.rules {
        if last_cat != Some(r.spec.category) {
            last_cat = Some(r.spec.category);
            println!("\n{}", r.spec.category.as_str().to_ascii_uppercase().dimmed().bold());
        }
        let floor = r
            .spec
            .min_entropy
            .map(|e| format!("H≥{e:.1}"))
            .unwrap_or_default();
        println!(
            "  {}  {:<id_w$}  {}  {}",
            severity_badge(r.spec.severity),
            r.spec.id.bold(),
            r.spec.description,
            floor.dimmed(),
        );
    }
    println!("\n{} rules", engine.rules.len().to_string().bold());
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{} {:#}", "error:".red().bold(), err);
            ExitCode::from(2)
        }
    }
}

use crate::model::{ScanReport, Severity};
use crate::rules::RuleSpec;
use anyhow::Result;
use clap::ValueEnum;
use colored::*;
use serde_json::json;
use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Pretty,
    Json,
    Ndjson,
    Sarif,
    /// `grep -rn` style `path:line:preview` (one finding per line, pipe-friendly)
    Grep,
}

pub fn render_report<W: Write>(
    report: &ScanReport,
    format: OutputFormat,
    rules: &[RuleSpec],
    writer: &mut W,
) -> Result<()> {
    match format {
        OutputFormat::Pretty => render_pretty(report, writer),
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *writer, report)?;
            writeln!(writer)?;
            Ok(())
        }
        OutputFormat::Ndjson => {
            for finding in &report.findings {
                serde_json::to_writer(&mut *writer, finding)?;
                writeln!(writer)?;
            }
            Ok(())
        }
        OutputFormat::Sarif => render_sarif(report, rules, writer),
        OutputFormat::Grep => render_grep(report, writer),
    }
}

/// Like `grep -n`: matches in file and line order (not by severity), each matching
/// line printed once however many findings it holds.
fn render_grep<W: Write>(report: &ScanReport, writer: &mut W) -> Result<()> {
    let sha = |f: &crate::model::Finding| f.commit.as_ref().map(|c| c.sha.clone());
    let mut ordered: Vec<_> = report.findings.iter().collect();
    ordered.sort_by(|a, b| {
        (a.path.as_str(), a.line, a.column, sha(a)).cmp(&(
            b.path.as_str(),
            b.line,
            b.column,
            sha(b),
        ))
    });
    let mut printed = std::collections::HashSet::new();
    for f in ordered {
        let commit = f.commit.as_ref().map(|c| c.sha.as_str());
        if !printed.insert((commit, f.path.as_str(), f.line)) {
            continue;
        }
        let path = printable(&f.path);
        let preview = printable(&f.line_preview);
        if let Some(ref commit) = f.commit {
            let short: String = commit.sha.chars().take(7).collect();
            writeln!(writer, "{}:{path}:{}:{preview}", printable(&short), f.line)?;
        } else {
            writeln!(writer, "{path}:{}:{preview}", f.line)?;
        }
    }
    Ok(())
}

/// Fixed-width, colour-coded severity label (`CRIT`, `HIGH`, `MED `, `LOW `).
pub fn severity_badge(sev: Severity) -> ColoredString {
    match sev {
        Severity::Critical => "CRIT".red().bold(),
        Severity::High => "HIGH".bright_red().bold(),
        Severity::Medium => "MED ".yellow().bold(),
        Severity::Low => "LOW ".blue().bold(),
    }
}

fn format_stats_tail(report: &ScanReport) -> String {
    let s = &report.stats;
    let plural = |n: usize, one: &str| format!("{n} {one}{}", if n == 1 { "" } else { "s" });
    let mut parts = Vec::new();
    if s.commits_scanned > 0 {
        parts.push(plural(s.commits_scanned, "commit"));
    }
    if s.files_scanned == 0 && s.files_skipped > 0 {
        parts.push(format!("0 files ({} skipped)", s.files_skipped));
    } else {
        parts.push(plural(s.files_scanned, "file"));
    }
    if s.archives_scanned > 0 {
        parts.push(plural(s.archives_scanned, "archive"));
    }
    if s.emails_scanned > 0 {
        parts.push(plural(s.emails_scanned, "email"));
    }
    if s.baselined_count > 0 {
        parts.push(format!("{} baselined", s.baselined_count));
    }
    if s.suppressed_count > 0 {
        parts.push(format!("{} suppressed inline", s.suppressed_count));
    }
    if s.allowlisted_count > 0 {
        parts.push(format!("{} allowlisted", s.allowlisted_count));
    }
    let size = human_size(s.bytes_scanned);
    format!("{} · {size} in {} ms", parts.join(" · "), s.duration_ms)
}

/// `29.3 KB`, `2.0 MB`, ...
pub fn human_size(bytes: u64) -> String {
    const UNITS: &[&str] = &["KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut size = bytes as f64 / 1024.0;
    let mut unit = 0;
    while size >= 1024.0 && unit + 1 < UNITS.len() {
        size /= 1024.0;
        unit += 1;
    }
    format!("{size:.1} {}", UNITS[unit])
}

/// True for characters that control the terminal instead of being shown: C0/C1
/// controls (escape sequences) and bidirectional overrides (reordered text).
pub fn is_terminal_control(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Makes untrusted text (file contents, paths, commit metadata) safe to print on one
/// line: a scanned file must not drive the terminal with escape sequences.
pub fn printable(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.chars().any(is_terminal_control) {
        return s.into();
    }
    s.chars()
        .map(|c| match c {
            '\t' => ' ',
            c if is_terminal_control(c) => '\u{fffd}',
            c => c,
        })
        .collect::<String>()
        .into()
}

/// Like [`printable`] for text spanning several lines.
pub fn printable_lines(s: &str) -> impl Iterator<Item = String> + '_ {
    s.lines()
        .map(|l| printable(&l.replace('\t', "    ")).into_owned())
}

/// [`printable`] for a whole message, keeping its line breaks.
pub fn printable_block(s: &str) -> String {
    s.split('\n')
        .map(|l| printable(l.strip_suffix('\r').unwrap_or(l)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The preview with the reported value picked out.
fn highlight_preview(preview: &str, value: &str) -> String {
    match preview.find(value).filter(|_| !value.is_empty()) {
        Some(i) => format!(
            "{}{}{}",
            preview[..i].dimmed(),
            value.bright_white().bold(),
            preview[i + value.len()..].dimmed()
        ),
        None => preview.dimmed().to_string(),
    }
}

/// How many unscanned paths to name before summarising.
const UNSCANNED_SHOWN: usize = 5;

/// Content that was not looked at: a clean verdict does not cover it.
fn render_unscanned<W: Write>(report: &ScanReport, w: &mut W) -> Result<()> {
    let un = &report.stats.unscanned;
    if un.is_empty() {
        return Ok(());
    }
    writeln!(
        w,
        "{} {}",
        "!".yellow().bold(),
        format!("{} not scanned", un.len()).yellow()
    )?;
    for u in un.iter().take(UNSCANNED_SHOWN) {
        writeln!(
            w,
            "  {}  {}",
            printable(&u.path),
            printable(&u.reason).dimmed()
        )?;
    }
    if un.len() > UNSCANNED_SHOWN {
        let more = format!(
            "and {} more (listed in -f json)",
            un.len() - UNSCANNED_SHOWN
        );
        writeln!(w, "  {}", more.dimmed())?;
    }
    Ok(())
}

fn render_pretty<W: Write>(report: &ScanReport, w: &mut W) -> Result<()> {
    if report.findings.is_empty() {
        writeln!(
            w,
            "{} {}  {}",
            "✓".green().bold(),
            "clean".green().bold(),
            format_stats_tail(report).dimmed()
        )?;
        return render_unscanned(report, w);
    }

    let rule_w = report
        .findings
        .iter()
        .map(|f| printable(&f.rule_id).chars().count())
        .max()
        .unwrap_or(0)
        .min(32);
    writeln!(w)?;
    for f in &report.findings {
        let rule_id = printable(&f.rule_id);
        let pad = " ".repeat(rule_w.saturating_sub(rule_id.chars().count()));
        writeln!(
            w,
            "  {}  {}{}  {}{}",
            severity_badge(f.severity),
            rule_id.bold(),
            pad,
            printable(&f.path),
            format!(":{}:{}", f.line, f.column).dimmed(),
        )?;
        // A whole-file finding shows everything it stands for. The preview is left out
        // where that already includes it, and the other way round.
        let block = f.content.as_deref().unwrap_or_default();
        let preview = printable(&f.line_preview);
        if !block.contains(f.line_preview.as_str()) {
            writeln!(
                w,
                "        {}",
                highlight_preview(&preview, &printable(&f.secret))
            )?;
        }
        if !f.line_preview.contains(block) || f.line_preview == block {
            for line in printable_lines(block) {
                writeln!(w, "        {}", line.bright_white())?;
            }
        }
        if let Some(ref c) = f.commit {
            let short_sha: String = c.sha.chars().take(10).collect();
            let date: String = c.date.chars().take(10).collect();
            writeln!(
                w,
                "        {} {}",
                printable(&short_sha).yellow(),
                printable(&format!("· {} · {} · {}", c.author, date, c.subject)).dimmed()
            )?;
        }
        writeln!(w)?;
    }

    let mut counts = Vec::new();
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ] {
        let n = report.findings.iter().filter(|f| f.severity == sev).count();
        if n > 0 {
            let label = match sev {
                Severity::Critical => "critical".red(),
                Severity::High => "high".bright_red(),
                Severity::Medium => "medium".yellow(),
                Severity::Low => "low".blue(),
            };
            counts.push(format!("{n} {label}"));
        }
    }
    let n = report.findings.len();
    writeln!(
        w,
        "{} {}  {}  {}",
        "✗".red().bold(),
        format!("{n} finding{}", if n == 1 { "" } else { "s" }).bold(),
        counts.join(" · "),
        format_stats_tail(report).dimmed()
    )?;
    render_unscanned(report, w)
}

/// Percent-encodes a path into a relative URI reference for SARIF. Encoding ':'
/// matters: `a.zip::x` would otherwise parse as a URI with scheme `a.zip`.
fn sarif_uri(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let mut out = String::with_capacity(normalized.len());
    for b in normalized.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn render_sarif<W: Write>(report: &ScanReport, rules: &[RuleSpec], w: &mut W) -> Result<()> {
    let sarif_rules: Vec<_> = rules
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "shortDescription": { "text": r.description },
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": {
                    "severity": r.severity.as_str(),
                    "category": r.category.as_str(),
                    "tags": ["security", r.category.as_str()]
                }
            })
        })
        .collect();

    let results: Vec<_> = report
        .findings
        .iter()
        .map(|f| {
            let mut props = json!({
                "severity": f.severity.as_str(),
                "entropy": f.entropy,
                "secret": f.redacted_secret,
            });
            if let Some(ref c) = f.commit {
                props["commit"] = json!({
                    "sha": c.sha,
                    "author": c.author,
                    "date": c.date,
                    "subject": c.safe_subject,
                });
            }
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": {
                    "text": format!("{} detected ({})", f.description, f.redacted_secret)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": sarif_uri(&f.path) },
                        "region": {
                            "startLine": f.line.max(1),
                            "startColumn": f.column.max(1)
                        }
                    }
                }],
                "partialFingerprints": {
                    "keyhound/v1": f.fingerprint
                },
                "properties": props
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "keyhound",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/legitbizxyz/keyhound",
                    "rules": sarif_rules
                }
            },
            "results": results
        }]
    });

    serde_json::to_writer_pretty(&mut *w, &sarif)?;
    writeln!(w)?;
    Ok(())
}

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
    }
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
    parts.push(plural(s.files_scanned, "file"));
    if s.archives_scanned > 0 {
        parts.push(plural(s.archives_scanned, "archive"));
    }
    if s.emails_scanned > 0 {
        parts.push(plural(s.emails_scanned, "email"));
    }
    let mb = s.bytes_scanned as f64 / (1024.0 * 1024.0);
    format!("{} · {mb:.1} MB in {} ms", parts.join(" · "), s.duration_ms)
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

fn render_pretty<W: Write>(report: &ScanReport, w: &mut W) -> Result<()> {
    if report.findings.is_empty() {
        writeln!(
            w,
            "{} {}  {}",
            "✓".green().bold(),
            "clean".green().bold(),
            format_stats_tail(report).dimmed()
        )?;
        return Ok(());
    }

    let rule_w = report
        .findings
        .iter()
        .map(|f| f.rule_id.len())
        .max()
        .unwrap_or(0)
        .min(32);
    writeln!(w)?;
    for f in &report.findings {
        writeln!(
            w,
            "  {}  {:<rule_w$}  {}{}",
            severity_badge(f.severity),
            f.rule_id.bold(),
            f.path,
            format!(":{}:{}", f.line, f.column).dimmed(),
        )?;
        writeln!(w, "        {}", highlight_preview(&f.line_preview, &f.secret))?;
        if let Some(ref c) = f.commit {
            let short_sha = &c.sha[..c.sha.len().min(10)];
            let date = c.date.get(..10).unwrap_or(&c.date);
            writeln!(
                w,
                "        {} {}",
                short_sha.yellow(),
                format!("· {} · {} · {}", c.author, date, c.subject).dimmed()
            )?;
        }
        writeln!(w)?;
    }

    let mut counts = Vec::new();
    for sev in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low] {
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
    Ok(())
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
                    "subject": c.subject,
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
                            "startLine": f.line,
                            "startColumn": f.column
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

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

fn severity_badge(sev: Severity) -> ColoredString {
    match sev {
        Severity::Critical => "CRITICAL".red().bold(),
        Severity::High => "HIGH".bright_red().bold(),
        Severity::Medium => "MEDIUM".yellow().bold(),
        Severity::Low => "LOW".cyan().bold(),
    }
}

fn format_stats_tail(report: &ScanReport) -> String {
    let mut parts = vec![format!("{} files", report.stats.files_scanned)];
    if report.stats.archives_scanned > 0 {
        parts.push(format!("{} archives", report.stats.archives_scanned));
    }
    if report.stats.commits_scanned > 0 {
        parts.push(format!("{} commits", report.stats.commits_scanned));
    }
    parts.push(format!(
        "{:.2} MB in {} ms",
        report.stats.bytes_scanned as f64 / (1024.0 * 1024.0),
        report.stats.duration_ms
    ));
    parts.join(", ")
}

fn render_pretty<W: Write>(report: &ScanReport, w: &mut W) -> Result<()> {
    if report.findings.is_empty() {
        writeln!(
            w,
            "{} No secrets found ({})",
            "OK".green().bold(),
            format_stats_tail(report)
        )?;
        return Ok(());
    }

    for f in &report.findings {
        writeln!(
            w,
            "[{}] [{}] {}  {}",
            severity_badge(f.severity),
            f.category.as_str().to_ascii_uppercase().magenta(),
            f.rule_id.bold(),
            format!("(entropy: {:.2}, fp: {})", f.entropy, f.fingerprint).dimmed()
        )?;
        writeln!(
            w,
            "  {} {}:{}:{}",
            "-->".blue().bold(),
            f.path.underline(),
            f.line,
            f.column
        )?;
        if let Some(ref c) = f.commit {
            let short_sha = &c.sha[..c.sha.len().min(10)];
            writeln!(
                w,
                "  {} {} by {} ({}) — {}",
                "git".magenta().bold(),
                short_sha.yellow(),
                c.author,
                c.date,
                c.subject.dimmed()
            )?;
        }
        writeln!(w, "  {} {}", "match:".dimmed(), f.secret.bright_white().bold())?;
        writeln!(w, "  {} {}", "line: ".dimmed(), f.line_preview)?;
        writeln!(w)?;
    }

    let crit = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let med = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let low = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Low)
        .count();

    writeln!(
        w,
        "{} {} finding(s) [{} critical, {} high, {} medium, {} low] | {}",
        "SUMMARY".bold(),
        report.findings.len().to_string().red().bold(),
        crit,
        high,
        med,
        low,
        format_stats_tail(report)
    )?;

    Ok(())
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
                        "artifactLocation": { "uri": f.path },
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

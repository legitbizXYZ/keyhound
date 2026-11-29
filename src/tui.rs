use crate::model::{Baseline, Finding, RuleCategory, ScanReport, Severity};
use anyhow::{bail, Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap,
};
use ratatui::{Frame, Terminal};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriageStatus {
    Open,
    Ignored,
    Cleaned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputMode {
    Normal,
    Search,
    ConfirmRedact,
    Help,
}

pub struct TuiApp {
    pub report: ScanReport,
    pub root_path: PathBuf,
    pub statuses: Vec<TriageStatus>,
    pub filtered_indices: Vec<usize>,
    pub list_state: ListState,
    pub severity_filter: Option<Severity>,
    pub category_filter: Option<RuleCategory>,
    pub search_query: String,
    pub show_unredacted: bool,
    pub status_message: String,
    mode: InputMode,
}

impl TuiApp {
    pub fn new(report: ScanReport, root_path: PathBuf) -> Self {
        let n = report.findings.len();
        let mut app = Self {
            report,
            root_path,
            statuses: vec![TriageStatus::Open; n],
            filtered_indices: (0..n).collect(),
            list_state: ListState::default(),
            severity_filter: None,
            category_filter: None,
            search_query: String::new(),
            show_unredacted: false,
            status_message: "Press ? for help | j/k: move | /: search | f: severity | c: category | i: ignore | r: redact in-place | q: quit".into(),
            mode: InputMode::Normal,
        };
        if !app.filtered_indices.is_empty() {
            app.list_state.select(Some(0));
        }
        app
    }

    pub fn recompute_filter(&mut self) {
        let q = self.search_query.to_ascii_lowercase();
        self.filtered_indices = self
            .report
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                if let Some(min_sev) = self.severity_filter {
                    if f.severity < min_sev {
                        return false;
                    }
                }
                if let Some(cat) = self.category_filter {
                    if f.category != cat {
                        return false;
                    }
                }
                if !q.is_empty() {
                    let hay = format!(
                        "{} {} {} {}",
                        f.path, f.rule_id, f.description, f.line_preview
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(&q) {
                        return false;
                    }
                }
                true
            })
            .map(|(i, _)| i)
            .collect();

        if self.filtered_indices.is_empty() {
            self.list_state.select(None);
        } else {
            let cur = self.list_state.selected().unwrap_or(0);
            self.list_state
                .select(Some(cur.min(self.filtered_indices.len() - 1)));
        }
    }

    pub fn selected_finding_index(&self) -> Option<usize> {
        self.list_state
            .selected()
            .and_then(|pos| self.filtered_indices.get(pos).copied())
    }

    pub fn move_next(&mut self) {
        if self.filtered_indices.is_empty() {
            return;
        }
        let i = match self.list_state.selected() {
            Some(i) if i + 1 < self.filtered_indices.len() => i + 1,
            _ => 0,
        };
        self.list_state.select(Some(i));
    }

    pub fn move_prev(&mut self) {
        if self.filtered_indices.is_empty() {
            return;
        }
        let i = match self.list_state.selected() {
            Some(0) | None => self.filtered_indices.len() - 1,
            Some(i) => i - 1,
        };
        self.list_state.select(Some(i));
    }

    pub fn cycle_severity_filter(&mut self) {
        self.severity_filter = match self.severity_filter {
            None => Some(Severity::Critical),
            Some(Severity::Critical) => Some(Severity::High),
            Some(Severity::High) => Some(Severity::Medium),
            Some(Severity::Medium) => None,
            Some(Severity::Low) => None,
        };
        self.recompute_filter();
        self.status_message = format!(
            "Severity filter: {}",
            self.severity_filter
                .map(|s| format!("{}+", s.as_str().to_uppercase()))
                .unwrap_or_else(|| "ALL".into())
        );
    }

    pub fn cycle_category_filter(&mut self) {
        self.category_filter = match self.category_filter {
            None => Some(RuleCategory::Secret),
            Some(RuleCategory::Secret) => Some(RuleCategory::Financial),
            Some(RuleCategory::Financial) => Some(RuleCategory::Pii),
            Some(RuleCategory::Pii) => None,
        };
        self.recompute_filter();
        self.status_message = format!(
            "Category filter: {}",
            self.category_filter
                .map(|c| c.as_str().to_uppercase())
                .unwrap_or_else(|| "ALL".into())
        );
    }

    pub fn toggle_ignore_selected(&mut self) {
        let Some(idx) = self.selected_finding_index() else {
            return;
        };
        if self.statuses[idx] == TriageStatus::Cleaned {
            self.status_message = "Finding already cleaned in file.".into();
            return;
        }
        self.statuses[idx] = if self.statuses[idx] == TriageStatus::Ignored {
            self.status_message = "Removed ignore mark.".into();
            TriageStatus::Open
        } else {
            self.status_message =
                "Marked as ignored (press 's' to save keyhound-baseline.json).".into();
            TriageStatus::Ignored
        };
    }

    pub fn resolve_disk_path(&self, finding: &Finding) -> Option<PathBuf> {
        if finding.commit.is_some() || finding.path.contains("::") {
            return None;
        }
        let p = Path::new(&finding.path);
        if p.is_absolute() {
            Some(p.to_path_buf())
        } else if self.root_path.is_file() {
            Some(self.root_path.clone())
        } else {
            Some(self.root_path.join(p))
        }
    }

    /// Replaces the matched secret/PII on the target line on disk with a safe redacted token.
    pub fn redact_selected_in_place(&mut self) -> Result<()> {
        let Some(idx) = self.selected_finding_index() else {
            bail!("no finding selected");
        };
        if self.statuses[idx] == TriageStatus::Cleaned {
            bail!("already cleaned");
        }
        let (disk_path, line_num, raw_secret, path_display, replacement) = {
            let finding = &self.report.findings[idx];
            let Some(disk_path) = self.resolve_disk_path(finding) else {
                bail!("cannot edit archive or git history entries in-place");
            };
            if finding.raw_secret.is_empty() {
                bail!("raw secret value unavailable for replacement");
            }
            let replacement = match finding.category {
                RuleCategory::Secret => "[REDACTED]".to_string(),
                RuleCategory::Financial | RuleCategory::Pii => finding.redacted_secret.clone(),
            };
            (
                disk_path,
                finding.line,
                finding.raw_secret.clone(),
                finding.path.clone(),
                replacement,
            )
        };

        redact_line_in_file(&disk_path, line_num, &raw_secret, &replacement)?;
        self.statuses[idx] = TriageStatus::Cleaned;
        self.report.findings[idx].line_preview = self.report.findings[idx]
            .line_preview
            .replace(&raw_secret, &replacement);
        self.status_message = format!(
            "Cleaned {}:{} -> replaced with {}",
            path_display, line_num, replacement
        );
        Ok(())
    }

    pub fn save_baseline(&self, path: &Path) -> Result<usize> {
        let fingerprints: HashSet<String> = self
            .report
            .findings
            .iter()
            .enumerate()
            .filter(|(i, _)| self.statuses[*i] == TriageStatus::Ignored)
            .map(|(_, f)| f.fingerprint.clone())
            .collect();
        let count = fingerprints.len();
        let baseline = Baseline { fingerprints };
        let json = serde_json::to_string_pretty(&baseline)?;
        fs::write(path, json)?;
        Ok(count)
    }

    pub fn export_filtered_json(&self, path: &Path) -> Result<usize> {
        let findings: Vec<Finding> = self
            .filtered_indices
            .iter()
            .map(|&i| self.report.findings[i].clone())
            .collect();
        let count = findings.len();
        let mut stats = self.report.stats.clone();
        stats.findings_count = count;
        let report = ScanReport { stats, findings };
        let json = serde_json::to_string_pretty(&report)?;
        fs::write(path, json)?;
        Ok(count)
    }
}

/// Pure helper to redact a specific substring on a 1-based line number in a file,
/// preserving original line endings.
pub fn redact_line_in_file(
    path: &Path,
    line_num: usize,
    raw_secret: &str,
    replacement: &str,
) -> Result<()> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let mut out = String::with_capacity(content.len());
    let mut replaced = false;

    for (idx, segment) in content.split_inclusive('\n').enumerate() {
        if idx + 1 == line_num && segment.contains(raw_secret) {
            out.push_str(&segment.replacen(raw_secret, replacement, 1));
            replaced = true;
        } else {
            out.push_str(segment);
        }
    }

    if !replaced {
        bail!(
            "secret not found on line {} of {} (file may have changed)",
            line_num,
            path.display()
        );
    }

    fs::write(path, out).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

/// Launches the full-screen interactive triage TUI.
pub fn run_tui(report: ScanReport, root_path: PathBuf) -> Result<()> {
    enable_raw_mode().context("failed to enable terminal raw mode (is stdout a TTY?)")?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let mut app = TuiApp::new(report, root_path);

    loop {
        terminal.draw(|f| draw_ui(f, &mut app))?;

        if !event::poll(Duration::from_millis(100))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }

        // Ctrl+C always exits cleanly
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            break;
        }

        match app.mode {
            InputMode::Normal => match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Char('j') | KeyCode::Down => app.move_next(),
                KeyCode::Char('k') | KeyCode::Up => app.move_prev(),
                KeyCode::Char('g') | KeyCode::Home => {
                    if !app.filtered_indices.is_empty() {
                        app.list_state.select(Some(0));
                    }
                }
                KeyCode::Char('G') | KeyCode::End => {
                    if !app.filtered_indices.is_empty() {
                        app.list_state.select(Some(app.filtered_indices.len() - 1));
                    }
                }
                KeyCode::Char('f') => app.cycle_severity_filter(),
                KeyCode::Char('c') => app.cycle_category_filter(),
                KeyCode::Char('/') => {
                    app.mode = InputMode::Search;
                    app.status_message = "Search (Enter to apply, Esc to clear):".into();
                }
                KeyCode::Char('u') => {
                    app.show_unredacted = !app.show_unredacted;
                    app.status_message = if app.show_unredacted {
                        "Unredacted preview ENABLED (press 'u' to hide).".into()
                    } else {
                        "Redacted preview restored.".into()
                    };
                }
                KeyCode::Char('i') => app.toggle_ignore_selected(),
                KeyCode::Char('r') => {
                    if let Some(idx) = app.selected_finding_index() {
                        let f = &app.report.findings[idx];
                        if app.statuses[idx] == TriageStatus::Cleaned {
                            app.status_message = "Already cleaned.".into();
                        } else if app.resolve_disk_path(f).is_none() {
                            app.status_message =
                                "Cannot redact archive/git entries in-place.".into();
                        } else {
                            app.mode = InputMode::ConfirmRedact;
                        }
                    }
                }
                KeyCode::Char('s') => {
                    let out = PathBuf::from("keyhound-baseline.json");
                    match app.save_baseline(&out) {
                        Ok(n) => {
                            app.status_message =
                                format!("Saved {} ignored fingerprint(s) to {}", n, out.display());
                        }
                        Err(e) => app.status_message = format!("Failed to save baseline: {e}"),
                    }
                }
                KeyCode::Char('e') => {
                    let out = PathBuf::from("keyhound-report.json");
                    match app.export_filtered_json(&out) {
                        Ok(n) => {
                            app.status_message =
                                format!("Exported {} finding(s) to {}", n, out.display());
                        }
                        Err(e) => app.status_message = format!("Export failed: {e}"),
                    }
                }
                KeyCode::Char('?') => app.mode = InputMode::Help,
                _ => {}
            },
            InputMode::Search => match key.code {
                KeyCode::Enter => {
                    app.mode = InputMode::Normal;
                    app.status_message = if app.search_query.is_empty() {
                        "Search cleared.".into()
                    } else {
                        format!(
                            "Filter '{}' matched {} finding(s).",
                            app.search_query,
                            app.filtered_indices.len()
                        )
                    };
                }
                KeyCode::Esc => {
                    app.search_query.clear();
                    app.recompute_filter();
                    app.mode = InputMode::Normal;
                    app.status_message = "Search cleared.".into();
                }
                KeyCode::Backspace => {
                    app.search_query.pop();
                    app.recompute_filter();
                }
                KeyCode::Char(ch) => {
                    app.search_query.push(ch);
                    app.recompute_filter();
                }
                _ => {}
            },
            InputMode::ConfirmRedact => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    if let Err(e) = app.redact_selected_in_place() {
                        app.status_message = format!("Redact failed: {e}");
                    }
                    app.mode = InputMode::Normal;
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    app.mode = InputMode::Normal;
                    app.status_message = "In-place redaction cancelled.".into();
                }
                _ => {}
            },
            InputMode::Help => match key.code {
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter => {
                    app.mode = InputMode::Normal;
                }
                _ => {}
            },
        }
    }

    Ok(())
}

fn severity_color(sev: Severity) -> Color {
    match sev {
        Severity::Critical => Color::Red,
        Severity::High => Color::LightRed,
        Severity::Medium => Color::Yellow,
        Severity::Low => Color::Cyan,
    }
}

fn draw_ui(frame: &mut Frame, app: &mut TuiApp) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(frame.area());

    // Header
    let total = app.report.findings.len();
    let shown = app.filtered_indices.len();
    let ignored = app
        .statuses
        .iter()
        .filter(|&&s| s == TriageStatus::Ignored)
        .count();
    let cleaned = app
        .statuses
        .iter()
        .filter(|&&s| s == TriageStatus::Cleaned)
        .count();

    let header_line = Line::from(vec![
        Span::styled(
            " KEYHOUND ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  {}  |  Showing {}/{}  |  Ignored: {}  Cleaned: {}  |  {} files, {} archives ({:.1} MB in {} ms)",
            app.root_path.display(),
            shown,
            total,
            ignored,
            cleaned,
            app.report.stats.files_scanned,
            app.report.stats.archives_scanned,
            app.report.stats.bytes_scanned as f64 / (1024.0 * 1024.0),
            app.report.stats.duration_ms
        )),
    ]);
    let header = Paragraph::new(header_line)
        .block(Block::default().borders(Borders::ALL).title("Interactive Audit"));
    frame.render_widget(header, outer[0]);

    // Main split pane
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(outer[1]);

    // Left: Findings List
    let items: Vec<ListItem> = app
        .filtered_indices
        .iter()
        .map(|&idx| {
            let f = &app.report.findings[idx];
            let status_tag = match app.statuses[idx] {
                TriageStatus::Open => Span::raw("    "),
                TriageStatus::Ignored => {
                    Span::styled("[IGN]", Style::default().fg(Color::DarkGray))
                }
                TriageStatus::Cleaned => Span::styled(
                    "[CLN]",
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                ),
            };
            let sev_tag = Span::styled(
                format!("{:<4}", &f.severity.as_str().to_uppercase()[..f.severity.as_str().len().min(4)]),
                Style::default()
                    .fg(severity_color(f.severity))
                    .add_modifier(Modifier::BOLD),
            );
            let cat_tag = Span::styled(
                format!("[{:<3}]", &f.category.as_str().to_uppercase()[..3]),
                Style::default().fg(Color::Magenta),
            );
            ListItem::new(Line::from(vec![
                status_tag,
                Span::raw(" "),
                sev_tag,
                Span::raw(" "),
                cat_tag,
                Span::raw(format!(" {}  {}:{}", f.rule_id, f.path, f.line)),
            ]))
        })
        .collect();

    let list_title = format!(
        "Findings (sev: {} | cat: {})",
        app.severity_filter
            .map(|s| format!("{}+", s.as_str()))
            .unwrap_or_else(|| "all".into()),
        app.category_filter
            .map(|c| c.as_str().to_string())
            .unwrap_or_else(|| "all".into())
    );
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(list_title))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, panes[0], &mut app.list_state);

    // Right: Details + Source Context
    let right_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(11), Constraint::Min(6)])
        .split(panes[1]);

    if let Some(idx) = app.selected_finding_index() {
        let f = &app.report.findings[idx];
        let displayed_secret = if app.show_unredacted && !f.raw_secret.is_empty() {
            &f.raw_secret
        } else {
            &f.redacted_secret
        };

        let mut meta_lines = vec![
            Line::from(vec![
                Span::styled("Rule:        ", Style::default().fg(Color::DarkGray)),
                Span::styled(&f.rule_id, Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(format!("  ({})", f.description)),
            ]),
            Line::from(vec![
                Span::styled("Severity:    ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    f.severity.as_str().to_uppercase(),
                    Style::default()
                        .fg(severity_color(f.severity))
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "   Category: {}   Entropy: {:.2}",
                    f.category.as_str().to_uppercase(),
                    f.entropy
                )),
            ]),
            Line::from(vec![
                Span::styled("Location:    ", Style::default().fg(Color::DarkGray)),
                Span::raw(format!("{}:{}:{}", f.path, f.line, f.column)),
            ]),
            Line::from(vec![
                Span::styled("Fingerprint: ", Style::default().fg(Color::DarkGray)),
                Span::raw(&f.fingerprint),
            ]),
            Line::from(vec![
                Span::styled("Match:       ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    displayed_secret,
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
        ];

        if let Some(ref c) = f.commit {
            let short = &c.sha[..c.sha.len().min(10)];
            meta_lines.push(Line::from(vec![
                Span::styled("Git Commit:  ", Style::default().fg(Color::DarkGray)),
                Span::raw(format!("{} by {} ({}) — {}", short, c.author, c.date, c.subject)),
            ]));
        }

        let details = Paragraph::new(meta_lines)
            .wrap(Wrap { trim: true })
            .block(Block::default().borders(Borders::ALL).title("Finding Details"));
        frame.render_widget(details, right_chunks[0]);

        // Source context lines
        let context_lines = load_context_lines(app, f);
        let ctx_widget = Paragraph::new(context_lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Source Context (u: toggle unredacted | r: redact in-place)"),
            );
        frame.render_widget(ctx_widget, right_chunks[1]);
    } else {
        let empty = Paragraph::new("No findings match the current filter.")
            .block(Block::default().borders(Borders::ALL).title("Finding Details"));
        frame.render_widget(empty, panes[1]);
    }

    // Footer / Status or Search bar
    let footer_text = if app.mode == InputMode::Search {
        format!("/{}▌", app.search_query)
    } else {
        app.status_message.clone()
    };
    let footer_title = if app.mode == InputMode::Search {
        "Search (Enter to apply, Esc to clear)"
    } else {
        "Status"
    };
    let footer = Paragraph::new(footer_text)
        .block(Block::default().borders(Borders::ALL).title(footer_title));
    frame.render_widget(footer, outer[2]);

    // Modals
    if app.mode == InputMode::ConfirmRedact {
        if let Some(idx) = app.selected_finding_index() {
            let f = &app.report.findings[idx];
            let area = centered_rect(60, 26, frame.area());
            frame.render_widget(Clear, area);
            let msg = vec![
                Line::from("Redact this match in-place on disk?"),
                Line::from(""),
                Line::from(format!("File: {}:{}", f.path, f.line)),
                Line::from(format!("Rule: {} ({})", f.rule_id, f.category)),
                Line::from(""),
                Line::from(Span::styled(
                    "[y] Yes, redact file    [n] Cancel",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )),
            ];
            let popup = Paragraph::new(msg).wrap(Wrap { trim: true }).block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Red))
                    .title("Confirm In-Place Redaction"),
            );
            frame.render_widget(popup, area);
        }
    } else if app.mode == InputMode::Help {
        let area = centered_rect(64, 60, frame.area());
        frame.render_widget(Clear, area);
        let help = vec![
            Line::from("j / k / ↑ / ↓   Move selection"),
            Line::from("g / G           Jump to top / bottom"),
            Line::from("/               Live search (path, rule, snippet)"),
            Line::from("f               Cycle severity filter (All / Crit / High+ / Med+)"),
            Line::from("c               Cycle category filter (All / Secret / Financial / PII)"),
            Line::from("u               Toggle unredacted value preview"),
            Line::from("i               Mark/unmark finding as ignored (for baseline)"),
            Line::from("r               Redact finding in-place in local file (with confirm)"),
            Line::from("s               Save ignored findings to keyhound-baseline.json"),
            Line::from("e               Export filtered findings to keyhound-report.json"),
            Line::from("?               Toggle this help"),
            Line::from("q / Esc         Quit"),
        ];
        let popup = Paragraph::new(help).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title("Keyhound Interactive Controls"),
        );
        frame.render_widget(popup, area);
    }
}

fn load_context_lines(app: &TuiApp, f: &Finding) -> Vec<Line<'static>> {
    if let Some(disk_path) = app.resolve_disk_path(f) {
        if let Ok(content) = fs::read_to_string(&disk_path) {
            let lines: Vec<&str> = content.lines().collect();
            let target = f.line.saturating_sub(1);
            let start = target.saturating_sub(5);
            let end = (target + 6).min(lines.len());
            let mut out = Vec::new();
            for (i, raw_line) in lines.iter().enumerate().take(end).skip(start) {
                let is_target = i == target;
                let displayed = if is_target && !app.show_unredacted && !f.raw_secret.is_empty() {
                    raw_line.replace(&f.raw_secret, &f.redacted_secret)
                } else {
                    (*raw_line).to_string()
                };
                let prefix = format!("{:>5} │ ", i + 1);
                if is_target {
                    out.push(Line::from(vec![
                        Span::styled(
                            prefix,
                            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            displayed,
                            Style::default()
                                .fg(Color::Yellow)
                                .add_modifier(Modifier::BOLD),
                        ),
                    ]));
                } else {
                    out.push(Line::from(vec![
                        Span::styled(prefix, Style::default().fg(Color::DarkGray)),
                        Span::raw(displayed),
                    ]));
                }
            }
            return out;
        }
    }

    // Fallback for archive entries or git history diffs
    let preview = if app.show_unredacted && !f.raw_secret.is_empty() {
        f.line_preview.replace(&f.redacted_secret, &f.raw_secret)
    } else {
        f.line_preview.clone()
    };
    vec![Line::from(vec![
        Span::styled(
            format!("{:>5} │ ", f.line),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            preview,
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
    ])]
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(v[1])[1]
}

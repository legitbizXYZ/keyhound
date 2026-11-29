use crate::filter::decode_text;
use crate::model::{Baseline, Finding, RuleCategory, ScanReport, Severity};
use anyhow::{bail, Context, Result};
use crossterm::cursor;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Padding, Paragraph,
};
use ratatui::{Frame, Terminal};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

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

const DEFAULT_BASELINE_FILE: &str = "keyhound-baseline.json";
const DEFAULT_EXPORT_FILE: &str = "keyhound-report.json";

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
    /// One-shot message shown in the footer until the next key press.
    pub status_message: String,
    /// Where `s` writes the baseline (the `--baseline` file when one was given).
    pub baseline_path: PathBuf,
    /// Fingerprints from the loaded baseline; preserved when saving.
    pub existing_baseline: HashSet<String>,
    mode: InputMode,
    /// Cached contents of the file shown in the source pane.
    context_cache: Option<(PathBuf, Option<String>)>,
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
            status_message: String::new(),
            baseline_path: PathBuf::from(DEFAULT_BASELINE_FILE),
            existing_baseline: HashSet::new(),
            mode: InputMode::Normal,
            context_cache: None,
        };
        if !app.filtered_indices.is_empty() {
            app.list_state.select(Some(0));
        }
        app
    }

    /// Configures where the baseline is saved and which fingerprints it already holds.
    pub fn with_baseline(mut self, path: Option<PathBuf>, existing: HashSet<String>) -> Self {
        if let Some(p) = path {
            self.baseline_path = p;
        }
        self.existing_baseline = existing;
        self
    }

    /// Loads (once per file) the on-disk source backing finding `idx`.
    fn load_context(&mut self, idx: usize) {
        let Some(disk_path) = self.resolve_disk_path(&self.report.findings[idx]) else {
            return;
        };
        if matches!(&self.context_cache, Some((p, _)) if *p == disk_path) {
            return;
        }
        let content = fs::read(&disk_path)
            .ok()
            .and_then(|b| decode_text(&b).map(|t| t.into_owned()));
        self.context_cache = Some((disk_path, content));
    }

    fn context_text(&self, idx: usize) -> Option<&str> {
        let disk_path = self.resolve_disk_path(&self.report.findings[idx])?;
        match &self.context_cache {
            Some((p, Some(c))) if *p == disk_path => Some(c.as_str()),
            _ => None,
        }
    }

    pub fn recompute_filter(&mut self) {
        let q = self.search_query.to_lowercase();
        self.filtered_indices = self
            .report
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                if self.severity_filter.is_some_and(|min| f.severity < min) {
                    return false;
                }
                if self.category_filter.is_some_and(|cat| f.category != cat) {
                    return false;
                }
                q.is_empty()
                    || [&f.path, &f.rule_id, &f.description, &f.line_preview]
                        .iter()
                        .any(|s| s.to_lowercase().contains(&q))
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

    pub fn move_by(&mut self, delta: isize) {
        let n = self.filtered_indices.len();
        if n == 0 {
            return;
        }
        let cur = self.list_state.selected().unwrap_or(0) as isize;
        self.list_state
            .select(Some((cur + delta).clamp(0, n as isize - 1) as usize));
    }

    pub fn move_next(&mut self) {
        self.move_by(1);
    }

    pub fn move_prev(&mut self) {
        self.move_by(-1);
    }

    pub fn cycle_severity_filter(&mut self) {
        self.severity_filter = match self.severity_filter {
            None => Some(Severity::Critical),
            Some(Severity::Critical) => Some(Severity::High),
            Some(Severity::High) => Some(Severity::Medium),
            Some(Severity::Medium) | Some(Severity::Low) => None,
        };
        self.recompute_filter();
    }

    pub fn cycle_category_filter(&mut self) {
        self.category_filter = match self.category_filter {
            None => Some(RuleCategory::Secret),
            Some(RuleCategory::Secret) => Some(RuleCategory::Financial),
            Some(RuleCategory::Financial) => Some(RuleCategory::Pii),
            Some(RuleCategory::Pii) => None,
        };
        self.recompute_filter();
    }

    pub fn toggle_ignore_selected(&mut self) {
        let Some(idx) = self.selected_finding_index() else {
            return;
        };
        match self.statuses[idx] {
            TriageStatus::Cleaned => self.status_message = "already redacted".into(),
            TriageStatus::Ignored => {
                self.statuses[idx] = TriageStatus::Open;
                self.status_message = "unignored".into();
            }
            TriageStatus::Open => {
                self.statuses[idx] = TriageStatus::Ignored;
                self.status_message =
                    format!("ignored · s saves to {}", self.baseline_path.display());
            }
        }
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
        let finding = &self.report.findings[idx];
        let Some(disk_path) = self.resolve_disk_path(finding) else {
            bail!("cannot edit archive, email or git history entries in place");
        };
        if finding.raw_secret.is_empty() {
            bail!("raw secret value unavailable for replacement");
        }
        let replacement = match finding.category {
            RuleCategory::Secret => "[REDACTED]".to_string(),
            RuleCategory::Financial | RuleCategory::Pii => finding.redacted_secret.clone(),
        };
        let (line_num, raw_secret, path_display) = (
            finding.line,
            finding.raw_secret.clone(),
            finding.path.clone(),
        );

        redact_line_in_file(&disk_path, line_num, &raw_secret, &replacement)?;
        self.context_cache = None;
        self.statuses[idx] = TriageStatus::Cleaned;
        let f = &mut self.report.findings[idx];
        f.line_preview = f.line_preview.replace(&raw_secret, &replacement);
        self.status_message = format!("redacted {path_display}:{line_num}");
        Ok(())
    }

    /// Writes the loaded baseline plus every finding marked ignored this session.
    /// Returns `(newly_ignored, total)`.
    pub fn save_baseline(&self, path: &Path) -> Result<(usize, usize)> {
        let mut fingerprints = self.existing_baseline.clone();
        // Merge with whatever is already in the target file so saving never
        // silently drops previously-baselined findings.
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(existing) = Baseline::from_report_json(&raw) {
                fingerprints.extend(existing.fingerprints);
            }
        }
        let before = fingerprints.len();
        fingerprints.extend(
            self.report
                .findings
                .iter()
                .zip(&self.statuses)
                .filter(|(_, s)| **s == TriageStatus::Ignored)
                .map(|(f, _)| f.fingerprint.clone()),
        );
        let count = (fingerprints.len() - before, fingerprints.len());
        let json = serde_json::to_string_pretty(&Baseline { fingerprints })?;
        write_atomic(path, json.as_bytes())?;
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
        let json = serde_json::to_string_pretty(&ScanReport { stats, findings })?;
        write_atomic(path, json.as_bytes())?;
        Ok(count)
    }

    /// `(raw, redacted)` pairs for every finding in `path`, longest first, so the
    /// source pane never shows another finding's value unredacted.
    fn redactions_for(&self, path: &str) -> Vec<(&str, &str)> {
        let mut pairs: Vec<(&str, &str)> = self
            .report
            .findings
            .iter()
            .filter(|f| f.path == path && !f.raw_secret.is_empty())
            .map(|f| (f.raw_secret.as_str(), f.redacted_secret.as_str()))
            .collect();
        pairs.sort_by_key(|(r, _)| std::cmp::Reverse(r.len()));
        pairs.dedup();
        pairs
    }

    fn handle_key(&mut self, code: KeyCode) -> bool {
        self.status_message.clear();
        match self.mode {
            InputMode::Normal => match code {
                KeyCode::Char('q') | KeyCode::Esc => return false,
                KeyCode::Char('j') | KeyCode::Down => self.move_next(),
                KeyCode::Char('k') | KeyCode::Up => self.move_prev(),
                KeyCode::PageDown | KeyCode::Char('d') => self.move_by(10),
                KeyCode::PageUp | KeyCode::Char('b') => self.move_by(-10),
                KeyCode::Char('g') | KeyCode::Home => self.move_by(isize::MIN / 2),
                KeyCode::Char('G') | KeyCode::End => self.move_by(isize::MAX / 2),
                KeyCode::Char('f') => self.cycle_severity_filter(),
                KeyCode::Char('c') => self.cycle_category_filter(),
                KeyCode::Char('/') => self.mode = InputMode::Search,
                KeyCode::Char('u') => {
                    self.show_unredacted = !self.show_unredacted;
                    if self.show_unredacted {
                        self.status_message = "showing raw values · u to hide".into();
                    }
                }
                KeyCode::Char('i') => self.toggle_ignore_selected(),
                KeyCode::Char('r') => {
                    if let Some(idx) = self.selected_finding_index() {
                        if self.statuses[idx] == TriageStatus::Cleaned {
                            self.status_message = "already redacted".into();
                        } else if self.resolve_disk_path(&self.report.findings[idx]).is_none() {
                            self.status_message =
                                "archive, email and git findings can't be edited · rotate the key"
                                    .into();
                        } else {
                            self.mode = InputMode::ConfirmRedact;
                        }
                    }
                }
                KeyCode::Char('s') => {
                    let out = self.baseline_path.clone();
                    self.status_message = match self.save_baseline(&out) {
                        Ok((new, total)) => {
                            format!("saved {new} new · {total} total → {}", out.display())
                        }
                        Err(e) => format!("save failed: {e}"),
                    };
                }
                KeyCode::Char('e') => {
                    let out = PathBuf::from(DEFAULT_EXPORT_FILE);
                    self.status_message = match self.export_filtered_json(&out) {
                        Ok(n) => format!("exported {n} → {}", out.display()),
                        Err(e) => format!("export failed: {e}"),
                    };
                }
                KeyCode::Char('?') => self.mode = InputMode::Help,
                _ => {}
            },
            InputMode::Search => match code {
                KeyCode::Enter => self.mode = InputMode::Normal,
                KeyCode::Esc => {
                    self.search_query.clear();
                    self.recompute_filter();
                    self.mode = InputMode::Normal;
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                    self.recompute_filter();
                }
                KeyCode::Char(ch) => {
                    self.search_query.push(ch);
                    self.recompute_filter();
                }
                _ => {}
            },
            InputMode::ConfirmRedact => {
                if matches!(code, KeyCode::Char('y') | KeyCode::Char('Y')) {
                    if let Err(e) = self.redact_selected_in_place() {
                        self.status_message = format!("redact failed: {e}");
                    }
                }
                self.mode = InputMode::Normal;
            }
            InputMode::Help => self.mode = InputMode::Normal,
        }
        true
    }
}

/// Redacts a specific substring on a 1-based line number in a file. Works on
/// bytes, so files that aren't valid UTF-8 are edited without being re-encoded,
/// and original line endings are preserved.
pub fn redact_line_in_file(
    path: &Path,
    line_num: usize,
    raw_secret: &str,
    replacement: &str,
) -> Result<()> {
    let content = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let needle = raw_secret.as_bytes();
    if needle.is_empty() {
        bail!("nothing to redact");
    }
    let mut out = Vec::with_capacity(content.len());
    let mut replaced = false;

    for (idx, segment) in content.split_inclusive(|&b| b == b'\n').enumerate() {
        let hit = (idx + 1 == line_num)
            .then(|| segment.windows(needle.len()).position(|w| w == needle))
            .flatten();
        match hit {
            Some(pos) => {
                out.extend_from_slice(&segment[..pos]);
                out.extend_from_slice(replacement.as_bytes());
                out.extend_from_slice(&segment[pos + needle.len()..]);
                replaced = true;
            }
            None => out.extend_from_slice(segment),
        }
    }

    if !replaced {
        bail!(
            "value not found on line {} of {} (file changed, or not UTF-8)",
            line_num,
            path.display()
        );
    }

    write_atomic(path, &out).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

/// Writes `data` to a temp file beside `path`, then renames it over `path`, so a
/// crash mid-write can never leave a truncated file. Preserves permissions.
fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let tmp = dir.join(format!(".{name}.keyhound-{}.tmp", std::process::id()));
    let result = (|| -> Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        if let Ok(meta) = fs::metadata(path) {
            fs::set_permissions(&tmp, meta.permissions())?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, cursor::Show);
    }
}

/// Launches the full-screen interactive triage TUI.
pub fn run_tui(
    report: ScanReport,
    root_path: PathBuf,
    baseline_path: Option<PathBuf>,
    existing_baseline: HashSet<String>,
) -> Result<()> {
    enable_raw_mode().context("failed to enable terminal raw mode (is stdout a TTY?)")?;
    let _guard = TerminalGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;

    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let mut app = TuiApp::new(report, root_path).with_baseline(baseline_path, existing_baseline);

    // Redraw only after input or resize: nothing changes in between.
    loop {
        terminal.draw(|f| draw_ui(f, &mut app))?;
        let key = loop {
            match event::read()? {
                Event::Key(k) if k.kind == KeyEventKind::Press => break Some(k),
                Event::Resize(..) => break None,
                _ => {}
            }
        };
        let Some(key) = key else { continue };
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            break;
        }
        if !app.handle_key(key.code) {
            break;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

mod theme {
    use super::*;

    // 256-colour palette: renders the same on every modern terminal.
    pub const ACCENT: Color = Color::Indexed(43);
    pub const TEXT: Color = Color::Indexed(252);
    pub const DIM: Color = Color::Indexed(244);
    pub const FAINT: Color = Color::Indexed(239);
    pub const SELECTED: Color = Color::Indexed(236);
    pub const VALUE: Color = Color::Indexed(222);
    pub const OK: Color = Color::Indexed(78);

    pub fn severity(sev: Severity) -> Color {
        match sev {
            Severity::Critical => Color::Indexed(203),
            Severity::High => Color::Indexed(209),
            Severity::Medium => Color::Indexed(221),
            Severity::Low => Color::Indexed(110),
        }
    }

    pub fn severity_label(sev: Severity) -> &'static str {
        match sev {
            Severity::Critical => "CRIT",
            Severity::High => "HIGH",
            Severity::Medium => "MED ",
            Severity::Low => "LOW ",
        }
    }

    pub fn fg(c: Color) -> Style {
        Style::default().fg(c)
    }

    pub fn bold(c: Color) -> Style {
        Style::default().fg(c).add_modifier(Modifier::BOLD)
    }
}

use theme::{bold, fg};

fn draw_ui(frame: &mut Frame, app: &mut TuiApp) {
    let area = frame.area();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2), // header
            Constraint::Length(1), // spacer
            Constraint::Min(3),    // body
            Constraint::Length(1), // footer
        ])
        .split(area);

    draw_header(frame, app, rows[0]);
    draw_body(frame, app, rows[2]);
    draw_footer(frame, app, rows[3]);

    match app.mode {
        InputMode::ConfirmRedact => draw_confirm(frame, app),
        InputMode::Help => draw_help(frame),
        _ => {}
    }
}

fn draw_header(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let s = &app.report.stats;
    let mut stats = Vec::new();
    if s.commits_scanned > 0 {
        stats.push(format!("{} commits", s.commits_scanned));
    }
    stats.push(format!("{} files", s.files_scanned));
    if s.archives_scanned > 0 {
        stats.push(format!("{} archives", s.archives_scanned));
    }
    if s.emails_scanned > 0 {
        stats.push(format!("{} emails", s.emails_scanned));
    }
    stats.push(format!(
        "{:.1} MB · {} ms",
        s.bytes_scanned as f64 / (1024.0 * 1024.0),
        s.duration_ms
    ));

    let stats_text = format!("{} ", stats.join(" · "));
    // Keep the root path from running into the stats: trim it from the left.
    let room = (area.width as usize).saturating_sub(stats_text.chars().count() + 13);
    let root = app.root_path.display().to_string();
    let root_chars = root.chars().count();
    let root = if root_chars > room {
        let tail: String = root
            .chars()
            .skip(root_chars - room.saturating_sub(1))
            .collect();
        if room > 1 {
            format!("…{tail}")
        } else {
            String::new()
        }
    } else {
        root
    };
    let title = Line::from(vec![
        Span::styled(" keyhound", bold(theme::ACCENT)),
        Span::styled(format!("  {root}"), fg(theme::DIM)),
    ]);
    let stats_line =
        Line::from(Span::styled(stats_text, fg(theme::FAINT))).alignment(Alignment::Right);

    let mut counts: Vec<Span> = vec![Span::raw(" ")];
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ] {
        let n = app
            .report
            .findings
            .iter()
            .filter(|f| f.severity == sev)
            .count();
        if n == 0 {
            continue;
        }
        counts.push(Span::styled("● ", fg(theme::severity(sev))));
        counts.push(Span::styled(format!("{n} "), bold(theme::TEXT)));
        counts.push(Span::styled(
            format!(
                "{}   ",
                theme::severity_label(sev).trim_end().to_lowercase()
            ),
            fg(theme::DIM),
        ));
    }
    if app.report.findings.is_empty() {
        counts.push(Span::styled("no findings", fg(theme::OK)));
    }

    let mut filters: Vec<Span> = Vec::new();
    let mut chip = |text: String| {
        filters.push(Span::styled(
            format!(" {text} "),
            fg(theme::ACCENT).bg(theme::SELECTED),
        ));
        filters.push(Span::raw(" "));
    };
    if let Some(sev) = app.severity_filter {
        chip(format!(
            "≥ {}",
            theme::severity_label(sev).trim_end().to_lowercase()
        ));
    }
    if let Some(cat) = app.category_filter {
        chip(cat.as_str().to_string());
    }
    if !app.search_query.is_empty() && app.mode != InputMode::Search {
        chip(format!("/{}", app.search_query));
    }
    let shown = app.filtered_indices.len();
    let total = app.report.findings.len();
    if shown != total {
        filters.push(Span::styled(format!("{shown} of {total} "), fg(theme::DIM)));
    }

    let top = Rect { height: 1, ..area };
    let bottom = Rect {
        y: area.y + 1,
        height: 1,
        ..area
    };
    frame.render_widget(Paragraph::new(title), top);
    frame.render_widget(Paragraph::new(stats_line), top);
    frame.render_widget(Paragraph::new(Line::from(counts)), bottom);
    frame.render_widget(
        Paragraph::new(Line::from(filters)).alignment(Alignment::Right),
        bottom,
    );
}

fn draw_body(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    if app.report.findings.is_empty() {
        let msg = Paragraph::new(vec![
            Line::from(Span::styled("✓", bold(theme::OK))),
            Line::from(""),
            Line::from(Span::styled("nothing to triage", fg(theme::DIM))),
        ])
        .alignment(Alignment::Center);
        frame.render_widget(msg, centered_rect_abs(30, 3, area));
        return;
    }

    let wide = area.width >= 110;
    let panes = if wide {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(44), Constraint::Percentage(56)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(area)
    };

    draw_list(frame, app, panes[0]);

    let detail_block = if wide {
        Block::default()
            .borders(Borders::LEFT)
            .border_style(fg(theme::FAINT))
            .padding(Padding::horizontal(2))
    } else {
        Block::default()
            .borders(Borders::TOP)
            .border_style(fg(theme::FAINT))
            .padding(Padding::new(1, 1, 1, 0))
    };
    let inner = detail_block.inner(panes[1]);
    frame.render_widget(detail_block, panes[1]);

    match app.selected_finding_index() {
        Some(idx) => {
            app.load_context(idx);
            draw_detail(frame, app, idx, inner);
        }
        None => {
            let msg = Paragraph::new(Span::styled("no findings match", fg(theme::DIM)));
            frame.render_widget(msg, inner);
        }
    }
}

fn draw_list(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    let rule_w = app
        .filtered_indices
        .iter()
        .map(|&i| app.report.findings[i].rule_id.len())
        .max()
        .unwrap_or(0)
        .min(28);

    let selected = app.list_state.selected();
    let items: Vec<ListItem> = app
        .filtered_indices
        .iter()
        .enumerate()
        .map(|(pos, &idx)| {
            let f = &app.report.findings[idx];
            let status = app.statuses[idx];
            let muted = status != TriageStatus::Open;
            let (sev_style, rule_style, loc_style) = if muted {
                (fg(theme::FAINT), fg(theme::FAINT), fg(theme::FAINT))
            } else {
                (
                    bold(theme::severity(f.severity)),
                    fg(theme::TEXT),
                    fg(theme::DIM),
                )
            };
            let marker = match status {
                TriageStatus::Open => Span::raw("  "),
                TriageStatus::Ignored => Span::styled("– ", fg(theme::DIM)),
                TriageStatus::Cleaned => Span::styled("✓ ", bold(theme::OK)),
            };
            let mut rule: String = f.rule_id.chars().take(rule_w).collect();
            if f.rule_id.len() > rule_w {
                rule.pop();
                rule.push('…');
            }
            let bar = if selected == Some(pos) {
                Span::styled("▌", fg(theme::ACCENT))
            } else {
                Span::raw(" ")
            };
            ListItem::new(Line::from(vec![
                bar,
                marker,
                Span::styled(theme::severity_label(f.severity), sev_style),
                Span::raw("  "),
                Span::styled(format!("{rule:<rule_w$}"), rule_style),
                Span::raw("  "),
                Span::styled(format!("{}:{}", f.path, f.line), loc_style),
            ]))
        })
        .collect();

    let list = List::new(items)
        .highlight_style(
            Style::default()
                .bg(theme::SELECTED)
                .add_modifier(Modifier::BOLD),
        )
        .scroll_padding(3);
    frame.render_stateful_widget(list, area, &mut app.list_state);
}

fn draw_detail(frame: &mut Frame, app: &TuiApp, idx: usize, area: Rect) {
    let f = &app.report.findings[idx];
    let sev_color = theme::severity(f.severity);
    let value = if app.show_unredacted && !f.raw_secret.is_empty() {
        f.raw_secret.as_str()
    } else {
        f.redacted_secret.as_str()
    };

    let status = match app.statuses[idx] {
        TriageStatus::Open => Span::raw(""),
        TriageStatus::Ignored => Span::styled("  ignored", fg(theme::DIM)),
        TriageStatus::Cleaned => Span::styled("  redacted", bold(theme::OK)),
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled(f.rule_id.clone(), bold(theme::TEXT)),
            Span::styled(
                format!("  {} · {}", f.severity.as_str(), f.category.as_str()),
                fg(sev_color),
            ),
            status,
        ]),
        Line::from(Span::styled(f.description.clone(), fg(theme::DIM))),
        Line::from(""),
        Line::from(Span::styled(value.to_string(), bold(theme::VALUE))),
        Line::from(""),
        Line::from(vec![
            Span::styled(f.path.clone(), fg(theme::TEXT)),
            Span::styled(format!(":{}:{}", f.line, f.column), fg(theme::DIM)),
        ]),
    ];
    if let Some(ref c) = f.commit {
        let short = &c.sha[..c.sha.len().min(10)];
        let date = c.date.get(..10).unwrap_or(&c.date);
        lines.push(Line::from(vec![
            Span::styled(short.to_string(), fg(theme::VALUE)),
            Span::styled(
                format!(" · {} · {} · {}", c.author, date, c.subject),
                fg(theme::DIM),
            ),
        ]));
    }
    lines.push(Line::from(Span::styled(
        format!("fp {} · entropy {:.2}", f.fingerprint, f.entropy),
        fg(theme::FAINT),
    )));
    lines.push(Line::from(""));

    let used = lines.len() as u16;
    let ctx_height = area.height.saturating_sub(used) as usize;
    lines.extend(context_lines(app, idx, ctx_height, area.width as usize));
    frame.render_widget(Paragraph::new(lines), area);
}

/// Source lines around the finding, every known value on them redacted unless
/// `u` is on. Falls back to the stored preview for archive / email / git findings.
fn context_lines(app: &TuiApp, idx: usize, height: usize, width: usize) -> Vec<Line<'static>> {
    let f = &app.report.findings[idx];
    let gutter = |n: usize, target: bool| {
        if target {
            Span::styled(format!("▌{n:>5}  "), bold(theme::ACCENT))
        } else {
            Span::styled(format!(" {n:>5}  "), fg(theme::FAINT))
        }
    };
    let clip = |s: String| -> String {
        let max = width.saturating_sub(8);
        if s.chars().count() > max {
            let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
            t.push('…');
            t
        } else {
            s
        }
    };

    let Some(content) = app.context_text(idx) else {
        let preview = if app.show_unredacted && !f.raw_secret.is_empty() {
            f.line_preview.replace(&f.redacted_secret, &f.raw_secret)
        } else {
            f.line_preview.clone()
        };
        return vec![Line::from(vec![
            gutter(f.line, true),
            Span::styled(clip(preview), fg(theme::TEXT)),
        ])];
    };

    let redactions = if app.show_unredacted {
        Vec::new()
    } else {
        app.redactions_for(&f.path)
    };
    let all: Vec<&str> = content.lines().collect();
    let target = f.line.saturating_sub(1);
    let half = height / 2;
    let start = target.saturating_sub(half);
    let end = (start + height).min(all.len());

    all[start.min(end)..end]
        .iter()
        .enumerate()
        .map(|(off, raw)| {
            let i = start + off;
            let mut text = raw.replace('\t', "    ");
            for (secret, red) in &redactions {
                if text.contains(secret) {
                    text = text.replace(secret, red);
                }
            }
            let is_target = i == target;
            let style = if is_target {
                fg(theme::TEXT)
            } else {
                fg(theme::DIM)
            };
            Line::from(vec![
                gutter(i + 1, is_target),
                Span::styled(clip(text), style),
            ])
        })
        .collect()
}

fn draw_footer(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let line = if app.mode == InputMode::Search {
        Line::from(vec![
            Span::styled(" / ", bold(theme::ACCENT)),
            Span::styled(app.search_query.clone(), fg(theme::TEXT)),
            Span::styled("▏", fg(theme::ACCENT)),
            Span::styled("   enter keep · esc clear", fg(theme::FAINT)),
        ])
    } else if !app.status_message.is_empty() {
        Line::from(vec![
            Span::styled(" ● ", fg(theme::ACCENT)),
            Span::styled(app.status_message.clone(), fg(theme::TEXT)),
        ])
    } else {
        let keys = [
            ("j/k", "move"),
            ("/", "search"),
            ("f", "severity"),
            ("c", "category"),
            ("i", "ignore"),
            ("r", "redact"),
            ("s", "save"),
            ("?", "help"),
            ("q", "quit"),
        ];
        let mut spans = vec![Span::raw(" ")];
        for (k, label) in keys {
            spans.push(Span::styled(k, bold(theme::DIM)));
            spans.push(Span::styled(format!(" {label}   "), fg(theme::FAINT)));
        }
        Line::from(spans)
    };
    frame.render_widget(Paragraph::new(line), area);
}

fn modal(frame: &mut Frame, width: u16, height: u16, border: Color, title: &str) -> Rect {
    let area = centered_rect_abs(width, height, frame.area());
    frame.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(fg(border))
        .title(Span::styled(format!(" {title} "), bold(border)))
        .padding(Padding::new(2, 2, 1, 0));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    inner
}

fn draw_confirm(frame: &mut Frame, app: &TuiApp) {
    let Some(idx) = app.selected_finding_index() else {
        return;
    };
    let f = &app.report.findings[idx];
    let inner = modal(
        frame,
        60,
        8,
        theme::severity(Severity::Critical),
        "redact on disk",
    );
    let replacement = match f.category {
        RuleCategory::Secret => "[REDACTED]",
        _ => f.redacted_secret.as_str(),
    };
    let lines = vec![
        Line::from(vec![
            Span::styled(f.path.clone(), fg(theme::TEXT)),
            Span::styled(format!(":{}", f.line), fg(theme::DIM)),
        ]),
        Line::from(vec![
            Span::styled(f.redacted_secret.clone(), fg(theme::VALUE)),
            Span::styled("  →  ", fg(theme::DIM)),
            Span::styled(replacement.to_string(), fg(theme::TEXT)),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("y", bold(theme::ACCENT)),
            Span::styled(" redact   ", fg(theme::DIM)),
            Span::styled("any key", bold(theme::DIM)),
            Span::styled(" cancel", fg(theme::DIM)),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_help(frame: &mut Frame) {
    let keys: &[(&str, &str)] = &[
        ("j k  ↑ ↓", "move"),
        ("d b  pgdn pgup", "page"),
        ("g G", "top / bottom"),
        ("/", "search path, rule, line"),
        ("f", "severity  all → crit → high+ → med+"),
        ("c", "category  all → secret → financial → pii"),
        ("u", "show / hide raw values"),
        ("i", "ignore  (accepted risk, fixture, false +)"),
        ("s", "save ignored to the baseline"),
        ("r", "redact the value in the file on disk"),
        ("e", "export this view to keyhound-report.json"),
        ("q  esc", "quit"),
    ];
    let inner = modal(frame, 66, keys.len() as u16 + 3, theme::ACCENT, "keys");
    let lines: Vec<Line> = keys
        .iter()
        .map(|(k, d)| {
            Line::from(vec![
                Span::styled(format!("{k:<16}"), bold(theme::TEXT)),
                Span::styled(*d, fg(theme::DIM)),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

fn centered_rect_abs(width: u16, height: u16, r: Rect) -> Rect {
    let w = width.min(r.width);
    let h = height.min(r.height);
    Rect {
        x: r.x + (r.width - w) / 2,
        y: r.y + (r.height - h) / 2,
        width: w,
        height: h,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CommitInfo, ScanStats};
    use ratatui::backend::TestBackend;

    fn finding(path: &str, line: usize, raw: &str, sev: Severity) -> Finding {
        Finding {
            rule_id: "github-pat".into(),
            category: RuleCategory::Secret,
            description: "GitHub Personal / OAuth / App Token".into(),
            severity: sev,
            path: path.into(),
            line,
            column: 3,
            secret: crate::model::redact_secret(raw),
            redacted_secret: crate::model::redact_secret(raw),
            raw_secret: raw.into(),
            line_preview: format!("t={}", crate::model::redact_secret(raw)),
            entropy: 4.8,
            fingerprint: "0123456789abcdef".into(),
            commit: None,
        }
    }

    fn render(app: &mut TuiApp, w: u16, h: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| draw_ui(f, app)).unwrap();
        let buf = term.backend().buffer().clone();
        (0..h)
            .map(|y| {
                (0..w)
                    .map(|x| buf[(x, y)].symbol().to_string())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn test_source_pane_redacts_every_known_value() {
        let dir = tempfile::tempdir().unwrap();
        let a = "ghp_AAAAbbbbCCCCddddEEEEffffGGGGhhhh1234"; // gitleaks:allow (test fixture)
        let b = "ghp_ZZZZyyyyXXXXwwwwVVVVuuuuTTTTssss9876"; // gitleaks:allow (test fixture)
        fs::write(dir.path().join("k.env"), format!("x=1\nt={a}\nu={b}\n")).unwrap();
        let report = ScanReport {
            stats: ScanStats::default(),
            findings: vec![
                finding("k.env", 2, a, Severity::Critical),
                finding("k.env", 3, b, Severity::High),
            ],
        };
        let mut app = TuiApp::new(report, dir.path().to_path_buf());
        for (w, h) in [(140, 30), (80, 30)] {
            let screen = render(&mut app, w, h);
            assert!(
                !screen.contains(a) && !screen.contains(b),
                "leak at {w}x{h}:\n{screen}"
            );
            assert!(screen.contains("keyhound"));
        }
        app.show_unredacted = true;
        assert!(render(&mut app, 140, 30).contains(b));
    }

    #[test]
    fn test_renders_git_and_empty_states() {
        let mut f = finding(
            "a.env",
            1,
            "ghp_AAAAbbbbCCCCddddEEEEffffGGGGhhhh1234", // gitleaks:allow (test fixture)
            Severity::Low,
        );
        f.commit = Some(CommitInfo {
            sha: "abcdef0123456789".into(),
            author: "dev".into(),
            date: "2025-01-02T03:04:05Z".into(),
            subject: "add key".into(),
        });
        let mut app = TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings: vec![f],
            },
            PathBuf::from("."),
        );
        let screen = render(&mut app, 120, 24);
        assert!(
            screen.contains("abcdef0123") && screen.contains("2025-01-02"),
            "{screen}"
        );

        let mut empty = TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings: vec![],
            },
            PathBuf::from("."),
        );
        assert!(render(&mut empty, 80, 20).contains("nothing to triage"));
        // Tiny terminals must not panic.
        render(&mut app, 10, 4);
        empty.mode = InputMode::Help;
        render(&mut empty, 20, 5);
    }
}

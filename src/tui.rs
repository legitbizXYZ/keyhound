use crate::filter::decode_text;
use crate::model::{
    write_file_atomic, write_file_atomic_private, Baseline, CommitInfo, Finding, RuleCategory,
    ScanProgress, ScanReport, Severity,
};
use crate::output::{human_size, is_terminal_control};
use crate::preview::{find_copies, merge_redactions, Redaction};
use crate::rules::{is_keyword_rule, RuleSpec};
use crate::scanner::{map_norm_to_orig, normalize_with_map};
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
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Padding, Paragraph, Scrollbar,
    ScrollbarOrientation, ScrollbarState,
};
use ratatui::{Frame, Terminal};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Files larger than this are not loaded to be shown or edited: a finding may point
/// into a multi-GB mailbox.
const MAX_LOAD: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriageStatus {
    Open,
    Ignored,
    Cleaned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TriageFilter {
    #[default]
    All,
    OpenOnly,
    TriagedOnly,
}

impl TriageFilter {
    fn label(self) -> &'static str {
        match self {
            TriageFilter::All => "all",
            TriageFilter::OpenOnly => "open",
            TriageFilter::TriagedOnly => "triaged",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortOrder {
    #[default]
    Severity,
    Path,
    Rule,
}

impl SortOrder {
    fn label(self) -> &'static str {
        match self {
            SortOrder::Severity => "severity",
            SortOrder::Path => "path",
            SortOrder::Rule => "rule",
        }
    }
}

pub const PROMO_URL: &str = "https://research.legitbiz.xyz";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuScanMode {
    Files,
    GitHistory,
    GitStaged,
}

/// Parameters for launching a scan from the TUI menu (or rescanning).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuScanRequest {
    pub paths: Vec<PathBuf>,
    pub mode: MenuScanMode,
    pub include_pii: bool,
    pub only_pii: bool,
    pub scan_archives: bool,
    pub scan_mail: bool,
    pub include_ignored: bool,
    pub redact: bool,
}

impl Default for MenuScanRequest {
    fn default() -> Self {
        Self {
            paths: vec![PathBuf::from(".")],
            mode: MenuScanMode::Files,
            include_pii: true,
            only_pii: false,
            scan_archives: true,
            scan_mail: true,
            include_ignored: false,
            redact: false,
        }
    }
}

/// Result returned by a scan invoked from the TUI launch menu.
pub struct MenuScanOutcome {
    pub report: ScanReport,
    pub root_path: PathBuf,
    pub baseline_path: PathBuf,
    pub accepted: HashSet<String>,
    pub fingerprint_aliases: HashMap<String, Vec<String>>,
    pub hidden_values: crate::scanner::HiddenValues,
    pub hidden_sensitive_files: HashSet<String>,
    pub staged: bool,
    pub rules: Vec<RuleSpec>,
}

/// Refreshed scan state returned when pressing `R` in triage.
pub struct RescanOutcome {
    pub report: ScanReport,
    pub fingerprint_aliases: HashMap<String, Vec<String>>,
    pub hidden_values: crate::scanner::HiddenValues,
    pub hidden_sensitive_files: HashSet<String>,
}

impl From<MenuScanOutcome> for RescanOutcome {
    fn from(o: MenuScanOutcome) -> Self {
        Self {
            report: o.report,
            fingerprint_aliases: o.fingerprint_aliases,
            hidden_values: o.hidden_values,
            hidden_sensitive_files: o.hidden_sensitive_files,
        }
    }
}

/// A curated high-value directory or file where secrets/PII commonly live.
#[derive(Debug, Clone)]
pub struct TargetPreset {
    pub label: String,
    pub path: PathBuf,
    pub hint: &'static str,
    pub exists: bool,
    pub selected: bool,
    pub force_include_ignored: bool,
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Expands a leading `~` or `~/` using the current user's home directory.
pub fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(h) = home_dir() {
            return h;
        }
    } else if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
        if let Some(h) = home_dir() {
            return h.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

/// Builds the OS-aware list of high-value directories and credential stores
/// that `keyhound` is designed to audit.
pub fn discover_target_presets() -> Vec<TargetPreset> {
    let mut presets = Vec::new();
    let mut add = |label: String, path: PathBuf, hint: &'static str, force_ignored: bool| {
        let exists = path.exists();
        presets.push(TargetPreset {
            label,
            path,
            hint,
            exists,
            selected: false,
            force_include_ignored: force_ignored,
        });
    };

    if let Some(home) = home_dir() {
        add("~/.ssh".into(), home.join(".ssh"), "SSH private keys & configs", true);
        add("~/.aws".into(), home.join(".aws"), "AWS credentials & SSO profiles", true);
        add("~/.config".into(), home.join(".config"), "CLI & app tokens (gh, gcloud, stripe…)", true);
        add("~/.kube".into(), home.join(".kube"), "Kubernetes cluster credentials", true);
        add("~/.docker".into(), home.join(".docker"), "Docker registry auth configs", true);
        add("~/Downloads".into(), home.join("Downloads"), "password exports, keys, archives, .eml", true);
        add("~/Desktop".into(), home.join("Desktop"), "ad-hoc .env, keys, seed phrases", true);
        add("~/Documents".into(), home.join("Documents"), "backups, notes, financial & PII docs", true);
        if cfg!(target_os = "macos") {
            add(
                "~/Library/Mail".into(),
                home.join("Library/Mail"),
                "Apple Mail mailboxes & attachments",
                true,
            );
        } else {
            add("~/Mail".into(), home.join("Mail"), "local mailboxes & attachments", true);
        }
        let zsh_hist = home.join(".zsh_history");
        if zsh_hist.exists() {
            add("~/.zsh_history".into(), zsh_hist, "leaked CLI tokens & export lines", true);
        }
        let bash_hist = home.join(".bash_history");
        if bash_hist.exists() {
            add("~/.bash_history".into(), bash_hist, "leaked CLI tokens & export lines", true);
        }
        for (label, rel, hint) in [
            ("~/.netrc", ".netrc", "plaintext FTP/HTTP/git login passwords"),
            ("~/.git-credentials", ".git-credentials", "stored git HTTPS tokens & passwords"),
            ("~/.npmrc", ".npmrc", "npm registry auth tokens"),
            ("~/.pypirc", ".pypirc", "PyPI upload tokens & passwords"),
        ] {
            let p = home.join(rel);
            if p.exists() {
                add(label.into(), p, hint, true);
            }
        }
    }
    #[cfg(unix)]
    {
        add(
            "/etc".into(),
            PathBuf::from("/etc"),
            "system configs, service creds, TLS keys",
            true,
        );
        for (label, path_str, hint) in [
            ("/var/www", "/var/www", "web roots, wp-config.php, .env, .htpasswd"),
            ("/srv/www", "/srv/www", "web roots & app configs"),
            ("/opt", "/opt", "third-party app configs & service creds"),
        ] {
            // On macOS /opt holds Homebrew and similar package trees, not service configs.
            if cfg!(target_os = "macos") && path_str == "/opt" {
                continue;
            }
            let p = PathBuf::from(path_str);
            if p.exists() {
                add(label.into(), p, hint, true);
            }
        }
    }
    add(".".into(), PathBuf::from("."), "current working directory", false);
    presets
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MenuFocus {
    Actions,
    Targets,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputMode {
    Menu,
    MenuEditPath,
    Rules,
    Normal,
    View,
    Search,
    ConfirmRedact,
    ConfirmBulkIgnore,
    ConfirmQuit,
    Unscanned,
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyAction {
    Continue,
    Quit,
    OpenEditor(PathBuf, usize),
    Rescan,
    StartScan(MenuScanRequest),
    Copy { text: String, what: &'static str },
}

/// Snapshot of triage state for single-key undo (`z`).
struct UndoEntry {
    statuses: Vec<TriageStatus>,
    removed: HashSet<String>,
    unsaved_baseline: bool,
    selected_idx: Option<usize>,
    label: String,
}

const MAX_UNDO: usize = 64;

pub const DEFAULT_BASELINE_FILE: &str = "keyhound-baseline.json";

/// Why a keyword hit cannot be redacted in place: its match is the search term.
const KEYWORD_NOT_A_VALUE: &str =
    "keyword match · the term is not a value to redact · v opens the file to edit it";
const DEFAULT_EXPORT_FILE: &str = "keyhound-report.json";

/// True for file-level signature rules (private key files, plaintext password
/// exports, crypto wallets, GCP service-account JSON) whose match is a header
/// rather than an inline token safe to line-redact or display raw context for.
pub fn is_whole_file_secret(finding: &Finding) -> bool {
    finding.signature_only
        || matches!(
            finding.rule_id.as_str(),
            "private-key-pem"
                | "putty-private-key"
                | "password-export-csv"
                | "password-export-json"
                | "eth-keystore-json"
                | "metamask-vault"
                | "gcp-service-account-json"
        )
}

/// A filesystem scan of several targets, whose finding paths are relative to the
/// working directory rather than to one target.
fn is_multi_target(req: &MenuScanRequest) -> bool {
    req.mode == MenuScanMode::Files && req.paths.len() > 1
}

/// Resolves the directory where project-local files (`keyhound-baseline.json`,
/// `keyhound-report.json`) belong for a scanned target path.
pub fn target_base_dir(root_path: &Path) -> PathBuf {
    if root_path.is_file() {
        root_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    } else {
        root_path.to_path_buf()
    }
}

pub struct TuiApp {
    pub report: ScanReport,
    pub root_path: PathBuf,
    pub statuses: Vec<TriageStatus>,
    pub filtered_indices: Vec<usize>,
    pub list_state: ListState,
    pub severity_filter: Option<Severity>,
    pub category_filter: Option<RuleCategory>,
    pub triage_filter: TriageFilter,
    pub sort_order: SortOrder,
    pub search_query: String,
    pub show_unredacted: bool,
    /// One-shot message shown in the footer until the next key press.
    pub status_message: String,
    /// Where `s` writes the baseline (the `--baseline` file when one was given).
    pub baseline_path: PathBuf,
    /// Fingerprints from the loaded baseline; preserved when saving.
    pub existing_baseline: HashSet<String>,
    /// Fingerprints explicitly un-ignored (or redacted) here: the only ones a save
    /// may remove from the baseline.
    removed: HashSet<String>,
    /// Legacy/alternate baseline fingerprints that map to each finding's fingerprint.
    fingerprint_aliases: HashMap<String, Vec<String>>,
    /// Values suppressed by allowlists or config rules, still masked in the source pane.
    hidden_values: HashMap<String, Vec<(String, String)>>,
    /// Paths containing suppressed whole-file sensitive findings, kept hidden when masked.
    hidden_sensitive_files: HashSet<String>,
    /// Findings come from the git index, which in-place redaction does not touch.
    staged: bool,
    /// True when the ignored set has changed since launch or the last save.
    pub unsaved_baseline: bool,
    mode: InputMode,
    /// Where modals (`ConfirmRedact`, `Help`, `Unscanned`) return when closed.
    return_mode: InputMode,
    /// Scan queued behind `ConfirmQuit` when leaving unsaved baseline edits.
    pending_scan: Option<MenuScanRequest>,
    /// Cached contents of the file shown in the source pane.
    context_cache: Option<(PathBuf, Option<String>)>,
    /// The full-screen view, laid out on first draw.
    view: Option<View>,
    /// Rows the view showed last time it was drawn.
    view_height: usize,
    /// Scroll offset in the "not scanned" modal.
    unscanned_scroll: usize,
    /// Undo stack for non-destructive triage actions (`i`, `I`).
    undo_stack: Vec<UndoEntry>,
    /// Launch menu state: current options, focus, selected action, and high-value targets.
    menu_req: MenuScanRequest,
    menu_action: usize,
    menu_focus: MenuFocus,
    menu_presets: Vec<TargetPreset>,
    menu_preset_sel: usize,
    menu_path_buf: String,
    /// Whether a scan has been loaded into this session (enables Resume from Menu).
    has_scan: bool,
    /// The loaded scan had several targets: `root_path` is only a label ("2 targets")
    /// and relative finding paths start at the working directory.
    multi_target: bool,
    /// Active detection rules for the in-TUI rules browser.
    rules: Vec<RuleSpec>,
    rules_scroll: usize,
    /// Scroll offset in the Help & Workflows modal.
    help_scroll: usize,
}

/// A finding shown full screen, wrapped to the terminal width.
struct View {
    idx: usize,
    width: u16,
    shown: bool,
    rows: Vec<ViewRow>,
    top: usize,
}

struct ViewRow {
    /// Line number, on the first row of a numbered line.
    number: Option<usize>,
    text: String,
    /// Character ranges holding values.
    marks: Vec<(usize, usize)>,
    target: bool,
}

impl TuiApp {
    pub fn new(report: ScanReport, root_path: PathBuf) -> Self {
        let n = report.findings.len();
        let baseline_path = target_base_dir(&root_path).join(DEFAULT_BASELINE_FILE);
        let menu_path_buf = root_path.display().to_string();
        let menu_req = MenuScanRequest {
            paths: vec![root_path.clone()],
            ..MenuScanRequest::default()
        };
        let mut app = Self {
            report,
            root_path,
            statuses: vec![TriageStatus::Open; n],
            filtered_indices: (0..n).collect(),
            list_state: ListState::default(),
            severity_filter: None,
            category_filter: None,
            triage_filter: TriageFilter::All,
            sort_order: SortOrder::Severity,
            search_query: String::new(),
            show_unredacted: false,
            status_message: String::new(),
            baseline_path,
            existing_baseline: HashSet::new(),
            removed: HashSet::new(),
            fingerprint_aliases: HashMap::new(),
            hidden_values: HashMap::new(),
            hidden_sensitive_files: HashSet::new(),
            staged: false,
            unsaved_baseline: false,
            mode: InputMode::Normal,
            return_mode: InputMode::Normal,
            pending_scan: None,
            context_cache: None,
            view: None,
            view_height: 0,
            unscanned_scroll: 0,
            undo_stack: Vec::new(),
            menu_req,
            menu_action: 0,
            menu_focus: MenuFocus::Actions,
            menu_presets: discover_target_presets(),
            menu_preset_sel: 0,
            menu_path_buf,
            has_scan: true,
            multi_target: false,
            rules: Vec::new(),
            rules_scroll: 0,
            help_scroll: 0,
        };
        if !app.filtered_indices.is_empty() {
            app.list_state.select(Some(0));
        }
        app
    }

    /// Configures where the baseline is saved and which fingerprints it already
    /// holds. Findings it accepts start out ignored, hidden behind the `open` filter
    /// as long as something else is left to triage.
    pub fn with_baseline(mut self, path: Option<PathBuf>, existing: HashSet<String>) -> Self {
        if let Some(p) = path {
            self.baseline_path = p;
        }
        self.existing_baseline = existing;
        for (f, st) in self.report.findings.iter().zip(&mut self.statuses) {
            if self.existing_baseline.contains(&f.fingerprint) {
                *st = TriageStatus::Ignored;
            }
        }
        let open = self.open_count(Severity::Low);
        if open > 0 && open < self.statuses.len() {
            self.triage_filter = TriageFilter::OpenOnly;
        }
        self.recompute_filter();
        self
    }

    pub fn with_staged(mut self, staged: bool) -> Self {
        self.staged = staged;
        self
    }

    pub fn with_fingerprint_aliases(
        mut self,
        aliases: HashMap<String, Vec<String>>,
    ) -> Self {
        self.fingerprint_aliases = aliases;
        self
    }

    pub fn with_hidden_context(
        mut self,
        hidden_values: HashMap<String, Vec<(String, String)>>,
        hidden_sensitive_files: HashSet<String>,
    ) -> Self {
        self.hidden_values = hidden_values;
        self.hidden_sensitive_files = hidden_sensitive_files;
        self
    }

    /// Starts with only findings of at least `min` shown.
    pub fn with_min_severity(mut self, min: Severity) -> Self {
        self.severity_filter = (min > Severity::Low).then_some(min);
        self.recompute_filter();
        self
    }

    /// Configures the launch menu state (target, scan toggles, active rules) and
    /// optionally opens the TUI directly on the launch menu.
    pub fn with_menu(
        mut self,
        req: MenuScanRequest,
        rules: Vec<RuleSpec>,
        start_in_menu: bool,
    ) -> Self {
        self.menu_action = match req.mode {
            MenuScanMode::Files => 0,
            MenuScanMode::GitHistory => 2,
            MenuScanMode::GitStaged => 3,
        };
        self.menu_path_buf = req
            .paths
            .first()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| ".".into());
        self.show_unredacted = !req.redact;
        self.multi_target = is_multi_target(&req);
        self.menu_req = req;
        self.rules = rules;
        if start_in_menu {
            self.mode = InputMode::Menu;
            self.has_scan = false;
        }
        self
    }

    /// Loads a freshly completed scan (launched from the menu) into the triage dashboard.
    pub fn load_scan_outcome(&mut self, outcome: MenuScanOutcome, req: MenuScanRequest) {
        let n = outcome.report.findings.len();
        self.report = outcome.report;
        self.root_path = outcome.root_path;
        self.baseline_path = outcome.baseline_path;
        self.existing_baseline = outcome.accepted;
        self.fingerprint_aliases = outcome.fingerprint_aliases;
        self.hidden_values = outcome.hidden_values;
        self.hidden_sensitive_files = outcome.hidden_sensitive_files;
        self.removed.clear();
        self.staged = outcome.staged;
        self.unsaved_baseline = false;
        self.pending_scan = None;
        self.statuses = vec![TriageStatus::Open; n];
        for (f, st) in self.report.findings.iter().zip(&mut self.statuses) {
            if self.existing_baseline.contains(&f.fingerprint) {
                *st = TriageStatus::Ignored;
            }
        }
        let open = self.open_count(Severity::Low);
        self.triage_filter = if open > 0 && open < self.statuses.len() {
            TriageFilter::OpenOnly
        } else {
            TriageFilter::All
        };
        self.search_query.clear();
        self.context_cache = None;
        self.view = None;
        self.undo_stack.clear();
        let prev_include_ignored = self.menu_req.include_ignored;
        self.show_unredacted = !req.redact;
        self.multi_target = is_multi_target(&req);
        self.menu_req = req;
        self.menu_req.include_ignored = prev_include_ignored;
        if !outcome.rules.is_empty() {
            self.rules = outcome.rules;
        }
        self.has_scan = true;
        self.mode = InputMode::Normal;
        self.recompute_filter();
        if let Some(u) = self.report.stats.unscanned.first() {
            let count = self.report.stats.unscanned.len();
            self.status_message = format!(
                "{count} not scanned, e.g. {} ({}) · U lists all",
                u.path, u.reason
            );
        } else if n == 0 {
            self.status_message = "scan complete · no findings · m menu".into();
        } else {
            self.status_message = format!(
                "scan complete · {} finding{}",
                n,
                if n == 1 { "" } else { "s" }
            );
        }
    }

    /// Findings of at least `min` severity that are neither ignored nor redacted.
    pub fn open_count(&self, min: Severity) -> usize {
        self.report
            .findings
            .iter()
            .zip(&self.statuses)
            .filter(|(f, st)| **st == TriageStatus::Open && f.severity >= min)
            .count()
    }

    /// Swaps in the results of a fresh scan. Ignored findings stay ignored, fixed
    /// ones disappear, and the selection stays on the same finding when it survives.
    pub fn replace_report(&mut self, report: ScanReport) {
        let ignored: HashSet<String> = self.fingerprints_with(TriageStatus::Ignored);
        let selected = self
            .selected_finding_index()
            .map(|i| self.report.findings[i].fingerprint.clone());
        self.statuses = report
            .findings
            .iter()
            .map(|f| {
                let accepted = self.existing_baseline.contains(&f.fingerprint)
                    && !self.removed.contains(&f.fingerprint);
                if accepted || ignored.contains(&f.fingerprint) {
                    TriageStatus::Ignored
                } else {
                    TriageStatus::Open
                }
            })
            .collect();
        self.report = report;
        self.context_cache = None;
        self.view = None;
        self.undo_stack.clear();
        let pos = self.list_state.selected();
        self.filtered_indices.clear();
        self.recompute_filter();
        if !self.filtered_indices.is_empty() {
            let same = selected.and_then(|fp| {
                self.filtered_indices
                    .iter()
                    .position(|&i| self.report.findings[i].fingerprint == fp)
            });
            let fallback = pos.unwrap_or(0).min(self.filtered_indices.len() - 1);
            self.list_state.select(Some(same.unwrap_or(fallback)));
        }
    }

    fn fingerprints_with(&self, status: TriageStatus) -> HashSet<String> {
        self.report
            .findings
            .iter()
            .zip(&self.statuses)
            .filter(|(_, st)| **st == status)
            .map(|(f, _)| f.fingerprint.clone())
            .collect()
    }

    fn mark_removed(&mut self, fp: &str) {
        self.removed.insert(fp.to_string());
        if let Some(aliases) = self.fingerprint_aliases.get(fp) {
            for alias in aliases {
                self.removed.insert(alias.clone());
            }
        }
    }

    fn unmark_removed(&mut self, fp: &str) {
        self.removed.remove(fp);
        if let Some(aliases) = self.fingerprint_aliases.get(fp) {
            for alias in aliases {
                self.removed.remove(alias);
            }
        }
    }

    /// Marks finding `i` as redacted, dropping it from the baseline if it was in it.
    fn mark_cleaned(&mut self, i: usize) {
        if self.statuses[i] == TriageStatus::Ignored {
            self.unsaved_baseline = true;
            let fp = self.report.findings[i].fingerprint.clone();
            self.mark_removed(&fp);
        }
        self.statuses[i] = TriageStatus::Cleaned;
    }

    /// Sets the status of every finding sharing finding `idx`'s fingerprint: the
    /// baseline cannot tell them apart. Returns how many changed.
    fn set_ignored(&mut self, idx: usize, ignored: bool) -> usize {
        let (from, to) = if ignored {
            (TriageStatus::Open, TriageStatus::Ignored)
        } else {
            (TriageStatus::Ignored, TriageStatus::Open)
        };
        let fp = self.report.findings[idx].fingerprint.clone();
        let mut n = 0;
        for (f, st) in self.report.findings.iter().zip(&mut self.statuses) {
            if f.fingerprint == fp && *st == from {
                *st = to;
                n += 1;
            }
        }
        if ignored {
            self.unmark_removed(&fp);
        } else {
            self.mark_removed(&fp);
        }
        self.unsaved_baseline = true;
        n
    }

    fn push_undo(&mut self, label: impl Into<String>) {
        if self.undo_stack.len() >= MAX_UNDO {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(UndoEntry {
            statuses: self.statuses.clone(),
            removed: self.removed.clone(),
            unsaved_baseline: self.unsaved_baseline,
            selected_idx: self.selected_finding_index(),
            label: label.into(),
        });
    }

    /// Reverts the last non-destructive triage action (`i` or `I`).
    pub fn undo_last(&mut self) -> bool {
        let Some(entry) = self.undo_stack.pop() else {
            self.status_message = "nothing to undo".into();
            return false;
        };
        self.statuses = entry.statuses;
        self.removed = entry.removed;
        self.unsaved_baseline = entry.unsaved_baseline;
        self.view = None;
        self.recompute_filter();
        if let Some(target_idx) = entry.selected_idx {
            if let Some(pos) = self.filtered_indices.iter().position(|&i| i == target_idx) {
                self.list_state.select(Some(pos));
            }
        }
        self.status_message = format!("undid {}", entry.label);
        true
    }

    /// Moves to the next open finding below the selection, if there is one.
    fn advance_to_next_open(&mut self) {
        let cur = self.list_state.selected().unwrap_or(0);
        let next = (cur + 1..self.filtered_indices.len())
            .find(|&p| self.statuses[self.filtered_indices[p]] == TriageStatus::Open);
        if let Some(p) = next {
            self.list_state.select(Some(p));
        }
    }

    /// Loads (once per file) the on-disk source backing finding `idx`.
    fn load_context(&mut self, idx: usize) {
        let Some(disk_path) = self.resolve_disk_path(&self.report.findings[idx]) else {
            return;
        };
        if matches!(&self.context_cache, Some((p, _)) if *p == disk_path) {
            return;
        }
        let content = read_text(&disk_path);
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
        let prev_selected_finding = self.selected_finding_index();
        let q = self.search_query.to_lowercase();
        self.filtered_indices = self
            .report
            .findings
            .iter()
            .enumerate()
            .filter(|(i, f)| {
                if self.severity_filter.is_some_and(|min| f.severity < min) {
                    return false;
                }
                if self.category_filter.is_some_and(|cat| f.category != cat) {
                    return false;
                }
                match self.triage_filter {
                    TriageFilter::All => {}
                    TriageFilter::OpenOnly => {
                        if self.statuses[*i] != TriageStatus::Open {
                            return false;
                        }
                    }
                    TriageFilter::TriagedOnly => {
                        if self.statuses[*i] == TriageStatus::Open {
                            return false;
                        }
                    }
                }
                if q.is_empty() {
                    return true;
                }
                let commit = f
                    .commit
                    .as_ref()
                    .map(|c| {
                        let subject = subject_of(c, self.show_unredacted);
                        format!("{} {} {subject}", c.sha, c.author)
                    })
                    .unwrap_or_default();
                // Search what is on screen: plaintext only while it is shown.
                let content = f.raw_content.as_deref().unwrap_or_default();
                let values = if self.show_unredacted {
                    [f.raw_preview.as_str(), f.raw_secret.as_str(), content]
                } else {
                    [f.line_preview.as_str(), f.redacted_secret.as_str(), ""]
                };
                let found = [f.path.as_str(), &f.rule_id, &f.description, &commit]
                    .into_iter()
                    .chain(values)
                    .any(|s| s.to_lowercase().contains(&q));
                found
            })
            .map(|(i, _)| i)
            .collect();

        let findings = &self.report.findings;
        match self.sort_order {
            SortOrder::Severity => self.filtered_indices.sort_by(|&a, &b| {
                let (fa, fb) = (&findings[a], &findings[b]);
                fb.severity
                    .cmp(&fa.severity)
                    .then_with(|| fa.path.cmp(&fb.path))
                    .then_with(|| fa.line.cmp(&fb.line))
                    .then_with(|| fa.column.cmp(&fb.column))
                    .then_with(|| fa.rule_id.cmp(&fb.rule_id))
            }),
            SortOrder::Path => self.filtered_indices.sort_by(|&a, &b| {
                let (fa, fb) = (&findings[a], &findings[b]);
                fa.path
                    .cmp(&fb.path)
                    .then_with(|| fa.line.cmp(&fb.line))
                    .then_with(|| fa.column.cmp(&fb.column))
                    .then_with(|| fb.severity.cmp(&fa.severity))
                    .then_with(|| fa.rule_id.cmp(&fb.rule_id))
            }),
            SortOrder::Rule => self.filtered_indices.sort_by(|&a, &b| {
                let (fa, fb) = (&findings[a], &findings[b]);
                fa.rule_id
                    .cmp(&fb.rule_id)
                    .then_with(|| fb.severity.cmp(&fa.severity))
                    .then_with(|| fa.path.cmp(&fb.path))
                    .then_with(|| fa.line.cmp(&fb.line))
            }),
        }

        if self.filtered_indices.is_empty() {
            self.list_state.select(None);
        } else if let Some(prev_idx) = prev_selected_finding {
            if let Some(new_pos) = self.filtered_indices.iter().position(|&i| i == prev_idx) {
                self.list_state.select(Some(new_pos));
            } else {
                let cur = self.list_state.selected().unwrap_or(0);
                self.list_state
                    .select(Some(cur.min(self.filtered_indices.len() - 1)));
            }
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

    pub fn cycle_triage_filter(&mut self) {
        self.triage_filter = match self.triage_filter {
            TriageFilter::All => TriageFilter::OpenOnly,
            TriageFilter::OpenOnly => TriageFilter::TriagedOnly,
            TriageFilter::TriagedOnly => TriageFilter::All,
        };
        self.recompute_filter();
    }

    pub fn cycle_sort_order(&mut self) {
        self.sort_order = match self.sort_order {
            SortOrder::Severity => SortOrder::Path,
            SortOrder::Path => SortOrder::Rule,
            SortOrder::Rule => SortOrder::Severity,
        };
        self.recompute_filter();
        self.status_message = format!("sorted by {}", self.sort_order.label());
    }

    pub fn toggle_ignore_selected(&mut self) {
        let Some(idx) = self.selected_finding_index() else {
            return;
        };
        match self.statuses[idx] {
            TriageStatus::Cleaned => self.status_message = "already redacted".into(),
            TriageStatus::Ignored => {
                self.push_undo("unignore");
                self.set_ignored(idx, false);
                self.status_message = "unignored · s saves baseline · z undo".into();
                if self.triage_filter != TriageFilter::All {
                    self.recompute_filter();
                }
            }
            TriageStatus::Open => {
                self.push_undo("ignore");
                let also = match self.set_ignored(idx, true) {
                    0 | 1 => String::new(),
                    n => format!(" (+{} same value in this file)", n - 1),
                };
                self.status_message =
                    format!("ignored{also} · s saves to {}", self.baseline_path.display());
                if self.triage_filter != TriageFilter::All {
                    self.recompute_filter();
                }
            }
        }
    }

    /// Counts open findings currently visible under the active filter.
    pub fn filtered_open_count(&self) -> usize {
        self.filtered_indices
            .iter()
            .filter(|&&i| self.statuses[i] == TriageStatus::Open)
            .count()
    }

    /// Marks every open finding in the current filtered view as ignored (or, if
    /// none are open and some are ignored, unignores them). Returns the count
    /// changed.
    pub fn bulk_toggle_ignore_filtered(&mut self) -> usize {
        let open: Vec<usize> = self
            .filtered_indices
            .iter()
            .copied()
            .filter(|&i| self.statuses[i] == TriageStatus::Open)
            .collect();
        if !open.is_empty() {
            let n = open.len();
            self.push_undo(format!(
                "bulk ignore ({n} finding{})",
                if n == 1 { "" } else { "s" }
            ));
            for &i in &open {
                self.set_ignored(i, true);
            }
            self.status_message = format!(
                "ignored {n} finding{} · s saves to {} · z undo",
                if n == 1 { "" } else { "s" },
                self.baseline_path.display()
            );
            if self.triage_filter != TriageFilter::All {
                self.recompute_filter();
            }
            return n;
        }
        let ignored: Vec<usize> = self
            .filtered_indices
            .iter()
            .copied()
            .filter(|&i| self.statuses[i] == TriageStatus::Ignored)
            .collect();
        if !ignored.is_empty() {
            let n = ignored.len();
            self.push_undo(format!(
                "bulk unignore ({n} finding{})",
                if n == 1 { "" } else { "s" }
            ));
            for &i in &ignored {
                self.set_ignored(i, false);
            }
            self.status_message = format!(
                "unignored {n} finding{} · s saves baseline · z undo",
                if n == 1 { "" } else { "s" }
            );
            if self.triage_filter != TriageFilter::All {
                self.recompute_filter();
            }
            return n;
        }
        0
    }

    /// Where project files such as the exported report go.
    fn project_dir(&self) -> PathBuf {
        if self.multi_target {
            PathBuf::from(".")
        } else {
            target_base_dir(&self.root_path)
        }
    }

    pub fn resolve_disk_path(&self, finding: &Finding) -> Option<PathBuf> {
        if finding.commit.is_some() || finding.path.contains("::") {
            return None;
        }
        let p = Path::new(&finding.path);
        if p.is_absolute() || self.multi_target {
            Some(p.to_path_buf())
        } else if self.root_path.is_file() {
            Some(self.root_path.clone())
        } else {
            Some(self.root_path.join(p))
        }
    }

    /// Replaces the matched secret/PII on the target line (or multi-line seed
    /// phrase span) on disk with a safe redacted token. Refuses whole-file
    /// signature findings (private keys, wallets, password exports) so we never
    /// corrupt a file while leaving its secret payload intact.
    pub fn redact_selected_in_place(&mut self) -> Result<()> {
        let Some(idx) = self.selected_finding_index() else {
            bail!("no finding selected");
        };
        if self.statuses[idx] == TriageStatus::Cleaned {
            bail!("already cleaned");
        }
        let finding = &self.report.findings[idx];
        if is_whole_file_secret(finding) {
            bail!(
                "whole-file secret ({}) — delete or encrypt the file instead of redacting one line",
                finding.rule_id
            );
        }
        if is_keyword_rule(&finding.rule_id, &finding.description) {
            bail!("{KEYWORD_NOT_A_VALUE}");
        }
        if crate::mail::is_mail_path(Path::new(&finding.path)) {
            bail!("cannot edit email files in place — rotate the secret or open in an editor");
        }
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
        let (line_num, raw_secret, path_display, rule_id) = (
            finding.line,
            finding.raw_secret.clone(),
            finding.path.clone(),
            finding.rule_id.clone(),
        );

        // Only whole-buffer matches contain whitespace that may be line breaks on disk.
        let allow_multiline = rule_id == "crypto-seed-phrase" || raw_secret.contains(' ');
        let removed_lines =
            redact_in_file(&disk_path, line_num, &raw_secret, &replacement, allow_multiline)?;
        self.context_cache = None;
        self.view = None;
        self.undo_stack.clear();

        // A multi-line value collapses to one line: keep later findings in this file
        // pointing at the right lines.
        for f in &mut self.report.findings {
            if f.path == path_display && f.commit.is_none() && f.line > line_num {
                f.line = f.line.saturating_sub(removed_lines).max(line_num);
            }
        }
        // Resolve this finding and every other one on the line whose value is gone
        // with it (the same token under another rule, or nested in a larger match).
        let new_text = read_text(&disk_path);
        let new_line = new_text
            .as_deref()
            .and_then(|t| t.lines().nth(line_num.saturating_sub(1)));
        let mut new_norm: Option<String> = None;
        for i in 0..self.report.findings.len() {
            let f = &self.report.findings[i];
            let sibling_gone = if i != idx
                && f.path == path_display
                && f.commit.is_none()
                && f.line == line_num
                && !f.raw_secret.is_empty()
                && !is_whole_file_secret(f)
            {
                match new_text.as_deref() {
                    Some(text) if f.rule_id == "crypto-seed-phrase" || f.raw_secret.contains(' ') => {
                        let norm = new_norm.get_or_insert_with(|| normalize_with_map(text).0);
                        !new_line.unwrap_or_default().contains(&f.raw_secret)
                            && !norm.contains(&f.raw_secret)
                    }
                    Some(_) => !new_line.unwrap_or_default().contains(&f.raw_secret),
                    None => false,
                }
            } else {
                false
            };
            if (i != idx && !sibling_gone) || self.statuses[i] == TriageStatus::Cleaned {
                continue;
            }
            self.mark_cleaned(i);
            let f = &mut self.report.findings[i];
            if !f.redacted_secret.is_empty() {
                f.line_preview = f.line_preview.replace(&f.redacted_secret, &replacement);
            }
            f.line_preview = f.line_preview.replace(&raw_secret, &replacement);
            f.raw_preview = f.raw_preview.replace(&raw_secret, &replacement);
        }
        if self.triage_filter != TriageFilter::All {
            self.recompute_filter();
        }
        self.status_message = if self.staged {
            format!("redacted {path_display}:{line_num} on disk · git add it to update the commit")
        } else {
            format!("redacted {path_display}:{line_num}")
        };
        Ok(())
    }

    /// Re-checks the file after returning from `$EDITOR`: reloads source context
    /// and automatically marks inline findings whose secret was removed as Cleaned.
    fn refresh_after_editor(&mut self, edited_path: &Path) {
        self.context_cache = None;
        self.view = None;
        let Some(content) = read_text(edited_path) else {
            self.status_message = "returned from editor".into();
            return;
        };
        let (norm, _) = normalize_with_map(&content);
        let mut resolved = Vec::new();
        for (i, f) in self.report.findings.iter().enumerate() {
            if self.statuses[i] == TriageStatus::Cleaned || is_whole_file_secret(f) {
                continue;
            }
            let Some(p) = self.resolve_disk_path(f) else {
                continue;
            };
            if p != edited_path || f.raw_secret.is_empty() {
                continue;
            }
            if !norm.contains(&f.raw_secret) && !content.contains(&f.raw_secret) {
                resolved.push(i);
            }
        }
        let cleaned_now = resolved.len();
        for i in resolved {
            self.mark_cleaned(i);
        }
        if cleaned_now > 0 {
            self.undo_stack.clear();
            if self.triage_filter != TriageFilter::All {
                self.recompute_filter();
            }
            self.status_message = format!(
                "edited · {cleaned_now} finding{} resolved · R rescans",
                if cleaned_now == 1 { "" } else { "s" }
            );
        } else {
            self.status_message = "returned from editor · R rescans".into();
        }
    }

    /// Writes the loaded baseline, whatever is in the file on disk, and every finding
    /// marked ignored, minus fingerprints explicitly un-ignored here. Findings merely
    /// left open never remove anything (under `--no-baseline` accepted findings show
    /// up as open). Returns `(newly_added, total)`.
    pub fn save_baseline(&self, path: &Path) -> Result<(usize, usize)> {
        let mut fingerprints = Baseline::load_or_default(path)?.fingerprints;
        fingerprints.extend(self.existing_baseline.iter().cloned());
        let ignored = self.fingerprints_with(TriageStatus::Ignored);
        fingerprints.retain(|fp| !self.removed.contains(fp) || ignored.contains(fp));

        let before = fingerprints.len();
        fingerprints.extend(ignored);
        let count = (fingerprints.len() - before, fingerprints.len());
        Baseline { fingerprints }.save_to_path(path)?;
        Ok(count)
    }

    /// Exports the current view, values shown or hidden as they are on screen.
    pub fn export_filtered_json(&self, path: &Path) -> Result<usize> {
        let findings: Vec<Finding> = self
            .filtered_indices
            .iter()
            .map(|&i| {
                let mut f = self.report.findings[i].clone();
                if self.show_unredacted && !f.raw_secret.is_empty() {
                    f.secret = f.raw_secret.clone();
                    f.line_preview = f.raw_preview.clone();
                    f.content = f.raw_content.clone();
                } else if !self.show_unredacted {
                    f.secret = f.redacted_secret.clone();
                    f.content = None;
                }
                if let Some(c) = &mut f.commit {
                    c.subject = subject_of(c, self.show_unredacted).to_string();
                }
                f
            })
            .collect();
        let count = findings.len();
        let mut stats = self.report.stats.clone();
        stats.findings_count = count;
        let mut json = serde_json::to_string_pretty(&ScanReport { stats, findings })?;
        json.push('\n');
        if self.show_unredacted {
            write_file_atomic_private(path, json.as_bytes())?;
        } else {
            write_file_atomic(path, json.as_bytes())?;
        }
        Ok(count)
    }

    /// `(raw, redacted)` pairs for every inline finding in `path`, longest first,
    /// so the source pane never shows another finding's value unredacted.
    /// Excludes whole-file signature rules (like `metamask-vault`'s `"{"`).
    fn redactions_for(&self, path: &str) -> Vec<(&str, &str)> {
        let mut pairs: Vec<(&str, &str)> = self
            .report
            .findings
            .iter()
            .filter(|f| {
                f.path == path
                    && !f.raw_secret.is_empty()
                    && !is_whole_file_secret(f)
                    && !is_keyword_rule(&f.rule_id, &f.description)
            })
            .map(|f| (f.raw_secret.as_str(), f.redacted_secret.as_str()))
            .collect();
        if let Some(hidden) = self.hidden_values.get(path) {
            pairs.extend(hidden.iter().map(|(r, m)| (r.as_str(), m.as_str())));
        }
        pairs.sort_by_key(|(r, _)| std::cmp::Reverse(r.len()));
        pairs.dedup();
        pairs
    }

    fn has_sensitive_file_finding(&self, path: &str) -> bool {
        self.hidden_sensitive_files.contains(path)
            || self
                .report
                .findings
                .iter()
                .any(|f| f.path == path && is_whole_file_secret(f))
    }

    fn toggle_values(&mut self) {
        self.show_unredacted = !self.show_unredacted;
        self.status_message = if self.show_unredacted {
            "values shown · u hides them".into()
        } else {
            "values hidden · u shows them".into()
        };
        if !self.search_query.is_empty() {
            self.recompute_filter();
        }
    }

    fn edit_selected(&mut self) -> KeyAction {
        let Some(idx) = self.selected_finding_index() else {
            return KeyAction::Continue;
        };
        let f = &self.report.findings[idx];
        match self.resolve_disk_path(f) {
            Some(path) => KeyAction::OpenEditor(path, f.line.max(1)),
            None => {
                self.status_message =
                    "cannot open archive, email or git entries in an editor".into();
                KeyAction::Continue
            }
        }
    }

    fn start_redact(&mut self, from: InputMode) {
        if let Some(idx) = self.selected_finding_index() {
            let f = &self.report.findings[idx];
            if self.statuses[idx] == TriageStatus::Cleaned {
                self.status_message = "already redacted".into();
            } else if is_whole_file_secret(f) {
                self.status_message =
                    "whole-file secret · delete or encrypt the file instead of redacting one line"
                        .into();
            } else if is_keyword_rule(&f.rule_id, &f.description) {
                self.status_message = KEYWORD_NOT_A_VALUE.into();
            } else if crate::mail::is_mail_path(Path::new(&f.path)) {
                self.status_message =
                    "email file can't be redacted in place · rotate the secret · v editor".into();
            } else if self.resolve_disk_path(f).is_none() {
                self.status_message =
                    "archive, email and git findings can't be edited · rotate the key".into();
            } else {
                self.return_mode = from;
                self.mode = InputMode::ConfirmRedact;
            }
        }
    }

    fn save_baseline_now(&mut self) {
        let out = self.baseline_path.clone();
        match self.save_baseline(&out) {
            Ok((new, total)) => {
                self.unsaved_baseline = false;
                self.status_message =
                    format!("saved {new} new · {total} total → {}", out.display());
            }
            Err(e) => self.status_message = format!("save failed: {e}"),
        }
    }

    fn open_unscanned(&mut self, from: InputMode) {
        if self.report.stats.unscanned.is_empty() {
            self.status_message = "all eligible files were scanned".into();
            return;
        }
        self.unscanned_scroll = 0;
        self.return_mode = from;
        self.mode = InputMode::Unscanned;
    }

    fn open_help(&mut self, from: InputMode) {
        self.help_scroll = 0;
        self.return_mode = from;
        self.mode = InputMode::Help;
    }

    fn copy_selected_location(&mut self) -> KeyAction {
        let Some(idx) = self.selected_finding_index() else {
            return KeyAction::Continue;
        };
        let f = &self.report.findings[idx];
        KeyAction::Copy {
            text: format!("{}:{}", f.path, f.line),
            what: "location",
        }
    }

    fn copy_selected_value(&mut self) -> KeyAction {
        let Some(idx) = self.selected_finding_index() else {
            return KeyAction::Continue;
        };
        let f = &self.report.findings[idx];
        let (text, what) = if self.show_unredacted && !f.raw_secret.is_empty() {
            (f.raw_secret.clone(), "value")
        } else {
            (f.redacted_secret.clone(), "redacted value")
        };
        KeyAction::Copy { text, what }
    }

    fn scroll_view(&mut self, delta: isize) {
        if let Some(v) = &mut self.view {
            v.top = v.top.saturating_add_signed(delta);
        }
    }

    fn handle_view_key(&mut self, code: KeyCode, ctrl: bool) -> KeyAction {
        let page = self.view_height.saturating_sub(1).max(1) as isize;
        match code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                self.mode = InputMode::Normal;
                self.view = None;
            }
            KeyCode::Char('d' | 'f') if ctrl => self.scroll_view(page),
            KeyCode::Char('u' | 'b') if ctrl => self.scroll_view(-page),
            _ if ctrl => {}
            KeyCode::Char('j') | KeyCode::Down => self.scroll_view(1),
            KeyCode::Char('k') | KeyCode::Up => self.scroll_view(-1),
            KeyCode::Char(' ' | 'd') | KeyCode::PageDown => self.scroll_view(page),
            KeyCode::Char('b') | KeyCode::PageUp => self.scroll_view(-page),
            KeyCode::Char('g') | KeyCode::Home => self.scroll_view(isize::MIN),
            KeyCode::Char('G') | KeyCode::End => self.scroll_view(isize::MAX),
            KeyCode::Char('n') => self.move_next(),
            KeyCode::Char('p') => self.move_prev(),
            KeyCode::Char('u') => self.toggle_values(),
            KeyCode::Char('i') => self.toggle_ignore_selected(),
            KeyCode::Char('z') => {
                self.undo_last();
            }
            KeyCode::Char('r') => self.start_redact(InputMode::View),
            KeyCode::Char('s') => self.save_baseline_now(),
            KeyCode::Char('y') => return self.copy_selected_location(),
            KeyCode::Char('Y') => return self.copy_selected_value(),
            KeyCode::Char('U') => self.open_unscanned(InputMode::View),
            KeyCode::Char('m') => {
                self.mode = InputMode::Menu;
                self.menu_focus = MenuFocus::Actions;
            }
            KeyCode::Char('?') => self.open_help(InputMode::View),
            KeyCode::Char('v') => return self.edit_selected(),
            _ => {}
        }
        KeyAction::Continue
    }

    fn menu_target_path(&self) -> PathBuf {
        let p = expand_tilde(&self.menu_path_buf);
        if p.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            p
        }
    }

    fn save_return_mode(&mut self) {
        if !matches!(
            self.mode,
            InputMode::Rules
                | InputMode::Unscanned
                | InputMode::Help
                | InputMode::ConfirmRedact
                | InputMode::ConfirmBulkIgnore
                | InputMode::ConfirmQuit
        ) {
            self.return_mode = self.mode;
        }
    }

    fn request_quit(&mut self) -> KeyAction {
        if self.unsaved_baseline {
            self.save_return_mode();
            self.pending_scan = None;
            self.mode = InputMode::ConfirmQuit;
            KeyAction::Continue
        } else {
            KeyAction::Quit
        }
    }

    fn request_scan(&mut self, req: MenuScanRequest) -> KeyAction {
        if self.unsaved_baseline {
            self.save_return_mode();
            self.pending_scan = Some(req);
            self.mode = InputMode::ConfirmQuit;
            KeyAction::Continue
        } else {
            KeyAction::StartScan(req)
        }
    }

    fn trigger_menu_action(&mut self, idx: usize) -> KeyAction {
        match idx {
            0 => {
                let mut req = self.menu_req.clone();
                req.mode = MenuScanMode::Files;
                req.paths = vec![self.menu_target_path()];
                self.request_scan(req)
            }
            1 => {
                self.menu_focus = MenuFocus::Targets;
                KeyAction::Continue
            }
            2 => {
                let mut req = self.menu_req.clone();
                req.mode = MenuScanMode::GitHistory;
                req.paths = vec![self.menu_target_path()];
                self.request_scan(req)
            }
            3 => {
                let mut req = self.menu_req.clone();
                req.mode = MenuScanMode::GitStaged;
                req.paths = vec![self.menu_target_path()];
                self.request_scan(req)
            }
            4 => {
                self.mode = InputMode::MenuEditPath;
                KeyAction::Continue
            }
            5 => {
                self.rules_scroll = 0;
                self.return_mode = InputMode::Menu;
                self.mode = InputMode::Rules;
                KeyAction::Continue
            }
            6 => {
                self.open_help(InputMode::Menu);
                KeyAction::Continue
            }
            _ => KeyAction::Continue,
        }
    }

    fn start_preset_scan(&mut self) -> KeyAction {
        let checked: Vec<&TargetPreset> = self
            .menu_presets
            .iter()
            .filter(|p| p.selected && p.exists)
            .collect();
        if !checked.is_empty() {
            let mut req = self.menu_req.clone();
            req.mode = MenuScanMode::Files;
            req.paths = checked.iter().map(|p| p.path.clone()).collect();
            req.include_ignored |= checked.iter().any(|p| p.force_include_ignored);
            return self.request_scan(req);
        }
        let Some(preset) = self.menu_presets.get(self.menu_preset_sel) else {
            return KeyAction::Continue;
        };
        if !preset.exists {
            self.status_message = format!("{} not found on this machine", preset.label);
            return KeyAction::Continue;
        }
        let mut req = self.menu_req.clone();
        req.mode = MenuScanMode::Files;
        req.paths = vec![preset.path.clone()];
        req.include_ignored |= preset.force_include_ignored;
        self.request_scan(req)
    }

    fn handle_menu_key(&mut self, code: KeyCode, ctrl: bool, alt: bool) -> KeyAction {
        const MENU_ACTION_COUNT: usize = 7;
        if ctrl || alt {
            return KeyAction::Continue;
        }
        match self.menu_focus {
            MenuFocus::Actions => match code {
                KeyCode::Char('q') => return self.request_quit(),
                KeyCode::Esc if self.has_scan => {
                    self.mode = InputMode::Normal;
                }
                KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') | KeyCode::Char('d') => {
                    self.menu_focus = MenuFocus::Targets;
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    self.menu_action = (self.menu_action + 1) % MENU_ACTION_COUNT;
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.menu_action =
                        (self.menu_action + MENU_ACTION_COUNT - 1) % MENU_ACTION_COUNT;
                }
                KeyCode::Enter => return self.trigger_menu_action(self.menu_action),
                KeyCode::Char(c @ '1'..='7') => {
                    let idx = (c as usize) - ('1' as usize);
                    self.menu_action = idx;
                    return self.trigger_menu_action(idx);
                }
                KeyCode::Char('t') => {
                    self.mode = InputMode::MenuEditPath;
                }
                KeyCode::Char('p') => {
                    self.menu_req.include_pii = !self.menu_req.include_pii;
                    if !self.menu_req.include_pii {
                        self.menu_req.only_pii = false;
                    }
                }
                KeyCode::Char('a') => {
                    self.menu_req.scan_archives = !self.menu_req.scan_archives;
                }
                KeyCode::Char('e') => {
                    self.menu_req.scan_mail = !self.menu_req.scan_mail;
                }
                KeyCode::Char('h') => {
                    self.menu_req.include_ignored = !self.menu_req.include_ignored;
                }
                KeyCode::Char('u') => {
                    self.menu_req.redact = !self.menu_req.redact;
                    self.show_unredacted = !self.menu_req.redact;
                }
                KeyCode::Char('r') if self.has_scan => {
                    self.mode = InputMode::Normal;
                }
                KeyCode::Char('?') => self.open_help(InputMode::Menu),
                _ => {}
            },
            MenuFocus::Targets => {
                let n = self.menu_presets.len();
                match code {
                    KeyCode::Char('q') => return self.request_quit(),
                    KeyCode::Esc | KeyCode::Tab | KeyCode::Left | KeyCode::Backspace => {
                        self.menu_focus = MenuFocus::Actions;
                    }
                    KeyCode::Char('j') | KeyCode::Down if n > 0 => {
                        self.menu_preset_sel = (self.menu_preset_sel + 1).min(n - 1);
                    }
                    KeyCode::Char('k') | KeyCode::Up if n > 0 => {
                        self.menu_preset_sel = self.menu_preset_sel.saturating_sub(1);
                    }
                    KeyCode::Char('g') | KeyCode::Home => self.menu_preset_sel = 0,
                    KeyCode::Char('G') | KeyCode::End if n > 0 => self.menu_preset_sel = n - 1,
                    KeyCode::Char(' ') => {
                        if let Some(p) = self.menu_presets.get_mut(self.menu_preset_sel) {
                            if p.exists {
                                p.selected = !p.selected;
                            } else {
                                self.status_message =
                                    format!("{} not found on this machine", p.label);
                            }
                        }
                    }
                    KeyCode::Char('a') => {
                        let any_unselected = self
                            .menu_presets
                            .iter()
                            .any(|p| p.exists && p.force_include_ignored && !p.selected);
                        for p in &mut self.menu_presets {
                            if p.exists && p.force_include_ignored {
                                p.selected = any_unselected;
                            } else if !any_unselected {
                                p.selected = false;
                            }
                        }
                        let count = self.menu_presets.iter().filter(|p| p.selected).count();
                        self.status_message = if count > 0 {
                            format!("selected {count} high-value locations · enter scans all")
                        } else {
                            "cleared target selection".into()
                        };
                    }
                    KeyCode::Enter => return self.start_preset_scan(),
                    KeyCode::Char('?') => self.open_help(InputMode::Menu),
                    _ => {}
                }
            }
        }
        KeyAction::Continue
    }

    fn handle_menu_edit_path_key(&mut self, code: KeyCode, ctrl: bool, alt: bool) {
        match code {
            KeyCode::Enter => {
                let target = self.menu_target_path();
                self.menu_req.paths = vec![target];
                self.mode = InputMode::Menu;
            }
            KeyCode::Esc => {
                self.menu_path_buf = self
                    .menu_req
                    .paths
                    .first()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| ".".into());
                self.mode = InputMode::Menu;
            }
            KeyCode::Char('u') if ctrl => self.menu_path_buf.clear(),
            KeyCode::Char('w') if ctrl => {
                let trimmed = self.menu_path_buf.trim_end_matches(['/', '\\']);
                let cut = trimmed
                    .char_indices()
                    .rev()
                    .find(|&(_, c)| c.is_whitespace() || matches!(c, '/' | '\\'))
                    .map_or(0, |(i, c)| i + c.len_utf8());
                self.menu_path_buf.truncate(cut);
            }
            KeyCode::Backspace => {
                self.menu_path_buf.pop();
            }
            KeyCode::Char(ch) if !ctrl && !alt => {
                self.menu_path_buf.push(ch);
            }
            _ => {}
        }
    }

    fn has_active_filters(&self) -> bool {
        !self.search_query.is_empty()
            || self.severity_filter.is_some()
            || self.category_filter.is_some()
            || self.triage_filter != TriageFilter::All
    }

    fn handle_key_event(&mut self, code: KeyCode, modifiers: KeyModifiers) -> KeyAction {
        self.status_message.clear();
        let ctrl = modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && code == KeyCode::Char('c') {
            if self.mode != InputMode::ConfirmQuit {
                return self.request_quit();
            }
            return KeyAction::Quit;
        }
        // Only Shift may accompany a letter: Ctrl-E must not export, nor Alt-S save.
        let alt = modifiers.contains(KeyModifiers::ALT);
        match self.mode {
            InputMode::Menu => return self.handle_menu_key(code, ctrl, alt),
            InputMode::MenuEditPath => self.handle_menu_edit_path_key(code, ctrl, alt),
            InputMode::Rules => {
                let max_scroll = self.rules.len().saturating_sub(1);
                match code {
                    KeyCode::Esc | KeyCode::Char('q') => self.mode = self.return_mode,
                    KeyCode::Char('j') | KeyCode::Down => {
                        self.rules_scroll = (self.rules_scroll + 1).min(max_scroll);
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        self.rules_scroll = self.rules_scroll.saturating_sub(1);
                    }
                    KeyCode::Char(' ' | 'd') | KeyCode::PageDown => {
                        self.rules_scroll = (self.rules_scroll + 12).min(max_scroll);
                    }
                    KeyCode::Char('b') | KeyCode::PageUp => {
                        self.rules_scroll = self.rules_scroll.saturating_sub(12);
                    }
                    KeyCode::Char('g') | KeyCode::Home => self.rules_scroll = 0,
                    KeyCode::Char('G') | KeyCode::End => self.rules_scroll = max_scroll,
                    _ => {}
                }
            }
            InputMode::View if alt => {}
            InputMode::View => return self.handle_view_key(code, ctrl),
            InputMode::Normal if ctrl || alt => match code {
                KeyCode::Char('d' | 'f') if ctrl => self.move_by(10),
                KeyCode::Char('u' | 'b') if ctrl => self.move_by(-10),
                _ => {}
            },
            InputMode::Normal => match code {
                KeyCode::Enter if self.selected_finding_index().is_some() => {
                    self.mode = InputMode::View;
                    self.view = None;
                }
                KeyCode::Char('q') => return self.request_quit(),
                KeyCode::Esc => {
                    if !self.search_query.is_empty() {
                        self.search_query.clear();
                        self.recompute_filter();
                        self.status_message = "cleared search".into();
                    } else if self.has_active_filters() {
                        self.severity_filter = None;
                        self.category_filter = None;
                        self.triage_filter = TriageFilter::All;
                        self.recompute_filter();
                        self.status_message = "cleared filters".into();
                    } else {
                        self.status_message = "press q to quit".into();
                    }
                }
                KeyCode::Char('j') | KeyCode::Down => self.move_next(),
                KeyCode::Char('k') | KeyCode::Up => self.move_prev(),
                KeyCode::PageDown => self.move_by(10),
                KeyCode::PageUp => self.move_by(-10),
                KeyCode::Char('d') => self.move_by(10),
                KeyCode::Char('b') => self.move_by(-10),
                KeyCode::Char('g') | KeyCode::Home => self.move_by(isize::MIN / 2),
                KeyCode::Char('G') | KeyCode::End => self.move_by(isize::MAX / 2),
                KeyCode::Char('f') => self.cycle_severity_filter(),
                KeyCode::Char('c') => self.cycle_category_filter(),
                KeyCode::Char('o') => self.cycle_triage_filter(),
                KeyCode::Char('S') => self.cycle_sort_order(),
                KeyCode::Char('/') => self.mode = InputMode::Search,
                KeyCode::Char('u') => self.toggle_values(),
                KeyCode::Char('i') => {
                    let before = self.selected_finding_index();
                    self.toggle_ignore_selected();
                    // Under a status filter the row disappears and the next one is
                    // already selected.
                    if let Some(idx) = before.filter(|_| self.selected_finding_index() == before) {
                        if self.statuses[idx] == TriageStatus::Ignored {
                            self.advance_to_next_open();
                        }
                    }
                }
                KeyCode::Char('R') => return KeyAction::Rescan,
                KeyCode::Char('I') => {
                    let open = self.filtered_open_count();
                    if open > 1 {
                        self.mode = InputMode::ConfirmBulkIgnore;
                    } else {
                        self.bulk_toggle_ignore_filtered();
                    }
                }
                KeyCode::Char('v') => return self.edit_selected(),
                KeyCode::Char('r') => self.start_redact(InputMode::Normal),
                KeyCode::Char('s') => self.save_baseline_now(),
                KeyCode::Char('z') => {
                    self.undo_last();
                }
                KeyCode::Char('y') => return self.copy_selected_location(),
                KeyCode::Char('Y') => return self.copy_selected_value(),
                KeyCode::Char('U') => self.open_unscanned(InputMode::Normal),
                KeyCode::Char('m') => {
                    self.mode = InputMode::Menu;
                    self.menu_focus = MenuFocus::Actions;
                }
                KeyCode::Char('e') => {
                    let out = self.project_dir().join(DEFAULT_EXPORT_FILE);
                    let same = |a: &Path, b: &Path| {
                        let canon = |p: &Path| {
                            p.canonicalize().unwrap_or_else(|_| {
                                let abs = if p.is_absolute() {
                                    p.to_path_buf()
                                } else {
                                    std::env::current_dir()
                                        .map_or_else(|_| p.to_path_buf(), |d| d.join(p))
                                };
                                match (
                                    abs.parent().and_then(|d| d.canonicalize().ok()),
                                    abs.file_name(),
                                ) {
                                    (Some(dir), Some(name)) => dir.join(name),
                                    _ => abs,
                                }
                            })
                        };
                        canon(a) == canon(b)
                    };
                    if same(&out, &self.baseline_path) {
                        self.status_message =
                            format!("not exported: {} is the active baseline", out.display());
                        return KeyAction::Continue;
                    }
                    self.status_message = match self.export_filtered_json(&out) {
                        Ok(n) => format!("exported {n} → {}", out.display()),
                        Err(e) => format!("export failed: {e}"),
                    };
                }
                KeyCode::Char('?') => self.open_help(InputMode::Normal),
                _ => {}
            },
            InputMode::Search => match code {
                KeyCode::Enter => self.mode = InputMode::Normal,
                KeyCode::Esc => {
                    self.search_query.clear();
                    self.recompute_filter();
                    self.mode = InputMode::Normal;
                }
                KeyCode::Char('u') if ctrl => {
                    self.search_query.clear();
                    self.recompute_filter();
                }
                KeyCode::Char('w') if ctrl => {
                    let trimmed = self.search_query.trim_end();
                    let cut = trimmed
                        .char_indices()
                        .rev()
                        .find(|&(_, c)| {
                            c.is_whitespace() || matches!(c, '/' | ':' | '-' | '_')
                        })
                        .map_or(0, |(i, c)| i + c.len_utf8());
                    self.search_query.truncate(cut);
                    self.recompute_filter();
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                    self.recompute_filter();
                }
                KeyCode::Char(ch) if !ctrl && !modifiers.contains(KeyModifiers::ALT) => {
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
                self.mode = self.return_mode;
            }
            InputMode::ConfirmBulkIgnore => {
                if matches!(code, KeyCode::Char('y') | KeyCode::Char('Y')) {
                    self.bulk_toggle_ignore_filtered();
                }
                self.mode = InputMode::Normal;
            }
            InputMode::ConfirmQuit => match code {
                KeyCode::Char('s') | KeyCode::Char('S') | KeyCode::Char('y') | KeyCode::Char('Y') => {
                    let out = self.baseline_path.clone();
                    match self.save_baseline(&out) {
                        Ok(_) => {
                            self.unsaved_baseline = false;
                            if let Some(req) = self.pending_scan.take() {
                                self.mode = self.return_mode;
                                return KeyAction::StartScan(req);
                            }
                            return KeyAction::Quit;
                        }
                        Err(e) => {
                            self.status_message = format!("save failed: {e}");
                            self.pending_scan = None;
                            self.mode = self.return_mode;
                        }
                    }
                }
                KeyCode::Char('q') | KeyCode::Char('n') | KeyCode::Char('N') => {
                    if let Some(req) = self.pending_scan.take() {
                        self.mode = self.return_mode;
                        return KeyAction::StartScan(req);
                    }
                    return KeyAction::Quit;
                }
                _ => {
                    self.pending_scan = None;
                    self.mode = self.return_mode;
                }
            },
            InputMode::Unscanned => {
                let max_scroll = self.report.stats.unscanned.len().saturating_sub(1);
                match code {
                    KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('U') => {
                        self.mode = self.return_mode;
                    }
                    KeyCode::Char('j') | KeyCode::Down => {
                        self.unscanned_scroll = (self.unscanned_scroll + 1).min(max_scroll);
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        self.unscanned_scroll = self.unscanned_scroll.saturating_sub(1);
                    }
                    KeyCode::Char(' ' | 'd') | KeyCode::PageDown => {
                        self.unscanned_scroll = (self.unscanned_scroll + 10).min(max_scroll);
                    }
                    KeyCode::Char('b') | KeyCode::PageUp => {
                        self.unscanned_scroll = self.unscanned_scroll.saturating_sub(10);
                    }
                    KeyCode::Char('g') | KeyCode::Home => self.unscanned_scroll = 0,
                    KeyCode::Char('G') | KeyCode::End => self.unscanned_scroll = max_scroll,
                    _ => {}
                }
            }
            InputMode::Help => match code {
                KeyCode::Char('j') | KeyCode::Down => {
                    self.help_scroll = self.help_scroll.saturating_add(1);
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.help_scroll = self.help_scroll.saturating_sub(1);
                }
                KeyCode::Char(' ' | 'd') | KeyCode::PageDown => {
                    self.help_scroll = self.help_scroll.saturating_add(8);
                }
                KeyCode::Char('b') | KeyCode::PageUp => {
                    self.help_scroll = self.help_scroll.saturating_sub(8);
                }
                KeyCode::Char('g') | KeyCode::Home => self.help_scroll = 0,
                KeyCode::Char('G') | KeyCode::End => self.help_scroll = usize::MAX / 2,
                _ => self.mode = self.return_mode,
            },
        }
        KeyAction::Continue
    }
}

/// Redacts a specific substring on a 1-based line number in a file. Preserves
/// original line endings and supports UTF-8, arbitrary byte files, and UTF-16
/// LE/BE with BOM.
pub fn redact_line_in_file(
    path: &Path,
    line_num: usize,
    raw_secret: &str,
    replacement: &str,
) -> Result<()> {
    redact_in_file(path, line_num, raw_secret, replacement, false).map(|_| ())
}

/// Returns how many line breaks the edit removed (0 unless the value spanned lines).
fn redact_in_file(
    path: &Path,
    line_num: usize,
    raw_secret: &str,
    replacement: &str,
    allow_multiline_normalized: bool,
) -> Result<usize> {
    if raw_secret.is_empty() {
        bail!("nothing to redact");
    }
    if fs::metadata(path).is_ok_and(|m| m.len() > MAX_LOAD) {
        bail!("{} is too large to edit in place", path.display());
    }
    let content = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;

    // Handle UTF-16 LE/BE files with BOM cleanly while preserving encoding.
    if let Some((bom, le, body)) = match content.as_slice() {
        [0xFF, 0xFE, rest @ ..] if !rest.starts_with(&[0x00, 0x00]) => {
            Some(([0xFFu8, 0xFE], true, rest))
        }
        [0xFE, 0xFF, rest @ ..] => Some(([0xFEu8, 0xFF], false, rest)),
        _ => None,
    } {
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| {
                if le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            })
            .collect();
        // Never rewrite bytes that would not survive the round trip.
        let text = match String::from_utf16(&units) {
            Ok(t) if body.len() % 2 == 0 => t,
            _ => bail!("{} is not valid UTF-16, not editing it", path.display()),
        };
        let updated = replace_in_bytes(
            text.as_bytes(),
            line_num,
            raw_secret,
            replacement,
            allow_multiline_normalized,
            path,
        )?;
        let updated_str = String::from_utf8_lossy(&updated);
        let mut encoded = Vec::with_capacity(2 + updated_str.len() * 2);
        encoded.extend_from_slice(&bom);
        for u in updated_str.encode_utf16() {
            encoded.extend_from_slice(&if le { u.to_le_bytes() } else { u.to_be_bytes() });
        }
        write_file_atomic(path, &encoded)
            .with_context(|| format!("failed to write {}", path.display()))?;
        return Ok(newlines(text.as_bytes()).saturating_sub(newlines(&updated)));
    }

    let out = replace_in_bytes(
        &content,
        line_num,
        raw_secret,
        replacement,
        allow_multiline_normalized,
        path,
    )?;
    write_file_atomic(path, &out).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(newlines(&content).saturating_sub(newlines(&out)))
}

fn newlines(bytes: &[u8]) -> usize {
    bytes.iter().filter(|&&b| b == b'\n').count()
}

fn replace_in_bytes(
    content: &[u8],
    line_num: usize,
    raw_secret: &str,
    replacement: &str,
    allow_multiline_normalized: bool,
    path: &Path,
) -> Result<Vec<u8>> {
    let needle = raw_secret.as_bytes();
    let mut out = Vec::with_capacity(content.len());
    let mut replaced = false;

    for (idx, segment) in content.split_inclusive(|&b| b == b'\n').enumerate() {
        let mut rest = segment;
        // Every occurrence on the line: leaving a second copy behind would make the
        // "redacted" status a lie.
        let on_line = idx + 1 == line_num;
        while let Some(pos) = on_line
            .then(|| rest.windows(needle.len()).position(|w| w == needle))
            .flatten()
        {
            out.extend_from_slice(&rest[..pos]);
            out.extend_from_slice(replacement.as_bytes());
            rest = &rest[pos + needle.len()..];
            replaced = true;
        }
        out.extend_from_slice(rest);
    }

    if replaced {
        return Ok(out);
    }

    // Fallback for multi-line whitespace-normalized secrets (e.g. vertical BIP-39 seed phrases).
    if allow_multiline_normalized {
        if let Ok(text) = std::str::from_utf8(content) {
            let (norm, shifts) = normalize_with_map(text);
            let mut search_from = 0;
            while let Some(rel) = norm[search_from..].find(raw_secret) {
                let norm_start = search_from + rel;
                let norm_end = norm_start + raw_secret.len();
                let orig_start = map_norm_to_orig(norm_start, &shifts);
                let orig_end = map_norm_to_orig(norm_end, &shifts).min(text.len());
                let hit_line = text[..orig_start].bytes().filter(|&b| b == b'\n').count() + 1;
                if hit_line == line_num {
                    let mut out = Vec::with_capacity(content.len());
                    out.extend_from_slice(&content[..orig_start]);
                    out.extend_from_slice(replacement.as_bytes());
                    out.extend_from_slice(&content[orig_end..]);
                    return Ok(out);
                }
                let step = norm[norm_start..].chars().next().map_or(1, char::len_utf8);
                search_from = norm_start + step;
            }
        }
    }

    bail!(
        "value not found on line {} of {} (file changed, or unsupported encoding)",
        line_num,
        path.display()
    );
}

/// The text of a file, unless it is binary, unreadable or too large to load.
fn read_text(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_LOAD {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    decode_text(&bytes).map(|t| t.into_owned())
}

/// Launches `$VISUAL` / `$EDITOR` at `line` in `path`. Like git, the variable is a shell
/// command: it may contain flags and quoted paths.
fn open_in_editor(path: &Path, line: usize) -> Result<()> {
    let editor = ["VISUAL", "EDITOR"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "vi".to_string());
    let args = editor_args(&editor, path, line);

    let mut cmd = if cfg!(unix) {
        let mut c = Command::new("sh");
        c.arg("-c").arg(format!("{editor} \"$@\"")).arg(&editor);
        c
    } else {
        let parts = split_windows_editor(&editor);
        let mut words = parts.into_iter();
        let mut c = Command::new(words.next().unwrap_or_else(|| "notepad".into()));
        c.args(words);
        c
    };
    let status = cmd
        .args(args)
        .status()
        .with_context(|| format!("failed to launch editor '{editor}'"))?;
    if !status.success() {
        bail!("editor exited with status {status}");
    }
    Ok(())
}

/// Splits a Windows `$VISUAL` / `$EDITOR` command string, honoring single and double quotes.
fn split_windows_editor(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;
    for ch in cmd.chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
            in_token = true;
        } else if ch.is_whitespace() {
            if in_token {
                out.push(std::mem::take(&mut cur));
                in_token = false;
            }
        } else {
            cur.push(ch);
            in_token = true;
        }
    }
    if in_token {
        out.push(cur);
    }
    out
}

/// How the editor is told which file and line to open.
fn editor_args(editor: &str, path: &Path, line: usize) -> Vec<std::ffi::OsString> {
    let first_word = match editor.trim_start().chars().next() {
        Some(q @ ('"' | '\'')) => editor.trim_start()[1..].split(q).next(),
        _ => editor.split_whitespace().next(),
    };
    let program = Path::new(first_word.unwrap_or_default())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let at_line = || {
        let mut s = path.as_os_str().to_os_string();
        s.push(format!(":{line}"));
        s
    };
    let dash = path.as_os_str().to_string_lossy().starts_with('-');
    let mut args: Vec<std::ffi::OsString> = Vec::new();
    match program.as_str() {
        "code" | "code-insiders" | "codium" | "cursor" | "windsurf" => {
            args.extend(["--wait".into(), "--goto".into()]);
            if dash {
                args.push("--".into());
            }
            args.push(at_line());
        }
        "subl" | "zed" => {
            args.push("--wait".into());
            if dash {
                args.push("--".into());
            }
            args.push(at_line());
        }
        "hx" | "helix" => {
            if dash {
                args.push("--".into());
            }
            args.push(at_line());
        }
        "vim" | "nvim" | "vi" | "nano" | "emacs" | "emacsclient" | "micro" | "kak" | "joe" => {
            args.push(format!("+{line}").into());
            if dash {
                args.push("--".into());
            }
            args.push(path.into());
        }
        _ => {
            if dash {
                args.push("--".into());
            }
            args.push(path.into());
        }
    }
    args
}

/// Copies `text` to the system clipboard using the platform's native utility.
fn copy_to_clipboard(text: &str) -> Result<()> {
    use std::io::Write;
    let candidates: &[(&str, &[&str])] = if cfg!(target_os = "macos") {
        &[("pbcopy", &[])]
    } else if cfg!(windows) {
        &[("clip", &[])]
    } else {
        &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ]
    };
    let mut last_err = None;
    for &(prog, args) in candidates {
        match Command::new(prog)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                let write_res = match child.stdin.take() {
                    Some(mut stdin) => stdin.write_all(text.as_bytes()),
                    None => Ok(()),
                };
                match (write_res, child.wait()) {
                    (Ok(()), Ok(status)) if status.success() => return Ok(()),
                    (Ok(()), Ok(status)) => {
                        last_err = Some(anyhow::anyhow!("{prog} exited with {status}"));
                    }
                    (Err(e), _) | (_, Err(e)) => last_err = Some(e.into()),
                }
            }
            Err(e) => last_err = Some(e.into()),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no clipboard utility found")))
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, cursor::Show);
    }
}

/// Everything the triage TUI needs to know about the scan it is showing.
pub struct TuiOptions<'a> {
    pub report: ScanReport,
    pub root_path: PathBuf,
    pub baseline_path: PathBuf,
    /// Fingerprints the baseline already accepts.
    pub accepted: HashSet<String>,
    /// Legacy/alternate baseline fingerprints mapped from each finding's fingerprint.
    pub fingerprint_aliases: HashMap<String, Vec<String>>,
    /// Values suppressed by allowlists or config rules, kept masked in the source pane.
    pub hidden_values: HashMap<String, Vec<(String, String)>>,
    /// Paths containing suppressed whole-file sensitive findings, kept hidden when masked.
    pub hidden_sensitive_files: HashSet<String>,
    pub min_severity: Severity,
    /// Findings come from the git index.
    pub staged: bool,
    /// Start with values shown.
    pub plaintext: bool,
    /// Open directly on the interactive launch menu instead of triage.
    pub start_in_menu: bool,
    /// Initial menu target and scan toggles.
    pub initial_menu: MenuScanRequest,
    /// Active detection rules for the in-TUI rules browser.
    pub rules: Vec<RuleSpec>,
    /// Runs the current scan again (for `R` in triage).
    pub rescan: &'a (dyn Fn(Arc<ScanProgress>) -> Result<RescanOutcome> + Sync),
    /// Runs any scan configured from the launch menu.
    pub run_menu_scan:
        &'a (dyn Fn(&MenuScanRequest, Arc<ScanProgress>) -> Result<MenuScanOutcome> + Sync),
}

/// Metadata displayed in the first pane while an active scan streams progress
/// and live findings into the second pane.
struct ScanContext {
    label: String,
    mode_label: &'static str,
    targets: Vec<String>,
    options: Vec<&'static str>,
}

impl ScanContext {
    fn from_request(req: &MenuScanRequest) -> Self {
        let targets: Vec<String> = if req.paths.is_empty() {
            vec![".".into()]
        } else {
            req.paths.iter().map(|p| p.display().to_string()).collect()
        };
        let (mode_label, label) = match req.mode {
            MenuScanMode::Files => {
                if targets.len() > 1 {
                    (
                        "parallel filesystem",
                        format!("{} targets in parallel", targets.len()),
                    )
                } else {
                    ("filesystem", targets[0].clone())
                }
            }
            MenuScanMode::GitHistory => (
                "git history",
                format!("git history of {}", targets[0]),
            ),
            MenuScanMode::GitStaged => (
                "git staged",
                format!("staged changes in {}", targets[0]),
            ),
        };
        let mut options = Vec::new();
        if req.include_pii {
            options.push("pii");
        }
        if req.scan_archives {
            options.push("archives");
        }
        if req.scan_mail {
            options.push("email");
        }
        if req.include_ignored {
            options.push("ignored");
        }
        if req.redact {
            options.push("masked");
        }
        Self {
            label,
            mode_label,
            targets,
            options,
        }
    }

    fn for_rescan(root_path: &Path) -> Self {
        let target = root_path.display().to_string();
        Self {
            label: target.clone(),
            mode_label: "rescan",
            targets: vec![target],
            options: Vec::new(),
        }
    }
}

/// Runs `work` on a background thread while rendering the active two-pane scan view
/// (left: scope & live severity summary, right/second pane: live progress & results).
fn run_with_progress<T: Send>(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    ctx: &ScanContext,
    work: impl FnOnce(Arc<ScanProgress>) -> Result<T> + Send,
) -> Result<T> {
    let progress = Arc::new(ScanProgress::new());
    let done = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    std::thread::scope(|scope| {
        let p_worker = Arc::clone(&progress);
        let d_worker = Arc::clone(&done);
        let handle = scope.spawn(move || {
            let res = work(p_worker);
            d_worker.store(true, Ordering::Release);
            res
        });
        let mut tick: usize = 0;
        while !done.load(Ordering::Acquire) {
            let _ = terminal.draw(|f| draw_scanning(f, ctx, &progress, started.elapsed(), tick));
            tick = tick.wrapping_add(1);
            if event::poll(Duration::from_millis(60)).unwrap_or(false) {
                if let Ok(Event::Key(k)) = event::read() {
                    if k.kind == KeyEventKind::Press
                        && ((k.modifiers.contains(KeyModifiers::CONTROL)
                            && k.code == KeyCode::Char('c'))
                            || matches!(k.code, KeyCode::Esc | KeyCode::Char('q')))
                    {
                        progress.cancelled.store(true, Ordering::Release);
                    }
                }
            }
        }
        let res = handle
            .join()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("scan worker panicked")));
        if progress.is_cancelled() {
            Err(anyhow::anyhow!("cancelled"))
        } else {
            res
        }
    })
}

/// Launches the full-screen interactive triage TUI. Returns how many findings of at
/// least `min_severity` were left open.
pub fn run_tui(opts: TuiOptions) -> Result<usize> {
    enable_raw_mode().context("failed to enable terminal raw mode (is stdout a TTY?)")?;
    let _guard = TerminalGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;

    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let mut app = TuiApp::new(opts.report, opts.root_path)
        .with_baseline(Some(opts.baseline_path), opts.accepted)
        .with_fingerprint_aliases(opts.fingerprint_aliases)
        .with_hidden_context(opts.hidden_values, opts.hidden_sensitive_files)
        .with_staged(opts.staged)
        .with_min_severity(opts.min_severity)
        .with_menu(opts.initial_menu, opts.rules, opts.start_in_menu);
    if !opts.start_in_menu {
        app.show_unredacted = opts.plaintext;
        if let Some(u) = app.report.stats.unscanned.first() {
            let n = app.report.stats.unscanned.len();
            app.status_message =
                format!("{n} not scanned, e.g. {} ({}) · U lists all", u.path, u.reason);
        }
    }
    let mut last_menu_req: Option<MenuScanRequest> = None;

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
        match app.handle_key_event(key.code, key.modifiers) {
            KeyAction::Continue => {}
            KeyAction::Quit => break,
            KeyAction::Copy { text, what } => {
                app.status_message = match copy_to_clipboard(&text) {
                    Ok(()) => format!("copied {what} to clipboard"),
                    Err(e) => format!("copy failed: {e}"),
                };
            }
            KeyAction::StartScan(req) => {
                let ctx = ScanContext::from_request(&req);
                let run_menu_scan = opts.run_menu_scan;
                match run_with_progress(&mut terminal, &ctx, |p| run_menu_scan(&req, p)) {
                    Ok(outcome) => {
                        last_menu_req = Some(req.clone());
                        app.load_scan_outcome(outcome, req);
                    }
                    Err(e) if e.to_string() == "cancelled" => {
                        app.status_message = "scan cancelled".into();
                    }
                    Err(e) => {
                        app.status_message = format!("scan failed: {e:#}");
                    }
                }
            }
            KeyAction::Rescan => {
                let res = match &last_menu_req {
                    Some(req) => {
                        let ctx = ScanContext::from_request(req);
                        let run_menu_scan = opts.run_menu_scan;
                        run_with_progress(&mut terminal, &ctx, |p| {
                            run_menu_scan(req, p).map(RescanOutcome::from)
                        })
                    }
                    None => {
                        let ctx = ScanContext::for_rescan(&app.root_path);
                        let rescan = opts.rescan;
                        run_with_progress(&mut terminal, &ctx, rescan)
                    }
                };
                app.status_message = match res {
                    Ok(outcome) => {
                        app.fingerprint_aliases = outcome.fingerprint_aliases;
                        app.hidden_values = outcome.hidden_values;
                        app.hidden_sensitive_files = outcome.hidden_sensitive_files;
                        app.replace_report(outcome.report);
                        let open = app.open_count(opts.min_severity);
                        format!("rescanned · {open} open")
                    }
                    Err(e) if e.to_string() == "cancelled" => "rescan cancelled".into(),
                    Err(e) => format!("rescan failed: {e:#}"),
                };
            }
            KeyAction::OpenEditor(disk_path, line) => {
                let _ = disable_raw_mode();
                let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen, cursor::Show);
                let res = open_in_editor(&disk_path, line);
                let _ = enable_raw_mode();
                let _ = execute!(terminal.backend_mut(), EnterAlternateScreen, cursor::Hide);
                terminal.clear()?;
                match res {
                    Ok(()) => app.refresh_after_editor(&disk_path),
                    Err(e) => app.status_message = format!("editor failed: {e}"),
                }
            }
        }
    }
    Ok(app.open_count(opts.min_severity))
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

/// Smallest terminal (columns, rows) anything is drawn on.
const MIN_SIZE: (u16, u16) = (8, 4);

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

    if area.height < MIN_SIZE.1 || area.width < MIN_SIZE.0 {
        // A pane resized to nothing must not take unsaved triage down with it.
        frame.render_widget(Paragraph::new("…"), area);
        return;
    }
    let menu_bg = matches!(app.mode, InputMode::Menu | InputMode::MenuEditPath)
        || (matches!(app.mode, InputMode::Help | InputMode::Rules | InputMode::ConfirmQuit)
            && (matches!(app.return_mode, InputMode::Menu | InputMode::MenuEditPath)
                || !app.has_scan));
    let view_bg = !menu_bg
        && (app.mode == InputMode::View
            || (matches!(
                app.mode,
                InputMode::ConfirmRedact
                    | InputMode::ConfirmQuit
                    | InputMode::Help
                    | InputMode::Unscanned
            ) && app.return_mode == InputMode::View));
    if view_bg && app.selected_finding_index().is_none() {
        app.mode = InputMode::Normal;
        app.return_mode = InputMode::Normal;
    }
    if menu_bg {
        draw_menu(frame, app);
    } else if view_bg && app.selected_finding_index().is_some() {
        draw_view(frame, app);
    } else {
        draw_header(frame, app, rows[0]);
        draw_divider(frame, app, rows[1]);
        draw_body(frame, app, rows[2]);
        draw_footer(frame, app, rows[3]);
    }

    match app.mode {
        InputMode::ConfirmRedact => draw_confirm_redact(frame, app),
        InputMode::ConfirmBulkIgnore => draw_confirm_bulk_ignore(frame, app),
        InputMode::ConfirmQuit => draw_confirm_quit(frame, app),
        InputMode::Unscanned => draw_unscanned(frame, app),
        InputMode::Rules => draw_rules(frame, app),
        InputMode::Help => draw_help(frame, app),
        _ => {}
    }

    // Whatever was drawn comes from scanned files, paths and commits. None of it may
    // reach the terminal as a control code.
    for cell in frame.buffer_mut().content.iter_mut() {
        if cell.symbol().chars().any(is_terminal_control) {
            cell.set_symbol("\u{fffd}");
        }
    }
}

fn draw_scanning(
    frame: &mut Frame,
    ctx: &ScanContext,
    progress: &ScanProgress,
    elapsed: Duration,
    tick: usize,
) {
    let area = frame.area();
    if area.height < MIN_SIZE.1 || area.width < MIN_SIZE.0 {
        frame.render_widget(Paragraph::new("…"), area);
        return;
    }
    const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let spin = SPINNER[tick % SPINNER.len()];

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(area);

    // Top bar
    let brand_right = "legitbiz[research] · research.legitbiz.xyz ";
    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Min(14),
            Constraint::Length((brand_right.len() as u16).min(area.width / 2)),
        ])
        .split(rows[0]);
    let scan_state = if progress.is_cancelled() {
        "cancelling…"
    } else {
        "scanning"
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" keyhound", bold(theme::ACCENT)),
            Span::styled(format!(" v{}", env!("CARGO_PKG_VERSION")), fg(theme::FAINT)),
            Span::styled(format!("  {spin} {scan_state}"), bold(theme::TEXT)),
            Span::styled(format!(" ({})", ctx.mode_label), fg(theme::DIM)),
        ])),
        top_cols[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(brand_right, fg(theme::ACCENT))))
            .alignment(Alignment::Right),
        top_cols[1],
    );
    frame.render_widget(
        Paragraph::new(Span::styled("─".repeat(area.width as usize), fg(theme::FAINT))),
        rows[1],
    );

    let files = progress.files_scanned.load(Ordering::Relaxed);
    let findings = progress.findings.load(Ordering::Relaxed);
    let crit = progress.critical.load(Ordering::Relaxed);
    let high = progress.high.load(Ordering::Relaxed);
    let med = progress.medium.load(Ordering::Relaxed);
    let low = progress.low.load(Ordering::Relaxed);
    let bytes = progress.bytes_scanned.load(Ordering::Relaxed);
    let commits_done = progress.commits_scanned.load(Ordering::Relaxed);
    let commits_total = progress.commits_total.load(Ordering::Relaxed);
    let current = progress.current();

    // Two-pane active scan workspace:
    //   First pane:  scan scope, target directories & live severity breakdown
    //   Second pane: live progress bar + streaming findings results
    let wide = rows[2].width >= 92;
    let panes = if wide {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(36), Constraint::Percentage(64)])
            .split(rows[2])
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(7.min(rows[2].height / 2)), Constraint::Min(6)])
            .split(rows[2])
    };

    // --- First pane: Scan Scope & Live Severity Summary ---
    let left_block = Block::default().padding(Padding::new(2, 1, 1, 0));
    let left_inner = left_block.inner(panes[0]);
    frame.render_widget(left_block, panes[0]);

    let mut left_lines: Vec<Line> = Vec::new();
    left_lines.push(Line::from(vec![
        Span::styled("SCAN TARGETS", bold(theme::ACCENT)),
        Span::styled(
            format!(
                "  · {} {}",
                ctx.targets.len(),
                if ctx.targets.len() == 1 { "target" } else { "targets" }
            ),
            fg(theme::DIM),
        ),
    ]));
    if wide {
        left_lines.push(Line::from(""));
    }

    let max_targets = if wide {
        (left_inner.height as usize).saturating_sub(10).clamp(1, 12)
    } else {
        2
    };
    let dot = if (tick / 4).is_multiple_of(2) { "●" } else { "◉" };
    for t in ctx.targets.iter().take(max_targets) {
        let shown = left_truncate(t, (left_inner.width as usize).saturating_sub(3).max(8));
        left_lines.push(Line::from(vec![
            Span::styled(format!("{dot} "), bold(theme::ACCENT)),
            Span::styled(shown, fg(theme::TEXT)),
        ]));
    }
    if ctx.targets.len() > max_targets {
        left_lines.push(Line::from(Span::styled(
            format!("  +{} more in parallel", ctx.targets.len() - max_targets),
            fg(theme::FAINT),
        )));
    }

    if !ctx.options.is_empty() && wide {
        left_lines.push(Line::from(""));
        left_lines.push(Line::from(vec![
            Span::styled("OPTIONS  ", bold(theme::DIM)),
            Span::styled(ctx.options.join(" · "), fg(theme::FAINT)),
        ]));
    }

    // Live severity tally
    if wide {
        left_lines.push(Line::from(""));
        left_lines.push(Line::from(Span::styled("LIVE SUMMARY", bold(theme::DIM))));
        let sev_row = |label: &'static str, count: usize, sev: Severity| {
            let count_style = if count > 0 {
                bold(theme::severity(sev))
            } else {
                fg(theme::FAINT)
            };
            Line::from(vec![
                Span::styled(format!("{label}  "), bold(theme::severity(sev))),
                Span::styled(format!("{count:>6}"), count_style),
            ])
        };
        left_lines.push(sev_row("CRIT", crit, Severity::Critical));
        left_lines.push(sev_row("HIGH", high, Severity::High));
        left_lines.push(sev_row("MED ", med, Severity::Medium));
        left_lines.push(sev_row("LOW ", low, Severity::Low));
    } else {
        left_lines.push(Line::from(vec![
            Span::styled(format!("CRIT {crit}  "), bold(theme::severity(Severity::Critical))),
            Span::styled(format!("HIGH {high}  "), bold(theme::severity(Severity::High))),
            Span::styled(format!("MED {med}  "), bold(theme::severity(Severity::Medium))),
            Span::styled(format!("LOW {low}"), fg(theme::DIM)),
        ]));
    }
    frame.render_widget(Paragraph::new(left_lines), left_inner);

    // --- Second pane: Live Progress + Live Streaming Results ---
    let right_block = if wide {
        Block::default()
            .borders(Borders::LEFT)
            .border_style(fg(theme::FAINT))
            .padding(Padding::new(2, 2, 1, 0))
    } else {
        Block::default()
            .borders(Borders::TOP)
            .border_style(fg(theme::FAINT))
            .padding(Padding::new(2, 2, 1, 0))
    };
    let right_inner = right_block.inner(panes[1]);
    frame.render_widget(right_block, panes[1]);

    let right_w = right_inner.width as usize;
    let progress_h = 6u16.min(right_inner.height);
    let right_sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(progress_h), Constraint::Min(0)])
        .split(right_inner);

    // Top of second pane: Progress bar, counters, current path
    let bar_w = right_w.saturating_sub(10).clamp(10, 56);
    let (mut bar_spans, pct_suffix) = if commits_total > 0 {
        let filled = ((commits_done.min(commits_total) * bar_w) / commits_total).min(bar_w);
        let pct = (commits_done.min(commits_total) * 100) / commits_total;
        (
            vec![
                Span::styled("━".repeat(filled), fg(theme::ACCENT)),
                Span::styled("─".repeat(bar_w - filled), fg(theme::FAINT)),
            ],
            format!("  {pct:>3}%"),
        )
    } else {
        let seg = (bar_w / 4).clamp(4, 14);
        let travel = bar_w.saturating_sub(seg).max(1);
        let phase = tick % (travel * 2);
        let pos = if phase <= travel { phase } else { travel * 2 - phase };
        let left = pos.min(bar_w);
        let mid = seg.min(bar_w - left);
        let right = bar_w - left - mid;
        (
            vec![
                Span::styled("─".repeat(left), fg(theme::FAINT)),
                Span::styled("━".repeat(mid), fg(theme::ACCENT)),
                Span::styled("─".repeat(right), fg(theme::FAINT)),
            ],
            format!("  {:.1}s", elapsed.as_secs_f64()),
        )
    };
    bar_spans.push(Span::styled(pct_suffix, bold(theme::TEXT)));

    let mut stat_parts = Vec::new();
    if commits_total > 0 {
        stat_parts.push(format!("{commits_done}/{commits_total} commits"));
    } else if commits_done > 0 {
        stat_parts.push(format!("{commits_done} commits"));
    } else {
        stat_parts.push(format!("{files} file{}", if files == 1 { "" } else { "s" }));
    }
    stat_parts.push(format!(
        "{findings} finding{}",
        if findings == 1 { "" } else { "s" }
    ));
    stat_parts.push(human_size(bytes));
    if commits_total > 0 {
        stat_parts.push(format!("{:.1}s", elapsed.as_secs_f64()));
    }

    let current_line = if current.is_empty() {
        Line::from(Span::styled(
            "▸ walking targets in parallel…",
            fg(theme::FAINT),
        ))
    } else {
        Line::from(vec![
            Span::styled("▸ ", fg(theme::ACCENT)),
            Span::styled(
                left_truncate(&current, right_w.saturating_sub(2).max(8)),
                fg(theme::FAINT),
            ),
        ])
    };

    let progress_lines = vec![
        Line::from(vec![
            Span::styled(format!("{spin}  "), bold(theme::ACCENT)),
            Span::styled("PROGRESS  ", bold(theme::ACCENT)),
            Span::styled(
                right_truncate(&ctx.label, right_w.saturating_sub(14).max(8)),
                bold(theme::TEXT),
            ),
        ]),
        Line::from(bar_spans),
        Line::from(Span::styled(stat_parts.join(" · "), fg(theme::DIM))),
        current_line,
    ];
    frame.render_widget(Paragraph::new(progress_lines), right_sections[0]);

    // Bottom of second pane: Live Results feed
    let results_area = right_sections[1];
    if results_area.height >= 2 {
        let header_title = format!(" LIVE RESULTS ({findings}) ");
        let rule_fill = right_w.saturating_sub(header_title.len() + 3);
        let mut res_lines: Vec<Line> = vec![Line::from(vec![
            Span::styled("───", fg(theme::FAINT)),
            Span::styled(
                header_title,
                bold(if findings > 0 { theme::VALUE } else { theme::DIM }),
            ),
            Span::styled("─".repeat(rule_fill), fg(theme::FAINT)),
        ])];

        let list_slots = (results_area.height as usize).saturating_sub(1);
        let recent = progress.recent_findings(list_slots);
        if recent.is_empty() {
            res_lines.push(Line::from(Span::styled(
                "  no findings yet — streaming hits live as workers scan…",
                fg(theme::FAINT),
            )));
        } else {
            let show_more = findings > recent.len() && list_slots >= 2;
            let visible = if show_more {
                list_slots.saturating_sub(1)
            } else {
                list_slots
            };
            let rule_w = recent
                .iter()
                .take(visible)
                .map(|r| UnicodeWidthStr::width(r.rule_id.as_str()))
                .max()
                .unwrap_or(14)
                .clamp(12, 24);
            let show_preview = right_w >= 68;
            let preview_w = if show_preview { 18usize } else { 0 };
            let loc_w = right_w
                .saturating_sub(8 + rule_w + if show_preview { preview_w + 2 } else { 0 })
                .max(10);

            for item in recent.iter().take(visible) {
                let rule = right_truncate(&item.rule_id, rule_w);
                let rule_pad =
                    " ".repeat(rule_w.saturating_sub(UnicodeWidthStr::width(rule.as_str())));
                let loc = left_truncate(&format!("{}:{}", item.path, item.line), loc_w);
                let mut spans = vec![
                    Span::styled(
                        theme::severity_label(item.severity),
                        bold(theme::severity(item.severity)),
                    ),
                    Span::raw("  "),
                    Span::styled(format!("{rule}{rule_pad}  "), fg(theme::TEXT)),
                    Span::styled(loc, fg(theme::DIM)),
                ];
                if show_preview && !item.preview.is_empty() {
                    spans.push(Span::raw("  "));
                    spans.push(Span::styled(
                        right_truncate(&item.preview, preview_w),
                        fg(theme::VALUE),
                    ));
                }
                res_lines.push(Line::from(spans));
            }
            if show_more {
                res_lines.push(Line::from(Span::styled(
                    format!(
                        "  … +{} more findings (opening full triage on completion)",
                        findings.saturating_sub(visible)
                    ),
                    fg(theme::FAINT),
                )));
            }
        }
        frame.render_widget(Paragraph::new(res_lines), results_area);
    }

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                " esc/q/ctrl-c cancel · local only · no network · ",
                fg(theme::FAINT),
            ),
            Span::styled("legitbiz[research] · ", fg(theme::DIM)),
            Span::styled(PROMO_URL, fg(theme::ACCENT)),
        ])),
        rows[3],
    );

    for cell in frame.buffer_mut().content.iter_mut() {
        if cell.symbol().chars().any(is_terminal_control) {
            cell.set_symbol("\u{fffd}");
        }
    }
}

fn draw_menu(frame: &mut Frame, app: &TuiApp) {
    let area = frame.area();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // brand bar
            Constraint::Length(1), // divider
            Constraint::Min(3),    // single-pane menu body
            Constraint::Length(1), // footer
        ])
        .split(area);

    // Top brand bar
    let brand_right = "legitbiz[research] · research.legitbiz.xyz ";
    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Min(14),
            Constraint::Length((brand_right.len() as u16).min(area.width / 2)),
        ])
        .split(rows[0]);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" keyhound", bold(theme::ACCENT)),
            Span::styled(format!(" v{}", env!("CARGO_PKG_VERSION")), fg(theme::FAINT)),
            Span::styled("  secret, PII & card scanner", fg(theme::DIM)),
        ])),
        top_cols[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(brand_right, fg(theme::ACCENT))))
            .alignment(Alignment::Right),
        top_cols[1],
    );
    frame.render_widget(
        Paragraph::new(Span::styled("─".repeat(area.width as usize), fg(theme::FAINT))),
        rows[1],
    );

    // Clean, focused single-pane centered layout (no two-pane clutter on the menu).
    let body = rows[2];
    let outer_w = body.width.min(86);
    let container = Rect {
        x: body.x + (body.width.saturating_sub(outer_w)) / 2,
        y: body.y,
        width: outer_w,
        height: body.height,
    };

    let show_promo = container.height >= 18;
    let promo_h = if show_promo { 5 } else { 3 };
    let v_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(promo_h), // research.legitbiz.xyz promo card
            Constraint::Min(6),          // single focused panel (actions OR targets picker)
        ])
        .split(container);

    // Promo banner for research.legitbiz.xyz
    if show_promo {
        let promo_area = Rect {
            x: v_chunks[0].x + 1,
            y: v_chunks[0].y + 1,
            width: v_chunks[0].width.saturating_sub(2),
            height: 4,
        };
        let promo_block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(fg(theme::ACCENT))
            .title(Span::styled(" legitbiz[research] ", bold(theme::ACCENT)))
            .padding(Padding::horizontal(2));
        let promo_inner = promo_block.inner(promo_area);
        frame.render_widget(promo_block, promo_area);

        let tagline = Line::from(Span::styled(
            "your repo remembers every key you ever pasted into it · take back your stack",
            fg(theme::DIM),
        ));
        let url_line = Line::from(vec![
            Span::styled("▸ ", bold(theme::ACCENT)),
            Span::styled(PROMO_URL, bold(theme::VALUE)),
            Span::styled("   ", fg(theme::FAINT)),
            Span::styled("[?]", bold(theme::ACCENT)),
            Span::styled(" help & example workflows", fg(theme::DIM)),
        ]);
        frame.render_widget(Paragraph::new(vec![tagline, url_line]), promo_inner);
    } else {
        let compact = Rect {
            x: v_chunks[0].x + 1,
            y: v_chunks[0].y + 1,
            width: v_chunks[0].width.saturating_sub(2),
            height: 2,
        };
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(vec![
                    Span::styled("legitbiz[research]  ", bold(theme::ACCENT)),
                    Span::styled(PROMO_URL, bold(theme::VALUE)),
                    Span::styled("  [?] help", fg(theme::DIM)),
                ]),
                Line::from(Span::styled(
                    "high-speed local secret, PII & payment card scanner",
                    fg(theme::FAINT),
                )),
            ]),
            compact,
        );
    }

    let main_area = Rect {
        x: v_chunks[1].x + 1,
        y: v_chunks[1].y + 1,
        width: v_chunks[1].width.saturating_sub(2),
        height: v_chunks[1].height.saturating_sub(1),
    };

    match app.menu_focus {
        MenuFocus::Actions => draw_menu_actions(frame, app, main_area),
        MenuFocus::Targets => draw_menu_targets(frame, app, main_area),
    }

    // Footer
    let footer = if app.mode == InputMode::MenuEditPath {
        let p = app.menu_target_path();
        let (badge, color) = if p.is_dir() {
            (" ✓ dir", theme::OK)
        } else if p.is_file() {
            (" ✓ file", theme::OK)
        } else {
            (" ✗ not found", theme::severity(Severity::High))
        };
        Line::from(vec![
            Span::styled(" target ", bold(theme::ACCENT)),
            Span::styled(app.menu_path_buf.clone(), fg(theme::TEXT)),
            Span::styled("▏", fg(theme::ACCENT)),
            Span::styled(badge, fg(color)),
            Span::styled("   enter apply · esc cancel", fg(theme::FAINT)),
        ])
    } else if !app.status_message.is_empty() {
        status_line(&app.status_message)
    } else if app.menu_focus == MenuFocus::Targets {
        let keys = [
            ("↑/↓", "move"),
            ("space", "toggle"),
            ("a", "all high-value"),
            ("enter", "scan in parallel"),
            ("esc", "back"),
            ("?", "help"),
            ("q", "quit"),
        ];
        key_hints(&keys, rows[3].width)
    } else {
        let mut keys = vec![
            ("↑/↓", "move"),
            ("enter", "run"),
            ("1-7", "jump"),
            ("d", "high-value dirs"),
            ("t", "path"),
            ("p/a/e/h/u", "options"),
            ("?", "help"),
            ("q", "quit"),
        ];
        if app.has_scan {
            keys.insert(2, ("esc", "resume triage"));
        }
        key_hints(&keys, rows[3].width)
    };
    frame.render_widget(Paragraph::new(footer), rows[3]);
}

fn draw_menu_actions(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(fg(theme::FAINT))
        .title(Span::styled(" launch scan ", bold(theme::TEXT)))
        .padding(Padding::new(2, 2, 1, 0));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let target_label =
        left_truncate(&app.menu_path_buf, (inner.width as usize).saturating_sub(34).max(10));
    let checked_n = app.menu_presets.iter().filter(|p| p.selected && p.exists).count();
    let existing_n = app.menu_presets.iter().filter(|p| p.exists).count();
    let targets_hint = if checked_n > 0 {
        format!("{checked_n} selected · multi-dir parallel")
    } else {
        format!("{existing_n} found (~/.ssh, ~/.aws, ~/.config, /etc…)")
    };
    let rules_hint = if app.rules.is_empty() {
        "built-in + custom".to_string()
    } else {
        format!("{} active", app.rules.len())
    };

    let items: [(&str, &str, String); 7] = [
        ("1", "Scan working tree", target_label.clone()),
        ("2", "High-value directories", targets_hint),
        ("3", "Scan git history", target_label.clone()),
        ("4", "Scan staged changes", target_label),
        ("5", "Change target path", "edit path (t)".into()),
        ("6", "Browse detection rules", rules_hint),
        ("7", "Help & example workflows", "shortcuts & guides (?)".into()),
    ];

    let mut lines: Vec<Line> = Vec::new();
    if app.has_scan {
        let open = app.open_count(Severity::Low);
        lines.push(Line::from(vec![
            Span::styled("● ", bold(theme::OK)),
            Span::styled(
                format!("active scan ready ({open} open) · press esc to resume triage"),
                fg(theme::DIM),
            ),
        ]));
        lines.push(Line::from(""));
    }

    let max_hint = (inner.width as usize).saturating_sub(35);
    for (i, (num, title, hint)) in items.iter().enumerate() {
        let selected = app.menu_action == i;
        let bg = if selected {
            Style::default().bg(theme::SELECTED)
        } else {
            Style::default()
        };
        let bar = if selected {
            Span::styled("▌ ", fg(theme::ACCENT).bg(theme::SELECTED))
        } else {
            Span::raw("  ")
        };
        let num_style = if selected {
            bold(theme::ACCENT).bg(theme::SELECTED)
        } else {
            bold(theme::DIM)
        };
        let title_style = if i == 6 {
            if selected {
                bold(theme::ACCENT).bg(theme::SELECTED)
            } else {
                fg(theme::ACCENT)
            }
        } else if selected {
            bold(theme::TEXT).bg(theme::SELECTED)
        } else {
            fg(theme::TEXT)
        };
        let hint_text = if max_hint >= 6 {
            format!("  {}", right_truncate(hint, max_hint))
        } else {
            String::new()
        };
        let mut row = vec![
            bar,
            Span::styled(format!("{num}  "), num_style),
            Span::styled(format!("{title:<26}"), title_style),
            Span::styled(hint_text, fg(theme::DIM).patch(bg)),
        ];
        if selected {
            let used: usize = row
                .iter()
                .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
                .sum();
            let pad = (inner.width as usize).saturating_sub(used);
            if pad > 0 {
                row.push(Span::styled(" ".repeat(pad), bg));
            }
        }
        lines.push(Line::from(row));
    }

    // Options toggles neatly integrated underneath inside the same clean pane.
    let toggle = |on: bool, key: &'static str, name: &'static str| -> Vec<Span<'static>> {
        let mark = if on { "✓" } else { " " };
        let box_style = if on { bold(theme::OK) } else { fg(theme::FAINT) };
        let name_style = if on { fg(theme::TEXT) } else { fg(theme::DIM) };
        vec![
            Span::styled(format!("[{mark}] "), box_style),
            Span::styled(key, bold(theme::ACCENT)),
            Span::styled(format!(" {name}   "), name_style),
        ]
    };

    if inner.height as usize >= lines.len() + 3 {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "─".repeat(inner.width as usize),
            fg(theme::FAINT),
        )));
        let mut opt_row = vec![Span::styled("options  ", bold(theme::DIM))];
        opt_row.extend(toggle(app.menu_req.include_pii, "p", "pii"));
        opt_row.extend(toggle(app.menu_req.scan_archives, "a", "archives"));
        opt_row.extend(toggle(app.menu_req.scan_mail, "e", "email"));
        if inner.width >= 72 {
            opt_row.extend(toggle(app.menu_req.include_ignored, "h", "ignored"));
            opt_row.extend(toggle(app.menu_req.redact, "u", "masked"));
            lines.push(Line::from(opt_row));
        } else {
            lines.push(Line::from(opt_row));
            let mut opt_row2 = vec![Span::raw("         ")];
            opt_row2.extend(toggle(app.menu_req.include_ignored, "h", "ignored"));
            opt_row2.extend(toggle(app.menu_req.redact, "u", "masked"));
            lines.push(Line::from(opt_row2));
        }
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_menu_targets(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let checked_n = app.menu_presets.iter().filter(|p| p.selected && p.exists).count();
    let title = if checked_n > 0 {
        format!(" high-value directories · {checked_n} selected ")
    } else {
        " high-value directories · parallel multi-dir scan ".to_string()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(fg(theme::ACCENT))
        .title(Span::styled(title, bold(theme::ACCENT)))
        .padding(Padding::new(2, 2, 1, 0));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let subtitle = if checked_n > 0 {
        format!("{checked_n} selected · enter scans all simultaneously · space toggle · esc back")
    } else {
        "space select multiple · a select all detected · enter scan selected · esc back".to_string()
    };

    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(
            right_truncate(&subtitle, inner.width as usize),
            fg(if checked_n > 0 { theme::OK } else { theme::DIM }),
        )),
        Line::from(""),
    ];

    let list_h = (inner.height as usize).saturating_sub(lines.len()).max(1);
    let total = app.menu_presets.len();
    let sel = app.menu_preset_sel.min(total.saturating_sub(1));
    let scroll = if sel >= list_h { sel + 1 - list_h } else { 0 };
    let label_w = app
        .menu_presets
        .iter()
        .map(|p| UnicodeWidthStr::width(p.label.as_str()))
        .max()
        .unwrap_or(12)
        .min(18);
    let hint_w = (inner.width as usize).saturating_sub(label_w + 10);

    for (i, preset) in app.menu_presets.iter().enumerate().skip(scroll).take(list_h) {
        let is_cur = i == sel;
        let bg = if is_cur {
            Style::default().bg(theme::SELECTED)
        } else {
            Style::default()
        };
        let bar = if is_cur {
            Span::styled("▌ ", fg(theme::ACCENT).bg(theme::SELECTED))
        } else {
            Span::raw("  ")
        };
        let checkbox = if !preset.exists {
            Span::styled(" –  ", fg(theme::FAINT).patch(bg))
        } else if preset.selected {
            Span::styled("[✓] ", bold(theme::OK).patch(bg))
        } else {
            Span::styled("[ ] ", fg(theme::DIM).patch(bg))
        };
        let label_style = if !preset.exists {
            fg(theme::FAINT).patch(bg)
        } else if is_cur {
            bold(theme::TEXT).patch(bg)
        } else if preset.selected {
            bold(theme::ACCENT).patch(bg)
        } else {
            fg(theme::TEXT).patch(bg)
        };
        let label = right_truncate(&preset.label, label_w);
        let pad = " ".repeat(label_w.saturating_sub(UnicodeWidthStr::width(label.as_str())));
        let hint_text = if !preset.exists {
            "not found".to_string()
        } else if hint_w >= 8 {
            right_truncate(preset.hint, hint_w)
        } else {
            String::new()
        };
        let hint_style = if !preset.exists {
            fg(theme::FAINT).patch(bg)
        } else {
            fg(theme::DIM).patch(bg)
        };
        let mut row = vec![
            bar,
            checkbox,
            Span::styled(format!("{label}{pad}  "), label_style),
            Span::styled(hint_text, hint_style),
        ];
        if is_cur {
            let used: usize = row
                .iter()
                .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
                .sum();
            let extra = (inner.width as usize).saturating_sub(used);
            if extra > 0 {
                row.push(Span::styled(" ".repeat(extra), bg));
            }
        }
        lines.push(Line::from(row));
    }
    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_rules(frame: &mut Frame, app: &mut TuiApp) {
    let total = app.rules.len();
    let title = format!("detection rules ({total})");
    let max_h = frame.area().height.saturating_sub(2).max(4);
    let desired_h = (total.min(u16::MAX as usize - 6) as u16) + 6;
    let modal_h = desired_h.clamp(10.min(max_h), max_h);
    let modal_w = 82u16.min(frame.area().width.saturating_sub(2).max(24));
    let inner = modal(frame, modal_w, modal_h, theme::ACCENT, &title);
    let body_h = (inner.height as usize).saturating_sub(2).max(1);
    let max_scroll = total.saturating_sub(body_h);
    app.rules_scroll = app.rules_scroll.min(max_scroll);
    let scroll = app.rules_scroll;
    let items = &app.rules;
    let inner_w = inner.width as usize;

    let mut lines: Vec<Line> = items
        .iter()
        .skip(scroll)
        .take(body_h)
        .map(|r| {
            let id = right_truncate(&r.id, 26);
            let id_pad = " ".repeat(26usize.saturating_sub(UnicodeWidthStr::width(id.as_str())));
            let desc_w = inner_w.saturating_sub(44).max(8);
            Line::from(vec![
                Span::styled(theme::severity_label(r.severity), bold(theme::severity(r.severity))),
                Span::raw("  "),
                Span::styled(format!("{id}{id_pad}  "), fg(theme::TEXT)),
                Span::styled(format!("{:<9}  ", r.category.as_str()), fg(theme::ACCENT)),
                Span::styled(right_truncate(&r.description, desc_w), fg(theme::DIM)),
            ])
        })
        .collect();
    while lines.len() < body_h {
        lines.push(Line::from(""));
    }
    let pos_hint = if items.len() > body_h {
        format!(
            "   {}-{} of {}",
            scroll + 1,
            (scroll + body_h).min(items.len()),
            items.len()
        )
    } else {
        String::new()
    };
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("j/k", bold(theme::DIM)),
        Span::styled(" scroll   ", fg(theme::FAINT)),
        Span::styled("esc", bold(theme::DIM)),
        Span::styled(" close", fg(theme::FAINT)),
        Span::styled(pos_hint, fg(theme::FAINT)),
    ]));
    frame.render_widget(Paragraph::new(lines), inner);
}

fn left_truncate(s: &str, max_cols: usize) -> String {
    if UnicodeWidthStr::width(s) <= max_cols {
        return s.to_string();
    }
    if max_cols <= 1 {
        return String::new();
    }
    let budget = max_cols - 1;
    let mut used = 0;
    let mut kept: Vec<char> = Vec::new();
    for c in s.chars().rev() {
        let w = char_width(c);
        if used + w > budget {
            break;
        }
        used += w;
        kept.push(c);
    }
    kept.reverse();
    let tail: String = kept.into_iter().collect();
    format!("…{tail}")
}

fn right_truncate(s: &str, max_cols: usize) -> String {
    if UnicodeWidthStr::width(s) <= max_cols {
        return s.to_string();
    }
    if max_cols <= 1 {
        return String::new();
    }
    let budget = max_cols - 1;
    let mut used = 0;
    let mut out = String::new();
    for c in s.chars() {
        let w = char_width(c);
        if used + w > budget {
            break;
        }
        used += w;
        out.push(c);
    }
    out.push('…');
    out
}

fn status_line(msg: &str) -> Line<'static> {
    let lower = msg.to_ascii_lowercase();
    let (icon, color) = if lower.contains("failed")
        || lower.starts_with("cannot ")
        || lower.contains("can't ")
        || lower.starts_with("not exported")
        || lower.starts_with("whole-file")
    {
        (" ✗ ", theme::severity(Severity::Critical))
    } else if lower.starts_with("saved ")
        || lower.starts_with("redacted ")
        || lower.starts_with("exported ")
        || lower.starts_with("copied ")
        || lower.starts_with("rescanned ")
    {
        (" ✓ ", theme::OK)
    } else {
        (" ● ", theme::ACCENT)
    };
    Line::from(vec![
        Span::styled(icon, bold(color)),
        Span::styled(msg.to_string(), fg(theme::TEXT)),
    ])
}

fn draw_divider(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let w = area.width as usize;
    if w == 0 {
        return;
    }
    let total = app.report.findings.len();
    if total == 0 || w < 38 {
        frame.render_widget(
            Paragraph::new(Span::styled("─".repeat(w), fg(theme::FAINT))),
            area,
        );
        return;
    }
    let triaged = app
        .statuses
        .iter()
        .filter(|&&st| st != TriageStatus::Open)
        .count();
    let bar_w = 10usize;
    let filled = (triaged * bar_w + total / 2) / total;
    let label = format!(" {triaged}/{total} triaged ");
    let right_w = 1 + bar_w + label.len();
    let left_w = w.saturating_sub(right_w);
    let line = Line::from(vec![
        Span::styled("─".repeat(left_w), fg(theme::FAINT)),
        Span::raw(" "),
        Span::styled("━".repeat(filled), fg(theme::OK)),
        Span::styled("─".repeat(bar_w - filled), fg(theme::FAINT)),
        Span::styled(
            label,
            fg(if triaged == total { theme::OK } else { theme::DIM }),
        ),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn draw_header(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let s = &app.report.stats;
    let mut stat_spans: Vec<Span> = Vec::new();
    let mut stat_cols: usize = 0;
    let mut push_stat = |text: String, style: Style| {
        if !stat_spans.is_empty() {
            stat_spans.push(Span::styled(" · ", fg(theme::FAINT)));
            stat_cols += 3;
        }
        stat_cols += UnicodeWidthStr::width(text.as_str());
        stat_spans.push(Span::styled(text, style));
    };
    if s.commits_scanned > 0 {
        push_stat(format!("{} commits", s.commits_scanned), fg(theme::FAINT));
    }
    let files = s.files_scanned;
    push_stat(
        format!("{files} file{}", if files == 1 { "" } else { "s" }),
        fg(theme::FAINT),
    );
    if s.archives_scanned > 0 {
        push_stat(format!("{} archives", s.archives_scanned), fg(theme::FAINT));
    }
    if s.emails_scanned > 0 {
        push_stat(format!("{} emails", s.emails_scanned), fg(theme::FAINT));
    }
    if s.baselined_count > 0 {
        push_stat(format!("{} baselined", s.baselined_count), fg(theme::FAINT));
    }
    if !s.unscanned.is_empty() {
        push_stat(
            format!("{} not scanned", s.unscanned.len()),
            fg(theme::VALUE),
        );
    }
    push_stat(
        format!("{} · {} ms", human_size(s.bytes_scanned), s.duration_ms),
        fg(theme::FAINT),
    );
    stat_spans.push(Span::raw(" "));
    stat_cols += 1;

    let stats_w = (stat_cols as u16).min(area.width.saturating_sub(12));
    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(12), Constraint::Length(stats_w)])
        .split(Rect { height: 1, ..area });

    let room = (top_cols[0].width as usize).saturating_sub(12);
    let root = left_truncate(&app.root_path.display().to_string(), room);
    let title = Line::from(vec![
        Span::styled(" keyhound", bold(theme::ACCENT)),
        Span::styled(format!("  {root}"), fg(theme::DIM)),
    ]);
    let stats_line = Line::from(stat_spans).alignment(Alignment::Right);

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
    } else {
        let ignored = app
            .statuses
            .iter()
            .filter(|&&st| st == TriageStatus::Ignored)
            .count();
        let cleaned = app
            .statuses
            .iter()
            .filter(|&&st| st == TriageStatus::Cleaned)
            .count();
        if ignored > 0 || cleaned > 0 {
            let open = app.statuses.len() - ignored - cleaned;
            counts.push(Span::styled("│ ", fg(theme::FAINT)));
            counts.push(Span::styled(format!("{open} open"), fg(theme::TEXT)));
            if ignored > 0 {
                counts.push(Span::styled(format!(" · {ignored} ignored"), fg(theme::DIM)));
            }
            if cleaned > 0 {
                counts.push(Span::styled(
                    format!(" · {cleaned} redacted"),
                    fg(theme::OK),
                ));
            }
        }
    }

    let mut filters: Vec<Span> = Vec::new();
    let mut filter_chars: usize = 0;
    let mut chip = |text: String, style: Style| {
        let rendered = format!(" {text} ");
        filter_chars += UnicodeWidthStr::width(rendered.as_str()) + 1;
        filters.push(Span::styled(rendered, style));
        filters.push(Span::raw(" "));
    };
    if app.unsaved_baseline {
        chip(
            "unsaved".into(),
            fg(theme::VALUE).bg(theme::SELECTED),
        );
    }
    if !app.show_unredacted {
        chip("masked".into(), fg(theme::DIM).bg(theme::SELECTED));
    }
    if let Some(sev) = app.severity_filter {
        chip(
            format!("≥ {}", theme::severity_label(sev).trim_end().to_lowercase()),
            fg(theme::ACCENT).bg(theme::SELECTED),
        );
    }
    if let Some(cat) = app.category_filter {
        chip(
            cat.as_str().to_string(),
            fg(theme::ACCENT).bg(theme::SELECTED),
        );
    }
    if app.triage_filter != TriageFilter::All {
        chip(
            app.triage_filter.label().to_string(),
            fg(theme::ACCENT).bg(theme::SELECTED),
        );
    }
    if app.sort_order != SortOrder::Severity {
        chip(
            format!("sort:{}", app.sort_order.label()),
            fg(theme::DIM).bg(theme::SELECTED),
        );
    }
    if !app.search_query.is_empty() && app.mode != InputMode::Search {
        chip(
            format!("/{}", app.search_query),
            fg(theme::ACCENT).bg(theme::SELECTED),
        );
    }
    let shown = app.filtered_indices.len();
    let total = app.report.findings.len();
    if shown != total {
        let label = format!("{shown} of {total} ");
        filter_chars += UnicodeWidthStr::width(label.as_str());
        filters.push(Span::styled(label, fg(theme::DIM)));
    }

    let bottom = Rect {
        y: area.y + 1,
        height: 1,
        ..area
    };
    let filters_w = (filter_chars as u16).min(area.width / 2);
    let bottom_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(0), Constraint::Length(filters_w)])
        .split(bottom);

    frame.render_widget(Paragraph::new(title), top_cols[0]);
    frame.render_widget(Paragraph::new(stats_line), top_cols[1]);
    frame.render_widget(Paragraph::new(Line::from(counts)), bottom_cols[0]);
    frame.render_widget(
        Paragraph::new(Line::from(filters)).alignment(Alignment::Right),
        bottom_cols[1],
    );
}

fn draw_body(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    if app.report.findings.is_empty() {
        let msg = Paragraph::new(vec![
            Line::from(Span::styled("✓", bold(theme::OK))),
            Line::from(""),
            Line::from(Span::styled("nothing to triage", fg(theme::DIM))),
            Line::from(Span::styled("m menu · R rescan · q quit", fg(theme::FAINT))),
        ])
        .alignment(Alignment::Center);
        frame.render_widget(msg, centered_rect_abs(32, 4, area));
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
            let msg = Paragraph::new(Span::styled(
                "nothing left in this view · esc clears filters · o cycles status",
                fg(theme::DIM),
            ));
            frame.render_widget(msg, inner);
        }
    }
}

fn draw_list(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    let height = area.height as usize;
    let total = app.filtered_indices.len();
    let has_scrollbar = total > height && area.width >= 20;
    let list_area = if has_scrollbar {
        Rect {
            width: area.width - 1,
            ..area
        }
    } else {
        area
    };

    let max_rule_w = ((list_area.width as usize) / 2).clamp(10, 26);
    let rule_w = app
        .filtered_indices
        .iter()
        .map(|&i| UnicodeWidthStr::width(app.report.findings[i].rule_id.as_str()))
        .max()
        .unwrap_or(0)
        .min(max_rule_w);

    // Fixed prefix width: bar(1) + marker(2) + sev(4) + gap(2) + rule_w + gap(2) = 11 + rule_w.
    let loc_w = (list_area.width as usize).saturating_sub(11 + rule_w);

    // Only the visible rows are built: formatting every finding on each key press is
    // what makes a list of thousands feel slow.
    let selected = app.list_state.selected();
    let pad = SCROLL_PADDING.min(height.saturating_sub(1) / 2);
    let mut offset = app.list_state.offset();
    if let Some(sel) = selected {
        offset = offset
            .min(sel.saturating_sub(pad))
            .max((sel + pad + 1).saturating_sub(height));
    }
    offset = offset.min(total.saturating_sub(height));
    *app.list_state.offset_mut() = offset;
    let items: Vec<ListItem> = app
        .filtered_indices
        .iter()
        .enumerate()
        .skip(offset)
        .take(height)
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
            let rule = right_truncate(&f.rule_id, rule_w);
            let rule_cols = UnicodeWidthStr::width(rule.as_str());
            let padded_rule = format!("{rule}{}", " ".repeat(rule_w.saturating_sub(rule_cols)));
            let loc = left_truncate(&format!("{}:{}", f.path, f.line), loc_w.max(8));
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
                Span::styled(padded_rule, rule_style),
                Span::raw("  "),
                Span::styled(loc, loc_style),
            ]))
        })
        .collect();

    let list = List::new(items).highlight_style(
        Style::default()
            .bg(theme::SELECTED)
            .add_modifier(Modifier::BOLD),
    );
    let mut visible = ListState::default().with_selected(selected.map(|s| s.saturating_sub(offset)));
    frame.render_stateful_widget(list, list_area, &mut visible);

    if has_scrollbar {
        let mut sb_state = ScrollbarState::new(total.saturating_sub(height).max(1))
            .position(offset)
            .viewport_content_length(height);
        let sb = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(None)
            .end_symbol(None)
            .track_symbol(Some("│"))
            .thumb_symbol("┃")
            .track_style(fg(theme::FAINT))
            .thumb_style(fg(theme::DIM));
        frame.render_stateful_widget(sb, area, &mut sb_state);
    }
}

/// Rows kept visible above and below the selection.
const SCROLL_PADDING: usize = 3;

fn remediation_hint(app: &TuiApp, f: &Finding) -> &'static str {
    if f.commit.is_some() {
        "git history · rotate the secret · i ignore"
    } else if f.path.contains("::") {
        "in archive/email · rotate the secret · i ignore"
    } else if crate::mail::is_mail_path(Path::new(&f.path)) {
        "email file · rotate the secret · v editor · i ignore"
    } else if is_whole_file_secret(f) {
        "whole-file secret · delete or encrypt file · v editor · i ignore"
    } else if app.resolve_disk_path(f).is_some() {
        "r redact on disk · v open in editor · i ignore"
    } else {
        "i to ignore · s to save baseline"
    }
}

fn status_span(app: &TuiApp, idx: usize) -> Span<'static> {
    match app.statuses[idx] {
        TriageStatus::Open => Span::raw(""),
        TriageStatus::Ignored => Span::styled("  ignored", fg(theme::DIM)),
        TriageStatus::Cleaned => Span::styled("  redacted", bold(theme::OK)),
    }
}

fn title_line(app: &TuiApp, idx: usize) -> Line<'static> {
    let f = &app.report.findings[idx];
    Line::from(vec![
        Span::styled(f.rule_id.clone(), bold(theme::TEXT)),
        Span::styled(
            format!("  {} · {}", f.severity.as_str(), f.category.as_str()),
            fg(theme::severity(f.severity)),
        ),
        status_span(app, idx),
    ])
}

fn location_line(f: &Finding) -> Line<'static> {
    Line::from(vec![
        Span::styled(f.path.clone(), fg(theme::TEXT)),
        Span::styled(format!(":{}:{}", f.line, f.column), fg(theme::DIM)),
    ])
}

/// The commit subject, with the values in it shown or hidden.
fn subject_of(c: &CommitInfo, shown: bool) -> &str {
    match (shown, c.raw_subject.is_empty()) {
        (_, true) => &c.subject,
        (true, _) => &c.raw_subject,
        (false, _) => &c.safe_subject,
    }
}

fn commit_line(f: &Finding, shown: bool) -> Option<Line<'static>> {
    let c = f.commit.as_ref()?;
    let short: String = c.sha.chars().take(10).collect();
    let date: String = c.date.chars().take(10).collect();
    Some(Line::from(vec![
        Span::styled(short, fg(theme::VALUE)),
        Span::styled(
            format!(" · {} · {} · {}", c.author, date, subject_of(c, shown)),
            fg(theme::DIM),
        ),
    ]))
}

fn draw_detail(frame: &mut Frame, app: &TuiApp, idx: usize, area: Rect) {
    let f = &app.report.findings[idx];
    let (width, height) = ((area.width as usize).max(1), area.height as usize);
    let value = if app.show_unredacted && !f.raw_secret.is_empty() {
        f.raw_secret.as_str()
    } else {
        f.redacted_secret.as_str()
    };
    // Wrapped, so a long key is readable in full; half the pane is left for context.
    // A whole-file finding's value is only its header, which the source shows anyway.
    let max_rows = if is_whole_file_secret(f) { 1 } else { (height / 2).max(1) };
    let (text, _) = display_line(value, &[]);
    let chars: Vec<char> = text.chars().collect();
    let ranges = wrap(&chars, width);
    let mut value_rows: Vec<Line> = ranges
        .iter()
        .take(max_rows)
        .map(|&(s, e)| chars[s..e].iter().collect::<String>())
        .map(|row| Line::from(Span::styled(row, bold(theme::VALUE))))
        .collect();
    if ranges.len() > max_rows {
        if let Some(&(s, e)) = ranges.get(max_rows - 1) {
            let mut end = e;
            let mut used: usize = chars[s..end].iter().map(|&c| char_width(c)).sum();
            while end > s && used + 1 > width {
                end -= 1;
                used = used.saturating_sub(char_width(chars[end]));
            }
            let trimmed: String = chars[s..end].iter().collect();
            if let Some(last) = value_rows.last_mut() {
                *last = Line::from(vec![
                    Span::styled(trimmed, bold(theme::VALUE)),
                    Span::styled("…", fg(theme::DIM)),
                ]);
            }
        }
    }
    let commit = commit_line(f, app.show_unredacted);

    let mut title = title_line(app, idx);
    if let Some(pos) = app.list_state.selected() {
        let counter = format!("{}/{}", pos + 1, app.filtered_indices.len());
        let title_w: usize = title
            .spans
            .iter()
            .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
            .sum();
        if width > title_w + counter.len() + 2 {
            title.push_span(Span::raw(" ".repeat(width - title_w - counter.len())));
            title.push_span(Span::styled(counter, fg(theme::FAINT)));
        }
    }

    // Roomy when the source still gets a few lines, otherwise only what matters.
    let essential = 2 + value_rows.len() + commit.is_some() as usize;
    let mut lines = vec![title];
    let roomy = height >= essential + 6 + 5;
    if roomy {
        lines.push(Line::from(Span::styled(f.description.clone(), fg(theme::DIM))));
        lines.push(Line::from(""));
        lines.extend(value_rows);
        lines.push(Line::from(""));
        lines.push(location_line(f));
        lines.extend(commit);
        lines.push(Line::from(Span::styled(
            format!("fp {} · entropy {:.2}", f.fingerprint, f.entropy),
            fg(theme::FAINT),
        )));
        lines.push(Line::from(Span::styled(
            remediation_hint(app, f),
            fg(theme::FAINT),
        )));
    } else {
        if !is_whole_file_secret(f) {
            lines.extend(value_rows);
        }
        lines.push(location_line(f));
        lines.extend(commit);
    }

    let mut left = height.saturating_sub(lines.len());
    if left >= 6 {
        let label = if f.commit.is_some() {
            " commit preview "
        } else if f.path.contains("::") {
            " embedded source "
        } else if !app.show_unredacted {
            " source (masked) "
        } else {
            " source "
        };
        let rule_len = width.saturating_sub(2 + label.len());
        lines.push(Line::from(vec![
            Span::styled("──", fg(theme::FAINT)),
            Span::styled(label, fg(theme::DIM)),
            Span::styled("─".repeat(rule_len), fg(theme::FAINT)),
        ]));
        left = left.saturating_sub(1);
    } else if (!roomy && left >= 4) || (roomy && left >= 2) {
        lines.push(Line::from(""));
        left = left.saturating_sub(1);
    }
    lines.extend(context_lines(app, idx, left, width));
    frame.render_widget(Paragraph::new(lines), area);
}

/// Prepares a source line for display: tabs become spaces, control characters visible
/// placeholders. `marks` are character ranges and stay aligned.
fn display_line(raw: &str, marks: &[(usize, usize)]) -> (String, Vec<(usize, usize)>) {
    let mut out = String::with_capacity(raw.len());
    let mut len = 0;
    // `at[i]` is where character `i` ends up.
    let mut at: Vec<usize> = Vec::new();
    for c in raw.chars() {
        if !marks.is_empty() {
            at.push(len);
        }
        if c == '\t' {
            out.push_str("    ");
            len += 4;
        } else {
            out.push(if is_terminal_control(c) { '\u{fffd}' } else { c });
            len += 1;
        }
    }
    let map = |i: usize| at.get(i).copied().unwrap_or(len);
    let marks = marks.iter().map(|&(s, e)| (map(s), map(e))).collect();
    (out, marks)
}

fn char_width(c: char) -> usize {
    c.width().unwrap_or(0)
}

/// Splits `chars` into ranges that each fit `width` columns.
fn wrap(chars: &[char], width: usize) -> Vec<(usize, usize)> {
    let mut rows = Vec::new();
    let (mut start, mut used) = (0, 0);
    for (i, &c) in chars.iter().enumerate() {
        let w = char_width(c);
        if used + w > width && i > start {
            rows.push((start, i));
            (start, used) = (i, 0);
        }
        used += w;
    }
    if start < chars.len() || rows.is_empty() {
        rows.push((start, chars.len()));
    }
    rows
}

/// `chars` as spans, with the marked ranges standing out.
fn mark_spans(chars: &[char], marks: &[(usize, usize)], base: Style) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    let mut pos = 0;
    let mut push = |from: usize, to: usize, style: Style| {
        if from < to {
            spans.push(Span::styled(chars[from..to].iter().collect::<String>(), style));
        }
    };
    for &(s, e) in marks {
        let (s, e) = (s.clamp(pos, chars.len()), e.clamp(pos, chars.len()));
        push(pos, s, base);
        push(s, e, bold(theme::VALUE));
        pos = e.max(s);
    }
    push(pos, chars.len(), base);
    spans
}

/// Where `value` is on a source line: at the reported column, or wherever it is now if
/// the file has changed since.
fn locate_value(line: &str, column: usize, value: &str) -> Option<(usize, usize)> {
    if value.is_empty() {
        return None;
    }
    let start = column.saturating_sub(1);
    let at = line.char_indices().nth(start).map(|(i, _)| i);
    let start = if at.is_some_and(|i| line[i..].starts_with(value)) {
        start
    } else {
        line[..line.find(value)?].chars().count()
    };
    Some((start, start + value.chars().count()))
}

/// Replaces every occurrence of the given values, including ones laid out across
/// several lines, keeping the line structure so numbering stays exact.
fn hide_values(text: &str, values: &[(&str, &str)]) -> String {
    let (norm, shifts) = normalize_with_map(text);
    let across_lines = find_copies(&norm, values).into_iter().map(|r| Redaction {
        start: map_norm_to_orig(r.start, &shifts),
        end: map_norm_to_orig(r.end, &shifts).min(text.len()),
        with: r.with,
    });
    let spans = merge_redactions(find_copies(text, values).into_iter().chain(across_lines).collect());
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    for r in spans {
        out.push_str(&text[pos..r.start]);
        out.push_str(r.with);
        for _ in text[r.start..r.end].bytes().filter(|&b| b == b'\n') {
            out.push_str("\n****");
        }
        pos = r.end;
    }
    out.push_str(&text[pos..]);
    out
}

fn gutter(number: Option<usize>, target: bool) -> Span<'static> {
    let n = number.map(|n| n.to_string()).unwrap_or_default();
    if target {
        Span::styled(format!("▌{n:>5}  "), bold(theme::ACCENT))
    } else {
        Span::styled(format!(" {n:>5}  "), fg(theme::FAINT))
    }
}

const GUTTER_WIDTH: usize = 8;

/// One source line clipped to `width` columns. The target line scrolls sideways until
/// its value is visible.
fn clipped_line(
    number: Option<usize>,
    raw: &str,
    mark: Option<(usize, usize)>,
    target: bool,
    width: usize,
) -> Line<'static> {
    let (text, marks) = display_line(raw, mark.as_slice());
    let chars: Vec<char> = text.chars().collect();
    let room = width.saturating_sub(GUTTER_WIDTH).max(1);
    let columns = |r: &[char]| r.iter().map(|&c| char_width(c)).sum::<usize>();
    let base = if target { fg(theme::TEXT) } else { fg(theme::DIM) };

    let mut from = 0;
    if let Some(&(s, e)) = marks.first() {
        let (s, e) = (s.min(chars.len()), e.min(chars.len()));
        if columns(&chars[..e]) >= room {
            // Back up by display columns (not char count) so wide CJK chars before the
            // match never push the value off the right edge.
            let spare = room.saturating_sub(columns(&chars[s..e]) + 2);
            let lead_budget = spare.min(room / 4);
            let mut lead_cols = 0;
            from = s;
            while from > 0 {
                let cw = char_width(chars[from - 1]);
                if lead_cols + cw > lead_budget {
                    break;
                }
                lead_cols += cw;
                from -= 1;
            }
        }
    }
    let mut spans = vec![gutter(number, target)];
    let mut room = room;
    if from > 0 {
        spans.push(Span::styled("…", fg(theme::DIM)));
        room = room.saturating_sub(1);
    }
    let mut to = from;
    let mut used = 0;
    while to < chars.len() && used + char_width(chars[to]) <= room {
        used += char_width(chars[to]);
        to += 1;
    }
    let cut = to < chars.len();
    if cut {
        while to > from && used + 1 > room {
            to -= 1;
            used = used.saturating_sub(char_width(chars[to]));
        }
    }
    let marks: Vec<_> = marks
        .iter()
        .map(|&(s, e)| (s.saturating_sub(from), e.saturating_sub(from)))
        .collect();
    spans.extend(mark_spans(&chars[from..to], &marks, base));
    if cut {
        spans.push(Span::styled("…", fg(theme::DIM)));
    }
    Line::from(spans)
}

/// Source lines around the finding. Values are shown as they are, or every known one
/// hidden. A finding that is not a file on disk (archive, email, git) falls back to the
/// content or preview stored with it.
fn context_lines(app: &TuiApp, idx: usize, height: usize, width: usize) -> Vec<Line<'static>> {
    let f = &app.report.findings[idx];
    let whole_file = is_whole_file_secret(f);
    let shown_value = if app.show_unredacted { &f.raw_secret } else { &f.redacted_secret };
    let target_line = |number: Option<usize>, raw: &str| {
        let column = if app.show_unredacted { f.column } else { 0 };
        let mark = locate_value(raw, column, shown_value);
        clipped_line(number, raw, mark, true, width)
    };
    if height == 0 {
        return Vec::new();
    }

    // Around private keys, password exports and wallets no rule matches the lines that
    // are secret, so nothing is shown while values are hidden.
    if !app.show_unredacted && (whole_file || app.has_sensitive_file_finding(&f.path)) {
        return vec![
            target_line(Some(f.line), &f.line_preview),
            Line::from(""),
            Line::from(Span::styled(
                "       source hidden (sensitive file) · u shows it",
                fg(theme::FAINT),
            )),
        ];
    }

    let Some(content) = app.context_text(idx) else {
        if let Some(block) = f.raw_content.as_deref().filter(|_| app.show_unredacted) {
            let all: Vec<&str> = block.lines().collect();
            let fits = all.len() <= height;
            let take = if fits { all.len() } else { height - 1 };
            let mut lines: Vec<Line> = all[..take]
                .iter()
                .map(|l| clipped_line(None, l, None, false, width))
                .collect();
            if !fits {
                lines.push(Line::from(Span::styled(
                    format!("        … {} more · enter shows all", all.len() - take),
                    fg(theme::FAINT),
                )));
            }
            return lines;
        }
        let preview = if app.show_unredacted { &f.raw_preview } else { &f.line_preview };
        return vec![target_line(Some(f.line), preview)];
    };

    let target = f.line.saturating_sub(1);
    // What a whole-file finding stands for follows its header.
    let above = if whole_file { 1.min(height / 4) } else { height / 2 };
    let start = target.saturating_sub(above);

    // Work on the visible lines plus a margin, not the whole file: hiding values in a
    // file with thousands of findings on every key press would freeze the UI.
    let first = start.saturating_sub(MULTILINE_MARGIN);
    let wanted = height + 2 * MULTILINE_MARGIN;
    let window: String = content
        .split_inclusive('\n')
        .skip(first)
        .take(wanted)
        .collect();
    let window = if app.show_unredacted {
        window
    } else {
        hide_values(&window, &app.redactions_for(&f.path))
    };
    window
        .lines()
        .skip(start - first)
        .take(height)
        .enumerate()
        .map(|(off, raw)| {
            let i = start + off;
            if i == target {
                target_line(Some(i + 1), raw)
            } else {
                clipped_line(Some(i + 1), raw, None, false, width)
            }
        })
        .collect()
}

/// Lines around the visible source pane in which values are still hidden, so one that
/// starts above it and spans lines is recognised.
const MULTILINE_MARGIN: usize = 64;

/// Most lines of one file laid out for the view; larger files are shown around the
/// finding.
const VIEW_MAX_LINES: usize = 40_000;

/// Lays the selected finding out for the full-screen view. Returns the rows and the one
/// to start at.
fn view_rows(app: &TuiApp, idx: usize, width: usize) -> (Vec<ViewRow>, usize) {
    let f = &app.report.findings[idx];
    let shown = app.show_unredacted;
    let target = f.line.saturating_sub(1);
    let value = if shown { &f.raw_secret } else { &f.redacted_secret };

    struct SourceLine {
        number: Option<usize>,
        raw: String,
        marks: Vec<(usize, usize)>,
        /// The finding's own line.
        target: bool,
    }
    let plain = |raw: &str| SourceLine {
        number: None,
        raw: raw.to_string(),
        marks: Vec::new(),
        target: false,
    };
    let mut lines: Vec<SourceLine> = Vec::new();
    let hidden_file = !shown && (is_whole_file_secret(f) || app.has_sensitive_file_finding(&f.path));
    if hidden_file {
        lines.push(SourceLine {
            number: Some(f.line),
            target: true,
            ..plain(&f.line_preview)
        });
        lines.push(plain(""));
        lines.push(plain("source hidden (sensitive file) · u shows it"));
    } else if let Some(content) = app.context_text(idx) {
        let first = target.saturating_sub(VIEW_MAX_LINES / 2);
        let pad_before = first.saturating_sub(MULTILINE_MARGIN);
        let window_count = VIEW_MAX_LINES + (first - pad_before) + MULTILINE_MARGIN;
        let window: String = content
            .split_inclusive('\n')
            .skip(pad_before)
            .take(window_count)
            .collect();
        let text = if shown {
            window
        } else {
            hide_values(&window, &app.redactions_for(&f.path))
        };
        // Every value in the file stands out, not only the selected one.
        let mut marks: std::collections::HashMap<usize, Vec<&Finding>> = Default::default();
        for o in &app.report.findings {
            if o.path == f.path && o.commit.is_none() {
                marks.entry(o.line.saturating_sub(1)).or_default().push(o);
            }
        }
        for (off, raw) in text
            .lines()
            .skip(first - pad_before)
            .take(VIEW_MAX_LINES)
            .enumerate()
        {
            let i = first + off;
            let mut found: Vec<(usize, usize)> = marks
                .get(&i)
                .into_iter()
                .flatten()
                .take(200)
                .filter_map(|o| {
                    let (v, col) = if shown { (&o.raw_secret, o.column) } else { (&o.redacted_secret, 0) };
                    locate_value(raw, col, v)
                })
                .collect();
            found.sort_unstable();
            lines.push(SourceLine {
                number: Some(i + 1),
                raw: raw.to_string(),
                marks: found,
                target: i == target,
            });
        }
    } else if let Some(block) = f.raw_content.as_deref().filter(|_| shown) {
        lines.extend(block.lines().map(plain));
    } else {
        let preview = if shown { &f.raw_preview } else { &f.line_preview };
        lines.push(SourceLine {
            number: Some(f.line),
            raw: preview.clone(),
            marks: locate_value(preview, 0, value).into_iter().collect(),
            target: true,
        });
    }

    let mut rows = Vec::new();
    let mut start = 0;
    let mut target_marked = false;
    for line in lines {
        let (text, marks) = display_line(&line.raw, &line.marks);
        let chars: Vec<char> = text.chars().collect();
        for (n, (s, e)) in wrap(&chars, width).into_iter().enumerate() {
            let marks: Vec<_> = marks
                .iter()
                .filter(|m| m.0 < e && m.1 > s)
                .map(|m| (m.0.max(s) - s, m.1.min(e) - s))
                .collect();
            // Start where the value is, even far into a long wrapped line.
            if line.target {
                if n == 0 {
                    start = rows.len();
                    target_marked = !marks.is_empty();
                } else if !target_marked && !marks.is_empty() {
                    start = rows.len();
                    target_marked = true;
                }
            }
            rows.push(ViewRow {
                number: line.number.filter(|_| n == 0),
                text: chars[s..e].iter().collect(),
                marks,
                target: line.target,
            });
        }
    }
    (rows, start)
}

fn draw_view(frame: &mut Frame, app: &mut TuiApp) {
    let Some(idx) = app.selected_finding_index() else {
        return;
    };
    app.load_context(idx);
    let area = frame.area();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);
    let height = rows[1].height as usize;
    let width = (area.width as usize).saturating_sub(GUTTER_WIDTH + 1).max(1);

    let stale = !app.view.as_ref().is_some_and(|v| {
        v.idx == idx && v.width == area.width && v.shown == app.show_unredacted
    });
    if stale {
        let (view_rows, target) = view_rows(app, idx, width);
        // The header of a whole-file finding at the top, anything else with context.
        let lead = if is_whole_file_secret(&app.report.findings[idx]) { 1 } else { height / 3 };
        app.view = Some(View {
            idx,
            width: area.width,
            shown: app.show_unredacted,
            rows: view_rows,
            top: target.saturating_sub(lead),
        });
    }
    app.view_height = height;
    let f = &app.report.findings[idx];
    let mut title = title_line(app, idx);
    title.spans.insert(0, Span::raw(" "));
    if let Some(pos) = app.list_state.selected() {
        let counter = format!(" {}/{} ", pos + 1, app.filtered_indices.len());
        let title_w: usize = title
            .spans
            .iter()
            .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
            .sum();
        let aw = area.width as usize;
        if aw > title_w + counter.len() + 1 {
            title.push_span(Span::raw(" ".repeat(aw - title_w - counter.len())));
            title.push_span(Span::styled(counter, fg(theme::FAINT)));
        }
    }
    let mut place = location_line(f);
    place.spans.insert(0, Span::raw(" "));
    if let Some(c) = commit_line(f, app.show_unredacted) {
        place.push_span(Span::raw("   "));
        place.spans.extend(c.spans);
    }
    frame.render_widget(Paragraph::new(vec![title, place]), rows[0]);

    let status = std::mem::take(&mut app.status_message);
    let shown = app.show_unredacted;
    if let Some(v) = &mut app.view {
        v.top = v.top.min(v.rows.len().saturating_sub(height));
        let body: Vec<Line> = v
            .rows
            .iter()
            .skip(v.top)
            .take(height)
            .map(|r| {
                let base = if r.target { fg(theme::TEXT) } else { fg(theme::DIM) };
                let chars: Vec<char> = r.text.chars().collect();
                let mut spans = vec![gutter(r.number, r.target)];
                spans.extend(mark_spans(&chars, &r.marks, base));
                Line::from(spans)
            })
            .collect();
        let position = format!(
            " {}-{} of {} ",
            (v.top + 1).min(v.rows.len()),
            (v.top + height).min(v.rows.len()),
            v.rows.len()
        );
        frame.render_widget(Paragraph::new(body), rows[1]);
        let footer_width = rows[2].width.saturating_sub(position.len() as u16);
        let footer = if status.is_empty() {
            let keys = [
                ("esc", "back"),
                ("j/k", "scroll"),
                ("space/b", "page"),
                ("n/p", "next/prev"),
                ("u", if shown { "hide" } else { "show" }),
                ("i", "ignore"),
                ("r", "redact"),
                ("s", "save"),
                ("y", "copy"),
                ("?", "help"),
            ];
            key_hints(&keys, footer_width)
        } else {
            status_line(&status)
        };
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(1), Constraint::Length(position.len() as u16)])
            .split(rows[2]);
        frame.render_widget(Paragraph::new(footer), cols[0]);
        frame.render_widget(
            Paragraph::new(Span::styled(position, fg(theme::FAINT))).alignment(Alignment::Right),
            cols[1],
        );
    }
    app.status_message = status;
}

/// As many of the key hints as fit, so none is cut in half.
fn key_hints(keys: &[(&'static str, &'static str)], width: u16) -> Line<'static> {
    let mut spans = vec![Span::raw(" ")];
    let mut used = 1;
    for (k, label) in keys {
        used += UnicodeWidthStr::width(*k) + 1 + UnicodeWidthStr::width(*label);
        if used > width as usize {
            break;
        }
        used += 3;
        spans.push(Span::styled(*k, bold(theme::DIM)));
        spans.push(Span::styled(format!(" {label}   "), fg(theme::FAINT)));
    }
    Line::from(spans)
}

fn draw_footer(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let line = if app.mode == InputMode::Search {
        let n = app.filtered_indices.len();
        let count_label = format!("  {n} match{}", if n == 1 { "" } else { "es" });
        let count_color = if n == 0 {
            theme::severity(Severity::High)
        } else {
            theme::ACCENT
        };
        Line::from(vec![
            Span::styled(" / ", bold(theme::ACCENT)),
            Span::styled(app.search_query.clone(), fg(theme::TEXT)),
            Span::styled("▏", fg(theme::ACCENT)),
            Span::styled(count_label, fg(count_color)),
            Span::styled("   enter keep · esc clear · ^w word", fg(theme::FAINT)),
        ])
    } else if !app.status_message.is_empty() {
        status_line(&app.status_message)
    } else {
        let mut keys: Vec<(&'static str, &'static str)> = vec![
            ("enter", "view"),
            ("i", "ignore"),
            ("r", "redact"),
            ("s", "save"),
            ("/", "search"),
            ("?", "help"),
            ("q", "quit"),
            // As far as the terminal is wide enough:
            ("u", if app.show_unredacted { "hide" } else { "show" }),
            ("y", "copy"),
            ("z", "undo"),
            ("v", "edit"),
            ("f/c/o", "filter"),
            ("m", "menu"),
            ("R", "rescan"),
        ];
        if !app.report.stats.unscanned.is_empty() {
            keys.insert(6, ("U", "unscanned"));
        }
        key_hints(&keys, area.width)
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

fn draw_confirm_redact(frame: &mut Frame, app: &TuiApp) {
    let Some(idx) = app.selected_finding_index() else {
        return;
    };
    let f = &app.report.findings[idx];
    let height = if app.staged { 9 } else { 8 };
    let inner = modal(
        frame,
        64,
        height,
        theme::severity(Severity::Critical),
        "redact on disk",
    );
    let replacement = match f.category {
        RuleCategory::Secret => "[REDACTED]",
        _ => f.redacted_secret.as_str(),
    };
    let mut lines = vec![
        Line::from(vec![
            Span::styled(f.path.clone(), fg(theme::TEXT)),
            Span::styled(format!(":{}", f.line), fg(theme::DIM)),
        ]),
        Line::from(vec![
            Span::styled(
                left_truncate(
                    if app.show_unredacted { &f.raw_secret } else { &f.redacted_secret },
                    30,
                ),
                fg(theme::VALUE),
            ),
            Span::styled("  →  ", fg(theme::DIM)),
            Span::styled(replacement.to_string(), fg(theme::TEXT)),
        ]),
    ];
    if app.staged {
        lines.push(Line::from(Span::styled(
            "edits working tree only · run git add to update staged index",
            fg(theme::VALUE),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("y", bold(theme::ACCENT)),
        Span::styled(" redact   ", fg(theme::DIM)),
        Span::styled("any key", bold(theme::DIM)),
        Span::styled(" cancel", fg(theme::DIM)),
    ]));
    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_unscanned(frame: &mut Frame, app: &mut TuiApp) {
    let total = app.report.stats.unscanned.len();
    let title = format!("not scanned ({total})");
    let max_h = frame.area().height.saturating_sub(2).max(4);
    let desired_h = (total.min(u16::MAX as usize - 6) as u16) + 6;
    let modal_h = desired_h.clamp(8.min(max_h), max_h);
    let modal_w = 76u16.min(frame.area().width.saturating_sub(2).max(20));
    let inner = modal(frame, modal_w, modal_h, theme::VALUE, &title);
    let body_h = (inner.height as usize).saturating_sub(2).max(1);
    let max_scroll = total.saturating_sub(body_h);
    app.unscanned_scroll = app.unscanned_scroll.min(max_scroll);
    let scroll = app.unscanned_scroll;
    let items = &app.report.stats.unscanned;
    let inner_w = inner.width as usize;

    let mut lines: Vec<Line> = items
        .iter()
        .skip(scroll)
        .take(body_h)
        .map(|u| {
            let reason_w = UnicodeWidthStr::width(u.reason.as_str()).min(inner_w / 2);
            let path_w = inner_w.saturating_sub(reason_w + 2).max(8);
            let path = left_truncate(&u.path, path_w);
            let reason = right_truncate(&u.reason, reason_w.max(6));
            let gap = inner_w
                .saturating_sub(UnicodeWidthStr::width(path.as_str()) + UnicodeWidthStr::width(reason.as_str()))
                .max(2);
            Line::from(vec![
                Span::styled(path, fg(theme::TEXT)),
                Span::raw(" ".repeat(gap)),
                Span::styled(reason, fg(theme::DIM)),
            ])
        })
        .collect();
    while lines.len() < body_h {
        lines.push(Line::from(""));
    }
    let pos_hint = if items.len() > body_h {
        format!(
            "   {}-{} of {}",
            scroll + 1,
            (scroll + body_h).min(items.len()),
            items.len()
        )
    } else {
        String::new()
    };
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("j/k", bold(theme::DIM)),
        Span::styled(" scroll   ", fg(theme::FAINT)),
        Span::styled("esc", bold(theme::DIM)),
        Span::styled(" close", fg(theme::FAINT)),
        Span::styled(pos_hint, fg(theme::FAINT)),
    ]));
    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_confirm_bulk_ignore(frame: &mut Frame, app: &TuiApp) {
    let open = app.filtered_open_count();
    let inner = modal(frame, 58, 7, theme::ACCENT, "bulk ignore");
    let lines = vec![
        Line::from(Span::styled(
            format!("mark {open} visible open findings as ignored?"),
            fg(theme::TEXT),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("y", bold(theme::ACCENT)),
            Span::styled(" ignore all   ", fg(theme::DIM)),
            Span::styled("any key", bold(theme::DIM)),
            Span::styled(" cancel", fg(theme::DIM)),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_confirm_quit(frame: &mut Frame, app: &TuiApp) {
    let inner = modal(frame, 62, 8, theme::VALUE, "unsaved baseline");
    let path = left_truncate(&app.baseline_path.display().to_string(), 32);
    let verb = if app.pending_scan.is_some() {
        "scan"
    } else {
        "quit"
    };
    let lines = vec![
        Line::from(Span::styled(
            format!("ignore changes not saved to {path}"),
            fg(theme::TEXT),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("s", bold(theme::ACCENT)),
            Span::styled(format!(" save & {verb}   "), fg(theme::DIM)),
            Span::styled("q", bold(theme::severity(Severity::High))),
            Span::styled(format!(" discard & {verb}   "), fg(theme::DIM)),
            Span::styled("esc", bold(theme::DIM)),
            Span::styled(" cancel", fg(theme::DIM)),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_help(frame: &mut Frame, app: &mut TuiApp) {
    let area = frame.area();
    let modal_w = 88u16.min(area.width.saturating_sub(2).max(28));
    let modal_h = 34u16.min(area.height.saturating_sub(2).max(12));
    let inner = modal(frame, modal_w, modal_h, theme::ACCENT, "keyhound · help & workflows");
    let w = inner.width as usize;

    let mut content: Vec<Line<'static>> = Vec::new();

    // Stylized crest banner
    if w >= 68 {
        const CREST: &[&str] = &[
            "██╗  ██╗███████╗██╗   ██╗██╗  ██╗ ██████╗ ██╗   ██╗███╗   ██╗██████╗",
            "██║ ██╔╝██╔════╝╚██╗ ██╔╝██║  ██║██╔═══██╗██║   ██║████╗  ██║██╔══██╗",
            "█████╔╝ █████╗   ╚████╔╝ ███████║██║   ██║██║   ██║██╔██╗ ██║██║  ██║",
            "██╔═██╗ ██╔══╝    ╚██╔╝  ██╔══██║██║   ██║██║   ██║██║╚██╗██║██║  ██║",
            "██║  ██╗███████╗   ██║   ██║  ██║╚██████╔╝╚██████╔╝██║ ╚████║██████╔╝",
            "╚═╝  ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝",
        ];
        for (i, line) in CREST.iter().enumerate() {
            let color = if i < 2 {
                theme::ACCENT
            } else if i < 4 {
                theme::TEXT
            } else {
                theme::DIM
            };
            content.push(Line::from(Span::styled(*line, bold(color))));
        }
    } else {
        content.push(Line::from(vec![
            Span::styled("◈ KEYHOUND", bold(theme::ACCENT)),
            Span::styled(format!(" v{}", env!("CARGO_PKG_VERSION")), fg(theme::DIM)),
            Span::styled("  · secret, PII & card scanner", fg(theme::FAINT)),
        ]));
    }

    content.push(Line::from(""));

    // Highlighted legitbiz[research] site callout
    content.push(Line::from(vec![
        Span::styled(" ◈ legitbiz[research] ", bold(theme::ACCENT).bg(theme::SELECTED)),
        Span::styled("  ▸  ", bold(theme::ACCENT)),
        Span::styled(PROMO_URL, bold(theme::VALUE)),
    ]));
    content.push(Line::from(Span::styled(
        "   security research, tools & updates · 100% local scanner, zero telemetry",
        fg(theme::DIM),
    )));
    content.push(Line::from(""));

    let section = |title: &'static str, width: usize| -> Line<'static> {
        let label = format!(" {title} ");
        let fill = width.saturating_sub(label.len() + 3);
        Line::from(vec![
            Span::styled("───", fg(theme::FAINT)),
            Span::styled(label, bold(theme::ACCENT)),
            Span::styled("─".repeat(fill), fg(theme::FAINT)),
        ])
    };

    // Example Workflows
    content.push(section("EXAMPLE WORKFLOWS", w));
    let workflows: &[(&str, &str, &str)] = &[
        (
            "01",
            "Workstation secret sweep (multi-dir parallel)",
            "Menu [2] or [d] → [a] select ~/.ssh ~/.aws ~/.config /etc → [enter]",
        ),
        (
            "02",
            "Pre-commit staged safety check",
            "Menu [4] or `keyhound git --staged` · press [r] redact or [i]+[s] baseline",
        ),
        (
            "03",
            "Full git history leak audit",
            "Menu [3] or `keyhound git --all .` · hunt keys in old commits",
        ),
        (
            "04",
            "Parallel multi-directory CLI scan",
            "keyhound scan ~/.ssh ~/.aws ~/.config ~/Downloads /etc",
        ),
        (
            "05",
            "CI gate & SARIF report export",
            "keyhound scan --fail-on-findings --format sarif -o results.sarif .",
        ),
    ];
    for (num, title, cmd) in workflows {
        content.push(Line::from(vec![
            Span::styled(format!(" {num} "), bold(theme::ACCENT).bg(theme::SELECTED)),
            Span::raw(" "),
            Span::styled(*title, bold(theme::TEXT)),
        ]));
        content.push(Line::from(vec![
            Span::raw("     "),
            Span::styled(right_truncate(cmd, w.saturating_sub(5).max(12)), fg(theme::VALUE)),
        ]));
    }
    content.push(Line::from(""));

    // Keyboard Shortcuts
    content.push(section("LAUNCH MENU & TARGET PICKER", w));
    let key_row = |k: &'static str, d: &'static str, width: usize| -> Line<'static> {
        Line::from(vec![
            Span::styled(format!("  {k:<16}"), bold(theme::TEXT)),
            Span::styled(right_truncate(d, width.saturating_sub(18).max(10)), fg(theme::DIM)),
        ])
    };
    for (k, d) in [
        ("1–7 / enter", "run menu action (7 opens this help & workflow guide)"),
        ("d / 2", "open high-value directory picker (~/.ssh, ~/.config, /etc…)"),
        ("space / a", "toggle individual or all high-value dirs for parallel scan"),
        ("t", "change target path (supports ~ expansion)"),
        ("p a e h u", "toggle PII / archives / email / ignored / masked"),
        ("esc", "return from targets picker or resume active triage"),
    ] {
        content.push(key_row(k, d, w));
    }
    content.push(Line::from(""));

    content.push(section("TRIAGE · NAVIGATION & FILTER", w));
    for (k, d) in [
        ("enter", "full-screen view (n/p step findings, esc back)"),
        ("j k  ↑ ↓  g G", "move / jump to top or bottom (d/b page)"),
        ("/", "search path, rule, value, or commit metadata"),
        ("f  c  o  S", "cycle severity / category / status / sort order"),
        ("u  U", "hide or show values / inspect unscanned files"),
        ("m  R", "return to launch menu / rescan keeping triage"),
    ] {
        content.push(key_row(k, d, w));
    }
    content.push(Line::from(""));

    content.push(section("TRIAGE · ACTIONS", w));
    for (k, d) in [
        ("i  I  z", "ignore & advance / bulk ignore view / undo last"),
        ("r  v", "redact inline value on disk / open in $EDITOR at line"),
        ("y  Y", "copy path:line / displayed value to clipboard"),
        ("s  e  q", "save baseline / export filtered JSON / quit"),
    ] {
        content.push(key_row(k, d, w));
    }
    content.push(Line::from(""));

    // Bottom link card
    content.push(Line::from(vec![
        Span::styled("  ▸ ", bold(theme::ACCENT)),
        Span::styled("More research & tools: ", fg(theme::DIM)),
        Span::styled(PROMO_URL, bold(theme::VALUE)),
    ]));

    if inner.height == 0 || inner.width == 0 {
        return;
    }
    let sections = if inner.height >= 3 {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(1),
                Constraint::Length(1),
                Constraint::Length(1),
            ])
            .split(inner)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(1),
                Constraint::Length(0),
                Constraint::Length(0),
            ])
            .split(inner)
    };
    let body_full = sections[0];
    let footer_area = sections[2];
    let body_h = body_full.height as usize;
    let total_lines = content.len();
    let max_scroll = total_lines.saturating_sub(body_h);
    app.help_scroll = app.help_scroll.min(max_scroll);
    let scroll = app.help_scroll;

    let has_scrollbar = total_lines > body_h && body_full.width >= 20;
    let body_area = Rect {
        width: if has_scrollbar {
            body_full.width - 1
        } else {
            body_full.width
        },
        ..body_full
    };

    let visible: Vec<Line> = content.into_iter().skip(scroll).take(body_h).collect();
    frame.render_widget(Paragraph::new(visible), body_area);

    if has_scrollbar {
        let mut sb_state = ScrollbarState::new(max_scroll.max(1))
            .position(scroll)
            .viewport_content_length(body_h);
        let sb = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(None)
            .end_symbol(None)
            .track_symbol(Some("│"))
            .thumb_symbol("┃")
            .track_style(fg(theme::FAINT))
            .thumb_style(fg(theme::ACCENT));
        frame.render_stateful_widget(sb, body_full, &mut sb_state);
    }

    if footer_area.height > 0 {
        let pos_hint = if total_lines > body_h {
            format!("  {}-{} of {}", scroll + 1, (scroll + body_h).min(total_lines), total_lines)
        } else {
            String::new()
        };
        let footer = Line::from(vec![
            Span::styled("j/k", bold(theme::ACCENT)),
            Span::styled(" scroll  ", fg(theme::FAINT)),
            Span::styled("space/b", bold(theme::ACCENT)),
            Span::styled(" page  ", fg(theme::FAINT)),
            Span::styled("esc / ?", bold(theme::ACCENT)),
            Span::styled(" close", fg(theme::FAINT)),
            Span::styled(pos_hint, fg(theme::DIM)),
        ]);
        frame.render_widget(Paragraph::new(footer), footer_area);
    }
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
    use crate::model::ScanStats;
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
            signature_only: false,
            line_preview: format!("t={}", crate::model::redact_secret(raw)),
            raw_preview: format!("t={raw}"),
            content: None,
            raw_content: None,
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
    fn test_source_pane_hides_multiline_seed_phrase_and_sensitive_files() {
        let dir = tempfile::tempdir().unwrap();
        let seed = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        fs::write(dir.path().join("seed.txt"), format!("note\n{}\nend\n", seed.replace(' ', "\n")))
            .unwrap();
        let mut f = finding("seed.txt", 2, seed, Severity::Critical);
        f.rule_id = "crypto-seed-phrase".into();
        f.category = RuleCategory::Financial;
        f.redacted_secret = "legal **** yellow".into();
        f.secret = "legal **** yellow".into();
        f.line_preview = "note legal **** yellow end".into();

        let mut app = TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings: vec![f],
            },
            dir.path().to_path_buf(),
        );
        let screen = render(&mut app, 140, 30);
        for leaked_word in ["winner", "sausage", "useful"] {
            assert!(!screen.contains(leaked_word), "seed word leaked:\n{screen}");
        }

        // Password export file must NOT dump plaintext rows into the source pane.
        let csv_body = "name,url,username,password\nbank,https://b.test,alice,SuperSecretRowPw99\n";
        fs::write(dir.path().join("pw.csv"), csv_body).unwrap();
        let mut csv_f = finding("pw.csv", 1, "name,url,username,password", Severity::Critical);
        csv_f.rule_id = "password-export-csv".into();
        csv_f.signature_only = true;
        csv_f.redacted_secret = "name,url,username,password".into();
        csv_f.secret = "name,url,username,password".into();
        csv_f.line_preview = "name,url,username,password".into();

        let mut csv_app = TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings: vec![csv_f],
            },
            dir.path().to_path_buf(),
        );
        let csv_screen = render(&mut csv_app, 140, 30);
        assert!(
            !csv_screen.contains("SuperSecretRowPw99"),
            "password export leaked in TUI:\n{csv_screen}"
        );
        // In-place line redaction on whole-file secret must be refused.
        assert!(csv_app.redact_selected_in_place().is_err());
        assert_eq!(fs::read_to_string(dir.path().join("pw.csv")).unwrap(), csv_body);
    }

    #[test]
    fn test_unignore_and_unsaved_quit_guard() {
        let dir = tempfile::tempdir().unwrap();
        let a = "ghp_AAAAbbbbCCCCddddEEEEffffGGGGhhhh1234"; // gitleaks:allow (test fixture)
        let mut f = finding("k.env", 1, a, Severity::Critical);
        f.fingerprint = "fp_aaa".into();
        let mut app = TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings: vec![f],
            },
            dir.path().to_path_buf(),
        );
        let bl = dir.path().join("keyhound-baseline.json");
        app.baseline_path = bl.clone();

        // Ignore -> unsaved_baseline = true -> q opens ConfirmQuit instead of quitting.
        app.handle_key_event(KeyCode::Char('i'), KeyModifiers::NONE);
        assert!(app.unsaved_baseline);
        assert_eq!(
            app.handle_key_event(KeyCode::Char('q'), KeyModifiers::NONE),
            KeyAction::Continue
        );
        assert_eq!(app.mode, InputMode::ConfirmQuit);
        // Cancel quit, save baseline -> total 1.
        app.handle_key_event(KeyCode::Esc, KeyModifiers::NONE);
        assert_eq!(app.mode, InputMode::Normal);
        app.handle_key_event(KeyCode::Char('s'), KeyModifiers::NONE);
        assert!(!app.unsaved_baseline);
        let saved = Baseline::from_report_json(&fs::read_to_string(&bl).unwrap()).unwrap();
        assert!(saved.contains("fp_aaa"));

        // Unignore -> save again -> fp_aaa must be removed from baseline file!
        app.handle_key_event(KeyCode::Char('i'), KeyModifiers::NONE);
        assert!(app.unsaved_baseline);
        app.handle_key_event(KeyCode::Char('s'), KeyModifiers::NONE);
        assert!(!app.unsaved_baseline);
        let saved2 = Baseline::from_report_json(&fs::read_to_string(&bl).unwrap()).unwrap();
        assert!(!saved2.contains("fp_aaa"));
        assert!(saved2.fingerprints.is_empty());

        // Now q quits immediately.
        assert_eq!(
            app.handle_key_event(KeyCode::Char('q'), KeyModifiers::NONE),
            KeyAction::Quit
        );
    }

    fn two_findings(dir: &Path) -> TuiApp {
        let a = format!("{}{}", "ghp_", "AAAAbbbbCCCCddddEEEEffffGGGGhhhh1234");
        let b = format!("{}{}", "ghp_", "ZZZZyyyyXXXXwwwwVVVVuuuuTTTTssss9876");
        let mut f1 = finding("k.env", 1, &a, Severity::Critical);
        f1.fingerprint = "fp_a".into();
        let mut f2 = finding("k.env", 2, &b, Severity::Critical);
        f2.fingerprint = "fp_b".into();
        TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings: vec![f1, f2],
            },
            dir.to_path_buf(),
        )
    }

    #[test]
    fn test_ctrl_c_does_not_silently_discard_triage() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = two_findings(dir.path());
        let ctrl_c = |app: &mut TuiApp| app.handle_key_event(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(ctrl_c(&mut app), KeyAction::Quit, "nothing to lose: quit at once");
        app.handle_key_event(KeyCode::Char('i'), KeyModifiers::NONE);
        assert_eq!(ctrl_c(&mut app), KeyAction::Continue);
        assert_eq!(app.mode, InputMode::ConfirmQuit);
        assert_eq!(ctrl_c(&mut app), KeyAction::Quit, "insisting quits");
    }

    #[test]
    fn test_ignore_advances_to_the_next_open_finding() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = two_findings(dir.path());
        app.handle_key_event(KeyCode::Char('i'), KeyModifiers::NONE);
        assert_eq!(app.selected_finding_index(), Some(1));
        app.handle_key_event(KeyCode::Char('i'), KeyModifiers::NONE);
        assert_eq!(app.selected_finding_index(), Some(1), "stays on the last one");
        assert!(app.statuses.iter().all(|s| *s == TriageStatus::Ignored));
        // Unignoring does not move.
        app.handle_key_event(KeyCode::Char('k'), KeyModifiers::NONE);
        app.handle_key_event(KeyCode::Char('i'), KeyModifiers::NONE);
        assert_eq!(app.selected_finding_index(), Some(0));
        assert_eq!(app.statuses, [TriageStatus::Open, TriageStatus::Ignored]);
    }

    #[test]
    fn test_export_never_overwrites_the_active_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = two_findings(dir.path());
        let bl = dir.path().join(DEFAULT_EXPORT_FILE);
        fs::write(&bl, "{\"fingerprints\":[\"x\"]}").unwrap();
        app.baseline_path = bl.clone();
        app.handle_key_event(KeyCode::Char('e'), KeyModifiers::NONE);
        assert_eq!(fs::read_to_string(&bl).unwrap(), "{\"fingerprints\":[\"x\"]}");
        assert!(app.status_message.contains("baseline"), "{}", app.status_message);
    }

    #[test]
    fn test_source_pane_redacts_values_containing_tabs_and_newlines() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("k.txt"), "key\tALPHA\tBRAVO\nhead CHARLIE\n  DELTA tail\n").unwrap();
        let mut tabbed = finding("k.txt", 1, "ALPHA\tBRAVO", Severity::High);
        tabbed.rule_id = "custom-a".into();
        let mut multi = finding("k.txt", 2, "CHARLIE DELTA", Severity::High);
        multi.rule_id = "custom-b".into();
        let mut app = TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings: vec![tabbed, multi],
            },
            dir.path().to_path_buf(),
        );
        let screen = render(&mut app, 140, 30);
        for leak in ["BRAVO", "CHARLIE", "DELTA"] {
            assert!(!screen.contains(leak), "{leak} leaked:\n{screen}");
        }
        assert!(screen.contains("tail"), "{screen}");
    }

    #[test]
    fn test_source_pane_stays_responsive_with_thousands_of_spaced_values() {
        let dir = tempfile::tempdir().unwrap();
        let n = 6000;
        let value = |i: usize| format!("{:04} {:04} {:04} 0366", 4000 + i % 999, i, 9999 - i);
        let body: String = (0..n)
            .map(|i| format!("card {} {}\n", value(i), "x".repeat(150)))
            .collect();
        fs::write(dir.path().join("c.csv"), body).unwrap();
        let findings = (0..n)
            .map(|i| finding("c.csv", i + 1, &value(i), Severity::High))
            .collect();
        let mut app = TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings,
            },
            dir.path().to_path_buf(),
        );
        app.list_state.select(Some(3000));
        let t = std::time::Instant::now();
        let screen = render(&mut app, 140, 30);
        assert!(t.elapsed().as_secs_f64() < 2.0, "redraw took {:?}", t.elapsed());
        assert!(!screen.contains(&value(3000)), "{screen}");
    }

    #[test]
    fn test_plaintext_view_shows_every_value_and_u_hides_them() {
        // A git finding: no file on disk, so the pane falls back to the preview.
        let dir = tempfile::tempdir().unwrap();
        let mut app = two_findings(dir.path());
        let (a, b) = (
            app.report.findings[0].raw_secret.clone(),
            app.report.findings[1].raw_secret.clone(),
        );
        app.report.findings[0].line_preview = "x=ghp_****1234 y=ghp_****9876".into();
        app.report.findings[0].raw_preview = format!("x={a} y={b}");
        app.report.findings[0].commit = Some(CommitInfo {
            sha: "abcdef0123456789".into(),
            author: "dev".into(),
            date: "2025-01-02T03:04:05Z".into(),
            subject: "s".into(),
            ..Default::default()
        });
        app.show_unredacted = true;
        let screen = render(&mut app, 200, 30);
        assert!(screen.contains(&a) && screen.contains(&b), "{screen}");
        app.handle_key_event(KeyCode::Char('u'), KeyModifiers::NONE);
        let screen = render(&mut app, 200, 30);
        assert!(!screen.contains(&a) && !screen.contains(&b), "{screen}");
    }

    #[test]
    fn test_long_values_wrap_instead_of_being_cut_off() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = two_findings(dir.path());
        let long: String = (0..300).map(|i| char::from(b'a' + (i % 26) as u8)).collect();
        app.report.findings[0].raw_secret = format!("{long}THE_END");
        app.show_unredacted = true;
        for (w, h) in [(140, 30), (80, 30)] {
            let screen = render(&mut app, w, h);
            assert!(screen.contains("THE_END"), "{w}x{h}\n{screen}");
        }
    }

    #[test]
    fn test_export_matches_what_is_on_screen() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = two_findings(dir.path());
        let a = app.report.findings[0].raw_secret.clone();
        app.report.findings[0].raw_preview = format!("t={a}");
        let out = dir.path().join("o.json");
        app.export_filtered_json(&out).unwrap();
        assert!(!fs::read_to_string(&out).unwrap().contains(&a));
        app.show_unredacted = true;
        app.export_filtered_json(&out).unwrap();
        let raw = fs::read_to_string(&out).unwrap();
        assert_eq!(raw.matches(a.as_str()).count(), 2, "secret and preview: {raw}");
    }

    fn app_with(dir: &Path, findings: Vec<Finding>) -> TuiApp {
        let mut app = TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings,
            },
            dir.to_path_buf(),
        );
        app.show_unredacted = true;
        app
    }

    fn key(app: &mut TuiApp, code: KeyCode) -> KeyAction {
        app.handle_key_event(code, KeyModifiers::NONE)
    }

    fn type_text(app: &mut TuiApp, s: &str) {
        for c in s.chars() {
            key(app, KeyCode::Char(c));
        }
    }

    /// A private key on disk whose body is `lines` numbered lines.
    fn key_file(dir: &Path, lines: usize) -> Finding {
        let body: String = (0..lines).map(|i| format!("keybody{i:04}\n")).collect();
        let text = format!("-----BEGIN RSA {0} KEY-----\n{body}-----END RSA {0} KEY-----\n", "PRIVATE");
        fs::write(dir.join("id_rsa"), &text).unwrap();
        let mut f = finding("id_rsa", 1, text.lines().next().unwrap(), Severity::Critical);
        f.rule_id = "private-key-pem".into();
        f.signature_only = true;
        f.redacted_secret = f.raw_secret.clone();
        f.line_preview = f.raw_secret.clone();
        f.raw_preview = f.raw_secret.clone();
        f.raw_content = Some(text.trim_end().to_string());
        f
    }

    #[test]
    fn test_untrusted_text_never_reaches_the_terminal_as_control_codes() {
        let dir = tempfile::tempdir().unwrap();
        let evil = "\u{1b}]0;PWNED\u{7}\u{1b}[31m\u{9b}2J\r\u{202e}x";
        fs::write(dir.path().join("f"), format!("a {evil}\nt=SECRETVALUE {evil}\n")).unwrap();
        let mut on_disk = finding("f", 2, "SECRETVALUE", Severity::High);
        on_disk.description = evil.into();
        on_disk.rule_id = format!("rule{evil}");
        let mut in_git = finding(&format!("p{evil}"), 1, &format!("S{evil}"), Severity::High);
        in_git.raw_preview = format!("k={evil}");
        in_git.line_preview = in_git.raw_preview.clone();
        in_git.raw_content = Some(format!("line1 {evil}\nline2 {evil}"));
        in_git.commit = Some(CommitInfo {
            sha: "abcdef0123456789".into(),
            author: evil.into(),
            date: evil.into(),
            subject: evil.into(),
            raw_subject: evil.into(),
            safe_subject: evil.into(),
        });
        let mut app = app_with(dir.path(), vec![on_disk, in_git]);
        app.root_path = dir.path().join(".");
        app.search_query = String::new();
        for pos in [0, 1] {
            for keys in [vec![], vec![KeyCode::Enter], vec![KeyCode::Char('u')], vec![KeyCode::Char('r')], vec![KeyCode::Char('?')]] {
                app.list_state.select(Some(pos));
                for k in keys {
                    key(&mut app, k);
                }
                app.status_message = format!("status {evil}");
                for (w, h) in [(140, 30), (80, 24)] {
                    let screen = render(&mut app, w, h);
                    let bad = screen.chars().find(|&c| c != '\n' && crate::output::is_terminal_control(c));
                    assert_eq!(bad, None, "{screen:?}");
                }
                key(&mut app, KeyCode::Esc);
                app.mode = InputMode::Normal;
                app.show_unredacted = true;
            }
        }
    }

    #[test]
    fn test_findings_are_visible_on_an_80x24_terminal() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = app_with(dir.path(), vec![key_file(dir.path(), 3)]);
        let screen = render(&mut app, 80, 24);
        for want in ["BEGIN RSA", "keybody0000", "keybody0002", "quit"] {
            assert!(screen.contains(want), "{want} missing:\n{screen}");
        }
        fs::write(dir.path().join("k.env"), "first\nt=SECRETVALUE\nlast\n").unwrap();
        let mut app = app_with(dir.path(), vec![finding("k.env", 2, "SECRETVALUE", Severity::High)]);
        let screen = render(&mut app, 80, 24);
        for want in ["t=SECRETVALUE", "first", "last"] {
            assert!(screen.contains(want), "{want} missing:\n{screen}");
        }
    }

    #[test]
    fn test_whole_file_content_without_a_file_on_disk_is_shown() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = key_file(dir.path(), 3);
        f.path = "b.zip::id_rsa".into();
        let mut app = app_with(dir.path(), vec![f]);
        for (w, h) in [(140, 30), (80, 24)] {
            let screen = render(&mut app, w, h);
            assert!(screen.contains("keybody0000") && screen.contains("keybody0002"), "{screen}");
        }
        app.show_unredacted = false;
        assert!(!render(&mut app, 140, 30).contains("keybody"));
    }

    #[test]
    fn test_source_pane_scrolls_sideways_to_the_value() {
        let dir = tempfile::tempdir().unwrap();
        let line = format!("x={} t=SECRETVALUE {}", "a".repeat(300), "b".repeat(300));
        fs::write(dir.path().join("f"), format!("{line}\n")).unwrap();
        let mut f = finding("f", 1, "SECRETVALUE", Severity::High);
        f.column = line.find("SECRETVALUE").unwrap() + 1;
        let mut app = app_with(dir.path(), vec![f]);
        let screen = render(&mut app, 140, 30);
        assert!(screen.contains("t=SECRETVALUE b"), "{screen}");
    }

    #[test]
    fn test_search_finds_what_is_on_screen() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = two_findings(dir.path());
        app.report.findings[0].raw_content = Some("rows\nhunter2pass".into());
        let mut search = |shown: bool, q: &str| {
            app.show_unredacted = shown;
            app.search_query = q.into();
            app.recompute_filter();
            app.filtered_indices.clone()
        };
        assert_eq!(search(true, "AAAAbbbbCCCC"), [0]);
        assert_eq!(search(true, "hunter2"), [0]);
        assert_eq!(search(false, "AAAAbbbbCCCC"), [0usize; 0]);
        assert_eq!(search(false, "hunter2"), [0usize; 0]);
    }

    #[test]
    fn test_hiding_values_reapplies_the_search() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = two_findings(dir.path());
        app.show_unredacted = true;
        key(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "AAAAbbbb");
        key(&mut app, KeyCode::Enter);
        assert_eq!(app.filtered_indices, [0]);
        key(&mut app, KeyCode::Char('u'));
        assert!(app.filtered_indices.is_empty());
    }

    #[test]
    fn test_modified_keys_do_not_trigger_plain_actions() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = two_findings(dir.path());
        app.baseline_path = dir.path().join("bl.json");
        for m in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
            for c in ['e', 's', 'r', 'i', 'I', 'q', 'v', 'R', 'S', 'o', 'f', 'c', '/', '?'] {
                if m == KeyModifiers::CONTROL && c == 'c' {
                    continue;
                }
                assert_eq!(app.handle_key_event(KeyCode::Char(c), m), KeyAction::Continue, "{m:?} {c}");
            }
        }
        assert_eq!(app.mode, InputMode::Normal);
        assert!(!app.unsaved_baseline && app.severity_filter.is_none() && app.category_filter.is_none());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0, "nothing written");
        // Paging chords still work.
        app.handle_key_event(KeyCode::Char('d'), KeyModifiers::CONTROL);
        assert_eq!(app.selected_finding_index(), Some(1));
        app.handle_key_event(KeyCode::Char('u'), KeyModifiers::CONTROL);
        assert_eq!(app.selected_finding_index(), Some(0));
    }

    #[test]
    fn test_enter_opens_the_whole_thing_scrollable() {
        let dir = tempfile::tempdir().unwrap();
        for on_disk in [true, false] {
            let mut f = key_file(dir.path(), 200);
            if !on_disk {
                f.path = "b.zip::id_rsa".into();
            }
            let mut app = app_with(dir.path(), vec![f, finding("other", 1, "SECRETVALUE", Severity::Low)]);
            let before = render(&mut app, 100, 24);
            assert!(!before.contains("keybody0060"));
            key(&mut app, KeyCode::Enter);
            let top = render(&mut app, 100, 24);
            assert!(top.contains("BEGIN RSA") && top.contains("keybody0000") && !top.contains("SECRETVALUE"), "{top}");
            key(&mut app, KeyCode::Char('G'));
            let end = render(&mut app, 100, 24);
            assert!(end.contains("END RSA") && end.contains("keybody0199"), "{end}");
            key(&mut app, KeyCode::Char('g'));
            key(&mut app, KeyCode::PageDown);
            let page = render(&mut app, 100, 24);
            assert!(!page.contains("keybody0000") && page.contains("keybody0025"), "{page}");
            key(&mut app, KeyCode::Char('u'));
            assert!(!render(&mut app, 100, 24).contains("keybody"), "u hides here too");
            key(&mut app, KeyCode::Char('u'));
            key(&mut app, KeyCode::Esc);
            assert_eq!(app.mode, InputMode::Normal);
            assert!(render(&mut app, 100, 24).contains("other"));
        }
    }

    #[test]
    fn test_view_steps_through_findings_and_wraps_long_lines() {
        let dir = tempfile::tempdir().unwrap();
        let long = format!("{}WIDE_END", "漢字".repeat(400));
        fs::write(dir.path().join("a"), format!("v={long}\n")).unwrap();
        fs::write(dir.path().join("b"), "t=SECONDVALUE\n").unwrap();
        let mut app = app_with(
            dir.path(),
            vec![finding("a", 1, "漢字", Severity::High), finding("b", 1, "SECONDVALUE", Severity::High)],
        );
        key(&mut app, KeyCode::Enter);
        for w in [60, 100] {
            assert!(render(&mut app, w, 40).contains("WIDE_END"), "wide characters wrap at width {w}");
        }
        key(&mut app, KeyCode::Char('n'));
        assert!(render(&mut app, 100, 24).contains("t=SECONDVALUE"));
        assert_eq!(app.selected_finding_index(), Some(1));
        key(&mut app, KeyCode::Char('p'));
        assert_eq!(app.selected_finding_index(), Some(0));
        key(&mut app, KeyCode::Char('i'));
        assert_eq!(app.statuses[0], TriageStatus::Ignored, "triage works from the view");
        key(&mut app, KeyCode::Char('q'));
        assert_eq!(app.mode, InputMode::Normal, "q closes the view, not the program");
        render(&mut app, 5, 3);
        key(&mut app, KeyCode::Enter);
        render(&mut app, 5, 3);
    }

    #[test]
    fn test_view_hides_every_known_value_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = ("ALPHAVALUE01", "BRAVO VALUE02");
        fs::write(dir.path().join("f"), format!("x={a}\ny=BRAVO\n   VALUE02\nz={a}\n")).unwrap();
        let mut app = app_with(
            dir.path(),
            vec![finding("f", 1, a, Severity::High), finding("f", 2, b, Severity::High)],
        );
        key(&mut app, KeyCode::Enter);
        assert!(render(&mut app, 100, 24).contains(a));
        key(&mut app, KeyCode::Char('u'));
        let screen = render(&mut app, 100, 24);
        for leak in [a, "BRAVO", "VALUE02"] {
            assert!(!screen.contains(leak), "{leak}:\n{screen}");
        }
        assert!(screen.contains("z="), "line structure is kept:\n{screen}");
    }

    #[test]
    fn test_huge_files_are_not_loaded_for_the_source_pane() {
        let t = std::time::Instant::now();
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("inbox.mbox");
        fs::write(&p, "t=SECRETVALUE\n").unwrap();
        fs::OpenOptions::new().write(true).open(&p).unwrap().set_len(64 * 1024 * 1024 * 1024).unwrap();
        let mut app = app_with(dir.path(), vec![finding("inbox.mbox", 1, "SECRETVALUE", Severity::High)]);
        let screen = render(&mut app, 140, 30);
        assert!(screen.contains("t=SECRETVALUE"), "{screen}");
        key(&mut app, KeyCode::Enter);
        assert!(render(&mut app, 140, 30).contains("t=SECRETVALUE"));
        key(&mut app, KeyCode::Esc);
        assert!(app.redact_selected_in_place().is_err(), "too large to rewrite in memory");
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
    }

    #[test]
    fn test_drawing_stays_fast_with_many_findings() {
        let dir = tempfile::tempdir().unwrap();
        let findings = (0..60_000)
            .map(|i| finding(&format!("dir{}/file{i}.env", i % 50), 1, "SECRETVALUE", Severity::High))
            .collect();
        let mut app = app_with(dir.path(), findings);
        for pos in [0, 30_000, 59_999] {
            app.list_state.select(Some(pos));
            let t = std::time::Instant::now();
            let screen = render(&mut app, 140, 40);
            assert!(t.elapsed().as_secs_f64() < 0.5, "redraw took {:?}", t.elapsed());
            let name = format!("file{pos}.env");
            assert!(screen.contains(&name), "{name}:\n{screen}");
        }
        // Scrolling keeps the selection on screen in both directions.
        for step in [25isize, -60, 7, -3] {
            app.move_by(step);
            let idx = app.selected_finding_index().unwrap();
            assert!(render(&mut app, 140, 40).contains(&format!("file{idx}.env")));
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_editor_command_may_contain_quoted_paths_and_flags() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("my ed");
        fs::create_dir(&bin).unwrap();
        let script = bin.join("vim");
        fs::write(&script, format!("#!/bin/sh\nfor a in \"$@\"; do echo \"[$a]\"; done > '{}'\n", dir.path().join("out").display())).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        std::env::set_var("VISUAL", format!("'{}' -n", script.display()));
        let target = dir.path().join("a b.env");
        fs::write(&target, "x").unwrap();
        open_in_editor(&target, 7).unwrap();
        std::env::remove_var("VISUAL");
        let got = fs::read_to_string(dir.path().join("out")).unwrap();
        assert_eq!(got, format!("[-n]\n[+7]\n[{}]\n", target.display()));
    }

    #[test]
    fn test_random_input_never_panics() {
        let dir = tempfile::tempdir().unwrap();
        let mut seed = 42u64;
        let mut next = |n: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n.max(1)
        };
        for round in 0..12 {
            fs::write(dir.path().join("k.env"), format!("{}\nt=SECRET VALUE\té漢\n{}", "a\n".repeat(round * 9), "x".repeat(round * 700))).unwrap();
            let mut findings = vec![key_file(dir.path(), round * 20)];
            for i in 0..next(9) {
                let raw = ["SECRET VALUE", "é漢", "", "a\tb", "x"][next(5)];
                let mut f = finding(["k.env", "missing", "b.zip::x", "id_rsa"][next(4)], next(40), raw, [Severity::Low, Severity::Critical][next(2)]);
                f.column = next(900);
                f.fingerprint = format!("fp{}", next(4));
                f.raw_content = [None, Some("multi\nline\té".to_string()), Some(String::new())][next(3)].clone();
                if next(3) == 0 {
                    f.commit = Some(CommitInfo {
                        sha: "é".repeat(next(12)),
                        date: "漢".repeat(next(12)),
                        ..Default::default()
                    });
                }
                f.line_preview = format!("p{i} {raw}");
                findings.push(f);
            }
            let mut app = app_with(dir.path(), findings);
            app.baseline_path = dir.path().join("bl.json");
            for _ in 0..260 {
                let code = match next(16) {
                    0 => KeyCode::Enter,
                    1 => KeyCode::Esc,
                    2 => KeyCode::PageDown,
                    3 => KeyCode::End,
                    4 => KeyCode::Backspace,
                    5 => KeyCode::Down,
                    6 => KeyCode::Up,
                    _ => KeyCode::Char(b"jkdbgGfcoS/uiIvrRse?qnpyYzU \x1b"[next(29)] as char),
                };
                let m = [KeyModifiers::NONE, KeyModifiers::NONE, KeyModifiers::CONTROL, KeyModifiers::ALT][next(4)];
                if app.handle_key_event(code, m) == KeyAction::Rescan {
                    let report = app.report.clone();
                    app.replace_report(report);
                }
                let (w, h) = [(140, 40), (80, 24), (30, 9), (9, 4), (1, 1)][next(5)];
                let screen = render(&mut app, w, h);
                let bad = screen.chars().find(|&c| c != '\n' && is_terminal_control(c));
                assert_eq!(bad, None);
            }
        }
    }

    #[test]
    fn test_header_shows_unscanned_content() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = two_findings(dir.path());
        app.report.stats.unscanned = vec![crate::model::Unscanned {
            path: "dump.sql".into(),
            reason: "3.0 MB, over --max-file-size".into(),
        }];
        let screen = render(&mut app, 140, 30);
        assert!(screen.contains("1 not scanned"), "{screen}");
    }

    #[test]
    fn test_search_matches_commit_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = two_findings(dir.path());
        app.report.findings[1].commit = Some(CommitInfo {
            sha: "abcdef0123456789".into(),
            author: "Robin Dev".into(),
            date: "2025-01-02T03:04:05Z".into(),
            subject: "add deploy key".into(),
            ..Default::default()
        });
        for q in ["robin", "deploy key", "abcdef01"] {
            app.search_query = q.into();
            app.recompute_filter();
            assert_eq!(app.filtered_indices, [1], "{q}");
        }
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
            ..Default::default()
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

    #[test]
    fn test_search_ctrl_w_handles_multibyte_utf8_whitespace() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = two_findings(dir.path());
        key(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "foo\u{3000}bar");
        app.handle_key_event(KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert_eq!(app.search_query, "foo\u{3000}");
        app.handle_key_event(KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert_eq!(app.search_query, "");
    }

    #[test]
    fn test_undo_unscanned_modal_copy_and_view_actions() {
        let dir = tempfile::tempdir().unwrap();
        let a = format!("{}{}", "ghp_", "AAAAbbbbCCCCddddEEEEffffGGGGhhhh1234");
        let b = format!("{}{}", "ghp_", "ZZZZyyyyXXXXwwwwVVVVuuuuTTTTssss9876");
        fs::write(dir.path().join("k.env"), format!("a={a}\nb={b}\n")).unwrap();
        let mut app = two_findings(dir.path());
        app.show_unredacted = true;
        app.report.stats.unscanned = vec![
            crate::model::Unscanned {
                path: "dump.sql".into(),
                reason: "3.0 MB, over --max-file-size".into(),
            },
            crate::model::Unscanned {
                path: "locked.zip::secret.env".into(),
                reason: "password required".into(),
            },
        ];

        // Ignore then undo restores status and unsaved_baseline.
        assert!(!app.unsaved_baseline);
        key(&mut app, KeyCode::Char('i'));
        assert_eq!(app.statuses[0], TriageStatus::Ignored);
        assert!(app.unsaved_baseline);
        key(&mut app, KeyCode::Char('z'));
        assert_eq!(app.statuses[0], TriageStatus::Open);
        assert!(!app.unsaved_baseline);
        assert!(app.status_message.contains("undid"));

        // Copy location and copy value (respects hidden/shown state).
        assert_eq!(
            key(&mut app, KeyCode::Char('y')),
            KeyAction::Copy {
                text: "k.env:1".into(),
                what: "location",
            }
        );
        assert_eq!(
            key(&mut app, KeyCode::Char('Y')),
            KeyAction::Copy {
                text: a.clone(),
                what: "value",
            }
        );
        key(&mut app, KeyCode::Char('u'));
        assert_eq!(
            key(&mut app, KeyCode::Char('Y')),
            KeyAction::Copy {
                text: crate::model::redact_secret(&a),
                what: "redacted value",
            }
        );

        // Unscanned modal lists every unscanned path and closes cleanly.
        key(&mut app, KeyCode::Char('U'));
        assert_eq!(app.mode, InputMode::Unscanned);
        let screen = render(&mut app, 100, 24);
        assert!(screen.contains("not scanned (2)") && screen.contains("dump.sql") && screen.contains("locked.zip::secret.env"), "{screen}");
        key(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, InputMode::Normal);

        // Full-screen View supports dynamic u label and in-place redact returning to View with refreshed content.
        key(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, InputMode::View);
        let view_hidden = render(&mut app, 120, 24);
        assert!(view_hidden.contains("u show"), "{view_hidden}");
        key(&mut app, KeyCode::Char('u'));
        let view_shown = render(&mut app, 120, 24);
        assert!(view_shown.contains("u hide") && view_shown.contains(&a), "{view_shown}");
        key(&mut app, KeyCode::Char('r'));
        assert_eq!(app.mode, InputMode::ConfirmRedact);
        key(&mut app, KeyCode::Char('y'));
        assert_eq!(app.mode, InputMode::View);
        let after_redact = render(&mut app, 120, 24);
        assert!(after_redact.contains("[REDACTED]") && !after_redact.contains(&a), "{after_redact}");
    }

    #[test]
    fn test_launch_menu_promo_high_value_targets_and_progress_bar() {
        let d1 = tempfile::tempdir().unwrap();
        let d2 = tempfile::tempdir().unwrap();
        let mut app = TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings: vec![],
            },
            PathBuf::from("."),
        )
        .with_menu(MenuScanRequest::default(), crate::rules::builtin_secret_rules(), true);
        assert_eq!(app.mode, InputMode::Menu);

        // Single-pane launch menu renders cleanly at both wide and 80x24, promoting research.legitbiz.xyz
        // without the removed `[o] open in browser` shortcut.
        for (w, h) in [(120, 32), (80, 24)] {
            let screen = render(&mut app, w, h);
            assert!(screen.contains("research.legitbiz.xyz"), "{w}x{h}:\n{screen}");
            assert!(screen.contains("legitbiz[research]"), "{w}x{h}:\n{screen}");
            assert!(screen.contains("Help & example workflows"), "{w}x{h}:\n{screen}");
            assert!(!screen.contains("open in browser"), "{w}x{h}:\n{screen}");
        }

        // `o` no longer triggers browser open on the menu.
        assert_eq!(key(&mut app, KeyCode::Char('o')), KeyAction::Continue);
        assert_eq!(app.mode, InputMode::Menu);

        // Menu item `7` and `?` both open the styled Help & Workflows screen with site link.
        assert_eq!(key(&mut app, KeyCode::Char('7')), KeyAction::Continue);
        assert_eq!(app.mode, InputMode::Help);
        let help_screen = render(&mut app, 110, 36);
        assert!(help_screen.contains("EXAMPLE WORKFLOWS"), "{help_screen}");
        assert!(help_screen.contains("https://research.legitbiz.xyz"), "{help_screen}");
        assert!(help_screen.contains("legitbiz[research]"), "{help_screen}");
        // Help scrolls and closes cleanly back to Menu.
        key(&mut app, KeyCode::Char('j'));
        assert_eq!(app.mode, InputMode::Help);
        key(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, InputMode::Menu);
        key(&mut app, KeyCode::Char('?'));
        assert_eq!(app.mode, InputMode::Help);
        key(&mut app, KeyCode::Char('q'));
        assert_eq!(app.mode, InputMode::Menu);

        // Option toggles update menu_req.
        assert!(app.menu_req.include_pii);
        key(&mut app, KeyCode::Char('p'));
        assert!(!app.menu_req.include_pii);
        key(&mut app, KeyCode::Char('a'));
        assert!(!app.menu_req.scan_archives);

        // Selecting `2` opens the single-pane High-Value Directories picker for parallel multi-dir scans.
        app.menu_presets = vec![
            TargetPreset {
                label: "~/.ssh".into(),
                path: d1.path().to_path_buf(),
                hint: "SSH keys",
                exists: true,
                selected: false,
                force_include_ignored: true,
            },
            TargetPreset {
                label: "/etc".into(),
                path: d2.path().to_path_buf(),
                hint: "system configs",
                exists: true,
                selected: false,
                force_include_ignored: true,
            },
        ];
        key(&mut app, KeyCode::Char('2'));
        assert_eq!(app.menu_focus, MenuFocus::Targets);
        let targets_screen = render(&mut app, 120, 30);
        assert!(targets_screen.contains("high-value directories"), "{targets_screen}");
        assert!(targets_screen.contains("~/.ssh") && targets_screen.contains("/etc"), "{targets_screen}");
        // `?` works from the targets picker too.
        key(&mut app, KeyCode::Char('?'));
        assert_eq!(app.mode, InputMode::Help);
        key(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, InputMode::Menu);
        assert_eq!(app.menu_focus, MenuFocus::Targets);

        key(&mut app, KeyCode::Char(' '));
        key(&mut app, KeyCode::Down);
        key(&mut app, KeyCode::Char(' '));
        match key(&mut app, KeyCode::Enter) {
            KeyAction::StartScan(req) => {
                assert_eq!(req.mode, MenuScanMode::Files);
                assert_eq!(req.paths, vec![d1.path().to_path_buf(), d2.path().to_path_buf()]);
                assert!(req.include_ignored);
            }
            other => panic!("expected StartScan, got {other:?}"),
        }

        // Active scan view shows targets & live severity in first pane, progress & live results in second pane.
        let p = ScanProgress::new();
        p.files_scanned.store(42, Ordering::Relaxed);
        p.bytes_scanned.store(128 * 1024, Ordering::Relaxed);
        p.set_current("/etc/app.conf");
        p.record_findings(&[finding(
            "/etc/app.conf",
            12,
            "AKIAIOSFODNN7EXAMPLE",
            Severity::Critical,
        )]);
        let ctx = ScanContext {
            label: "2 targets in parallel".into(),
            mode_label: "parallel filesystem",
            targets: vec!["~/.ssh".into(), "/etc".into()],
            options: vec!["pii", "archives", "email"],
        };
        let mut term = Terminal::new(TestBackend::new(110, 26)).unwrap();
        term.draw(|f| draw_scanning(f, &ctx, &p, Duration::from_millis(850), 7))
            .unwrap();
        let buf = term.backend().buffer().clone();
        let scan_screen: String = (0..26)
            .map(|y| (0..110).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(scan_screen.contains("SCAN TARGETS") && scan_screen.contains("~/.ssh"), "{scan_screen}");
        assert!(scan_screen.contains("PROGRESS") && scan_screen.contains("42 files"), "{scan_screen}");
        assert!(scan_screen.contains("LIVE RESULTS (1)") && scan_screen.contains("github-pat"), "{scan_screen}");
        assert!(scan_screen.contains("research.legitbiz.xyz"), "{scan_screen}");
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_presets_leave_out_opt_on_macos() {
        // On macOS /opt is Homebrew (and the like): thousands of package files, not
        // service configs.
        assert!(!discover_target_presets().iter().any(|p| p.path == Path::new("/opt")));
    }

    #[test]
    fn test_keyword_matches_are_never_redacted_in_place() {
        // `-k password` matches the word, not the value: replacing it would mangle the
        // file, leave the secret in place, and mark the finding resolved.
        let dir = tempfile::tempdir().unwrap();
        let body = "DB_PASSWORD=hunter2\n";
        fs::write(dir.path().join("app.env"), body).unwrap();
        let mut f = finding("app.env", 1, "PASSWORD", Severity::Low);
        f.rule_id = "keyword-password".into();
        f.description = "Keyword match: 'password' (case-insensitive)".into();
        let mut app = app_with(dir.path(), vec![f]);
        assert!(app.redact_selected_in_place().is_err());
        assert_eq!(fs::read_to_string(dir.path().join("app.env")).unwrap(), body);
        assert_eq!(app.statuses[0], TriageStatus::Open);
        key(&mut app, KeyCode::Char('r'));
        assert_ne!(app.mode, InputMode::ConfirmRedact, "{}", app.status_message);
    }

    #[test]
    fn test_multi_target_scan_paths_resolve_from_the_working_directory() {
        // `scan src tests -i` labels its root "2 targets"; its finding paths are relative
        // to the working directory (the crate root under `cargo test`).
        let app = TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings: vec![finding("Cargo.toml", 1, "SECRETVALUE", Severity::High)],
            },
            PathBuf::from("2 targets"),
        )
        .with_menu(
            MenuScanRequest {
                paths: vec!["src".into(), "tests".into()],
                ..MenuScanRequest::default()
            },
            Vec::new(),
            false,
        );
        let f = app.report.findings[0].clone();
        assert_eq!(app.resolve_disk_path(&f), Some(PathBuf::from("Cargo.toml")));
        assert_eq!(app.project_dir(), PathBuf::from("."));
    }

    #[test]
    fn test_modals_handle_tiny_heights_and_clamp_scroll_on_render() {
        let dir = tempfile::tempdir().unwrap();
        let rules: Vec<RuleSpec> = crate::rules::RuleEngine::build(false, vec![])
            .unwrap()
            .rules
            .into_iter()
            .take(30)
            .map(|r| r.spec)
            .collect();
        assert_eq!(rules.len(), 30);
        let unscanned: Vec<crate::model::Unscanned> = (0..30)
            .map(|i| crate::model::Unscanned {
                path: format!("file-{i:02}.bin"),
                reason: "too large".into(),
            })
            .collect();
        let report = ScanReport {
            stats: ScanStats {
                unscanned,
                ..ScanStats::default()
            },
            findings: vec![finding("a.env", 1, concat!("ghp_", "1234567890abcdef1234567890abcdef1234"), Severity::High)],
        };
        let mut app = TuiApp::new(report, dir.path().to_path_buf())
            .with_menu(MenuScanRequest::default(), rules, false);

        for mode in [InputMode::Rules, InputMode::Unscanned, InputMode::Help] {
            app.mode = mode;
            let _ = render(&mut app, 8, 4);
            for h in 4..=12 {
                let _ = render(&mut app, 40, h);
            }
        }

        // Scroll clamps on render so a single `k` after `G` moves up immediately.
        app.mode = InputMode::Rules;
        key(&mut app, KeyCode::Char('G'));
        let _ = render(&mut app, 80, 14);
        let bottom = app.rules_scroll;
        assert!(bottom > 0);
        key(&mut app, KeyCode::Char('k'));
        assert_eq!(app.rules_scroll, bottom - 1);

        app.mode = InputMode::Unscanned;
        key(&mut app, KeyCode::Char('G'));
        let _ = render(&mut app, 80, 14);
        let bottom = app.unscanned_scroll;
        assert!(bottom > 0);
        key(&mut app, KeyCode::Char('k'));
        assert_eq!(app.unscanned_scroll, bottom - 1);

        app.mode = InputMode::Help;
        app.help_scroll = 0;
        let screen = render(&mut app, 96, 36);
        assert!(screen.contains("keyhound git --staged"), "{screen}");
        assert!(screen.contains("keyhound git --all ."), "{screen}");
        assert!(!screen.contains("keyhound scan --staged"), "{screen}");
        assert!(!screen.contains("keyhound scan --git --all-refs"), "{screen}");
        key(&mut app, KeyCode::Char('G'));
        let _ = render(&mut app, 80, 14);
        let bottom = app.help_scroll;
        assert!(bottom > 0 && bottom < 1000);
        key(&mut app, KeyCode::Char('k'));
        assert_eq!(app.help_scroll, bottom - 1);
    }

    #[test]
    fn test_export_redacts_when_masked_and_sets_0600_when_unredacted() {
        let dir = tempfile::tempdir().unwrap();
        let raw = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
        let mut f = finding("a.env", 1, &raw, Severity::Critical);
        f.secret = raw.clone();
        f.content = Some("SECRET_BODY_DATA".into());
        f.raw_content = Some("SECRET_BODY_DATA".into());

        let mut app = app_with(dir.path(), vec![f]);
        let masked_out = dir.path().join("masked.json");
        app.show_unredacted = false;
        app.export_filtered_json(&masked_out).unwrap();
        let masked_txt = fs::read_to_string(&masked_out).unwrap();
        assert!(!masked_txt.contains(&raw), "{masked_txt}");
        assert!(!masked_txt.contains("SECRET_BODY_DATA"), "{masked_txt}");

        let plain_out = dir.path().join("plain.json");
        fs::write(&plain_out, "old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&plain_out, fs::Permissions::from_mode(0o644)).unwrap();
        }
        app.show_unredacted = true;
        app.export_filtered_json(&plain_out).unwrap();
        let plain_txt = fs::read_to_string(&plain_out).unwrap();
        assert!(plain_txt.contains(&raw));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&plain_out).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600, got {mode:o}");
        }
    }

    #[test]
    fn test_redact_refuses_mail_clears_undo_and_preserves_multiline_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let raw = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
        for ext in ["msg.eml", "box.mbox", "item.emlx"] {
            fs::write(dir.path().join(ext), format!("tok={raw}\n")).unwrap();
            let f = finding(ext, 1, &raw, Severity::High);
            let mut app = app_with(dir.path(), vec![f.clone()]);
            assert!(app.redact_selected_in_place().is_err(), "{ext}");
            key(&mut app, KeyCode::Char('r'));
            assert_ne!(app.mode, InputMode::ConfirmRedact, "{ext}");
            assert!(remediation_hint(&app, &f).contains("email file"), "{ext}");
        }

        let seed = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        let body = format!(
            "tok={raw} legal winner thank year\nwave sausage worth useful\nlegal winner thank yellow\n"
        );
        fs::write(dir.path().join("mix.txt"), &body).unwrap();
        let f_tok = finding("mix.txt", 1, &raw, Severity::Critical);
        let mut f_seed = finding("mix.txt", 1, seed, Severity::Critical);
        f_seed.rule_id = "crypto-seed-phrase".into();
        f_seed.fingerprint = "fedcba9876543210".into();

        let mut app = app_with(dir.path(), vec![f_tok, f_seed]);
        key(&mut app, KeyCode::Char('j'));
        key(&mut app, KeyCode::Char('i'));
        key(&mut app, KeyCode::Char('i'));
        assert!(!app.undo_stack.is_empty());
        key(&mut app, KeyCode::Char('k'));
        app.redact_selected_in_place().unwrap();
        assert!(app.undo_stack.is_empty(), "undo stack must be cleared after disk edit");
        assert_eq!(app.statuses[0], TriageStatus::Cleaned);
        assert_eq!(app.statuses[1], TriageStatus::Open, "multiline seed phrase is still on disk");
    }

    #[test]
    fn test_unignore_removes_legacy_fingerprint_alias_on_save() {
        let dir = tempfile::tempdir().unwrap();
        let baseline_path = dir.path().join("keyhound-baseline.json");
        let new_fp = "aaaa1111bbbb2222".to_string();
        let legacy_fp = "legacy0000111122".to_string();
        let mut f = finding("a.env", 1, concat!("ghp_", "1234567890abcdef1234567890abcdef1234"), Severity::High);
        f.fingerprint = new_fp.clone();

        Baseline {
            fingerprints: [new_fp.clone(), legacy_fp.clone()].into_iter().collect(),
        }
        .save_to_path(&baseline_path)
        .unwrap();

        let mut aliases = HashMap::new();
        aliases.insert(new_fp.clone(), vec![legacy_fp.clone()]);
        let mut app = TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings: vec![f],
            },
            dir.path().to_path_buf(),
        )
        .with_baseline(
            Some(baseline_path.clone()),
            [new_fp.clone(), legacy_fp.clone()].into_iter().collect(),
        )
        .with_fingerprint_aliases(aliases);

        assert_eq!(app.statuses[0], TriageStatus::Ignored);
        app.toggle_ignore_selected();
        assert_eq!(app.statuses[0], TriageStatus::Open);
        app.save_baseline(&baseline_path).unwrap();
        let saved = Baseline::load_or_default(&baseline_path).unwrap();
        assert!(!saved.fingerprints.contains(&new_fp));
        assert!(!saved.fingerprints.contains(&legacy_fp));
    }

    #[test]
    fn test_unsaved_baseline_guards_menu_scans_and_restores_return_mode() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = app_with(
            dir.path(),
            vec![finding("a.env", 1, concat!("ghp_", "1234567890abcdef1234567890abcdef1234"), Severity::High)],
        );
        app.toggle_ignore_selected();
        assert!(app.unsaved_baseline);
        key(&mut app, KeyCode::Char('m'));
        assert_eq!(app.mode, InputMode::Menu);

        let act = key(&mut app, KeyCode::Enter);
        assert_eq!(act, KeyAction::Continue);
        assert_eq!(app.mode, InputMode::ConfirmQuit);
        assert!(app.pending_scan.is_some());
        let screen = render(&mut app, 90, 24);
        assert!(screen.contains("save & scan") && screen.contains("discard & scan"), "{screen}");

        key(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, InputMode::Menu);
        assert!(app.pending_scan.is_none());

        key(&mut app, KeyCode::Enter);
        let act = key(&mut app, KeyCode::Char('q'));
        assert!(matches!(act, KeyAction::StartScan(_)));
        assert_eq!(app.mode, InputMode::Menu);
    }

    #[test]
    fn test_load_scan_outcome_preserves_include_ignored_toggle() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = app_with(dir.path(), vec![]);
        app.menu_req.include_ignored = false;
        let outcome = MenuScanOutcome {
            report: ScanReport {
                stats: ScanStats::default(),
                findings: vec![],
            },
            root_path: dir.path().to_path_buf(),
            baseline_path: dir.path().join(DEFAULT_BASELINE_FILE),
            accepted: HashSet::new(),
            fingerprint_aliases: HashMap::new(),
            hidden_values: HashMap::new(),
            hidden_sensitive_files: HashSet::new(),
            staged: false,
            rules: vec![],
        };
        let req = MenuScanRequest {
            include_ignored: true,
            ..MenuScanRequest::default()
        };
        app.load_scan_outcome(outcome, req);
        assert!(!app.menu_req.include_ignored);
    }

    #[test]
    fn test_redactions_for_includes_hidden_context_and_excludes_keywords() {
        let dir = tempfile::tempdir().unwrap();
        let secret = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
        let hidden = format!("{}{}", "ghp_", "8zA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1vW");
        let longer_kw = format!("prefix_{secret}_suffix");
        fs::write(dir.path().join("a.env"), format!("x={longer_kw}\ny={hidden}\n")).unwrap();
        let f_sec = finding("a.env", 1, &secret, Severity::Critical);
        let mut f_kw = finding("a.env", 1, &longer_kw, Severity::Low);
        f_kw.rule_id = "keyword-prefix".into();
        f_kw.description = "Keyword match: 'prefix' (case-insensitive)".into();
        f_kw.redacted_secret = longer_kw.clone();
        f_kw.fingerprint = "1111222233334444".into();

        let mut hidden_values = HashMap::new();
        hidden_values.insert("a.env".to_string(), vec![(hidden.clone(), "ghp_****1vW".into())]);
        let mut hidden_sensitive = HashSet::new();
        hidden_sensitive.insert("key.pem".to_string());

        let mut app = TuiApp::new(
            ScanReport {
                stats: ScanStats::default(),
                findings: vec![f_sec, f_kw],
            },
            dir.path().to_path_buf(),
        )
        .with_hidden_context(hidden_values, hidden_sensitive);
        app.show_unredacted = false;

        let pairs = app.redactions_for("a.env");
        assert!(!pairs.iter().any(|(r, _)| *r == longer_kw));
        assert!(pairs.iter().any(|(r, _)| *r == secret));
        assert!(pairs.iter().any(|(r, _)| *r == hidden));
        let masked = hide_values(&format!("x={longer_kw}\ny={hidden}\n"), &pairs);
        assert!(!masked.contains(&secret) && !masked.contains(&hidden), "{masked}");
        assert!(app.has_sensitive_file_finding("key.pem"));
    }

    #[test]
    fn test_editor_args_guards_leading_dash_and_splits_windows_command() {
        let s = |v: Vec<std::ffi::OsString>| {
            v.into_iter().map(|x| x.to_string_lossy().into_owned()).collect::<Vec<_>>()
        };
        assert_eq!(s(editor_args("vim", Path::new("-foo.env"), 7)), vec!["+7", "--", "-foo.env"]);
        assert_eq!(s(editor_args("hx", Path::new("-foo.env"), 3)), vec!["--", "-foo.env:3"]);
        assert_eq!(s(editor_args("vim", Path::new("foo.env"), 7)), vec!["+7", "foo.env"]);
        assert_eq!(
            split_windows_editor(r#""C:\Program Files\VS Code\Code.exe" --wait 'a b'"#),
            vec![r"C:\Program Files\VS Code\Code.exe", "--wait", "a b"]
        );
    }
}

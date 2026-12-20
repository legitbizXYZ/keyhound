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
    fs::write(
        dir.path().join("seed.txt"),
        format!("note\n{}\nend\n", seed.replace(' ', "\n")),
    )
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
    let mut csv_f = finding(
        "pw.csv",
        1,
        "name,url,username,password",
        Severity::Critical,
    );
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
    assert_eq!(
        fs::read_to_string(dir.path().join("pw.csv")).unwrap(),
        csv_body
    );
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
    assert_eq!(
        ctrl_c(&mut app),
        KeyAction::Quit,
        "nothing to lose: quit at once"
    );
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
    assert_eq!(
        app.selected_finding_index(),
        Some(1),
        "stays on the last one"
    );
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
    assert_eq!(
        fs::read_to_string(&bl).unwrap(),
        "{\"fingerprints\":[\"x\"]}"
    );
    assert!(
        app.status_message.contains("baseline"),
        "{}",
        app.status_message
    );
}

#[test]
fn test_source_pane_redacts_values_containing_tabs_and_newlines() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("k.txt"),
        "key\tALPHA\tBRAVO\nhead CHARLIE\n  DELTA tail\n",
    )
    .unwrap();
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
    assert!(
        t.elapsed().as_secs_f64() < 2.0,
        "redraw took {:?}",
        t.elapsed()
    );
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
    let long: String = (0..300)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect();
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
    assert_eq!(
        raw.matches(a.as_str()).count(),
        2,
        "secret and preview: {raw}"
    );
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
    let text = format!(
        "-----BEGIN RSA {0} KEY-----\n{body}-----END RSA {0} KEY-----\n",
        "PRIVATE"
    );
    fs::write(dir.join("id_rsa"), &text).unwrap();
    let mut f = finding(
        "id_rsa",
        1,
        text.lines().next().unwrap(),
        Severity::Critical,
    );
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
    fs::write(
        dir.path().join("f"),
        format!("a {evil}\nt=SECRETVALUE {evil}\n"),
    )
    .unwrap();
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
        for keys in [
            vec![],
            vec![KeyCode::Enter],
            vec![KeyCode::Char('u')],
            vec![KeyCode::Char('r')],
            vec![KeyCode::Char('?')],
        ] {
            app.list_state.select(Some(pos));
            for k in keys {
                key(&mut app, k);
            }
            app.status_message = format!("status {evil}");
            for (w, h) in [(140, 30), (80, 24)] {
                let screen = render(&mut app, w, h);
                let bad = screen
                    .chars()
                    .find(|&c| c != '\n' && crate::output::is_terminal_control(c));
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
    let mut app = app_with(
        dir.path(),
        vec![finding("k.env", 2, "SECRETVALUE", Severity::High)],
    );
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
        assert!(
            screen.contains("keybody0000") && screen.contains("keybody0002"),
            "{screen}"
        );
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
        for c in [
            'e', 's', 'r', 'i', 'I', 'q', 'v', 'R', 'S', 'o', 'f', 'c', '/', '?',
        ] {
            if m == KeyModifiers::CONTROL && c == 'c' {
                continue;
            }
            assert_eq!(
                app.handle_key_event(KeyCode::Char(c), m),
                KeyAction::Continue,
                "{m:?} {c}"
            );
        }
    }
    assert_eq!(app.mode, InputMode::Normal);
    assert!(
        !app.unsaved_baseline && app.severity_filter.is_none() && app.category_filter.is_none()
    );
    assert_eq!(
        fs::read_dir(dir.path()).unwrap().count(),
        0,
        "nothing written"
    );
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
        let mut app = app_with(
            dir.path(),
            vec![f, finding("other", 1, "SECRETVALUE", Severity::Low)],
        );
        let before = render(&mut app, 100, 24);
        assert!(!before.contains("keybody0060"));
        key(&mut app, KeyCode::Enter);
        let top = render(&mut app, 100, 24);
        assert!(
            top.contains("BEGIN RSA")
                && top.contains("keybody0000")
                && !top.contains("SECRETVALUE"),
            "{top}"
        );
        key(&mut app, KeyCode::Char('G'));
        let end = render(&mut app, 100, 24);
        assert!(
            end.contains("END RSA") && end.contains("keybody0199"),
            "{end}"
        );
        key(&mut app, KeyCode::Char('g'));
        key(&mut app, KeyCode::PageDown);
        let page = render(&mut app, 100, 24);
        assert!(
            !page.contains("keybody0000") && page.contains("keybody0025"),
            "{page}"
        );
        key(&mut app, KeyCode::Char('u'));
        assert!(
            !render(&mut app, 100, 24).contains("keybody"),
            "u hides here too"
        );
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
        vec![
            finding("a", 1, "漢字", Severity::High),
            finding("b", 1, "SECONDVALUE", Severity::High),
        ],
    );
    key(&mut app, KeyCode::Enter);
    for w in [60, 100] {
        assert!(
            render(&mut app, w, 40).contains("WIDE_END"),
            "wide characters wrap at width {w}"
        );
    }
    key(&mut app, KeyCode::Char('n'));
    assert!(render(&mut app, 100, 24).contains("t=SECONDVALUE"));
    assert_eq!(app.selected_finding_index(), Some(1));
    key(&mut app, KeyCode::Char('p'));
    assert_eq!(app.selected_finding_index(), Some(0));
    key(&mut app, KeyCode::Char('i'));
    assert_eq!(
        app.statuses[0],
        TriageStatus::Ignored,
        "triage works from the view"
    );
    key(&mut app, KeyCode::Char('q'));
    assert_eq!(
        app.mode,
        InputMode::Normal,
        "q closes the view, not the program"
    );
    render(&mut app, 5, 3);
    key(&mut app, KeyCode::Enter);
    render(&mut app, 5, 3);
}

#[test]
fn test_view_hides_every_known_value_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = ("ALPHAVALUE01", "BRAVO VALUE02");
    fs::write(
        dir.path().join("f"),
        format!("x={a}\ny=BRAVO\n   VALUE02\nz={a}\n"),
    )
    .unwrap();
    let mut app = app_with(
        dir.path(),
        vec![
            finding("f", 1, a, Severity::High),
            finding("f", 2, b, Severity::High),
        ],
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
    fs::OpenOptions::new()
        .write(true)
        .open(&p)
        .unwrap()
        .set_len(64 * 1024 * 1024 * 1024)
        .unwrap();
    let mut app = app_with(
        dir.path(),
        vec![finding("inbox.mbox", 1, "SECRETVALUE", Severity::High)],
    );
    let screen = render(&mut app, 140, 30);
    assert!(screen.contains("t=SECRETVALUE"), "{screen}");
    key(&mut app, KeyCode::Enter);
    assert!(render(&mut app, 140, 30).contains("t=SECRETVALUE"));
    key(&mut app, KeyCode::Esc);
    assert!(
        app.redact_selected_in_place().is_err(),
        "too large to rewrite in memory"
    );
    assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
}

#[test]
fn test_drawing_stays_fast_with_many_findings() {
    let dir = tempfile::tempdir().unwrap();
    let findings = (0..60_000)
        .map(|i| {
            finding(
                &format!("dir{}/file{i}.env", i % 50),
                1,
                "SECRETVALUE",
                Severity::High,
            )
        })
        .collect();
    let mut app = app_with(dir.path(), findings);
    for pos in [0, 30_000, 59_999] {
        app.list_state.select(Some(pos));
        let t = std::time::Instant::now();
        let screen = render(&mut app, 140, 40);
        assert!(
            t.elapsed().as_secs_f64() < 0.5,
            "redraw took {:?}",
            t.elapsed()
        );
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
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nfor a in \"$@\"; do echo \"[$a]\"; done > '{}'\n",
            dir.path().join("out").display()
        ),
    )
    .unwrap();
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
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as usize % n.max(1)
    };
    for round in 0..12 {
        fs::write(
            dir.path().join("k.env"),
            format!(
                "{}\nt=SECRET VALUE\té漢\n{}",
                "a\n".repeat(round * 9),
                "x".repeat(round * 700)
            ),
        )
        .unwrap();
        let mut findings = vec![key_file(dir.path(), round * 20)];
        for i in 0..next(9) {
            let raw = ["SECRET VALUE", "é漢", "", "a\tb", "x"][next(5)];
            let mut f = finding(
                ["k.env", "missing", "b.zip::x", "id_rsa"][next(4)],
                next(40),
                raw,
                [Severity::Low, Severity::Critical][next(2)],
            );
            f.column = next(900);
            f.fingerprint = format!("fp{}", next(4));
            f.raw_content = [
                None,
                Some("multi\nline\té".to_string()),
                Some(String::new()),
            ][next(3)]
            .clone();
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
            let m = [
                KeyModifiers::NONE,
                KeyModifiers::NONE,
                KeyModifiers::CONTROL,
                KeyModifiers::ALT,
            ][next(4)];
            if app.handle_key_event(code, m) == KeyAction::Rescan {
                let report = app.report.clone();
                app.replace_report(report);
            }
            let (w, h) = [(140, 40), (80, 24), (30, 9), (9, 4), (1, 1)][next(5)];
            let screen = render(&mut app, w, h);
            let bad = screen
                .chars()
                .find(|&c| c != '\n' && is_terminal_control(c));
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
    assert!(
        screen.contains("not scanned (2)")
            && screen.contains("dump.sql")
            && screen.contains("locked.zip::secret.env"),
        "{screen}"
    );
    key(&mut app, KeyCode::Esc);
    assert_eq!(app.mode, InputMode::Normal);

    // Full-screen View supports dynamic u label and in-place redact returning to View with refreshed content.
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.mode, InputMode::View);
    let view_hidden = render(&mut app, 120, 24);
    assert!(view_hidden.contains("u show"), "{view_hidden}");
    key(&mut app, KeyCode::Char('u'));
    let view_shown = render(&mut app, 120, 24);
    assert!(
        view_shown.contains("u hide") && view_shown.contains(&a),
        "{view_shown}"
    );
    key(&mut app, KeyCode::Char('r'));
    assert_eq!(app.mode, InputMode::ConfirmRedact);
    key(&mut app, KeyCode::Char('y'));
    assert_eq!(app.mode, InputMode::View);
    let after_redact = render(&mut app, 120, 24);
    assert!(
        after_redact.contains("[REDACTED]") && !after_redact.contains(&a),
        "{after_redact}"
    );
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
    .with_menu(
        MenuScanRequest::default(),
        crate::rules::builtin_secret_rules(),
        true,
    );
    assert_eq!(app.mode, InputMode::Menu);

    // Single-pane launch menu renders cleanly at both wide and 80x24, promoting research.legitbiz.xyz
    // without the removed `[o] open in browser` shortcut.
    for (w, h) in [(120, 32), (80, 24)] {
        let screen = render(&mut app, w, h);
        assert!(
            screen.contains("research.legitbiz.xyz"),
            "{w}x{h}:\n{screen}"
        );
        assert!(screen.contains("legitbiz[research]"), "{w}x{h}:\n{screen}");
        assert!(
            screen.contains("Help & example workflows"),
            "{w}x{h}:\n{screen}"
        );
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
    assert!(
        help_screen.contains("https://research.legitbiz.xyz"),
        "{help_screen}"
    );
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

    // Scan options stay on the main menu.
    assert!(app.menu_req.include_pii);
    key(&mut app, KeyCode::Char('p'));
    assert!(!app.menu_req.include_pii);
    key(&mut app, KeyCode::Char('a'));
    assert!(!app.menu_req.scan_archives);

    // Settings is configuration: rules browser and target path.
    key(&mut app, KeyCode::Char('6'));
    assert_eq!(app.mode, InputMode::Settings);
    let settings_screen = render(&mut app, 100, 30);
    assert!(
        settings_screen.contains("Browse detection rules") && settings_screen.contains("baseline"),
        "{settings_screen}"
    );
    key(&mut app, KeyCode::Char('r'));
    assert_eq!(app.mode, InputMode::Rules);
    key(&mut app, KeyCode::Esc);
    assert_eq!(app.mode, InputMode::Settings);
    key(&mut app, KeyCode::Char('m'));
    assert_eq!(app.mode, InputMode::Menu);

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
    assert!(
        targets_screen.contains("high-value directories"),
        "{targets_screen}"
    );
    assert!(
        targets_screen.contains("~/.ssh") && targets_screen.contains("/etc"),
        "{targets_screen}"
    );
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
            assert_eq!(
                req.paths,
                vec![d1.path().to_path_buf(), d2.path().to_path_buf()]
            );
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
        .map(|y| {
            (0..110)
                .map(|x| buf[(x, y)].symbol().to_string())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        scan_screen.contains("SCAN TARGETS") && scan_screen.contains("~/.ssh"),
        "{scan_screen}"
    );
    assert!(
        scan_screen.contains("PROGRESS") && scan_screen.contains("42 files"),
        "{scan_screen}"
    );
    assert!(
        scan_screen.contains("LIVE RESULTS (1)") && scan_screen.contains("github-pat"),
        "{scan_screen}"
    );
    assert!(
        scan_screen.contains("research.legitbiz.xyz"),
        "{scan_screen}"
    );
}

#[test]
#[cfg(target_os = "macos")]
fn test_presets_leave_out_opt_on_macos() {
    // On macOS /opt is Homebrew (and the like): thousands of package files, not
    // service configs.
    assert!(!discover_target_presets()
        .iter()
        .any(|p| p.path == Path::new("/opt")));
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
    assert_eq!(
        fs::read_to_string(dir.path().join("app.env")).unwrap(),
        body
    );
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
        findings: vec![finding(
            "a.env",
            1,
            concat!("ghp_", "1234567890abcdef1234567890abcdef1234"),
            Severity::High,
        )],
    };
    let mut app = TuiApp::new(report, dir.path().to_path_buf()).with_menu(
        MenuScanRequest::default(),
        rules,
        false,
    );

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
    assert!(
        !screen.contains("keyhound scan --git --all-refs"),
        "{screen}"
    );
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
    assert!(
        app.undo_stack.is_empty(),
        "undo stack must be cleared after disk edit"
    );
    assert_eq!(app.statuses[0], TriageStatus::Cleaned);
    assert_eq!(
        app.statuses[1],
        TriageStatus::Open,
        "multiline seed phrase is still on disk"
    );
}

#[test]
fn test_unignore_removes_legacy_fingerprint_alias_on_save() {
    let dir = tempfile::tempdir().unwrap();
    let baseline_path = dir.path().join("keyhound-baseline.json");
    let new_fp = "aaaa1111bbbb2222".to_string();
    let legacy_fp = "legacy0000111122".to_string();
    let mut f = finding(
        "a.env",
        1,
        concat!("ghp_", "1234567890abcdef1234567890abcdef1234"),
        Severity::High,
    );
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
fn test_m_returns_to_main_menu_from_overlays() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = app_with(dir.path(), vec![]);
    for mode in [
        InputMode::Settings,
        InputMode::Rules,
        InputMode::Unscanned,
        InputMode::Help,
    ] {
        app.mode = mode;
        app.return_mode = InputMode::Normal;
        key(&mut app, KeyCode::Char('m'));
        assert_eq!(app.mode, InputMode::Menu);
    }
}

#[test]
fn test_unsaved_baseline_guards_menu_scans_and_restores_return_mode() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = app_with(
        dir.path(),
        vec![finding(
            "a.env",
            1,
            concat!("ghp_", "1234567890abcdef1234567890abcdef1234"),
            Severity::High,
        )],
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
    assert!(
        screen.contains("save & scan") && screen.contains("discard & scan"),
        "{screen}"
    );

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
    fs::write(
        dir.path().join("a.env"),
        format!("x={longer_kw}\ny={hidden}\n"),
    )
    .unwrap();
    let f_sec = finding("a.env", 1, &secret, Severity::Critical);
    let mut f_kw = finding("a.env", 1, &longer_kw, Severity::Low);
    f_kw.rule_id = "keyword-prefix".into();
    f_kw.description = "Keyword match: 'prefix' (case-insensitive)".into();
    f_kw.redacted_secret = longer_kw.clone();
    f_kw.fingerprint = "1111222233334444".into();

    let mut hidden_values = HashMap::new();
    hidden_values.insert(
        "a.env".to_string(),
        vec![(hidden.clone(), "ghp_****1vW".into())],
    );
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
    assert!(
        !masked.contains(&secret) && !masked.contains(&hidden),
        "{masked}"
    );
    assert!(app.has_sensitive_file_finding("key.pem"));
}

#[test]
fn test_send_to_host_writes_a_private_copy() {
    let dir = tempfile::tempdir().unwrap();
    let handoff = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("k.env"), "t=SECRETVALUE\n").unwrap();
    let mut app = app_with(
        dir.path(),
        vec![finding("k.env", 1, "SECRETVALUE", Severity::High)],
    );
    app.handoff_dir = Some(handoff.path().to_path_buf());
    key(&mut app, KeyCode::Char('C'));
    assert!(
        app.status_message.contains("sent"),
        "{}",
        app.status_message
    );
    let sent: Vec<PathBuf> = fs::read_dir(handoff.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(sent.len(), 1);
    assert_eq!(fs::read(&sent[0]).unwrap(), b"t=SECRETVALUE\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&sent[0]).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn test_settings_reload_row_returns_reload_action() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = app_with(dir.path(), vec![]);
    app.mode = InputMode::Settings;
    app.settings_sel = 4;
    assert!(matches!(
        key(&mut app, KeyCode::Enter),
        KeyAction::ReloadRules
    ));
    assert!(matches!(
        key(&mut app, KeyCode::Char('R')),
        KeyAction::ReloadRules
    ));
}

#[test]
fn test_settings_toggles_host_send_and_collects_exfil() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".ssh")).unwrap();
    fs::write(dir.path().join(".ssh/id_rsa"), "PRIVATE KEY\n").unwrap();
    let mut app = app_with(
        dir.path(),
        vec![finding("k.env", 1, "SECRETVALUE", Severity::High)],
    );
    app.mode = InputMode::Settings;
    app.return_mode = InputMode::Menu;
    app.handoff_dir = Some(dir.path().join("handoff"));

    // Row 2 flips between a handoff folder and the terminal clipboard.
    app.settings_sel = 2;
    key(&mut app, KeyCode::Enter);
    assert!(app.handoff_dir.is_none());
    assert!(
        app.status_message.contains("clipboard"),
        "{}",
        app.status_message
    );

    // Row 3 collects the creds profile into <project>/keyhound-exfil.
    app.settings_sel = 3;
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.mode, InputMode::ConfirmExfil);
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.mode, InputMode::Settings);
    assert!(
        app.status_message.contains("exfil:"),
        "{}",
        app.status_message
    );
    assert!(dir
        .path()
        .join("keyhound-exfil")
        .join("staging")
        .join("manifest.json")
        .exists());
}

#[test]
fn test_inspector_shows_filters_and_contextual_actions() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = two_findings(dir.path());
    let screen = render(&mut app, 140, 30);
    for want in [
        "FINDINGS",
        "SEVERITY",
        "CATEGORY",
        "STATUS",
        "SORT  severity",
        "VALUE",
        "save",
        "menu",
        "redact",
    ] {
        assert!(screen.contains(want), "{want} missing:\n{screen}");
    }
    // Below the threshold the stacked layout and its footer are kept.
    let narrow = render(&mut app, 100, 30);
    assert!(!narrow.contains("SORT  severity"), "{narrow}");
    assert!(narrow.contains("quit"), "{narrow}");
}

#[test]
fn test_editor_args_guards_leading_dash_and_splits_windows_command() {
    let s = |v: Vec<std::ffi::OsString>| {
        v.into_iter()
            .map(|x| x.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        s(editor_args("vim", Path::new("-foo.env"), 7)),
        vec!["+7", "--", "-foo.env"]
    );
    assert_eq!(
        s(editor_args("hx", Path::new("-foo.env"), 3)),
        vec!["--", "-foo.env:3"]
    );
    assert_eq!(
        s(editor_args("vim", Path::new("foo.env"), 7)),
        vec!["+7", "foo.env"]
    );
    assert_eq!(
        split_windows_editor(r#""C:\Program Files\VS Code\Code.exe" --wait 'a b'"#),
        vec![r"C:\Program Files\VS Code\Code.exe", "--wait", "a b"]
    );
}

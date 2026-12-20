//! Regression tests: every test here reproduces a bug that shipped or nearly shipped.
//! All credentials are synthetic and assembled at runtime.

use keyhound::git::{scan_git, GitScanOptions};
use keyhound::model::{Finding, ScanReport, Severity};
use keyhound::rules::{RuleBuildOptions, RuleEngine, RuleSpec};
use keyhound::scanner::{scan_path, ScanConfig};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

const SEED: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn ghp() -> String {
    format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ")
}
fn ghp2() -> String {
    format!("{}{}", "ghp_", "8zA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1vW")
}
fn aws() -> String {
    format!("{}{}", "AKIA", "9X7K2M4P8Q1R3T5V")
}

fn engine(pii: bool) -> RuleEngine {
    RuleEngine::build_with_options(
        RuleBuildOptions {
            include_secrets: true,
            include_pii: pii,
            include_generic: true,
        },
        vec![],
    )
    .unwrap()
}

fn scan_with(files: &[(&str, &str)], pii: bool, cfg: &ScanConfig) -> ScanReport {
    let dir = TempDir::new().unwrap();
    for (name, body) in files {
        let p = dir.path().join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
    scan_path(dir.path(), &engine(pii), cfg).unwrap()
}

fn scan_one(name: &str, body: &str) -> Vec<Finding> {
    scan_with(&[(name, body)], false, &ScanConfig::default()).findings
}

fn rule_ids(findings: &[Finding]) -> Vec<&str> {
    findings.iter().map(|f| f.rule_id.as_str()).collect()
}

/// Asserts that none of `needles` appears anywhere in the serialized report.
fn assert_no_leak(findings: &[Finding], needles: &[&str]) {
    let json = serde_json::to_string(findings).unwrap();
    for n in needles {
        assert!(!json.contains(n), "leaked {n:?} in {json}");
    }
}

// --------------------------------------------------------------------------
// Redaction: a redacted report must never contain another value in the clear
// --------------------------------------------------------------------------

#[test]
fn preview_redacts_values_below_min_severity() {
    let cfg = ScanConfig {
        min_severity: Severity::Critical,
        ..Default::default()
    };
    let body = format!("a={} b={}\n", ghp(), aws());
    let r = scan_with(&[("f", &body)], false, &cfg);
    assert_eq!(rule_ids(&r.findings), ["github-pat"]);
    assert_no_leak(&r.findings, &[&aws()]);
}

#[test]
fn per_line_preview_redacts_seed_phrase_on_same_line() {
    let f = scan_one("f", &format!("t={} seed: {SEED}\n", ghp()));
    assert!(rule_ids(&f).contains(&"github-pat"), "{f:?}");
    assert_no_leak(&f, &["winner thank", "sausage"]);
}

#[test]
fn per_line_preview_redacts_fragment_of_multiline_seed_phrase() {
    let body = format!(
        "{}\nt={}\n",
        SEED.replacen("sausage ", "sausage\n", 1),
        ghp()
    )
    .replace("yellow\n", "yellow ");
    let f = scan_one("f", &body);
    assert!(rule_ids(&f).contains(&"github-pat"), "{f:?}");
    assert_no_leak(&f, &["worth useful", "winner thank"]);
}

#[test]
fn whole_buffer_preview_redacts_neighbouring_token() {
    let f = scan_one("f", &format!("t={}\n{SEED}\n", ghp()));
    assert!(rule_ids(&f).contains(&"crypto-seed-phrase"), "{f:?}");
    assert_no_leak(&f, &[&ghp()]);
}

#[test]
fn preview_redacts_tail_of_generic_match_swallowed_by_a_specific_rule() {
    let f = scan_one("f", &format!("password = \"{}/Tail+Secret9Zq\"\n", ghp()));
    assert_eq!(rule_ids(&f), ["github-pat"]);
    assert_no_leak(&f, &["Tail+Secret9Zq"]);
}

#[test]
fn single_line_pem_body_never_reaches_a_preview() {
    let body = "KEY=\"-----BEGIN PRIVATE KEY-----\\nMIGHAgEAMBMGByqGSM49AgEG\\n-----END PRIVATE KEY-----\"\n"; // gitleaks:allow (test fixture)
    let f = scan_one(".env", body);
    assert_eq!(rule_ids(&f), ["private-key-pem"]);
    assert_no_leak(&f, &["MIGHAgEA"]);
}

#[test]
fn other_findings_on_a_pem_line_do_not_leak_the_key_body() {
    let body = format!(
        "k=\"-----BEGIN RSA PRIVATE KEY-----\\nMIIEsecretbody\\n-----END RSA PRIVATE KEY-----\" t={}\n", // gitleaks:allow (test fixture)
        ghp()
    );
    let f = scan_one("f", &body);
    assert!(rule_ids(&f).contains(&"github-pat"), "{f:?}");
    assert_no_leak(&f, &["MIIEsecretbody"]);
}

#[test]
fn pii_findings_in_a_password_export_do_not_leak_passwords() {
    let csv = "name,url,username,password\nbank,https://b.test,jane@acme-corp.com,hunter2pass\n";
    let r = scan_with(&[("pw.csv", csv)], true, &ScanConfig::default());
    assert!(rule_ids(&r.findings).contains(&"email-address"), "{r:?}");
    assert_no_leak(&r.findings, &["hunter2pass"]);
}

#[test]
fn pii_findings_in_a_service_account_file_do_not_leak_the_private_key() {
    let sa = "{\"type\":\"service_account\",\"private_key\":\"-----BEGIN PRIVATE KEY-----\\nMIIEvSECRETBODY\\n-----END PRIVATE KEY-----\\n\",\"client_email\":\"svc@proj-acme.com\"}\n"; // gitleaks:allow (test fixture)
    let r = scan_with(&[("sa.json", sa)], true, &ScanConfig::default());
    assert!(rule_ids(&r.findings).contains(&"email-address"), "{r:?}");
    assert_no_leak(&r.findings, &["SECRETBODY"]);
}

#[test]
fn a_value_repeated_where_no_rule_matches_is_hidden_too() {
    // `xghp_...` has no word boundary, so only the first copy is a finding.
    let f = scan_one("f", &format!("a={}\n\n\nb={} x{}\n", ghp(), aws(), ghp()));
    assert!(rule_ids(&f).contains(&"aws-access-key-id"), "{f:?}");
    assert_no_leak(&f, &[&ghp()]);
}

#[test]
fn a_repeated_value_is_not_sliced_by_the_preview_window() {
    // A long redacted value between the copy and the match shrinks the rendered text,
    // which used to bring a half-cut copy at the margin into view.
    let e = engine(false);
    for body_len in (820..1010).step_by(4) {
        let text = format!(
            "{0}\nx{0} -----BEGIN RSA {3} KEY-----{1}-----END RSA {3} KEY----- t={2}\n",
            ghp(),
            "M".repeat(body_len),
            aws(),
            "PRIVATE"
        );
        let mut f = Vec::new();
        keyhound::scanner::scan_text(&text, "f", &e, &ScanConfig::default(), &mut f);
        assert!(rule_ids(&f).contains(&"aws-access-key-id"), "{f:?}");
        let g = ghp();
        assert_no_leak(&f, &[&g[10..20], &g[20..30], &g[28..38]]);
    }
}

#[test]
fn no_redact_still_shows_the_surrounding_line() {
    let cfg = ScanConfig {
        redact: false,
        ..Default::default()
    };
    let r = scan_with(&[("f", &format!("token={} # note\n", ghp()))], false, &cfg);
    assert_eq!(
        r.findings[0].line_preview,
        format!("token={} # note", ghp())
    );
}

#[test]
fn pretty_output_strips_terminal_escape_sequences() {
    use keyhound::output::{render_report, OutputFormat};
    let body = format!("x=\u{1b}[31mPWNED\u{1b}]0;title\u{7} t={}\n", ghp());
    let r = scan_with(&[("f", &body)], false, &ScanConfig::default());
    colored::control::set_override(false);
    let mut out = Vec::new();
    render_report(&r, OutputFormat::Pretty, &[], &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "{text:?}"
    );
    assert!(text.contains("PWNED"));
}

#[test]
fn many_findings_on_one_long_line_stay_fast() {
    // Was O(findings^2 * line length): 105 KB took 86 s in a release build.
    let body: Vec<String> = (0..4000)
        .map(|i| {
            format!(
                "{{\"id\":{i},\"email\":\"person{i}@corp{}-mail.com\"}}",
                i % 97
            )
        })
        .collect();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = scan_with(
            &[("one.json", &format!("[{}]\n", body.join(",")))],
            true,
            &ScanConfig::default(),
        );
        let _ = tx.send(r.findings.len());
    });
    let n = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("scan of a 200 KB single-line file timed out");
    assert_eq!(n, 4000);
}

// --------------------------------------------------------------------------
// Fingerprints / dedup
// --------------------------------------------------------------------------

#[test]
fn baselining_one_email_does_not_suppress_every_other_one() {
    let r = scan_with(
        &[(
            "c.txt",
            "a: jane.doe@acme-bank.com\nb: sam.lee@other-corp.com\n",
        )],
        true,
        &ScanConfig::default(),
    );
    assert_eq!(rule_ids(&r.findings), ["email-address", "email-address"]);
    assert_ne!(r.findings[0].fingerprint, r.findings[1].fingerprint);
    assert_no_leak(&r.findings, &["jane.doe", "sam.lee"]);
}

#[test]
fn email_inside_a_connection_string_is_not_a_second_finding() {
    let r = scan_with(
        &[(
            ".env",
            "DB=postgres://admin:S3cr3tP4ssW0rd99@db.internal:5432/prod\n",
        )], // gitleaks:allow (test fixture)
        true,
        &ScanConfig::default(),
    );
    assert_eq!(rule_ids(&r.findings), ["database-connection-uri"]);
}

// --------------------------------------------------------------------------
// Detection misses
// --------------------------------------------------------------------------

#[test]
fn nosec_marker_must_be_a_whole_word() {
    let f = scan_one("f", &format!("NOSECRETS_TOKEN={}\n", ghp()));
    assert_eq!(rule_ids(&f), ["github-pat"]);
    for marker in ["# nosec", "//nosec", "# nosec B105", "/* NOSEC */"] {
        let f = scan_one("f", &format!("t={} {marker}\n", ghp()));
        assert!(f.is_empty(), "{marker} should suppress");
    }
}

#[test]
fn pgp_private_key_block_is_detected() {
    let body = format!("-----BEGIN PGP PRIVATE KEY {}-----\nabc\n", "BLOCK");
    assert_eq!(rule_ids(&scan_one("k.asc", &body)), ["private-key-pem"]);
}

#[test]
fn redis_uri_without_username_is_detected() {
    let body = format!("R=redis://:{}@cache.internal:6379/0\n", "S3cr3tP4ssW0rd99");
    assert_eq!(rule_ids(&scan_one("f", &body)), ["database-connection-uri"]);
}

#[test]
fn anthropic_oauth_tokens_are_detected() {
    let body = format!(
        "K={}{}\n",
        "sk-ant-oat01-",
        "Zx9Kp2Lm7Qr4Tv8Wz1Bn5Cd3Fg6Hj0Kl2Mn4Pq".repeat(3)
    );
    assert_eq!(rule_ids(&scan_one("f", &body)), ["anthropic-api-key"]);
}

#[test]
fn prefixed_variable_names_are_seen_by_the_generic_rule() {
    for name in [
        "MY_SERVICE_API_KEY",
        "app.client_secret",
        "stripeApiKey",
        "prod-db-password",
    ] {
        let body = format!("{name} = \"q9X!mP7#kR4$vT8&wZ2*nB5@cD3\"\n");
        assert_eq!(
            rule_ids(&scan_one("f", &body)),
            ["generic-high-entropy-secret"],
            "{name}"
        );
    }
}

#[test]
fn unquoted_dotenv_assignments_are_seen_by_the_generic_rule() {
    for body in [
        "DB_PASSWORD=q9XzmP7akR4tvT8uwZ2xnB5ycD3\n",
        "export MY_API_KEY=q9XzmP7akR4tvT8uwZ2xnB5ycD3\n",
        "APP_SECRET_KEY=q9XzmP7akR4tvT8uwZ2xnB5ycD3 # rotate\n",
    ] {
        assert_eq!(
            rule_ids(&scan_one(".env", body)),
            ["generic-high-entropy-secret"],
            "{body}"
        );
    }
}

#[test]
fn unquoted_code_is_not_a_generic_secret() {
    for body in [
        "password = getPasswordFromVaultService1()\n",
        "api_key = settings.MyServiceApiKey2Value\n",
        "const apiKey = someOtherVariableName42X;\n",
        "API_KEY=${OTHER_API_KEY_Value1}\n",
        "API_KEY=$(vault read -field=Key1 secret/x)\n",
        "API_KEY=/Users/me/Keys/production1.pem\n",
    ] {
        assert!(scan_one("f", body).is_empty(), "{body}");
    }
}

#[test]
fn password_manager_exports_from_every_common_tool_are_detected() {
    for (tool, header) in [
        ("firefox", "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\""),
        ("bitwarden", "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp"),
        ("lastpass", "url,username,password,totp,extra,name,grouping,fav"),
        ("1password", "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes"),
        ("keepassxc", "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\""),
        ("safari", "Title,URL,Username,Password,Notes,OTPAuth"),
        ("chrome", "name,url,username,password"),
    ] {
        let body = format!("{header}\na,https://a.test,bob,hunter2pass\n");
        let f = scan_one("export.csv", &body);
        assert_eq!(rule_ids(&f), ["password-export-csv"], "{tool}");
        assert_no_leak(&f, &["hunter2pass"]);
    }
}

#[test]
fn csv_headers_without_credential_columns_are_not_password_exports() {
    for header in [
        "name,url,username,email",
        "id,title,url,notes",
        "user,password_changed_at",
    ] {
        assert!(
            scan_one("x.csv", &format!("{header}\n1,2,3,4\n")).is_empty(),
            "{header}"
        );
    }
}

#[test]
fn seed_phrases_are_found_whatever_their_layout() {
    let numbered: String = SEED
        .split(' ')
        .enumerate()
        .map(|(i, w)| format!("{}. {w}\n", i + 1))
        .collect();
    for (layout, body) in [
        ("capitalised", format!("L{}\n", &SEED[1..])),
        ("uppercase", format!("{}\n", SEED.to_uppercase())),
        ("numbered", numbered),
        ("commas", format!("{}\n", SEED.replace(' ', ", "))),
        ("json", format!("[\"{}\"]\n", SEED.replace(' ', "\", \""))),
    ] {
        let f = scan_one("seed.txt", &body);
        assert_eq!(rule_ids(&f), ["crypto-seed-phrase"], "{layout}");
        assert_no_leak(&f, &["sausage", "SAUSAGE"]);
    }
}

#[test]
fn ordinary_code_and_word_lists_are_not_seed_phrases() {
    let words = keyhound::wordlists::bip39_english::BIP39;
    for (what, body) in [
        ("wordlist, one per line", words.join("\n")),
        ("wordlist, json", format!("[\"{}\"]", words.join("\",\""))),
        ("wordlist, commas", words.join(", ")),
        ("wordlist, numbered", words.iter().enumerate().map(|(i, w)| format!("{}. {w}\n", i % 99 + 1)).collect()),
        ("filler prose", "word ".repeat(400)),
        ("booleans", "x = [(False, False, False, False, True, True, False, False, True, False, True, True, False, False)]".into()),
        ("code", "switch (minor) { case 5: return 'x'; case 10: return 'y'; } this.catch = this.catch.bind(this); this.pipe = this.pipe.bind(this);".into()),
    ] {
        let f = scan_one("w.txt", &body);
        assert!(!rule_ids(&f).contains(&"crypto-seed-phrase"), "{what}: {:?}", f[0].redacted_secret);
    }
}

#[test]
fn rule_with_out_of_range_secret_group_is_rejected() {
    let mut spec: RuleSpec = keyhound::rules::builtin_secret_rules().remove(0);
    spec.id = "oob".into();
    spec.pattern = "ZZZ_[a-z0-9]+".into();
    spec.secret_group = 1;
    let err = RuleEngine::build(false, vec![spec])
        .err()
        .expect("must be rejected");
    assert!(format!("{err:#}").contains("secret_group"), "{err:#}");
}

#[test]
fn directional_word_boundaries_in_custom_rules_compile() {
    let mut spec: RuleSpec = keyhound::rules::builtin_secret_rules().remove(0);
    spec.id = "wb".into();
    spec.pattern = r"\b{start}(ZZZ_[a-z0-9]{12})\b{end}".into();
    let e = RuleEngine::build(false, vec![spec]).unwrap();
    assert!(e.rules.iter().any(|r| r.spec.id == "wb"));
}

fn git(dir: &Path, args: &[&str]) -> Output {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(args)
        .output()
        .expect("git must be installed");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn scan_git_default(dir: &Path, staged: bool) -> Vec<Finding> {
    let opts = GitScanOptions {
        staged,
        ..Default::default()
    };
    scan_git(dir, &engine(false), &ScanConfig::default(), &opts)
        .unwrap()
        .findings
}

// --------------------------------------------------------------------------
// TUI: "redacted" must mean the value is gone, and saving must not lose data
// --------------------------------------------------------------------------

use keyhound::model::Baseline;
use keyhound::tui::{TriageStatus, TuiApp};

fn app_for(target: &Path) -> TuiApp {
    let report = scan_path(target, &engine(false), &ScanConfig::default()).unwrap();
    TuiApp::new(report, target.to_path_buf())
}

#[cfg(unix)]
#[test]
fn redacting_through_a_symlink_edits_the_real_file() {
    let d = TempDir::new().unwrap();
    let real = d.path().join("real.env");
    let link = d.path().join("link.env");
    fs::write(&real, format!("GH={}\n", ghp())).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    app_for(&link).redact_selected_in_place().unwrap();
    assert!(fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read_to_string(&real).unwrap(), "GH=[REDACTED]\n");
}

#[test]
fn redacting_removes_every_occurrence_on_the_line() {
    let d = TempDir::new().unwrap();
    let p = d.path().join("a.env");
    fs::write(&p, format!("A={0} B={0}\n", ghp())).unwrap();
    let mut app = app_for(d.path());
    app.redact_selected_in_place().unwrap();
    assert_eq!(
        fs::read_to_string(&p).unwrap(),
        "A=[REDACTED] B=[REDACTED]\n"
    );
    assert!(app.statuses.iter().all(|s| *s == TriageStatus::Cleaned));
}

#[test]
fn redacting_also_resolves_findings_nested_in_the_removed_value() {
    let d = TempDir::new().unwrap();
    let p = d.path().join("a.env");
    let uri = format!("postgres://svc:{}@db.internal/prod", ghp());
    fs::write(&p, format!("DB={uri}\n")).unwrap();
    let mut app = app_for(d.path());
    let pos = app
        .filtered_indices
        .iter()
        .position(|&i| app.report.findings[i].rule_id == "database-connection-uri")
        .unwrap();
    assert!(app.report.findings.len() >= 2);
    app.list_state.select(Some(pos));
    app.redact_selected_in_place().unwrap();
    assert_eq!(fs::read_to_string(&p).unwrap(), "DB=[REDACTED]\n");
    assert!(
        app.statuses.iter().all(|s| *s == TriageStatus::Cleaned),
        "{:?}",
        app.statuses
    );
}

#[test]
fn redacting_a_multiline_value_keeps_later_findings_editable() {
    let d = TempDir::new().unwrap();
    let p = d.path().join("notes.txt");
    fs::write(&p, format!("{}\nGH={}\n", SEED.replace(' ', "\n"), ghp())).unwrap();
    let mut app = app_for(d.path());
    let pos = |app: &TuiApp, rule: &str| {
        app.filtered_indices
            .iter()
            .position(|&i| app.report.findings[i].rule_id == rule)
            .unwrap()
    };
    let i = pos(&app, "crypto-seed-phrase");
    app.list_state.select(Some(i));
    app.redact_selected_in_place().unwrap();
    let i = pos(&app, "github-pat");
    app.list_state.select(Some(i));
    app.redact_selected_in_place().unwrap();
    assert_eq!(
        fs::read_to_string(&p).unwrap(),
        "legal **** yellow\nGH=[REDACTED]\n"
    );
}

#[test]
fn utf16_files_that_cannot_round_trip_are_left_alone() {
    let d = TempDir::new().unwrap();
    let p = d.path().join("a.ps1");
    let utf16 = |s: &str| {
        s.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>()
    };
    let mut b = vec![0xFF, 0xFE];
    b.extend(utf16(&format!("k={}\n", ghp())));
    b.extend([0x00, 0xD8]); // lone surrogate
    b.extend(utf16("z"));
    fs::write(&p, &b).unwrap();
    assert!(app_for(d.path()).redact_selected_in_place().is_err());
    assert_eq!(fs::read(&p).unwrap(), b);
}

#[test]
fn saving_keeps_accepted_fingerprints_the_user_did_not_touch() {
    // `keyhound tui --no-baseline`, ignore one thing, `s`: must not wipe the rest.
    let d = TempDir::new().unwrap();
    fs::write(
        d.path().join("a.env"),
        format!("A={}\nB={}\n", ghp(), ghp2()),
    )
    .unwrap();
    let mut app = app_for(d.path());
    let keep = app.report.findings[0].fingerprint.clone();
    let bl = d.path().join("keyhound-baseline.json");
    Baseline {
        fingerprints: [keep.clone()].into(),
    }
    .save_to_path(&bl)
    .unwrap();
    app.move_next();
    app.toggle_ignore_selected();
    app.save_baseline(&bl).unwrap();
    let saved = Baseline::from_report_json(&fs::read_to_string(&bl).unwrap()).unwrap();
    assert!(
        saved.contains(&keep) && saved.fingerprints.len() == 2,
        "{saved:?}"
    );
}

#[test]
fn baselined_findings_can_be_reviewed_and_unignored_in_a_later_session() {
    let d = TempDir::new().unwrap();
    fs::write(
        d.path().join("a.env"),
        format!("A={}\nB={}\n", ghp(), ghp2()),
    )
    .unwrap();
    let app = app_for(d.path());
    let fp = app.report.findings[0].fingerprint.clone();
    let bl = d.path().join("keyhound-baseline.json");
    Baseline {
        fingerprints: [fp.clone(), "unrelated".into()].into(),
    }
    .save_to_path(&bl)
    .unwrap();

    let mut app =
        app_for(d.path()).with_baseline(Some(bl.clone()), [fp.clone(), "unrelated".into()].into());
    assert_eq!(app.statuses, [TriageStatus::Ignored, TriageStatus::Open]);
    assert_eq!(
        app.filtered_indices,
        [1],
        "accepted findings are out of the way by default"
    );
    assert!(!app.unsaved_baseline);

    app.cycle_triage_filter(); // open -> triaged
    assert_eq!(app.filtered_indices, [0]);
    app.toggle_ignore_selected();
    app.save_baseline(&bl).unwrap();
    let saved = Baseline::from_report_json(&fs::read_to_string(&bl).unwrap()).unwrap();
    assert!(
        !saved.contains(&fp) && saved.contains("unrelated"),
        "{saved:?}"
    );
}

#[test]
fn ignoring_applies_to_every_finding_the_baseline_would_suppress() {
    let d = TempDir::new().unwrap();
    fs::write(
        d.path().join("a.env"),
        format!("A={0}\nB={0}\nC={1}\n", ghp(), ghp2()),
    )
    .unwrap();
    let mut app = app_for(d.path());
    assert_eq!(app.report.findings.len(), 3);
    app.toggle_ignore_selected();
    assert_eq!(
        app.statuses,
        [
            TriageStatus::Ignored,
            TriageStatus::Ignored,
            TriageStatus::Open
        ]
    );
}

#[test]
fn staged_redaction_says_the_index_still_holds_the_value() {
    let d = TempDir::new().unwrap();
    git(d.path(), &["init", "-q"]);
    fs::write(d.path().join("a.env"), format!("GH={}\n", ghp())).unwrap();
    git(d.path(), &["add", "-A"]);
    let opts = GitScanOptions {
        staged: true,
        ..Default::default()
    };
    let r = scan_git(d.path(), &engine(false), &ScanConfig::default(), &opts).unwrap();
    let mut app = TuiApp::new(r, d.path().to_path_buf()).with_staged(true);
    app.redact_selected_in_place().unwrap();
    assert!(
        app.status_message.contains("git add"),
        "{}",
        app.status_message
    );
    assert_eq!(
        scan_git_default(d.path(), true).len(),
        1,
        "index is untouched by design"
    );
}

#[test]
fn rescan_reflects_edits_and_keeps_triage_state() {
    let d = TempDir::new().unwrap();
    let p = d.path().join("a.env");
    fs::write(&p, format!("A={}\nB={}\n", ghp(), ghp2())).unwrap();
    let mut app = app_for(d.path());
    app.move_next();
    app.toggle_ignore_selected(); // B
    fs::write(&p, format!("# moved\nB={}\nC={}\n", ghp2(), aws())).unwrap();
    let fresh = scan_path(d.path(), &engine(false), &ScanConfig::default()).unwrap();
    app.replace_report(fresh);
    let got: Vec<_> = app
        .report
        .findings
        .iter()
        .zip(&app.statuses)
        .map(|(f, s)| (f.rule_id.as_str(), f.line, *s))
        .collect();
    assert_eq!(
        got,
        [
            ("github-pat", 2, TriageStatus::Ignored),
            ("aws-access-key-id", 3, TriageStatus::Open)
        ]
    );
    assert!(app.unsaved_baseline);
}

// --------------------------------------------------------------------------
// Second review: one secret = one finding, real tokens found, no phantom ones
// --------------------------------------------------------------------------

#[test]
fn one_secret_is_one_finding() {
    let npm = format!("{}{}", "npm_", "aBcD3fGh1JkLm9NoPqRs7TuVwXy5Z0123456");
    for (line, want) in [
        (
            format!("u=https://bob:{}@github.com/x\n", ghp()),
            "github-pat",
        ),
        (format!("Authorization: Bearer {}\n", ghp()), "github-pat"),
        (
            format!("//registry.npmjs.org/:_authToken={npm}\n"),
            "npm-access-token",
        ),
        (
            format!("machine h.io login bob password {}\n", ghp()),
            "github-pat",
        ),
    ] {
        assert_eq!(rule_ids(&scan_one("f", &line)), [want], "{line}");
    }
    // Without a provider match the contextual rule still reports it.
    let f = scan_one("f", "u=https://bob:Zk4mQ7xW2p@git.corp.io/x\n");
    assert_eq!(rule_ids(&f), ["git-credentials-url"]);
}

#[test]
fn a_service_account_and_its_key_are_one_finding() {
    let sa = format!(
        "{{\"type\":\"service_account\",\"private_key\":\"-----BEGIN {0} KEY-----\\nMIIEv\\n-----END {0} KEY-----\\n\"}}\n-----BEGIN EC {0} KEY-----\nMHcC\n-----END EC {0} KEY-----\n",
        "PRIVATE"
    );
    let f = scan_one("f", &sa);
    let mut ids = rule_ids(&f);
    ids.sort();
    assert_eq!(
        ids,
        ["gcp-service-account-json", "private-key-pem"],
        "the unrelated key stays"
    );
    assert_eq!(
        f.iter()
            .find(|f| f.rule_id == "private-key-pem")
            .unwrap()
            .line,
        2
    );
}

#[test]
fn aws_key_ids_without_digits_are_detected() {
    // 3.6% of real ones: 16 base32 characters with no 2-7 among them.
    let body = format!("K={}{}\n", "AKIA", "QWXZPLMKNJBHVGCF");
    assert_eq!(rule_ids(&scan_one("f", &body)), ["aws-access-key-id"]);
    assert!(scan_one("f", "REGION_ASIAPACIFICNORTHEAST ASIAPACIFICNORTHEAST\n").is_empty());
}

#[test]
fn connection_strings_real_frameworks_write_are_detected() {
    for uri in [
        "postgresql+psycopg2://svc:S3cr3tP4ssW0rd99@db/prod",
        "mysql+pymysql://svc:S3cr3tP4ssW0rd99@db/prod",
        "postgres://svc:p@ssW0rd!2x9@db.internal/prod",
        &format!("postgres://svc:G7kQz9Lm2P@db/{}", "a".repeat(120)),
        "postgres://svc:G7kQz9Lm2P@db.example.com/x?contact=a@example.com",
    ] {
        let f = scan_one("f", &format!("U={uri}\n"));
        assert_eq!(rule_ids(&f), ["database-connection-uri"], "{uri}");
        assert_eq!(f[0].raw_secret, uri);
    }
}

#[test]
fn urls_with_an_at_sign_elsewhere_are_not_credentials() {
    for line in [
        "curl http://localhost:3000?email=bob9@corp.io\n",
        "curl http://localhost:3000#frag9@corp.io\n",
        "[\"redis://cache:6379\",\"owner99@x.io\"]\n",
        "a='amqp://mq:5672' b='ops99@x.io'\n",
    ] {
        assert!(
            scan_one("f", line).is_empty(),
            "{line}: {:?}",
            rule_ids(&scan_one("f", line))
        );
    }
    let f = scan_one("f", "u=https://bob:p@ssw0rd99x@git.corp.io/x\n");
    assert_eq!(f[0].raw_secret, "p@ssw0rd99x");
}

#[test]
fn provider_tokens_that_were_missed_are_detected() {
    for (line, want) in [
        (
            format!(
                "secretAccessKey: '{}',\n",
                "wJalrXUtnFEMIK7MDENGbPxRfiCYzq9Zk2Lm4NpT"
            ),
            "aws-secret-access-key",
        ),
        (
            format!(
                "CLOUDFLARE_API_KEY={}\n",
                "1a2b3c4d5e6f7081920a1b2c3d4e5f60718a9"
            ),
            "cloudflare-api-token",
        ),
        (
            format!("T={}{}\n", "ghp_", "9xK2mP7qR4ToDo1bN5cD3fG6hJ0kL2mN4pQx"),
            "github-pat",
        ),
        (
            format!(
                "T={}{}\n",
                "ghs_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ9xK2mP7qR4tV8wZ1bN5c"
            ),
            "github-pat",
        ),
        (
            format!("//npm.corp.io/:_authToken = {}\n", "Zk4mQ7xW2pL9vB3nT6yH"),
            "npmrc-authtoken",
        ),
    ] {
        assert_eq!(rule_ids(&scan_one("f", &line)), [want], "{line}");
    }
    // ...while an actual placeholder is still one.
    assert!(scan_one(
        "f",
        &format!("T={}{}\n", "glpat-", "todo-9xK2mP7qR4tV8wZ1bN5cD3")
    )
    .is_empty());
    assert_eq!(
        scan_one(
            "f",
            &format!("T={}{}\n", "glpat-", "9xK2mP7qR4tV8wZ1bN5cD3")
        )
        .len(),
        1
    );
}

#[test]
fn short_generic_passwords_can_match() {
    // A 16-character value has at most log2(16) = 4.0 bits of entropy, so the fixed
    // 4.1 floor made the rule's own minimum length unreachable.
    for (line, hit) in [
        ("password = \"Xk9#mP2$vL7@nQ4!\"\n", true),
        ("db_password: 'T7w!Rz2@Lq9#Vb4$x'\n", true),
        ("password = \"SuperSecretPass1\"\n", false),
        ("password = \"MyPassword123456\"\n", false),
        ("password = \"Aaaaaaaa1!aaaaaa\"\n", false),
    ] {
        let ids = scan_one("f", line);
        assert_eq!(!ids.is_empty(), hit, "{line}");
    }
}

#[test]
fn hex_keys_assigned_to_credential_names_are_detected() {
    let hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    for (line, hit) in [
        (format!("SECRET_KEY = \"{hex}\"\n"), true),
        (format!("export APP_SECRET_KEY={hex}\n"), true),
        (format!("api_key: '{}'\n", &hex[..32]), true),
        (format!("checksum = \"{hex}\"\n"), false),
        (format!("password = \"{}\"\n", "0".repeat(64)), false),
        (format!("password_hash_id = \"{}\"\n", &hex[..16]), false),
    ] {
        assert_eq!(!scan_one("f", &line).is_empty(), hit, "{line}");
    }
}

#[test]
fn tokens_longer_than_the_old_line_window_overlap_are_detected() {
    let mut s = 5u64;
    let mut body = |n: usize| -> String {
        const A: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
        (0..n)
            .map(|_| {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                A[(s >> 33) as usize % A.len()] as char
            })
            .collect()
    };
    let jwt = format!("eyJ{}.eyJ{}.{}", body(40), body(5200), body(43));
    for pad in [13_900, 14_000, 14_100, 16_000] {
        let line = format!("{}{jwt} {}\n", "x ".repeat(pad), "y ".repeat(20_000));
        let f = scan_one("min.txt", &line);
        assert_eq!(rule_ids(&f), ["jwt-token"], "pad {pad}");
        assert_eq!(f[0].raw_secret, jwt);
    }
}

#[test]
fn a_new_key_at_a_baselined_path_is_a_new_finding() {
    let key = |body: &str| {
        format!(
            "-----BEGIN RSA {0} KEY-----\n{body}\n-----END RSA {0} KEY-----\n",
            "PRIVATE"
        )
    };
    let a = scan_one("k.pem", &key("MIIEpAIBAAKCAQEA1111aaaaBBBB"));
    let same = scan_one(
        "k.pem",
        &key("MIIEpAIBAAKCAQEA1111aaaaBBBB").replace('\n', "\r\n"),
    );
    let b = scan_one("k.pem", &key("MIIEpAIBAAKCAQEA2222ccccDDDD"));
    assert_eq!(
        a[0].fingerprint, same[0].fingerprint,
        "line endings do not matter"
    );
    assert_ne!(a[0].fingerprint, b[0].fingerprint);

    let wallet =
        |c: &str| format!("{{\"crypto\":{{\"ciphertext\":\"{c}\",\"kdf\":\"scrypt\"}}}}\n");
    let a = scan_one("w.json", &wallet("5318b4d5bcd28de64ee5559e671353e1"));
    let b = scan_one("w.json", &wallet("aaaab4d5bcd28de64ee5559e671353e1"));
    assert_ne!(a[0].fingerprint, b[0].fingerprint);
}

#[test]
fn unkeyed_fingerprints_never_hash_export_rows() {
    // One row with a guessable password could be brute-forced back from a shared
    // baseline, so without a key only the header counts.
    let csv = |pw: &str| format!("name,url,username,password\nbank,https://b.test,alice,{pw}\n");
    let a = scan_one("pw.csv", &csv("hunter2"));
    let b = scan_one("pw.csv", &csv("hunter3"));
    assert_eq!(a[0].fingerprint, b[0].fingerprint);
    let keyed = ScanConfig {
        fingerprint_key: Some(b"k".to_vec()),
        ..Default::default()
    };
    let a = scan_with(&[("pw.csv", &csv("hunter2"))], false, &keyed).findings;
    let b = scan_with(&[("pw.csv", &csv("hunter3"))], false, &keyed).findings;
    assert_ne!(a[0].fingerprint, b[0].fingerprint);
}

#[test]
fn hostile_inputs_do_not_hang_the_scanner() {
    let e = engine(true);
    let repeat = |s: &str| s.repeat(600_000 / s.len());
    for (what, body) in [
        (
            "many pem headers",
            repeat(&format!("-----BEGIN RSA {} KEY-----", "PRIVATE")),
        ),
        (
            "many pem headers, one per line",
            repeat(&format!("-----BEGIN RSA {} KEY-----\n", "PRIVATE")),
        ),
        (
            "open crypto objects",
            repeat("\"crypto\":{\"ciphertext\":\"aaaaaaaaaaaaaaaa\",\"kdf\":\"scrypt\""),
        ),
        (
            "closed crypto objects",
            repeat("\"crypto\":{\"ciphertext\":\"aaaaaaaaaaaaaaaa\",\"kdf\":\"scrypt\"},"),
        ),
        (
            "crypto without kdf",
            repeat("\"crypto\":{\"ciphertext\":\"aaaaaaaaaaaaaaaa\","),
        ),
        (
            "items with logins",
            repeat("\"items\":[{\"login\":{\"password\":\""),
        ),
        (
            "items with logins, no password",
            repeat("\"items\":[{\"login\":{"),
        ),
        ("plain items", repeat("\"items\":[{\"id\":1}],")),
        (
            "vault openings",
            repeat("{\"data\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaa\","),
        ),
        ("service accounts", repeat("{\"type\":\"service_account\",")),
        ("export headers", repeat("name,url,username,password\n")),
        (
            "export with lone quotes",
            format!("name,url,username,password\n{}", repeat("a,b,\"c,d\n")),
        ),
        ("braces", repeat("{")),
        (
            "escaped quotes",
            repeat("{\\\"data\\\":\\\"aaaaaaaaaaaaaaaaaaaaaaaaaaaa\\\","),
        ),
        ("emails", repeat("a.b@c.io ")),
        ("connection strings", repeat("redis://:aaaaaa@")),
    ] {
        let t = std::time::Instant::now();
        let mut out = Vec::new();
        keyhound::scanner::scan_text(&body, "f", &e, &ScanConfig::default(), &mut out);
        let took = t.elapsed().as_secs_f64();
        assert!(
            took < 6.0,
            "{what}: {took:.1}s for {} KB",
            body.len() / 1024
        );
    }
}

#[test]
fn one_more_complex_rule_keeps_scans_fast() {
    // The per-line `RegexSet` runs on a lazy DFA; with too small a cache one more
    // complex pattern (this one, or a custom rule like it) makes every scan ~50x slower.
    let mut extra = keyhound::rules::builtin_secret_rules()
        .into_iter()
        .find(|r| r.id == "connection-string-password")
        .unwrap();
    extra.id = "custom-connection-string".into();
    extra.pattern = concat!(
        r#"(?i)(?:\b(?:server|data\s+source|host)\s*=\s*[^;\r\n]+;[^\r\n]*\b(?:pwd|password)\s*=\s*([^;'"\r\n\s]{6,120})"#,
        r#"|\bjdbc:[a-z0-9:]+://[^\s'"]*?[;?&](?:pwd|password)=([^;&'"\r\n\s]{6,120}))"#,
    )
    .into();
    let e = RuleEngine::build(true, vec![extra]).unwrap();
    let body = "let x = foo(bar, \"baz\"); // some words, server=host;\n".repeat(10_000);
    let t = std::time::Instant::now();
    let mut out = Vec::new();
    keyhound::scanner::scan_text(&body, "f", &e, &ScanConfig::default(), &mut out);
    let took = t.elapsed().as_secs_f64();
    assert!(took < 2.0, "{took:.1}s for {} KB", body.len() / 1024);
}

#[test]
fn loose_passwords_and_keywords_keep_scans_fast() {
    // Opt-in rules must not push the per-line `RegexSet` off its fast path: that
    // made every scan with `--loose-passwords` 50-100x slower.
    let mut extra = keyhound::rules::keyword_rules(&["password".into(), "api key".into()]);
    extra.push(keyhound::rules::loose_password_rule());
    let e = RuleEngine::build(true, extra).unwrap();
    let repeat = |s: &str| s.repeat(600_000 / s.len());
    for (what, body) in [
        (
            "pem headers",
            repeat(&format!("-----BEGIN RSA {} KEY-----", "PRIVATE")),
        ),
        (
            "code",
            repeat("let x = foo(bar, \"baz\"); // some words, server=host;\n"),
        ),
        (
            "config",
            repeat("password = summer2024\napi_key: abcdefgh1234\nuser = bob\n"),
        ),
    ] {
        let t = std::time::Instant::now();
        let mut out = Vec::new();
        keyhound::scanner::scan_text(&body, "f", &e, &ScanConfig::default(), &mut out);
        let took = t.elapsed().as_secs_f64();
        assert!(
            took < 4.0,
            "{what}: {took:.1}s for {} KB",
            body.len() / 1024
        );
    }
}

// --------------------------------------------------------------------------
// Fourth review: panics, redaction leaks, parsers, mail, git, validators
// --------------------------------------------------------------------------

#[test]
fn leading_whitespace_per_line_match_does_not_panic_in_preview() {
    let mut spec: RuleSpec = keyhound::rules::builtin_secret_rules().remove(0);
    spec.id = "indented-custom".into();
    spec.pattern = r"^\s*MY_SECRET=[A-Za-z0-9]{20}".into();
    spec.secret_group = 0;
    spec.min_entropy = None;
    spec.min_char_classes = None;
    spec.validator = None;
    let e = RuleEngine::build_with_options(
        RuleBuildOptions {
            include_secrets: false,
            include_pii: false,
            include_generic: false,
        },
        vec![spec],
    )
    .unwrap();
    let mut out = Vec::new();
    keyhound::scanner::scan_text(
        "   MY_SECRET=Ab3xY9kL2mN5pQ8rS1tU\n",
        "cfg.env",
        &e,
        &ScanConfig::default(),
        &mut out,
    );
    assert_eq!(out.len(), 1);
    assert!(!out[0].line_preview.contains("Ab3xY9kL2mN5pQ8rS1tU"));
}

#[test]
fn truncated_multiline_pem_body_is_redacted_in_neighbouring_previews() {
    let body = format!(
        "-----BEGIN RSA {0} KEY-----\nMIIEowIBAAKCAQEA9xK2mP7qR4tV8wZ1bN5c\n{SEED}\n",
        "PRIVATE"
    );
    let f = scan_one("k.txt", &body);
    assert!(rule_ids(&f).contains(&"crypto-seed-phrase"));
    assert_no_leak(&f, &["MIIEowIBAAKCAQEA"]);
}

#[test]
fn commit_subject_redacts_repeated_copies_and_inline_pem() {
    let d = TempDir::new().unwrap();
    git(d.path(), &["init", "-q"]);
    fs::write(d.path().join("f"), format!("k={}\n", ghp())).unwrap();
    git(d.path(), &["add", "-A"]);
    git(
        d.path(),
        &[
            "commit",
            "-q",
            "-m",
            "rotate PASSWORD=\"Xk9!mP2$vL7@nQ4#\" (was Xk9!mP2$vL7@nQ4#)",
        ],
    );
    let findings = scan_git_default(d.path(), false);
    assert!(!findings.is_empty());
    let subj = &findings[0].commit.as_ref().unwrap().subject;
    assert!(
        !subj.contains("Xk9!mP2$vL7@nQ4#"),
        "leaked copy in subject: {subj}"
    );
}

#[test]
fn metamask_vault_detected_regardless_of_key_order() {
    let reordered = r#"{"iv":"YWJjZGVmZ2hpamtsbW5vcA==","keyMetadata":{"algorithm":"PBKDF2"},"data":"Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4","salt":"c2FsdHNhbHRzYWx0c2FsdHNhbHRz"}"#;
    let f = scan_one("vault.json", reordered);
    assert_eq!(rule_ids(&f), ["metamask-vault"]);
    assert_no_leak(&f, &["Zm9vYmFy", "YWJjZGVm", "c2FsdHNh"]);
}

#[test]
fn database_uri_does_not_false_positive_on_query_email() {
    for line in [
        "DB=postgres://db.internal:5432?application_name=alice@acme.io\n",
        "R=redis://localhost:6379?client=ops@acme.io\n",
        "M=mysql://host:3306#owner=bob@acme.io\n",
    ] {
        assert!(scan_one("f", line).is_empty(), "{line}");
    }
}

#[test]
fn validators_and_custom_urls_do_not_drop_valid_matches() {
    // 4-6-4 Diners Club, valid 855-501 and 415-550-1 phone numbers, zero-padded IBAN & ABA routing.
    let body = "\
        card=3056-930902-5904\n\
        call +1-855-501-2345 or +1 (415) 550-1234\n\
        iban=DE98370400440000000042\n\
        routing_number = 021000005\n";
    let r = scan_with(&[("data.txt", body)], true, &ScanConfig::default());
    let ids = rule_ids(&r.findings);
    assert!(ids.contains(&"credit-card-number"), "{ids:?}");
    assert_eq!(
        ids.iter().filter(|&&id| id == "phone-number").count(),
        2,
        "{ids:?}"
    );
    assert!(ids.contains(&"iban-account-number"), "{ids:?}");
    assert!(ids.contains(&"us-bank-routing-number"), "{ids:?}");

    // Custom webhook URL rule is not dropped by placeholder plain-URL filter.
    let mut spec: RuleSpec = keyhound::rules::builtin_secret_rules().remove(0);
    spec.id = "teams-webhook".into();
    spec.pattern = r"(https://hooks\.corp\.internal/notify/[A-Za-z0-9]{24})".into();
    spec.secret_group = 1;
    spec.min_entropy = None;
    spec.min_char_classes = None;
    spec.validator = None;
    let e = RuleEngine::build_with_options(
        RuleBuildOptions {
            include_secrets: false,
            include_pii: false,
            include_generic: false,
        },
        vec![spec],
    )
    .unwrap();
    let mut out = Vec::new();
    keyhound::scanner::scan_text(
        "HOOK=https://hooks.corp.internal/notify/9xK2mP7qR4tV8wZ1bN5cD3fG\n",
        "cfg.env",
        &e,
        &ScanConfig::default(),
        &mut out,
    );
    assert_eq!(rule_ids(&out), ["teams-webhook"]);
}

#[test]
fn pii_does_not_suppress_generic_secret() {
    let body = "API_KEY=\"Ab3!xY9#412-89-3421$kL5@qR8%mP0&\"\n";
    let r = scan_with(&[("f.env", body)], true, &ScanConfig::default());
    let ids = rule_ids(&r.findings);
    assert!(ids.contains(&"generic-high-entropy-secret"), "{ids:?}");
    assert!(ids.contains(&"us-ssn"), "{ids:?}");
}

#[test]
fn mail_base64_rfc822_and_skipped_archive_budget_and_oversized_first_line() {
    // 1. Base64-encoded message/rfc822 with unencoded text/plain body + secret.
    let inner = format!(
        "From: a@b.io\r\nSubject: secret\r\nContent-Type: text/plain\r\n\r\nTOKEN={}\r\n",
        ghp()
    );
    let b64_inner = encode_b64(inner.as_bytes());
    let eml = format!(
        "From: x@y.io\r\nSubject: fwd\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"B \"\r\n\r\n\
         --B \r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n\
         {b64_inner}\r\n--B --\r\n"
    );
    let r = scan_with(&[("fwd.eml", &eml)], false, &ScanConfig::default());
    assert_eq!(rule_ids(&r.findings), ["github-pat"]);

    // 2. Skipped archive attachment (scan_archives = false) must not exhaust budget for later parts.
    let big_zip_b64 = encode_b64(&vec![b'Z'; 4096]);
    let creds_b64 = encode_b64(format!("GH={}\n", ghp2()).as_bytes());
    let eml2 = format!(
        "From: x@y.io\r\nSubject: files\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"M\"\r\n\r\n\
         --M\r\nContent-Type: application/zip\r\nContent-Disposition: attachment; filename=\"big.zip\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{big_zip_b64}\r\n\
         --M\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=\"creds.env\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{creds_b64}\r\n--M--\r\n"
    );
    let tight = ScanConfig {
        scan_archives: false,
        max_archive_bytes: 1024,
        ..Default::default()
    };
    let r2 = scan_with(&[("msg.eml", &eml2)], false, &tight);
    assert_eq!(rule_ids(&r2.findings), ["github-pat"]);

    // 3. Oversized line 1 of an .eml must be reported as unscanned, never silently clean.
    let long_hdr = format!("From: {}@b.io\nSubject: x\n\nbody\n", "a".repeat(400));
    let tiny = ScanConfig {
        max_file_size: 64,
        max_archive_bytes: 64,
        ..Default::default()
    };
    let r3 = scan_with(&[("huge_hdr.eml", &long_hdr)], false, &tiny);
    assert!(
        !r3.stats.unscanned.is_empty(),
        "oversized line 1 must be recorded as unscanned"
    );
}

#[test]
fn git_skips_title_cased_co_authored_by_trailers() {
    let d = TempDir::new().unwrap();
    git(d.path(), &["init", "-q"]);
    fs::write(d.path().join("f"), "ok\n").unwrap();
    git(d.path(), &["add", "-A"]);
    git(
        d.path(),
        &[
            "commit",
            "-q",
            "-m",
            "feat: thing\n\nCo-Authored-By: Jane Doe <jane.doe@corp-mail.com>\nSigned-Off-By: Bob <bob@corp-mail.com>",
        ],
    );
    let r = scan_git(
        d.path(),
        &engine(true),
        &ScanConfig::default(),
        &GitScanOptions::default(),
    )
    .unwrap();
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}

#[test]
fn pretty_output_sanitizes_control_escapes_in_rule_id() {
    use keyhound::output::{render_report, OutputFormat};
    let mut r = scan_with(
        &[("f", &format!("GH={}\n", ghp()))],
        false,
        &ScanConfig::default(),
    );
    r.findings[0].rule_id = "evil\u{1b}]0;PWNED\u{7}".into();
    colored::control::set_override(false);
    let mut out = Vec::new();
    render_report(&r, OutputFormat::Pretty, &[], &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "{text:?}"
    );
}

#[test]
fn scan_paths_scans_multiple_directories_and_files_in_parallel_with_progress() {
    use keyhound::model::ScanProgress;
    use keyhound::scanner::scan_paths;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    let d1 = TempDir::new().unwrap();
    let d2 = TempDir::new().unwrap();
    let d3 = TempDir::new().unwrap();
    fs::write(d1.path().join("a.env"), format!("GH={}\n", ghp())).unwrap();
    fs::write(d2.path().join("b.env"), format!("GH={}\n", ghp2())).unwrap();
    let single_file = d3.path().join("history.txt");
    fs::write(&single_file, format!("export AWS={}\n", aws())).unwrap();

    let progress = Arc::new(ScanProgress::new());
    let cfg = ScanConfig {
        progress: Some(Arc::clone(&progress)),
        ..Default::default()
    };
    let targets = vec![
        d1.path().to_path_buf(),
        d2.path().to_path_buf(),
        single_file.clone(),
    ];
    let report = scan_paths(&targets, &engine(false), &cfg).unwrap();
    assert_eq!(report.findings.len(), 3, "{:?}", report.findings);
    assert_eq!(report.stats.files_scanned, 3);
    assert_eq!(progress.files_scanned.load(Ordering::Relaxed), 3);
    assert_eq!(progress.findings.load(Ordering::Relaxed), 3);
    assert!(progress.bytes_scanned.load(Ordering::Relaxed) > 0);
    // Every finding path from multi-target scan resolves directly on disk.
    for f in &report.findings {
        assert!(
            Path::new(&f.path).is_file(),
            "finding path must exist on disk: {}",
            f.path
        );
    }
}

#[test]
fn cli_scan_accepts_multiple_directories_and_bare_command_defaults_to_tui() {
    let bin = env!("CARGO_BIN_EXE_keyhound");
    let d1 = TempDir::new().unwrap();
    let d2 = TempDir::new().unwrap();
    fs::write(d1.path().join("a.env"), format!("GH={}\n", ghp())).unwrap();
    fs::write(d2.path().join("b.env"), format!("GH={}\n", ghp2())).unwrap();

    let o = Command::new(bin)
        .args([
            "scan",
            d1.path().to_str().unwrap(),
            d2.path().to_str().unwrap(),
            "-f",
            "json",
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["findings"].as_array().unwrap().len(), 2, "{v}");

    // Running bare `keyhound` on a non-TTY asks for an interactive terminal (proving TUI is default).
    let bare = Command::new(bin).output().unwrap();
    let err = String::from_utf8_lossy(&bare.stderr);
    assert!(
        err.contains("interactive terminal"),
        "expected TUI default error, got: {err}"
    );
}

fn encode_b64(input: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn validators_and_placeholders_reject_invalid_and_keep_real_passwords() {
    use keyhound::filter::is_likely_placeholder;
    use keyhound::validators::{validate_email, validate_us_routing};

    assert!(!validate_us_routing("000000000"));
    assert!(validate_us_routing("000000518"));
    assert!(validate_us_routing("021000021"));

    for bad in ["a@b@c.com", "a@.com", "a@b..com", "a b@c.com", "a@c.com\n"] {
        assert!(!validate_email(bad), "should reject {bad:?}");
    }
    assert!(validate_email("alice@acme.org"));

    for real in ["P@ss<123>word!", "P@ss>123<word!", "$MySecretPass123"] {
        assert!(!is_likely_placeholder(real), "should keep {real:?}");
    }
    for fake in ["<YOUR_KEY>", "prefix-<API_KEY>", "$MY_API_KEY"] {
        assert!(is_likely_placeholder(fake), "should reject {fake:?}");
    }
}

#[test]
fn rule_fixes_quoted_conn_str_cli_case_curl_and_loose_urls() {
    use keyhound::rules::loose_password_rule;

    let f = scan_one("db.ini", "Server=db;Pwd=\"Str0ng!Pass9\";\n");
    assert!(
        rule_ids(&f).contains(&"connection-string-password"),
        "{f:?}"
    );

    assert!(scan_one("sh.sh", "sshpass -P \"Passphrase:\" ssh host\n").is_empty());
    assert!(scan_one("sh.sh", "mysql -P33060a db\n").is_empty());
    for line in [
        "curl -uadmin:Str0ng!Pass9 https://x.example\n",
        "curl --user=admin:Str0ng!Pass9 https://x.example\n",
        "curl -u a@acme.org:Str0ng!Pass9 https://x.example\n",
    ] {
        let f = scan_one("sh.sh", line);
        assert!(
            rule_ids(&f).contains(&"cli-inline-password"),
            "{line}: {f:?}"
        );
    }

    let loose_eng = RuleEngine::build_with_options(
        RuleBuildOptions {
            include_secrets: true,
            include_pii: false,
            include_generic: true,
        },
        vec![loose_password_rule()],
    )
    .unwrap();
    let d = TempDir::new().unwrap();
    fs::write(
        d.path().join("cfg.ini"),
        "password = \"https://acme.org/reset\"\n",
    )
    .unwrap();
    let rep = scan_path(d.path(), &loose_eng, &ScanConfig::default()).unwrap();
    assert!(
        !rule_ids(&rep.findings).contains(&"loose-password-assignment"),
        "{:?}",
        rep.findings
    );
}

#[test]
fn own_report_tally_and_redacted_report_with_injected_pem() {
    use keyhound::filter::Allowlist;
    use keyhound::output::{render_report, OutputFormat};
    use regex::Regex;

    let d = TempDir::new().unwrap();
    let tok = ghp();
    fs::write(d.path().join("src.env"), format!("GH={tok}\n")).unwrap();
    let eng = engine(false);
    let plain_rep = scan_path(d.path(), &eng, &ScanConfig::default()).unwrap();
    let mut plain_json = Vec::new();
    render_report(&plain_rep, OutputFormat::Json, &[], &mut plain_json).unwrap();

    // Directory with only a plaintext report whose value matches an allowlist must not inflate suppressed_count.
    let d_plain = TempDir::new().unwrap();
    fs::write(d_plain.path().join("keyhound-report.json"), &plain_json).unwrap();
    let cfg = ScanConfig {
        allowlist: Allowlist {
            secret_patterns: vec![Regex::new(&tok).unwrap()],
            ..Allowlist::default()
        },
        ..ScanConfig::default()
    };
    let r = scan_path(d_plain.path(), &eng, &cfg).unwrap();
    assert!(r.findings.is_empty());
    assert_eq!(r.stats.suppressed_count, 0, "{:?}", r.stats);

    // Redacted report with an injected PEM body still reports the private key.
    let red_cfg = ScanConfig {
        redact: true,
        ..ScanConfig::default()
    };
    let red_rep = scan_path(d.path(), &eng, &red_cfg).unwrap();
    let mut red_val: serde_json::Value = serde_json::to_value(&red_rep).unwrap();
    let pem = format!(
        "{}\nMIIEaaaa1111BBBB2222CCCC3333\n{}",
        "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
    );
    red_val["findings"][0]["description"] = serde_json::Value::String(pem);
    let d_red = TempDir::new().unwrap();
    fs::write(
        d_red.path().join("redacted.json"),
        serde_json::to_string_pretty(&red_val).unwrap(),
    )
    .unwrap();
    let r = scan_path(d_red.path(), &eng, &ScanConfig::default()).unwrap();
    assert!(
        rule_ids(&r.findings).contains(&"private-key-pem"),
        "{:?}",
        r.findings
    );
}

#[test]
fn archive_nested_gzip_bomb_and_exact_budget_skip() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let make_tar_gz = |entries: &[(&str, &[u8])]| -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        {
            let mut tar = tar::Builder::new(&mut gz);
            for &(name, data) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tar.append_data(&mut hdr, name, data).unwrap();
            }
            tar.finish().unwrap();
        }
        gz.finish().unwrap()
    };

    let zeros = vec![0u8; 64 * 1024];
    let inner = make_tar_gz(&[("pad.png", &zeros)]);
    let names: Vec<String> = (0..10).map(|i| format!("n{i}.tar.gz")).collect();
    let entries: Vec<(&str, &[u8])> = names
        .iter()
        .map(|n| (n.as_str(), inner.as_slice()))
        .collect();
    let outer = make_tar_gz(&entries);

    let d = TempDir::new().unwrap();
    fs::write(d.path().join("bomb.tar.gz"), &outer).unwrap();
    let cfg = ScanConfig {
        scan_archives: true,
        max_archive_bytes: 150 * 1024,
        ..ScanConfig::default()
    };
    let r = scan_path(d.path(), &engine(false), &cfg).unwrap();
    assert!(
        r.stats
            .unscanned
            .iter()
            .any(|u| u.reason.contains("--max-archive-size")),
        "expected archive limit in unscanned, got {:?}",
        r.stats.unscanned
    );

    let mut zip_buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        let opts = SimpleFileOptions::default();
        zw.start_file("ok.txt", opts).unwrap();
        zw.write_all(&[b'a'; 100]).unwrap();
        zw.add_directory("dir/", opts).unwrap();
        zw.start_file("empty.txt", opts).unwrap();
        zw.start_file("pic.png", opts).unwrap();
        zw.write_all(&[0u8; 50]).unwrap();
        zw.finish().unwrap();
    }
    let d2 = TempDir::new().unwrap();
    fs::write(d2.path().join("exact.zip"), zip_buf.into_inner()).unwrap();
    let cfg2 = ScanConfig {
        scan_archives: true,
        max_archive_bytes: 100,
        ..ScanConfig::default()
    };
    let r2 = scan_path(d2.path(), &engine(false), &cfg2).unwrap();
    assert_eq!(r2.stats.archives_scanned, 1);
    assert!(r2.stats.unscanned.is_empty(), "{:?}", r2.stats.unscanned);
}

#[test]
fn mail_unnamed_keys_emlx_padding_qp_rfc822_rfc2231_and_svg() {
    let pem1 = format!(
        "{}\nMIIEaaaa1111BBBB2222CCCC3333\n{}\n",
        "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
    );
    let pem2 = format!(
        "{}\nMIIEzzzz9999YYYY8888XXXX7777\n{}\n",
        "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
    );
    let eml_keys = format!(
        "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
         --b\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n\
         --b\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n\
         --b--\r\n",
        encode_b64(pem1.as_bytes()),
        encode_b64(pem2.as_bytes()),
    );
    let f = scan_one("keys.eml", &eml_keys);
    assert_eq!(f.len(), 2, "{f:?}");

    let msg = "From: a@b\nSubject: hi\n\nclean body\n";
    let emlx = format!(
        "  {}\n{}<plist><string>{}</string></plist>\n",
        msg.len(),
        msg,
        ghp()
    );
    let f = scan_one("1.emlx", &emlx);
    assert!(
        f.is_empty(),
        "trailing emlx plist should not be scanned: {f:?}"
    );

    let tok = ghp();
    let qp_rfc822 = format!(
        "MIME-Version: 1.0\r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
         From: a@b\r\n\r\nGH={tok}\r\n"
    );
    let f = scan_one("fwd.eml", &qp_rfc822);
    assert_eq!(
        f.len(),
        1,
        "QP message/rfc822 should not double-report: {f:?}"
    );

    let rfc2231 = format!(
        "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
         --b\r\nContent-Type: text/plain\r\n\
         Content-Disposition: attachment; filename*0*=utf-8''%C3; filename*1*=%A9.env\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n\
         --b--\r\n",
        encode_b64(format!("GH={tok}\n").as_bytes()),
    );
    let f = scan_one("utf8.eml", &rfc2231);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].path.contains("é.env"), "path={}", f[0].path);

    let svg_eml = format!(
        "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
         --b\r\nContent-Type: image/svg+xml\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n\
         --b--\r\n",
        encode_b64(format!("<svg>{tok}</svg>").as_bytes()),
    );
    assert!(scan_one("pic.eml", &svg_eml).is_empty());
    let cfg_no_ex = ScanConfig {
        skip_default_excludes: true,
        ..ScanConfig::default()
    };
    let r = scan_with(&[("pic.eml", &svg_eml)], false, &cfg_no_ex);
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
}

#[test]
fn git_subject_redacts_password_export_and_trailer_keeps_secret() {
    let d = TempDir::new().unwrap();
    git(d.path(), &["init", "-q"]);
    fs::write(d.path().join("f.txt"), "ok\n").unwrap();
    git(d.path(), &["add", "-A"]);
    let pw = "VaultExportSecret!99";
    let key = aws();
    let msg = format!(
        "dump {{\"items\":[{{\"login\":{{\"username\":\"u\",\"password\":\"{pw}\"}}}}]}}\n\n\
         Signed-off-by: Alice <alice@acme-corp.example> {key}\n"
    );
    git(d.path(), &["commit", "-q", "-m", &msg]);
    let cfg = ScanConfig {
        redact: true,
        ..ScanConfig::default()
    };
    let r = scan_git(d.path(), &engine(true), &cfg, &GitScanOptions::default()).unwrap();
    assert_no_leak(&r.findings, &[pw]);
    let ids = rule_ids(&r.findings);
    assert!(ids.contains(&"aws-access-key-id"), "{:?}", r.findings);
    assert!(!ids.contains(&"email-address"), "{:?}", r.findings);
}

#[test]
fn output_grep_unicode_sha_printable_block_crlf_baseline_count_and_cancel() {
    use keyhound::model::{Baseline, CommitInfo, RuleCategory, ScanProgress, ScanStats};
    use keyhound::output::{printable_block, render_report, OutputFormat};
    use keyhound::scanner::scan_paths;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    assert_eq!(printable_block("a\r\nb\r\n"), "a\nb\n");

    let rep = ScanReport {
        stats: ScanStats {
            findings_count: 1,
            ..ScanStats::default()
        },
        findings: vec![Finding {
            rule_id: "github-pat".into(),
            category: RuleCategory::Secret,
            description: "x".into(),
            severity: Severity::High,
            path: "a.env".into(),
            line: 1,
            column: 1,
            secret: "ghp_****".into(),
            redacted_secret: "ghp_****".into(),
            raw_secret: String::new(),
            signature_only: false,
            line_preview: "GH=ghp_****".into(),
            raw_preview: String::new(),
            content: None,
            raw_content: None,
            entropy: 4.5,
            fingerprint: "fp1".into(),
            commit: Some(CommitInfo {
                sha: "éééééééééé".into(),
                author: "a".into(),
                date: "2026-01-01".into(),
                subject: "s".into(),
                raw_subject: String::new(),
                safe_subject: String::new(),
            }),
        }],
    };
    let mut out = Vec::new();
    render_report(&rep, OutputFormat::Grep, &[], &mut out).unwrap();
    let line = String::from_utf8(out).unwrap();
    assert!(line.starts_with("ééééééé:"), "{line:?}");

    let d = TempDir::new().unwrap();
    let bp = d.path().join("base.json");
    let mut rep2 = rep.clone();
    let mut f2 = rep.findings[0].clone();
    f2.fingerprint = "fp2".into();
    rep2.findings.push(f2);
    rep2.stats.findings_count = 2;
    fs::write(&bp, serde_json::to_string_pretty(&rep2).unwrap()).unwrap();
    Baseline {
        fingerprints: ["fp1".to_string()].into_iter().collect(),
    }
    .save_to_path(&bp)
    .unwrap();
    let saved: serde_json::Value = serde_json::from_str(&fs::read_to_string(&bp).unwrap()).unwrap();
    assert_eq!(saved["findings"].as_array().unwrap().len(), 1);
    assert_eq!(saved["stats"]["findings_count"], 1);

    let d_cancel = TempDir::new().unwrap();
    fs::write(d_cancel.path().join("a.env"), format!("GH={}\n", ghp())).unwrap();
    let progress = Arc::new(ScanProgress::new());
    progress.cancelled.store(true, Ordering::Release);
    let cfg = ScanConfig {
        progress: Some(progress),
        ..ScanConfig::default()
    };
    let r = scan_paths(&[d_cancel.path().to_path_buf()], &engine(false), &cfg).unwrap();
    assert_eq!(r.stats.files_scanned, 0);
}

#[test]
fn emlx_oversized_line_stays_bounded_and_eml_ignores_leading_digit() {
    use keyhound::mail::scan_mail_reader;

    let tok = ghp();
    let small_cfg = ScanConfig {
        max_file_size: 64,
        max_archive_bytes: 64,
        ..ScanConfig::default()
    };
    let eng = engine(false);

    // Oversized line inside an `.emlx` must not let `emlx_remaining` drift into `<plist>`.
    let msg = format!("From: a@b\n\n{}", "x".repeat(500));
    let header = format!("{}\n", msg.len());
    let emlx = format!("{header}{msg}\n<plist><string>{tok}</string></plist>\n");
    let res = scan_mail_reader(emlx.as_bytes(), "1.emlx", &eng, &small_cfg, 0);
    assert!(res.findings.is_empty(), "{:?}", res.findings);
    assert!(
        res.bytes_scanned <= (header.len() + msg.len()) as u64,
        "read past emlx boundary: {} > {}",
        res.bytes_scanned,
        header.len() + msg.len()
    );

    // A short `.emlx` message without a trailing newline before a huge `<plist>` line must
    // neither read the plist nor flag the message as truncated.
    let short_msg = "From: a@b\n\nok";
    let short_hdr = format!("{}\n", short_msg.len());
    let short_emlx = format!(
        "{short_hdr}{short_msg}<plist>{}</plist>\n",
        "z".repeat(100_000)
    );
    let res2 = scan_mail_reader(short_emlx.as_bytes(), "2.emlx", &eng, &small_cfg, 0);
    assert!(res2.findings.is_empty(), "{:?}", res2.findings);
    assert!(res2.unscanned.is_empty(), "{:?}", res2.unscanned);
    assert_eq!(
        res2.bytes_scanned,
        (short_hdr.len() + short_msg.len()) as u64
    );

    // A non-`.emlx` `.eml` starting with `0\n` must still be scanned.
    let eml = format!("0\nFrom: a@b\n\nGH={tok}\n");
    let res3 = scan_one("0.eml", &eml);
    assert_eq!(res3.len(), 1, "{res3:?}");
}

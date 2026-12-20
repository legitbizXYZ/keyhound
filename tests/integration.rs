use keyhound::git::{scan_git, GitScanOptions};
use keyhound::model::{Baseline, Severity};
use keyhound::output::{render_report, OutputFormat};
use keyhound::rules::{load_custom_config, RuleEngine, RuleSpec};
use keyhound::scanner::{scan_path, ScanConfig};
use std::fs;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn test_directory_scan_and_fp_filtering() {
    let dir = TempDir::new().unwrap();

    let fake_aws = format!("{}{}", "AKIA", "9X7K2M4P8Q1R3T5V");
    let fake_ghp = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
    let fake_stripe = format!("{}{}", "sk_live_", "51Nx9K2mP7qR4tV8wZ1bN5cD3fG6h");
    let fake_ghp_ignored = format!("{}{}", "ghp_", "8zA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1vW");

    // 1. Real-looking synthetic secrets (should be caught)
    fs::write(
        dir.path().join("config.env"),
        format!(
            "AWS_ACCESS_KEY_ID={fake_aws}\n\
             GH_TOKEN={fake_ghp}\n\
             STRIPE_KEY={fake_stripe}\n\
             DB_URL=postgres://admin:S3cr3tP4ssW0rd99@db.internal:5432/prod\n\
             api_key = \"q9X!mP7#kR4$vT8&wZ2*nB5@cD3\"\n"
        ),
    )
    .unwrap();

    // 2. False positives (should be ignored)
    fs::write(
        dir.path().join("safe.js"),
        format!(
            "const aws = 'AKIAIOSFODNN7EXAMPLE';\n\
             const tok = 'ghp_111111111111111111111111111111111111';\n\
             const env = process.env.API_KEY;\n\
             const api_key = '${{MY_SECRET_KEY}}';\n\
             const ignored = '{fake_ghp_ignored}'; // keyhound:ignore\n"
        ),
    )
    .unwrap();

    // 3. Binary file (should be skipped)
    let mut bin_blob = vec![0x00, 0x01, 0x02];
    bin_blob.extend_from_slice(fake_ghp.as_bytes());
    bin_blob.push(0x00);
    fs::write(dir.path().join("blob.dat"), bin_blob).unwrap();

    // 4. Lockfile (should be skipped by default)
    fs::write(
        dir.path().join("Cargo.lock"),
        format!("checksum = \"{fake_ghp}\"\n"),
    )
    .unwrap();

    let engine = RuleEngine::build(true, vec![]).unwrap();
    let cfg = ScanConfig::default();
    let report = scan_path(dir.path(), &engine, &cfg).unwrap();

    let rule_ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rule_ids.contains(&"aws-access-key-id"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"github-pat"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"stripe-live-key"), "got: {rule_ids:?}");
    assert!(
        rule_ids.contains(&"database-connection-uri"),
        "got: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"generic-high-entropy-secret"),
        "got: {rule_ids:?}"
    );
    assert_eq!(
        report.findings.len(),
        5,
        "unexpected extra findings: {rule_ids:?}"
    );

    // Verify redaction is active by default
    for f in &report.findings {
        assert!(f.secret.contains("****"));
    }

    // Verify baseline suppresses all known findings
    let mut json_buf = Vec::new();
    let specs: Vec<RuleSpec> = engine.rules.iter().map(|r| r.spec.clone()).collect();
    render_report(&report, OutputFormat::Json, &specs, &mut json_buf).unwrap();
    let baseline = Baseline::from_report_json(&String::from_utf8(json_buf).unwrap()).unwrap();

    let cfg_with_baseline = ScanConfig {
        baseline,
        ..Default::default()
    };
    let report2 = scan_path(dir.path(), &engine, &cfg_with_baseline).unwrap();
    assert!(report2.findings.is_empty());

    // Verify SARIF output is valid JSON with expected schema
    let mut sarif_buf = Vec::new();
    render_report(&report, OutputFormat::Sarif, &specs, &mut sarif_buf).unwrap();
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_buf).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 5);
}

#[test]
fn test_git_history_catches_deleted_secret_and_staged() {
    let dir = TempDir::new().unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir.path())
            // Isolate from the developer's global hooks / signing config.
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .expect("git must be installed");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    git(&["init", "-q"]);
    git(&["config", "user.email", "dev@example.com"]);
    git(&["config", "user.name", "Test Dev"]);

    // Commit 1: accidentally commit a GitHub PAT
    let fake_ghp = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
    fs::write(
        dir.path().join("deploy.sh"),
        format!("export TOKEN={fake_ghp}\n"),
    )
    .unwrap();
    git(&["add", "deploy.sh"]);
    git(&["commit", "-q", "-m", "add deploy script"]);

    // Commit 2: remove the secret from HEAD
    fs::write(dir.path().join("deploy.sh"), "export TOKEN=$GH_TOKEN\n").unwrap();
    git(&["add", "deploy.sh"]);
    git(&["commit", "-q", "-m", "remove hardcoded token"]);

    let engine = RuleEngine::build(true, vec![]).unwrap();
    let cfg = ScanConfig::default();

    // Working tree scan should be clean
    let fs_report = scan_path(dir.path(), &engine, &cfg).unwrap();
    assert!(fs_report.findings.is_empty());

    // Git history scan must still find the leaked token in Commit 1
    let git_report = scan_git(dir.path(), &engine, &cfg, &GitScanOptions::default()).unwrap();
    assert_eq!(git_report.findings.len(), 1);
    assert_eq!(git_report.findings[0].rule_id, "github-pat");
    assert_eq!(
        git_report.findings[0].commit.as_ref().unwrap().subject,
        "add deploy script"
    );

    // Stage a new secret without committing and verify --staged catches it
    fs::write(
        dir.path().join("key.pem"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .unwrap();
    git(&["add", "key.pem"]);

    let staged_opts = GitScanOptions {
        staged: true,
        ..Default::default()
    };
    let staged_report = scan_git(dir.path(), &engine, &cfg, &staged_opts).unwrap();
    assert_eq!(staged_report.findings.len(), 1);
    assert_eq!(staged_report.findings[0].rule_id, "private-key-pem");
    assert_eq!(staged_report.findings[0].severity, Severity::Critical);
}

#[test]
fn test_custom_toml_config() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("keyhound.toml");
    fs::write(
        &cfg_path,
        r#"
[[rules]]
id = "acme-internal-token"
description = "ACME Internal Service Token"
severity = "high"
pattern = '\b(ACME_[A-Za-z0-9]{24})\b'
secret_group = 1
min_entropy = 3.5

[allowlist]
paths = ['^ignored_dir/']
"#,
    )
    .unwrap();

    let custom = load_custom_config(&cfg_path).unwrap();
    let extra: Vec<RuleSpec> = custom.rules.into_iter().map(RuleSpec::from).collect();
    let engine = RuleEngine::build(false, extra).unwrap();

    fs::write(
        dir.path().join("app.txt"),
        "token = ACME_9xK2mP7qR4tV8wZ1bN5cD3fG\n",
    )
    .unwrap();

    let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule_id, "acme-internal-token");
}

#[test]
fn test_in_memory_archive_scanning_targz_and_zip() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let dir = TempDir::new().unwrap();

    // Build a .tar.gz archive with a secret, a binary blob, and a lockfile
    let tgz_path = dir.path().join("pkg-1.2.3.tgz");
    {
        let f = fs::File::create(&tgz_path).unwrap();
        let gz = GzEncoder::new(f, Compression::default());
        let mut tar = tar::Builder::new(gz);

        let add_entry = |tar: &mut tar::Builder<GzEncoder<fs::File>>, name: &str, data: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, name, data).unwrap();
        };

        let fake_ghp = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
        add_entry(
            &mut tar,
            "package/index.js",
            format!("const key = '{fake_ghp}';\n").as_bytes(),
        );
        let mut bin = vec![0x00, 0x01];
        bin.extend_from_slice(fake_ghp.as_bytes());
        add_entry(&mut tar, "package/bin.dat", &bin);
        add_entry(
            &mut tar,
            "package/package-lock.json",
            format!("\"token\": \"{fake_ghp}\"\n").as_bytes(),
        );
        tar.into_inner().unwrap().finish().unwrap();
    }

    // Build a .zip archive (e.g., WP plugin or PyPI wheel) with an AWS key
    let zip_path = dir.path().join("plugin.zip");
    {
        let f = fs::File::create(&zip_path).unwrap();
        let mut zip = zip::ZipWriter::new(f);
        let opts = SimpleFileOptions::default();
        let fake_aws = format!("{}{}", "AKIA", "9X7K2M4P8Q1R3T5V");
        zip.start_file("plugin/config.php", opts).unwrap();
        zip.write_all(format!("<?php define('AWS_KEY', '{fake_aws}'); ?>\n").as_bytes())
            .unwrap();
        zip.start_file("plugin/safe.txt", opts).unwrap();
        zip.write_all(b"AWS_KEY=AKIAIOSFODNN7EXAMPLE\n").unwrap();
        zip.finish().unwrap();
    }

    let engine = RuleEngine::build(true, vec![]).unwrap();

    // 1. Default directory scan without --scan-archives skips archives
    let default_report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    assert_eq!(default_report.stats.archives_scanned, 0);
    assert!(default_report.findings.is_empty());

    // 2. Directory scan WITH scan_archives=true scans both in memory
    let arch_cfg = ScanConfig {
        scan_archives: true,
        ..Default::default()
    };
    let report = scan_path(dir.path(), &engine, &arch_cfg).unwrap();
    assert_eq!(report.stats.archives_scanned, 2);
    assert_eq!(report.findings.len(), 2);

    let paths: Vec<&str> = report.findings.iter().map(|f| f.path.as_str()).collect();
    assert!(
        paths.contains(&"pkg-1.2.3.tgz::package/index.js"),
        "got: {paths:?}"
    );
    assert!(
        paths.contains(&"plugin.zip::plugin/config.php"),
        "got: {paths:?}"
    );

    // 3. Direct single-file scan on a .tgz automatically scans it even without scan_archives=true
    let direct_report = scan_path(&tgz_path, &engine, &ScanConfig::default()).unwrap();
    assert_eq!(direct_report.stats.archives_scanned, 1);
    assert_eq!(direct_report.findings.len(), 1);
    assert_eq!(direct_report.findings[0].rule_id, "github-pat");
}

#[test]
fn test_pii_and_credit_card_scanning_with_validators() {
    use keyhound::model::RuleCategory;
    use keyhound::rules::RuleBuildOptions;

    let dir = TempDir::new().unwrap();
    let fake_ghp = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
    fs::write(
        dir.path().join("customers.csv"),
        format!(
            "card=4532-0151-1283-0366\n\
             bad_card=4532-0151-1283-0367\n\
             ssn=412-89-3421\n\
             bad_ssn=123-45-6789\n\
             bad_ssn2=901-12-3456\n\
             iban=DE89 3704 0044 0532 0130 00\n\
             bad_iban=DE89 3704 0044 0532 0130 01\n\
             routing_number=021000021\n\
             email=jane.doe@acme-bank.io\n\
             fake_email=user@example.com\n\
             phone: (415) 890-4321\n\
             dob=1988-07-19\n\
             token={fake_ghp}\n"
        ),
    )
    .unwrap();

    // Scan ONLY PII & financial data (should NOT report the GitHub PAT)
    let engine = RuleEngine::build_with_options(
        RuleBuildOptions {
            include_secrets: false,
            include_pii: true,
            include_generic: false,
        },
        vec![],
    )
    .unwrap();

    let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    let rule_ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();

    assert!(
        rule_ids.contains(&"credit-card-number"),
        "got: {rule_ids:?}"
    );
    assert!(rule_ids.contains(&"us-ssn"), "got: {rule_ids:?}");
    assert!(
        rule_ids.contains(&"iban-account-number"),
        "got: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"us-bank-routing-number"),
        "got: {rule_ids:?}"
    );
    assert!(rule_ids.contains(&"email-address"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"phone-number"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"date-of-birth"), "got: {rule_ids:?}");
    assert!(!rule_ids.contains(&"github-pat"));
    assert_eq!(
        report.findings.len(),
        7,
        "unexpected findings: {rule_ids:?}"
    );

    // Check PCI-safe redaction keeps only last 4 digits on credit cards
    let cc = report
        .findings
        .iter()
        .find(|f| f.rule_id == "credit-card-number")
        .unwrap();
    assert_eq!(cc.category, RuleCategory::Financial);
    assert_eq!(cc.secret, "****0366");
}

#[test]
fn test_tui_app_filtering_baseline_and_in_place_redaction() {
    use keyhound::rules::RuleBuildOptions;
    use keyhound::tui::{TriageStatus, TuiApp};

    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("secrets.env");
    let fake_ghp = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
    fs::write(
        &file_path,
        format!("GH={fake_ghp}\nCC=4532-0151-1283-0366\n"),
    )
    .unwrap();

    let engine = RuleEngine::build_with_options(
        RuleBuildOptions {
            include_secrets: true,
            include_pii: true,
            include_generic: false,
        },
        vec![],
    )
    .unwrap();
    let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    assert_eq!(report.findings.len(), 2);

    let mut app = TuiApp::new(report, dir.path().to_path_buf());
    assert_eq!(app.filtered_indices.len(), 2);

    // Filter by category -> Secret only
    app.cycle_category_filter();
    assert_eq!(app.filtered_indices.len(), 1);
    assert_eq!(
        app.report.findings[app.selected_finding_index().unwrap()].rule_id,
        "github-pat"
    );

    // Redact the GitHub PAT in-place on disk
    app.redact_selected_in_place().unwrap();
    assert_eq!(
        app.statuses[app.selected_finding_index().unwrap()],
        TriageStatus::Cleaned
    );

    // Cycle category to Financial -> credit card, mark ignored & save baseline
    app.cycle_category_filter();
    assert_eq!(app.filtered_indices.len(), 1);
    app.toggle_ignore_selected();
    let baseline_path = dir.path().join("keyhound-baseline.json");
    assert_eq!(app.save_baseline(&baseline_path).unwrap(), (1, 1));

    // Verify file on disk has the GitHub PAT replaced with [REDACTED] while CC remains intact
    let updated = fs::read_to_string(&file_path).unwrap();
    assert!(updated.contains("GH=[REDACTED]\n"));
    assert!(updated.contains("CC=4532-0151-1283-0366\n"));
}

#[test]
fn test_parallel_git_matches_single_process_and_keeps_introducing_commit() {
    let dir = TempDir::new().unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir.path())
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
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    let token = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
    // > PARALLEL_COMMIT_THRESHOLD commits; the secret is introduced at commit 10,
    // removed, then re-added at commit 60 (same fingerprint).
    for i in 0..80 {
        let body = if (10..20).contains(&i) || i >= 60 {
            format!("export TOKEN={token}\nn={i}\n")
        } else {
            format!("n={i}\n")
        };
        fs::write(dir.path().join("deploy.sh"), body).unwrap();
        git(&["add", "deploy.sh"]);
        git(&["commit", "-q", "-m", &format!("c{i}")]);
    }

    let engine = RuleEngine::build(true, vec![]).unwrap();
    let parallel_cfg = ScanConfig {
        threads: Some(4),
        ..Default::default()
    };
    let single_cfg = ScanConfig {
        threads: Some(1),
        ..Default::default()
    };

    let p = scan_git(
        dir.path(),
        &engine,
        &parallel_cfg,
        &GitScanOptions::default(),
    )
    .unwrap();
    let s = scan_git(dir.path(), &engine, &single_cfg, &GitScanOptions::default()).unwrap();
    assert_eq!(p.stats.commits_scanned, 80);
    assert_eq!(s.stats.commits_scanned, 80);
    assert_eq!(p.findings.len(), 1);
    assert_eq!(p.findings[0].commit.as_ref().unwrap().subject, "c10");
    assert_eq!(
        p.findings
            .iter()
            .map(|f| (&f.fingerprint, &f.commit.as_ref().unwrap().sha))
            .collect::<Vec<_>>(),
        s.findings
            .iter()
            .map(|f| (&f.fingerprint, &f.commit.as_ref().unwrap().sha))
            .collect::<Vec<_>>()
    );

    let all = GitScanOptions {
        all_occurrences: true,
        ..Default::default()
    };
    let pa = scan_git(dir.path(), &engine, &parallel_cfg, &all).unwrap();
    let sa = scan_git(dir.path(), &engine, &single_cfg, &all).unwrap();
    assert_eq!(pa.findings.len(), 2, "added at c10 and again at c60");
    assert_eq!(pa.findings.len(), sa.findings.len());
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, &b)| a | (b as u32) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn test_email_files_decode_attachments_and_encoded_bodies() {
    let dir = TempDir::new().unwrap();
    let ghp = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
    let stripe = format!("{}{}", "sk_live_", "4eC39HqLyjWDarjtT1zdp7dc");
    // Quoted-printable soft line break splits the key: invisible to a raw scan.
    let (a, b) = stripe.split_at(12);
    let eml = format!(
        "From: ops@acme-corp.io\r\nSubject: creds\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
         --B\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
         key=3D{a}=\r\n{b}\r\n\
         --B\r\nContent-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename=\"prod.env\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--B--\r\n",
        b64(format!("GH={ghp}\n").as_bytes())
    );
    fs::write(dir.path().join("creds.eml"), &eml).unwrap();
    let mbox = format!(
        "From a@b Mon Jan  1 00:00:00 2024\nFrom: a@b.io\nSubject: one\n\nnothing\n\n\
         From a@b Mon Jan  2 00:00:00 2024\nFrom: a@b.io\nSubject: two\n\ninline {ghp}\n"
    );
    fs::write(dir.path().join("inbox.mbox"), mbox).unwrap();

    let engine = RuleEngine::build(true, vec![]).unwrap();
    let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    let hits: Vec<(String, usize)> = report
        .findings
        .iter()
        .map(|f| (f.path.clone(), f.line))
        .collect();
    assert!(
        hits.contains(&("creds.eml::prod.env".into(), 1)),
        "{hits:?}"
    );
    assert!(
        hits.contains(&("creds.eml::part-1.txt".into(), 1)),
        "{hits:?}"
    );
    assert!(hits.contains(&("inbox.mbox".into(), 11)), "{hits:?}");
    assert_eq!(report.stats.emails_scanned, 3);

    let off = ScanConfig {
        scan_mail: false,
        ..ScanConfig::default()
    };
    let report = scan_path(dir.path(), &engine, &off).unwrap();
    assert_eq!(
        report.findings.len(),
        1,
        "only the plain inline mbox hit without mail parsing"
    );
}

#[test]
fn test_qp_secret_visible_raw_is_reported_once() {
    let dir = TempDir::new().unwrap();
    let ghp = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
    let eml = format!(
        "From: a@b.io\nSubject: x\nContent-Type: text/plain\n\
         Content-Transfer-Encoding: quoted-printable\n\ntoken {ghp}\n"
    );
    fs::write(dir.path().join("m.eml"), eml).unwrap();
    let engine = RuleEngine::build(true, vec![]).unwrap();
    let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(
        (report.findings[0].path.as_str(), report.findings[0].line),
        ("m.eml", 6)
    );
}

#[test]
fn test_long_line_window_edge_does_not_report_truncated_token() {
    let dir = TempDir::new().unwrap();
    let ghp = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
    // Make the token straddle the 32 KiB window boundary.
    for pad in [32_768 - 20, 32_768 - 40, 32_768 - 4] {
        let line = format!("{} {ghp} {}\n", "x".repeat(pad), "y".repeat(40_000));
        fs::write(dir.path().join("min.txt"), line).unwrap();
        let engine = RuleEngine::build(true, vec![]).unwrap();
        let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
        let secrets: Vec<&str> = report
            .findings
            .iter()
            .map(|f| f.raw_secret.as_str())
            .collect();
        assert_eq!(secrets, vec![ghp.as_str()], "pad {pad}");
    }
}

#[test]
fn test_bip39_seed_phrase_one_word_per_line() {
    let dir = TempDir::new().unwrap();
    let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    fs::write(dir.path().join("seed.txt"), words.replace(' ', "\n")).unwrap();
    let engine = RuleEngine::build(true, vec![]).unwrap();
    let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "crypto-seed-phrase")
        .collect();
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
    assert_eq!(hits[0].secret, "abandon **** about");
    assert!(
        !hits[0].line_preview.contains("abandon abandon"),
        "{}",
        hits[0].line_preview
    );
}

const SEED12: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

#[test]
fn test_bip39_heading_then_phrase_is_found_and_redacted_exactly() {
    let dir = TempDir::new().unwrap();
    let body = format!("my seed phrase\n{}\nthanks\n", SEED12.replace(' ', "\n"));
    fs::write(dir.path().join("notes.txt"), body).unwrap();
    let engine = RuleEngine::build(true, vec![]).unwrap();
    let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "crypto-seed-phrase")
        .collect();
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
    assert_eq!(hits[0].secret, "abandon **** about");
    assert!(
        !hits[0].line_preview.contains("abandon abandon"),
        "{}",
        hits[0].line_preview
    );
}

#[test]
fn test_bip39_embedded_in_long_run_redact_off() {
    let dir = TempDir::new().unwrap();
    let filler = "legal winner thank year wave sausage worth useful legal winner thank year wave";
    let body = format!("{filler} {filler} {SEED12} {filler}\n");
    fs::write(dir.path().join("long.txt"), body).unwrap();
    let engine = RuleEngine::build(true, vec![]).unwrap();
    let cfg = ScanConfig {
        redact: false,
        ..ScanConfig::default()
    };
    let report = scan_path(dir.path(), &engine, &cfg).unwrap();
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "crypto-seed-phrase")
        .collect();
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
    // Redact off: the secret is shown raw, but is a sub-span of the run (not the
    // whole 39+ word run) that fully contains the real mnemonic.
    assert!(
        hits[0].raw_secret.contains(SEED12),
        "{}",
        hits[0].raw_secret
    );
    assert!(hits[0].raw_secret.split(' ').count() < 39);
    assert_eq!(hits[0].secret, hits[0].raw_secret);
}

#[test]
fn test_otpauth_totp_uri() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("a.txt"),
        "otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&issuer=Acme\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("b.txt"),
        "otpauth://totp/Acme:alice?issuer=Acme\n",
    )
    .unwrap();
    let engine = RuleEngine::build(true, vec![]).unwrap();
    let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "otpauth-totp-uri")
        .collect();
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
    assert!(hits[0].path.ends_with("a.txt"), "{}", hits[0].path);
}

#[test]
fn test_putty_private_key_header_and_openssh_pem_no_regression() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("id.ppk"),
        "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: eddsa-key\nPublic-Lines: 2\nAAAA\nPrivate-Lines: 1\nAAAA\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("id_ed25519"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .unwrap();
    let engine = RuleEngine::build(true, vec![]).unwrap();
    let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    let putty: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "putty-private-key")
        .collect();
    assert_eq!(putty.len(), 1, "{:?}", report.findings);
    assert!(putty[0].path.ends_with("id.ppk"));
    assert_eq!(putty[0].severity, Severity::High);
    let pem: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "private-key-pem")
        .collect();
    assert_eq!(pem.len(), 1, "{:?}", report.findings);
    assert!(pem[0].path.ends_with("id_ed25519"));
}

fn pwx_hits(dir: &std::path::Path, rule: &str) -> usize {
    let engine = RuleEngine::build(true, vec![]).unwrap();
    let report = scan_path(dir, &engine, &ScanConfig::default()).unwrap();
    report.findings.iter().filter(|f| f.rule_id == rule).count()
}

#[test]
fn test_password_export_csv_flags_file_once() {
    let dir = TempDir::new().unwrap();
    let body = "name,url,username,password,note\n\
        example,https://example.com/,alice,hunter2pass,\n\
        bank,https://bank.example/,alice,Tr0ub4dor&3,\n\
        mail,https://mail.example/,bob,correcthorse,\n";
    fs::write(dir.path().join("Chrome Passwords.csv"), body).unwrap();
    assert_eq!(pwx_hits(dir.path(), "password-export-csv"), 1);
}

#[test]
fn test_password_export_json_flags_file_once() {
    let dir = TempDir::new().unwrap();
    let body = r#"{
  "encrypted": false,
  "folders": [{"id": "f1", "name": "Work"}],
  "items": [
    {"id": "1", "type": 1, "name": "a", "login": {"username": "alice", "password": "hunter2pass", "totp": null}},
    {"id": "2", "type": 1, "name": "b", "login": {"username": "bob", "password": "correcthorse", "totp": null}}
  ]
}
"#;
    fs::write(dir.path().join("bitwarden_export.json"), body).unwrap();
    assert_eq!(pwx_hits(dir.path(), "password-export-json"), 1);
}

#[test]
fn test_password_export_not_flagged_for_prose() {
    let dir = TempDir::new().unwrap();
    let body = "// Validate the password and username before login.\n\
        fn check(name: &str, url: &str, username: &str, password: &str) {}\n\
        let items = vec![\"login\", \"password\"];\n";
    fs::write(dir.path().join("lib.rs"), body).unwrap();
    assert_eq!(pwx_hits(dir.path(), "password-export-csv"), 0);
    assert_eq!(pwx_hits(dir.path(), "password-export-json"), 0);
}

#[test]
fn test_password_export_does_not_leak_passwords_in_preview_or_secret() {
    use keyhound::model::{RuleCategory, Severity};
    let csv = "name,url,username,password,note\n\
        example,https://example.com/,alice,hunter2pass,\n\
        bank,https://bank.example/,alice,Tr0ub4dor&3,\n";
    let json = r#"{"encrypted": false, "folders": [], "items": [
    {"id": "1", "name": "a", "login": {"username": "alice", "password": "hunter2pass", "totp": null}},
    {"id": "2", "name": "b", "login": {"username": "bob", "password": "Tr0ub4dor&3", "totp": null}}]}"#;
    for (file, body, rule) in [
        ("export.csv", csv, "password-export-csv"),
        ("export.json", json, "password-export-json"),
    ] {
        for redact in [true, false] {
            let dir = TempDir::new().unwrap();
            fs::write(dir.path().join(file), body).unwrap();
            let engine = RuleEngine::build(true, vec![]).unwrap();
            let cfg = ScanConfig {
                redact,
                ..ScanConfig::default()
            };
            let report = scan_path(dir.path(), &engine, &cfg).unwrap();
            let hits: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.rule_id == rule)
                .collect();
            assert_eq!(hits.len(), 1, "{rule} redact={redact}");
            let f = hits[0];
            assert_eq!(f.severity, Severity::Critical);
            assert_eq!(f.category, RuleCategory::Secret);
            for pw in ["hunter2pass", "Tr0ub4dor&3", "bob", "alice"] {
                assert!(
                    !f.line_preview.contains(pw),
                    "{rule} redact={redact} preview: {}",
                    f.line_preview
                );
                assert!(
                    !f.secret.contains(pw),
                    "{rule} redact={redact} secret: {}",
                    f.secret
                );
                assert!(
                    !f.raw_secret.contains(pw),
                    "{rule} redact={redact} raw: {}",
                    f.raw_secret
                );
            }
        }
    }
}

#[test]
fn test_eth_keystore_json_flags_file_once() {
    let dir = TempDir::new().unwrap();
    let body = r#"{
  "version": 3,
  "id": "3198bc9c-6672-5ab3-d995-4942343ae5b6",
  "address": "008aeeda4d805471df9b2a5b0f38a0c3bcba786b",
  "crypto": {
    "cipher": "aes-128-ctr",
    "ciphertext": "5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46",
    "cipherparams": {"iv": "6087dab2f9fdbbfaddc31a909735c1e6"},
    "kdf": "scrypt",
    "kdfparams": {"dklen": 32, "n": 262144, "p": 1, "r": 8, "salt": "ab0c7876052600dd703518d6fc3fe8984592145b591fc8fb5c6d43190334ba19"},
    "mac": "517ead924a9d0dc3124507e3393d175ce3ff7c1e96529c6c555ce9e51205e9b2"
  }
}
"#;
    fs::write(dir.path().join("UTC--2017-keystore"), body).unwrap();
    assert_eq!(pwx_hits(dir.path(), "eth-keystore-json"), 1);
    assert_eq!(pwx_hits(dir.path(), "metamask-vault"), 0);
}

#[test]
fn test_eth_keystore_json_uppercase_and_reordered() {
    let dir = TempDir::new().unwrap();
    let body = r#"{"Crypto":{"kdf":"pbkdf2","mac":"abcd","ciphertext":"5318b4d5bcd28de64ee5559e671353e1"},"version":3}"#;
    fs::write(dir.path().join("wallet.json"), body).unwrap();
    assert_eq!(pwx_hits(dir.path(), "eth-keystore-json"), 1);
}

#[test]
fn test_metamask_vault_flags_file_once() {
    let dir = TempDir::new().unwrap();
    let body = r#"{"data":"Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4","iv":"YWJjZGVmZ2hpamtsbW5vcA==","salt":"c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0c2E="}"#;
    fs::write(dir.path().join("000003.log"), body).unwrap();
    assert_eq!(pwx_hits(dir.path(), "metamask-vault"), 1);
    assert_eq!(pwx_hits(dir.path(), "eth-keystore-json"), 0);
}

#[test]
fn test_wallet_rules_ignore_ordinary_json() {
    let dir = TempDir::new().unwrap();
    let body = r#"{"name":"app","version":3,"crypto":{"enabled":true,"cipher":"aes"},
  "data":"hello","iv":"1","salt":"x","kdf":"none","ciphertext":"see docs"}"#;
    fs::write(dir.path().join("config.json"), body).unwrap();
    assert_eq!(pwx_hits(dir.path(), "eth-keystore-json"), 0);
    assert_eq!(pwx_hits(dir.path(), "metamask-vault"), 0);
}

#[test]
fn test_metamask_vault_with_key_metadata() {
    let dir = TempDir::new().unwrap();
    let body = r#"{"data":"Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4","iv":"YWJjZGVmZ2hpamtsbW5vcA==","keyMetadata":{"algorithm":"PBKDF2","params":{"iterations":600000}},"salt":"c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0c2E="}"#;
    fs::write(dir.path().join("vault.json"), body).unwrap();
    assert_eq!(pwx_hits(dir.path(), "metamask-vault"), 1);
}

#[test]
fn test_wallet_rules_near_misses_do_not_fire() {
    let dir = TempDir::new().unwrap();
    // crypto + hex ciphertext but no kdf / kdf "none"
    fs::write(
        dir.path().join("a.json"),
        r#"{"crypto":{"ciphertext":"5318b4d5bcd28de64ee5559e671353e1","kdf":"none"}}"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("b.json"),
        r#"{"crypto":{"ciphertext":"5318b4d5bcd28de64ee5559e671353e1","mac":"abcd"}}"#,
    )
    .unwrap();
    // valid-length data/iv/salt but far apart (not a vault)
    let filler = "x".repeat(2000);
    let far = format!(
        r#"{{"data":"Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4","note":"{filler}","iv":"YWJjZGVmZ2hpamtsbW5vcA==","note2":"{filler}","salt":"c2FsdHNhbHRzYWx0c2FsdHNhbHRz"}}"#
    );
    fs::write(dir.path().join("c.json"), far).unwrap();
    assert_eq!(pwx_hits(dir.path(), "eth-keystore-json"), 0);
    assert_eq!(pwx_hits(dir.path(), "metamask-vault"), 0);
}

#[test]
fn test_wallet_rules_do_not_leak_payloads() {
    let eth = r#"{"version":3,"crypto":{"ciphertext":"5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46","kdf":"scrypt","mac":"517ead924a9d0dc3124507e3393d175ce3ff7c1e96529c6c555ce9e51205e9b2"}}"#;
    let mm = r#"{"data":"Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4","iv":"YWJjZGVmZ2hpamtsbW5vcA==","keyMetadata":{"algorithm":"PBKDF2"},"salt":"c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0c2E="}"#;
    for (file, body, rule, payloads) in [
        (
            "k.json",
            eth,
            "eth-keystore-json",
            vec!["5318b4d5", "517ead92", "scrypt"],
        ),
        (
            "v.json",
            mm,
            "metamask-vault",
            vec!["Zm9vYmFy", "YWJjZGVm", "c2FsdHNh", "PBKDF2"],
        ),
    ] {
        for redact in [true, false] {
            let dir = TempDir::new().unwrap();
            fs::write(dir.path().join(file), body).unwrap();
            let engine = RuleEngine::build(true, vec![]).unwrap();
            let cfg = ScanConfig {
                redact,
                ..ScanConfig::default()
            };
            let report = scan_path(dir.path(), &engine, &cfg).unwrap();
            let hits: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.rule_id == rule)
                .collect();
            assert_eq!(hits.len(), 1, "{rule} redact={redact}");
            let f = hits[0];
            for p in &payloads {
                assert!(
                    !f.line_preview.contains(p),
                    "{rule} redact={redact} preview: {}",
                    f.line_preview
                );
                assert!(
                    !f.secret.contains(p),
                    "{rule} redact={redact} secret: {}",
                    f.secret
                );
                assert!(
                    !f.raw_secret.contains(p),
                    "{rule} redact={redact} raw: {}",
                    f.raw_secret
                );
            }
        }
    }
}

fn cred_hits(dir: &std::path::Path, rule: &str) -> usize {
    let engine = RuleEngine::build(true, vec![]).unwrap();
    let report = scan_path(dir, &engine, &ScanConfig::default()).unwrap();
    report.findings.iter().filter(|f| f.rule_id == rule).count()
}

#[test]
fn test_credential_dotfiles_detected() {
    for (file, body, rule) in [
        (
            ".netrc",
            "machine api.example.com login bob password s3cr3tT0ken99\n",
            "netrc-password",
        ),
        (
            ".git-credentials",
            "https://bob:ghp_Kd83jFh29sLq0Zx7VnB4mTy1RcWe5uA@github.com\n",
            "git-credentials-url",
        ),
        (
            ".npmrc",
            "//registry.npmjs.org/:_authToken=npm_aBcD3fGh1JkLm9NoPqRs7TuVwXy5Z\n",
            "npmrc-authtoken",
        ), // gitleaks:allow (test fixture)
    ] {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(file), body).unwrap();
        assert_eq!(cred_hits(dir.path(), rule), 1, "{rule}");
    }
}

#[test]
fn test_credential_dotfiles_near_misses() {
    let dir = TempDir::new().unwrap();
    let body = "visit https://example.com/path and https://github.com/user/repo\n\
        see https://user@host.com and https://u:pw@h.com\n\
        //registry.npmjs.org/:_authToken=${NPM_TOKEN}\n\
        machine foo login bar\n\
        just some {\"type\": \"user\", \"private_key\": \"none\"} json\n";
    fs::write(dir.path().join("notes.txt"), body).unwrap();
    for r in [
        "netrc-password",
        "git-credentials-url",
        "npmrc-authtoken",
        "gcp-service-account-json",
    ] {
        assert_eq!(cred_hits(dir.path(), r), 0, "{r}");
    }
}

#[test]
fn test_gcp_service_account_json() {
    let body = "{\"type\":\"service_account\",\"project_id\":\"p\",\"private_key_id\":\"abc\",\"private_key\":\"-----BEGIN PRIVATE KEY-----\\nMIIabcDEFsecretbody\\n-----END PRIVATE KEY-----\\n\",\"client_email\":\"x@y.iam.gserviceaccount.com\"}"; // gitleaks:allow (test fixture)
    let pretty = "{\n  \"type\": \"service_account\",\n  \"project_id\": \"p\",\n  \"private_key\": \"-----BEGIN PRIVATE KEY-----\\nMIIabcDEFsecretbody\\n-----END PRIVATE KEY-----\\n\",\n  \"client_email\": \"x@y\"\n}\n"; // gitleaks:allow (test fixture)
    for b in [body, pretty] {
        for redact in [true, false] {
            let dir = TempDir::new().unwrap();
            fs::write(dir.path().join("sa.json"), b).unwrap();
            let engine = RuleEngine::build(true, vec![]).unwrap();
            let cfg = ScanConfig {
                redact,
                ..ScanConfig::default()
            };
            let report = scan_path(dir.path(), &engine, &cfg).unwrap();
            let hits: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.rule_id == "gcp-service-account-json")
                .collect();
            assert_eq!(hits.len(), 1, "redact={redact}");
            let f = hits[0];
            assert_eq!(f.severity, Severity::Critical);
            for p in ["MIIabc", "secretbody"] {
                assert!(!f.line_preview.contains(p), "preview: {}", f.line_preview);
                assert!(!f.secret.contains(p), "secret: {}", f.secret);
                assert!(!f.raw_secret.contains(p), "raw: {}", f.raw_secret);
            }
        }
    }
}

#[test]
fn test_netrc_multiline_layout() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join(".netrc"),
        "machine api.example.com\n  login bob\n  password s3cr3tT0ken99\n",
    )
    .unwrap(); // gitleaks:allow (test fixture)
    assert_eq!(cred_hits(dir.path(), "netrc-password"), 1);
    let one = TempDir::new().unwrap();
    fs::write(
        one.path().join(".netrc"),
        "machine api.example.com login bob password s3cr3tT0ken99\n",
    )
    .unwrap(); // gitleaks:allow (test fixture)
    assert_eq!(cred_hits(one.path(), "netrc-password"), 1);
}

/// Deterministic fake token body: pseudo-random chars from `alphabet` (obviously synthetic).
fn fake_body(n: usize, alphabet: &str, seed: u64) -> String {
    let chars: Vec<char> = alphabet.chars().collect();
    let mut s = seed;
    (0..n)
        .map(|_| {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            chars[((s >> 33) as usize) % chars.len()]
        })
        .collect()
}

const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const HEX: &str = "0123456789abcdef";
const UPNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const URLSAFE: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";

const NEW_PROVIDER_RULE_IDS: &[&str] = &[
    "sentry-dsn",
    "linear-api-key",
    "notion-token",
    "vercel-blob-token",
    "netlify-pat",
    "cloudflare-origin-ca-key",
    "cloudflare-api-token",
    "datadog-api-key",
    "datadog-app-key",
    "newrelic-user-key",
    "supabase-access-token",
    "planetscale-token",
    "flyio-access-token",
    "digitalocean-token",
    "heroku-api-key",
    "mailchimp-api-key",
    "square-access-token",
    "square-oauth-secret",
    "groq-api-key",
    "xai-api-key",
    "replicate-api-token",
    "perplexity-api-key",
    "postman-api-key",
    "figma-pat",
    "airtable-pat",
    "terraform-cloud-token",
    "onepassword-service-account",
    "doppler-token",
    "databricks-token",
    "pulumi-access-token",
];

#[test]
fn test_new_provider_keys_detected() {
    let cases: Vec<(&str, String)> = vec![
        (
            "sentry-dsn",
            format!(
                "SENTRY_DSN=https://{}@o123456.ingest.sentry.io/4501234567",
                fake_body(32, HEX, 1)
            ),
        ),
        (
            "linear-api-key",
            format!("LINEAR={}{}", "lin_api_", fake_body(40, ALNUM, 2)),
        ),
        (
            "notion-token",
            format!("NOTION={}{}", "ntn_", fake_body(46, ALNUM, 3)),
        ),
        (
            "vercel-blob-token",
            format!(
                "T={}{}_{}",
                "vercel_blob_rw_",
                fake_body(16, ALNUM, 4),
                fake_body(30, ALNUM, 5)
            ),
        ),
        (
            "netlify-pat",
            format!("T={}{}", "nfp_", fake_body(36, ALNUM, 6)),
        ),
        (
            "cloudflare-origin-ca-key",
            format!(
                "K={}{}-{}",
                "v1.0-",
                fake_body(24, HEX, 7),
                fake_body(146, HEX, 8)
            ),
        ),
        (
            "cloudflare-api-token",
            format!("CLOUDFLARE_API_TOKEN={}", fake_body(40, URLSAFE, 9)),
        ),
        (
            "datadog-api-key",
            format!("DD_API_KEY={}", fake_body(32, HEX, 10)),
        ),
        (
            "datadog-app-key",
            format!("DD_APP_KEY={}", fake_body(40, HEX, 11)),
        ),
        (
            "newrelic-user-key",
            format!("K={}{}", "NRAK-", fake_body(27, UPNUM, 12)),
        ),
        (
            "supabase-access-token",
            format!("K={}{}", "sbp_", fake_body(40, HEX, 13)),
        ),
        (
            "planetscale-token",
            format!("K={}{}", "pscale_tkn_", fake_body(43, URLSAFE, 14)),
        ),
        (
            "flyio-access-token",
            format!("K={}{}", "fo1_", fake_body(43, URLSAFE, 15)),
        ),
        (
            "digitalocean-token",
            format!("K={}{}", "dop_v1_", fake_body(64, HEX, 16)),
        ),
        (
            "heroku-api-key",
            format!("K={}{}", "HRKU-AA", fake_body(58, URLSAFE, 17)),
        ),
        (
            "mailchimp-api-key",
            format!("K={}-us14", fake_body(32, HEX, 19)),
        ),
        (
            "square-access-token",
            format!("K={}{}", "sq0atp-", fake_body(22, URLSAFE, 20)),
        ),
        (
            "square-oauth-secret",
            format!("K={}{}", "sq0csp-", fake_body(43, URLSAFE, 21)),
        ),
        (
            "groq-api-key",
            format!("K={}{}", "gsk_", fake_body(52, ALNUM, 22)),
        ),
        (
            "xai-api-key",
            format!("K={}{}", "xai-", fake_body(80, ALNUM, 23)),
        ),
        (
            "replicate-api-token",
            format!("K={}{}", "r8_", fake_body(37, ALNUM, 24)),
        ),
        (
            "perplexity-api-key",
            format!("K={}{}", "pplx-", fake_body(48, ALNUM, 25)),
        ),
        (
            "postman-api-key",
            format!(
                "K={}{}-{}",
                "PMAK-",
                fake_body(24, HEX, 26),
                fake_body(34, HEX, 27)
            ),
        ),
        (
            "figma-pat",
            format!("K={}{}", "figd_", fake_body(40, URLSAFE, 28)),
        ),
        (
            "airtable-pat",
            format!(
                "K={}{}.{}",
                "pat",
                fake_body(14, ALNUM, 29),
                fake_body(64, HEX, 30)
            ),
        ),
        (
            "terraform-cloud-token",
            format!(
                "K={}.atlasv1.{}",
                fake_body(14, ALNUM, 31),
                fake_body(64, URLSAFE, 32)
            ),
        ),
        (
            "onepassword-service-account",
            format!("K={}{}", "ops_eyJ", fake_body(300, ALNUM, 33)),
        ),
        (
            "doppler-token",
            format!("K={}{}", "dp.pt.", fake_body(43, ALNUM, 34)),
        ),
        (
            "databricks-token",
            format!("K={}{}", "dapi", fake_body(32, HEX, 35)),
        ),
        (
            "pulumi-access-token",
            format!("K={}{}", "pul-", fake_body(40, HEX, 36)),
        ),
    ];
    assert_eq!(cases.len(), NEW_PROVIDER_RULE_IDS.len());
    for (rule, body) in &cases {
        assert!(NEW_PROVIDER_RULE_IDS.contains(rule), "unlisted {rule}");
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("app.env"), format!("{body}\n")).unwrap();
        assert!(
            cred_hits(dir.path(), rule) >= 1,
            "{rule} not detected in {body}"
        );
    }
}

#[test]
fn test_new_provider_rule_count_delta() {
    let engine = RuleEngine::build(true, vec![]).unwrap();
    let mut seen = std::collections::HashSet::new();
    for id in NEW_PROVIDER_RULE_IDS {
        assert!(seen.insert(*id), "duplicate id in expected list: {id}");
        let n = engine.rules.iter().filter(|r| r.spec.id == *id).count();
        assert_eq!(n, 1, "rule {id} should be present exactly once");
        let r = engine.rules.iter().find(|r| r.spec.id == *id).unwrap();
        assert_eq!(
            r.spec.category,
            keyhound::model::RuleCategory::Secret,
            "{id}"
        );
    }
}

#[test]
fn test_new_provider_alternation_branches_detected() {
    let cases: Vec<(&str, String)> = vec![
        (
            "notion-token",
            format!("K={}{}", "secret_", fake_body(43, ALNUM, 41)),
        ),
        (
            "square-access-token",
            format!("K={}{}", "EAAA", fake_body(60, URLSAFE, 42)),
        ),
        (
            "planetscale-token",
            format!("K={}{}", "pscale_pw_", fake_body(43, URLSAFE, 43)),
        ),
        (
            "planetscale-token",
            format!("K={}{}", "pscale_oauth_", fake_body(43, URLSAFE, 44)),
        ),
        (
            "digitalocean-token",
            format!("K={}{}", "doo_v1_", fake_body(64, HEX, 45)),
        ),
        (
            "digitalocean-token",
            format!("K={}{}", "dor_v1_", fake_body(64, HEX, 46)),
        ),
        (
            "doppler-token",
            format!("K={}{}", "dp.st.", fake_body(43, ALNUM, 47)),
        ),
        (
            "doppler-token",
            format!("K={}{}", "dp.sa.", fake_body(43, ALNUM, 48)),
        ),
        (
            "doppler-token",
            format!("K={}{}", "dp.ct.", fake_body(43, ALNUM, 49)),
        ),
        (
            "doppler-token",
            format!("K={}{}", "dp.scim.", fake_body(43, ALNUM, 50)),
        ),
        (
            "doppler-token",
            format!("K={}{}", "dp.audit.", fake_body(43, ALNUM, 51)),
        ),
        (
            "notion-token",
            format!("K={}{}", "secret_", fake_body(43, ALNUM, 52)),
        ),
    ];
    for (rule, body) in &cases {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("app.env"), format!("{body}\n")).unwrap();
        assert!(
            cred_hits(dir.path(), rule) >= 1,
            "{rule} not detected in {body}"
        );
    }
}

#[test]
fn test_new_provider_near_misses_do_not_fire() {
    let cases: Vec<(&str, String)> = vec![
        (
            "groq-api-key",
            format!("K={}{}", "gsk_", fake_body(30, ALNUM, 61)),
        ),
        (
            "supabase-access-token",
            format!("K={}{}", "sbp_", fake_body(20, HEX, 63)),
        ),
        (
            "digitalocean-token",
            format!("K={}{}", "dop_v1_", fake_body(40, HEX, 64)),
        ),
        (
            "postman-api-key",
            format!(
                "K={}{}-{}",
                "PMAK-",
                fake_body(10, HEX, 65),
                fake_body(34, HEX, 66)
            ),
        ),
    ];
    for (rule, body) in &cases {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("app.env"), format!("{body}\n")).unwrap();
        assert_eq!(
            cred_hits(dir.path(), rule),
            0,
            "{rule} fired on near-miss {body}"
        );
    }
}

#[test]
fn test_bare_key_hex32_is_not_mailgun() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("config.js"),
        concat!(
            "const cacheKey = \"key-",
            "098f6bcd4621d373cade4e832627b4f6\";\n"
        ),
    )
    .unwrap();
    assert_eq!(cred_hits(dir.path(), "mailgun-api-key"), 0);
    let engine = RuleEngine::build(true, vec![]).unwrap();
    assert!(!engine.rules.iter().any(|r| r.spec.id == "mailgun-api-key"));
    let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings.len());
}

#[test]
fn test_clean_file_has_no_findings_with_whole_buffer_rules() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("a.txt"),
        "hello world\nnothing to see here\n\n\nfoo bar baz\n",
    )
    .unwrap();
    let engine = RuleEngine::build(true, vec![]).unwrap();
    assert!(engine.has_whole_buffer && !engine.whole_buffer_indices.is_empty());
    let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    assert!(report.findings.is_empty());
}

#[test]
fn test_git_history_and_staged_detect_whole_buffer_rules() {
    let dir = TempDir::new().unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir.path())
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
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);

    // Commit 1: multi-line BIP-39 seed phrase + multi-line .netrc
    fs::write(
        dir.path().join("seed.txt"),
        format!("header\n{}\n", SEED12.replace(' ', "\n")),
    )
    .unwrap();
    fs::write(
        dir.path().join(".netrc"),
        "machine api.example.com\n  login bob\n  password s3cr3tT0ken99\n", // gitleaks:allow (test fixture)
    )
    .unwrap();
    git(&["add", "seed.txt", ".netrc"]);
    git(&["commit", "-q", "-m", "add seed and netrc"]);

    // Commit 2: delete both from HEAD
    fs::remove_file(dir.path().join("seed.txt")).unwrap();
    fs::remove_file(dir.path().join(".netrc")).unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "cleanup"]);

    let engine = RuleEngine::build(true, vec![]).unwrap();
    let cfg = ScanConfig::default();
    let hist = scan_git(dir.path(), &engine, &cfg, &GitScanOptions::default()).unwrap();
    let ids: Vec<&str> = hist.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"crypto-seed-phrase"), "got: {ids:?}");
    assert!(ids.contains(&"netrc-password"), "got: {ids:?}");
    let seed_f = hist
        .findings
        .iter()
        .find(|f| f.rule_id == "crypto-seed-phrase")
        .unwrap();
    assert_eq!(seed_f.line, 2);
    assert_eq!(
        seed_f.commit.as_ref().unwrap().subject,
        "add seed and netrc"
    );
    let netrc_f = hist
        .findings
        .iter()
        .find(|f| f.rule_id == "netrc-password")
        .unwrap();
    assert_eq!(netrc_f.line, 3);

    // Stage a plaintext password export CSV without committing and verify --staged catches it.
    fs::write(
        dir.path().join("export.csv"),
        "name,url,username,password,note\nbank,https://b.test,alice,hunter2pass,\n",
    )
    .unwrap();
    git(&["add", "export.csv"]);
    let staged = scan_git(
        dir.path(),
        &engine,
        &cfg,
        &GitScanOptions {
            staged: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        staged
            .findings
            .iter()
            .any(|f| f.rule_id == "password-export-csv"),
        "staged findings: {:?}",
        staged.findings
    );
}

#[test]
fn test_mail_forwarded_zip_rfc2231_and_multiple_attachments() {
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let dir = TempDir::new().unwrap();
    let fake_ghp = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");

    // Build an in-memory zip with a secret.
    let mut zip_bytes = Vec::new();
    {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
        z.start_file("prod.env", SimpleFileOptions::default())
            .unwrap();
        z.write_all(format!("TOKEN={fake_ghp}\n").as_bytes())
            .unwrap();
        z.finish().unwrap();
    }

    // Forwarded email (MIME depth 3: multipart/mixed -> message/rfc822 -> multipart/mixed -> zip)
    // with RFC 2231 multi-segment filename so the `.zip` extension lives in segment 1!
    let inner_eml = format!(
        "From: bob@acme-corp.io\r\nSubject: fwd\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"IN\"\r\n\r\n\
         --IN\r\nContent-Type: application/zip\r\n\
         Content-Disposition: attachment; filename*0=\"prod_backup_\"; filename*1=\"archive.zip\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--IN--\r\n",
        b64(&zip_bytes)
    );
    let outer_eml = format!(
        "From: alice@acme-corp.io\r\nSubject: outer\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"OUT\"\r\n\r\n\
         --OUT\r\nContent-Type: message/rfc822\r\n\r\n{inner_eml}\r\n--OUT--\r\n"
    );
    fs::write(dir.path().join("forwarded.eml"), outer_eml).unwrap();

    // Separate email with TWO distinct attached Ethereum keystores (identical signature).
    let ks = r#"{"version":3,"crypto":{"ciphertext":"5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46","kdf":"scrypt"}}"#;
    let two_wallets = format!(
        "From: ops@acme-corp.io\r\nSubject: wallets\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"W\"\r\n\r\n\
         --W\r\nContent-Type: application/json\r\n\
         Content-Disposition: attachment; filename=\"wallet1.json\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n\
         --W\r\nContent-Type: application/json\r\n\
         Content-Disposition: attachment; filename=\"wallet2.json\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--W--\r\n",
        b64(ks.as_bytes()),
        b64(ks.as_bytes())
    );
    fs::write(dir.path().join("wallets.eml"), two_wallets).unwrap();

    let engine = RuleEngine::build(true, vec![]).unwrap();
    let cfg = ScanConfig {
        scan_archives: true,
        ..Default::default()
    };
    let report = scan_path(dir.path(), &engine, &cfg).unwrap();
    let paths: Vec<&str> = report.findings.iter().map(|f| f.path.as_str()).collect();
    assert!(
        paths
            .iter()
            .any(|p| p.contains("prod_backup_archive.zip::prod.env")),
        "forwarded RFC2231 zip attachment missed: {paths:?}"
    );
    assert!(
        paths.contains(&"wallets.eml::wallet1.json")
            && paths.contains(&"wallets.eml::wallet2.json"),
        "both distinct wallet attachments must be reported: {paths:?}"
    );
}

#[test]
fn test_archive_budget_skips_truncated_entry() {
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let dir = TempDir::new().unwrap();
    let fake_ghp = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
    let zip_path = dir.path().join("tight.zip");
    {
        let f = fs::File::create(&zip_path).unwrap();
        let mut zip = zip::ZipWriter::new(f);
        let opts = SimpleFileOptions::default();
        zip.start_file("a.txt", opts).unwrap();
        zip.write_all(&[b'a'; 80]).unwrap();
        zip.start_file("b.txt", opts).unwrap();
        // 200 bytes > remaining budget of 20 -> must be skipped, not scanned truncated.
        zip.write_all(format!("k={fake_ghp}\n{}", "x".repeat(150)).as_bytes())
            .unwrap();
        zip.finish().unwrap();
    }

    let engine = RuleEngine::build(true, vec![]).unwrap();
    let cfg = ScanConfig {
        scan_archives: true,
        max_archive_bytes: 100,
        ..Default::default()
    };
    let report = scan_path(dir.path(), &engine, &cfg).unwrap();
    assert!(
        report.findings.is_empty(),
        "truncated entry should not be scanned: {:?}",
        report.findings
    );
    assert!(report.stats.files_skipped >= 1);
}

#[test]
fn test_tui_multiline_seed_utf16_redaction_and_bulk_triage() {
    use keyhound::tui::{SortOrder, TriageFilter, TriageStatus, TuiApp};

    let dir = TempDir::new().unwrap();

    // 1. Multi-line seed phrase file
    let seed_path = dir.path().join("seed.txt");
    fs::write(
        &seed_path,
        format!("intro\n{}\noutro\n", SEED12.replace(' ', "\n")),
    )
    .unwrap();

    // 2. UTF-16 LE file with BOM containing a GitHub PAT
    let utf16_path = dir.path().join("win.ps1");
    let fake_ghp = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
    let mut le = vec![0xFFu8, 0xFE];
    le.extend(
        format!("$env:GH = \"{fake_ghp}\"\r\n")
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes()),
    );
    fs::write(&utf16_path, &le).unwrap();

    let engine = RuleEngine::build(false, vec![]).unwrap();
    let report = scan_path(dir.path(), &engine, &ScanConfig::default()).unwrap();
    assert_eq!(report.findings.len(), 2);

    let mut app = TuiApp::new(report, dir.path().to_path_buf());
    // Sort by Path: seed.txt then win.ps1
    app.cycle_sort_order();
    assert_eq!(app.sort_order, SortOrder::Path);
    assert_eq!(
        app.report.findings[app.selected_finding_index().unwrap()].path,
        "seed.txt"
    );

    // Redact multi-line seed phrase in place!
    app.redact_selected_in_place().unwrap();
    let updated_seed = fs::read_to_string(&seed_path).unwrap();
    assert_eq!(updated_seed, "intro\nabandon **** about\noutro\n");

    // Filter to OpenOnly -> only win.ps1 remains!
    app.cycle_triage_filter();
    assert_eq!(app.triage_filter, TriageFilter::OpenOnly);
    assert_eq!(app.filtered_indices.len(), 1);
    assert_eq!(
        app.report.findings[app.selected_finding_index().unwrap()].path,
        "win.ps1"
    );

    // Redact UTF-16 LE file in place and verify BOM + UTF-16 encoding preserved!
    app.redact_selected_in_place().unwrap();
    let updated_le = fs::read(&utf16_path).unwrap();
    assert!(updated_le.starts_with(&[0xFF, 0xFE]));
    let decoded = keyhound::filter::decode_text(&updated_le).unwrap();
    assert!(decoded.contains("[REDACTED]") && !decoded.contains(&fake_ghp));
    assert!(app.filtered_indices.is_empty());

    // Switch back to All -> both Cleaned
    app.cycle_triage_filter(); // TriagedOnly
    assert_eq!(app.filtered_indices.len(), 2);
    assert!(app.statuses.iter().all(|&s| s == TriageStatus::Cleaned));
}

#[test]
fn test_cli_rules_grouping_auto_baseline_config_and_hook() {
    let bin = env!("CARGO_BIN_EXE_keyhound");

    // 1. `keyhound rules --pii` prints each category header exactly once.
    let rules_out = Command::new(bin).args(["rules", "--pii"]).output().unwrap();
    assert!(rules_out.status.success());
    let rules_txt = String::from_utf8(rules_out.stdout).unwrap();
    assert_eq!(rules_txt.lines().filter(|l| *l == "SECRET").count(), 1);
    assert_eq!(rules_txt.lines().filter(|l| *l == "FINANCIAL").count(), 1);
    assert_eq!(rules_txt.lines().filter(|l| *l == "PII").count(), 1);

    // 2. Auto-discovery of keyhound.toml, --save-baseline, auto-discovery of baseline, --no-baseline.
    let dir = TempDir::new().unwrap();
    let fake_ghp = format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ");
    fs::write(
        dir.path().join("app.env"),
        format!("GH={fake_ghp}\nCUSTOM=ACME_9xK2mP7qR4tV8wZ1bN5cD3fG\n"),
    )
    .unwrap();
    fs::write(
        dir.path().join("keyhound.toml"),
        r#"
[[rules]]
id = "acme-auto-rule"
description = "Auto-loaded rule"
severity = "high"
pattern = '\b(ACME_[A-Za-z0-9]{24})\b'
secret_group = 1
"#,
    )
    .unwrap();

    // Auto-loads keyhound.toml -> finds both github-pat and acme-auto-rule.
    let scan1 = Command::new(bin)
        .args(["scan", dir.path().to_str().unwrap(), "-f", "json"])
        .output()
        .unwrap();
    assert!(scan1.status.success());
    let r1: keyhound::model::ScanReport = serde_json::from_slice(&scan1.stdout).unwrap();
    assert_eq!(r1.findings.len(), 2);

    // --no-config skips keyhound.toml -> finds only github-pat.
    let scan_nocfg = Command::new(bin)
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--no-config",
            "-f",
            "json",
        ])
        .output()
        .unwrap();
    let r_nc: keyhound::model::ScanReport = serde_json::from_slice(&scan_nocfg.stdout).unwrap();
    assert_eq!(r_nc.findings.len(), 1);

    // --save-baseline writes keyhound-baseline.json cleanly.
    let save = Command::new(bin)
        .args(["scan", dir.path().to_str().unwrap(), "--save-baseline"])
        .output()
        .unwrap();
    assert!(
        save.status.success(),
        "{}",
        String::from_utf8_lossy(&save.stderr)
    );
    assert!(dir.path().join("keyhound-baseline.json").is_file());

    // Subsequent scan auto-loads keyhound-baseline.json -> 0 findings, 2 baselined!
    let scan2 = Command::new(bin)
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "-f",
            "json",
            "--fail-on-findings",
        ])
        .output()
        .unwrap();
    assert!(scan2.status.success());
    let r2: keyhound::model::ScanReport = serde_json::from_slice(&scan2.stdout).unwrap();
    assert!(r2.findings.is_empty());
    assert_eq!(r2.stats.baselined_count, 2);

    // --no-baseline ignores keyhound-baseline.json -> 2 findings again!
    let scan3 = Command::new(bin)
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--no-baseline",
            "-f",
            "json",
        ])
        .output()
        .unwrap();
    let r3: keyhound::model::ScanReport = serde_json::from_slice(&scan3.stdout).unwrap();
    assert_eq!(r3.findings.len(), 2);

    // 3. Explicit single-file scan on a default-excluded filename (Cargo.lock) scans it.
    let lock_path = dir.path().join("Cargo.lock");
    fs::write(&lock_path, format!("token = \"{fake_ghp}\"\n")).unwrap();
    let lock_scan = Command::new(bin)
        .args([
            "scan",
            lock_path.to_str().unwrap(),
            "--no-baseline",
            "-f",
            "json",
        ])
        .output()
        .unwrap();
    let r_lock: keyhound::model::ScanReport = serde_json::from_slice(&lock_scan.stdout).unwrap();
    assert_eq!(r_lock.findings.len(), 1);

    // 4. `keyhound hook install / status / uninstall` in an isolated repo.
    let repo = TempDir::new().unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    // Override any global core.hooksPath on the host with a repo-local hooks path.
    git(&["config", "core.hooksPath", ".git/hooks"]);

    let install = Command::new(bin)
        .args(["hook", "install", repo.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    let hook_file = repo.path().join(".git/hooks/pre-commit");
    assert!(hook_file.is_file());

    let status = Command::new(bin)
        .args(["hook", "status", repo.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(status.status.success());
    assert!(String::from_utf8_lossy(&status.stdout).contains("installed"));

    let uninstall = Command::new(bin)
        .args(["hook", "uninstall", repo.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(uninstall.status.success());
    assert!(!hook_file.exists());

    // Refuse to overwrite a custom non-keyhound hook without --force.
    fs::write(&hook_file, "#!/bin/sh\necho custom\n").unwrap();
    let refused = Command::new(bin)
        .args(["hook", "install", repo.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(fs::read_to_string(&hook_file)
        .unwrap()
        .contains("echo custom"));
}

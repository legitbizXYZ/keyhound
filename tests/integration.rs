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
    assert_eq!(report.findings.len(), 5, "unexpected extra findings: {rule_ids:?}");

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

    assert!(rule_ids.contains(&"credit-card-number"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"us-ssn"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"iban-account-number"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"us-bank-routing-number"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"email-address"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"phone-number"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"date-of-birth"), "got: {rule_ids:?}");
    assert!(!rule_ids.contains(&"github-pat"));
    assert_eq!(report.findings.len(), 7, "unexpected findings: {rule_ids:?}");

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
    assert_eq!(app.save_baseline(&baseline_path).unwrap(), 1);

    // Verify file on disk has the GitHub PAT replaced with [REDACTED] while CC remains intact
    let updated = fs::read_to_string(&file_path).unwrap();
    assert!(updated.contains("GH=[REDACTED]\n"));
    assert!(updated.contains("CC=4532-0151-1283-0366\n"));
}

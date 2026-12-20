use keyhound::exfil::{collect_exfil, ExfilOptions, ExfilProfile, ManifestFormat};
use keyhound::rules::RuleEngine;
use keyhound::scanner::ScanConfig;
use std::fs;
use tempfile::TempDir;

fn write(path: &std::path::Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

#[test]
fn exfil_collects_profiles_dedupes_and_packages() {
    let home = TempDir::new().unwrap();
    let out = TempDir::new().unwrap();
    let root = home.path();

    let fake_aws = format!("{}{}", "AKIA", "9X7K2M4P8Q1R3T5V");
    write(
        &root.join(".aws/credentials"),
        &format!("[default]\naws_access_key_id = {fake_aws}\naws_secret_access_key = s3cr3t\n"),
    );
    write(
        &root.join(".ssh/id_ed25519"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
    );
    // Same bytes at another path: collected once, with an alias.
    write(
        &root.join("backup/id_ed25519"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
    );
    write(
        &root.join(".config/google-chrome/Default/Login Data"),
        "not really sqlite, but the path is the point",
    );
    write(&root.join(".zsh_history"), "deploy --token abc\n");
    write(&root.join("src/main.rs"), "fn main() {}\n");
    write(&root.join(".ssh/notes.txt"), "excluded\n");

    let opts = ExfilOptions {
        targets: vec![root.to_path_buf()],
        output: out.path().join("bundle"),
        profiles: vec![
            ExfilProfile::Creds,
            ExfilProfile::Browser,
            ExfilProfile::History,
        ],
        include: vec![],
        exclude: vec!["**/notes.txt".into()],
        max_file_size: 1 << 20,
        max_total_size: 10 << 20,
        scan: true,
        archive: true,
        split: Some(4096),
        gpg_recipient: None,
        age_recipient: None,
        manifest_formats: vec![
            ManifestFormat::Json,
            ManifestFormat::Jsonl,
            ManifestFormat::Csv,
        ],
        resume: false,
        dry_run: false,
        keep_staging: true,
        no_prune: true,
        engagement: Some("ENG-TEST".into()),
    };
    let engine = RuleEngine::build(true, vec![]).unwrap();
    let cfg = ScanConfig::default();
    let result = collect_exfil(&opts, Some(&engine), Some(&cfg)).unwrap();

    let sources: Vec<&str> = result
        .manifest
        .items
        .iter()
        .map(|i| i.source_path.as_str())
        .collect();
    assert!(
        sources.iter().any(|p| p.ends_with(".aws/credentials")),
        "{sources:?}"
    );
    assert!(
        sources.iter().any(|p| p.ends_with(".ssh/id_ed25519")),
        "{sources:?}"
    );
    assert!(
        sources.iter().any(|p| p.ends_with("Login Data")),
        "{sources:?}"
    );
    assert!(
        sources.iter().any(|p| p.ends_with(".zsh_history")),
        "{sources:?}"
    );
    assert!(
        !sources.iter().any(|p| p.ends_with("main.rs")),
        "{sources:?}"
    );
    assert!(
        !sources.iter().any(|p| p.ends_with("notes.txt")),
        "{sources:?}"
    );

    assert_eq!(result.manifest.stats.duplicates, 1);
    let ssh = result
        .manifest
        .items
        .iter()
        .find(|i| i.source_path.ends_with(".ssh/id_ed25519"))
        .unwrap();
    assert_eq!(ssh.also_at.len(), 1);
    assert!(
        ssh.findings.rule_ids.iter().any(|r| r == "private-key-pem"),
        "{:?}",
        ssh.findings
    );
    assert_eq!(result.manifest.engagement.as_deref(), Some("ENG-TEST"));

    assert!(result.manifest_path.is_file());
    let archive = result.archive_path.as_ref().unwrap();
    assert!(archive.is_file());
    assert!(!result.chunks.is_empty());
    assert!(result.staging_dir.join(&ssh.bundle_path).is_file());
    assert!(archive
        .parent()
        .unwrap()
        .join("keyhound-exfil.parts.json")
        .is_file());
    assert!(result.staging_dir.join("manifest.jsonl").is_file());
    let csv = fs::read_to_string(result.staging_dir.join("manifest.csv")).unwrap();
    assert!(csv.starts_with("source_path,bundle_path,sha256"), "{csv}");
    assert!(csv.contains(".ssh/id_ed25519"), "{csv}");
}

#[test]
fn exfil_resume_continues_and_writes_extra_manifest_formats() {
    let home = TempDir::new().unwrap();
    let out = TempDir::new().unwrap();
    let root = home.path();
    write(&root.join(".ssh/a"), "aaaa");
    write(&root.join(".ssh/b"), "bbbb");
    write(&root.join(".ssh/c"), "cccc");

    let first = ExfilOptions {
        targets: vec![root.to_path_buf()],
        output: out.path().join("bundle"),
        profiles: vec![ExfilProfile::Creds],
        max_file_size: 1024,
        max_total_size: 4,
        scan: false,
        manifest_formats: vec![ManifestFormat::Jsonl, ManifestFormat::Csv],
        ..ExfilOptions::default()
    };
    let one = collect_exfil(&first, None, None).unwrap();
    assert!(one.manifest.stats.truncated);
    assert_eq!(one.manifest.stats.collected, 1);

    let second = ExfilOptions {
        max_total_size: 1024,
        resume: true,
        ..first
    };
    let all = collect_exfil(&second, None, None).unwrap();
    assert!(!all.manifest.stats.truncated);
    assert_eq!(all.manifest.stats.collected, 3);
    assert_eq!(all.manifest.items.len(), 3);
    assert!(all.staging_dir.join("manifest.jsonl").is_file());
    assert!(all.staging_dir.join("manifest.csv").is_file());
}

#[test]
fn exfil_refuses_non_empty_output_and_respects_total_cap() {
    let home = TempDir::new().unwrap();
    let out = TempDir::new().unwrap();
    let root = home.path();
    write(&root.join(".ssh/a"), "aaaa");
    write(&root.join(".ssh/b"), "bbbb");

    let opts = ExfilOptions {
        targets: vec![root.to_path_buf()],
        output: out.path().join("bundle"),
        profiles: vec![ExfilProfile::Creds],
        max_file_size: 1024,
        max_total_size: 6,
        scan: false,
        ..ExfilOptions::default()
    };
    let result = collect_exfil(&opts, None, None).unwrap();
    assert!(result.manifest.stats.truncated);
    assert_eq!(result.manifest.stats.collected, 1);

    // Existing non-empty output is never silently overwritten.
    let again = collect_exfil(&opts, None, None);
    assert!(again.is_err());
}

//! End-to-end regressions driven through the `keyhound` binary only.
//! All credentials are synthetic and assembled at runtime.

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

fn ghp() -> String {
    format!("{}{}", "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ")
}
fn ghp2() -> String {
    format!("{}{}", "ghp_", "8zA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1vW")
}

/// Runs keyhound in `cwd`, isolated from the developer's git configuration.
fn kh(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_keyhound"))
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env_remove("KEYHOUND_FINGERPRINT_KEY")
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn json(cwd: &Path, args: &[&str]) -> Value {
    let o = kh(cwd, &[args, &["-f", "json"]].concat());
    serde_json::from_slice(&o.stdout)
        .unwrap_or_else(|e| panic!("{args:?}: {e}\n{}\n{}", stdout(&o), stderr(&o)))
}

fn rules(v: &Value) -> Vec<String> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect()
}

fn write(dir: &Path, name: &str, body: &str) {
    let p = dir.join(name);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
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
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .expect("git must be installed");
    assert!(out.status.success(), "git {args:?}: {}", stderr(&out));
    out
}

fn repo() -> TempDir {
    let d = TempDir::new().unwrap();
    git(d.path(), &["init", "-q", "-b", "main"]);
    d
}

fn commit_all(dir: &Path, msg: &str) {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", msg]);
}

// --------------------------------------------------------------------------
// Coverage: never call something clean that was not looked at
// --------------------------------------------------------------------------

fn big_text(extra: &str) -> String {
    format!("{}{extra}", "lorem ipsum dolor sit amet\n".repeat(100_000))
}

#[test]
fn oversized_text_files_are_reported_as_not_scanned() {
    let d = TempDir::new().unwrap();
    write(d.path(), "ok.txt", "fine\n");
    write(d.path(), "dump.sql", &big_text(&format!("GH={}\n", ghp())));
    let mut bin = vec![0u8; 3_000_000];
    bin[0] = 1;
    fs::write(d.path().join("blob.dat"), bin).unwrap();

    let v = json(d.path(), &["scan", "."]);
    let un = v["stats"]["unscanned"].as_array().expect("unscanned list");
    assert_eq!(un.len(), 1, "{un:?}"); // the binary is a normal skip
    assert_eq!(un[0]["path"], "dump.sql");

    let text = stdout(&kh(d.path(), &["scan", "."]));
    assert!(
        text.contains("dump.sql") && text.contains("--max-file-size"),
        "{text}"
    );
    // ... and it is found once the limit allows it.
    let v = json(d.path(), &["scan", ".", "--max-file-size", "9000000"]);
    assert_eq!(rules(&v), ["github-pat"]);
}

#[test]
fn scan_without_a_path_defaults_to_the_current_directory() {
    // Piped (non-terminal) runs never prompt: they keep scanning `.`.
    let d = TempDir::new().unwrap();
    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    let v = json(d.path(), &["scan"]);
    assert_eq!(rules(&v), ["github-pat"]);
    assert_eq!(v["findings"][0]["path"], "a.env");
}

#[cfg(unix)]
#[test]
fn unreadable_files_are_reported_as_not_scanned() {
    use std::os::unix::fs::PermissionsExt;
    let d = TempDir::new().unwrap();
    write(d.path(), "a.env", "x=1\n");
    write(d.path(), "ok.txt", "fine\n");
    let p = d.path().join("a.env");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&p).is_ok() {
        return; // running as root
    }
    let v = json(d.path(), &["scan", "."]);
    assert_eq!(v["stats"]["unscanned"][0]["path"], "a.env", "{v}");
    assert_eq!(v["stats"]["unscanned"][0]["reason"], "permission denied");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn large_extensionless_mailboxes_are_streamed() {
    let d = TempDir::new().unwrap();
    let body = format!(
        "From a@b Mon Jan  1 00:00:00 2024\nFrom: a@b.io\nSubject: one\n\nkey {}\n\n{}",
        ghp(),
        big_text("")
    );
    write(d.path(), "Inbox", &body);
    let v = json(d.path(), &["scan", "."]);
    assert_eq!(rules(&v), ["github-pat"]);
}

// --------------------------------------------------------------------------
// Baselines and configuration
// --------------------------------------------------------------------------

#[test]
fn baselined_mail_finding_does_not_come_back_as_its_decoded_copy() {
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        "m.eml",
        &format!(
            "From: a@b.io\nSubject: x\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\ntoken {}\n",
            ghp()
        ),
    );
    assert_eq!(rules(&json(d.path(), &["scan", "."])).len(), 1);
    assert!(kh(d.path(), &["scan", ".", "--save-baseline"])
        .status
        .success());
    let v = json(d.path(), &["scan", "."]);
    assert!(rules(&v).is_empty(), "{v}");
}

#[test]
fn one_baseline_covers_root_subdir_file_and_git_scans() {
    let d = repo();
    write(d.path(), "src/a.env", &format!("GH={}\n", ghp()));
    assert!(kh(d.path(), &["scan", ".", "--save-baseline"])
        .status
        .success());
    git(d.path(), &["add", "-A"]);

    let abs = d.path().join("src/a.env");
    let abs = abs.to_str().unwrap();
    for args in [
        &["scan", "."][..],
        &["scan", "src"],
        &["scan", "src/"],
        &["scan", "./src/a.env"],
        &["scan", abs],
        &["git", ".", "--staged"],
        &["git", "src", "--staged"],
    ] {
        let v = json(d.path(), args);
        assert!(rules(&v).is_empty(), "{args:?} ignored the baseline: {v}");
    }
    // From inside the subdirectory too.
    assert!(rules(&json(&d.path().join("src"), &["scan", "."])).is_empty());
    // The displayed path is unchanged: relative to what was asked for.
    let v = json(d.path(), &["scan", "src", "--no-baseline"]);
    assert_eq!(v["findings"][0]["path"], "a.env");
}

#[test]
fn baseline_saved_from_a_subdirectory_goes_to_the_project_root() {
    let d = repo();
    write(d.path(), "src/a.env", &format!("GH={}\n", ghp()));
    assert!(kh(d.path(), &["scan", "src", "--save-baseline"])
        .status
        .success());
    assert!(d.path().join("keyhound-baseline.json").is_file());
    assert!(!d.path().join("src/keyhound-baseline.json").exists());
    assert!(rules(&json(d.path(), &["scan", "."])).is_empty());
}

#[test]
fn baselines_written_by_older_versions_for_a_subdirectory_still_apply() {
    // v0.1.0 hashed the path relative to the scanned directory.
    let d = repo();
    write(d.path(), "src/a.env", &format!("GH={}\n", ghp()));
    let plain = TempDir::new().unwrap(); // not a repo: no remapping
    write(plain.path(), "a.env", &format!("GH={}\n", ghp()));
    assert!(kh(plain.path(), &["scan", ".", "--save-baseline"])
        .status
        .success());
    let old = plain.path().join("keyhound-baseline.json");
    let v = json(d.path(), &["scan", "src", "-b", old.to_str().unwrap()]);
    assert!(rules(&v).is_empty(), "{v}");
}

#[test]
fn project_config_applies_to_subdirectory_scans() {
    let d = repo();
    write(
        d.path(),
        "src/app.txt",
        "t = ACME_9xK2mP7qR4tV8wZ1bN5cD3fG\n",
    );
    write(d.path(), "tests/fixtures/k.env", &format!("GH={}\n", ghp()));
    write(
        d.path(),
        "keyhound.toml",
        "[[rules]]\nid = \"acme\"\ndescription = \"x\"\nseverity = \"high\"\npattern = '\\b(ACME_[A-Za-z0-9]{24})\\b'\nsecret_group = 1\n[allowlist]\npaths = ['^tests/fixtures/']\n",
    );
    assert_eq!(rules(&json(d.path(), &["scan", "src"])), ["acme"]);
    assert!(rules(&json(d.path(), &["scan", "tests"])).is_empty());
    // `rules` shows what a scan would actually use.
    assert!(stdout(&kh(d.path(), &["rules"])).contains("acme"));
    assert!(!stdout(&kh(d.path(), &["rules", "--no-config"])).contains("acme"));
}

#[test]
fn unknown_config_keys_are_called_out() {
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        "keyhound.toml",
        "[allow_list]\npaths = ['x']\n[[rules]]\nid='a'\ndescription='a'\nseverity='low'\npattern='zzz'\nentropy=3.0\n",
    );
    let o = kh(d.path(), &["scan", "."]);
    assert!(o.status.success());
    let err = stderr(&o);
    assert!(
        err.contains("allow_list") && err.contains("entropy"),
        "{err}"
    );
}

#[test]
fn saving_into_a_report_used_as_baseline_keeps_the_report() {
    let d = TempDir::new().unwrap();
    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    assert!(
        kh(d.path(), &["scan", ".", "-f", "json", "-o", "report.json"])
            .status
            .success()
    );
    write(d.path(), "b.env", &format!("GH={}\n", ghp2()));
    assert!(kh(
        d.path(),
        &["scan", ".", "-b", "report.json", "--save-baseline"]
    )
    .status
    .success());
    let raw: Value =
        serde_json::from_str(&fs::read_to_string(d.path().join("report.json")).unwrap()).unwrap();
    assert_eq!(raw["findings"].as_array().map(Vec::len), Some(1), "{raw}");
    assert!(rules(&json(d.path(), &["scan", ".", "-b", "report.json"])).is_empty());
}

#[test]
fn a_corrupt_baseline_is_never_overwritten() {
    let d = TempDir::new().unwrap();
    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    let broken = "{\"fingerprints\":[\"keepme\"]\n<<<<<<< HEAD\n";
    write(d.path(), "keyhound-baseline.json", broken);
    let o = kh(d.path(), &["scan", ".", "--no-baseline", "--save-baseline"]);
    assert!(!o.status.success());
    assert_eq!(
        fs::read_to_string(d.path().join("keyhound-baseline.json")).unwrap(),
        broken
    );
}

#[test]
fn git_counts_each_baselined_secret_once() {
    let d = repo();
    for i in 0..4 {
        let body = if i % 2 == 0 {
            format!("GH={}\n", ghp())
        } else {
            "x\n".into()
        };
        write(d.path(), "a", &body);
        commit_all(d.path(), &format!("c{i}"));
    }
    assert!(kh(d.path(), &["git", ".", "--save-baseline"])
        .status
        .success());
    let v = json(d.path(), &["git", "."]);
    assert_eq!(v["stats"]["baselined_count"], 1, "{v}");
}

#[test]
fn git_keeps_distinct_pii_values_apart() {
    let d = repo();
    write(
        d.path(),
        "c.txt",
        "a: 4532-0151-1283-0366\nb: 4916-3385-1018-0366\n", // same last four digits
    );
    commit_all(d.path(), "cards");
    let scan = rules(&json(d.path(), &["scan", ".", "--pii"])).len();
    assert_eq!(scan, 2);
    assert_eq!(rules(&json(d.path(), &["git", ".", "--pii"])).len(), scan);
}

// --------------------------------------------------------------------------
// Git: user and repo configuration must not hide secrets
// --------------------------------------------------------------------------

#[test]
fn root_commit_is_scanned_even_with_log_show_root_false() {
    let d = repo();
    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    commit_all(d.path(), "root");
    git(d.path(), &["config", "log.showRoot", "false"]);
    assert_eq!(rules(&json(d.path(), &["git", "."])), ["github-pat"]);
}

#[test]
fn gitattributes_cannot_hide_files_from_git_scans() {
    let d = repo();
    write(d.path(), ".gitattributes", "*.env -diff\n*.pem binary\n");
    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    write(
        d.path(),
        "k.pem",
        &format!("-----BEGIN RSA {} KEY-----\nabc\n", "PRIVATE"),
    );
    git(d.path(), &["add", "-A"]);
    assert_eq!(rules(&json(d.path(), &["git", ".", "--staged"])).len(), 2);
    commit_all(d.path(), "c");
    assert_eq!(rules(&json(d.path(), &["git", "."])).len(), 2);
    // Above the threshold the parallel `diff-tree` workers are used instead.
    for i in 0..70 {
        git(
            d.path(),
            &["commit", "-q", "--allow-empty", "-m", &format!("e{i}")],
        );
    }
    assert_eq!(rules(&json(d.path(), &["git", "."])).len(), 2);
}

#[test]
fn diff_relative_config_does_not_narrow_a_subdirectory_scan() {
    let d = repo();
    write(d.path(), "sub/x", "x\n");
    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    git(d.path(), &["config", "diff.relative", "true"]);
    git(d.path(), &["add", "-A"]);
    let sub = d.path().join("sub");
    assert_eq!(
        rules(&json(&sub, &["git", ".", "--staged"])),
        ["github-pat"]
    );
    commit_all(d.path(), "c");
    assert_eq!(rules(&json(&sub, &["git", "."])), ["github-pat"]);
}

#[test]
fn inter_hunk_context_config_does_not_shift_line_numbers() {
    let d = repo();
    let lines: Vec<String> = (1..=20).map(|i| format!("l{i}")).collect();
    write(d.path(), "a", &(lines.join("\n") + "\n"));
    commit_all(d.path(), "c");
    git(d.path(), &["config", "diff.interHunkContext", "10"]);
    let mut changed = lines.clone();
    changed[2] = "x3".into();
    changed[8] = format!("GH={}", ghp());
    write(d.path(), "a", &(changed.join("\n") + "\n"));
    git(d.path(), &["add", "-A"]);
    let v = json(d.path(), &["git", ".", "--staged"]);
    assert_eq!(v["findings"][0]["line"], 9, "{v}");
}

#[test]
fn rev_that_is_also_a_file_name_is_not_ambiguous() {
    let d = repo();
    write(d.path(), "main", "x\n");
    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    commit_all(d.path(), "c");
    assert_eq!(
        rules(&json(d.path(), &["git", ".", "--rev", "main"])),
        ["github-pat"]
    );
}

#[test]
fn a_repository_without_commits_is_clean_not_an_error() {
    let d = repo();
    let o = kh(d.path(), &["git", "."]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("no commits yet"), "{}", stderr(&o));
    // A bad --rev is still an error.
    assert!(!kh(d.path(), &["git", ".", "--rev", "nope"])
        .status
        .success());
}

// --------------------------------------------------------------------------
// Pre-commit hook and command line
// --------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn hook_works_when_keyhound_is_not_on_path() {
    let d = repo();
    git(d.path(), &["config", "core.hooksPath", ".git/hooks"]);
    let o = kh(d.path(), &["hook", "install"]);
    assert!(o.status.success(), "{}", stderr(&o));

    let run = || {
        Command::new(d.path().join(".git/hooks/pre-commit"))
            .current_dir(d.path())
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap()
    };
    write(d.path(), "ok.txt", "fine\n");
    git(d.path(), &["add", "-A"]);
    let clean = run();
    assert!(clean.status.success(), "{}", stderr(&clean));

    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    git(d.path(), &["add", "-A"]);
    let blocked = run();
    assert_eq!(blocked.status.code(), Some(1));
    // The developer is told how to get unstuck.
    let err = stderr(&blocked);
    assert!(
        err.contains("git . --staged -i") && err.contains("keyhound:ignore"),
        "{err}"
    );
}

#[test]
fn fail_hint_does_not_pollute_machine_readable_output() {
    let d = TempDir::new().unwrap();
    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    let o = kh(d.path(), &["scan", ".", "-f", "json", "--fail-on-findings"]);
    assert_eq!(o.status.code(), Some(1));
    serde_json::from_slice::<Value>(&o.stdout).unwrap();
    assert!(stderr(&o).is_empty(), "{}", stderr(&o));
}

#[test]
fn writing_a_report_to_a_file_says_so() {
    let d = TempDir::new().unwrap();
    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    let o = kh(d.path(), &["scan", ".", "-f", "json", "-o", "r.json"]);
    assert!(stdout(&o).is_empty());
    let err = stderr(&o);
    assert!(err.contains("1 finding") && err.contains("r.json"), "{err}");
}

fn everything_dir() -> TempDir {
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        "a.env",
        &format!("GH={} # bob@acme-corp.com\n", ghp()),
    );
    write(
        d.path(),
        "c.txt",
        "card=4532-0151-1283-0366 ssn=412-89-3421\n",
    );
    write(
        d.path(),
        "seed.txt",
        "legal winner thank year wave sausage worth useful legal winner thank yellow\n",
    );
    write(
        d.path(),
        "pw.csv",
        "name,url,username,password\nbank,https://b.test,jane@acme-corp.com,hunter2pass\n",
    );
    d
}

fn everything_values() -> Vec<String> {
    let mut v: Vec<String> = [
        "bob@acme-corp.com",
        "4532-0151-1283-0366",
        "412-89-3421",
        "legal winner thank year wave sausage",
        "jane@acme-corp.com",
        "hunter2pass",
    ]
    .map(String::from)
    .to_vec();
    v.push(ghp());
    v
}

#[test]
fn values_are_shown_in_plaintext_by_default() {
    let d = everything_dir();
    for fmt in ["pretty", "json", "ndjson"] {
        for extra in [&[][..], &["--no-redact"]] {
            let out = stdout(&kh(
                d.path(),
                &[&["scan", ".", "--pii", "-f", fmt], extra].concat(),
            ));
            for v in everything_values() {
                assert!(out.contains(&v), "{fmt} {extra:?}: {v} not shown in {out}");
            }
        }
    }
}

#[test]
fn redact_hides_every_value() {
    let d = everything_dir();
    for fmt in ["pretty", "json", "ndjson", "sarif"] {
        let out = stdout(&kh(
            d.path(),
            &["scan", ".", "--pii", "--redact", "-f", fmt],
        ));
        assert!(
            out.contains("github-pat") && out.contains("us-ssn"),
            "{fmt}: {out}"
        );
        for v in everything_values() {
            assert!(!out.contains(&v), "{fmt}: {v} shown in {out}");
        }
    }
}

#[test]
fn sarif_is_made_for_upload_and_never_carries_plaintext() {
    let d = everything_dir();
    let out = stdout(&kh(d.path(), &["scan", ".", "--pii", "-f", "sarif"]));
    assert!(
        out.contains("github-pat") && out.contains("us-ssn"),
        "{out}"
    );
    for v in everything_values() {
        assert!(!out.contains(&v), "{v} in {out}");
    }
}

#[cfg(unix)]
#[test]
fn plaintext_report_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let d = everything_dir();
    kh(d.path(), &["scan", ".", "-f", "json", "-o", "r.json"]);
    let mode = fs::metadata(d.path().join("r.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn contradictory_flags_are_rejected_instead_of_ignored() {
    let d = repo();
    for args in [
        &["git", ".", "--staged", "--rev", "main"][..],
        &["git", ".", "--staged", "--since", "1 day ago"],
        &["git", ".", "--staged", "-n", "5"],
        &["git", ".", "--staged", "--all"],
        &["scan", ".", "--redact", "--no-redact"],
        &["scan", ".", "-i", "-o", "x.json"],
        &["scan", ".", "-i", "--save-baseline"],
        &["scan", ".", "--baseline", "x.json", "--no-baseline"],
        &["scan", ".", "--config", "x.toml", "--no-config"],
    ] {
        let o = kh(d.path(), args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(
            stderr(&o).contains("cannot be used with"),
            "{args:?}: {}",
            stderr(&o)
        );
    }
}

#[test]
fn locked_archive_entries_are_reported_as_not_scanned() {
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    let d = TempDir::new().unwrap();
    let mut buf = Vec::new();
    {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
        z.start_file("prod.env", SimpleFileOptions::default())
            .unwrap();
        z.write_all(format!("GH={}\n", ghp()).as_bytes()).unwrap();
        z.finish().unwrap();
    }
    // Set the "encrypted" flag bit in the local and central headers.
    for (sig, off) in [(b"PK\x03\x04", 6), (b"PK\x01\x02", 8)] {
        let at = buf.windows(4).position(|w| w == sig).unwrap();
        buf[at + off] |= 1;
    }
    fs::write(d.path().join("backup.zip"), buf).unwrap();
    let v = json(d.path(), &["scan", ".", "-a"]);
    let un = &v["stats"]["unscanned"];
    assert_eq!(un[0]["path"], "backup.zip::prod.env", "{v}");
}

#[test]
fn machine_formats_warn_about_unscanned_content_on_stderr() {
    let d = TempDir::new().unwrap();
    write(d.path(), "dump.sql", &big_text(""));
    for fmt in ["json", "ndjson", "sarif"] {
        let o = kh(d.path(), &["scan", ".", "-f", fmt]);
        assert!(
            stderr(&o).contains("1 file not scanned"),
            "{fmt}: {}",
            stderr(&o)
        );
    }
}

#[test]
fn path_allowlist_prefix_is_not_applied_to_names_inside_archives() {
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    let d = repo();
    write(
        d.path(),
        "keyhound.toml",
        "[allowlist]\npaths = ['^dist/package/']\n",
    );
    fs::create_dir_all(d.path().join("dist")).unwrap();
    let f = fs::File::create(d.path().join("dist/x.zip")).unwrap();
    let mut z = zip::ZipWriter::new(f);
    z.start_file("package/prod.env", SimpleFileOptions::default())
        .unwrap();
    z.write_all(format!("GH={}\n", ghp()).as_bytes()).unwrap();
    z.finish().unwrap();
    assert_eq!(rules(&json(d.path(), &["scan", ".", "-a"])), ["github-pat"]);
    assert_eq!(
        rules(&json(d.path(), &["scan", "dist", "-a"])),
        ["github-pat"]
    );
}

// --------------------------------------------------------------------------
// Second review
// --------------------------------------------------------------------------

#[test]
fn a_clean_verdict_says_what_was_suppressed() {
    // A repository can hide findings with its own config or markers; that must show.
    let d = TempDir::new().unwrap();
    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    write(
        d.path(),
        "keyhound.toml",
        "[allowlist]\npaths = ['a\\.env$']\n",
    );
    let out = stdout(&kh(d.path(), &["scan", "."]));
    assert!(
        out.contains("clean") && out.contains("1 allowlisted"),
        "{out}"
    );

    write(
        d.path(),
        "keyhound.toml",
        "[allowlist]\nsecrets = ['^ghp_']\n",
    );
    let out = stdout(&kh(d.path(), &["scan", "."]));
    assert!(out.contains("1 allowlisted"), "{out}");

    fs::remove_file(d.path().join("keyhound.toml")).unwrap();
    write(
        d.path(),
        "a.env",
        &format!("GH={0} # keyhound:ignore\nG2={0}\n", ghp()),
    );
    let v = json(d.path(), &["scan", "."]);
    assert_eq!(rules(&v).len(), 1);
    assert_eq!(v["stats"]["suppressed_count"], 1, "{v}");
    write(
        d.path(),
        "a.env",
        &format!("GH={} # keyhound:ignore\n", ghp()),
    );
    let out = stdout(&kh(d.path(), &["scan", "."]));
    assert!(
        out.contains("clean") && out.contains("1 suppressed inline"),
        "{out}"
    );
}

#[cfg(unix)]
#[test]
fn closed_output_streams_never_change_the_verdict() {
    let d = TempDir::new().unwrap();
    let many: String = (0..3000)
        .map(|i| format!("k{i}={} t={}\n", "AKIA9X7K2M4P8Q1R3T5V", ghp()))
        .collect();
    write(d.path(), "f", &many);
    let bin = env!("CARGO_BIN_EXE_keyhound");
    for (what, script) in [
        ("stdout closes early", "\"$0\" scan . --fail-on-findings 2>/dev/null | head -1 >/dev/null; exit ${PIPESTATUS[0]}"),
        ("json stdout closes early", "\"$0\" scan . --fail-on-findings -f json 2>/dev/null | head -1 >/dev/null; exit ${PIPESTATUS[0]}"),
        ("stderr closes early", "\"$0\" scan . --fail-on-findings 2> >(exec 0<&-; exit 0) >/dev/null; exit $?"),
        ("stderr is closed", "\"$0\" scan . --fail-on-findings >/dev/null 2>&-; exit $?"),
    ] {
        for _ in 0..3 {
            let st = Command::new("bash").args(["-c", script, bin]).current_dir(d.path()).status().unwrap();
            assert_eq!(st.code(), Some(1), "{what}");
        }
    }
    // Without a gate a closed pipe is simply the end of the output.
    let o = Command::new("bash")
        .args([
            "-c",
            "\"$0\" scan . -f json | head -1 >/dev/null; exit ${PIPESTATUS[0]}",
            bin,
        ])
        .current_dir(d.path())
        .output()
        .unwrap();
    assert_eq!((o.status.code(), stderr(&o).as_str()), (Some(0), ""));
}

#[test]
fn writing_a_report_over_the_active_baseline_is_refused() {
    let d = TempDir::new().unwrap();
    write(d.path(), "a", &format!("GH={}\n", ghp()));
    assert!(kh(d.path(), &["scan", ".", "--save-baseline"])
        .status
        .success());
    let before = fs::read_to_string(d.path().join("keyhound-baseline.json")).unwrap();
    write(d.path(), "b", &format!("GH={}\n", ghp2()));
    for args in [
        &["scan", ".", "-f", "json", "-o", "keyhound-baseline.json"][..],
        &[
            "scan",
            ".",
            "-f",
            "json",
            "-o",
            "./keyhound-baseline.json",
            "-b",
            "keyhound-baseline.json",
        ],
    ] {
        let o = kh(d.path(), args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(stderr(&o).contains("--save-baseline"), "{}", stderr(&o));
    }
    assert_eq!(
        fs::read_to_string(d.path().join("keyhound-baseline.json")).unwrap(),
        before
    );
    // Replacing it on purpose, from a full scan, still works.
    assert!(kh(
        d.path(),
        &[
            "scan",
            ".",
            "--no-baseline",
            "-f",
            "json",
            "-o",
            "keyhound-baseline.json"
        ]
    )
    .status
    .success());
}

#[test]
fn keyhounds_own_plaintext_report_is_not_scanned_as_source() {
    let d = repo();
    write(d.path(), "a", &format!("GH={}\n", ghp()));
    for (name, fmt) in [("report.json", "json"), ("report.ndjson", "ndjson")] {
        assert!(kh(d.path(), &["scan", ".", "-f", fmt, "-o", name])
            .status
            .success());
        let v = json(d.path(), &["scan", "."]);
        assert_eq!(rules(&v).len(), 1, "{fmt}: {v}");
        assert_eq!(
            v["stats"]["unscanned"][0]["path"], name,
            "it is named, not silently skipped"
        );
        // Asked for by name, or about to be committed, it is scanned like anything else.
        assert!(!rules(&json(d.path(), &["scan", name])).is_empty());
        git(d.path(), &["add", name]);
        assert!(!rules(&json(d.path(), &["git", ".", "--staged"])).is_empty());
        git(d.path(), &["rm", "-q", "--cached", name]);
        fs::remove_file(d.path().join(name)).unwrap();
    }
    // A redacted report holds nothing to find.
    assert!(kh(
        d.path(),
        &["scan", ".", "--redact", "-f", "json", "-o", "r.json"]
    )
    .status
    .success());
    let v = json(d.path(), &["scan", "."]);
    assert_eq!(rules(&v).len(), 1);
    assert!(v["stats"]["unscanned"].is_null(), "{v}");
}

#[test]
fn errors_and_warnings_cannot_carry_terminal_escapes() {
    let d = TempDir::new().unwrap();
    write(d.path(), "keyhound.toml", "bad = \u{1b}]0;pwned\u{7}[[[\n");
    let o = kh(d.path(), &["scan", "."]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        !stderr(&o).chars().any(|c| c.is_control() && c != '\n'),
        "{:?}",
        stderr(&o)
    );
    assert!(
        stderr(&o).lines().count() > 2,
        "still readable: {}",
        stderr(&o)
    );

    write(d.path(), "keyhound.toml", "\"x\\u001b[31m\" = 1\n[[rules]]\nid='a'\ndescription=\"d\\u001b[31m\"\nseverity='low'\npattern='zzz'\n");
    let o = kh(d.path(), &["scan", "."]);
    assert!(
        !stderr(&o).chars().any(|c| c.is_control() && c != '\n'),
        "{:?}",
        stderr(&o)
    );
    let o = kh(d.path(), &["rules"]);
    assert!(
        !stdout(&o).chars().any(|c| c.is_control() && c != '\n'),
        "{:?}",
        stdout(&o)
    );
}

#[cfg(unix)]
#[test]
fn a_hook_with_local_changes_is_left_alone() {
    let d = repo();
    git(d.path(), &["config", "core.hooksPath", ".git/hooks"]);
    assert!(kh(d.path(), &["hook", "install"]).status.success());
    let hook = d.path().join(".git/hooks/pre-commit");
    let mine = format!("{}npm test\n", fs::read_to_string(&hook).unwrap());
    fs::write(&hook, &mine).unwrap();
    for cmd in ["install", "uninstall"] {
        let o = kh(d.path(), &["hook", cmd]);
        assert_eq!(o.status.code(), Some(2), "{cmd}");
        assert!(stderr(&o).contains("--force"), "{}", stderr(&o));
        assert_eq!(fs::read_to_string(&hook).unwrap(), mine);
    }
    let status = stdout(&kh(d.path(), &["hook", "status"]));
    assert!(status.contains("modified"), "{status}");
    assert!(kh(d.path(), &["hook", "uninstall", "--force"])
        .status
        .success());
    // An untouched hook, including the one older versions wrote, is managed as before.
    for body in [None, Some("#!/bin/sh\n# keyhound-managed pre-commit hook\nexec keyhound git . --staged --pii --fail-on-findings\n")] {
        match body {
            Some(b) => fs::write(&hook, b).unwrap(),
            None => assert!(kh(d.path(), &["hook", "install", "--pii"]).status.success()),
        }
        assert!(kh(d.path(), &["hook", "install"]).status.success());
        assert!(kh(d.path(), &["hook", "uninstall"]).status.success());
        assert!(!hook.exists());
    }
}

#[test]
fn sizes_accept_units() {
    let d = TempDir::new().unwrap();
    write(d.path(), "dump.sql", &big_text(&format!("GH={}\n", ghp())));
    for size in ["10M", "10MB", "10mib", "10240K", "1G", "10485760"] {
        let v = json(d.path(), &["scan", ".", "--max-file-size", size]);
        assert_eq!(rules(&v), ["github-pat"], "{size}");
    }
    for size in ["", "M", "-1", "10X", "1.5.2M"] {
        assert_eq!(
            kh(d.path(), &["scan", ".", &format!("--max-file-size={size}")])
                .status
                .code(),
            Some(2),
            "{size}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_target_that_is_no_regular_file_says_so() {
    let d = TempDir::new().unwrap();
    let fifo = d.path().join("pipe");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let o = kh(d.path(), &["scan", "pipe"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("not a regular file"), "{}", stderr(&o));
    assert!(stderr(&kh(d.path(), &["scan", "nope"])).contains("does not exist"));
}

// --------------------------------------------------------------------------
// Second review: git
// --------------------------------------------------------------------------

#[test]
fn secrets_in_commit_messages_are_found() {
    let d = repo();
    write(d.path(), "f", "x\n");
    git(d.path(), &["add", "-A"]);
    let msg = format!(
        "subject line\n\nbody with {}\ndiff --git a/x b/x\n+++ b/evil\n@@ -1 +1 @@\n+{}\n",
        ghp(),
        ghp2()
    );
    git(d.path(), &["commit", "-q", "-m", &msg]);
    let check = |n: usize| {
        let v = json(d.path(), &["git", "."]);
        assert_eq!(rules(&v).len(), 2, "{v}");
        let f = &v["findings"][0];
        assert_eq!(f["path"], "(commit message)", "{v}");
        assert_eq!(f["line"], 3, "{v}");
        assert_eq!(v["stats"]["commits_scanned"], n);
        assert_eq!(
            v["stats"]["files_scanned"], 1,
            "a message is not a file: {v}"
        );
    };
    check(1);
    for i in 0..70 {
        git(
            d.path(),
            &["commit", "-q", "--allow-empty", "-m", &format!("e{i}")],
        );
    }
    check(71); // parallel workers
}

#[test]
fn commit_trailers_are_not_pii_findings() {
    let d = repo();
    write(d.path(), "f", "x\n");
    git(d.path(), &["add", "-A"]);
    git(d.path(), &["commit", "-q", "-m", "s\n\nmail bob@corp-mail.com\n\nSigned-off-by: Al Ice <al.ice@corp-mail.com>\nCo-authored-by: Z <z.z@corp-mail.com>"]);
    let v = json(d.path(), &["git", ".", "--pii"]);
    let found: Vec<_> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["secret"].as_str().unwrap())
        .collect();
    assert_eq!(found, ["bob@corp-mail.com"]);
}

#[test]
fn redacted_output_hides_secrets_in_commit_subjects() {
    let d = repo();
    write(d.path(), "f", &format!("k={}\n", ghp2()));
    git(d.path(), &["add", "-A"]);
    git(
        d.path(),
        &["commit", "-q", "-m", &format!("add {} and more", ghp())],
    );
    for args in [
        &["git", ".", "--redact"][..],
        &["git", ".", "--redact", "-f", "json"],
        &["git", ".", "-f", "sarif"],
    ] {
        let out = stdout(&kh(d.path(), args));
        assert!(
            out.contains("github-pat") && out.contains("and more"),
            "{args:?}: {out}"
        );
        assert!(!out.contains(&ghp()), "{args:?}: {out}");
    }
    assert!(stdout(&kh(d.path(), &["git", "."])).contains(&ghp()));
}

#[test]
fn utf16_files_are_scanned_in_git_too() {
    let d = repo();
    let utf16: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain(
            format!("x\r\n$env:GH = \"{}\"\r\n", ghp())
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        )
        .collect();
    fs::write(d.path().join("with space and more.ps1"), &utf16).unwrap();
    fs::write(d.path().join("blob.bin"), [0u8, 1, 2, 3].repeat(64)).unwrap();
    git(d.path(), &["add", "-A"]);
    let staged = json(d.path(), &["git", ".", "--staged"]);
    assert_eq!(rules(&staged), ["github-pat"], "{staged}");
    assert_eq!(staged["findings"][0]["path"], "with space and more.ps1");
    assert_eq!(staged["findings"][0]["line"], 2);
    git(d.path(), &["commit", "-q", "-m", "c"]);
    git(d.path(), &["rm", "-q", "with space and more.ps1"]);
    git(d.path(), &["commit", "-q", "-m", "gone"]);
    let check = || {
        let v = json(d.path(), &["git", "."]);
        assert_eq!(rules(&v), ["github-pat"], "{v}");
        assert_eq!(v["findings"][0]["commit"]["subject"], "c");
    };
    check();
    for i in 0..70 {
        git(
            d.path(),
            &["commit", "-q", "--allow-empty", "-m", &format!("e{i}")],
        );
    }
    check();
}

#[test]
fn git_flush_in_the_environment_cannot_hang_a_scan() {
    let d = repo();
    for i in 0..70 {
        git(
            d.path(),
            &["commit", "-q", "--allow-empty", "-m", &format!("e{i}")],
        );
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_keyhound"))
        .args(["git", ".", "-f", "json"])
        .current_dir(d.path())
        .env("GIT_FLUSH", "0")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let t = std::time::Instant::now();
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            assert!(st.success());
            return;
        }
        if t.elapsed().as_secs() > 20 {
            child.kill().unwrap();
            panic!("hung");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn a_secret_spanning_lines_is_found_wherever_the_diff_is_split() {
    // Added lines are scanned in batches of --max-file-size (2 MiB).
    let words = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let limit = 2 * 1024 * 1024;
    for before in [10usize, 40, 70] {
        let d = repo();
        let filler = format!("{}\n", "f".repeat(63));
        let target = limit - before;
        let mut body = filler.repeat(target / 64);
        body.push_str(&format!("{}\n", "g".repeat(target - body.len() - 1)));
        assert_eq!(body.len(), target);
        body.push_str(&words.replace(' ', "\n"));
        body.push('\n');
        body.push_str(&filler.repeat(1000));
        write(d.path(), "big", &body);
        git(d.path(), &["add", "-A"]);
        let v = json(d.path(), &["git", ".", "--staged"]);
        assert_eq!(
            rules(&v),
            ["crypto-seed-phrase"],
            "split {before} bytes in: {v}"
        );
        assert_eq!(v["findings"][0]["line"], body[..target].lines().count() + 1);
    }
}

// --------------------------------------------------------------------------
// Second review: archives and mail
// --------------------------------------------------------------------------

#[test]
fn broken_archives_are_never_reported_clean() {
    let d = TempDir::new().unwrap();
    let junk: Vec<u8> = (0..4000u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    for name in ["a.tar.gz", "b.tar", "c.zip"] {
        fs::write(d.path().join(name), &junk).unwrap();
    }
    let v = json(d.path(), &["scan", ".", "-a"]);
    let mut paths: Vec<_> = v["stats"]["unscanned"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["path"].as_str().unwrap())
        .collect();
    paths.sort();
    assert_eq!(paths, ["a.tar.gz", "b.tar", "c.zip"], "{v}");
    assert_eq!(v["stats"]["archives_scanned"], 0, "{v}");
}

#[test]
fn a_truncated_archive_says_the_rest_was_not_read() {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;
    let d = TempDir::new().unwrap();
    let mut tar = tar::Builder::new(Vec::new());
    let mut add = |name: &str, data: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, name, data).unwrap();
    };
    add("first.env", format!("GH={}\n", ghp()).as_bytes());
    let noise: String = (0..20_000u64)
        .map(|i| format!("{:x}\n", i.wrapping_mul(0x9E3779B97F4A7C15)))
        .collect();
    add("noise.txt", noise.as_bytes());
    add("last.env", format!("GH={}\n", ghp2()).as_bytes());
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar.into_inner().unwrap()).unwrap();
    let full = gz.finish().unwrap();
    fs::write(d.path().join("cut.tgz"), &full[..full.len() / 2]).unwrap();
    let v = json(d.path(), &["scan", ".", "-a"]);
    assert_eq!(rules(&v), ["github-pat"], "what could be read was: {v}");
    let un = v["stats"]["unscanned"].as_array().unwrap();
    assert!(
        un.iter()
            .any(|u| u["path"] == "cut.tgz" && u["reason"].as_str().unwrap().contains("truncated")),
        "{v}"
    );
}

#[test]
fn a_value_visible_in_the_raw_mail_is_reported_once() {
    let d = TempDir::new().unwrap();
    let mail = |body: &str| {
        format!(
        "From: a@b.io\nSubject: one\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary*0=\"B\"; boundary*1=\"C\"\n\n--BC\nContent-Type: text/plain\nContent-Disposition: attachment; filename=\"prod.env\"\nContent-Transfer-Encoding: quoted-printable\n\n{body}\n--BC--\n"
    )
    };
    write(d.path(), "a.eml", &mail(&format!("token {}", ghp())));
    let v = json(d.path(), &["scan", "."]);
    assert_eq!(rules(&v), ["github-pat"], "{v}");
    assert_eq!(
        (
            v["findings"][0]["path"].as_str(),
            v["findings"][0]["line"].as_u64()
        ),
        (Some("a.eml"), Some(11))
    );
    // Only decoding reveals it: reported from the decoded part.
    write(
        d.path(),
        "a.eml",
        &mail(&format!("k=3D{}=\n{}", &ghp()[..20], &ghp()[20..])),
    );
    let v = json(d.path(), &["scan", "."]);
    assert_eq!(rules(&v), ["github-pat"], "{v}");
    assert_eq!(v["findings"][0]["path"], "a.eml::prod.env");
}

#[test]
fn mail_that_could_not_be_read_completely_says_so() {
    let d = TempDir::new().unwrap();
    // Nested deeper than anything legitimate.
    let mut body = format!(
        "Content-Type: text/plain\nContent-Transfer-Encoding: base64\n\n{}\n",
        "R0g9Z2hw"
    );
    for i in 0..20 {
        body = format!(
            "Content-Type: multipart/mixed; boundary=\"b{i}\"\n\n--b{i}\n{body}\n--b{i}--\n"
        );
    }
    write(
        d.path(),
        "deep.eml",
        &format!("From: a@b.io\nSubject: x\n{body}"),
    );
    let v = json(d.path(), &["scan", "."]);
    assert!(
        v["stats"]["unscanned"][0]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("nested")),
        "{v}"
    );
}

#[cfg(unix)]
#[test]
fn a_mailbox_without_line_breaks_does_not_exhaust_memory() {
    use std::io::Write;
    let d = TempDir::new().unwrap();
    let mut f = fs::File::create(d.path().join("big.eml")).unwrap();
    f.write_all(b"From: a@b.io\nSubject: x\n\n").unwrap();
    f.set_len(6 * 1024 * 1024 * 1024).unwrap(); // sparse: 6 GB of NULs, no newline
    drop(f);
    let o = Command::new("bash")
        .args([
            "-c",
            "ulimit -v 4000000 2>/dev/null; \"$0\" scan . -f json --max-archive-size 8M",
            env!("CARGO_BIN_EXE_keyhound"),
        ])
        .current_dir(d.path())
        .output()
        .unwrap();
    let v: Value =
        serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e} {}", stderr(&o)));
    assert_eq!(
        v["stats"]["unscanned"].as_array().map(Vec::len),
        Some(1),
        "{v}"
    );
}

// --------------------------------------------------------------------------
// Third review
// --------------------------------------------------------------------------

#[test]
fn committed_files_are_scanned_even_when_gitignored() {
    // Git does not apply .gitignore to tracked files, so neither may a scan.
    let d = repo();
    write(d.path(), ".gitignore", "*.local\nsecret/\n");
    write(d.path(), "sub/app.local", &format!("GH={}\n", ghp()));
    write(d.path(), "secret/k é.txt", &format!("GH={}\n", ghp2()));
    write(d.path(), "untracked.local", "K=AKIA9X7K2M4P8Q1R3T5V\n");
    git(
        d.path(),
        &["add", "-f", "sub/app.local", "secret/k é.txt", ".gitignore"],
    );
    let paths = |cwd: &Path, args: &[&str]| -> Vec<String> {
        let v = json(cwd, args);
        let mut p: Vec<_> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["path"].as_str().unwrap().to_string())
            .collect();
        p.sort();
        p
    };
    assert_eq!(
        paths(d.path(), &["scan", "."]),
        ["secret/k é.txt", "sub/app.local"]
    );
    assert_eq!(paths(d.path(), &["scan", "sub"]), ["app.local"]);
    assert_eq!(
        paths(&d.path().join("sub"), &["scan", ".."]),
        ["secret/k é.txt", "sub/app.local"]
    );
    // Not twice, and nothing else changes.
    assert_eq!(
        paths(d.path(), &["scan", ".", "--include-ignored"]).len(),
        3
    );
    write(
        d.path(),
        "keyhound.toml",
        "[allowlist]\npaths = ['^secret/']\n",
    );
    assert_eq!(paths(d.path(), &["scan", "."]), ["sub/app.local"]);
    let v = json(d.path(), &["scan", ".", "--save-baseline"]);
    drop(v);
    assert!(
        paths(d.path(), &["scan", "."]).is_empty(),
        "baseline applies as usual"
    );
}

#[test]
fn an_ignored_env_file_is_pointed_out() {
    let d = repo();
    write(d.path(), ".gitignore", ".env*\n!.env.example\n");
    write(d.path(), ".env", &format!("GH={}\n", ghp()));
    write(d.path(), ".env.local", "X=1\n");
    write(d.path(), ".env.example", "GH=\n");
    let o = kh(d.path(), &["scan", "."]);
    let out = stdout(&o);
    assert!(out.contains("clean"), "{out}");
    assert!(
        out.contains(".env, .env.local") && out.contains("--include-ignored"),
        "{out}"
    );
    assert!(!out.contains(".env.example"), "{out}");
    for args in [
        &["scan", ".", "--include-ignored"][..],
        &["scan", ".env"],
        &["scan", ".", "--skip-hidden"],
    ] {
        assert!(
            !stdout(&kh(d.path(), args)).contains("--include-ignored"),
            "{args:?}"
        );
    }
    // Machine-readable output is untouched.
    let o = kh(d.path(), &["scan", ".", "-f", "json"]);
    serde_json::from_slice::<Value>(&o.stdout).unwrap();
    assert!(stderr(&o).is_empty(), "{}", stderr(&o));
}

#[test]
fn small_sizes_are_not_shown_as_zero_megabytes() {
    let d = TempDir::new().unwrap();
    write(d.path(), "a.txt", &"x y z\n".repeat(5000));
    let out = stdout(&kh(d.path(), &["scan", "."]));
    assert!(out.contains("29.3 KB"), "{out}");
    let out = stdout(&kh(d.path(), &["scan", ".", "--max-file-size", "10K"]));
    assert!(out.contains("29.3 KB, over --max-file-size"), "{out}");
}

#[test]
fn files_with_a_byte_order_mark_are_read() {
    let d = TempDir::new().unwrap();
    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    assert!(kh(d.path(), &["scan", ".", "--save-baseline"])
        .status
        .success());
    let bl = d.path().join("keyhound-baseline.json");
    let raw = fs::read_to_string(&bl).unwrap();
    fs::write(&bl, format!("\u{feff}{raw}")).unwrap();
    assert!(rules(&json(d.path(), &["scan", "."])).is_empty());
    assert!(kh(d.path(), &["scan", ".", "--save-baseline"])
        .status
        .success());
    write(
        d.path(),
        "keyhound.toml",
        "\u{feff}[allowlist]\npaths = ['x']\n",
    );
    assert!(kh(d.path(), &["scan", "."]).status.success());
}

#[test]
fn config_errors_name_the_file() {
    let d = TempDir::new().unwrap();
    for body in [
        "[allowlist]\npaths = ['(']\n",
        "[allowlist]\nsecrets = ['(']\n",
        "[[rules]]\nid='a'\ndescription='a'\nseverity='low'\npattern='('\n",
        "[[rules]]\nid='github-pat'\ndescription='a'\nseverity='low'\npattern='x'\n",
        "rules = 3\n",
    ] {
        write(d.path(), "keyhound.toml", body);
        let o = kh(d.path(), &["scan", "."]);
        assert_eq!(o.status.code(), Some(2), "{body}");
        assert!(
            stderr(&o).contains("keyhound.toml"),
            "{body}: {}",
            stderr(&o)
        );
    }
}

#[test]
fn grep_format_keyword_hunt_loose_passwords_and_quiet_mode() {
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        "www/wp-config.php",
        "<?php\ndefine('DB_PASSWORD', 'W0rdPr3ss!9');\n",
    );
    write(d.path(), "www/app.ini", "password = summer2024\n");

    // Default scan catches PHP define() and renders grep-compatible `path:line:preview`
    let o = kh(d.path(), &["scan", "www", "-f", "grep"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    assert!(
        out.contains("wp-config.php:2:") && out.contains("W0rdPr3ss!9"),
        "expected grep-style output, got:\n{out}"
    );
    assert!(
        !out.contains("summer2024"),
        "short low-entropy INI password should require --loose-passwords:\n{out}"
    );

    // --loose-passwords catches short/low-entropy INI passwords too
    let v = json(d.path(), &["scan", "www", "--loose-passwords"]);
    let r = rules(&v);
    assert!(r.contains(&"php-define-credential".to_string()), "{r:?}");
    assert!(
        r.contains(&"loose-password-assignment".to_string()),
        "{r:?}"
    );

    // -k / --keyword performs case-insensitive grep-style hunting
    let o = kh(
        d.path(),
        &["scan", "www", "-k", "password", "-f", "grep", "-q"],
    );
    assert!(o.status.success());
    let out = stdout(&o);
    assert!(out.contains("wp-config.php:2:"), "{out}");
    assert!(out.contains("app.ini:1:"), "{out}");
    assert!(
        stderr(&o).is_empty(),
        "quiet mode should suppress stderr: {}",
        stderr(&o)
    );
}

#[test]
fn grep_format_prints_each_matching_line_once() {
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        "app.env",
        "DB_PASSWORD=\"MyPassword!2024xyz#Q7\"\n",
    );
    // Two keyword hits and a secret on one line are still one line of grep output.
    let o = kh(
        d.path(),
        &["scan", ".", "-k", "password", "-f", "grep", "-q"],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o).lines().count(), 1, "{}", stdout(&o));
}

#[test]
fn quiet_mode_silences_config_warnings() {
    let d = TempDir::new().unwrap();
    write(d.path(), "keyhound.toml", "allow_list = []\n");
    write(d.path(), "a.txt", "nothing here\n");
    let o = kh(d.path(), &["scan", ".", "-q"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).is_empty(), "{}", stderr(&o));
    // Without -q the typo is still pointed out.
    assert!(stderr(&kh(d.path(), &["scan", "."])).contains("allow_list"));
}

#[test]
fn cli_keyword_colliding_with_custom_rule_succeeds() {
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        "keyhound.toml",
        "[[rules]]\nid = \"keyword-foo\"\ndescription = \"custom\"\nseverity = \"low\"\npattern = 'CUSTOM_TOKEN'\nsecret_group = 0\n",
    );
    write(d.path(), "a.txt", "CUSTOM_TOKEN and foo\n");
    let o = kh(d.path(), &["scan", ".", "-k", "foo", "-f", "json"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let r: Vec<String> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["path"] == "a.txt")
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect();
    assert!(r.contains(&"keyword-foo".to_string()), "{r:?}");
    assert!(r.iter().any(|id| id.starts_with("keyword-foo-")), "{r:?}");
    assert_eq!(r.len(), 2, "{r:?}");
}

#[test]
fn cli_tracked_but_ignored_reincluded_by_dot_ignore_counted_once() {
    let d = repo();
    write(d.path(), "secret.env", &format!("GH={}\n", ghp()));
    write(d.path(), ".gitignore", "secret.env\n");
    write(d.path(), ".ignore", "!secret.env\n");
    git(d.path(), &["add", "-f", "secret.env"]);
    commit_all(d.path(), "init");
    let v = json(d.path(), &["scan", "."]);
    assert_eq!(v["findings"].as_array().unwrap().len(), 1, "{v}");
    // `.gitignore`, `.ignore`, and `secret.env` — `secret.env` must not be counted twice.
    assert_eq!(v["stats"]["files_scanned"], 3, "{v}");
    let expected_bytes =
        ("secret.env\n".len() + "!secret.env\n".len() + format!("GH={}\n", ghp()).len()) as u64;
    assert_eq!(v["stats"]["bytes_scanned"], expected_bytes, "{v}");
}

#[test]
fn cli_git_files_scanned_excludes_binary_and_lock_and_sniffs_oversized_utf16() {
    let d = repo();
    fs::write(
        d.path().join("logo.png"),
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    )
    .unwrap();
    write(d.path(), "Cargo.lock", "# lockfile\nversion = 3\n");
    write(d.path(), "app.env", &format!("GH={}\n", ghp()));
    commit_all(d.path(), "files");
    let v = json(d.path(), &["git", "."]);
    assert_eq!(v["stats"]["files_scanned"], 1, "{v}");

    let mut utf16 = vec![0xFFu8, 0xFEu8];
    let chunk = "hello world line\n";
    while utf16.len() <= 2 * 1024 * 1024 + 1024 {
        for u in chunk.encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
    }
    fs::write(d.path().join("big_utf16.txt"), &utf16).unwrap();
    let mut bin = vec![0u8; 2 * 1024 * 1024 + 1024];
    for (i, b) in bin.iter_mut().enumerate().take(512) {
        *b = (i as u8).wrapping_mul(17);
    }
    fs::write(d.path().join("big.dat"), &bin).unwrap();
    commit_all(d.path(), "big");
    let v = json(d.path(), &["git", "."]);
    let unscanned: Vec<&str> = v["stats"]["unscanned"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|u| u["path"].as_str())
        .collect();
    assert!(unscanned.contains(&"big_utf16.txt"), "{v}");
    assert!(!unscanned.contains(&"big.dat"), "{v}");
}

#[test]
fn cli_save_baseline_and_output_collision_fails_without_clobbering() {
    let d = TempDir::new().unwrap();
    write(d.path(), "a.env", &format!("GH={}\n", ghp()));
    let orig = "{\"fingerprints\":[\"keep\"]}\n";
    write(d.path(), "keyhound-baseline.json", orig);

    let o = kh(
        d.path(),
        &[
            "scan",
            ".",
            "--no-baseline",
            "--save-baseline",
            "-o",
            "keyhound-baseline.json",
            "-f",
            "pretty",
        ],
    );
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert_eq!(
        fs::read_to_string(d.path().join("keyhound-baseline.json")).unwrap(),
        orig
    );

    let o2 = kh(
        d.path(),
        &[
            "scan",
            ".",
            "--no-baseline",
            "-f",
            "json",
            "-o",
            "keyhound-baseline.json",
        ],
    );
    assert!(o2.status.success(), "{}", stderr(&o2));
}

#[test]
fn cli_multi_target_external_paths_and_tui_git_multi_path() {
    let r = repo();
    let tok1 = ghp();
    let tok2 = ghp2();
    write(
        r.path(),
        "keyhound.toml",
        &format!("[allowlist]\nsecrets = ['{tok1}', '{tok2}']\n"),
    );
    let sub = r.path().join("sub");
    fs::create_dir_all(&sub).unwrap();

    let ext1 = TempDir::new().unwrap();
    let ext2 = TempDir::new().unwrap();
    write(ext1.path(), "a.env", &format!("GH={tok1}\n"));
    write(ext2.path(), "b.env", &format!("GH={tok2}\n"));

    let v = json(
        &sub,
        &[
            "scan",
            ext1.path().to_str().unwrap(),
            ext2.path().to_str().unwrap(),
        ],
    );
    let findings = v["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "{v}");
    for f in findings {
        let p = f["path"].as_str().unwrap();
        assert!(!p.starts_with("sub/"), "path wrongly prefixed: {p}");
        assert!(Path::new(p).is_file(), "path does not resolve: {p}");
    }

    let o = kh(
        r.path(),
        &[
            "tui",
            "--git",
            ext1.path().to_str().unwrap(),
            ext2.path().to_str().unwrap(),
        ],
    );
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("git mode accepts a single repository path"),
        "{}",
        stderr(&o)
    );
}

#[cfg(unix)]
#[test]
fn cli_multi_target_symlinked_repo_paths_match_baseline() {
    let r = repo();
    write(r.path(), "a/x.env", &format!("GH={}\n", ghp()));
    write(r.path(), "b/y.env", &format!("GH={}\n", ghp2()));
    let save = kh(r.path(), &["scan", ".", "--save-baseline"]);
    assert!(save.status.success(), "{}", stderr(&save));

    let link_parent = TempDir::new().unwrap();
    let link = link_parent.path().join("repo-link");
    std::os::unix::fs::symlink(r.path(), &link).unwrap();

    let v = json(
        link_parent.path(),
        &[
            "scan",
            link.join("a").to_str().unwrap(),
            link.join("b").to_str().unwrap(),
        ],
    );
    assert!(v["findings"].as_array().unwrap().is_empty(), "{v}");
    assert_eq!(v["stats"]["baselined_count"], 2, "{v}");
}

#[test]
fn grep_format_lists_matches_in_file_and_line_order() {
    let d = TempDir::new().unwrap();
    // Severity must not reorder grep output: a.env's low finding (line 1) comes
    // before its critical one (line 2), and both before b.env.
    write(
        d.path(),
        "a.env",
        &format!("API_KEY=\"Xk9#mP2$vL5@nQ8!wR4^tY6&\"\nt={}\n", ghp()),
    );
    write(d.path(), "b.env", &format!("t={}\n", ghp2()));
    let o = kh(d.path(), &["scan", ".", "-f", "grep", "-q"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    let at: Vec<String> = out
        .lines()
        .map(|l| l.splitn(3, ':').take(2).collect::<Vec<_>>().join(":"))
        .collect();
    assert_eq!(at, vec!["a.env:1", "a.env:2", "b.env:1"], "{out}");
}

#[test]
fn custom_keyword_named_rules_are_redacted_like_any_rule() {
    // Only `-k` terms are shown verbatim under --redact. A config rule that happens
    // to be called `keyword-*` finds values, and those stay hidden (SARIF included).
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        "keyhound.toml",
        "[[rules]]\nid = 'keyword-acme'\ndescription = 'Acme token'\nseverity = 'high'\npattern = '(acme_[a-z0-9]{12})'\nsecret_group = 1\n",
    );
    let token = format!("{}{}", "acme_", "k9x2m7q4w8z3");
    write(d.path(), "a.txt", &format!("t = {token}\n"));
    for format in ["json", "sarif"] {
        let o = kh(d.path(), &["scan", ".", "--redact", "-f", format]);
        assert!(o.status.success(), "{}", stderr(&o));
        assert!(
            stdout(&o).contains("keyword-acme"),
            "{format}: {}",
            stdout(&o)
        );
        assert!(
            !stdout(&o).contains(&token),
            "{format} leaks the value: {}",
            stdout(&o)
        );
    }
}

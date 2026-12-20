//! "Let me see what it finds, in plaintext": whole-file findings (private keys,
//! password exports, wallets, service accounts) show everything they stand for, in
//! every place a finding can come from. Driven through the binary.
//! All credentials are synthetic.

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

fn kh(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_keyhound"))
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .unwrap()
}

fn text(cwd: &Path, args: &[&str]) -> String {
    let o = kh(cwd, args);
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn json(cwd: &Path, args: &[&str]) -> Value {
    let o = kh(cwd, &[args, &["-f", "json"]].concat());
    serde_json::from_slice(&o.stdout)
        .unwrap_or_else(|e| panic!("{args:?}: {e}\n{}", String::from_utf8_lossy(&o.stderr)))
}

fn content_of<'a>(v: &'a Value, rule: &str) -> Option<&'a str> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == rule)
        .unwrap_or_else(|| panic!("no {rule} in {v}"))["content"]
        .as_str()
}

fn write(dir: &Path, name: &str, body: &str) {
    let p = dir.join(name);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn git(dir: &Path, args: &[&str]) {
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
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn pem(label: &str, body: &str) -> String {
    format!("-----BEGIN {label} KEY-----\n{body}\n-----END {label} KEY-----")
}

const VAULT: &str = r#"{"data":"Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4","iv":"YWJjZGVmZ2hpamtsbW5vcA==","keyMetadata":{"algorithm":"PBKDF2"},"salt":"c2FsdHNhbHRzYWx0c2FsdHNhbHRz"}"#;
const KEYSTORE: &str = r#"{"version":3,"crypto":{"ciphertext":"5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a","kdf":"scrypt","mac":"517ead92"},"tail":"kept"}"#;

/// `(rule, file body, must be in the content, must not be in the content)`
fn cases() -> Vec<(&'static str, String, Vec<String>, Vec<&'static str>)> {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    vec![
        (
            "private-key-pem",
            format!("before\n{}\nafter text\n", pem("RSA PRIVATE", "MIIEaaaa1111\nbbbb2222cccc\ndd==")),
            s(&["MIIEaaaa1111", "bbbb2222cccc", "dd==", "-----END RSA"]),
            vec!["before", "after text"],
        ),
        (
            "private-key-pem",
            format!("{}\nafter text\n", pem("RSA PRIVATE", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB12\n\nMIIEaaaa1111")),
            s(&["DEK-Info", "MIIEaaaa1111"]),
            vec!["after text"],
        ),
        (
            "private-key-pem",
            format!("KEY=\"{}\" # note\n", pem("PRIVATE", "MIGHAgEAMBMG\nByqGSM49").replace('\n', "\\n")),
            s(&["MIGHAgEAMBMG\\nByqGSM49", "-----END PRIVATE"]),
            vec!["# note"],
        ),
        (
            "private-key-pem",
            format!("-----BEGIN PGP PRIVATE KEY {0}-----\nVersion: X\n\nlQOYBFaaaa1111\n=abcd\n-----END PGP PRIVATE KEY {0}-----\ntail\n", "BLOCK"),
            s(&["lQOYBFaaaa1111", "=abcd"]),
            vec!["tail"],
        ),
        (
            "putty-private-key",
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: k\nPublic-Lines: 1\nAAAApublic\nPrivate-Lines: 1\nAAAAprivate99\nPrivate-MAC: abcdef\nunrelated\n".into(),
            s(&["AAAAprivate99", "Private-MAC: abcdef"]),
            vec!["unrelated"],
        ),
        (
            "password-export-csv",
            "name,url,username,password,note\nbank,https://b.test,alice,hunter2pass,\"line one\nline two, with comma\"\nmail,https://m.test,bob,Tr0ub4dor&3,\n\nunrelated prose here\n".into(),
            s(&["hunter2pass", "line two, with comma", "Tr0ub4dor&3"]),
            vec!["unrelated prose"],
        ),
        (
            "password-export-json",
            r#"{"encrypted": false, "items": [ {"name":"a [x]","login":{"username":"u","password":"pw]1"}}, {"login":{"password":"pw2"}} ], "after":"tail"}"#.into(),
            s(&["pw]1", "pw2"]),
            vec!["\"after\""],
        ),
        ("eth-keystore-json", format!("x = 1\n{KEYSTORE}\ny = 2\n"), s(&["5318b4d5", "517ead92", "\"tail\":\"kept\""]), vec!["x = 1", "y = 2"]),
        ("metamask-vault", format!("v={VAULT};rest\n"), s(&["Zm9vYmFy", "c2FsdHNh"]), vec!["rest"]),
        ("metamask-vault", format!("{{\"vault\":\"{}\",\"z\":\"rest\"}}\n", VAULT.replace('"', "\\\"")), s(&["Zm9vYmFy", "c2FsdHNh"]), vec!["rest"]),
        (
            "gcp-service-account-json",
            format!("{{\n \"type\": \"service_account\",\n \"private_key\": \"{}\\n\",\n \"client_email\": \"svc@p.iam.gserviceaccount.com\"\n}}\n# tail\n", pem("PRIVATE", "MIIEvGcpBody").replace('\n', "\\n")),
            s(&["MIIEvGcpBody", "svc@p.iam.gserviceaccount.com"]),
            vec!["# tail"],
        ),
    ]
}

#[test]
fn whole_file_findings_carry_their_content() {
    for (rule, body, want, unwanted) in cases() {
        let d = TempDir::new().unwrap();
        write(d.path(), "f.txt", &body);
        let v = json(d.path(), &["scan", "."]);
        let c = content_of(&v, rule).unwrap_or_else(|| panic!("{rule}: no content in {v}"));
        for w in &want {
            assert!(c.contains(w.as_str()), "{rule}: {w:?} missing from {c:?}");
        }
        for u in unwanted {
            assert!(!c.contains(u), "{rule}: {u:?} should not be in {c:?}");
        }
    }
}

#[test]
fn terminal_output_prints_the_content() {
    for (rule, body, want, _) in cases() {
        let d = TempDir::new().unwrap();
        write(d.path(), "f.txt", &body);
        let out = text(d.path(), &["scan", "."]);
        for w in want.iter().flat_map(|w| w.lines()) {
            assert!(out.contains(w), "{rule}: {w:?} not shown in\n{out}");
        }
    }
}

#[test]
fn redact_and_sarif_never_include_the_content() {
    for (rule, body, want, _) in cases() {
        let d = TempDir::new().unwrap();
        write(d.path(), "f.txt", &body);
        for args in [
            &["scan", ".", "--pii", "--redact"][..],
            &["scan", ".", "--pii", "--redact", "-f", "json"],
            &["scan", ".", "--pii", "--redact", "-f", "ndjson"],
            &["scan", ".", "--pii", "-f", "sarif"],
        ] {
            let out = text(d.path(), args);
            assert!(out.contains(rule), "{rule} {args:?}: {out}");
            // Headers and labels are not secret; the payload is.
            for w in want
                .iter()
                .filter(|w| w.len() > 8 && !w.contains("-----") && !w.contains(": "))
            {
                if ["DEK-Info", "\"tail\":\"kept\"", "line two, with comma"].contains(&w.as_str()) {
                    continue;
                }
                assert!(!out.contains(w.as_str()), "{rule} {args:?}: {w:?} in {out}");
            }
        }
    }
}

#[test]
fn header_constants_in_source_code_have_no_bogus_content() {
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        "a.py",
        &format!("BEGIN = \"-----BEGIN RSA {0} KEY-----\"\ndef parse(x):\n    return x.split(BEGIN)\nEND = \"-----END RSA {0} KEY-----\"\n", "PRIVATE"),
    );
    write(d.path(), "b.md", "The header is `name,url,username,password` and then rows.\n\nMore prose, with commas, here, and there.\n");
    let v = json(d.path(), &["scan", "."]);
    for f in v["findings"].as_array().unwrap() {
        assert!(f["content"].is_null(), "{f}");
    }
}

#[test]
fn content_is_shown_from_archives_mail_and_git() {
    let key = pem("RSA PRIVATE", "MIIEaaaa1111\nbbbb2222");
    let d = TempDir::new().unwrap();
    {
        let f = fs::File::create(d.path().join("b.zip")).unwrap();
        let mut z = zip::ZipWriter::new(f);
        z.start_file("id_rsa", zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(key.as_bytes()).unwrap();
        z.finish().unwrap();
    }
    write(
        d.path(),
        "m.eml",
        &format!("From: a@b.io\nSubject: k\nContent-Type: text/plain\n\nhere you go\n{key}\nbye\n"),
    );
    let v = json(d.path(), &["scan", ".", "-a"]);
    let all = v["findings"].as_array().unwrap();
    assert_eq!(all.len(), 2, "{v}");
    for f in all {
        assert!(
            f["content"]
                .as_str()
                .is_some_and(|c| c.contains("bbbb2222")),
            "{f}"
        );
    }

    let r = TempDir::new().unwrap();
    git(r.path(), &["init", "-q"]);
    write(r.path(), "id_rsa", &format!("{key}\n"));
    git(r.path(), &["add", "-A"]);
    let staged = json(r.path(), &["git", ".", "--staged"]);
    assert!(content_of(&staged, "private-key-pem")
        .unwrap()
        .contains("bbbb2222"));
    git(r.path(), &["commit", "-q", "-m", "c"]);
    let hist = json(r.path(), &["git", "."]);
    assert!(content_of(&hist, "private-key-pem")
        .unwrap()
        .contains("bbbb2222"));
}

#[test]
fn tabs_are_shown_as_spaces_not_replacement_characters() {
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        "f",
        &format!(
            "a:\tkey\t{}{}\n",
            "ghp_", "9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ"
        ),
    );
    let out = text(d.path(), &["scan", "."]);
    assert!(
        out.contains("a: key ghp_") && !out.contains('\u{fffd}'),
        "{out}"
    );
}

#[test]
fn nothing_is_printed_twice_and_previews_are_trimmed() {
    let d = TempDir::new().unwrap();
    write(d.path(), "w.json", &format!("{KEYSTORE}\n"));
    write(
        d.path(),
        ".netrc",
        "machine h.io login bob password s3cr3tT0ken99\n\n",
    );
    let out = text(d.path(), &["scan", "."]);
    assert_eq!(out.matches("\"crypto\":{").count(), 1, "{out}");
    assert!(out.lines().all(|l| l == l.trim_end()), "{out:?}");
    // A one-line key keeps the variable it is assigned to, and appears once.
    write(
        d.path(),
        ".env",
        &format!(
            "KEY=\"{}\" # note\n",
            pem("PRIVATE", "MIGHAgEAMBMG").replace('\n', "\\n")
        ),
    );
    let out = text(d.path(), &["scan", ".env"]);
    assert!(
        out.contains("KEY=\"-----BEGIN") && out.matches("MIGHAgEAMBMG").count() == 1,
        "{out}"
    );
    // Too long for its preview: the preview for context, then everything.
    let long = "MIIE".repeat(200);
    write(
        d.path(),
        ".env",
        &format!("KEY=\"{}\"\n", pem("PRIVATE", &long).replace('\n', "\\n")),
    );
    let out = text(d.path(), &["scan", ".env"]);
    assert!(
        out.contains("KEY=\"-----BEGIN") && out.contains(&long) && out.contains("-----END"),
        "{out}"
    );
}

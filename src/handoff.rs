//! Moving a finding's file to the host: a host-mounted handoff directory, or
//! the terminal's own clipboard / file-transfer protocol when keyhound runs
//! over SSH or inside a container.
//!
//! Nothing here opens a network connection. OSC 52 and OSC 1337 are terminal
//! escape sequences handled by the user's terminal emulator on the host.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Terminals and tmux cap OSC 52 payloads well below a megabyte.
pub const OSC52_LIMIT: usize = 64 * 1024;

/// Where a file goes when no handoff directory is configured.
///
/// `KEYHOUND_HANDOFF_DIR` wins. Over SSH or in a container the local filesystem
/// is not the host's, so there is no sensible default and `None` makes the
/// caller use the terminal protocols instead.
pub fn default_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("KEYHOUND_HANDOFF_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    if std::env::var_os("SSH_CONNECTION").is_some()
        || std::env::var_os("SSH_TTY").is_some()
        || Path::new("/.dockerenv").exists()
        || std::env::var_os("container").is_some()
    {
        return None;
    }
    home_dir().map(|home| home.join("Downloads").join("keyhound"))
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// A basename-only, shell-safe name for a handed-off file.
pub fn safe_name(path: &str, fingerprint: &str) -> String {
    // Archive and mail findings look like `bundle.zip::member/path`: keep the
    // member's own name, not the container's.
    let normalized = path.replace('\\', "/");
    let leaf = normalized.rsplit("::").next().unwrap_or(&normalized);
    let base = Path::new(leaf)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "finding".into());
    let (stem, ext) = match base.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && ext.len() <= 8 => {
            (stem.to_string(), format!(".{ext}"))
        }
        _ => (base, String::new()),
    };
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    let stem = clean(&stem);
    let stem = if stem.is_empty() {
        "finding".to_string()
    } else {
        stem
    };
    let short: String = fingerprint
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    if short.is_empty() {
        format!("{stem}{ext}")
    } else {
        format!("{stem}-{short}{ext}")
    }
}

/// Writes `bytes` into `dir` under a free name, never overwriting an existing
/// file. Returns the path actually written.
pub fn write_unique(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    fs::create_dir_all(dir).with_context(|| format!("failed to create {}", dir.display()))?;
    let name = Path::new(name)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "finding".into());
    let (stem, ext) = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem.to_string(), format!(".{ext}")),
        _ => (name, String::new()),
    };
    for n in 0..1000 {
        let candidate = if n == 0 {
            dir.join(format!("{stem}{ext}"))
        } else {
            dir.join(format!("{stem}-{n}{ext}"))
        };
        match write_new(&candidate, bytes) {
            Ok(()) => return Ok(candidate),
            Err(e) if already_exists(&e) => continue,
            Err(e) => return Err(e),
        }
    }
    bail!("no free filename for {stem}{ext} in {}", dir.display())
}

fn already_exists(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)
}

/// Creates a new file with owner-only permissions. `create_new` makes the
/// no-overwrite promise atomic rather than a check followed by a write.
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// The escape sequence that puts `text` on the host clipboard (OSC 52).
pub fn osc52(text: &str) -> String {
    format!("\x1b]52;c;{}\x07", base64(text.as_bytes()))
}

/// The iTerm2 file-transfer sequence: the host terminal saves a real file.
pub fn iterm2_file(name: &str, bytes: &[u8]) -> String {
    format!(
        "\x1b]1337;File=name={};size={}:{}\x07",
        base64(name.as_bytes()),
        bytes.len(),
        base64(bytes)
    )
}

/// RFC 4648 base64 with padding. Hand-rolled to avoid a new dependency for one
/// escape sequence.
pub fn base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded, "{plain:?}");
        }
    }

    #[test]
    fn safe_name_never_keeps_a_path() {
        let n = safe_name("../../etc/passwd", "fp/12 34");
        assert!(!n.contains('/'), "{n}");
        assert!(n.starts_with("passwd"), "{n}");
        assert!(n.ends_with("-fp1234"), "{n}");

        let n = safe_name("locked.zip::id_rsa", "abcdef12");
        assert_eq!(n, "id_rsa-abcdef12");

        let n = safe_name("weird name?.env", "");
        assert_eq!(n, "weird_name_.env");
    }

    #[test]
    fn write_unique_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let a = write_unique(dir.path(), "x.env", b"one").unwrap();
        let b = write_unique(dir.path(), "x.env", b"two").unwrap();
        assert_ne!(a, b);
        assert_eq!(fs::read(&a).unwrap(), b"one");
        assert_eq!(fs::read(&b).unwrap(), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&a).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn write_unique_ignores_an_escaping_name() {
        let dir = tempfile::tempdir().unwrap();
        let written = write_unique(dir.path(), "../../escape.txt", b"x").unwrap();
        assert_eq!(written.parent(), Some(dir.path()));
        assert!(!dir.path().parent().unwrap().join("escape.txt").exists());
    }

    #[test]
    fn osc52_sequences_carry_base64() {
        assert_eq!(osc52("hi"), "\x1b]52;c;aGk=\x07");
        assert!(iterm2_file("a.txt", b"hi").starts_with("\x1b]1337;File=name=YS50eHQ=;size=2:"));
    }
}

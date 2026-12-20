use regex::Regex;
use std::path::Path;

/// Inline suppression markers that silence findings on a line.
const INLINE_IGNORE_MARKERS: &[&str] = &[
    "keyhound:ignore",
    "gitleaks:allow",
    "pragma: allowlist secret",
    "secret-scan:ignore",
];

/// Bandit's marker is a bare word, so it only counts as a whole word: a variable
/// called `NOSECRETS_TOKEN` must not silence its own finding.
const INLINE_IGNORE_WORD: &str = "nosec";

/// Common placeholder/example substrings (checked case-insensitively).
const PLACEHOLDER_SUBSTRINGS: &[&str] = &[
    "example",
    "changeme",
    "your_api_key",
    "your-api-key",
    "your_secret",
    "your-secret",
    "your_token",
    "your-token",
    "placeholder",
    "replace_me",
    "replace-me",
    "insert_here",
    "dummy",
    "faketoken",
    "fake_key",
    "fake-key",
    "test_key",
    "test_secret",
    "test_token",
    "sample_key",
    "xxxxxxxx",
    "00000000",
    "11111111",
    "12345678",
    "abcdefgh",
    "redacted",
    "********",
    "<your",
];

/// Placeholder words short enough to occur in random tokens by chance, so they only
/// count when they stand alone (`glpat-todo-...`, not `...R4ToDo1b...`).
const PLACEHOLDER_WORDS: &[&str] = &["todo"];

/// Lockfiles and generated assets that produce high-entropy hashes rather than secrets.
const SKIPPED_FILENAMES: &[&str] = &[
    "cargo.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "poetry.lock",
    "pipfile.lock",
    "gemfile.lock",
    "go.sum",
    "flake.lock",
    "bun.lockb",
];

const SKIPPED_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "tiff", "svg", "woff", "woff2", "ttf",
    "otf", "eot", "pdf", "zip", "tar", "gz", "bz2", "xz", "7z", "rar", "jar", "war", "whl", "exe",
    "dll", "so", "dylib", "o", "a", "wasm", "pyc", "class", "mp3", "mp4", "mov", "avi", "mkv",
    "wav", "flac", "sqlite", "db", "parquet",
];

/// Returns true if the path should be skipped by default based on filename or extension.
pub fn is_default_skipped_path(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if SKIPPED_FILENAMES.contains(&lower.as_str()) {
            return true;
        }
        if lower.ends_with(".min.js") || lower.ends_with(".min.css") || lower.ends_with(".map") {
            return true;
        }
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if SKIPPED_EXTENSIONS.contains(&lower.as_str()) {
            return true;
        }
    }
    false
}

/// Fast binary check: looks for NUL bytes in the first 8 KiB.
pub fn is_likely_binary(bytes: &[u8]) -> bool {
    let sample_len = bytes.len().min(8192);
    bytes[..sample_len].contains(&0)
}

/// Decodes file bytes to text. Handles UTF-8 (with or without BOM) and UTF-16
/// LE/BE with a BOM (common for Windows-generated `.ps1`, `.reg`, `.config`).
/// Returns `None` for binary content.
pub fn decode_text(bytes: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    let utf16 = |body: &[u8], le: bool| -> Option<String> {
        let mut units = Vec::with_capacity(body.len() / 2);
        for (idx, c) in body.chunks_exact(2).enumerate() {
            let u = if le {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            };
            // Reject UTF-32 LE BOM (FF FE 00 00) and binary blobs starting with FF FE / FE FF.
            if idx < 4096 && u == 0 {
                return None;
            }
            units.push(u);
        }
        Some(
            char::decode_utf16(units)
                .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect(),
        )
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, true).map(Into::into),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, false).map(Into::into),
        _ => {
            let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
            if is_likely_binary(body) {
                None
            } else {
                Some(String::from_utf8_lossy(body))
            }
        }
    }
}

/// Checks if the line contains an inline suppression directive.
pub fn has_inline_ignore(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if INLINE_IGNORE_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let bytes = lower.as_bytes();
    lower.match_indices(INLINE_IGNORE_WORD).any(|(i, w)| {
        let before = i.checked_sub(1).map(|j| bytes[j]);
        let after = bytes.get(i + w.len()).copied();
        !before.is_some_and(is_word) && !after.is_some_and(is_word)
    })
}

/// Checks if a candidate secret looks like a template variable, env ref, or placeholder.
pub fn is_likely_placeholder(secret: &str) -> bool {
    is_likely_placeholder_opts(secret, true)
}

/// Like [`is_likely_placeholder`], allowing URL-shaped rules (e.g. webhooks)
/// to opt out of the plain `http(s)://` rejection while keeping template,
/// placeholder-word, and repeated-character filtering active.
pub fn is_likely_placeholder_opts(secret: &str, reject_plain_urls: bool) -> bool {
    is_likely_placeholder_full(secret, reject_plain_urls, false)
}

/// Placeholder check with control over both plain-URL rejection and whether a
/// structured checksum validator already handles numeric repetition (e.g. zero-padded
/// IBANs and ABA routing numbers).
pub(crate) fn is_likely_placeholder_full(
    secret: &str,
    reject_plain_urls: bool,
    checksum_validated_numeric: bool,
) -> bool {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return true;
    }

    // Template / variable references like ${API_KEY}, $SECRET, {{token}}, <YOUR_KEY>
    let is_shell_var = trimmed.strip_prefix('$').is_some_and(|rest| {
        // A variable name cannot start with a digit (`$3cr3tPass`), and mixed-case
        // alphanumeric strings without underscores (`$MySecretPass123`) look like passwords.
        let has_lower = rest.bytes().any(|b| b.is_ascii_lowercase());
        let has_upper = rest.bytes().any(|b| b.is_ascii_uppercase());
        let has_digit = rest.bytes().any(|b| b.is_ascii_digit());
        rest.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && rest.len() < 40
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !(has_lower && has_upper && has_digit && !rest.contains('_'))
    });
    if trimmed.starts_with("${")
        || trimmed.contains("${")
        || trimmed.starts_with("{{")
        || trimmed.contains("{{")
        || trimmed.starts_with("process.env.")
        || trimmed.starts_with("os.environ")
        || trimmed.starts_with("ENV[")
        || (trimmed.starts_with('<')
            && trimmed.ends_with('>')
            && trimmed.len() > 2
            && !trimmed[1..trimmed.len() - 1].contains(['<', '>']))
        || has_angle_placeholder(trimmed)
        || is_shell_var
    {
        return true;
    }

    // URLs / file paths / import specifiers mistaken for generic secrets
    if reject_plain_urls
        && (trimmed.starts_with("http://") && !trimmed.contains('@')
            || trimmed.starts_with("https://") && !trimmed.contains('@')
            || trimmed.starts_with("file://"))
    {
        return true;
    }

    let lower = trimmed.to_ascii_lowercase();
    if PLACEHOLDER_SUBSTRINGS
        .iter()
        .any(|&p| !(checksum_validated_numeric && p == "00000000") && lower.contains(p))
    {
        return true;
    }
    let standalone = |word: &&str| {
        lower.match_indices(*word).any(|(i, w)| {
            let edge = |b: Option<u8>| !b.is_some_and(|b| b.is_ascii_alphanumeric());
            let bytes = lower.as_bytes();
            edge(i.checked_sub(1).map(|j| bytes[j])) && edge(bytes.get(i + w.len()).copied())
        })
    };
    if PLACEHOLDER_WORDS.iter().any(standalone) {
        return true;
    }

    // Reject strings dominated by a single repeated character (e.g., "aaaaaaaaaaaa...")
    if !checksum_validated_numeric && trimmed.len() >= 8 {
        let mut counts = [0usize; 256];
        for &b in trimmed.as_bytes() {
            counts[b as usize] += 1;
        }
        let max_count = counts.into_iter().max().unwrap_or(0);
        if (max_count as f64 / trimmed.len() as f64) > 0.65 {
            return true;
        }
    }

    false
}

/// True when `s` contains an embedded angle-bracket placeholder such as `<API_KEY>`,
/// `<your-token>`, or `<replace_me>`, while avoiding real passwords that happen to
/// contain `<` and `>` (like `P@ss<123>word!` or `P@ss>123<word!`).
fn has_angle_placeholder(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while let Some(rel) = bytes[i..].iter().position(|&b| b == b'<') {
        let start = i + rel + 1;
        let Some(end_rel) = bytes[start..].iter().position(|&b| b == b'>') else {
            break;
        };
        let inner = &s[start..start + end_rel];
        let trimmed = inner.trim();
        let valid_chars = trimmed.len() >= 2
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-' | b' '));
        let all_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase())
            && !trimmed.bytes().any(|b| b.is_ascii_lowercase());
        let has_sep = trimmed.bytes().any(|b| matches!(b, b'_' | b'-' | b' '));
        let has_alpha = trimmed.bytes().any(|b| b.is_ascii_alphabetic());
        if valid_chars && has_alpha && (all_upper || has_sep) {
            return true;
        }
        i = start + end_rel + 1;
    }
    false
}

/// Values the loose password rule meets in ordinary code and configuration that are
/// not passwords: literals (`true`, `null`), filesystem paths (`pwd = /usr/bin`),
/// dotted code references (`config.db.password`) and credential words standing for
/// themselves (`self.password = password`).
pub(crate) fn is_loose_password_noise(value: &str) -> bool {
    const WORDS: &[&str] = &[
        "true",
        "false",
        "null",
        "none",
        "undefined",
        "empty",
        "required",
        "optional",
        "enabled",
        "disabled",
        "default",
        "pass",
        "password",
        "passwd",
        "secret",
        "secret_key",
        "secretkey",
        "api_key",
        "apikey",
        "auth_token",
        "authtoken",
        "token",
    ];
    let v = value.trim();
    if WORDS.iter().any(|w| v.eq_ignore_ascii_case(w)) {
        return true;
    }
    if ["/", "~/", "./", "../"].iter().any(|p| v.starts_with(p)) {
        return true;
    }
    let identifier = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    v.contains('.') && v.split('.').all(identifier)
}

/// Allowlist compiled from config / CLI options.
#[derive(Debug, Default)]
pub struct Allowlist {
    pub path_patterns: Vec<Regex>,
    pub secret_patterns: Vec<Regex>,
}

impl Allowlist {
    pub fn is_path_allowed(&self, path: &str) -> bool {
        self.path_patterns.iter().any(|re| re.is_match(path))
    }

    pub fn is_secret_allowed(&self, secret: &str) -> bool {
        self.secret_patterns.iter().any(|re| re.is_match(secret))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_placeholders() {
        assert!(is_likely_placeholder("YOUR_API_KEY_HERE"));
        assert!(is_likely_placeholder("${STRIPE_SECRET}"));
        assert!(is_likely_placeholder("$MY_API_KEY"));
        assert!(is_likely_placeholder("AKIAIOSFODNN7EXAMPLE"));
        assert!(is_likely_placeholder("aaaaaaaaaaaaaaaaaaaa"));
        assert!(!is_likely_placeholder(
            "ghp_9xK2mP7qR4tV8wZ1bN5cD3fG6hJ0kL2mN4pQ"
        ));
        assert!(!is_likely_placeholder("$3cr3t!P@ssw0rd99"));
        assert!(!is_likely_placeholder_opts(
            concat!(
                "https://hooks.slack.com/",
                "services/T9X7K2M4P/B8Q1R3T5V/9xK2mP7qR4tV8wZ1bN5cD3fG"
            ),
            false
        ));
        assert!(is_likely_placeholder_opts(
            concat!(
                "https://hooks.slack.com/",
                "services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
            ),
            false
        ));
    }

    #[test]
    fn test_decode_text_utf16() {
        let mut le = vec![0xFF, 0xFE];
        le.extend("k=v\n".encode_utf16().flat_map(|u| u.to_le_bytes()));
        assert_eq!(decode_text(&le).unwrap(), "k=v\n");
        let mut be = vec![0xFE, 0xFF];
        be.extend("k=v".encode_utf16().flat_map(|u| u.to_be_bytes()));
        assert_eq!(decode_text(&be).unwrap(), "k=v");
        assert!(decode_text(b"\x00\x01\x02").is_none());
        // UTF-32 LE BOM starts with FF FE 00 00 and must be treated as binary, not UTF-16.
        assert!(decode_text(&[0xFF, 0xFE, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00]).is_none());
    }

    #[test]
    fn test_inline_ignore() {
        assert!(has_inline_ignore("const k = 'abc'; // keyhound:ignore"));
        assert!(has_inline_ignore("token = 'xyz' # gitleaks:allow"));
        assert!(!has_inline_ignore("const k = 'abc';"));
    }

    #[test]
    fn test_skipped_paths() {
        assert!(is_default_skipped_path(Path::new("Cargo.lock")));
        assert!(is_default_skipped_path(Path::new("assets/bundle.min.js")));
        assert!(is_default_skipped_path(Path::new("img/logo.png")));
        assert!(!is_default_skipped_path(Path::new("src/config.rs")));
    }
}

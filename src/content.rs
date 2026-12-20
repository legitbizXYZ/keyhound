//! The plaintext a whole-file finding stands for.
//!
//! Some rules flag a file by its signature: a PEM header, the column row of a
//! password export, the opening of a wallet. The match is only that signature; this
//! finds the rest (the key body, the rows, the JSON object) so it can be shown.

use crate::scanner::floor_char_boundary;
use regex::Regex;
use std::cell::OnceCell;
use std::sync::OnceLock;

/// How far past a signature a key block may extend, and how much of an unterminated
/// block is taken.
const MAX_BLOCK: usize = 64 * 1024;
/// How far before a signature key its enclosing object may open.
const MAX_LEAD: usize = 4 * 1024;

/// JSON fields whose presence near a signature confirms it.
#[derive(Clone, Copy)]
enum Field {
    Login,
    Password,
    Ciphertext,
    Kdf,
    Iv,
    Salt,
    PrivateKey,
}

/// Confirms the signature of a whole-file rule by the fields that must follow it.
///
/// Written as one regex with bounded gaps (`.{0,4000}?`), these rules take minutes on
/// a 2 MB file that merely repeats the signature. Here every field is located once per
/// buffer and looked up by position.
pub(crate) struct Confirm<'t> {
    text: &'t str,
    found: [OnceCell<Vec<(usize, usize)>>; 7],
}

impl<'t> Confirm<'t> {
    pub(crate) fn new(text: &'t str) -> Self {
        Self {
            text,
            found: Default::default(),
        }
    }

    /// True when the match of `rule_id` at `start..end` is what the rule describes.
    /// Rules fully described by their pattern are always confirmed.
    pub(crate) fn confirms(&self, rule_id: &str, start: usize, end: usize) -> bool {
        use Field::*;
        match rule_id {
            "password-export-json" => self.then(end, Login, 4000, Password, 1500),
            "eth-keystore-json" => {
                self.then(end, Ciphertext, 600, Kdf, 600)
                    || self.then(end, Kdf, 600, Ciphertext, 600)
            }
            "metamask-vault" => {
                self.nearby(Iv, start, end, 400, 600) && self.nearby(Salt, start, end, 400, 600)
            }
            "gcp-service-account-json" => self.within(PrivateKey, end, 800).next().is_some(),
            _ => true,
        }
    }

    fn all(&self, field: Field) -> &[(usize, usize)] {
        static PATTERNS: OnceLock<[Regex; 7]> = OnceLock::new();
        let patterns = PATTERNS.get_or_init(|| {
            [
                r#""login"\s*:\s*\{"#,
                r#""password"\s*:"#,
                r#""ciphertext"\s*:\s*"[0-9a-fA-F]{16,}""#,
                r#""kdf"\s*:\s*"(?:scrypt|pbkdf2)""#,
                r#"\\?"iv\\?"\s*:\s*\\?"[A-Za-z0-9+/=]{16,}\\?""#,
                r#"\\?"salt\\?"\s*:\s*\\?"[A-Za-z0-9+/=]{16,}\\?""#,
                r#""private_key"\s*:\s*"-----BEGIN PRIVATE KEY-----"#,
            ]
            .map(|p| Regex::new(p).expect("built-in pattern"))
        });
        self.found[field as usize].get_or_init(|| {
            patterns[field as usize]
                .find_iter(self.text)
                .map(|m| (m.start(), m.end()))
                .collect()
        })
    }

    /// Occurrences of `field` starting within `gap` bytes after `from`.
    fn within(
        &self,
        field: Field,
        from: usize,
        gap: usize,
    ) -> impl Iterator<Item = (usize, usize)> + '_ {
        let all = self.all(field);
        let first = all.partition_point(|m| m.0 < from);
        all[first..]
            .iter()
            .copied()
            .take_while(move |m| m.0 <= from + gap)
    }

    /// `a` within `gap_a` after `from`, followed by `b` within `gap_b`.
    fn then(&self, from: usize, a: Field, gap_a: usize, b: Field, gap_b: usize) -> bool {
        self.within(a, from, gap_a)
            .any(|m| self.within(b, m.1, gap_b).next().is_some())
    }

    /// True when `field` appears within `before` bytes before `start` or `after` bytes after `end`.
    fn nearby(&self, field: Field, start: usize, end: usize, before: usize, after: usize) -> bool {
        let all = self.all(field);
        let lo = start.saturating_sub(before);
        let hi = end.saturating_add(after);
        let first = all.partition_point(|m| m.0 < lo);
        all.get(first).is_some_and(|m| m.0 <= hi)
    }
}

/// Byte span in `text` of what the match at `start..end` of `rule_id` stands for, or
/// `None` when there is nothing beyond the match (e.g. a header constant in source
/// code).
pub(crate) fn whole_file_span(
    rule_id: &str,
    text: &str,
    start: usize,
    end: usize,
) -> Option<(usize, usize)> {
    match rule_id {
        "private-key-pem" => pem_block(text, start, end),
        "putty-private-key" => putty_block(text, start, end),
        "password-export-csv" => csv_rows(text, start, end),
        "password-export-json" => {
            let open = start + text[start..end].rfind('[')?;
            Some((start, json_end(text, open, 0)))
        }
        "eth-keystore-json" | "gcp-service-account-json" | "metamask-vault" => {
            match enclosing_brace(text, start) {
                Some(open) => Some((open, json_end(text, open, 0))),
                // The object's opening lies outside this buffer (a partial diff hunk).
                None => Some((start, json_end(text, start, 1))),
            }
        }
        _ => None,
    }
}

/// Header through footer, when what lies between is key material.
fn pem_block(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let tail = &text[end..floor_char_boundary(text, end + MAX_BLOCK)];
    // Whatever comes next in dashes is this key's footer, or ends the search.
    let foot = tail.find("-----").unwrap_or(tail.len());
    if let Some(rest) = tail[foot..].strip_prefix("-----END ") {
        if let Some(close) = rest.find("-----") {
            let label_ok = close <= 40 && rest[..close].contains("PRIVATE KEY");
            let middle = &tail[..foot];
            if label_ok && has_key_body(middle) && is_key_material(middle) {
                return Some((
                    start,
                    end + foot + "-----END ".len() + close + "-----".len(),
                ));
            }
        }
    }
    // No matching footer (truncated paste, partial diff): the lines that still look
    // like a key.
    let mut len = 0;
    let mut seen_body = false;
    for line in tail[..foot].split_inclusive('\n') {
        if !is_key_material(line) {
            break;
        }
        seen_body |= line.trim().len() >= 20;
        len += line.len();
    }
    let body = tail[..len].trim_end();
    seen_body.then_some((start, end + body.len()))
}

const PEM_FIELDS: &[&str] = &[
    "Proc-Type:",
    "DEK-Info:",
    "Version:",
    "Comment:",
    "Hash:",
    "Charset:",
    "MessageID:",
];

fn pem_pieces(s: &str) -> impl Iterator<Item = &str> {
    s.split('\n').flat_map(|l| l.split("\\n")).map(|piece| {
        piece
            .trim()
            .trim_end_matches("\\r")
            .trim_matches(|c: char| c.is_whitespace() || "\"'`+,;\\|>".contains(c))
    })
}

/// True when `s` contains at least one non-empty base64 body line (not just headers/whitespace).
fn has_key_body(s: &str) -> bool {
    pem_pieces(s).any(|p| !p.is_empty() && !PEM_FIELDS.iter().any(|f| p.starts_with(f)))
}

/// True when every line (real or `\n`-escaped) is base64, a PEM header field, or
/// blank, ignoring the quotes, commas and indentation of whatever it is embedded in.
fn is_key_material(s: &str) -> bool {
    pem_pieces(s).all(|p| is_base64(p) || PEM_FIELDS.iter().any(|f| p.starts_with(f)))
}

fn is_base64(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

/// A `.ppk` file: its known fields and base64 lines, through the private section.
fn putty_block(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    const FIELDS: &[&str] = &[
        "Encryption:",
        "Comment:",
        "Public-Lines:",
        "Key-Derivation:",
        "Argon2-",
        "Private-Lines:",
        "Private-MAC:",
        "Private-Hash:",
    ];
    let tail = &text[end..floor_char_boundary(text, end + MAX_BLOCK)];
    let mut len = 0;
    let mut private = false;
    for (i, line) in tail.split_inclusive('\n').enumerate() {
        let l = line.trim();
        let known = FIELDS.iter().any(|f| l.starts_with(f));
        // The first piece is the remainder of the header line itself.
        if i > 0 && !known && (l.is_empty() || !is_base64(l)) {
            break;
        }
        private |= l.starts_with("Private-Lines:");
        len += line.len();
        if l.starts_with("Private-MAC:") {
            break;
        }
    }
    private.then(|| (start, end + tail[..len].trim_end().len()))
}

/// The header row plus every following record with a similar number of columns.
fn csv_rows(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let line_start = text[..start].rfind('\n').map_or(0, |i| i + 1);
    if !text[line_start..start].trim().is_empty() {
        return None; // mentioned mid-sentence, not a header row
    }
    let first_row = end + text[end..].find('\n')? + 1;
    let rest_of_header = text[end..first_row].trim();
    if !rest_of_header.is_empty() && !rest_of_header.starts_with(',') {
        return None;
    }
    let columns = text[start..first_row].matches(',').count() + 1;
    let mut pos = first_row;
    let mut quoting = true;
    while pos < text.len() {
        let (next, fields) = csv_record(text, pos, &mut quoting);
        let blank = text[pos..next].trim().is_empty();
        if blank || fields < 2 || fields + 2 < columns || fields > columns + 2 {
            break;
        }
        pos = next;
    }
    (pos > first_row).then(|| (start, start + text[start..pos].trim_end().len()))
}

/// End offset and field count of the CSV record at `from`, honouring quoted newlines
/// until a quote turns out to be unbalanced (then the file is read line by line).
fn csv_record(text: &str, from: usize, quoting: &mut bool) -> (usize, usize) {
    if *quoting {
        let bytes = text.as_bytes();
        let (mut fields, mut quoted) = (1, false);
        for (i, &b) in bytes[from..].iter().enumerate().take(MAX_BLOCK) {
            match b {
                b'"' => quoted = !quoted,
                b',' if !quoted => fields += 1,
                b'\n' if !quoted => return (from + i + 1, fields),
                _ => {}
            }
        }
        if !quoted && bytes.len() - from <= MAX_BLOCK {
            return (bytes.len(), fields);
        }
        *quoting = !quoted;
    }
    let end = text[from..].find('\n').map_or(text.len(), |i| from + i + 1);
    (end, text[from..end].matches(',').count() + 1)
}

/// The nearest `{` before `pos` that is still open there, ignoring braces inside
/// JSON string literals (including backslash-escaped JSON-in-a-string).
fn enclosing_brace(text: &str, pos: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let lo = pos.saturating_sub(MAX_LEAD);
    let escaped = text[pos..].starts_with("\\\"");
    let scan_from = |start: usize, initial_in_string: bool| -> (bool, Option<usize>) {
        let mut stack: Vec<usize> = Vec::new();
        let mut in_string = initial_in_string;
        let mut i = start;
        while i < pos {
            match bytes[i] {
                b'\\' if escaped => {
                    let mut n = 1;
                    while i + n < pos && bytes[i + n] == b'\\' {
                        n += 1;
                    }
                    if i + n < pos && bytes[i + n] == b'"' {
                        if n % 2 == 0 {
                            stack.clear();
                            in_string = false;
                        } else if n % 4 == 1 {
                            in_string = !in_string;
                        }
                        i += n + 1;
                        continue;
                    }
                    i += if n % 2 == 0 { n } else { (n + 1).min(pos - i) };
                    continue;
                }
                b'"' if escaped => {
                    // The enclosing outer JSON string opened/closed here.
                    stack.clear();
                    in_string = false;
                }
                b'\\' if in_string => {
                    i += 2;
                    continue;
                }
                b'"' => in_string = !in_string,
                b'{' if !in_string => stack.push(i),
                b'}' if !in_string => {
                    stack.pop();
                }
                _ => {}
            }
            i += 1;
        }
        (in_string, stack.last().copied())
    };
    let (in_string, found) = scan_from(lo, false);
    if !in_string {
        return found;
    }
    // Either the `MAX_LEAD` window started mid-string or an unmatched `"` preceded
    // the JSON object (e.g. Rust `r#"{...}"#` or Python `"""{...}"""`); retry.
    let (in_string2, found2) = scan_from(lo, true);
    if !in_string2 {
        return found2;
    }
    // Both parities can collapse onto `in_string = true` at an earlier `\"` in
    // non-JSON files (e.g. source code with raw strings and char literals). Check
    // the nearest preceding `{` candidates directly as object starts.
    if !escaped {
        for brace in (lo..pos).rev().filter(|&idx| bytes[idx] == b'{').take(16) {
            let (ins, top) = scan_from(brace, false);
            if !ins && top == Some(brace) {
                return Some(brace);
            }
        }
    }
    None
}

/// End of the JSON value whose bracket opens at `from` (`depth` 0), or of the object
/// `from` lies inside (`depth` 1). Handles JSON stored inside a JSON string, where
/// every quote is backslash-escaped.
fn json_end(text: &str, from: usize, mut depth: usize) -> usize {
    let bytes = text.as_bytes();
    let escaped = text[from..]
        .trim_start_matches(['{', '['])
        .trim_start()
        .starts_with("\\\"");
    let mut in_string = false;
    let mut i = from;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if escaped => {
                let mut n = 1;
                while i + n < bytes.len() && bytes[i + n] == b'\\' {
                    n += 1;
                }
                if bytes.get(i + n) == Some(&b'"') {
                    if n % 2 == 0 {
                        // Even backslashes before `"`: the outer enclosing JSON string ends here.
                        return i + n;
                    }
                    // `\"` (1 mod 4) delimits an inner string; `\\\"` (3 mod 4) is an escaped quote inside it.
                    if n % 4 == 1 {
                        in_string = !in_string;
                    }
                    i += n + 1;
                    continue;
                }
                i += if n % 2 == 0 {
                    n
                } else {
                    (n + 1).min(bytes.len() - i)
                };
                continue;
            }
            b'"' if escaped => return i, // the enclosing string ended
            b'\\' if in_string => {
                i += 2;
                continue;
            }
            b'"' => in_string = !in_string,
            b'{' | b'[' if !in_string => depth += 1,
            b'}' | b']' if !in_string => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    floor_char_boundary(text, from + MAX_BLOCK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spans_stay_on_char_boundaries() {
        for text in [
            "-----BEGIN é",
            "{é\"",
            "x{\\\"é",
            "name,url,username,password\né,\"é\n",
            "[é\\",
        ] {
            for rule in [
                "private-key-pem",
                "putty-private-key",
                "password-export-csv",
                "password-export-json",
                "eth-keystore-json",
                "gcp-service-account-json",
                "metamask-vault",
            ] {
                for start in (0..text.len()).filter(|&i| text.is_char_boundary(i)) {
                    for end in (start..=text.len()).filter(|&i| text.is_char_boundary(i)) {
                        if let Some((s, e)) = whole_file_span(rule, text, start, end) {
                            assert!(s <= e, "{rule} {text:?} {start}..{end} -> {s}..{e}");
                            let _ = &text[s..e];
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_empty_pem_block_and_enclosing_brace_with_quoted_braces() {
        let begin = concat!("-----BEGIN ", "PRIVATE KEY-----");
        let end = concat!("-----END ", "PRIVATE KEY-----");
        let empty = format!("{begin}\n{end}\n");
        assert_eq!(
            whole_file_span("private-key-pem", &empty, 0, begin.len()),
            None
        );

        let json = format!(
            r#"prefix {{"note": "}}", "type": "service_account", "private_key": "{begin}\nAAAA1111BBBB\n{end}\n"}} suffix"#
        );
        let pat = r#""type": "service_account""#;
        let start = json.find(pat).unwrap();
        let (s, e) = whole_file_span("gcp-service-account-json", &json, start, start + pat.len())
            .expect("should resolve enclosing JSON object");
        assert_eq!(s, json.find('{').unwrap(), "span={:?}", &json[s..e]);
        assert!(json[s..e].ends_with('}'));
        assert!(json[s..e].contains("AAAA1111BBBB"));
    }

    #[test]
    fn test_enclosing_brace_handles_raw_strings_and_quote_parity_traps() {
        let pem = concat!(
            "-----BEGIN ",
            "PRIVATE KEY-----\\nAAAA1111\\n",
            "-----END ",
            "PRIVATE KEY-----"
        );
        let pat = r#""type": "service_account""#;

        // `lo == 0` with an unmatched leading quote (e.g. Rust raw string literal).
        let raw_at_start = format!(r##"r#"{{"note": "}}", {pat}, "private_key": "{pem}"}}"#"##);
        let start = raw_at_start.find(pat).unwrap();
        let (s, _) = whole_file_span(
            "gcp-service-account-json",
            &raw_at_start,
            start,
            start + pat.len(),
        )
        .expect("should find opening brace even when lo == 0");
        assert_eq!(s, raw_at_start.find('{').unwrap());

        // Earlier `\"` collapses both `scan(false)` and `scan(true)` onto `in_string == true`;
        // fallback must still skip an inner `{` inside a string value and pick the real `{`.
        let trapped = format!(
            r##"let x = "a \" b"; r#"{{"msg": "hi {{ ", {pat}, "private_key": "{pem}"}}"#"##
        );
        let start = trapped.find(pat).unwrap();
        let (s, _) = whole_file_span(
            "gcp-service-account-json",
            &trapped,
            start,
            start + pat.len(),
        )
        .expect("should recover opening brace after backslash-quote parity trap");
        assert_eq!(s, trapped.find('{').unwrap(), "span={:?}", &trapped[s..]);
    }
}

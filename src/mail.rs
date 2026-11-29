//! In-memory email scanning: `.eml`, `.emlx`, and `.mbox` files.
//!
//! The raw message is scanned like any text file (headers and 7bit/8bit bodies,
//! with real line numbers). On top of that, every base64 / quoted-printable MIME
//! part is decoded in memory and scanned under a virtual path such as
//! `inbox.mbox::msg-12::config.env`, so secrets in attachments and encoded
//! bodies are found too. Archive attachments are opened when `--scan-archives`
//! is on. Mailboxes are streamed one message at a time, so their size is not
//! limited by `--max-file-size`.

use crate::archive::{detect_archive_kind, scan_archive_bytes, ArchiveScanResult};
use crate::filter::{decode_text, is_default_skipped_path};
use crate::model::Finding;
use crate::rules::RuleEngine;
use crate::scanner::{scan_text, ScanConfig};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

/// Maximum nesting of multiparts / forwarded messages / attachments to descend.
const MAX_MIME_DEPTH: usize = 12;

const MAIL_EXTENSIONS: &[&str] = &["eml", "emlx", "mbox", "mbx", "mbs"];

/// Header names that, on the first line of a file, mark it as an email message.
const MAIL_START_HEADERS: &[&str] = &[
    "return-path:",
    "received:",
    "delivered-to:",
    "x-mozilla-status:",
    "mime-version:",
    "message-id:",
    "x-gm-thrid:",
    "arc-seal:",
    "dkim-signature:",
];

/// True for files that are email by extension.
pub fn is_mail_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| MAIL_EXTENSIONS.iter().any(|m| e.eq_ignore_ascii_case(m)))
}

/// Content sniff for extension-less mail (Maildir `cur/` and `new/` files, Gmail
/// Takeout `.mbox` renamed, etc.). Only looks at the first header block.
pub fn looks_like_mail(bytes: &[u8]) -> bool {
    let starts_with_ci = |line: &[u8], prefix: &str| {
        line.len() >= prefix.len() && line[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    };
    let head = &bytes[..bytes.len().min(4096)];
    let mut lines = head.split(|&b| b == b'\n').map(trim_cr);
    let Some(first) = lines.next() else {
        return false;
    };
    // Cheap reject for the overwhelmingly common case (source files).
    if !first.starts_with(b"From ") && !MAIL_START_HEADERS.iter().any(|h| starts_with_ci(first, h))
    {
        return false;
    }
    // Require a real header block: a From/Subject/Content-Type header before the
    // first blank line.
    std::iter::once(first)
        .chain(lines)
        .take_while(|l| !l.is_empty())
        .any(|l| {
            ["from:", "subject:", "content-type:"]
                .iter()
                .any(|h| starts_with_ci(l, h))
        })
}

#[derive(Debug, Default)]
pub struct MailScanResult {
    pub messages: usize,
    pub parts_scanned: usize,
    pub parts_skipped: usize,
    pub bytes_scanned: u64,
    pub findings: Vec<Finding>,
}

/// Streams a mail file or mailbox from `reader` and scans every message.
pub fn scan_mail_reader<R: Read>(
    reader: R,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    depth: usize,
) -> MailScanResult {
    let mut reader = BufReader::with_capacity(256 * 1024, reader);
    let mut res = MailScanResult::default();
    let cap = cfg.max_archive_bytes.max(cfg.max_file_size) as usize;

    let mut line: Vec<u8> = Vec::with_capacity(1024);
    let mut msg: Vec<u8> = Vec::new();
    let mut line_no: usize = 0;
    let mut msg_start_line: usize = 1;
    let mut is_mbox = false;
    let mut prev_blank = true;
    let mut truncated = false;
    let mut msg_index = 0usize;

    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        line_no += 1;
        res.bytes_scanned += line.len() as u64;

        if line_no == 1 {
            if line.starts_with(b"From ") {
                is_mbox = true;
            } else if trim_cr(strip_lf(&line)).iter().all(u8::is_ascii_digit)
                && !strip_lf(&line).is_empty()
            {
                // Apple Mail `.emlx`: the first line is the message byte count.
                msg_start_line = 2;
                continue;
            }
        }

        let content = trim_cr(strip_lf(&line));
        if is_mbox && prev_blank && content.starts_with(b"From ") && !msg.is_empty() {
            msg_index += 1;
            process_message(
                &msg,
                msg_index,
                true,
                msg_start_line,
                truncated,
                display_path,
                engine,
                cfg,
                depth,
                &mut res,
            );
            msg.clear();
            truncated = false;
            msg_start_line = line_no;
        }
        prev_blank = content.is_empty();

        if msg.len() + line.len() <= cap {
            msg.extend_from_slice(&line);
        } else {
            truncated = true;
        }
    }
    if !msg.is_empty() {
        msg_index += 1;
        process_message(
            &msg,
            msg_index,
            is_mbox,
            msg_start_line,
            truncated,
            display_path,
            engine,
            cfg,
            depth,
            &mut res,
        );
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn process_message(
    msg: &[u8],
    index: usize,
    is_mbox: bool,
    start_line: usize,
    truncated: bool,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    depth: usize,
    res: &mut MailScanResult,
) {
    res.messages += 1;
    if truncated {
        res.parts_skipped += 1;
    }

    // 1. Raw pass: headers and unencoded bodies, with file line numbers.
    let mut raw = Vec::new();
    let text = String::from_utf8_lossy(msg);
    scan_text(&text, display_path, engine, cfg, &mut raw);
    for f in &mut raw {
        f.line += start_line - 1;
    }
    let mut seen: HashSet<(String, String)> = raw
        .iter()
        .map(|f| (f.rule_id.clone(), f.raw_secret.clone()))
        .collect();
    res.findings.extend(raw);

    if depth >= MAX_MIME_DEPTH {
        return;
    }

    // 2. Decoded pass: base64 / quoted-printable parts and attachments.
    let msg_path = if is_mbox {
        format!("{display_path}::msg-{index}")
    } else {
        display_path.to_string()
    };
    let mut walker = Walker {
        engine,
        cfg,
        budget: cfg.max_archive_bytes,
        part_counter: 0,
        msg_path: &msg_path,
        res,
        seen: &mut seen,
    };
    walker.walk_entity(msg, depth);
}

struct Walker<'a> {
    engine: &'a RuleEngine,
    cfg: &'a ScanConfig,
    budget: u64,
    part_counter: usize,
    msg_path: &'a str,
    res: &'a mut MailScanResult,
    /// `(rule_id, value)` pairs already reported for this message.
    seen: &'a mut HashSet<(String, String)>,
}

impl Walker<'_> {
    fn walk_entity(&mut self, entity: &[u8], depth: usize) {
        if depth >= MAX_MIME_DEPTH || self.budget == 0 {
            return;
        }
        let (head, body) = split_header_body(entity);
        let h = MimeHeaders::parse(head);

        if h.content_type.starts_with("multipart/") {
            if let Some(boundary) = h.boundary.as_deref() {
                for part in split_multipart(body, boundary) {
                    self.walk_entity(part, depth + 1);
                }
            }
            return;
        }

        if h.content_type == "message/rfc822" || h.content_type == "message/global" {
            match decode_body(body, &h.transfer_encoding) {
                Some(inner) => self.walk_entity(&inner, depth + 1),
                None => self.walk_entity(body, depth + 1),
            }
            return;
        }

        self.part_counter += 1;
        let name = h
            .filename
            .clone()
            .map(|n| n.replace("::", "_"))
            .unwrap_or_else(|| {
                format!(
                    "part-{}{}",
                    self.part_counter,
                    subtype_extension(&h.content_type)
                )
            });

        let decoded = decode_body(body, &h.transfer_encoding);
        let is_archive = detect_archive_kind(Path::new(&name)).is_some();
        let is_nested_mail = is_mail_path(Path::new(&name));

        // Unencoded text parts were already covered by the raw pass; only
        // unencoded *attachments* that need unpacking (archives, .eml) remain.
        let data: &[u8] = match decoded.as_deref() {
            Some(d) => d,
            None if is_archive || is_nested_mail => body,
            None => return,
        };

        let media = h.content_type.split('/').next().unwrap_or("");
        if matches!(media, "image" | "audio" | "video" | "font")
            || (!is_archive
                && !self.cfg.skip_default_excludes
                && is_default_skipped_path(Path::new(&name)))
        {
            self.res.parts_skipped += 1;
            return;
        }

        let part_path = format!("{}::{}", self.msg_path, name);
        if self.cfg.allowlist.is_path_allowed(&part_path)
            || self.cfg.allowlist.is_path_allowed(&name)
        {
            self.res.parts_skipped += 1;
            return;
        }
        let len = data.len() as u64;
        if len > self.budget {
            self.res.parts_skipped += 1;
            self.budget = 0;
            return;
        }
        self.budget -= len;

        let mut found = Vec::new();
        if let Some(kind) = detect_archive_kind(Path::new(&name)) {
            if !self.cfg.scan_archives {
                self.res.parts_skipped += 1;
                return;
            }
            let mut sub = ArchiveScanResult::default();
            let mut budget = self.budget;
            scan_archive_bytes(
                data,
                kind,
                &part_path,
                self.engine,
                self.cfg,
                depth + 1,
                &mut budget,
                &mut sub,
            );
            self.budget = budget;
            self.res.parts_scanned += sub.entries_scanned;
            self.res.parts_skipped += sub.entries_skipped;
            self.res.messages += sub.messages;
            found = sub.findings;
        } else if is_nested_mail || h.content_type.starts_with("message/") {
            let sub = scan_mail_reader(data, &part_path, self.engine, self.cfg, depth + 1);
            self.res.messages += sub.messages;
            self.res.parts_scanned += sub.parts_scanned;
            self.res.parts_skipped += sub.parts_skipped;
            found = sub.findings;
        } else if len > self.cfg.max_file_size {
            self.res.parts_skipped += 1;
            return;
        } else {
            match decode_text(data) {
                Some(text) => {
                    scan_text(&text, &part_path, self.engine, self.cfg, &mut found);
                    self.res.parts_scanned += 1;
                }
                None => {
                    self.res.parts_skipped += 1;
                    return;
                }
            }
        }

        for f in found {
            if self.seen.insert((f.rule_id.clone(), f.raw_secret.clone())) {
                self.res.findings.push(f);
            }
        }
    }
}

fn subtype_extension(content_type: &str) -> &'static str {
    match content_type {
        "text/plain" | "" => ".txt",
        "text/html" => ".html",
        "text/calendar" => ".ics",
        "text/csv" => ".csv",
        "application/json" => ".json",
        "application/xml" | "text/xml" => ".xml",
        _ => "",
    }
}

#[derive(Debug, Default)]
struct MimeHeaders {
    /// Lowercased `type/subtype`; empty means the RFC 2045 default (`text/plain`).
    content_type: String,
    boundary: Option<String>,
    /// Lowercased `Content-Transfer-Encoding`.
    transfer_encoding: String,
    filename: Option<String>,
}

impl MimeHeaders {
    fn parse(head: &[u8]) -> Self {
        let mut h = MimeHeaders::default();
        let mut name_param: Option<String> = None;
        for (name, value) in header_fields(head) {
            match name.as_str() {
                "content-type" => {
                    let (main, params) = parse_params(&value);
                    h.content_type = main;
                    for (k, v) in params {
                        match k.as_str() {
                            "boundary" => h.boundary = Some(v),
                            "name" | "name*" | "name*0" | "name*0*" if name_param.is_none() => {
                                name_param = Some(decode_rfc2231(&k, v))
                            }
                            _ => {}
                        }
                    }
                }
                "content-transfer-encoding" => {
                    h.transfer_encoding = value.trim().to_ascii_lowercase();
                }
                "content-disposition" => {
                    let (_, params) = parse_params(&value);
                    for (k, v) in params {
                        if k.starts_with("filename") && h.filename.is_none() {
                            h.filename = Some(decode_rfc2231(&k, v));
                        }
                    }
                }
                _ => {}
            }
        }
        if h.filename.is_none() {
            h.filename = name_param;
        }
        h.filename = h
            .filename
            .map(|f| {
                f.rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(&f)
                    .trim()
                    .to_string()
            })
            .filter(|f| !f.is_empty());
        h
    }
}

/// `filename*=utf-8''conf%20ig.env` → `conf ig.env`.
fn decode_rfc2231(key: &str, value: String) -> String {
    if !key.ends_with('*') {
        return value;
    }
    let encoded = match value.splitn(3, '\'').collect::<Vec<_>>().as_slice() {
        [_, _, rest] => rest.to_string(),
        _ => value,
    };
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(a), Some(b)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(a << 4 | b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Unfolded `(lowercased name, value)` pairs from a header block.
fn header_fields(head: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for raw in head.split(|&b| b == b'\n') {
        let line = trim_cr(raw);
        if line.is_empty() {
            continue;
        }
        if matches!(line[0], b' ' | b'\t') {
            if let Some((_, v)) = out.last_mut() {
                v.push(' ');
                v.push_str(String::from_utf8_lossy(line).trim());
            }
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue; // mbox `From ` separator or junk
        };
        let name = String::from_utf8_lossy(&line[..colon])
            .trim()
            .to_ascii_lowercase();
        if name.is_empty() || name.contains(' ') {
            continue;
        }
        let value = String::from_utf8_lossy(&line[colon + 1..])
            .trim()
            .to_string();
        out.push((name, value));
    }
    out
}

/// Splits `type/subtype; k=v; k2="v 2"` into the lowercased main value and params.
fn parse_params(value: &str) -> (String, Vec<(String, String)>) {
    let mut pieces: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for c in value.chars() {
        if escaped {
            cur.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => pieces.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    pieces.push(cur);
    let mut iter = pieces.into_iter();
    let main = iter.next().unwrap_or_default().trim().to_ascii_lowercase();
    let params = iter
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect();
    (main, params)
}

fn split_header_body(entity: &[u8]) -> (&[u8], &[u8]) {
    let mut pos = 0;
    while pos < entity.len() {
        let end = entity[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(entity.len(), |i| pos + i + 1);
        if trim_cr(strip_lf(&entity[pos..end])).is_empty() {
            return (&entity[..pos], &entity[end..]);
        }
        pos = end;
    }
    (entity, &[])
}

/// Returns the body parts between `--boundary` delimiter lines.
fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delim = format!("--{boundary}");
    let delim = delim.as_bytes();
    let mut parts = Vec::new();
    let mut part_start: Option<usize> = None;
    let mut pos = 0;
    while pos < body.len() {
        let end = body[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(body.len(), |i| pos + i + 1);
        let line = trim_cr(strip_lf(&body[pos..end]));
        if let Some(rest) = line.strip_prefix(delim) {
            let rest = trim_ascii_ws(rest);
            if rest.is_empty() || rest == b"--" {
                if let Some(s) = part_start {
                    parts.push(&body[s..pos]);
                }
                if rest == b"--" {
                    return parts;
                }
                part_start = Some(end);
            }
        }
        pos = end;
    }
    // Unterminated multipart: keep the trailing part.
    if let Some(s) = part_start {
        if s < body.len() {
            parts.push(&body[s..]);
        }
    }
    parts
}

/// Decodes a body per its transfer encoding; `None` when it is not encoded.
fn decode_body(body: &[u8], encoding: &str) -> Option<Vec<u8>> {
    match encoding {
        "base64" => Some(decode_base64(body)),
        "quoted-printable" => Some(decode_quoted_printable(body)),
        _ => None,
    }
}

/// Lenient base64 decoder: skips whitespace and junk, restarts after padding so
/// concatenated encoded blocks decode correctly.
pub fn decode_base64(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in input {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => {
                acc = 0;
                bits = 0;
                continue;
            }
            _ => continue,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

pub fn decode_quoted_printable(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let c = input[i];
        if c != b'=' {
            out.push(c);
            i += 1;
            continue;
        }
        // Soft line break: `=` followed by optional whitespace and a newline.
        let mut j = i + 1;
        while j < input.len() && matches!(input[j], b' ' | b'\t') {
            j += 1;
        }
        if j < input.len() && input[j] == b'\n' {
            i = j + 1;
            continue;
        }
        if j + 1 < input.len() && input[j] == b'\r' && input[j + 1] == b'\n' {
            i = j + 2;
            continue;
        }
        if i + 2 < input.len() {
            if let (Some(a), Some(b)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                out.push(a << 4 | b);
                i += 3;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_lf(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\n").unwrap_or(line)
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn trim_ascii_ws(s: &[u8]) -> &[u8] {
    let end = s
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(0, |i| i + 1);
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_and_qp() {
        assert_eq!(decode_base64(b"aGVsbG8g\r\nd29ybGQ="), b"hello world");
        assert_eq!(decode_base64(b"YQ==YQ=="), b"aa");
        assert_eq!(
            decode_quoted_printable(b"k=3Dv=\r\nalue=20x=\n"),
            b"k=value x"
        );
        assert_eq!(decode_quoted_printable(b"a=zz=4"), b"a=zz=4");
    }

    #[test]
    fn test_headers_and_params() {
        let head = b"Content-Type: multipart/mixed;\r\n\tboundary=\"b1; x\"\r\nContent-Disposition: attachment; filename*=utf-8''my%20key.env\r\n";
        let h = MimeHeaders::parse(head);
        assert_eq!(h.content_type, "multipart/mixed");
        assert_eq!(h.boundary.as_deref(), Some("b1; x"));
        assert_eq!(h.filename.as_deref(), Some("my key.env"));
    }

    #[test]
    fn test_split_multipart() {
        let body = b"preamble\n--b\nA: 1\n\none\n--b\n\ntwo\n--b--\nepilogue\n";
        let parts = split_multipart(body, "b");
        assert_eq!(parts, vec![&b"A: 1\n\none\n"[..], &b"\ntwo\n"[..]]);
    }

    #[test]
    fn test_sniff() {
        assert!(looks_like_mail(
            b"Return-Path: <a@b.io>\nFrom: a@b.io\nSubject: hi\n\nbody"
        ));
        assert!(looks_like_mail(
            b"From a@b.io Mon Jan 1 00:00:00 2024\nFrom: a@b.io\n\nx"
        ));
        assert!(!looks_like_mail(b"From: a\nTo: b\n"));
        assert!(!looks_like_mail(b"fn main() {}\n"));
    }
}

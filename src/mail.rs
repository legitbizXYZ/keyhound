//! In-memory email scanning: `.eml`, `.emlx`, and `.mbox` files.
//!
//! The raw message is scanned like any text file (headers and 7bit/8bit bodies,
//! with real line numbers). On top of that, every base64 / quoted-printable MIME
//! part is decoded in memory and scanned under a virtual path such as
//! `inbox.mbox::msg-12::config.env`, so secrets in attachments and encoded
//! bodies are found too. Archive attachments are opened when `--scan-archives`
//! is on. Mailboxes are streamed one message at a time, so their size is not
//! limited by `--max-file-size`.

use crate::archive::{
    detect_archive_kind, scan_archive_bytes_with_decompress_budget, ArchiveScanResult,
    GZIP_EXPANSION_FACTOR,
};
use crate::filter::{decode_text, is_default_skipped_path};
use crate::model::{content_digest, Finding, Unscanned};
use crate::rules::RuleEngine;
use crate::scanner::{is_text, scan_text, too_large, ScanConfig};
use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, BufReader, Read};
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
    pub unscanned: Vec<Unscanned>,
    pub findings: Vec<Finding>,
}

impl MailScanResult {
    fn not_scanned(&mut self, path: &str, reason: impl Into<String>) {
        self.parts_skipped += 1;
        self.unscanned.push(Unscanned {
            path: path.to_string(),
            reason: reason.into(),
        });
    }
}

/// Streams a mail file or mailbox from `reader` and scans every message.
pub fn scan_mail_reader<R: Read>(
    reader: R,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    depth: usize,
) -> MailScanResult {
    scan_mail_reader_nested(reader, display_path, engine, cfg, depth, 0, None, None)
}

/// Like [`scan_mail_reader`], tracking MIME nesting depth and archive nesting
/// depth independently so zip/tar attachments inside forwarded or nested
/// multipart emails are not falsely capped by `archive::MAX_NESTING_DEPTH`.
/// When `shared_budget` / `shared_decompress` are `Some`, decoded parts share the
/// enclosing container's budgets.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_mail_reader_nested<R: Read>(
    reader: R,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    mime_depth: usize,
    archive_depth: usize,
    mut shared_budget: Option<&mut u64>,
    mut shared_decompress: Option<&mut u64>,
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
    let mut msg_started = false;
    let is_emlx = Path::new(display_path.rsplit("::").next().unwrap_or(display_path))
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("emlx"));
    let mut in_continuation = false;
    let mut msg_index = 0usize;
    let mut emlx_remaining: Option<u64> = None;

    loop {
        if emlx_remaining == Some(0) || cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
            break;
        }
        let read_res = match emlx_remaining {
            Some(rem) => read_line_capped(&mut reader.by_ref().take(rem), &mut line, cap),
            None => read_line_capped(&mut reader, &mut line, cap),
        };
        let lr = match read_res {
            Ok(lr) if lr.bytes == 0 => break,
            Ok(lr) => {
                res.bytes_scanned += lr.bytes;
                if let Some(ref mut rem) = emlx_remaining {
                    *rem = rem.saturating_sub(lr.bytes);
                }
                lr
            }
            Err(e) => {
                res.not_scanned(
                    display_path,
                    format!("unreadable after line {line_no}: {e}"),
                );
                break;
            }
        };
        if in_continuation {
            // Draining the remainder of an oversized line already truncated earlier:
            // do not bump `line_no` or treat mid-line bytes as an mbox `From ` separator.
            in_continuation = !lr.saw_nl;
            continue;
        }
        line_no += 1;
        in_continuation = !lr.saw_nl;
        let line_cut = lr.cut;

        let content = trim_cr(strip_lf(&line));
        if line_no == 1 {
            if line.starts_with(b"From ") {
                is_mbox = true;
            } else if is_emlx {
                // Apple Mail `.emlx`: line 1 is the message byte count (often space-padded).
                let count_bytes = content.trim_ascii();
                if !line_cut
                    && !count_bytes.is_empty()
                    && count_bytes.iter().all(u8::is_ascii_digit)
                {
                    if let Some(n) = std::str::from_utf8(count_bytes)
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        emlx_remaining = Some(n);
                        msg_start_line = 2;
                        continue;
                    }
                }
            }
        }

        let content = trim_cr(strip_lf(&line));
        if is_mbox && prev_blank && content.starts_with(b"From ") && msg_started {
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
                mime_depth,
                archive_depth,
                shared_budget.as_deref_mut(),
                shared_decompress.as_deref_mut(),
                &mut res,
            );
            msg.clear();
            truncated = false;
            msg_start_line = line_no;
        }
        prev_blank = content.is_empty();
        msg_started = true;
        truncated |= line_cut;

        // Once a line is dropped, drop the rest too: later lines would otherwise be
        // reported at the wrong line numbers.
        if !truncated && msg.len() + line.len() <= cap {
            msg.extend_from_slice(&line);
        } else {
            truncated = true;
            if !is_mbox {
                break; // nothing more to find in this message
            }
        }
    }
    if !msg.is_empty() || (msg_started && truncated) {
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
            mime_depth,
            archive_depth,
            shared_budget,
            shared_decompress,
            &mut res,
        );
    }
    res
}

struct LineRead {
    bytes: u64,
    cut: bool,
    saw_nl: bool,
}

/// Reads one line into `line`, keeping at most `cap` bytes of it: a mailbox without line
/// breaks must not be read into memory whole. Returns the bytes consumed, whether the
/// line was cut, and whether a terminating `\n` (or EOF) was reached.
fn read_line_capped<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    cap: usize,
) -> io::Result<LineRead> {
    line.clear();
    let mut total = reader.by_ref().take(cap as u64).read_until(b'\n', line)? as u64;
    if line.last() == Some(&b'\n') || (total as usize) < cap {
        return Ok(LineRead {
            bytes: total,
            cut: false,
            saw_nl: true,
        });
    }
    let mut rest = Vec::new();
    loop {
        rest.clear();
        let n = reader
            .by_ref()
            .take(64 * 1024)
            .read_until(b'\n', &mut rest)? as u64;
        total += n;
        if n == 0 || rest.last() == Some(&b'\n') {
            return Ok(LineRead {
                bytes: total,
                cut: true,
                saw_nl: true,
            });
        }
        if total > (cap as u64).max(1 << 20).saturating_mul(4) {
            return Ok(LineRead {
                bytes: total,
                cut: true,
                saw_nl: false,
            });
        }
    }
}

/// Deduplication key within a single message. Whole-file signature rules include a
/// digest of their body so two distinct private keys in unnamed parts are not collapsed.
fn dedup_key(f: &Finding) -> (String, String) {
    if f.signature_only {
        if let Some(ref c) = f.raw_content {
            return (f.rule_id.clone(), content_digest(c));
        }
    }
    (f.rule_id.clone(), f.raw_secret.clone())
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
    mime_depth: usize,
    archive_depth: usize,
    shared_budget: Option<&mut u64>,
    shared_decompress: Option<&mut u64>,
    res: &mut MailScanResult,
) {
    res.messages += 1;
    let msg_path = if is_mbox {
        format!("{display_path}::msg-{index}")
    } else {
        display_path.to_string()
    };
    if truncated {
        res.not_scanned(
            &msg_path,
            "over --max-archive-size, rest of message not read",
        );
    }
    if msg.is_empty() {
        return;
    }

    // 1. Raw pass: headers and unencoded bodies, with file line numbers.
    let mut raw = Vec::new();
    let text = String::from_utf8_lossy(msg);
    scan_text(&text, display_path, engine, cfg, &mut raw);
    let mut raw_lines: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for f in &mut raw {
        raw_lines.entry(dedup_key(f)).or_default().push(f.line);
        f.line += start_line - 1;
    }
    let mut seen: HashSet<(String, String)> = raw.iter().map(dedup_key).collect();
    res.findings.extend(raw);

    if mime_depth >= MAX_MIME_DEPTH {
        return;
    }

    // 2. Decoded pass: base64 / quoted-printable parts and attachments.
    let mut local_budget = cfg.max_archive_bytes;
    let budget = shared_budget.unwrap_or(&mut local_budget);
    let mut local_decompress = (*budget).saturating_mul(GZIP_EXPANSION_FACTOR);
    let decompress_budget = shared_decompress.unwrap_or(&mut local_decompress);
    let mut walker = Walker {
        engine,
        cfg,
        budget,
        decompress_budget,
        part_counter: 0,
        archive_depth,
        msg_path: &msg_path,
        msg,
        raw_lines: &raw_lines,
        depth_reported: false,
        budget_reported: false,
        res,
        seen: &mut seen,
    };
    walker.walk_entity(msg, mime_depth);
}

struct Walker<'a> {
    engine: &'a RuleEngine,
    cfg: &'a ScanConfig,
    budget: &'a mut u64,
    decompress_budget: &'a mut u64,
    part_counter: usize,
    archive_depth: usize,
    msg_path: &'a str,
    /// The raw message, and on which of its lines the raw pass found what.
    msg: &'a [u8],
    raw_lines: &'a HashMap<(String, String), Vec<usize>>,
    depth_reported: bool,
    budget_reported: bool,
    res: &'a mut MailScanResult,
    /// `(rule_id, value_or_digest)` pairs already reported in inline/raw parts of this message.
    seen: &'a mut HashSet<(String, String)>,
}

impl Walker<'_> {
    fn report_budget_exhausted(&mut self, entity: &[u8]) {
        if !self.budget_reported && !trim_ascii_ws(entity).is_empty() {
            self.budget_reported = true;
            self.res.not_scanned(
                self.msg_path,
                "over --max-archive-size, remaining parts not read",
            );
        }
    }

    fn walk_entity(&mut self, entity: &[u8], depth: usize) {
        if self.cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
            return;
        }
        if depth >= MAX_MIME_DEPTH {
            if !self.depth_reported && !trim_ascii_ws(entity).is_empty() {
                self.depth_reported = true;
                self.res
                    .not_scanned(self.msg_path, "nested too deep, inner parts not decoded");
            }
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
            let is_encoded = matches!(h.transfer_encoding.as_str(), "base64" | "quoted-printable");
            if is_encoded {
                self.part_counter += 1;
                let is_named = h.filename.is_some();
                let name = h
                    .filename
                    .clone()
                    .map(|n| n.replace("::", "_"))
                    .unwrap_or_else(|| format!("part-{}.eml", self.part_counter));
                let part_path = format!("{}::{}", self.msg_path, name);
                let by_name = self.cfg.allowlist.is_path_allowed(&name);
                if by_name {
                    self.cfg.tally_allowed_path(&part_path);
                }
                if by_name || self.cfg.is_path_allowed(&part_path) {
                    self.res.parts_skipped += 1;
                    return;
                }
                if *self.budget == 0 {
                    self.report_budget_exhausted(body);
                    return;
                }
                let inner = decode_body(body, &h.transfer_encoding).unwrap_or_default();
                let len = inner.len() as u64;
                if len > *self.budget {
                    self.res.not_scanned(&part_path, "over --max-archive-size");
                    *self.budget = 0;
                    return;
                }
                *self.budget -= len;
                let sub = scan_mail_reader_nested(
                    &inner[..],
                    &part_path,
                    self.engine,
                    self.cfg,
                    depth + 1,
                    self.archive_depth,
                    Some(self.budget),
                    Some(self.decompress_budget),
                );
                self.res.messages += sub.messages;
                self.res.parts_scanned += sub.parts_scanned;
                self.res.parts_skipped += sub.parts_skipped;
                self.res.unscanned.extend(sub.unscanned);
                self.push_findings(sub.findings, body, is_named);
            } else {
                if let Some(ref raw_name) = h.filename {
                    let name = raw_name.replace("::", "_");
                    let part_path = format!("{}::{}", self.msg_path, name);
                    let by_name = self.cfg.allowlist.is_path_allowed(&name);
                    if by_name {
                        self.cfg.tally_allowed_path(&part_path);
                    }
                    if by_name || self.cfg.is_path_allowed(&part_path) {
                        self.res.parts_skipped += 1;
                        return;
                    }
                }
                self.walk_entity(body, depth + 1);
            }
            return;
        }

        self.part_counter += 1;
        let is_named_attachment = h.filename.is_some();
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

        let is_archive = detect_archive_kind(Path::new(&name)).is_some();
        if is_archive && !self.cfg.scan_archives {
            self.res.parts_skipped += 1;
            return;
        }
        let media = h.content_type.split('/').next().unwrap_or("");
        let is_svg = h.content_type == "image/svg+xml";
        if (matches!(media, "image" | "audio" | "video" | "font") && !is_svg)
            || (!is_archive
                && !self.cfg.skip_default_excludes
                && is_default_skipped_path(Path::new(&name)))
        {
            self.res.parts_skipped += 1;
            return;
        }

        let is_encoded = matches!(h.transfer_encoding.as_str(), "base64" | "quoted-printable");
        let is_nested_mail = is_mail_path(Path::new(&name));
        // Unencoded text parts were already covered by the raw pass; only
        // unencoded *attachments* that need unpacking (archives, .eml) remain.
        if !is_encoded && !is_archive && !is_nested_mail {
            return;
        }

        let part_path = format!("{}::{}", self.msg_path, name);
        let by_name = self.cfg.allowlist.is_path_allowed(&name);
        if by_name {
            self.cfg.tally_allowed_path(&part_path);
        }
        if by_name || self.cfg.is_path_allowed(&part_path) {
            self.res.parts_skipped += 1;
            return;
        }
        if *self.budget == 0 {
            self.report_budget_exhausted(body);
            return;
        }

        let decoded = decode_body(body, &h.transfer_encoding);
        let data: &[u8] = decoded.as_deref().unwrap_or(body);
        let len = data.len() as u64;
        if len > *self.budget {
            self.res.not_scanned(&part_path, "over --max-archive-size");
            *self.budget = 0;
            return;
        }
        *self.budget -= len;

        let mut found = Vec::new();
        if let Some(kind) = detect_archive_kind(Path::new(&name)) {
            let mut sub = ArchiveScanResult::default();
            scan_archive_bytes_with_decompress_budget(
                data,
                kind,
                &part_path,
                self.engine,
                self.cfg,
                self.archive_depth,
                self.budget,
                self.decompress_budget,
                &mut sub,
            );
            self.res.parts_scanned += sub.entries_scanned;
            self.res.parts_skipped += sub.entries_skipped;
            self.res.messages += sub.messages;
            self.res.unscanned.extend(sub.unscanned);
            found = sub.findings;
        } else if is_nested_mail || h.content_type.starts_with("message/") {
            let sub = scan_mail_reader_nested(
                data,
                &part_path,
                self.engine,
                self.cfg,
                depth + 1,
                self.archive_depth,
                Some(self.budget),
                Some(self.decompress_budget),
            );
            self.res.messages += sub.messages;
            self.res.parts_scanned += sub.parts_scanned;
            self.res.parts_skipped += sub.parts_skipped;
            self.res.unscanned.extend(sub.unscanned);
            found = sub.findings;
        } else if len > self.cfg.max_file_size {
            if is_text(&data[..data.len().min(8192)]) {
                self.res.not_scanned(&part_path, too_large(len));
            } else {
                self.res.parts_skipped += 1;
            }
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

        self.push_findings(found, body, is_named_attachment);
    }

    fn push_findings(&mut self, found: Vec<Finding>, body: &[u8], is_named_attachment: bool) {
        let own_lines = self.lines_of(body);
        for f in found {
            let key = dedup_key(&f);
            // Distinct named attachments (e.g. two keystores, two private keys, or
            // an attachment whose PEM header was also mentioned in the email body)
            // are independent files and must not suppress each other. Only what the raw
            // pass saw in this very part is the same occurrence.
            let is_new = if is_named_attachment {
                !own_lines.as_ref().is_some_and(|lines| {
                    self.raw_lines
                        .get(&key)
                        .is_some_and(|l| l.iter().any(|n| lines.contains(n)))
                })
            } else {
                self.seen.insert(key)
            };
            if is_new {
                self.res.findings.push(f);
            }
        }
    }

    /// Line numbers `part` occupies in the raw message, or `None` when it was decoded
    /// out of another part.
    fn lines_of(&self, part: &[u8]) -> Option<std::ops::RangeInclusive<usize>> {
        let base = self.msg.as_ptr() as usize;
        let start = (part.as_ptr() as usize).checked_sub(base)?;
        let end = start
            .checked_add(part.len())
            .filter(|&e| e <= self.msg.len())?;
        let newlines = |b: &[u8]| b.iter().filter(|&&c| c == b'\n').count();
        let first = newlines(&self.msg[..start]) + 1;
        Some(first..=first + newlines(&self.msg[start..end]))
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
        "image/svg+xml" => ".svg",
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
                    h.boundary =
                        extract_rfc2231_param(&params, "boundary").filter(|b| !b.is_empty());
                    if name_param.is_none() {
                        name_param = extract_rfc2231_param(&params, "name");
                    }
                }
                "content-transfer-encoding" => {
                    h.transfer_encoding = value.trim().to_ascii_lowercase();
                }
                "content-disposition" => {
                    let (_, params) = parse_params(&value);
                    if h.filename.is_none() {
                        h.filename = extract_rfc2231_param(&params, "filename");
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

/// Extracts a MIME parameter supporting plain (`filename=x`), RFC 2231 extended
/// (`filename*=utf-8''x%20y`), and multi-segment continuations
/// (`filename*0*=utf-8''a; filename*1*=b.zip` or `filename*0="a"; filename*1="b.zip"`).
fn extract_rfc2231_param(params: &[(String, String)], base: &str) -> Option<String> {
    let ext_key = format!("{base}*");
    if let Some((_, v)) = params.iter().find(|(k, _)| k == &ext_key) {
        return Some(decode_percent_value(strip_rfc2231_charset(v)));
    }

    let prefix = format!("{base}*");
    let mut segments: Vec<(u32, bool, &str)> = Vec::new();
    for (k, v) in params {
        if let Some(rest) = k.strip_prefix(&prefix) {
            let (digits, encoded) = match rest.strip_suffix('*') {
                Some(d) => (d, true),
                None => (rest, false),
            };
            if !digits.is_empty() {
                if let Ok(idx) = digits.parse::<u32>() {
                    segments.push((idx, encoded, v.as_str()));
                }
            }
        }
    }
    if !segments.is_empty() {
        segments.sort_by_key(|(idx, _, _)| *idx);
        // Decode percent escapes into one byte buffer before converting to UTF-8 so a
        // multi-byte sequence split across continuation segments stays intact.
        let mut bytes: Vec<u8> = Vec::new();
        for (idx, encoded, val) in segments {
            if encoded {
                let raw = if idx == 0 {
                    strip_rfc2231_charset(val)
                } else {
                    val
                };
                decode_percent_bytes(raw, &mut bytes);
            } else {
                bytes.extend_from_slice(val.as_bytes());
            }
        }
        return Some(String::from_utf8_lossy(&bytes).into_owned());
    }

    params
        .iter()
        .find(|(k, _)| k == base)
        .map(|(_, v)| v.clone())
}

fn strip_rfc2231_charset(value: &str) -> &str {
    let mut parts = value.splitn(3, '\'');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(_), Some(_), Some(rest)) => rest,
        _ => value,
    }
}

/// Decodes `%XX` byte escapes into UTF-8 text (`my%20key.env` -> `my key.env`).
fn decode_percent_value(encoded: &str) -> String {
    let mut out = Vec::with_capacity(encoded.len());
    decode_percent_bytes(encoded, &mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_percent_bytes(encoded: &str, out: &mut Vec<u8>) {
    let bytes = encoded.as_bytes();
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
/// Preserves leading/trailing whitespace inside quoted parameter values (e.g. boundaries).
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
            '\\' if in_quotes => {
                cur.push(c);
                escaped = true;
            }
            '"' => {
                cur.push(c);
                in_quotes = !in_quotes;
            }
            ';' if !in_quotes => pieces.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    pieces.push(cur);
    let mut iter = pieces.into_iter();
    let main = iter.next().unwrap_or_default().trim().to_ascii_lowercase();
    let params = iter
        .filter_map(|p| {
            let (k, raw_v) = p.split_once('=')?;
            let key = k.trim().to_ascii_lowercase();
            let raw_v = raw_v.trim();
            let val = if let Some(inner) = raw_v.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
            {
                let mut unescaped = String::with_capacity(inner.len());
                let mut esc = false;
                for ch in inner.chars() {
                    if esc {
                        unescaped.push(ch);
                        esc = false;
                    } else if ch == '\\' {
                        esc = true;
                    } else {
                        unescaped.push(ch);
                    }
                }
                if esc {
                    unescaped.push('\\');
                }
                unescaped
            } else {
                raw_v.to_string()
            };
            Some((key, val))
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
/// Strips the RFC 2046 leading CRLF/LF belonging to each delimiter line.
fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    if boundary.is_empty() {
        return Vec::new();
    }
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
                    let part = trim_cr(strip_lf(&body[s..pos]));
                    parts.push(part);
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
        assert_eq!(parts, vec![&b"A: 1\n\none"[..], &b"\ntwo"[..]]);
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

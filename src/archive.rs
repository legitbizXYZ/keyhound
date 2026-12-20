use crate::filter::{decode_text, is_default_skipped_path};
use crate::mail::{is_mail_path, looks_like_mail, scan_mail_reader_nested};
use crate::model::{Finding, Unscanned};
use crate::rules::RuleEngine;
use crate::scanner::{is_text, scan_text, too_large, ScanConfig, SNIFF_LEN};
use flate2::read::MultiGzDecoder;
use std::cell::Cell;
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek};
use std::path::Path;
use std::rc::Rc;
use tar::Archive as TarArchive;
use zip::ZipArchive;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    Tar,
    TarGz,
    Zip,
}

/// Detects supported archive formats by filename / extension.
pub fn detect_archive_kind(path: &Path) -> Option<ArchiveKind> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") || name.ends_with(".crate") {
        return Some(ArchiveKind::TarGz);
    }
    if name.ends_with(".tar") {
        return Some(ArchiveKind::Tar);
    }
    if name.ends_with(".zip")
        || name.ends_with(".whl")
        || name.ends_with(".jar")
        || name.ends_with(".war")
        || name.ends_with(".nupkg")
        || name.ends_with(".xpi")
    {
        return Some(ArchiveKind::Zip);
    }
    None
}

#[derive(Debug, Default)]
pub struct ArchiveScanResult {
    pub entries_scanned: usize,
    pub entries_skipped: usize,
    pub bytes_scanned: u64,
    /// Email messages found inside the archive (`.eml` / `.mbox` entries).
    pub messages: usize,
    pub unscanned: Vec<Unscanned>,
    pub findings: Vec<Finding>,
}

impl ArchiveScanResult {
    fn not_scanned(&mut self, path: &str, reason: impl Into<String>) {
        self.entries_skipped += 1;
        self.unscanned.push(Unscanned {
            path: path.to_string(),
            reason: reason.into(),
        });
    }
}

const OVER_ARCHIVE_LIMIT: &str = "over --max-archive-size, remaining entries not read";
const UNREADABLE: &str = "not a readable archive";

/// Maximum depth of archives-within-archives to descend into (e.g. a `.jar` in a `.war`).
const MAX_NESTING_DEPTH: usize = 2;

/// Multiplier over `max_archive_bytes` for the total number of bytes we are willing
/// to *decompress* from a gzip stream (shared across nested `.tar.gz` archives and
/// email attachments), including bytes of entries that are skipped (too large /
/// excluded). Tar entries can only be skipped by reading through them, so without
/// this cap a small archive holding huge zero-filled entries costs unbounded CPU.
pub(crate) const GZIP_EXPANSION_FACTOR: u64 = 4;

/// Reader that fails once a shared byte budget drops to zero and more bytes follow.
struct CappedReader<R> {
    inner: R,
    remaining: Rc<Cell<u64>>,
    exceeded: Rc<Cell<bool>>,
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let rem = self.remaining.get();
        if rem == 0 {
            // Probe one byte: hitting EOF at the exact cap is valid, exceeding it is not.
            let mut probe = [0u8; 1];
            if self.inner.read(&mut probe)? == 0 {
                return Ok(0);
            }
            self.exceeded.set(true);
            return Err(io::Error::other("archive decompression limit exceeded"));
        }
        let max = buf.len().min(rem.min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut buf[..max])?;
        self.remaining.set(rem - n as u64);
        Ok(n)
    }
}

/// Scans an archive in memory without extracting anything to disk.
/// Protects against zip/gzip bombs using per-entry and per-archive uncompressed byte limits.
/// Returns the reason when the archive could not be opened.
pub fn scan_archive(
    path: &Path,
    display_path: &str,
    kind: ArchiveKind,
    engine: &RuleEngine,
    cfg: &ScanConfig,
) -> Result<ArchiveScanResult, String> {
    let file = File::open(path).map_err(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => "permission denied".to_string(),
        _ => format!("unreadable: {e}"),
    })?;
    let mut result = ArchiveScanResult::default();
    let mut budget = cfg.max_archive_bytes;
    let decompress_budget = Rc::new(Cell::new(budget.saturating_mul(GZIP_EXPANSION_FACTOR)));
    scan_archive_reader(
        BufReader::with_capacity(64 * 1024, file),
        kind,
        display_path,
        engine,
        cfg,
        0,
        &mut budget,
        &decompress_budget,
        &mut result,
    )
    .ok_or(UNREADABLE)?;
    Ok(result)
}

/// Scans an archive that is already in memory (e.g. an email attachment).
#[allow(clippy::too_many_arguments)]
pub fn scan_archive_bytes(
    data: &[u8],
    kind: ArchiveKind,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    depth: usize,
    budget: &mut u64,
    result: &mut ArchiveScanResult,
) {
    let mut decompress_budget = (*budget).saturating_mul(GZIP_EXPANSION_FACTOR);
    scan_archive_bytes_with_decompress_budget(
        data,
        kind,
        display_path,
        engine,
        cfg,
        depth,
        budget,
        &mut decompress_budget,
        result,
    );
}

/// Like [`scan_archive_bytes`], sharing a caller-owned gzip decompression cap across
/// sibling/nested archives so multiple `.tar.gz` attachments cannot multiply the limit.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_archive_bytes_with_decompress_budget(
    data: &[u8],
    kind: ArchiveKind,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    depth: usize,
    budget: &mut u64,
    decompress_budget: &mut u64,
    result: &mut ArchiveScanResult,
) {
    if depth > MAX_NESTING_DEPTH {
        result.not_scanned(display_path, "nested too deep");
        return;
    }
    let cell = Rc::new(Cell::new(*decompress_budget));
    let ok = scan_archive_reader(
        Cursor::new(data),
        kind,
        display_path,
        engine,
        cfg,
        depth,
        budget,
        &cell,
        result,
    )
    .is_some();
    *decompress_budget = cell.get();
    if !ok {
        result.not_scanned(display_path, UNREADABLE);
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_archive_reader<R: Read + Seek>(
    reader: R,
    kind: ArchiveKind,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    depth: usize,
    budget: &mut u64,
    decompress_budget: &Rc<Cell<u64>>,
    result: &mut ArchiveScanResult,
) -> Option<()> {
    match kind {
        ArchiveKind::Tar => {
            scan_tar_stream(
                reader,
                display_path,
                engine,
                cfg,
                depth,
                budget,
                decompress_budget,
                result,
                &|| false,
            )?;
        }
        ArchiveKind::TarGz => {
            let exceeded = Rc::new(Cell::new(false));
            let capped = CappedReader {
                inner: MultiGzDecoder::new(reader),
                remaining: Rc::clone(decompress_budget),
                exceeded: exceeded.clone(),
            };
            let over_limit = || exceeded.get();
            scan_tar_stream(
                capped,
                display_path,
                engine,
                cfg,
                depth,
                budget,
                decompress_budget,
                result,
                &over_limit,
            )?;
        }
        ArchiveKind::Zip => {
            let mut archive = ZipArchive::new(reader).ok()?;
            scan_zip_archive(
                &mut archive,
                display_path,
                engine,
                cfg,
                depth,
                budget,
                decompress_budget,
                result,
            );
        }
    }
    Some(())
}

/// Reads at most `min(max_file_size, budget) + 1` bytes of an entry, charging the
/// archive budget. Fails with the reason if the entry is corrupt or exceeds either
/// limit (a truncated partial entry is never scanned).
fn read_entry<R: Read>(
    entry: R,
    cfg: &ScanConfig,
    budget: &mut u64,
    buf: &mut Vec<u8>,
) -> Result<(), String> {
    let limit = cfg.max_file_size.min(*budget);
    buf.clear();
    let read = entry.take(limit.saturating_add(1)).read_to_end(buf);
    *budget = budget.saturating_sub(buf.len() as u64);
    match read {
        Err(e) => Err(format!("corrupt or truncated: {e}")),
        Ok(_) if buf.len() as u64 <= limit => Ok(()),
        Ok(_) if limit < cfg.max_file_size => Err("over --max-archive-size".into()),
        Ok(_) => Err("over --max-file-size".into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_entry(
    buf: &[u8],
    inner_path: &str,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    depth: usize,
    budget: &mut u64,
    decompress_budget: &Rc<Cell<u64>>,
    result: &mut ArchiveScanResult,
) {
    let normalized_inner = inner_path.replace('\\', "/");
    let full_path = format!("{display_path}::{inner_path}");
    if let Some(kind) = detect_archive_kind(Path::new(&normalized_inner)) {
        if depth < MAX_NESTING_DEPTH {
            let before = result.entries_scanned;
            if scan_archive_reader(
                Cursor::new(buf),
                kind,
                &full_path,
                engine,
                cfg,
                depth + 1,
                budget,
                decompress_budget,
                result,
            )
            .is_none()
            {
                result.not_scanned(&full_path, UNREADABLE);
            } else if result.entries_scanned == before {
                result.entries_skipped += 1;
            }
        } else {
            result.not_scanned(&full_path, "nested too deep");
        }
        return;
    }
    if cfg.scan_mail && (is_mail_path(Path::new(&normalized_inner)) || looks_like_mail(buf)) {
        let mut db = decompress_budget.get();
        let sub = scan_mail_reader_nested(
            buf,
            &full_path,
            engine,
            cfg,
            0,
            depth + 1,
            Some(budget),
            Some(&mut db),
        );
        decompress_budget.set(db);
        result.entries_scanned += 1;
        result.entries_skipped += sub.parts_skipped;
        result.bytes_scanned += buf.len() as u64;
        result.messages += sub.messages;
        result.unscanned.extend(sub.unscanned);
        result.findings.extend(sub.findings);
        return;
    }
    match decode_text(buf) {
        Some(text) => {
            scan_text(&text, &full_path, engine, cfg, &mut result.findings);
            result.entries_scanned += 1;
            result.bytes_scanned += buf.len() as u64;
        }
        None => result.entries_skipped += 1,
    }
}

/// Returns `None` when the stream is not a tar archive at all. `over_limit` tells
/// whether reading stopped because of the decompression limit.
#[allow(clippy::too_many_arguments)]
fn scan_tar_stream<R: Read>(
    reader: R,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    depth: usize,
    budget: &mut u64,
    decompress_budget: &Rc<Cell<u64>>,
    result: &mut ArchiveScanResult,
    over_limit: &dyn Fn() -> bool,
) -> Option<()> {
    let mut archive = TarArchive::new(reader);
    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);

    for (index, entry_res) in archive.entries().ok()?.enumerate() {
        if cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
            break;
        }
        let entry = match entry_res {
            Ok(e) => e,
            // A corrupt or capped stream cannot be resynchronised.
            Err(_) if over_limit() => {
                result.not_scanned(display_path, OVER_ARCHIVE_LIMIT);
                break;
            }
            Err(_) if index == 0 => return None,
            Err(_) => {
                result.not_scanned(
                    display_path,
                    "corrupt or truncated, remaining entries not read",
                );
                break;
            }
        };

        if !entry.header().entry_type().is_file() {
            continue;
        }

        let inner_path = match entry.path() {
            Ok(p) => p.to_string_lossy().to_string(),
            Err(_) => {
                result.entries_skipped += 1;
                continue;
            }
        };

        let declared_size = entry.size();
        if declared_size == 0 || should_skip_inner_entry(&inner_path, display_path, cfg) {
            result.entries_skipped += 1;
            continue;
        }
        if *budget == 0 {
            result.not_scanned(display_path, OVER_ARCHIVE_LIMIT);
            break;
        }
        if declared_size > cfg.max_file_size {
            let mut head = Vec::new();
            let _ = entry.take(SNIFF_LEN).read_to_end(&mut head);
            if over_limit() {
                result.not_scanned(display_path, OVER_ARCHIVE_LIMIT);
                break;
            }
            let normalized = inner_path.replace('\\', "/");
            let nested = detect_archive_kind(Path::new(&normalized)).is_some();
            if nested || is_text(&head) {
                let full = format!("{display_path}::{inner_path}");
                result.not_scanned(&full, too_large(declared_size));
            } else {
                result.entries_skipped += 1;
            }
            continue;
        }
        if let Err(reason) = read_entry(entry, cfg, budget, &mut buf) {
            if over_limit() {
                result.not_scanned(display_path, OVER_ARCHIVE_LIMIT);
                break;
            }
            let full = format!("{display_path}::{inner_path}");
            result.not_scanned(&full, reason);
            continue;
        }
        handle_entry(
            &buf,
            &inner_path,
            display_path,
            engine,
            cfg,
            depth,
            budget,
            decompress_budget,
            result,
        );
    }
    Some(())
}

#[allow(clippy::too_many_arguments)]
fn scan_zip_archive<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    depth: usize,
    budget: &mut u64,
    decompress_budget: &Rc<Cell<u64>>,
    result: &mut ArchiveScanResult,
) {
    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);

    for i in 0..archive.len() {
        if cfg.progress.as_ref().is_some_and(|p| p.is_cancelled()) {
            break;
        }
        let name = archive.name_for_index(i).unwrap_or("?").to_string();
        let mut entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(e) => {
                // Password-protected, unsupported compression, corrupt.
                if should_skip_inner_entry(&name, display_path, cfg) {
                    result.entries_skipped += 1;
                } else {
                    result.not_scanned(&format!("{display_path}::{name}"), e.to_string());
                }
                continue;
            }
        };

        if entry.is_dir() {
            continue;
        }

        let inner_path = entry.name().to_string();
        let declared_size = entry.size();
        let truly_empty = declared_size == 0 && entry.compressed_size() == 0;
        if truly_empty || should_skip_inner_entry(&inner_path, display_path, cfg) {
            result.entries_skipped += 1;
            continue;
        }
        if *budget == 0 {
            // Deflate-encoded empty entries still have a 2-byte end-of-block payload;
            // probe one byte only when the compressed payload is tiny.
            if declared_size == 0
                && entry.compressed_size() <= 16
                && matches!(entry.read(&mut [0u8; 1]), Ok(0))
            {
                result.entries_skipped += 1;
                continue;
            }
            result.not_scanned(display_path, OVER_ARCHIVE_LIMIT);
            break;
        }
        if declared_size > cfg.max_file_size {
            let sniff_cap = SNIFF_LEN.min(*budget);
            let mut head = Vec::new();
            let _ = entry.take(sniff_cap).read_to_end(&mut head);
            *budget = budget.saturating_sub(head.len() as u64);
            let normalized = inner_path.replace('\\', "/");
            let nested = detect_archive_kind(Path::new(&normalized)).is_some();
            if nested || is_text(&head) {
                let full = format!("{display_path}::{inner_path}");
                result.not_scanned(&full, too_large(declared_size));
            } else {
                result.entries_skipped += 1;
            }
            continue;
        }
        if let Err(reason) = read_entry(entry, cfg, budget, &mut buf) {
            let full = format!("{display_path}::{inner_path}");
            result.not_scanned(&full, reason);
            continue;
        }
        handle_entry(
            &buf,
            &inner_path,
            display_path,
            engine,
            cfg,
            depth,
            budget,
            decompress_budget,
            result,
        );
    }
}

fn should_skip_inner_entry(inner_path: &str, display_path: &str, cfg: &ScanConfig) -> bool {
    let normalized = inner_path.replace('\\', "/");
    let full_path = format!("{display_path}::{inner_path}");
    if cfg.is_path_allowed(&full_path) {
        return true;
    }
    // `inner_path` is relative to the archive, so it has no project-relative form.
    if cfg.allowlist.is_path_allowed(inner_path) || cfg.allowlist.is_path_allowed(&normalized) {
        cfg.tally_allowed_path(&full_path);
        return true;
    }
    // Nested archives are excluded by extension in the default skip list, but we
    // want to descend into them.
    if detect_archive_kind(Path::new(&normalized)).is_some() {
        return false;
    }
    if !cfg.skip_default_excludes && is_default_skipped_path(Path::new(&normalized)) {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_archive_kind() {
        assert_eq!(
            detect_archive_kind(Path::new("pkg-1.0.0.tar.gz")),
            Some(ArchiveKind::TarGz)
        );
        assert_eq!(
            detect_archive_kind(Path::new("lodash-4.17.21.tgz")),
            Some(ArchiveKind::TarGz)
        );
        assert_eq!(
            detect_archive_kind(Path::new("serde-1.0.crate")),
            Some(ArchiveKind::TarGz)
        );
        assert_eq!(
            detect_archive_kind(Path::new("backup.tar")),
            Some(ArchiveKind::Tar)
        );
        assert_eq!(
            detect_archive_kind(Path::new("plugin.zip")),
            Some(ArchiveKind::Zip)
        );
        assert_eq!(
            detect_archive_kind(Path::new("requests-2.31.0-py3-none-any.whl")),
            Some(ArchiveKind::Zip)
        );
        assert_eq!(detect_archive_kind(Path::new("main.rs")), None);
    }
}

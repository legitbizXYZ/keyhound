use crate::filter::{decode_text, is_default_skipped_path};
use crate::mail::{is_mail_path, looks_like_mail, scan_mail_reader};
use crate::model::Finding;
use crate::rules::RuleEngine;
use crate::scanner::{scan_text, ScanConfig};
use flate2::read::GzDecoder;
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
    pub findings: Vec<Finding>,
}

/// Maximum depth of archives-within-archives to descend into (e.g. a `.jar` in a `.war`).
const MAX_NESTING_DEPTH: usize = 2;

/// Multiplier over `max_archive_bytes` for the total number of bytes we are willing
/// to *decompress* from a gzip stream, including bytes of entries that are skipped
/// (too large / excluded). Tar entries can only be skipped by reading through them,
/// so without this cap a small `.tar.gz` holding a huge zero-filled entry costs
/// unbounded CPU.
const GZIP_EXPANSION_FACTOR: u64 = 4;

/// Reader that fails once more than `limit` bytes have been read.
struct CappedReader<R> {
    inner: R,
    remaining: u64,
    exceeded: Rc<Cell<bool>>,
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            self.exceeded.set(true);
            return Err(io::Error::other("archive decompression limit exceeded"));
        }
        let max = buf.len().min(self.remaining.min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut buf[..max])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Scans an archive in memory without extracting anything to disk.
/// Protects against zip/gzip bombs using per-entry and per-archive uncompressed byte limits.
pub fn scan_archive(
    path: &Path,
    display_path: &str,
    kind: ArchiveKind,
    engine: &RuleEngine,
    cfg: &ScanConfig,
) -> Option<ArchiveScanResult> {
    if cfg.allowlist.is_path_allowed(display_path) {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut result = ArchiveScanResult::default();
    let mut budget = cfg.max_archive_bytes;
    scan_archive_reader(
        BufReader::with_capacity(64 * 1024, file),
        kind,
        display_path,
        engine,
        cfg,
        0,
        &mut budget,
        &mut result,
    )?;
    Some(result)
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
    if depth > MAX_NESTING_DEPTH {
        result.entries_skipped += 1;
        return;
    }
    if scan_archive_reader(Cursor::new(data), kind, display_path, engine, cfg, depth, budget, result)
        .is_none()
    {
        result.entries_skipped += 1;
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
    result: &mut ArchiveScanResult,
) -> Option<()> {
    match kind {
        ArchiveKind::Tar => {
            scan_tar_stream(reader, display_path, engine, cfg, depth, budget, result);
        }
        ArchiveKind::TarGz => {
            let exceeded = Rc::new(Cell::new(false));
            let capped = CappedReader {
                inner: GzDecoder::new(reader),
                remaining: cfg.max_archive_bytes.saturating_mul(GZIP_EXPANSION_FACTOR),
                exceeded: exceeded.clone(),
            };
            scan_tar_stream(capped, display_path, engine, cfg, depth, budget, result);
            if exceeded.get() {
                result.entries_skipped += 1;
            }
        }
        ArchiveKind::Zip => {
            let mut archive = ZipArchive::new(reader).ok()?;
            scan_zip_archive(&mut archive, display_path, engine, cfg, depth, budget, result);
        }
    }
    Some(())
}

/// Reads at most `max_file_size + 1` bytes of an entry, charging the archive budget.
/// Returns `None` if the entry should be skipped.
fn read_entry<R: Read>(
    entry: R,
    cfg: &ScanConfig,
    budget: &mut u64,
    buf: &mut Vec<u8>,
) -> Option<()> {
    let read_limit = cfg.max_file_size.min(*budget).saturating_add(1);
    buf.clear();
    entry.take(read_limit).read_to_end(buf).ok()?;
    *budget = budget.saturating_sub(buf.len() as u64);
    if buf.len() as u64 > cfg.max_file_size {
        return None;
    }
    Some(())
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
    result: &mut ArchiveScanResult,
) {
    let full_path = format!("{display_path}::{inner_path}");
    if let Some(kind) = detect_archive_kind(Path::new(inner_path)) {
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
                result,
            )
            .is_none()
                || result.entries_scanned == before
            {
                result.entries_skipped += 1;
            }
        } else {
            result.entries_skipped += 1;
        }
        return;
    }
    if cfg.scan_mail && (is_mail_path(Path::new(inner_path)) || looks_like_mail(buf)) {
        let sub = scan_mail_reader(buf, &full_path, engine, cfg, depth + 1);
        result.entries_scanned += 1;
        result.bytes_scanned += buf.len() as u64;
        result.messages += sub.messages;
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

fn scan_tar_stream<R: Read>(
    reader: R,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    depth: usize,
    budget: &mut u64,
    result: &mut ArchiveScanResult,
) {
    let mut archive = TarArchive::new(reader);
    let entries = match archive.entries() {
        Ok(e) => e,
        Err(_) => return,
    };

    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);

    for entry_res in entries {
        if *budget == 0 {
            break;
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                // A corrupt or capped stream cannot be resynchronised.
                result.entries_skipped += 1;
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
        if declared_size == 0 || declared_size > cfg.max_file_size {
            result.entries_skipped += 1;
            continue;
        }
        if should_skip_inner_entry(&inner_path, display_path, cfg) {
            result.entries_skipped += 1;
            continue;
        }
        if read_entry(entry, cfg, budget, &mut buf).is_none() {
            result.entries_skipped += 1;
            continue;
        }
        handle_entry(&buf, &inner_path, display_path, engine, cfg, depth, budget, result);
    }
}

fn scan_zip_archive<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    depth: usize,
    budget: &mut u64,
    result: &mut ArchiveScanResult,
) {
    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);

    for i in 0..archive.len() {
        if *budget == 0 {
            break;
        }
        let entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(_) => {
                result.entries_skipped += 1;
                continue;
            }
        };

        if entry.is_dir() {
            continue;
        }

        let inner_path = entry.name().to_string();
        let declared_size = entry.size();
        if declared_size == 0 || declared_size > cfg.max_file_size {
            result.entries_skipped += 1;
            continue;
        }
        if should_skip_inner_entry(&inner_path, display_path, cfg) {
            result.entries_skipped += 1;
            continue;
        }
        if read_entry(entry, cfg, budget, &mut buf).is_none() {
            result.entries_skipped += 1;
            continue;
        }
        handle_entry(&buf, &inner_path, display_path, engine, cfg, depth, budget, result);
    }
}

fn should_skip_inner_entry(inner_path: &str, display_path: &str, cfg: &ScanConfig) -> bool {
    let full_path = format!("{display_path}::{inner_path}");
    if cfg.allowlist.is_path_allowed(inner_path) || cfg.allowlist.is_path_allowed(&full_path) {
        return true;
    }
    // Nested archives are excluded by extension in the default skip list, but we
    // want to descend into them.
    if detect_archive_kind(Path::new(inner_path)).is_some() {
        return false;
    }
    if !cfg.skip_default_excludes && is_default_skipped_path(Path::new(inner_path)) {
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

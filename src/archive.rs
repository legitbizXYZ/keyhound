use crate::filter::{is_default_skipped_path, is_likely_binary};
use crate::model::Finding;
use crate::rules::RuleEngine;
use crate::scanner::{scan_line, ScanConfig};
use flate2::read::GzDecoder;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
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
    pub findings: Vec<Finding>,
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

    match kind {
        ArchiveKind::Tar => {
            let file = File::open(path).ok()?;
            let reader = BufReader::with_capacity(64 * 1024, file);
            Some(scan_tar_stream(reader, display_path, engine, cfg))
        }
        ArchiveKind::TarGz => {
            let file = File::open(path).ok()?;
            let reader = BufReader::with_capacity(64 * 1024, file);
            let gz = GzDecoder::new(reader);
            Some(scan_tar_stream(gz, display_path, engine, cfg))
        }
        ArchiveKind::Zip => {
            let file = File::open(path).ok()?;
            let mut archive = ZipArchive::new(file).ok()?;
            Some(scan_zip_archive(&mut archive, display_path, engine, cfg))
        }
    }
}

fn scan_tar_stream<R: Read>(
    reader: R,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
) -> ArchiveScanResult {
    let mut result = ArchiveScanResult::default();
    let mut archive = TarArchive::new(reader);
    let entries = match archive.entries() {
        Ok(e) => e,
        Err(_) => return result,
    };

    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut total_uncompressed: u64 = 0;

    for entry_res in entries {
        if total_uncompressed >= cfg.max_archive_bytes {
            break;
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                result.entries_skipped += 1;
                continue;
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

        let remaining_budget = cfg.max_archive_bytes.saturating_sub(total_uncompressed);
        let read_limit = cfg.max_file_size.min(remaining_budget).saturating_add(1);

        buf.clear();
        if entry.take(read_limit).read_to_end(&mut buf).is_err() {
            result.entries_skipped += 1;
            continue;
        }

        total_uncompressed = total_uncompressed.saturating_add(buf.len() as u64);

        if buf.len() as u64 > cfg.max_file_size || is_likely_binary(&buf) {
            result.entries_skipped += 1;
            continue;
        }

        let full_path = format!("{display_path}::{inner_path}");
        scan_buffer(&buf, &full_path, engine, cfg, &mut result);
    }

    result
}

fn scan_zip_archive(
    archive: &mut ZipArchive<File>,
    display_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
) -> ArchiveScanResult {
    let mut result = ArchiveScanResult::default();
    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut total_uncompressed: u64 = 0;

    for i in 0..archive.len() {
        if total_uncompressed >= cfg.max_archive_bytes {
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

        let remaining_budget = cfg.max_archive_bytes.saturating_sub(total_uncompressed);
        let read_limit = cfg.max_file_size.min(remaining_budget).saturating_add(1);

        buf.clear();
        if entry.take(read_limit).read_to_end(&mut buf).is_err() {
            result.entries_skipped += 1;
            continue;
        }

        total_uncompressed = total_uncompressed.saturating_add(buf.len() as u64);

        if buf.len() as u64 > cfg.max_file_size || is_likely_binary(&buf) {
            result.entries_skipped += 1;
            continue;
        }

        let full_path = format!("{display_path}::{inner_path}");
        scan_buffer(&buf, &full_path, engine, cfg, &mut result);
    }

    result
}

fn should_skip_inner_entry(inner_path: &str, display_path: &str, cfg: &ScanConfig) -> bool {
    let full_path = format!("{display_path}::{inner_path}");
    if cfg.allowlist.is_path_allowed(inner_path) || cfg.allowlist.is_path_allowed(&full_path) {
        return true;
    }
    if !cfg.skip_default_excludes && is_default_skipped_path(Path::new(inner_path)) {
        return true;
    }
    false
}

fn scan_buffer(
    buf: &[u8],
    full_path: &str,
    engine: &RuleEngine,
    cfg: &ScanConfig,
    result: &mut ArchiveScanResult,
) {
    let text = String::from_utf8_lossy(buf);
    for (idx, line) in text.lines().enumerate() {
        scan_line(
            line,
            idx + 1,
            full_path,
            None,
            engine,
            cfg,
            &mut result.findings,
        );
    }
    result.entries_scanned += 1;
    result.bytes_scanned += buf.len() as u64;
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

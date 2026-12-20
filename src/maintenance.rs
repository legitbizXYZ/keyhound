//! Self-maintenance commands: update and uninstall the running copy.
//!
//! The scanner never touches the network. `update` is the one deliberate
//! exception, and it only runs the package manager that owns this binary after
//! the operator confirms it.

use anyhow::{bail, Context, Result};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where this copy of keyhound came from, inferred from its executable path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum InstallChannel {
    /// `cargo install`
    Cargo,
    /// Homebrew (tap or core)
    Homebrew,
    /// Arch / AUR via pacman
    Pacman,
    /// A locally built or manually copied binary
    Manual,
}

impl InstallChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            InstallChannel::Cargo => "cargo",
            InstallChannel::Homebrew => "homebrew",
            InstallChannel::Pacman => "pacman",
            InstallChannel::Manual => "manual",
        }
    }
}

/// What maintenance would do: run a package-manager command or delete a binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaintenanceAction {
    Command(Vec<String>),
    RemoveExecutable(PathBuf),
}

impl MaintenanceAction {
    pub fn describe(&self) -> String {
        match self {
            MaintenanceAction::Command(argv) => argv.join(" "),
            MaintenanceAction::RemoveExecutable(path) => {
                format!("rm {}", path.display())
            }
        }
    }

    pub fn run(&self) -> Result<()> {
        match self {
            MaintenanceAction::Command(argv) => {
                let (program, args) = argv.split_first().context("empty maintenance command")?;
                let status = Command::new(program)
                    .args(args)
                    .status()
                    .with_context(|| format!("failed to run {program}"))?;
                if !status.success() {
                    bail!("{program} exited with {status}");
                }
                Ok(())
            }
            MaintenanceAction::RemoveExecutable(path) => fs::remove_file(path)
                .with_context(|| format!("failed to remove {}", path.display())),
        }
    }
}

/// Pure channel inference, kept separate so it can be tested without touching
/// the host's real installation.
pub fn channel_for_path(exe: &Path, cargo_home: Option<&Path>, has_pacman: bool) -> InstallChannel {
    let exe = exe.canonicalize().unwrap_or_else(|_| exe.to_path_buf());
    let shown = exe.to_string_lossy().replace('\\', "/");
    let cargo_bin = cargo_home.map(|h| h.join("bin")).or_else(|| {
        env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .map(|h| h.join("bin"))
    });
    if cargo_bin.as_deref().is_some_and(|bin| exe.starts_with(bin))
        || shown.contains("/.cargo/bin/")
    {
        return InstallChannel::Cargo;
    }
    if shown.contains("/cellar/") || shown.contains("/homebrew/") {
        return InstallChannel::Homebrew;
    }
    if has_pacman && exe.starts_with("/usr/bin") {
        return InstallChannel::Pacman;
    }
    InstallChannel::Manual
}

pub fn detect_channel(exe: &Path) -> InstallChannel {
    let cargo_home = env::var_os("CARGO_HOME").map(PathBuf::from);
    channel_for_path(
        exe,
        cargo_home.as_deref(),
        Path::new("/usr/bin/pacman").exists(),
    )
}

pub fn update_action(channel: InstallChannel, _exe: &Path) -> Result<MaintenanceAction> {
    Ok(match channel {
        InstallChannel::Cargo => MaintenanceAction::Command(vec![
            "cargo".into(),
            "install".into(),
            "--git".into(),
            "https://github.com/legitbizXYZ/keyhound".into(),
            "--locked".into(),
            "--force".into(),
        ]),
        InstallChannel::Homebrew => {
            MaintenanceAction::Command(vec!["brew".into(), "upgrade".into(), "keyhound".into()])
        }
        InstallChannel::Pacman => MaintenanceAction::Command(vec![
            "sudo".into(),
            "pacman".into(),
            "-S".into(),
            "--needed".into(),
            "keyhound".into(),
        ]),
        InstallChannel::Manual => bail!(
            "cannot infer how this copy was installed; rebuild from source with \
             `cargo install --path .`, or rerun with --method cargo"
        ),
    })
}

pub fn uninstall_action(channel: InstallChannel, exe: &Path) -> MaintenanceAction {
    match channel {
        InstallChannel::Cargo => {
            MaintenanceAction::Command(vec!["cargo".into(), "uninstall".into(), "keyhound".into()])
        }
        InstallChannel::Homebrew => {
            MaintenanceAction::Command(vec!["brew".into(), "uninstall".into(), "keyhound".into()])
        }
        InstallChannel::Pacman => MaintenanceAction::Command(vec![
            "sudo".into(),
            "pacman".into(),
            "-R".into(),
            "keyhound".into(),
        ]),
        InstallChannel::Manual => MaintenanceAction::RemoveExecutable(exe.to_path_buf()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_detection_uses_path_boundaries() {
        let cargo = Path::new("/home/a/.cargo/bin/keyhound");
        assert_eq!(channel_for_path(cargo, None, false), InstallChannel::Cargo);
        assert_eq!(
            channel_for_path(
                Path::new("/opt/homebrew/Cellar/keyhound/0.3.0/bin/keyhound"),
                None,
                false
            ),
            InstallChannel::Homebrew
        );
        assert_eq!(
            channel_for_path(Path::new("/usr/bin/keyhound"), None, true),
            InstallChannel::Pacman
        );
        assert_eq!(
            channel_for_path(Path::new("/usr/bin/keyhound"), None, false),
            InstallChannel::Manual
        );
        assert_eq!(
            channel_for_path(Path::new("/tmp/keyhound"), None, false),
            InstallChannel::Manual
        );
        // A directory that merely contains the word cargo is not a cargo install.
        assert_eq!(
            channel_for_path(Path::new("/home/a/cargo-bin/keyhound"), None, false),
            InstallChannel::Manual
        );
    }

    #[test]
    fn update_and_uninstall_commands_are_channel_specific() {
        let exe = Path::new("/home/a/.cargo/bin/keyhound");
        assert_eq!(
            update_action(InstallChannel::Cargo, exe)
                .unwrap()
                .describe(),
            "cargo install --git https://github.com/legitbizXYZ/keyhound --locked --force"
        );
        assert_eq!(
            uninstall_action(InstallChannel::Cargo, exe).describe(),
            "cargo uninstall keyhound"
        );
        assert_eq!(
            uninstall_action(InstallChannel::Homebrew, exe).describe(),
            "brew uninstall keyhound"
        );
        assert_eq!(
            uninstall_action(InstallChannel::Pacman, exe).describe(),
            "sudo pacman -R keyhound"
        );
        assert_eq!(
            uninstall_action(InstallChannel::Manual, exe),
            MaintenanceAction::RemoveExecutable(exe.to_path_buf())
        );
        assert!(update_action(InstallChannel::Manual, exe).is_err());
    }
}

//! The VM spec and status types (original: `msks.spec.vm`).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::error::{MicrovmError, Result};

/// Serial console device the guest answers on, per host arch.
pub fn guest_console_device(machine: &str) -> &'static str {
    match machine {
        "aarch64" => "ttyAMA0",
        _ => "ttyS0",
    }
}

/// The host's machine name (`uname -m`).
pub fn host_machine() -> String {
    std::env::consts::ARCH.to_string()
}

/// The cmdline a create without one boots with.
pub fn default_cmdline() -> String {
    format!(
        "console={} root=/dev/vda rw",
        guest_console_device(&host_machine())
    )
}

/// Backend-neutral description of one workspace VM (phase-1 subset).
///
/// Mounts, seed payload and consent fields arrive in later phases.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VmSpec {
    pub workspace_id: String,
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
    #[serde(default = "default_cmdline")]
    pub cmdline: String,
    #[serde(default = "d_cpus")]
    pub cpus: u32,
    #[serde(default = "d_mem")]
    pub mem_mib: u64,
    #[serde(default)]
    pub initrd: Option<PathBuf>,
    #[serde(default = "d_disk")]
    pub root_mib: u64,
    #[serde(default = "d_disk")]
    pub home_mib: u64,
    #[serde(default = "d_true")]
    pub egress: bool,
    #[serde(default)]
    pub name: Option<String>,
    /// The operator's cloud-init payload (create-time, immutable).
    #[serde(default)]
    pub user_data: Option<String>,
    /// The workspace identity's public key line.
    #[serde(default)]
    pub ssh_pubkey: Option<String>,
    #[serde(default)]
    pub login_user: Option<String>,
    /// The host's zone name captured at create.
    #[serde(default)]
    pub timezone: Option<String>,
    /// The mounts this start attaches (already gated).
    #[serde(default)]
    pub mounts: Vec<crate::mounts::MountSpec>,
    /// The row's seed epoch, read before any bump.
    #[serde(default)]
    pub seed_epoch: u64,
}

fn d_cpus() -> u32 {
    4
}
fn d_mem() -> u64 {
    8192
}
fn d_disk() -> u64 {
    20480
}
fn d_true() -> bool {
    true
}

impl VmSpec {
    pub fn new(workspace_id: impl Into<String>, kernel: PathBuf, rootfs: PathBuf) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            kernel,
            rootfs,
            cmdline: default_cmdline(),
            cpus: d_cpus(),
            mem_mib: d_mem(),
            initrd: None,
            root_mib: d_disk(),
            home_mib: d_disk(),
            egress: true,
            name: None,
            user_data: None,
            ssh_pubkey: None,
            login_user: None,
            timezone: None,
            mounts: Vec::new(),
            seed_epoch: 0,
        }
    }
}

/// Lifecycle states reported by the driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmStatus {
    Absent,
    Starting,
    Running,
    Paused,
    Stopped,
    Unknown,
}

/// What `info()` reports for one workspace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VmInfo {
    pub workspace_id: String,
    pub status: VmStatus,
    pub pid: Option<u32>,
}

/// Reject ids that would escape the `vms/` directory.
pub fn check_id(workspace_id: &str) -> Result<()> {
    let unsafe_id = workspace_id.is_empty()
        || workspace_id == "."
        || workspace_id == ".."
        || workspace_id.contains('/')
        || workspace_id.contains('\\')
        || workspace_id != workspace_id.trim();
    if unsafe_id {
        return Err(MicrovmError::failed(format!(
            "unsafe workspace id: {workspace_id:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_that_escape_are_rejected() {
        for bad in ["", ".", "..", "a/b", "a\\b", " a"] {
            assert!(check_id(bad).is_err(), "{bad:?}");
        }
        assert!(check_id("ws-1a2b").is_ok());
    }

    #[test]
    fn console_device_follows_arch() {
        assert_eq!(guest_console_device("x86_64"), "ttyS0");
        assert_eq!(guest_console_device("aarch64"), "ttyAMA0");
        assert_eq!(guest_console_device("riscv"), "ttyS0");
    }

    #[test]
    fn status_serializes_lowercase() {
        assert_eq!(
            serde_json::to_string(&VmStatus::Running).unwrap(),
            "\"running\""
        );
    }
}

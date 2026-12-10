//! On-disk layout of a workspace's artifacts (same as the original's
//! `msks.persist` paths, so a state dir has one shape).

use std::path::{Path, PathBuf};

pub const HOME_VOLUME_LABEL: &str = "msks-home";
/// `sockaddr_un.sun_path` holds 108 bytes including the NUL.
pub const MAX_SOCKET_PATH: usize = 107;

pub fn vm_dir(state_dir: &Path, id: &str) -> PathBuf {
    state_dir.join("vms").join(id)
}
pub fn overlay_path(state_dir: &Path, id: &str) -> PathBuf {
    vm_dir(state_dir, id).join("root.qcow2")
}
pub fn home_volume_path(state_dir: &Path, id: &str) -> PathBuf {
    state_dir.join("volumes").join(format!("{id}.ext4"))
}
pub fn seed_path(state_dir: &Path, id: &str) -> PathBuf {
    vm_dir(state_dir, id).join("seed.img")
}
pub fn api_socket(state_dir: &Path, id: &str) -> PathBuf {
    vm_dir(state_dir, id).join("api.sock")
}
pub fn console_socket(state_dir: &Path, id: &str) -> PathBuf {
    vm_dir(state_dir, id).join("console.sock")
}
pub fn pid_file(state_dir: &Path, id: &str) -> PathBuf {
    vm_dir(state_dir, id).join("vmm.pid")
}
pub fn log_file(state_dir: &Path, id: &str) -> PathBuf {
    vm_dir(state_dir, id).join("vmm.log")
}

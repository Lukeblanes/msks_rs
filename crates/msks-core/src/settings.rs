//! `MSKSD_*` settings (original: `msks.settings`). Phase-1 subset: the
//! VMM driver settings. Names, defaults and error wording follow the
//! original so a config carries over unchanged.

use std::collections::HashMap;
use std::path::PathBuf;

/// Source of environment values; tests pass a map.
pub type Env = HashMap<String, String>;

/// The live process environment.
pub fn live_env() -> Env {
    std::env::vars().collect()
}

fn get(env: &Env, name: &str, default: &str) -> String {
    match env.get(name) {
        Some(v) if !v.is_empty() => v.clone(),
        _ => default.to_string(),
    }
}

fn get_f64(env: &Env, name: &str, default: f64) -> Result<f64, String> {
    match env.get(name) {
        None => Ok(default),
        Some(v) => v
            .trim()
            .parse::<f64>()
            .map_err(|_| format!("{name} must be a number, got {v:?}")),
    }
}

fn get_pos_u64(env: &Env, name: &str, default: u64) -> Result<u64, String> {
    match env.get(name) {
        None => Ok(default),
        Some(v) => match v.trim().parse::<u64>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(format!("{name} must be a positive integer, got {v:?}")),
        },
    }
}

fn get_bool(env: &Env, name: &str, default: bool) -> Result<bool, String> {
    match env.get(name).map(|v| v.trim().to_lowercase()) {
        None => Ok(default),
        Some(v) if ["1", "true", "yes", "on"].contains(&v.as_str()) => Ok(true),
        Some(v) if ["0", "false", "no", "off", ""].contains(&v.as_str()) => Ok(false),
        Some(v) => Err(format!("{name} must be a boolean, got {v:?}")),
    }
}

/// Archive locations of virtiofsd that are off PATH on Debian/Ubuntu.
pub const VIRTIOFSD_LOCATIONS: [&str; 2] = ["/usr/libexec/virtiofsd", "/usr/lib/qemu/virtiofsd"];

/// Local VMM (cloud-hypervisor) driver settings.
#[derive(Debug, Clone, PartialEq)]
pub struct VmmSettings {
    pub cloud_hypervisor: String,
    pub nested: bool,
    pub virtiofsd: String,
    pub virtiofsd_as: String,
    pub state_dir: PathBuf,
    pub socket_wait_timeout_s: f64,
    pub request_timeout_s: f64,
    pub shutdown_timeout_s: f64,
    pub console_wait_timeout_s: f64,
    pub qemu_img: String,
    pub mkfs_ext4: String,
    pub resize2fs: String,
    pub e2fsck: String,
    pub mkisofs: String,
    pub root_mib: u64,
    pub home_mib: u64,
}

fn default_state_dir() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(h) => PathBuf::from(h).join(".local/state/msksd"),
        None => PathBuf::from(".local/state/msksd"),
    }
}

impl Default for VmmSettings {
    fn default() -> Self {
        Self {
            cloud_hypervisor: "cloud-hypervisor".into(),
            nested: false,
            virtiofsd: "virtiofsd".into(),
            virtiofsd_as: "virtiofsd-as".into(),
            state_dir: default_state_dir(),
            socket_wait_timeout_s: 10.0,
            request_timeout_s: 5.0,
            shutdown_timeout_s: 90.0,
            console_wait_timeout_s: 15.0,
            qemu_img: "qemu-img".into(),
            mkfs_ext4: "mkfs.ext4".into(),
            resize2fs: "resize2fs".into(),
            e2fsck: "e2fsck".into(),
            mkisofs: "mkisofs".into(),
            root_mib: 20480,
            home_mib: 20480,
        }
    }
}

impl VmmSettings {
    /// Read from the environment; errors name the `MSKSD_*` variable.
    pub fn from_env(env: &Env) -> Result<Self, String> {
        let d = Self::default();
        let state_dir = match env.get("MSKSD_STATE_DIR") {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => d.state_dir.clone(),
        };
        let shutdown = get_f64(env, "MSKSD_SHUTDOWN_TIMEOUT_S", d.shutdown_timeout_s)?;
        Ok(Self {
            cloud_hypervisor: get(env, "MSKSD_CLOUD_HYPERVISOR", &d.cloud_hypervisor),
            nested: get_bool(env, "MSKSD_NESTED", d.nested)?,
            virtiofsd: resolve_virtiofsd(&get(env, "MSKSD_VIRTIOFSD", &d.virtiofsd)),
            virtiofsd_as: get(env, "MSKSD_VIRTIOFSD_AS", &d.virtiofsd_as),
            state_dir,
            socket_wait_timeout_s: get_f64(
                env,
                "MSKSD_SOCKET_WAIT_TIMEOUT_S",
                d.socket_wait_timeout_s,
            )?,
            request_timeout_s: get_f64(env, "MSKSD_REQUEST_TIMEOUT_S", d.request_timeout_s)?,
            shutdown_timeout_s: shutdown,
            console_wait_timeout_s: get_f64(
                env,
                "MSKSD_CONSOLE_WAIT_TIMEOUT_S",
                d.console_wait_timeout_s,
            )?,
            qemu_img: get(env, "MSKSD_QEMU_IMG", &d.qemu_img),
            mkfs_ext4: get(env, "MSKSD_MKFS_EXT4", &d.mkfs_ext4),
            resize2fs: get(env, "MSKSD_RESIZE2FS", &d.resize2fs),
            e2fsck: get(env, "MSKSD_E2FSCK", &d.e2fsck),
            mkisofs: get(env, "MSKSD_MKISOFS", &d.mkisofs),
            root_mib: get_pos_u64(env, "MSKSD_ROOT_MIB", d.root_mib)?,
            home_mib: get_pos_u64(env, "MSKSD_HOME_MIB", d.home_mib)?,
        })
    }
}

/// A name with a slash is used as given; a bare name resolves on PATH
/// first, then the archive locations. Unresolved names return as given.
pub fn resolve_virtiofsd(name: &str) -> String {
    if name.contains('/') {
        return name.to_string();
    }
    if let Some(p) = which(name) {
        return p;
    }
    for loc in VIRTIOFSD_LOCATIONS {
        if is_exec(loc) {
            return loc.to_string();
        }
    }
    name.to_string()
}

fn is_exec(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

fn which(name: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| is_exec(&p.to_string_lossy()))
        .map(|p| p.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Env {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn defaults_match_the_original() {
        let s = VmmSettings::from_env(&env(&[("MSKSD_STATE_DIR", "/s")])).unwrap();
        assert_eq!(s.shutdown_timeout_s, 90.0);
        assert_eq!(s.request_timeout_s, 5.0);
        assert_eq!(s.root_mib, 20480);
        assert_eq!(s.state_dir, PathBuf::from("/s"));
        assert!(!s.nested);
    }

    #[test]
    fn overrides_and_errors_name_the_variable() {
        let s = VmmSettings::from_env(&env(&[("MSKSD_NESTED", "yes"), ("MSKSD_HOME_MIB", "512")]))
            .unwrap();
        assert!(s.nested);
        assert_eq!(s.home_mib, 512);
        let err = VmmSettings::from_env(&env(&[("MSKSD_HOME_MIB", "0")])).unwrap_err();
        assert!(err.contains("MSKSD_HOME_MIB"), "{err}");
        let err = VmmSettings::from_env(&env(&[("MSKSD_SHUTDOWN_TIMEOUT_S", "x")])).unwrap_err();
        assert!(err.contains("MSKSD_SHUTDOWN_TIMEOUT_S"), "{err}");
    }

    #[test]
    fn virtiofsd_path_given_is_kept() {
        assert_eq!(resolve_virtiofsd("/opt/vfsd"), "/opt/vfsd");
    }
}

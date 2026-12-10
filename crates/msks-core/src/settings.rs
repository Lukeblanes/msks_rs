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
    /// Host trees a workspace may share (`MSKSD_MOUNT_HOST_ROOTS`, a
    /// JSON list). Empty: no mounts.
    pub mount_host_roots: Vec<String>,
    pub state_dir: PathBuf,
    pub socket_wait_timeout_s: f64,
    pub request_timeout_s: f64,
    pub shutdown_timeout_s: f64,
    pub console_wait_timeout_s: f64,
    /// How long a forward dial keeps retrying a booting guest.
    pub forward_wait_timeout_s: f64,
    pub qemu_img: String,
    pub mkfs_ext4: String,
    pub resize2fs: String,
    pub e2fsck: String,
    pub mkisofs: String,
    pub root_mib: u64,
    pub home_mib: u64,
    pub storage_warn_pct: u64,
    pub storage_floor_mib: u64,
    /// The LLM proxy's port when models are configured (rides the seed).
    pub llm_port: Option<u16>,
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
            mount_host_roots: Vec::new(),
            state_dir: default_state_dir(),
            socket_wait_timeout_s: 10.0,
            request_timeout_s: 5.0,
            shutdown_timeout_s: 90.0,
            console_wait_timeout_s: 15.0,
            forward_wait_timeout_s: 15.0,
            qemu_img: "qemu-img".into(),
            mkfs_ext4: "mkfs.ext4".into(),
            resize2fs: "resize2fs".into(),
            e2fsck: "e2fsck".into(),
            mkisofs: "mkisofs".into(),
            root_mib: 20480,
            home_mib: 20480,
            storage_warn_pct: 90,
            storage_floor_mib: 512,
            llm_port: None,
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
            mount_host_roots: match env.get("MSKSD_MOUNT_HOST_ROOTS") {
                Some(v) if !v.trim().is_empty() => {
                    serde_json::from_str::<Vec<String>>(v).map_err(|e| {
                        format!("MSKSD_MOUNT_HOST_ROOTS must be a JSON list of paths: {e}")
                    })?
                }
                _ => Vec::new(),
            },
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
            forward_wait_timeout_s: get_f64(
                env,
                "MSKSD_FORWARD_WAIT_TIMEOUT_S",
                d.forward_wait_timeout_s,
            )?,
            qemu_img: get(env, "MSKSD_QEMU_IMG", &d.qemu_img),
            mkfs_ext4: get(env, "MSKSD_MKFS_EXT4", &d.mkfs_ext4),
            resize2fs: get(env, "MSKSD_RESIZE2FS", &d.resize2fs),
            e2fsck: get(env, "MSKSD_E2FSCK", &d.e2fsck),
            mkisofs: get(env, "MSKSD_MKISOFS", &d.mkisofs),
            root_mib: get_pos_u64(env, "MSKSD_ROOT_MIB", d.root_mib)?,
            home_mib: get_pos_u64(env, "MSKSD_HOME_MIB", d.home_mib)?,
            storage_warn_pct: {
                let v = get_pos_u64(env, "MSKSD_STORAGE_WARN_PCT", d.storage_warn_pct)?;
                if v > 99 {
                    return Err(format!("MSKSD_STORAGE_WARN_PCT must be 1-99, got {v}"));
                }
                v
            },
            storage_floor_mib: get_pos_u64(env, "MSKSD_STORAGE_FLOOR_MIB", d.storage_floor_mib)?,
            llm_port: if get(env, "MSKSD_LLM_MODELS", "").trim().is_empty() {
                None
            } else {
                Some(get_port(env, "MSKSD_LLM_PORT", 8770)?)
            },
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

/// The API server's own settings (original: `ServerSettings`).
#[derive(Debug, Clone, PartialEq)]
pub struct ServerSettings {
    /// TCP bind host; empty string turns the TCP listener off.
    pub host: String,
    pub port: u16,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Unix socket path; `None` serves TCP alone.
    pub socket: Option<PathBuf>,
    pub socket_group: Option<String>,
    pub db_path: PathBuf,
    pub state_dir: PathBuf,
    pub bootstrap_token: Option<String>,
}

fn optional(env: &Env, name: &str) -> Option<String> {
    env.get(name).filter(|v| !v.is_empty()).cloned()
}

impl ServerSettings {
    pub fn from_env(env: &Env) -> Result<Self, String> {
        let state_dir = VmmSettings::from_env(env)?.state_dir;
        let port = match env.get("MSKSD_PORT") {
            None => 8660,
            Some(v) => v
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("MSKSD_PORT must be an integer, got {v:?}"))?,
        };
        let socket = match env.get("MSKSD_SOCKET") {
            Some(v) if !v.is_empty() => Some(PathBuf::from(v)),
            Some(_) => None,
            None => env
                .get("XDG_RUNTIME_DIR")
                .filter(|d| !d.is_empty())
                .map(|d| PathBuf::from(d).join("msks/msksd.sock")),
        };
        let bootstrap_token = optional(env, "MSKSD_BOOTSTRAP_TOKEN");
        if let Some(t) = &bootstrap_token {
            validate_token_plaintext(t).map_err(|e| format!("MSKSD_BOOTSTRAP_TOKEN: {e}"))?;
        }
        Ok(Self {
            host: env
                .get("MSKSD_HOST")
                .cloned()
                .unwrap_or_else(|| "127.0.0.1".into()),
            port,
            tls_cert: optional(env, "MSKSD_TLS_CERT").map(PathBuf::from),
            tls_key: optional(env, "MSKSD_TLS_KEY").map(PathBuf::from),
            socket,
            socket_group: optional(env, "MSKSD_SOCKET_GROUP"),
            db_path: state_dir.join("msks.db"),
            state_dir,
            bootstrap_token,
        })
    }
}

/// HTTP `tchar` grammar every bearer token must fit (original #116).
pub fn validate_token_plaintext(token: &str) -> Result<&str, String> {
    let ok = !token.is_empty()
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c));
    if ok {
        Ok(token)
    } else {
        Err(format!(
            "bearer tokens must fit the HTTP token grammar (letters, digits, and !#$%&'*+-.^_`|~); got {token:?}"
        ))
    }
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
    fn mount_roots_are_a_json_list() {
        let s = VmmSettings::from_env(&env(&[("MSKSD_MOUNT_HOST_ROOTS", "[\"/srv\",\"/data\"]")]))
            .unwrap();
        assert_eq!(s.mount_host_roots, vec!["/srv", "/data"]);
        assert!(
            VmmSettings::from_env(&env(&[]))
                .unwrap()
                .mount_host_roots
                .is_empty()
        );
        let e = VmmSettings::from_env(&env(&[("MSKSD_MOUNT_HOST_ROOTS", "/srv")])).unwrap_err();
        assert!(e.contains("MSKSD_MOUNT_HOST_ROOTS"));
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
    fn server_defaults_and_socket_rules() {
        let s = ServerSettings::from_env(&env(&[
            ("MSKSD_STATE_DIR", "/s"),
            ("XDG_RUNTIME_DIR", "/run/u"),
        ]))
        .unwrap();
        assert_eq!((s.host.as_str(), s.port), ("127.0.0.1", 8660));
        assert_eq!(s.db_path, PathBuf::from("/s/msks.db"));
        assert_eq!(s.socket, Some(PathBuf::from("/run/u/msks/msksd.sock")));
        let s =
            ServerSettings::from_env(&env(&[("MSKSD_SOCKET", ""), ("MSKSD_HOST", "")])).unwrap();
        assert!(s.socket.is_none() && s.host.is_empty());
        assert!(ServerSettings::from_env(&env(&[("MSKSD_BOOTSTRAP_TOKEN", "a b")])).is_err());
        assert!(ServerSettings::from_env(&env(&[("MSKSD_PORT", "x")])).is_err());
    }

    #[test]
    fn virtiofsd_path_given_is_kept() {
        assert_eq!(resolve_virtiofsd("/opt/vfsd"), "/opt/vfsd");
    }
}

/// The three egress modes (original: `spec.egress`).
pub const EGRESS_MODES: [&str; 3] = ["static", "interactive", "allow"];

/// An IPv4 network: base address and prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Net {
    pub addr: std::net::Ipv4Addr,
    pub prefix: u8,
}

impl Ipv4Net {
    /// Parse `a.b.c.d/n`; host bits must be zero (like Python's strict mode).
    pub fn parse(s: &str) -> Option<Self> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, p.parse::<u8>().ok()?),
            None => (s, 32),
        };
        if p > 32 {
            return None;
        }
        let addr: std::net::Ipv4Addr = a.parse().ok()?;
        let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
        if u32::from(addr) & !mask != 0 {
            return None;
        }
        Some(Self { addr, prefix: p })
    }

    pub fn num_addresses(&self) -> u64 {
        1u64 << (32 - self.prefix as u32)
    }
}

impl std::fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Guest egress networking settings (original: `NetSettings`).
#[derive(Debug, Clone, PartialEq)]
pub struct NetSettings {
    pub enabled: bool,
    pub pool: Ipv4Net,
    pub uplink: String,
    pub dns_upstream: Option<String>,
    pub ip_tool: String,
    pub nft_tool: String,
    pub lease_s: u64,
    pub dns_timeout_s: f64,
    pub egress_mode: String,
    pub consent_timeout_s: f64,
    pub consent_rate_limit: u64,
    pub consent_retention_days: u64,
    pub consent_row_cap: u64,
    pub queue_base: u64,
    pub conntrack_tool: String,
    pub interceptor_port: u16,
    pub probe_port: u16,
    /// How long unlocked secret plaintext lives in the daemon (0: while an
    /// operator websocket is connected).
    pub secret_unlock_timeout_s: u64,
    /// sbx-style HTTP deny rules (`MSKSD_HTTP_DENY`, `;`-separated):
    /// `[METHOD ]host[/path][?query]`, `*` one label/segment, `**` anything.
    pub http_deny: Vec<String>,
    /// The LLM proxy's per-tap port (`MSKSD_LLM_PORT`) and whether any model
    /// is configured (no models: no surface, nothing binds, nothing admitted).
    pub llm_port: u16,
    pub llm_enabled: bool,
}

impl NetSettings {
    pub fn llm(&self) -> Option<u16> {
        self.llm_enabled.then_some(self.llm_port)
    }
}

impl Default for NetSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            pool: Ipv4Net::parse("172.31.0.0/16").expect("valid default pool"),
            uplink: "eth0".into(),
            dns_upstream: None,
            ip_tool: "ip".into(),
            nft_tool: "nft".into(),
            lease_s: 3600,
            dns_timeout_s: 3.0,
            egress_mode: "allow".into(),
            consent_timeout_s: 120.0,
            consent_rate_limit: 8,
            consent_retention_days: 30,
            consent_row_cap: 1000,
            queue_base: 1024,
            conntrack_tool: "conntrack".into(),
            interceptor_port: 8643,
            probe_port: 8644,
            secret_unlock_timeout_s: 86400,
            http_deny: Vec::new(),
            llm_port: 8770,
            llm_enabled: false,
        }
    }
}

fn get_u64(env: &Env, name: &str, default: u64) -> Result<u64, String> {
    match env.get(name) {
        None => Ok(default),
        Some(v) => v
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("{name} must be an integer, got {v:?}")),
    }
}

fn get_port(env: &Env, name: &str, default: u16) -> Result<u16, String> {
    let n = get_u64(env, name, default as u64)?;
    match u16::try_from(n) {
        Ok(p) if p >= 1 => Ok(p),
        _ => Err(format!("{name} must be a port, got {n}")),
    }
}

impl NetSettings {
    pub fn from_env(env: &Env) -> Result<Self, String> {
        let d = Self::default();
        let lease = get_u64(env, "MSKSD_EGRESS_LEASE_S", d.lease_s)?;
        if lease == 0 {
            return Err("MSKSD_EGRESS_LEASE_S must be positive, got 0".into());
        }
        let timeout = get_f64(env, "MSKSD_EGRESS_DNS_TIMEOUT_S", d.dns_timeout_s)?;
        if timeout <= 0.0 {
            return Err(format!(
                "MSKSD_EGRESS_DNS_TIMEOUT_S must be positive, got {timeout}"
            ));
        }
        let mode = get(env, "MSKSD_EGRESS_MODE", &d.egress_mode);
        if !EGRESS_MODES.contains(&mode.as_str()) {
            return Err(format!(
                "MSKSD_EGRESS_MODE must be one of {EGRESS_MODES:?}, got {mode:?}"
            ));
        }
        let consent_timeout = get_f64(env, "MSKSD_EGRESS_CONSENT_TIMEOUT_S", d.consent_timeout_s)?;
        if consent_timeout <= 0.0 {
            return Err(format!(
                "MSKSD_EGRESS_CONSENT_TIMEOUT_S must be positive, got {consent_timeout}"
            ));
        }
        let pool_s = get(env, "MSKSD_EGRESS_SUBNET", &d.pool.to_string());
        let pool = Ipv4Net::parse(&pool_s).ok_or_else(|| {
            format!("MSKSD_EGRESS_SUBNET must be an IPv4 network, got {pool_s:?}")
        })?;
        if pool.prefix > 30 {
            return Err(format!(
                "MSKSD_EGRESS_SUBNET must hold at least one /30, got {pool_s:?}"
            ));
        }
        Ok(Self {
            enabled: get(env, "MSKSD_EGRESS_ENABLED", "false").to_lowercase() == "true",
            pool,
            uplink: get(env, "MSKSD_EGRESS_UPLINK", &d.uplink),
            dns_upstream: optional(env, "MSKSD_EGRESS_DNS_UPSTREAM"),
            ip_tool: get(env, "MSKSD_IP_TOOL", &d.ip_tool),
            nft_tool: get(env, "MSKSD_NFT_TOOL", &d.nft_tool),
            lease_s: lease,
            dns_timeout_s: timeout,
            egress_mode: mode,
            consent_timeout_s: consent_timeout,
            consent_rate_limit: get_u64(
                env,
                "MSKSD_EGRESS_CONSENT_RATE_LIMIT",
                d.consent_rate_limit,
            )?,
            consent_retention_days: get_u64(
                env,
                "MSKSD_EGRESS_CONSENT_RETENTION_DAYS",
                d.consent_retention_days,
            )?,
            consent_row_cap: get_u64(env, "MSKSD_EGRESS_CONSENT_ROW_CAP", d.consent_row_cap)?,
            queue_base: get_u64(env, "MSKSD_EGRESS_QUEUE_BASE", d.queue_base)?,
            conntrack_tool: get(env, "MSKSD_CONNTRACK_TOOL", &d.conntrack_tool),
            interceptor_port: get_port(env, "MSKSD_INTERCEPTOR_PORT", d.interceptor_port)?,
            probe_port: get_port(env, "MSKSD_PROBE_PORT", d.probe_port)?,
            secret_unlock_timeout_s: get_u64(
                env,
                "MSKSD_SECRET_STORE_UNLOCK_TIMEOUT_S",
                d.secret_unlock_timeout_s,
            )?,
            llm_port: get_port(env, "MSKSD_LLM_PORT", d.llm_port)?,
            llm_enabled: !get(env, "MSKSD_LLM_MODELS", "").trim().is_empty(),
            http_deny: get(env, "MSKSD_HTTP_DENY", "")
                .split(';')
                .map(str::trim)
                .filter(|r| !r.is_empty())
                .map(String::from)
                .collect(),
        })
    }
}

#[cfg(test)]
mod net_tests {
    use super::*;

    #[test]
    fn defaults_and_overrides() {
        let n = NetSettings::from_env(&Env::new()).unwrap();
        assert!(!n.enabled);
        assert_eq!(n.pool.to_string(), "172.31.0.0/16");
        let mut env = Env::new();
        env.insert("MSKSD_EGRESS_ENABLED".into(), "true".into());
        env.insert("MSKSD_EGRESS_SUBNET".into(), "10.9.0.0/24".into());
        env.insert("MSKSD_EGRESS_MODE".into(), "static".into());
        let n = NetSettings::from_env(&env).unwrap();
        assert!(n.enabled);
        assert_eq!(n.pool.num_addresses(), 256);
        assert_eq!(n.egress_mode, "static");
    }

    #[test]
    fn rejects_bad_values() {
        for (k, v) in [
            ("MSKSD_EGRESS_SUBNET", "10.0.0.1/24"),
            ("MSKSD_EGRESS_SUBNET", "10.0.0.0/31"),
            ("MSKSD_EGRESS_MODE", "bogus"),
            ("MSKSD_EGRESS_LEASE_S", "0"),
            ("MSKSD_PROBE_PORT", "70000"),
        ] {
            let mut env = Env::new();
            env.insert(k.into(), v.into());
            assert!(NetSettings::from_env(&env).is_err(), "{k}={v}");
        }
    }
}

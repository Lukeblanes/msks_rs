//! Host operation: `msksd doctor` (what the daemon will exec, and the
//! deployment's own state) and `msksd setup` (packages, accounts, kernel
//! settings, the systemd unit). Original: `server/doctor.py` and
//! `server/hostsetup/*`. Debian/Ubuntu and Fedora are the package targets;
//! NixOS installs through its module (`dist/nixos/module.nix`).

use std::path::{Path, PathBuf};

use msks_core::settings::{Env, NetSettings, VmmSettings};

pub const ACCESS_GROUP: &str = "msks";
pub const DAEMON_USER: &str = "msksd";
pub const DAEMON_HOME: &str = "/var/lib/msksd";
pub const SOCKET_PATH: &str = "/run/msks/msksd.sock";
pub const UNIT_PATH: &str = "/etc/systemd/system/msksd.service";
pub const SYSCTL_FILE: &str = "/etc/sysctl.d/msks-egress.conf";
pub const MODULES_FILE: &str = "/etc/modules-load.d/msks.conf";
pub const CONFIG_FILE: &str = "/etc/msks/msksd.yaml";
pub const MODULES: &[&str] = &[
    "tun",
    "nf_tables",
    "nft_chain_nat",
    "nft_masq",
    "nft_ct",
    "nft_reject",
    "nf_reject_ipv4",
    "nf_nat",
    "nf_conntrack",
    "nfnetlink_queue",
];
const ADMIN_DIRS: &[&str] = &["/usr/local/sbin", "/usr/sbin", "/sbin"];
const CH_VERSION: &str = "v54.0";
const CH_SHA256: &str = "4f4f98a3d661a40f3e5272627cc895a1b2e525f2f6bedf5f895f9cd21ba5c65b";

// ---- the host seen by the doctor ----------------------------------------------

pub trait Host {
    /// A name resolved on PATH; `.1` is true when only an admin directory held it.
    fn which(&self, name: &str) -> Option<(String, bool)>;
    fn exists(&self, path: &str) -> bool;
    fn read(&self, path: &str) -> Option<String>;
    fn is_socket(&self, path: &str) -> bool;
    /// Whether the invoking account holds `group` (root passes).
    fn in_group(&self, group: &str) -> Option<bool>;
    fn unit_active(&self) -> Option<bool>;
}

pub struct RealHost;

fn executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.is_file()
        && std::fs::metadata(p)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

impl Host for RealHost {
    fn which(&self, name: &str) -> Option<(String, bool)> {
        if name.contains('/') {
            return executable(Path::new(name)).then(|| (name.to_string(), false));
        }
        let path = std::env::var("PATH").unwrap_or_default();
        for d in path.split(':').filter(|d| !d.is_empty()) {
            let p = Path::new(d).join(name);
            if executable(&p) {
                return Some((p.display().to_string(), false));
            }
        }
        ADMIN_DIRS.iter().find_map(|d| {
            let p = Path::new(d).join(name);
            executable(&p).then(|| (p.display().to_string(), true))
        })
    }
    fn exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }
    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }
    fn is_socket(&self, path: &str) -> bool {
        use std::os::unix::fs::FileTypeExt;
        std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false)
    }
    fn in_group(&self, group: &str) -> Option<bool> {
        // SAFETY: plain libc identity queries.
        if unsafe { libc::geteuid() } == 0 {
            return Some(true);
        }
        let groups = self.read("/etc/group")?;
        let gid = groups
            .lines()
            .find(|l| l.split(':').next() == Some(group))?
            .split(':')
            .nth(2)?
            .parse::<u32>()
            .ok()?;
        // SAFETY: getgroups with a sized buffer.
        let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        if n < 0 {
            return None;
        }
        let mut buf = vec![0 as libc::gid_t; n as usize];
        // SAFETY: the buffer holds `n` entries.
        let n = unsafe { libc::getgroups(n, buf.as_mut_ptr()) };
        Some(n >= 0 && buf[..n as usize].contains(&gid))
    }
    fn unit_active(&self) -> Option<bool> {
        let out = std::process::Command::new("systemctl")
            .args(["is-active", "msksd.service"])
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&out.stdout).trim() == "active")
    }
}

// ---- package hints ---------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Pkg {
    Apt,
    Dnf,
    Nix,
}

pub fn detect_pkg(h: &dyn Host) -> Pkg {
    if h.exists("/etc/NIXOS") {
        Pkg::Nix
    } else if h.which("dnf").is_some() && h.which("apt-get").is_none() {
        Pkg::Dnf
    } else {
        Pkg::Apt
    }
}

/// `(apt, dnf, nix)` package carrying a tool.
fn package_of(tool: &str) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match tool {
        "virtiofsd" => ("virtiofsd", "virtiofsd", "virtiofsd"),
        "qemu-img" => ("qemu-utils", "qemu-img", "qemu"),
        "mkfs.ext4" | "resize2fs" | "e2fsck" => ("e2fsprogs", "e2fsprogs", "e2fsprogs"),
        "mkisofs" => ("genisoimage", "genisoimage", "cdrkit"),
        "ip" => ("iproute2", "iproute", "iproute2"),
        "nft" => ("nftables", "nftables", "nftables"),
        "conntrack" => ("conntrack", "conntrack-tools", "conntrack-tools"),
        "ssh" | "ssh-keygen" => ("openssh-client", "openssh-clients", "openssh"),
        "rsync" => ("rsync", "rsync", "rsync"),
        _ => return None,
    })
}

pub fn hint(tool: &str, pkg: Pkg) -> String {
    let base = tool.rsplit('/').next().unwrap_or(tool);
    if base == "cloud-hypervisor" {
        return match pkg {
            Pkg::Nix => "nix profile install nixpkgs#cloud-hypervisor".into(),
            _ => format!(
                "msksd setup installs the pinned static release ({CH_VERSION}), or fetch it from \
                 https://github.com/cloud-hypervisor/cloud-hypervisor/releases"
            ),
        };
    }
    match (package_of(base), pkg) {
        (Some((a, _, _)), Pkg::Apt) => format!("sudo apt-get install -y {a}"),
        (Some((_, d, _)), Pkg::Dnf) => format!("sudo dnf install -y {d}"),
        (Some((_, _, n)), Pkg::Nix) => format!("nix profile install nixpkgs#{n}"),
        (None, _) => format!("install `{base}` with your package manager"),
    }
}

// ---- the doctor -----------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Level {
    Ok,
    Warn,
    Err,
}

#[derive(Debug, Clone)]
pub struct Row {
    pub name: String,
    pub level: Level,
    pub detail: String,
    pub hint: Vec<String>,
}

fn row(name: &str, level: Level, detail: impl Into<String>, hint: Vec<String>) -> Row {
    Row {
        name: name.into(),
        level,
        detail: detail.into(),
        hint,
    }
}

pub fn doctor(h: &dyn Host, vmm: &VmmSettings, net: &NetSettings) -> Vec<Row> {
    let pkg = detect_pkg(h);
    let mut rows = Vec::new();
    let mut tool = |name: &str, bin: &str, level_if_missing: Level| {
        let label = bin.rsplit('/').next().unwrap_or(bin);
        match h.which(bin) {
            Some((p, admin_only)) => {
                let (lvl, extra) = if admin_only {
                    (
                        Level::Warn,
                        " (found only in an admin directory: add /usr/sbin:/sbin to PATH)",
                    )
                } else {
                    (Level::Ok, "")
                };
                rows.push(row(name, lvl, format!("{p}{extra}"), vec![]));
            }
            None => rows.push(row(
                name,
                level_if_missing,
                format!("`{bin}` not found"),
                vec![hint(label, pkg)],
            )),
        }
    };
    tool("cloud-hypervisor", &vmm.cloud_hypervisor, Level::Err);
    tool("virtiofsd", &vmm.virtiofsd, Level::Warn);
    tool("qemu-img", &vmm.qemu_img, Level::Err);
    tool("mkfs.ext4", &vmm.mkfs_ext4, Level::Err);
    tool("resize2fs", &vmm.resize2fs, Level::Err);
    tool("e2fsck", &vmm.e2fsck, Level::Err);
    tool("mkisofs", &vmm.mkisofs, Level::Err);
    if net.enabled {
        tool("ip", &net.ip_tool, Level::Err);
        tool("nft", &net.nft_tool, Level::Err);
        tool("conntrack", &net.conntrack_tool, Level::Warn);
    }
    tool("ssh", "ssh", Level::Warn);
    tool("rsync", "rsync", Level::Warn);

    rows.push(if h.exists("/dev/kvm") {
        row("kvm", Level::Ok, "/dev/kvm present", vec![])
    } else {
        row(
            "kvm",
            Level::Err,
            "/dev/kvm is missing",
            vec!["enable virtualization in firmware and load kvm_intel or kvm_amd".into()],
        )
    });
    if net.enabled {
        rows.push(if h.exists("/dev/net/tun") {
            row("tun", Level::Ok, "/dev/net/tun present", vec![])
        } else {
            row(
                "tun",
                Level::Err,
                "/dev/net/tun is missing",
                vec!["sudo modprobe tun".into()],
            )
        });
        rows.push(
            match h
                .read("/proc/sys/net/ipv4/ip_forward")
                .map(|s| s.trim().to_string())
            {
                Some(v) if v != "0" => row("ip_forward", Level::Ok, "net.ipv4.ip_forward=1", vec![]),
                _ => row(
                    "ip_forward",
                    Level::Err,
                    "net.ipv4.ip_forward is 0",
                    vec![format!(
                        "echo net.ipv4.ip_forward=1 | sudo tee {SYSCTL_FILE} && sudo sysctl --load {SYSCTL_FILE}"
                    )],
                ),
            },
        );
    }
    rows.push(match h.in_group(ACCESS_GROUP) {
        Some(true) => row(
            "msks-group",
            Level::Ok,
            format!("member of `{ACCESS_GROUP}`"),
            vec![],
        ),
        Some(false) => row(
            "msks-group",
            Level::Warn,
            format!("not in `{ACCESS_GROUP}`"),
            vec![format!(
                "sudo usermod -aG {ACCESS_GROUP} $USER  (then log in again)"
            )],
        ),
        None => row(
            "msks-group",
            Level::Warn,
            format!("no `{ACCESS_GROUP}` group on this host"),
            vec!["sudo msksd setup".into()],
        ),
    });
    rows.push(match h.unit_active() {
        Some(true) => row("msksd-unit", Level::Ok, "msksd.service is active", vec![]),
        _ => row(
            "msksd-unit",
            Level::Warn,
            "msksd.service is not active",
            vec!["sudo msksd setup, or: sudo systemctl enable --now msksd".into()],
        ),
    });
    rows.push(if h.is_socket(SOCKET_PATH) {
        row("shared-socket", Level::Ok, SOCKET_PATH, vec![])
    } else {
        row(
            "shared-socket",
            Level::Warn,
            format!("{SOCKET_PATH} is not a socket"),
            vec!["start the system daemon".into()],
        )
    });
    rows
}

/// The printable report and the exit code (1 when any row errors).
pub fn render(rows: &[Row]) -> (String, i32) {
    let mut out = String::new();
    let (mut ok, mut warn, mut err) = (0, 0, 0);
    for r in rows {
        let m = match r.level {
            Level::Ok => {
                ok += 1;
                "✓"
            }
            Level::Warn => {
                warn += 1;
                "⚠"
            }
            Level::Err => {
                err += 1;
                "✗"
            }
        };
        out.push_str(&format!("{m} {}: {}\n", r.name, r.detail));
        for h in &r.hint {
            out.push_str(&format!("    {h}\n"));
        }
    }
    let plural = |n: i32, w: &str| format!("{n} {w}{}", if n == 1 { "" } else { "s" });
    let mut tally = vec![format!("{ok} passed")];
    if err > 0 {
        tally.push(plural(err, "error"));
    }
    if warn > 0 {
        tally.push(plural(warn, "warning"));
    }
    out.push_str(&format!("\n{}\n", tally.join(", ")));
    (out, i32::from(err > 0))
}

pub fn run_doctor(env: &Env) -> anyhow::Result<i32> {
    let vmm = VmmSettings::from_env(env).map_err(anyhow::Error::msg)?;
    let net = NetSettings::from_env(env).map_err(anyhow::Error::msg)?;
    let (text, code) = render(&doctor(&RealHost, &vmm, &net));
    print!("{text}");
    Ok(code)
}

// ---- setup ----------------------------------------------------------------------------------

pub fn unit_text(msksd: &str, uplink: Option<&str>) -> String {
    let mut s = format!(
        "[Unit]\n\
         Description=msks daemon (workspaces as cloud-hypervisor microvms)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         StartLimitIntervalSec=0\n\n\
         [Service]\n\
         User={DAEMON_USER}\n\
         Group={DAEMON_USER}\n\
         SupplementaryGroups={ACCESS_GROUP} kvm\n\
         AmbientCapabilities=cap_net_admin cap_net_bind_service\n\
         CapabilityBoundingSet=cap_net_admin cap_net_bind_service cap_setgid cap_setpcap cap_setuid\n\
         ExecStart=\"{msksd}\"\n\
         ExecReload=/bin/kill -HUP $MAINPID\n\
         Environment=MSKSD_EGRESS_ENABLED=true\n"
    );
    if let Some(u) = uplink {
        s.push_str(&format!("Environment=MSKSD_EGRESS_UPLINK={u}\n"));
    }
    s.push_str(&format!(
        "Environment=MSKSD_SOCKET={SOCKET_PATH}\n\
         Environment=MSKSD_SOCKET_GROUP={ACCESS_GROUP}\n\
         Environment=MSKSD_STATE_DIR={DAEMON_HOME}\n\
         StateDirectory=msksd\n\
         RuntimeDirectory=msks\n\
         KillMode=mixed\n\
         Restart=always\n\
         RestartSec=1\n\
         TimeoutStopSec=180s\n\
         StandardInput=null\n\
         StandardOutput=journal\n\
         StandardError=journal\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    ));
    s
}

pub const CONFIG_TEMPLATE: &str = "# msksd settings (YAML). Keys are the MSKSD_* variables without the prefix,\n\
# lower case. Environment variables override this file. Restart or SIGHUP\n\
# msksd to apply LLM model changes.\n\
#\n\
# llm_models:\n\
#   - model_name: \"*\"\n\
#     params:\n\
#       api_base: https://api.anthropic.com/v1\n\
#       api_key: file:/etc/msks/anthropic.key\n";

#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Write {
        path: String,
        content: String,
        mode: u32,
        keep_existing: bool,
    },
    Run(Vec<String>),
    Remove(String),
    Note(String),
}

#[derive(Debug, Clone, Default)]
pub struct SetupOpts {
    pub no_packages: bool,
    pub no_service: bool,
    pub uninstall: bool,
    /// The account that gets the `msks` and `kvm` groups.
    pub user: Option<String>,
    pub uplink: Option<String>,
    /// Where the daemon binary lands (`/usr/local/bin/msksd`).
    pub install_dir: String,
}

fn sh(cmd: &str) -> Step {
    Step::Run(vec!["sh".into(), "-c".into(), cmd.into()])
}

fn argv(a: &[&str]) -> Step {
    Step::Run(a.iter().map(|s| s.to_string()).collect())
}

pub fn plan(h: &dyn Host, o: &SetupOpts, current_exe: &str, have_ch: bool) -> Vec<Step> {
    let mut v = Vec::new();
    if o.uninstall {
        v.push(sh("systemctl disable --now msksd.service || true"));
        v.push(Step::Remove(UNIT_PATH.into()));
        v.push(Step::Remove(SYSCTL_FILE.into()));
        v.push(Step::Remove(MODULES_FILE.into()));
        v.push(argv(&["systemctl", "daemon-reload"]));
        v.push(Step::Note(
            format!("kept: {DAEMON_HOME} (workspaces), {CONFIG_FILE}, the {DAEMON_USER} account and the binaries"),
        ));
        return v;
    }
    let pkg = detect_pkg(h);
    if pkg == Pkg::Nix {
        v.push(Step::Note(
            "NixOS: enable the module in dist/nixos/module.nix instead of running setup".into(),
        ));
        return v;
    }
    if !o.no_packages {
        let tools = [
            "virtiofsd",
            "qemu-img",
            "mkfs.ext4",
            "mkisofs",
            "ip",
            "nft",
            "conntrack",
            "ssh",
            "rsync",
        ];
        let mut names: Vec<&str> = tools
            .iter()
            .filter_map(|t| package_of(t))
            .map(|(a, d, _)| if pkg == Pkg::Apt { a } else { d })
            .collect();
        names.sort();
        names.dedup();
        let mut a = if pkg == Pkg::Apt {
            vec!["apt-get".to_string(), "install".into(), "-y".into()]
        } else {
            vec!["dnf".to_string(), "install".into(), "-y".into()]
        };
        a.extend(names.iter().map(|s| s.to_string()));
        v.push(Step::Run(a));
    }
    if !have_ch {
        v.push(sh(&format!(
            "t=$(mktemp) && curl -fL https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/{CH_VERSION}/cloud-hypervisor-static -o \"$t\" \
             && echo \"{CH_SHA256}  $t\" | sha256sum -c - && install -m 0755 \"$t\" /usr/local/bin/cloud-hypervisor; r=$?; rm -f \"$t\"; exit $r"
        )));
    }
    v.push(argv(&["groupadd", "-f", ACCESS_GROUP]));
    v.push(sh(&format!(
        "id {DAEMON_USER} >/dev/null 2>&1 || useradd --system --user-group --create-home --home-dir {DAEMON_HOME} --shell /usr/sbin/nologin {DAEMON_USER}"
    )));
    if let Some(u) = &o.user
        && u != "root"
    {
        v.push(argv(&["usermod", "-aG", &format!("{ACCESS_GROUP},kvm"), u]));
    }
    let dest = format!("{}/msksd", o.install_dir);
    v.push(argv(&["install", "-m", "0755", current_exe, &dest]));
    if let Some(client) = Path::new(current_exe)
        .parent()
        .map(|p| p.join("msks"))
        .filter(|p| p.is_file())
    {
        v.push(argv(&[
            "install",
            "-m",
            "0755",
            &client.display().to_string(),
            &format!("{}/msks", o.install_dir),
        ]));
    }
    v.push(Step::Write {
        path: SYSCTL_FILE.into(),
        content: "net.ipv4.ip_forward=1\n".into(),
        mode: 0o644,
        keep_existing: false,
    });
    v.push(Step::Write {
        path: MODULES_FILE.into(),
        content: format!(
            "# msks: netfilter and tun modules\n{}\n",
            MODULES.join("\n")
        ),
        mode: 0o644,
        keep_existing: false,
    });
    v.push(Step::Write {
        path: CONFIG_FILE.into(),
        content: CONFIG_TEMPLATE.into(),
        mode: 0o644,
        keep_existing: true,
    });
    v.push(argv(&["sysctl", "--load", SYSCTL_FILE]));
    for m in MODULES {
        v.push(sh(&format!("modprobe {m} || true")));
    }
    if !o.no_service {
        v.push(Step::Write {
            path: UNIT_PATH.into(),
            content: unit_text(&dest, o.uplink.as_deref()),
            mode: 0o644,
            keep_existing: false,
        });
        v.push(argv(&["systemctl", "daemon-reload"]));
        v.push(argv(&["systemctl", "enable", "--now", "msksd.service"]));
    }
    v.push(Step::Note(
        "log out and back in so the new group membership applies, then run `msksd doctor`".into(),
    ));
    v
}

/// The default-route interface (`ip route show default`).
pub fn detect_uplink() -> Option<String> {
    let out = std::process::Command::new("ip")
        .args(["route", "show", "default"])
        .output()
        .ok()?;
    let t = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut it = t.split_whitespace();
    while let Some(w) = it.next() {
        if w == "dev" {
            return it.next().map(String::from);
        }
    }
    None
}

/// Apply steps. With `root` set, files land under it and commands are only
/// printed (a staging tree); with `dry_run` nothing is touched.
pub fn execute(steps: &[Step], root: Option<&Path>, dry_run: bool) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let under = |p: &str| -> PathBuf {
        match root {
            Some(r) => r.join(p.trim_start_matches('/')),
            None => PathBuf::from(p),
        }
    };
    for s in steps {
        match s {
            Step::Note(n) => println!("note: {n}"),
            Step::Run(a) => {
                println!("run: {}", a.join(" "));
                if dry_run || root.is_some() {
                    continue;
                }
                let st = std::process::Command::new(&a[0]).args(&a[1..]).status()?;
                if !st.success() {
                    anyhow::bail!("`{}` failed ({st})", a.join(" "));
                }
            }
            Step::Remove(p) => {
                println!("remove: {p}");
                if !dry_run {
                    let _ = std::fs::remove_file(under(p));
                }
            }
            Step::Write {
                path,
                content,
                mode,
                keep_existing,
            } => {
                let t = under(path);
                if *keep_existing && t.exists() {
                    println!("keep: {path}");
                    continue;
                }
                println!("write: {path}");
                if dry_run {
                    continue;
                }
                if let Some(d) = t.parent() {
                    std::fs::create_dir_all(d)?;
                }
                std::fs::write(&t, content)?;
                std::fs::set_permissions(&t, std::fs::Permissions::from_mode(*mode))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Fake {
        tools: HashMap<String, (String, bool)>,
        files: HashMap<String, String>,
        group: Option<bool>,
        unit: Option<bool>,
    }
    impl Host for Fake {
        fn which(&self, n: &str) -> Option<(String, bool)> {
            self.tools.get(n).cloned()
        }
        fn exists(&self, p: &str) -> bool {
            self.files.contains_key(p)
        }
        fn read(&self, p: &str) -> Option<String> {
            self.files.get(p).cloned()
        }
        fn is_socket(&self, _: &str) -> bool {
            false
        }
        fn in_group(&self, _: &str) -> Option<bool> {
            self.group
        }
        fn unit_active(&self) -> Option<bool> {
            self.unit
        }
    }

    fn net_on() -> NetSettings {
        NetSettings {
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn missing_tools_error_with_a_matched_hint() {
        let mut h = Fake::default();
        h.tools
            .insert("apt-get".into(), ("/usr/bin/apt-get".into(), false));
        h.tools
            .insert("qemu-img".into(), ("/usr/bin/qemu-img".into(), false));
        let rows = doctor(&h, &VmmSettings::default(), &net_on());
        let mk = rows.iter().find(|r| r.name == "mkisofs").unwrap();
        assert_eq!(mk.level, Level::Err);
        assert_eq!(mk.hint, vec!["sudo apt-get install -y genisoimage"]);
        let ch = rows.iter().find(|r| r.name == "cloud-hypervisor").unwrap();
        assert!(ch.hint[0].contains("static release"));
        assert_eq!(
            rows.iter().find(|r| r.name == "qemu-img").unwrap().level,
            Level::Ok
        );
        let (text, code) = render(&rows);
        assert_eq!(code, 1);
        assert!(text.contains("✗ mkisofs") && text.contains("error"));
    }

    #[test]
    fn admin_only_tool_warns_and_dnf_hints_use_dnf() {
        let mut h = Fake::default();
        h.tools.insert("dnf".into(), ("/usr/bin/dnf".into(), false));
        h.tools.insert("nft".into(), ("/usr/sbin/nft".into(), true));
        let rows = doctor(&h, &VmmSettings::default(), &net_on());
        assert_eq!(
            rows.iter().find(|r| r.name == "nft").unwrap().level,
            Level::Warn
        );
        assert_eq!(
            rows.iter().find(|r| r.name == "ip").unwrap().hint,
            vec!["sudo dnf install -y iproute"]
        );
    }

    #[test]
    fn deployment_rows_and_all_green_exit_zero() {
        let mut h = Fake::default();
        for t in [
            "cloud-hypervisor",
            "virtiofsd",
            "qemu-img",
            "mkfs.ext4",
            "resize2fs",
            "e2fsck",
            "mkisofs",
            "ip",
            "nft",
            "conntrack",
            "ssh",
            "rsync",
        ] {
            h.tools.insert(t.into(), (format!("/usr/bin/{t}"), false));
        }
        h.files.insert("/dev/kvm".into(), String::new());
        h.files.insert("/dev/net/tun".into(), String::new());
        h.files
            .insert("/proc/sys/net/ipv4/ip_forward".into(), "1\n".into());
        h.group = Some(true);
        h.unit = Some(true);
        let rows = doctor(&h, &VmmSettings::default(), &net_on());
        // only the socket row warns
        assert_eq!(rows.iter().filter(|r| r.level != Level::Ok).count(), 1);
        assert_eq!(render(&rows).1, 0);
        h.files
            .insert("/proc/sys/net/ipv4/ip_forward".into(), "0\n".into());
        let rows = doctor(&h, &VmmSettings::default(), &net_on());
        assert_eq!(
            rows.iter().find(|r| r.name == "ip_forward").unwrap().level,
            Level::Err
        );
    }

    #[test]
    fn plan_and_staged_execution_write_the_deployment_files() {
        let h = Fake::default();
        let o = SetupOpts {
            user: Some("ana".into()),
            uplink: Some("eth9".into()),
            install_dir: "/usr/local/bin".into(),
            ..Default::default()
        };
        let steps = plan(&h, &o, "/home/ana/msksd", false);
        assert!(steps.iter().any(|s| matches!(s, Step::Run(a) if a[0] == "apt-get" && a.contains(&"nftables".to_string()))));
        assert!(
            steps
                .iter()
                .any(|s| matches!(s, Step::Run(a) if a.contains(&format!("{ACCESS_GROUP},kvm"))))
        );
        let d = std::env::temp_dir().join(format!("msks-setup-{}", std::process::id()));
        execute(&steps, Some(&d), false).unwrap();
        let unit = std::fs::read_to_string(d.join("etc/systemd/system/msksd.service")).unwrap();
        assert!(unit.contains("ExecStart=\"/usr/local/bin/msksd\""));
        assert!(unit.contains("MSKSD_EGRESS_UPLINK=eth9") && unit.contains("cap_net_admin"));
        assert!(
            std::fs::read_to_string(d.join("etc/sysctl.d/msks-egress.conf"))
                .unwrap()
                .contains("ip_forward=1")
        );
        assert!(
            std::fs::read_to_string(d.join("etc/modules-load.d/msks.conf"))
                .unwrap()
                .contains("nfnetlink_queue")
        );
        // an existing config is kept
        std::fs::write(d.join("etc/msks/msksd.yaml"), "mine: 1\n").unwrap();
        execute(&steps, Some(&d), false).unwrap();
        assert_eq!(
            std::fs::read_to_string(d.join("etc/msks/msksd.yaml")).unwrap(),
            "mine: 1\n"
        );
        // uninstall removes the unit but keeps state
        let un = plan(
            &h,
            &SetupOpts {
                uninstall: true,
                ..o
            },
            "x",
            true,
        );
        execute(&un, Some(&d), false).unwrap();
        assert!(!d.join("etc/systemd/system/msksd.service").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn nixos_hosts_are_pointed_at_the_module() {
        let mut h = Fake::default();
        h.files.insert("/etc/NIXOS".into(), String::new());
        let s = plan(&h, &SetupOpts::default(), "x", true);
        assert_eq!(s.len(), 1);
        assert!(matches!(&s[0], Step::Note(n) if n.contains("NixOS")));
    }
}

//! One virtiofsd per host share (original: `msks.microvm.fsdaemons`).
//!
//! The daemon binds `fs-<tag>.sock` and hands the listening fd to
//! virtiofsd (`--fd`); cloud-hypervisor connects to the same socket. A
//! pidfile `fs-<tag>.pid` lets a restarted msksd find and stop them.
//! Only the daemon-uid lane is built: the setuid `virtiofsd-as` helper
//! for other owners is deferred.

use msks_core::mounts::{MountSpec, check_host_share, mount_tag};
use msks_core::settings::VmmSettings;
use msks_core::{MicrovmError, Result};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::Command;

use crate::procs;

/// virtiofsd older than this lacks the flags the arguments below use.
const MIN_VERSION: (u32, u32) = (1, 13);
const ANY_ID: u64 = 4_294_967_295;
const XATTRMAP: &str = ":bad:client:security.capability:::map::user.virtiofs.:";

pub fn socket_path(dir: &Path, tag: &str) -> PathBuf {
    dir.join(format!("fs-{tag}.sock"))
}
fn pid_path(dir: &Path, tag: &str) -> PathBuf {
    dir.join(format!("fs-{tag}.pid"))
}
fn log_path(dir: &Path, tag: &str) -> PathBuf {
    dir.join(format!("fs-{tag}.log"))
}

/// The guest account whose uid the share is squashed onto.
pub fn guest_uid(login_user: Option<&str>) -> u32 {
    match login_user {
        None | Some("") | Some("root") | Some("msks") => 1000,
        Some(_) => 1001,
    }
}

/// `major.minor` out of `virtiofsd --version` output.
pub fn parse_version(out: &str) -> Option<(u32, u32)> {
    out.split_whitespace().find_map(|w| {
        let w = w.trim_start_matches('v');
        let mut it = w.split('.');
        let major = it.next()?.parse().ok()?;
        let minor = it.next()?.parse().ok()?;
        Some((major, minor))
    })
}

pub async fn check_version(settings: &VmmSettings) -> Result<()> {
    let out = Command::new(&settings.virtiofsd)
        .arg("--version")
        .output()
        .await
        .map_err(|e| {
            MicrovmError::failed(format!(
                "virtiofsd ({}) cannot run: {e}; install virtiofsd >= 1.13.0 for host shares",
                settings.virtiofsd
            ))
        })?;
    let text = String::from_utf8_lossy(&out.stdout);
    match parse_version(&text) {
        Some(v) if v >= MIN_VERSION => Ok(()),
        _ => Err(MicrovmError::failed(format!(
            "virtiofsd reports {:?}; host shares need virtiofsd >= 1.13.0",
            text.trim()
        ))),
    }
}

/// The virtiofsd argv (without the binary and `--fd`).
pub fn share_args(
    shared_dir: &Path,
    tag: &str,
    readonly: bool,
    uid: u32,
    gid: u32,
    guest_uid: u32,
    root: bool,
) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "--shared-dir".into(),
        shared_dir.to_string_lossy().into_owned(),
        "--tag".into(),
        tag.into(),
        "--sandbox".into(),
        if root { "namespace" } else { "none" }.into(),
        "--cache".into(),
        "never".into(),
    ];
    for (flag, host_id) in [("--translate-uid", uid), ("--translate-gid", gid)] {
        a.push(flag.into());
        a.push(format!("squash-guest:0:{host_id}:{ANY_ID}"));
        a.push(flag.into());
        a.push(format!("squash-host:0:{guest_uid}:{ANY_ID}"));
    }
    a.push("--xattrmap".into());
    a.push(XATTRMAP.into());
    if readonly {
        a.push("--readonly".into());
    }
    a
}

/// Start the virtiofsd for one mount; returns the socket path.
pub async fn start_share(
    settings: &VmmSettings,
    dir: &Path,
    mount: &MountSpec,
    guest_uid: u32,
) -> Result<PathBuf> {
    let real =
        check_host_share(&settings.mount_host_roots, &mount.host).map_err(MicrovmError::failed)?;
    let tag = mount_tag(mount);
    let sock = socket_path(dir, &tag);
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)
        .map_err(|e| MicrovmError::failed(format!("cannot bind {}: {e}", sock.display())))?;
    let fd = listener.as_raw_fd();
    // SAFETY: plain id queries.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let mut cmd = Command::new(&settings.virtiofsd);
    cmd.arg("--fd").arg(fd.to_string());
    cmd.args(share_args(
        &real,
        &tag,
        mount.readonly(),
        uid,
        gid,
        guest_uid,
        uid == 0,
    ));
    let log = std::fs::File::create(log_path(dir, &tag))?;
    cmd.stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    // SAFETY: setsid and fcntl are async-signal-safe; the listener fd is
    // CLOEXEC by default and must survive the exec.
    unsafe {
        cmd.as_std_mut().pre_exec(move || {
            libc::setsid();
            libc::fcntl(fd, libc::F_SETFD, 0);
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| {
        let _ = std::fs::remove_file(&sock);
        MicrovmError::failed(format!("cannot start virtiofsd: {e}"))
    })?;
    drop(listener);
    // A bad flag makes virtiofsd exit at once: catch it here, not at boot.
    tokio::time::sleep(Duration::from_millis(150)).await;
    if let Some(status) = child.try_wait()? {
        let _ = std::fs::remove_file(&sock);
        let tail = std::fs::read_to_string(log_path(dir, &tag)).unwrap_or_default();
        return Err(MicrovmError::failed(format!(
            "virtiofsd for {} exited with {status}: {}",
            mount.host,
            tail.trim()
        )));
    }
    if let Some(pid) = child.id() {
        std::fs::write(pid_path(dir, &tag), pid.to_string())?;
    }
    Ok(sock)
}

fn is_share_process(pid: u32, tag: &str) -> bool {
    procs::read_cmdline(pid).is_some_and(|c| {
        let fields: Vec<&[u8]> = c.split(|b| *b == 0).collect();
        fields
            .windows(2)
            .any(|w| w[0] == b"--tag" && w[1] == tag.as_bytes())
    })
}

/// Stop every share daemon of one VM dir and clear its sockets.
pub async fn stop_shares(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    files.sort();
    for p in files {
        let Some(name) = p.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
            continue;
        };
        let Some(tag) = name
            .strip_prefix("fs-")
            .and_then(|r| r.strip_suffix(".pid"))
        else {
            continue;
        };
        if let Some(pid) = std::fs::read_to_string(&p)
            .ok()
            .and_then(|t| t.trim().parse::<u32>().ok())
            && is_share_process(pid, tag)
        {
            procs::signal(pid, libc::SIGTERM);
            let end = Instant::now() + Duration::from_secs(3);
            while procs::pid_exists(pid) && !procs::is_zombie(pid) && Instant::now() < end {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if procs::pid_exists(pid) && !procs::is_zombie(pid) {
                procs::signal(pid, libc::SIGKILL);
            }
        }
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(socket_path(dir, tag));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_parse() {
        assert_eq!(parse_version("virtiofsd 1.13.0\n"), Some((1, 13)));
        assert_eq!(parse_version("virtiofsd 1.10.1"), Some((1, 10)));
        assert_eq!(parse_version("v2.0.1"), Some((2, 0)));
        assert_eq!(parse_version("nothing"), None);
    }

    #[test]
    fn guest_uid_follows_login() {
        assert_eq!(guest_uid(None), 1000);
        assert_eq!(guest_uid(Some("root")), 1000);
        assert_eq!(guest_uid(Some("alice")), 1001);
    }

    #[test]
    fn args_squash_both_ways() {
        let a = share_args(Path::new("/srv/a"), "hs-1", true, 1000, 100, 1001, false);
        let line = a.join(" ");
        assert!(line.contains("--sandbox none"));
        assert!(line.contains("--translate-uid squash-guest:0:1000:4294967295"));
        assert!(line.contains("--translate-uid squash-host:0:1001:4294967295"));
        assert!(line.contains("--translate-gid squash-guest:0:100:4294967295"));
        assert!(line.contains("--cache never"));
        assert!(a.contains(&"--readonly".to_string()));
        let rw = share_args(Path::new("/srv/a"), "hs-1", false, 0, 0, 1000, true);
        assert!(!rw.contains(&"--readonly".to_string()));
        assert!(rw.join(" ").contains("--sandbox namespace"));
    }

    #[tokio::test]
    async fn share_starts_with_inherited_fd_and_stops() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        std::fs::create_dir_all(root.join("share")).unwrap();
        let vm = d.path().join("vm");
        std::fs::create_dir_all(&vm).unwrap();
        let fake = d.path().join("virtiofsd");
        // Records argv and whether the --fd descriptor is open, then idles.
        std::fs::write(
            &fake,
            "#!/bin/sh\nfd=$2\nif [ -e /proc/$$/fd/$fd ]; then echo fdopen > \"$0.out\"; fi\n\
             echo \"$@\" >> \"$0.out\"\nsleep 30\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let settings = VmmSettings {
            virtiofsd: fake.to_string_lossy().into_owned(),
            mount_host_roots: vec![root.to_string_lossy().into_owned()],
            ..Default::default()
        };
        let m = MountSpec {
            host: root.join("share").to_string_lossy().into_owned(),
            guest: "/mnt/s".into(),
            mode: "ro".into(),
        };
        let sock = start_share(&settings, &vm, &m, 1000).await.unwrap();
        assert!(sock.exists());
        let tag = mount_tag(&m);
        let pid: u32 = std::fs::read_to_string(pid_path(&vm, &tag))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(is_share_process(pid, &tag));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let out = std::fs::read_to_string(format!("{}.out", fake.display())).unwrap();
        assert!(out.contains("fdopen"), "{out}");
        assert!(out.contains("--readonly"), "{out}");
        assert!(out.contains(&format!("--tag {tag}")), "{out}");
        stop_shares(&vm).await;
        assert!(!sock.exists());
        assert!(!pid_path(&vm, &tag).exists());
        assert!(!procs::pid_exists(pid) || procs::is_zombie(pid));
        // outside the roots: refused before anything starts
        let bad = MountSpec {
            host: d.path().to_string_lossy().into_owned(),
            ..m.clone()
        };
        assert!(start_share(&settings, &vm, &bad, 1000).await.is_err());
    }

    #[tokio::test]
    async fn early_exit_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        std::fs::create_dir_all(root.join("s")).unwrap();
        let fake = d.path().join("virtiofsd");
        std::fs::write(&fake, "#!/bin/sh\necho bad flag >&2\nexit 2\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let settings = VmmSettings {
            virtiofsd: fake.to_string_lossy().into_owned(),
            mount_host_roots: vec![root.to_string_lossy().into_owned()],
            ..Default::default()
        };
        let m = MountSpec {
            host: root.join("s").to_string_lossy().into_owned(),
            guest: "/mnt/s".into(),
            mode: "rw".into(),
        };
        let e = start_share(&settings, d.path(), &m, 1000)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("bad flag"), "{e}");
    }
}

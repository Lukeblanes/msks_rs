//! `msks ssh` and `msks rsync`: run the system `ssh`/`rsync` over the daemon's
//! forward (`msks forward <id> 22` as ProxyCommand). Simplified from the
//! original: the operator's own ssh agent or `MSKSC_IDENTITY_FILE` signs; msks
//! keeps a per-workspace known_hosts that rotates when the seed epoch changes.
//! Original © Chris McDonough, MIT.

use anyhow::{Context, Result, bail};
use std::path::PathBuf;
use std::process::Command;

/// ssh options that take a separate argument.
const ARG_OPTS: &str = "BbcDEeFIiJLlmOopQRSWw";

/// What the daemon says about the workspace's identity.
pub struct Identity {
    pub id: String,
    pub user: String,
    pub seed_epoch: u64,
}

impl Identity {
    pub fn from_row(v: &serde_json::Value) -> Result<Self> {
        Ok(Identity {
            id: v["id"].as_str().context("no id in ssh-key answer")?.into(),
            // A row without a recorded user is dialled as root (original #500).
            user: v["user"].as_str().unwrap_or("root").into(),
            seed_epoch: v["seed_epoch"].as_u64().unwrap_or(0),
        })
    }
    pub fn alias(&self) -> String {
        format!("msks-{}", self.id)
    }
}

/// Index of the first token of the remote command (or `None`): the first
/// non-option token after the destination slot, skipping option arguments.
pub fn command_start(args: &[String]) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            return Some(i + 1).filter(|n| *n <= args.len());
        }
        if a.len() > 1 && a.starts_with('-') {
            let c = a.chars().nth(1).unwrap();
            if a.len() == 2 && ARG_OPTS.contains(c) {
                i += 1;
            }
            i += 1;
        } else {
            return Some(i);
        }
    }
    None
}

fn cache_root() -> PathBuf {
    if let Ok(x) = std::env::var("XDG_CACHE_HOME")
        && !x.is_empty()
    {
        return PathBuf::from(x).join("msks");
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
        .join(".cache")
        .join("msks")
}

/// Known-hosts file for this workspace instance; reset when the seed epoch moved.
fn known_hosts(id: &Identity) -> Result<PathBuf> {
    let dir = cache_root().join("known_hosts");
    std::fs::create_dir_all(&dir)?;
    let f = dir.join(&id.id);
    let stamp = dir.join(format!("{}.epoch", id.id));
    let want = id.seed_epoch.to_string();
    if std::fs::read_to_string(&stamp).ok().as_deref() != Some(&want) {
        let _ = std::fs::remove_file(&f);
        std::fs::write(&stamp, &want)?;
    }
    Ok(f)
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Options common to ssh and rsync's `-e`: transport, host-key pinning, key.
pub fn base_options(id: &Identity, exe: &str, owner: Option<&str>) -> Result<Vec<String>> {
    let mut proxy = quote(exe);
    if let Some(o) = owner {
        proxy.push_str(&format!(" --owner {}", quote(o)));
    }
    proxy.push_str(&format!(" forward {} 22", id.id));
    let mut o = vec![
        "-o".into(),
        format!("ProxyCommand={proxy}"),
        "-o".into(),
        format!("HostKeyAlias={}", id.alias()),
        "-o".into(),
        format!("UserKnownHostsFile={}", known_hosts(id)?.display()),
        "-o".into(),
        "StrictHostKeyChecking=accept-new".into(),
    ];
    if let Ok(f) = std::env::var("MSKSC_IDENTITY_FILE")
        && !f.is_empty()
    {
        o.extend(["-i".into(), f]);
    }
    Ok(o)
}

/// Full ssh argv: our options, the user's options, destination, command.
pub fn ssh_argv(
    id: &Identity,
    exe: &str,
    owner: Option<&str>,
    pass: &[String],
) -> Result<Vec<String>> {
    let mut argv = vec!["ssh".to_string()];
    argv.extend(base_options(id, exe, owner)?);
    let split = command_start(pass).unwrap_or(pass.len());
    // User-given `-l`/`user@` wins: ssh takes the first -l, and user@host beats -l.
    let has_l = pass[..split].iter().any(|a| a == "-l");
    if !has_l {
        argv.extend(["-l".into(), id.user.clone()]);
    }
    argv.extend(pass[..split].iter().cloned());
    argv.push(id.alias());
    argv.extend(pass[split..].iter().cloned());
    Ok(argv)
}

/// `[user@]host:path` -> (user, host, path); None for local paths and options.
pub fn remote_spec(a: &str) -> Option<(Option<&str>, &str, &str)> {
    if a.starts_with('-') || a.starts_with('/') || a.starts_with('.') || a.starts_with("rsync://") {
        return None;
    }
    let colon = a.find(':')?;
    if a[..colon].contains('/') {
        return None;
    }
    let (userhost, path) = (&a[..colon], &a[colon + 1..]);
    match userhost.split_once('@') {
        Some((u, h)) if !h.is_empty() => Some((Some(u), h, path)),
        Some(_) => None,
        None => Some((None, userhost, path)),
    }
}

/// Workspace names/ids named by remote paths, in order, deduplicated.
pub fn remote_hosts(args: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for a in args {
        if let Some((_, h, _)) = remote_spec(a)
            && !out.iter().any(|x| x == h)
        {
            out.push(h.to_string());
        }
    }
    out
}

/// Rewrite remote paths to the pinned alias; remote paths without a user get
/// the workspace's login user.
pub fn rewrite_rsync(id: &Identity, args: &[String]) -> Vec<String> {
    args.iter()
        .map(|a| match remote_spec(a) {
            Some((u, _, p)) => format!("{}@{}:{}", u.unwrap_or(&id.user), id.alias(), p),
            None => a.clone(),
        })
        .collect()
}

pub fn rsync_argv(
    id: &Identity,
    exe: &str,
    owner: Option<&str>,
    args: &[String],
) -> Result<Vec<String>> {
    let opts = base_options(id, exe, owner)?;
    let e = std::iter::once("ssh".to_string())
        .chain(opts.iter().map(|o| quote(o)))
        .collect::<Vec<_>>()
        .join(" ");
    let mut argv = vec!["rsync".to_string(), "-e".into(), e];
    argv.extend(rewrite_rsync(id, args));
    Ok(argv)
}

/// Run argv as a child and return its exit code.
pub fn exec(argv: &[String]) -> Result<i32> {
    let st = Command::new(&argv[0])
        .args(&argv[1..])
        .status()
        .with_context(|| format!("msks: {} not found on PATH", argv[0]))?;
    Ok(st.code().unwrap_or(255))
}

pub fn single_workspace(hosts: &[String]) -> Result<&str> {
    match hosts {
        [h] => Ok(h),
        [] => bail!("msks rsync: no remote path (name the workspace as alpha:/dst)"),
        _ => bail!(
            "msks rsync: one workspace per run, got {}",
            hosts.join(", ")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn finds_command() {
        assert_eq!(command_start(&v(&[])), None);
        assert_eq!(command_start(&v(&["-A"])), None);
        assert_eq!(command_start(&v(&["-l", "root"])), None);
        assert_eq!(command_start(&v(&["-A", "ls", "-la"])), Some(1));
        assert_eq!(command_start(&v(&["-l", "root", "uname"])), Some(2));
        assert_eq!(command_start(&v(&["-oFoo=1", "id"])), Some(1));
        assert_eq!(command_start(&v(&["--", "id"])), Some(1));
    }

    #[test]
    fn remote_specs() {
        assert_eq!(remote_spec("alpha:/dst"), Some((None, "alpha", "/dst")));
        assert_eq!(
            remote_spec("root@alpha:/x"),
            Some((Some("root"), "alpha", "/x"))
        );
        assert_eq!(remote_spec("./a:b"), None);
        assert_eq!(remote_spec("/a:b"), None);
        assert_eq!(remote_spec("dir/a:b"), None);
        assert_eq!(remote_spec("-avz"), None);
        assert_eq!(remote_spec("file"), None);
        assert_eq!(
            remote_hosts(&v(&["-a", "x", "alpha:/d", "alpha:/e"])),
            ["alpha"]
        );
    }

    #[test]
    fn rewrites() {
        let id = Identity {
            id: "abc".into(),
            user: "msks".into(),
            seed_epoch: 0,
        };
        assert_eq!(
            rewrite_rsync(&id, &v(&["-a", "src/", "alpha:/dst", "root@alpha:/r"])),
            ["-a", "src/", "msks@msks-abc:/dst", "root@msks-abc:/r"]
        );
    }

    #[test]
    fn ssh_args_layout() {
        let id = Identity {
            id: "abc".into(),
            user: "msks".into(),
            seed_epoch: 0,
        };
        // SAFETY: tests here do not read XDG_CACHE_HOME concurrently with other writers.
        let d = std::env::temp_dir().join(format!("msks-ssh-test-{}", std::process::id()));
        unsafe { std::env::set_var("XDG_CACHE_HOME", &d) };
        let a = ssh_argv(&id, "/bin/msks", Some("bob"), &v(&["-A", "ls"])).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(a[0], "ssh");
        assert!(
            a.iter()
                .any(|x| x.contains("ProxyCommand='/bin/msks' --owner 'bob' forward abc 22"))
        );
        let n = a.len();
        assert_eq!(&a[n - 3..], ["-A", "msks-abc", "ls"]);
        assert!(a.windows(2).any(|w| w == ["-l", "msks"]));
    }
}

//! `msks` — client for the msksd API (Rust rewrite of the original `msks` CLI).
//! Original © Chris McDonough, MIT.

mod client;
mod egress;
mod forward;
#[cfg(feature = "gui")]
mod gui;
#[cfg(feature = "gui")]
mod guiterm;
mod secret;
mod ssh;
mod tui;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use client::Client;
use hyper::Method;
use serde_json::{Value, json};

#[derive(Parser)]
#[command(name = "msks", version, about = "msks workspace client")]
struct Cli {
    /// Act on another user's workspaces (operators only).
    #[arg(long, global = true)]
    owner: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum VolCmd {
    /// Write the volume to FILE (default: stdout).
    Export {
        workspace: String,
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Replace the volume with FILE (the workspace must be stopped).
    Import { workspace: String, file: String },
}

#[derive(Subcommand)]
enum ProxyCmd {
    /// Add a proxy: `-L [bind:]port:host:hostport` (daemon port into the
    /// guest) or `-R port:host:hostport` (guest-side gateway port to a
    /// daemon-side target).
    Add {
        workspace: String,
        #[arg(short = 'L', conflicts_with = "remote")]
        local: Option<String>,
        #[arg(short = 'R', id = "remote")]
        remote: Option<String>,
        #[arg(long)]
        label: Option<String>,
    },
    /// List proxies (of one workspace, or all).
    Ls { workspace: Option<String> },
    /// Remove a proxy by its id.
    Rm { workspace: String, id: i64 },
}

/// ssh's spec grammar. Returns the request body.
fn proxy_spec(direction: &str, spec: &str, label: Option<String>) -> Result<Value> {
    let p: Vec<&str> = spec.split(':').collect();
    let port = |s: &str| -> Result<u16> {
        s.parse()
            .map_err(|_| anyhow::anyhow!("bad port {s:?} in {spec:?}"))
    };
    let (bind, lp, th, tp) = match (direction, p.as_slice()) {
        ("forward", [l, h, t]) => (None, port(l)?, *h, port(t)?),
        ("forward", [b, l, h, t]) => (Some(*b), port(l)?, *h, port(t)?),
        ("remote", [l, h, t]) => (None, port(l)?, *h, port(t)?),
        _ => bail!(
            "bad spec {spec:?}: expected {}",
            if direction == "forward" {
                "[bind:]port:host:hostport"
            } else {
                "port:host:hostport"
            }
        ),
    };
    Ok(json!({
        "direction": direction, "listen_host": bind, "listen_port": lp,
        "target_host": th, "target_port": tp, "label": label,
    }))
}

#[derive(Subcommand)]
enum Cmd {
    /// Daemon health.
    Health,
    /// Pipe stdin/stdout to a guest TCP port (ssh ProxyCommand), or with
    /// `--listen` serve a local port that forwards each connection.
    Forward {
        workspace: String,
        port: u16,
        /// Local `[ADDR:]PORT` to listen on instead of using stdio.
        #[arg(long)]
        listen: Option<String>,
    },
    /// Ssh into a workspace over the forward (arguments go to ssh verbatim).
    Ssh {
        workspace: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Rsync to/from a workspace; a remote path's host names the workspace
    /// (`alpha:/dst`, `root@alpha:/x`). Arguments go to rsync verbatim.
    Rsync {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Export or import the persistent home volume (an ext4 image).
    #[command(subcommand)]
    Home(VolCmd),
    /// Export or import the persistent root overlay (a qcow2 image).
    #[command(subcommand)]
    Root(VolCmd),
    /// Terminal UI: workspaces, secrets, images, egress.
    Tui,
    /// Desktop window: workspaces, secrets, images, egress.
    #[cfg(feature = "gui")]
    Gui,
    /// Attach to the workspace's serial console (Ctrl-] then q to leave).
    Console {
        workspace: String,
    },
    /// Persistent proxies owned by the daemon.
    #[command(subcommand)]
    Proxy(ProxyCmd),
    /// Secret placeholders: mint, list, renew, revoke, unlock.
    #[command(subcommand)]
    Secret(secret::SecretCmd),
    /// Egress consent: rules, posture, request trail, decider.
    #[command(subcommand)]
    Egress(egress::EgressCmd),
    /// Stream the daemon's event frames, one JSON line each.
    Events {
        /// Stop after this many frames.
        #[arg(long)]
        count: Option<usize>,
    },
    /// Create a workspace.
    Create {
        name: String,
        #[arg(long)]
        image: Option<String>,
        #[arg(long)]
        kernel: Option<String>,
        #[arg(long)]
        rootfs: Option<String>,
        #[arg(long)]
        cpus: Option<i64>,
        #[arg(long)]
        mem_mib: Option<i64>,
        #[arg(long)]
        root_mib: Option<i64>,
        #[arg(long)]
        home_mib: Option<i64>,
        /// A cloud-init payload file (#cloud-config or a #! script).
        #[arg(long)]
        user_data_file: Option<String>,
        /// An ssh public key line, or a path to a .pub file.
        #[arg(long)]
        ssh_key: Option<String>,
        /// Login user to provision in the guest.
        #[arg(long)]
        user: Option<String>,
        /// A host share, HOST_PATH:GUEST_PATH[:ro|rw]; repeatable.
        #[arg(long = "share")]
        shares: Vec<String>,
    },
    /// Share a host path into a workspace (applies at the next start).
    Mount {
        workspace: String,
        /// HOST_PATH:GUEST_PATH[:ro|rw]
        spec: String,
    },
    /// Stop sharing a host path with a workspace.
    Umount {
        workspace: String,
        host: String,
    },
    /// List workspaces.
    Ls,
    /// Show one workspace as JSON.
    Info {
        workspace: String,
    },
    Start {
        workspace: String,
    },
    Stop {
        workspace: String,
    },
    Reset {
        workspace: String,
    },
    /// Delete a workspace.
    Rm {
        workspace: String,
    },
    /// Rename a workspace.
    Rename {
        workspace: String,
        new_name: String,
    },
    /// Copy a stopped workspace into a new one.
    Clone {
        workspace: String,
        new_name: String,
        /// Carry the source's egress allowlist over.
        #[arg(long)]
        copy_allowlist: bool,
    },
    /// Resize a stopped workspace's disks or topology.
    Resize {
        workspace: String,
        #[arg(long)]
        root_mib: Option<i64>,
        #[arg(long)]
        home_mib: Option<i64>,
        #[arg(long)]
        cpus: Option<i64>,
        #[arg(long)]
        mem_mib: Option<i64>,
    },
    /// Disk usage and pressure report.
    Storage,
    /// The image catalog.
    Image {
        #[command(subcommand)]
        cmd: ImageCmd,
    },
    /// API tokens.
    Tokens {
        #[command(subcommand)]
        cmd: TokenCmd,
    },
}

#[derive(Subcommand)]
enum ImageCmd {
    Ls,
    /// Import an archive readable by the daemon.
    Import {
        source: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        version: Option<String>,
    },
    /// Set the default image (a ref), or clear it with --clear.
    Default {
        reference: Option<String>,
        #[arg(long)]
        clear: bool,
    },
    /// Re-label an image by digest.
    Rename {
        digest: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        version: Option<String>,
    },
    Rm {
        digest: String,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    Create {
        #[arg(default_value = "api")]
        name: String,
    },
    Ls,
    Revoke {
        id: i64,
    },
}

static OWNER: std::sync::OnceLock<String> = std::sync::OnceLock::new();

async fn call(c: &Client, m: Method, path: &str, body: Option<Value>) -> Result<Value> {
    let path = &match OWNER.get() {
        Some(o) => {
            let sep = if path.contains('?') { '&' } else { '?' };
            format!("{path}{sep}owner={o}")
        }
        None => path.to_string(),
    };
    let (status, v) = c.request(m, path, body).await?;
    if status >= 400 {
        let d = v
            .get("detail")
            .map(|d| d.to_string())
            .unwrap_or_else(|| "no detail".into());
        bail!("{status}: {}", d.trim_matches('"'));
    }
    Ok(v)
}

async fn volume(c: &Client, kind: &str, vc: &VolCmd) -> Result<()> {
    let with_owner = |w: &str| {
        let p = format!("/api/v1/workspaces/{w}/{kind}");
        match OWNER.get() {
            Some(o) => format!("{p}?owner={o}"),
            None => p,
        }
    };
    match vc {
        VolCmd::Export { workspace, output } => {
            let path = with_owner(workspace);
            let n = match output {
                Some(f) => {
                    let part = format!("{f}.part");
                    let mut out = tokio::fs::File::create(&part).await?;
                    let r = c.download(&path, &mut out).await;
                    drop(out);
                    match r {
                        Ok(n) => {
                            tokio::fs::rename(&part, f).await?;
                            n
                        }
                        Err(e) => {
                            let _ = tokio::fs::remove_file(&part).await;
                            return Err(e);
                        }
                    }
                }
                None => c.download(&path, &mut tokio::io::stdout()).await?,
            };
            eprintln!("exported {n} bytes");
        }
        VolCmd::Import { workspace, file } => {
            let f = tokio::fs::File::open(file).await?;
            let len = f.metadata().await?.len();
            let (status, v) = c.upload(&with_owner(workspace), f, len).await?;
            if status >= 400 {
                bail!("{status}: {}", v["detail"].as_str().unwrap_or("no detail"));
            }
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
    }
    Ok(())
}

fn expand_home(p: &str) -> String {
    match (p.strip_prefix('~'), std::env::var("HOME")) {
        (Some(rest), Ok(h)) if rest.is_empty() || rest.starts_with('/') => format!("{h}{rest}"),
        _ => p.to_string(),
    }
}

/// `HOST_PATH:GUEST_PATH[:ro|rw]` as a mounts entry.
fn mount_spec(spec: &str) -> Result<Value> {
    let parts: Vec<&str> = spec.split(':').collect();
    let (host, guest, mode) = match parts.as_slice() {
        [h, g] => (*h, *g, None),
        [h, g, m] => (*h, *g, Some(*m)),
        _ => anyhow::bail!("a mount is HOST_PATH:GUEST_PATH[:ro|rw], got {spec:?}"),
    };
    let mut m = json!({"host": expand_home(host), "guest": guest});
    if let Some(mode) = mode {
        m["mode"] = mode.into();
    }
    Ok(m)
}

fn mounts_of(row: &Value) -> Vec<Value> {
    row["mounts"].as_array().cloned().unwrap_or_default()
}

async fn mounts_post(c: &Client, path: &str, list: Vec<Value>) -> Result<Value> {
    call(c, Method::POST, path, Some(json!({"mounts": list}))).await
}

fn mounts_line(row: &Value) -> String {
    let label = row["name"].as_str().or(row["id"].as_str()).unwrap_or("-");
    let mounts = mounts_of(row);
    if mounts.is_empty() {
        return format!("{label} mounts nothing");
    }
    let shown: Vec<String> = mounts
        .iter()
        .map(|m| {
            format!(
                "{}:{}:{}",
                m["host"].as_str().unwrap_or("?"),
                m["guest"].as_str().unwrap_or("?"),
                m["mode"].as_str().unwrap_or("rw")
            )
        })
        .collect();
    let mut line = format!("{label} mounts {}", shown.join(", "));
    for i in row["mount_issues"].as_array().into_iter().flatten() {
        line.push_str(&format!(
            "\n  skipped {}: {}",
            i["host"].as_str().unwrap_or("?"),
            i["detail"].as_str().unwrap_or("")
        ));
    }
    if row["mounts_pending"].as_bool() == Some(true) {
        line.push_str(" (next start)");
    }
    line
}

fn opt(m: &mut serde_json::Map<String, Value>, k: &str, v: Option<impl Into<Value>>) {
    if let Some(v) = v {
        m.insert(k.into(), v.into());
    }
}

async fn run(cli: Cli) -> Result<()> {
    if let Some(o) = cli.owner.clone() {
        let _ = OWNER.set(o);
    }
    let c = Client::from_env()?;
    let ws = |w: &str, tail: &str| format!("/api/v1/workspaces/{w}{tail}");
    if let Cmd::Proxy(pc) = cli.cmd {
        let out = match pc {
            ProxyCmd::Add {
                workspace,
                local,
                remote,
                label,
            } => {
                let body = match (local, remote) {
                    (Some(s), None) => proxy_spec("forward", &s, label)?,
                    (None, Some(s)) => proxy_spec("remote", &s, label)?,
                    _ => bail!("give exactly one of -L or -R"),
                };
                call(&c, Method::POST, &ws(&workspace, "/proxies"), Some(body)).await?
            }
            ProxyCmd::Ls { workspace } => match workspace {
                Some(w) => call(&c, Method::GET, &ws(&w, "/proxies"), None).await?,
                None => call(&c, Method::GET, "/api/v1/proxies", None).await?,
            },
            ProxyCmd::Rm { workspace, id } => {
                call(
                    &c,
                    Method::DELETE,
                    &ws(&workspace, &format!("/proxies/{id}")),
                    None,
                )
                .await?
            }
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    if let Cmd::Secret(sc) = cli.cmd {
        return secret::run(&c, sc).await;
    }
    if let Cmd::Egress(ec) = cli.cmd {
        return egress::run(&c, ec).await;
    }
    if let Cmd::Events { count } = cli.cmd {
        return events(&c, count).await;
    }
    if let Cmd::Home(vc) | Cmd::Root(vc) = &cli.cmd {
        let kind = if matches!(cli.cmd, Cmd::Home(_)) {
            "home"
        } else {
            "root"
        };
        return volume(&c, kind, vc).await;
    }
    if let Cmd::Ssh { workspace, args } = &cli.cmd {
        let row = call(&c, Method::GET, &ws(workspace, "/ssh-key"), None).await?;
        let id = ssh::Identity::from_row(&row)?;
        let exe = std::env::current_exe()?.to_string_lossy().into_owned();
        let argv = ssh::ssh_argv(&id, &exe, OWNER.get().map(|s| s.as_str()), args)?;
        std::process::exit(ssh::exec(&argv)?);
    }
    if let Cmd::Rsync { args } = &cli.cmd {
        let hosts = ssh::remote_hosts(args);
        let host = ssh::single_workspace(&hosts)?;
        let row = call(&c, Method::GET, &ws(host, "/ssh-key"), None).await?;
        let id = ssh::Identity::from_row(&row)?;
        let exe = std::env::current_exe()?.to_string_lossy().into_owned();
        let argv = ssh::rsync_argv(&id, &exe, OWNER.get().map(|s| s.as_str()), args)?;
        std::process::exit(ssh::exec(&argv)?);
    }
    if let Cmd::Tui = &cli.cmd {
        return tui::run(&c).await;
    }
    if let Cmd::Console { workspace } = &cli.cmd {
        return forward::console(c, ws(workspace, "/console")).await;
    }
    if let Cmd::Forward {
        workspace,
        port,
        listen,
    } = &cli.cmd
    {
        let path = ws(workspace, &format!("/forward/{port}"));
        return forward::run(c, path, listen.clone()).await;
    }
    let out = match cli.cmd {
        Cmd::Events { .. }
        | Cmd::Egress(_)
        | Cmd::Secret(_)
        | Cmd::Proxy(_)
        | Cmd::Forward { .. }
        | Cmd::Ssh { .. }
        | Cmd::Home(_)
        | Cmd::Root(_)
        | Cmd::Rsync { .. }
        | Cmd::Tui
        | Cmd::Console { .. } => {
            unreachable!()
        }
        #[cfg(feature = "gui")]
        Cmd::Gui => {
            unreachable!()
        }
        Cmd::Health => call(&c, Method::GET, "/api/v1/health", None).await?,
        Cmd::Create {
            name,
            image,
            kernel,
            rootfs,
            cpus,
            mem_mib,
            root_mib,
            home_mib,
            user_data_file,
            ssh_key,
            user,
            shares,
        } => {
            let mut m = serde_json::Map::new();
            if !shares.is_empty() {
                let list: Result<Vec<Value>> = shares.iter().map(|s| mount_spec(s)).collect();
                m.insert("mounts".into(), Value::Array(list?));
            }
            m.insert("name".into(), name.into());
            if let Some(f) = user_data_file {
                m.insert("user_data".into(), std::fs::read_to_string(&f)?.into());
            }
            if let Some(k) = ssh_key {
                let line = match std::fs::read_to_string(&k) {
                    Ok(t) => t.trim().to_string(),
                    Err(_) => k,
                };
                m.insert("ssh_pubkey".into(), line.into());
            }
            opt(&mut m, "user", user);
            opt(&mut m, "image", image);
            opt(&mut m, "kernel", kernel);
            opt(&mut m, "rootfs", rootfs);
            opt(&mut m, "cpus", cpus);
            opt(&mut m, "mem_mib", mem_mib);
            opt(&mut m, "root_mib", root_mib);
            opt(&mut m, "home_mib", home_mib);
            call(
                &c,
                Method::POST,
                "/api/v1/workspaces",
                Some(Value::Object(m)),
            )
            .await?
        }
        Cmd::Mount { workspace, spec } => {
            let row = call(&c, Method::GET, &ws(&workspace, ""), None).await?;
            let mut list = mounts_of(&row);
            list.push(mount_spec(&spec)?);
            let fresh = mounts_post(&c, &ws(&workspace, "/mounts"), list).await?;
            println!("{}", mounts_line(&fresh));
            return Ok(());
        }
        Cmd::Umount { workspace, host } => {
            let row = call(&c, Method::GET, &ws(&workspace, ""), None).await?;
            let wanted = expand_home(&host);
            if !wanted.starts_with('/') {
                anyhow::bail!("umount takes a host path (~ expands)");
            }
            let wanted = wanted.trim_end_matches('/').to_string();
            let list = mounts_of(&row);
            let kept: Vec<Value> = list
                .iter()
                .filter(|m| m["host"].as_str() != Some(wanted.as_str()))
                .cloned()
                .collect();
            if kept.len() == list.len() {
                anyhow::bail!("workspace {workspace} mounts no {host:?}");
            }
            let fresh = mounts_post(&c, &ws(&workspace, "/mounts"), kept).await?;
            println!("{}", mounts_line(&fresh));
            return Ok(());
        }
        Cmd::Ls => {
            let v = call(&c, Method::GET, "/api/v1/workspaces", None).await?;
            for w in v.as_array().into_iter().flatten() {
                let s = |k: &str| w.get(k).and_then(Value::as_str).unwrap_or("-").to_string();
                println!("{:<24} {:<10} {}", s("name"), s("status"), s("id"));
            }
            return Ok(());
        }
        Cmd::Info { workspace } => call(&c, Method::GET, &ws(&workspace, ""), None).await?,
        Cmd::Start { workspace } => call(&c, Method::POST, &ws(&workspace, "/start"), None).await?,
        Cmd::Stop { workspace } => call(&c, Method::POST, &ws(&workspace, "/stop"), None).await?,
        Cmd::Reset { workspace } => call(&c, Method::POST, &ws(&workspace, "/reset"), None).await?,
        Cmd::Rm { workspace } => call(&c, Method::DELETE, &ws(&workspace, ""), None).await?,
        Cmd::Rename {
            workspace,
            new_name,
        } => {
            call(
                &c,
                Method::POST,
                &ws(&workspace, "/rename"),
                Some(json!({"name": new_name})),
            )
            .await?
        }
        Cmd::Clone {
            workspace,
            new_name,
            copy_allowlist,
        } => {
            call(
                &c,
                Method::POST,
                &ws(&workspace, "/clone"),
                Some(json!({"name": new_name, "copy_allowlist": copy_allowlist})),
            )
            .await?
        }
        Cmd::Resize {
            workspace,
            root_mib,
            home_mib,
            cpus,
            mem_mib,
        } => {
            let mut m = serde_json::Map::new();
            opt(&mut m, "root_mib", root_mib);
            opt(&mut m, "home_mib", home_mib);
            opt(&mut m, "cpus", cpus);
            opt(&mut m, "mem_mib", mem_mib);
            call(
                &c,
                Method::POST,
                &ws(&workspace, "/resize"),
                Some(Value::Object(m)),
            )
            .await?
        }
        Cmd::Storage => call(&c, Method::GET, "/api/v1/storage", None).await?,
        Cmd::Image { cmd } => match cmd {
            ImageCmd::Ls => call(&c, Method::GET, "/api/v1/images", None).await?,
            ImageCmd::Import {
                source,
                name,
                version,
            } => {
                let mut m = serde_json::Map::new();
                m.insert("source".into(), source.into());
                opt(&mut m, "name", name);
                opt(&mut m, "version", version);
                call(&c, Method::POST, "/api/v1/images", Some(Value::Object(m))).await?
            }
            ImageCmd::Default { reference, clear } => {
                if clear {
                    call(&c, Method::DELETE, "/api/v1/images/default", None).await?
                } else {
                    let r = reference.ok_or_else(|| anyhow::anyhow!("give a ref or --clear"))?;
                    call(
                        &c,
                        Method::POST,
                        "/api/v1/images/default",
                        Some(json!({"ref": r})),
                    )
                    .await?
                }
            }
            ImageCmd::Rename {
                digest,
                name,
                version,
            } => {
                let mut m = serde_json::Map::new();
                opt(&mut m, "name", name);
                opt(&mut m, "version", version);
                call(
                    &c,
                    Method::PATCH,
                    &format!("/api/v1/images/{digest}"),
                    Some(Value::Object(m)),
                )
                .await?
            }
            ImageCmd::Rm { digest } => {
                call(
                    &c,
                    Method::DELETE,
                    &format!("/api/v1/images/{digest}"),
                    None,
                )
                .await?
            }
        },
        Cmd::Tokens { cmd } => match cmd {
            TokenCmd::Create { name } => {
                call(
                    &c,
                    Method::POST,
                    "/api/v1/tokens",
                    Some(json!({"name": name})),
                )
                .await?
            }
            TokenCmd::Ls => call(&c, Method::GET, "/api/v1/tokens", None).await?,
            TokenCmd::Revoke { id } => {
                call(&c, Method::DELETE, &format!("/api/v1/tokens/{id}"), None).await?
            }
        },
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

async fn events(c: &Client, count: Option<usize>) -> Result<()> {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    let mut sock = c.websocket("/api/v1/events").await?;
    let mut seen = 0usize;
    while let Some(m) = sock.next().await {
        match m? {
            Message::Text(t) => {
                println!("{t}");
                seen += 1;
                if count.is_some_and(|n| seen >= n) {
                    break;
                }
            }
            Message::Close(f) => {
                if let Some(f) = f
                    && u16::from(f.code) == 4401
                {
                    bail!("unauthorized (4401)");
                }
                break;
            }
            _ => {}
        }
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    // iced owns the main thread and brings its own tokio runtime, so the
    // GUI runs before (not inside) ours.
    #[cfg(feature = "gui")]
    if let Cmd::Gui = cli.cmd {
        if let Some(o) = cli.owner.clone() {
            let _ = OWNER.set(o);
        }
        if let Err(e) = Client::from_env().and_then(gui::run) {
            eprintln!("msks: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    if let Err(e) = rt.block_on(run(cli)) {
        eprintln!("msks: {e:#}");
        std::process::exit(1);
    }
}

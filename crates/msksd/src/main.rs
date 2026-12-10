//! msksd: the msks daemon (Rust rewrite of https://github.com/mcdonc/msks,
//! MIT, Chris McDonough). Phase 1 ships only the `vm` debug subcommands that
//! drive the microVM seam directly; the HTTP API arrives in phase 2.

mod api;
mod auth;
mod clone;
mod consent;
mod egress_api;
mod events;
mod forward;
mod host;
mod images_api;
mod interceptor;
mod llm;
mod proxies;
mod resize;
mod secrets;
mod server;
mod tls;
mod volumes;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use msks_core::config::{ConfigSource, layered_env};
use msks_core::settings::{ServerSettings, VmmSettings, live_env};
use msks_core::spec::VmSpec;
use msks_store::Store;
use msks_vmm::LocalCloudHypervisor;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Parser)]
#[command(name = "msksd", version, about = "msks daemon")]
struct Cli {
    /// Config file: a path, or `none` for environment and defaults only.
    #[arg(long, global = true)]
    config: Option<String>,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon (the default when no subcommand is given).
    Serve,
    /// Check the host for the tools and settings the daemon needs.
    Doctor,
    /// Install the deployment: packages, accounts, kernel settings, systemd unit.
    Setup {
        /// Stage files under this directory instead of the live system (commands are only printed).
        #[arg(long)]
        root: Option<PathBuf>,
        /// Print the steps without doing anything.
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        no_packages: bool,
        #[arg(long)]
        no_service: bool,
        /// Reverse the install (state and accounts are kept).
        #[arg(long)]
        uninstall: bool,
        /// Account to add to the msks and kvm groups (default: SUDO_USER).
        #[arg(long)]
        user: Option<String>,
        /// Uplink interface for guest egress (default: the default route's).
        #[arg(long)]
        uplink: Option<String>,
    },
    /// Drive one microVM directly (debug; reads MSKSD_* settings).
    Vm {
        #[command(subcommand)]
        action: VmCmd,
    },
}

#[derive(Subcommand)]
enum VmCmd {
    /// Create the root overlay and home volume from a spec JSON file.
    Prepare { spec: PathBuf },
    /// Boot the VM described by a spec JSON file.
    Start { spec: PathBuf },
    /// Graceful stop (power button, then SIGTERM).
    Stop {
        id: String,
        #[arg(long)]
        timeout: Option<f64>,
    },
    /// Immediate stop.
    Kill { id: String },
    /// Print the VM's state as JSON.
    Info { id: String },
    /// Drop the root overlay (VM must be stopped).
    Reset { id: String },
    /// Remove every artifact of the workspace.
    Rm { id: String },
    /// Attach to the serial console (Ctrl-] detaches).
    Console { id: String },
}

fn load_spec(path: &PathBuf) -> Result<VmSpec> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

/// The VMM driver, with guest egress when `MSKSD_EGRESS_ENABLED=true`.
fn make_driver(vmm: VmmSettings, env: &msks_core::settings::Env) -> Result<LocalCloudHypervisor> {
    let net = msks_core::settings::NetSettings::from_env(env).map_err(anyhow::Error::msg)?;
    let state_dir = vmm.state_dir.clone();
    let driver = LocalCloudHypervisor::new(vmm);
    Ok(if net.enabled {
        driver.with_net(msks_net::manager::NetManager::new(net, state_dir))
    } else {
        driver
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let env = layered_env(&ConfigSource::from_arg(cli.config.as_deref()), &live_env())
        .map_err(anyhow::Error::msg)?;
    let settings = VmmSettings::from_env(&env).map_err(anyhow::Error::msg)?;
    let action = match cli.command {
        None | Some(Cmd::Serve) => return serve(&env, cli.config.clone()).await,
        Some(Cmd::Doctor) => std::process::exit(host::run_doctor(&env)?),
        Some(Cmd::Setup {
            root,
            dry_run,
            no_packages,
            no_service,
            uninstall,
            user,
            uplink,
        }) => {
            // SAFETY: plain identity query.
            if root.is_none() && !dry_run && unsafe { libc::geteuid() } != 0 {
                anyhow::bail!("msksd setup must run as root (sudo), or use --dry-run / --root DIR");
            }
            let exe = std::env::current_exe()?.display().to_string();
            let have_ch = host::Host::which(&host::RealHost, &settings.cloud_hypervisor).is_some();
            let opts = host::SetupOpts {
                no_packages,
                no_service,
                uninstall,
                user: user.or_else(|| std::env::var("SUDO_USER").ok()),
                uplink: uplink.or_else(host::detect_uplink),
                install_dir: "/usr/local/bin".into(),
            };
            let steps = host::plan(&host::RealHost, &opts, &exe, have_ch);
            host::execute(&steps, root.as_deref(), dry_run)?;
            return Ok(());
        }
        Some(Cmd::Vm { action }) => action,
    };
    let driver = make_driver(settings, &env)?;
    match action {
        VmCmd::Prepare { spec } => driver.prepare(&load_spec(&spec)?).await?,
        VmCmd::Start { spec } => driver.launch(&load_spec(&spec)?).await?,
        VmCmd::Stop { id, timeout } => driver.shutdown(&id, timeout).await?,
        VmCmd::Kill { id } => driver.kill(&id).await?,
        VmCmd::Info { id } => println!("{}", serde_json::to_string(&driver.info(&id).await?)?),
        VmCmd::Reset { id } => driver.reset(&id).await?,
        VmCmd::Rm { id } => driver.cleanup(&id).await?,
        VmCmd::Console { id } => console(&driver, &id).await?,
    }
    Ok(())
}

async fn console(driver: &LocalCloudHypervisor, id: &str) -> Result<()> {
    let mut sock = driver.console(id).await?;
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let (mut rd, mut wr) = sock.split();
    let up = async {
        let mut b = [0u8; 1024];
        loop {
            let n = stdin.read(&mut b).await?;
            if n == 0 || b[..n].contains(&0x1d) {
                return anyhow::Ok(());
            }
            wr.write_all(&b[..n]).await?;
        }
    };
    let down = async {
        let mut b = [0u8; 4096];
        loop {
            let n = rd.read(&mut b).await?;
            if n == 0 {
                return anyhow::Ok(());
            }
            stdout.write_all(&b[..n]).await?;
            stdout.flush().await?;
        }
    };
    tokio::select! { r = up => r, r = down => r }
}

async fn serve(env: &msks_core::settings::Env, cli_config: Option<String>) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let vmm = VmmSettings::from_env(env).map_err(anyhow::Error::msg)?;
    let server = ServerSettings::from_env(env).map_err(anyhow::Error::msg)?;
    std::fs::create_dir_all(&vmm.state_dir)?;
    let store = Store::open(&server.db_path).context("opening the database")?;
    store.set_audit_key(env.get("MSKSD_AUDIT_HMAC_KEY").map(|s| s.as_str()));
    if let Some(token) = &server.bootstrap_token {
        store.bootstrap_token(token)?;
    }
    msks_images::sweep_crash_leftovers(&vmm.state_dir);
    let driver = make_driver(vmm.clone(), env)?;
    let net_settings =
        msks_core::settings::NetSettings::from_env(env).map_err(anyhow::Error::msg)?;
    let hub = events::EventHub::new();
    let consent = consent::ConsentEngine::new(
        store.clone(),
        hub.clone(),
        driver.net().cloned(),
        &net_settings,
    );
    consent.reap_startup();
    consent.spawn_prune();
    if let Some(n) = driver.net() {
        n.set_consent(consent.port());
    }
    let secrets = Arc::new(secrets::SecretState::new(
        net_settings.secret_unlock_timeout_s,
    ));
    let interceptor = interceptor::Interceptor::new(
        store.clone(),
        hub.clone(),
        consent.port(),
        driver.net().cloned(),
        secrets.clone(),
        net_settings.clone(),
        &vmm.state_dir,
    )?;
    let state = Arc::new(api::AppState {
        interceptor: interceptor.clone(),
        catalog_lock: tokio::sync::Mutex::new(()),
        hub,
        consent,
        proxies: Default::default(),
        secrets,
        store,
        driver,
        vmm,
        host_name: hostname(),
        server,
    });
    secrets::seed_probe(&state).await;
    secrets::spawn_sweep(&state);
    interceptor.spawn();
    let models = llm::parse_models(env.get("MSKSD_LLM_MODELS").map_or("", |s| s.as_str()))
        .map_err(anyhow::Error::msg)?;
    let llm = llm::Llm::new(models, net_settings.llm_port, state.driver.net().cloned());
    llm.spawn();
    spawn_reload(llm.clone(), cli_config.clone());
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(path) = state.server.socket.clone() {
        let st = state.clone();
        tasks.spawn(async move { server::serve_unix(st, &path).await });
    }
    if !state.server.host.is_empty() {
        let st = state.clone();
        tasks.spawn(async move { server::serve_tcp(st).await });
    }
    if tasks.is_empty() {
        anyhow::bail!("no listener configured: set MSKSD_SOCKET or MSKSD_HOST");
    }
    tokio::select! {
        r = tasks.join_next() => { r.expect("a listener task")??; }
        _ = tokio::signal::ctrl_c() => { tracing::info!("shutting down"); }
    }
    Ok(())
}

/// SIGHUP re-reads the config and swaps the LLM model list.
fn spawn_reload(llm: Arc<llm::Llm>, cfg: Option<String>) {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut hup) = signal(SignalKind::hangup()) else {
        return;
    };
    tokio::spawn(async move {
        while hup.recv().await.is_some() {
            let env = layered_env(&ConfigSource::from_arg(cfg.as_deref()), &live_env());
            let models = env.map_err(|e| e.to_string()).and_then(|env| {
                llm::parse_models(env.get("MSKSD_LLM_MODELS").map_or("", |s| s.as_str()))
            });
            match models {
                Ok(m) => {
                    tracing::info!("SIGHUP: {} LLM model entries", m.len());
                    llm.set_models(m);
                }
                Err(e) => tracing::warn!("SIGHUP: config not applied: {e}"),
            }
        }
    });
}

fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buffer length is passed; the result is NUL-terminated within it.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return "localhost".into();
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

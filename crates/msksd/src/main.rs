//! msksd: the msks daemon (Rust rewrite of https://github.com/mcdonc/msks,
//! MIT, Chris McDonough). Phase 1 ships only the `vm` debug subcommands that
//! drive the microVM seam directly; the HTTP API arrives in phase 2.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use msks_core::settings::{VmmSettings, live_env};
use msks_core::spec::VmSpec;
use msks_vmm::LocalCloudHypervisor;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Parser)]
#[command(name = "msksd", version, about = "msks daemon")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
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

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let settings = VmmSettings::from_env(&live_env()).map_err(anyhow::Error::msg)?;
    let driver = LocalCloudHypervisor::new(settings);
    let Cmd::Vm { action } = cli.command;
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

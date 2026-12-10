//! `msks` — client for the msksd API (Rust rewrite of the original `msks` CLI).
//! Original © Chris McDonough, MIT.

mod client;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use client::Client;
use hyper::Method;
use serde_json::{Value, json};

#[derive(Parser)]
#[command(name = "msks", version, about = "msks workspace client")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Daemon health.
    Health,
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
    /// API tokens.
    Tokens {
        #[command(subcommand)]
        cmd: TokenCmd,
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

async fn call(c: &Client, m: Method, path: &str, body: Option<Value>) -> Result<Value> {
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

fn opt(m: &mut serde_json::Map<String, Value>, k: &str, v: Option<impl Into<Value>>) {
    if let Some(v) = v {
        m.insert(k.into(), v.into());
    }
}

async fn run(cli: Cli) -> Result<()> {
    let c = Client::from_env()?;
    let ws = |w: &str, tail: &str| format!("/api/v1/workspaces/{w}{tail}");
    let out = match cli.cmd {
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
        } => {
            let mut m = serde_json::Map::new();
            m.insert("name".into(), name.into());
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

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("msks: {e:#}");
        std::process::exit(1);
    }
}

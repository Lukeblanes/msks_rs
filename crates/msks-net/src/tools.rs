//! Running `ip` and `nft` (original: `net/taps.py` and the exec half
//! of `net/nft.py`). Failures become operator-readable errors; a
//! removal tolerates the thing already being gone.

use std::path::Path;
use std::process::Stdio;

use msks_core::settings::NetSettings;
use msks_core::{MicrovmError, Result};
use tokio::process::Command;

const ABSENT_DEVICE: &str = "Cannot find device";
const ABSENT_TABLE: &str = "No such file or directory";

async fn run(tool: &str, args: &[&str], what: &str, absent: Option<&str>) -> Result<()> {
    let out = Command::new(tool)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                MicrovmError::failed(format!("{what}: tool not found: {tool}"))
            } else {
                MicrovmError::failed(format!("{what}: {e}"))
            }
        })?;
    if out.status.success() {
        return Ok(());
    }
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    if absent.is_some_and(|a| text.contains(a)) {
        return Ok(());
    }
    let detail: String = text.trim().chars().take(400).collect();
    Err(MicrovmError::failed(format!(
        "{what} failed ({}): {detail}",
        out.status.code().unwrap_or(-1)
    )))
}

/// Create a persistent tap with its address and bring it up. A tap
/// left by an unclean death is swept first.
pub async fn create_tap(net: &NetSettings, name: &str, address: &str) -> Result<()> {
    remove_tap(net, name).await?;
    let ip = net.ip_tool.as_str();
    run(
        ip,
        &["tuntap", "add", "dev", name, "mode", "tap"],
        &format!("tap create {name}"),
        None,
    )
    .await?;
    run(
        ip,
        &["addr", "add", address, "dev", name],
        &format!("tap address {name}"),
        None,
    )
    .await?;
    run(
        ip,
        &["link", "set", "dev", name, "up"],
        &format!("tap up {name}"),
        None,
    )
    .await
}

/// Delete a tap; already gone is success.
pub async fn remove_tap(net: &NetSettings, name: &str) -> Result<()> {
    run(
        &net.ip_tool,
        &["link", "del", "dev", name],
        &format!("tap remove {name}"),
        Some(ABSENT_DEVICE),
    )
    .await
}

/// Apply a ruleset text through a private 0600 file under `dir`
/// (`nft -f <file>`; stdin is refused by some nft releases).
pub async fn nft_apply(net: &NetSettings, dir: &Path, text: &str, what: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!(
        "nft-ruleset-{}-{}.nft",
        std::process::id(),
        next_id()
    ));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| {
            MicrovmError::failed(format!(
                "nft ruleset file write failed: {}: {e}",
                path.display()
            ))
        })?;
    f.write_all(text.as_bytes()).map_err(|e| {
        MicrovmError::failed(format!(
            "nft ruleset file write failed: {}: {e}",
            path.display()
        ))
    })?;
    drop(f);
    let res = run(&net.nft_tool, &["-f", &path.to_string_lossy()], what, None).await;
    let _ = std::fs::remove_file(&path);
    res
}

fn next_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

/// Delete a whole table; an absent one is success.
pub async fn nft_delete_table(net: &NetSettings, table: &str, what: &str) -> Result<()> {
    run(
        &net.nft_tool,
        &["delete", "table", "inet", table],
        what,
        Some(ABSENT_TABLE),
    )
    .await
}

/// Swap a live table in one nft transaction (no gap without enforcement):
/// declare it, delete it, add the new text, all in one file.
pub async fn nft_replace(
    net: &NetSettings,
    dir: &Path,
    table: &str,
    text: &str,
    what: &str,
) -> Result<()> {
    let batch = format!("table inet {table}\ndelete table inet {table}\n{text}");
    nft_apply(net, dir, &batch, what).await
}

/// Install a table, replacing any previous one of the same name.
pub async fn nft_install(
    net: &NetSettings,
    dir: &Path,
    table: &str,
    text: &str,
    what: &str,
) -> Result<()> {
    nft_delete_table(net, table, what).await?;
    nft_apply(net, dir, text, what).await
}

/// Drop tracked connections to `ip` (and `port`) so a revoked pin stops
/// working at once. "Nothing matched" is success.
pub async fn conntrack_delete(net: &NetSettings, ip: &str, port: Option<u16>) -> Result<()> {
    let p = port.map(|p| p.to_string());
    let mut args = vec!["-D", "-d", ip];
    if let Some(p) = &p {
        args.extend(["-p", "tcp", "--dport", p]);
    }
    let what = format!("conntrack delete {ip}");
    match run(&net.conntrack_tool, &args, &what, Some("0 flow entries")).await {
        // An empty table or no match both exit non-zero on some builds.
        Err(e) if e.to_string().contains("0 flow") => Ok(()),
        r => r,
    }
}

/// Run one `nft` invocation (consent element changes). With `absent_ok`, a
/// missing element, set or table counts as success.
pub async fn nft_cmd(
    net: &NetSettings,
    args: &[String],
    what: &str,
    absent_ok: bool,
) -> Result<()> {
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    run(&net.nft_tool, &a, what, absent_ok.then_some(ABSENT_TABLE)).await
}

//! `msks secret`: mint, list, renew, revoke, coverage, unlock, audit, probe
//! (original: `client/secrets.py`, `client/unlock.py`). The client decrypts
//! the age blobs with the private half of the workspace key
//! (`MSKSC_IDENTITY_FILE`); the daemon never holds it.

use std::io::Read;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use base64::Engine;
use clap::Subcommand;
use hyper::Method;
use serde_json::{Value, json};

use crate::call;
use crate::client::Client;

#[derive(Subcommand)]
pub enum SecretCmd {
    /// Mint a placeholder; the sentinel prints once.
    Mint {
        #[arg(long)]
        name: String,
        /// Workspace by name or id (repeatable, commas split). Omitted:
        /// owner-wide.
        #[arg(long = "workspace", value_delimiter = ',')]
        workspace: Vec<String>,
        /// Allowed destination: exact host or `.suffix` (repeatable).
        #[arg(long = "dest", required = true)]
        dests: Vec<String>,
        #[arg(long)]
        ttl: Option<u64>,
        /// File holding the secret; `-` reads stdin.
        #[arg(long)]
        secret_file: String,
        #[arg(long)]
        json: bool,
    },
    /// List placeholders (no sentinels).
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Revoke a placeholder.
    Revoke {
        #[arg(long)]
        name: String,
        #[arg(long = "workspace", value_delimiter = ',')]
        workspace: Vec<String>,
    },
    /// Extend a placeholder's lifetime.
    Renew {
        #[arg(long)]
        name: String,
        #[arg(long = "workspace", value_delimiter = ',')]
        workspace: Vec<String>,
        #[arg(long)]
        ttl: u64,
    },
    /// Flip a workspace's owner-wide posture: all or scoped.
    Coverage { workspace: String, coverage: String },
    /// Decrypt the pending ciphertexts with the identity key and upload them.
    Unlock {
        #[arg(long)]
        json: bool,
    },
    /// The secret audit trail, newest first.
    Audit,
    /// The probe placeholder: where to point a guest to verify the swap.
    Probe,
}

fn label(row: &Value) -> String {
    let ws: Vec<&str> = row["workspaces"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    if ws.is_empty() {
        "*".into()
    } else {
        ws.join(",")
    }
}

fn read_secret(path: &str) -> Result<String> {
    let mut s = String::new();
    if path == "-" {
        std::io::stdin().read_to_string(&mut s)?;
    } else {
        s = std::fs::read_to_string(path).with_context(|| format!("cannot read {path}"))?;
    }
    let s = s.trim().to_string();
    if s.is_empty() {
        bail!("the secret file is empty");
    }
    Ok(s)
}

async fn resolve_ids(c: &Client, refs: &[String]) -> Result<Vec<String>> {
    let mut ids = vec![];
    for r in refs {
        let w = call(c, Method::GET, &format!("/api/v1/workspaces/{r}"), None).await?;
        ids.push(w["id"].as_str().unwrap_or(r).to_string());
    }
    ids.sort();
    ids.dedup();
    Ok(ids)
}

async fn find(c: &Client, refs: &[String], name: &str) -> Result<Value> {
    let want = resolve_ids(c, refs).await?;
    let rows = call(c, Method::GET, "/api/v1/secrets", None).await?;
    let mut hits: Vec<Value> = rows
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|r| {
            r["name"] == name && {
                let mut have: Vec<String> = r["workspaces"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                have.sort();
                have == want
            }
        })
        .collect();
    match hits.len() {
        0 => bail!(
            "no placeholder named {name} on {}",
            if want.is_empty() {
                "*".into()
            } else {
                want.join(",")
            }
        ),
        1 => Ok(hits.remove(0)),
        _ => bail!("more than one owner holds {name}; use --owner to pick one"),
    }
}

pub fn identity_path() -> Result<String> {
    match std::env::var("MSKSC_IDENTITY_FILE") {
        Ok(f) if !f.is_empty() => Ok(f),
        _ => bail!("no identity file: set MSKSC_IDENTITY_FILE to the workspace key's private half"),
    }
}

/// Passphrase: `MSKSC_IDENTITY_PASSPHRASE`, else one line from stdin.
fn passphrase(path: &str) -> Option<String> {
    if let Ok(p) = std::env::var("MSKSC_IDENTITY_PASSPHRASE") {
        return Some(p);
    }
    eprintln!("passphrase for {path} (read from stdin): ");
    let mut l = String::new();
    std::io::stdin().read_line(&mut l).ok()?;
    Some(l.trim_end_matches(['\n', '\r']).to_string())
}

pub async fn run(c: &Client, cmd: SecretCmd) -> Result<()> {
    match cmd {
        SecretCmd::Mint {
            name,
            workspace,
            dests,
            ttl,
            secret_file,
            json,
        } => {
            let mut body =
                json!({"name": name, "dests": dests, "value": read_secret(&secret_file)?});
            let ids = resolve_ids(c, &workspace).await?;
            if !ids.is_empty() {
                body["workspaces"] = json!(ids);
            }
            if let Some(t) = ttl {
                body["ttl_s"] = json!(t);
            }
            let row = call(c, Method::POST, "/api/v1/secrets", Some(body)).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&row)?);
            } else {
                let d: Vec<&str> = row["dests"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                println!("minted {}/{name} for {}", label(&row), d.join(", "));
                println!("sentinel: {}", row["sentinel"].as_str().unwrap_or(""));
            }
        }
        SecretCmd::Ls { json } => {
            let rows = call(c, Method::GET, "/api/v1/secrets", None).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                for r in rows.as_array().into_iter().flatten() {
                    let d: Vec<&str> = r["dests"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                        .unwrap_or_default();
                    println!(
                        "{}\t{}/{}\t{}\t{}\t{}\t{}",
                        r["id"],
                        label(r),
                        r["name"].as_str().unwrap_or(""),
                        r["owner_uid"],
                        d.join(", "),
                        r["expires_at"].as_str().unwrap_or("never"),
                        if r["locked"] == true {
                            "locked"
                        } else {
                            "open"
                        }
                    );
                }
            }
        }
        SecretCmd::Revoke { name, workspace } => {
            let row = find(c, &workspace, &name).await?;
            call(
                c,
                Method::DELETE,
                &format!("/api/v1/secrets/{}", row["id"]),
                None,
            )
            .await?;
            println!("revoked {}/{name}", label(&row));
        }
        SecretCmd::Renew {
            name,
            workspace,
            ttl,
        } => {
            let row = find(c, &workspace, &name).await?;
            let u = call(
                c,
                Method::POST,
                &format!("/api/v1/secrets/{}/renew", row["id"]),
                Some(json!({"ttl_s": ttl})),
            )
            .await?;
            println!(
                "renewed {}/{name}; expires {}",
                label(&row),
                u["expires_at"].as_str().unwrap_or("")
            );
        }
        SecretCmd::Coverage {
            workspace,
            coverage,
        } => {
            let r = call(
                c,
                Method::PUT,
                &format!("/api/v1/workspaces/{workspace}/secret-coverage"),
                Some(json!({"secret_coverage": coverage})),
            )
            .await?;
            println!(
                "workspace {workspace} secret coverage: {}",
                r["secret_coverage"].as_str().unwrap_or("")
            );
        }
        SecretCmd::Audit => {
            let rows = call(c, Method::GET, "/api/v1/secrets/audit", None).await?;
            println!("{}", serde_json::to_string_pretty(&rows)?);
        }
        SecretCmd::Probe => {
            let r = call(c, Method::GET, "/api/v1/probe", None).await?;
            println!("{}", serde_json::to_string_pretty(&r)?);
        }
        SecretCmd::Unlock { json } => unlock(c, json).await?,
    }
    Ok(())
}

/// What one identity key made of the daemon's pending rows: the values it
/// opened (row id, scope/name, plaintext), the rows no stanza of it matches
/// (another operator's), and the rows whose ciphertext does not parse.
#[derive(Default)]
pub struct Opened {
    pub items: Vec<(Value, String, String)>,
    pub left: Vec<String>,
    pub corrupt: Vec<String>,
}

/// Decrypt the locked rows of `GET /secrets/pending` with `key` (an OpenSSH
/// private key file; `pass` opens an encrypted one). A wrong passphrase is
/// an error, not a row left locked. Blocking: an encrypted key runs its KDF.
pub fn open_pending(pending: &Value, key: &[u8], pass: Option<String>) -> Result<Opened> {
    let enc = msks_age::key_is_encrypted(key).map_err(|e| anyhow::anyhow!("{e}"))?;
    let pass = Arc::new(pass);
    let mut o = Opened::default();
    for row in pending.as_array().into_iter().flatten() {
        if row["unlocked"] == true || row["blobs"].as_array().is_none_or(|b| b.is_empty()) {
            continue;
        }
        let name = format!("{}/{}", label(row), row["name"].as_str().unwrap_or(""));
        let mut outcome = None;
        let mut bad = false;
        for b in row["blobs"].as_array().into_iter().flatten() {
            let Some(ct) = b["ciphertext"]
                .as_str()
                .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
            else {
                bad = true;
                continue;
            };
            let p = pass.clone();
            match msks_age::decrypt(&ct, key, move || (*p).clone()) {
                Ok(v) => {
                    outcome = Some(String::from_utf8_lossy(&v).trim().to_string());
                    break;
                }
                Err(msks_age::AgeError::NotForThisKey) => {}
                Err(e) if enc && e.to_string().contains("passphrase") => bail!("{e}"),
                Err(_) => bad = true,
            }
        }
        match outcome {
            Some(v) if !v.is_empty() => o.items.push((row["id"].clone(), name, v)),
            _ if bad => o.corrupt.push(name),
            _ => o.left.push(name),
        }
    }
    Ok(o)
}

/// The `POST /secrets/unlock` body for what [`open_pending`] opened.
pub fn unlock_body(items: &[(Value, String, String)]) -> Value {
    let values: Vec<Value> = items
        .iter()
        .map(|(id, _, v)| json!({"placeholder_id": id, "value": v}))
        .collect();
    json!({"values": values})
}

async fn unlock(c: &Client, as_json: bool) -> Result<()> {
    let path = identity_path()?;
    let key =
        std::fs::read(&path).with_context(|| format!("cannot read the identity file {path}"))?;
    let enc = msks_age::key_is_encrypted(&key).map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
    let pass = if enc { passphrase(&path) } else { None };
    let pending = call(c, Method::GET, "/api/v1/secrets/pending", None).await?;
    let Opened {
        items,
        left,
        corrupt,
    } = open_pending(&pending, &key, pass)?;
    let mut uploaded = json!({"unlocked": [], "rows": []});
    if !items.is_empty() {
        uploaded = call(
            c,
            Method::POST,
            "/api/v1/secrets/unlock",
            Some(unlock_body(&items)),
        )
        .await?;
    }
    let names: Vec<&String> = items.iter().map(|(_, n, _)| n).collect();
    if as_json {
        println!(
            "{}",
            json!({"unlocked": names, "left": left, "corrupt": corrupt, "rows": uploaded["rows"]})
        );
    } else {
        println!(
            "unlocked: {}",
            if names.is_empty() {
                "none".into()
            } else {
                names
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
        if !left.is_empty() {
            println!(
                "still locked (this key cannot open them): {}",
                left.join(", ")
            );
        }
        if !corrupt.is_empty() {
            println!("unreadable ciphertext: {}", corrupt.join(", "));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh ed25519 key (`pass` empty: unencrypted): private bytes and
    /// the public line.
    fn keypair(dir: &std::path::Path, name: &str, pass: &str) -> (Vec<u8>, String) {
        let p = dir.join(name);
        let o = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", pass, "-f"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(o.status.success());
        let public = std::fs::read_to_string(p.with_extension("pub")).unwrap();
        (std::fs::read(&p).unwrap(), public.trim().to_string())
    }

    fn row(id: u64, name: &str, blobs: &[&[u8]]) -> Value {
        let b64 = base64::engine::general_purpose::STANDARD;
        json!({"id": id, "name": name, "workspaces": [], "unlocked": false,
               "blobs": blobs.iter().map(|b| json!({"ciphertext": b64.encode(b)})).collect::<Vec<_>>()})
    }

    #[test]
    fn open_pending_sorts_rows_by_what_the_key_does_with_them() {
        let d = tempfile::tempdir().unwrap();
        let (mine, mine_pub) = keypair(d.path(), "mine", "");
        let (_, theirs_pub) = keypair(d.path(), "theirs", "");
        let ct = |v: &[u8], p: &str| msks_age::encrypt(v, p).unwrap();
        let mut warm = row(4, "W", &[&ct(b"w", &mine_pub)]);
        warm["unlocked"] = json!(true);
        let pending = json!([
            row(
                1,
                "GH",
                &[&ct(b"theirs", &theirs_pub), &ct(b" ghp_x\n", &mine_pub)]
            ),
            row(2, "K", &[&ct(b"k", &theirs_pub)]),
            row(3, "BAD", &[b"not age"]),
            warm,
            row(5, "EMPTY", &[]),
        ]);
        let o = open_pending(&pending, &mine, None).unwrap();
        assert_eq!(o.items, vec![(json!(1), "*/GH".into(), "ghp_x".into())]);
        assert_eq!(
            (o.left, o.corrupt),
            (vec!["*/K".into()], vec!["*/BAD".into()])
        );
        assert_eq!(
            unlock_body(&o.items),
            json!({"values": [{"placeholder_id": 1, "value": "ghp_x"}]})
        );
    }

    #[test]
    fn open_pending_with_an_encrypted_key() {
        let d = tempfile::tempdir().unwrap();
        let (key, public) = keypair(d.path(), "enc", "hunter22");
        let pending = json!([row(1, "GH", &[&msks_age::encrypt(b"v", &public).unwrap()])]);
        let e = open_pending(&pending, &key, Some("wrong".into()))
            .err()
            .unwrap();
        assert!(e.to_string().contains("passphrase"), "{e}");
        let o = open_pending(&pending, &key, Some("hunter22".into())).unwrap();
        assert_eq!(o.items.len(), 1);
    }
}

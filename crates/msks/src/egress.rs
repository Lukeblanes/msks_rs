//! `msks egress`: the consent rules, the posture switch, the request trail
//! and a decider (original: `client/egress.py`).

use anyhow::{Result, bail};
use clap::Subcommand;
use futures_util::{SinkExt, StreamExt};
use hyper::Method;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_tungstenite::tungstenite::Message;

use crate::call;
use crate::client::Client;

#[derive(Subcommand)]
pub enum EgressCmd {
    /// The workspace's mode, allow list and in-effect verdicts.
    Show { workspace: String },
    /// Switch the egress posture: allow, static or interactive.
    Mode {
        workspace: String,
        mode: String,
        /// An allow-list entry (repeatable). Omit to keep the current list.
        #[arg(long = "allow")]
        allow: Vec<String>,
        /// Replace the list with an empty one.
        #[arg(long, conflicts_with = "allow")]
        clear_allow: bool,
        /// Switch to static even though nothing would be allowed.
        #[arg(long)]
        confirm_empty: bool,
    },
    /// The request trail, newest first.
    Ls {
        workspace: String,
        #[arg(long)]
        decision: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: u32,
    },
    /// Decide one held request.
    Decide {
        workspace: String,
        request: String,
        /// `allow` or `deny`.
        decision: String,
        #[arg(long, default_value = "tilrestart")]
        duration: String,
    },
    /// Revoke an in-effect verdict.
    Revoke { workspace: String, request: String },
    /// Act as the workspace's decider: print held requests and answer them
    /// (y allow, n deny, o once, 5m, 15m, f forever, x deny once).
    Watch {
        workspace: String,
        /// Answer every request the same way instead of asking.
        #[arg(long, value_parser = ["allow", "deny"])]
        auto: Option<String>,
        #[arg(long, default_value = "tilrestart")]
        duration: String,
        /// Stop after answering this many requests.
        #[arg(long)]
        count: Option<usize>,
    },
}

fn path(w: &str, tail: &str) -> String {
    format!("/api/v1/workspaces/{w}/egress{tail}")
}

pub async fn run(c: &Client, cmd: EgressCmd) -> Result<()> {
    let out = match cmd {
        EgressCmd::Show { workspace } => call(c, Method::GET, &path(&workspace, ""), None).await?,
        EgressCmd::Mode {
            workspace,
            mode,
            allow,
            clear_allow,
            confirm_empty,
        } => {
            let mut body = json!({"mode": mode, "confirm_empty": confirm_empty});
            if clear_allow {
                body["allow_list"] = json!([]);
            } else if !allow.is_empty() {
                body["allow_list"] = json!(allow);
            }
            call(c, Method::PUT, &path(&workspace, "/policy"), Some(body)).await?
        }
        EgressCmd::Ls {
            workspace,
            decision,
            limit,
        } => {
            let mut p = path(&workspace, &format!("/requests?limit={limit}"));
            if let Some(d) = decision {
                p.push_str(&format!("&decision={d}"));
            }
            call(c, Method::GET, &p, None).await?
        }
        EgressCmd::Decide {
            workspace,
            request,
            decision,
            duration,
        } => {
            call(
                c,
                Method::POST,
                &path(&workspace, &format!("/requests/{request}")),
                Some(json!({"decision": decision, "duration": duration})),
            )
            .await?
        }
        EgressCmd::Revoke { workspace, request } => {
            call(
                c,
                Method::DELETE,
                &path(&workspace, &format!("/requests/{request}")),
                None,
            )
            .await?
        }
        EgressCmd::Watch {
            workspace,
            auto,
            duration,
            count,
        } => return watch(c, &workspace, auto, &duration, count).await,
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

/// A prompt answer as `(decision, duration)`.
fn answer(line: &str, default: &str) -> Option<(&'static str, String)> {
    Some(match line.trim() {
        "y" | "yes" | "" => ("allow", default.to_string()),
        "n" | "no" => ("deny", default.to_string()),
        "o" => ("allow", "once".into()),
        "x" => ("deny", "once".into()),
        "5m" => ("allow", "5m".into()),
        "15m" => ("allow", "15m".into()),
        "f" => ("allow", "forever".into()),
        _ => return None,
    })
}

async fn watch(
    c: &Client,
    workspace: &str,
    auto: Option<String>,
    duration: &str,
    count: Option<usize>,
) -> Result<()> {
    let mut sock = c.websocket("/api/v1/events").await?;
    let hello = json!({"type": "egress.decider", "workspace": workspace});
    sock.send(Message::Text(hello.to_string().into())).await?;
    let mut stdin = BufReader::new(tokio::io::stdin()).lines();
    let mut answered = 0usize;
    while let Some(m) = sock.next().await {
        let Message::Text(t) = m? else { continue };
        let Ok(frame) = serde_json::from_str::<Value>(&t) else {
            continue;
        };
        let data = &frame["data"];
        match frame["event"].as_str() {
            Some("egress.decider_rejected") => {
                bail!(
                    "not accepted as a decider: {}",
                    data["reason"].as_str().unwrap_or("?")
                )
            }
            Some("egress.request") => {
                let r = &data["request"];
                let (id, host, port) = (
                    r["id"].as_str().unwrap_or_default(),
                    r["dest_host"].as_str().unwrap_or_default(),
                    r["dest_port"].as_u64().unwrap_or(0),
                );
                let (decision, dur) = match &auto {
                    Some(a) => (a.as_str(), duration.to_string()),
                    None => loop {
                        eprint!("{host}:{port} wants out [y/n/o/5m/15m/f/x]? ");
                        let Some(line) = stdin.next_line().await? else {
                            return Ok(());
                        };
                        if let Some((d, u)) = answer(&line, duration) {
                            break (d, u);
                        }
                    },
                };
                let p = path(workspace, &format!("/requests/{id}"));
                match call(
                    c,
                    Method::POST,
                    &p,
                    Some(json!({"decision": decision, "duration": dur})),
                )
                .await
                {
                    Ok(v) => println!("{}", v),
                    Err(e) => eprintln!("msks: {e:#}"),
                }
                answered += 1;
                if count.is_some_and(|n| answered >= n) {
                    return Ok(());
                }
            }
            Some("egress.resolved") => println!("{}", frame),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_answers() {
        assert_eq!(
            answer("y", "tilrestart"),
            Some(("allow", "tilrestart".into()))
        );
        assert_eq!(answer("x", "tilrestart"), Some(("deny", "once".into())));
        assert_eq!(answer("f", "5m"), Some(("allow", "forever".into())));
        assert!(answer("huh", "5m").is_none());
    }
}

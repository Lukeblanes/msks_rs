//! Persistent workspace proxies (original: `proxies.py`, `server/api/proxies.py`).
//! A remote (`-R`) proxy binds the workspace's tap address and bridges each
//! guest connection to a daemon-side target; its port is admitted on the tap's
//! ingress chain only while the listener is up. A forward (`-L`) proxy binds on
//! the daemon host; its connections need the workspace bridge (a client holder
//! over ssh), which is a later step, so a forward row reports `failed` with that
//! cause until a bridge serves it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::api::{ApiError, ApiResult, AppState, db, workspace_or_404};
use crate::auth::{Caller, Scoped};
use msks_store::{ProxyIn, Viewer};

const DEFAULT_LOOPBACK: &str = "127.0.0.1";

struct Entry {
    workspace: String,
    direction: String,
    port: u16,
    status: String,
    reason: Option<String>,
    cancel: CancellationToken,
}

#[derive(Default)]
pub struct Proxies {
    live: Mutex<HashMap<i64, Entry>>,
}

impl Proxies {
    pub fn status(&self, id: i64) -> (String, Option<String>) {
        match self.live.lock().unwrap().get(&id) {
            Some(e) => (e.status.clone(), e.reason.clone()),
            None => ("stopped".into(), None),
        }
    }

    fn put(&self, id: i64, e: Entry) {
        if let Some(old) = self.live.lock().unwrap().insert(id, e) {
            old.cancel.cancel();
        }
    }

    pub fn stop_one(&self, id: i64) -> Option<(String, String, u16)> {
        let e = self.live.lock().unwrap().remove(&id)?;
        e.cancel.cancel();
        Some((e.workspace, e.direction, e.port))
    }

    /// Ports of live remote listeners of one workspace (the admission set).
    pub fn remote_ports(&self, workspace: &str) -> Vec<u16> {
        let mut v: Vec<u16> = self
            .live
            .lock()
            .unwrap()
            .values()
            .filter(|e| {
                e.workspace == workspace && e.direction == "remote" && e.status == "listening"
            })
            .map(|e| e.port)
            .collect();
        v.sort();
        v
    }

    /// Close every listener of the workspace; returns whether any remote ended.
    pub fn stop_workspace(&self, workspace: &str) {
        let ids: Vec<i64> = self
            .live
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, e)| e.workspace == workspace)
            .map(|(k, _)| *k)
            .collect();
        for id in ids {
            self.stop_one(id);
        }
    }
}

fn as_i64(v: &Value, k: &str) -> i64 {
    v[k].as_i64().unwrap_or(0)
}

/// Bring one row's listener up. `tap_ip` is the workspace's tap address when
/// it is running with a NIC.
pub async fn start_one(
    st: &Arc<AppState>,
    row: &Value,
    tap_ip: Option<std::net::Ipv4Addr>,
) -> (String, Option<String>) {
    let id = as_i64(row, "id");
    let ws = row["workspace_id"].as_str().unwrap_or("").to_string();
    let dir = row["direction"].as_str().unwrap_or("").to_string();
    let port = as_i64(row, "listen_port") as u16;
    let cancel = CancellationToken::new();
    let (status, reason, listener, target) = if dir == "remote" {
        match tap_ip {
            None => ("stopped".to_string(), None, None, None),
            Some(ip) => match TcpListener::bind(SocketAddr::from((ip, port))).await {
                Ok(l) => {
                    let host = row["target_host"]
                        .as_str()
                        .unwrap_or(DEFAULT_LOOPBACK)
                        .to_string();
                    let tport = as_i64(row, "target_port") as u16;
                    ("listening".to_string(), None, Some(l), Some((host, tport)))
                }
                Err(e) => (
                    "failed".into(),
                    Some(format!("bind {ip}:{port}: {e}")),
                    None,
                    None,
                ),
            },
        }
    } else {
        let host = row["listen_host"].as_str().unwrap_or(DEFAULT_LOOPBACK);
        match TcpListener::bind((host, port)).await {
            Ok(l) => (
                "failed".to_string(),
                Some("no bridge holder serves this workspace".to_string()),
                Some(l),
                None,
            ),
            Err(e) => (
                "failed".into(),
                Some(format!("bind {host}:{port}: {e}")),
                None,
                None,
            ),
        }
    };
    if status == "stopped" {
        st.proxies.stop_one(id);
        return (status, reason);
    }
    st.proxies.put(
        id,
        Entry {
            workspace: ws,
            direction: dir,
            port,
            status: status.clone(),
            reason: reason.clone(),
            cancel: cancel.clone(),
        },
    );
    if let Some(l) = listener {
        tokio::spawn(accept_loop(l, target, cancel));
    }
    (status, reason)
}

async fn accept_loop(l: TcpListener, target: Option<(String, u16)>, cancel: CancellationToken) {
    loop {
        let (mut s, _) = tokio::select! {
            _ = cancel.cancelled() => return,
            r = l.accept() => match r { Ok(x) => x, Err(_) => continue },
        };
        let Some((host, port)) = target.clone() else {
            continue; // no bridge: the connection is refused by closing it
        };
        let c = cancel.clone();
        tokio::spawn(async move {
            let Ok(mut d) = TcpStream::connect((host.as_str(), port)).await else {
                return;
            };
            tokio::select! {
                _ = c.cancelled() => {}
                _ = tokio::io::copy_bidirectional(&mut s, &mut d) => {}
            }
        });
    }
}

/// Start every row of a running workspace and swap the tap's admission.
pub async fn start_workspace(st: &Arc<AppState>, workspace: &str) {
    let ws = workspace.to_string();
    let rows = db(st, move |s| s.list_proxies(Some(&ws)))
        .await
        .unwrap_or_default();
    let tap = st
        .driver
        .net()
        .and_then(|n| n.attachment(workspace))
        .map(|a| a.tap_ip);
    for r in &rows {
        let (status, reason) = start_one(st, r, tap).await;
        publish_transition(st, r, &status, reason.as_deref(), workspace).await;
    }
    refresh_admission(st, workspace).await;
}

pub async fn refresh_admission(st: &Arc<AppState>, workspace: &str) {
    if let Some(n) = st.driver.net() {
        let ports = st.proxies.remote_ports(workspace);
        if let Err(e) = n.set_remote_ports(workspace, &ports).await {
            tracing::warn!("workspace {workspace}: admission refresh failed: {e}");
        }
    }
}

async fn publish_transition(
    st: &Arc<AppState>,
    row: &Value,
    status: &str,
    reason: Option<&str>,
    workspace: &str,
) {
    let ws = workspace.to_string();
    let owner = db(st, move |s| s.resolve(&ws, Viewer::Daemon))
        .await
        .ok()
        .flatten()
        .map(|w| w.owner_uid);
    let event = match status {
        "listening" => "proxy.listening",
        "failed" => "proxy.failed",
        _ => return,
    };
    st.hub.publish(
        event,
        json!({"id": workspace, "proxy": row["id"], "direction": row["direction"],
               "listen_port": row["listen_port"], "reason": reason}),
        owner,
    );
}

/// Stop a workspace's listeners and drop its admission (stop/reset/delete).
pub async fn stop_workspace(st: &Arc<AppState>, w: &msks_store::Workspace) {
    let had_remote = !st.proxies.remote_ports(&w.id).is_empty();
    st.proxies.stop_workspace(&w.id);
    if had_remote {
        refresh_admission(st, &w.id).await;
    }
    st.hub
        .publish("proxy.closed", json!({"id": w.id}), Some(w.owner_uid));
}

// ---- API ----------------------------------------------------------------

#[derive(Deserialize)]
pub struct ProxyBody {
    direction: String,
    listen_port: i64,
    target_port: i64,
    listen_host: Option<String>,
    target_host: Option<String>,
    label: Option<String>,
}

fn with_status(st: &AppState, mut row: Value) -> Value {
    let (s, r) = st.proxies.status(as_i64(&row, "id"));
    row["status"] = json!(s);
    row["reason"] = json!(r);
    row
}

fn bad(detail: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, detail)
}

fn check(b: &ProxyBody) -> ApiResult<()> {
    if b.direction != "forward" && b.direction != "remote" {
        return Err(ApiError::validation(
            "direction",
            "String should match pattern '^(forward|remote)$'",
        ));
    }
    for (name, v) in [
        ("listen_port", b.listen_port),
        ("target_port", b.target_port),
    ] {
        if !(1..=65535).contains(&v) {
            return Err(ApiError::validation(
                name,
                "Input should be between 1 and 65535",
            ));
        }
    }
    for (name, v, max) in [
        ("listen_host", &b.listen_host, 255),
        ("target_host", &b.target_host, 255),
        ("label", &b.label, 200),
    ] {
        if v.as_ref().is_some_and(|s| s.chars().count() > max) {
            return Err(ApiError::validation(
                name,
                format!("String should have at most {max} characters"),
            ));
        }
    }
    if b.direction == "remote" && b.listen_host.is_some() {
        return Err(bad(
            "a remote proxy binds the workspace's tap; listen_host names nothing",
        ));
    }
    Ok(())
}

fn to_row(ws: &str, b: &ProxyBody) -> ProxyIn {
    let fwd = b.direction == "forward";
    ProxyIn {
        workspace_id: ws.to_string(),
        direction: b.direction.clone(),
        listen_host: fwd.then(|| b.listen_host.clone().unwrap_or(DEFAULT_LOOPBACK.into())),
        listen_port: b.listen_port as u16,
        target_host: if fwd {
            b.target_host.clone()
        } else {
            Some(b.target_host.clone().unwrap_or(DEFAULT_LOOPBACK.into()))
        },
        target_port: b.target_port as u16,
        label: b.label.clone(),
    }
}

fn eff(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or(DEFAULT_LOOPBACK).to_string()
}

/// The row whose bind the request would squat.
fn conflicting(rows: &[Value], b: &ProxyBody, ws: &str) -> Option<Value> {
    let listen = b.listen_host.clone().unwrap_or(DEFAULT_LOOPBACK.into());
    rows.iter()
        .find(|r| {
            r["direction"] == b.direction.as_str()
                && as_i64(r, "listen_port") == b.listen_port
                && if b.direction == "forward" {
                    eff(r, "listen_host") == listen
                } else {
                    r["workspace_id"] == ws
                }
        })
        .cloned()
}

fn identical(r: &Value, b: &ProxyBody) -> bool {
    as_i64(r, "target_port") == b.target_port
        && if b.direction == "forward" {
            eff(r, "listen_host") == b.listen_host.clone().unwrap_or(DEFAULT_LOOPBACK.into())
        } else {
            eff(r, "target_host") == b.target_host.clone().unwrap_or(DEFAULT_LOOPBACK.into())
        }
}

fn no_nic(w: &msks_store::Workspace) -> ApiError {
    bad(format!(
        "workspace {} has no NIC (created without egress)",
        w.id
    ))
}

pub async fn list_workspace(
    State(st): State<Arc<AppState>>,
    scope: Scoped,
    Path(r): Path<String>,
) -> ApiResult<Json<Vec<Value>>> {
    let w = workspace_or_404(&st, r, scope.0).await?;
    let id = w.id.clone();
    let rows = db(&st, move |s| s.list_proxies(Some(&id))).await?;
    Ok(Json(
        rows.into_iter().map(|r| with_status(&st, r)).collect(),
    ))
}

pub async fn list_all(
    State(st): State<Arc<AppState>>,
    caller: Caller,
) -> ApiResult<Json<Vec<Value>>> {
    let rows = db(&st, move |s| s.list_proxies(None)).await?;
    let mine: Option<std::collections::HashSet<String>> =
        if caller.0 == 0 || caller.0 == msks_store::daemon_uid() {
            None
        } else {
            let v = caller.viewer();
            Some(
                db(&st, move |s| s.list_workspaces(v))
                    .await?
                    .into_iter()
                    .map(|w| w.id)
                    .collect(),
            )
        };
    Ok(Json(
        rows.into_iter()
            .filter(|r| {
                mine.as_ref()
                    .is_none_or(|m| m.contains(r["workspace_id"].as_str().unwrap_or("")))
            })
            .map(|r| with_status(&st, r))
            .collect(),
    ))
}

async fn bring_up(st: &Arc<AppState>, w: &msks_store::Workspace, row: &Value) -> Value {
    let tap = st
        .driver
        .net()
        .and_then(|n| n.attachment(&w.id))
        .map(|a| a.tap_ip);
    let (status, reason) = start_one(st, row, tap).await;
    publish_transition(st, row, &status, reason.as_deref(), &w.id).await;
    if row["direction"] == "remote" && status == "listening" {
        refresh_admission(st, &w.id).await;
    }
    with_status(st, row.clone())
}

fn frame(w: &msks_store::Workspace, row: &Value) -> Value {
    json!({"id": w.id, "proxy": row["id"], "direction": row["direction"],
           "listen_port": row["listen_port"], "target_port": row["target_port"]})
}

pub async fn create(
    State(st): State<Arc<AppState>>,
    scope: Scoped,
    Path(r): Path<String>,
    Json(b): Json<ProxyBody>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, scope.0).await?;
    check(&b)?;
    if !w.egress {
        return Err(no_nic(&w));
    }
    let all = db(&st, |s| s.list_proxies(None)).await?;
    if let Some(h) = conflicting(&all, &b, &w.id) {
        if identical(&h, &b) {
            return Ok(Json(with_status(&st, h)));
        }
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "a {} proxy on port {} already exists (workspace {}, proxy {})",
                b.direction,
                b.listen_port,
                h["workspace_id"].as_str().unwrap_or(""),
                h["id"]
            ),
        ));
    }
    let new = to_row(&w.id, &b);
    let row = db(&st, move |s| s.create_proxy(&new)).await?;
    let out = bring_up(&st, &w, &row).await;
    st.hub
        .publish("proxy.created", frame(&w, &row), Some(w.owner_uid));
    Ok(Json(out))
}

pub async fn update(
    State(st): State<Arc<AppState>>,
    scope: Scoped,
    Path((r, pid)): Path<(String, i64)>,
    Json(b): Json<ProxyBody>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, scope.0).await?;
    check(&b)?;
    if !w.egress {
        return Err(no_nic(&w));
    }
    let wid = w.id.clone();
    if db(&st, move |s| s.get_proxy(&wid, pid)).await?.is_none() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "no such proxy"));
    }
    let all = db(&st, |s| s.list_proxies(None)).await?;
    if let Some(h) = conflicting(&all, &b, &w.id)
        && as_i64(&h, "id") != pid
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "a {} proxy on port {} already exists (workspace {}, proxy {})",
                b.direction,
                b.listen_port,
                h["workspace_id"].as_str().unwrap_or(""),
                h["id"]
            ),
        ));
    }
    let was_remote = st
        .proxies
        .stop_one(pid)
        .is_some_and(|(_, d, _)| d == "remote");
    if was_remote {
        refresh_admission(&st, &w.id).await;
    }
    let new = to_row(&w.id, &b);
    let row = db(&st, move |s| s.update_proxy(pid, &new))
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such proxy"))?;
    let out = bring_up(&st, &w, &row).await;
    st.hub
        .publish("proxy.updated", frame(&w, &row), Some(w.owner_uid));
    Ok(Json(out))
}

pub async fn delete(
    State(st): State<Arc<AppState>>,
    scope: Scoped,
    Path((r, pid)): Path<(String, i64)>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, scope.0).await?;
    let wid = w.id.clone();
    let row = db(&st, move |s| s.get_proxy(&wid, pid))
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such proxy"))?;
    let was_remote = st
        .proxies
        .stop_one(pid)
        .is_some_and(|(_, d, _)| d == "remote");
    let wid = w.id.clone();
    db(&st, move |s| s.delete_proxy(&wid, pid)).await?;
    if was_remote {
        refresh_admission(&st, &w.id).await;
    }
    st.hub
        .publish("proxy.removed", frame(&w, &row), Some(w.owner_uid));
    Ok(Json(
        json!({"id": pid, "workspace_id": w.id, "removed": true}),
    ))
}

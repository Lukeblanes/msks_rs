//! The `/api/v1` REST surface (original: `msks.server.api`). Phase 2 serves
//! health, tokens and the workspace lifecycle.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use msks_core::MicrovmError;
use msks_core::settings::{ServerSettings, VmmSettings};
use msks_core::spec::VmSpec;
use msks_store::{NewWorkspace, Store, StoreError, Viewer, Workspace};
use msks_vmm::LocalCloudHypervisor;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;

use crate::auth::Caller;

pub struct AppState {
    pub store: Store,
    pub driver: LocalCloudHypervisor,
    pub vmm: VmmSettings,
    pub server: ServerSettings,
    pub host_name: String,
}

/// An error answered as `{"detail": ...}` like FastAPI's.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    detail: Value,
}

impl ApiError {
    pub fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: Value::String(detail.into()),
        }
    }
    pub fn internal(e: impl std::fmt::Display) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
    fn validation(loc: &str, msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            detail: json!([{"type": "value_error", "loc": ["body", loc], "msg": msg.into()}]),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({"detail": self.detail}))).into_response()
    }
}

impl From<MicrovmError> for ApiError {
    fn from(e: MicrovmError) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, e.to_string())
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Conflict => Self::new(StatusCode::CONFLICT, "workspace exists"),
            StoreError::Ambiguous(..) => Self::new(StatusCode::CONFLICT, e.to_string()),
            other => Self::internal(other),
        }
    }
}

type ApiResult<T> = Result<T, ApiError>;
type Shared = State<Arc<AppState>>;

/// Run a blocking store call off the async threads.
async fn db<T: Send + 'static>(
    st: &Arc<AppState>,
    f: impl FnOnce(Store) -> Result<T, StoreError> + Send + 'static,
) -> ApiResult<T> {
    let store = st.store.clone();
    tokio::task::spawn_blocking(move || f(store))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::from)
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/tokens", post(create_token).get(list_tokens))
        .route("/api/v1/tokens/{id}", delete(revoke_token))
        .route("/api/v1/create-defaults", get(create_defaults))
        .route(
            "/api/v1/workspaces",
            post(create_workspace).get(list_workspaces),
        )
        .route(
            "/api/v1/workspaces/{id}",
            get(get_workspace).delete(delete_workspace),
        )
        .route("/api/v1/workspaces/{id}/start", post(start_workspace))
        .route("/api/v1/workspaces/{id}/stop", post(stop_workspace))
        .route("/api/v1/workspaces/{id}/reset", post(reset_workspace))
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "machine": std::env::consts::ARCH,
        "server": "msksd-rs",
        "image": Value::Null,
    }))
}

// ---- tokens ----

#[derive(Deserialize)]
struct TokenCreate {
    #[serde(default = "api_name")]
    name: String,
}
fn api_name() -> String {
    "api".into()
}

async fn create_token(
    State(st): Shared,
    caller: Caller,
    Json(body): Json<TokenCreate>,
) -> ApiResult<Response> {
    caller.operator_only()?;
    let name = body.name.clone();
    let (id, token) = db(&st, move |s| s.create_token(&name, None)).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": body.name, "token": token})),
    )
        .into_response())
}

async fn list_tokens(State(st): Shared, caller: Caller) -> ApiResult<Json<Vec<Value>>> {
    caller.operator_only()?;
    Ok(Json(db(&st, |s| s.list_tokens()).await?))
}

async fn revoke_token(
    State(st): Shared,
    caller: Caller,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    caller.operator_only()?;
    if !db(&st, move |s| s.revoke_token(id)).await? {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "no such token"));
    }
    Ok(Json(json!({"revoked": id})))
}

// ---- workspaces ----

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct WorkspaceCreate {
    name: Option<String>,
    id: Option<String>,
    image: Option<String>,
    kernel: Option<String>,
    initrd: Option<String>,
    rootfs: Option<String>,
    cmdline: Option<String>,
    cpus: Option<i64>,
    mem_mib: Option<i64>,
    root_mib: Option<i64>,
    home_mib: Option<i64>,
    egress: Option<bool>,
    egress_mode: Option<String>,
    egress_allowlist: Option<Vec<String>>,
    secret_coverage: Option<String>,
    user_data: Option<String>,
    ssh_pubkey: Option<String>,
    user: Option<String>,
    mounts: Option<Value>,
}

const HOME_MIB_FLOOR: i64 = 2048;
const EGRESS_MODES: [&str; 3] = ["allow", "static", "interactive"];
const SECRET_COVERAGES: [&str; 2] = ["all", "scoped"];

fn check_range(loc: &str, v: Option<i64>, lo: i64, hi: i64, default: i64) -> ApiResult<i64> {
    let v = v.unwrap_or(default);
    if v < lo || v > hi {
        return Err(ApiError::validation(
            loc,
            format!("Input should be between {lo} and {hi}"),
        ));
    }
    Ok(v)
}

/// The workspace-id grammar: `^[a-z0-9][a-z0-9-]*$`, 1..=64.
pub fn valid_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn login_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// `algo base64 [comment]` -> `algo base64` (original: `normalize_public_key`).
fn normalize_public_key(raw: &str) -> Result<(String, String), String> {
    let mut it = raw.split_whitespace();
    let (Some(algo), Some(body)) = (it.next(), it.next()) else {
        return Err("ssh_pubkey must be one 'algorithm base64-key [comment]' line".into());
    };
    let known = algo.starts_with("ssh-") || algo.starts_with("ecdsa-") || algo.starts_with("sk-");
    if !known
        || !body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c))
    {
        return Err(format!("not an ssh public key: {algo}"));
    }
    Ok((algo.to_string(), body.to_string()))
}

fn bad(detail: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, detail)
}

async fn create_defaults(State(st): Shared, _c: Caller) -> Json<Value> {
    Json(json!({"root_mib": st.vmm.root_mib, "home_mib": st.vmm.home_mib}))
}

async fn create_workspace(
    State(st): Shared,
    caller: Caller,
    Json(b): Json<WorkspaceCreate>,
) -> ApiResult<Response> {
    for (loc, v) in [("name", &b.name), ("id", &b.id)] {
        if let Some(v) = v
            && !valid_label(v)
        {
            return Err(ApiError::validation(
                loc,
                "String should match pattern '^[a-z0-9][a-z0-9-]*$'",
            ));
        }
    }
    if let Some(u) = &b.user
        && !login_name_ok(u)
    {
        return Err(ApiError::validation(
            "user",
            "String does not match the login-name pattern",
        ));
    }
    let cpus = check_range("cpus", b.cpus, 1, 64, 4)?;
    let mem_mib = check_range("mem_mib", b.mem_mib, 64, 1 << 15, 8192)?;
    let root_mib = check_range("root_mib", b.root_mib, 256, 65536, st.vmm.root_mib as i64)?;
    let home_mib = check_range(
        "home_mib",
        b.home_mib,
        HOME_MIB_FLOOR,
        65536,
        st.vmm.home_mib as i64,
    )?;
    let name = match (&b.name, &b.id) {
        (Some(n), Some(i)) if n != i => {
            return Err(bad(
                "name and id disagree; send one (id is the pre-#246 spelling of name)",
            ));
        }
        (Some(n), _) => Some(n.clone()),
        (None, i) => i.clone(),
    };
    if let Some(n) = &name {
        let (n, c) = (n.clone(), caller.0);
        if db(&st, move |s| s.create_ref_blocked(&n, c)).await? {
            return Err(ApiError::new(StatusCode::CONFLICT, "workspace exists"));
        }
    }
    if b.image.is_some() {
        return Err(bad(
            "image references need the image catalog (not implemented yet); pass kernel and rootfs",
        ));
    }
    let (kernel, rootfs) = match (&b.kernel, &b.rootfs) {
        (Some(k), Some(r)) => (k.clone(), r.clone()),
        (None, None) => {
            return Err(bad(
                "no boot artifacts: pass an image, or kernel and rootfs",
            ));
        }
        _ => return Err(bad("kernel and rootfs come together")),
    };
    let mode = b.egress_mode.clone().unwrap_or_else(|| "allow".into());
    if !EGRESS_MODES.contains(&mode.as_str()) {
        return Err(bad(format!(
            "egress_mode must be one of {EGRESS_MODES:?}, got {mode:?}"
        )));
    }
    let coverage = b.secret_coverage.clone().unwrap_or_else(|| "all".into());
    if !SECRET_COVERAGES.contains(&coverage.as_str()) {
        return Err(bad(format!(
            "secret_coverage must be one of {SECRET_COVERAGES:?}, got {coverage:?}"
        )));
    }
    if let Some(ud) = &b.user_data
        && ud.len() > 65536
    {
        return Err(ApiError::validation(
            "user_data",
            "String should have at most 65536 characters",
        ));
    }
    let id = {
        let s = st.store.clone();
        tokio::task::spawn_blocking(move || s.mint_workspace_id())
            .await
            .map_err(ApiError::internal)?
            .map_err(ApiError::from)?
    };
    let ssh_pubkey = match &b.ssh_pubkey {
        Some(raw) => {
            let (algo, body) = normalize_public_key(raw).map_err(bad)?;
            Some(format!(
                "{algo} {body} msks-client:{}",
                name.as_deref().unwrap_or(&id)
            ))
        }
        None => None,
    };
    let mut spec = VmSpec::new(&id, PathBuf::from(&kernel), PathBuf::from(&rootfs));
    spec.cpus = cpus as u32;
    spec.mem_mib = mem_mib as u64;
    spec.root_mib = root_mib as u64;
    spec.home_mib = home_mib as u64;
    if let Some(c) = &b.cmdline {
        spec.cmdline = c.clone();
    }
    spec.initrd = b.initrd.as_ref().map(PathBuf::from);
    if let Err(e) = st.driver.prepare(&spec).await {
        return Err(e.into());
    }
    let row = NewWorkspace {
        id: id.clone(),
        owner_uid: caller.0,
        name: name.clone(),
        kernel,
        initrd: b.initrd.clone(),
        rootfs,
        cmdline: spec.cmdline.clone(),
        cpus: cpus as u32,
        mem_mib: mem_mib as u64,
        image_hash: None,
        host: Some(st.host_name.clone()),
        root_mib: root_mib as u64,
        home_mib: home_mib as u64,
        egress: b.egress.unwrap_or(true),
        egress_mode: mode,
        secret_coverage: coverage,
        egress_allowlist: b.egress_allowlist.clone().unwrap_or_default(),
        user_data: b.user_data.clone(),
        ssh_pubkey,
        login_user: b.user.clone(),
        timezone: None,
        mounts: b.mounts.clone(),
    };
    let created = db(&st, move |s| s.create_workspace(&row)).await;
    match created {
        Ok(w) => Ok((StatusCode::CREATED, Json(ws_json(&w))).into_response()),
        Err(e) => {
            // The row never landed: do not leave its artifacts behind.
            let _ = st.driver.cleanup(&id).await;
            Err(e)
        }
    }
}

fn ws_json(w: &Workspace) -> Value {
    let mut v = serde_json::to_value(w).unwrap_or(Value::Null);
    v["mount_issues"] = json!([]);
    v
}

async fn list_workspaces(State(st): Shared, caller: Caller) -> ApiResult<Json<Vec<Value>>> {
    let rows = db(&st, move |s| s.list_workspaces(caller.viewer())).await?;
    Ok(Json(
        rows.iter()
            .map(|w| {
                let mut v = ws_json(w);
                v["image_ref"] = Value::Null;
                v
            })
            .collect(),
    ))
}

async fn workspace_or_404(
    st: &Arc<AppState>,
    reference: String,
    viewer: Viewer,
) -> ApiResult<Workspace> {
    db(st, move |s| s.resolve(&reference, viewer))
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such workspace"))
}

async fn get_workspace(
    State(st): Shared,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(ws_json(
        &workspace_or_404(&st, id, caller.viewer()).await?,
    )))
}

fn host_mismatch(st: &AppState, w: &Workspace) -> ApiResult<()> {
    match &w.host {
        Some(h) if *h != st.host_name => Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "workspace {} belongs to host {h}, not {}",
                w.id, st.host_name
            ),
        )),
        _ => Ok(()),
    }
}

fn spec_for(st: &AppState, w: &Workspace) -> VmSpec {
    let mut spec = VmSpec::new(&w.id, PathBuf::from(&w.kernel), PathBuf::from(&w.rootfs));
    spec.cmdline = w.cmdline.clone();
    spec.cpus = w.cpus;
    spec.mem_mib = w.mem_mib;
    spec.root_mib = w.root_mib;
    spec.home_mib = w.home_mib;
    spec.initrd = w.initrd.as_ref().map(PathBuf::from);
    spec.egress = w.egress;
    spec.name = w.name.clone();
    let _ = st;
    spec
}

async fn announce(st: &Arc<AppState>, id: &str, status: &str) -> ApiResult<()> {
    let (id, status) = (id.to_string(), status.to_string());
    db(st, move |s| s.set_status(&id, &status)).await
}

async fn start_workspace(
    State(st): Shared,
    caller: Caller,
    Path(r): Path<String>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, caller.viewer()).await?;
    host_mismatch(&st, &w)?;
    announce(&st, &w.id, "starting").await?;
    if let Err(e) = st.driver.launch(&spec_for(&st, &w)).await {
        announce(&st, &w.id, &w.status).await?;
        return Err(e.into());
    }
    let (id, cpus, mem, root) = (w.id.clone(), w.cpus, w.mem_mib, w.root_mib);
    db(&st, move |s| s.set_booted_sizes(&id, cpus, mem, root)).await?;
    announce(&st, &w.id, "running").await?;
    Ok(Json(json!({"id": w.id, "status": "running"})))
}

async fn stop_workspace(
    State(st): Shared,
    caller: Caller,
    Path(r): Path<String>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, caller.viewer()).await?;
    host_mismatch(&st, &w)?;
    announce(&st, &w.id, "stopping").await?;
    if let Err(e) = st.driver.shutdown(&w.id, None).await {
        announce(&st, &w.id, &w.status).await?;
        return Err(e.into());
    }
    announce(&st, &w.id, "stopped").await?;
    Ok(Json(json!({"id": w.id, "status": "stopped"})))
}

async fn reset_workspace(
    State(st): Shared,
    caller: Caller,
    Path(r): Path<String>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, caller.viewer()).await?;
    host_mismatch(&st, &w)?;
    if st.driver.shutdown(&w.id, None).await.is_err() {
        st.driver.kill(&w.id).await?;
    }
    st.driver.reset(&w.id).await?;
    announce(&st, &w.id, "created").await?;
    Ok(Json(json!({"id": w.id, "status": "created"})))
}

async fn delete_workspace(
    State(st): Shared,
    caller: Caller,
    Path(r): Path<String>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, caller.viewer()).await?;
    host_mismatch(&st, &w)?;
    if st.driver.shutdown(&w.id, None).await.is_err() {
        st.driver.kill(&w.id).await?;
    }
    st.driver.cleanup(&w.id).await?;
    let id = w.id.clone();
    db(&st, move |s| s.delete_workspace(&id)).await?;
    Ok(Json(json!({"deleted": w.id})))
}

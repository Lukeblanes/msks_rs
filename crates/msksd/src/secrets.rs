//! Secret placeholders (original: `server/api/secrets/*`, `secretcache.py`):
//! mint, list, renew, revoke, audit, the pending/unlock handshake and the
//! plaintext cache. The daemon stores age ciphertext only; plaintext lives in
//! [`PlaintextCache`] inside the unlock window.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use base64::Engine;
use msks_store::secrets::{PlaceholderIn, backend_ref, new_sentinel, valid_dest, valid_name};
use msks_store::{Store, StoreError, Viewer, daemon_uid};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{ApiError, ApiResult, Shared, db, workspace_or_404};
use crate::auth::{Caller, Scoped};

pub const PROBE_HOST: &str = "secretprobe.msks";
pub const PROBE_PORT: u16 = 443;
pub const PROBE_NAME: &str = "probe";
pub const PROBE_USERNAME: &str = "msks";
/// base64 of `msks:msks`: the fixed, public probe credential.
pub const PROBE_SECRET_B64: &str = "bXNrczptc2tz";

/// Plaintext values keyed by backend ref, each with a deadline; `None` means
/// "while an operator socket stands" (a zero window).
pub struct PlaintextCache {
    timeout_s: u64,
    inner: Mutex<CacheInner>,
}

#[derive(Default)]
struct CacheInner {
    values: HashMap<String, (String, Option<Instant>)>,
    served: HashMap<i64, Option<Instant>>,
    operators: usize,
}

impl CacheInner {
    fn live(&self, deadline: Option<Instant>) -> bool {
        match deadline {
            None => self.operators > 0,
            Some(d) => d > Instant::now(),
        }
    }
}

impl PlaintextCache {
    pub fn new(timeout_s: u64) -> Self {
        Self {
            timeout_s,
            inner: Default::default(),
        }
    }

    fn deadline(&self) -> Option<Instant> {
        (self.timeout_s > 0).then(|| Instant::now() + Duration::from_secs(self.timeout_s))
    }

    fn g(&self) -> std::sync::MutexGuard<'_, CacheInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// An unlock: fresh deadline for each ref.
    pub fn store(&self, values: impl IntoIterator<Item = (String, String)>) {
        let stamp = self.deadline();
        let mut g = self.g();
        for (r, v) in values {
            g.values.insert(r, (v, stamp));
        }
    }

    /// Rows the pending list served, valid for the window.
    pub fn served(&self, ids: &[i64]) {
        let stamp = self.deadline();
        let mut g = self.g();
        for i in ids {
            g.served.insert(*i, stamp);
        }
    }

    pub fn served_alive(&self, id: i64) -> bool {
        let mut g = self.g();
        let Some(d) = g.served.get(&id).copied() else {
            return false;
        };
        if g.live(d) {
            true
        } else {
            g.served.remove(&id);
            false
        }
    }

    /// The plaintext, or `None` when cold or expired (and then it is dropped).
    pub fn read(&self, r: &str) -> Option<String> {
        let mut g = self.g();
        let (v, d) = g.values.get(r).cloned()?;
        if g.live(d) {
            Some(v)
        } else {
            g.values.remove(r);
            None
        }
    }

    pub fn knows(&self, r: &str) -> bool {
        self.read(r).is_some()
    }

    pub fn operator_connected(&self) {
        self.g().operators += 1;
    }

    pub fn operator_disconnected(&self) {
        let mut g = self.g();
        g.operators = g.operators.saturating_sub(1);
        if g.operators == 0 {
            g.values.retain(|_, (_, d)| d.is_some());
            g.served.retain(|_, d| d.is_some());
        }
    }

    pub fn forget(&self, refs: &[String], ids: &[i64]) {
        let mut g = self.g();
        for r in refs {
            g.values.remove(r);
        }
        for i in ids {
            g.served.remove(i);
        }
    }

    /// Drop every dated entry past its deadline; returns how many went.
    pub fn flush_expired(&self) -> usize {
        let mut g = self.g();
        let now = Instant::now();
        let before = g.values.len() + g.served.len();
        g.values.retain(|_, (_, d)| d.is_none_or(|d| d > now));
        g.served.retain(|_, d| d.is_none_or(|d| d > now));
        before - g.values.len() - g.served.len()
    }
}

/// Shared secret-store state.
pub struct SecretState {
    pub plain: PlaintextCache,
    /// Serializes mint, revoke and unlock (the original's `store_lock`).
    pub lock: tokio::sync::Mutex<()>,
}

impl SecretState {
    pub fn new(timeout_s: u64) -> Self {
        Self {
            plain: PlaintextCache::new(timeout_s),
            lock: tokio::sync::Mutex::new(()),
        }
    }
}

fn unprocessable(msg: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, msg)
}

fn clean_value(v: &str) -> String {
    v.trim().trim_start_matches('\u{feff}').trim().to_string()
}

fn ids_of(row: &Value) -> Vec<String> {
    row["workspaces"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn coverage_fields(row: &Value) -> Value {
    let ws = ids_of(row);
    json!({"workspace_id": ws.first().cloned().unwrap_or_else(|| "*".into()), "workspaces": ws})
}

fn view(row: &Value, sentinel: bool) -> Value {
    let mut v = json!({
        "id": row["id"], "owner_uid": row["owner_uid"], "workspaces": row["workspaces"],
        "name": row["name"], "dests": row["dests"], "created_at": row["created_at"],
        "expires_at": row["expires_at"],
    });
    if sentinel {
        v["sentinel"] = row["sentinel"].clone();
    }
    v
}

fn owned_or_404(row: &Value, caller: Caller) -> ApiResult<()> {
    if !caller.viewer().sees_all() && row["owner_uid"].as_u64() != Some(caller.0 as u64) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "no such placeholder"));
    }
    Ok(())
}

/// Naive-UTC text `ttl_s` from now.
fn deadline_text(ttl_s: u64) -> String {
    let t = chrono::Utc::now() + chrono::Duration::seconds(ttl_s.min(10 * 365 * 86400) as i64);
    t.format("%Y-%m-%d %H:%M:%S%.6f").to_string()
}

/// Why a key cannot hold a blob.
pub struct NotEncryptable(pub String, pub String);

impl From<NotEncryptable> for ApiError {
    fn from(e: NotEncryptable) -> Self {
        unprocessable(format!(
            "workspace {} cannot receive a secret blob: {}",
            e.0, e.1
        ))
    }
}

fn eligible(r: BTreeMap<String, String>) -> BTreeMap<String, String> {
    r.into_iter()
        .filter(|(_, l)| msks_age::age_capable(l))
        .collect()
}

/// One age file per recipient plus its staleness hash.
fn blob_recipients(
    value: &[u8],
    recipients: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, (String, Vec<u8>)>, NotEncryptable> {
    let mut out = BTreeMap::new();
    for (id, line) in recipients {
        if !msks_age::age_capable(line) {
            let kind = line.split_whitespace().next().unwrap_or("(empty)");
            return Err(NotEncryptable(
                id.clone(),
                format!("a {kind} key has no age recipient (ssh-ed25519 or ssh-rsa required)"),
            ));
        }
        let ct = msks_age::encrypt(value, line)
            .map_err(|e| NotEncryptable(id.clone(), e.to_string()))?;
        out.insert(id.clone(), (msks_age::secret_key_hash(line), ct));
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mint {
    #[serde(default)]
    workspaces: Option<Vec<String>>,
    #[serde(default)]
    workspace_id: Option<String>,
    name: String,
    dests: Vec<String>,
    value: String,
    #[serde(default)]
    ttl_s: Option<u64>,
}

pub async fn mint(
    State(st): Shared,
    caller: Caller,
    Json(b): Json<Mint>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if b.name.is_empty() || b.name.len() > 128 || !valid_name(&b.name) {
        return Err(unprocessable(
            "name must be letters, numbers, or underscores without a leading digit",
        ));
    }
    if b.value.trim().is_empty() {
        return Err(unprocessable("the value is empty"));
    }
    if b.value.len() > 65536 {
        return Err(unprocessable("the value is too long"));
    }
    if b.dests.is_empty() || b.dests.len() > 32 {
        return Err(unprocessable("dests needs 1 to 32 entries"));
    }
    if b.ttl_s == Some(0) {
        return Err(unprocessable("ttl_s must be at least 1"));
    }
    let value = clean_value(&b.value);
    let mut dests: Vec<String> = vec![];
    for d in &b.dests {
        let e = d.to_lowercase().trim_end_matches('.').to_string();
        if !valid_dest(&e) {
            return Err(unprocessable(format!(
                "dest {d:?} must be an exact hostname or a label-anchored suffix like .example.com"
            )));
        }
        if !dests.contains(&e) {
            dests.push(e);
        }
    }
    if b.workspace_id.is_some() && b.workspaces.is_some() {
        return Err(unprocessable(
            "workspace_id and workspaces are two spellings of the mint's coverage; send one",
        ));
    }
    let refs: Vec<String> = match (&b.workspace_id, &b.workspaces) {
        (Some(w), _) => vec![w.clone()],
        (_, Some(l)) => l.clone(),
        _ => vec![],
    };
    if b.workspaces
        .as_ref()
        .is_some_and(|l| l.is_empty() || l.len() > 32)
    {
        return Err(unprocessable("workspaces needs 1 to 32 entries"));
    }
    let mut coverage: Vec<String> = vec![];
    for r in refs {
        let w = workspace_or_404(&st, r.clone(), caller.viewer()).await?;
        if w.owner_uid != caller.0 {
            return Err(unprocessable(format!(
                "workspace {r} belongs to uid {}; a placeholder minted by uid {} covers none of its \
                 workspaces. Mint as the owner instead.",
                w.owner_uid, caller.0
            )));
        }
        coverage.push(w.id);
    }
    coverage.sort();
    coverage.dedup();
    let label = if coverage.is_empty() {
        "*".to_string()
    } else {
        coverage.join(",")
    };
    let owner = caller.0;
    let _guard = st.secrets.lock.lock().await;
    let (cov, name, vals, ds) = (
        coverage.clone(),
        b.name.clone(),
        value.clone(),
        dests.clone(),
    );
    let ttl = b.ttl_s;
    let sec = st.secrets.clone();
    let res = db(&st, move |s| {
        if s.placeholder_for(&cov, &name, Some(owner))?.is_some() {
            return Ok(Err(format!("{label} already has a placeholder named {name}")));
        }
        let r = backend_ref(owner, &cov, &name);
        if s.placeholder_by_ref(&r)?.is_some() {
            return Ok(Err(format!(
                "{label}/{name} collides with an existing placeholder on backend ref {r}; pick another name"
            )));
        }
        let row = match s.create_placeholder(&PlaceholderIn {
            owner_uid: Some(owner),
            workspaces: &cov,
            name: &name,
            sentinel: &new_sentinel(cov.is_empty()),
            dests: &ds,
            backend_ref: &r,
            expires_at: ttl.map(deadline_text),
        }) {
            Ok(r) => r,
            Err(StoreError::Conflict) => return Ok(Err("placeholder name collision".into())),
            Err(e) => return Err(e),
        };
        let id = row["id"].as_i64().unwrap_or(0);
        let mut recipients = s.secret_recipient_keys(&cov, Some(owner))?;
        let fail = |s: &Store, e: NotEncryptable| -> Result<Result<Value, String>, StoreError> {
            s.delete_placeholder(id)?;
            sec.plain.forget(std::slice::from_ref(&r), &[id]);
            Ok(Err(format!("\u{0}workspace {} cannot receive a secret blob: {}", e.0, e.1)))
        };
        if cov.is_empty() {
            recipients = eligible(recipients);
            if recipients.is_empty() {
                return fail(
                    &s,
                    NotEncryptable(
                        "*".into(),
                        "no accepting workspace carries a key the secret store can encrypt to \
                         (ssh-ed25519 or ssh-rsa required)"
                            .into(),
                    ),
                );
            }
        } else if let Some(missing) = cov.iter().find(|w| !recipients.contains_key(*w)) {
            return fail(
                &s,
                NotEncryptable(
                    missing.clone(),
                    "it carries no ssh public key — mint the workspace's identity key first".into(),
                ),
            );
        }
        let blobs = match blob_recipients(vals.as_bytes(), &recipients) {
            Ok(b) => b,
            Err(e) => return fail(&s, e),
        };
        s.write_secret_blobs(id, &blobs)?;
        sec.plain.store([(r, vals)]);
        Ok(Ok(row))
    })
    .await?;
    let row = match res {
        Ok(r) => r,
        Err(m) => {
            return Err(match m.strip_prefix('\u{0}') {
                Some(d) => unprocessable(d),
                None => ApiError::new(StatusCode::CONFLICT, m),
            });
        }
    };
    let r2 = row.clone();
    let audit_id = db(&st, move |s| s.record_audit("mint", &r2)).await?;
    publish(&st, "secret.mint", &row, audit_id, json!({"dests": dests}));
    Ok((StatusCode::CREATED, Json(view(&row, true))))
}

fn publish(st: &Shared2, event: &str, row: &Value, audit_id: i64, extra: Value) {
    let mut data = json!({
        "placeholder_id": row["id"], "audit_id": audit_id, "name": row["name"],
        "ts": chrono::Utc::now().timestamp_millis() as f64 / 1000.0,
    });
    if let (Some(d), Some(c)) = (data.as_object_mut(), coverage_fields(row).as_object()) {
        d.extend(c.clone());
    }
    if let (Some(d), Some(e)) = (data.as_object_mut(), extra.as_object()) {
        d.extend(e.clone());
    }
    st.hub
        .publish(event, data, row["owner_uid"].as_u64().map(|u| u as u32));
    st.interceptor.kick();
}

type Shared2 = std::sync::Arc<crate::api::AppState>;

pub async fn list(State(st): Shared, caller: Caller) -> ApiResult<Json<Vec<Value>>> {
    let rows = db(&st, move |s| s.list_placeholders(caller.viewer())).await?;
    Ok(Json(
        rows.iter()
            .map(|r| {
                let mut v = view(r, false);
                v["locked"] = json!(
                    !st.secrets
                        .plain
                        .knows(r["backend_ref"].as_str().unwrap_or(""))
                );
                v
            })
            .collect(),
    ))
}

async fn row_or_404(st: &Shared2, id: i64, caller: Caller) -> ApiResult<Value> {
    let row = db(st, move |s| s.get_placeholder(id))
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such placeholder"))?;
    owned_or_404(&row, caller)?;
    Ok(row)
}

pub async fn get_one(
    State(st): Shared,
    caller: Caller,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let row = row_or_404(&st, id, caller).await?;
    let mut v = view(&row, true);
    v["locked"] = json!(
        !st.secrets
            .plain
            .knows(row["backend_ref"].as_str().unwrap_or(""))
    );
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct Renew {
    ttl_s: u64,
}

pub async fn renew(
    State(st): Shared,
    caller: Caller,
    Path(id): Path<i64>,
    Json(b): Json<Renew>,
) -> ApiResult<Json<Value>> {
    if b.ttl_s == 0 {
        return Err(unprocessable("ttl_s must be at least 1"));
    }
    row_or_404(&st, id, caller).await?;
    let d = deadline_text(b.ttl_s);
    db(&st, move |s| s.renew_placeholder(id, Some(&d))).await?;
    let row = row_or_404(&st, id, caller).await?;
    st.interceptor.kick();
    Ok(Json(view(&row, false)))
}

pub async fn revoke(
    State(st): Shared,
    caller: Caller,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let row = row_or_404(&st, id, caller).await?;
    let _g = st.secrets.lock.lock().await;
    db(&st, move |s| s.delete_placeholder(id)).await?;
    st.secrets.plain.forget(
        &[row["backend_ref"].as_str().unwrap_or("").to_string()],
        &[id],
    );
    let r2 = row.clone();
    let audit_id = db(&st, move |s| s.record_audit("revoke", &r2)).await?;
    publish(&st, "secret.revoke", &row, audit_id, json!({}));
    Ok(Json(json!({"revoked": id})))
}

pub async fn audit(State(st): Shared, caller: Caller) -> ApiResult<Json<Vec<Value>>> {
    Ok(Json(
        db(&st, move |s| s.list_audit(100, caller.viewer())).await?,
    ))
}

pub async fn pending(State(st): Shared, caller: Caller) -> ApiResult<Json<Vec<Value>>> {
    let rows = db(&st, move |s| s.list_placeholders(caller.viewer())).await?;
    let ids: Vec<i64> = rows.iter().filter_map(|r| r["id"].as_i64()).collect();
    st.secrets.plain.served(&ids);
    let st2 = st.clone();
    let out = db(&st, move |s| {
        rows.iter()
            .map(|row| {
                let id = row["id"].as_i64().unwrap_or(0);
                let blobs: Vec<Value> = s
                    .secret_blobs(id)?
                    .into_iter()
                    .map(|b| json!({"recipient": b.recipient, "ciphertext": base64::engine::general_purpose::STANDARD.encode(&b.ciphertext)}))
                    .collect();
                let stale = s
                    .secret_blob_staleness(id)?
                    .unwrap_or_else(|| json!({"missing": [], "stale": []}));
                Ok(json!({
                    "id": id, "workspaces": row["workspaces"], "name": row["name"],
                    "dests": row["dests"], "created_at": row["created_at"],
                    "expires_at": row["expires_at"], "blobs": blobs, "staleness": stale,
                    "unlocked": st2.secrets.plain.knows(row["backend_ref"].as_str().unwrap_or("")),
                }))
            })
            .collect::<Result<Vec<_>, StoreError>>()
    })
    .await?;
    Ok(Json(out))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockValue {
    placeholder_id: i64,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unlock {
    values: Vec<UnlockValue>,
}

pub async fn unlock(
    State(st): Shared,
    caller: Caller,
    Json(b): Json<Unlock>,
) -> ApiResult<Json<Value>> {
    if b.values.is_empty() || b.values.len() > 64 {
        return Err(unprocessable("values needs 1 to 64 entries"));
    }
    let _g = st.secrets.lock.lock().await;
    let mut accepted: Vec<(Value, String)> = vec![];
    for item in &b.values {
        let row = row_or_404(&st, item.placeholder_id, caller).await?;
        if !st.secrets.plain.served_alive(item.placeholder_id) {
            return Err(unprocessable(format!(
                "{}'s ciphertext was not served in the live session window; GET /api/v1/secrets/pending first",
                row["name"].as_str().unwrap_or("")
            )));
        }
        let value = clean_value(&item.value);
        if value.is_empty() || item.value.len() > 65536 {
            return Err(unprocessable("the value is empty"));
        }
        accepted.push((row, value));
    }
    st.secrets.plain.store(accepted.iter().map(|(r, v)| {
        (
            r["backend_ref"].as_str().unwrap_or("").to_string(),
            v.clone(),
        )
    }));
    for (row, _) in &accepted {
        let r2 = row.clone();
        let audit_id = db(&st, move |s| s.record_audit("unlock", &r2)).await?;
        publish(&st, "secret.unlock", row, audit_id, json!({}));
    }
    let acc = accepted.clone();
    let rows = db(&st, move |s| {
        let mut out = vec![];
        for (row, value) in &acc {
            let id = row["id"].as_i64().unwrap_or(0);
            let owner = row["owner_uid"].as_u64().map(|u| u as u32);
            let rec = eligible(s.secret_recipient_keys(&ids_of(row), owner)?);
            let refreshed = if rec.is_empty() {
                false
            } else {
                match blob_recipients(value.as_bytes(), &rec) {
                    Ok(b) => {
                        s.write_secret_blobs(id, &b)?;
                        true
                    }
                    Err(_) => false,
                }
            };
            let stale = s
                .secret_blob_staleness(id)?
                .unwrap_or_else(|| json!({"missing": [], "stale": []}));
            out.push(json!({"id": id, "staleness": stale, "refreshed": refreshed}));
        }
        Ok(out)
    })
    .await?;
    Ok(Json(json!({
        "unlocked": accepted.iter().map(|(r, _)| r["id"].clone()).collect::<Vec<_>>(),
        "rows": rows,
    })))
}

pub async fn probe(State(st): Shared, _caller: Caller) -> ApiResult<Json<Value>> {
    let _g = st.secrets.lock.lock().await;
    let row = db(&st, |s| s.placeholder_for(&[], PROBE_NAME, None))
        .await?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!(
                    "the probe placeholder is absent; it is seeded at daemon startup, or mint it by \
                     hand with dests ['{PROBE_HOST}'] and the value {PROBE_SECRET_B64} (the fixed \
                     probe credential)"
                ),
            )
        })?;
    let _ = arm_probe_row(&st, &row).await;
    Ok(Json(json!({
        "placeholder_id": row["id"], "sentinel": row["sentinel"], "host": PROBE_HOST,
        "port": PROBE_PORT, "username": PROBE_USERNAME, "secret": PROBE_SECRET_B64,
    })))
}

/// Warm the probe's cache and bring its blobs up to the current recipients.
async fn arm_probe_row(st: &Shared2, row: &Value) -> Result<(), ApiError> {
    st.secrets.plain.store([(
        row["backend_ref"].as_str().unwrap_or("").to_string(),
        PROBE_SECRET_B64.to_string(),
    )]);
    let row = row.clone();
    db(st, move |s| {
        let id = row["id"].as_i64().unwrap_or(0);
        let rec = eligible(
            s.secret_recipient_keys(&ids_of(&row), row["owner_uid"].as_u64().map(|u| u as u32))?,
        );
        if rec.is_empty() {
            return Ok(());
        }
        let fresh: BTreeMap<String, String> = rec
            .iter()
            .map(|(k, l)| (k.clone(), msks_age::secret_key_hash(l)))
            .collect();
        let standing: BTreeMap<String, String> = s
            .secret_blobs(id)?
            .into_iter()
            .map(|b| (b.recipient, b.key_hash))
            .collect();
        if standing != fresh
            && let Ok(b) = blob_recipients(PROBE_SECRET_B64.as_bytes(), &rec)
        {
            s.write_secret_blobs(id, &b)?;
        }
        Ok(())
    })
    .await
}

/// Seed the owner-wide `probe` placeholder at startup (once, only when no
/// other placeholder exists), or re-arm it.
pub async fn seed_probe(st: &Shared2) {
    let existing = db(st, |s| {
        s.placeholder_for(&[], PROBE_NAME, Some(daemon_uid()))
    })
    .await;
    match existing {
        Ok(Some(row)) => {
            let _ = arm_probe_row(st, &row).await;
        }
        Ok(None) => {
            let any = db(st, |s| s.list_placeholders(Viewer::Daemon)).await;
            if !matches!(any, Ok(v) if v.is_empty()) {
                return;
            }
            let row = db(st, |s| {
                let r = backend_ref(daemon_uid(), &[], PROBE_NAME);
                s.create_placeholder(&PlaceholderIn {
                    owner_uid: None,
                    workspaces: &[],
                    name: PROBE_NAME,
                    sentinel: &new_sentinel(true),
                    dests: &[PROBE_HOST.to_string()],
                    backend_ref: &r,
                    expires_at: None,
                })
            })
            .await;
            if let Ok(row) = row {
                if arm_probe_row(st, &row).await.is_ok() {
                    let r2 = row.clone();
                    let _ = db(st, move |s| s.record_audit("mint", &r2)).await;
                } else {
                    let id = row["id"].as_i64().unwrap_or(0);
                    let _ = db(st, move |s| s.delete_placeholder(id)).await;
                }
            }
        }
        Err(_) => {}
    }
}

#[derive(Deserialize)]
pub struct CoverageSet {
    secret_coverage: String,
}

pub async fn set_coverage(
    State(st): Shared,
    scope: Scoped,
    Path(r): Path<String>,
    Json(b): Json<CoverageSet>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, scope.0).await?;
    if !["all", "scoped"].contains(&b.secret_coverage.as_str()) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!(
                "secret_coverage must be one of [\"all\", \"scoped\"], got {:?}",
                b.secret_coverage
            ),
        ));
    }
    let (id, v) = (w.id.clone(), b.secret_coverage.clone());
    if !db(&st, move |s| s.set_secret_coverage(&id, &v)).await? {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "no such workspace"));
    }
    st.interceptor.kick();
    Ok(Json(
        json!({"workspace_id": w.id, "secret_coverage": b.secret_coverage}),
    ))
}

/// Every 30 s: flush dated plaintext past its window and expire placeholders
/// whose deadline passed (audit `expiry`, event `secret.expiry`).
pub fn spawn_sweep(st: &Shared2) {
    let st = st.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            st.secrets.plain.flush_expired();
            let Ok(rows) = db(&st, |s| s.expired_placeholders()).await else {
                continue;
            };
            for row in rows {
                let _g = st.secrets.lock.lock().await;
                let id = row["id"].as_i64().unwrap_or(0);
                if !db(&st, move |s| s.delete_placeholder(id))
                    .await
                    .unwrap_or(false)
                {
                    continue;
                }
                st.secrets.plain.forget(
                    &[row["backend_ref"].as_str().unwrap_or("").to_string()],
                    &[id],
                );
                let r2 = row.clone();
                if let Ok(audit_id) = db(&st, move |s| s.record_audit("expiry", &r2)).await {
                    publish(&st, "secret.expiry", &row, audit_id, json!({}));
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_window_and_session() {
        let c = PlaintextCache::new(3600);
        c.store([("R".to_string(), "v".to_string())]);
        assert_eq!(c.read("R").as_deref(), Some("v"));
        c.served(&[1]);
        assert!(c.served_alive(1) && !c.served_alive(2));
        c.forget(&["R".into()], &[1]);
        assert!(!c.knows("R") && !c.served_alive(1));
        // zero window: plaintext lives only while an operator socket stands
        let z = PlaintextCache::new(0);
        z.store([("R".to_string(), "v".to_string())]);
        assert!(!z.knows("R"));
        z.operator_connected();
        z.store([("R".to_string(), "v".to_string())]);
        assert!(z.knows("R"));
        z.operator_disconnected();
        assert!(!z.knows("R"));
    }

    #[test]
    fn blobs_roundtrip_and_refusals() {
        let mut r = BTreeMap::new();
        r.insert("ws1".to_string(), "ecdsa-sha2-nistp256 AAAA".to_string());
        assert!(blob_recipients(b"x", &r).is_err());
        assert!(eligible(r).is_empty());
    }
}

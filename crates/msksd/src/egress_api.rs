//! Egress consent API (original: `server/api/egress.py`): the rules view,
//! the posture switch, the request trail, and a verdict on a hold.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use msks_core::egress::{EGRESS_MODES, EgressPolicy, parse_allowlist};
use msks_store::consent::{DECISIONS, DURATIONS};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{ApiError, ApiResult, Shared, db, workspace_or_404};
use crate::auth::Scoped;

pub async fn get_egress(
    State(st): Shared,
    scope: Scoped,
    Path(r): Path<String>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, scope.0).await?;
    let st2 = st.clone();
    let id = w.id.clone();
    let frame = tokio::task::spawn_blocking(move || st2.consent.rules_frame(&id))
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(frame.unwrap_or_else(|| json!({"workspace_id": w.id}))))
}

#[derive(Deserialize)]
pub struct PolicySet {
    mode: String,
    #[serde(default)]
    allow_list: Option<Vec<String>>,
    #[serde(default)]
    confirm_empty: bool,
}

pub async fn set_policy(
    State(st): Shared,
    scope: Scoped,
    Path(r): Path<String>,
    Json(b): Json<PolicySet>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, scope.0).await?;
    if !EGRESS_MODES.contains(&b.mode.as_str()) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!(
                "egress_mode must be one of {EGRESS_MODES:?}, got {:?}",
                b.mode
            ),
        ));
    }
    let given = match &b.allow_list {
        Some(l) => Some(parse_allowlist(l).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?),
        None => None,
    };
    let specs = given.clone().unwrap_or_else(|| w.egress_allowlist.clone());
    let id = w.id.clone();
    if b.mode == "static" && specs.is_empty() && !b.confirm_empty {
        let i = id.clone();
        let any_allowed = db(&st, move |s| s.consent_list_active(&i))
            .await?
            .iter()
            .any(|r| r["decision"] == "allowed");
        if !any_allowed {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "static mode with nothing effectively allowed answers every name NXDOMAIN \
                 (an offline workspace); pass allow_list entries, or set confirm_empty to \
                 switch anyway",
            ));
        }
    }
    let (i, m, g) = (id.clone(), b.mode.clone(), given.clone());
    let wrote = db(&st, move |s| s.set_egress_policy(&i, &m, g.as_deref())).await?;
    if !wrote {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "no such workspace"));
    }
    let policy = EgressPolicy::new(&id, &b.mode, &specs);
    let applied = match st.driver.net() {
        Some(n) => n.apply_policy(&id, policy).await,
        None => Ok(false),
    };
    let applied = match applied {
        Ok(a) => a,
        Err(e) => {
            // The old table still enforces: put the row back.
            let (i, m, old) = (
                id.clone(),
                w.egress_mode.clone(),
                w.egress_allowlist.clone(),
            );
            let keep = given.is_some().then_some(old);
            let _ = db(&st, move |s| s.set_egress_policy(&i, &m, keep.as_deref())).await;
            return Err(e.into());
        }
    };
    // Holds made under the old posture cannot outlive it.
    st.consent.fail_close_workspace(&id);
    st.consent.broadcast_rules(&id);
    let mut frame = st
        .consent
        .rules_frame(&id)
        .unwrap_or_else(|| json!({"workspace_id": id}));
    frame["applied"] = json!(applied);
    Ok(Json(frame))
}

#[derive(Deserialize)]
pub struct ListQ {
    decision: Option<String>,
    #[serde(default = "hundred")]
    limit: i64,
}

fn hundred() -> i64 {
    100
}

pub async fn list_requests(
    State(st): Shared,
    scope: Scoped,
    Path(r): Path<String>,
    Query(q): Query<ListQ>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, scope.0).await?;
    if !(1..=1000).contains(&q.limit) {
        return Err(ApiError::validation(
            "limit",
            "Input should be between 1 and 1000",
        ));
    }
    if let Some(d) = &q.decision
        && !DECISIONS.contains(&d.as_str())
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("decision must be one of {DECISIONS:?}"),
        ));
    }
    let (id, d, n) = (w.id, q.decision, q.limit as usize);
    let rows = db(&st, move |s| s.consent_list(&id, d.as_deref(), n)).await?;
    Ok(Json(Value::Array(
        rows.into_iter()
            .map(|mut r| {
                if let Some(o) = r.as_object_mut() {
                    o.remove("hmac");
                }
                r
            })
            .collect(),
    )))
}

#[derive(Deserialize)]
pub struct Decide {
    decision: String,
    #[serde(default = "tilrestart")]
    duration: String,
}

fn tilrestart() -> String {
    "tilrestart".into()
}

pub async fn decide(
    State(st): Shared,
    scope: Scoped,
    Path((r, rid)): Path<(String, String)>,
    Json(b): Json<Decide>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, scope.0).await?;
    if b.decision != "allow" && b.decision != "deny" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("decision must be allow or deny, got {:?}", b.decision),
        ));
    }
    if !DURATIONS.contains(&b.duration.as_str()) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("duration must be one of {DURATIONS:?}"),
        ));
    }
    let rid2 = rid.clone();
    let row = db(&st, move |s| s.consent_get(&rid2)).await?;
    if row.is_none_or(|r| r["workspace_id"] != w.id.as_str()) {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no consent request with that id for that workspace",
        ));
    }
    let (st2, id, rid2, allow, dur) = (
        st.clone(),
        w.id.clone(),
        rid.clone(),
        b.decision == "allow",
        b.duration.clone(),
    );
    let row =
        tokio::task::spawn_blocking(move || st2.consent.resolve(&id, &rid2, allow, "token", &dur))
            .await
            .map_err(ApiError::internal)?;
    if row.is_none() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no held request with that id",
        ));
    }
    Ok(Json(json!({
        "id": rid,
        "verdict": {
            "decision": b.decision,
            "reason": "decided",
            "duration": b.duration,
        },
    })))
}

pub async fn revoke(
    State(st): Shared,
    scope: Scoped,
    Path((r, rid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let w = workspace_or_404(&st, r, scope.0).await?;
    let rid2 = rid.clone();
    let row = db(&st, move |s| s.consent_get(&rid2)).await?;
    if row.is_none_or(|r| r["workspace_id"] != w.id.as_str()) {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no consent request with that id for that workspace",
        ));
    }
    if st.consent.revoke(&w.id, &rid, "token").await.is_none() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no in-effect verdict with that id",
        ));
    }
    Ok(Json(json!({"id": rid, "revoked": true})))
}

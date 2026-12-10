//! Image catalog and storage routes (original: `server/api/images.py`).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use msks_images::{ImageError, ImageRecord, NO_SUCH_IMAGE};
use msks_store::Workspace;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

use crate::api::{ApiError, AppState};
use crate::auth::Caller;

type Shared = State<Arc<AppState>>;
type ApiResult<T> = Result<T, ApiError>;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/storage", get(get_storage))
        .route("/api/v1/images", get(list_images).post(import_image))
        .route(
            "/api/v1/images/default",
            post(set_default).delete(unset_default),
        )
        .route(
            "/api/v1/images/{digest}",
            patch(rename_image).delete(delete_image),
        )
}

fn blocking_err(e: tokio::task::JoinError) -> ApiError {
    ApiError::internal(e)
}

fn short(r: &ImageRecord) -> Value {
    json!({"hash": r.hash, "name": r.name, "version": r.version, "ref": r.reference()})
}

fn image_err(e: ImageError) -> ApiError {
    match e {
        ImageError::Collision(m) => ApiError::new(StatusCode::CONFLICT, m),
        ImageError::Invalid(m) => ApiError::new(StatusCode::BAD_REQUEST, m),
    }
}

async fn get_storage(State(st): Shared, caller: Caller) -> ApiResult<Json<Value>> {
    let rows: Vec<Workspace> = {
        let s = st.store.clone();
        tokio::task::spawn_blocking(move || s.list_workspaces(caller.viewer()))
            .await
            .map_err(blocking_err)?
            .map_err(ApiError::internal)?
    };
    let sd = st.vmm.state_dir.clone();
    let (warn, floor) = (st.vmm.storage_warn_pct, st.vmm.storage_floor_mib);
    let report = tokio::task::spawn_blocking(move || {
        let images = msks_images::list_images(&sd);
        let ws: Vec<_> = rows
            .iter()
            .map(|w| msks_images::storage::WsRow {
                id: w.id.clone(),
                name: w.name.clone().unwrap_or_default(),
                root_mib: w.root_mib as i64,
                home_mib: w.home_mib as i64,
            })
            .collect();
        msks_images::storage::storage_report(&sd, warn, floor, &ws, &images)
    })
    .await
    .map_err(blocking_err)?;
    Ok(Json(report))
}

async fn list_images(State(st): Shared, _c: Caller) -> ApiResult<Json<Vec<Value>>> {
    let sd = st.vmm.state_dir.clone();
    let out = tokio::task::spawn_blocking(move || {
        let default = msks_images::default_image(&sd).map(|d| d.hash);
        msks_images::list_images(&sd)
            .into_iter()
            .map(|i| {
                json!({
                    "hash": i.hash, "name": i.name, "version": i.version,
                    "origin_name": i.origin_name, "origin_version": i.origin_version,
                    "cmdline": i.cmdline, "kernel_version": i.kernel_version,
                    "kernel_format": i.kernel_format, "provisioner": i.provisioner,
                    "arch": i.arch, "description": i.description,
                    "default": default.as_deref() == Some(i.hash.as_str()),
                    "imported": msks_images::iso_imported(&i),
                })
            })
            .collect()
    })
    .await
    .map_err(blocking_err)?;
    Ok(Json(out))
}

#[derive(Deserialize)]
struct ImageImport {
    source: String,
    name: Option<String>,
    version: Option<String>,
}

async fn import_image(
    State(st): Shared,
    _c: Caller,
    Json(b): Json<ImageImport>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if b.source.starts_with("http://") || b.source.starts_with("https://") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "URL image sources are not implemented yet; pass a path the daemon can read",
        ));
    }
    let _guard = st.catalog_lock.lock().await;
    let sd = st.vmm.state_dir.clone();
    let path = std::path::PathBuf::from(&b.source);
    let incoming = std::fs::metadata(&path).map(|m| m.len() * 2).unwrap_or(0);
    if let Some(msg) = msks_images::storage::floor_refusal(
        &sd,
        st.vmm.storage_floor_mib,
        "importing images",
        incoming,
    ) {
        return Err(ApiError::new(StatusCode::INSUFFICIENT_STORAGE, msg));
    }
    let rec = tokio::task::spawn_blocking(move || {
        msks_images::import_archive(&path, &sd, b.name.as_deref(), b.version.as_deref())
    })
    .await
    .map_err(blocking_err)?
    .map_err(image_err)?;
    Ok((StatusCode::CREATED, Json(short(&rec))))
}

#[derive(Deserialize)]
struct RefBody {
    r#ref: String,
}

async fn set_default(
    State(st): Shared,
    _c: Caller,
    Json(b): Json<RefBody>,
) -> ApiResult<Json<Value>> {
    let sd = st.vmm.state_dir.clone();
    let rec = tokio::task::spawn_blocking(move || {
        let rec = msks_images::resolve(&b.r#ref, &sd).map_err(image_err)?;
        let rec = rec.ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("{NO_SUCH_IMAGE} {}", b.r#ref),
            )
        })?;
        msks_images::set_default(&rec.hash, &sd).map_err(ApiError::internal)?;
        Ok::<_, ApiError>(rec)
    })
    .await
    .map_err(blocking_err)??;
    Ok(Json(short(&rec)))
}

async fn unset_default(State(st): Shared, _c: Caller) -> ApiResult<Json<Value>> {
    let sd = st.vmm.state_dir.clone();
    let fallback = tokio::task::spawn_blocking(move || {
        msks_images::unset_default(&sd);
        msks_images::default_image(&sd)
    })
    .await
    .map_err(blocking_err)?;
    Ok(Json(json!({"fallback": fallback.as_ref().map(short)})))
}

#[derive(Deserialize)]
struct ImageRename {
    name: Option<String>,
    version: Option<String>,
}

async fn rename_image(
    State(st): Shared,
    _c: Caller,
    Path(digest): Path<String>,
    Json(b): Json<ImageRename>,
) -> ApiResult<Json<Value>> {
    let _guard = st.catalog_lock.lock().await;
    let sd = st.vmm.state_dir.clone();
    let d = digest.clone();
    let rec = tokio::task::spawn_blocking(move || {
        msks_images::rename_image(&d, &sd, b.name.as_deref(), b.version.as_deref())
    })
    .await
    .map_err(blocking_err)?
    .map_err(image_err)?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("{NO_SUCH_IMAGE} {digest}")))?;
    let mut v = short(&rec);
    v["origin"] = json!(rec.origin_ref());
    Ok(Json(v))
}

async fn delete_image(
    State(st): Shared,
    _c: Caller,
    Path(digest): Path<String>,
) -> ApiResult<Json<Value>> {
    let sd = st.vmm.state_dir.clone();
    let d = digest.clone();
    let rec = tokio::task::spawn_blocking(move || {
        msks_images::list_images(&sd)
            .into_iter()
            .find(|i| i.hash == d)
    })
    .await
    .map_err(blocking_err)?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, NO_SUCH_IMAGE))?;
    let prefix = format!(
        "{}/",
        rec.kernel
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    );
    let s = st.store.clone();
    let rows = tokio::task::spawn_blocking(move || s.list_workspaces(msks_store::Viewer::Daemon))
        .await
        .map_err(blocking_err)?
        .map_err(ApiError::internal)?;
    if let Some(w) = rows
        .iter()
        .find(|w| w.image_hash.as_deref() == Some(&digest) || w.kernel.starts_with(&prefix))
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("workspace {} boots this image", w.id),
        ));
    }
    let sd = st.vmm.state_dir.clone();
    let d = digest.clone();
    tokio::task::spawn_blocking(move || msks_images::remove(&d, &sd))
        .await
        .map_err(blocking_err)?;
    Ok(Json(json!({"removed": digest})))
}

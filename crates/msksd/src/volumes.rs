//! Export and import of a workspace's disks (original:
//! `server/api/volumes.py`): `GET`/`PUT /workspaces/{id}/home` carry the
//! ext4 home volume verbatim, `GET`/`PUT .../root` the qcow2 overlay.
//! An import streams to a scratch file, is checked, and lands with one
//! atomic rename, so a refused or failed upload leaves the old disk alone.
//! (The original rebases an imported overlay onto the workspace's current
//! base image; that step is not implemented: an overlay is accepted only if
//! `qemu-img info` reports a qcow2 whose backing file is the workspace's
//! rootfs.)

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use msks_core::spec::VmStatus;
use msks_store::Workspace;
use msks_vmm::paths::{home_volume_path, overlay_path};
use serde_json::json;
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;

use crate::api::{ApiError, ApiResult, Shared, host_mismatch, workspace_or_404};
use crate::auth::Scoped;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Home,
    Root,
}

fn path_of(st: &crate::api::AppState, w: &Workspace, k: Kind) -> PathBuf {
    match k {
        Kind::Home => home_volume_path(&st.vmm.state_dir, &w.id),
        Kind::Root => overlay_path(&st.vmm.state_dir, &w.id),
    }
}

async fn guard(st: &crate::api::AppState, w: &Workspace, action: &str) -> ApiResult<()> {
    host_mismatch(st, w)?;
    if !["created", "stopped", "absent"].contains(&w.status.as_str()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "workspace {} is {}; stop it before {action}",
                w.id, w.status
            ),
        ));
    }
    let info = st.driver.info(&w.id).await?;
    if !matches!(info.status, VmStatus::Absent | VmStatus::Stopped) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "workspace {}'s VMM reports {}; stop it before {action}",
                w.id,
                format!("{:?}", info.status).to_lowercase()
            ),
        ));
    }
    Ok(())
}

async fn export(
    st: std::sync::Arc<crate::api::AppState>,
    scope: Scoped,
    r: String,
    k: Kind,
) -> ApiResult<Response> {
    let w = workspace_or_404(&st, r, scope.0).await?;
    guard(&st, &w, "exporting it").await?;
    let p = path_of(&st, &w, k);
    let f = tokio::fs::File::open(&p).await.map_err(|_| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            format!("workspace {} has no disk at {} yet", w.id, p.display()),
        )
    })?;
    let len = f.metadata().await.map(|m| m.len()).unwrap_or(0);
    let mut resp = Response::new(Body::from_stream(tokio_util::io::ReaderStream::new(f)));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp.headers_mut()
        .insert(header::CONTENT_LENGTH, len.into());
    Ok(resp)
}

pub async fn export_home(
    State(st): Shared,
    scope: Scoped,
    Path(r): Path<String>,
) -> ApiResult<Response> {
    export(st, scope, r, Kind::Home).await
}

pub async fn export_root(
    State(st): Shared,
    scope: Scoped,
    Path(r): Path<String>,
) -> ApiResult<Response> {
    export(st, scope, r, Kind::Root).await
}

const EXT4_MAGIC_OFFSET: usize = 1080;

fn check_ext4(head: &[u8], total: u64, home_floor_mib: u64) -> Result<(), String> {
    if total == 0 {
        return Err("the request body is empty; a home volume is an ext4 image".into());
    }
    if head.get(EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2) != Some(&[0x53, 0xEF]) {
        return Err(format!(
            "the request body is not an ext4 image (the ext4 magic at byte {EXT4_MAGIC_OFFSET} is missing)"
        ));
    }
    if total < home_floor_mib * 1024 * 1024 {
        return Err(format!(
            "the imported volume is {} MiB, below the {home_floor_mib} MiB home floor",
            total / (1024 * 1024)
        ));
    }
    Ok(())
}

async fn import(
    st: std::sync::Arc<crate::api::AppState>,
    scope: Scoped,
    r: String,
    req: Request,
    k: Kind,
) -> ApiResult<Response> {
    let w = workspace_or_404(&st, r, scope.0).await?;
    guard(&st, &w, "importing a disk").await?;
    let incoming: u64 = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if let Some(msg) = msks_images::storage::floor_refusal(
        &st.vmm.state_dir,
        st.vmm.storage_floor_mib,
        "importing a disk",
        incoming,
    ) {
        return Err(ApiError::new(StatusCode::INSUFFICIENT_STORAGE, msg));
    }
    let _g = st.catalog_lock.lock().await;
    let target = path_of(&st, &w, k);
    if let Some(p) = target.parent() {
        std::fs::create_dir_all(p).map_err(ApiError::internal)?;
    }
    let mut scratch = target.as_os_str().to_owned();
    scratch.push(".import-tmp");
    let scratch = PathBuf::from(scratch);
    let result = async {
        let mut f = tokio::fs::File::create(&scratch)
            .await
            .map_err(ApiError::internal)?;
        let mut body = req.into_body();
        let (mut total, mut head) = (0u64, Vec::new());
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
            if let Ok(d) = frame.into_data() {
                if head.len() < 2048 {
                    head.extend_from_slice(&d[..d.len().min(2048 - head.len())]);
                }
                total += d.len() as u64;
                f.write_all(&d).await.map_err(ApiError::internal)?;
            }
        }
        f.flush().await.map_err(ApiError::internal)?;
        drop(f);
        let bad = |m: String| ApiError::new(StatusCode::BAD_REQUEST, m);
        match k {
            Kind::Home => {
                check_ext4(&head, total, crate::api::HOME_MIB_FLOOR as u64).map_err(bad)?
            }
            Kind::Root => {
                if head.get(..4) != Some(b"QFI\xfb") {
                    return Err(bad(
                        "the request body is not a qcow2 image (the QFI magic is missing)".into(),
                    ));
                }
                let out = tokio::process::Command::new(&st.vmm.qemu_img)
                    .args(["info", "--output=json"])
                    .arg(&scratch)
                    .output()
                    .await
                    .map_err(ApiError::internal)?;
                let v: serde_json::Value =
                    serde_json::from_slice(&out.stdout).map_err(|e| bad(e.to_string()))?;
                if v["format"] != "qcow2" {
                    return Err(bad("qemu-img does not read the body as qcow2".into()));
                }
                let backing = v["full-backing-filename"]
                    .as_str()
                    .or(v["backing-filename"].as_str());
                if backing != Some(w.rootfs.as_str()) {
                    return Err(bad(format!(
                        "the overlay's backing file ({}) is not this workspace's rootfs ({})",
                        backing.unwrap_or("none"),
                        w.rootfs
                    )));
                }
            }
        }
        tokio::fs::rename(&scratch, &target)
            .await
            .map_err(ApiError::internal)?;
        Ok(total)
    }
    .await;
    match result {
        Ok(total) => Ok(axum::Json(json!({"id": w.id, "bytes": total})).into_response()),
        Err(e) => {
            let _ = tokio::fs::remove_file(&scratch).await;
            Err(e)
        }
    }
}

pub async fn import_home(
    State(st): Shared,
    scope: Scoped,
    Path(r): Path<String>,
    req: Request,
) -> ApiResult<Response> {
    import(st, scope, r, req, Kind::Home).await
}

pub async fn import_root(
    State(st): Shared,
    scope: Scoped,
    Path(r): Path<String>,
    req: Request,
) -> ApiResult<Response> {
    import(st, scope, r, req, Kind::Root).await
}

//! The clone route (original: `server/api/clone.py`): a stopped workspace
//! copied into a new one. Both disks copy (reflink where the filesystem
//! allows, sparse copy otherwise); the create-time config rides the new row;
//! the id and the egress slice are minted fresh.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use msks_core::spec::VmStatus;
use msks_store::NewWorkspace;
use msks_vmm::paths::{home_volume_path, overlay_path};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path as FsPath;

use crate::api::{ApiError, ApiResult, Shared, db, host_mismatch, workspace_or_404, ws_json};
use crate::auth::{Caller, Scoped};

#[derive(Deserialize)]
pub struct CloneBody {
    name: String,
    #[serde(default)]
    copy_allowlist: bool,
}

/// One artifact's full-fork copy: reflink when possible, sparse otherwise,
/// built under a scratch name and landed with one atomic rename. A target
/// that exists is debris, never data to adopt; a missing source is named.
pub fn clone_file(src: &FsPath, dst: &FsPath) -> Result<(), String> {
    if dst.exists() {
        return Err(format!(
            "artifact for the clone already exists: {}; remove it (or restore the workspace row) first",
            dst.display()
        ));
    }
    if !src.is_file() {
        return Err(format!(
            "cannot clone {}: the file is missing; a start of the source would rebuild it blank",
            src.display()
        ));
    }
    if let Some(p) = dst.parent() {
        std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let mut scratch = dst.as_os_str().to_owned();
    scratch.push(".clone-tmp");
    let scratch = std::path::PathBuf::from(scratch);
    let out = std::process::Command::new("cp")
        .args(["--reflink=auto", "--sparse=always"])
        .arg(src)
        .arg(&scratch)
        .output()
        .map_err(|e| format!("cp: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&scratch);
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    std::fs::rename(&scratch, dst).map_err(|e| {
        let _ = std::fs::remove_file(&scratch);
        e.to_string()
    })
}

/// The source's public key with its `msks-client:` comment rewritten.
fn reannotated(line: &Option<String>, name: &str) -> Option<String> {
    let line = line.as_ref()?;
    match crate::api::normalize_public_key(line) {
        Ok((algo, body)) => Some(format!("{algo} {body} msks-client:{name}")),
        Err(_) => Some(line.clone()),
    }
}

pub async fn clone_workspace(
    State(st): Shared,
    caller: Caller,
    scope: Scoped,
    Path(r): Path<String>,
    Json(b): Json<CloneBody>,
) -> ApiResult<Response> {
    if !crate::api::valid_label(&b.name) {
        return Err(ApiError::validation(
            "name",
            "String should match pattern '^[a-z0-9][a-z0-9-]*$'",
        ));
    }
    let src = workspace_or_404(&st, r, scope.0).await?;
    host_mismatch(&st, &src)?;
    if !["created", "stopped", "absent"].contains(&src.status.as_str()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "workspace {} is {}; stop it before cloning it",
                src.id, src.status
            ),
        ));
    }
    let _g = st.catalog_lock.lock().await;
    let (name, owner) = (b.name.clone(), caller.0);
    if db(&st, move |s| s.create_ref_blocked(&name, owner)).await? {
        return Err(ApiError::new(StatusCode::CONFLICT, "workspace exists"));
    }
    let info = st.driver.info(&src.id).await?;
    if !matches!(info.status, VmStatus::Absent | VmStatus::Stopped) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "workspace {}'s VMM reports {}; stop it before cloning it",
                src.id,
                format!("{:?}", info.status).to_lowercase()
            ),
        ));
    }
    let sd = st.vmm.state_dir.clone();
    let id = {
        let s = st.store.clone();
        tokio::task::spawn_blocking(move || s.mint_workspace_id())
            .await
            .map_err(ApiError::internal)??
    };
    let pairs = [
        (overlay_path(&sd, &src.id), overlay_path(&sd, &id)),
        (home_volume_path(&sd, &src.id), home_volume_path(&sd, &id)),
    ];
    let cost: u64 = pairs
        .iter()
        .map(|(s, _)| msks_images::storage::file_cost(s))
        .sum();
    if let Some(msg) = msks_images::storage::floor_refusal(
        &sd,
        st.vmm.storage_floor_mib,
        "cloning a workspace",
        cost,
    ) {
        return Err(ApiError::new(StatusCode::INSUFFICIENT_STORAGE, msg));
    }
    let copied = {
        let pairs = pairs.clone();
        tokio::task::spawn_blocking(move || {
            let mut done = Vec::new();
            for (s, d) in &pairs {
                if let Err(e) = clone_file(s, d) {
                    for d in &done {
                        let _ = std::fs::remove_file(d);
                    }
                    return Err(e);
                }
                done.push(d.clone());
            }
            Ok(())
        })
        .await
        .map_err(ApiError::internal)?
    };
    if let Err(e) = copied {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("the clone's disk copy failed: {e}"),
        ));
    }
    let row = NewWorkspace {
        id: id.clone(),
        owner_uid: caller.0,
        name: Some(b.name.clone()),
        kernel: src.kernel.clone(),
        initrd: src.initrd.clone(),
        rootfs: src.rootfs.clone(),
        cmdline: src.cmdline.clone(),
        cpus: src.cpus,
        mem_mib: src.mem_mib,
        image_hash: src.image_hash.clone(),
        host: Some(st.host_name.clone()),
        root_mib: src.root_mib,
        home_mib: src.home_mib,
        egress: src.egress,
        egress_mode: src.egress_mode.clone(),
        secret_coverage: src.secret_coverage.clone(),
        egress_allowlist: if b.copy_allowlist {
            src.egress_allowlist.clone()
        } else {
            Vec::new()
        },
        user_data: src.user_data.clone(),
        ssh_pubkey: reannotated(&src.ssh_pubkey, &b.name),
        login_user: src.login_user.clone(),
        timezone: src.timezone.clone(),
        mounts: match &src.mounts {
            Value::Null => None,
            m => Some(m.clone()),
        },
    };
    match db(&st, move |s| s.create_workspace(&row)).await {
        Ok(w) => {
            st.hub.publish(
                "workspace.created",
                json!({"id": w.id, "name": w.name}),
                Some(w.owner_uid),
            );
            Ok((StatusCode::CREATED, Json(ws_json(&st, &w))).into_response())
        }
        Err(e) => {
            for (_, d) in &pairs {
                let _ = std::fs::remove_file(d);
            }
            Err(e)
        }
    }
}

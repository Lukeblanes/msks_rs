//! The resize route (original: `server/api/volumes.py::resize_workspace`):
//! a stopped workspace's disk sizes and topology. The home volume grows or
//! shrinks (e2fsck + resize2fs), the root overlay only grows (qemu-img), and
//! cpus/memory become row facts the next boot reads.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Json, response::Response};
use msks_core::spec::VmStatus;
use msks_vmm::paths::{home_volume_path, overlay_path};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path as FsPath;

use crate::api::{
    ApiError, ApiResult, HOME_MIB_FLOOR, Shared, check_range, db, host_mismatch, workspace_or_404,
    ws_json,
};
use crate::auth::Scoped;

const MIB: u64 = 1024 * 1024;

#[derive(Deserialize)]
pub struct ResizeBody {
    root_mib: Option<i64>,
    home_mib: Option<i64>,
    cpus: Option<i64>,
    mem_mib: Option<i64>,
}

fn run_tool(argv: &[&str], what: &str) -> Result<String, String> {
    let out = std::process::Command::new(argv[0])
        .args(&argv[1..])
        .output()
        .map_err(|e| format!("{what}: {}: {e}", argv[0]))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{what} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// (virtual size in bytes, format) of an image, from `qemu-img info`.
fn base_info(qemu_img: &str, p: &FsPath) -> Result<(u64, String), String> {
    let out = run_tool(
        &[
            qemu_img,
            "info",
            "--output=json",
            p.to_str().unwrap_or_default(),
        ],
        "qemu-img info",
    )?;
    let v: Value = serde_json::from_str(&out).map_err(|e| e.to_string())?;
    Ok((
        v["virtual-size"].as_u64().unwrap_or(0),
        v["format"].as_str().unwrap_or("?").to_string(),
    ))
}

pub async fn resize_workspace(
    State(st): Shared,
    scope: Scoped,
    Path(r): Path<String>,
    Json(b): Json<ResizeBody>,
) -> ApiResult<Response> {
    use axum::response::IntoResponse;
    let opt = |loc: &str, v: Option<i64>, lo: i64, hi: i64| -> ApiResult<Option<i64>> {
        v.map(|v| check_range(loc, Some(v), lo, hi, 0)).transpose()
    };
    let root = opt("root_mib", b.root_mib, 256, 65536)?;
    let home = opt("home_mib", b.home_mib, HOME_MIB_FLOOR, 65536)?;
    let cpus = opt("cpus", b.cpus, 1, 64)?;
    let mem = opt("mem_mib", b.mem_mib, 64, 1 << 15)?;
    let w = workspace_or_404(&st, r, scope.0).await?;
    host_mismatch(&st, &w)?;
    if root.is_none() && home.is_none() && cpus.is_none() && mem.is_none() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "nothing to resize: name root_mib, home_mib, cpus, mem_mib, or any mix",
        ));
    }
    let _g = st.catalog_lock.lock().await;
    // Re-read under the lock: a start landing in between must win.
    let w = workspace_or_404(&st, w.id.clone(), scope.0).await?;
    if !["created", "stopped", "absent"].contains(&w.status.as_str()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "workspace {} is {}; stop it before resizing it",
                w.id, w.status
            ),
        ));
    }
    let info = st.driver.info(&w.id).await?;
    if !matches!(info.status, VmStatus::Absent | VmStatus::Stopped) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "workspace {}'s VMM reports {}; stop it before resizing it",
                w.id,
                format!("{:?}", info.status).to_lowercase()
            ),
        ));
    }
    let sd = st.vmm.state_dir.clone();
    let (home_p, overlay_p) = (home_volume_path(&sd, &w.id), overlay_path(&sd, &w.id));
    let (vmm, id) = (st.vmm.clone(), w.id.clone());
    let (cur_root, cur_home, cur_cpus, cur_mem) = (w.root_mib, w.home_mib, w.cpus, w.mem_mib);
    let moved = tokio::task::spawn_blocking(move || -> Result<Vec<String>, ApiError> {
        let mut moved = Vec::new();
        let unavailable = |m: String| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, m);
        if let Some(r) = root {
            let r = r as u64;
            if overlay_p.is_file() {
                let (virt, fmt) = base_info(&vmm.qemu_img, &overlay_p).map_err(unavailable)?;
                if fmt != "qcow2" || virt == 0 {
                    return Err(unavailable(format!(
                        "the root overlay for {id} is not a readable qcow2 image (qemu-img \
                         reports {fmt}, {virt} bytes) — restore it with msks rm and a fresh \
                         create, or a factory reset"
                    )));
                }
                let ceiling = virt / MIB;
                if r < ceiling {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        format!(
                            "the root overlay only grows; this one is {ceiling} MiB and the \
                             request asked for {r} MiB — msks rm and a fresh create, or factory \
                             reset, reclaim a root instead"
                        ),
                    ));
                }
                if r > ceiling {
                    run_tool(
                        &[
                            &vmm.qemu_img,
                            "resize",
                            overlay_p.to_str().unwrap_or_default(),
                            &format!("{r}M"),
                        ],
                        "qemu-img resize on the root overlay",
                    )
                    .map_err(unavailable)?;
                    moved.push(format!("root grew to {r} MiB"));
                }
            } else if r != cur_root {
                moved.push(format!("root grew to {r} MiB"));
            }
        }
        if let Some(h) = home {
            let h = h as u64;
            if home_p.is_file() {
                let size = std::fs::metadata(&home_p).map(|m| m.len()).unwrap_or(0);
                if size != h * MIB {
                    let hp = home_p.to_str().unwrap_or_default();
                    // e2fsck exits 1 when it fixed something: still fine.
                    let chk = std::process::Command::new(&vmm.e2fsck)
                        .args(["-fy", hp])
                        .output()
                        .map_err(|e| unavailable(format!("e2fsck: {e}")))?;
                    if chk.status.code().is_none_or(|c| c > 1) {
                        return Err(unavailable(format!(
                            "e2fsck on the home volume failed: {}",
                            String::from_utf8_lossy(&chk.stdout).trim()
                        )));
                    }
                    let grow = h * MIB > size;
                    if grow {
                        let f = std::fs::OpenOptions::new()
                            .write(true)
                            .open(&home_p)
                            .map_err(|e| unavailable(e.to_string()))?;
                        f.set_len(h * MIB).map_err(|e| unavailable(e.to_string()))?;
                        run_tool(&[&vmm.resize2fs, hp], "resize2fs (grow) on the home volume")
                            .map_err(unavailable)?;
                    } else {
                        run_tool(
                            &[&vmm.resize2fs, hp, &format!("{h}M")],
                            "resize2fs (shrink) on the home volume",
                        )
                        .map_err(|m| {
                            ApiError::new(
                                StatusCode::CONFLICT,
                                format!(
                                    "the shrink refused: {m}; free data in the workspace's /home \
                                     (or shrink less) and retry"
                                ),
                            )
                        })?;
                        let f = std::fs::OpenOptions::new()
                            .write(true)
                            .open(&home_p)
                            .map_err(|e| unavailable(e.to_string()))?;
                        f.set_len(h * MIB).map_err(|e| unavailable(e.to_string()))?;
                    }
                    moved.push(format!(
                        "home {} to {h} MiB",
                        if grow { "grew" } else { "shrank" }
                    ));
                }
            } else if h != cur_home {
                moved.push(format!("home to {h} MiB (fresh)"));
            }
        }
        if let Some(c) = cpus
            && c as u32 != cur_cpus
        {
            moved.push(format!("cpus set to {c}"));
        }
        if let Some(m) = mem
            && m as u64 != cur_mem
        {
            moved.push(format!("mem set to {m} MiB"));
        }
        Ok(moved)
    })
    .await
    .map_err(ApiError::internal)??;
    let (id, ru, hu) = (w.id.clone(), root.map(|v| v as u64), home.map(|v| v as u64));
    db(&st, move |s| s.set_sizes(&id, ru, hu)).await?;
    let (id, cu, mu) = (w.id.clone(), cpus.map(|v| v as u32), mem.map(|v| v as u64));
    db(&st, move |s| s.set_topology(&id, cu, mu)).await?;
    let updated = workspace_or_404(&st, w.id.clone(), scope.0).await?;
    st.hub
        .publish("workspace.resized", json!({"id": w.id}), Some(w.owner_uid));
    let mut v = ws_json(&st, &updated);
    v["changes"] = json!(moved);
    Ok(Json(v).into_response())
}

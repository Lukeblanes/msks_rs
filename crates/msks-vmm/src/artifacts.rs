//! Per-workspace persistent artifacts: the qcow2 root overlay over the
//! base image and the sparse ext4 home volume (original: `msks.persist`).

use msks_core::settings::VmmSettings;
use msks_core::spec::VmSpec;
use msks_core::{MicrovmError, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::Command;

use crate::paths::{self, HOME_VOLUME_LABEL};

const MIB: u64 = 1024 * 1024;

/// Run one host tool; a failure becomes a named operator error.
pub async fn run_tool(argv: &[String], what: &str) -> Result<Vec<u8>> {
    let out = Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                MicrovmError::failed(format!("{what}: tool not found: {}", argv[0]))
            } else {
                MicrovmError::failed(format!("{what}: {e}"))
            }
        })?;
    if !out.status.success() {
        let mut detail = out.stdout.clone();
        detail.extend_from_slice(&out.stderr);
        let detail: String = String::from_utf8_lossy(&detail)
            .trim()
            .chars()
            .take(400)
            .collect();
        return Err(MicrovmError::failed(format!(
            "{what} failed ({}): {detail}",
            out.status.code().unwrap_or(-1)
        )));
    }
    Ok(out.stdout)
}

fn tmp_sibling(target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    target.with_file_name(format!(".{name}.tmp{}", std::process::id()))
}

/// The base image's virtual size and format, from `qemu-img info`.
pub async fn base_info(base: &Path, qemu_img: &str) -> Result<(u64, String)> {
    let argv = [
        qemu_img.to_string(),
        "info".into(),
        "--output=json".into(),
        base.to_string_lossy().into_owned(),
    ];
    let out = run_tool(&argv, "qemu-img info on the base image").await?;
    let v: serde_json::Value = serde_json::from_slice(&out).map_err(|e| {
        MicrovmError::failed(format!(
            "qemu-img info returned bad JSON for {}: {e}",
            base.display()
        ))
    })?;
    let size = v["virtual-size"].as_u64().ok_or_else(|| {
        MicrovmError::failed(format!(
            "qemu-img info returned no virtual-size for {}",
            base.display()
        ))
    })?;
    let format = v["format"].as_str().unwrap_or("raw").to_string();
    Ok((size, format))
}

/// One qcow2 overlay over the base. Never smaller than the base.
pub async fn create_overlay(spec: &VmSpec, settings: &VmmSettings, overlay: &Path) -> Result<()> {
    if !spec.rootfs.is_file() {
        return Err(MicrovmError::failed(format!(
            "base image for the overlay not found: {}",
            spec.rootfs.display()
        )));
    }
    let (size, fmt) = base_info(&spec.rootfs, &settings.qemu_img).await?;
    if let Some(parent) = overlay.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let scratch = tmp_sibling(overlay);
    let argv = [
        settings.qemu_img.clone(),
        "create".into(),
        "-f".into(),
        "qcow2".into(),
        "-F".into(),
        fmt,
        "-b".into(),
        spec.rootfs.to_string_lossy().into_owned(),
        scratch.to_string_lossy().into_owned(),
        (spec.root_mib * MIB).max(size).to_string(),
    ];
    let r = run_tool(&argv, "qemu-img create of the root overlay").await;
    install(r, &scratch, overlay).await
}

/// One sparse, labeled ext4 volume.
pub async fn create_home_volume(
    target: &Path,
    spec: &VmSpec,
    settings: &VmmSettings,
) -> Result<()> {
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let scratch = tmp_sibling(target);
    let f = std::fs::File::create(&scratch)?;
    f.set_len(spec.home_mib * MIB)?;
    drop(f);
    let argv = [
        settings.mkfs_ext4.clone(),
        "-q".into(),
        "-F".into(),
        // One inode per 8 KiB: homes hold whole user trees (original #1428).
        "-i".into(),
        "8192".into(),
        "-L".into(),
        HOME_VOLUME_LABEL.into(),
        scratch.to_string_lossy().into_owned(),
    ];
    let r = run_tool(&argv, "mkfs on the home volume").await.map(|_| ());
    install(r.map(|_| Vec::new()), &scratch, target).await
}

async fn install(result: Result<Vec<u8>>, scratch: &Path, target: &Path) -> Result<()> {
    match result {
        Ok(_) => tokio::fs::rename(scratch, target).await.map_err(|e| {
            MicrovmError::failed(format!("could not install {}: {e}", target.display()))
        }),
        Err(e) => {
            let _ = tokio::fs::remove_file(scratch).await;
            Err(e)
        }
    }
}

/// Create whatever artifact is missing (idempotent; heals a boot).
pub async fn ensure_artifacts(spec: &VmSpec, settings: &VmmSettings) -> Result<()> {
    let id = &spec.workspace_id;
    let overlay = paths::overlay_path(&settings.state_dir, id);
    if !overlay.is_file() {
        create_overlay(spec, settings, &overlay).await?;
    }
    let home = paths::home_volume_path(&settings.state_dir, id);
    if !home.is_file() {
        create_home_volume(&home, spec, settings).await?;
    }
    crate::seed::ensure_seed(spec, settings, "").await?;
    Ok(())
}

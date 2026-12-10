//! State-disk capacity reporting (original: `msks.storage`): the budget
//! (`statvfs`), per-workspace cost and image cost, all in disk blocks.

use crate::ImageRecord;
use serde_json::{Value, json};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub const MIB: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct Usage {
    pub total: u64,
    pub used: u64,
    pub free: u64,
}

pub fn state_usage(dir: &Path) -> Option<Usage> {
    use std::ffi::CString;
    let c = CString::new(dir.to_str()?).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid NUL-terminated path and out-parameter.
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    let fr = s.f_frsize as u64;
    Some(Usage {
        total: s.f_blocks as u64 * fr,
        used: (s.f_blocks as u64 - s.f_bfree as u64) * fr,
        free: s.f_bavail as u64 * fr,
    })
}

pub fn pressure_for(u: Option<Usage>, warn_pct: u64, floor_mib: u64) -> &'static str {
    match u {
        None => "unknown",
        Some(u) if u.total == 0 => "unknown",
        Some(u) if u.free < floor_mib * MIB => "critical",
        Some(u) if u.used * 100 >= u.total * warn_pct => "warn",
        _ => "ok",
    }
}

/// The named refusal when a write cannot fit (floor + incoming bytes).
pub fn floor_refusal(
    state_dir: &Path,
    floor_mib: u64,
    action: &str,
    incoming: u64,
) -> Option<String> {
    let u = state_usage(state_dir)?;
    let need = floor_mib * MIB + incoming;
    if u.free >= need {
        return None;
    }
    let why = if incoming == 0 {
        format!("the MSKSD_STORAGE_FLOOR_MIB floor ({floor_mib} MiB)")
    } else {
        format!(
            "the MSKSD_STORAGE_FLOOR_MIB floor ({floor_mib} MiB) plus {} MiB of incoming bytes",
            incoming / MIB
        )
    };
    Some(format!(
        "the state disk has {} MiB free, below the {} MiB this write needs ({why}); reclaim space \
         (msks storage names the consumers; msks rm and msks image rm remove them) or lower the \
         floor if you accept less headroom before {action}",
        u.free / MIB,
        need / MIB
    ))
}

pub fn file_cost(p: &Path) -> u64 {
    std::fs::symlink_metadata(p)
        .map(|m| m.blocks() * 512)
        .unwrap_or(0)
}

pub fn tree_cost(root: &Path) -> u64 {
    if !root.is_dir() {
        return file_cost(root);
    }
    let mut total = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            total += file_cost(&e.path());
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                stack.push(e.path());
            }
        }
    }
    total
}

pub struct WsRow {
    pub id: String,
    pub name: String,
    pub root_mib: i64,
    pub home_mib: i64,
}

pub fn image_cost(state_dir: &Path, hash: &str) -> u64 {
    let d = state_dir.join("images");
    tree_cost(&d.join(hash)) + file_cost(&d.join(format!("archive-{hash}.tar")))
}

pub fn storage_report(
    state_dir: &Path,
    warn_pct: u64,
    floor_mib: u64,
    rows: &[WsRow],
    images: &[ImageRecord],
) -> Value {
    let u = state_usage(state_dir);
    let ws: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.id, "name": r.name, "root_mib": r.root_mib, "home_mib": r.home_mib,
                "root_bytes": tree_cost(&state_dir.join("vms").join(&r.id)),
                "home_bytes": file_cost(&state_dir.join("volumes").join(format!("{}.ext4", r.id))),
            })
        })
        .collect();
    let imgs: Vec<Value> = images
        .iter()
        .map(|i| {
            json!({"hash": i.hash, "name": i.name, "version": i.version,
                   "imported": crate::iso_imported(i), "bytes": image_cost(state_dir, &i.hash)})
        })
        .collect();
    let (t, us, f) = u.map(|u| (u.total, u.used, u.free)).unwrap_or((0, 0, 0));
    json!({
        "state": {"total": t, "used": us, "free": f, "pressure": pressure_for(u, warn_pct, floor_mib),
                  "floor_mib": floor_mib, "warn_pct": warn_pct},
        "workspaces": ws,
        "images": imgs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pressure_levels() {
        let u = |free, used| {
            Some(Usage {
                total: 1000 * MIB,
                used: used * MIB,
                free: free * MIB,
            })
        };
        assert_eq!(pressure_for(None, 90, 512), "unknown");
        assert_eq!(pressure_for(u(100, 900), 90, 512), "critical");
        assert_eq!(pressure_for(u(600, 900), 90, 512), "warn");
        assert_eq!(pressure_for(u(800, 200), 90, 512), "ok");
    }

    #[test]
    fn costs_count_blocks_and_refusal_names_the_floor() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("sparse");
        let h = std::fs::File::create(&f).unwrap();
        h.set_len(1 << 30).unwrap();
        assert!(file_cost(&f) < MIB, "a sparse file costs no holes");
        assert_eq!(file_cost(&d.path().join("missing")), 0);
        assert!(state_usage(d.path()).is_some());
        let msg = floor_refusal(d.path(), u64::MAX / MIB / 2, "creating workspaces", 0).unwrap();
        assert!(msg.contains("MSKSD_STORAGE_FLOOR_MIB"), "{msg}");
        assert!(floor_refusal(d.path(), 0, "x", 0).is_none());
    }
}

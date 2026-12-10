//! The `vm.create` body (original: `msks.microvm.local.config`, v52 schema).

use msks_core::spec::VmSpec;
use serde_json::{Value, json};
use std::path::Path;

use crate::paths;

const MIB: u64 = 1024 * 1024;

/// Net device an attachment contributes (phase 4).
#[derive(Debug, Clone)]
pub struct NetAttachment {
    pub tap: String,
    pub mac: String,
}

/// One vhost-user-fs device (phase 5).
#[derive(Debug, Clone)]
pub struct FsDevice {
    pub tag: String,
    pub socket: String,
}

/// The persistent disks: root overlay first, home volume second, seed
/// third when its file exists. Position makes the root device.
pub fn disk_entries(state_dir: &Path, id: &str) -> Vec<Value> {
    let mut disks = vec![
        json!({
            "path": paths::overlay_path(state_dir, id),
            "readonly": false,
            "image_type": "Qcow2",
            "backing_files": true,
        }),
        json!({
            "path": paths::home_volume_path(state_dir, id),
            "readonly": false,
            "image_type": "Raw",
        }),
    ];
    let seed = paths::seed_path(state_dir, id);
    if seed.is_file() {
        disks.push(json!({"path": seed, "readonly": true, "image_type": "Raw"}));
    }
    disks
}

pub fn vm_config(
    spec: &VmSpec,
    disks: Vec<Value>,
    console_socket: Option<&Path>,
    net: Option<&NetAttachment>,
    fs: &[FsDevice],
    nested: bool,
) -> Value {
    let mut payload = json!({"kernel": spec.kernel, "cmdline": spec.cmdline});
    if let Some(initrd) = &spec.initrd {
        payload["initramfs"] = json!(initrd);
    }
    let mut cpus = json!({"boot_vcpus": spec.cpus, "max_vcpus": spec.cpus});
    if nested {
        cpus["nested"] = json!(true);
    }
    let mut memory = json!({"size": spec.mem_mib * MIB});
    if !fs.is_empty() {
        memory["shared"] = json!(true);
    }
    let serial = match console_socket {
        Some(p) => json!({"mode": "Socket", "socket": p}),
        None => json!({"mode": "Off"}),
    };
    let mut vm = json!({
        "cpus": cpus,
        "memory": memory,
        "payload": payload,
        "disks": disks,
        "serial": serial,
        "console": {"mode": "Off"},
    });
    if let Some(n) = net {
        vm["net"] = json!([{"tap": n.tap, "mac": n.mac}]);
    }
    if !fs.is_empty() {
        vm["fs"] = fs
            .iter()
            .map(|f| json!({"tag": f.tag, "socket": f.socket, "num_queues": 1, "queue_size": 1024}))
            .collect();
    }
    vm
}

/// Map a cloud-hypervisor `state` string to a driver status.
pub fn map_ch_state(state: Option<&str>) -> msks_core::spec::VmStatus {
    use msks_core::spec::VmStatus::*;
    match state {
        Some("Created") => Starting,
        Some("Running") => Running,
        Some("Paused") => Paused,
        Some("Shutdown") => Stopped,
        _ => Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn spec() -> VmSpec {
        let mut s = VmSpec::new("w1", PathBuf::from("/k"), PathBuf::from("/r"));
        s.cmdline = "console=ttyS0 root=/dev/vda rw".into();
        s.cpus = 2;
        s.mem_mib = 512;
        s
    }

    #[test]
    fn baseline_payload_shape() {
        let v = vm_config(&spec(), vec![], None, None, &[], false);
        assert_eq!(v["cpus"], json!({"boot_vcpus": 2, "max_vcpus": 2}));
        assert_eq!(v["memory"], json!({"size": 512 * 1024 * 1024}));
        assert_eq!(
            v["payload"],
            json!({"kernel": "/k", "cmdline": "console=ttyS0 root=/dev/vda rw"})
        );
        assert_eq!(v["serial"], json!({"mode": "Off"}));
        assert!(v.get("net").is_none() && v.get("fs").is_none());
    }

    #[test]
    fn optional_blocks_appear_when_asked() {
        let mut s = spec();
        s.initrd = Some(PathBuf::from("/i"));
        let net = NetAttachment {
            tap: "t0".into(),
            mac: "aa:bb".into(),
        };
        let fs = [FsDevice {
            tag: "share0".into(),
            socket: "/s".into(),
        }];
        let v = vm_config(
            &s,
            vec![],
            Some(Path::new("/c.sock")),
            Some(&net),
            &fs,
            true,
        );
        assert_eq!(v["payload"]["initramfs"], "/i");
        assert_eq!(v["cpus"]["nested"], true);
        assert_eq!(v["memory"]["shared"], true);
        assert_eq!(v["serial"], json!({"mode": "Socket", "socket": "/c.sock"}));
        assert_eq!(v["net"], json!([{"tap": "t0", "mac": "aa:bb"}]));
        assert_eq!(v["fs"][0]["tag"], "share0");
    }

    #[test]
    fn disks_are_root_then_home() {
        let d = tempfile::tempdir().unwrap();
        let disks = disk_entries(d.path(), "w1");
        assert_eq!(disks.len(), 2);
        assert_eq!(disks[0]["image_type"], "Qcow2");
        assert_eq!(disks[0]["backing_files"], true);
        assert_eq!(disks[1]["image_type"], "Raw");
    }

    #[test]
    fn state_mapping() {
        use msks_core::spec::VmStatus::*;
        assert_eq!(map_ch_state(Some("Created")), Starting);
        assert_eq!(map_ch_state(Some("Shutdown")), Stopped);
        assert_eq!(map_ch_state(None), Unknown);
        assert_eq!(map_ch_state(Some("weird")), Unknown);
    }
}

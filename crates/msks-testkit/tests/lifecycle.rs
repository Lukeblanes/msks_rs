//! End-to-end lifecycle of the local driver against `fake-ch` with the
//! real `qemu-img` and `mkfs.ext4` (no KVM needed).

use msks_core::settings::VmmSettings;
use msks_core::spec::{VmSpec, VmStatus};
use msks_vmm::LocalCloudHypervisor;
use msks_vmm::paths;
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Fixture {
    _dir: tempfile::TempDir,
    driver: LocalCloudHypervisor,
    spec: VmSpec,
}

fn fixture(ch_binary: &str) -> Fixture {
    let dir = tempfile::Builder::new()
        .prefix("m")
        .tempdir_in("/tmp")
        .unwrap();
    let state = dir.path().join("st");
    let base = dir.path().join("base.img");
    let st = std::process::Command::new("qemu-img")
        .args(["create", "-f", "raw"])
        .arg(&base)
        .arg("8M")
        .status()
        .expect("qemu-img needed for these tests");
    assert!(st.success());
    let kernel = dir.path().join("vmlinux");
    std::fs::write(&kernel, b"k").unwrap();
    let s = VmmSettings {
        state_dir: state,
        cloud_hypervisor: ch_binary.to_string(),
        socket_wait_timeout_s: 5.0,
        shutdown_timeout_s: 10.0,
        console_wait_timeout_s: 3.0,
        ..Default::default()
    };
    let mut spec = VmSpec::new("ws1", kernel, base);
    spec.root_mib = 16;
    spec.home_mib = 8;
    Fixture {
        driver: LocalCloudHypervisor::new(s),
        spec,
        _dir: dir,
    }
}

fn fake() -> &'static str {
    env!("CARGO_BIN_EXE_fake-ch")
}

#[tokio::test]
async fn create_start_console_stop() {
    let fx = fixture(fake());
    let id = "ws1";
    assert_eq!(fx.driver.info(id).await.unwrap().status, VmStatus::Absent);

    fx.driver.prepare(&fx.spec).await.unwrap();
    let st = &fx.driver.settings().state_dir;
    assert!(paths::overlay_path(st, id).is_file());
    assert!(paths::home_volume_path(st, id).is_file());
    assert_eq!(fx.driver.info(id).await.unwrap().status, VmStatus::Stopped);

    fx.driver.launch(&fx.spec).await.unwrap();
    let info = fx.driver.info(id).await.unwrap();
    assert_eq!(info.status, VmStatus::Running);
    assert!(info.pid.is_some());
    assert!(
        fx.driver.launch(&fx.spec).await.is_err(),
        "second launch must refuse"
    );

    let mut con = fx.driver.console(id).await.unwrap();
    let mut buf = [0u8; 64];
    let n = con.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("login:"));
    con.write_all(b"hi").await.unwrap();
    let n = con.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hi");
    drop(con);

    fx.driver.shutdown(id, None).await.unwrap();
    assert_eq!(fx.driver.info(id).await.unwrap().status, VmStatus::Stopped);
    assert!(!paths::api_socket(st, id).exists());
    // Stopping a stopped VM is success.
    fx.driver.shutdown(id, None).await.unwrap();
    // And it can start again.
    fx.driver.launch(&fx.spec).await.unwrap();
    fx.driver.kill(id).await.unwrap();
    assert_eq!(fx.driver.info(id).await.unwrap().status, VmStatus::Stopped);
}

#[tokio::test]
async fn overlay_is_backed_by_base_and_home_is_ext4() {
    let fx = fixture(fake());
    fx.driver.prepare(&fx.spec).await.unwrap();
    let st = &fx.driver.settings().state_dir;
    let out = std::process::Command::new("qemu-img")
        .args(["info", "--output=json"])
        .arg(paths::overlay_path(st, "ws1"))
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["format"], "qcow2");
    assert_eq!(v["virtual-size"], 16 * 1024 * 1024);
    assert!(
        v["backing-filename"]
            .as_str()
            .unwrap()
            .ends_with("base.img")
    );
    // ext4 magic at offset 1080.
    let home = std::fs::read(paths::home_volume_path(st, "ws1")).unwrap();
    assert_eq!(&home[1080..1082], &[0x53, 0xef]);
}

#[tokio::test]
async fn stuck_guest_times_out_and_kill_still_works() {
    let fx = fixture(fake());
    let vm = paths::vm_dir(&fx.driver.settings().state_dir, "ws1");
    std::fs::create_dir_all(&vm).unwrap();
    std::fs::write(vm.join("ignore-power"), b"").unwrap();
    fx.driver.launch(&fx.spec).await.unwrap();
    let err = fx.driver.shutdown("ws1", Some(0.6)).await.unwrap_err();
    assert!(
        matches!(err, msks_core::MicrovmError::Timeout(_)),
        "{err:?}"
    );
    fx.driver.kill("ws1").await.unwrap();
    assert_eq!(
        fx.driver.info("ws1").await.unwrap().status,
        VmStatus::Stopped
    );
}

#[tokio::test]
async fn missing_binary_and_missing_base_have_named_errors() {
    let fx = fixture("/nonexistent/cloud-hypervisor");
    let err = fx.driver.launch(&fx.spec).await.unwrap_err().to_string();
    assert!(err.contains("binary not found"), "{err}");

    let mut spec = fx.spec.clone();
    spec.rootfs = Path::new("/nope/base.img").to_path_buf();
    spec.workspace_id = "ws2".into();
    let err = fx.driver.prepare(&spec).await.unwrap_err().to_string();
    assert!(err.contains("base image"), "{err}");
}

#[tokio::test]
async fn cleanup_removes_everything_and_reset_keeps_home() {
    let fx = fixture(fake());
    fx.driver.launch(&fx.spec).await.unwrap();
    assert!(
        fx.driver.reset("ws1").await.is_err(),
        "reset needs a stopped VM"
    );
    fx.driver.shutdown("ws1", None).await.unwrap();
    fx.driver.reset("ws1").await.unwrap();
    let st = fx.driver.settings().state_dir.clone();
    assert!(!paths::overlay_path(&st, "ws1").exists());
    assert!(paths::home_volume_path(&st, "ws1").exists());
    fx.driver.cleanup("ws1").await.unwrap();
    assert!(!paths::home_volume_path(&st, "ws1").exists());
    assert_eq!(
        fx.driver.info("ws1").await.unwrap().status,
        VmStatus::Absent
    );
}

#[tokio::test]
async fn a_restarted_daemon_refinds_the_running_vmm() {
    let fx = fixture(fake());
    fx.driver.launch(&fx.spec).await.unwrap();
    // A second driver over the same state dir has no child handle.
    let again = LocalCloudHypervisor::new(fx.driver.settings().clone());
    let info = again.info("ws1").await.unwrap();
    assert_eq!(info.status, VmStatus::Running);
    again.shutdown("ws1", None).await.unwrap();
    assert_eq!(again.info("ws1").await.unwrap().status, VmStatus::Stopped);
    // The original driver still holds a (now exited) child; kill is clean.
    fx.driver.kill("ws1").await.unwrap();
}

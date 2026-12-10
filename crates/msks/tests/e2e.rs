//! End to end: the `msks` binary against a real `msksd` (with `fake-ch`),
//! over the unix socket and over TLS with the daemon's own CA.
//! Needs `qemu-img`; run after `cargo build --workspace`.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin(name: &str) -> PathBuf {
    let msks = PathBuf::from(env!("CARGO_BIN_EXE_msks"));
    msks.with_file_name(name)
}

struct Daemon {
    child: Child,
    dir: tempfile::TempDir,
    port: u16,
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start() -> Daemon {
    let dir = tempfile::tempdir().unwrap();
    // A free port, probed then released; tests run in parallel in one process.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let d = dir.path();
    let child = Command::new(bin("msksd"))
        .arg("serve")
        .env("MSKSD_STATE_DIR", d)
        .env("MSKSD_SOCKET", d.join("s.sock"))
        .env("MSKSD_HOST", "127.0.0.1")
        .env("MSKSD_PORT", port.to_string())
        .env("MSKSD_BOOTSTRAP_TOKEN", "boot-token")
        .env("MSKSD_CLOUD_HYPERVISOR", bin("fake-ch"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("msksd binary (run cargo build --workspace first)");
    let t = Instant::now();
    while !d.join("s.sock").exists() || !d.join("msks-ca.pem").exists() {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "daemon did not come up"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(200));
    Daemon { child, dir, port }
}

fn msks(
    url: &str,
    token: Option<&str>,
    ca: Option<&Path>,
    args: &[&str],
) -> (bool, String, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_msks"));
    c.args(args)
        .env("MSKSC_URL", url)
        .env_remove("MSKSC_TOKEN")
        .env_remove("MSKSC_CAFILE");
    if let Some(t) = token {
        c.env("MSKSC_TOKEN", t);
    }
    if let Some(p) = ca {
        c.env("MSKSC_CAFILE", p);
    }
    let o = c.output().unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn unix_socket_lifecycle() {
    let d = start();
    let dir = d.dir.path();
    let base = dir.join("base.img");
    assert!(
        Command::new("qemu-img")
            .args(["create", "-f", "qcow2"])
            .arg(&base)
            .arg("64M")
            .output()
            .unwrap()
            .status
            .success()
    );
    std::fs::write(dir.join("vmlinux"), b"k").unwrap();
    let url = format!("unix://{}", dir.join("s.sock").display());
    let run = |a: &[&str]| msks(&url, None, None, a);

    let (ok, out, _) = run(&["health"]);
    assert!(ok && out.contains("\"status\": \"ok\""), "{out}");

    let kernel = dir.join("vmlinux");
    let args = [
        "create",
        "w1",
        "--kernel",
        kernel.to_str().unwrap(),
        "--rootfs",
        base.to_str().unwrap(),
    ];
    let (ok, out, err) = run(&args);
    assert!(ok, "{err}");
    assert!(out.contains("\"status\": \"created\""), "{out}");
    let (ok, _, err) = run(&args);
    assert!(
        !ok && err.contains("409") && err.contains("workspace exists"),
        "{err}"
    );
    let (ok, _, err) = run(&["create", "Bad Name"]);
    assert!(!ok && err.contains("422"), "{err}");

    let (_, out, _) = run(&["start", "w1"]);
    assert!(out.contains("running"), "{out}");
    let (_, out, _) = run(&["ls"]);
    assert!(out.contains("w1") && out.contains("running"), "{out}");
    let (_, out, _) = run(&["stop", "w1"]);
    assert!(out.contains("stopped"), "{out}");
    let (_, out, _) = run(&["reset", "w1"]);
    assert!(out.contains("created"), "{out}");
    let (ok, out, _) = run(&["rm", "w1"]);
    assert!(ok && out.contains("deleted"), "{out}");
    let (ok, _, err) = run(&["info", "w1"]);
    assert!(!ok && err.contains("404"), "{err}");
}

#[test]
fn tls_with_bearer_tokens() {
    let d = start();
    let ca = d.dir.path().join("msks-ca.pem");
    let url = format!("https://127.0.0.1:{}", d.port);

    // No token: rejected.
    let (ok, _, err) = msks(&url, None, Some(&ca), &["ls"]);
    assert!(!ok && err.contains("401"), "{err}");
    // Wrong token: rejected.
    let (ok, _, err) = msks(&url, Some("nope"), Some(&ca), &["ls"]);
    assert!(!ok && err.contains("401"), "{err}");
    // Bootstrap token works and can mint another that works too.
    let (ok, out, err) = msks(
        &url,
        Some("boot-token"),
        Some(&ca),
        &["tokens", "create", "ci"],
    );
    assert!(ok, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let tok = v["token"].as_str().unwrap().to_string();
    let (ok, _, err) = msks(&url, Some(&tok), Some(&ca), &["ls"]);
    assert!(ok, "{err}");
    // Revoke it: the token stops working.
    let id = v["id"].as_i64().unwrap().to_string();
    let (ok, _, err) = msks(
        &url,
        Some("boot-token"),
        Some(&ca),
        &["tokens", "revoke", &id],
    );
    assert!(ok, "{err}");
    let (ok, _, _) = msks(&url, Some(&tok), Some(&ca), &["ls"]);
    assert!(!ok);
    // A client without the CA cannot verify the server.
    let (ok, _, _) = msks(&url, Some("boot-token"), None, &["ls"]);
    assert!(!ok);
}

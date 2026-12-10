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

/// Builds a synthetic image archive with the system `tar`.
fn make_image(dir: &Path, name: &str, version: &str) -> PathBuf {
    let src = dir.join(format!("src-{name}-{version}"));
    std::fs::create_dir_all(src.join("layer/boot")).unwrap();
    std::fs::create_dir_all(src.join("layer/disk")).unwrap();
    std::fs::write(src.join("layer/boot/vmlinuz"), b"kernel").unwrap();
    std::fs::write(src.join("layer/boot/initrd.img"), b"initrd").unwrap();
    let rootfs = src.join("layer/disk/rootfs.ext4");
    assert!(
        Command::new("qemu-img")
            .args(["create", "-f", "raw"])
            .arg(&rootfs)
            .arg("8M")
            .output()
            .unwrap()
            .status
            .success()
    );
    std::fs::write(
        src.join("layer/disk/image.json"),
        serde_json::json!({"schema": 2, "name": name, "version": version,
            "cmdline": "console=ttyS0 root=/dev/vda rw"})
        .to_string(),
    )
    .unwrap();
    let tar = |args: &[&str], cwd: &Path| {
        assert!(
            Command::new("tar")
                .args(args)
                .current_dir(cwd)
                .status()
                .unwrap()
                .success()
        )
    };
    std::fs::create_dir_all(src.join("outer/l0")).unwrap();
    tar(
        &["cf", "../outer/l0/layer.tar", "boot", "disk"],
        &src.join("layer"),
    );
    std::fs::write(
        src.join("outer/manifest.json"),
        br#"[{"Layers":["l0/layer.tar"]}]"#,
    )
    .unwrap();
    let out = dir.join(format!("{name}-{version}.tar"));
    tar(
        &["cf", out.to_str().unwrap(), "manifest.json", "l0"],
        &src.join("outer"),
    );
    out
}

#[test]
fn images_rename_and_errors() {
    let d = start();
    let dir = d.dir.path();
    let url = format!("unix://{}", dir.join("s.sock").display());
    let run = |a: &[&str]| msks(&url, None, None, a);

    let img = make_image(dir, "alp", "1.0");
    let (ok, out, err) = run(&["image", "import", img.to_str().unwrap()]);
    assert!(ok, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let hash = v["hash"].as_str().unwrap().to_string();
    let (_, out, _) = run(&["image", "ls"]);
    assert!(out.contains("alp"), "{out}");

    // Unknown image: named 404. A bare name resolves.
    let (ok, _, err) = run(&["create", "w0", "--image", "nope"]);
    assert!(!ok && err.contains("no such image: nope"), "{err}");
    let (ok, _, err) = run(&["create", "w1", "--image", "alp"]);
    assert!(ok, "{err}");
    let (ok, _, err) = run(&["create", "w2", "--image", "alp:1.0"]);
    assert!(ok, "{err}");

    // Default image: a create with no image uses it.
    let (ok, _, err) = run(&["image", "default", "alp:1.0"]);
    assert!(ok, "{err}");
    let (ok, _, err) = run(&["create", "w3"]);
    assert!(ok, "{err}");

    // An image in use cannot be removed.
    let (ok, _, err) = run(&["image", "rm", &hash]);
    assert!(!ok && err.contains("409"), "{err}");

    // Rename: 422 on the pattern, 409 on a taken name, ok otherwise.
    let (ok, _, err) = run(&["rename", "w1", "Bad_Name"]);
    assert!(!ok && err.contains("422"), "{err}");
    let (ok, _, err) = run(&["rename", "w1", "w2"]);
    assert!(!ok && err.contains("409"), "{err}");
    let (ok, out, err) = run(&["rename", "w1", "renamed"]);
    assert!(ok && out.contains("renamed"), "{out}{err}");
    let (ok, _, err) = run(&["info", "w1"]);
    assert!(!ok && err.contains("404"), "{err}");
    let (ok, _, _) = run(&["info", "renamed"]);
    assert!(ok);

    // Seed: a key, a login user and a payload bake a cidata disk at create.
    std::fs::write(dir.join("ud.yaml"), "#cloud-config\nruncmd: [true]\n").unwrap();
    let (ok, out, err) = run(&[
        "create",
        "seeded",
        "--image",
        "alp",
        "--ssh-key",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderKeyForTests0000000000000000 me@host",
        "--user",
        "alice",
        "--user-data-file",
        dir.join("ud.yaml").to_str().unwrap(),
    ]);
    assert!(ok, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let seed = dir
        .join("vms")
        .join(v["id"].as_str().unwrap())
        .join("seed.img");
    let bytes = std::fs::read(&seed).expect("seed.img baked at create");
    assert!(bytes.windows(6).any(|w| w == b"CIDATA") || bytes.windows(6).any(|w| w == b"cidata"));
    assert!(bytes.windows(8).any(|w| w == b"user-dat"));

    // Clone: a copy under a new name, the allowlist stays unless asked.
    let (ok, out, err) = run(&["clone", "renamed", "cl1"]);
    assert!(ok, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["name"], "cl1");
    assert_eq!(v["image_hash"].as_str().unwrap(), hash);
    let id = v["id"].as_str().unwrap();
    assert!(dir.join("volumes").join(format!("{id}.ext4")).exists());
    assert!(dir.join("vms").join(id).join("root.qcow2").exists());
    let (ok, _, err) = run(&["clone", "renamed", "cl1"]);
    assert!(!ok && err.contains("409"), "{err}");
    let (_, out, _) = run(&["start", "cl1"]);
    assert!(out.contains("running"), "{out}");
    let (ok, _, err) = run(&["clone", "cl1", "cl2"]);
    assert!(!ok && err.contains("stop it before cloning"), "{err}");

    // Resize: nothing named is a 400; the root only grows; home moves.
    let (ok, _, err) = run(&["resize", "cl1", "--cpus", "2"]);
    assert!(!ok && err.contains("409"), "running: {err}"); // cl1 is running
    let (_, _, _) = run(&["stop", "cl1"]);
    let (ok, _, err) = run(&["resize", "cl1"]);
    assert!(!ok && err.contains("nothing to resize"), "{err}");
    let (ok, _, err) = run(&["resize", "cl1", "--root-mib", "512"]);
    assert!(!ok && err.contains("only grows"), "{err}");
    let (ok, out, err) = run(&[
        "resize",
        "cl1",
        "--root-mib",
        "21000",
        "--home-mib",
        "2048",
        "--cpus",
        "2",
    ]);
    assert!(ok, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["root_mib"], 21000);
    assert_eq!(v["home_mib"], 2048);
    assert_eq!(v["cpus"], 2);
    assert_eq!(v["sizes_pending"], true);
    let changes = v["changes"].to_string();
    assert!(
        changes.contains("root grew") && changes.contains("home shrank"),
        "{changes}"
    );

    // Home export/import over the unix socket (curl is the raw client).
    let sock = dir.join("s.sock");
    let curl = |args: &[&str]| {
        let sink = !args.contains(&"-o");
        let o = Command::new("curl")
            .args(["-s", "-w", "%{http_code}", "--unix-socket"])
            .arg(&sock)
            .args(if sink {
                &["-o", "/dev/null"][..]
            } else {
                &[][..]
            })
            .args(args)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let exp = dir.join("home-export.img");
    let code = curl(&[
        "-o",
        exp.to_str().unwrap(),
        "http://x/api/v1/workspaces/cl1/home",
    ]);
    assert_eq!(code, "200");
    assert_eq!(std::fs::metadata(&exp).unwrap().len(), 2048 * 1024 * 1024);
    let junk = dir.join("junk");
    std::fs::write(&junk, vec![7u8; 3 * 1024 * 1024]).unwrap();
    let code = curl(&[
        "-X",
        "PUT",
        "--data-binary",
        &format!("@{}", junk.display()),
        "http://x/api/v1/workspaces/cl1/home",
    ]);
    assert_eq!(code, "400", "a non-ext4 body is refused");
    let code = curl(&[
        "-X",
        "PUT",
        "--data-binary",
        &format!("@{}", exp.display()),
        "http://x/api/v1/workspaces/cl1/home",
    ]);
    assert_eq!(code, "200", "the exported volume imports back");

    // Storage report answers.
    let (ok, out, err) = run(&["storage"]);
    assert!(ok, "{err}");
    assert!(out.contains("{"), "{out}");
}

#[test]
fn put_patch_answer_405() {
    let d = start();
    let dir = d.dir.path();
    let url = format!("unix://{}", dir.join("s.sock").display());
    let base = dir.join("b.img");
    Command::new("qemu-img")
        .args(["create", "-f", "qcow2"])
        .arg(&base)
        .arg("8M")
        .output()
        .unwrap();
    std::fs::write(dir.join("vmlinux"), b"k").unwrap();
    let (ok, _, err) = msks(
        &url,
        None,
        None,
        &[
            "create",
            "w1",
            "--kernel",
            dir.join("vmlinux").to_str().unwrap(),
            "--rootfs",
            base.to_str().unwrap(),
        ],
    );
    assert!(ok, "{err}");
    let (st, body) = http_unix(&dir.join("s.sock"), "PATCH", "/api/v1/workspaces/w1");
    assert_eq!(st, 405, "{body}");
    assert!(body.contains("cannot be modified after create"), "{body}");
    let (st, _) = http_unix(&dir.join("s.sock"), "PUT", "/api/v1/workspaces/zzz");
    assert_eq!(st, 404);
    // `?owner=` is for operators; the daemon's own uid is one, and an
    // unknown user answers 404.
    let (st, body) = http_unix(
        &dir.join("s.sock"),
        "GET",
        "/api/v1/workspaces?owner=nobodyhere",
    );
    assert_eq!(st, 404, "{body}");
}

/// Minimal HTTP/1.1 over a unix socket (no body).
fn http_unix(sock: &Path, method: &str, path: &str) -> (u16, String) {
    use std::io::{Read, Write};
    let mut s = std::os::unix::net::UnixStream::connect(sock).unwrap();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut buf = String::new();
    s.read_to_string(&mut buf).unwrap();
    let status = buf.split(' ').nth(1).unwrap().parse().unwrap();
    (
        status,
        buf.split("\r\n\r\n").nth(1).unwrap_or("").to_string(),
    )
}

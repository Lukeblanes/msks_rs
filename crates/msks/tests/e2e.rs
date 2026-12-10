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
    start_env(&[])
}

fn start_env(extra: &[(&str, String)]) -> Daemon {
    let dir = tempfile::tempdir().unwrap();
    // A free port, probed then released; tests run in parallel in one process.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let d = dir.path();
    let mut cmd = Command::new(bin("msksd"));
    for (k, v) in extra {
        cmd.env(k, v);
    }
    let child = cmd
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

    // An events subscriber sees the whole lifecycle.
    let mut ev = Command::new(env!("CARGO_BIN_EXE_msks"))
        .args(["events", "--count", "14"])
        .env("MSKSC_URL", &url)
        .env_remove("MSKSC_TOKEN")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(700));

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
    {
        use std::io::Write;
        let mut con = Command::new(env!("CARGO_BIN_EXE_msks"))
            .args(["console", "w1"])
            .env("MSKSC_URL", &url)
            .env_remove("MSKSC_TOKEN")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut i = con.stdin.take().unwrap();
        i.write_all(b"ping-console\n").unwrap();
        i.flush().unwrap();
        std::thread::sleep(Duration::from_millis(600));
        i.write_all(b"\x1dq").unwrap();
        let o = con.wait_with_output().unwrap();
        assert!(
            String::from_utf8_lossy(&o.stdout).contains("ping-console"),
            "console echo: {:?}",
            o.stdout
        );
    }
    {
        let p = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let spec = format!("{p}:localhost:8080");
        let (ok, out, err) = run(&["proxy", "add", "w1", "-L", &spec, "--label", "web"]);
        assert!(
            ok && out.contains("\"label\": \"web\"") && out.contains("\"status\": \"failed\""),
            "{out}{err}"
        );
        assert!(
            std::net::TcpStream::connect(("127.0.0.1", p)).is_ok(),
            "listener is bound"
        );
        let (ok, out2, _) = run(&["proxy", "add", "w1", "-L", &spec]);
        assert!(
            ok && out2.contains("\"id\": 1"),
            "same spec answers the standing row: {out2}"
        );
        let other = format!("{p}:localhost:9090");
        let (ok, _, err) = run(&["proxy", "add", "w1", "-L", &other]);
        assert!(
            !ok && err.contains("409") && err.contains("already exists"),
            "{err}"
        );
        let (ok, out, _) = run(&["proxy", "add", "w1", "-R", "9200:localhost:9200"]);
        assert!(
            ok && out.contains("\"status\": \"stopped\""),
            "no tap in the fake setup: {out}"
        );
        let (_, out, _) = run(&["proxy", "ls"]);
        assert!(
            out.contains("\"direction\": \"remote\"") && out.contains("\"direction\": \"forward\""),
            "{out}"
        );
        let (ok, _, err) = run(&["proxy", "add", "w1", "-R", "bad"]);
        assert!(!ok && err.contains("bad spec"), "{err}");
        let (ok, out, _) = run(&["proxy", "rm", "w1", "1"]);
        assert!(ok && out.contains("\"removed\": true"), "{out}");
        assert!(
            std::net::TcpStream::connect(("127.0.0.1", p)).is_err(),
            "listener closed on removal"
        );
    }
    let (ok, _, err) = run(&["forward", "nope", "22"]);
    assert!(!ok && err.contains("4404"), "{err}");
    let (ok, _, err) = run(&["forward", "w1", "22"]);
    assert!(!ok && err.contains("4501"), "{err}");
    let (_, out, _) = run(&["stop", "w1"]);
    assert!(out.contains("stopped"), "{out}");
    let (_, out, _) = run(&["reset", "w1"]);
    assert!(out.contains("created"), "{out}");
    let (ok, out, _) = run(&["rm", "w1"]);
    assert!(ok && out.contains("deleted"), "{out}");
    let (ok, _, err) = run(&["info", "w1"]);
    assert!(!ok && err.contains("404"), "{err}");

    let t0 = std::time::Instant::now();
    while ev.try_wait().unwrap().is_none() && t0.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = ev.kill();
    let mut frames = String::new();
    std::io::Read::read_to_string(ev.stdout.as_mut().unwrap(), &mut frames).unwrap();
    let kinds: Vec<String> = frames
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            match v["event"].as_str().unwrap() {
                "workspace.status" => format!("status:{}", v["data"]["status"].as_str().unwrap()),
                e => e.to_string(),
            }
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "workspace.created",
            "status:starting",
            "status:running",
            "proxy.failed",
            "proxy.created",
            "proxy.created",
            "proxy.removed",
            "status:stopping",
            "proxy.closed",
            "status:stopped",
            "proxy.closed",
            "status:created",
            "proxy.closed",
            "workspace.removed"
        ],
        "{frames}"
    );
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

    // ssh / rsync: fake binaries echo their argv; the real transport is the
    // ProxyCommand `msks forward`, covered by the forward tests.
    let (ok, _, err) = run(&["ssh", "renamed"]);
    assert!(!ok && err.contains("no ssh identity"), "{err}");
    {
        use std::os::unix::fs::PermissionsExt;
        let bindir = dir.join("fakebin");
        std::fs::create_dir_all(&bindir).unwrap();
        for n in ["ssh", "rsync"] {
            let f = bindir.join(n);
            std::fs::write(&f, format!("#!/bin/sh\necho {n}-argv: \"$@\"\n")).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = format!(
            "{}:{}",
            bindir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let go = |args: &[&str]| {
            let o = Command::new(env!("CARGO_BIN_EXE_msks"))
                .args(args)
                .env("MSKSC_URL", &url)
                .env("PATH", &path)
                .env("XDG_CACHE_HOME", dir.join("cache"))
                .env_remove("MSKSC_TOKEN")
                .output()
                .unwrap();
            (
                o.status.success(),
                String::from_utf8_lossy(&o.stdout).into_owned(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            )
        };
        let (ok, out, err) = go(&["ssh", "seeded", "-A", "uname", "-a"]);
        assert!(ok, "{err}");
        assert!(
            out.contains("-l alice") && out.contains("forward") && out.contains(" 22"),
            "{out}"
        );
        assert!(
            out.contains("-A msks-") && out.trim_end().ends_with("uname -a"),
            "{out}"
        );
        let (ok, out, err) = go(&["rsync", "-a", "src/", "seeded:/dst"]);
        assert!(ok, "{err}");
        assert!(
            out.contains("alice@msks-") && out.contains(":/dst"),
            "{out}"
        );
        let (ok, _, err) = go(&["rsync", "-a", "src/", "dst/"]);
        assert!(!ok && err.contains("no remote path"), "{err}");
    }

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
    let (ok, _, err) = run(&["home", "export", "cl1", "-o", exp.to_str().unwrap()]);
    assert!(ok, "{err}");
    assert_eq!(std::fs::metadata(&exp).unwrap().len(), 2048 * 1024 * 1024);
    assert!(!dir.join("home-export.img.part").exists());
    let junk = dir.join("junk");
    std::fs::write(&junk, vec![7u8; 3 * 1024 * 1024]).unwrap();
    let code = curl(&[
        "-X",
        "PUT",
        "-T",
        junk.to_str().unwrap(),
        "http://x/api/v1/workspaces/cl1/home",
    ]);
    assert_eq!(code, "400", "a non-ext4 body is refused");
    let (ok, _, err) = run(&["home", "import", "cl1", junk.to_str().unwrap()]);
    assert!(!ok && err.contains("400"), "{err}");
    let (ok, out, err) = run(&["home", "import", "cl1", exp.to_str().unwrap()]);
    assert!(ok, "the exported volume imports back: {err}");
    assert!(out.contains("{"), "{out}");
    let _ = std::fs::remove_file(&exp);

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

#[test]
fn host_mounts_lifecycle() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("shares");
    std::fs::create_dir_all(root.join("data")).unwrap();
    std::fs::create_dir_all(root.join("more")).unwrap();
    std::fs::create_dir_all(tmp.path().join("outside")).unwrap();
    // A virtiofsd that reports a good version and then idles.
    let fake = tmp.path().join("virtiofsd");
    std::fs::write(
        &fake,
        "#!/bin/sh\n[ \"$1\" = --version ] && { echo 'virtiofsd 1.13.0'; exit 0; }\nsleep 60\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let d = start_env(&[
        (
            "MSKSD_MOUNT_HOST_ROOTS",
            format!("[\"{}\"]", root.display()),
        ),
        ("MSKSD_VIRTIOFSD", fake.display().to_string()),
    ]);
    let dir = d.dir.path();
    let base = dir.join("base.img");
    Command::new("qemu-img")
        .args(["create", "-f", "qcow2"])
        .arg(&base)
        .arg("64M")
        .output()
        .unwrap();
    std::fs::write(dir.join("vmlinux"), b"k").unwrap();
    let url = format!("unix://{}", dir.join("s.sock").display());
    let run = |a: &[&str]| msks(&url, None, None, a);
    let kernel = dir.join("vmlinux");
    let data = root.join("data");
    let share = format!("{}:/mnt/data:ro", data.display());
    let (ok, out, err) = run(&[
        "create",
        "w1",
        "--kernel",
        kernel.to_str().unwrap(),
        "--rootfs",
        base.to_str().unwrap(),
        "--share",
        &share,
    ]);
    assert!(ok, "{err}");
    let row: serde_json::Value = serde_json::from_str(&out).unwrap();
    let id = row["id"].as_str().unwrap().to_string();
    assert_eq!(row["mounts"][0]["guest"], "/mnt/data");
    assert_eq!(row["mounts"][0]["mode"], "ro");
    assert_eq!(row["mount_issues"], serde_json::json!([]));

    // Refusals: outside the roots, shadowing, forbidden guest root.
    let outside = format!("{}:/mnt/x", tmp.path().join("outside").display());
    let (ok, _, err) = run(&["mount", "w1", &outside]);
    assert!(
        !ok && err.contains("outside the allowed host-share roots"),
        "{err}"
    );
    let nested = format!("{}:/mnt/data/sub", root.join("more").display());
    let (ok, _, err) = run(&["mount", "w1", &nested]);
    assert!(!ok && err.contains("shadows"), "{err}");
    let home = format!("{}:/home/x", root.join("more").display());
    let (ok, _, err) = run(&["mount", "w1", &home]);
    assert!(!ok && err.contains("/home"), "{err}");

    let more = format!("{}:/mnt/more", root.join("more").display());
    let (ok, out, err) = run(&["mount", "w1", &more]);
    assert!(ok && out.contains("(next start)"), "{out}{err}");
    let (ok, out, _) = run(&["umount", "w1", root.join("more").to_str().unwrap()]);
    assert!(
        ok && out.contains("/mnt/data") && !out.contains("/mnt/more"),
        "{out}"
    );
    let (ok, _, err) = run(&["umount", "w1", root.join("more").to_str().unwrap()]);
    assert!(!ok && err.contains("mounts no"), "{err}");

    // Start: one virtiofsd, its socket, the seed marker.
    let (ok, out, err) = run(&["start", "w1"]);
    assert!(ok && out.contains("running"), "{out}{err}");
    let vm = dir.join("vms").join(&id);
    let socks: Vec<_> = std::fs::read_dir(&vm)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("fs-hs-"))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(socks.iter().any(|n| n.ends_with(".sock")), "{socks:?}");
    assert!(vm.join("seed-mounts.sha").is_file());
    let (_, out, _) = run(&["info", "w1"]);
    let row: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(row["mounts_pending"], false, "{out}");
    let (_, _, _) = run(&["stop", "w1"]);
    let left = std::fs::read_dir(&vm).unwrap().flatten().any(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        n.starts_with("fs-hs-") && !n.ends_with(".log")
    });
    assert!(!left, "share sockets or pidfiles remain after stop");

    // A root that vanishes reads as a skipped mount; the start goes on.
    std::fs::remove_dir_all(&data).unwrap();
    let (_, out, _) = run(&["info", "w1"]);
    let row: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(row["mount_issues"][0]["kind"], "skipped", "{out}");
    let (ok, out, err) = run(&["start", "w1"]);
    assert!(ok && out.contains("running"), "{out}{err}");
    let (ok, _, _) = run(&["stop", "w1"]);
    assert!(ok);
}

#[test]
fn egress_posture_surface() {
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
    let run = |a: &[&str]| msks(&url, None, None, a);
    let (ok, _, err) = run(&[
        "create",
        "w1",
        "--kernel",
        dir.join("vmlinux").to_str().unwrap(),
        "--rootfs",
        base.to_str().unwrap(),
    ]);
    assert!(ok, "{err}");

    let (ok, out, _) = run(&["egress", "show", "w1"]);
    assert!(ok && out.contains("\"mode\": \"allow\""), "{out}");
    // Static with nothing allowed is refused unless confirmed.
    let (ok, _, err) = run(&["egress", "mode", "w1", "static"]);
    assert!(!ok && err.contains("nothing effectively allowed"), "{err}");
    let (ok, _, err) = run(&["egress", "mode", "w1", "bogus"]);
    assert!(!ok && err.contains("egress_mode must be one of"), "{err}");
    let (ok, _, err) = run(&["egress", "mode", "w1", "static", "--allow", "bad host"]);
    assert!(!ok, "{err}");
    let (ok, out, err) = run(&[
        "egress",
        "mode",
        "w1",
        "static",
        "--allow",
        "example.com:443",
    ]);
    assert!(ok, "{err}");
    assert!(
        out.contains("\"mode\": \"static\"") && out.contains("example.com:443"),
        "{out}"
    );
    assert!(out.contains("\"applied\": false"), "{out}");
    // The list survives a mode change that omits it.
    let (ok, out, _) = run(&["egress", "mode", "w1", "interactive"]);
    assert!(ok && out.contains("example.com:443"), "{out}");
    let (ok, out, _) = run(&["egress", "ls", "w1"]);
    assert!(ok && out.trim() == "[]", "{out}");
    let (ok, _, err) = run(&["egress", "ls", "w1", "--decision", "nope"]);
    assert!(!ok && err.contains("decision must be one of"), "{err}");
    let (ok, _, err) = run(&["egress", "decide", "w1", "nosuchid", "allow"]);
    assert!(!ok && err.contains("no consent request"), "{err}");
    let (ok, _, err) = run(&["egress", "decide", "w1", "nosuchid", "maybe"]);
    assert!(
        !ok && err.contains("decision must be allow or deny"),
        "{err}"
    );
    let (ok, _, err) = run(&["egress", "revoke", "w1", "nosuchid"]);
    assert!(!ok && err.contains("no consent request"), "{err}");
    // A decider for an unknown workspace is turned away.
    let (ok, _, err) = run(&["egress", "watch", "nope", "--auto", "deny"]);
    assert!(!ok && err.contains("unknown workspace"), "{err}");
    // Switching back and clearing the list.
    let (ok, out, _) = run(&["egress", "mode", "w1", "allow", "--clear-allow"]);
    assert!(ok && out.contains("\"allow_list\": []"), "{out}");
}

#[test]
fn secrets_mint_unlock_revoke() {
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
    let key = dir.join("id_ed25519");
    let o = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .output()
        .unwrap();
    assert!(o.status.success());
    let run = |a: &[&str]| msks(&url, None, None, a);
    let (ok, _, err) = run(&[
        "create",
        "w1",
        "--kernel",
        dir.join("vmlinux").to_str().unwrap(),
        "--rootfs",
        base.to_str().unwrap(),
        "--ssh-key",
        dir.join("id_ed25519.pub").to_str().unwrap(),
    ]);
    assert!(ok, "{err}");
    std::fs::write(dir.join("tok"), "ghp_realvalue\n").unwrap();
    let tok = dir.join("tok");
    let mint = |extra: &[&str]| {
        let mut a = vec![
            "secret",
            "mint",
            "--name",
            "GH",
            "--dest",
            "api.github.com",
            "--secret-file",
            tok.to_str().unwrap(),
        ];
        a.extend_from_slice(extra);
        run(&a)
    };
    // validation
    let (ok, _, err) = run(&[
        "secret",
        "mint",
        "--name",
        "1bad",
        "--dest",
        "a.com",
        "--secret-file",
        tok.to_str().unwrap(),
    ]);
    assert!(!ok && err.contains("name must be letters"), "{err}");
    let (ok, _, err) = run(&[
        "secret",
        "mint",
        "--name",
        "X",
        "--dest",
        "Bad Host",
        "--secret-file",
        tok.to_str().unwrap(),
    ]);
    assert!(!ok && err.contains("must be an exact hostname"), "{err}");
    let (ok, out, err) = mint(&["--workspace", "w1"]);
    assert!(ok && out.contains("sentinel: mskssec1_"), "{out}{err}");
    let (ok, _, err) = mint(&["--workspace", "w1"]);
    assert!(!ok && err.contains("already has a placeholder"), "{err}");
    let (ok, out, err) = run(&["secret", "ls"]);
    // minted values stay warm in the cache until the window ends
    assert!(
        ok && out.contains("api.github.com") && out.contains("open"),
        "{out}{err}"
    );
    // the sentinel never appears in listings
    assert!(!out.contains("mskssec"), "{out}");
    // the daemon holds ciphertext for the workspace; the client opens it
    let ukey = key.to_str().unwrap().to_string();
    let o = Command::new(env!("CARGO_BIN_EXE_msks"))
        .args(["secret", "unlock", "--json"])
        .env("MSKSC_URL", &url)
        .env("MSKSC_IDENTITY_FILE", &ukey)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    // already warm from the mint: nothing is left to unlock
    assert!(o.status.success(), "{out}");
    assert!(out.contains("\"unlocked\":[]"), "{out}");
    let (ok, out, err) = run(&[
        "secret",
        "renew",
        "--name",
        "GH",
        "--workspace",
        "w1",
        "--ttl",
        "600",
    ]);
    assert!(ok && out.contains("renewed"), "{out}{err}");
    let (ok, out, err) = run(&["secret", "audit"]);
    assert!(ok && out.contains("\"mint\""), "{out}{err}");
    let (ok, out, err) = run(&["secret", "coverage", "w1", "scoped"]);
    assert!(ok && out.contains("scoped"), "{out}{err}");
    let (ok, _, err) = run(&["secret", "coverage", "w1", "weird"]);
    assert!(
        !ok && err.contains("secret_coverage must be one of"),
        "{err}"
    );
    let (ok, out, _) = run(&["secret", "revoke", "--name", "GH", "--workspace", "w1"]);
    assert!(ok && out.contains("revoked"), "{out}");
    let (ok, out, _) = run(&["secret", "ls"]);
    assert!(ok && !out.contains("api.github.com"), "{out}");
    // the probe row is seeded at startup only when no placeholder exists, but
    // here one existed already at mint time; startup ran first, so it exists
    let (ok, out, err) = run(&["secret", "probe"]);
    assert!(ok && out.contains("secretprobe.msks"), "{out}{err}");
}

#[test]
fn secrets_unlock_after_window() {
    let d = start_env(&[("MSKSD_SECRET_STORE_UNLOCK_TIMEOUT_S", "2".into())]);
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
    let key = dir.join("id_ed25519");
    Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .output()
        .unwrap();
    let run = |a: &[&str]| msks(&url, None, None, a);
    let (ok, _, err) = run(&[
        "create",
        "w1",
        "--kernel",
        dir.join("vmlinux").to_str().unwrap(),
        "--rootfs",
        base.to_str().unwrap(),
        "--ssh-key",
        dir.join("id_ed25519.pub").to_str().unwrap(),
    ]);
    assert!(ok, "{err}");
    std::fs::write(dir.join("tok"), "ghp_realvalue\n").unwrap();
    let (ok, _, err) = run(&[
        "secret",
        "mint",
        "--name",
        "GH",
        "--dest",
        "api.github.com",
        "--secret-file",
        dir.join("tok").to_str().unwrap(),
    ]);
    assert!(ok, "{err}");
    std::thread::sleep(Duration::from_millis(2600));
    let (_, out, _) = run(&["secret", "ls"]);
    assert!(out.contains("locked"), "{out}");
    let unlock = |k: &Path| {
        Command::new(env!("CARGO_BIN_EXE_msks"))
            .args(["secret", "unlock", "--json"])
            .env("MSKSC_URL", &url)
            .env("MSKSC_IDENTITY_FILE", k)
            .output()
            .unwrap()
    };
    // a key that is not the recipient leaves the row locked
    let other = dir.join("other");
    Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&other)
        .output()
        .unwrap();
    let o = unlock(&other);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success() && out.contains("\"left\":[\"*/GH\"") || out.contains("w1"),
        "{out}"
    );
    assert!(out.contains("\"unlocked\":[]"), "{out}");
    let o = unlock(&key);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success() && !out.contains("\"unlocked\":[]"),
        "{out}"
    );
    let (_, out, _) = run(&["secret", "ls"]);
    assert!(out.contains("open"), "{out}");
}

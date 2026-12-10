//! The local cloud-hypervisor driver (original: `msks.microvm.local`).
//!
//! Lifecycle: prepare (artifacts), launch, info, shutdown (graceful,
//! deadline-bounded), kill, reset (drop the root overlay), cleanup.
//! The VMM runs in its own session so the daemon's death does not become
//! the workspace's; a restarted daemon re-finds it through the pid file.

use msks_core::settings::VmmSettings;
use msks_core::spec::{VmInfo, VmSpec, VmStatus, check_id};
use msks_core::{MicrovmError, Result};
use std::collections::HashMap;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::artifacts::ensure_artifacts;
use crate::chapi::CloudHypervisorApi;
use crate::config::{FsDevice, NetAttachment, disk_entries, map_ch_state, vm_config};
use crate::paths::{self, MAX_SOCKET_PATH};
use crate::procs;

const POLL: Duration = Duration::from_millis(50);
/// An early-boot power-button press can land before the guest listens.
const POWER_REPRESS: Duration = Duration::from_secs(5);

pub struct LocalCloudHypervisor {
    settings: VmmSettings,
    locks: std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>,
    children: std::sync::Mutex<HashMap<String, Child>>,
    net: Option<Arc<msks_net::manager::NetManager>>,
}

impl LocalCloudHypervisor {
    pub fn new(settings: VmmSettings) -> Self {
        Self {
            settings,
            locks: Default::default(),
            children: Default::default(),
            net: None,
        }
    }

    /// Serve guest egress through `net` (workspaces with `egress` get a NIC).
    pub fn with_net(mut self, net: Arc<msks_net::manager::NetManager>) -> Self {
        self.net = Some(net);
        self
    }

    pub fn net(&self) -> Option<&Arc<msks_net::manager::NetManager>> {
        self.net.as_ref()
    }

    pub fn settings(&self) -> &VmmSettings {
        &self.settings
    }

    fn lock_for(&self, id: &str) -> Arc<Mutex<()>> {
        self.locks
            .lock()
            .unwrap()
            .entry(id.to_string())
            .or_default()
            .clone()
    }

    fn sock(&self, id: &str) -> PathBuf {
        paths::api_socket(&self.settings.state_dir, id)
    }

    fn take_child(&self, id: &str) -> Option<Child> {
        self.children.lock().unwrap().remove(id)
    }

    /// Materialize the workspace's persistent artifacts.
    pub async fn prepare(&self, spec: &VmSpec) -> Result<()> {
        check_id(&spec.workspace_id)?;
        let lock = self.lock_for(&spec.workspace_id);
        let _g = lock.lock().await;
        ensure_artifacts(spec, &self.settings).await
    }

    /// Create and start the VM described by `spec`.
    pub async fn launch(&self, spec: &VmSpec) -> Result<()> {
        check_id(&spec.workspace_id)?;
        let lock = self.lock_for(&spec.workspace_id);
        let _g = lock.lock().await;
        self.launch_locked(spec).await
    }

    async fn launch_locked(&self, spec: &VmSpec) -> Result<()> {
        let id = &spec.workspace_id;
        let dir = paths::vm_dir(&self.settings.state_dir, id);
        let sock = self.sock(id);
        let console = paths::console_socket(&self.settings.state_dir, id);
        for p in [&sock, &console] {
            if p.as_os_str().len() > MAX_SOCKET_PATH {
                return Err(MicrovmError::failed(format!(
                    "socket path too long ({} > {MAX_SOCKET_PATH}): {} — shorten MSKSD_STATE_DIR",
                    p.as_os_str().len(),
                    p.display()
                )));
            }
        }
        if self.vmm_alive(id) {
            return Err(MicrovmError::failed(format!(
                "workspace {id} is already running"
            )));
        }
        tokio::fs::create_dir_all(&dir).await?;
        for p in [&sock, &console] {
            let _ = std::fs::remove_file(p);
        }
        ensure_artifacts(spec, &self.settings).await?;
        let nic = match (&self.net, spec.egress) {
            (Some(n), true) => {
                let a = n.attach(id).await?;
                Some(NetAttachment {
                    tap: a.tap,
                    mac: a.mac,
                })
            }
            _ => None,
        };
        let fs = match self.start_shares(spec, &dir).await {
            Ok(f) => f,
            Err(e) => {
                crate::fsproc::stop_shares(&dir).await;
                self.net_detach(id).await;
                return Err(e);
            }
        };
        let mut child = match self.spawn(&sock, &paths::log_file(&self.settings.state_dir, id)) {
            Ok(c) => c,
            Err(e) => {
                crate::fsproc::stop_shares(&dir).await;
                self.net_detach(id).await;
                return Err(e);
            }
        };
        let pid = child.id();
        if let Some(pid) = pid {
            std::fs::write(
                paths::pid_file(&self.settings.state_dir, id),
                pid.to_string(),
            )?;
        }
        let r = self
            .configure_and_boot(spec, &mut child, &sock, &console, nic.as_ref(), &fs)
            .await;
        if let Err(e) = r {
            let _ = child.kill().await;
            crate::fsproc::stop_shares(&dir).await;
            self.net_detach(id).await;
            let _ = std::fs::remove_file(paths::pid_file(&self.settings.state_dir, id));
            let tail = log_tail(&paths::log_file(&self.settings.state_dir, id), 400);
            return Err(match tail {
                Some(t) => MicrovmError::failed(format!("{e} (vmm log: {t})")),
                None => e,
            });
        }
        self.children.lock().unwrap().insert(id.clone(), child);
        Ok(())
    }

    /// One virtiofsd per mount; stale ones from an earlier run go first.
    async fn start_shares(&self, spec: &VmSpec, dir: &Path) -> Result<Vec<FsDevice>> {
        crate::fsproc::stop_shares(dir).await;
        if spec.mounts.is_empty() {
            return Ok(vec![]);
        }
        crate::fsproc::check_version(&self.settings).await?;
        let uid = crate::fsproc::guest_uid(spec.login_user.as_deref());
        let mut devices = vec![];
        for m in &spec.mounts {
            let sock = crate::fsproc::start_share(&self.settings, dir, m, uid).await?;
            devices.push(FsDevice {
                tag: msks_core::mounts::mount_tag(m),
                socket: sock.to_string_lossy().into_owned(),
            });
        }
        Ok(devices)
    }

    fn spawn(&self, sock: &Path, log: &Path) -> Result<Child> {
        let log_file = std::fs::File::create(log)?;
        let log_err = log_file.try_clone()?;
        let mut cmd = Command::new(&self.settings.cloud_hypervisor);
        cmd.arg("--api-socket")
            .arg(sock)
            .stdin(Stdio::null())
            .stdout(log_file)
            .stderr(log_err);
        // SAFETY: setsid is async-signal-safe; runs between fork and exec.
        // Own session: msksd's death must not become the workspace's.
        unsafe {
            cmd.as_std_mut().pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                MicrovmError::failed(format!(
                    "cloud-hypervisor binary not found: {}",
                    self.settings.cloud_hypervisor
                ))
            } else {
                MicrovmError::failed(format!("cannot start cloud-hypervisor: {e}"))
            }
        })
    }

    async fn configure_and_boot(
        &self,
        spec: &VmSpec,
        child: &mut Child,
        sock: &Path,
        console: &Path,
        nic: Option<&NetAttachment>,
        fs: &[FsDevice],
    ) -> Result<()> {
        let deadline =
            Instant::now() + Duration::from_secs_f64(self.settings.socket_wait_timeout_s);
        loop {
            if let Some(status) = child.try_wait()? {
                return Err(MicrovmError::failed(format!(
                    "cloud-hypervisor exited with {status} before serving its API"
                )));
            }
            if UnixStream::connect(sock).await.is_ok() {
                break;
            }
            if Instant::now() >= deadline {
                return Err(MicrovmError::failed(format!(
                    "cloud-hypervisor API socket never appeared: {}",
                    sock.display()
                )));
            }
            tokio::time::sleep(POLL).await;
        }
        let api = CloudHypervisorApi::new(sock, self.settings.request_timeout_s);
        let disks = disk_entries(&self.settings.state_dir, &spec.workspace_id);
        let cfg = vm_config(spec, disks, Some(console), nic, fs, self.settings.nested);
        api.create(&cfg).await?;
        api.boot().await
    }

    /// Whether a VMM for this workspace looks alive.
    fn vmm_alive(&self, id: &str) -> bool {
        if let Some(c) = self.children.lock().unwrap().get_mut(id) {
            return matches!(c.try_wait(), Ok(None));
        }
        self.pid(id).is_some()
    }

    /// The pid from the pid file, only when it is a live VMM for this socket.
    fn pid(&self, id: &str) -> Option<u32> {
        let pid: u32 = std::fs::read_to_string(paths::pid_file(&self.settings.state_dir, id))
            .ok()?
            .trim()
            .parse()
            .ok()?;
        if !procs::pid_exists(pid) || procs::is_zombie(pid) {
            return None;
        }
        let cmd = procs::read_cmdline(pid)?;
        procs::cmdline_is_vmm(&cmd, &self.settings.cloud_hypervisor, &self.sock(id)).then_some(pid)
    }

    /// Current lifecycle state of one workspace.
    pub async fn info(&self, id: &str) -> Result<VmInfo> {
        check_id(id)?;
        let pid = self
            .pid(id)
            .or_else(|| self.children.lock().unwrap().get(id).and_then(|c| c.id()));
        let sock = self.sock(id);
        let status = if !self.vmm_alive(id) {
            if paths::overlay_path(&self.settings.state_dir, id).is_file() {
                VmStatus::Stopped
            } else {
                VmStatus::Absent
            }
        } else {
            let api = CloudHypervisorApi::new(&sock, self.settings.request_timeout_s);
            match api.info().await {
                Ok(v) => map_ch_state(v["state"].as_str()),
                Err(_) => VmStatus::Unknown,
            }
        };
        Ok(VmInfo {
            workspace_id: id.to_string(),
            status,
            pid,
        })
    }

    /// Stop one VM gracefully; an already-stopped VM is success.
    pub async fn shutdown(&self, id: &str, timeout_s: Option<f64>) -> Result<()> {
        check_id(id)?;
        let lock = self.lock_for(id);
        let _g = lock.lock().await;
        if !self.vmm_alive(id) {
            self.take_child(id);
            self.clear_runtime(id).await;
            return Ok(());
        }
        let timeout = timeout_s.unwrap_or(self.settings.shutdown_timeout_s);
        let deadline = Instant::now() + Duration::from_secs_f64(timeout);
        self.graceful_guest_down(id, deadline).await?;
        self.terminate(id, deadline).await?;
        self.clear_runtime(id).await;
        Ok(())
    }

    async fn graceful_guest_down(&self, id: &str, deadline: Instant) -> Result<()> {
        let api = CloudHypervisorApi::new(&self.sock(id), self.settings.request_timeout_s);
        let mut next_press = Instant::now();
        loop {
            if Instant::now() >= next_press {
                match api.power_button().await {
                    Ok(()) => next_press = Instant::now() + POWER_REPRESS,
                    // The VMM died or hung: SIGTERM is the right next step.
                    Err(MicrovmError::Timeout(m)) => return Err(MicrovmError::Timeout(m)),
                    Err(_) => return Ok(()),
                }
            }
            match api.info().await {
                Ok(v) if matches!(v["state"].as_str(), Some("Created") | Some("Shutdown")) => {
                    return Ok(());
                }
                Ok(_) => {}
                Err(_) => return Ok(()),
            }
            if Instant::now() >= deadline {
                return Err(MicrovmError::Timeout(
                    "guest did not power off within the shutdown deadline".into(),
                ));
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// SIGTERM the VMM and wait for exit (guest already down).
    async fn terminate(&self, id: &str, deadline: Instant) -> Result<()> {
        let remaining = deadline.saturating_duration_since(Instant::now()).max(POLL);
        if let Some(mut child) = self.take_child(id) {
            if let Some(pid) = child.id() {
                procs::signal(pid, libc::SIGTERM);
            }
            return match tokio::time::timeout(remaining, child.wait()).await {
                Ok(_) => Ok(()),
                Err(_) => {
                    self.children.lock().unwrap().insert(id.to_string(), child);
                    Err(MicrovmError::Timeout(format!(
                        "cloud-hypervisor for {id} did not exit after SIGTERM (shutdown deadline exhausted)"
                    )))
                }
            };
        }
        if let Some(pid) = self.pid(id) {
            procs::signal(pid, libc::SIGTERM);
            let end = Instant::now() + remaining;
            while Instant::now() < end {
                if self.pid(id).is_none() {
                    return Ok(());
                }
                tokio::time::sleep(POLL).await;
            }
        }
        Ok(())
    }

    /// Immediate stop; killing an absent VM is success.
    pub async fn kill(&self, id: &str) -> Result<()> {
        check_id(id)?;
        let lock = self.lock_for(id);
        let _g = lock.lock().await;
        self.kill_locked(id).await;
        Ok(())
    }

    async fn kill_locked(&self, id: &str) {
        if let Some(mut child) = self.take_child(id) {
            let _ = child.kill().await;
        } else if let Some(pid) = self.pid(id) {
            procs::signal(pid, libc::SIGKILL);
            let end = Instant::now() + Duration::from_secs(5);
            while self.pid(id).is_some() && Instant::now() < end {
                tokio::time::sleep(POLL).await;
            }
        }
        self.clear_runtime(id).await;
    }

    async fn net_detach(&self, id: &str) {
        if let Some(n) = &self.net
            && let Err(e) = n.detach(id).await
        {
            tracing::warn!("network teardown for {id}: {e}");
        }
    }

    async fn clear_runtime(&self, id: &str) {
        self.net_detach(id).await;
        crate::fsproc::stop_shares(&paths::vm_dir(&self.settings.state_dir, id)).await;
        for p in [
            self.sock(id),
            paths::console_socket(&self.settings.state_dir, id),
            paths::pid_file(&self.settings.state_dir, id),
        ] {
            let _ = std::fs::remove_file(p);
        }
    }

    /// Factory reset: drop the root overlay, keep the home volume.
    /// The VM must be stopped; the next launch heals the overlay.
    pub async fn reset(&self, id: &str) -> Result<()> {
        check_id(id)?;
        let lock = self.lock_for(id);
        let _g = lock.lock().await;
        if self.vmm_alive(id) {
            return Err(MicrovmError::failed(format!(
                "workspace {id} is running; stop it before a reset"
            )));
        }
        let _ = std::fs::remove_file(paths::overlay_path(&self.settings.state_dir, id));
        let _ = std::fs::remove_file(paths::seed_path(&self.settings.state_dir, id));
        Ok(())
    }

    /// Remove every artifact (kills a running VMM first).
    pub async fn cleanup(&self, id: &str) -> Result<()> {
        check_id(id)?;
        let lock = self.lock_for(id);
        let _g = lock.lock().await;
        self.kill_locked(id).await;
        let _ = std::fs::remove_dir_all(paths::vm_dir(&self.settings.state_dir, id));
        let _ = std::fs::remove_file(paths::home_volume_path(&self.settings.state_dir, id));
        Ok(())
    }

    /// Connect to the guest's serial console socket (retrying until the
    /// console wait deadline: the VMM opens it a moment after boot).
    pub async fn console(&self, id: &str) -> Result<UnixStream> {
        check_id(id)?;
        let path = paths::console_socket(&self.settings.state_dir, id);
        let deadline =
            Instant::now() + Duration::from_secs_f64(self.settings.console_wait_timeout_s);
        loop {
            match UnixStream::connect(&path).await {
                Ok(s) => return Ok(s),
                Err(e) if Instant::now() >= deadline => {
                    return Err(MicrovmError::failed(format!(
                        "console unavailable for {id} (is the VM running?): {e}"
                    )));
                }
                Err(_) => tokio::time::sleep(POLL).await,
            }
        }
    }
}

fn log_tail(path: &Path, limit: usize) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    let start = data.len().saturating_sub(limit);
    let s = String::from_utf8_lossy(&data[start..]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

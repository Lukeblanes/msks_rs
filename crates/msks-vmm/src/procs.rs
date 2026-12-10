//! Process identity helpers (original: `msks.microvm.local.procs`).

use std::path::Path;

/// Whether a `/proc/<pid>/cmdline` is a VMM serving `sock`: exact-field
/// equality, so `grep cloud-hypervisor` style false positives never match.
pub fn cmdline_is_vmm(cmdline: &[u8], binary: &str, sock: &Path) -> bool {
    let fields: Vec<&[u8]> = cmdline
        .split(|b| *b == 0)
        .filter(|f| !f.is_empty())
        .collect();
    let Some(first) = fields.first() else {
        return false;
    };
    let base = |p: &[u8]| {
        String::from_utf8_lossy(p)
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_string()
    };
    if base(first) != base(binary.as_bytes()) {
        return false;
    }
    let want = sock.to_string_lossy();
    fields
        .windows(2)
        .any(|w| w[0] == b"--api-socket" && String::from_utf8_lossy(w[1]) == want)
}

pub fn read_cmdline(pid: u32) -> Option<Vec<u8>> {
    std::fs::read(format!("/proc/{pid}/cmdline")).ok()
}

/// `kill(pid, 0)`: alive (or alive but not ours).
pub fn pid_exists(pid: u32) -> bool {
    // SAFETY: signal 0 only probes.
    let r = unsafe { libc::kill(pid as i32, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// True if the process is a zombie (exited, not reaped).
pub fn is_zombie(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| {
            s.rsplit_once(')')
                .map(|(_, rest)| rest.trim_start().starts_with('Z'))
        })
        .unwrap_or(false)
}

pub fn signal(pid: u32, sig: i32) {
    // SAFETY: plain kill(2) on a pid we verified by cmdline.
    unsafe {
        libc::kill(pid as i32, sig);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmdline_needs_exact_socket_field() {
        let c = b"/usr/bin/cloud-hypervisor\0--api-socket\0/s/api.sock\0";
        assert!(cmdline_is_vmm(
            c,
            "cloud-hypervisor",
            Path::new("/s/api.sock")
        ));
        assert!(!cmdline_is_vmm(
            c,
            "cloud-hypervisor",
            Path::new("/s/api.sock2")
        ));
        assert!(!cmdline_is_vmm(c, "other", Path::new("/s/api.sock")));
        let grep = b"grep\0cloud-hypervisor\0--api-socket\0/s/api.sock\0";
        assert!(!cmdline_is_vmm(
            grep,
            "cloud-hypervisor",
            Path::new("/s/api.sock")
        ));
        assert!(!cmdline_is_vmm(b"", "cloud-hypervisor", Path::new("/s")));
    }
}

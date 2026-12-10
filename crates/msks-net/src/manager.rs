//! Per-workspace network lifecycle (original: `net/manager`): allocate
//! a /30, create the tap, install the nft table, run DHCP and DNS on
//! the tap, and undo all of it on detach.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use msks_core::settings::NetSettings;
use msks_core::{MicrovmError, Result};
use tokio::task::JoinHandle;

use crate::alloc;
use crate::dhcp::{DhcpServer, SERVER_PORT};
use crate::dns::{DNS_PORT, DnsForwarder, upstream_from_resolv};
use crate::{nft, sock, tools};

/// What the VMM needs and what the services answer with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub tap: String,
    pub mac: String,
    pub guest_ip: Ipv4Addr,
    pub tap_ip: Ipv4Addr,
}

struct Live {
    net: Ipv4Addr,
    att: Attachment,
    tasks: Vec<JoinHandle<()>>,
    /// Cancelled on detach: live forwards end with the tap.
    forwards: tokio_util::sync::CancellationToken,
    /// Remote-proxy ports admitted on the tap's ingress chain.
    remote_ports: Vec<u16>,
}

pub struct NetManager {
    settings: NetSettings,
    state_dir: PathBuf,
    live: Mutex<HashMap<String, Live>>,
    base: tokio::sync::Mutex<bool>,
}

fn parse_upstream(s: &str) -> Option<SocketAddrV4> {
    match s.rsplit_once(':') {
        Some((h, p)) => Some(SocketAddrV4::new(h.parse().ok()?, p.parse().ok()?)),
        None => Some(SocketAddrV4::new(s.parse().ok()?, DNS_PORT)),
    }
}

impl NetManager {
    pub fn new(settings: NetSettings, state_dir: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            settings,
            state_dir,
            live: Default::default(),
            base: tokio::sync::Mutex::new(false),
        })
    }

    pub fn settings(&self) -> &NetSettings {
        &self.settings
    }

    fn upstream(&self) -> Result<SocketAddrV4> {
        match &self.settings.dns_upstream {
            Some(s) => parse_upstream(s).ok_or_else(|| {
                MicrovmError::failed(format!(
                    "MSKSD_EGRESS_DNS_UPSTREAM must be an IPv4 address (optionally :port), got {s:?}"
                ))
            }),
            None => upstream_from_resolv(std::path::Path::new("/etc/resolv.conf")).ok_or_else(
                || MicrovmError::failed("no DNS upstream: set MSKSD_EGRESS_DNS_UPSTREAM"),
            ),
        }
    }

    /// Once per run: check `ip_forward` and install the NAT table.
    async fn ensure_base(&self) -> Result<()> {
        let mut done = self.base.lock().await;
        if *done {
            return Ok(());
        }
        let fwd = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap_or_default();
        if fwd.trim() == "0" {
            return Err(MicrovmError::failed(
                "egress needs net.ipv4.ip_forward=1: set the sysctl net.ipv4.ip_forward and restart msksd",
            ));
        }
        let text = nft::base_ruleset(&self.settings.uplink);
        tools::nft_install(
            &self.settings,
            &self.state_dir,
            nft::BASE_TABLE,
            &text,
            "nft base ruleset",
        )
        .await?;
        *done = true;
        Ok(())
    }

    /// Bring a workspace's network up. Replaces a previous attachment.
    pub async fn attach(&self, id: &str) -> Result<Attachment> {
        self.detach(id).await?;
        self.ensure_base().await?;
        let upstream = self.upstream()?;
        let net = {
            let live = self.live.lock().unwrap();
            let used: Vec<Ipv4Addr> = live.values().map(|l| l.net).collect();
            alloc::allocate(&self.settings.pool, id, &used).ok_or_else(|| {
                MicrovmError::failed(format!(
                    "egress pool {} is exhausted: no free /30 for workspace {id}",
                    self.settings.pool
                ))
            })?
        };
        let att = Attachment {
            tap: alloc::tap_name(id),
            mac: alloc::guest_mac(id),
            guest_ip: alloc::guest_addr(net),
            tap_ip: alloc::tap_addr(net),
        };
        tracing::info!(workspace = id, tap = %att.tap, guest = %att.guest_ip, "attaching network");
        let res = self.bring_up(id, &att, upstream).await;
        match res {
            Ok(tasks) => {
                self.live.lock().unwrap().insert(
                    id.to_string(),
                    Live {
                        forwards: Default::default(),
                        remote_ports: Vec::new(),
                        net,
                        att: att.clone(),
                        tasks,
                    },
                );
                Ok(att)
            }
            Err(e) => {
                let _ = self.tear_down(id, &att.tap).await;
                Err(e)
            }
        }
    }

    async fn bring_up(
        &self,
        id: &str,
        att: &Attachment,
        upstream: SocketAddrV4,
    ) -> Result<Vec<JoinHandle<()>>> {
        let s = &self.settings;
        tools::create_tap(s, &att.tap, &format!("{}/30", att.tap_ip)).await?;
        let text = nft::vm_ruleset(
            id,
            &att.tap,
            &att.guest_ip.to_string(),
            &att.tap_ip.to_string(),
            &s.uplink,
            &[],
        );
        tools::nft_install(
            s,
            &self.state_dir,
            &alloc::table_name(id),
            &text,
            &format!("nft table for {id}"),
        )
        .await?;
        let bind = |port: u16, what: &str| {
            sock::bound_udp(SocketAddrV4::new(sock::ANY, port), &att.tap).map_err(|e| {
                MicrovmError::failed(format!("{what} bind on {} failed: {e}", att.tap))
            })
        };
        let dhcp_sock = bind(SERVER_PORT, "DHCP")?;
        // DNS listens on the tap address itself (the guest asks the gateway).
        let dns_sock = sock::bound_udp(SocketAddrV4::new(att.tap_ip, DNS_PORT), &att.tap)
            .map_err(|e| MicrovmError::failed(format!("DNS bind on {} failed: {e}", att.tap)))?;
        let dhcp = DhcpServer {
            tap_ip: att.tap_ip,
            guest_ip: att.guest_ip,
            netmask: Ipv4Addr::new(255, 255, 255, 252),
            lease_s: s.lease_s as u32,
        };
        let dns = Arc::new(DnsForwarder {
            tap_ip: att.tap_ip,
            guest_ip: att.guest_ip,
            upstream,
            timeout: Duration::from_secs_f64(s.dns_timeout_s),
            gate: None,
        });
        Ok(vec![
            tokio::spawn(async move { dhcp.serve(dhcp_sock).await }),
            tokio::spawn(dns.serve(dns_sock)),
        ])
    }

    async fn tear_down(&self, id: &str, tap: &str) -> Result<()> {
        let t = tools::nft_delete_table(
            &self.settings,
            &alloc::table_name(id),
            &format!("nft teardown for {id}"),
        )
        .await;
        let p = tools::remove_tap(&self.settings, tap).await;
        t.and(p)
    }

    /// Undo an attachment; a workspace with none is success.
    pub async fn detach(&self, id: &str) -> Result<()> {
        let live = self.live.lock().unwrap().remove(id);
        let Some(l) = live else { return Ok(()) };
        l.forwards.cancel();
        for t in &l.tasks {
            t.abort();
        }
        self.tear_down(id, &l.att.tap).await
    }

    /// A TCP stream to the guest's `port`. The dial retries until the
    /// deadline: a freshly booted guest races DHCP against its services, so
    /// a refusal in that window is bring-up, not failure. The token ends
    /// the forward when the workspace's network is torn down.
    pub async fn forward_stream(
        &self,
        id: &str,
        port: u16,
        wait: std::time::Duration,
    ) -> Result<(tokio::net::TcpStream, tokio_util::sync::CancellationToken)> {
        let (att, token) = {
            let live = self.live.lock().unwrap();
            let l = live.get(id).ok_or_else(|| {
                MicrovmError::failed(format!(
                    "workspace {id} has no live network attachment (not running, or created without egress)"
                ))
            })?;
            (l.att.clone(), l.forwards.child_token())
        };
        let deadline = tokio::time::Instant::now() + wait;
        let addr = SocketAddrV4::new(att.guest_ip, port);
        let mut last: String;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(
                left.max(std::time::Duration::from_millis(1)),
                tokio::net::TcpStream::connect(addr),
            )
            .await
            {
                Ok(Ok(s)) => return Ok((s, token)),
                Ok(Err(e)) => last = e.to_string(),
                Err(_) => last = "timed out".into(),
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(MicrovmError::failed(format!(
                    "could not reach {addr} within {:.0}s: {last}",
                    wait.as_secs_f64()
                )));
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    }

    /// Swap the tap's admission for exactly `ports` (live remote proxies),
    /// in one nft transaction.
    pub async fn set_remote_ports(&self, id: &str, ports: &[u16]) -> Result<()> {
        let att = {
            let live = self.live.lock().unwrap();
            match live.get(id) {
                Some(l) => l.att.clone(),
                None => return Ok(()),
            }
        };
        let text = nft::vm_ruleset(
            id,
            &att.tap,
            &att.guest_ip.to_string(),
            &att.tap_ip.to_string(),
            &self.settings.uplink,
            ports,
        );
        tools::nft_replace(
            &self.settings,
            &self.state_dir,
            &alloc::table_name(id),
            &text,
            &format!("nft admission for {id}"),
        )
        .await?;
        if let Some(l) = self.live.lock().unwrap().get_mut(id) {
            l.remote_ports = ports.to_vec();
        }
        Ok(())
    }

    pub fn attachment(&self, id: &str) -> Option<Attachment> {
        self.live.lock().unwrap().get(id).map(|l| l.att.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Fake `ip` and `nft` that append their argv to a log file.
    fn fake_tool(dir: &std::path::Path, name: &str, log: &std::path::Path) -> String {
        let p = dir.join(name);
        std::fs::write(
            &p,
            format!("#!/bin/sh\necho \"{name} $@\" >> {}\nif [ \"$1\" = -f ]; then cat \"$2\" >> {}; fi\n", log.display(), log.display()),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn upstream_parsing() {
        assert_eq!(parse_upstream("9.9.9.9").unwrap().to_string(), "9.9.9.9:53");
        assert_eq!(parse_upstream("9.9.9.9:5353").unwrap().port(), 5353);
        assert!(parse_upstream("nope").is_none());
    }

    #[tokio::test]
    async fn attach_and_detach_issue_the_expected_commands() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("log");
        let s = NetSettings {
            ip_tool: fake_tool(d.path(), "ip", &log),
            nft_tool: fake_tool(d.path(), "nft", &log),
            dns_upstream: Some("127.0.0.1:9".into()),
            ..Default::default()
        };
        let m = NetManager::new(s, d.path().join("state"));
        // Binding to a device and port 67 needs root; without it we still
        // see the tap and table steps before the bind error.
        let r = m.attach("abc").await;
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(
            text.contains("ip tuntap add dev msks-ba7816bf8f mode tap"),
            "{text}"
        );
        assert!(text.contains("table inet msks-egress"));
        assert!(text.contains("table inet msks-e-ba7816bf8f"));
        if r.is_err() {
            // Failure path rolled back: tap deleted, table deleted.
            assert!(text.contains("ip link del dev msks-ba7816bf8f"));
            assert!(text.contains("nft delete table inet msks-e-ba7816bf8f"));
            assert!(m.attachment("abc").is_none());
        } else {
            m.detach("abc").await.unwrap();
            assert!(m.attachment("abc").is_none());
        }
    }
}

//! Per-tap DNS forwarder (original: `net/dns.py`). Phase 4 serves the
//! local names and relays everything else to the upstream resolver;
//! the consent gate (NXDOMAIN off-list, name learning) is phase 6.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;

use crate::dnsmsg::{self, CLASS_IN, TYPE_A};

pub const DNS_PORT: u16 = 53;
/// Every tap's resolver answers this with the tap's own address.
pub const GATEWAY_HOST: &str = "host.msks";
/// The daemon's secret-probe endpoint name.
pub const PROBE_HOST: &str = "secretprobe.msks";
const MAX_DATAGRAM: usize = 65535;

/// First nameserver of a resolv.conf.
pub fn upstream_from_resolv(path: &std::path::Path) -> Option<SocketAddrV4> {
    let text = std::fs::read_to_string(path).ok()?;
    text.lines().find_map(|l| {
        let mut f = l.split_whitespace();
        match (f.next(), f.next()) {
            (Some("nameserver"), Some(ip)) => {
                ip.parse().ok().map(|ip| SocketAddrV4::new(ip, DNS_PORT))
            }
            _ => None,
        }
    })
}

/// One workspace's resolver.
#[derive(Clone)]
pub struct DnsForwarder {
    /// The tap address the resolver listens on (also the `host.msks` answer).
    pub tap_ip: Ipv4Addr,
    /// Only this source is answered.
    pub guest_ip: Ipv4Addr,
    pub upstream: SocketAddrV4,
    pub timeout: Duration,
    /// Consent gate for static/interactive workspaces.
    pub gate: Option<crate::consent::DnsGate>,
}

impl DnsForwarder {
    /// The local answer for a well-known name, if the query is for one.
    pub fn local_answer(&self, query: &[u8]) -> Option<Vec<u8>> {
        let q = dnsmsg::parse_query(query)?;
        if q.qclass != CLASS_IN || (q.name != GATEWAY_HOST && q.name != PROBE_HOST) {
            return None;
        }
        Some(if q.qtype == TYPE_A {
            dnsmsg::a_answer_for(query, self.tap_ip, 60)
        } else {
            dnsmsg::nodata_for(query)
        })
    }

    /// One upstream round trip; `None` on timeout or error (silence).
    pub async fn exchange(&self, query: &[u8]) -> Option<Vec<u8>> {
        let up = UdpSocket::bind("0.0.0.0:0").await.ok()?;
        up.send_to(query, self.upstream).await.ok()?;
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let (n, _) = tokio::time::timeout(self.timeout, up.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        buf.truncate(n);
        Some(buf)
    }

    /// Dispatch datagrams until the socket errors out.
    pub async fn serve(self: Arc<Self>, sock: UdpSocket) {
        let sock = Arc::new(sock);
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                return;
            };
            match from {
                SocketAddr::V4(f) if *f.ip() == self.guest_ip => {}
                _ => continue, // not this tap's guest: dropped unread
            }
            let query = buf[..n].to_vec();
            let (me, sock) = (self.clone(), sock.clone());
            tokio::spawn(async move {
                let answer = match (me.local_answer(&query), &me.gate) {
                    (Some(a), _) => Some(a),
                    (None, Some(g)) => g.handle(&query, || me.exchange(&query)).await,
                    (None, None) => me.exchange(&query).await,
                };
                if let Some(a) = answer {
                    let _ = sock.send_to(&a, from).await;
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsmsg::tests::query;

    fn fwd(upstream: SocketAddrV4) -> DnsForwarder {
        DnsForwarder {
            tap_ip: "10.0.0.2".parse().unwrap(),
            guest_ip: Ipv4Addr::LOCALHOST,
            upstream,
            timeout: Duration::from_millis(500),
            gate: None,
        }
    }

    #[test]
    fn local_names_answer_a_and_nodata() {
        let f = fwd(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9));
        let a = f.local_answer(&query(1, "host.msks", 1)).unwrap();
        assert_eq!(dnsmsg::parse_a_records(&a)[0].0, "10.0.0.2");
        let a = f.local_answer(&query(1, "secretprobe.msks", 1)).unwrap();
        assert_eq!(dnsmsg::parse_a_records(&a).len(), 1);
        let aaaa = f.local_answer(&query(1, "host.msks", 28)).unwrap();
        assert_eq!((aaaa[3] & 15, aaaa[7]), (0, 0));
        assert!(f.local_answer(&query(1, "example.com", 1)).is_none());
    }

    #[test]
    fn resolv_conf_first_nameserver() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("r");
        std::fs::write(&p, "search x\nnameserver 9.9.9.9\nnameserver 1.1.1.1\n").unwrap();
        assert_eq!(upstream_from_resolv(&p).unwrap().to_string(), "9.9.9.9:53");
        assert!(upstream_from_resolv(&d.path().join("none")).is_none());
    }

    #[tokio::test]
    async fn relays_and_answers_only_its_guest() {
        // A fake upstream that answers every query with 1.2.3.4.
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(up_addr) = up.local_addr().unwrap() else {
            unreachable!()
        };
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            loop {
                let (n, from) = up.recv_from(&mut b).await.unwrap();
                let ans = dnsmsg::a_answer_for(&b[..n], "1.2.3.4".parse().unwrap(), 30);
                up.send_to(&ans, from).await.unwrap();
            }
        });
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(Arc::new(fwd(up_addr)).serve(sock));
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c.send_to(&query(5, "example.com", 1), addr).await.unwrap();
        let mut b = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), c.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dnsmsg::parse_a_records(&b[..n])[0].0, "1.2.3.4");
        c.send_to(&query(6, "host.msks", 1), addr).await.unwrap();
        let (n, _) = c.recv_from(&mut b).await.unwrap();
        assert_eq!(dnsmsg::parse_a_records(&b[..n])[0].0, "10.0.0.2");
    }
}

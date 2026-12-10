//! Connection-attempt consumer (original: `net/nfq.py` `FlowConsumer`).
//!
//! Every new TCP connection from a gated guest lands on the NFQUEUE.
//! [`FlowConsumer::decide`] turns one queued packet into a verdict,
//! pinning the destination in nft so later packets skip the queue.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::consent::{ConsentPort, Enforcer, Verdict};
use crate::names::Names;
use crate::nfq::NfQueue;

pub const VERDICT_TTL: Duration = Duration::from_secs(120);
pub const VERDICT_CACHE_MAX: usize = 4096;

type FlowKey = (u16, Ipv4Addr, u16);

/// `(source port, destination, destination port)` of a TCP/IPv4 packet.
pub fn parse_flow(p: &[u8]) -> Option<FlowKey> {
    if p.len() < 20 || p[0] >> 4 != 4 || p[9] != 6 {
        return None;
    }
    let ihl = ((p[0] & 15) as usize) * 4;
    if ihl < 20 || p.len() < ihl + 4 {
        return None;
    }
    let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
    let sport = u16::from_be_bytes([p[ihl], p[ihl + 1]]);
    let dport = u16::from_be_bytes([p[ihl + 2], p[ihl + 3]]);
    Some((sport, dst, dport))
}

pub struct FlowConsumer {
    pub ws: String,
    pub port: Arc<dyn ConsentPort>,
    pub names: Arc<Names>,
    pub enforcer: Arc<dyn Enforcer>,
    /// Whether this workspace asks a human (shared addresses are not pinned by name).
    pub interactive: bool,
    cache: Mutex<HashMap<FlowKey, (bool, Instant)>>,
    inflight: Mutex<HashSet<FlowKey>>,
}

impl FlowConsumer {
    pub fn new(
        ws: &str,
        port: Arc<dyn ConsentPort>,
        names: Arc<Names>,
        enforcer: Arc<dyn Enforcer>,
        interactive: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            ws: ws.into(),
            port,
            names,
            enforcer,
            interactive,
            cache: Default::default(),
            inflight: Default::default(),
        })
    }

    fn cached(&self, k: &FlowKey) -> Option<bool> {
        let mut c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        match c.get(k) {
            Some((v, exp)) if *exp > Instant::now() => Some(*v),
            Some(_) => {
                c.remove(k);
                None
            }
            None => None,
        }
    }

    fn remember(&self, k: FlowKey, accept: bool) {
        let mut c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if c.len() >= VERDICT_CACHE_MAX {
            c.clear();
        }
        c.insert(k, (accept, Instant::now() + VERDICT_TTL));
    }

    /// The verdict for one queued packet: `true` = accept.
    pub async fn decide(&self, payload: &[u8]) -> bool {
        let Some(key) = parse_flow(payload) else {
            return false;
        };
        if let Some(v) = self.cached(&key) {
            return v;
        }
        // A retransmitted SYN while the first is being decided: drop it.
        if !self
            .inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key)
        {
            return false;
        }
        let accept = self.resolve(key).await;
        self.inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&key);
        self.remember(key, accept);
        accept
    }

    async fn resolve(&self, (sport, dst, dport): FlowKey) -> bool {
        let ip = dst.to_string();
        let name = self.names.host_for(&ip);
        let host = name.clone().unwrap_or_else(|| ip.clone());
        let verdict = match self.port.remembered(&self.ws, Some(&host), dport) {
            Some(v) => v,
            None => self.port.hold(&self.ws, &host, dport).await,
        };
        let shared = self.interactive && name.is_some() && self.names.shared(&ip);
        match verdict {
            Verdict::Allow { ttl } => {
                if !shared && ttl > 0.0 {
                    self.enforcer.allow(&ip, Some(dport), ttl).await;
                }
                true
            }
            Verdict::Deny { ttl } => {
                let s = shared.then_some(sport);
                self.enforcer.reject(&ip, s, dport, ttl).await;
                false
            }
        }
    }

    /// Serve a bound queue until it errors out (the queue is unbound on drop).
    pub async fn run(self: Arc<Self>, q: Arc<NfQueue>) {
        loop {
            let Ok(pkts) = q.recv().await else { return };
            for p in pkts {
                let (me, q) = (self.clone(), q.clone());
                tokio::spawn(async move {
                    let ok = me.decide(&p.payload).await;
                    let _ = q.verdict(p.id, ok);
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consent::tests::Rec;
    use crate::consent::{Fut, QueryDecision};

    struct Port(Option<Verdict>, Verdict);
    impl ConsentPort for Port {
        fn policy(&self, ws: &str) -> msks_core::egress::EgressPolicy {
            msks_core::egress::EgressPolicy::new(ws, "allow", &[])
        }
        fn classify(&self, _: &str, _: &str) -> Fut<QueryDecision> {
            Box::pin(async { QueryDecision::Record })
        }
        fn remembered(&self, _: &str, _: Option<&str>, _: u16) -> Option<Verdict> {
            self.0
        }
        fn hold(&self, _: &str, _: &str, _: u16) -> Fut<Verdict> {
            let v = self.1;
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                v
            })
        }
    }

    fn syn(sport: u16, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[9] = 6;
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    fn consumer(port: Port, interactive: bool) -> (Arc<FlowConsumer>, Arc<Rec>, Arc<Names>) {
        let rec = Arc::new(Rec::default());
        let names = Arc::new(Names::default());
        (
            FlowConsumer::new("w", Arc::new(port), names.clone(), rec.clone(), interactive),
            rec,
            names,
        )
    }

    #[test]
    fn parses_tcp_and_refuses_the_rest() {
        let p = syn(40000, [1, 2, 3, 4], 443);
        assert_eq!(
            parse_flow(&p),
            Some((40000, Ipv4Addr::new(1, 2, 3, 4), 443))
        );
        let mut udp = p.clone();
        udp[9] = 17;
        assert!(parse_flow(&udp).is_none());
        assert!(parse_flow(&p[..10]).is_none());
    }

    #[tokio::test]
    async fn allow_pins_and_accepts_then_caches() {
        let (c, rec, _) = consumer(Port(None, Verdict::Allow { ttl: 60.0 }), true);
        let p = syn(1000, [1, 2, 3, 4], 443);
        assert!(c.decide(&p).await);
        assert!(c.decide(&p).await);
        assert_eq!(
            rec.0.lock().unwrap().as_slice(),
            ["allow 1.2.3.4 Some(443) 60"]
        );
    }

    #[tokio::test]
    async fn deny_rejects_and_duplicates_in_flight_drop() {
        let (c, rec, _) = consumer(Port(None, Verdict::Deny { ttl: 10.0 }), true);
        let p = syn(1000, [1, 2, 3, 4], 443);
        let (a, b) = tokio::join!(c.decide(&p), c.decide(&p));
        assert!(!a && !b);
        assert_eq!(
            rec.0.lock().unwrap().as_slice(),
            ["reject 1.2.3.4 None 443 10"]
        );
    }

    #[tokio::test]
    async fn shared_address_is_not_pinned_by_name() {
        let (c, rec, names) = consumer(
            Port(
                Some(Verdict::Allow { ttl: 60.0 }),
                Verdict::Deny { ttl: 1.0 },
            ),
            true,
        );
        let r = vec![("1.2.3.4".to_string(), 60)];
        names.remember("a.test", &r);
        names.remember("b.test", &r);
        assert!(c.decide(&syn(1000, [1, 2, 3, 4], 443)).await);
        assert!(rec.0.lock().unwrap().is_empty());
        let (c, rec, names) = consumer(
            Port(
                Some(Verdict::Deny { ttl: 10.0 }),
                Verdict::Deny { ttl: 1.0 },
            ),
            true,
        );
        names.remember("a.test", &r);
        names.remember("b.test", &r);
        assert!(!c.decide(&syn(1000, [1, 2, 3, 4], 443)).await);
        assert_eq!(
            rec.0.lock().unwrap().as_slice(),
            ["reject 1.2.3.4 Some(1000) 443 10"]
        );
    }
}

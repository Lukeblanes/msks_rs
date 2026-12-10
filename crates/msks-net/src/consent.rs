//! The seam between the data plane (DNS, NFQUEUE, nft) and the consent
//! engine that lives in `msksd` (original: `consent/coordinator.py`).
//!
//! The net crate asks questions through [`ConsentPort`] and applies
//! the answers through [`Enforcer`]; neither knows about the store, the
//! events websocket or deciders.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use msks_core::egress::{EgressPolicy, covers, ports_for};

use crate::dnsmsg;
use crate::names::Names;

pub type Fut<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// What the resolver does with a query for `name`.
#[derive(Debug, Clone, PartialEq)]
pub enum QueryDecision {
    /// Forward and pin the answer's addresses (`ports`: None = all) for at
    /// most `cap` seconds.
    Learn {
        ports: Option<Vec<u16>>,
        cap: Option<f64>,
    },
    /// Forward, remember the name, pin nothing (flows are decided later).
    Record,
    /// Answer NXDOMAIN without asking upstream.
    Nxdomain,
}

/// A decision about one connection attempt.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Verdict {
    /// Let it through and pin the destination for `ttl` seconds.
    Allow { ttl: f64 },
    /// Refuse it; `ttl` is how long the RST window lasts.
    Deny { ttl: f64 },
}

/// The engine, as seen from the data plane.
pub trait ConsentPort: Send + Sync {
    /// The workspace's current enforcement posture (from its row).
    fn policy(&self, ws: &str) -> EgressPolicy;
    /// Resolver gate for names the allow list does not already cover.
    fn classify(&self, ws: &str, name: &str) -> Fut<QueryDecision>;
    /// A verdict already known for this destination (session memory).
    fn remembered(&self, ws: &str, host: Option<&str>, port: u16) -> Option<Verdict>;
    /// Ask for a verdict; resolves when a decider answers, the hold times
    /// out, or the engine refuses fast.
    fn hold(&self, ws: &str, host: &str, port: u16) -> Fut<Verdict>;
}

/// Kernel-side effects the data plane needs.
pub trait Enforcer: Send + Sync {
    fn allow(&self, ip: &str, port: Option<u16>, ttl: f64) -> Fut<()>;
    /// Reject SYNs to `ip:port` (one source port when `sport` is set).
    fn reject(&self, ip: &str, sport: Option<u16>, port: u16, ttl: f64) -> Fut<()>;
    /// Drop pins made on behalf of a name now sharing `ip` with another.
    fn retract(&self, ip: &str) -> Fut<()>;
}

/// The resolver's view of one workspace's consent state.
#[derive(Clone)]
pub struct DnsGate {
    pub ws: String,
    pub port: Arc<dyn ConsentPort>,
    pub policy: Arc<RwLock<EgressPolicy>>,
    pub names: Arc<Names>,
    pub enforcer: Arc<dyn Enforcer>,
}

impl DnsGate {
    pub fn policy(&self) -> EgressPolicy {
        self.policy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Answer `query` for a gated workspace; `forward` is the upstream
    /// round trip. `None` means silence.
    pub async fn handle<F, Fu>(&self, query: &[u8], forward: F) -> Option<Vec<u8>>
    where
        F: FnOnce() -> Fu,
        Fu: Future<Output = Option<Vec<u8>>>,
    {
        let policy = self.policy();
        let Some(q) = dnsmsg::parse_query(query) else {
            return forward().await;
        };
        if !policy.gated() {
            return forward().await;
        }
        let name = q.name.to_lowercase();
        let key = format!("{name}/{}/{}", q.qtype, q.qclass).into_bytes();
        let id = u16::from_be_bytes([query[0], query[1]]);
        if let Some(cached) = self.names.cache_get(&key) {
            return Some(dnsmsg::rewrite_id(&cached, id));
        }
        let ports = ports_for(&name, &policy.host_specs());
        let decision = if covers(&ports) {
            QueryDecision::Learn { ports, cap: None }
        } else {
            self.port.classify(&self.ws, &name).await
        };
        if decision == QueryDecision::Nxdomain {
            return Some(dnsmsg::nxdomain_for(query));
        }
        let answer = forward().await?;
        let records = dnsmsg::parse_a_records(&answer);
        if records.is_empty() {
            return Some(answer);
        }
        let shared = self.names.remember(&name, &records);
        if policy.interactive() {
            for ip in shared {
                self.enforcer.retract(&ip).await;
            }
        }
        if let QueryDecision::Learn { ports, cap } = decision {
            for (ip, ttl) in &records {
                let mut t = *ttl as f64;
                if let Some(c) = cap {
                    t = t.min(c);
                }
                let t = t.max(1.0);
                match &ports {
                    None => self.enforcer.allow(ip, None, t).await,
                    Some(ps) => {
                        for p in ps {
                            self.enforcer.allow(ip, Some(*p), t).await;
                        }
                    }
                }
            }
        }
        self.names.cache_put(&key, &answer, &records);
        Some(answer)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::dnsmsg::tests::query;
    use std::sync::Mutex;

    pub struct FakePort(pub QueryDecision);
    impl ConsentPort for FakePort {
        fn policy(&self, ws: &str) -> EgressPolicy {
            EgressPolicy::new(ws, "allow", &[])
        }
        fn classify(&self, _: &str, _: &str) -> Fut<QueryDecision> {
            let d = self.0.clone();
            Box::pin(async move { d })
        }
        fn remembered(&self, _: &str, _: Option<&str>, _: u16) -> Option<Verdict> {
            None
        }
        fn hold(&self, _: &str, _: &str, _: u16) -> Fut<Verdict> {
            Box::pin(async { Verdict::Deny { ttl: 10.0 } })
        }
    }

    #[derive(Default)]
    pub struct Rec(pub Mutex<Vec<String>>);
    impl Enforcer for Rec {
        fn allow(&self, ip: &str, port: Option<u16>, ttl: f64) -> Fut<()> {
            self.0
                .lock()
                .unwrap()
                .push(format!("allow {ip} {port:?} {ttl}"));
            Box::pin(async {})
        }
        fn reject(&self, ip: &str, sport: Option<u16>, port: u16, ttl: f64) -> Fut<()> {
            self.0
                .lock()
                .unwrap()
                .push(format!("reject {ip} {sport:?} {port} {ttl}"));
            Box::pin(async {})
        }
        fn retract(&self, ip: &str) -> Fut<()> {
            self.0.lock().unwrap().push(format!("retract {ip}"));
            Box::pin(async {})
        }
    }

    fn gate(mode: &str, specs: &[&str], d: QueryDecision) -> (DnsGate, Arc<Rec>) {
        let rec = Arc::new(Rec::default());
        let specs: Vec<String> = specs.iter().map(|s| s.to_string()).collect();
        (
            DnsGate {
                ws: "w".into(),
                port: Arc::new(FakePort(d)),
                policy: Arc::new(RwLock::new(EgressPolicy::new("w", mode, &specs))),
                names: Arc::new(Names::default()),
                enforcer: rec.clone(),
            },
            rec,
        )
    }

    fn upstream(q: &[u8]) -> Vec<u8> {
        dnsmsg::a_answer_for(q, "1.2.3.4".parse().unwrap(), 20)
    }

    #[tokio::test]
    async fn allowlisted_name_is_learned_on_its_ports() {
        let (g, rec) = gate("static", &["example.com:443"], QueryDecision::Nxdomain);
        let q = query(1, "example.com", 1);
        let a = g.handle(&q, || async { Some(upstream(&q)) }).await.unwrap();
        assert_eq!(dnsmsg::parse_a_records(&a)[0].0, "1.2.3.4");
        assert_eq!(rec.0.lock().unwrap()[0], "allow 1.2.3.4 Some(443) 20");
        // Second ask comes from the cache, upstream not consulted.
        let q2 = query(9, "example.com", 1);
        let a = g.handle(&q2, || async { None }).await.unwrap();
        assert_eq!(u16::from_be_bytes([a[0], a[1]]), 9);
    }

    #[tokio::test]
    async fn unlisted_name_follows_the_engine() {
        let (g, rec) = gate("static", &[], QueryDecision::Nxdomain);
        let q = query(1, "evil.test", 1);
        let a = g
            .handle(&q, || async { panic!("no upstream") })
            .await
            .unwrap();
        assert_eq!(a[3] & 15, 3);
        let (g, rec2) = gate("interactive", &[], QueryDecision::Record);
        let a = g.handle(&q, || async { Some(upstream(&q)) }).await.unwrap();
        assert_eq!(dnsmsg::parse_a_records(&a).len(), 1);
        assert!(rec.0.lock().unwrap().is_empty() && rec2.0.lock().unwrap().is_empty());
        let (g, rec3) = gate(
            "interactive",
            &[],
            QueryDecision::Learn {
                ports: Some(vec![22]),
                cap: Some(5.0),
            },
        );
        g.handle(&q, || async { Some(upstream(&q)) }).await.unwrap();
        assert_eq!(rec3.0.lock().unwrap()[0], "allow 1.2.3.4 Some(22) 5");
    }

    #[tokio::test]
    async fn second_name_on_one_address_retracts_in_interactive() {
        let (g, rec) = gate("interactive", &[], QueryDecision::Record);
        for n in ["a.test", "b.test"] {
            let q = query(1, n, 1);
            g.handle(&q, || async { Some(upstream(&q)) }).await.unwrap();
        }
        assert_eq!(rec.0.lock().unwrap().as_slice(), ["retract 1.2.3.4"]);
    }

    #[tokio::test]
    async fn allow_mode_is_untouched() {
        let (g, _) = gate("allow", &[], QueryDecision::Nxdomain);
        let q = query(1, "x.test", 1);
        assert!(
            g.handle(&q, || async { Some(upstream(&q)) })
                .await
                .is_some()
        );
    }
}

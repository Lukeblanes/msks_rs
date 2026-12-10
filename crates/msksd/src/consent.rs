//! The consent engine (original: `consent/coordinator.py`,
//! `consent/deciders.py`): holds for interactive workspaces, session
//! memory, the decider registry, and the `egress.*` events. The data
//! plane in `msks-net` reaches it through [`ConsentPort`].

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use msks_core::egress::{EgressPolicy, ONCE_REJECT_S, duration_ttl};
use msks_core::settings::NetSettings;
use msks_net::consent::{ConsentPort, Fut, QueryDecision, Verdict};
use msks_net::manager::NetManager;
use msks_store::{Store, Viewer};
use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::events::EventHub;

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

type Key = (String, Option<u16>);
type Table = HashMap<String, HashMap<Key, f64>>;

struct Hold {
    ws: String,
    owner: Option<u32>,
    tx: oneshot::Sender<Verdict>,
    timeout: tokio::task::AbortHandle,
}

#[derive(Default)]
struct State {
    holds: HashMap<String, Hold>,
    allows: Table,
    denies: Table,
    deciders: HashMap<u64, HashSet<String>>,
    next_client: u64,
}

fn matching(t: &Table, ws: &str, host: &str, port: u16) -> Option<f64> {
    let n = now();
    t.get(ws)?
        .iter()
        .filter(|((h, p), exp)| **exp > n && h == host && p.is_none_or(|p| p == port))
        .map(|(_, exp)| exp - n)
        .fold(None, |a: Option<f64>, x| Some(a.map_or(x, |a| a.max(x))))
}

fn remember(t: &mut Table, ws: &str, host: &str, port: Option<u16>, ttl: f64) {
    let e = t
        .entry(ws.into())
        .or_default()
        .entry((host.into(), port))
        .or_insert(0.0);
    *e = e.max(now() + ttl);
}

pub struct ConsentEngine {
    store: Store,
    hub: Arc<EventHub>,
    net: Option<Arc<NetManager>>,
    timeout: Duration,
    rate_limit: u64,
    retention_days: i64,
    row_cap: i64,
    state: Mutex<State>,
}

fn public(row: &Value) -> Value {
    let mut r = row.clone();
    if let Some(o) = r.as_object_mut() {
        o.remove("hmac");
    }
    r
}

impl ConsentEngine {
    pub fn new(
        store: Store,
        hub: Arc<EventHub>,
        net: Option<Arc<NetManager>>,
        s: &NetSettings,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            hub,
            net,
            timeout: Duration::from_secs_f64(s.consent_timeout_s),
            rate_limit: s.consent_rate_limit,
            retention_days: s.consent_retention_days as i64,
            row_cap: s.consent_row_cap as i64,
            state: Mutex::new(State::default()),
        })
    }

    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The adapter the net crate talks to.
    pub fn port(self: &Arc<Self>) -> Arc<dyn ConsentPort> {
        Arc::new(Port(self.clone()))
    }

    /// Startup: holds left pending by the previous run can never resolve.
    pub fn reap_startup(&self) {
        match self.store.consent_expire_all_pending() {
            Ok(n) if n > 0 => tracing::info!("consent: expired {n} orphaned pending holds"),
            Ok(_) => {}
            Err(e) => tracing::warn!("consent: reaping pending holds failed: {e}"),
        }
    }

    /// Hourly pruning of old rows.
    pub fn spawn_prune(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                let (s, d, c) = (me.store.clone(), me.retention_days, me.row_cap);
                let _ = tokio::task::spawn_blocking(move || s.consent_prune(d, c)).await;
            }
        });
    }

    // --- deciders -----------------------------------------------------

    pub fn new_client(&self) -> u64 {
        let mut s = self.st();
        s.next_client += 1;
        s.next_client
    }

    pub fn register_decider(&self, client: u64, ws: &str) {
        self.st()
            .deciders
            .entry(client)
            .or_default()
            .insert(ws.into());
    }

    pub fn deregister(&self, client: u64) {
        self.st().deciders.remove(&client);
    }

    fn has_decider(&self, ws: &str) -> bool {
        self.st().deciders.values().any(|w| w.contains(ws))
    }

    // --- frames -----------------------------------------------------------

    fn publish(&self, event: &str, data: Value, owner: Option<u32>) {
        self.hub.publish(event, data, owner);
    }

    fn owner_of(&self, ws: &str) -> Option<u32> {
        self.store
            .resolve(ws, Viewer::Daemon)
            .ok()
            .flatten()
            .map(|w| w.owner_uid)
    }

    /// Mode, allow list and in-effect verdicts of a workspace.
    pub fn rules_frame(&self, ws: &str) -> Option<Value> {
        let w = self.store.resolve(ws, Viewer::Daemon).ok().flatten()?;
        let active = self.store.consent_list_active(&w.id).unwrap_or_default();
        let by = |d: &str| -> Vec<Value> {
            active
                .iter()
                .filter(|r| r["decision"] == d)
                .map(public)
                .collect()
        };
        Some(json!({
            "workspace_id": w.id,
            "mode": if w.egress_mode.is_empty() { "allow" } else { &w.egress_mode },
            "allow_list": w.egress_allowlist,
            "allowed": by("allowed"),
            "denied": by("denied"),
        }))
    }

    pub fn broadcast_rules(&self, ws: &str) {
        if let Some(f) = self.rules_frame(ws) {
            self.publish("egress.rules", f, self.owner_of(ws));
        }
    }

    fn request_frame(&self, row: &Value) -> Value {
        let mut r = public(row);
        r["expires_at"] =
            json!(row["requested_at"].as_f64().unwrap_or_else(now) + self.timeout.as_secs_f64());
        r
    }

    /// Pending holds still live, as `egress.request` data (decider replay).
    pub fn snapshot(&self, ws: &str) -> Vec<Value> {
        let live: HashSet<String> = self.st().holds.keys().cloned().collect();
        self.store
            .consent_list(ws, Some("pending"), 1000)
            .unwrap_or_default()
            .iter()
            .filter(|r| r["id"].as_str().is_some_and(|i| live.contains(i)))
            .map(|r| json!({"workspace_id": ws, "request": self.request_frame(r)}))
            .collect()
    }

    // --- the hold ---------------------------------------------------------

    fn policy_of(&self, ws: &str) -> EgressPolicy {
        match self.store.resolve(ws, Viewer::Daemon) {
            Ok(Some(w)) => EgressPolicy::new(&w.id, &w.egress_mode, &w.egress_allowlist),
            _ => EgressPolicy::new(ws, "allow", &[]),
        }
    }

    fn deny_fast(&self, ws: &str, host: &str, port: u16) -> Verdict {
        let _ = self.store.consent_record_policy("denied", ws, host, port);
        Verdict::Deny { ttl: ONCE_REJECT_S }
    }

    fn start_hold(self: &Arc<Self>, ws: &str, host: &str, port: u16) -> Fut<Verdict> {
        // A verdict a human gave earlier (or before a restart) still stands.
        if let Ok(Some(row)) = self.store.consent_active_verdict(ws, host, port) {
            let ttl = row["duration"].as_str().and_then(duration_ttl);
            let v = if row["decision"] == "allowed" {
                Verdict::Allow {
                    ttl: ttl.unwrap_or(0.0),
                }
            } else {
                Verdict::Deny {
                    ttl: ttl.unwrap_or(ONCE_REJECT_S),
                }
            };
            return Box::pin(async move { v });
        }
        if !self.has_decider(ws) {
            let v = self.deny_fast(ws, host, port);
            return Box::pin(async move { v });
        }
        if self
            .store
            .consent_has_pending(ws, host, port)
            .unwrap_or(false)
        {
            return Box::pin(async { Verdict::Deny { ttl: ONCE_REJECT_S } });
        }
        if self.rate_limit > 0
            && self.store.consent_count_pending(ws).unwrap_or(0) >= self.rate_limit
        {
            return Box::pin(async { Verdict::Deny { ttl: ONCE_REJECT_S } });
        }
        let row = match self.store.consent_create_request(ws, host, port) {
            Ok(Some(r)) => r,
            _ => return Box::pin(async { Verdict::Deny { ttl: ONCE_REJECT_S } }),
        };
        let rid = row["id"].as_str().unwrap_or_default().to_string();
        let owner = self.owner_of(ws);
        let (tx, rx) = oneshot::channel();
        let me = self.clone();
        let rid2 = rid.clone();
        let timeout = tokio::spawn(async move {
            tokio::time::sleep(me.timeout).await;
            me.fail_close(&rid2);
        })
        .abort_handle();
        self.st().holds.insert(
            rid,
            Hold {
                ws: ws.into(),
                owner,
                tx,
                timeout,
            },
        );
        self.publish(
            "egress.request",
            json!({"workspace_id": ws, "request": self.request_frame(&row)}),
            owner,
        );
        Box::pin(async move { rx.await.unwrap_or(Verdict::Deny { ttl: ONCE_REJECT_S }) })
    }

    /// Expire a hold (timeout, stop, mode change): the flow is refused.
    fn fail_close(&self, rid: &str) {
        let Some(h) = self.st().holds.remove(rid) else {
            return;
        };
        h.timeout.abort();
        let _ = self.store.consent_expire_pending(rid);
        let _ = h.tx.send(Verdict::Deny { ttl: ONCE_REJECT_S });
        self.publish(
            "egress.resolved",
            json!({"workspace_id": h.ws, "request_id": rid, "decision": "expired"}),
            h.owner,
        );
    }

    pub fn fail_close_workspace(&self, ws: &str) {
        let ids: Vec<String> = self
            .st()
            .holds
            .iter()
            .filter(|(_, h)| h.ws == ws)
            .map(|(k, _)| k.clone())
            .collect();
        for id in ids {
            self.fail_close(&id);
        }
    }

    /// A workspace stopped: holds die, session memory and `tilrestart` rows go.
    pub fn on_workspace_stop(&self, ws: &str) {
        self.fail_close_workspace(ws);
        {
            let mut s = self.st();
            s.allows.remove(ws);
            s.denies.remove(ws);
        }
        let _ = self.store.consent_clear_tilrestart(ws);
    }

    /// A decider's verdict. `None` when the hold is gone or not this workspace's.
    pub fn resolve(
        &self,
        ws: &str,
        rid: &str,
        allow: bool,
        by: &str,
        duration: &str,
    ) -> Option<Value> {
        let hold = {
            let mut s = self.st();
            if s.holds.get(rid).is_none_or(|h| h.ws != ws) {
                return None;
            }
            s.holds.remove(rid)?
        };
        hold.timeout.abort();
        let decision = if allow { "allowed" } else { "denied" };
        let row = self
            .store
            .consent_decide(rid, decision, by, duration)
            .ok()
            .flatten();
        let ttl = duration_ttl(duration);
        let verdict = match (&row, allow) {
            (None, _) => Verdict::Deny { ttl: ONCE_REJECT_S },
            (_, true) => Verdict::Allow {
                ttl: ttl.unwrap_or(0.0),
            },
            (_, false) => Verdict::Deny {
                ttl: ttl.unwrap_or(ONCE_REJECT_S),
            },
        };
        if let (Some(r), Some(t)) = (&row, ttl) {
            let host = r["dest_host"].as_str().unwrap_or_default();
            let port = r["dest_port"]
                .as_u64()
                .filter(|p| *p != 0)
                .map(|p| p as u16);
            let mut s = self.st();
            let table = if allow { &mut s.allows } else { &mut s.denies };
            remember(table, ws, host, port, t);
        }
        let _ = hold.tx.send(verdict);
        self.publish(
            "egress.resolved",
            json!({
                "workspace_id": ws,
                "request_id": rid,
                "decision": if row.is_some() { decision } else { "expired" },
            }),
            hold.owner,
        );
        self.broadcast_rules(ws);
        row.map(|r| public(&r))
    }

    /// Revoke an in-effect verdict: flip the row, forget the memory, clear the kernel.
    /// `Ok(None)`: not a revocable row; `Ok(Some(row))` otherwise (idempotent).
    pub async fn revoke(&self, ws: &str, rid: &str, by: &str) -> Option<Value> {
        let row = self.store.consent_get(rid).ok().flatten()?;
        if row["workspace_id"] != ws {
            return None;
        }
        match row["decision"].as_str() {
            Some("revoked") => return Some(public(&row)),
            Some("allowed") | Some("denied") => {}
            _ => return None,
        }
        let updated = self.store.consent_revoke(rid, by).ok().flatten();
        let host = row["dest_host"].as_str().unwrap_or_default().to_string();
        let port = row["dest_port"]
            .as_u64()
            .filter(|p| *p != 0)
            .map(|p| p as u16);
        {
            let mut s = self.st();
            let st = &mut *s;
            for t in [&mut st.allows, &mut st.denies] {
                if let Some(m) = t.get_mut(ws) {
                    m.retain(|(h, _), _| *h != host);
                }
            }
        }
        if let Some(net) = &self.net {
            net.forget_name(ws, &host);
            let mut ips = net.ips_for(ws, &host);
            if host.parse::<std::net::Ipv4Addr>().is_ok() {
                ips = vec![host.clone()];
            }
            for ip in ips {
                net.clear_consent_dest(ws, &ip, port).await;
            }
        }
        self.broadcast_rules(ws);
        Some(public(&updated.unwrap_or(row)))
    }
}

struct Port(Arc<ConsentEngine>);

impl ConsentPort for Port {
    fn policy(&self, ws: &str) -> EgressPolicy {
        self.0.policy_of(ws)
    }

    fn classify(&self, ws: &str, name: &str) -> Fut<QueryDecision> {
        let e = &self.0;
        let d = {
            let s = e.st();
            let n = now();
            let entries = |t: &Table| -> Vec<(Option<u16>, f64)> {
                t.get(ws)
                    .map(|m| {
                        m.iter()
                            .filter(|((h, _), x)| h == name && **x > n)
                            .map(|((_, p), x)| (*p, x - n))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let denied = entries(&s.denies).iter().any(|(p, _)| p.is_none());
            let allows = entries(&s.allows);
            if denied {
                Some(QueryDecision::Nxdomain)
            } else if !allows.is_empty() {
                let cap = allows.iter().map(|(_, t)| *t).fold(f64::MAX, f64::min);
                let ports = if allows.iter().any(|(p, _)| p.is_none()) {
                    None
                } else {
                    Some(allows.iter().filter_map(|(p, _)| *p).collect())
                };
                Some(QueryDecision::Learn {
                    ports,
                    cap: Some(cap),
                })
            } else {
                None
            }
        };
        let d = d.unwrap_or_else(|| {
            if let Ok(Some(row)) = e.store.consent_forever_verdict(ws, name) {
                return if row["decision"] == "allowed" {
                    let p = row["dest_port"].as_u64().filter(|p| *p != 0);
                    QueryDecision::Learn {
                        ports: p.map(|p| vec![p as u16]),
                        cap: None,
                    }
                } else {
                    QueryDecision::Nxdomain
                };
            }
            if e.policy_of(ws).interactive() {
                QueryDecision::Record
            } else {
                let _ = e.store.consent_record_policy("denied", ws, name, 0);
                QueryDecision::Nxdomain
            }
        });
        Box::pin(async move { d })
    }

    fn remembered(&self, ws: &str, host: Option<&str>, port: u16) -> Option<Verdict> {
        let host = host?;
        let s = self.0.st();
        if let Some(t) = matching(&s.allows, ws, host, port) {
            return Some(Verdict::Allow { ttl: t });
        }
        matching(&s.denies, ws, host, port).map(|t| Verdict::Deny { ttl: t })
    }

    fn hold(&self, ws: &str, host: &str, port: u16) -> Fut<Verdict> {
        self.0.start_hold(ws, host, port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_tables_match_host_and_port() {
        let mut t = Table::new();
        remember(&mut t, "w", "a.test", Some(443), 60.0);
        assert!(matching(&t, "w", "a.test", 443).is_some());
        assert!(matching(&t, "w", "a.test", 80).is_none());
        remember(&mut t, "w", "b.test", None, 60.0);
        assert!(matching(&t, "w", "b.test", 1).is_some());
        assert!(matching(&t, "x", "b.test", 1).is_none());
    }
}

#[cfg(test)]
mod engine_tests {
    use super::*;

    fn engine(timeout_s: f64) -> (Arc<ConsentEngine>, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        let store = Store::open(&d.path().join("db")).unwrap();
        let s = NetSettings {
            consent_timeout_s: timeout_s,
            ..Default::default()
        };
        (ConsentEngine::new(store, EventHub::new(), None, &s), d)
    }

    #[tokio::test]
    async fn hold_resolves_through_a_decider_and_is_remembered() {
        let (e, _d) = engine(30.0);
        let port = e.port();
        // No decider: refused at once.
        assert!(matches!(
            port.hold("w", "a.test", 443).await,
            Verdict::Deny { .. }
        ));
        let c = e.new_client();
        e.register_decider(c, "w");
        let p2 = port.clone();
        let t = tokio::spawn(async move { p2.hold("w", "b.test", 443).await });
        let rid = loop {
            if let Some(id) = e.st().holds.keys().next().cloned() {
                break id;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        // A decision for another workspace's hold is refused.
        assert!(e.resolve("other", &rid, true, "t", "5m").is_none());
        assert!(e.resolve("w", &rid, true, "t", "5m").is_some());
        assert_eq!(t.await.unwrap(), Verdict::Allow { ttl: 300.0 });
        assert!(matches!(
            port.remembered("w", Some("b.test"), 443),
            Some(Verdict::Allow { .. })
        ));
        assert!(port.remembered("w", Some("b.test"), 80).is_none());
        e.on_workspace_stop("w");
        assert!(port.remembered("w", Some("b.test"), 443).is_none());
    }

    #[tokio::test]
    async fn an_unanswered_hold_expires_and_denies() {
        let (e, _d) = engine(0.05);
        e.register_decider(e.new_client(), "w");
        let v = e.port().hold("w", "c.test", 22).await;
        assert!(matches!(v, Verdict::Deny { .. }));
        assert!(e.st().holds.is_empty());
        // The row is expired, so the same destination can be asked again.
        let rows = e.store.consent_list("w", Some("expired"), 10).unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[tokio::test]
    async fn classify_follows_session_and_static_policy() {
        let (e, _d) = engine(30.0);
        let port = e.port();
        {
            let mut s = e.st();
            remember(&mut s.denies, "w", "bad.test", None, 60.0);
            remember(&mut s.allows, "w", "ok.test", Some(443), 60.0);
        }
        assert_eq!(
            port.classify("w", "bad.test").await,
            QueryDecision::Nxdomain
        );
        let QueryDecision::Learn { ports, cap } = port.classify("w", "ok.test").await else {
            panic!("learn")
        };
        assert_eq!(ports, Some(vec![443]));
        assert!(cap.unwrap() > 50.0);
        // Unknown workspace row = allow-mode policy = recorded as a denial.
        assert_eq!(port.classify("w", "x.test").await, QueryDecision::Nxdomain);
    }
}

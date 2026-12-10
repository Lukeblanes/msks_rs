//! What the resolver remembers: which name resolved to which address (so a
//! queued flow prompts with a name, not an IP) and a small answer cache.
//! Original: `net/dns.py` (`_names`, `_cache`), © Chris McDonough, MIT.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A learned pairing lives at least this long.
pub const NAME_TTL_FLOOR: Duration = Duration::from_secs(30);
pub const NAMES_MAX: usize = 4096;
pub const CACHE_MAX: usize = 512;
pub const CACHE_TTL_FLOOR: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Inner {
    /// ip -> [(name, expiry)], oldest first.
    names: HashMap<String, Vec<(String, Instant)>>,
    /// question wire (without id) -> (answer, expiry)
    cache: HashMap<Vec<u8>, (Vec<u8>, Instant)>,
}

#[derive(Default)]
pub struct Names {
    inner: Mutex<Inner>,
}

impl Names {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn live(inner: &mut Inner, ip: &str, now: Instant) -> Vec<(String, Instant)> {
        let entries: Vec<_> = inner
            .names
            .get(ip)
            .map(|v| v.iter().filter(|e| e.1 > now).cloned().collect())
            .unwrap_or_default();
        if entries.is_empty() {
            inner.names.remove(ip);
        } else {
            inner.names.insert(ip.to_string(), entries.clone());
        }
        entries
    }

    /// The newest live name for an address.
    pub fn host_for(&self, ip: &str) -> Option<String> {
        let mut g = self.lock();
        Self::live(&mut g, ip, Instant::now())
            .last()
            .map(|e| e.0.clone())
    }

    /// Addresses a name currently maps to.
    pub fn ips_for(&self, host: &str) -> Vec<String> {
        let now = Instant::now();
        let g = self.lock();
        let mut v: Vec<String> = g
            .names
            .iter()
            .filter(|(_, es)| es.iter().any(|(n, x)| n == host && *x > now))
            .map(|(ip, _)| ip.clone())
            .collect();
        v.sort();
        v
    }

    /// Whether more than one live name maps to the address.
    pub fn shared(&self, ip: &str) -> bool {
        let mut g = self.lock();
        let mut names: Vec<String> = Self::live(&mut g, ip, Instant::now())
            .into_iter()
            .map(|e| e.0)
            .collect();
        names.sort();
        names.dedup();
        names.len() > 1
    }

    /// Drop a name's pairings (revocation) and the answer cache.
    pub fn forget(&self, host: &str) {
        let mut g = self.lock();
        let mut kept: HashMap<String, Vec<(String, Instant)>> = HashMap::new();
        for (ip, es) in g.names.drain() {
            let rest: Vec<_> = es.into_iter().filter(|e| e.0 != host).collect();
            if !rest.is_empty() {
                kept.insert(ip, rest);
            }
        }
        g.names = kept;
        g.cache.clear();
    }

    /// Record a resolution; returns the addresses that just became shared
    /// (a second distinct name now points at them).
    pub fn remember(&self, name: &str, records: &[(String, u32)]) -> Vec<String> {
        let now = Instant::now();
        let mut g = self.lock();
        if g.names.len() >= NAMES_MAX {
            g.names.clear();
        }
        let mut became_shared = Vec::new();
        for (ip, ttl) in records {
            let entries = Self::live(&mut g, ip, now);
            let mut expire = now + NAME_TTL_FLOOR;
            let ttl_end = now + Duration::from_secs(*ttl as u64);
            if ttl_end > expire {
                expire = ttl_end;
            }
            // A re-resolve never shortens a pairing.
            if let Some(prior) = entries.iter().filter(|e| e.0 == name).map(|e| e.1).max()
                && prior > expire
            {
                expire = prior;
            }
            let was_live = !entries.is_empty();
            let had_name = entries.iter().any(|e| e.0 == name);
            let mut next: Vec<_> = entries.into_iter().filter(|e| e.0 != name).collect();
            next.push((name.to_string(), expire));
            g.names.insert(ip.clone(), next);
            if was_live && !had_name {
                became_shared.push(ip.clone());
            }
        }
        became_shared
    }

    pub fn cache_get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let mut g = self.lock();
        match g.cache.get(key) {
            Some((a, exp)) if *exp > Instant::now() => Some(a.clone()),
            Some(_) => {
                g.cache.remove(key);
                None
            }
            None => None,
        }
    }

    pub fn cache_put(&self, key: &[u8], answer: &[u8], records: &[(String, u32)]) {
        let Some(ttl) = records.iter().map(|r| r.1).min() else {
            return;
        };
        let life = Duration::from_secs(ttl as u64).max(CACHE_TTL_FLOOR);
        let mut g = self.lock();
        if g.cache.len() >= CACHE_MAX {
            g.cache.clear();
        }
        g.cache
            .insert(key.to_vec(), (answer.to_vec(), Instant::now() + life));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(ip: &str, ttl: u32) -> Vec<(String, u32)> {
        vec![(ip.to_string(), ttl)]
    }

    #[test]
    fn remembers_and_reports_sharing() {
        let n = Names::default();
        assert!(n.remember("a.com", &rec("1.1.1.1", 60)).is_empty());
        assert_eq!(n.host_for("1.1.1.1").as_deref(), Some("a.com"));
        assert!(!n.shared("1.1.1.1"));
        // The same name again is not sharing; a second name is.
        assert!(n.remember("a.com", &rec("1.1.1.1", 60)).is_empty());
        assert_eq!(n.remember("b.com", &rec("1.1.1.1", 60)), ["1.1.1.1"]);
        assert!(n.shared("1.1.1.1"));
        assert_eq!(n.host_for("1.1.1.1").as_deref(), Some("b.com"));
        assert_eq!(n.ips_for("a.com"), ["1.1.1.1"]);
        n.forget("b.com");
        assert!(!n.shared("1.1.1.1"));
        assert_eq!(n.host_for("1.1.1.1").as_deref(), Some("a.com"));
        n.forget("a.com");
        assert!(n.host_for("1.1.1.1").is_none());
    }

    #[test]
    fn cache_round_trip_and_floor() {
        let n = Names::default();
        assert!(n.cache_get(b"q").is_none());
        n.cache_put(b"q", b"answer", &[]);
        assert!(n.cache_get(b"q").is_none(), "no records, nothing cached");
        n.cache_put(b"q", b"answer", &rec("1.2.3.4", 0));
        assert_eq!(n.cache_get(b"q").unwrap(), b"answer");
    }
}

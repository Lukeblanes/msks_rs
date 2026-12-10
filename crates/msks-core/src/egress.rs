//! Egress vocabulary: modes, the allowlist grammar and the policy a workspace
//! row parses into. Ported from the original `spec/egress.py`
//! (© Chris McDonough, MIT).

use std::net::Ipv4Addr;

pub const MODE_ALLOW: &str = "allow";
pub const MODE_STATIC: &str = "static";
pub const MODE_INTERACTIVE: &str = "interactive";
pub const EGRESS_MODES: [&str; 3] = [MODE_STATIC, MODE_INTERACTIVE, MODE_ALLOW];

pub const DEFAULT_DURATION: &str = "tilrestart";
/// A fail-fast reject for a `once` deny lives this long (one RTO).
pub const ONCE_REJECT_S: f64 = 10.0;
/// Enforcement TTL standing in for `tilrestart`/`forever`.
pub const LONG_TTL_S: f64 = 30.0 * 86400.0;

/// Seconds a verdict's enforcement lives, or `None` for `once`.
pub fn duration_ttl(duration: &str) -> Option<f64> {
    match duration {
        "5m" => Some(300.0),
        "15m" => Some(900.0),
        "tilrestart" | "forever" => Some(LONG_TTL_S),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Exact,
    /// `.example.com`: the name and its subdomains.
    Inclusive,
    /// `*.example.com`: subdomains only.
    Subdomains,
}

fn is_port_digits(t: &str) -> bool {
    !t.is_empty() && t.len() <= 5 && t.bytes().all(|b| b.is_ascii_digit())
}

/// `(host_or_cidr, port)` with a trailing `:port` split off.
pub fn split_port(spec: &str) -> (&str, Option<u16>) {
    match spec.rsplit_once(':') {
        Some((h, p)) if is_port_digits(p) => match p.parse::<u32>() {
            Ok(n) if n <= 65535 => (h, Some(n as u16)),
            _ => (spec, None),
        },
        _ => (spec, None),
    }
}

fn strip_sigil(spec: &str) -> (&str, Scope) {
    if let Some(r) = spec.strip_prefix("*.") {
        (r, Scope::Subdomains)
    } else if let Some(r) = spec.strip_prefix('.') {
        (r, Scope::Inclusive)
    } else {
        (spec, Scope::Exact)
    }
}

fn valid_host_spec(s: &str) -> bool {
    let (host, _) = strip_sigil(s);
    if host.is_empty() {
        return false;
    }
    // hostname / IPv4 with an optional `:port`.
    let (name, port) = match host.rsplit_once(':') {
        Some((n, p)) => {
            if !is_port_digits(p) || p.parse::<u32>().unwrap_or(99999) > 65535 {
                return false;
            }
            (n, true)
        }
        None => (host, false),
    };
    let _ = port;
    let b = name.as_bytes();
    let ok = |c: u8| c.is_ascii_alphanumeric();
    !b.is_empty()
        && ok(b[0])
        && ok(b[b.len() - 1])
        && b.iter().all(|&c| ok(c) || c == b'.' || c == b'-')
}

fn parse_cidr(base: &str) -> Option<(Ipv4Addr, u8)> {
    let (a, p) = base.split_once('/')?;
    let addr: Ipv4Addr = a.parse().ok()?;
    if p.is_empty() || p.len() > 2 || !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let len: u8 = p.parse().ok()?;
    (len <= 32).then_some((addr, len))
}

fn valid_cidr_spec(spec: &str) -> bool {
    if !spec.contains('/') {
        return false;
    }
    let (base, _) = split_port(spec);
    parse_cidr(base).is_some()
}

pub fn valid_spec(spec: &str) -> bool {
    let s = spec.trim();
    if s.is_empty() || s.chars().any(char::is_whitespace) {
        return false;
    }
    if s.contains('/') {
        valid_cidr_spec(s)
    } else {
        valid_host_spec(s)
    }
}

/// Validate, strip and de-duplicate an allowlist, keeping first-seen order.
/// The error names every invalid entry.
pub fn parse_allowlist(values: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut invalid: Vec<String> = Vec::new();
    for raw in values {
        let spec = raw.trim();
        if spec.is_empty() {
            continue;
        }
        if !valid_spec(spec) {
            invalid.push(format!("{raw:?}"));
        } else if !out.iter().any(|s| s == spec) {
            out.push(spec.to_string());
        }
    }
    if invalid.is_empty() {
        Ok(out)
    } else {
        Err(format!(
            "invalid egress allowlist entries: {}",
            invalid.join(", ")
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostSpec {
    pub host: String,
    pub port: Option<u16>,
    pub scope: Scope,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpSpec {
    pub addr: Ipv4Addr,
    pub prefix: u8,
    pub port: Option<u16>,
}

impl IpSpec {
    pub fn network(&self) -> Ipv4Addr {
        let m = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix as u32)
        };
        Ipv4Addr::from(u32::from(self.addr) & m)
    }
    /// nft form: `a.b.c.d/len`.
    pub fn nft(&self) -> String {
        format!("{}/{}", self.network(), self.prefix)
    }
    pub fn matches(&self, a: Ipv4Addr) -> bool {
        let m = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix as u32)
        };
        u32::from(a) & m == u32::from(self.network())
    }
}

/// A workspace's enforcement posture, parsed from its row.
#[derive(Clone, Debug)]
pub struct EgressPolicy {
    pub workspace_id: String,
    pub mode: String,
    pub specs: Vec<String>,
}

impl EgressPolicy {
    pub fn new(workspace_id: &str, mode: &str, specs: &[String]) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            mode: if mode.is_empty() { MODE_ALLOW } else { mode }.into(),
            specs: specs.to_vec(),
        }
    }
    pub fn gated(&self) -> bool {
        self.mode == MODE_STATIC || self.mode == MODE_INTERACTIVE
    }
    pub fn interactive(&self) -> bool {
        self.mode == MODE_INTERACTIVE
    }
    pub fn host_specs(&self) -> Vec<HostSpec> {
        let mut out = Vec::new();
        for spec in &self.specs {
            if spec.contains('/') {
                continue;
            }
            let (host, port) = split_port(spec);
            let lower = host.to_lowercase();
            let (stripped, scope) = strip_sigil(&lower);
            if !stripped.is_empty() && stripped.parse::<Ipv4Addr>().is_err() {
                out.push(HostSpec {
                    host: stripped.into(),
                    port,
                    scope,
                });
            }
        }
        out
    }
    pub fn ip_specs(&self) -> Vec<IpSpec> {
        let mut out = Vec::new();
        for spec in &self.specs {
            let (base, port) = split_port(spec);
            if let Some((addr, prefix)) = parse_cidr(base) {
                out.push(IpSpec { addr, prefix, port });
            } else if let Ok(addr) = base.parse::<Ipv4Addr>() {
                out.push(IpSpec {
                    addr,
                    prefix: 32,
                    port,
                });
            }
        }
        out
    }
}

/// Whether `qname` matches `host` under `scope` (the suffix check needs the dot).
pub fn host_matches(qname: &str, host: &str, scope: Scope) -> bool {
    let sub = qname.ends_with(&format!(".{host}"));
    match scope {
        Scope::Subdomains => sub,
        Scope::Inclusive => qname == host || sub,
        Scope::Exact => qname == host,
    }
}

/// Ports a name is allowed on: `None` = all ports, empty = deny, else exactly those.
pub fn ports_for(qname: &str, specs: &[HostSpec]) -> Option<Vec<u16>> {
    let mut ports = Vec::new();
    for s in specs {
        if !host_matches(qname, &s.host, s.scope) {
            continue;
        }
        ports.push(s.port?);
    }
    Some(ports)
}

/// An all-ports answer or a non-empty port set matches; an empty set does not.
pub fn covers(ports: &Option<Vec<u16>>) -> bool {
    ports.as_ref().is_none_or(|p| !p.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn grammar() {
        for ok in [
            "example.com",
            ".example.com",
            "*.example.com",
            "a.b:443",
            "10.0.0.0/8",
            "203.0.113.7:5432",
            "1.2.3.4/32:80",
        ] {
            assert!(valid_spec(ok), "{ok}");
        }
        for bad in [
            "",
            "*",
            "*.",
            ".",
            "a b",
            "-a.com",
            "a.com-",
            "a.com:99999",
            "a.com:",
            "1.2.3.4/33",
            "::1/64",
            "a/b",
            "ex_ample.com",
        ] {
            assert!(!valid_spec(bad), "{bad}");
        }
    }

    #[test]
    fn parse_dedups_and_names_invalid() {
        assert_eq!(
            parse_allowlist(&v(&[" a.com ", "a.com", "", "b.com"])).unwrap(),
            ["a.com", "b.com"]
        );
        let e = parse_allowlist(&v(&["a.com", "bad host", "-x"])).unwrap_err();
        assert!(e.contains("\"bad host\"") && e.contains("\"-x\""), "{e}");
    }

    #[test]
    fn specs_split() {
        let p = EgressPolicy::new(
            "w",
            "static",
            &v(&[
                "Example.com:443",
                ".deb.debian.org",
                "*.x.org",
                "10.0.0.0/8",
                "1.2.3.4:22",
            ]),
        );
        let h = p.host_specs();
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].host, "example.com");
        assert_eq!(h[0].port, Some(443));
        assert_eq!(h[1].scope, Scope::Inclusive);
        let i = p.ip_specs();
        assert_eq!(i.len(), 2);
        assert_eq!(i[0].nft(), "10.0.0.0/8");
        assert_eq!(i[1].nft(), "1.2.3.4/32");
        assert_eq!(i[1].port, Some(22));
        assert!(i[0].matches("10.9.9.9".parse().unwrap()));
        assert!(!i[0].matches("11.0.0.1".parse().unwrap()));
        assert!(p.gated() && !p.interactive());
    }

    #[test]
    fn matching_needs_the_dot() {
        assert!(!host_matches(
            "evilexample.com",
            "example.com",
            Scope::Inclusive
        ));
        assert!(host_matches(
            "a.example.com",
            "example.com",
            Scope::Subdomains
        ));
        assert!(!host_matches(
            "example.com",
            "example.com",
            Scope::Subdomains
        ));
        let specs = vec![
            HostSpec {
                host: "a.com".into(),
                port: Some(443),
                scope: Scope::Exact,
            },
            HostSpec {
                host: "a.com".into(),
                port: Some(80),
                scope: Scope::Exact,
            },
        ];
        assert_eq!(ports_for("a.com", &specs), Some(vec![443, 80]));
        assert_eq!(ports_for("b.com", &specs), Some(vec![]));
        assert!(!covers(&ports_for("b.com", &specs)));
        assert!(covers(&None));
        let all = vec![HostSpec {
            host: "a.com".into(),
            port: None,
            scope: Scope::Exact,
        }];
        assert_eq!(ports_for("a.com", &all), None);
    }

    #[test]
    fn ttl() {
        assert_eq!(duration_ttl("5m"), Some(300.0));
        assert_eq!(duration_ttl("once"), None);
        assert_eq!(duration_ttl("forever"), Some(LONG_TTL_S));
    }
}

//! nftables rulesets (original: `net/nft.py`). Phase 4 covers the
//! `allow` mode; the consent sets, NFQUEUE gate, interceptor redirect
//! and proxy admissions arrive with phases 5–8.

use crate::alloc::table_name;
use msks_core::egress::EgressPolicy;

/// The shared NAT table's name.
pub const BASE_TABLE: &str = "msks-egress";

/// Ports the naming layer owns: plain DNS and DNS-over-TLS.
pub const DNS_PORTS: &str = "{ 53, 853 }";

/// The shared NAT table: masquerade out of the host uplink.
pub fn base_ruleset(uplink: &str) -> String {
    format!(
        "table inet {BASE_TABLE} {{\n\
         \x20 chain nat_out {{\n\
         \x20   type nat hook postrouting priority srcnat; policy accept;\n\
         \x20   oifname \"{uplink}\" masquerade\n\
         \x20 }}\n\
         }}\n"
    )
}

/// Ports 53/853 toward anywhere but the daemon's resolver drop.
pub fn dns_lockout_rules(tap: &str) -> String {
    format!(
        "    iifname \"{tap}\" tcp dport {DNS_PORTS} drop\n\
         \x20   iifname \"{tap}\" udp dport {DNS_PORTS} drop\n"
    )
}

pub const QUEUE_MAX: u64 = 65535;

/// The per-VM consent sets (gated modes). Verdict durations are enforced by
/// each element's kernel-side timeout.
pub fn consent_sets(policy: &EgressPolicy) -> String {
    if !policy.gated() {
        return String::new();
    }
    let mut s = String::from(
        "  set allows_any {\n    type ipv4_addr; flags timeout;\n  }\n\
         \x20 set allows_port {\n    type ipv4_addr . inet_service; flags timeout;\n  }\n",
    );
    if policy.interactive() {
        s.push_str(
            "  set rejects {\n    type ipv4_addr . inet_service; flags timeout;\n  }\n\
             \x20 set rejects_flow {\n    type ipv4_addr . inet_service . inet_service; flags timeout;\n  }\n",
        );
    }
    s
}

fn ip_spec_rules(tap: &str, policy: &EgressPolicy) -> String {
    policy
        .ip_specs()
        .iter()
        .map(|sp| {
            let port = sp
                .port
                .map(|p| format!(" tcp dport {p}"))
                .unwrap_or_default();
            format!("    iifname \"{tap}\" ip daddr {}{port} accept\n", sp.nft())
        })
        .collect()
}

fn allow_matches(tap: &str, policy: &EgressPolicy) -> String {
    if !policy.gated() {
        return String::new();
    }
    format!(
        "    iifname \"{tap}\" ip daddr @allows_any accept\n\
         \x20   iifname \"{tap}\" ip daddr . tcp dport @allows_port accept\n"
    )
}

/// The deny-match and hold queue (interactive only). The queue match carries
/// `ct state new` and no `bypass`: an unbound or full queue drops (fail-closed).
fn queue_gate(tap: &str, guest_ip: &str, queue: Option<u16>) -> String {
    let Some(q) = queue else { return String::new() };
    format!(
        "    iifname \"{tap}\" ip daddr . tcp sport . tcp dport @rejects_flow reject with tcp reset\n\
         \x20   iifname \"{tap}\" ip daddr . tcp dport @rejects reject with tcp reset\n\
         \x20   iifname \"{tap}\" ip saddr {guest_ip} ct state new queue num {q}\n"
    )
}

/// What shapes one workspace's table beyond its addresses.
#[derive(Clone, Debug, Default)]
pub struct VmShape {
    pub policy: Option<EgressPolicy>,
    pub queue: Option<u16>,
    pub remote_ports: Vec<u16>,
    /// The interceptor's per-tap listener port while the workspace is armed.
    pub intercept: Option<u16>,
    /// The LLM proxy's per-tap listener port (always admitted when set).
    pub llm: Option<u16>,
}

/// Ports the interceptor owns while armed.
pub const WEB_PORTS: &str = "{ 80, 443 }";

/// Armed NAT half: the guest's TCP 80/443 redirect to the per-tap listener
/// (the destination becomes the tap's own address).
pub fn intercept_prerouting(tap: &str, port: u16) -> String {
    format!(
        "  chain intercept {{\n\
         \x20   type nat hook prerouting priority dstnat; policy accept;\n\
         \x20   iifname \"{tap}\" tcp dport {WEB_PORTS} redirect to :{port}\n\
         \x20 }}\n"
    )
}

/// QUIC stays dead while armed so nothing routes around the TCP redirect.
pub fn intercept_quic_drop(tap: &str) -> String {
    format!("    iifname \"{tap}\" udp dport 443 drop\n")
}

/// The redirected flow's destination is the tap address: admit the listener
/// port, pinned to this guest and this tap address.
pub fn intercept_input_accept(tap: &str, guest_ip: &str, tap_ip: &str, port: u16) -> String {
    format!("    iifname \"{tap}\" ip saddr {guest_ip} ip daddr {tap_ip} tcp dport {port} accept\n")
}

/// One workspace's enforcement table.
pub fn vm_ruleset(
    workspace_id: &str,
    tap: &str,
    guest_ip: &str,
    tap_ip: &str,
    uplink: &str,
    remote_ports: &[u16],
) -> String {
    vm_ruleset_with(
        workspace_id,
        tap,
        guest_ip,
        tap_ip,
        uplink,
        &VmShape {
            remote_ports: remote_ports.to_vec(),
            ..Default::default()
        },
    )
}

pub fn vm_ruleset_with(
    workspace_id: &str,
    tap: &str,
    guest_ip: &str,
    tap_ip: &str,
    uplink: &str,
    shape: &VmShape,
) -> String {
    let table = table_name(workspace_id);
    let policy = shape
        .policy
        .clone()
        .unwrap_or_else(|| EgressPolicy::new(workspace_id, "allow", &[]));
    let final_verdict = if policy.gated() { "drop" } else { "accept" };
    // A remote proxy's port is admitted only from this guest to this tap.
    let admit: String = shape
        .remote_ports
        .iter()
        .map(|p| {
            format!(
                "\x20   iifname \"{tap}\" ip saddr {guest_ip} ip daddr {tap_ip} tcp dport {p} accept\n"
            )
        })
        .collect();
    let lockout = dns_lockout_rules(tap);
    let sets = consent_sets(&policy);
    // A flow that passed the gates once keeps flowing; only NEW flows queue.
    let established = if policy.gated() {
        format!("    iifname \"{tap}\" ct state established,related accept\n")
    } else {
        String::new()
    };
    let ipspecs = ip_spec_rules(tap, &policy);
    let allows = allow_matches(tap, &policy);
    let queue = queue_gate(tap, guest_ip, shape.queue);
    let (prerouting, quic_drop, widen) = match shape.intercept {
        Some(port) => (
            intercept_prerouting(tap, port),
            intercept_quic_drop(tap),
            intercept_input_accept(tap, guest_ip, tap_ip, port),
        ),
        None => Default::default(),
    };
    let widen = match shape.llm {
        Some(p) => format!(
            "{widen}{}",
            intercept_input_accept(tap, guest_ip, tap_ip, p)
        ),
        None => widen,
    };
    format!(
        "table inet {table} {{\n\
         {sets}\
         \x20 chain egress {{\n\
         \x20   type filter hook forward priority filter; policy accept;\n\
         \x20   oifname \"{tap}\" ct state established,related accept\n\
         {lockout}\
         {quic_drop}\
         {established}\
         {ipspecs}\
         {allows}\
         {queue}\
         \x20   iifname \"{tap}\" ip saddr {guest_ip} oifname \"{uplink}\" {final_verdict}\n\
         \x20   oifname \"{tap}\" drop\n\
         \x20   iifname \"{tap}\" drop\n\
         \x20 }}\n\
         \x20 chain ingress {{\n\
         \x20   type filter hook input priority filter; policy accept;\n\
         \x20   iifname \"{tap}\" udp dport 67 accept\n\
         \x20   iifname \"{tap}\" ip saddr {guest_ip} ip daddr {tap_ip} udp dport 53 accept\n\
         {admit}\
         {widen}\
         \x20   iifname \"{tap}\" ip saddr {guest_ip} ct state established,related accept\n\
         \x20   iifname \"{tap}\" drop\n\
         \x20 }}\n\
         {prerouting}\
         }}\n"
    )
}

/// An nft element timeout in whole seconds (at least 1).
pub fn timeout_text(ttl_s: f64) -> String {
    format!("{}s", (ttl_s.round() as i64).max(1))
}

/// `nft add element` arguments pinning one destination as allowed.
pub fn allow_element(workspace_id: &str, ip: &str, port: Option<u16>, ttl_s: f64) -> Vec<String> {
    let (set, scope) = match port {
        None => ("allows_any", ip.to_string()),
        Some(p) => ("allows_port", format!("{ip} . {p}")),
    };
    add_element(workspace_id, set, &scope, ttl_s)
}

/// Answer SYNs to one destination port with a TCP RST for `ttl_s`.
pub fn reject_element(workspace_id: &str, ip: &str, port: u16, ttl_s: f64) -> Vec<String> {
    add_element(workspace_id, "rejects", &format!("{ip} . {port}"), ttl_s)
}

/// Answer ONE connection's SYNs (its source port) with a RST for `ttl_s`.
pub fn reject_flow_element(
    workspace_id: &str,
    ip: &str,
    sport: u16,
    port: u16,
    ttl_s: f64,
) -> Vec<String> {
    add_element(
        workspace_id,
        "rejects_flow",
        &format!("{ip} . {sport} . {port}"),
        ttl_s,
    )
}

fn add_element(workspace_id: &str, set: &str, scope: &str, ttl_s: f64) -> Vec<String> {
    vec![
        "add".into(),
        "element".into(),
        "inet".into(),
        table_name(workspace_id),
        set.into(),
        format!("{{ {scope} timeout {} }}", timeout_text(ttl_s)),
    ]
}

/// `nft delete element` arguments for one key of one set.
pub fn delete_element(workspace_id: &str, set: &str, scope: &str) -> Vec<String> {
    vec![
        "delete".into(),
        "element".into(),
        "inet".into(),
        table_name(workspace_id),
        set.into(),
        format!("{{ {scope} }}"),
    ]
}

pub fn flush_set_args(workspace_id: &str, set: &str) -> Vec<String> {
    vec![
        "flush".into(),
        "set".into(),
        "inet".into(),
        table_name(workspace_id),
        set.into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_masquerades_out_the_uplink() {
        let t = base_ruleset("eth9");
        assert!(t.contains("table inet msks-egress {"));
        assert!(t.contains("oifname \"eth9\" masquerade"));
    }

    #[test]
    fn vm_table_shape() {
        let t = vm_ruleset("abc", "msks-x", "10.0.0.1", "10.0.0.2", "eth0", &[9200]);
        assert!(t.contains("ip daddr 10.0.0.2 tcp dport 9200 accept"));
        assert!(t.starts_with("table inet msks-e-ba7816bf8f {\n"));
        let egress = t.find("chain egress").unwrap();
        let ingress = t.find("chain ingress").unwrap();
        let lock = t.find("tcp dport { 53, 853 } drop").unwrap();
        let acc = t.find("oifname \"eth0\" accept").unwrap();
        // The DNS lockout precedes the uplink accept.
        assert!(egress < lock && lock < acc && acc < ingress);
        assert!(t.contains("iifname \"msks-x\" udp dport 67 accept"));
        assert!(t.contains("ip saddr 10.0.0.1 ip daddr 10.0.0.2 udp dport 53 accept"));
        assert!(t.trim_end().ends_with("}"));
        assert_eq!(t.matches("iifname \"msks-x\" drop").count(), 2);
    }

    fn shape(mode: &str, specs: &[&str], queue: Option<u16>) -> String {
        let specs: Vec<String> = specs.iter().map(|s| s.to_string()).collect();
        vm_ruleset_with(
            "abc",
            "msks-x",
            "10.0.0.1",
            "10.0.0.2",
            "eth0",
            &VmShape {
                policy: Some(EgressPolicy::new("abc", mode, &specs)),
                queue,
                remote_ports: vec![],
                intercept: None,
                llm: None,
            },
        )
    }

    #[test]
    fn llm_port_is_admitted_from_the_guest_only() {
        let t = vm_ruleset_with(
            "abc",
            "msks-x",
            "10.0.0.1",
            "10.0.0.2",
            "eth0",
            &VmShape {
                llm: Some(8770),
                ..Default::default()
            },
        );
        assert!(t.contains("ip saddr 10.0.0.1 ip daddr 10.0.0.2 tcp dport 8770 accept"));
        assert!(!t.contains("redirect"));
    }

    #[test]
    fn armed_table_redirects_web_and_kills_quic() {
        let t = vm_ruleset_with(
            "abc",
            "msks-x",
            "10.0.0.1",
            "10.0.0.2",
            "eth0",
            &VmShape {
                intercept: Some(8643),
                ..Default::default()
            },
        );
        assert!(t.contains("chain intercept"));
        assert!(t.contains("tcp dport { 80, 443 } redirect to :8643"));
        assert!(t.contains("udp dport 443 drop"));
        assert!(t.contains("ip daddr 10.0.0.2 tcp dport 8643 accept"));
        let plain = vm_ruleset_with(
            "abc",
            "msks-x",
            "10.0.0.1",
            "10.0.0.2",
            "eth0",
            &VmShape::default(),
        );
        assert!(!plain.contains("intercept") && !plain.contains("udp dport 443"));
    }

    #[test]
    fn allow_mode_has_no_sets_and_accepts() {
        let t = shape("allow", &[], None);
        assert!(!t.contains("set allows_any") && !t.contains("queue num"));
        assert!(t.contains("oifname \"eth0\" accept"));
    }

    #[test]
    fn static_mode_is_default_drop_with_allow_sets() {
        let t = shape("static", &["10.0.0.0/8", "203.0.113.7:5432"], None);
        assert!(t.contains("set allows_any") && t.contains("set allows_port"));
        assert!(!t.contains("set rejects"));
        assert!(t.contains("ip daddr 10.0.0.0/8 accept"));
        assert!(t.contains("ip daddr 203.0.113.7/32 tcp dport 5432 accept"));
        assert!(t.contains("oifname \"eth0\" drop"));
        assert!(!t.contains("queue num"));
        let est = t.find("ct state established,related accept").unwrap();
        let sets = t.find("@allows_any accept").unwrap();
        assert!(est < sets);
    }

    #[test]
    fn interactive_mode_queues_new_flows_failing_closed() {
        let t = shape("interactive", &[], Some(1030));
        assert!(t.contains("set rejects_flow"));
        assert!(t.contains("ip saddr 10.0.0.1 ct state new queue num 1030\n"));
        assert!(!t.contains("bypass"));
        let rej = t.find("@rejects reject with tcp reset").unwrap();
        let q = t.find("queue num").unwrap();
        let fin = t.find("oifname \"eth0\" drop").unwrap();
        assert!(rej < q && q < fin);
    }

    #[test]
    fn element_commands() {
        let a = allow_element("abc", "1.2.3.4", Some(443), 299.6);
        assert_eq!(a[4], "allows_port");
        assert_eq!(a[5], "{ 1.2.3.4 . 443 timeout 300s }");
        assert_eq!(
            allow_element("abc", "1.2.3.4", None, 0.1)[5],
            "{ 1.2.3.4 timeout 1s }"
        );
        assert_eq!(
            reject_flow_element("abc", "1.2.3.4", 5555, 80, 10.0)[5],
            "{ 1.2.3.4 . 5555 . 80 timeout 10s }"
        );
        assert_eq!(
            delete_element("abc", "rejects", "1.2.3.4 . 80")[5],
            "{ 1.2.3.4 . 80 }"
        );
    }
}

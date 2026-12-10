//! nftables rulesets (original: `net/nft.py`). Phase 4 covers the
//! `allow` mode; the consent sets, NFQUEUE gate, interceptor redirect
//! and proxy admissions arrive with phases 5–8.

use crate::alloc::table_name;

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

/// One workspace's enforcement table (mode `allow`).
pub fn vm_ruleset(
    workspace_id: &str,
    tap: &str,
    guest_ip: &str,
    tap_ip: &str,
    uplink: &str,
    remote_ports: &[u16],
) -> String {
    let table = table_name(workspace_id);
    // A remote proxy's port is admitted only from this guest to this tap.
    let admit: String = remote_ports
        .iter()
        .map(|p| {
            format!(
                "\x20   iifname \"{tap}\" ip saddr {guest_ip} ip daddr {tap_ip} tcp dport {p} accept\n"
            )
        })
        .collect();
    let lockout = dns_lockout_rules(tap);
    format!(
        "table inet {table} {{\n\
         \x20 chain egress {{\n\
         \x20   type filter hook forward priority filter; policy accept;\n\
         \x20   oifname \"{tap}\" ct state established,related accept\n\
         {lockout}\
         \x20   iifname \"{tap}\" ip saddr {guest_ip} oifname \"{uplink}\" accept\n\
         \x20   oifname \"{tap}\" drop\n\
         \x20   iifname \"{tap}\" drop\n\
         \x20 }}\n\
         \x20 chain ingress {{\n\
         \x20   type filter hook input priority filter; policy accept;\n\
         \x20   iifname \"{tap}\" udp dport 67 accept\n\
         \x20   iifname \"{tap}\" ip saddr {guest_ip} ip daddr {tap_ip} udp dport 53 accept\n\
         {admit}\
         \x20   iifname \"{tap}\" ip saddr {guest_ip} ct state established,related accept\n\
         \x20   iifname \"{tap}\" drop\n\
         \x20 }}\n\
         }}\n"
    )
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
}

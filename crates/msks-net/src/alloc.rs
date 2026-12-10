//! Address math for the per-workspace /30 slices (original: `net/alloc.py`).
//!
//! Pure functions. A /30 holds network, guest, tap, broadcast.

use std::net::Ipv4Addr;

use msks_core::settings::Ipv4Net;
use sha2::{Digest, Sha256};

/// One /30 per workspace.
pub const SLICE_PREFIX: u8 = 30;

/// Stable hex digest names derive from.
pub fn digest_of(workspace_id: &str) -> String {
    let d = Sha256::digest(workspace_id.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// How many /30 slices the pool holds.
pub fn slice_count(pool: &Ipv4Net) -> u64 {
    pool.num_addresses() / 4
}

/// The starting slice for a workspace (collisions are walked forward).
pub fn slice_index(workspace_id: &str, count: u64) -> u64 {
    let d = Sha256::digest(workspace_id.as_bytes());
    let n = u64::from_be_bytes(d[..8].try_into().expect("8 bytes"));
    n % count
}

/// The index-th /30 of the pool: its network address.
pub fn slice_net(pool: &Ipv4Net, index: u64) -> Ipv4Addr {
    Ipv4Addr::from((u32::from(pool.addr) as u64 + index * 4) as u32)
}

fn offset(net: Ipv4Addr, n: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(net) + n)
}

/// The guest's address (first host).
pub fn guest_addr(net: Ipv4Addr) -> Ipv4Addr {
    offset(net, 1)
}

/// The host-side tap address (second host).
pub fn tap_addr(net: Ipv4Addr) -> Ipv4Addr {
    offset(net, 2)
}

/// `msks-` + 10 hex chars: 15 bytes, the IFNAMSIZ budget.
pub fn tap_name(workspace_id: &str) -> String {
    format!("msks-{}", &digest_of(workspace_id)[..10])
}

/// The per-workspace nftables table name.
pub fn table_name(workspace_id: &str) -> String {
    format!("msks-e-{}", &digest_of(workspace_id)[..10])
}

/// Locally administered unicast MAC, stable per workspace.
pub fn guest_mac(workspace_id: &str) -> String {
    let d = Sha256::digest(format!("mac:{workspace_id}").as_bytes());
    let rest: Vec<String> = d[..5].iter().map(|b| format!("{b:02x}")).collect();
    format!("02:{}", rest.join(":"))
}

/// Allocate a free slice: start at the hash and walk forward past
/// `used` (network addresses). `None` when the pool is full.
pub fn allocate(pool: &Ipv4Net, workspace_id: &str, used: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    let count = slice_count(pool);
    let start = slice_index(workspace_id, count);
    (0..count)
        .map(|i| slice_net(pool, (start + i) % count))
        .find(|n| !used.contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> Ipv4Net {
        Ipv4Net::parse("172.31.0.0/16").unwrap()
    }

    #[test]
    fn names_are_stable_and_fit() {
        // sha256("abc") = ba7816bf8f01cfea…
        assert_eq!(digest_of("abc")[..10].to_string(), "ba7816bf8f");
        assert_eq!(tap_name("abc"), "msks-ba7816bf8f");
        assert!(tap_name("abc").len() < 16);
        assert_eq!(table_name("abc"), "msks-e-ba7816bf8f");
    }

    #[test]
    fn mac_is_local_unicast() {
        let m = guest_mac("abc");
        assert!(m.starts_with("02:"));
        assert_eq!(m.split(':').count(), 6);
        assert_eq!(m, guest_mac("abc"));
        assert_ne!(m, guest_mac("abd"));
    }

    #[test]
    fn slice_math() {
        let p = pool();
        assert_eq!(slice_count(&p), 16384);
        let n = slice_net(&p, 3);
        assert_eq!(n, Ipv4Addr::new(172, 31, 0, 12));
        assert_eq!(guest_addr(n), Ipv4Addr::new(172, 31, 0, 13));
        assert_eq!(tap_addr(n), Ipv4Addr::new(172, 31, 0, 14));
        assert!(slice_index("abc", 16384) < 16384);
    }

    #[test]
    fn allocation_walks_past_collisions_and_wraps() {
        let p = Ipv4Net::parse("10.0.0.0/29").unwrap(); // two slices
        let first = allocate(&p, "ws1", &[]).unwrap();
        let second = allocate(&p, "ws1", &[first]).unwrap();
        assert_ne!(first, second);
        assert_eq!(allocate(&p, "ws1", &[first, second]), None);
    }
}

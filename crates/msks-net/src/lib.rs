//! Guest egress networking (original: `msks.net`).
//!
//! Derived from msks (https://github.com/mcdonc/msks, MIT, Chris McDonough).

pub mod alloc;
pub mod consent;
pub mod dhcp;
pub mod dns;
pub mod dnsmsg;
pub mod flows;
pub mod manager;
pub mod names;
pub mod nfq;
pub mod nft;
pub mod sock;
pub mod tools;

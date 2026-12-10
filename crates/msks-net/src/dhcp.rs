//! Per-workspace DHCP service (original: `net/dhcp.py`).
//!
//! The codec is pure (RFC 951 BOOTP + RFC 2132 options). Garbage is
//! ignored; a request for another address gets no answer, which is
//! the fail-closed direction.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use tokio::net::UdpSocket;

pub const SERVER_PORT: u16 = 67;
pub const CLIENT_PORT: u16 = 68;
const MAGIC: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

const OPT_SUBNET: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_LEASE: u8 = 51;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_END: u8 = 255;

pub const DISCOVER: u8 = 1;
pub const OFFER: u8 = 2;
pub const REQUEST: u8 = 3;
pub const ACK: u8 = 5;

const BROADCAST_FLAG: u8 = 0x80;
const MIN_PACKET: usize = 300;

/// The fields of one client datagram a reply needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpRequest {
    pub xid: [u8; 4],
    pub mac: [u8; 6],
    pub flags: [u8; 2],
    pub options: HashMap<u8, Vec<u8>>,
}

/// Options tail as `{code: value}` (pad, end and overrun safe; a TLV
/// running past the blob ends the walk unrecorded).
pub fn parse_options(blob: &[u8]) -> HashMap<u8, Vec<u8>> {
    let mut out = HashMap::new();
    let mut i = 0;
    while i < blob.len() {
        let code = blob[i];
        i += 1;
        if code == OPT_END {
            break;
        }
        if code == 0 {
            continue;
        }
        let Some(&len) = blob.get(i) else { break };
        let end = i + 1 + len as usize;
        if end > blob.len() {
            break;
        }
        out.insert(code, blob[i + 1..end].to_vec());
        i = end;
    }
    out
}

/// One BOOTP request, or `None` when the datagram is not DHCP.
pub fn parse_request(data: &[u8]) -> Option<DhcpRequest> {
    if data.len() < 240 || data[236..240] != MAGIC || data[0] != 1 {
        return None;
    }
    Some(DhcpRequest {
        xid: data[4..8].try_into().ok()?,
        mac: data[28..34].try_into().ok()?,
        flags: data[10..12].try_into().ok()?,
        options: parse_options(&data[240..]),
    })
}

fn encode_options(pairs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (code, value) in pairs {
        out.push(*code);
        out.push(value.len() as u8);
        out.extend_from_slice(value);
    }
    out.push(OPT_END);
    out
}

/// One server reply datagram for `req`.
pub fn build_reply(
    req: &DhcpRequest,
    msg_type: u8,
    guest_ip: Ipv4Addr,
    tap_ip: Ipv4Addr,
    netmask: Ipv4Addr,
    lease_s: u32,
) -> Vec<u8> {
    let mut p = vec![2u8, 1, 6, 0];
    p.extend_from_slice(&req.xid);
    p.extend_from_slice(&[0, 0]); // secs
    p.extend_from_slice(&req.flags);
    p.extend_from_slice(&[0; 4]); // ciaddr
    p.extend_from_slice(&guest_ip.octets()); // yiaddr
    p.extend_from_slice(&tap_ip.octets()); // siaddr
    p.extend_from_slice(&[0; 4]); // giaddr
    p.extend_from_slice(&req.mac);
    p.extend_from_slice(&[0; 10]);
    p.extend_from_slice(&[0; 64 + 128]);
    p.extend_from_slice(&MAGIC);
    p.extend(encode_options(&[
        (OPT_MSG_TYPE, vec![msg_type]),
        (OPT_SERVER_ID, tap_ip.octets().to_vec()),
        (OPT_LEASE, lease_s.to_be_bytes().to_vec()),
        (OPT_SUBNET, netmask.octets().to_vec()),
        (OPT_ROUTER, tap_ip.octets().to_vec()),
        (OPT_DNS, tap_ip.octets().to_vec()),
    ]));
    if p.len() < MIN_PACKET {
        p.resize(MIN_PACKET, 0);
    }
    p
}

/// Broadcast when asked or when the client has no address yet.
pub fn reply_dest(from: SocketAddrV4, flags: [u8; 2]) -> SocketAddrV4 {
    if from.ip().is_unspecified() || flags[0] & BROADCAST_FLAG != 0 {
        SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT)
    } else {
        from
    }
}

/// One workspace's DHCP service.
#[derive(Debug, Clone)]
pub struct DhcpServer {
    pub tap_ip: Ipv4Addr,
    pub guest_ip: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub lease_s: u32,
}

impl DhcpServer {
    /// The reply to one client message, or `None`.
    pub fn reply_for(&self, data: &[u8]) -> Option<(DhcpRequest, Vec<u8>)> {
        let req = parse_request(data)?;
        let kind = req
            .options
            .get(&OPT_MSG_TYPE)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let msg = if kind == [DISCOVER] {
            OFFER
        } else if kind == [REQUEST] && self.request_for_us(&req) {
            ACK
        } else {
            return None;
        };
        let reply = build_reply(
            &req,
            msg,
            self.guest_ip,
            self.tap_ip,
            self.netmask,
            self.lease_s,
        );
        Some((req, reply))
    }

    /// SELECTING must name us; INIT-REBOOT/RENEWING is honored when it
    /// asks for this guest address.
    pub fn request_for_us(&self, req: &DhcpRequest) -> bool {
        if let Some(id) = req.options.get(&OPT_SERVER_ID) {
            return id.as_slice() == self.tap_ip.octets();
        }
        match req.options.get(&OPT_REQUESTED_IP) {
            None => true,
            Some(w) => w.as_slice() == self.guest_ip.octets(),
        }
    }

    /// Answer datagrams until the socket errors out.
    pub async fn serve(&self, sock: UdpSocket) {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let SocketAddr::V4(from) = from else { continue };
            if let Some((req, reply)) = self.reply_for(&buf[..n]) {
                let _ = sock.send_to(&reply, reply_dest(from, req.flags)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn discover(kind: u8, extra: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut p = vec![1u8, 1, 6, 0, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0x80, 0];
        p.resize(28, 0);
        p.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        p.resize(236, 0);
        p.extend_from_slice(&MAGIC);
        let mut opts = vec![(OPT_MSG_TYPE, vec![kind])];
        opts.extend_from_slice(extra);
        p.extend(encode_options(&opts));
        p
    }

    fn server() -> DhcpServer {
        DhcpServer {
            tap_ip: "10.0.0.2".parse().unwrap(),
            guest_ip: "10.0.0.1".parse().unwrap(),
            netmask: "255.255.255.252".parse().unwrap(),
            lease_s: 3600,
        }
    }

    #[test]
    fn discover_gets_an_offer_with_the_slice() {
        let (req, r) = server().reply_for(&discover(DISCOVER, &[])).unwrap();
        assert_eq!(r.len(), MIN_PACKET);
        assert_eq!(r[0], 2);
        assert_eq!(&r[4..8], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(&r[16..20], &[10, 0, 0, 1]); // yiaddr
        assert_eq!(&r[20..24], &[10, 0, 0, 2]); // siaddr
        assert_eq!(&r[28..34], &req.mac);
        let o = parse_options(&r[240..]);
        assert_eq!(o[&OPT_MSG_TYPE], vec![OFFER]);
        assert_eq!(o[&OPT_ROUTER], vec![10, 0, 0, 2]);
        assert_eq!(o[&OPT_DNS], vec![10, 0, 0, 2]);
        assert_eq!(o[&OPT_SUBNET], vec![255, 255, 255, 252]);
        assert_eq!(o[&OPT_LEASE], 3600u32.to_be_bytes().to_vec());
    }

    #[test]
    fn requests_for_other_servers_or_addresses_get_nothing() {
        let s = server();
        let ours = (OPT_SERVER_ID, vec![10, 0, 0, 2]);
        let (_, r) = s.reply_for(&discover(REQUEST, &[ours])).unwrap();
        assert_eq!(parse_options(&r[240..])[&OPT_MSG_TYPE], vec![ACK]);
        let other = (OPT_SERVER_ID, vec![10, 9, 9, 9]);
        assert!(s.reply_for(&discover(REQUEST, &[other])).is_none());
        let wrong = (OPT_REQUESTED_IP, vec![10, 0, 0, 77]);
        assert!(s.reply_for(&discover(REQUEST, &[wrong])).is_none());
        let right = (OPT_REQUESTED_IP, vec![10, 0, 0, 1]);
        assert!(s.reply_for(&discover(REQUEST, &[right])).is_some());
    }

    #[test]
    fn garbage_and_truncated_options_are_ignored() {
        let s = server();
        assert!(s.reply_for(b"hello").is_none());
        let mut p = discover(DISCOVER, &[]);
        p[236] = 0; // break the magic
        assert!(s.reply_for(&p).is_none());
        let o = parse_options(&[53, 1, 1, 50, 9, 1]);
        assert_eq!(o.len(), 1);
    }

    #[test]
    fn reply_destination() {
        let uni = SocketAddrV4::new("10.0.0.1".parse().unwrap(), 68);
        assert_eq!(reply_dest(uni, [0, 0]), uni);
        assert_eq!(reply_dest(uni, [0x80, 0]).ip(), &Ipv4Addr::BROADCAST);
        let none = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68);
        assert_eq!(reply_dest(none, [0, 0]).ip(), &Ipv4Addr::BROADCAST);
    }

    #[tokio::test]
    async fn serves_over_a_real_socket() {
        let sock = crate::sock::bound_udp(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), "").unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move { server().serve(sock).await });
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = discover(DISCOVER, &[]);
        pkt[10] = 0; // unicast reply to the source
        c.send_to(&pkt, addr).await.unwrap();
        let mut buf = [0u8; 600];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(2), c.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, MIN_PACKET);
    }
}

//! A minimal nfnetlink_queue client over a raw netlink socket (original:
//! `net/nfqbind.py`, which used libnetfilter_queue through ctypes). No C
//! library is needed: bind one queue, receive packets, answer with a
//! verdict by packet id. An unbound queue drops, which is the fail-closed
//! shape the nft rule relies on.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use tokio::io::unix::AsyncFd;

const NETLINK_NETFILTER: libc::c_int = 12;
const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_CFG_CMD_UNBIND: u8 = 2;
const NFQNL_COPY_PACKET: u8 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLMSG_ERROR: u16 = 2;
const NLMSG_HDR: usize = 16;
const NFGEN: usize = 4;
pub const NF_DROP: u32 = 0;
pub const NF_ACCEPT: u32 = 1;
const QUEUE_MAXLEN: u32 = 4096;

/// One queued packet: its kernel id and the L3 payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub id: u32,
    pub payload: Vec<u8>,
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn attr(buf: &mut Vec<u8>, kind: u16, data: &[u8]) {
    buf.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(data);
    buf.resize(align4(buf.len()), 0);
}

/// One netlink message for the queue subsystem.
fn message(msg: u16, flags: u16, seq: u32, queue: u16, attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut b = vec![0u8; NLMSG_HDR];
    // nfgenmsg: family AF_UNSPEC, version 0, res_id = queue (big endian).
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(&queue.to_be_bytes());
    for (k, d) in attrs {
        attr(&mut b, *k, d);
    }
    let len = b.len() as u32;
    b[0..4].copy_from_slice(&len.to_ne_bytes());
    b[4..6].copy_from_slice(&((NFNL_SUBSYS_QUEUE << 8) | msg).to_ne_bytes());
    b[6..8].copy_from_slice(&flags.to_ne_bytes());
    b[8..12].copy_from_slice(&seq.to_ne_bytes());
    b
}

pub fn bind_message(queue: u16, seq: u32) -> Vec<u8> {
    message(
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        queue,
        &[(NFQA_CFG_CMD, vec![NFQNL_CFG_CMD_BIND, 0, 0, 0])],
    )
}

pub fn unbind_message(queue: u16, seq: u32) -> Vec<u8> {
    message(
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST,
        seq,
        queue,
        &[(NFQA_CFG_CMD, vec![NFQNL_CFG_CMD_UNBIND, 0, 0, 0])],
    )
}

pub fn params_message(queue: u16, seq: u32) -> Vec<u8> {
    let mut p = 0xffffu32.to_be_bytes().to_vec();
    p.push(NFQNL_COPY_PACKET);
    message(
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        queue,
        &[(NFQA_CFG_PARAMS, p)],
    )
}

pub fn maxlen_message(queue: u16, seq: u32) -> Vec<u8> {
    message(
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        queue,
        &[(NFQA_CFG_QUEUE_MAXLEN, QUEUE_MAXLEN.to_be_bytes().to_vec())],
    )
}

pub fn verdict_message(queue: u16, seq: u32, id: u32, verdict: u32) -> Vec<u8> {
    let mut v = verdict.to_be_bytes().to_vec();
    v.extend_from_slice(&id.to_be_bytes());
    message(
        NFQNL_MSG_VERDICT,
        NLM_F_REQUEST,
        seq,
        queue,
        &[(NFQA_VERDICT_HDR, v)],
    )
}

/// What a datagram from the kernel held.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    pub packets: Vec<Packet>,
    /// `Some(errno)` for an ack (0) or an error (positive errno).
    pub acks: Vec<i32>,
}

/// Split a datagram into netlink messages and decode packets and acks.
pub fn parse(buf: &[u8]) -> Parsed {
    let mut out = Parsed::default();
    let mut off = 0;
    while off + NLMSG_HDR <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        if len < NLMSG_HDR || off + len > buf.len() {
            break;
        }
        let kind = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        let body = &buf[off + NLMSG_HDR..off + len];
        if kind == NLMSG_ERROR {
            if body.len() >= 4 {
                let e = i32::from_ne_bytes(body[..4].try_into().unwrap());
                out.acks.push(-e);
            }
        } else if kind == (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET
            && body.len() >= NFGEN
            && let Some(p) = packet(&body[NFGEN..])
        {
            out.packets.push(p);
        }
        off += align4(len);
    }
    out
}

fn packet(mut attrs: &[u8]) -> Option<Packet> {
    let (mut id, mut payload) = (None, None);
    while attrs.len() >= 4 {
        let len = u16::from_ne_bytes(attrs[0..2].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes(attrs[2..4].try_into().unwrap()) & 0x3fff;
        if len < 4 || len > attrs.len() {
            break;
        }
        let data = &attrs[4..len];
        match kind {
            NFQA_PACKET_HDR if data.len() >= 4 => {
                id = Some(u32::from_be_bytes(data[..4].try_into().unwrap()));
            }
            NFQA_PAYLOAD => payload = Some(data.to_vec()),
            _ => {}
        }
        attrs = &attrs[align4(len).min(attrs.len())..];
    }
    Some(Packet {
        id: id?,
        payload: payload.unwrap_or_default(),
    })
}

/// One bound queue.
pub struct NfQueue {
    fd: AsyncFd<OwnedFd>,
    queue: u16,
    seq: std::sync::atomic::AtomicU32,
}

fn errno(e: i32) -> io::Error {
    io::Error::from_raw_os_error(e)
}

impl NfQueue {
    /// Bind queue `queue` and ask for whole packets. Fails with the kernel's
    /// errno (EPERM without CAP_NET_ADMIN, EBUSY when another socket owns it).
    pub async fn bind(queue: u16) -> io::Result<Self> {
        // SAFETY: plain socket/setsockopt/bind calls; the fd is owned from
        // the moment it exists, so every error path closes it.
        let owned = unsafe {
            let fd = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                NETLINK_NETFILTER,
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let owned = OwnedFd::from_raw_fd(fd);
            let one: libc::c_int = 1;
            // A full queue must not turn into ENOBUFS errors on receive.
            libc::setsockopt(
                fd,
                270, // SOL_NETLINK
                5,   // NETLINK_NO_ENOBUFS
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let mut sa: libc::sockaddr_nl = std::mem::zeroed();
            sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            if libc::bind(
                fd,
                (&sa as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            owned
        };
        let q = NfQueue {
            #[allow(deprecated)]
            fd: AsyncFd::new(owned)?,
            queue,
            seq: std::sync::atomic::AtomicU32::new(1),
        };
        for m in [
            bind_message(queue, q.next_seq()),
            params_message(queue, q.next_seq()),
            maxlen_message(queue, q.next_seq()),
        ] {
            q.send(&m)?;
            q.expect_ack().await?;
        }
        Ok(q)
    }

    fn next_seq(&self) -> u32 {
        self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    fn send(&self, msg: &[u8]) -> io::Result<()> {
        // SAFETY: msg is a valid buffer for the duration of the call.
        let n = unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    async fn read(&self) -> io::Result<Parsed> {
        let mut buf = vec![0u8; 65536 + 4096];
        loop {
            let mut g = self.fd.readable().await?;
            let r = g.try_io(|fd| {
                // SAFETY: buf is valid for buf.len() bytes.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match r {
                Ok(Ok(n)) => return Ok(parse(&buf[..n])),
                Ok(Err(e)) => return Err(e),
                Err(_) => continue,
            }
        }
    }

    async fn expect_ack(&self) -> io::Result<()> {
        loop {
            let p = self.read().await?;
            if let Some(&e) = p.acks.first() {
                return if e == 0 { Ok(()) } else { Err(errno(e)) };
            }
        }
    }

    /// The next batch of queued packets (possibly empty after an ack).
    pub async fn recv(&self) -> io::Result<Vec<Packet>> {
        Ok(self.read().await?.packets)
    }

    /// Answer one packet. A dropped or unanswered packet never leaves the host.
    pub fn verdict(&self, id: u32, accept: bool) -> io::Result<()> {
        let v = if accept { NF_ACCEPT } else { NF_DROP };
        self.send(&verdict_message(self.queue, self.next_seq(), id, v))
    }

    pub fn queue(&self) -> u16 {
        self.queue
    }
}

impl Drop for NfQueue {
    fn drop(&mut self) {
        let _ = self.send(&unbind_message(self.queue, self.next_seq()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_message_layout() {
        let m = bind_message(1030, 7);
        assert_eq!(
            u32::from_ne_bytes(m[0..4].try_into().unwrap()) as usize,
            m.len()
        );
        assert_eq!(
            u16::from_ne_bytes(m[4..6].try_into().unwrap()),
            (3 << 8) | 2
        );
        assert_eq!(u16::from_ne_bytes(m[6..8].try_into().unwrap()), 1 | 4);
        assert_eq!(u32::from_ne_bytes(m[8..12].try_into().unwrap()), 7);
        // nfgenmsg res_id carries the queue in network order.
        assert_eq!(&m[18..20], &1030u16.to_be_bytes());
        // NFQA_CFG_CMD attribute: BIND.
        assert_eq!(
            u16::from_ne_bytes(m[22..24].try_into().unwrap()),
            NFQA_CFG_CMD
        );
        assert_eq!(m[24], NFQNL_CFG_CMD_BIND);
        assert_eq!(m.len() % 4, 0);
    }

    #[test]
    fn verdict_message_carries_id_and_verdict() {
        let m = verdict_message(5, 1, 0xdead_beef, NF_ACCEPT);
        assert_eq!(
            u16::from_ne_bytes(m[4..6].try_into().unwrap()),
            (3 << 8) | 1
        );
        assert_eq!(
            u16::from_ne_bytes(m[22..24].try_into().unwrap()),
            NFQA_VERDICT_HDR
        );
        assert_eq!(&m[24..28], &1u32.to_be_bytes());
        assert_eq!(&m[28..32], &0xdead_beefu32.to_be_bytes());
        let d = verdict_message(5, 1, 9, NF_DROP);
        assert_eq!(&d[24..28], &0u32.to_be_bytes());
    }

    fn packet_datagram(id: u32, payload: &[u8]) -> Vec<u8> {
        let mut hdr = id.to_be_bytes().to_vec();
        hdr.extend_from_slice(&[0x08, 0x00, 1]); // hw_protocol, hook
        message(
            NFQNL_MSG_PACKET,
            0,
            0,
            1,
            &[(NFQA_PACKET_HDR, hdr), (NFQA_PAYLOAD, payload.to_vec())],
        )
    }

    #[test]
    fn parses_packets_and_acks_from_one_datagram() {
        let mut d = packet_datagram(42, b"abcde"); // odd length: padding
        d.extend_from_slice(&packet_datagram(43, &[1, 2, 3, 4]));
        // An ack: NLMSG_ERROR with error 0.
        let mut ack = vec![0u8; NLMSG_HDR];
        ack.extend_from_slice(&0i32.to_ne_bytes());
        ack.extend_from_slice(&[0u8; 16]);
        let len = ack.len() as u32;
        ack[0..4].copy_from_slice(&len.to_ne_bytes());
        ack[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        d.extend_from_slice(&ack);
        let p = parse(&d);
        assert_eq!(p.packets.len(), 2);
        assert_eq!(
            p.packets[0],
            Packet {
                id: 42,
                payload: b"abcde".to_vec()
            }
        );
        assert_eq!(p.packets[1].id, 43);
        assert_eq!(p.acks, [0]);
    }

    #[test]
    fn an_error_reports_its_errno() {
        let mut e = vec![0u8; NLMSG_HDR];
        e.extend_from_slice(&(-1i32).to_ne_bytes()); // -EPERM
        let len = e.len() as u32;
        e[0..4].copy_from_slice(&len.to_ne_bytes());
        e[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        assert_eq!(parse(&e).acks, [1]);
    }

    #[test]
    fn truncated_input_is_ignored() {
        assert_eq!(parse(&[1, 2, 3]), Parsed::default());
        let mut d = packet_datagram(1, b"xy");
        d.truncate(d.len() - 3);
        assert!(parse(&d).packets.is_empty());
    }

    #[tokio::test]
    async fn binding_without_privilege_reports_an_error() {
        // Without CAP_NET_ADMIN the bind is refused (EPERM) — an error, never a hang.
        // With it (a root CI), a queue number nothing else uses binds fine.
        let r = tokio::time::timeout(std::time::Duration::from_secs(3), NfQueue::bind(60999)).await;
        assert!(r.is_ok(), "bind must not hang");
    }
}

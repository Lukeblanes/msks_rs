//! Minimal DNS wire codec (original: `net/dnsmsg.py`): decode one
//! question, read A records, build NXDOMAIN / NODATA / A answers.

pub const HEADER_LEN: usize = 12;
pub const TYPE_A: u16 = 1;
pub const CLASS_IN: u16 = 1;
const MAX_NAME_JUMPS: usize = 16;
const MAX_NAME_LEN: usize = 253;

/// One query's question section, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Header through the end of the first question, verbatim.
    pub wire: Vec<u8>,
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// The lowercased name at `offset` (no trailing dot) and the offset
/// after it, following compression pointers. `None` when malformed.
pub fn decode_name(msg: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut labels: Vec<u8> = Vec::new();
    let mut pos = offset;
    let mut end = 0usize;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            let after = if end == 0 { pos + 1 } else { end };
            let name = String::from_utf8_lossy(&labels)
                .chars()
                .map(|c| c.to_ascii_lowercase())
                .collect::<String>();
            return Some((name, after));
        }
        if len & 0xc0 == 0xc0 {
            let lo = *msg.get(pos + 1)? as usize;
            if end == 0 {
                end = pos + 2;
            }
            jumps += 1;
            if jumps > MAX_NAME_JUMPS {
                return None;
            }
            pos = ((len & 0x3f) << 8) | lo;
            continue;
        }
        if len & 0xc0 != 0 || pos + 1 + len > msg.len() {
            return None;
        }
        if labels.len() + len + 1 > MAX_NAME_LEN + 1 {
            return None;
        }
        if !labels.is_empty() {
            labels.push(b'.');
        }
        labels.extend_from_slice(&msg[pos + 1..pos + 1 + len]);
        pos += 1 + len;
    }
}

/// The single question of a query; `None` unless exactly one decodes.
pub fn parse_query(wire: &[u8]) -> Option<Question> {
    if wire.len() < HEADER_LEN || be16(wire, 4) != 1 {
        return None;
    }
    let (name, after) = decode_name(wire, HEADER_LEN)?;
    if name.is_empty() || after + 4 > wire.len() {
        return None;
    }
    Some(Question {
        id: be16(wire, 0),
        name,
        qtype: be16(wire, after),
        qclass: be16(wire, after + 2),
        wire: wire[..after + 4].to_vec(),
    })
}

/// `[(ip, ttl)]` of the A records in an answer (empty on anything odd).
pub fn parse_a_records(wire: &[u8]) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    if wire.len() < HEADER_LEN {
        return out;
    }
    let mut pos = HEADER_LEN;
    for _ in 0..be16(wire, 4) {
        match decode_name(wire, pos) {
            Some((_, after)) if after + 4 <= wire.len() => pos = after + 4,
            _ => return out,
        }
    }
    for _ in 0..be16(wire, 6) {
        let Some((_, after)) = decode_name(wire, pos) else {
            return out;
        };
        if after + 10 > wire.len() {
            return out;
        }
        let rtype = be16(wire, after);
        let ttl = u32::from_be_bytes([
            wire[after + 4],
            wire[after + 5],
            wire[after + 6],
            wire[after + 7],
        ]);
        let rdlen = be16(wire, after + 8) as usize;
        let at = after + 10;
        if at + rdlen > wire.len() {
            return out;
        }
        if rtype == TYPE_A && rdlen == 4 {
            let r = &wire[at..at + 4];
            out.push((format!("{}.{}.{}.{}", r[0], r[1], r[2], r[3]), ttl));
        }
        pos = at + rdlen;
    }
    out
}

fn reply_head(id: u16, flags: u16, an: u16) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEADER_LEN);
    for v in [id, flags, 1, an, 0, 0] {
        h.extend_from_slice(&v.to_be_bytes());
    }
    h
}

fn bare(query: &[u8], flags: u16) -> Vec<u8> {
    let mut v = query.get(..2).unwrap_or(&[0, 0]).to_vec();
    for x in [flags, 0, 0, 0, 0] {
        v.extend_from_slice(&u16::to_be_bytes(x));
    }
    v
}

/// NOERROR with an empty answer: the name exists, the type does not.
pub fn nodata_for(query: &[u8]) -> Vec<u8> {
    match parse_query(query) {
        None => bare(query, 0x8180),
        Some(q) => [reply_head(q.id, 0x8180, 0), q.wire[HEADER_LEN..].to_vec()].concat(),
    }
}

/// NXDOMAIN for the query's question (bare header when malformed).
pub fn nxdomain_for(query: &[u8]) -> Vec<u8> {
    match parse_query(query) {
        None => bare(query, 0x8183),
        Some(q) => [reply_head(q.id, 0x8183, 0), q.wire[HEADER_LEN..].to_vec()].concat(),
    }
}

/// A one-record A answer for the query's question.
pub fn a_answer_for(query: &[u8], ip: std::net::Ipv4Addr, ttl: u32) -> Vec<u8> {
    let Some(q) = parse_query(query) else {
        return nxdomain_for(query);
    };
    let mut v = reply_head(q.id, 0x8180, 1);
    v.extend_from_slice(&q.wire[HEADER_LEN..]);
    v.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
    v.extend_from_slice(&ttl.to_be_bytes());
    v.extend_from_slice(&[0, 4]);
    v.extend_from_slice(&ip.octets());
    v
}

/// `answer` under another transaction id.
pub fn rewrite_id(answer: &[u8], id: u16) -> Vec<u8> {
    let mut v = answer.to_vec();
    if v.len() >= 2 {
        v[..2].copy_from_slice(&id.to_be_bytes());
    }
    v
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut v = Vec::new();
        for x in [id, 0x0100, 1, 0, 0, 0] {
            v.extend_from_slice(&x.to_be_bytes());
        }
        for l in name.split('.') {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v.extend_from_slice(&qtype.to_be_bytes());
        v.extend_from_slice(&1u16.to_be_bytes());
        v
    }

    #[test]
    fn parses_and_lowercases() {
        let q = parse_query(&query(7, "Host.MSKS", 1)).unwrap();
        assert_eq!(
            (q.id, q.name.as_str(), q.qtype, q.qclass),
            (7, "host.msks", 1, 1)
        );
    }

    #[test]
    fn rejects_malformed_and_multi_question() {
        assert!(parse_query(&[0; 5]).is_none());
        let mut m = query(1, "a.b", 1);
        m[5] = 2;
        assert!(parse_query(&m).is_none());
        let mut loopy = query(1, "a.b", 1);
        loopy[12] = 0xc0;
        loopy[13] = 12; // pointer to itself
        assert!(parse_query(&loopy).is_none());
    }

    #[test]
    fn answers_round_trip() {
        let q = query(9, "host.msks", 1);
        let a = a_answer_for(&q, "10.0.0.2".parse().unwrap(), 60);
        assert_eq!(parse_a_records(&a), vec![("10.0.0.2".to_string(), 60)]);
        assert_eq!(a[..2], 9u16.to_be_bytes());
        let nx = nxdomain_for(&q);
        assert_eq!(nx[3] & 0x0f, 3);
        assert!(parse_a_records(&nx).is_empty());
        let nd = nodata_for(&q);
        assert_eq!((nd[3] & 0x0f, nd[7]), (0, 0));
        assert_eq!(rewrite_id(&a, 1)[..2], [0, 1]);
        assert_eq!(nxdomain_for(&[1, 2, 3])[..2], [1, 2]);
    }
}

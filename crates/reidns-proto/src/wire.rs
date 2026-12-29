use crate::codec::{encode_labels, LabelEncoding, MAX_QNAME_LEN};
use crate::{Error, Result};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_NS: u16 = 2;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_SOA: u16 = 6;
pub const QTYPE_NULL: u16 = 10;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_OPT: u16 = 41;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_HTTPS: u16 = 65;

pub const QCLASS_IN: u16 = 1;
pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

/// RFC 9460 private-use SvcParamKey used to carry opaque binary tunnel payload in SVCB/HTTPS RRs.
const SVC_PARAM_KEY_REIDNS: u16 = 65400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    Txt,
    Null,
    Svcb,
    Https,
    Cname,
    Aaaa,
    A,
}

impl Carrier {
    pub fn qtype(self) -> u16 {
        match self {
            Carrier::Txt => QTYPE_TXT,
            Carrier::Null => QTYPE_NULL,
            Carrier::Svcb => QTYPE_SVCB,
            Carrier::Https => QTYPE_HTTPS,
            Carrier::Cname => QTYPE_CNAME,
            Carrier::Aaaa => QTYPE_AAAA,
            Carrier::A => QTYPE_A,
        }
    }

    pub fn from_qtype(qtype: u16) -> Option<Self> {
        match qtype {
            QTYPE_TXT => Some(Carrier::Txt),
            QTYPE_NULL => Some(Carrier::Null),
            QTYPE_SVCB => Some(Carrier::Svcb),
            QTYPE_HTTPS => Some(Carrier::Https),
            QTYPE_CNAME => Some(Carrier::Cname),
            QTYPE_AAAA => Some(Carrier::Aaaa),
            QTYPE_A => Some(Carrier::A),
            _ => None,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "txt" => Some(Carrier::Txt),
            "null" => Some(Carrier::Null),
            "svcb" => Some(Carrier::Svcb),
            "https" => Some(Carrier::Https),
            "cname" => Some(Carrier::Cname),
            "aaaa" => Some(Carrier::Aaaa),
            "a" => Some(Carrier::A),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Carrier::Txt => "txt",
            Carrier::Null => "null",
            Carrier::Svcb => "svcb",
            Carrier::Https => "https",
            Carrier::Cname => "cname",
            Carrier::Aaaa => "aaaa",
            Carrier::A => "a",
        }
    }

    /// Safe maximum raw tunnel payload bytes carried in a single DNS response under `max_udp_msg`.
    pub fn max_response_payload(self, max_udp_msg: usize, qname_wire_len: usize, enc: LabelEncoding) -> usize {
        self.max_response_payload_indexed(max_udp_msg, qname_wire_len, enc, false)
    }

    /// Exact safe maximum raw tunnel payload bytes accounting for 1-byte per-RR chunk indices on `AAAA`/`A`.
    pub fn max_response_payload_indexed(
        self,
        max_udp_msg: usize,
        qname_wire_len: usize,
        enc: LabelEncoding,
        indexed_addrs: bool,
    ) -> usize {
        // Header (12) + Question (qname + 4) + Answer prefix (ptr 2 + type 2 + class 2 + ttl 4 + rdlen 2 = 12) + OPT (11)
        let overhead = 12 + qname_wire_len + 4 + 12 + 11;
        if max_udp_msg <= overhead + 8 {
            return 0;
        }
        let avail = max_udp_msg - overhead;
        match self {
            Carrier::Null => avail,
            Carrier::Txt => {
                // 1 length byte per <=255-byte character string chunk.
                let chunks = (avail + 255) / 256;
                avail.saturating_sub(chunks)
            }
            // Priority(2) + TargetRoot(1) + SvcParamKey(2) + SvcParamLen(2) = 7 bytes overhead.
            Carrier::Svcb | Carrier::Https => avail.saturating_sub(7),
            Carrier::Cname => {
                // Single CNAME target name max 253 chars (with 1 dot per 63-char label + root safety).
                let usable = avail.min(MAX_QNAME_LEN - 2);
                let usable_chars = (usable / 64) * 63 + (usable % 64).min(63);
                match enc {
                    LabelEncoding::Base32 => (usable_chars * 5) / 8,
                    LabelEncoding::Base36 => {
                        ((((usable_chars as u64) * 5169) / 1000) / 8)
                            .saturating_sub(1) as usize
                    }
                }
            }
            Carrier::Aaaa => {
                // Each AAAA RR costs 12B header + 16B RDATA = 28B; first 2B store payload length.
                // Indexed mode reserves 1B per RR for chunk index (15B data/RR instead of 16B).
                let rrs = ((avail + 12) / 28).min(32);
                let per_rr = if indexed_addrs { 15 } else { 16 };
                (rrs * per_rr).saturating_sub(2)
            }
            Carrier::A => {
                // Each A RR costs 12B header + 4B RDATA = 16B; first 2B store payload length.
                // Indexed mode reserves 1B per RR for chunk index (3B data/RR instead of 4B).
                let rrs = ((avail + 12) / 16).min(32);
                let per_rr = if indexed_addrs { 3 } else { 4 };
                (rrs * per_rr).saturating_sub(2)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct DnsQuery {
    pub id: u16,
    pub flags: u16,
    pub qname: String,
    pub qname_wire_end: usize,
    pub qtype: u16,
    pub qclass: u16,
    pub has_edns: bool,
    pub client_udp_size: u16,
    pub raw_question: Vec<u8>,
}

/// Parses a single DNS query packet (UDP or unframed TCP body).
pub fn parse_query(pkt: &[u8]) -> Result<DnsQuery> {
    if pkt.len() < 12 {
        return Err(Error::MalformedDns("packet shorter than 12 bytes"));
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // Must be a query (QR == 0).
    if flags & 0x8000 != 0 {
        return Err(Error::MalformedDns("expected query, got response"));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);
    if qdcount != 1 {
        return Err(Error::MalformedDns("expected exactly 1 question"));
    }

    let (qname, end) = parse_name(pkt, 12)?;
    if end + 4 > pkt.len() {
        return Err(Error::MalformedDns("truncated question section"));
    }
    let qtype = u16::from_be_bytes([pkt[end], pkt[end + 1]]);
    let qclass = u16::from_be_bytes([pkt[end + 2], pkt[end + 3]]);
    let qend = end + 4;

    // Scan additional records for EDNS0 OPT RR (type 41).
    let mut has_edns = false;
    let mut client_udp_size = 512u16;
    if arcount > 0 {
        let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
        let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
        let mut off = qend;
        let skip = (ancount as usize) + (nscount as usize);
        let mut ok = true;
        for _ in 0..skip {
            match skip_rr(pkt, off) {
                Some(next) => off = next,
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            for _ in 0..arcount {
                let Ok((_, nend)) = parse_name(pkt, off) else {
                    break;
                };
                if nend + 10 > pkt.len() {
                    break;
                }
                let rtype = u16::from_be_bytes([pkt[nend], pkt[nend + 1]]);
                let rclass = u16::from_be_bytes([pkt[nend + 2], pkt[nend + 3]]);
                let rdlen = u16::from_be_bytes([pkt[nend + 8], pkt[nend + 9]]) as usize;
                let next = nend + 10 + rdlen;
                if next > pkt.len() {
                    break;
                }
                if rtype == QTYPE_OPT {
                    has_edns = true;
                    client_udp_size = rclass.clamp(512, 4096);
                    break;
                }
                off = next;
            }
        }
    }

    Ok(DnsQuery {
        id,
        flags,
        qname,
        qname_wire_end: end,
        qtype,
        qclass,
        has_edns,
        client_udp_size,
        raw_question: pkt[12..qend].to_vec(),
    })
}

fn parse_name(pkt: &[u8], start: usize) -> Result<(String, usize)> {
    let mut off = start;
    let mut out = String::new();
    let mut jumped = false;
    let mut end_pos = start;
    let mut jumps = 0u8;
    loop {
        if off >= pkt.len() {
            return Err(Error::MalformedDns("name overflows packet"));
        }
        let len = pkt[off];
        if len == 0 {
            if !jumped {
                end_pos = off + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if off + 1 >= pkt.len() {
                return Err(Error::MalformedDns("truncated compression pointer"));
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[off + 1] as usize);
            if ptr >= pkt.len() {
                return Err(Error::MalformedDns("compression pointer out of bounds"));
            }
            if !jumped {
                end_pos = off + 2;
                jumped = true;
            }
            off = ptr;
            jumps += 1;
            if jumps > 16 {
                return Err(Error::MalformedDns("compression pointer loop"));
            }
            continue;
        }
        if len & 0xC0 != 0 {
            return Err(Error::MalformedDns("invalid label type"));
        }
        let l = len as usize;
        off += 1;
        if off + l > pkt.len() {
            return Err(Error::MalformedDns("label overflows packet"));
        }
        if !out.is_empty() {
            out.push('.');
        }
        for &ch in &pkt[off..off + l] {
            if ch > 0x7F {
                return Err(Error::MalformedDns("non-ascii qname byte"));
            }
            out.push((ch as char).to_ascii_lowercase());
        }
        off += l;
        if out.len() > MAX_QNAME_LEN {
            return Err(Error::MalformedDns("qname exceeds 253 bytes"));
        }
    }
    Ok((out, end_pos))
}

fn skip_rr(pkt: &[u8], start: usize) -> Option<usize> {
    let (_, nend) = parse_name(pkt, start).ok()?;
    if nend + 10 > pkt.len() {
        return None;
    }
    let rdlen = u16::from_be_bytes([pkt[nend + 8], pkt[nend + 9]]) as usize;
    let next = nend + 10 + rdlen;
    (next <= pkt.len()).then_some(next)
}

/// Checks if `qname` ends with `.<zone>` and returns the stripped prefix labels (without trailing dot).
/// Returns `Some("")` for an exact apex match.
pub fn strip_zone<'a>(qname: &'a str, zone: &str) -> Option<&'a str> {
    let q = qname.trim_end_matches('.');
    let z = zone.trim_end_matches('.');
    if q.eq_ignore_ascii_case(z) {
        return Some("");
    }
    if q.len() > z.len() + 1 {
        let split = q.len() - z.len();
        if q.as_bytes()[split - 1] == b'.' && q[split..].eq_ignore_ascii_case(z) {
            return Some(&q[..split - 1]);
        }
    }
    None
}

pub fn write_name(out: &mut Vec<u8>, name: &str) {
    for label in name.trim_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

/// Extracts the lowercased question name from an encoded DNS query packet (used for anti-poisoning checks).
pub fn extract_query_qname(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 13 {
        return None;
    }
    parse_name(pkt, 12).ok().map(|(n, _)| n)
}

/// Encodes a client DNS query carrying `payload` under `base_domain`, returning `(wire_pkt, lower_qname)`
/// so callers avoid re-parsing the question name on the hot transmit path.
pub fn build_query_with_qname(
    id: u16,
    base_domain: &str,
    payload: &[u8],
    carrier: Carrier,
    enc: LabelEncoding,
    edns_udp_size: u16,
    stealth: bool,
) -> Result<(Vec<u8>, String)> {
    let labels = encode_labels(payload, enc, stealth);
    let base = base_domain.trim_matches('.').to_ascii_lowercase();
    let fqdn = if labels.is_empty() {
        base
    } else {
        format!("{labels}.{base}")
    };
    if fqdn.len() > MAX_QNAME_LEN {
        return Err(Error::BufferTooSmall);
    }

    let mut pkt = Vec::with_capacity(fqdn.len() + 36);
    pkt.extend_from_slice(&id.to_be_bytes());
    // RD = 1 (recursion desired) so recursive resolvers forward to authoritative NS.
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    let arcount = if edns_udp_size > 0 { 1u16 } else { 0u16 };
    pkt.extend_from_slice(&arcount.to_be_bytes());
    write_name(&mut pkt, &fqdn);
    pkt.extend_from_slice(&carrier.qtype().to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    if edns_udp_size > 0 {
        pkt.push(0); // root owner name
        pkt.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        pkt.extend_from_slice(&edns_udp_size.clamp(512, 4096).to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes()); // extended RCODE + version + flags
        pkt.extend_from_slice(&0u16.to_be_bytes()); // RDLEN
    }
    Ok((pkt, fqdn))
}

/// Encodes a client DNS query carrying `payload` encoded under `base_domain`.
pub fn build_query(
    id: u16,
    base_domain: &str,
    payload: &[u8],
    carrier: Carrier,
    enc: LabelEncoding,
    edns_udp_size: u16,
    stealth: bool,
) -> Result<Vec<u8>> {
    build_query_with_qname(id, base_domain, payload, carrier, enc, edns_udp_size, stealth)
        .map(|(pkt, _)| pkt)
}

fn push_header(pkt: &mut Vec<u8>, query: &DnsQuery, rcode: u8, ancount: u16, arcount: u16) {
    pkt.extend_from_slice(&query.id.to_be_bytes());
    // QR=1, AA=1, RD mirrored from query, RA=0.
    let rd = query.flags & 0x0100;
    let flags = 0x8400u16 | rd | (rcode as u16 & 0x0F);
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    pkt.extend_from_slice(&ancount.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&arcount.to_be_bytes());
    pkt.extend_from_slice(&query.raw_question);
}

fn push_opt(pkt: &mut Vec<u8>, udp_size: u16) {
    pkt.push(0);
    pkt.extend_from_slice(&QTYPE_OPT.to_be_bytes());
    pkt.extend_from_slice(&udp_size.clamp(512, 4096).to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
}

pub fn build_error_response(query: &DnsQuery, rcode: u8) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(query.raw_question.len() + 24);
    let ar = if query.has_edns { 1 } else { 0 };
    push_header(&mut pkt, query, rcode, 0, ar);
    if query.has_edns {
        push_opt(&mut pkt, query.client_udp_size.min(1232));
    }
    pkt
}

/// Encodes a tunnel payload into a DNS response matching `carrier`.
/// When `indexed_addrs` is true (negotiated via `FLAG_EXT_WINDOW`), `AAAA`/`A` prepend a
/// 1-byte chunk index per record so recursive DNS RRset shuffling/dedup cannot corrupt payloads.
pub fn build_data_response_indexed(
    query: &DnsQuery,
    carrier: Carrier,
    payload: &[u8],
    enc: LabelEncoding,
    server_udp_size: u16,
    indexed_addrs: bool,
) -> Result<Vec<u8>> {
    let ar = if query.has_edns { 1 } else { 0 };
    let mut pkt = Vec::with_capacity(query.raw_question.len() + payload.len() + 64);

    match carrier {
        Carrier::Txt => {
            push_header(&mut pkt, query, RCODE_NOERROR, 1, ar);
            pkt.extend_from_slice(&[0xC0, 0x0C]); // pointer to question QNAME
            pkt.extend_from_slice(&QTYPE_TXT.to_be_bytes());
            pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
            pkt.extend_from_slice(&0u32.to_be_bytes()); // TTL = 0 (never cache)
            let chunks = if payload.is_empty() { 1 } else { (payload.len() + 254) / 255 };
            let rdlen = payload.len() + chunks;
            if rdlen > u16::MAX as usize {
                return Err(Error::BufferTooSmall);
            }
            pkt.extend_from_slice(&(rdlen as u16).to_be_bytes());
            if payload.is_empty() {
                pkt.push(0);
            } else {
                for ch in payload.chunks(255) {
                    pkt.push(ch.len() as u8);
                    pkt.extend_from_slice(ch);
                }
            }
        }
        Carrier::Null => {
            push_header(&mut pkt, query, RCODE_NOERROR, 1, ar);
            pkt.extend_from_slice(&[0xC0, 0x0C]);
            pkt.extend_from_slice(&QTYPE_NULL.to_be_bytes());
            pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
            pkt.extend_from_slice(&0u32.to_be_bytes());
            if payload.len() > u16::MAX as usize {
                return Err(Error::BufferTooSmall);
            }
            pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            pkt.extend_from_slice(payload);
        }
        Carrier::Svcb | Carrier::Https => {
            push_header(&mut pkt, query, RCODE_NOERROR, 1, ar);
            pkt.extend_from_slice(&[0xC0, 0x0C]);
            pkt.extend_from_slice(&carrier.qtype().to_be_bytes());
            pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
            pkt.extend_from_slice(&0u32.to_be_bytes());
            let rdlen = 2 + 1 + 2 + 2 + payload.len();
            if rdlen > u16::MAX as usize {
                return Err(Error::BufferTooSmall);
            }
            pkt.extend_from_slice(&(rdlen as u16).to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes()); // SvcPriority = 1
            pkt.push(0); // TargetName = "."
            pkt.extend_from_slice(&SVC_PARAM_KEY_REIDNS.to_be_bytes());
            pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            pkt.extend_from_slice(payload);
        }
        Carrier::Cname => {
            let labels = encode_labels(payload, enc, false);
            if labels.len() > MAX_QNAME_LEN {
                return Err(Error::BufferTooSmall);
            }
            let mut rdata = Vec::with_capacity(labels.len() + 2);
            write_name(&mut rdata, &labels);
            push_header(&mut pkt, query, RCODE_NOERROR, 1, ar);
            pkt.extend_from_slice(&[0xC0, 0x0C]);
            pkt.extend_from_slice(&QTYPE_CNAME.to_be_bytes());
            pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
            pkt.extend_from_slice(&0u32.to_be_bytes());
            pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&rdata);
        }
        Carrier::Aaaa => {
            let mut framed = Vec::with_capacity(payload.len() + 2);
            framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            framed.extend_from_slice(payload);
            let step = if indexed_addrs { 15 } else { 16 };
            let rrs = (framed.len() + step - 1) / step;
            push_header(&mut pkt, query, RCODE_NOERROR, rrs as u16, ar);
            for (ci, chunk) in framed.chunks(step).enumerate() {
                pkt.extend_from_slice(&[0xC0, 0x0C]);
                pkt.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
                pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
                pkt.extend_from_slice(&0u32.to_be_bytes());
                pkt.extend_from_slice(&16u16.to_be_bytes());
                let mut ip = [0u8; 16];
                if indexed_addrs {
                    ip[0] = ci as u8;
                    ip[1..1 + chunk.len()].copy_from_slice(chunk);
                } else {
                    ip[..chunk.len()].copy_from_slice(chunk);
                }
                pkt.extend_from_slice(&ip);
            }
        }
        Carrier::A => {
            let mut framed = Vec::with_capacity(payload.len() + 2);
            framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            framed.extend_from_slice(payload);
            let step = if indexed_addrs { 3 } else { 4 };
            let rrs = (framed.len() + step - 1) / step;
            push_header(&mut pkt, query, RCODE_NOERROR, rrs as u16, ar);
            for (ci, chunk) in framed.chunks(step).enumerate() {
                pkt.extend_from_slice(&[0xC0, 0x0C]);
                pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
                pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
                pkt.extend_from_slice(&0u32.to_be_bytes());
                pkt.extend_from_slice(&4u16.to_be_bytes());
                let mut ip = [0u8; 4];
                if indexed_addrs {
                    ip[0] = ci as u8;
                    ip[1..1 + chunk.len()].copy_from_slice(chunk);
                } else {
                    ip[..chunk.len()].copy_from_slice(chunk);
                }
                pkt.extend_from_slice(&ip);
            }
        }
    }

    if query.has_edns {
        push_opt(&mut pkt, server_udp_size);
    }
    Ok(pkt)
}

/// Legacy unindexed wrapper for backwards compatibility.
pub fn build_data_response(
    query: &DnsQuery,
    carrier: Carrier,
    payload: &[u8],
    enc: LabelEncoding,
    server_udp_size: u16,
) -> Result<Vec<u8>> {
    build_data_response_indexed(query, carrier, payload, enc, server_udp_size, false)
}

/// Detailed failure reason when parsing a DNS tunnel response packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RespIssue {
    Truncated,
    Rcode(u8),
    IdMismatch,
    Malformed(&'static str),
}

impl std::fmt::Display for RespIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RespIssue::Truncated => f.write_str("DNS response truncated (TC=1)"),
            RespIssue::Rcode(r) => write!(f, "DNS rcode={r}"),
            RespIssue::IdMismatch => f.write_str("response id mismatch"),
            RespIssue::Malformed(s) => write!(f, "malformed DNS: {s}"),
        }
    }
}

/// Extracts the tunnel payload bytes from a DNS response packet, optionally verifying that the
/// echoed DNS Question matches `expected_qname` (case-insensitive for DNS 0x20 anti-poisoning)
/// and reassembling indexed `AAAA`/`A` chunks in order even if resolvers shuffle the RRset.
pub fn parse_data_response_verified(
    pkt: &[u8],
    expected_id: u16,
    expected_qname: Option<&str>,
    enc: LabelEncoding,
    indexed_addrs: bool,
) -> std::result::Result<Vec<u8>, RespIssue> {
    if pkt.len() < 12 {
        return Err(RespIssue::Malformed("response shorter than 12 bytes"));
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if id != expected_id {
        return Err(RespIssue::IdMismatch);
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if flags & 0x8000 == 0 {
        return Err(RespIssue::Malformed("expected response"));
    }
    if flags & 0x0200 != 0 {
        return Err(RespIssue::Truncated);
    }
    let rcode = (flags & 0x0F) as u8;
    if rcode != RCODE_NOERROR {
        return Err(RespIssue::Rcode(rcode));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut off = 12usize;
    for qi in 0..qdcount {
        let (qname, nend) =
            parse_name(pkt, off).map_err(|_| RespIssue::Malformed("invalid question name"))?;
        if qi == 0 {
            if let Some(exp) = expected_qname {
                if !qname.eq_ignore_ascii_case(exp.trim_end_matches('.')) {
                    return Err(RespIssue::Malformed("question mismatch"));
                }
            }
        }
        off = nend + 4;
        if off > pkt.len() {
            return Err(RespIssue::Malformed("truncated response question"));
        }
    }
    if ancount == 0 {
        return Err(RespIssue::Malformed("empty answer section"));
    }

    let mut addr_buf = Vec::new();
    let mut indexed_chunks: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut addr_type: Option<u16> = None;
    for _ in 0..ancount {
        let (_, nend) =
            parse_name(pkt, off).map_err(|_| RespIssue::Malformed("invalid answer name"))?;
        if nend + 10 > pkt.len() {
            return Err(RespIssue::Malformed("truncated answer header"));
        }
        let rtype = u16::from_be_bytes([pkt[nend], pkt[nend + 1]]);
        let rdlen = u16::from_be_bytes([pkt[nend + 8], pkt[nend + 9]]) as usize;
        let rstart = nend + 10;
        let rend = rstart + rdlen;
        if rend > pkt.len() {
            return Err(RespIssue::Malformed("truncated answer rdata"));
        }
        let rdata = &pkt[rstart..rend];
        off = rend;
        match rtype {
            QTYPE_TXT => {
                let mut out = Vec::with_capacity(rdlen);
                let mut p = 0usize;
                while p < rdata.len() {
                    let l = rdata[p] as usize;
                    p += 1;
                    if p + l > rdata.len() {
                        return Err(RespIssue::Malformed("truncated TXT chunk"));
                    }
                    out.extend_from_slice(&rdata[p..p + l]);
                    p += l;
                }
                return Ok(out);
            }
            QTYPE_NULL => return Ok(rdata.to_vec()),
            QTYPE_SVCB | QTYPE_HTTPS => {
                if rdata.len() < 7 {
                    return Err(RespIssue::Malformed("truncated SVCB/HTTPS record"));
                }
                let (_, mut p) = parse_name(pkt, rstart + 2)
                    .map_err(|_| RespIssue::Malformed("invalid SVCB target"))?;
                while p + 4 <= rend {
                    let key = u16::from_be_bytes([pkt[p], pkt[p + 1]]);
                    let vlen = u16::from_be_bytes([pkt[p + 2], pkt[p + 3]]) as usize;
                    p += 4;
                    if p + vlen > rend {
                        return Err(RespIssue::Malformed("truncated SvcParam"));
                    }
                    if key == SVC_PARAM_KEY_REIDNS {
                        return Ok(pkt[p..p + vlen].to_vec());
                    }
                    p += vlen;
                }
                return Err(RespIssue::Malformed("missing reidns SvcParam"));
            }
            QTYPE_CNAME => {
                let (name, _) = parse_name(pkt, rstart)
                    .map_err(|_| RespIssue::Malformed("invalid CNAME target"))?;
                return enc
                    .decode(&name)
                    .map_err(|_| RespIssue::Malformed("invalid CNAME encoding"));
            }
            QTYPE_AAAA if rdlen == 16 => {
                addr_type = Some(QTYPE_AAAA);
                if indexed_addrs {
                    indexed_chunks.push((rdata[0], rdata[1..].to_vec()));
                } else {
                    addr_buf.extend_from_slice(rdata);
                }
            }
            QTYPE_A if rdlen == 4 => {
                addr_type = Some(QTYPE_A);
                if indexed_addrs {
                    indexed_chunks.push((rdata[0], rdata[1..].to_vec()));
                } else {
                    addr_buf.extend_from_slice(rdata);
                }
            }
            _ => {}
        }
    }

    if addr_type.is_some() {
        if indexed_addrs && !indexed_chunks.is_empty() {
            indexed_chunks.sort_by_key(|(idx, _)| *idx);
            let mut merged = Vec::with_capacity(indexed_chunks.len() * 15);
            for (expected, (idx, bytes)) in indexed_chunks.into_iter().enumerate() {
                if idx as usize != expected {
                    return Err(RespIssue::Malformed("missing or duplicate address chunk index"));
                }
                merged.extend_from_slice(&bytes);
            }
            addr_buf = merged;
        }
        if addr_buf.len() >= 2 {
            let len = u16::from_be_bytes([addr_buf[0], addr_buf[1]]) as usize;
            if 2 + len <= addr_buf.len() {
                return Ok(addr_buf[2..2 + len].to_vec());
            }
        }
    }
    Err(RespIssue::Malformed("no usable tunnel answer record"))
}

/// Extracts the tunnel payload bytes from a DNS response packet, returning detailed error reasons.
pub fn parse_data_response_detailed(
    pkt: &[u8],
    expected_id: u16,
    enc: LabelEncoding,
) -> std::result::Result<Vec<u8>, RespIssue> {
    parse_data_response_verified(pkt, expected_id, None, enc, false)
}

/// Extracts the tunnel payload bytes from a DNS response packet.
pub fn parse_data_response(pkt: &[u8], expected_id: u16, enc: LabelEncoding) -> Result<Vec<u8>> {
    parse_data_response_detailed(pkt, expected_id, enc).map_err(|e| match e {
        RespIssue::Truncated => Error::MalformedDns("DNS response truncated (TC=1)"),
        RespIssue::Rcode(_) => Error::MalformedDns("non-NOERROR rcode"),
        RespIssue::IdMismatch => Error::MalformedDns("response id mismatch"),
        RespIssue::Malformed(s) => Error::MalformedDns(s),
    })
}

/// Builds a realistic benign answer for zone apex / NS / SOA probes so scanners see a normal DNS zone.
pub fn build_benign_response(
    query: &DnsQuery,
    zone: &str,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
) -> Vec<u8> {
    let ar = if query.has_edns { 1 } else { 0 };
    let mut pkt = Vec::with_capacity(128);
    match query.qtype {
        QTYPE_A => {
            if let Some(ip) = ipv4 {
                push_header(&mut pkt, query, RCODE_NOERROR, 1, ar);
                pkt.extend_from_slice(&[0xC0, 0x0C]);
                pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
                pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
                pkt.extend_from_slice(&300u32.to_be_bytes());
                pkt.extend_from_slice(&4u16.to_be_bytes());
                pkt.extend_from_slice(&ip.octets());
            } else {
                push_header(&mut pkt, query, RCODE_NOERROR, 0, ar);
            }
        }
        QTYPE_AAAA => {
            if let Some(ip) = ipv6 {
                push_header(&mut pkt, query, RCODE_NOERROR, 1, ar);
                pkt.extend_from_slice(&[0xC0, 0x0C]);
                pkt.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
                pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
                pkt.extend_from_slice(&300u32.to_be_bytes());
                pkt.extend_from_slice(&16u16.to_be_bytes());
                pkt.extend_from_slice(&ip.octets());
            } else {
                push_header(&mut pkt, query, RCODE_NOERROR, 0, ar);
            }
        }
        QTYPE_NS => {
            let mut ns = Vec::new();
            write_name(&mut ns, &format!("ns1.{}", zone.trim_matches('.')));
            push_header(&mut pkt, query, RCODE_NOERROR, 1, ar);
            pkt.extend_from_slice(&[0xC0, 0x0C]);
            pkt.extend_from_slice(&QTYPE_NS.to_be_bytes());
            pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
            pkt.extend_from_slice(&3600u32.to_be_bytes());
            pkt.extend_from_slice(&(ns.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&ns);
        }
        QTYPE_SOA => {
            let z = zone.trim_matches('.');
            let mut rdata = Vec::new();
            write_name(&mut rdata, &format!("ns1.{z}"));
            write_name(&mut rdata, &format!("hostmaster.{z}"));
            rdata.extend_from_slice(&2026122701u32.to_be_bytes()); // serial
            rdata.extend_from_slice(&3600u32.to_be_bytes()); // refresh
            rdata.extend_from_slice(&600u32.to_be_bytes()); // retry
            rdata.extend_from_slice(&86400u32.to_be_bytes()); // expire
            rdata.extend_from_slice(&60u32.to_be_bytes()); // minimum
            push_header(&mut pkt, query, RCODE_NOERROR, 1, ar);
            pkt.extend_from_slice(&[0xC0, 0x0C]);
            pkt.extend_from_slice(&QTYPE_SOA.to_be_bytes());
            pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
            pkt.extend_from_slice(&3600u32.to_be_bytes());
            pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&rdata);
        }
        _ => push_header(&mut pkt, query, RCODE_NOERROR, 0, ar),
    }
    if query.has_edns {
        push_opt(&mut pkt, 1232);
    }
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_carriers_roundtrip() {
        let up = b"upstream-hello-world-123456";
        let down: Vec<u8> = (0u8..=255).chain(0u8..=120).collect();
        for carrier in [
            Carrier::Txt,
            Carrier::Null,
            Carrier::Svcb,
            Carrier::Https,
            Carrier::Aaaa,
            Carrier::A,
        ] {
            let qbytes =
                build_query(0x4242, "t.example.com", up, carrier, LabelEncoding::Base36, 1232, false)
                    .unwrap();
            let q = parse_query(&qbytes).unwrap();
            assert_eq!(q.qtype, carrier.qtype());
            assert!(q.has_edns);
            assert_eq!(q.client_udp_size, 1232);
            let sub = strip_zone(&q.qname, "t.example.com").unwrap();
            assert_eq!(LabelEncoding::Base36.decode(sub).unwrap(), up);

            let resp = build_data_response(&q, carrier, &down, LabelEncoding::Base36, 1232).unwrap();
            let got = parse_data_response(&resp, 0x4242, LabelEncoding::Base36).unwrap();
            assert_eq!(got, down, "carrier {:?} mismatch", carrier);
        }

        // CNAME has smaller max payload (~155B).
        let cname_down = b"cname-compact-reply-payload-0123456789";
        let qbytes = build_query(
            0x7777,
            "t.example.com",
            up,
            Carrier::Cname,
            LabelEncoding::Base36,
            1232,
            false,
        )
        .unwrap();
        let q = parse_query(&qbytes).unwrap();
        let resp = build_data_response(&q, Carrier::Cname, cname_down, LabelEncoding::Base36, 1232).unwrap();
        assert_eq!(
            parse_data_response(&resp, 0x7777, LabelEncoding::Base36).unwrap(),
            cname_down
        );
    }

    #[test]
    fn indexed_max_response_payload_never_overflows_udp_limit() {
        let up = b"probe-upstream-1234567890";
        for max_udp in [512usize, 680, 900, 1232] {
            for carrier in [
                Carrier::Txt,
                Carrier::Null,
                Carrier::Svcb,
                Carrier::Https,
                Carrier::Aaaa,
                Carrier::A,
                Carrier::Cname,
            ] {
                let qbytes = build_query(
                    0x1234,
                    "t.example.com",
                    up,
                    carrier,
                    LabelEncoding::Base36,
                    max_udp as u16,
                    false,
                )
                .unwrap();
                let q = parse_query(&qbytes).unwrap();
                let qlen = q.qname_wire_end - 12;
                for indexed in [false, true] {
                    let cap = carrier.max_response_payload_indexed(
                        max_udp,
                        qlen,
                        LabelEncoding::Base36,
                        indexed,
                    );
                    if cap == 0 {
                        continue;
                    }
                    let payload = vec![0xABu8; cap];
                    let resp = build_data_response_indexed(
                        &q,
                        carrier,
                        &payload,
                        LabelEncoding::Base36,
                        max_udp as u16,
                        indexed,
                    )
                    .unwrap();
                    assert!(
                        resp.len() <= max_udp,
                        "carrier {:?} indexed={} max_udp={}: resp len {} > {}",
                        carrier,
                        indexed,
                        max_udp,
                        resp.len(),
                        max_udp
                    );
                    let got = parse_data_response_verified(
                        &resp,
                        0x1234,
                        Some(&q.qname),
                        LabelEncoding::Base36,
                        indexed,
                    )
                    .unwrap();
                    assert_eq!(got, payload);
                }
            }
        }
    }

    #[test]
    fn malformed_packets_never_panic() {
        for bad in [&b""[..], &[0u8; 5], &[0xFF; 20], &[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C]] {
            assert!(parse_query(bad).is_err());
        }
    }
}

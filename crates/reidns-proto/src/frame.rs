use crate::{Error, Result, PROTOCOL_VERSION};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const PKT_HELLO: u8 = 1;
pub const PKT_HELLO_ACK: u8 = 2;
pub const PKT_DATA: u8 = 3;
pub const PKT_CLOSE: u8 = 4;
pub const PKT_PROBE: u8 = 5;

pub const FLAG_COMPRESS: u8 = 0x01;
pub const FLAG_FEC: u8 = 0x02;
/// Negotiates v0.6 extended transport: 256-packet ARQ window, 256-bit `AckExt` SACK,
/// indexed `AAAA`/`A` chunks (immune to RRset shuffling), and FIFO held-poll semantics.
pub const FLAG_EXT_WINDOW: u8 = 0x04;
/// Negotiates v0.8 Crypto Suite v2: full-transcript Ed25519 signing (downgrade-proof),
/// RFC 8446 per-direction 96-bit nonce salts, and 65,536-packet forward-secret BLAKE3 key ratcheting.
pub const FLAG_CRYPTO_V2: u8 = 0x08;
/// Indicates a 256-bit Pre-Shared Key is mixed into v2 KDF (128-bit PQ confidentiality + Hello MAC).
pub const FLAG_PSK: u8 = 0x10;

pub const OUTER_DATA_HDR_LEN: usize = 9;
pub const INNER_HDR_LEN: usize = 15;
pub const INNER_FLAG_LZ4: u8 = 0x01;

const SUB_STREAM_OPEN: u8 = 0x01;
const SUB_STREAM_DATA: u8 = 0x02;
const SUB_STREAM_FIN: u8 = 0x03;
const SUB_STREAM_RST: u8 = 0x04;
const SUB_PING: u8 = 0x05;
const SUB_PONG: u8 = 0x06;
const SUB_FEC_PARITY: u8 = 0x07;
const SUB_FEC_TAG: u8 = 0x08;
const SUB_ACK_EXT: u8 = 0x09;

#[inline]
pub fn pack_meta(pkt_type: u8) -> u8 {
    (PROTOCOL_VERSION << 5) | (pkt_type & 0x1F)
}

#[inline]
pub fn unpack_meta(b: u8) -> Result<u8> {
    let ver = b >> 5;
    if ver != PROTOCOL_VERSION {
        return Err(Error::InvalidFrame("unsupported protocol version"));
    }
    Ok(b & 0x1F)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub session_id: u32,
    pub client_ephem: [u8; 32],
    pub client_nonce: [u8; 8],
    pub max_down: u16,
    pub flags: u8,
}

impl Hello {
    pub const WIRE_LEN: usize = 48;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.push(pack_meta(PKT_HELLO));
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.client_ephem);
        out.extend_from_slice(&self.client_nonce);
        out.extend_from_slice(&self.max_down.to_be_bytes());
        out.push(self.flags);
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < Self::WIRE_LEN || unpack_meta(b[0])? != PKT_HELLO {
            return Err(Error::InvalidFrame("invalid HELLO"));
        }
        let session_id = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
        if session_id == 0 {
            return Err(Error::InvalidFrame("zero session_id"));
        }
        let mut client_ephem = [0u8; 32];
        client_ephem.copy_from_slice(&b[5..37]);
        let mut client_nonce = [0u8; 8];
        client_nonce.copy_from_slice(&b[37..45]);
        let max_down = u16::from_be_bytes([b[45], b[46]]);
        let flags = b[47];
        Ok(Self {
            session_id,
            client_ephem,
            client_nonce,
            max_down,
            flags,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloAck {
    pub session_id: u32,
    pub server_ephem: [u8; 32],
    pub server_nonce: [u8; 8],
    pub max_up: u16,
    pub max_down: u16,
    pub flags: u8,
    pub signature: [u8; 64],
}

impl HelloAck {
    pub const WIRE_LEN: usize = 114;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.push(pack_meta(PKT_HELLO_ACK));
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.server_ephem);
        out.extend_from_slice(&self.server_nonce);
        out.extend_from_slice(&self.max_up.to_be_bytes());
        out.extend_from_slice(&self.max_down.to_be_bytes());
        out.push(self.flags);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < Self::WIRE_LEN || unpack_meta(b[0])? != PKT_HELLO_ACK {
            return Err(Error::InvalidFrame("invalid HELLO_ACK"));
        }
        let session_id = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
        let mut server_ephem = [0u8; 32];
        server_ephem.copy_from_slice(&b[5..37]);
        let mut server_nonce = [0u8; 8];
        server_nonce.copy_from_slice(&b[37..45]);
        let max_up = u16::from_be_bytes([b[45], b[46]]);
        let max_down = u16::from_be_bytes([b[47], b[48]]);
        let flags = b[49];
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&b[50..114]);
        Ok(Self {
            session_id,
            server_ephem,
            server_nonce,
            max_up,
            max_down,
            flags,
            signature,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Domain(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubFrame {
    StreamOpen {
        stream_id: u16,
        addr: TargetAddr,
        port: u16,
    },
    StreamData {
        stream_id: u16,
        offset: u32,
        data: Vec<u8>,
    },
    StreamFin {
        stream_id: u16,
        final_offset: u32,
    },
    StreamRst {
        stream_id: u16,
    },
    Ping {
        ts_us: u32,
        pad_len: u16,
    },
    Pong {
        ts_us: u32,
        rx_len: u16,
    },
    FecTag {
        group_id: u16,
        shard_idx: u8,
    },
    FecParity {
        group_id: u16,
        data_shards: u8,
        parity_shards: u8,
        parity_idx: u8,
        data: Vec<u8>,
    },
    /// Extended 192-bit SACK bitmap covering packets `64..255` behind `DataPlaintext.ack_seq`.
    AckExt {
        words: [u64; 3],
    },
}

impl SubFrame {
    pub fn encoded_len(&self) -> usize {
        match self {
            SubFrame::StreamOpen { addr, .. } => {
                let alen = match addr {
                    TargetAddr::Ipv4(_) => 4,
                    TargetAddr::Ipv6(_) => 16,
                    TargetAddr::Domain(s) => 1 + s.len(),
                };
                1 + 2 + 1 + alen + 2
            }
            SubFrame::StreamData { data, .. } => 1 + 2 + 4 + 2 + data.len(),
            SubFrame::StreamFin { .. } => 1 + 2 + 4,
            SubFrame::StreamRst { .. } => 1 + 2,
            SubFrame::Ping { pad_len, .. } => 1 + 4 + 2 + (*pad_len as usize),
            SubFrame::Pong { .. } => 1 + 4 + 2,
            SubFrame::FecTag { .. } => 1 + 2 + 1,
            SubFrame::FecParity { data, .. } => 1 + 2 + 3 + 2 + data.len(),
            SubFrame::AckExt { .. } => 1 + 24,
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            SubFrame::StreamOpen { stream_id, addr, port } => {
                out.push(SUB_STREAM_OPEN);
                out.extend_from_slice(&stream_id.to_be_bytes());
                match addr {
                    TargetAddr::Ipv4(ip) => {
                        out.push(1);
                        out.extend_from_slice(&ip.octets());
                    }
                    TargetAddr::Ipv6(ip) => {
                        out.push(4);
                        out.extend_from_slice(&ip.octets());
                    }
                    TargetAddr::Domain(s) => {
                        out.push(3);
                        let b = s.as_bytes();
                        out.push(b.len().min(255) as u8);
                        out.extend_from_slice(&b[..b.len().min(255)]);
                    }
                }
                out.extend_from_slice(&port.to_be_bytes());
            }
            SubFrame::StreamData {
                stream_id,
                offset,
                data,
            } => {
                out.push(SUB_STREAM_DATA);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                out.extend_from_slice(data);
            }
            SubFrame::AckExt { words } => {
                out.push(SUB_ACK_EXT);
                for w in words {
                    out.extend_from_slice(&w.to_be_bytes());
                }
            }
            SubFrame::StreamFin {
                stream_id,
                final_offset,
            } => {
                out.push(SUB_STREAM_FIN);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&final_offset.to_be_bytes());
            }
            SubFrame::StreamRst { stream_id } => {
                out.push(SUB_STREAM_RST);
                out.extend_from_slice(&stream_id.to_be_bytes());
            }
            SubFrame::Ping { ts_us, pad_len } => {
                out.push(SUB_PING);
                out.extend_from_slice(&ts_us.to_be_bytes());
                out.extend_from_slice(&pad_len.to_be_bytes());
                out.resize(out.len() + (*pad_len as usize), 0);
            }
            SubFrame::Pong { ts_us, rx_len } => {
                out.push(SUB_PONG);
                out.extend_from_slice(&ts_us.to_be_bytes());
                out.extend_from_slice(&rx_len.to_be_bytes());
            }
            SubFrame::FecTag { group_id, shard_idx } => {
                out.push(SUB_FEC_TAG);
                out.extend_from_slice(&group_id.to_be_bytes());
                out.push(*shard_idx);
            }
            SubFrame::FecParity {
                group_id,
                data_shards,
                parity_shards,
                parity_idx,
                data,
            } => {
                out.push(SUB_FEC_PARITY);
                out.extend_from_slice(&group_id.to_be_bytes());
                out.push(*data_shards);
                out.push(*parity_shards);
                out.push(*parity_idx);
                out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                out.extend_from_slice(data);
            }
        }
    }
}

pub fn encode_subframes(frames: &[SubFrame]) -> Vec<u8> {
    let cap: usize = frames.iter().map(SubFrame::encoded_len).sum();
    let mut out = Vec::with_capacity(cap);
    for f in frames {
        f.encode_into(&mut out);
    }
    out
}

/// Splits an encoded subframe batch into 1+ batches each fitting strictly within `max_body` bytes.
/// Drops ephemeral per-packet metadata (`FecTag`, `AckExt`) and splits `StreamData` at exact byte
/// offsets so retransmits survive carrier rotation (`TXT -> AAAA/A/CNAME`), EDNS step-down, and
/// QNAME narrowing (`253 -> 101`) with zero stalled or lost stream bytes.
pub fn split_subframes_for_mtu(raw_body: &[u8], max_body: usize) -> Option<Vec<Vec<u8>>> {
    if raw_body.len() <= max_body {
        return Some(vec![raw_body.to_vec()]);
    }
    let decoded = decode_subframes(raw_body).ok()?;
    let mut pieces: Vec<SubFrame> = Vec::with_capacity(decoded.len() + 2);
    for f in decoded {
        match f {
            SubFrame::FecTag { .. } | SubFrame::AckExt { .. } => {}
            SubFrame::StreamData {
                stream_id,
                mut offset,
                data,
            } => {
                if max_body <= 10 {
                    return None;
                }
                let max_chunk = max_body - 9;
                if data.is_empty() {
                    pieces.push(SubFrame::StreamData {
                        stream_id,
                        offset,
                        data,
                    });
                } else {
                    for ch in data.chunks(max_chunk) {
                        pieces.push(SubFrame::StreamData {
                            stream_id,
                            offset,
                            data: ch.to_vec(),
                        });
                        offset = offset.saturating_add(ch.len() as u32);
                    }
                }
            }
            other => {
                if other.encoded_len() > max_body {
                    return None;
                }
                pieces.push(other);
            }
        }
    }
    if pieces.is_empty() {
        return Some(Vec::new());
    }
    let mut batches: Vec<Vec<u8>> = Vec::new();
    let mut cur = Vec::new();
    let mut cur_len = 0usize;
    for p in pieces {
        let need = p.encoded_len();
        if cur_len > 0 && cur_len + need > max_body {
            batches.push(encode_subframes(&cur));
            cur.clear();
            cur_len = 0;
        }
        cur_len += need;
        cur.push(p);
    }
    if !cur.is_empty() {
        batches.push(encode_subframes(&cur));
    }
    Some(batches)
}

pub fn decode_subframes(mut b: &[u8]) -> Result<Vec<SubFrame>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let kind = b[0];
        b = &b[1..];
        match kind {
            SUB_STREAM_OPEN => {
                if b.len() < 3 {
                    return Err(Error::InvalidFrame("truncated STREAM_OPEN"));
                }
                let stream_id = u16::from_be_bytes([b[0], b[1]]);
                let atype = b[2];
                b = &b[3..];
                let addr = match atype {
                    1 => {
                        if b.len() < 4 {
                            return Err(Error::InvalidFrame("truncated IPv4"));
                        }
                        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                        b = &b[4..];
                        TargetAddr::Ipv4(ip)
                    }
                    4 => {
                        if b.len() < 16 {
                            return Err(Error::InvalidFrame("truncated IPv6"));
                        }
                        let arr: [u8; 16] = b[..16].try_into().unwrap();
                        b = &b[16..];
                        TargetAddr::Ipv6(Ipv6Addr::from(arr))
                    }
                    3 => {
                        if b.is_empty() {
                            return Err(Error::InvalidFrame("truncated domain len"));
                        }
                        let l = b[0] as usize;
                        b = &b[1..];
                        if b.len() < l || l == 0 {
                            return Err(Error::InvalidFrame("truncated domain"));
                        }
                        let s = std::str::from_utf8(&b[..l])
                            .map_err(|_| Error::InvalidFrame("non-utf8 domain"))?
                            .to_string();
                        b = &b[l..];
                        TargetAddr::Domain(s)
                    }
                    _ => return Err(Error::InvalidFrame("unknown address type")),
                };
                if b.len() < 2 {
                    return Err(Error::InvalidFrame("truncated port"));
                }
                let port = u16::from_be_bytes([b[0], b[1]]);
                b = &b[2..];
                out.push(SubFrame::StreamOpen { stream_id, addr, port });
            }
            SUB_STREAM_DATA => {
                if b.len() < 8 {
                    return Err(Error::InvalidFrame("truncated STREAM_DATA hdr"));
                }
                let stream_id = u16::from_be_bytes([b[0], b[1]]);
                let offset = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
                let len = u16::from_be_bytes([b[6], b[7]]) as usize;
                b = &b[8..];
                if b.len() < len {
                    return Err(Error::InvalidFrame("truncated STREAM_DATA body"));
                }
                out.push(SubFrame::StreamData {
                    stream_id,
                    offset,
                    data: b[..len].to_vec(),
                });
                b = &b[len..];
            }
            SUB_STREAM_FIN => {
                if b.len() < 6 {
                    return Err(Error::InvalidFrame("truncated STREAM_FIN"));
                }
                let stream_id = u16::from_be_bytes([b[0], b[1]]);
                let final_offset = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
                out.push(SubFrame::StreamFin {
                    stream_id,
                    final_offset,
                });
                b = &b[6..];
            }
            SUB_STREAM_RST => {
                if b.len() < 2 {
                    return Err(Error::InvalidFrame("truncated STREAM_RST"));
                }
                out.push(SubFrame::StreamRst {
                    stream_id: u16::from_be_bytes([b[0], b[1]]),
                });
                b = &b[2..];
            }
            SUB_PING => {
                if b.len() < 6 {
                    return Err(Error::InvalidFrame("truncated PING"));
                }
                let ts_us = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                let pad_len = u16::from_be_bytes([b[4], b[5]]) as usize;
                b = &b[6..];
                if b.len() < pad_len {
                    return Err(Error::InvalidFrame("truncated PING pad"));
                }
                b = &b[pad_len..];
                out.push(SubFrame::Ping {
                    ts_us,
                    pad_len: pad_len as u16,
                });
            }
            SUB_PONG => {
                if b.len() < 6 {
                    return Err(Error::InvalidFrame("truncated PONG"));
                }
                let ts_us = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                let rx_len = u16::from_be_bytes([b[4], b[5]]);
                b = &b[6..];
                out.push(SubFrame::Pong { ts_us, rx_len });
            }
            SUB_FEC_TAG => {
                if b.len() < 3 {
                    return Err(Error::InvalidFrame("truncated FEC_TAG"));
                }
                let group_id = u16::from_be_bytes([b[0], b[1]]);
                let shard_idx = b[2];
                b = &b[3..];
                out.push(SubFrame::FecTag { group_id, shard_idx });
            }
            SUB_FEC_PARITY => {
                if b.len() < 7 {
                    return Err(Error::InvalidFrame("truncated FEC_PARITY hdr"));
                }
                let group_id = u16::from_be_bytes([b[0], b[1]]);
                let data_shards = b[2];
                let parity_shards = b[3];
                let parity_idx = b[4];
                let len = u16::from_be_bytes([b[5], b[6]]) as usize;
                b = &b[7..];
                if b.len() < len {
                    return Err(Error::InvalidFrame("truncated FEC_PARITY body"));
                }
                out.push(SubFrame::FecParity {
                    group_id,
                    data_shards,
                    parity_shards,
                    parity_idx,
                    data: b[..len].to_vec(),
                });
                b = &b[len..];
            }
            SUB_ACK_EXT => {
                if b.len() < 24 {
                    return Err(Error::InvalidFrame("truncated ACK_EXT"));
                }
                let words = [
                    u64::from_be_bytes(b[0..8].try_into().unwrap()),
                    u64::from_be_bytes(b[8..16].try_into().unwrap()),
                    u64::from_be_bytes(b[16..24].try_into().unwrap()),
                ];
                b = &b[24..];
                out.push(SubFrame::AckExt { words });
            }
            _ => return Err(Error::InvalidFrame("unknown subframe type")),
        }
    }
    Ok(out)
}

std::thread_local! {
    static LZ4_SCRATCH: std::cell::RefCell<(Vec<u8>, Vec<u8>)> =
        std::cell::RefCell::new((Vec::with_capacity(24 * 1024), Vec::with_capacity(24 * 1024)));
}

/// Returns the wire length of `input` when compressed with `lz4_flex::compress_prepend_size`
/// using a reusable thread-local scratch buffer (zero hot-path heap allocations!).
#[inline]
pub fn lz4_compressed_len(input: &[u8]) -> usize {
    let bound = lz4_flex::block::get_maximum_output_size(input.len());
    LZ4_SCRATCH.with(|cell| {
        let mut pair = cell.borrow_mut();
        if pair.0.len() < bound {
            pair.0.resize(bound, 0);
        }
        lz4_flex::block::compress_into(input, &mut pair.0[..bound])
            .map(|n| n + 4)
            .unwrap_or(usize::MAX)
    })
}

/// Binary-searches the largest prefix length of `probe` (between `min_take` and `probe.len()`)
/// whose LZ4 size-prepended output fits inside `max_compressed_len`, reusing a thread-local
/// scratch buffer (zero heap allocations!).
pub fn lz4_max_pack_len(probe: &[u8], min_take: usize, max_compressed_len: usize) -> usize {
    if probe.len() <= min_take || max_compressed_len <= 4 {
        return probe.len().min(min_take);
    }
    let max_block = max_compressed_len - 4;
    let bound = lz4_flex::block::get_maximum_output_size(probe.len());
    LZ4_SCRATCH.with(|cell| {
        let mut pair = cell.borrow_mut();
        if pair.0.len() < bound {
            pair.0.resize(bound, 0);
        }
        let scratch = &mut pair.0[..bound];
        if lz4_flex::block::compress_into(probe, scratch).is_ok_and(|n| n <= max_block) {
            return probe.len();
        }
        let mut lo = min_take;
        let mut hi = probe.len();
        let mut best = min_take;
        for _ in 0..7 {
            if lo + 12 >= hi {
                break;
            }
            let mid = (lo + hi) / 2;
            if lz4_flex::block::compress_into(&probe[..mid], scratch).is_ok_and(|n| n <= max_block)
            {
                best = mid;
                lo = mid;
            } else {
                hi = mid;
            }
        }
        best
    })
}

/// Single-pass zero-scratch-alloc LZ4 super-packer for a `StreamData` frame (with optional prepended `AckExt`):
/// finds the largest slice `best_len` of `probe` (`min_take..=probe.len()`) whose FULL wire-encoded
/// `DataPlaintext` fits in `max_pt_wire` AND returns `(best_len, precompressed_pt_wire)` directly so
/// the caller NEVER runs LZ4 a second time!
pub fn lz4_pack_stream_plaintext(
    ack_seq: u32,
    sack_bits: u64,
    rwnd: u16,
    ack_ext: Option<&SubFrame>,
    stream_id: u16,
    offset: u32,
    probe: &[u8],
    min_take: usize,
    max_pt_wire: usize,
) -> Option<(usize, Vec<u8>)> {
    if probe.len() <= min_take || max_pt_wire <= INNER_HDR_LEN + 4 {
        return None;
    }
    let max_comp_body = max_pt_wire - INNER_HDR_LEN;
    let max_block = max_comp_body - 4;
    let bound = lz4_flex::block::get_maximum_output_size(probe.len() + 40);

    LZ4_SCRATCH.with(|cell| {
        let mut pair = cell.borrow_mut();
        let (scratch_vec, wire_buf) = &mut *pair;
        if scratch_vec.len() < bound {
            scratch_vec.resize(bound, 0);
        }
        let scratch = &mut scratch_vec[..bound];

        // Fast compressibility check on first 256..384 bytes (skips random/encrypted data in ~1us).
        let sample_len = probe.len().min(384);
        let sample_n = lz4_flex::block::compress_into(&probe[..sample_len], scratch).ok()?;
        if sample_n + 20 >= sample_len {
            return None;
        }

        let try_pack =
            |take_len: usize, wire_buf: &mut Vec<u8>, scratch: &mut [u8]| -> Option<usize> {
                wire_buf.clear();
                if let Some(ext) = ack_ext {
                    ext.encode_into(wire_buf);
                }
                wire_buf.push(SUB_STREAM_DATA);
                wire_buf.extend_from_slice(&stream_id.to_be_bytes());
                wire_buf.extend_from_slice(&offset.to_be_bytes());
                wire_buf.extend_from_slice(&(take_len as u16).to_be_bytes());
                wire_buf.extend_from_slice(&probe[..take_len]);
                let clen = lz4_flex::block::compress_into(wire_buf, scratch).ok()?;
                (clen <= max_block && clen + 4 < wire_buf.len()).then_some(clen)
            };

        let (best_len, best_clen) =
            if let Some(clen) = try_pack(probe.len(), wire_buf, scratch) {
                (probe.len(), clen)
            } else {
                let mut lo = min_take;
                let mut hi = probe.len();
                let mut best: Option<(usize, usize)> = None;
                let mut last_packed_len = 0usize;
                for _ in 0..7 {
                    if lo + 12 >= hi {
                        break;
                    }
                    let mid = (lo + hi) / 2;
                    last_packed_len = mid;
                    if let Some(clen) = try_pack(mid, wire_buf, scratch) {
                        best = Some((mid, clen));
                        lo = mid;
                    } else {
                        hi = mid;
                    }
                }
                let (bl, bcl) = best?;
                if bl <= min_take {
                    return None;
                }
                // Only re-compress if the last binary-search step overwrote `scratch` with a miss.
                let clen = if last_packed_len == bl {
                    bcl
                } else {
                    try_pack(bl, wire_buf, scratch)?
                };
                (bl, clen)
            };

        let mut pt = Vec::with_capacity(INNER_HDR_LEN + 4 + best_clen);
        pt.push(INNER_FLAG_LZ4);
        pt.extend_from_slice(&ack_seq.to_be_bytes());
        pt.extend_from_slice(&sack_bits.to_be_bytes());
        pt.extend_from_slice(&rwnd.to_be_bytes());
        pt.extend_from_slice(&(wire_buf.len() as u32).to_le_bytes());
        pt.extend_from_slice(&scratch[..best_clen]);
        debug_assert!(pt.len() <= max_pt_wire);
        Some((best_len, pt))
    })
}

#[derive(Debug, Clone)]
pub struct DataPlaintext {
    /// Highest packet sequence number actually received from the peer.
    pub ack_seq: u32,
    /// 64-bit bitmap anchored at `ack_seq`: bit `i` = packet `ack_seq - i` received.
    pub sack_bits: u64,
    pub rwnd: u16,
    pub body: Vec<u8>,
}

impl DataPlaintext {
    pub fn encode(&self, allow_compress: bool) -> Vec<u8> {
        if allow_compress && self.body.len() >= 64 {
            let bound = lz4_flex::block::get_maximum_output_size(self.body.len());
            let maybe = LZ4_SCRATCH.with(|cell| {
                let mut pair = cell.borrow_mut();
                if pair.0.len() < bound {
                    pair.0.resize(bound, 0);
                }
                let clen = lz4_flex::block::compress_into(&self.body, &mut pair.0[..bound]).ok()?;
                if clen + 4 < self.body.len() {
                    let mut out = Vec::with_capacity(INNER_HDR_LEN + 4 + clen);
                    out.push(INNER_FLAG_LZ4);
                    out.extend_from_slice(&self.ack_seq.to_be_bytes());
                    out.extend_from_slice(&self.sack_bits.to_be_bytes());
                    out.extend_from_slice(&self.rwnd.to_be_bytes());
                    out.extend_from_slice(&(self.body.len() as u32).to_le_bytes());
                    out.extend_from_slice(&pair.0[..clen]);
                    Some(out)
                } else {
                    None
                }
            });
            if let Some(out) = maybe {
                return out;
            }
        }
        let mut out = Vec::with_capacity(INNER_HDR_LEN + self.body.len());
        out.push(0);
        out.extend_from_slice(&self.ack_seq.to_be_bytes());
        out.extend_from_slice(&self.sack_bits.to_be_bytes());
        out.extend_from_slice(&self.rwnd.to_be_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < INNER_HDR_LEN {
            return Err(Error::InvalidFrame("truncated data plaintext header"));
        }
        let flags = b[0];
        let ack_seq = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
        let sack_bits = u64::from_be_bytes([b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12]]);
        let rwnd = u16::from_be_bytes([b[13], b[14]]);
        let raw = &b[INNER_HDR_LEN..];
        let body = if flags & INNER_FLAG_LZ4 != 0 {
            if raw.len() < 4 {
                return Err(Error::Decompress);
            }
            // Bound decompressed size to prevent zip-bomb amplification (24 KiB supports 16-20 KiB super-packing).
            let declared = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
            if declared > 24 * 1024 {
                return Err(Error::Decompress);
            }
            lz4_flex::decompress_size_prepended(raw).map_err(|_| Error::Decompress)?
        } else {
            raw.to_vec()
        };
        Ok(Self {
            ack_seq,
            sack_bits,
            rwnd,
            body,
        })
    }
}

pub fn encode_data_header(pkt_type: u8, session_id: u32, seq: u32) -> [u8; OUTER_DATA_HDR_LEN] {
    let mut hdr = [0u8; OUTER_DATA_HDR_LEN];
    hdr[0] = pack_meta(pkt_type);
    hdr[1..5].copy_from_slice(&session_id.to_be_bytes());
    hdr[5..9].copy_from_slice(&seq.to_be_bytes());
    hdr
}

pub fn parse_data_header(b: &[u8]) -> Result<(u8, u32, u32)> {
    if b.len() < OUTER_DATA_HDR_LEN {
        return Err(Error::InvalidFrame("truncated outer data header"));
    }
    let pt = unpack_meta(b[0])?;
    let sid = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
    let seq = u32::from_be_bytes([b[5], b[6], b[7], b[8]]);
    Ok((pt, sid, seq))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subframes_and_lz4_roundtrip() {
        let frames = vec![
            SubFrame::StreamOpen {
                stream_id: 7,
                addr: TargetAddr::Domain("example.com".into()),
                port: 443,
            },
            SubFrame::StreamData {
                stream_id: 7,
                offset: 0,
                data: vec![b'A'; 256],
            },
            SubFrame::FecTag {
                group_id: 12,
                shard_idx: 2,
            },
            SubFrame::StreamFin {
                stream_id: 7,
                final_offset: 256,
            },
        ];
        let body = encode_subframes(&frames);
        let pt = DataPlaintext {
            ack_seq: 10,
            sack_bits: 0b101,
            rwnd: 128,
            body,
        };
        let wire = pt.encode(true);
        assert!(wire[0] & INNER_FLAG_LZ4 != 0, "expected lz4 compression on repetitive data");
        let dec = DataPlaintext::decode(&wire).unwrap();
        assert_eq!(dec.ack_seq, 10);
        assert_eq!(dec.sack_bits, 0b101);
        assert_eq!(decode_subframes(&dec.body).unwrap(), frames);
        let big = vec![b'Z'; 4096];
        let packed = lz4_max_pack_len(&big, 512, 1000);
        assert_eq!(packed, 4096);
    }
}

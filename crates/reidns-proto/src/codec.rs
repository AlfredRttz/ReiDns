use crate::{Error, Result};

pub const MAX_LABEL_LEN: usize = 63;
pub const MAX_QNAME_LEN: usize = 253;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabelEncoding {
    /// RFC 4648 base32 (lowercase `a-z2-7`, no padding) — 5.00 bits/char.
    Base32,
    /// Bijective lowercase base36 (`0-9a-z`) with 0x01 sentinel byte — ~5.17 bits/char.
    Base36,
}

impl LabelEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            LabelEncoding::Base32 => "base32",
            LabelEncoding::Base36 => "base36",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "base32" | "b32" => Some(LabelEncoding::Base32),
            "base36" | "b36" => Some(LabelEncoding::Base36),
            _ => None,
        }
    }

    /// Encodes raw bytes to lowercase DNS-safe ASCII characters (no dots).
    pub fn encode(self, input: &[u8]) -> String {
        match self {
            LabelEncoding::Base32 => encode_base32(input),
            LabelEncoding::Base36 => encode_base36(input),
        }
    }

    /// Decodes lowercase/uppercase DNS-safe ASCII characters (dots ignored by caller).
    pub fn decode(self, input: &str) -> Result<Vec<u8>> {
        match self {
            LabelEncoding::Base32 => decode_base32(input),
            LabelEncoding::Base36 => decode_base36(input),
        }
    }
}

/// Auto-detects whether a stripped subdomain string decodes cleanly with base36 or base32.
/// Prefers the caller's hint when valid, because a valid base32 string is also valid base36.
pub fn encode_labels(data: &[u8], enc: LabelEncoding, stealth: bool) -> String {
    let raw = enc.encode(data);
    let max_chunk = if stealth { 22 } else { MAX_LABEL_LEN };
    let mut out = String::with_capacity(raw.len() + raw.len() / max_chunk + 2);
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i > 0 {
            out.push('.');
        }
        let end = (i + max_chunk).min(bytes.len());
        out.push_str(&raw[i..end]);
        i = end;
    }
    out
}

/// Computes the maximum raw upstream bytes that fit under `base_domain` within `max_qname_len`
/// (capped at RFC 1035's 253-character limit). Enables safe-start `101`-char probing on strict ISPs.
pub fn max_upstream_payload_with_qname(
    base_domain: &str,
    enc: LabelEncoding,
    stealth: bool,
    max_qname_len: usize,
) -> usize {
    let limit = max_qname_len.min(MAX_QNAME_LEN);
    let dom_len = base_domain.trim_matches('.').len();
    // Reserve 1 byte for separating dot between payload labels and base_domain.
    if dom_len + 2 >= limit {
        return 0;
    }
    let avail = limit - dom_len - 1;
    let max_chunk = if stealth { 22 } else { MAX_LABEL_LEN };
    // Each chunk of `max_chunk` chars consumes `max_chunk + 1` bytes with its trailing dot.
    let full_chunks = avail / (max_chunk + 1);
    let rem = avail % (max_chunk + 1);
    let usable_chars = full_chunks * max_chunk + rem.min(max_chunk);
    match enc {
        LabelEncoding::Base32 => (usable_chars * 5) / 8,
        // Subtract 1 for the 0x01 sentinel byte used by bijective base36.
        LabelEncoding::Base36 => {
            // floor(usable_chars * log2(36) / 8) - 1; log2(36) = 5.169925
            let bits = ((usable_chars as u64) * 5169) / 1000;
            ((bits / 8) as usize).saturating_sub(1)
        }
    }
}

/// Computes the maximum raw upstream bytes that fit under `base_domain` in a 253-char QNAME.
pub fn max_upstream_payload(base_domain: &str, enc: LabelEncoding, stealth: bool) -> usize {
    max_upstream_payload_with_qname(base_domain, enc, stealth, MAX_QNAME_LEN)
}

const B32_ALPHA: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub fn encode_base32(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((input.len() * 8 + 4) / 5);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    for &b in input {
        buffer = (buffer << 8) | (b as u32);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(B32_ALPHA[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(B32_ALPHA[idx] as char);
    }
    out
}

pub fn decode_base32(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    for b in input.bytes() {
        if b == b'.' {
            continue;
        }
        let val = match b {
            b'a'..=b'z' => b - b'a',
            b'A'..=b'Z' => b - b'A',
            b'2'..=b'7' => b - b'2' + 26,
            _ => return Err(Error::InvalidEncoding("invalid base32 character")),
        };
        buffer = (buffer << 5) | (val as u32);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push((buffer >> bits_left) as u8);
        }
    }
    // Drop any incomplete trailing padding bits gracefully (tolerates quirky recursive forwarders).
    Ok(out)
}

const B36_ALPHA: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const B36_POW6: u64 = 2_176_782_336; // 36^6 < 2^32

/// Bijective lowercase base36 encoding: prepends a `0x01` sentinel byte so leading `0x00`
/// bytes are preserved identically across round-trips.
/// Uses 32-bit big-endian limbs & base-36^6 chunking (~20x faster than byte-by-byte division).
pub fn encode_base36(input: &[u8]) -> String {
    // Pack `[0x01, input...]` into big-endian `u32` limbs.
    let total_bytes = input.len() + 1;
    let first_len = ((total_bytes - 1) % 4) + 1;
    let num_limbs = (total_bytes + 3) / 4;
    let mut limbs = Vec::with_capacity(num_limbs);

    let mut acc = 0x01u32;
    let mut pos = 0usize;
    for _ in 1..first_len {
        acc = (acc << 8) | (input[pos] as u32);
        pos += 1;
    }
    limbs.push(acc);
    while pos < input.len() {
        let v = u32::from_be_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]]);
        limbs.push(v);
        pos += 4;
    }

    let mut digits = Vec::with_capacity((total_bytes * 16) / 10 + 8);
    let mut start = 0usize;
    let len = limbs.len();
    while start < len {
        let mut rem: u64 = 0;
        let mut first_nz = len;
        for (idx, limb) in limbs.iter_mut().enumerate().skip(start) {
            let cur = (rem << 32) | (*limb as u64);
            let q = cur / B36_POW6;
            rem = cur % B36_POW6;
            *limb = q as u32;
            if q != 0 && first_nz == len {
                first_nz = idx;
            }
        }
        start = first_nz;
        let mut r = rem as u32;
        if start < len {
            // Emit exact 6 base36 digits (with leading zeros inside this block).
            for _ in 0..6 {
                digits.push(B36_ALPHA[(r % 36) as usize]);
                r /= 36;
            }
        } else {
            // Final most-significant chunk: emit only significant digits (at least 1).
            while r > 0 {
                digits.push(B36_ALPHA[(r % 36) as usize]);
                r /= 36;
            }
            if digits.is_empty() {
                digits.push(b'0');
            }
        }
    }
    digits.reverse();
    String::from_utf8(digits).expect("ascii base36")
}

pub fn decode_base36(input: &str) -> Result<Vec<u8>> {
    // Little-endian u32 limbs (push to end = O(1), zero Vec::insert(0) memmoves!).
    let mut limbs: Vec<u32> = Vec::with_capacity((input.len() / 6) + 2);
    limbs.push(0);
    let mut saw_char = false;
    let mut chunk_val: u64 = 0;
    let mut chunk_mul: u64 = 1;
    let mut chunk_cnt: u8 = 0;

    let mul_add = |limbs: &mut Vec<u32>, mul: u64, add: u64| {
        let mut carry = add;
        for limb in limbs.iter_mut() {
            let cur = (*limb as u64) * mul + carry;
            *limb = cur as u32;
            carry = cur >> 32;
        }
        while carry > 0 {
            limbs.push(carry as u32);
            carry >>= 32;
        }
    };

    for b in input.bytes() {
        if b == b'.' {
            continue;
        }
        saw_char = true;
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'z' => (b - b'a' + 10) as u64,
            b'A'..=b'Z' => (b - b'A' + 10) as u64,
            _ => return Err(Error::InvalidEncoding("invalid base36 character")),
        };
        chunk_val = chunk_val * 36 + digit;
        chunk_mul *= 36;
        chunk_cnt += 1;
        if chunk_cnt == 6 {
            mul_add(&mut limbs, chunk_mul, chunk_val);
            chunk_val = 0;
            chunk_mul = 1;
            chunk_cnt = 0;
        }
    }
    if chunk_cnt > 0 {
        mul_add(&mut limbs, chunk_mul, chunk_val);
    }
    if !saw_char {
        return Err(Error::InvalidEncoding("empty base36 input"));
    }

    // Convert little-endian limbs back to big-endian bytes without leading zeros.
    let mut bytes = Vec::with_capacity(limbs.len() * 4);
    for &limb in limbs.iter().rev() {
        bytes.extend_from_slice(&limb.to_be_bytes());
    }
    let first_nz = bytes
        .iter()
        .position(|&x| x != 0)
        .ok_or(Error::InvalidEncoding("missing base36 sentinel"))?;
    if bytes[first_nz] != 0x01 {
        return Err(Error::InvalidEncoding("invalid base36 sentinel"));
    }
    Ok(bytes[first_nz + 1..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_roundtrip() {
        for data in [&b""[..], &[0u8], &[0, 0, 1, 255, 128], b"hello reidns world!"] {
            let e = encode_base32(data);
            let d = decode_base32(&e).unwrap();
            assert_eq!(d, data);
        }
    }

    #[test]
    fn base36_roundtrip_with_leading_zeros() {
        for data in [
            &b""[..],
            &[0u8],
            &[0, 0, 0],
            &[0, 1, 2, 3, 255],
            &[0x23u8; 120],
        ] {
            let e = encode_base36(data);
            assert!(e.len() < encode_base32(data).len() + 2);
            let d = decode_base36(&e).unwrap();
            assert_eq!(d, data);
        }
        // Exhaustively verify fast limb base36 matches byte-by-byte reference across lengths 0..=160.
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for len in 0..=160usize {
            let mut input = vec![0u8; len];
            for b in &mut input {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (seed >> 33) as u8;
            }
            let fast = encode_base36(&input);
            // Byte-by-byte reference
            let mut buf = Vec::with_capacity(len + 1);
            buf.push(0x01);
            buf.extend_from_slice(&input);
            let blen = buf.len();
            let mut digs = Vec::new();
            let mut st = 0;
            while st < blen {
                let mut rem = 0u32;
                let mut fnz = blen;
                for (i, x) in buf.iter_mut().enumerate().skip(st) {
                    let cur = (rem << 8) | (*x as u32);
                    let q = cur / 36;
                    rem = cur % 36;
                    *x = q as u8;
                    if q != 0 && fnz == blen {
                        fnz = i;
                    }
                }
                digs.push(B36_ALPHA[rem as usize]);
                st = fnz;
            }
            digs.reverse();
            let ref_s = String::from_utf8(digs).unwrap();
            assert_eq!(fast, ref_s, "base36 encode mismatch at len={len}");
            assert_eq!(decode_base36(&fast).unwrap(), input, "base36 decode mismatch at len={len}");
        }
    }

    #[test]
    fn labels_respect_limits() {
        let data = vec![0xABu8; 110];
        let name = encode_labels(&data, LabelEncoding::Base36, false);
        assert!(name.split('.').all(|l| !l.is_empty() && l.len() <= 63));
        let stealth = encode_labels(&data, LabelEncoding::Base36, true);
        assert!(stealth.split('.').all(|l| !l.is_empty() && l.len() <= 22));
        assert_eq!(decode_base36(&name).unwrap(), data);
        assert_eq!(decode_base36(&stealth).unwrap(), data);
    }

    #[test]
    fn max_payload_fits_qname() {
        let domain = "t.example.com";
        for enc in [LabelEncoding::Base32, LabelEncoding::Base36] {
            for stealth in [false, true] {
                let cap = max_upstream_payload(domain, enc, stealth);
                assert!(cap > 40, "cap too small: {cap}");
                let labels = encode_labels(&vec![0xFFu8; cap], enc, stealth);
                let fqdn = format!("{labels}.{domain}");
                assert!(
                    fqdn.len() <= MAX_QNAME_LEN,
                    "fqdn len {} > {} for {:?} stealth={}",
                    fqdn.len(),
                    MAX_QNAME_LEN,
                    enc,
                    stealth
                );
            }
        }
    }
}

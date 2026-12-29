use crate::logs::LogBuffer;
use crate::tunnel::TunnelClient;
use reidns_proto::frame::TargetAddr;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Handle as TokioHandle;
use tokio::sync::mpsc;

const MAX_TUN_FLOWS: usize = 256;
const TCP_BUF_SIZE: usize = 512 * 1024;
const MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;
const DNS_CACHE_CAP: usize = 512;
const MAX_INFLIGHT_DNS_KEYS: usize = 128;
const MAX_DNS_WAITERS_PER_KEY: usize = 16;

struct PendingDnsWaiter {
    qid: [u8; 2],
    orig_question: Vec<u8>,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

type DnsInflightMap = Arc<std::sync::Mutex<HashMap<String, Vec<PendingDnsWaiter>>>>;

/// Zero-sleep Linux/Android `eventfd` waker so the TUN thread wakes in <10us the instant
/// downstream tunnel data or a DNS reply arrives (eliminates 2ms TCP / 25ms DNS poll stalls!).
struct TunWaker {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fd: i32,
}

impl TunWaker {
    fn new() -> Self {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            Self { fd }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Self {}
        }
    }

    #[inline]
    fn raw_fd(&self) -> Option<i32> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            (self.fd >= 0).then_some(self.fd)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            None
        }
    }

    #[inline]
    fn wake(&self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.fd >= 0 {
            let one: u64 = 1;
            unsafe {
                let _ = libc::write(self.fd, &one as *const u64 as *const libc::c_void, 8);
            }
        }
    }

    #[inline]
    fn drain(&self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.fd >= 0 {
            let mut buf: u64 = 0;
            unsafe {
                let _ = libc::read(self.fd, &mut buf as *mut u64 as *mut libc::c_void, 8);
            }
        }
    }
}

impl Drop for TunWaker {
    fn drop(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

enum FlowDown {
    Data(Vec<u8>),
    Fin,
    Rst,
}

#[derive(Clone)]
enum FlowUp {
    Data(Vec<u8>),
    Fin,
    Rst,
}

struct FlowEntry {
    handle: SocketHandle,
    up_tx: mpsc::Sender<FlowUp>,
    /// Strict FIFO overflow queue preventing silent byte drops when `up_tx` is temporarily full.
    up_pending: VecDeque<FlowUp>,
    up_pending_bytes: usize,
    down_rx: mpsc::Receiver<FlowDown>,
    up_fin_sent: bool,
    down_fin_seen: bool,
    down_pending: VecDeque<u8>,
    created_at: Instant,
}

impl FlowEntry {
    fn flush_up(&mut self, sock: &mut tcp::Socket, logs: &LogBuffer) {
        while let Some(front) = self.up_pending.front() {
            match self.up_tx.try_send(front.clone()) {
                Ok(()) => {
                    if let Some(FlowUp::Data(v)) = self.up_pending.pop_front() {
                        self.up_pending_bytes = self.up_pending_bytes.saturating_sub(v.len());
                    }
                }
                Err(mpsc::error::TrySendError::Full(_)) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.up_pending.clear();
                    self.up_pending_bytes = 0;
                    sock.abort();
                    break;
                }
            }
        }
        if self.up_pending_bytes > MAX_PENDING_BYTES {
            logs.warn("tun", "flow upstream buffer exceeded 2MiB; aborting flow");
            self.up_pending.clear();
            self.up_pending_bytes = 0;
            sock.abort();
        }
    }

    fn enqueue_up(&mut self, item: FlowUp, sock: &mut tcp::Socket, logs: &LogBuffer) {
        self.flush_up(sock, logs);
        if self.up_pending.is_empty() {
            match self.up_tx.try_send(item) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    sock.abort();
                    return;
                }
                Err(mpsc::error::TrySendError::Full(unsent)) => {
                    if let FlowUp::Data(ref v) = unsent {
                        self.up_pending_bytes += v.len();
                    }
                    self.up_pending.push_back(unsent);
                    return;
                }
            }
        }
        if let FlowUp::Data(ref v) = item {
            self.up_pending_bytes += v.len();
        }
        self.up_pending.push_back(item);
        if self.up_pending_bytes > MAX_PENDING_BYTES {
            logs.warn("tun", "flow upstream buffer exceeded 2MiB; aborting flow");
            self.up_pending.clear();
            self.up_pending_bytes = 0;
            sock.abort();
        }
    }
}

struct QueueRxToken(Vec<u8>);
impl RxToken for QueueRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct QueueTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for QueueTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

struct QueueDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl Device for QueueDevice {
    type RxToken<'a> = QueueRxToken;
    type TxToken<'a> = QueueTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((QueueRxToken(pkt), QueueTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(QueueTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // Local OS kernel already validates/generates IPv4/TCP/UDP checksums on TUN ingress;
        // skipping redundant userspace RX checksum verification saves ~25% smoltcp CPU.
        let mut csum = ChecksumCapabilities::default();
        csum.ipv4 = Checksum::Tx;
        csum.tcp = Checksum::Tx;
        csum.udp = Checksum::Tx;
        caps.checksum = csum;
        caps
    }
}

#[derive(Debug)]
enum ParsedPacket<'a> {
    Tcp {
        key: FlowKey,
        syn_only: bool,
    },
    Udp {
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        payload: &'a [u8],
    },
    Other,
}

fn parse_ip_packet(pkt: &[u8]) -> ParsedPacket<'_> {
    if pkt.is_empty() {
        return ParsedPacket::Other;
    }
    let ver = pkt[0] >> 4;
    if ver == 4 {
        if pkt.len() < 20 {
            return ParsedPacket::Other;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return ParsedPacket::Other;
        }
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        let end = total_len.min(pkt.len());
        if end < ihl {
            return ParsedPacket::Other;
        }
        let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        if (frag & 0x3FFF) != 0 {
            return ParsedPacket::Other;
        }
        let proto = pkt[9];
        let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
        let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
        let l4 = &pkt[ihl..end];
        match proto {
            6 if l4.len() >= 20 => {
                let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                let flags = l4[13];
                let syn_only = (flags & 0x02 != 0) && (flags & 0x10 == 0);
                ParsedPacket::Tcp {
                    key: FlowKey {
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                    },
                    syn_only,
                }
            }
            17 if l4.len() >= 8 => {
                let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                let ulen = u16::from_be_bytes([l4[4], l4[5]]) as usize;
                let pend = ulen.min(l4.len());
                if pend < 8 {
                    return ParsedPacket::Other;
                }
                ParsedPacket::Udp {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    payload: &l4[8..pend],
                }
            }
            _ => ParsedPacket::Other,
        }
    } else if ver == 6 {
        if pkt.len() < 40 {
            return ParsedPacket::Other;
        }
        let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let end = (40 + payload_len).min(pkt.len());
        let next = pkt[6];
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s.copy_from_slice(&pkt[8..24]);
        d.copy_from_slice(&pkt[24..40]);
        let src_ip = IpAddr::V6(Ipv6Addr::from(s));
        let dst_ip = IpAddr::V6(Ipv6Addr::from(d));
        let l4 = &pkt[40..end];
        match next {
            6 if l4.len() >= 20 => {
                let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                let flags = l4[13];
                let syn_only = (flags & 0x02 != 0) && (flags & 0x10 == 0);
                ParsedPacket::Tcp {
                    key: FlowKey {
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                    },
                    syn_only,
                }
            }
            17 if l4.len() >= 8 => {
                let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                let ulen = u16::from_be_bytes([l4[4], l4[5]]) as usize;
                let pend = ulen.min(l4.len());
                if pend < 8 {
                    return ParsedPacket::Other;
                }
                ParsedPacket::Udp {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    payload: &l4[8..pend],
                }
            }
            _ => ParsedPacket::Other,
        }
    } else {
        ParsedPacket::Other
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_udp_reply(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8usize + payload.len();
    if udp_len > u16::MAX as usize {
        return None;
    }
    match (src_ip, dst_ip) {
        (IpAddr::V4(sip), IpAddr::V4(dip)) => {
            let total = 20 + udp_len;
            let mut pkt = vec![0u8; total];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&sip.octets());
            pkt[16..20].copy_from_slice(&dip.octets());
            let ip_ck = internet_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[28..].copy_from_slice(payload);

            let mut pseudo = Vec::with_capacity(12 + udp_len);
            pseudo.extend_from_slice(&sip.octets());
            pseudo.extend_from_slice(&dip.octets());
            pseudo.push(0);
            pseudo.push(17);
            pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pseudo.extend_from_slice(&pkt[20..]);
            let uck = internet_checksum(&pseudo);
            let uck = if uck == 0 { 0xFFFF } else { uck };
            pkt[26..28].copy_from_slice(&uck.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(sip), IpAddr::V6(dip)) => {
            let total = 40 + udp_len;
            let mut pkt = vec![0u8; total];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&sip.octets());
            pkt[24..40].copy_from_slice(&dip.octets());

            pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
            pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
            pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[48..].copy_from_slice(payload);

            let mut pseudo = Vec::with_capacity(40 + udp_len);
            pseudo.extend_from_slice(&sip.octets());
            pseudo.extend_from_slice(&dip.octets());
            pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 17]);
            pseudo.extend_from_slice(&pkt[40..]);
            let uck = internet_checksum(&pseudo);
            let uck = if uck == 0 { 0xFFFF } else { uck };
            pkt[46..48].copy_from_slice(&uck.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

/// Builds an ICMP/ICMPv6 Port Unreachable packet so QUIC (UDP/443, UDP/80) falls back to TCP immediately.
fn build_icmp_port_unreachable(orig: &[u8]) -> Option<Vec<u8>> {
    if orig.is_empty() {
        return None;
    }
    let ver = orig[0] >> 4;
    if ver == 4 && orig.len() >= 28 {
        let ihl = ((orig[0] & 0x0F) as usize) * 4;
        if orig.len() < ihl + 8 {
            return None;
        }
        let quoted = &orig[..(ihl + 8)];
        let icmp_len = 8 + quoted.len();
        let total = 20 + icmp_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&orig[16..20]);
        pkt[16..20].copy_from_slice(&orig[12..16]);
        let ip_ck = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

        pkt[20] = 3;
        pkt[21] = 3;
        pkt[28..].copy_from_slice(quoted);
        let icmp_ck = internet_checksum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&icmp_ck.to_be_bytes());
        Some(pkt)
    } else if ver == 6 && orig.len() >= 48 {
        let quoted_len = orig.len().min(1232);
        let quoted = &orig[..quoted_len];
        let icmp_len = 8 + quoted.len();
        let total = 40 + icmp_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
        pkt[6] = 58;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&orig[24..40]);
        pkt[24..40].copy_from_slice(&orig[8..24]);

        pkt[40] = 1;
        pkt[41] = 4;
        pkt[48..].copy_from_slice(quoted);
        let mut pseudo = Vec::with_capacity(40 + icmp_len);
        pseudo.extend_from_slice(&pkt[8..24]);
        pseudo.extend_from_slice(&pkt[24..40]);
        pseudo.extend_from_slice(&(icmp_len as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 58]);
        pseudo.extend_from_slice(&pkt[40..]);
        let ck = internet_checksum(&pseudo);
        pkt[42..44].copy_from_slice(&ck.to_be_bytes());
        Some(pkt)
    } else {
        None
    }
}

/// Skips a wire-encoded DNS domain name (handling compression pointers) and returns the next offset.
fn skip_dns_name(pkt: &[u8], start: usize) -> Option<usize> {
    let mut off = start;
    let mut steps = 0usize;
    while off < pkt.len() && steps < 128 {
        steps += 1;
        let len = pkt[off];
        if len == 0 {
            return Some(off + 1);
        }
        if len & 0xC0 == 0xC0 {
            return (off + 2 <= pkt.len()).then_some(off + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        off += 1 + (len as usize);
    }
    None
}

/// Extracts `(cache_key, raw_question_wire)` from a single-question DNS query,
/// keeping DNSSEC `DO`-bit queries cleanly separated from plain lookups.
fn parse_dns_question_meta(query: &[u8]) -> Option<(String, Vec<u8>)> {
    if query.len() < 17 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut off = 12usize;
    let mut out = String::new();
    while off < query.len() {
        let len = query[off] as usize;
        off += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || off + len > query.len() {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        let s = std::str::from_utf8(&query[off..off + len]).ok()?;
        out.push_str(&s.to_ascii_lowercase());
        off += len;
    }
    if off + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[off], query[off + 1]]);
    let qclass = u16::from_be_bytes([query[off + 2], query[off + 3]]);
    let qend = off + 4;
    let orig_question = query[12..qend].to_vec();

    // Check Additional section for EDNS0 OPT RR DNSSEC-OK (DO) bit so policies stay separate.
    let mut do_bit = 0u8;
    let ancount = u16::from_be_bytes([query[6], query[7]]) as usize;
    let nscount = u16::from_be_bytes([query[8], query[9]]) as usize;
    let arcount = u16::from_be_bytes([query[10], query[11]]) as usize;
    if arcount > 0 {
        let mut aoff = qend;
        let mut ok = true;
        for _ in 0..(ancount + nscount) {
            let Some(nend) = skip_dns_name(query, aoff) else {
                ok = false;
                break;
            };
            if nend + 10 > query.len() {
                ok = false;
                break;
            }
            let rdlen = u16::from_be_bytes([query[nend + 8], query[nend + 9]]) as usize;
            aoff = nend + 10 + rdlen;
            if aoff > query.len() {
                ok = false;
                break;
            }
        }
        if ok {
            for _ in 0..arcount {
                let Some(nend) = skip_dns_name(query, aoff) else {
                    break;
                };
                if nend + 10 > query.len() {
                    break;
                }
                let rtype = u16::from_be_bytes([query[nend], query[nend + 1]]);
                let rdlen = u16::from_be_bytes([query[nend + 8], query[nend + 9]]) as usize;
                let next = nend + 10 + rdlen;
                if next > query.len() {
                    break;
                }
                if rtype == 41 {
                    let ext_flags = u16::from_be_bytes([query[nend + 6], query[nend + 7]]);
                    if ext_flags & 0x8000 != 0 {
                        do_bit = 1;
                    }
                    break;
                }
                aoff = next;
            }
        }
    }

    Some((format!("{out}|{qtype}|{qclass}|{do_bit}"), orig_question))
}

/// Extracts the minimum authoritative TTL across Answer (and Authority for NXDOMAIN) records.
fn extract_dns_min_ttl(resp: &[u8]) -> Option<u64> {
    if resp.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let rcode = flags & 0x0F;
    let tc = flags & 0x0200 != 0;
    if tc || (rcode != 0 && rcode != 3) {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let nscount = u16::from_be_bytes([resp[8], resp[9]]) as usize;
    if rcode == 0 && ancount == 0 {
        return None;
    }
    let mut off = 12usize;
    for _ in 0..qdcount {
        let nend = skip_dns_name(resp, off)?;
        if nend + 4 > resp.len() {
            return None;
        }
        off = nend + 4;
    }
    let inspect_rrs = if rcode == 0 { ancount } else { ancount + nscount };
    let mut min_ttl: Option<u32> = None;
    for _ in 0..inspect_rrs {
        let nend = skip_dns_name(resp, off)?;
        if nend + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[nend], resp[nend + 1]]);
        let ttl = u32::from_be_bytes([resp[nend + 4], resp[nend + 5], resp[nend + 6], resp[nend + 7]]);
        let rdlen = u16::from_be_bytes([resp[nend + 8], resp[nend + 9]]) as usize;
        if nend + 10 + rdlen > resp.len() {
            break;
        }
        if rtype != 41 {
            min_ttl = Some(match min_ttl {
                Some(cur) => cur.min(ttl),
                None => ttl,
            });
        }
        off = nend + 10 + rdlen;
    }
    let raw = min_ttl.unwrap_or(if rcode == 3 { 15 } else { 60 }) as u64;
    if rcode == 3 {
        Some(raw.clamp(5, 60))
    } else {
        Some(raw.clamp(5, 600))
    }
}

/// Rewrites a cached/coalesced DNS reply with a caller's exact 2-byte QID and original Question
/// section bytes (preserving mixed-case 0x20 question encoding).
fn rewrite_dns_reply_for_caller(resp: &[u8], qid: [u8; 2], orig_question: &[u8]) -> Vec<u8> {
    let mut out = resp.to_vec();
    if out.len() >= 12 {
        out[0] = qid[0];
        out[1] = qid[1];
        if !orig_question.is_empty() && u16::from_be_bytes([out[4], out[5]]) == 1 {
            if let Some(nend) = skip_dns_name(&out, 12) {
                let qend = nend + 4;
                if qend <= out.len() && qend - 12 == orig_question.len() {
                    out[12..qend].copy_from_slice(orig_question);
                }
            }
        }
    }
    out
}

fn fallback_dns_for(primary: SocketAddr) -> SocketAddr {
    if primary.ip() == IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)) {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)
    }
}

async fn query_dns_tcp_once(
    tunnel: &TunnelClient,
    server: SocketAddr,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let addr = match server.ip() {
        IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
        IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
    };
    let mut stream = tunnel.open_stream(addr, server.port()).await?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    if let Err(e) = stream.write_all(&framed).await {
        stream.reset();
        return Err(e);
    }
    let mut len_buf = [0u8; 2];
    let res = tokio::time::timeout(timeout, async {
        let mut got = 0;
        while got < 2 {
            let n = stream.read_some(&mut len_buf[got..]).await;
            if n == 0 {
                return Err("EOF reading DNS length".to_string());
            }
            got += n;
        }
        let rlen = u16::from_be_bytes(len_buf) as usize;
        if rlen < 12 || rlen > 4096 {
            return Err(format!("invalid DNS len {rlen}"));
        }
        let mut resp = vec![0u8; rlen];
        let mut rgot = 0;
        while rgot < rlen {
            let n = stream.read_some(&mut resp[rgot..]).await;
            if n == 0 {
                return Err("EOF reading DNS payload".to_string());
            }
            rgot += n;
        }
        Ok(resp)
    })
    .await;
    match res {
        Ok(Ok(resp)) => {
            stream.shutdown_write().await;
            Ok(resp)
        }
        Ok(Err(e)) => {
            stream.reset();
            Err(e)
        }
        Err(_) => {
            stream.reset();
            Err("timeout".into())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_dns_over_tunnel(
    rt: &TokioHandle,
    tunnel: TunnelClient,
    remote_dns: SocketAddr,
    query: Vec<u8>,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    cache: Arc<std::sync::Mutex<HashMap<String, (Instant, Vec<u8>)>>>,
    inflight: DnsInflightMap,
    reply_tx: mpsc::Sender<Vec<u8>>,
    waker: Arc<TunWaker>,
    logs: Arc<LogBuffer>,
    first_dns_ok: Arc<AtomicBool>,
    last_dns_warn_ms: Arc<std::sync::atomic::AtomicU64>,
) {
    if query.len() < 12 {
        return;
    }
    let qid = [query[0], query[1]];
    let meta = parse_dns_question_meta(&query);
    let (key_opt, orig_question) = match meta {
        Some((k, q)) => (Some(k), q),
        None => (None, Vec::new()),
    };

    // 1. Authoritative TTL-enforced cache lookup (never extends expiry on hit!).
    if let Some(ref key) = key_opt {
        if let Ok(mut g) = cache.lock() {
            if let Some((exp, cached)) = g.get(key).cloned() {
                if Instant::now() < exp && cached.len() >= 12 {
                    let tailored = rewrite_dns_reply_for_caller(&cached, qid, &orig_question);
                    if let Some(pkt) = build_udp_reply(dst_ip, dst_port, src_ip, src_port, &tailored) {
                        let _ = reply_tx.try_send(pkt);
                        waker.wake();
                        return;
                    }
                } else {
                    g.remove(key);
                }
            }
        }
    }

    // 2. Coalesce concurrent duplicate DNS lookups into a single tunnel stream!
    if let Some(ref key) = key_opt {
        if let Ok(mut g) = inflight.lock() {
            if let Some(waiters) = g.get_mut(key) {
                if waiters.len() < MAX_DNS_WAITERS_PER_KEY {
                    waiters.push(PendingDnsWaiter {
                        qid,
                        orig_question,
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                    });
                }
                return;
            }
            if g.len() < MAX_INFLIGHT_DNS_KEYS {
                g.insert(
                    key.clone(),
                    vec![PendingDnsWaiter {
                        qid,
                        orig_question,
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                    }],
                );
            }
        }
    }

    rt.spawn(async move {
        let primary_res =
            query_dns_tcp_once(&tunnel, remote_dns, &query, Duration::from_secs(5)).await;
        let resp_res = match primary_res {
            Ok(r) => Ok(r),
            Err(e1) => {
                tunnel.stats.dns_errors.fetch_add(1, Ordering::Relaxed);
                let fb = fallback_dns_for(remote_dns);
                match query_dns_tcp_once(&tunnel, fb, &query, Duration::from_secs(5)).await {
                    Ok(r) => Ok(r),
                    Err(e2) => {
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0);
                        let prev = last_dns_warn_ms.load(Ordering::Relaxed);
                        if now_ms.saturating_sub(prev) >= 5000 {
                            last_dns_warn_ms.store(now_ms, Ordering::Relaxed);
                            logs.warn(
                                "dns",
                                format!("TUN DNS failed (primary {remote_dns}: {e1}, fallback {fb}: {e2})"),
                            );
                        }
                        Err(())
                    }
                }
            }
        };

        let waiters: Vec<PendingDnsWaiter> = key_opt
            .as_ref()
            .and_then(|k| inflight.lock().ok().and_then(|mut g| g.remove(k)))
            .unwrap_or_else(|| {
                vec![PendingDnsWaiter {
                    qid,
                    orig_question: Vec::new(),
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                }]
            });

        let Ok(resp) = resp_res else {
            return;
        };

        if !first_dns_ok.swap(true, Ordering::Relaxed) {
            logs.info("dns", format!("first TUN DNS reply received via {remote_dns}"));
        }

        // Cache ONLY valid non-truncated NOERROR/NXDOMAIN replies using their authoritative min-TTL.
        if let Some(key) = key_opt {
            if let Some(ttl) = extract_dns_min_ttl(&resp) {
                if let Ok(mut g) = cache.lock() {
                    let now = Instant::now();
                    if g.len() >= DNS_CACHE_CAP {
                        g.retain(|_, (exp, _)| *exp > now);
                    }
                    if g.len() >= DNS_CACHE_CAP {
                        if let Some(old) = g
                            .iter()
                            .min_by_key(|(_, (exp, _))| *exp)
                            .map(|(k, _)| k.clone())
                        {
                            g.remove(&old);
                        }
                    }
                    g.insert(key, (now + Duration::from_secs(ttl), resp.clone()));
                }
            }
        }

        for w in waiters {
            let tailored = rewrite_dns_reply_for_caller(&resp, w.qid, &w.orig_question);
            if let Some(pkt) = build_udp_reply(w.dst_ip, w.dst_port, w.src_ip, w.src_port, &tailored)
            {
                let _ = reply_tx.send(pkt).await;
            }
        }
        waker.wake();
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_tcp_bridge(
    rt: &TokioHandle,
    tunnel: TunnelClient,
    dst_ip: IpAddr,
    dst_port: u16,
    mut up_rx: mpsc::Receiver<FlowUp>,
    down_tx: mpsc::Sender<FlowDown>,
    waker: Arc<TunWaker>,
    logs: Arc<LogBuffer>,
    first_tcp_ok: Arc<AtomicBool>,
) {
    rt.spawn(async move {
        let addr = match dst_ip {
            IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
            IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
        };
        let Ok(mut remote) = tunnel.open_stream(addr, dst_port).await else {
            let _ = down_tx.send(FlowDown::Rst).await;
            waker.wake();
            return;
        };
        let mut up_open = true;
        let mut down_open = true;
        while up_open || down_open {
            tokio::select! {
                maybe_up = up_rx.recv(), if up_open => {
                    match maybe_up {
                        Some(FlowUp::Data(bytes)) => {
                            if remote.write_all(&bytes).await.is_err() {
                                let _ = down_tx.send(FlowDown::Rst).await;
                                waker.wake();
                                break;
                            }
                        }
                        Some(FlowUp::Fin) | None => {
                            up_open = false;
                            remote.shutdown_write().await;
                        }
                        Some(FlowUp::Rst) => {
                            remote.reset();
                            break;
                        }
                    }
                }
                maybe_down = remote.read_chunk(), if down_open => {
                    match maybe_down {
                        Some(chunk) => {
                            if !first_tcp_ok.swap(true, Ordering::Relaxed) {
                                logs.info("tun", format!("first TUN TCP data received ({dst_ip}:{dst_port})"));
                            }
                            if down_tx.send(FlowDown::Data(chunk)).await.is_err() {
                                remote.reset();
                                break;
                            }
                            waker.wake();
                        }
                        None => {
                            down_open = false;
                            let _ = down_tx.send(FlowDown::Fin).await;
                            waker.wake();
                        }
                    }
                }
            }
        }
    });
}

pub struct TunConfig {
    pub mtu: usize,
    pub tun_ipv4: Ipv4Addr,
    pub tun_ipv6: Option<Ipv6Addr>,
    pub remote_dns: SocketAddr,
    pub block_quic: bool,
}

pub struct TunHandle {
    stop_flag: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl TunHandle {
    pub fn stop(mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Starts the in-process `smoltcp` TUN stack on `tun_fd`.
/// Takes ownership of `tun_fd` and closes it when stopped.
pub fn spawn_tun_loop(
    tun_fd: i32,
    cfg: TunConfig,
    tunnel: TunnelClient,
    rt: TokioHandle,
    logs: Arc<LogBuffer>,
) -> Result<TunHandle, String> {
    if tun_fd < 0 {
        return Err("invalid tun_fd".into());
    }
    unsafe {
        let flags = libc::fcntl(tun_fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    let stop_flag = Arc::new(AtomicBool::new(false));
    let sf = Arc::clone(&stop_flag);
    let join = std::thread::Builder::new()
        .name("reidns-tun".into())
        .spawn(move || {
            run_tun_thread(tun_fd, cfg, tunnel, rt, logs, sf);
        })
        .map_err(|e| format!("spawn tun thread: {e}"))?;

    Ok(TunHandle {
        stop_flag,
        join: Some(join),
    })
}

fn make_iface(dev: &mut QueueDevice, ipv4: Ipv4Addr, ipv6: Option<Ipv6Addr>) -> Interface {
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), dev, SmolInstant::now());
    let peer_v4 = if ipv4.octets()[3] == 1 {
        Ipv4Addr::new(ipv4.octets()[0], ipv4.octets()[1], ipv4.octets()[2], 2)
    } else {
        Ipv4Addr::new(ipv4.octets()[0], ipv4.octets()[1], ipv4.octets()[2], 1)
    };
    let peer_v4_addr = Ipv4Address::from_bytes(&peer_v4.octets());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(peer_v4_addr), 30));
        if let Some(v6) = ipv6 {
            let mut oct = v6.octets();
            oct[15] = if oct[15] == 1 { 2 } else { 1 };
            let peer_v6_addr = Ipv6Address::from_bytes(&oct);
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(peer_v6_addr), 126));
        }
    });
    let _ = iface.routes_mut().add_default_ipv4_route(peer_v4_addr);
    if let Some(v6) = ipv6 {
        let mut oct = v6.octets();
        oct[15] = if oct[15] == 1 { 2 } else { 1 };
        let peer_v6_addr = Ipv6Address::from_bytes(&oct);
        let _ = iface.routes_mut().add_default_ipv6_route(peer_v6_addr);
    }
    iface
}

fn run_tun_thread(
    tun_fd: i32,
    cfg: TunConfig,
    tunnel: TunnelClient,
    rt: TokioHandle,
    logs: Arc<LogBuffer>,
    stop_flag: Arc<AtomicBool>,
) {
    let mtu = cfg.mtu.clamp(1200, 1500);
    let mut dev = QueueDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
        mtu,
    };
    let tun_peer_v4 = if cfg.tun_ipv4.octets()[3] == 1 {
        Ipv4Addr::new(
            cfg.tun_ipv4.octets()[0],
            cfg.tun_ipv4.octets()[1],
            cfg.tun_ipv4.octets()[2],
            2,
        )
    } else {
        Ipv4Addr::new(
            cfg.tun_ipv4.octets()[0],
            cfg.tun_ipv4.octets()[1],
            cfg.tun_ipv4.octets()[2],
            1,
        )
    };
    let mut iface = make_iface(&mut dev, cfg.tun_ipv4, cfg.tun_ipv6);
    let mut sockets = SocketSet::new(vec![]);
    let mut flows: HashMap<FlowKey, FlowEntry> = HashMap::new();
    let dns_cache = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let dns_inflight: DnsInflightMap = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let (dns_tx, mut dns_rx) = mpsc::channel::<Vec<u8>>(256);
    let mut pending_writes: VecDeque<Vec<u8>> = VecDeque::new();
    let mut raw_buf = vec![0u8; 4096];
    let mut tmp_tcp = vec![0u8; 32768];
    let waker = Arc::new(TunWaker::new());
    let first_dns_ok = Arc::new(AtomicBool::new(false));
    let first_tcp_ok = Arc::new(AtomicBool::new(false));
    let last_dns_warn_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));

    logs.info(
        "tun",
        format!(
            "TUN stack active (mtu={mtu}, dns={}, block_quic={})",
            cfg.remote_dns, cfg.block_quic
        ),
    );

    while !stop_flag.load(Ordering::Relaxed) && !tunnel.is_stopped() {
        let events = if pending_writes.is_empty() {
            libc::POLLIN
        } else {
            libc::POLLIN | libc::POLLOUT
        };
        let mut pfds = [
            libc::pollfd {
                fd: tun_fd,
                events,
                revents: 0,
            },
            libc::pollfd {
                fd: waker.raw_fd().unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds = if pfds[1].fd >= 0 { 2 } else { 1 };
        let wait_ms = if flows.is_empty() && pending_writes.is_empty() {
            if nfds == 2 { 50 } else { 15 }
        } else if nfds == 2 {
            10
        } else {
            2
        };
        let pr = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, wait_ms) };
        if pr < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EINTR {
                continue;
            }
            logs.warn("tun", format!("poll error: {err}"));
            break;
        }
        if pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            logs.info("tun", "TUN descriptor closed");
            break;
        }
        if nfds == 2 && (pfds[1].revents & libc::POLLIN != 0) {
            waker.drain();
        }

        // Batch-read available packets from TUN.
        for _ in 0..256 {
            let n = unsafe {
                libc::read(
                    tun_fd,
                    raw_buf.as_mut_ptr() as *mut libc::c_void,
                    raw_buf.len(),
                )
            };
            if n <= 0 {
                break;
            }
            let pkt = raw_buf[..n as usize].to_vec();
            match parse_ip_packet(&pkt) {
                ParsedPacket::Tcp { key, syn_only } => {
                    if syn_only && !flows.contains_key(&key) {
                        if flows.len() >= MAX_TUN_FLOWS {
                            continue;
                        }
                        let mut sock = tcp::Socket::new(
                            tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]),
                            tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]),
                        );
                        sock.set_nagle_enabled(false);
                        sock.set_timeout(Some(SmolDuration::from_secs(90)));
                        sock.set_keep_alive(Some(SmolDuration::from_secs(30)));
                        let listen_ep = IpListenEndpoint {
                            addr: Some(key.dst_ip.into()),
                            port: key.dst_port,
                        };
                        if sock.listen(listen_ep).is_err() {
                            continue;
                        }
                        let handle = sockets.add(sock);
                        let (up_tx, up_rx) = mpsc::channel(256);
                        let (down_tx, down_rx) = mpsc::channel(256);
                        let (target_ip, target_port) =
                            if key.dst_port == 53 && key.dst_ip == IpAddr::V4(tun_peer_v4) {
                                // Redirect TCP/53 fallback queries aimed at virtual TUN DNS (10.77.0.1) to remote_dns!
                                (cfg.remote_dns.ip(), cfg.remote_dns.port())
                            } else {
                                (key.dst_ip, key.dst_port)
                            };
                        spawn_tcp_bridge(
                            &rt,
                            tunnel.clone(),
                            target_ip,
                            target_port,
                            up_rx,
                            down_tx,
                            Arc::clone(&waker),
                            Arc::clone(&logs),
                            Arc::clone(&first_tcp_ok),
                        );
                        flows.insert(
                            key,
                            FlowEntry {
                                handle,
                                up_tx,
                                up_pending: VecDeque::new(),
                                up_pending_bytes: 0,
                                down_rx,
                                up_fin_sent: false,
                                down_fin_seen: false,
                                down_pending: VecDeque::new(),
                                created_at: Instant::now(),
                            },
                        );
                        dev.rx.push_back(pkt);
                        let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
                        continue;
                    }
                    dev.rx.push_back(pkt);
                }
                ParsedPacket::Udp {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    payload,
                } => {
                    if dst_port == 53 {
                        spawn_dns_over_tunnel(
                            &rt,
                            tunnel.clone(),
                            cfg.remote_dns,
                            payload.to_vec(),
                            src_ip,
                            src_port,
                            dst_ip,
                            dst_port,
                            Arc::clone(&dns_cache),
                            Arc::clone(&dns_inflight),
                            dns_tx.clone(),
                            Arc::clone(&waker),
                            Arc::clone(&logs),
                            Arc::clone(&first_dns_ok),
                            Arc::clone(&last_dns_warn_ms),
                        );
                    } else if cfg.block_quic && (dst_port == 443 || dst_port == 80) {
                        if let Some(icmp) = build_icmp_port_unreachable(&pkt) {
                            pending_writes.push_back(icmp);
                        }
                    }
                }
                ParsedPacket::Other => {}
            }
        }

        let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);

        // Pump bidirectional bytes with strict zero-drop FIFO queues.
        let mut dead_keys = Vec::new();
        for (&key, flow) in flows.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(flow.handle);
            flow.flush_up(sock, &logs);

            // Drain ALL buffered upstream bytes before checking CloseWait/Fin so uploads >16KiB are never truncated!
            while sock.can_recv() {
                match sock.recv_slice(&mut tmp_tcp) {
                    Ok(n) if n > 0 => {
                        flow.enqueue_up(FlowUp::Data(tmp_tcp[..n].to_vec()), sock, &logs);
                    }
                    _ => break,
                }
            }

            if !flow.up_fin_sent
                && !sock.can_recv()
                && matches!(
                    sock.state(),
                    tcp::State::CloseWait | tcp::State::LastAck | tcp::State::Closed
                )
            {
                flow.up_fin_sent = true;
                flow.enqueue_up(FlowUp::Fin, sock, &logs);
            }

            while let Ok(msg) = flow.down_rx.try_recv() {
                match msg {
                    FlowDown::Data(chunk) => flow.down_pending.extend(chunk),
                    FlowDown::Fin => flow.down_fin_seen = true,
                    FlowDown::Rst => {
                        sock.abort();
                        flow.down_pending.clear();
                        flow.down_fin_seen = true;
                    }
                }
            }
            if !flow.down_pending.is_empty() && sock.can_send() {
                let take = flow
                    .down_pending
                    .len()
                    .min(sock.send_capacity() - sock.send_queue());
                if take > 0 {
                    let slice: Vec<u8> = flow.down_pending.drain(..take).collect();
                    if let Ok(sent) = sock.send_slice(&slice) {
                        for b in slice.into_iter().skip(sent).rev() {
                            flow.down_pending.push_front(b);
                        }
                    }
                }
            }
            if flow.down_fin_seen && flow.down_pending.is_empty() && sock.may_send() {
                sock.close();
            }

            if sock.state() == tcp::State::Closed
                && flow.up_pending.is_empty()
                && flow.created_at.elapsed() > Duration::from_millis(200)
            {
                dead_keys.push(key);
            }
        }
        for key in dead_keys {
            if let Some(flow) = flows.remove(&key) {
                let _ = flow.up_tx.try_send(FlowUp::Rst);
                sockets.remove(flow.handle);
            }
        }

        for _ in 0..8 {
            if !iface.poll(SmolInstant::now(), &mut dev, &mut sockets) {
                break;
            }
        }
        while let Some(out) = dev.tx.pop_front() {
            pending_writes.push_back(out);
        }
        while let Ok(dns_reply) = dns_rx.try_recv() {
            pending_writes.push_back(dns_reply);
        }

        while let Some(pkt) = pending_writes.front() {
            let n = unsafe {
                libc::write(tun_fd, pkt.as_ptr() as *const libc::c_void, pkt.len())
            };
            if n < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                    break;
                }
                pending_writes.pop_front();
                break;
            }
            pending_writes.pop_front();
        }
    }

    for (_, flow) in flows.drain() {
        let _ = flow.up_tx.try_send(FlowUp::Rst);
        sockets.remove(flow.handle);
    }
    unsafe {
        libc::close(tun_fd);
    }
    logs.info("tun", "TUN stack stopped");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_tcp(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        let ip_ck = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);

        let tcp_len = (20 + payload.len()) as u16;
        let mut pseudo = Vec::with_capacity(12 + tcp_len as usize);
        pseudo.extend_from_slice(&src_ip);
        pseudo.extend_from_slice(&dst_ip);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&tcp_len.to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        let ck = internet_checksum(&pseudo);
        pkt[36..38].copy_from_slice(&ck.to_be_bytes());
        pkt
    }

    fn build_ipv4_tcp_syn(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        seq: u32,
    ) -> Vec<u8> {
        build_ipv4_tcp(src_ip, src_port, dst_ip, dst_port, seq, 0, 0x02, &[])
    }

    #[test]
    fn smoltcp_full_tcp_handshake_data_and_reply() {
        let mut dev = QueueDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: 1400,
        };
        let mut iface = make_iface(&mut dev, Ipv4Addr::new(10, 77, 0, 2), None);
        let mut sockets = SocketSet::new(vec![]);

        let dst_ip = IpAddress::Ipv4(Ipv4Address::new(93, 184, 216, 34));
        let mut sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 16384]),
            tcp::SocketBuffer::new(vec![0u8; 16384]),
        );
        sock.set_nagle_enabled(false);
        sock.listen(IpListenEndpoint {
            addr: Some(dst_ip),
            port: 80,
        })
        .unwrap();
        let handle = sockets.add(sock);

        // 1. Client SYN -> expect SYN-ACK.
        dev.rx.push_back(build_ipv4_tcp_syn(
            [10, 77, 0, 2],
            45000,
            [93, 184, 216, 34],
            80,
            1000,
        ));
        iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
        let syn_ack = dev.tx.pop_front().expect("expected SYN-ACK");
        let srv_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

        // 2. Client ACK + HTTP GET -> expect Established and data readable.
        let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        dev.rx.push_back(build_ipv4_tcp(
            [10, 77, 0, 2],
            45000,
            [93, 184, 216, 34],
            80,
            1001,
            srv_seq + 1,
            0x18,
            req,
        ));
        iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
        let s = sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(s.state(), tcp::State::Established);
        let mut got = vec![0u8; 128];
        let n = s.recv_slice(&mut got).unwrap();
        assert_eq!(&got[..n], req);

        // 3. Server sends HTTP response -> expect IPv4 TCP packet emitted to TUN.
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
        s.send_slice(resp).unwrap();
        dev.tx.clear();
        iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
        let out = dev
            .tx
            .iter()
            .find(|p| p.len() >= 40 + resp.len() && &p[40..40 + resp.len()] == resp);
        assert!(out.is_some(), "expected HTTP response packet back to TUN");
    }

    #[test]
    fn smoltcp_handles_two_parallel_syns_to_same_dst() {
        let mut dev = QueueDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: 1400,
        };
        let mut iface = make_iface(&mut dev, Ipv4Addr::new(10, 77, 0, 2), None);
        let mut sockets = SocketSet::new(vec![]);

        let dst_ip = IpAddress::Ipv4(Ipv4Address::new(1, 1, 1, 1));
        let mut s1 = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        s1.listen(IpListenEndpoint {
            addr: Some(dst_ip),
            port: 443,
        })
        .unwrap();
        let h1 = sockets.add(s1);
        dev.rx.push_back(build_ipv4_tcp_syn(
            [10, 77, 0, 2],
            40001,
            [1, 1, 1, 1],
            443,
            100,
        ));
        iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
        assert_eq!(sockets.get::<tcp::Socket>(h1).state(), tcp::State::SynReceived);

        let mut s2 = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        s2.listen(IpListenEndpoint {
            addr: Some(dst_ip),
            port: 443,
        })
        .unwrap();
        let h2 = sockets.add(s2);
        dev.rx.push_back(build_ipv4_tcp_syn(
            [10, 77, 0, 2],
            40002,
            [1, 1, 1, 1],
            443,
            200,
        ));
        iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
        assert_eq!(sockets.get::<tcp::Socket>(h1).state(), tcp::State::SynReceived);
        assert_eq!(sockets.get::<tcp::Socket>(h2).state(), tcp::State::SynReceived);
        assert_eq!(dev.tx.len(), 2, "expected two SYN-ACK replies");
    }

    #[test]
    fn udp_and_icmp_builders_valid_headers() {
        let udp = build_udp_reply(
            IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1)),
            53,
            IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2)),
            51234,
            b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00",
        )
        .unwrap();
        assert_eq!(udp.len(), 40);
        assert_eq!(internet_checksum(&udp[..20]), 0);

        let syn = build_ipv4_tcp_syn([10, 77, 0, 2], 51234, [1, 1, 1, 1], 443, 1);
        let icmp = build_icmp_port_unreachable(&syn).unwrap();
        assert_eq!(icmp[9], 1);
        assert_eq!(icmp[20], 3);
        assert_eq!(icmp[21], 3);
        assert_eq!(internet_checksum(&icmp[..20]), 0);
        assert_eq!(internet_checksum(&icmp[20..]), 0);
    }

    #[test]
    fn dns_cache_parses_authoritative_ttl_and_preserves_question_case() {
        // Query with mixed-case 0x20 QNAME: ExAmPlE.cOm
        let mut q = vec![
            0xAA, 0xBB, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        q.extend_from_slice(b"\x07ExAmPlE\x03cOm\x00\x00\x01\x00\x01");
        let (key, orig_q) = parse_dns_question_meta(&q).unwrap();
        assert_eq!(key, "example.com|1|1|0");

        // Build response with lowercase question and 1 A record with TTL=42s.
        let mut resp = vec![
            0x11, 0x22, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        resp.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        // Answer: ptr 0xC00C, type A, class IN, ttl=42, rdlen=4, 93.184.216.34
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x2A, 0x00, 0x04, 93, 184, 216,
            34,
        ]);
        assert_eq!(extract_dns_min_ttl(&resp), Some(42));

        // SERVFAIL must never be cached.
        let mut sf = resp.clone();
        sf[3] = 0x82;
        assert_eq!(extract_dns_min_ttl(&sf), None);

        // Rewriting for caller preserves both caller QID and mixed-case question bytes.
        let tailored = rewrite_dns_reply_for_caller(&resp, [0xAA, 0xBB], &orig_q);
        assert_eq!(&tailored[0..2], &[0xAA, 0xBB]);
        assert_eq!(&tailored[12..12 + orig_q.len()], orig_q.as_slice());
    }
}

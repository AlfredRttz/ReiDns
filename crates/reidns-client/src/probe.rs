use crate::config::parse_resolver_addr;
use rand_core::{OsRng, RngCore};
use reidns_proto::codec::{max_upstream_payload_with_qname, LabelEncoding};
use reidns_proto::config::ClientUri;
use reidns_proto::crypto::{
    ct_eq, generate_x25519_keypair, parse_server_pubkey, verify_handshake,
};
use reidns_proto::frame::{
    pack_meta, unpack_meta, Hello, HelloAck, FLAG_COMPRESS, FLAG_EXT_WINDOW, FLAG_FEC, PKT_PROBE,
};
use reidns_proto::wire::{
    build_query, extract_query_qname, parse_data_response_verified, Carrier, RespIssue,
};
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;

pub type ProbeProtectFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

/// Preferred order when auto-selecting a carrier from probe results.
/// `NULL` carries zero framing overhead, followed by `TXT`, `SVCB`, and `HTTPS`.
pub const AUTO_CARRIER_ORDER: &[Carrier] = &[
    Carrier::Null,
    Carrier::Txt,
    Carrier::Svcb,
    Carrier::Https,
    Carrier::Aaaa,
    Carrier::A,
    Carrier::Cname,
];

const PRIMARY_CARRIERS: &[Carrier] = &[Carrier::Txt, Carrier::Null, Carrier::Svcb, Carrier::Https];
/// Hard global limit on simultaneous DNS probe packets so mobile NAT/FD limits are never flooded.
const MAX_GLOBAL_INFLIGHT_PROBES: usize = 24;

#[derive(Debug, Clone, Serialize)]
pub struct CarrierProbeInfo {
    pub carrier: String,
    pub ok: bool,
    pub rtt_ms: u32,
    pub max_udp_payload: u16,
    pub server_tag_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolverProbeResult {
    pub resolver: String,
    pub reachable: bool,
    pub server_tag_ok: bool,
    /// True when a full Ed25519-signed `HELLO` -> `HELLO_ACK` handshake succeeded through this resolver.
    pub verified: bool,
    pub best_carrier: Option<String>,
    pub best_rtt_ms: u32,
    pub max_udp_payload: u16,
    /// Largest QNAME length verified to cross this resolver (101..253).
    pub max_qname: usize,
    pub supports_compress: bool,
    pub supports_fec: bool,
    pub working_carriers: Vec<String>,
    pub details: Vec<CarrierProbeInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ProbeProgressSnapshot {
    pub running: bool,
    pub total: usize,
    pub done: usize,
    pub alive: usize,
    pub verified: usize,
    pub phase: String,
}

#[derive(Default)]
pub struct ProbeProgress {
    running: AtomicBool,
    total: AtomicUsize,
    done: AtomicUsize,
    alive: AtomicUsize,
    verified: AtomicUsize,
    phase: Mutex<String>,
}

impl ProbeProgress {
    pub fn reset(&self, total: usize, phase: &str) {
        self.running.store(true, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
        self.done.store(0, Ordering::Relaxed);
        self.alive.store(0, Ordering::Relaxed);
        self.verified.store(0, Ordering::Relaxed);
        self.set_phase(phase);
    }

    pub fn set_phase(&self, phase: &str) {
        if let Ok(mut g) = self.phase.lock() {
            *g = phase.to_string();
        }
    }

    pub fn mark_done(&self, alive: bool, verified: bool) {
        self.done.fetch_add(1, Ordering::Relaxed);
        if alive {
            self.alive.fetch_add(1, Ordering::Relaxed);
        }
        if verified {
            self.verified.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn finish(&self) {
        self.running.store(false, Ordering::Relaxed);
        self.set_phase("done");
    }

    pub fn snapshot(&self) -> ProbeProgressSnapshot {
        ProbeProgressSnapshot {
            running: self.running.load(Ordering::Relaxed),
            total: self.total.load(Ordering::Relaxed),
            done: self.done.load(Ordering::Relaxed),
            alive: self.alive.load(Ordering::Relaxed),
            verified: self.verified.load(Ordering::Relaxed),
            phase: self.phase.lock().map(|g| g.clone()).unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiscoveredResolver {
    pub addr: SocketAddr,
    pub carrier: Carrier,
    pub rtt_ms: u32,
    pub max_udp_payload: u16,
    /// Largest DNS QNAME length verified to pass this resolver (`101..=253`).
    pub max_qname: usize,
    /// EDNS0 UDP size that actually succeeded (`0` means no OPT RR).
    pub edns_used: u16,
    /// True if this resolver required stealth `<=22`-char DNS labels to bypass DPI.
    pub stealth_needed: bool,
    /// True if this resolver was verified over TCP/53 framing (UDP/53 blocked/poisoned).
    pub use_tcp: bool,
    pub verified: bool,
}

pub fn expected_pubkey_tag(pubkey: &[u8; 32]) -> [u8; 4] {
    let h = blake3::hash(pubkey);
    let mut tag = [0u8; 4];
    tag.copy_from_slice(&h.as_bytes()[..4]);
    tag
}

/// Sends a single `PKT_PROBE` query (with a random 4-byte cache-buster suffix) to `resolver`.
pub async fn probe_single_carrier(
    resolver: SocketAddr,
    domain: &str,
    enc: LabelEncoding,
    expected_tag: [u8; 4],
    carrier: Carrier,
    stealth: bool,
    edns_udp_size: u16,
    timeout: Duration,
) -> Result<(u32, u16, u8, bool), String> {
    probe_single_carrier_protected(
        resolver,
        domain,
        enc,
        expected_tag,
        carrier,
        stealth,
        edns_udp_size,
        timeout,
        None,
    )
    .await
}

/// Protected variant used inside Android VPN mode so probes never loop through TUN.
#[allow(clippy::too_many_arguments)]
pub async fn probe_single_carrier_protected(
    resolver: SocketAddr,
    domain: &str,
    enc: LabelEncoding,
    expected_tag: [u8; 4],
    carrier: Carrier,
    stealth: bool,
    edns_udp_size: u16,
    timeout: Duration,
    protect: Option<&ProbeProtectFn>,
) -> Result<(u32, u16, u8, bool), String> {
    let bind_addr = if resolver.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("bind: {e}"))?;

    #[cfg(unix)]
    if let Some(f) = protect {
        use std::os::unix::io::AsRawFd;
        let _ = f(sock.as_raw_fd());
    }

    let qid = (OsRng.next_u32() as u16).max(1);
    let mut payload = [0u8; 5];
    payload[0] = pack_meta(PKT_PROBE);
    OsRng.fill_bytes(&mut payload[1..5]);

    let pkt = build_query(qid, domain, &payload, carrier, enc, edns_udp_size, stealth)
        .map_err(|e| e.to_string())?;
    let exp_qname = extract_query_qname(&pkt);
    let started = Instant::now();
    sock.send_to(&pkt, resolver)
        .await
        .map_err(|e| format!("send: {e}"))?;

    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| format!("recv: {e}"))?;
    let rtt_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;

    let raw = parse_data_response_verified(&buf[..n], qid, exp_qname.as_deref(), enc, false)
        .map_err(|e| e.to_string())?;
    if raw.len() < 8 {
        return Err("short probe reply".into());
    }
    let pt = unpack_meta(raw[0]).map_err(|e| e.to_string())?;
    if pt != PKT_PROBE {
        return Err("unexpected probe reply type".into());
    }
    let max_udp = u16::from_be_bytes([raw[1], raw[2]]);
    let flags = raw[3];
    let tag_ok = ct_eq(&raw[4..8], &expected_tag);
    Ok((rtt_ms, max_udp, flags, tag_ok))
}

/// Probes a resolver using RFC 1035 TCP/53 framing (used when an operator blocks/hijacks UDP/53).
#[allow(clippy::too_many_arguments)]
pub async fn probe_single_carrier_tcp(
    resolver: SocketAddr,
    domain: &str,
    enc: LabelEncoding,
    expected_tag: [u8; 4],
    carrier: Carrier,
    stealth: bool,
    timeout: Duration,
    protect: Option<&ProbeProtectFn>,
) -> Result<(u32, u16, u8, bool), String> {
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(resolver))
        .await
        .map_err(|_| "tcp timeout".to_string())?
        .map_err(|e| format!("tcp connect: {e}"))?;
    #[cfg(unix)]
    if let Some(f) = protect {
        use std::os::unix::io::AsRawFd;
        let _ = f(stream.as_raw_fd());
    }
    let _ = stream.set_nodelay(true);
    let qid = (OsRng.next_u32() as u16).max(1);
    let mut payload = [0u8; 5];
    payload[0] = pack_meta(PKT_PROBE);
    OsRng.fill_bytes(&mut payload[1..5]);
    let pkt = build_query(qid, domain, &payload, carrier, enc, 0, stealth)
        .map_err(|e| e.to_string())?;
    let exp_qname = extract_query_qname(&pkt);
    let qlen = (pkt.len() as u16).to_be_bytes();
    let started = Instant::now();
    let buf = tokio::time::timeout(timeout, async {
        stream.write_all(&qlen).await?;
        stream.write_all(&pkt).await?;
        let mut rlen_buf = [0u8; 2];
        stream.read_exact(&mut rlen_buf).await?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        if rlen < 12 || rlen > 16384 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid tcp dns len",
            ));
        }
        let mut out = vec![0u8; rlen];
        stream.read_exact(&mut out).await?;
        Ok::<Vec<u8>, std::io::Error>(out)
    })
    .await
    .map_err(|_| "tcp io timeout".to_string())?
    .map_err(|e| format!("tcp io: {e}"))?;
    let rtt_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    let raw = parse_data_response_verified(&buf, qid, exp_qname.as_deref(), enc, false)
        .map_err(|e| e.to_string())?;
    if raw.len() < 8 || unpack_meta(raw[0]).map_err(|e| e.to_string())? != PKT_PROBE {
        return Err("bad tcp probe reply".into());
    }
    let max_udp = u16::from_be_bytes([raw[1], raw[2]]);
    let flags = raw[3];
    let tag_ok = ct_eq(&raw[4..8], &expected_tag);
    Ok((rtt_ms, max_udp, flags, tag_ok))
}

/// Performs a full Ed25519-authenticated DNS handshake via `resolver`
/// over TCP/53 framing.
#[allow(clippy::too_many_arguments)]
pub async fn verify_handshake_tcp_via(
    resolver: SocketAddr,
    domain: &str,
    server_pubkey: &[u8; 32],
    enc: LabelEncoding,
    carrier: Carrier,
    stealth: bool,
    timeout: Duration,
    protect: Option<&ProbeProtectFn>,
) -> Result<(u32, u16), String> {
    let server_pub = parse_server_pubkey(server_pubkey).map_err(|e| e.to_string())?;
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(resolver))
        .await
        .map_err(|_| "tcp timeout".to_string())?
        .map_err(|e| format!("tcp connect: {e}"))?;
    #[cfg(unix)]
    if let Some(f) = protect {
        use std::os::unix::io::AsRawFd;
        let _ = f(stream.as_raw_fd());
    }
    let _ = stream.set_nodelay(true);
    let sid = OsRng.next_u32().max(1);
    let (_sec, cli_pub) = generate_x25519_keypair();
    let mut cli_nonce = [0u8; 8];
    OsRng.fill_bytes(&mut cli_nonce);
    let hello = Hello {
        session_id: sid,
        client_ephem: cli_pub,
        client_nonce: cli_nonce,
        max_down: 4096,
        flags: FLAG_COMPRESS | FLAG_FEC | FLAG_EXT_WINDOW,
    };
    let qid = (OsRng.next_u32() as u16).max(1);
    let pkt = build_query(qid, domain, &hello.encode(), carrier, enc, 0, stealth)
        .map_err(|e| e.to_string())?;
    let exp_qname = extract_query_qname(&pkt);
    let qlen = (pkt.len() as u16).to_be_bytes();
    let started = Instant::now();
    let buf = tokio::time::timeout(timeout, async {
        stream.write_all(&qlen).await?;
        stream.write_all(&pkt).await?;
        let mut rlen_buf = [0u8; 2];
        stream.read_exact(&mut rlen_buf).await?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        if rlen < 12 || rlen > 16384 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid tcp dns len",
            ));
        }
        let mut out = vec![0u8; rlen];
        stream.read_exact(&mut out).await?;
        Ok::<Vec<u8>, std::io::Error>(out)
    })
    .await
    .map_err(|_| "tcp hs timeout".to_string())?
    .map_err(|e| format!("tcp hs io: {e}"))?;
    let rtt_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    let raw = parse_data_response_verified(&buf, qid, exp_qname.as_deref(), enc, false)
        .map_err(|e| e.to_string())?;
    let ack = HelloAck::decode(&raw).map_err(|e| e.to_string())?;
    if ack.session_id != sid {
        return Err("sid mismatch".into());
    }
    verify_handshake(
        &server_pub,
        &ack.signature,
        sid,
        &cli_pub,
        &ack.server_ephem,
        &cli_nonce,
        &ack.server_nonce,
    )
    .map_err(|e| format!("bad server sig: {e}"))?;
    Ok((rtt_ms, ack.max_down.clamp(512, 4096)))
}

/// Probes the largest QNAME length (`253 -> 180 -> 140 -> 101`) that actually crosses `resolver`.
/// Fixes the classic Iran ISP bug where a 90-char `HELLO` succeeds but 253-char data queries drop!
#[allow(clippy::too_many_arguments)]
pub async fn probe_qname_capacity(
    resolver: SocketAddr,
    domain: &str,
    enc: LabelEncoding,
    expected_tag: [u8; 4],
    carrier: Carrier,
    stealth: bool,
    edns_udp_size: u16,
    timeout: Duration,
    protect: Option<&ProbeProtectFn>,
) -> usize {
    for &target_qname in &[253usize, 180, 140] {
        let cap = max_upstream_payload_with_qname(domain, enc, stealth, target_qname);
        if cap < 16 {
            continue;
        }
        let bind_addr = if resolver.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let Ok(sock) = UdpSocket::bind(bind_addr).await else {
            return 101;
        };
        #[cfg(unix)]
        if let Some(f) = protect {
            use std::os::unix::io::AsRawFd;
            let _ = f(sock.as_raw_fd());
        }
        let qid = (OsRng.next_u32() as u16).max(1);
        let mut payload = vec![0u8; cap];
        payload[0] = pack_meta(PKT_PROBE);
        OsRng.fill_bytes(&mut payload[1..]);
        let Ok(pkt) = build_query(qid, domain, &payload, carrier, enc, edns_udp_size, stealth) else {
            continue;
        };
        let exp_qname = extract_query_qname(&pkt);
        if sock.send_to(&pkt, resolver).await.is_err() {
            continue;
        }
        let mut buf = vec![0u8; 4096];
        if let Ok(Ok((n, _))) = tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await {
            if let Ok(raw) =
                parse_data_response_verified(&buf[..n], qid, exp_qname.as_deref(), enc, false)
            {
                if raw.len() >= 8
                    && unpack_meta(raw[0]).ok() == Some(PKT_PROBE)
                    && ct_eq(&raw[4..8], &expected_tag)
                {
                    return target_qname;
                }
            }
        }
    }
    101
}

/// Performs a full Ed25519-authenticated DNS handshake via `resolver`
/// (filters out resolvers that pass tiny 5-byte probes but drop real handshake payloads).
/// Automatically falls back across EDNS sizes `requested -> 512 -> 0 (no OPT)` for picky ISP DNS.
#[allow(clippy::too_many_arguments)]
pub async fn verify_handshake_via(
    resolver: SocketAddr,
    domain: &str,
    server_pubkey: &[u8; 32],
    enc: LabelEncoding,
    carrier: Carrier,
    stealth: bool,
    edns_udp_size: u16,
    timeout: Duration,
    protect: Option<&ProbeProtectFn>,
) -> Result<(u32, u16, u16), String> {
    let server_pub = parse_server_pubkey(server_pubkey).map_err(|e| e.to_string())?;
    let bind_addr = if resolver.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("bind: {e}"))?;
    #[cfg(unix)]
    if let Some(f) = protect {
        use std::os::unix::io::AsRawFd;
        let _ = f(sock.as_raw_fd());
    }

    // Try requested EDNS size first; if truncated / FORMERR / dropped, fall back to 512B then no-OPT (0).
    let mut sizes: Vec<u16> = Vec::with_capacity(3);
    if edns_udp_size > 512 {
        sizes.push(edns_udp_size.min(1232));
        sizes.push(512);
        sizes.push(0);
    } else if edns_udp_size > 0 {
        sizes.push(edns_udp_size);
        sizes.push(0);
    } else {
        sizes.push(0);
    }
    let mut last_err = String::from("handshake verify failed");
    for udp_sz in sizes {
        let req_down = if udp_sz == 0 { 512 } else { udp_sz };
        let sid = OsRng.next_u32().max(1);
        let (_sec, cli_pub) = generate_x25519_keypair();
        let mut cli_nonce = [0u8; 8];
        OsRng.fill_bytes(&mut cli_nonce);
        let hello = Hello {
            session_id: sid,
            client_ephem: cli_pub,
            client_nonce: cli_nonce,
            max_down: req_down,
            flags: FLAG_COMPRESS | FLAG_FEC | FLAG_EXT_WINDOW,
        };
        let qid = (OsRng.next_u32() as u16).max(1);
        let pkt = build_query(qid, domain, &hello.encode(), carrier, enc, udp_sz, stealth)
            .map_err(|e| e.to_string())?;
        let exp_qname = extract_query_qname(&pkt);
        let started = Instant::now();
        if let Err(e) = sock.send_to(&pkt, resolver).await {
            last_err = format!("send: {e}");
            continue;
        }
        let mut buf = vec![0u8; 4096];
        let (n, _) = match tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                last_err = format!("recv: {e}");
                continue;
            }
            Err(_) => {
                last_err = "handshake timeout".into();
                continue;
            }
        };
        let rtt_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        match parse_data_response_verified(&buf[..n], qid, exp_qname.as_deref(), enc, false) {
            Ok(raw) => {
                let ack = HelloAck::decode(&raw).map_err(|e| e.to_string())?;
                if ack.session_id != sid {
                    last_err = "sid mismatch".into();
                    continue;
                }
                verify_handshake(
                    &server_pub,
                    &ack.signature,
                    sid,
                    &cli_pub,
                    &ack.server_ephem,
                    &cli_nonce,
                    &ack.server_nonce,
                )
                .map_err(|e| format!("bad server sig: {e}"))?;
                return Ok((rtt_ms, ack.max_down.clamp(512, req_down), udp_sz));
            }
            Err(RespIssue::Truncated) => {
                last_err = "TC=1 truncated".into();
                continue;
            }
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        }
    }
    Err(last_err)
}

fn pick_best_carrier(details: &[CarrierProbeInfo]) -> Option<(String, u32)> {
    let mut candidates: Vec<(&CarrierProbeInfo, usize)> = details
        .iter()
        .filter(|d| d.ok && d.server_tag_ok)
        .map(|d| {
            let rank = Carrier::parse(&d.carrier)
                .and_then(|c| AUTO_CARRIER_ORDER.iter().position(|&x| x == c))
                .unwrap_or(99);
            (d, rank)
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }
    candidates.sort_by_key(|(d, rank)| {
        let tier = if *rank <= 3 { 0usize } else { 1usize };
        (tier, d.rtt_ms, *rank)
    });
    let best = candidates[0].0;
    Some((best.carrier.clone(), best.rtt_ms))
}

#[allow(clippy::too_many_arguments)]
async fn probe_carrier_with_retry(
    sem: Arc<Semaphore>,
    resolver: SocketAddr,
    domain: &str,
    enc: LabelEncoding,
    tag: [u8; 4],
    carrier: Carrier,
    stealth: bool,
    edns_udp_size: u16,
    timeout: Duration,
    retries: usize,
    protect: Option<&ProbeProtectFn>,
    cancel: &AtomicBool,
) -> Result<(u32, u16, u8, bool), String> {
    let mut last_err = String::from("timeout");
    for attempt in 0..=retries {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let Ok(_permit) = sem.acquire().await else {
            return Err("cancelled".into());
        };
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        match probe_single_carrier_protected(
            resolver,
            domain,
            enc,
            tag,
            carrier,
            stealth,
            edns_udp_size,
            timeout,
            protect,
        )
        .await
        {
            Ok(ok) => return Ok(ok),
            Err(e) => {
                last_err = e;
                if attempt < retries {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                }
            }
        }
    }
    Err(last_err)
}

/// Keeps the first 32 candidates verbatim (`system_dns` + active/cached resolvers), then
/// interleave-samples the remainder across subnets so dead top ranges in large `.txt` lists
/// never stall initial discovery.
fn stratify_candidates(candidates: &[SocketAddr]) -> Vec<SocketAddr> {
    if candidates.len() <= 64 {
        return candidates.to_vec();
    }
    let mut out = Vec::with_capacity(candidates.len());
    out.extend_from_slice(&candidates[..32]);
    let rest = &candidates[32..];
    let buckets = 8usize;
    for offset in 0..buckets {
        let mut idx = offset;
        while idx < rest.len() {
            out.push(rest[idx]);
            idx += buckets;
        }
    }
    out
}

/// Fast bounded-concurrency 5-wave resolver discovery engineered for restrictive mobile/ISP networks:
/// 1) Primary fast carrier (`TXT` or forced carrier) with stratified list ordering.
/// 2) Remaining high-capacity carriers (`NULL`, `SVCB`, `HTTPS`) if Wave 1 found none.
/// 3) Firewall-piercing carriers (`AAAA`, `A`, `CNAME`) if Wave 2 found none.
/// 4) Stealth `<=22`-char labels + no-EDNS (`OPT=0`) fallback for strict DPI / legacy middleboxes.
/// 5) RFC 1035 TCP/53 framing fallback if UDP/53 is fully blocked/poisoned by the operator.
#[allow(clippy::too_many_arguments)]
pub async fn discover_live_resolvers(
    candidates: &[SocketAddr],
    domain: &str,
    server_pubkey: &[u8; 32],
    enc: LabelEncoding,
    forced_carrier: Option<Carrier>,
    stealth: bool,
    edns_udp_size: u16,
    target_live: usize,
    per_probe_timeout: Duration,
    protect: Option<ProbeProtectFn>,
    cancel: &AtomicBool,
) -> Vec<DiscoveredResolver> {
    discover_live_resolvers_adaptive(
        candidates,
        domain,
        server_pubkey,
        enc,
        forced_carrier,
        stealth,
        edns_udp_size,
        false,
        false,
        target_live,
        per_probe_timeout,
        protect,
        cancel,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn discover_live_resolvers_adaptive(
    candidates: &[SocketAddr],
    domain: &str,
    server_pubkey: &[u8; 32],
    enc: LabelEncoding,
    forced_carrier: Option<Carrier>,
    stealth: bool,
    edns_udp_size: u16,
    prefer_tcp: bool,
    fast_connect: bool,
    target_live: usize,
    per_probe_timeout: Duration,
    protect: Option<ProbeProtectFn>,
    cancel: &AtomicBool,
) -> Vec<DiscoveredResolver> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let ordered = stratify_candidates(candidates);
    let tag = expected_pubkey_tag(server_pubkey);
    let primary: Vec<Carrier> = match forced_carrier {
        Some(c) => vec![c],
        None => PRIMARY_CARRIERS.to_vec(),
    };
    let fallback: Vec<Carrier> = match forced_carrier {
        Some(_) => Vec::new(),
        None => vec![Carrier::Aaaa, Carrier::A, Carrier::Cname],
    };

    let sem = Arc::new(Semaphore::new(MAX_GLOBAL_INFLIGHT_PROBES));
    let mut found: Vec<DiscoveredResolver> = Vec::new();
    let chunk_size = 32usize;
    let fast_timeout = per_probe_timeout.min(if fast_connect {
        Duration::from_millis(850)
    } else {
        Duration::from_millis(1200)
    });

    let probe_udp_wave = |addrs: Vec<SocketAddr>,
                          wave_carriers: Vec<Carrier>,
                          wave_stealth: bool,
                          wave_edns: u16,
                          timeout: Duration,
                          want: usize,
                          sem: Arc<Semaphore>,
                          domain: String,
                          pk: [u8; 32],
                          prot: Option<ProbeProtectFn>| async move {
        let mut wave_found = Vec::new();
        for chunk in addrs.chunks(chunk_size) {
            if cancel.load(Ordering::Relaxed) || wave_found.len() >= want {
                break;
            }
            let mut set = tokio::task::JoinSet::new();
            for &addr in chunk {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let sem = Arc::clone(&sem);
                let dom = domain.clone();
                let wc = wave_carriers.clone();
                let p = prot.clone();
                set.spawn(async move {
                    let mut best: Option<(Carrier, u32, u16)> = None;
                    for c in wc {
                        let Ok(_perm) = sem.acquire().await else {
                            return None;
                        };
                        if let Ok((rtt, udp, _, true)) = probe_single_carrier_protected(
                            addr,
                            &dom,
                            enc,
                            tag,
                            c,
                            wave_stealth,
                            wave_edns,
                            timeout,
                            p.as_ref(),
                        )
                        .await
                        {
                            best = Some((c, rtt, udp));
                            break;
                        }
                    }
                    let (carrier, _prtt, _udp) = best?;
                    let Ok(_perm) = sem.acquire().await else {
                        return None;
                    };
                    let hs_timeout = if fast_connect {
                        timeout.max(Duration::from_millis(1100))
                    } else {
                        timeout.max(Duration::from_millis(1800))
                    };
                    match verify_handshake_via(
                        addr,
                        &dom,
                        &pk,
                        enc,
                        carrier,
                        wave_stealth,
                        wave_edns,
                        hs_timeout,
                        p.as_ref(),
                    )
                    .await
                    {
                        Ok((hs_rtt, eff_down, edns_used)) => {
                            // Fast-connect skips blocking 3-step QNAME probing; background scan upgrades it right after!
                            let max_qname = if fast_connect {
                                101
                            } else {
                                probe_qname_capacity(
                                    addr,
                                    &dom,
                                    enc,
                                    tag,
                                    carrier,
                                    wave_stealth,
                                    edns_used,
                                    timeout.max(Duration::from_millis(1100)),
                                    p.as_ref(),
                                )
                                .await
                            };
                            Some(DiscoveredResolver {
                                addr,
                                carrier,
                                rtt_ms: hs_rtt.max(10),
                                max_udp_payload: eff_down,
                                max_qname,
                                edns_used,
                                stealth_needed: wave_stealth,
                                use_tcp: false,
                                verified: true,
                            })
                        }
                        Err(_) => None,
                    }
                });
            }
            // Stream results immediately (WhiteDNS-style): never block waiting for the slowest IP!
            let mut grace_deadline: Option<tokio::time::Instant> = None;
            loop {
                if cancel.load(Ordering::Relaxed) || wave_found.len() >= want {
                    set.abort_all();
                    break;
                }
                let next = if let Some(dl) = grace_deadline {
                    match tokio::time::timeout_at(dl, set.join_next()).await {
                        Ok(Some(res)) => Some(res),
                        Ok(None) | Err(_) => {
                            set.abort_all();
                            break;
                        }
                    }
                } else {
                    set.join_next().await
                };
                match next {
                    Some(Ok(Some(res))) => {
                        wave_found.push(res);
                        if fast_connect && grace_deadline.is_none() {
                            grace_deadline =
                                Some(tokio::time::Instant::now() + Duration::from_millis(220));
                        }
                    }
                    Some(_) => {}
                    None => break,
                }
            }
        }
        wave_found
    };

    let probe_tcp_wave = |addrs: Vec<SocketAddr>,
                          wave_carriers: Vec<Carrier>,
                          wave_stealth: bool,
                          timeout: Duration,
                          want: usize,
                          sem: Arc<Semaphore>,
                          domain: String,
                          pk: [u8; 32],
                          prot: Option<ProbeProtectFn>| async move {
        let mut wave_found = Vec::new();
        for chunk in addrs.chunks(16) {
            if cancel.load(Ordering::Relaxed) || wave_found.len() >= want {
                break;
            }
            let mut set = tokio::task::JoinSet::new();
            for &addr in chunk {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let sem = Arc::clone(&sem);
                let dom = domain.clone();
                let wc = wave_carriers.clone();
                let p = prot.clone();
                set.spawn(async move {
                    let mut best_c = None;
                    for c in wc {
                        let Ok(_perm) = sem.acquire().await else {
                            return None;
                        };
                        if let Ok((_rtt, _udp, _, true)) = probe_single_carrier_tcp(
                            addr,
                            &dom,
                            enc,
                            tag,
                            c,
                            wave_stealth,
                            timeout,
                            p.as_ref(),
                        )
                        .await
                        {
                            best_c = Some(c);
                            break;
                        }
                    }
                    let carrier = best_c?;
                    let Ok(_perm) = sem.acquire().await else {
                        return None;
                    };
                    match verify_handshake_tcp_via(
                        addr,
                        &dom,
                        &pk,
                        enc,
                        carrier,
                        wave_stealth,
                        timeout.max(Duration::from_millis(1200)),
                        p.as_ref(),
                    )
                    .await
                    {
                        Ok((hs_rtt, eff_down)) => Some(DiscoveredResolver {
                            addr,
                            carrier,
                            rtt_ms: hs_rtt.max(10),
                            max_udp_payload: eff_down,
                            max_qname: 253,
                            edns_used: 0,
                            stealth_needed: wave_stealth,
                            use_tcp: true,
                            verified: true,
                        }),
                        Err(_) => None,
                    }
                });
            }
            let mut grace_deadline: Option<tokio::time::Instant> = None;
            loop {
                if cancel.load(Ordering::Relaxed) || wave_found.len() >= want {
                    set.abort_all();
                    break;
                }
                let next = if let Some(dl) = grace_deadline {
                    match tokio::time::timeout_at(dl, set.join_next()).await {
                        Ok(Some(res)) => Some(res),
                        Ok(None) | Err(_) => {
                            set.abort_all();
                            break;
                        }
                    }
                } else {
                    set.join_next().await
                };
                match next {
                    Some(Ok(Some(res))) => {
                        wave_found.push(res);
                        if fast_connect && grace_deadline.is_none() {
                            grace_deadline =
                                Some(tokio::time::Instant::now() + Duration::from_millis(250));
                        }
                    }
                    Some(_) => {}
                    None => break,
                }
            }
        }
        wave_found
    };

    if prefer_tcp {
        let tcp_res = probe_tcp_wave(
            ordered.iter().copied().take(64).collect(),
            primary.clone(),
            stealth,
            per_probe_timeout.max(Duration::from_millis(1400)),
            target_live,
            Arc::clone(&sem),
            domain.to_string(),
            *server_pubkey,
            protect.clone(),
        )
        .await;
        found.extend(tcp_res);
    } else {
        // Wave 1: fastest primary carrier (`TXT` or forced carrier).
        let res_a = probe_udp_wave(
            ordered.clone(),
            vec![primary[0]],
            stealth,
            edns_udp_size,
            fast_timeout,
            target_live,
            Arc::clone(&sem),
            domain.to_string(),
            *server_pubkey,
            protect.clone(),
        )
        .await;
        found.extend(res_a);

        // Wave 2: remaining high-capacity carriers (`null`, `svcb`, `https`) when Wave 1 found nothing.
        if found.is_empty() && primary.len() > 1 && !cancel.load(Ordering::Relaxed) {
            let res_b = probe_udp_wave(
                ordered.iter().copied().take(128).collect(),
                primary[1..].to_vec(),
                stealth,
                edns_udp_size,
                fast_timeout,
                target_live,
                Arc::clone(&sem),
                domain.to_string(),
                *server_pubkey,
                protect.clone(),
            )
            .await;
            found.extend(res_b);
        }

        // Wave 3: universal firewall-piercing carriers (`aaaa`, `a`, `cname`).
        if found.is_empty() && !fallback.is_empty() && !cancel.load(Ordering::Relaxed) {
            let res_c = probe_udp_wave(
                ordered.iter().copied().take(96).collect(),
                fallback,
                stealth,
                edns_udp_size,
                per_probe_timeout,
                target_live,
                Arc::clone(&sem),
                domain.to_string(),
                *server_pubkey,
                protect.clone(),
            )
            .await;
            found.extend(res_c);
        }

        // Wave 4: stealth short-label + no-EDNS (`OPT=0`) rescue wave for DPI / legacy ISP DNS.
        if found.is_empty() && !cancel.load(Ordering::Relaxed) {
            let rescue_carriers: Vec<Carrier> = match forced_carrier {
                Some(c) => vec![c],
                None => vec![Carrier::Txt, Carrier::Null, Carrier::Svcb, Carrier::Aaaa, Carrier::A],
            };
            let res_d = probe_udp_wave(
                ordered.iter().copied().take(48).collect(),
                rescue_carriers,
                true,
                0,
                per_probe_timeout.max(Duration::from_millis(1200)),
                target_live.min(4),
                Arc::clone(&sem),
                domain.to_string(),
                *server_pubkey,
                protect.clone(),
            )
            .await;
            found.extend(res_d);
        }

        // Wave 5: automatic TCP/53 framing rescue when operator blocks/hijacks UDP/53 entirely.
        if found.is_empty() && !cancel.load(Ordering::Relaxed) {
            let tcp_carriers: Vec<Carrier> = match forced_carrier {
                Some(c) => vec![c],
                None => vec![Carrier::Txt, Carrier::Null, Carrier::Svcb],
            };
            let res_e = probe_tcp_wave(
                ordered.iter().copied().take(16).collect(),
                tcp_carriers,
                stealth,
                Duration::from_millis(1600),
                target_live.min(4),
                Arc::clone(&sem),
                domain.to_string(),
                *server_pubkey,
                protect,
            )
            .await;
            found.extend(res_e);
        }
    }

    found.sort_by_key(|d| {
        let rank = AUTO_CARRIER_ORDER
            .iter()
            .position(|&x| x == d.carrier)
            .unwrap_or(99);
        let tier = if rank <= 3 { 0usize } else { 1usize };
        (d.use_tcp, tier, d.rtt_ms, rank)
    });
    found
}

pub async fn probe_resolvers(
    uri_str: &str,
    resolver_strs: &[String],
    carriers: &[Carrier],
    timeout: Duration,
    concurrency: usize,
    cancel: Arc<AtomicBool>,
) -> Result<Vec<ResolverProbeResult>, String> {
    probe_resolvers_ex(
        uri_str,
        resolver_strs,
        carriers,
        timeout,
        concurrency,
        cancel,
        None,
        None,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn probe_resolvers_ex(
    uri_str: &str,
    resolver_strs: &[String],
    carriers: &[Carrier],
    timeout: Duration,
    concurrency: usize,
    cancel: Arc<AtomicBool>,
    protect: Option<ProbeProtectFn>,
    progress: Option<Arc<ProbeProgress>>,
    verify_hello: bool,
) -> Result<Vec<ResolverProbeResult>, String> {
    let uri = ClientUri::parse(uri_str).map_err(|e| format!("invalid URI: {e}"))?;
    let domain = uri.domains[0].clone();
    let enc = uri.encoding;
    let stealth = uri.mode.eq_ignore_ascii_case("stealth");
    let tag = expected_pubkey_tag(&uri.pubkey);
    let server_pk = uri.pubkey;
    let carrier_list: Vec<Carrier> = if carriers.is_empty() {
        vec![Carrier::Txt, Carrier::Svcb, Carrier::Null, Carrier::Https]
    } else {
        carriers.to_vec()
    };

    // Deduplicate input list while preserving order.
    let mut cleaned: Vec<String> = Vec::with_capacity(resolver_strs.len());
    let mut seen = std::collections::HashSet::new();
    for raw in resolver_strs {
        let t = raw.trim();
        if !t.is_empty() && seen.insert(t.to_string()) {
            cleaned.push(t.to_string());
        }
    }

    if let Some(p) = &progress {
        p.reset(cleaned.len(), "probing");
    }

    // Bound *total* concurrent DNS sockets globally so 100–5000 IPs never flood Android NAT/FDs!
    let global_inflight = concurrency.clamp(4, MAX_GLOBAL_INFLIGHT_PROBES);
    let sem = Arc::new(Semaphore::new(global_inflight));
    let mut handles = Vec::with_capacity(cleaned.len());

    for trimmed in cleaned {
        let sem = Arc::clone(&sem);
        let cancel = Arc::clone(&cancel);
        let domain = domain.clone();
        let carrier_list = carrier_list.clone();
        let protect = protect.clone();
        let progress = progress.clone();

        handles.push(tokio::spawn(async move {
            if cancel.load(Ordering::Relaxed) {
                if let Some(p) = &progress {
                    p.mark_done(false, false);
                }
                return ResolverProbeResult {
                    resolver: trimmed,
                    reachable: false,
                    server_tag_ok: false,
                    verified: false,
                    best_carrier: None,
                    best_rtt_ms: 0,
                    max_udp_payload: 0,
                    max_qname: 0,
                    supports_compress: false,
                    supports_fec: false,
                    working_carriers: Vec::new(),
                    details: Vec::new(),
                    error: Some("cancelled".into()),
                };
            }
            let addr = match parse_resolver_addr(&trimmed) {
                Ok(a) => a,
                Err(e) => {
                    if let Some(p) = &progress {
                        p.mark_done(false, false);
                    }
                    return ResolverProbeResult {
                        resolver: trimmed,
                        reachable: false,
                        server_tag_ok: false,
                        verified: false,
                        best_carrier: None,
                        best_rtt_ms: 0,
                        max_udp_payload: 0,
                        max_qname: 0,
                        supports_compress: false,
                        supports_fec: false,
                        working_carriers: Vec::new(),
                        details: Vec::new(),
                        error: Some(e),
                    };
                }
            };

            let mut details = Vec::with_capacity(carrier_list.len());
            let mut max_udp = 0u16;
            let mut supports_compress = false;
            let mut supports_fec = false;
            let mut any_tag_ok = false;
            let mut last_err = None;

            for (ci, c) in carrier_list.iter().enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                // Retry only once on the very first carrier to recover transient UDP loss without doubling scan time.
                let retries = if ci == 0 && !any_tag_ok { 1 } else { 0 };
                match probe_carrier_with_retry(
                    Arc::clone(&sem),
                    addr,
                    &domain,
                    enc,
                    tag,
                    *c,
                    stealth,
                    1232,
                    timeout,
                    retries,
                    protect.as_ref(),
                    &cancel,
                )
                .await
                {
                    Ok((rtt_ms, udp, flags, tag_ok)) => {
                        if tag_ok {
                            any_tag_ok = true;
                            max_udp = max_udp.max(udp);
                            supports_compress |= flags & 0x01 != 0;
                            supports_fec |= flags & 0x02 != 0;
                        }
                        details.push(CarrierProbeInfo {
                            carrier: c.as_str().into(),
                            ok: true,
                            rtt_ms,
                            max_udp_payload: udp,
                            server_tag_ok: tag_ok,
                            error: if tag_ok {
                                None
                            } else {
                                Some("pubkey mismatch".into())
                            },
                        });
                    }
                    Err(e) => {
                        last_err = Some(e.clone());
                        details.push(CarrierProbeInfo {
                            carrier: c.as_str().into(),
                            ok: false,
                            rtt_ms: 0,
                            max_udp_payload: 0,
                            server_tag_ok: false,
                            error: Some(e),
                        });
                    }
                }
            }

            let working_carriers: Vec<String> = details
                .iter()
                .filter(|d| d.ok && d.server_tag_ok)
                .map(|d| d.carrier.clone())
                .collect();
            let mut best = pick_best_carrier(&details);
            let reachable = !working_carriers.is_empty();
            let mut verified = false;
            let mut max_qname = 101usize;
            let mut verify_err: Option<String> = None;

            // Stage 2: confirm real Ed25519 HELLO -> HELLO_ACK works end-to-end + measure real QNAME cap!
            if reachable && verify_hello && !cancel.load(Ordering::Relaxed) {
                if let Some((ref bc, _)) = best {
                    if let Some(carrier) = Carrier::parse(bc) {
                        if let Ok(_perm) = sem.acquire().await {
                            match verify_handshake_via(
                                addr,
                                &domain,
                                &server_pk,
                                enc,
                                carrier,
                                stealth,
                                1232,
                                timeout.max(Duration::from_millis(1800)),
                                protect.as_ref(),
                            )
                            .await
                            {
                                Ok((hs_rtt, eff_udp, edns_used)) => {
                                    verified = true;
                                    max_udp = eff_udp;
                                    best = Some((bc.clone(), hs_rtt));
                                    max_qname = probe_qname_capacity(
                                        addr,
                                        &domain,
                                        enc,
                                        tag,
                                        carrier,
                                        stealth,
                                        edns_used,
                                        timeout.max(Duration::from_millis(1200)),
                                        protect.as_ref(),
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    verify_err = Some(format!("handshake failed: {e}"));
                                }
                            }
                        }
                    }
                }
            }

            let error = if verified || (reachable && !verify_hello) {
                None
            } else if reachable {
                verify_err
            } else {
                Some(if details.iter().any(|d| d.ok && !d.server_tag_ok) {
                    "server pubkey tag mismatch".into()
                } else {
                    last_err.unwrap_or_else(|| "no working carrier".into())
                })
            };

            if let Some(p) = &progress {
                p.mark_done(reachable, verified);
            }

            ResolverProbeResult {
                resolver: addr.to_string(),
                reachable,
                server_tag_ok: any_tag_ok,
                verified,
                best_carrier: best.as_ref().map(|(c, _)| c.clone()),
                best_rtt_ms: best.as_ref().map(|(_, r)| *r).unwrap_or(0),
                max_udp_payload: max_udp,
                max_qname: if verified { max_qname } else { 0 },
                supports_compress,
                supports_fec,
                working_carriers,
                details,
                error,
            }
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.await {
            results.push(r);
        }
    }
    if let Some(p) = &progress {
        p.finish();
    }

    results.sort_by_key(|r| {
        (
            !r.verified,
            !r.reachable,
            std::cmp::Reverse(r.working_carriers.len()),
            if r.reachable { r.best_rtt_ms } else { u32::MAX },
        )
    });
    Ok(results)
}

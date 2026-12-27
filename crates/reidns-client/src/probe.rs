use crate::config::parse_resolver_addr;
use rand_core::{OsRng, RngCore};
use reidns_proto::codec::LabelEncoding;
use reidns_proto::config::ClientUri;
use reidns_proto::crypto::{
    generate_x25519_keypair, parse_server_pubkey, verify_handshake,
};
use reidns_proto::frame::{pack_meta, unpack_meta, Hello, HelloAck, FLAG_COMPRESS, FLAG_FEC, PKT_PROBE};
use reidns_proto::wire::{build_query, parse_data_response_detailed, Carrier, RespIssue};
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

pub type ProbeProtectFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

/// Preferred order when auto-selecting a carrier from probe results.
/// Balances raw payload capacity, resolver compatibility, and stealth flexibility.
pub const AUTO_CARRIER_ORDER: &[Carrier] = &[
    Carrier::Txt,
    Carrier::Svcb,
    Carrier::Null,
    Carrier::Https,
    Carrier::Aaaa,
    Carrier::A,
    Carrier::Cname,
];

const PRIMARY_CARRIERS: &[Carrier] = &[Carrier::Txt, Carrier::Svcb, Carrier::Null, Carrier::Https];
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

    let raw = parse_data_response_detailed(&buf[..n], qid, enc).map_err(|e| e.to_string())?;
    if raw.len() < 8 {
        return Err("short probe reply".into());
    }
    let pt = unpack_meta(raw[0]).map_err(|e| e.to_string())?;
    if pt != PKT_PROBE {
        return Err("unexpected probe reply type".into());
    }
    let max_udp = u16::from_be_bytes([raw[1], raw[2]]);
    let flags = raw[3];
    let tag_ok = raw[4..8] == expected_tag;
    Ok((rtt_ms, max_udp, flags, tag_ok))
}

/// Verifies a resolver can carry a full encrypted `HELLO` -> signed `HELLO_ACK` exchange
/// (filters out resolvers that pass tiny 5-byte probes but drop real handshake payloads).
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
) -> Result<(u32, u16), String> {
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

    // Try requested EDNS size first; if truncated (TC=1), fall back to 512B once.
    let sizes: &[u16] = if edns_udp_size > 512 {
        &[edns_udp_size.min(1232), 512]
    } else {
        &[512]
    };
    let mut last_err = String::from("handshake verify failed");
    for &udp_sz in sizes {
        let sid = OsRng.next_u32().max(1);
        let (_sec, cli_pub) = generate_x25519_keypair();
        let mut cli_nonce = [0u8; 8];
        OsRng.fill_bytes(&mut cli_nonce);
        let hello = Hello {
            session_id: sid,
            client_ephem: cli_pub,
            client_nonce: cli_nonce,
            max_down: udp_sz,
            flags: FLAG_COMPRESS | FLAG_FEC,
        };
        let qid = (OsRng.next_u32() as u16).max(1);
        let pkt = build_query(qid, domain, &hello.encode(), carrier, enc, udp_sz, stealth)
            .map_err(|e| e.to_string())?;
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
        match parse_data_response_detailed(&buf[..n], qid, enc) {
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
                return Ok((rtt_ms, ack.max_down.clamp(512, udp_sz)));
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

/// Fast bounded-concurrency resolver discovery used by the tunnel engine on connect and total
/// failover. Scans in chunks and stops early once `target_live` handshake-verified resolvers are
/// found so even a 5,000-line file connects in seconds without flooding mobile NAT.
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
    if candidates.is_empty() {
        return Vec::new();
    }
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
    let fast_timeout = per_probe_timeout.min(Duration::from_millis(850));

    // Helper closure-style wave: probes a list of carriers across `addrs` with bounded concurrency,
    // verifies any responsive IP with a real Ed25519 HELLO handshake, and stops once `target_live` reached.
    let probe_wave = |addrs: Vec<SocketAddr>,
                      wave_carriers: Vec<Carrier>,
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
            let mut handles = Vec::with_capacity(chunk.len());
            for &addr in chunk {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let sem = Arc::clone(&sem);
                let dom = domain.clone();
                let wc = wave_carriers.clone();
                let p = prot.clone();
                handles.push(tokio::spawn(async move {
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
                            stealth,
                            edns_udp_size,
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
                    match verify_handshake_via(
                        addr,
                        &dom,
                        &pk,
                        enc,
                        carrier,
                        stealth,
                        edns_udp_size,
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
                            verified: true,
                        }),
                        Err(_) => None,
                    }
                }));
            }
            for h in handles {
                if let Ok(Some(res)) = h.await {
                    wave_found.push(res);
                }
            }
        }
        wave_found
    };

    // Wave A: fastest primary carrier first (typically finds live TXT/forced resolvers in ~1–3s!).
    let wave_a: Vec<Carrier> = vec![primary[0]];
    let res_a = probe_wave(
        candidates.to_vec(),
        wave_a,
        fast_timeout,
        target_live,
        Arc::clone(&sem),
        domain.to_string(),
        *server_pubkey,
        protect.clone(),
    )
    .await;
    found.extend(res_a);

    // Wave B: try remaining high-capacity carriers (svcb, null, https) only if Wave A found ZERO
    // handshake-verified live resolvers — avoids stalling connect for 20s hunting extra backups.
    if found.is_empty() && primary.len() > 1 && !cancel.load(Ordering::Relaxed) {
        let rem: Vec<SocketAddr> = candidates
            .iter()
            .copied()
            .filter(|a| !found.iter().any(|f| f.addr == *a))
            .collect();
        let res_b = probe_wave(
            rem,
            primary[1..].to_vec(),
            fast_timeout,
            target_live - found.len(),
            Arc::clone(&sem),
            domain.to_string(),
            *server_pubkey,
            protect.clone(),
        )
        .await;
        found.extend(res_b);
    }

    // Wave C: narrow fallback carriers (aaaa, a, cname) only if ZERO primary resolvers worked.
    if found.is_empty() && !fallback.is_empty() && !cancel.load(Ordering::Relaxed) {
        let res_c = probe_wave(
            candidates.to_vec(),
            fallback,
            per_probe_timeout,
            target_live,
            Arc::clone(&sem),
            domain.to_string(),
            *server_pubkey,
            protect,
        )
        .await;
        found.extend(res_c);
    }

    found.sort_by_key(|d| {
        let rank = AUTO_CARRIER_ORDER
            .iter()
            .position(|&x| x == d.carrier)
            .unwrap_or(99);
        let tier = if rank <= 3 { 0usize } else { 1usize };
        (tier, d.rtt_ms, rank)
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
            let mut verify_err: Option<String> = None;

            // Stage 2: confirm real Ed25519 HELLO -> HELLO_ACK works end-to-end!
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
                                timeout.max(Duration::from_millis(1400)),
                                protect.as_ref(),
                            )
                            .await
                            {
                                Ok((hs_rtt, eff_udp)) => {
                                    verified = true;
                                    max_udp = eff_udp;
                                    best = Some((bc.clone(), hs_rtt));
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

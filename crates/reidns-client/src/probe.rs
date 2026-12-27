use crate::config::parse_resolver_addr;
use rand_core::{OsRng, RngCore};
use reidns_proto::codec::LabelEncoding;
use reidns_proto::config::ClientUri;
use reidns_proto::frame::{pack_meta, unpack_meta, PKT_PROBE};
use reidns_proto::wire::{build_query, parse_data_response_detailed, Carrier};
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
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

#[derive(Debug, Clone, Serialize)]
pub struct CarrierProbeInfo {
    pub carrier: String,
    pub ok: bool,
    pub rtt_ms: u32,
    pub max_udp_payload: u16,
    pub server_tag_ok: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolverProbeResult {
    pub resolver: String,
    pub reachable: bool,
    pub server_tag_ok: bool,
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

pub async fn probe_resolvers(
    uri_str: &str,
    resolver_strs: &[String],
    carriers: &[Carrier],
    timeout: Duration,
    concurrency: usize,
    cancel: Arc<AtomicBool>,
) -> Result<Vec<ResolverProbeResult>, String> {
    let uri = ClientUri::parse(uri_str).map_err(|e| format!("invalid URI: {e}"))?;
    let domain = uri.domains[0].clone();
    let enc = uri.encoding;
    let stealth = uri.mode.eq_ignore_ascii_case("stealth");
    let tag = expected_pubkey_tag(&uri.pubkey);
    let carrier_list: Vec<Carrier> = if carriers.is_empty() {
        vec![Carrier::Txt, Carrier::Svcb, Carrier::Null, Carrier::Https]
    } else {
        carriers.to_vec()
    };

    let sem = Arc::new(Semaphore::new(concurrency.clamp(1, 64)));
    let mut handles = Vec::with_capacity(resolver_strs.len());

    for raw in resolver_strs {
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        let sem = Arc::clone(&sem);
        let cancel = Arc::clone(&cancel);
        let domain = domain.clone();
        let carrier_list = carrier_list.clone();

        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return ResolverProbeResult {
                    resolver: trimmed,
                    reachable: false,
                    server_tag_ok: false,
                    best_carrier: None,
                    best_rtt_ms: 0,
                    max_udp_payload: 0,
                    supports_compress: false,
                    supports_fec: false,
                    working_carriers: Vec::new(),
                    details: Vec::new(),
                    error: Some("cancelled".into()),
                };
            };
            if cancel.load(Ordering::Relaxed) {
                return ResolverProbeResult {
                    resolver: trimmed,
                    reachable: false,
                    server_tag_ok: false,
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
                    return ResolverProbeResult {
                        resolver: trimmed,
                        reachable: false,
                        server_tag_ok: false,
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

            // Probe all carriers for this resolver concurrently so scans complete 4x-7x faster.
            let mut chs = Vec::with_capacity(carrier_list.len());
            for c in carrier_list {
                let d = domain.clone();
                let cancel_c = Arc::clone(&cancel);
                chs.push(tokio::spawn(async move {
                    if cancel_c.load(Ordering::Relaxed) {
                        return (c, Err("cancelled".to_string()));
                    }
                    let r =
                        probe_single_carrier(addr, &d, enc, tag, c, stealth, 1232, timeout).await;
                    (c, r)
                }));
            }

            let mut details = Vec::with_capacity(chs.len());
            let mut max_udp = 0u16;
            let mut supports_compress = false;
            let mut supports_fec = false;
            let mut any_tag_ok = false;
            let mut last_err = None;

            for ch in chs {
                let Ok((c, res)) = ch.await else {
                    continue;
                };
                match res {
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
                        });
                    }
                    Err(e) => {
                        last_err = Some(e);
                        details.push(CarrierProbeInfo {
                            carrier: c.as_str().into(),
                            ok: false,
                            rtt_ms: 0,
                            max_udp_payload: 0,
                            server_tag_ok: false,
                        });
                    }
                }
            }

            let working_carriers: Vec<String> = details
                .iter()
                .filter(|d| d.ok && d.server_tag_ok)
                .map(|d| d.carrier.clone())
                .collect();
            let best = pick_best_carrier(&details);
            let reachable = !working_carriers.is_empty();
            let error = if reachable {
                None
            } else {
                Some(if details.iter().any(|d| d.ok && !d.server_tag_ok) {
                    "server pubkey tag mismatch".into()
                } else {
                    last_err.unwrap_or_else(|| "no working carrier".into())
                })
            };

            ResolverProbeResult {
                resolver: addr.to_string(),
                reachable,
                server_tag_ok: any_tag_ok,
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

    results.sort_by_key(|r| {
        (
            !r.reachable,
            std::cmp::Reverse(r.working_carriers.len()),
            if r.reachable { r.best_rtt_ms } else { u32::MAX },
        )
    });
    Ok(results)
}

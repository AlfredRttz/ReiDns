use crate::config::ServerConfig;
use crate::session::{ClientPktOutcome, ServerStats, Session};
use ed25519_dalek::SigningKey;
use reidns_proto::codec::LabelEncoding;
use reidns_proto::frame::{pack_meta, unpack_meta, Hello, PKT_CLOSE, PKT_DATA, PKT_HELLO, PKT_PROBE};
use reidns_proto::wire::{
    build_benign_response, build_data_response, build_data_response_indexed, build_error_response,
    parse_query, strip_zone, Carrier, RCODE_FORMERR, RCODE_REFUSED,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{RwLock, Semaphore};

pub struct ServerState {
    pub cfg: Arc<ServerConfig>,
    pub identity: SigningKey,
    pub sessions: RwLock<HashMap<u32, Arc<Session>>>,
    pub stats: Arc<ServerStats>,
}

impl ServerState {
    pub fn new(cfg: ServerConfig, identity: SigningKey) -> Arc<Self> {
        Arc::new(Self {
            cfg: Arc::new(cfg),
            identity,
            sessions: RwLock::new(HashMap::new()),
            stats: Arc::new(ServerStats::default()),
        })
    }

    fn match_zone<'a>(&self, qname: &'a str) -> Option<(&'a str, &str)> {
        for dom in &self.cfg.domains {
            if let Some(sub) = strip_zone(qname, dom) {
                return Some((sub, dom.as_str()));
            }
        }
        None
    }

    fn decode_upstream(&self, sub: &str) -> Option<(Vec<u8>, LabelEncoding)> {
        let primary = self.cfg.label_encoding();
        if let Ok(b) = primary.decode(sub) {
            return Some((b, primary));
        }
        let alt = match primary {
            LabelEncoding::Base36 => LabelEncoding::Base32,
            LabelEncoding::Base32 => LabelEncoding::Base36,
        };
        alt.decode(sub).ok().map(|b| (b, alt))
    }

    pub async fn handle_dns_packet(
        self: &Arc<Self>,
        raw: &[u8],
        max_reply_override: Option<usize>,
    ) -> Option<Vec<u8>> {
        self.stats.queries.fetch_add(1, Ordering::Relaxed);
        let query = match parse_query(raw) {
            Ok(q) => q,
            Err(_) => {
                self.stats.dropped_bad.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };

        let Some((sub, zone)) = self.match_zone(&query.qname) else {
            return Some(build_error_response(&query, RCODE_REFUSED));
        };

        // Apex and ns1.<zone> return realistic benign DNS answers.
        if sub.is_empty() || sub.eq_ignore_ascii_case("ns1") {
            self.stats.benign_replies.fetch_add(1, Ordering::Relaxed);
            return Some(build_benign_response(
                &query,
                zone,
                self.cfg.public_ipv4,
                self.cfg.public_ipv6,
            ));
        }

        let Some((payload, enc)) = self.decode_upstream(sub) else {
            self.stats.dropped_bad.fetch_add(1, Ordering::Relaxed);
            return Some(build_error_response(&query, RCODE_FORMERR));
        };
        if payload.is_empty() {
            return Some(build_error_response(&query, RCODE_FORMERR));
        }

        let carrier = Carrier::from_qtype(query.qtype).unwrap_or(Carrier::Txt);
        let pkt_type = match unpack_meta(payload[0]) {
            Ok(t) => t,
            Err(_) => {
                self.stats.dropped_bad.fetch_add(1, Ordering::Relaxed);
                return Some(build_error_response(&query, RCODE_FORMERR));
            }
        };

        let qname_wire_len = query.qname_wire_end - 12;
        let max_dns_msg = match max_reply_override {
            Some(m) => m,
            None => {
                let cli = if query.has_edns {
                    query.client_udp_size as usize
                } else {
                    512
                };
                cli.min(self.cfg.max_udp_payload as usize)
            }
        };
        let max_carrier = carrier.max_response_payload(max_dns_msg, qname_wire_len, enc);
        if max_carrier == 0 {
            return Some(build_error_response(&query, RCODE_FORMERR));
        }

        self.stats.tunnel_pkts.fetch_add(1, Ordering::Relaxed);
        match pkt_type {
            PKT_PROBE => {
                // Non-amplifying tiny capability reply: no unauthenticated reflection possible.
                let mut reply = Vec::with_capacity(8);
                reply.push(payload[0]);
                reply.extend_from_slice(&(self.cfg.max_udp_payload).to_be_bytes());
                let mut flags = 0u8;
                if self.cfg.enable_compression {
                    flags |= 0x01;
                }
                if self.cfg.enable_fec {
                    flags |= 0x02;
                }
                reply.push(flags);
                let tag = blake3::hash(self.identity.verifying_key().as_bytes());
                reply.extend_from_slice(&tag.as_bytes()[..4]);
                build_data_response(&query, carrier, &reply, enc, self.cfg.max_udp_payload).ok()
            }
            PKT_HELLO => {
                let hello = match Hello::decode(&payload) {
                    Ok(h) => h,
                    Err(_) => {
                        self.stats.dropped_bad.fetch_add(1, Ordering::Relaxed);
                        return Some(build_error_response(&query, RCODE_FORMERR));
                    }
                };
                // Idempotent retry if HELLO_ACK was dropped; refuse collisions so live sessions cannot be hijacked.
                if let Some(existing) = self.sessions.read().await.get(&hello.session_id).cloned() {
                    if let Some(ack) = existing.match_hello_retry(&payload).await {
                        let wire = ack.encode();
                        return build_data_response(
                            &query,
                            carrier,
                            &wire,
                            enc,
                            self.cfg.max_udp_payload,
                        )
                        .ok();
                    }
                    return Some(build_error_response(&query, RCODE_REFUSED));
                }
                let sess_count = self.sessions.read().await.len();
                if sess_count >= self.cfg.max_sessions {
                    // Evict stale probe-only (never sent DATA) sessions before refusing real users.
                    let snapshot: Vec<(u32, Arc<Session>)> = self
                        .sessions
                        .read()
                        .await
                        .iter()
                        .map(|(&id, s)| (id, Arc::clone(s)))
                        .collect();
                    let mut evicted = Vec::new();
                    for (id, s) in snapshot {
                        if s.is_probe_stale().await {
                            s.shutdown().await;
                            evicted.push(id);
                            if evicted.len() >= 32 {
                                break;
                            }
                        }
                    }
                    if !evicted.is_empty() {
                        let mut w = self.sessions.write().await;
                        for id in evicted {
                            w.remove(&id);
                        }
                    }
                    if self.sessions.read().await.len() >= self.cfg.max_sessions {
                        return Some(build_error_response(&query, RCODE_REFUSED));
                    }
                }
                let Some(sess) = Session::new(
                    &hello,
                    &payload,
                    &self.identity,
                    Arc::clone(&self.cfg),
                    Arc::clone(&self.stats),
                ) else {
                    self.stats.dropped_bad.fetch_add(1, Ordering::Relaxed);
                    return Some(build_error_response(&query, RCODE_FORMERR));
                };
                let ack = sess.hello_ack().await;
                self.sessions.write().await.insert(hello.session_id, sess);
                let wire = ack.encode();
                build_data_response(&query, carrier, &wire, enc, self.cfg.max_udp_payload).ok()
            }
            PKT_DATA | PKT_CLOSE => {
                if payload.len() < 5 {
                    self.stats.dropped_bad.fetch_add(1, Ordering::Relaxed);
                    return Some(build_error_response(&query, RCODE_FORMERR));
                }
                let sid = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
                let Some(sess) = self.sessions.read().await.get(&sid).cloned() else {
                    return Some(build_error_response(&query, RCODE_REFUSED));
                };
                let indexed = sess.uses_ext_window();
                let eff_max_carrier =
                    carrier.max_response_payload_indexed(max_dns_msg, qname_wire_len, enc, indexed);
                if eff_max_carrier == 0 {
                    return Some(build_error_response(&query, RCODE_FORMERR));
                }
                let outcome = match sess.handle_client_packet(&payload).await {
                    Ok(o) => o,
                    Err(()) => {
                        self.stats.dropped_bad.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }
                };
                if pkt_type == PKT_CLOSE {
                    self.sessions.write().await.remove(&sid);
                    // Reply with tiny NOERROR so recursive resolvers never retry CLOSE or mark NS lame.
                    return build_data_response(
                        &query,
                        carrier,
                        &[pack_meta(PKT_CLOSE)],
                        enc,
                        self.cfg.max_udp_payload,
                    )
                    .ok();
                }
                match outcome {
                    ClientPktOutcome::CachedReply(resp_payload) => build_data_response_indexed(
                        &query,
                        carrier,
                        &resp_payload,
                        enc,
                        self.cfg.max_udp_payload,
                        indexed,
                    )
                    .ok(),
                    ClientPktOutcome::Processed {
                        had_work,
                        seq,
                        pkt_hash,
                    } => {
                        let hold = if had_work {
                            Duration::ZERO
                        } else {
                            Duration::from_millis(self.cfg.poll_hold_ms)
                        };
                        let resp_payload = sess.build_response_packet(eff_max_carrier, hold).await?;
                        sess.cache_response(seq, pkt_hash, resp_payload.clone()).await;
                        build_data_response_indexed(
                            &query,
                            carrier,
                            &resp_payload,
                            enc,
                            self.cfg.max_udp_payload,
                            indexed,
                        )
                        .ok()
                    }
                }
            }
            _ => Some(build_error_response(&query, RCODE_FORMERR)),
        }
    }
}

fn bind_udp_socket(addr: SocketAddr, reuse_port: bool) -> std::io::Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        let _ = sock.set_reuse_port(true);
    }
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    let _ = sock.set_recv_buffer_size(8 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(8 * 1024 * 1024);
    sock.bind(&addr.into())?;
    let std_sock: StdUdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

async fn run_udp_worker(state: Arc<ServerState>, sock: Arc<UdpSocket>) {
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let pkt = buf[..n].to_vec();
        let st = Arc::clone(&state);
        let sk = Arc::clone(&sock);
        tokio::spawn(async move {
            if let Some(reply) = st.handle_dns_packet(&pkt, None).await {
                let _ = sk.send_to(&reply, peer).await;
            }
        });
    }
}

async fn handle_tcp_dns_conn(state: Arc<ServerState>, stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    let (mut rd, wr) = stream.into_split();
    let wr = Arc::new(tokio::sync::Mutex::new(wr));
    let conn_sem = Arc::new(Semaphore::new(64));
    loop {
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(Duration::from_secs(30), rd.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if qlen < 12 || qlen > 4096 {
            break;
        }
        let mut qbuf = vec![0u8; qlen];
        if rd.read_exact(&mut qbuf).await.is_err() {
            break;
        }
        let Ok(permit) = Arc::clone(&conn_sem).acquire_owned().await else {
            break;
        };
        // RFC 7766 out-of-order pipelining: spawn per query so parked empty polls never block data!
        let st = Arc::clone(&state);
        let wr_c = Arc::clone(&wr);
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(reply) = st.handle_dns_packet(&qbuf, Some(8192)).await {
                if reply.len() <= u16::MAX as usize {
                    let rlen = (reply.len() as u16).to_be_bytes();
                    let mut out = Vec::with_capacity(2 + reply.len());
                    out.extend_from_slice(&rlen);
                    out.extend_from_slice(&reply);
                    let mut guard = wr_c.lock().await;
                    let _ = guard.write_all(&out).await;
                }
            }
        });
    }
}

pub async fn run_server(state: Arc<ServerState>) -> Result<(), String> {
    let workers = if state.cfg.workers == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(1, 16)
    } else {
        state.cfg.workers.clamp(1, 32)
    };

    let mut handles = Vec::new();
    for listen_str in &state.cfg.listen {
        let addr: SocketAddr = listen_str
            .parse()
            .map_err(|e| format!("invalid listen addr {listen_str}: {e}"))?;
        let reuse = workers > 1;
        for w in 0..workers {
            match bind_udp_socket(addr, reuse) {
                Ok(sock) => {
                    let s = Arc::new(sock);
                    handles.push(tokio::spawn(run_udp_worker(Arc::clone(&state), s)));
                }
                Err(e) if w > 0 => {
                    eprintln!("[reidns] SO_REUSEPORT extra socket {w} skipped on {addr}: {e}");
                    break;
                }
                Err(e) => return Err(format!("bind UDP {addr}: {e}")),
            }
        }

        if state.cfg.enable_tcp {
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|e| format!("bind TCP {addr}: {e}"))?;
            let st = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        continue;
                    };
                    let s = Arc::clone(&st);
                    tokio::spawn(handle_tcp_dns_conn(s, stream));
                }
            }));
        }
    }

    // Idle session reaper.
    let gc_state = Arc::clone(&state);
    let idle_dur = Duration::from_secs(state.cfg.session_idle_secs.max(15));
    handles.push(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tick.tick().await;
            let snapshot: Vec<(u32, Arc<Session>)> = gc_state
                .sessions
                .read()
                .await
                .iter()
                .map(|(&id, s)| (id, Arc::clone(s)))
                .collect();
            let mut expired = Vec::new();
            for (id, s) in snapshot {
                if s.is_idle(idle_dur).await {
                    s.shutdown().await;
                    expired.push(id);
                }
            }
            if !expired.is_empty() {
                let mut w = gc_state.sessions.write().await;
                for id in expired {
                    w.remove(&id);
                }
            }
        }
    }));

    // Periodic stats logger.
    if state.cfg.stats_interval_secs > 0 {
        let st = Arc::clone(&state);
        let interval = Duration::from_secs(state.cfg.stats_interval_secs);
        handles.push(tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            tick.tick().await;
            loop {
                tick.tick().await;
                let sessions = st.sessions.read().await.len();
                let s = &st.stats;
                eprintln!(
                    "[reidns] stats sessions={sessions} streams={} q={} tunnel={} tx={}B rx={}B fec_rec={} benign={} bad={}",
                    s.active_streams.load(Ordering::Relaxed),
                    s.queries.load(Ordering::Relaxed),
                    s.tunnel_pkts.load(Ordering::Relaxed),
                    s.tx_bytes.load(Ordering::Relaxed),
                    s.rx_bytes.load(Ordering::Relaxed),
                    s.fec_recovered.load(Ordering::Relaxed),
                    s.benign_replies.load(Ordering::Relaxed),
                    s.dropped_bad.load(Ordering::Relaxed),
                );
            }
        }));
    }

    eprintln!(
        "[reidns-server] listening on {:?} (workers={workers}, tcp={}, domains={:?}, enc={}, fec={}, lz4={})",
        state.cfg.listen,
        state.cfg.enable_tcp,
        state.cfg.domains,
        state.cfg.encoding,
        state.cfg.enable_fec,
        state.cfg.enable_compression,
    );

    let _ = tokio::signal::ctrl_c().await;
    eprintln!("[reidns-server] shutting down...");
    for h in handles {
        h.abort();
    }
    Ok(())
}

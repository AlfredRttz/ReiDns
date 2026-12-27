use crate::config::ResolvedProfile;
use crate::logs::LogBuffer;
use crate::probe::{probe_single_carrier, AUTO_CARRIER_ORDER};
use rand_core::{OsRng, RngCore};
use reidns_proto::arq::{RecvTracker, SendTracker, StreamReassembler};
use reidns_proto::codec::max_upstream_payload;
use reidns_proto::crypto::{
    aead_open, aead_seal, derive_session_keys, generate_x25519_keypair, parse_server_pubkey,
    verify_handshake, ReplayWindow, SessionKeys, AEAD_TAG_LEN,
};
use reidns_proto::fec::FecDecoder;
use reidns_proto::frame::{
    decode_subframes, encode_data_header, encode_subframes, parse_data_header, DataPlaintext,
    Hello, HelloAck, SubFrame, TargetAddr, FLAG_COMPRESS, FLAG_FEC, INNER_HDR_LEN,
    OUTER_DATA_HDR_LEN, PKT_CLOSE, PKT_DATA,
};
use reidns_proto::wire::{build_query, parse_data_response, Carrier};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify};

pub type ProtectSocketFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

const MAX_RWND_PKTS: u16 = 48;
const STREAM_CHAN_CAP: usize = 64;
const MAX_ACTIVE_STREAMS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    Idle,
    Probing,
    Handshaking,
    Connected,
    Reconnecting,
    Error,
    Stopped,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySnapshot {
    pub state: EngineState,
    pub connected_since_ms: u64,
    pub active_resolver: String,
    pub active_carrier: String,
    pub active_domain: String,
    pub healthy_resolvers: usize,
    pub total_resolvers: usize,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub rtt_ms: u32,
    pub rto_ms: u32,
    pub loss_pct: f32,
    pub queries_sent: u64,
    pub responses_ok: u64,
    pub retransmits: u64,
    pub fec_recovered: u64,
    pub active_streams: u64,
    pub total_streams: u64,
    pub reconnects: u64,
    pub last_error: String,
}

struct RateTracker {
    last_at: Instant,
    last_tx: u64,
    last_rx: u64,
    tx_bps: u64,
    rx_bps: u64,
}

impl Default for RateTracker {
    fn default() -> Self {
        Self {
            last_at: Instant::now(),
            last_tx: 0,
            last_rx: 0,
            tx_bps: 0,
            rx_bps: 0,
        }
    }
}

struct StatusInner {
    state: EngineState,
    connected_since_ms: u64,
    active_resolver: String,
    active_carrier: String,
    active_domain: String,
    healthy_resolvers: usize,
    total_resolvers: usize,
    rtt_ms: u32,
    rto_ms: u32,
    loss_pct: f32,
    last_error: String,
    rate: RateTracker,
}

pub struct TunnelStats {
    inner: Mutex<StatusInner>,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub queries_sent: AtomicU64,
    pub responses_ok: AtomicU64,
    pub retransmits: AtomicU64,
    pub fec_recovered: AtomicU64,
    pub active_streams: AtomicU64,
    pub total_streams: AtomicU64,
    pub reconnects: AtomicU64,
}

impl TunnelStats {
    pub fn new(total_resolvers: usize) -> Self {
        Self {
            inner: Mutex::new(StatusInner {
                state: EngineState::Idle,
                connected_since_ms: 0,
                active_resolver: String::new(),
                active_carrier: String::new(),
                active_domain: String::new(),
                healthy_resolvers: total_resolvers,
                total_resolvers,
                rtt_ms: 0,
                rto_ms: 0,
                loss_pct: 0.0,
                last_error: String::new(),
                rate: RateTracker::default(),
            }),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            queries_sent: AtomicU64::new(0),
            responses_ok: AtomicU64::new(0),
            retransmits: AtomicU64::new(0),
            fec_recovered: AtomicU64::new(0),
            active_streams: AtomicU64::new(0),
            total_streams: AtomicU64::new(0),
            reconnects: AtomicU64::new(0),
        }
    }

    pub fn set_state(&self, state: EngineState) {
        if let Ok(mut g) = self.inner.lock() {
            g.state = state;
            if state == EngineState::Connected && g.connected_since_ms == 0 {
                g.connected_since_ms = now_unix_ms();
            } else if matches!(
                state,
                EngineState::Idle | EngineState::Stopped | EngineState::Error
            ) {
                g.connected_since_ms = 0;
            }
        }
    }

    pub fn set_error(&self, msg: impl Into<String>) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_error = msg.into();
        }
    }

    fn set_active_link(
        &self,
        resolver: String,
        carrier: Carrier,
        domain: String,
        healthy: usize,
    ) {
        if let Ok(mut g) = self.inner.lock() {
            g.active_resolver = resolver;
            g.active_carrier = carrier.as_str().to_ascii_uppercase();
            g.active_domain = domain;
            g.healthy_resolvers = healthy;
        }
    }

    fn update_metrics(&self, rtt_ms: u32, rto_ms: u32, loss_pct: f32, healthy: usize) {
        if let Ok(mut g) = self.inner.lock() {
            g.rtt_ms = rtt_ms;
            g.rto_ms = rto_ms;
            g.loss_pct = loss_pct;
            g.healthy_resolvers = healthy;
        }
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let tx = self.tx_bytes.load(Ordering::Relaxed);
        let rx = self.rx_bytes.load(Ordering::Relaxed);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let elapsed = g.rate.last_at.elapsed().as_secs_f64();
        if elapsed >= 0.25 {
            let dtx = tx.saturating_sub(g.rate.last_tx);
            let drx = rx.saturating_sub(g.rate.last_rx);
            g.rate.tx_bps = (dtx as f64 / elapsed) as u64;
            g.rate.rx_bps = (drx as f64 / elapsed) as u64;
            g.rate.last_tx = tx;
            g.rate.last_rx = rx;
            g.rate.last_at = Instant::now();
        }
        TelemetrySnapshot {
            state: g.state,
            connected_since_ms: g.connected_since_ms,
            active_resolver: g.active_resolver.clone(),
            active_carrier: g.active_carrier.clone(),
            active_domain: g.active_domain.clone(),
            healthy_resolvers: g.healthy_resolvers,
            total_resolvers: g.total_resolvers,
            tx_bytes: tx,
            rx_bytes: rx,
            tx_bps: if g.state == EngineState::Connected {
                g.rate.tx_bps
            } else {
                0
            },
            rx_bps: if g.state == EngineState::Connected {
                g.rate.rx_bps
            } else {
                0
            },
            rtt_ms: g.rtt_ms,
            rto_ms: g.rto_ms,
            loss_pct: g.loss_pct,
            queries_sent: self.queries_sent.load(Ordering::Relaxed),
            responses_ok: self.responses_ok.load(Ordering::Relaxed),
            retransmits: self.retransmits.load(Ordering::Relaxed),
            fec_recovered: self.fec_recovered.load(Ordering::Relaxed),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            total_streams: self.total_streams.load(Ordering::Relaxed),
            reconnects: self.reconnects.load(Ordering::Relaxed),
            last_error: g.last_error.clone(),
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug)]
enum StreamCmd {
    Open {
        stream_id: u16,
        addr: TargetAddr,
        port: u16,
        down_tx: mpsc::Sender<Vec<u8>>,
    },
    Data {
        stream_id: u16,
        data: Vec<u8>,
    },
    Fin {
        stream_id: u16,
    },
    Rst {
        stream_id: u16,
    },
}

/// Handle for a single multiplexed bidirectional TCP stream over the encrypted DNS tunnel.
pub struct StreamHandle {
    pub stream_id: u16,
    cmd_tx: mpsc::Sender<StreamCmd>,
    down_rx: mpsc::Receiver<Vec<u8>>,
    tx_notify: Arc<Notify>,
    stats: Arc<TunnelStats>,
    closed: bool,
    fin_sent: bool,
    read_buf: VecDeque<u8>,
}

impl StreamHandle {
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        if self.closed || self.fin_sent {
            return Err("stream closed".into());
        }
        // Chunk writes so a large caller buffer never stalls the command channel.
        for chunk in data.chunks(16 * 1024) {
            self.cmd_tx
                .send(StreamCmd::Data {
                    stream_id: self.stream_id,
                    data: chunk.to_vec(),
                })
                .await
                .map_err(|_| "tunnel closed".to_string())?;
            self.stats
                .tx_bytes
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            self.tx_notify.notify_one();
        }
        Ok(())
    }

    pub async fn shutdown_write(&mut self) {
        if self.closed || self.fin_sent {
            return;
        }
        self.fin_sent = true;
        let _ = self
            .cmd_tx
            .send(StreamCmd::Fin {
                stream_id: self.stream_id,
            })
            .await;
        self.tx_notify.notify_one();
    }

    pub async fn read_chunk(&mut self) -> Option<Vec<u8>> {
        if !self.read_buf.is_empty() {
            let out: Vec<u8> = self.read_buf.drain(..).collect();
            return Some(out);
        }
        let chunk = self.down_rx.recv().await?;
        self.stats
            .rx_bytes
            .fetch_add(chunk.len() as u64, Ordering::Relaxed);
        Some(chunk)
    }

    pub async fn read_some(&mut self, dst: &mut [u8]) -> usize {
        if self.read_buf.is_empty() {
            match self.down_rx.recv().await {
                Some(chunk) => {
                    self.stats
                        .rx_bytes
                        .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    self.read_buf.extend(chunk);
                }
                None => return 0,
            }
        }
        let n = dst.len().min(self.read_buf.len());
        for slot in dst.iter_mut().take(n) {
            *slot = self.read_buf.pop_front().unwrap();
        }
        n
    }

    pub fn try_read_chunk(&mut self) -> Option<Vec<u8>> {
        if !self.read_buf.is_empty() {
            return Some(self.read_buf.drain(..).collect());
        }
        match self.down_rx.try_recv() {
            Ok(chunk) => {
                self.stats
                    .rx_bytes
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                Some(chunk)
            }
            Err(_) => None,
        }
    }

    pub fn reset(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let _ = self.cmd_tx.try_send(StreamCmd::Rst {
            stream_id: self.stream_id,
        });
        self.tx_notify.notify_one();
    }
}

impl Drop for StreamHandle {
    fn drop(&mut self) {
        if !self.closed && !self.fin_sent {
            let _ = self.cmd_tx.try_send(StreamCmd::Rst {
                stream_id: self.stream_id,
            });
            self.tx_notify.notify_one();
        }
    }
}

struct ClientStream {
    reasm: StreamReassembler,
    down_tx: Option<mpsc::Sender<Vec<u8>>>,
    tx_buf: VecDeque<u8>,
    tx_offset: u32,
    open_pending: Option<(TargetAddr, u16)>,
    fin_pending: bool,
    fin_offset: u32,
    rst_pending: bool,
    down_closed: bool,
}

impl ClientStream {
    fn new(addr: TargetAddr, port: u16, down_tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            reasm: StreamReassembler::default(),
            down_tx: Some(down_tx),
            tx_buf: VecDeque::new(),
            tx_offset: 0,
            open_pending: Some((addr, port)),
            fin_pending: false,
            fin_offset: 0,
            rst_pending: false,
            down_closed: false,
        }
    }

    fn deliver(&mut self, bytes: Vec<u8>, fin: bool) {
        if let Some(tx) = &self.down_tx {
            if !bytes.is_empty() {
                if tx.try_send(bytes).is_err() {
                    // Best-effort async drop detection; avoid stalling the tunnel pump.
                    if tx.is_closed() {
                        self.down_closed = true;
                        self.rst_pending = true;
                    }
                }
            }
        }
        if fin {
            self.down_tx = None;
            self.down_closed = true;
        }
    }

    fn needs_send(&self) -> bool {
        self.open_pending.is_some()
            || !self.tx_buf.is_empty()
            || self.fin_pending
            || self.rst_pending
    }
}

struct ResolverSlot {
    addr: SocketAddr,
    consecutive_fails: u32,
    cooldown_until: Option<Instant>,
}

struct ResolverPool {
    slots: Vec<ResolverSlot>,
    cursor: usize,
}

impl ResolverPool {
    fn new(addrs: &[SocketAddr]) -> Self {
        Self {
            slots: addrs
                .iter()
                .map(|&addr| ResolverSlot {
                    addr,
                    consecutive_fails: 0,
                    cooldown_until: None,
                })
                .collect(),
            cursor: 0,
        }
    }

    fn pick(&mut self, now: Instant) -> (usize, SocketAddr) {
        let n = self.slots.len();
        for i in 0..n {
            let idx = (self.cursor + i) % n;
            let cooled = self.slots[idx]
                .cooldown_until
                .map(|t| t > now)
                .unwrap_or(false);
            if !cooled {
                self.cursor = (idx + 1) % n;
                return (idx, self.slots[idx].addr);
            }
        }
        // All resolvers are in cooldown; choose the one expiring soonest.
        let (best_idx, _) = self
            .slots
            .iter()
            .enumerate()
            .min_by_key(|(_, s)| s.cooldown_until.unwrap_or(now))
            .unwrap();
        self.cursor = (best_idx + 1) % n;
        (best_idx, self.slots[best_idx].addr)
    }

    fn mark_ok(&mut self, idx: usize) {
        if let Some(s) = self.slots.get_mut(idx) {
            s.consecutive_fails = 0;
            s.cooldown_until = None;
        }
    }

    fn mark_fail(&mut self, idx: usize, now: Instant) {
        if let Some(s) = self.slots.get_mut(idx) {
            s.consecutive_fails = s.consecutive_fails.saturating_add(1);
            if s.consecutive_fails >= 3 {
                let shift = (s.consecutive_fails - 3).min(4);
                let secs = 2u64 << shift;
                s.cooldown_until = Some(now + Duration::from_secs(secs.min(20)));
            }
        }
    }

    fn healthy_count(&self, now: Instant) -> usize {
        self.slots
            .iter()
            .filter(|s| s.cooldown_until.map(|t| t <= now).unwrap_or(true))
            .count()
    }
}

/// Shared handle to open multiplexed streams and inspect live telemetry.
#[derive(Clone)]
pub struct TunnelClient {
    cmd_tx: mpsc::Sender<StreamCmd>,
    tx_notify: Arc<Notify>,
    next_stream_id: Arc<AtomicU64>,
    pub stats: Arc<TunnelStats>,
    pub logs: Arc<LogBuffer>,
    stop_flag: Arc<AtomicBool>,
}

impl TunnelClient {
    pub async fn open_stream(&self, addr: TargetAddr, port: u16) -> Result<StreamHandle, String> {
        if self.stop_flag.load(Ordering::Relaxed) {
            return Err("tunnel stopped".into());
        }
        let cur = self.stats.active_streams.load(Ordering::Relaxed);
        if cur >= MAX_ACTIVE_STREAMS as u64 {
            return Err("too many concurrent streams".into());
        }
        let raw_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let stream_id = ((raw_id % 65534) + 1) as u16;
        let (down_tx, down_rx) = mpsc::channel(STREAM_CHAN_CAP);
        self.cmd_tx
            .send(StreamCmd::Open {
                stream_id,
                addr,
                port,
                down_tx,
            })
            .await
            .map_err(|_| "tunnel engine closed".to_string())?;
        self.tx_notify.notify_one();
        Ok(StreamHandle {
            stream_id,
            cmd_tx: self.cmd_tx.clone(),
            down_rx,
            tx_notify: Arc::clone(&self.tx_notify),
            stats: Arc::clone(&self.stats),
            closed: false,
            fin_sent: false,
            read_buf: VecDeque::new(),
        })
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        self.stats.snapshot()
    }

    pub fn is_stopped(&self) -> bool {
        self.stop_flag.load(Ordering::Relaxed)
    }

    pub fn request_stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        self.tx_notify.notify_waiters();
    }
}

pub struct TunnelHandle {
    pub client: TunnelClient,
    task: tokio::task::JoinHandle<()>,
}

impl TunnelHandle {
    pub async fn shutdown(self) {
        self.client.request_stop();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

pub fn spawn_tunnel(
    profile: ResolvedProfile,
    logs: Arc<LogBuffer>,
    protect: Option<ProtectSocketFn>,
) -> TunnelHandle {
    let (cmd_tx, cmd_rx) = mpsc::channel(512);
    let tx_notify = Arc::new(Notify::new());
    let stats = Arc::new(TunnelStats::new(profile.resolvers.len()));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let client = TunnelClient {
        cmd_tx,
        tx_notify: Arc::clone(&tx_notify),
        next_stream_id: Arc::new(AtomicU64::new(1)),
        stats: Arc::clone(&stats),
        logs: Arc::clone(&logs),
        stop_flag: Arc::clone(&stop_flag),
    };

    let task = tokio::spawn(run_engine_loop(
        profile,
        cmd_rx,
        tx_notify,
        stats,
        logs,
        stop_flag,
        protect,
    ));
    TunnelHandle { client, task }
}

fn protect_udp_sock(_sock: &UdpSocket, _protect: &Option<ProtectSocketFn>) {
    #[cfg(unix)]
    if let Some(f) = _protect {
        use std::os::unix::io::AsRawFd;
        let _ = f(_sock.as_raw_fd());
    }
}

fn protect_tcp_sock(_sock: &TcpStream, _protect: &Option<ProtectSocketFn>) {
    #[cfg(unix)]
    if let Some(f) = _protect {
        use std::os::unix::io::AsRawFd;
        let _ = f(_sock.as_raw_fd());
    }
}

async fn bind_protected_udp(
    resolver: SocketAddr,
    protect: &Option<ProtectSocketFn>,
) -> Result<UdpSocket, String> {
    let bind_addr = if resolver.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("bind UDP: {e}"))?;
    protect_udp_sock(&sock, protect);
    Ok(sock)
}

async fn send_query_tcp(
    resolver: SocketAddr,
    query: &[u8],
    protect: &Option<ProtectSocketFn>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(resolver))
        .await
        .map_err(|_| "tcp dns connect timeout".to_string())?
        .map_err(|e| format!("tcp dns connect: {e}"))?;
    protect_tcp_sock(&stream, protect);
    let _ = stream.set_nodelay(true);
    let qlen = (query.len() as u16).to_be_bytes();
    tokio::time::timeout(timeout, async {
        stream.write_all(&qlen).await?;
        stream.write_all(query).await?;
        let mut rlen_buf = [0u8; 2];
        stream.read_exact(&mut rlen_buf).await?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        if rlen < 12 || rlen > 16384 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid tcp dns reply len",
            ));
        }
        let mut out = vec![0u8; rlen];
        stream.read_exact(&mut out).await?;
        Ok::<Vec<u8>, std::io::Error>(out)
    })
    .await
    .map_err(|_| "tcp dns io timeout".to_string())?
    .map_err(|e| format!("tcp dns io: {e}"))
}

async fn select_carrier(
    profile: &ResolvedProfile,
    pool: &mut ResolverPool,
    stats: &TunnelStats,
    logs: &LogBuffer,
    stop_flag: &AtomicBool,
) -> Option<(Carrier, usize)> {
    if let Some(c) = profile.carrier {
        return Some((c, 0));
    }
    stats.set_state(EngineState::Probing);
    logs.info("probe", "auto-selecting fastest working DNS carrier...");
    let domain = &profile.uri.domains[0];
    let probe_candidates = [
        Carrier::Txt,
        Carrier::Svcb,
        Carrier::Null,
        Carrier::Https,
        Carrier::Aaaa,
        Carrier::A,
        Carrier::Cname,
    ];
    for idx in 0..pool.slots.len() {
        if stop_flag.load(Ordering::Relaxed) {
            return None;
        }
        let resolver = pool.slots[idx].addr;
        for carrier in probe_candidates {
            if stop_flag.load(Ordering::Relaxed) {
                return None;
            }
            // Note: probe_single_carrier uses a temporary unprotected socket when probing outside VPN,
            // which is already bypassed via addDisallowedApplication on Android.
            if let Ok((rtt, udp, _flags, tag_ok)) = probe_single_carrier(
                resolver,
                domain,
                profile.encoding,
                profile.pubkey_tag,
                carrier,
                profile.stealth,
                profile.edns_udp_size,
                Duration::from_millis(900),
            )
            .await
            {
                if tag_ok {
                    logs.info(
                        "probe",
                        format!(
                            "selected carrier={} via {resolver} (rtt={rtt}ms, max_udp={udp}B)",
                            carrier.as_str()
                        ),
                    );
                    pool.mark_ok(idx);
                    return Some((carrier, idx));
                }
            }
        }
    }
    // Fallback to configured order if PKT_PROBE was dropped transiently.
    logs.warn(
        "probe",
        "probe did not confirm a carrier; falling back to TXT handshake",
    );
    Some((AUTO_CARRIER_ORDER[0], 0))
}

struct ActiveSession {
    sid: u32,
    keys: SessionKeys,
    carrier: Carrier,
    allow_compress: bool,
    allow_fec: bool,
    max_up: usize,
    max_up_body: usize,
    send_arq: SendTracker,
    recv_arq: RecvTracker,
    replay: ReplayWindow,
    fec_dec: FecDecoder,
    streams: HashMap<u16, ClientStream>,
    ready_ring: VecDeque<u16>,
    ctrl_queue: VecDeque<SubFrame>,
    need_ack: bool,
    last_rx_ok: Instant,
    last_data_activity: Instant,
    domain_cursor: usize,
    qid: u16,
}

async fn perform_handshake(
    profile: &ResolvedProfile,
    pool: &mut ResolverPool,
    preferred_carrier: Carrier,
    preferred_idx: usize,
    protect: &Option<ProtectSocketFn>,
    stats: &TunnelStats,
    logs: &LogBuffer,
    stop_flag: &AtomicBool,
) -> Result<(ActiveSession, UdpSocket), String> {
    stats.set_state(EngineState::Handshaking);
    let server_pub =
        parse_server_pubkey(&profile.uri.pubkey).map_err(|e| format!("bad server pubkey: {e}"))?;
    let max_up = profile
        .uri
        .domains
        .iter()
        .map(|d| max_upstream_payload(d, profile.encoding, profile.stealth))
        .min()
        .unwrap_or(0);
    let up_overhead = OUTER_DATA_HDR_LEN + AEAD_TAG_LEN + INNER_HDR_LEN;
    if max_up <= up_overhead + 16 {
        return Err(format!(
            "domain too long for upstream payload ({max_up}B; try shorter domain or speed mode)"
        ));
    }

    let carriers: Vec<Carrier> = if profile.carrier.is_some() {
        vec![preferred_carrier]
    } else {
        let mut v = vec![preferred_carrier];
        for &c in AUTO_CARRIER_ORDER {
            if c != preferred_carrier {
                v.push(c);
            }
        }
        v
    };

    let any_v6 = pool.slots.iter().any(|s| s.addr.is_ipv6());
    let sample_addr = if any_v6 {
        "0.0.0.0:53".parse::<SocketAddr>().unwrap()
    } else {
        pool.slots[preferred_idx.min(pool.slots.len() - 1)].addr
    };
    let sock = bind_protected_udp(sample_addr, protect).await?;
    let mut recv_buf = vec![0u8; 4096];

    let mut last_err = String::from("handshake timed out");
    for carrier in carriers {
        for attempt in 0..3 {
            if stop_flag.load(Ordering::Relaxed) {
                return Err("cancelled".into());
            }
            let r_idx = (preferred_idx + attempt) % pool.slots.len();
            let resolver = pool.slots[r_idx].addr;
            let domain = &profile.uri.domains[attempt % profile.uri.domains.len()];

            let sid = OsRng.next_u32().max(1);
            let (cli_sec, cli_pub) = generate_x25519_keypair();
            let mut cli_nonce = [0u8; 8];
            OsRng.fill_bytes(&mut cli_nonce);
            let mut flags = 0u8;
            if profile.enable_compression {
                flags |= FLAG_COMPRESS;
            }
            if profile.enable_fec {
                flags |= FLAG_FEC;
            }
            let hello = Hello {
                session_id: sid,
                client_ephem: cli_pub,
                client_nonce: cli_nonce,
                max_down: profile.edns_udp_size.min(1232),
                flags,
            };
            let qid = (OsRng.next_u32() as u16).max(1);
            let q = match build_query(
                qid,
                domain,
                &hello.encode(),
                carrier,
                profile.encoding,
                profile.edns_udp_size,
                profile.stealth,
            ) {
                Ok(p) => p,
                Err(e) => {
                    last_err = e.to_string();
                    continue;
                }
            };
            stats.queries_sent.fetch_add(1, Ordering::Relaxed);
            let raw_resp = if profile.tcp_dns {
                send_query_tcp(resolver, &q, protect, Duration::from_millis(2000)).await
            } else {
                if let Err(e) = sock.send_to(&q, resolver).await {
                    last_err = format!("send HELLO to {resolver}: {e}");
                    continue;
                }
                match tokio::time::timeout(Duration::from_millis(1200), sock.recv_from(&mut recv_buf))
                    .await
                {
                    Ok(Ok((n, _))) => Ok(recv_buf[..n].to_vec()),
                    Ok(Err(e)) => Err(format!("recv: {e}")),
                    Err(_) => Err("timeout".into()),
                }
            };

            let resp_bytes = match raw_resp {
                Ok(b) => b,
                Err(e) => {
                    last_err = format!("{carrier:?} via {resolver}: {e}");
                    pool.mark_fail(r_idx, Instant::now());
                    continue;
                }
            };
            let raw_payload = match parse_data_response(&resp_bytes, qid, profile.encoding) {
                Ok(p) => p,
                Err(e) => {
                    last_err = format!("bad reply via {resolver} ({carrier:?}): {e}");
                    continue;
                }
            };
            let ack = match HelloAck::decode(&raw_payload) {
                Ok(a) => a,
                Err(e) => {
                    last_err = format!("bad HELLO_ACK: {e}");
                    continue;
                }
            };
            if ack.session_id != sid {
                last_err = "HELLO_ACK session_id mismatch".into();
                continue;
            }
            if let Err(e) = verify_handshake(
                &server_pub,
                &ack.signature,
                sid,
                &cli_pub,
                &ack.server_ephem,
                &cli_nonce,
                &ack.server_nonce,
            ) {
                last_err = format!("server signature invalid: {e}");
                logs.error("crypto", &last_err);
                return Err(last_err);
            }

            let keys = derive_session_keys(
                &cli_sec,
                &ack.server_ephem,
                sid,
                &cli_pub,
                &ack.server_ephem,
                &cli_nonce,
                &ack.server_nonce,
            );
            let allow_compress = profile.enable_compression && (ack.flags & FLAG_COMPRESS != 0);
            let allow_fec = profile.enable_fec && (ack.flags & FLAG_FEC != 0);
            pool.mark_ok(r_idx);
            let now = Instant::now();
            stats.responses_ok.fetch_add(1, Ordering::Relaxed);
            stats.set_active_link(
                resolver.to_string(),
                carrier,
                domain.clone(),
                pool.healthy_count(now),
            );
            stats.set_error("");
            stats.set_state(EngineState::Connected);
            logs.info(
                "session",
                format!(
                    "connected sid=0x{sid:08x} carrier={} resolver={resolver} domain={domain} fec={allow_fec} lz4={allow_compress}",
                    carrier.as_str()
                ),
            );
            return Ok((
                ActiveSession {
                    sid,
                    keys,
                    carrier,
                    allow_compress,
                    allow_fec,
                    max_up,
                    max_up_body: max_up - up_overhead,
                    send_arq: SendTracker::new(allow_fec, 48),
                    recv_arq: RecvTracker::default(),
                    replay: ReplayWindow::default(),
                    fec_dec: FecDecoder::default(),
                    streams: HashMap::new(),
                    ready_ring: VecDeque::new(),
                    ctrl_queue: VecDeque::new(),
                    need_ack: false,
                    last_rx_ok: now,
                    last_data_activity: now,
                    domain_cursor: 0,
                    qid,
                },
                sock,
            ));
        }
    }
    Err(last_err)
}

fn drain_stream_cmds(
    sess: &mut ActiveSession,
    cmd_rx: &mut mpsc::Receiver<StreamCmd>,
    stats: &TunnelStats,
) -> bool {
    let mut got = false;
    while let Ok(cmd) = cmd_rx.try_recv() {
        got = true;
        match cmd {
            StreamCmd::Open {
                stream_id,
                addr,
                port,
                down_tx,
            } => {
                if !sess.streams.contains_key(&stream_id) {
                    sess.streams
                        .insert(stream_id, ClientStream::new(addr, port, down_tx));
                    sess.ready_ring.push_back(stream_id);
                    stats.active_streams.fetch_add(1, Ordering::Relaxed);
                    stats.total_streams.fetch_add(1, Ordering::Relaxed);
                }
            }
            StreamCmd::Data { stream_id, data } => {
                if let Some(st) = sess.streams.get_mut(&stream_id) {
                    let was_idle = !st.needs_send();
                    st.tx_buf.extend(data);
                    if was_idle {
                        sess.ready_ring.push_back(stream_id);
                    }
                }
            }
            StreamCmd::Fin { stream_id } => {
                if let Some(st) = sess.streams.get_mut(&stream_id) {
                    let was_idle = !st.needs_send();
                    st.fin_pending = true;
                    st.fin_offset = st.tx_offset.saturating_add(st.tx_buf.len() as u32);
                    if was_idle {
                        sess.ready_ring.push_back(stream_id);
                    }
                }
            }
            StreamCmd::Rst { stream_id } => {
                if let Some(st) = sess.streams.get_mut(&stream_id) {
                    let was_idle = !st.needs_send();
                    st.rst_pending = true;
                    st.tx_buf.clear();
                    st.open_pending = None;
                    st.fin_pending = false;
                    st.down_tx = None;
                    st.down_closed = true;
                    if was_idle {
                        sess.ready_ring.push_back(stream_id);
                    }
                }
            }
        }
    }
    if got {
        sess.last_data_activity = Instant::now();
    }
    got
}

fn build_next_upstream(
    sess: &mut ActiveSession,
    now: Instant,
) -> Option<(u32, Vec<u8>)> {
    let max_body = sess.max_up_body;
    sess.send_arq.gc_exhausted();
    let (ack_seq, sack_bits) = sess.recv_arq.ack_state();

    // Priority 1: selective retransmit (re-keyed to fresh outer sequence number / nonce).
    let (body, track_new, rt_retries) = if let Some(rt) = sess.send_arq.pop_retransmit(now) {
        if rt.body.len() <= max_body {
            (rt.body, false, Some(rt.retries))
        } else {
            sess.send_arq
                .record_retransmit(rt.seq, rt.body, rt.retries, now);
            (Vec::new(), false, None)
        }
    } else {
        let mut frames = Vec::new();
        let mut used = 0usize;
        let mut reliable = false;

        // Priority 2: control frames (RST / Pong).
        while let Some(front) = sess.ctrl_queue.front() {
            let need = front.encoded_len();
            if used + need > max_body {
                break;
            }
            used += need;
            frames.push(sess.ctrl_queue.pop_front().unwrap());
        }

        // Priority 3: pending FEC parity shard.
        if let Some(parity) = sess.send_arq.pop_fec_parity(max_body.saturating_sub(used)) {
            used += parity.encoded_len();
            frames.push(parity);
        }

        // Priority 4: DRR across ready streams.
        if sess.send_arq.can_send(MAX_RWND_PKTS) {
            let mut spins = sess.ready_ring.len();
            let mut remove_sids = Vec::new();
            while spins > 0 && used + 3 <= max_body {
                spins -= 1;
                let Some(sid) = sess.ready_ring.pop_front() else {
                    break;
                };
                let mut reenqueue = false;
                if let Some(st) = sess.streams.get_mut(&sid) {
                    if st.rst_pending {
                        if used + 3 <= max_body {
                            frames.push(SubFrame::StreamRst { stream_id: sid });
                            used += 3;
                            st.rst_pending = false;
                            reliable = true;
                            remove_sids.push(sid);
                        } else {
                            reenqueue = true;
                        }
                    } else if let Some((addr, port)) = st.open_pending.take() {
                        let f = SubFrame::StreamOpen {
                            stream_id: sid,
                            addr: addr.clone(),
                            port,
                        };
                        let need = f.encoded_len();
                        if used + need <= max_body {
                            frames.push(f);
                            used += need;
                            reliable = true;
                            reenqueue = st.needs_send();
                        } else {
                            // Domain open frame larger than remaining space; put it back.
                            if frames.is_empty() && need > max_body {
                                // Impossible to fit; reset stream cleanly so caller doesn't hang.
                                st.down_tx = None;
                                st.down_closed = true;
                                remove_sids.push(sid);
                            } else {
                                st.open_pending = Some((addr, port));
                                reenqueue = true;
                            }
                        }
                    } else if !st.tx_buf.is_empty() && used + 9 < max_body {
                        let avail = max_body - used - 9;
                        let quantum = if spins > 0 { avail.min(64) } else { avail };
                        let take = st.tx_buf.len().min(quantum);
                        let mut data = Vec::with_capacity(take);
                        for _ in 0..take {
                            data.push(st.tx_buf.pop_front().unwrap());
                        }
                        let off = st.tx_offset;
                        st.tx_offset = st.tx_offset.saturating_add(take as u32);
                        let f = SubFrame::StreamData {
                            stream_id: sid,
                            offset: off,
                            data,
                        };
                        used += f.encoded_len();
                        frames.push(f);
                        reliable = true;
                        reenqueue = st.needs_send();
                    } else if st.fin_pending && st.tx_buf.is_empty() && used + 7 <= max_body {
                        frames.push(SubFrame::StreamFin {
                            stream_id: sid,
                            final_offset: st.fin_offset,
                        });
                        used += 7;
                        st.fin_pending = false;
                        reliable = true;
                        if st.down_closed {
                            remove_sids.push(sid);
                        }
                    } else if st.needs_send() {
                        reenqueue = true;
                    }
                }
                if reenqueue {
                    sess.ready_ring.push_back(sid);
                }
            }
            for sid in remove_sids {
                sess.streams.remove(&sid);
            }
        }

        let mut fec_raw = None;
        if reliable && sess.allow_fec {
            let pre = encode_subframes(&frames);
            if let Some(tag) = sess.send_arq.next_fec_tag(pre.len(), max_body) {
                fec_raw = Some(pre);
                frames.push(tag);
            }
        }
        let body = encode_subframes(&frames);
        if let Some(raw) = fec_raw {
            sess.send_arq.push_fec_data(&raw);
        }
        (body, reliable, None)
    };

    let seq = sess.send_arq.alloc_seq();
    if let Some(retries) = rt_retries {
        sess.send_arq
            .record_retransmit(seq, body.clone(), retries, now);
    } else if track_new && !body.is_empty() {
        sess.send_arq.record_sent(seq, body.clone(), now);
    }

    let hdr = encode_data_header(PKT_DATA, sess.sid, seq);
    let pt = DataPlaintext {
        ack_seq,
        sack_bits,
        rwnd: MAX_RWND_PKTS,
        body,
    };
    let pt_wire = pt.encode(sess.allow_compress);
    let mut ct = aead_seal(&sess.keys.c2s, true, seq, &hdr, &pt_wire).ok()?;
    if hdr.len() + ct.len() > sess.max_up {
        let pt_raw = pt.encode(false);
        ct = aead_seal(&sess.keys.c2s, true, seq, &hdr, &pt_raw).ok()?;
    }
    let mut pkt = Vec::with_capacity(hdr.len() + ct.len());
    pkt.extend_from_slice(&hdr);
    pkt.extend_from_slice(&ct);
    sess.need_ack = false;
    Some((seq, pkt))
}

fn handle_downstream_packet(
    sess: &mut ActiveSession,
    raw: &[u8],
    now: Instant,
    stats: &TunnelStats,
) -> bool {
    let Ok((pkt_type, rsid, rseq)) = parse_data_header(raw) else {
        return false;
    };
    if pkt_type != PKT_DATA || rsid != sess.sid {
        return false;
    }
    if !sess.replay.check_and_record(rseq) {
        return false;
    }
    let Ok(pt_bytes) = aead_open(
        &sess.keys.s2c,
        false,
        rseq,
        &raw[..OUTER_DATA_HDR_LEN],
        &raw[OUTER_DATA_HDR_LEN..],
    ) else {
        return false;
    };
    let Ok(pt) = DataPlaintext::decode(&pt_bytes) else {
        return false;
    };

    sess.recv_arq.record(rseq);
    sess.send_arq.on_ack(pt.ack_seq, pt.sack_bits, now);
    sess.last_rx_ok = now;
    stats.responses_ok.fetch_add(1, Ordering::Relaxed);

    let Ok(frames) = decode_subframes(&pt.body) else {
        return true;
    };
    if frames.is_empty() {
        return true;
    }

    let mut fec_tag: Option<(u16, u8)> = None;
    let mut normal = Vec::with_capacity(frames.len());
    let mut parities = Vec::new();
    for f in frames {
        match f {
            SubFrame::FecTag { group_id, shard_idx } => fec_tag = Some((group_id, shard_idx)),
            SubFrame::FecParity {
                group_id,
                data_shards,
                parity_shards,
                parity_idx,
                data,
            } => parities.push((group_id, data_shards, parity_shards, parity_idx, data)),
            other => normal.push(other),
        }
    }

    let mut recovered = Vec::new();
    if fec_tag.is_some() || !parities.is_empty() {
        if let Some((gid, sidx)) = fec_tag {
            let stripped = encode_subframes(&normal);
            sess.fec_dec.insert_data(gid, sidx, &stripped);
        }
        for (gid, k, m, pidx, data) in parities {
            let rec = sess.fec_dec.insert_parity(gid, k, m, pidx, &data);
            if !rec.is_empty() {
                stats
                    .fec_recovered
                    .fetch_add(rec.len() as u64, Ordering::Relaxed);
                recovered.extend(rec);
            }
        }
    }

    let mut saw_stream_data = false;
    for f in normal {
        if dispatch_down_frame(sess, f) {
            saw_stream_data = true;
        }
    }
    for rec_bytes in recovered {
        if let Ok(rframes) = decode_subframes(&rec_bytes) {
            for f in rframes {
                if dispatch_down_frame(sess, f) {
                    saw_stream_data = true;
                }
            }
        }
    }

    if saw_stream_data {
        sess.need_ack = true;
        sess.last_data_activity = now;
    }
    true
}

fn dispatch_down_frame(sess: &mut ActiveSession, f: SubFrame) -> bool {
    match f {
        SubFrame::StreamData {
            stream_id,
            offset,
            data,
        } => {
            if let Some(st) = sess.streams.get_mut(&stream_id) {
                let (contig, fin) = st.reasm.push(offset, &data);
                if !contig.is_empty() || fin {
                    st.deliver(contig, fin);
                }
                if st.rst_pending && !sess.ready_ring.contains(&stream_id) {
                    sess.ready_ring.push_back(stream_id);
                }
            }
            true
        }
        SubFrame::StreamFin {
            stream_id,
            final_offset,
        } => {
            if let Some(st) = sess.streams.get_mut(&stream_id) {
                let (contig, fin) = st.reasm.mark_fin(final_offset);
                st.deliver(contig, fin);
                if st.down_closed && !st.needs_send() {
                    sess.streams.remove(&stream_id);
                }
            }
            true
        }
        SubFrame::StreamRst { stream_id } => {
            if let Some(mut st) = sess.streams.remove(&stream_id) {
                st.down_tx = None;
            }
            true
        }
        SubFrame::Ping { ts_us, pad_len } => {
            sess.ctrl_queue.push_back(SubFrame::Pong {
                ts_us,
                rx_len: pad_len,
            });
            true
        }
        _ => false,
    }
}

async fn send_close_packet(
    sess: &mut ActiveSession,
    profile: &ResolvedProfile,
    pool: &mut ResolverPool,
    sock: &UdpSocket,
    protect: &Option<ProtectSocketFn>,
) {
    let seq = sess.send_arq.alloc_seq();
    let hdr = encode_data_header(PKT_CLOSE, sess.sid, seq);
    let pt = DataPlaintext {
        ack_seq: sess.recv_arq.highest_recv,
        sack_bits: 0,
        rwnd: MAX_RWND_PKTS,
        body: Vec::new(),
    };
    let Ok(ct) = aead_seal(&sess.keys.c2s, true, seq, &hdr, &pt.encode(false)) else {
        return;
    };
    let mut pkt = Vec::with_capacity(hdr.len() + ct.len());
    pkt.extend_from_slice(&hdr);
    pkt.extend_from_slice(&ct);
    let (_, resolver) = pool.pick(Instant::now());
    let domain = &profile.uri.domains[0];
    if let Ok(q) = build_query(
        sess.qid.wrapping_add(1).max(1),
        domain,
        &pkt,
        sess.carrier,
        profile.encoding,
        profile.edns_udp_size,
        profile.stealth,
    ) {
        if profile.tcp_dns {
            let _ = send_query_tcp(resolver, &q, protect, Duration::from_millis(250)).await;
        } else {
            let _ = sock.send_to(&q, resolver).await;
        }
    }
}

async fn run_engine_loop(
    profile: ResolvedProfile,
    mut cmd_rx: mpsc::Receiver<StreamCmd>,
    tx_notify: Arc<Notify>,
    stats: Arc<TunnelStats>,
    logs: Arc<LogBuffer>,
    stop_flag: Arc<AtomicBool>,
    protect: Option<ProtectSocketFn>,
) {
    let mut pool = ResolverPool::new(&profile.resolvers);
    let mut backoff_ms = 500u64;

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }

        let Some((carrier, pref_idx)) =
            select_carrier(&profile, &mut pool, &stats, &logs, &stop_flag).await
        else {
            break;
        };

        let (mut sess, sock) = match perform_handshake(
            &profile,
            &mut pool,
            carrier,
            pref_idx,
            &protect,
            &stats,
            &logs,
            &stop_flag,
        )
        .await
        {
            Ok(pair) => {
                backoff_ms = 500;
                pair
            }
            Err(e) => {
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                stats.set_error(&e);
                logs.error("handshake", format!("failed: {e}"));
                if !profile.auto_reconnect {
                    stats.set_state(EngineState::Error);
                    break;
                }
                stats.set_state(EngineState::Reconnecting);
                stats.reconnects.fetch_add(1, Ordering::Relaxed);
                let sleep_ms = backoff_ms;
                backoff_ms = (backoff_ms * 2).min(8000);
                let _ = tokio::time::timeout(
                    Duration::from_millis(sleep_ms),
                    tx_notify.notified(),
                )
                .await;
                continue;
            }
        };

        let mut inflight: HashMap<u16, (Instant, usize)> = HashMap::new();
        let mut recv_buf = vec![0u8; 4096];
        let mut tcp_rx_opt = if profile.tcp_dns {
            let (tx, rx) = mpsc::channel::<(u16, usize, Vec<u8>)>(64);
            Some((tx, rx))
        } else {
            None
        };
        let mut last_poll_at = Instant::now() - Duration::from_secs(10);
        let mut last_metrics_at = Instant::now();
        let mut session_lost = false;

        while !stop_flag.load(Ordering::Relaxed) {
            let now = Instant::now();
            drain_stream_cmds(&mut sess, &mut cmd_rx, &stats);
            stats
                .active_streams
                .store(sess.streams.len() as u64, Ordering::Relaxed);

            let has_pending_work = !sess.ready_ring.is_empty()
                || !sess.ctrl_queue.is_empty()
                || !sess.send_arq.in_flight.is_empty()
                || sess.need_ack;
            let active = !sess.streams.is_empty()
                || has_pending_work
                || now.duration_since(sess.last_data_activity) < Duration::from_millis(1500);

            let target_pipeline = if active { profile.pipeline } else { 1 };
            let should_poll_idle = active
                || now.duration_since(last_poll_at) >= Duration::from_millis(profile.idle_poll_ms);

            while inflight.len() < target_pipeline && should_poll_idle {
                if !active && !inflight.is_empty() {
                    break;
                }
                let qnow = Instant::now();
                let Some((_, pkt)) = build_next_upstream(&mut sess, qnow) else {
                    break;
                };
                sess.qid = sess.qid.wrapping_add(1);
                if sess.qid == 0 {
                    sess.qid = 1;
                }
                let qid = sess.qid;
                let dom_idx = sess.domain_cursor % profile.uri.domains.len();
                sess.domain_cursor = sess.domain_cursor.wrapping_add(1);
                let domain = &profile.uri.domains[dom_idx];
                let (r_idx, resolver) = pool.pick(qnow);

                let Ok(qwire) = build_query(
                    qid,
                    domain,
                    &pkt,
                    sess.carrier,
                    profile.encoding,
                    profile.edns_udp_size,
                    profile.stealth,
                ) else {
                    break;
                };
                stats.queries_sent.fetch_add(1, Ordering::Relaxed);
                inflight.insert(qid, (qnow, r_idx));
                last_poll_at = qnow;

                if let Some((tcp_tx, _)) = &tcp_rx_opt {
                    let tx = tcp_tx.clone();
                    let prot = protect.clone();
                    let qclone = qwire;
                    tokio::spawn(async move {
                        if let Ok(reply) =
                            send_query_tcp(resolver, &qclone, &prot, Duration::from_millis(2500))
                                .await
                        {
                            let _ = tx.send((qid, r_idx, reply)).await;
                        }
                    });
                } else if let Err(e) = sock.send_to(&qwire, resolver).await {
                    logs.debug("udp", format!("send_to {resolver} error: {e}"));
                    inflight.remove(&qid);
                    pool.mark_fail(r_idx, qnow);
                }

                if !active {
                    break;
                }
            }

            // Wait briefly for UDP response, TCP response, new stream command, or poll timeout.
            let wait_dur = if active {
                Duration::from_millis(12)
            } else {
                Duration::from_millis(profile.idle_poll_ms.min(250))
            };

            if let Some((_, ref mut tcp_rx)) = tcp_rx_opt {
                tokio::select! {
                    biased;
                    _ = tx_notify.notified() => {}
                    maybe_msg = tcp_rx.recv() => {
                        if let Some((rid, r_idx, data)) = maybe_msg {
                            inflight.remove(&rid);
                            if let Ok(raw) = parse_data_response(&data, rid, profile.encoding) {
                                if handle_downstream_packet(&mut sess, &raw, Instant::now(), &stats) {
                                    pool.mark_ok(r_idx);
                                }
                            }
                        }
                    }
                    _ = tokio::time::sleep(wait_dur) => {}
                }
            } else {
                tokio::select! {
                    biased;
                    _ = tx_notify.notified() => {}
                    res = sock.recv_from(&mut recv_buf) => {
                        if let Ok((n, _)) = res {
                            if n >= 2 {
                                let rid = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
                                if let Some((_, r_idx)) = inflight.remove(&rid) {
                                    if let Ok(raw) = parse_data_response(&recv_buf[..n], rid, profile.encoding) {
                                        if handle_downstream_packet(&mut sess, &raw, Instant::now(), &stats) {
                                            pool.mark_ok(r_idx);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ = tokio::time::sleep(wait_dur) => {}
                }
            }

            // Expire stale in-flight queries and mark resolver health.
            let now2 = Instant::now();
            let q_timeout = sess
                .send_arq
                .rto()
                .max(Duration::from_millis(800))
                .min(Duration::from_millis(2500));
            let mut expired_ridxs = Vec::new();
            inflight.retain(|_, (sent_at, r_idx)| {
                if now2.duration_since(*sent_at) >= q_timeout {
                    expired_ridxs.push(*r_idx);
                    false
                } else {
                    true
                }
            });
            for r_idx in expired_ridxs {
                pool.mark_fail(r_idx, now2);
            }

            if now2.duration_since(last_metrics_at) >= Duration::from_millis(200) {
                last_metrics_at = now2;
                stats
                    .retransmits
                    .store(sess.send_arq.retransmits, Ordering::Relaxed);
                stats.update_metrics(
                    sess.send_arq.srtt.as_millis().min(u32::MAX as u128) as u32,
                    sess.send_arq.rto().as_millis().min(u32::MAX as u128) as u32,
                    (sess.send_arq.loss_ewma * 100.0).clamp(0.0, 100.0),
                    pool.healthy_count(now2),
                );
            }

            // Detect dead session (no authenticated reply for 20s).
            if now2.duration_since(sess.last_rx_ok) >= Duration::from_secs(20) {
                logs.warn("session", "no server response for 20s; session lost");
                stats.set_error("server response timed out");
                session_lost = true;
                break;
            }
        }

        if stop_flag.load(Ordering::Relaxed) {
            send_close_packet(&mut sess, &profile, &mut pool, &sock, &protect).await;
            sess.streams.clear();
            stats.active_streams.store(0, Ordering::Relaxed);
            break;
        }

        // Drop all stale streams on reconnect so apps immediately retry cleanly.
        sess.streams.clear();
        stats.active_streams.store(0, Ordering::Relaxed);

        if session_lost && profile.auto_reconnect {
            stats.set_state(EngineState::Reconnecting);
            stats.reconnects.fetch_add(1, Ordering::Relaxed);
            let sleep_ms = backoff_ms;
            backoff_ms = (backoff_ms * 2).min(6000);
            let _ =
                tokio::time::timeout(Duration::from_millis(sleep_ms), tx_notify.notified()).await;
            continue;
        }

        break;
    }

    stats.set_state(EngineState::Stopped);
    logs.info("engine", "tunnel stopped");
}

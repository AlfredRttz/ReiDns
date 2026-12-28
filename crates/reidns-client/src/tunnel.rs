use crate::config::ResolvedProfile;
use crate::logs::LogBuffer;
use crate::probe::{discover_live_resolvers_adaptive, DiscoveredResolver, AUTO_CARRIER_ORDER};
use rand_core::{OsRng, RngCore};
use reidns_proto::arq::{RecvTracker, SendTracker, StreamReassembler};
use reidns_proto::codec::{max_upstream_payload, max_upstream_payload_with_qname};
use reidns_proto::crypto::{
    aead_open, aead_seal, derive_session_keys, generate_x25519_keypair, parse_server_pubkey,
    verify_handshake, ReplayWindow, SessionKeys, AEAD_TAG_LEN,
};
use reidns_proto::fec::FecDecoder;
use reidns_proto::frame::{
    decode_subframes, encode_data_header, encode_subframes, lz4_max_pack_len, parse_data_header,
    DataPlaintext, Hello, HelloAck, SubFrame, TargetAddr, FLAG_COMPRESS, FLAG_EXT_WINDOW,
    FLAG_FEC, INNER_HDR_LEN, OUTER_DATA_HDR_LEN, PKT_CLOSE, PKT_DATA,
};
use reidns_proto::wire::{
    build_query, extract_query_qname, parse_data_response_verified, Carrier, RespIssue,
    RCODE_REFUSED,
};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify};

pub type ProtectSocketFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

/// Window caps: 256 packets when server negotiates `FLAG_EXT_WINDOW`, else 60 for v0.4/v0.5 servers.
const LEGACY_RWND_PKTS: u16 = 60;
const EXT_RWND_PKTS: u16 = 256;
/// Failover policy (WhiteDNS-inspired fast connect + steady primary + clean failover):
/// - Stays on the healthy primary with zero jitter flip-flopping.
/// - Begins hedging onto the best healthy standby ONLY after >= 2 strikes (or paced or loss>=45%).
/// - Promotes/switches after >= 4 timeout-only strikes spanning >= 5s (or >= 4s silence with
///   a proven-alive hedged reply), and ALWAYS resets health counters on the new primary so stale
///   timeout timestamps can never cause an instant failover cascade.
const DEAD_FAIL_STRIKES: u32 = 4;
const DEAD_WINDOW: Duration = Duration::from_secs(5);
const FAST_PROMOTE_SILENCE: Duration = Duration::from_secs(4);
/// Persistent multiplexed TCP/53 framing caps (4 keep-alive sockets/resolver, 16*4KB = 64KB/RTT).
const TCP_CONNS_PER_RESOLVER: usize = 4;
const TCP_MAX_PIPELINE: usize = 16;
/// Number of warm FIFO long-polls kept parked on a v0.6+ server for instant 0.5-RTT YouTube bursts.
const WARM_IDLE_POLLS: usize = 4;
const PACER_BASE: Duration = Duration::from_millis(8);
const PACER_MAX: Duration = Duration::from_millis(200);
const STREAM_CHAN_CAP: usize = 256;
const MAX_STREAM_PENDING_BYTES: usize = 2 * 1024 * 1024;
const MAX_ACTIVE_STREAMS: usize = 256;
const UDP_DRAIN_BATCH: usize = 128;

#[derive(Debug, Clone, Serialize)]
pub struct ResolverPoolEntry {
    pub addr: String,
    pub carrier: String,
    pub rtt_ms: u32,
    pub loss_pct: f32,
    pub qname_cap: usize,
    pub max_down: u16,
    pub pacer_ms: u32,
    pub locked: bool,
    pub verified: bool,
    pub failures: u32,
}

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
    pub effective_max_down: u16,
    pub active_pipeline: usize,
    pub dns_errors: u64,
    pub truncated_replies: u64,
    pub server_refused: u64,
    pub verified_resolvers: usize,
    pub candidate_count: usize,
    pub standby_resolvers: usize,
    pub transport: String,
    pub ext_window: bool,
    pub qname_cap: usize,
    pub pacer_ms: u32,
    pub timeout_streak: u32,
    pub pool_entries: Vec<ResolverPoolEntry>,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SelfTestReport {
    pub dns_ok: bool,
    pub dns_rtt_ms: u32,
    pub dns_server: String,
    pub dns_answers: usize,
    pub dns_error: String,
    pub http_ok: bool,
    pub http_rtt_ms: u32,
    pub http_status: u16,
    pub http_target: String,
    pub http_error: String,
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
    effective_max_down: u16,
    active_pipeline: usize,
    verified_resolvers: usize,
    candidate_count: usize,
    standby_resolvers: usize,
    transport: String,
    ext_window: bool,
    qname_cap: usize,
    pacer_ms: u32,
    timeout_streak: u32,
    pool_entries: Vec<ResolverPoolEntry>,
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
    pub dns_errors: AtomicU64,
    pub truncated_replies: AtomicU64,
    pub server_refused: AtomicU64,
}

impl TunnelStats {
    pub fn new(total_resolvers: usize, candidate_count: usize) -> Self {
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
                effective_max_down: 1232,
                active_pipeline: 0,
                verified_resolvers: 0,
                candidate_count,
                standby_resolvers: 0,
                transport: "UDP".into(),
                ext_window: false,
                qname_cap: 101,
                pacer_ms: 0,
                timeout_streak: 0,
                pool_entries: Vec::new(),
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
            dns_errors: AtomicU64::new(0),
            truncated_replies: AtomicU64::new(0),
            server_refused: AtomicU64::new(0),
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

    pub fn set_transport(&self, transport: &str) {
        if let Ok(mut g) = self.inner.lock() {
            g.transport = transport.to_string();
        }
    }

    fn set_active_link(
        &self,
        resolver: String,
        carrier: Carrier,
        domain: String,
        healthy: usize,
        effective_max_down: u16,
    ) {
        if let Ok(mut g) = self.inner.lock() {
            g.active_resolver = resolver;
            g.active_carrier = carrier.as_str().to_ascii_uppercase();
            g.active_domain = domain;
            g.healthy_resolvers = healthy;
            g.effective_max_down = effective_max_down;
        }
    }

    fn update_pool_counts(&self, verified: usize, healthy: usize, standby: usize) {
        if let Ok(mut g) = self.inner.lock() {
            g.verified_resolvers = verified;
            g.healthy_resolvers = healthy;
            g.standby_resolvers = standby;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn update_metrics(
        &self,
        rtt_ms: u32,
        rto_ms: u32,
        loss_pct: f32,
        healthy: usize,
        effective_max_down: u16,
        active_pipeline: usize,
        verified: usize,
        standby: usize,
        ext_window: bool,
        qname_cap: usize,
        pacer_ms: u32,
        timeout_streak: u32,
        pool_entries: Vec<ResolverPoolEntry>,
    ) {
        if let Ok(mut g) = self.inner.lock() {
            g.rtt_ms = rtt_ms;
            g.rto_ms = rto_ms;
            g.loss_pct = loss_pct;
            g.healthy_resolvers = healthy;
            g.effective_max_down = effective_max_down;
            g.active_pipeline = active_pipeline;
            g.verified_resolvers = verified;
            g.standby_resolvers = standby;
            g.ext_window = ext_window;
            g.qname_cap = qname_cap;
            g.pacer_ms = pacer_ms;
            g.timeout_streak = timeout_streak;
            g.pool_entries = pool_entries;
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
            effective_max_down: g.effective_max_down,
            active_pipeline: g.active_pipeline,
            dns_errors: self.dns_errors.load(Ordering::Relaxed),
            truncated_replies: self.truncated_replies.load(Ordering::Relaxed),
            server_refused: self.server_refused.load(Ordering::Relaxed),
            verified_resolvers: g.verified_resolvers,
            candidate_count: g.candidate_count,
            standby_resolvers: g.standby_resolvers,
            transport: g.transport.clone(),
            ext_window: g.ext_window,
            qname_cap: g.qname_cap,
            pacer_ms: g.pacer_ms,
            timeout_streak: g.timeout_streak,
            pool_entries: g.pool_entries.clone(),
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
        self.tx_notify.notify_one();
        self.stats
            .rx_bytes
            .fetch_add(chunk.len() as u64, Ordering::Relaxed);
        Some(chunk)
    }

    pub async fn read_some(&mut self, dst: &mut [u8]) -> usize {
        if self.read_buf.is_empty() {
            match self.down_rx.recv().await {
                Some(chunk) => {
                    self.tx_notify.notify_one();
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
                self.tx_notify.notify_one();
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
    /// Strict FIFO overflow queue preventing silent byte drops when `down_tx` is temporarily full.
    down_pending: VecDeque<Vec<u8>>,
    down_pending_bytes: usize,
    down_fin_pending: bool,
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
            down_pending: VecDeque::new(),
            down_pending_bytes: 0,
            down_fin_pending: false,
            tx_buf: VecDeque::new(),
            tx_offset: 0,
            open_pending: Some((addr, port)),
            fin_pending: false,
            fin_offset: 0,
            rst_pending: false,
            down_closed: false,
        }
    }

    /// Flushes buffered downstream chunks in strict FIFO order without dropping any bytes.
    fn flush_down(&mut self) {
        if self.down_tx.is_none() {
            self.down_pending.clear();
            self.down_pending_bytes = 0;
            self.down_fin_pending = false;
            return;
        }
        while let Some(front) = self.down_pending.front() {
            let tx = self.down_tx.as_ref().unwrap();
            match tx.try_send(front.clone()) {
                Ok(()) => {
                    let removed = self.down_pending.pop_front().unwrap();
                    self.down_pending_bytes = self.down_pending_bytes.saturating_sub(removed.len());
                }
                Err(mpsc::error::TrySendError::Full(_)) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.down_pending.clear();
                    self.down_pending_bytes = 0;
                    self.down_tx = None;
                    self.down_closed = true;
                    self.rst_pending = true;
                    return;
                }
            }
        }
        if self.down_fin_pending && self.down_pending.is_empty() {
            self.down_fin_pending = false;
            self.down_tx = None;
            self.down_closed = true;
        }
    }

    fn deliver(&mut self, bytes: Vec<u8>, fin: bool, logs: &LogBuffer) {
        self.flush_down();
        if !bytes.is_empty() && self.down_tx.is_some() {
            if self.down_pending.is_empty() {
                let tx = self.down_tx.as_ref().unwrap();
                match tx.try_send(bytes) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(unsent)) => {
                        if self.down_pending_bytes + unsent.len() > MAX_STREAM_PENDING_BYTES {
                            logs.warn("stream", "downstream buffer exceeded 2MiB; resetting stream");
                            self.down_pending.clear();
                            self.down_pending_bytes = 0;
                            self.down_tx = None;
                            self.down_closed = true;
                            self.rst_pending = true;
                            return;
                        }
                        self.down_pending_bytes += unsent.len();
                        self.down_pending.push_back(unsent);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.down_tx = None;
                        self.down_closed = true;
                        self.rst_pending = true;
                        return;
                    }
                }
            } else {
                if self.down_pending_bytes + bytes.len() > MAX_STREAM_PENDING_BYTES {
                    logs.warn("stream", "downstream buffer exceeded 2MiB; resetting stream");
                    self.down_pending.clear();
                    self.down_pending_bytes = 0;
                    self.down_tx = None;
                    self.down_closed = true;
                    self.rst_pending = true;
                    return;
                }
                self.down_pending_bytes += bytes.len();
                self.down_pending.push_back(bytes);
            }
        }
        if fin {
            if self.down_pending.is_empty() {
                self.down_tx = None;
                self.down_closed = true;
            } else {
                self.down_fin_pending = true;
            }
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
    carrier_hint: Option<Carrier>,
    carrier_cycle_idx: usize,
    max_down_hint: u16,
    /// Largest QNAME length currently allowed on this resolver (`101..=253`).
    qname_cap: usize,
    long_timeouts: u32,
    short_ok_since_long_fail: u32,
    last_cap_probe_at: Instant,
    /// EDNS0 UDP size that works on this resolver (`0` = omit OPT RR).
    edns_hint: u16,
    stealth_needed: bool,
    use_tcp: bool,
    verified: bool,
    consecutive_fails: u32,
    /// First moment of the current uninterrupted timeout/error streak (CottenDNS timeout-only window).
    timeout_only_since: Option<Instant>,
    cooldown_until: Option<Instant>,
    last_timeout_epoch: Option<Instant>,
    /// Self-gating adaptive pacer (0 = unthrottled full speed; grows 8->200ms ONLY on overload).
    pacer_interval: Duration,
    paced_until: Option<Instant>,
    rtt_ewma_ms: f32,
    loss_ewma: f32,
    inflight: usize,
    ok_total: u64,
}

impl ResolverSlot {
    fn new(addr: SocketAddr, safe_qname: usize) -> Self {
        Self {
            addr,
            carrier_hint: None,
            carrier_cycle_idx: 0,
            max_down_hint: 1232,
            qname_cap: safe_qname.clamp(101, 253),
            long_timeouts: 0,
            short_ok_since_long_fail: 0,
            last_cap_probe_at: Instant::now(),
            edns_hint: 1232,
            stealth_needed: false,
            use_tcp: false,
            verified: false,
            consecutive_fails: 0,
            timeout_only_since: None,
            cooldown_until: None,
            last_timeout_epoch: None,
            pacer_interval: Duration::ZERO,
            paced_until: None,
            rtt_ewma_ms: 260.0,
            loss_ewma: 0.0,
            inflight: 0,
            ok_total: 0,
        }
    }

    fn effective_score(&self) -> f32 {
        self.rtt_ewma_ms * (1.0 + self.loss_ewma * 6.0)
    }

    fn is_healthy(&self, now: Instant) -> bool {
        self.cooldown_until.map(|t| t <= now).unwrap_or(true)
    }

    /// Clears all failure, cooldown, and pacing state so a freshly selected/promoted resolver
    /// never inherits a stale `timeout_only_since` timestamp from an earlier hedge timeout!
    fn reset_health(&mut self) {
        self.consecutive_fails = 0;
        self.timeout_only_since = None;
        self.last_timeout_epoch = None;
        self.cooldown_until = None;
        self.pacer_interval = Duration::ZERO;
        self.paced_until = None;
        self.long_timeouts = 0;
        self.short_ok_since_long_fail = 0;
    }

    fn is_paced(&self, now: Instant) -> bool {
        self.paced_until.map(|t| now < t).unwrap_or(false)
    }

    fn pacer_throttle(&mut self, now: Instant) {
        self.pacer_interval = if self.pacer_interval.is_zero() {
            PACER_BASE
        } else {
            (self.pacer_interval * 2).min(PACER_MAX)
        };
        self.paced_until = Some(now + self.pacer_interval);
    }

    fn pacer_recover(&mut self) {
        if self.pacer_interval.is_zero() {
            return;
        }
        let next = self.pacer_interval / 2;
        if next < PACER_BASE {
            self.pacer_interval = Duration::ZERO;
            self.paced_until = None;
        } else {
            self.pacer_interval = next;
        }
    }

    fn is_confirmed_dead(&self, now: Instant) -> bool {
        if self.consecutive_fails < DEAD_FAIL_STRIKES {
            return false;
        }
        self.timeout_only_since
            .map(|t| now.saturating_duration_since(t) >= DEAD_WINDOW)
            .unwrap_or(false)
    }

    fn dead_age(&self, now: Instant) -> Duration {
        self.timeout_only_since
            .map(|t| now.saturating_duration_since(t))
            .unwrap_or(Duration::ZERO)
    }
}

/// Locked-Primary resolver pool with CottenDNS-style self-gating pacer and confirmed-dead-only failover:
/// - **NEVER** switches away from the active locked resolver just because another IP has lower ping.
/// - **NEVER** spills traffic across random resolvers mid-stream (eliminates reorder storms!).
/// - Keeps verified standby backups warm in memory and **ONLY** rotates away from the locked primary
///   when it accumulates >= 6 timeout-only strikes AND >= 8s of ZERO valid authenticated replies
///   (or when the user manually locks a different resolver from the app).
struct ResolverPool {
    slots: Vec<ResolverSlot>,
    locked_addr: Option<SocketAddr>,
    default_safe_qname: usize,
    max_qname_limit: usize,
    iran_safe: bool,
}

impl ResolverPool {
    fn new(addrs: &[SocketAddr], safe_qname: usize, max_qname: usize, iran_safe: bool) -> Self {
        Self {
            slots: addrs
                .iter()
                .copied()
                .map(|a| ResolverSlot::new(a, safe_qname))
                .collect(),
            locked_addr: None,
            default_safe_qname: safe_qname.clamp(101, 253),
            max_qname_limit: max_qname.clamp(101, 253),
            iran_safe,
        }
    }

    fn locked_idx(&self) -> Option<usize> {
        let target = self.locked_addr?;
        self.slots.iter().position(|s| s.addr == target)
    }

    fn lock_to(&mut self, addr: SocketAddr) -> Option<usize> {
        let idx = self.slots.iter().position(|s| s.addr == addr)?;
        self.locked_addr = Some(addr);
        self.slots[idx].reset_health();
        Some(idx)
    }

    fn apply_discovered(&mut self, found: &[DiscoveredResolver]) -> usize {
        let mut added = 0usize;
        let now = Instant::now();
        for d in found {
            let eff_qname = if self.iran_safe {
                101
            } else {
                d.max_qname.clamp(101, self.max_qname_limit)
            };
            let eff_down = if self.iran_safe && !d.use_tcp {
                512
            } else {
                d.max_udp_payload.clamp(512, if d.use_tcp { 4096 } else { 1232 })
            };
            if let Some(s) = self.slots.iter_mut().find(|x| x.addr == d.addr) {
                if !s.verified {
                    added += 1;
                }
                // Never clobber the active locked resolver's working carrier/budget while it's live,
                // EXCEPT allow upgrading QNAME cap upward once background scan proves a larger one works!
                if self.locked_addr == Some(d.addr) && s.ok_total > 0 && s.consecutive_fails == 0 {
                    s.verified = true;
                    if !self.iran_safe && eff_qname > s.qname_cap {
                        s.qname_cap = eff_qname;
                        s.last_cap_probe_at = now;
                    }
                    continue;
                }
                s.carrier_hint = Some(d.carrier);
                s.carrier_cycle_idx = AUTO_CARRIER_ORDER
                    .iter()
                    .position(|&c| c == d.carrier)
                    .unwrap_or(0);
                s.max_down_hint = eff_down;
                s.qname_cap = eff_qname;
                s.edns_hint = d.edns_used;
                s.stealth_needed = d.stealth_needed;
                s.use_tcp = d.use_tcp;
                s.verified = d.verified;
                s.consecutive_fails = 0;
                s.timeout_only_since = None;
                s.cooldown_until = None;
                let rtt = d.rtt_ms.max(10) as f32;
                if s.ok_total == 0 {
                    s.rtt_ewma_ms = rtt;
                } else {
                    s.rtt_ewma_ms = s.rtt_ewma_ms * 0.6 + rtt * 0.4;
                }
                s.last_cap_probe_at = now;
            } else {
                added += 1;
                let mut s = ResolverSlot::new(d.addr, self.default_safe_qname);
                s.carrier_hint = Some(d.carrier);
                s.carrier_cycle_idx = AUTO_CARRIER_ORDER
                    .iter()
                    .position(|&c| c == d.carrier)
                    .unwrap_or(0);
                s.max_down_hint = eff_down;
                s.qname_cap = eff_qname;
                s.edns_hint = d.edns_used;
                s.stealth_needed = d.stealth_needed;
                s.use_tcp = d.use_tcp;
                s.verified = d.verified;
                s.rtt_ewma_ms = d.rtt_ms.max(10) as f32;
                s.last_cap_probe_at = now;
                self.slots.push(s);
            }
        }
        self.slots.sort_by(|a, b| {
            let a_lock = self.locked_addr == Some(a.addr);
            let b_lock = self.locked_addr == Some(b.addr);
            (!a_lock)
                .cmp(&(!b_lock))
                .then_with(|| (!a.verified).cmp(&(!b.verified)))
                .then_with(|| a.use_tcp.cmp(&b.use_tcp))
                .then_with(|| a.effective_score().total_cmp(&b.effective_score()))
        });
        if self.locked_addr.is_none() {
            self.locked_addr = self.slots.iter().find(|s| s.verified).map(|s| s.addr);
        }
        added
    }

    fn reset_cooldowns(&mut self) {
        for s in &mut self.slots {
            s.consecutive_fails = 0;
            s.timeout_only_since = None;
            s.cooldown_until = None;
            s.last_timeout_epoch = None;
            s.loss_ewma = 0.0;
            s.pacer_interval = Duration::ZERO;
            s.paced_until = None;
            s.inflight = 0;
            s.long_timeouts = 0;
            s.short_ok_since_long_fail = 0;
        }
    }

    fn on_send(&mut self, idx: usize) {
        if let Some(s) = self.slots.get_mut(idx) {
            s.inflight = s.inflight.saturating_add(1);
        }
    }

    fn on_inflight_done(&mut self, idx: usize) {
        if let Some(s) = self.slots.get_mut(idx) {
            s.inflight = s.inflight.saturating_sub(1);
        }
    }

    /// Always returns the **locked primary** resolver. Never changes resolvers opportunistically!
    fn pick_locked(&mut self, default_carrier: Carrier) -> (usize, SocketAddr, Carrier) {
        if let Some(li) = self.locked_idx() {
            let s = &self.slots[li];
            return (li, s.addr, s.carrier_hint.unwrap_or(default_carrier));
        }
        let fallback_idx = self
            .slots
            .iter()
            .position(|s| s.verified)
            .unwrap_or(0);
        let s = &self.slots[fallback_idx];
        self.locked_addr = Some(s.addr);
        (fallback_idx, s.addr, s.carrier_hint.unwrap_or(default_carrier))
    }

    /// Returns the best verified healthy standby backup (matching TCP/UDP transport) for
    /// Happy-Eyeballs hedging whenever the primary resolver stalls or enters pacing.
    fn pick_hedge_backup(
        &self,
        primary_idx: usize,
        default_carrier: Carrier,
        now: Instant,
    ) -> Option<(usize, SocketAddr, Carrier)> {
        let primary_tcp = self.slots.get(primary_idx)?.use_tcp;
        self.slots
            .iter()
            .enumerate()
            .filter(|(i, s)| {
                *i != primary_idx && s.verified && s.use_tcp == primary_tcp && s.is_healthy(now)
            })
            .min_by(|(_, a), (_, b)| {
                a.is_paced(now)
                    .cmp(&b.is_paced(now))
                    .then_with(|| a.effective_score().total_cmp(&b.effective_score()))
            })
            .map(|(i, s)| (i, s.addr, s.carrier_hint.unwrap_or(default_carrier)))
    }

    fn has_healthy_standby(&self, primary_idx: usize, now: Instant) -> bool {
        let Some(p) = self.slots.get(primary_idx) else {
            return false;
        };
        let primary_tcp = p.use_tcp;
        self.slots.iter().enumerate().any(|(i, s)| {
            i != primary_idx && s.verified && s.use_tcp == primary_tcp && s.is_healthy(now)
        })
    }

    /// Promotes a proven-alive standby resolver immediately when the primary is struggling,
    /// avoiding dead air and reconnects while keeping all TCP streams intact.
    fn promote_standby_if_primary_stalled(
        &mut self,
        standby_idx: usize,
        now: Instant,
    ) -> Option<(SocketAddr, SocketAddr)> {
        let li = self.locked_idx()?;
        if standby_idx == li {
            return None;
        }
        let primary_stalled = self.slots[li].consecutive_fails >= DEAD_FAIL_STRIKES
            || (self.slots[li].consecutive_fails >= 2
                && self.slots[li].dead_age(now) >= FAST_PROMOTE_SILENCE);
        if !primary_stalled {
            return None;
        }
        let old_addr = self.slots[li].addr;
        let new_addr = self.slots[standby_idx].addr;
        self.slots[li].reset_health();
        self.slots[li].cooldown_until = Some(now + Duration::from_secs(20));
        self.slots[standby_idx].reset_health();
        self.locked_addr = Some(new_addr);
        Some((old_addr, new_addr))
    }

    /// Checks whether the locked primary is **confirmed dead** (`>= 4` strikes AND `>= 5s`
    /// with zero valid authenticated replies). If so, switches to the best verified healthy standby
    /// and resets health counters on BOTH slots so stale timestamps can never cascade!
    fn maybe_failover_if_dead(
        &mut self,
        now: Instant,
    ) -> Option<(SocketAddr, SocketAddr, u64, u32)> {
        let li = self.locked_idx()?;
        if !self.slots[li].is_confirmed_dead(now) {
            return None;
        }
        let old_addr = self.slots[li].addr;
        let dead_secs = self.slots[li].dead_age(now).as_secs();
        let strikes = self.slots[li].consecutive_fails;
        let old_tcp = self.slots[li].use_tcp;

        let next_idx = self
            .slots
            .iter()
            .enumerate()
            .filter(|(i, s)| *i != li && s.verified && s.use_tcp == old_tcp && s.is_healthy(now))
            .min_by(|(_, a), (_, b)| a.effective_score().total_cmp(&b.effective_score()))
            .map(|(i, _)| i)?;

        // Cool down the confirmed-dead resolver for 20s and fully reset both old & new slots!
        self.slots[li].reset_health();
        self.slots[li].cooldown_until = Some(now + Duration::from_secs(20));
        self.slots[next_idx].reset_health();

        let new_addr = self.slots[next_idx].addr;
        self.locked_addr = Some(new_addr);
        Some((old_addr, new_addr, dead_secs, strikes))
    }

    fn record_rtt(&mut self, idx: usize, rtt: Duration) {
        if let Some(s) = self.slots.get_mut(idx) {
            let ms = rtt.as_millis().clamp(1, 5000) as f32;
            if s.ok_total <= 1 {
                s.rtt_ewma_ms = ms;
            } else {
                s.rtt_ewma_ms = s.rtt_ewma_ms * 0.80 + ms * 0.20;
            }
        }
    }

    /// Valid authenticated reply (including late replies from `late_qids`!):
    /// retracts timeout window, clears failure streak, and halves pacer interval back toward 0ms!
    fn mark_ok(&mut self, idx: usize, qname_len: usize, now: Instant) {
        let max_q = self.max_qname_limit;
        let iran_safe = self.iran_safe;
        if let Some(s) = self.slots.get_mut(idx) {
            s.consecutive_fails = 0;
            s.timeout_only_since = None;
            s.cooldown_until = None;
            s.last_timeout_epoch = None;
            s.loss_ewma *= 0.90;
            s.ok_total = s.ok_total.saturating_add(1);
            s.pacer_recover();
            if qname_len <= 105 && s.long_timeouts > 0 {
                s.short_ok_since_long_fail = s.short_ok_since_long_fail.saturating_add(1);
                // Short-name canary succeeded while long names timed out -> step down QNAME cap!
                if s.short_ok_since_long_fail >= 2 && s.long_timeouts >= 2 && s.qname_cap > 101 {
                    s.qname_cap = step_down_qname(s.qname_cap);
                    s.long_timeouts = 0;
                    s.short_ok_since_long_fail = 0;
                    s.last_cap_probe_at = now;
                }
            } else if qname_len > 120 {
                s.long_timeouts = 0;
                s.short_ok_since_long_fail = 0;
            }
            // Gently recover QNAME cap upward after 60s of clean low-loss operation (when not Iran-safe locked).
            if !iran_safe
                && s.qname_cap < max_q
                && s.loss_ewma < 0.03
                && now.duration_since(s.last_cap_probe_at) >= Duration::from_secs(60)
            {
                s.qname_cap = step_up_qname(s.qname_cap, max_q);
                s.last_cap_probe_at = now;
            }
        }
    }

    /// Steps down `max_down_hint` / `edns_hint` for ONE truncating resolver.
    fn step_down_resolver_udp(&mut self, idx: usize) -> Option<u16> {
        let s = self.slots.get_mut(idx)?;
        if s.use_tcp {
            return None;
        }
        let next = step_down_max_udp(s.max_down_hint)?;
        s.max_down_hint = next;
        if next <= 512 {
            s.edns_hint = if s.edns_hint > 512 { 512 } else { 0 };
        } else if s.edns_hint > next {
            s.edns_hint = next;
        }
        Some(next)
    }

    /// Records a timeout/RCODE event on `idx`.
    /// - On a **hedged standby** (`idx != locked_idx`), ONLY applies a short 10s cooldown without
    ///   polluting `timeout_only_since` or `consecutive_fails` (permanently fixes instant cascade).
    /// - On the **locked primary**, feeds the self-gating pacer and timeout-only window.
    fn mark_fail(
        &mut self,
        idx: usize,
        qname_len: usize,
        now: Instant,
        auto_carrier_allowed: bool,
    ) -> Option<Carrier> {
        let is_locked = self.locked_idx() == Some(idx);
        let has_backup = self.has_healthy_standby(idx, now);
        let Some(s) = self.slots.get_mut(idx) else {
            return None;
        };
        if !is_locked {
            s.loss_ewma = (s.loss_ewma * 0.85 + 0.15).min(0.8);
            s.cooldown_until = Some(now + Duration::from_secs(10));
            return None;
        }
        s.pacer_throttle(now);
        s.loss_ewma = (s.loss_ewma * 0.85 + 0.15).min(0.8);
        if qname_len > 120 {
            s.long_timeouts = s.long_timeouts.saturating_add(1);
        }

        // Start timeout-only window at first uninterrupted failure on the active primary.
        if s.timeout_only_since.is_none() {
            s.timeout_only_since = Some(now);
        }

        // Debounce burst timeouts: at most one strike per 900ms per resolver.
        if let Some(prev) = s.last_timeout_epoch {
            if now.duration_since(prev) < Duration::from_millis(900) {
                return None;
            }
        }
        s.last_timeout_epoch = Some(now);
        s.consecutive_fails = s.consecutive_fails.saturating_add(1);

        // Rotate carrier only if this resolver has no healthy backup to fail over to.
        if auto_carrier_allowed && !has_backup && !s.use_tcp && s.consecutive_fails == 3 {
            let next_idx = (s.carrier_cycle_idx + 1) % AUTO_CARRIER_ORDER.len();
            s.carrier_cycle_idx = next_idx;
            let next_c = AUTO_CARRIER_ORDER[next_idx];
            s.carrier_hint = Some(next_c);
            return Some(next_c);
        }
        None
    }

    fn snapshot_entries(&self, default_carrier: Carrier) -> Vec<ResolverPoolEntry> {
        let mut out: Vec<ResolverPoolEntry> = self
            .slots
            .iter()
            .filter(|s| s.verified || self.locked_addr == Some(s.addr))
            .take(12)
            .map(|s| ResolverPoolEntry {
                addr: s.addr.to_string(),
                carrier: s.carrier_hint.unwrap_or(default_carrier).as_str().to_ascii_uppercase(),
                rtt_ms: s.rtt_ewma_ms.round().max(0.0) as u32,
                loss_pct: (s.loss_ewma * 100.0).clamp(0.0, 100.0),
                qname_cap: s.qname_cap,
                max_down: s.max_down_hint,
                pacer_ms: s.pacer_interval.as_millis() as u32,
                locked: self.locked_addr == Some(s.addr),
                verified: s.verified,
                failures: s.consecutive_fails,
            })
            .collect();
        out.sort_by_key(|e| (!e.locked, !e.verified, e.rtt_ms));
        out
    }

    fn verified_count(&self) -> usize {
        self.slots.iter().filter(|s| s.verified).count()
    }

    fn healthy_verified_count(&self, now: Instant) -> usize {
        self.slots
            .iter()
            .filter(|s| s.verified && s.is_healthy(now))
            .count()
    }

    fn healthy_count(&self, now: Instant) -> usize {
        self.slots.iter().filter(|s| s.is_healthy(now)).count()
    }

    fn ordered_handshake_candidates(&self) -> Vec<(usize, SocketAddr, Option<Carrier>, u16, u16, bool, bool, usize)> {
        let mut out: Vec<(usize, &ResolverSlot)> = self.slots.iter().enumerate().collect();
        out.sort_by(|(_, a), (_, b)| {
            let a_lock = self.locked_addr == Some(a.addr);
            let b_lock = self.locked_addr == Some(b.addr);
            (!a_lock)
                .cmp(&(!b_lock))
                .then_with(|| (!a.verified).cmp(&(!b.verified)))
                .then_with(|| a.use_tcp.cmp(&b.use_tcp))
                .then_with(|| a.effective_score().total_cmp(&b.effective_score()))
        });
        out.into_iter()
            .take(16)
            .map(|(i, s)| {
                (
                    i,
                    s.addr,
                    s.carrier_hint,
                    s.max_down_hint,
                    s.edns_hint,
                    s.stealth_needed,
                    s.use_tcp,
                    s.qname_cap,
                )
            })
            .collect()
    }

    fn pick_any(&self, now: Instant) -> SocketAddr {
        if let Some(li) = self.locked_idx() {
            return self.slots[li].addr;
        }
        self.slots
            .iter()
            .filter(|s| s.is_healthy(now))
            .min_by(|a, b| {
                (!a.verified)
                    .cmp(&(!b.verified))
                    .then_with(|| a.effective_score().total_cmp(&b.effective_score()))
            })
            .or_else(|| self.slots.first())
            .map(|s| s.addr)
            .unwrap()
    }
}

fn step_down_qname(cur: usize) -> usize {
    if cur > 180 {
        180
    } else if cur > 140 {
        140
    } else {
        101
    }
}

fn step_up_qname(cur: usize, max_q: usize) -> usize {
    let next = if cur < 140 {
        140
    } else if cur < 180 {
        180
    } else {
        253
    };
    next.min(max_q)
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
    net_reset_flag: Arc<AtomicBool>,
    system_dns: Arc<Mutex<Vec<SocketAddr>>>,
    pin_request: Arc<Mutex<Option<SocketAddr>>>,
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

    /// Triggers a clean socket rebind & reconnect after Android switches Wi-Fi <-> Mobile Data.
    pub fn request_network_reset(&self) {
        self.net_reset_flag.store(true, Ordering::Relaxed);
        self.tx_notify.notify_waiters();
    }

    /// Updates the current network's ISP DNS servers (called on Android handover).
    pub fn update_system_dns(&self, list: Vec<SocketAddr>) {
        if let Ok(mut g) = self.system_dns.lock() {
            *g = list;
        }
    }

    /// Manually locks the active tunnel to a specific standby resolver in the pool.
    pub fn pin_resolver(&self, addr: SocketAddr) {
        if let Ok(mut g) = self.pin_request.lock() {
            *g = Some(addr);
        }
        self.tx_notify.notify_waiters();
    }

    /// Performs an end-to-end health check through the active tunnel (DNS + HTTP 204).
    pub async fn self_test(&self, remote_dns: SocketAddr, timeout: Duration) -> SelfTestReport {
        let dns_server = remote_dns.to_string();
        let mut report = SelfTestReport {
            dns_ok: false,
            dns_rtt_ms: 0,
            dns_server: dns_server.clone(),
            dns_answers: 0,
            dns_error: String::new(),
            http_ok: false,
            http_rtt_ms: 0,
            http_status: 0,
            http_target: "http://cp.cloudflare.com/generate_204".into(),
            http_error: String::new(),
        };

        // Test 1: DNS-over-TCP for example.com via remote_dns inside the tunnel.
        let dns_start = Instant::now();
        let dns_res: Result<usize, String> = async {
            let addr = match remote_dns.ip() {
                IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
                IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
            };
            let mut st = self.open_stream(addr, remote_dns.port()).await?;
            let qid = (OsRng.next_u32() as u16).max(1);
            let mut q = Vec::with_capacity(32);
            q.extend_from_slice(&qid.to_be_bytes());
            q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
            q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
            let mut framed = Vec::with_capacity(2 + q.len());
            framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
            framed.extend_from_slice(&q);
            st.write_all(&framed).await?;
            let mut len_buf = [0u8; 2];
            let mut got = 0;
            while got < 2 {
                let n = st.read_some(&mut len_buf[got..]).await;
                if n == 0 {
                    return Err("EOF reading DNS length".into());
                }
                got += n;
            }
            let rlen = u16::from_be_bytes(len_buf) as usize;
            if rlen < 12 || rlen > 4096 {
                return Err(format!("invalid DNS reply length {rlen}"));
            }
            let mut resp = vec![0u8; rlen];
            let mut rgot = 0;
            while rgot < rlen {
                let n = st.read_some(&mut resp[rgot..]).await;
                if n == 0 {
                    return Err("EOF reading DNS body".into());
                }
                rgot += n;
            }
            st.shutdown_write().await;
            let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
            let rcode = resp[3] & 0x0F;
            if rcode != 0 {
                return Err(format!("DNS rcode={rcode}"));
            }
            Ok(ancount)
        }
        .await;
        match tokio::time::timeout(timeout, async { dns_res }).await {
            Ok(Ok(an)) => {
                report.dns_ok = true;
                report.dns_answers = an;
                report.dns_rtt_ms = dns_start.elapsed().as_millis().min(u32::MAX as u128) as u32;
            }
            Ok(Err(e)) => report.dns_error = e,
            Err(_) => report.dns_error = "timeout".into(),
        }

        // Test 2: HTTP 204 check through tunnel (domain-based so it also tests server egress DNS).
        let http_start = Instant::now();
        let http_res: Result<u16, String> = async {
            let mut st = self
                .open_stream(TargetAddr::Domain("cp.cloudflare.com".into()), 80)
                .await?;
            st.write_all(
                b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\nUser-Agent: ReiDns/0.2\r\n\r\n",
            )
            .await?;
            st.shutdown_write().await;
            let mut head = Vec::with_capacity(256);
            while head.len() < 64 {
                let Some(chunk) = st.read_chunk().await else {
                    break;
                };
                head.extend_from_slice(&chunk);
                if head.windows(2).any(|w| w == b"\r\n") {
                    break;
                }
            }
            let s = String::from_utf8_lossy(&head);
            let status_line = s.lines().next().unwrap_or("");
            let code = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|c| c.parse::<u16>().ok())
                .ok_or_else(|| format!("unexpected HTTP reply: {status_line}"))?;
            Ok(code)
        }
        .await;
        match tokio::time::timeout(timeout, async { http_res }).await {
            Ok(Ok(code)) => {
                report.http_ok = (200..400).contains(&code);
                report.http_status = code;
                report.http_rtt_ms = http_start.elapsed().as_millis().min(u32::MAX as u128) as u32;
                if !report.http_ok {
                    report.http_error = format!("HTTP {code}");
                }
            }
            Ok(Err(e)) => report.http_error = e,
            Err(_) => report.http_error = "timeout".into(),
        }

        report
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
    let stats = Arc::new(TunnelStats::new(
        profile.resolvers.len(),
        profile.candidate_resolvers.len(),
    ));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let net_reset_flag = Arc::new(AtomicBool::new(false));
    let system_dns = Arc::new(Mutex::new(profile.system_dns.clone()));
    let pin_request = Arc::new(Mutex::new(None));
    let client = TunnelClient {
        cmd_tx,
        tx_notify: Arc::clone(&tx_notify),
        next_stream_id: Arc::new(AtomicU64::new(1)),
        stats: Arc::clone(&stats),
        logs: Arc::clone(&logs),
        stop_flag: Arc::clone(&stop_flag),
        net_reset_flag: Arc::clone(&net_reset_flag),
        system_dns: Arc::clone(&system_dns),
        pin_request: Arc::clone(&pin_request),
    };

    let task = tokio::spawn(run_engine_loop(
        profile,
        cmd_rx,
        tx_notify,
        stats,
        logs,
        stop_flag,
        net_reset_flag,
        system_dns,
        pin_request,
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

struct DualUdp {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
}

impl DualUdp {
    async fn bind_for(resolvers: &[SocketAddr], protect: &Option<ProtectSocketFn>) -> Result<Self, String> {
        let need_v6 = resolvers.iter().any(|r| r.is_ipv6());
        let v4 = UdpSocket::bind("0.0.0.0:0")
            .await
            .ok()
            .map(|s| {
                protect_udp_sock(&s, protect);
                s
            });
        // Bind IPv6 opportunistically without failing IPv4-only mobile networks.
        let v6 = if need_v6 || v4.is_none() {
            UdpSocket::bind("[::]:0").await.ok().map(|s| {
                protect_udp_sock(&s, protect);
                s
            })
        } else {
            None
        };
        if v4.is_none() && v6.is_none() {
            return Err("failed to bind UDPv4 or UDPv6 socket".into());
        }
        Ok(Self { v4, v6 })
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        match (target.is_ipv6(), &self.v6, &self.v4) {
            (true, Some(s), _) => s.send_to(buf, target).await,
            (false, _, Some(s)) => s.send_to(buf, target).await,
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "no UDP socket matching resolver family",
            )),
        }
    }

    async fn recv_one(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        match (&self.v4, &self.v6) {
            (Some(v4), None) => v4.recv_from(buf).await.map(|(n, _)| n),
            (None, Some(v6)) => v6.recv_from(buf).await.map(|(n, _)| n),
            (Some(v4), Some(v6)) => loop {
                tokio::select! {
                    r = v4.readable() => {
                        r?;
                        match v4.try_recv_from(buf) {
                            Ok((n, _)) => return Ok(n),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    r = v6.readable() => {
                        r?;
                        match v6.try_recv_from(buf) {
                            Ok((n, _)) => return Ok(n),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                            Err(e) => return Err(e),
                        }
                    }
                }
            },
            (None, None) => std::future::pending().await,
        }
    }

    fn try_recv_one(&self, buf: &mut [u8]) -> Option<usize> {
        if let Some(v4) = &self.v4 {
            if let Ok((n, _)) = v4.try_recv_from(buf) {
                return Some(n);
            }
        }
        if let Some(v6) = &self.v6 {
            if let Ok((n, _)) = v6.try_recv_from(buf) {
                return Some(n);
            }
        }
        None
    }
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

struct TcpQueryReq {
    r_idx: usize,
    qwire: Vec<u8>,
}

/// Persistent RFC 1035/7766 multiplexed TCP/53 connection pool (max `2` keep-alive sockets per
/// resolver). Eliminates the 128-socket SYN flood, `EOF`, and `SERVFAIL` storms on Iranian DNS!
struct TcpDnsPool {
    conns: HashMap<SocketAddr, Vec<mpsc::Sender<TcpQueryReq>>>,
    rr: HashMap<SocketAddr, usize>,
    reply_tx: mpsc::Sender<(u16, usize, Vec<u8>)>,
    protect: Option<ProtectSocketFn>,
}

impl TcpDnsPool {
    fn new(reply_tx: mpsc::Sender<(u16, usize, Vec<u8>)>, protect: Option<ProtectSocketFn>) -> Self {
        Self {
            conns: HashMap::new(),
            rr: HashMap::new(),
            reply_tx,
            protect,
        }
    }

    fn spawn_worker(
        resolver: SocketAddr,
        reply_tx: mpsc::Sender<(u16, usize, Vec<u8>)>,
        protect: Option<ProtectSocketFn>,
    ) -> mpsc::Sender<TcpQueryReq> {
        let (tx, mut rx) = mpsc::channel::<TcpQueryReq>(64);
        tokio::spawn(async move {
            let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(resolver)).await
            else {
                return;
            };
            protect_tcp_sock(&stream, &protect);
            let _ = stream.set_nodelay(true);
            let (mut rd, mut wr) = stream.into_split();

            let reader_reply = reply_tx.clone();
            let reader = tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                loop {
                    let read_res = tokio::time::timeout(
                        Duration::from_secs(12),
                        rd.read_exact(&mut len_buf),
                    )
                    .await;
                    let Ok(Ok(_)) = read_res else {
                        break;
                    };
                    let rlen = u16::from_be_bytes(len_buf) as usize;
                    if rlen < 12 || rlen > 16384 {
                        break;
                    }
                    let mut out = vec![0u8; rlen];
                    let Ok(Ok(_)) =
                        tokio::time::timeout(Duration::from_secs(5), rd.read_exact(&mut out)).await
                    else {
                        break;
                    };
                    let rid = u16::from_be_bytes([out[0], out[1]]);
                    if reader_reply.send((rid, 0, out)).await.is_err() {
                        break;
                    }
                }
            });

            while let Some(req) = rx.recv().await {
                if reader.is_finished() {
                    break;
                }
                let qlen = (req.qwire.len() as u16).to_be_bytes();
                let write_res = tokio::time::timeout(Duration::from_millis(2500), async {
                    wr.write_all(&qlen).await?;
                    wr.write_all(&req.qwire).await
                })
                .await;
                if !matches!(write_res, Ok(Ok(_))) {
                    break;
                }
                let _ = req.r_idx;
            }
            reader.abort();
        });
        tx
    }

    fn send(&mut self, resolver: SocketAddr, r_idx: usize, qwire: Vec<u8>) {
        let list = self.conns.entry(resolver).or_default();
        list.retain(|tx| !tx.is_closed());
        while list.len() < TCP_CONNS_PER_RESOLVER {
            list.push(Self::spawn_worker(
                resolver,
                self.reply_tx.clone(),
                self.protect.clone(),
            ));
        }
        let cursor = self.rr.entry(resolver).or_insert(0);
        let pick = *cursor % list.len();
        *cursor = cursor.wrapping_add(1);
        let _ = list[pick].try_send(TcpQueryReq { r_idx, qwire });
    }
}

/// Adaptive 5-wave discovery: always prioritizes the current operator's `system_dns` + active
/// resolvers first (~0.5s fast path), then scans the imported candidate file with stratified
/// sampling, multi-carrier fallback, stealth/no-EDNS rescue, and automatic TCP/53 rescue.
#[allow(clippy::too_many_arguments)]
async fn select_carrier(
    profile: &ResolvedProfile,
    pool: &mut ResolverPool,
    system_dns: &[SocketAddr],
    protect: &Option<ProtectSocketFn>,
    stats: &TunnelStats,
    logs: &LogBuffer,
    stop_flag: &AtomicBool,
    force_full_scan: bool,
) -> Option<(Carrier, usize, u32, bool, bool)> {
    stats.set_state(EngineState::Probing);
    let domain = &profile.uri.domains[0];

    // Build Wave 1 list: cached last-known-good FIRST, then current operator DNS, then active resolvers.
    let mut wave1: Vec<SocketAddr> =
        Vec::with_capacity(profile.cached_resolvers.len() + system_dns.len() + profile.resolvers.len());
    for &sa in profile
        .cached_resolvers
        .iter()
        .chain(system_dns.iter())
        .chain(profile.resolvers.iter())
    {
        if !wave1.contains(&sa) {
            wave1.push(sa);
        }
    }

    // Wave 1 (WhiteDNS-fast): probe cached + operator DNS + active resolvers and connect on
    // the very first verified reply (within a 220ms grace window to grab the fastest peer)!
    if !force_full_scan {
        logs.info(
            "probe",
            format!(
                "fast-probing {} priority resolver(s) ({} cached, {} operator DNS, tcp={})...",
                wave1.len(),
                profile.cached_resolvers.len(),
                system_dns.len(),
                profile.tcp_dns
            ),
        );
        let fast = discover_live_resolvers_adaptive(
            &wave1,
            domain,
            &profile.uri.pubkey,
            profile.encoding,
            profile.carrier,
            profile.stealth,
            profile.edns_udp_size,
            profile.tcp_dns,
            true,
            2,
            Duration::from_millis(900),
            protect.clone(),
            stop_flag,
        )
        .await;
        if !fast.is_empty() {
            pool.apply_discovered(&fast);
            let now = Instant::now();
            let v = pool.verified_count();
            stats.update_pool_counts(v, pool.healthy_count(now), v.saturating_sub(1));
            let top = &fast[0];
            let idx = pool.slots.iter().position(|s| s.addr == top.addr).unwrap_or(0);
            let tlabel = if top.use_tcp {
                "TCP"
            } else if top.stealth_needed {
                "UDP/STEALTH"
            } else {
                "UDP"
            };
            stats.set_transport(tlabel);
            logs.info(
                "probe",
                format!(
                    "verified {v} live resolver(s); locked={} carrier={} rtt={}ms qname={} ans={}B edns={}B via={tlabel}",
                    top.addr,
                    top.carrier.as_str(),
                    top.rtt_ms,
                    top.max_qname,
                    top.max_udp_payload,
                    top.edns_used
                ),
            );
            return Some((top.carrier, idx, top.rtt_ms, top.use_tcp, top.stealth_needed));
        }
    }

    // Wave 2: scan full candidate pool (system DNS + active + imported `.txt` list) with 5-wave rescue!
    if profile.auto_discover && (!profile.candidate_resolvers.is_empty() || !system_dns.is_empty()) {
        let mut scan_list: Vec<SocketAddr> = Vec::with_capacity(system_dns.len() + profile.candidate_resolvers.len());
        for &sa in system_dns.iter().chain(profile.candidate_resolvers.iter()) {
            if !scan_list.contains(&sa) && (force_full_scan || !wave1.contains(&sa)) {
                scan_list.push(sa);
            }
        }
        if !scan_list.is_empty() {
            logs.info(
                "probe",
                format!(
                    "auto-discovering across {} candidate(s) (multi-carrier + stealth/no-EDNS + TCP/53 rescue)...",
                    scan_list.len()
                ),
            );
            let found = discover_live_resolvers_adaptive(
                &scan_list,
                domain,
                &profile.uri.pubkey,
                profile.encoding,
                profile.carrier,
                profile.stealth,
                profile.edns_udp_size,
                profile.tcp_dns,
                true,
                3,
                Duration::from_millis(1100),
                protect.clone(),
                stop_flag,
            )
            .await;
            if !found.is_empty() {
                pool.apply_discovered(&found);
                let now = Instant::now();
                let v = pool.verified_count();
                stats.update_pool_counts(v, pool.healthy_count(now), v.saturating_sub(1));
                let top = &found[0];
                let idx = pool.slots.iter().position(|s| s.addr == top.addr).unwrap_or(0);
                let tlabel = if top.use_tcp {
                    "TCP"
                } else if top.stealth_needed {
                    "UDP/STEALTH"
                } else {
                    "UDP"
                };
                stats.set_transport(tlabel);
                logs.info(
                    "probe",
                    format!(
                        "discovered {v} live resolver(s)! sticky={} carrier={} rtt={}ms max_udp={}B edns={}B via={tlabel}",
                        top.addr,
                        top.carrier.as_str(),
                        top.rtt_ms,
                        top.max_udp_payload,
                        top.edns_used
                    ),
                );
                return Some((top.carrier, idx, top.rtt_ms, top.use_tcp, top.stealth_needed));
            }
        }
    }

    if stop_flag.load(Ordering::Relaxed) {
        return None;
    }
    let fallback_carrier = profile.carrier.unwrap_or(AUTO_CARRIER_ORDER[0]);
    let tlabel = if profile.tcp_dns { "TCP" } else { "UDP" };
    stats.set_transport(tlabel);
    logs.warn(
        "probe",
        format!(
            "no resolver passed full handshake verify; trying direct {} ({tlabel}) handshake",
            fallback_carrier.as_str()
        ),
    );
    Some((fallback_carrier, 0, 280, profile.tcp_dns, profile.stealth))
}

struct ActiveSession {
    sid: u32,
    keys: SessionKeys,
    carrier: Carrier,
    use_tcp: bool,
    stealth: bool,
    allow_compress: bool,
    allow_fec: bool,
    ext_window: bool,
    max_rwnd: u16,
    max_up: usize,
    max_up_body: usize,
    effective_max_down: u16,
    live_pipe_cap: usize,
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

#[allow(clippy::too_many_arguments)]
async fn perform_handshake(
    profile: &ResolvedProfile,
    pool: &mut ResolverPool,
    preferred_carrier: Carrier,
    preferred_idx: usize,
    seed_rtt_ms: u32,
    max_down_cap: u16,
    use_tcp: bool,
    stealth_active: bool,
    protect: &Option<ProtectSocketFn>,
    stats: &TunnelStats,
    logs: &LogBuffer,
    stop_flag: &AtomicBool,
) -> Result<(ActiveSession, DualUdp), String> {
    stats.set_state(EngineState::Handshaking);
    let server_pub =
        parse_server_pubkey(&profile.uri.pubkey).map_err(|e| format!("bad server pubkey: {e}"))?;
    let max_up_full = profile
        .uri
        .domains
        .iter()
        .map(|d| max_upstream_payload(d, profile.encoding, stealth_active))
        .min()
        .unwrap_or(0);
    let up_overhead = OUTER_DATA_HDR_LEN + AEAD_TAG_LEN + INNER_HDR_LEN;
    if max_up_full <= up_overhead + 16 {
        return Err(format!(
            "domain too long for upstream payload ({max_up_full}B; try shorter domain or speed mode)"
        ));
    }

    let ordered = pool.ordered_handshake_candidates();
    let addrs: Vec<SocketAddr> = pool.slots.iter().map(|s| s.addr).collect();
    let sock = DualUdp::bind_for(&addrs, protect).await?;
    let mut recv_buf = vec![0u8; 4096];

    let mut last_err = String::from("handshake timed out");
    for (r_idx, resolver, carrier_hint, max_down_hint, edns_hint, slot_stealth, slot_tcp, slot_qname) in ordered {
        let eff_tcp = use_tcp || slot_tcp;
        let eff_stealth = stealth_active || slot_stealth;
        let max_up = if eff_tcp {
            max_up_full
        } else {
            profile
                .uri
                .domains
                .iter()
                .map(|d| max_upstream_payload_with_qname(d, profile.encoding, eff_stealth, slot_qname))
                .min()
                .unwrap_or(max_up_full)
                .max(up_overhead + 16)
                .min(max_up_full)
        };
        let carriers: Vec<Carrier> = if let Some(forced) = profile.carrier {
            vec![forced]
        } else if let Some(h) = carrier_hint {
            vec![h]
        } else {
            let mut v = vec![preferred_carrier];
            for &c in AUTO_CARRIER_ORDER {
                if c != preferred_carrier {
                    v.push(c);
                }
            }
            v
        };
        let requested_down = if eff_tcp {
            4096
        } else {
            max_down_cap
                .min(max_down_hint.max(512))
                .clamp(512, profile.edns_udp_size.min(1232))
        };
        let edns_to_send = if eff_tcp || edns_hint == 0 {
            0
        } else {
            profile.edns_udp_size.min(edns_hint).clamp(512, 1232)
        };

        for (ci, carrier) in carriers.iter().copied().enumerate() {
            if stop_flag.load(Ordering::Relaxed) {
                return Err("cancelled".into());
            }
            let domain = &profile.uri.domains[(preferred_idx + ci) % profile.uri.domains.len()];

            let sid = OsRng.next_u32().max(1);
            let (cli_sec, cli_pub) = generate_x25519_keypair();
            let mut cli_nonce = [0u8; 8];
            OsRng.fill_bytes(&mut cli_nonce);
            let mut flags = FLAG_EXT_WINDOW;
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
                max_down: requested_down,
                flags,
            };
            let qid = (OsRng.next_u32() as u16).max(1);
            let q = match build_query(
                qid,
                domain,
                &hello.encode(),
                carrier,
                profile.encoding,
                edns_to_send,
                eff_stealth,
            ) {
                Ok(p) => p,
                Err(e) => {
                    last_err = e.to_string();
                    continue;
                }
            };
            let exp_qname = extract_query_qname(&q);
            stats.queries_sent.fetch_add(1, Ordering::Relaxed);
            let hs_start = Instant::now();
            let raw_resp = if eff_tcp {
                send_query_tcp(resolver, &q, protect, Duration::from_millis(2600)).await
            } else {
                if let Err(e) = sock.send_to(&q, resolver).await {
                    last_err = format!("send HELLO to {resolver}: {e}");
                    continue;
                }
                match tokio::time::timeout(
                    Duration::from_millis(1800),
                    sock.recv_one(&mut recv_buf),
                )
                .await
                {
                    Ok(Ok(n)) => Ok(recv_buf[..n].to_vec()),
                    Ok(Err(e)) => Err(format!("recv: {e}")),
                    Err(_) => Err("timeout".into()),
                }
            };
            let hs_rtt = hs_start.elapsed();

            let resp_bytes = match raw_resp {
                Ok(b) => b,
                Err(e) => {
                    last_err = format!("{carrier:?} via {resolver}: {e}");
                    pool.mark_fail(r_idx, exp_qname.as_deref().map(str::len).unwrap_or(90), Instant::now(), profile.carrier.is_none());
                    continue;
                }
            };
            let raw_payload = match parse_data_response_verified(
                &resp_bytes,
                qid,
                exp_qname.as_deref(),
                profile.encoding,
                false,
            ) {
                Ok(p) => p,
                Err(e) => {
                    if matches!(e, RespIssue::Truncated) {
                        stats.truncated_replies.fetch_add(1, Ordering::Relaxed);
                        pool.step_down_resolver_udp(r_idx);
                    }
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

            let keys = match derive_session_keys(
                &cli_sec,
                &ack.server_ephem,
                sid,
                &cli_pub,
                &ack.server_ephem,
                &cli_nonce,
                &ack.server_nonce,
            ) {
                Ok(k) => k,
                Err(e) => {
                    last_err = format!("bad server ephemeral key: {e}");
                    logs.error("crypto", &last_err);
                    continue;
                }
            };
            let allow_compress = profile.enable_compression && (ack.flags & FLAG_COMPRESS != 0);
            let allow_fec = profile.enable_fec && (ack.flags & FLAG_FEC != 0);
            let ext_window = ack.flags & FLAG_EXT_WINDOW != 0;
            let max_rwnd = if ext_window { EXT_RWND_PKTS } else { LEGACY_RWND_PKTS };
            let eff_down = ack.max_down.clamp(512, requested_down);
            let now = Instant::now();
            pool.mark_ok(r_idx, exp_qname.as_deref().map(str::len).unwrap_or(90), now);
            pool.record_rtt(r_idx, hs_rtt);
            pool.lock_to(resolver);
            let init_rtt = Duration::from_millis(
                (seed_rtt_ms as u64)
                    .max(hs_rtt.as_millis() as u64)
                    .clamp(20, 1500),
            );
            let tlabel = if eff_tcp {
                "TCP"
            } else if eff_stealth {
                "UDP/STEALTH"
            } else {
                "UDP"
            };
            stats.set_transport(tlabel);
            stats.responses_ok.fetch_add(1, Ordering::Relaxed);
            stats.set_active_link(
                resolver.to_string(),
                carrier,
                domain.clone(),
                pool.healthy_count(now),
                eff_down,
            );
            let v_cnt = pool.verified_count();
            let hv_cnt = pool.healthy_verified_count(now);
            stats.update_pool_counts(v_cnt, pool.healthy_count(now), hv_cnt.saturating_sub(1));
            stats.set_error("");
            stats.set_state(EngineState::Connected);
            logs.info(
                "session",
                format!(
                    "connected sid=0x{sid:08x} via={tlabel} carrier={} locked={resolver} qname={slot_qname} max_down={eff_down}B rwnd={max_rwnd} ext={ext_window} pipe={} verified={v_cnt}",
                    carrier.as_str(),
                    profile.pipeline,
                ),
            );
            return Ok((
                ActiveSession {
                    sid,
                    keys,
                    carrier,
                    use_tcp: eff_tcp,
                    stealth: eff_stealth,
                    allow_compress,
                    allow_fec,
                    ext_window,
                    max_rwnd,
                    max_up,
                    max_up_body: max_up - up_overhead,
                    effective_max_down: eff_down,
                    live_pipe_cap: if eff_tcp { 8 } else { 16 },
                    send_arq: SendTracker::new_with_rtt(allow_fec, max_rwnd as usize, init_rtt),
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
                    st.down_pending.clear();
                    st.down_pending_bytes = 0;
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

fn flush_all_pending_down(sess: &mut ActiveSession) {
    let mut to_remove = Vec::new();
    for (&sid, st) in sess.streams.iter_mut() {
        if !st.down_pending.is_empty() || st.down_fin_pending {
            st.flush_down();
            if st.rst_pending && !sess.ready_ring.contains(&sid) {
                sess.ready_ring.push_back(sid);
            }
            if st.down_closed && !st.needs_send() {
                to_remove.push(sid);
            }
        }
    }
    for sid in to_remove {
        sess.streams.remove(&sid);
    }
}

fn build_next_upstream(sess: &mut ActiveSession, now: Instant) -> Option<(u32, Vec<u8>, bool)> {
    let max_body = sess.max_up_body;
    sess.send_arq.gc_exhausted();
    sess.send_arq.clear_fec_overflow(max_body);
    let (ack_seq, sack_bits) = sess.recv_arq.ack_state();

    // Priority 1: selective retransmit (re-keyed to fresh outer sequence number / nonce).
    let (body, track_new, rt_retries, ack_ext_wire) = if let Some(rt) = sess.send_arq.pop_retransmit(now) {
        if rt.body.len() <= max_body {
            let ext_f = if sess.ext_window && sess.recv_arq.has_ext_gaps() && rt.body.len() + 25 <= max_body {
                Some(SubFrame::AckExt {
                    words: sess.recv_arq.ack_ext(),
                })
            } else {
                None
            };
            (rt.body, false, Some(rt.retries), ext_f)
        } else {
            sess.send_arq
                .record_retransmit(rt.seq, rt.body, rt.retries, now);
            (Vec::new(), false, None, None)
        }
    } else {
        let mut frames = Vec::new();
        let mut used = 0usize;
        let mut reliable = false;

        // Priority 2: ephemeral extended 256-bit SACK (never stored in in_flight or FEC so it cannot go stale!).
        let ack_ext_wire = if sess.ext_window && sess.recv_arq.has_ext_gaps() && used + 25 <= max_body {
            used += 25;
            Some(SubFrame::AckExt {
                words: sess.recv_arq.ack_ext(),
            })
        } else {
            None
        };

        // Priority 3: control frames (RST / Pong).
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

        // Priority 4: DRR across ready streams with Open+Data+Fin coalescing to shave RTTs.
        if sess.send_arq.can_send(sess.max_rwnd) {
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
                    } else {
                        // 1) Coalesce StreamOpen first.
                        let mut open_blocked = false;
                        if let Some((addr, port)) = st.open_pending.take() {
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
                            } else if frames.is_empty() && need > max_body {
                                st.down_tx = None;
                                st.down_closed = true;
                                remove_sids.push(sid);
                                open_blocked = true;
                            } else {
                                st.open_pending = Some((addr, port));
                                open_blocked = true;
                                reenqueue = true;
                            }
                        }

                        // 2) Immediately pack StreamData after StreamOpen in the SAME DNS query!
                        if !open_blocked && !st.tx_buf.is_empty() && used + 9 < max_body {
                            let avail = max_body - used - 9;
                            let quantum = if spins > 0 && avail > 96 { avail.min(64) } else { avail };
                            let mut take = st.tx_buf.len().min(quantum);
                            // LZ4 super-packing on upstream requests (HTTP GET/JSON/TLS headers).
                            if sess.allow_compress && frames.is_empty() && st.tx_buf.len() > avail {
                                let try_cap = st.tx_buf.len().min((avail * 3).min(1024));
                                let probe: Vec<u8> = st.tx_buf.iter().take(try_cap).copied().collect();
                                let max_raw_up = max_body.saturating_sub(28);
                                if max_raw_up > avail {
                                    take = lz4_max_pack_len(&probe, take, max_raw_up);
                                }
                            }
                            let data: Vec<u8> = st.tx_buf.drain(..take).collect();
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
                        }

                        // 3) Immediately pack StreamFin if drained and space permits.
                        if !open_blocked
                            && st.fin_pending
                            && st.tx_buf.is_empty()
                            && used + 7 <= max_body
                        {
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
                        } else if !open_blocked && st.needs_send() {
                            reenqueue = true;
                        }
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
        (body, reliable, None, ack_ext_wire)
    };

    let has_work = !body.is_empty() || rt_retries.is_some();
    let seq = sess.send_arq.alloc_seq();
    if let Some(retries) = rt_retries {
        sess.send_arq
            .record_retransmit(seq, body.clone(), retries, now);
    } else if track_new && !body.is_empty() {
        sess.send_arq.record_sent(seq, body.clone(), now);
    }

    let wire_body = if let Some(ext_f) = ack_ext_wire {
        let mut wire = Vec::with_capacity(25 + body.len());
        ext_f.encode_into(&mut wire);
        wire.extend_from_slice(&body);
        wire
    } else {
        body
    };

    let hdr = encode_data_header(PKT_DATA, sess.sid, seq);
    let pt = DataPlaintext {
        ack_seq,
        sack_bits,
        rwnd: sess.max_rwnd,
        body: wire_body,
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
    Some((seq, pkt, has_work))
}

/// Returns `(accepted, carried_stream_data)`.
fn handle_downstream_packet(
    sess: &mut ActiveSession,
    raw: &[u8],
    now: Instant,
    stats: &TunnelStats,
    logs: &LogBuffer,
) -> (bool, bool) {
    let Ok((pkt_type, rsid, rseq)) = parse_data_header(raw) else {
        return (false, false);
    };
    if pkt_type != PKT_DATA || rsid != sess.sid {
        return (false, false);
    }
    // Only check replay window read-only before AEAD verification so spoofed replies cannot poison it.
    if !sess.replay.would_accept(rseq) {
        return (false, false);
    }
    let Ok(pt_bytes) = aead_open(
        &sess.keys.s2c,
        false,
        rseq,
        &raw[..OUTER_DATA_HDR_LEN],
        &raw[OUTER_DATA_HDR_LEN..],
    ) else {
        return (false, false);
    };
    sess.replay.record(rseq);
    let Ok(pt) = DataPlaintext::decode(&pt_bytes) else {
        return (true, false);
    };

    sess.recv_arq.record(rseq);
    sess.last_rx_ok = now;
    stats.responses_ok.fetch_add(1, Ordering::Relaxed);

    let Ok(frames) = decode_subframes(&pt.body) else {
        sess.send_arq.on_ack(pt.ack_seq, pt.sack_bits, now);
        return (true, false);
    };
    let mut ack_ext: Option<[u64; 3]> = None;
    let mut fec_tag: Option<(u16, u8)> = None;
    let mut normal = Vec::with_capacity(frames.len());
    let mut parities = Vec::new();
    for f in frames {
        match f {
            SubFrame::AckExt { words } => ack_ext = Some(words),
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
    sess.send_arq
        .on_ack_ext(pt.ack_seq, pt.sack_bits, ack_ext, now);
    if normal.is_empty() && parities.is_empty() {
        return (true, false);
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
        if dispatch_down_frame(sess, f, logs) {
            saw_stream_data = true;
        }
    }
    for rec_bytes in recovered {
        if let Ok(rframes) = decode_subframes(&rec_bytes) {
            for f in rframes {
                if dispatch_down_frame(sess, f, logs) {
                    saw_stream_data = true;
                }
            }
        }
    }

    if saw_stream_data {
        sess.need_ack = true;
        sess.last_data_activity = now;
    }
    (true, saw_stream_data)
}

fn dispatch_down_frame(sess: &mut ActiveSession, f: SubFrame, logs: &LogBuffer) -> bool {
    match f {
        SubFrame::StreamData {
            stream_id,
            offset,
            data,
        } => {
            if let Some(st) = sess.streams.get_mut(&stream_id) {
                let (contig, fin) = st.reasm.push(offset, &data);
                if !contig.is_empty() || fin {
                    st.deliver(contig, fin, logs);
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
                st.deliver(contig, fin, logs);
                if st.down_closed && !st.needs_send() {
                    sess.streams.remove(&stream_id);
                }
            }
            true
        }
        SubFrame::StreamRst { stream_id } => {
            if let Some(mut st) = sess.streams.remove(&stream_id) {
                st.down_tx = None;
                st.down_pending.clear();
                st.down_pending_bytes = 0;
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

fn step_down_max_udp(cur: u16) -> Option<u16> {
    if cur > 900 {
        Some(900)
    } else if cur > 680 {
        Some(680)
    } else if cur > 512 {
        Some(512)
    } else {
        None
    }
}

async fn send_close_packet(
    sess: &mut ActiveSession,
    profile: &ResolvedProfile,
    pool: &mut ResolverPool,
    sock: &DualUdp,
    protect: &Option<ProtectSocketFn>,
) {
    let seq = sess.send_arq.alloc_seq();
    let hdr = encode_data_header(PKT_CLOSE, sess.sid, seq);
    let pt = DataPlaintext {
        ack_seq: sess.recv_arq.highest_recv,
        sack_bits: 0,
        rwnd: sess.max_rwnd,
        body: Vec::new(),
    };
    let Ok(ct) = aead_seal(&sess.keys.c2s, true, seq, &hdr, &pt.encode(false)) else {
        return;
    };
    let mut pkt = Vec::with_capacity(hdr.len() + ct.len());
    pkt.extend_from_slice(&hdr);
    pkt.extend_from_slice(&ct);
    let resolver = pool.pick_any(Instant::now());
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

#[allow(clippy::too_many_arguments)]
async fn run_engine_loop(
    profile: ResolvedProfile,
    mut cmd_rx: mpsc::Receiver<StreamCmd>,
    tx_notify: Arc<Notify>,
    stats: Arc<TunnelStats>,
    logs: Arc<LogBuffer>,
    stop_flag: Arc<AtomicBool>,
    net_reset_flag: Arc<AtomicBool>,
    system_dns: Arc<Mutex<Vec<SocketAddr>>>,
    pin_request: Arc<Mutex<Option<SocketAddr>>>,
    protect: Option<ProtectSocketFn>,
) {
    let mut pool = ResolverPool::new(&profile.resolvers, profile.safe_qname, profile.max_qname, profile.iran_safe);
    let mut backoff_ms = 400u64;
    let mut max_down_cap = profile.edns_udp_size.min(1232);
    let mut skip_probe_once = false;
    let mut force_full_scan = false;
    let mut cached_carrier: Option<(Carrier, usize, u32, bool, bool)> = None;

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        net_reset_flag.store(false, Ordering::Relaxed);
        let cur_sys_dns = system_dns.lock().map(|g| g.clone()).unwrap_or_default();

        let (carrier, pref_idx, seed_rtt, use_tcp, stealth_active) = if skip_probe_once {
            skip_probe_once = false;
            cached_carrier.unwrap_or((AUTO_CARRIER_ORDER[0], 0, 220, profile.tcp_dns, profile.stealth))
        } else {
            let full = force_full_scan;
            force_full_scan = false;
            let Some(picked) = select_carrier(
                &profile,
                &mut pool,
                &cur_sys_dns,
                &protect,
                &stats,
                &logs,
                &stop_flag,
                full,
            )
            .await
            else {
                break;
            };
            cached_carrier = Some(picked);
            picked
        };

        let (mut sess, sock) = match perform_handshake(
            &profile,
            &mut pool,
            carrier,
            pref_idx,
            seed_rtt,
            max_down_cap,
            use_tcp,
            stealth_active,
            &protect,
            &stats,
            &logs,
            &stop_flag,
        )
        .await
        {
            Ok(pair) => {
                backoff_ms = 400;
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
                // Next retry automatically scans the full imported candidate pool!
                force_full_scan = true;
                stats.set_state(EngineState::Reconnecting);
                stats.reconnects.fetch_add(1, Ordering::Relaxed);
                let sleep_ms = backoff_ms;
                backoff_ms = (backoff_ms * 2).min(5000);
                let _ = tokio::time::timeout(
                    Duration::from_millis(sleep_ms),
                    tx_notify.notified(),
                )
                .await;
                continue;
            }
        };

        let mut inflight: HashMap<u16, (Instant, usize, String, usize)> = HashMap::new();
        // Retractable late-reply table (up to 10s): valid replies arriving after soft timeout
        // both deliver data AND retract failure strikes + ease the self-gating pacer!
        let mut late_qids: HashMap<u16, (Instant, usize, String, usize)> = HashMap::new();
        let mut recv_buf = vec![0u8; 4096];
        let mut tcp_pool_opt = if sess.use_tcp {
            let (tx, rx) = mpsc::channel::<(u16, usize, Vec<u8>)>(256);
            let tpool = TcpDnsPool::new(tx, protect.clone());
            Some((tpool, rx))
        } else {
            None
        };

        // Background pool expansion: while ALREADY connected on resolver #1, probe remaining
        // candidates (including full QNAME 101->253 check!) and hot-add verified standby backups.
        let (hot_tx, mut hot_rx) = mpsc::channel::<Vec<DiscoveredResolver>>(16);
        let bg_stop = Arc::clone(&stop_flag);
        let bg_task = if profile.auto_discover && (!profile.candidate_resolvers.is_empty() || !profile.resolvers.is_empty()) {
            let mut remaining: Vec<SocketAddr> = Vec::new();
            for &a in profile
                .resolvers
                .iter()
                .chain(profile.cached_resolvers.iter())
                .chain(profile.candidate_resolvers.iter())
            {
                if !remaining.contains(&a) {
                    remaining.push(a);
                }
                if remaining.len() >= 384 {
                    break;
                }
            }
            if !remaining.is_empty() {
                let dom = profile.uri.domains[0].clone();
                let pk = profile.uri.pubkey;
                let enc = profile.encoding;
                let forced = profile.carrier;
                let stealth_bg = sess.stealth;
                let edns = profile.edns_udp_size;
                let tcp_bg = sess.use_tcp;
                let prot = protect.clone();
                let logs_bg = Arc::clone(&logs);
                let notify_bg = Arc::clone(&tx_notify);
                Some(tokio::spawn(async move {
                    for chunk in remaining.chunks(32) {
                        if bg_stop.load(Ordering::Relaxed) || hot_tx.is_closed() {
                            break;
                        }
                        let found = discover_live_resolvers_adaptive(
                            chunk,
                            &dom,
                            &pk,
                            enc,
                            forced,
                            stealth_bg,
                            edns,
                            tcp_bg,
                            false,
                            12,
                            Duration::from_millis(950),
                            prot.clone(),
                            &bg_stop,
                        )
                        .await;
                        // Keep only compatible transport slots when hot-adding into an active session.
                        let compat: Vec<DiscoveredResolver> = found
                            .into_iter()
                            .filter(|d| d.use_tcp == tcp_bg)
                            .collect();
                        if !compat.is_empty() {
                            logs_bg.debug(
                                "probe",
                                format!("background scan found {} live resolver(s)", compat.len()),
                            );
                            if hot_tx.send(compat).await.is_err() {
                                break;
                            }
                            notify_bg.notify_one();
                        }
                    }
                }))
            } else {
                None
            }
        } else {
            None
        };

        let mut last_poll_at = Instant::now() - Duration::from_secs(10);
        let mut last_metrics_at = Instant::now();
        let mut last_err_log_at = Instant::now() - Duration::from_secs(10);
        let mut hedge_toggle = false;
        let mut consecutive_empty = 0u32;
        let mut consecutive_refused = 0u32;
        let mut session_lost = false;
        let mut fast_renegotiate = false;

        while !stop_flag.load(Ordering::Relaxed) {
            if net_reset_flag.swap(false, Ordering::Relaxed) {
                logs.info("network", "underlying network changed; rebinding and prioritizing new operator DNS");
                pool.reset_cooldowns();
                force_full_scan = false;
                session_lost = true;
                fast_renegotiate = false;
                break;
            }

            if let Some(pin_addr) = pin_request.lock().ok().and_then(|mut g| g.take()) {
                if let Some(idx) = pool.lock_to(pin_addr) {
                    let c = pool.slots[idx].carrier_hint.unwrap_or(sess.carrier);
                    let qcap = pool.slots[idx].qname_cap;
                    let max_up_full = profile
                        .uri
                        .domains
                        .iter()
                        .map(|d| max_upstream_payload(d, profile.encoding, sess.stealth))
                        .min()
                        .unwrap_or(sess.max_up);
                    let up_ovh = OUTER_DATA_HDR_LEN + AEAD_TAG_LEN + INNER_HDR_LEN;
                    let new_up = if sess.use_tcp {
                        max_up_full
                    } else {
                        profile
                            .uri
                            .domains
                            .iter()
                            .map(|d| max_upstream_payload_with_qname(d, profile.encoding, sess.stealth, qcap))
                            .min()
                            .unwrap_or(max_up_full)
                            .max(up_ovh + 16)
                            .min(max_up_full)
                    };
                    sess.max_up = new_up;
                    sess.max_up_body = new_up.saturating_sub(up_ovh);
                    logs.info("pool", format!("manually locked resolver -> {pin_addr} ({}, q={qcap})", c.as_str()));
                    stats.set_active_link(
                        pin_addr.to_string(),
                        c,
                        profile.uri.domains[0].clone(),
                        pool.healthy_count(Instant::now()),
                        sess.effective_max_down,
                    );
                }
            }

            if sess.send_arq.needs_rekey() {
                logs.info("crypto", "rotating ephemeral X25519 session keys before sequence cap");
                fast_renegotiate = true;
                session_lost = true;
                break;
            }

            // Hot-inject newly verified standby resolvers without disturbing the locked active one.
            while let Ok(batch) = hot_rx.try_recv() {
                let added = pool.apply_discovered(&batch);
                if added > 0 {
                    let v = pool.verified_count();
                    let hv = pool.healthy_verified_count(Instant::now());
                    stats.update_pool_counts(v, pool.healthy_count(Instant::now()), hv.saturating_sub(1));
                    logs.info(
                        "pool",
                        format!("standby pool expanded: +{added} verified backup(s) ({v} total live)"),
                    );
                    if v >= 24 {
                        break;
                    }
                }
            }

            let now = Instant::now();
            let got_cmd = drain_stream_cmds(&mut sess, &mut cmd_rx, &stats);
            flush_all_pending_down(&mut sess);
            stats
                .active_streams
                .store(sess.streams.len() as u64, Ordering::Relaxed);

            // Sync live upstream budget with locked resolver's adaptive QNAME cap (101..253).
            if !sess.use_tcp {
                if let Some(li) = pool.locked_idx() {
                    let qcap = pool.slots[li].qname_cap;
                    let up_ovh = OUTER_DATA_HDR_LEN + AEAD_TAG_LEN + INNER_HDR_LEN;
                    let desired_up = profile
                        .uri
                        .domains
                        .iter()
                        .map(|d| max_upstream_payload_with_qname(d, profile.encoding, sess.stealth, qcap))
                        .min()
                        .unwrap_or(sess.max_up)
                        .max(up_ovh + 16);
                    sess.max_up = desired_up;
                    sess.max_up_body = desired_up.saturating_sub(up_ovh);
                }
            }

            let has_pending_work = !sess.ready_ring.is_empty()
                || !sess.ctrl_queue.is_empty()
                || !sess.send_arq.in_flight.is_empty()
                || sess.need_ack
                || got_cmd;
            let active = !sess.streams.is_empty()
                || has_pending_work
                || now.duration_since(sess.last_data_activity) < Duration::from_millis(1600);

            // Keep WARM_IDLE_POLLS (4) FIFO-parked on v0.6+ UDP servers; on TCP/53 cap smoothly at 24
            // (24 * 4KB = 98KB/RTT across 2 persistent keep-alive sockets!) and ramp UDP smoothly 16->128!
            let pipe_ceiling = if sess.use_tcp {
                profile.pipeline.min(TCP_MAX_PIPELINE)
            } else {
                profile.pipeline.min(sess.max_rwnd as usize)
            };
            let idle_park_target = if sess.use_tcp {
                2
            } else if sess.ext_window {
                WARM_IDLE_POLLS
            } else {
                1
            };
            let target_pipeline = if !active {
                idle_park_target
            } else if has_pending_work || consecutive_empty < 32 {
                sess.live_pipe_cap.clamp(idle_park_target, pipe_ceiling)
            } else {
                (sess.live_pipe_cap / 2).max(idle_park_target)
            };

            let should_poll_idle = active
                || inflight.len() < idle_park_target
                || now.duration_since(last_poll_at) >= Duration::from_millis(profile.idle_poll_ms);

            let (lock_idx, lock_addr, lock_carrier) = pool.pick_locked(sess.carrier);
            let slot_paced = pool.slots[lock_idx].is_paced(now);
            let primary_stressed = pool.slots[lock_idx].consecutive_fails >= 2
                || pool.slots[lock_idx].pacer_interval >= Duration::from_millis(32)
                || pool.slots[lock_idx].loss_ewma >= 0.45;
            let hedge_backup = if primary_stressed {
                pool.pick_hedge_backup(lock_idx, sess.carrier, now)
            } else {
                None
            };

            // When hedging onto a standby backup, respect the tighter QNAME cap so packets never drop.
            if !sess.use_tcp {
                if let Some((bak_idx, _, _)) = hedge_backup {
                    let qcap = pool.slots[lock_idx].qname_cap.min(pool.slots[bak_idx].qname_cap);
                    let up_ovh = OUTER_DATA_HDR_LEN + AEAD_TAG_LEN + INNER_HDR_LEN;
                    let desired_up = profile
                        .uri
                        .domains
                        .iter()
                        .map(|d| max_upstream_payload_with_qname(d, profile.encoding, sess.stealth, qcap))
                        .min()
                        .unwrap_or(sess.max_up)
                        .max(up_ovh + 16);
                    sess.max_up = desired_up;
                    sess.max_up_body = desired_up.saturating_sub(up_ovh);
                }
            }

            // Unthrottled fast fill when healthy or hedging onto an unpaced backup!
            let effective_paced = slot_paced && hedge_backup.is_none();
            let burst_cap = if effective_paced { 1 } else { 32 };
            let mut sent_this_tick = 0usize;
            let mut sent_any = false;
            while inflight.len() < target_pipeline
                && sent_this_tick < burst_cap
                && should_poll_idle
            {
                let (send_idx, send_addr, send_carrier) = if let Some(bak) = hedge_backup {
                    hedge_toggle = !hedge_toggle;
                    if slot_paced || hedge_toggle {
                        bak
                    } else {
                        (lock_idx, lock_addr, lock_carrier)
                    }
                } else {
                    (lock_idx, lock_addr, lock_carrier)
                };
                let qnow = Instant::now();
                let Some((_, pkt, _)) = build_next_upstream(&mut sess, qnow) else {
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
                let slot_edns = if sess.use_tcp || pool.slots[send_idx].edns_hint == 0 {
                    0
                } else {
                    profile.edns_udp_size.min(pool.slots[send_idx].edns_hint)
                };
                let slot_stealth = sess.stealth || pool.slots[send_idx].stealth_needed;

                let Ok(qwire) = build_query(
                    qid,
                    domain,
                    &pkt,
                    send_carrier,
                    profile.encoding,
                    slot_edns,
                    slot_stealth,
                ) else {
                    break;
                };
                let exp_qname = extract_query_qname(&qwire).unwrap_or_default();
                let qname_len = exp_qname.len();
                stats.queries_sent.fetch_add(1, Ordering::Relaxed);
                inflight.insert(qid, (qnow, send_idx, exp_qname, qname_len));
                pool.on_send(send_idx);
                last_poll_at = qnow;
                sent_any = true;
                sent_this_tick += 1;

                if let Some((tpool, _)) = &mut tcp_pool_opt {
                    tpool.send(send_addr, send_idx, qwire);
                } else if let Err(e) = sock.send_to(&qwire, send_addr).await {
                    logs.debug("udp", format!("send_to {send_addr} error: {e}"));
                    inflight.remove(&qid);
                    pool.on_inflight_done(send_idx);
                    let _ = pool.mark_fail(send_idx, qname_len, qnow, profile.carrier.is_none());
                    break;
                }

                if !active && inflight.len() >= idle_park_target {
                    break;
                }
            }

            let wait_dur = if effective_paced {
                pool.slots[lock_idx]
                    .pacer_interval
                    .clamp(Duration::from_millis(4), Duration::from_millis(50))
            } else if active && inflight.len() < target_pipeline && sent_any {
                Duration::from_millis(1)
            } else if active && (!inflight.is_empty() || sent_any) {
                Duration::from_millis(4)
            } else {
                Duration::from_millis(profile.idle_poll_ms.min(250))
            };

            let auto_carrier_allowed = profile.carrier.is_none();
            let indexed_addrs = sess.ext_window;
            let mut process_reply = |raw_dns: &[u8],
                                     rid: u16,
                                     sent_at: Instant,
                                     r_idx: usize,
                                     exp_qname: &str,
                                     qname_len: usize,
                                     sess: &mut ActiveSession,
                                     pool: &mut ResolverPool| {
                let recv_at = Instant::now();
                let rtt = recv_at.saturating_duration_since(sent_at);
                match parse_data_response_verified(
                    raw_dns,
                    rid,
                    (!exp_qname.is_empty()).then_some(exp_qname),
                    profile.encoding,
                    indexed_addrs,
                ) {
                    Ok(raw) => {
                        let (accepted, had_data) =
                            handle_downstream_packet(sess, &raw, recv_at, &stats, &logs);
                        if accepted {
                            pool.mark_ok(r_idx, qname_len, recv_at);
                            pool.record_rtt(r_idx, rtt);
                            sess.send_arq.observe_rtt(rtt);
                            // Soft MAX ramp-up: healthy resolvers accelerate smoothly to full 128 (or 24 TCP)!
                            let max_cap = if sess.use_tcp {
                                profile.pipeline.min(TCP_MAX_PIPELINE)
                            } else {
                                profile.pipeline.min(sess.max_rwnd as usize)
                            };
                            let step = if sess.use_tcp { 2 } else { 4 };
                            if had_data {
                                sess.live_pipe_cap = (sess.live_pipe_cap + step).min(max_cap);
                            } else if sess.live_pipe_cap < max_cap && pool.slots[r_idx].loss_ewma < 0.08 {
                                sess.live_pipe_cap = (sess.live_pipe_cap + 1).min(max_cap);
                            }
                            consecutive_refused = 0;
                            if let Some((old_addr, new_addr)) =
                                pool.promote_standby_if_primary_stalled(r_idx, recv_at)
                            {
                                logs.info(
                                    "failover",
                                    format!("hedged standby {new_addr} answered while {old_addr} stalled -> promoted seamlessly"),
                                );
                                if let Some(ni) = pool.locked_idx() {
                                    let nc = pool.slots[ni].carrier_hint.unwrap_or(sess.carrier);
                                    stats.set_active_link(
                                        new_addr.to_string(),
                                        nc,
                                        profile.uri.domains[0].clone(),
                                        pool.healthy_count(recv_at),
                                        sess.effective_max_down,
                                    );
                                }
                            }
                            if had_data {
                                consecutive_empty = 0;
                            } else {
                                consecutive_empty = consecutive_empty.saturating_add(1);
                            }
                        }
                    }
                    Err(RespIssue::Truncated) => {
                        stats.truncated_replies.fetch_add(1, Ordering::Relaxed);
                        if let Some(smaller) = pool.step_down_resolver_udp(r_idx) {
                            if last_err_log_at.elapsed() >= Duration::from_secs(3) {
                                last_err_log_at = Instant::now();
                                logs.warn(
                                    "dns",
                                    format!(
                                        "resolver {} truncated (TC=1); stepped its EDNS down to {smaller}B",
                                        pool.slots[r_idx].addr
                                    ),
                                );
                            }
                        } else {
                            let _ = pool.mark_fail(r_idx, qname_len, recv_at, auto_carrier_allowed);
                            if pool.healthy_verified_count(recv_at) == 0 {
                                if let Some(smaller) = step_down_max_udp(sess.effective_max_down) {
                                    max_down_cap = smaller;
                                    fast_renegotiate = true;
                                    session_lost = true;
                                }
                            }
                        }
                    }
                    Err(RespIssue::Rcode(RCODE_REFUSED)) => {
                        stats.server_refused.fetch_add(1, Ordering::Relaxed);
                        consecutive_refused = consecutive_refused.saturating_add(1);
                        if consecutive_refused >= 4 {
                            logs.warn(
                                "session",
                                "server refused session (expired/restarted); reconnecting immediately",
                            );
                            stats.set_error("session expired on server");
                            fast_renegotiate = true;
                            session_lost = true;
                        }
                    }
                    Err(RespIssue::Rcode(rc)) => {
                        if let Some(nc) = pool.mark_fail(r_idx, qname_len, recv_at, auto_carrier_allowed) {
                            logs.info(
                                "dns",
                                format!("resolver {} rcode={rc}; trying carrier {} (staying locked)", pool.slots[r_idx].addr, nc.as_str()),
                            );
                        } else if last_err_log_at.elapsed() >= Duration::from_secs(4) {
                            last_err_log_at = Instant::now();
                            logs.warn(
                                "dns",
                                format!("resolver {} returned rcode={rc}", pool.slots[r_idx].addr),
                            );
                        }
                    }
                    Err(other) => {
                        if last_err_log_at.elapsed() >= Duration::from_secs(5) {
                            last_err_log_at = Instant::now();
                            logs.debug(
                                "dns",
                                format!("dropped reply from {}: {other}", pool.slots[r_idx].addr),
                            );
                        }
                    }
                }
            };

            if let Some((_, ref mut tcp_rx)) = tcp_pool_opt {
                tokio::select! {
                    biased;
                    _ = tx_notify.notified() => {}
                    maybe_msg = tcp_rx.recv() => {
                        if let Some((rid, _, data)) = maybe_msg {
                            if let Some((sent_at, r_idx, eq, ql)) = inflight.remove(&rid) {
                                pool.on_inflight_done(r_idx);
                                process_reply(&data, rid, sent_at, r_idx, &eq, ql, &mut sess, &mut pool);
                            } else if let Some((sent_at, r_idx, eq, ql)) = late_qids.remove(&rid) {
                                process_reply(&data, rid, sent_at, r_idx, &eq, ql, &mut sess, &mut pool);
                            }
                        }
                        while let Ok((rid, _, data)) = tcp_rx.try_recv() {
                            if let Some((sent_at, r_idx, eq, ql)) = inflight.remove(&rid) {
                                pool.on_inflight_done(r_idx);
                                process_reply(&data, rid, sent_at, r_idx, &eq, ql, &mut sess, &mut pool);
                            } else if let Some((sent_at, r_idx, eq, ql)) = late_qids.remove(&rid) {
                                process_reply(&data, rid, sent_at, r_idx, &eq, ql, &mut sess, &mut pool);
                            }
                        }
                    }
                    _ = tokio::time::sleep(wait_dur) => {}
                }
            } else {
                tokio::select! {
                    biased;
                    _ = tx_notify.notified() => {}
                    res = sock.recv_one(&mut recv_buf) => {
                        if let Ok(n) = res {
                            if n >= 2 {
                                let rid = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
                                if let Some((sent_at, r_idx, eq, ql)) = inflight.remove(&rid) {
                                    pool.on_inflight_done(r_idx);
                                    process_reply(&recv_buf[..n], rid, sent_at, r_idx, &eq, ql, &mut sess, &mut pool);
                                } else if let Some((sent_at, r_idx, eq, ql)) = late_qids.remove(&rid) {
                                    process_reply(&recv_buf[..n], rid, sent_at, r_idx, &eq, ql, &mut sess, &mut pool);
                                }
                            }
                        }
                        for _ in 0..UDP_DRAIN_BATCH {
                            let Some(n) = sock.try_recv_one(&mut recv_buf) else {
                                break;
                            };
                            if n >= 2 {
                                let rid = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
                                if let Some((sent_at, r_idx, eq, ql)) = inflight.remove(&rid) {
                                    pool.on_inflight_done(r_idx);
                                    process_reply(&recv_buf[..n], rid, sent_at, r_idx, &eq, ql, &mut sess, &mut pool);
                                } else if let Some((sent_at, r_idx, eq, ql)) = late_qids.remove(&rid) {
                                    process_reply(&recv_buf[..n], rid, sent_at, r_idx, &eq, ql, &mut sess, &mut pool);
                                }
                            }
                        }
                    }
                    _ = tokio::time::sleep(wait_dur) => {}
                }
            }

            if session_lost {
                break;
            }

            // Reclaim stalled slots into retractable `late_qids` (10s window).
            let now2 = Instant::now();
            let q_timeout = sess
                .send_arq
                .rto()
                .mul_f32(1.8)
                .clamp(Duration::from_millis(1400), Duration::from_millis(3500));
            let mut expired = Vec::new();
            inflight.retain(|&qid, (sent_at, r_idx, eq, ql)| {
                if now2.duration_since(*sent_at) >= q_timeout {
                    expired.push((qid, *sent_at, *r_idx, eq.clone(), *ql));
                    false
                } else {
                    true
                }
            });
            if !expired.is_empty() {
                let floor = if sess.use_tcp { 6 } else { 12 };
                sess.live_pipe_cap = (sess.live_pipe_cap / 2).max(floor);
            }
            for (qid, sent_at, r_idx, eq, ql) in expired {
                pool.on_inflight_done(r_idx);
                late_qids.insert(qid, (sent_at, r_idx, eq, ql));
                if let Some(nc) = pool.mark_fail(r_idx, ql, now2, auto_carrier_allowed) {
                    logs.info(
                        "dns",
                        format!("resolver {} timed out repeatedly; testing carrier {} (staying locked)", pool.slots[r_idx].addr, nc.as_str()),
                    );
                }
            }
            late_qids.retain(|_, (sent_at, _, _, _)| now2.duration_since(*sent_at) < Duration::from_secs(10));

            // Confirmed-dead-only failover: switch OFF the locked primary ONLY after >= 6 strikes
            // AND >= 8s of ZERO valid authenticated replies!
            if let Some((old_addr, new_addr, dead_secs, strikes)) = pool.maybe_failover_if_dead(now2) {
                logs.warn(
                    "failover",
                    format!("active resolver {old_addr} confirmed dead ({dead_secs}s, {strikes} timeouts) -> locked to {new_addr}"),
                );
                if let Some(ni) = pool.locked_idx() {
                    let nc = pool.slots[ni].carrier_hint.unwrap_or(sess.carrier);
                    stats.set_active_link(
                        new_addr.to_string(),
                        nc,
                        profile.uri.domains[0].clone(),
                        pool.healthy_count(now2),
                        sess.effective_max_down,
                    );
                }
            }

            if now2.duration_since(last_metrics_at) >= Duration::from_millis(250) {
                last_metrics_at = now2;
                let v_cnt = pool.verified_count();
                let hv_cnt = pool.healthy_verified_count(now2);
                let (qcap, pacer_ms, tstreak) = if let Some(li) = pool.locked_idx() {
                    let s = &pool.slots[li];
                    let sc = s.carrier_hint.unwrap_or(sess.carrier);
                    stats.set_active_link(
                        s.addr.to_string(),
                        sc,
                        profile.uri.domains[0].clone(),
                        pool.healthy_count(now2),
                        sess.effective_max_down,
                    );
                    (s.qname_cap, s.pacer_interval.as_millis() as u32, s.consecutive_fails)
                } else {
                    (profile.safe_qname, 0, 0)
                };
                stats
                    .retransmits
                    .store(sess.send_arq.retransmits, Ordering::Relaxed);
                stats.update_metrics(
                    sess.send_arq.srtt.as_millis().min(u32::MAX as u128) as u32,
                    sess.send_arq.rto().as_millis().min(u32::MAX as u128) as u32,
                    (sess.send_arq.loss_ewma * 100.0).clamp(0.0, 100.0),
                    pool.healthy_count(now2),
                    sess.effective_max_down,
                    target_pipeline,
                    v_cnt,
                    hv_cnt.saturating_sub(1),
                    sess.ext_window,
                    qcap,
                    pacer_ms,
                    tstreak,
                    pool.snapshot_entries(sess.carrier),
                );
            }

            if now2.duration_since(sess.last_rx_ok) >= Duration::from_secs(18) {
                logs.warn(
                    "session",
                    "no server response for 18s; rediscovering live resolvers from candidate pool",
                );
                stats.set_error("server response timed out");
                force_full_scan = true;
                session_lost = true;
                break;
            }
        }

        if let Some(bg) = bg_task {
            bg.abort();
        }

        if stop_flag.load(Ordering::Relaxed) {
            send_close_packet(&mut sess, &profile, &mut pool, &sock, &protect).await;
            sess.streams.clear();
            stats.active_streams.store(0, Ordering::Relaxed);
            break;
        }

        sess.streams.clear();
        stats.active_streams.store(0, Ordering::Relaxed);

        if session_lost && profile.auto_reconnect {
            stats.set_state(EngineState::Reconnecting);
            stats.reconnects.fetch_add(1, Ordering::Relaxed);
            if fast_renegotiate {
                skip_probe_once = true;
                continue;
            }
            let sleep_ms = backoff_ms;
            backoff_ms = (backoff_ms * 2).min(5000);
            let _ =
                tokio::time::timeout(Duration::from_millis(sleep_ms), tx_notify.notified()).await;
            continue;
        }

        break;
    }

    stats.set_state(EngineState::Stopped);
    logs.info("engine", "tunnel stopped");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disc(addr: SocketAddr, carrier: Carrier, rtt_ms: u32) -> DiscoveredResolver {
        DiscoveredResolver {
            addr,
            carrier,
            rtt_ms,
            max_udp_payload: 1232,
            max_qname: 253,
            edns_used: 1232,
            stealth_needed: false,
            use_tcp: false,
            verified: true,
        }
    }

    #[test]
    fn resolver_pool_stays_locked_until_confirmed_dead() {
        let a: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let b: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let c: SocketAddr = "9.9.9.9:53".parse().unwrap();
        let mut pool = ResolverPool::new(&[a, b, c], 101, 253, false);
        pool.apply_discovered(&[disc(b, Carrier::Txt, 180), disc(c, Carrier::Svcb, 95)]);
        let now = Instant::now();

        // Primary starts on c. Even if b suddenly gets much faster (10ms!), pool stays on c.
        let (idx_c, chosen1, c1) = pool.pick_locked(Carrier::Txt);
        assert_eq!(chosen1, c);
        assert_eq!(c1, Carrier::Svcb);
        let idx_b = pool.slots.iter().position(|s| s.addr == b).unwrap();
        pool.slots[idx_b].rtt_ewma_ms = 10.0;
        assert_eq!(pool.pick_locked(Carrier::Txt).1, c);

        // Single timeout does NOT switch away or even hedge yet (zero jitter!).
        let _ = pool.mark_fail(idx_c, 180, now, true);
        assert!(pool.maybe_failover_if_dead(now + Duration::from_millis(1000)).is_none());
        assert_eq!(pool.pick_locked(Carrier::Txt).1, c);

        // Second timeout starts hedging cleanly onto b while still staying on c.
        let _ = pool.mark_fail(idx_c, 180, now + Duration::from_millis(1000), true);
        assert_eq!(pool.pick_hedge_backup(idx_c, Carrier::Txt, now + Duration::from_millis(1000)).unwrap().1, b);
        assert!(pool.maybe_failover_if_dead(now + Duration::from_millis(2000)).is_none());

        // A valid (late) reply retracts the timeout window and clears strikes + resets pacer.
        pool.mark_ok(idx_c, 100, now + Duration::from_millis(2100));
        assert_eq!(pool.slots[idx_c].consecutive_fails, 0);
        assert!(pool.slots[idx_c].timeout_only_since.is_none());

        // Balanced confirmed-dead failover: 4 timeout-only strikes spanning >= 5s switches to b!
        let t_dead = now + Duration::from_secs(10);
        for i in 0..4 {
            let _ = pool.mark_fail(idx_c, 180, t_dead + Duration::from_millis(i * 1300), true);
        }
        assert!(pool.maybe_failover_if_dead(t_dead + Duration::from_millis(4000)).is_none());
        let sw = pool.maybe_failover_if_dead(t_dead + Duration::from_millis(5200));
        assert!(sw.is_some());
        assert_eq!(pool.pick_locked(Carrier::Txt).1, b);
    }

    #[test]
    fn resolver_failover_resets_stale_timeout_window() {
        let a: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let b: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let c: SocketAddr = "9.9.9.9:53".parse().unwrap();
        let mut pool = ResolverPool::new(&[a, b, c], 101, 253, false);
        pool.apply_discovered(&[
            disc(a, Carrier::Txt, 80),
            disc(b, Carrier::Txt, 90),
            disc(c, Carrier::Txt, 100),
        ]);
        let t0 = Instant::now();
        let idx_a = pool.slots.iter().position(|s| s.addr == a).unwrap();
        let idx_b = pool.slots.iter().position(|s| s.addr == b).unwrap();
        assert_eq!(pool.pick_locked(Carrier::Txt).1, a);

        // Standby b fails during hedging: MUST NOT pollute consecutive_fails or timeout_only_since!
        pool.mark_fail(idx_b, 180, t0, true);
        assert_eq!(pool.slots[idx_b].consecutive_fails, 0);
        assert!(pool.slots[idx_b].timeout_only_since.is_none());

        // Later, after a dies, clean standby c is preferred over b (which had loss_ewma=0.15),
        // and b STILL has zero stale failure state if locked/promoted next!
        for i in 0..4 {
            pool.mark_fail(idx_a, 180, t0 + Duration::from_secs(12) + Duration::from_millis(i * 1400), true);
        }
        let sw = pool.maybe_failover_if_dead(t0 + Duration::from_secs(18));
        assert_eq!(sw.unwrap().1, c);
        assert_eq!(pool.slots[idx_b].consecutive_fails, 0);
        assert!(pool.slots[idx_b].timeout_only_since.is_none());
        let b_idx = pool.lock_to(b).unwrap();
        assert_eq!(pool.slots[b_idx].consecutive_fails, 0);
        assert!(pool.slots[b_idx].timeout_only_since.is_none());
        assert!(pool.maybe_failover_if_dead(t0 + Duration::from_secs(19)).is_none());
    }

    #[test]
    fn resolver_pool_step_down_and_qname_canary() {
        let a: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let b: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let mut pool = ResolverPool::new(&[a, b], 101, 253, false);
        pool.apply_discovered(&[disc(a, Carrier::Txt, 80), disc(b, Carrier::Null, 90)]);
        assert_eq!(pool.step_down_resolver_udp(0), Some(900));
        assert_eq!(pool.slots[0].max_down_hint, 900);
        assert_eq!(pool.slots[1].max_down_hint, 1232);

        // Long QNAME fails twice while short canaries succeed -> steps QNAME budget down cleanly!
        let t = Instant::now();
        pool.mark_fail(0, 220, t, false);
        pool.mark_fail(0, 220, t + Duration::from_millis(1200), false);
        pool.mark_ok(0, 95, t + Duration::from_millis(1400));
        pool.mark_ok(0, 95, t + Duration::from_millis(1600));
        assert_eq!(pool.slots[0].qname_cap, 180);
    }
}

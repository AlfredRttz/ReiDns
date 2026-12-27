use crate::config::{PoolMode, ResolvedProfile};
use crate::logs::LogBuffer;
use crate::probe::{discover_live_resolvers, DiscoveredResolver, AUTO_CARRIER_ORDER};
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
use reidns_proto::wire::{
    build_query, parse_data_response_detailed, Carrier, RespIssue, RCODE_REFUSED,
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

/// Kept <= 48 so in-flight sequence numbers stay comfortably inside the 64-bit SACK/replay bitmap.
const MAX_RWND_PKTS: u16 = 48;
const STREAM_CHAN_CAP: usize = 256;
const MAX_STREAM_PENDING_BYTES: usize = 2 * 1024 * 1024;
const MAX_ACTIVE_STREAMS: usize = 256;
const UDP_DRAIN_BATCH: usize = 64;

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
    pub pool_mode: String,
    pub verified_resolvers: usize,
    pub candidate_count: usize,
    pub standby_resolvers: usize,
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
    pool_mode: String,
    verified_resolvers: usize,
    candidate_count: usize,
    standby_resolvers: usize,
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
    pub fn new(total_resolvers: usize, candidate_count: usize, pool_mode: PoolMode) -> Self {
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
                pool_mode: match pool_mode {
                    PoolMode::Pinned => "pinned".into(),
                    PoolMode::Multi => "multi".into(),
                },
                verified_resolvers: 0,
                candidate_count,
                standby_resolvers: 0,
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
            pool_mode: g.pool_mode.clone(),
            verified_resolvers: g.verified_resolvers,
            candidate_count: g.candidate_count,
            standby_resolvers: g.standby_resolvers,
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
    /// Each resolver independently uses its own best working carrier (managed automatically!).
    carrier_hint: Option<Carrier>,
    max_down_hint: u16,
    verified: bool,
    consecutive_fails: u32,
    cooldown_until: Option<Instant>,
    last_cooldown_log: Option<Instant>,
    last_timeout_epoch: Option<Instant>,
    rtt_ewma_ms: f32,
    samples: u32,
    /// Per-resolver AIMD congestion window (starts gentle at 4, scales up to 16 per resolver!).
    cwnd: f32,
    inflight: usize,
    ok_since_grow: u32,
}

struct ResolverPool {
    slots: Vec<ResolverSlot>,
    cursor: usize,
    mode: PoolMode,
}

impl ResolverPool {
    fn new(addrs: &[SocketAddr], mode: PoolMode) -> Self {
        Self {
            slots: addrs
                .iter()
                .map(|&addr| ResolverSlot {
                    addr,
                    carrier_hint: None,
                    max_down_hint: 1232,
                    verified: false,
                    consecutive_fails: 0,
                    cooldown_until: None,
                    last_cooldown_log: None,
                    last_timeout_epoch: None,
                    rtt_ewma_ms: 280.0,
                    samples: 0,
                    cwnd: 4.0,
                    inflight: 0,
                    ok_since_grow: 0,
                })
                .collect(),
            cursor: 0,
            mode,
        }
    }

    fn apply_discovered(&mut self, found: &[DiscoveredResolver]) -> usize {
        let mut added = 0usize;
        for d in found {
            if let Some(s) = self.slots.iter_mut().find(|x| x.addr == d.addr) {
                if !s.verified {
                    added += 1;
                }
                s.carrier_hint = Some(d.carrier);
                s.max_down_hint = d.max_udp_payload.clamp(512, 1232);
                s.verified = d.verified;
                s.consecutive_fails = 0;
                s.cooldown_until = None;
                s.rtt_ewma_ms = d.rtt_ms.max(10) as f32;
                s.samples = s.samples.max(1);
                s.cwnd = s.cwnd.max(4.0);
            } else {
                added += 1;
                self.slots.push(ResolverSlot {
                    addr: d.addr,
                    carrier_hint: Some(d.carrier),
                    max_down_hint: d.max_udp_payload.clamp(512, 1232),
                    verified: d.verified,
                    consecutive_fails: 0,
                    cooldown_until: None,
                    last_cooldown_log: None,
                    last_timeout_epoch: None,
                    rtt_ewma_ms: d.rtt_ms.max(10) as f32,
                    samples: 1,
                    cwnd: 4.0,
                    inflight: 0,
                    ok_since_grow: 0,
                });
            }
        }
        self.slots.sort_by(|a, b| {
            (!a.verified)
                .cmp(&(!b.verified))
                .then_with(|| a.rtt_ewma_ms.total_cmp(&b.rtt_ewma_ms))
        });
        self.cursor = 0;
        added
    }

    fn reset_cooldowns(&mut self) {
        for s in &mut self.slots {
            s.consecutive_fails = 0;
            s.cooldown_until = None;
            s.last_timeout_epoch = None;
            s.cwnd = 4.0;
            s.inflight = 0;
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

    /// Selects the best resolver respecting per-resolver AIMD `cwnd` and carrier hint.
    /// Never starves when only 1 resolver exists (allows it to keep working even under jitter).
    fn pick_with_carrier(&mut self, now: Instant, default_carrier: Carrier) -> (usize, SocketAddr, Carrier) {
        let any_verified_healthy = self
            .slots
            .iter()
            .any(|s| s.verified && s.cooldown_until.map(|t| t <= now).unwrap_or(true));
        let verified_total = self.slots.iter().filter(|s| s.verified).count();

        let eligible = |s: &ResolverSlot| -> bool {
            let healthy = s.cooldown_until.map(|t| t <= now).unwrap_or(true);
            healthy && (!any_verified_healthy || s.verified)
        };

        let n = self.slots.len();
        if n == 1 {
            let c = self.slots[0].carrier_hint.unwrap_or(default_carrier);
            return (0, self.slots[0].addr, c);
        }

        if self.mode == PoolMode::Pinned {
            if let Some((best_idx, s)) = self
                .slots
                .iter()
                .enumerate()
                .filter(|(_, s)| eligible(s))
                .min_by(|(_, a), (_, b)| a.rtt_ewma_ms.total_cmp(&b.rtt_ewma_ms))
            {
                let c = s.carrier_hint.unwrap_or(default_carrier);
                return (best_idx, s.addr, c);
            }
        } else {
            // Multi-resolver AIMD: prefer eligible resolvers with spare `cwnd` headroom & lowest RTT.
            let mut best_idx_opt: Option<usize> = None;
            let mut best_score = f32::MAX;
            for (idx, s) in self.slots.iter().enumerate() {
                if !eligible(s) {
                    continue;
                }
                let cap = s.cwnd.floor().max(2.0) as usize;
                // Slightly penalize saturated resolvers so queries spread smoothly across the whole pool!
                let load_ratio = (s.inflight as f32) / (cap as f32);
                let sat_penalty = if s.inflight >= cap { 250.0 } else { 0.0 };
                let score = s.rtt_ewma_ms * (1.0 + load_ratio * 0.45) + sat_penalty;
                // Slight round-robin tie-breaker via cursor offset.
                let rr = ((idx + n - (self.cursor % n)) % n) as f32 * 0.1;
                if score + rr < best_score {
                    best_score = score + rr;
                    best_idx_opt = Some(idx);
                }
            }
            if let Some(idx) = best_idx_opt {
                self.cursor = (idx + 1) % n;
                let s = &self.slots[idx];
                return (idx, s.addr, s.carrier_hint.unwrap_or(default_carrier));
            }
        }

        // Everything in cooldown (or only 1 verified resolver): pick verified soonest-expiring slot.
        let (best_idx, _) = self
            .slots
            .iter()
            .enumerate()
            .min_by_key(|(_, s)| {
                (
                    verified_total > 0 && !s.verified,
                    s.cooldown_until.unwrap_or(now),
                )
            })
            .unwrap();
        self.cursor = (best_idx + 1) % n;
        let s = &self.slots[best_idx];
        (best_idx, s.addr, s.carrier_hint.unwrap_or(default_carrier))
    }

    fn effective_total_cwnd(&self, now: Instant, max_pipe: usize) -> usize {
        let verified_sum: f32 = self
            .slots
            .iter()
            .filter(|s| s.verified && s.cooldown_until.map(|t| t <= now).unwrap_or(true))
            .map(|s| s.cwnd.max(2.0))
            .sum();
        if verified_sum > 0.0 {
            (verified_sum.round() as usize).clamp(4, max_pipe)
        } else {
            max_pipe.clamp(4, 12)
        }
    }

    fn record_rtt(&mut self, idx: usize, rtt: Duration) {
        if let Some(s) = self.slots.get_mut(idx) {
            let ms = rtt.as_millis().clamp(1, 5000) as f32;
            if s.samples == 0 {
                s.rtt_ewma_ms = ms;
            } else {
                s.rtt_ewma_ms = s.rtt_ewma_ms * 0.8 + ms * 0.2;
            }
            s.samples = s.samples.saturating_add(1);
        }
    }

    fn mark_ok(&mut self, idx: usize) {
        if let Some(s) = self.slots.get_mut(idx) {
            s.consecutive_fails = 0;
            s.cooldown_until = None;
            s.last_timeout_epoch = None;
            // Additive increase: gently ramp per-resolver cwnd up to 16 (prevents blasting rate-limited ISPs!).
            s.ok_since_grow = s.ok_since_grow.saturating_add(1);
            let step_need = s.cwnd.ceil().max(2.0) as u32;
            if s.ok_since_grow >= step_need {
                s.ok_since_grow = 0;
                s.cwnd = (s.cwnd + 1.0).min(16.0);
            }
        }
    }

    /// Multiplicative decrease + debounced exponential cooldown (`4s -> 12s -> 35s -> 90s`).
    /// Never counts 16 simultaneous timeouts from one burst as 16 separate strikes, and never
    /// spams cooldown warnings faster than once every 5s per resolver!
    fn mark_fail(&mut self, idx: usize, now: Instant) -> bool {
        let healthy_others = self
            .slots
            .iter()
            .enumerate()
            .filter(|(i, s)| *i != idx && s.verified && s.cooldown_until.map(|t| t <= now).unwrap_or(true))
            .count();
        let Some(s) = self.slots.get_mut(idx) else {
            return false;
        };
        // Multiplicative decrease on AIMD window.
        s.cwnd = (s.cwnd * 0.6).max(2.0);
        s.ok_since_grow = 0;

        // Debounce burst timeouts: at most one strike per 1.2s per resolver.
        if let Some(prev) = s.last_timeout_epoch {
            if now.duration_since(prev) < Duration::from_millis(1200) {
                return false;
            }
        }
        s.last_timeout_epoch = Some(now);
        s.consecutive_fails = s.consecutive_fails.saturating_add(1);

        // If this is the ONLY verified resolver, keep cooldown very short (2s) so we never self-DOS.
        if s.consecutive_fails >= 3 {
            let secs = if healthy_others == 0 {
                2
            } else {
                match s.consecutive_fails {
                    3 => 4,
                    4 => 12,
                    5 => 35,
                    _ => 90,
                }
            };
            s.cooldown_until = Some(now + Duration::from_secs(secs));
            let should_log = s
                .last_cooldown_log
                .map(|t| now.duration_since(t) >= Duration::from_secs(5))
                .unwrap_or(true);
            if should_log {
                s.last_cooldown_log = Some(now);
                return true;
            }
        }
        false
    }

    fn verified_count(&self) -> usize {
        self.slots.iter().filter(|s| s.verified).count()
    }

    fn healthy_verified_count(&self, now: Instant) -> usize {
        self.slots
            .iter()
            .filter(|s| s.verified && s.cooldown_until.map(|t| t <= now).unwrap_or(true))
            .count()
    }

    fn healthy_count(&self, now: Instant) -> usize {
        self.slots
            .iter()
            .filter(|s| s.cooldown_until.map(|t| t <= now).unwrap_or(true))
            .count()
    }

    fn ordered_handshake_candidates(&self) -> Vec<(usize, SocketAddr, Option<Carrier>, u16)> {
        let mut out: Vec<(usize, &ResolverSlot)> = self.slots.iter().enumerate().collect();
        out.sort_by(|(_, a), (_, b)| {
            (!a.verified)
                .cmp(&(!b.verified))
                .then_with(|| a.rtt_ewma_ms.total_cmp(&b.rtt_ewma_ms))
        });
        out.into_iter()
            .take(16)
            .map(|(i, s)| (i, s.addr, s.carrier_hint, s.max_down_hint))
            .collect()
    }

    fn pick_any(&self, now: Instant) -> SocketAddr {
        self.slots
            .iter()
            .filter(|s| s.cooldown_until.map(|t| t <= now).unwrap_or(true))
            .min_by(|a, b| {
                (!a.verified)
                    .cmp(&(!b.verified))
                    .then_with(|| a.rtt_ewma_ms.total_cmp(&b.rtt_ewma_ms))
            })
            .or_else(|| self.slots.first())
            .map(|s| s.addr)
            .unwrap()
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
    net_reset_flag: Arc<AtomicBool>,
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
        profile.pool_mode,
    ));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let net_reset_flag = Arc::new(AtomicBool::new(false));
    let client = TunnelClient {
        cmd_tx,
        tx_notify: Arc::clone(&tx_notify),
        next_stream_id: Arc::new(AtomicU64::new(1)),
        stats: Arc::clone(&stats),
        logs: Arc::clone(&logs),
        stop_flag: Arc::clone(&stop_flag),
        net_reset_flag: Arc::clone(&net_reset_flag),
    };

    let task = tokio::spawn(run_engine_loop(
        profile,
        cmd_rx,
        tx_notify,
        stats,
        logs,
        stop_flag,
        net_reset_flag,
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
        let need_v4 = resolvers.iter().any(|r| r.is_ipv4());
        let need_v6 = resolvers.iter().any(|r| r.is_ipv6());
        let v4 = if need_v4 || !need_v6 {
            let s = UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|e| format!("bind UDPv4: {e}"))?;
            protect_udp_sock(&s, protect);
            Some(s)
        } else {
            None
        };
        let v6 = if need_v6 {
            let s = UdpSocket::bind("[::]:0")
                .await
                .map_err(|e| format!("bind UDPv6: {e}"))?;
            protect_udp_sock(&s, protect);
            Some(s)
        } else {
            None
        };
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

/// Two-phase bounded discovery: verifies active/system resolvers first (~0.5s), then scans the
/// imported candidate file in chunks of 32 (capped at 24 global inflight UDP sockets) until up to
/// 5 handshake-verified live resolvers are found.
async fn select_carrier(
    profile: &ResolvedProfile,
    pool: &mut ResolverPool,
    protect: &Option<ProtectSocketFn>,
    stats: &TunnelStats,
    logs: &LogBuffer,
    stop_flag: &AtomicBool,
    force_full_scan: bool,
) -> Option<(Carrier, usize, u32)> {
    stats.set_state(EngineState::Probing);
    let domain = &profile.uri.domains[0];
    let target_live = if profile.pool_mode == PoolMode::Pinned { 4 } else { 6 };

    // Wave 1: probe currently active resolvers (fast path when user already picked a live one).
    if !force_full_scan {
        logs.info(
            "probe",
            format!(
                "verifying {} active resolver(s) (mode={})...",
                profile.resolvers.len(),
                if profile.pool_mode == PoolMode::Pinned { "pinned" } else { "multi" }
            ),
        );
        let fast = discover_live_resolvers(
            &profile.resolvers,
            domain,
            &profile.uri.pubkey,
            profile.encoding,
            profile.carrier,
            profile.stealth,
            profile.edns_udp_size,
            target_live,
            Duration::from_millis(1000),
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
            logs.info(
                "probe",
                format!(
                    "verified {v} live resolver(s); best={} carrier={} rtt={}ms max_udp={}B",
                    top.addr,
                    top.carrier.as_str(),
                    top.rtt_ms,
                    top.max_udp_payload
                ),
            );
            return Some((top.carrier, idx, top.rtt_ms));
        }
    }

    // Wave 2: scan full candidate pool (system DNS + imported file list) in bounded batches!
    if profile.auto_discover && !profile.candidate_resolvers.is_empty() {
        let scan_list: Vec<SocketAddr> = if force_full_scan {
            profile.candidate_resolvers.clone()
        } else {
            profile
                .candidate_resolvers
                .iter()
                .copied()
                .filter(|a| !profile.resolvers.contains(a))
                .collect()
        };
        if !scan_list.is_empty() {
            logs.info(
                "probe",
                format!(
                    "auto-discovering live resolvers across {} candidate(s) (bounded concurrency)...",
                    scan_list.len()
                ),
            );
            let found = discover_live_resolvers(
                &scan_list,
                domain,
                &profile.uri.pubkey,
                profile.encoding,
                profile.carrier,
                profile.stealth,
                profile.edns_udp_size,
                target_live,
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
                logs.info(
                    "probe",
                    format!(
                        "discovered {v} handshake-verified resolver(s)! best={} carrier={} rtt={}ms max_udp={}B",
                        top.addr,
                        top.carrier.as_str(),
                        top.rtt_ms,
                        top.max_udp_payload
                    ),
                );
                return Some((top.carrier, idx, top.rtt_ms));
            }
        }
    }

    if stop_flag.load(Ordering::Relaxed) {
        return None;
    }
    let fallback_carrier = profile.carrier.unwrap_or(AUTO_CARRIER_ORDER[0]);
    logs.warn(
        "probe",
        format!(
            "no resolver passed full handshake verify; trying direct {} handshake",
            fallback_carrier.as_str()
        ),
    );
    Some((fallback_carrier, 0, 280))
}

struct ActiveSession {
    sid: u32,
    keys: SessionKeys,
    carrier: Carrier,
    allow_compress: bool,
    allow_fec: bool,
    max_up: usize,
    max_up_body: usize,
    effective_max_down: u16,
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
    protect: &Option<ProtectSocketFn>,
    stats: &TunnelStats,
    logs: &LogBuffer,
    stop_flag: &AtomicBool,
) -> Result<(ActiveSession, DualUdp), String> {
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

    let ordered = pool.ordered_handshake_candidates();
    let addrs: Vec<SocketAddr> = pool.slots.iter().map(|s| s.addr).collect();
    let sock = DualUdp::bind_for(&addrs, protect).await?;
    let mut recv_buf = vec![0u8; 4096];

    let mut last_err = String::from("handshake timed out");
    for (r_idx, resolver, carrier_hint, max_down_hint) in ordered {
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
        let requested_down = max_down_cap
            .min(max_down_hint.max(512))
            .clamp(512, profile.edns_udp_size.min(1232));

        for (ci, carrier) in carriers.iter().copied().enumerate() {
            if stop_flag.load(Ordering::Relaxed) {
                return Err("cancelled".into());
            }
            let domain = &profile.uri.domains[(preferred_idx + ci) % profile.uri.domains.len()];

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
            let hs_start = Instant::now();
            let raw_resp = if profile.tcp_dns {
                send_query_tcp(resolver, &q, protect, Duration::from_millis(2000)).await
            } else {
                if let Err(e) = sock.send_to(&q, resolver).await {
                    last_err = format!("send HELLO to {resolver}: {e}");
                    continue;
                }
                match tokio::time::timeout(
                    Duration::from_millis(1400),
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
                    pool.mark_fail(r_idx, Instant::now());
                    continue;
                }
            };
            let raw_payload = match parse_data_response_detailed(&resp_bytes, qid, profile.encoding)
            {
                Ok(p) => p,
                Err(e) => {
                    if matches!(e, RespIssue::Truncated) {
                        stats.truncated_replies.fetch_add(1, Ordering::Relaxed);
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
            let eff_down = ack.max_down.clamp(512, requested_down);
            pool.mark_ok(r_idx);
            pool.record_rtt(r_idx, hs_rtt);
            let now = Instant::now();
            let init_rtt = Duration::from_millis(
                (seed_rtt_ms as u64)
                    .max(hs_rtt.as_millis() as u64)
                    .clamp(20, 1500),
            );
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
                    "connected sid=0x{sid:08x} carrier={} resolver={resolver} domain={domain} rtt={}ms max_down={eff_down}B pipe={} verified={v_cnt} mode={}",
                    carrier.as_str(),
                    init_rtt.as_millis(),
                    profile.pipeline,
                    if profile.pool_mode == PoolMode::Pinned { "pinned" } else { "multi" }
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
                    effective_max_down: eff_down,
                    send_arq: SendTracker::new_with_rtt(allow_fec, MAX_RWND_PKTS as usize, init_rtt),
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

        // Priority 4: DRR across ready streams with Open+Data+Fin coalescing to shave RTTs.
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
        (body, reliable, None)
    };

    let has_work = !body.is_empty() || rt_retries.is_some();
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
    if !sess.replay.check_and_record(rseq) {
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
    let Ok(pt) = DataPlaintext::decode(&pt_bytes) else {
        return (false, false);
    };

    sess.recv_arq.record(rseq);
    sess.send_arq.on_ack(pt.ack_seq, pt.sack_bits, now);
    sess.last_rx_ok = now;
    stats.responses_ok.fetch_add(1, Ordering::Relaxed);

    let Ok(frames) = decode_subframes(&pt.body) else {
        return (true, false);
    };
    if frames.is_empty() {
        return (true, false);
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
        rwnd: MAX_RWND_PKTS,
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
    protect: Option<ProtectSocketFn>,
) {
    let mut pool = ResolverPool::new(&profile.resolvers, profile.pool_mode);
    let mut backoff_ms = 400u64;
    let mut max_down_cap = profile.edns_udp_size.min(1232);
    let mut skip_probe_once = false;
    let mut force_full_scan = false;
    let mut cached_carrier: Option<(Carrier, usize, u32)> = None;

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        net_reset_flag.store(false, Ordering::Relaxed);

        let (carrier, pref_idx, seed_rtt) = if skip_probe_once {
            skip_probe_once = false;
            cached_carrier.unwrap_or((AUTO_CARRIER_ORDER[0], 0, 220))
        } else {
            let full = force_full_scan;
            force_full_scan = false;
            let Some(picked) = select_carrier(
                &profile,
                &mut pool,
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

        let mut inflight: HashMap<u16, (Instant, usize)> = HashMap::new();
        // Accepts valid DNS replies arriving *after* timeout (up to 8s) so jitter never drops live data!
        let mut late_qids: HashMap<u16, (Instant, usize)> = HashMap::new();
        let mut recv_buf = vec![0u8; 4096];
        let mut tcp_rx_opt = if profile.tcp_dns {
            let (tx, rx) = mpsc::channel::<(u16, usize, Vec<u8>)>(96);
            Some((tx, rx))
        } else {
            None
        };

        // Background pool expansion: while already connected on resolver #1, keep scanning the rest
        // of the imported `.txt` file (70-5000 IPs) and hot-add every handshake-verified resolver!
        let (hot_tx, mut hot_rx) = mpsc::channel::<Vec<DiscoveredResolver>>(16);
        let bg_stop = Arc::clone(&stop_flag);
        let bg_task = if profile.auto_discover && profile.candidate_resolvers.len() > pool.verified_count() {
            let existing: std::collections::HashSet<SocketAddr> = pool
                .slots
                .iter()
                .filter(|s| s.verified)
                .map(|s| s.addr)
                .collect();
            let remaining: Vec<SocketAddr> = profile
                .candidate_resolvers
                .iter()
                .copied()
                .filter(|a| !existing.contains(a))
                .take(320)
                .collect();
            if !remaining.is_empty() {
                let dom = profile.uri.domains[0].clone();
                let pk = profile.uri.pubkey;
                let enc = profile.encoding;
                let forced = profile.carrier;
                let stealth = profile.stealth;
                let edns = profile.edns_udp_size;
                let prot = protect.clone();
                let logs_bg = Arc::clone(&logs);
                let notify_bg = Arc::clone(&tx_notify);
                Some(tokio::spawn(async move {
                    for chunk in remaining.chunks(32) {
                        if bg_stop.load(Ordering::Relaxed) || hot_tx.is_closed() {
                            break;
                        }
                        let found = discover_live_resolvers(
                            chunk,
                            &dom,
                            &pk,
                            enc,
                            forced,
                            stealth,
                            edns,
                            12,
                            Duration::from_millis(950),
                            prot.clone(),
                            &bg_stop,
                        )
                        .await;
                        if !found.is_empty() {
                            logs_bg.debug(
                                "probe",
                                format!("background scan found {} live resolver(s)", found.len()),
                            );
                            if hot_tx.send(found).await.is_err() {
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
        let mut last_active_resolver = String::new();
        let mut consecutive_empty = 0u32;
        let mut consecutive_refused = 0u32;
        let mut consecutive_tc = 0u32;
        let mut session_lost = false;
        let mut fast_renegotiate = false;

        while !stop_flag.load(Ordering::Relaxed) {
            if net_reset_flag.swap(false, Ordering::Relaxed) {
                logs.info("network", "underlying network changed; rebinding and rediscovering live resolver");
                pool.reset_cooldowns();
                force_full_scan = false;
                session_lost = true;
                fast_renegotiate = false;
                break;
            }

            // Hot-inject any newly verified resolvers discovered by the background scanner.
            while let Ok(batch) = hot_rx.try_recv() {
                let added = pool.apply_discovered(&batch);
                if added > 0 {
                    let v = pool.verified_count();
                    let hv = pool.healthy_verified_count(Instant::now());
                    stats.update_pool_counts(v, pool.healthy_count(Instant::now()), hv.saturating_sub(1));
                    logs.info(
                        "pool",
                        format!("pool expanded: +{added} verified live resolver(s) ({v} total live)"),
                    );
                    if v >= 20 {
                        // Plenty of live resolvers in pool; let background task finish naturally.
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

            let has_pending_work = !sess.ready_ring.is_empty()
                || !sess.ctrl_queue.is_empty()
                || !sess.send_arq.in_flight.is_empty()
                || sess.need_ack
                || got_cmd;
            let active = !sess.streams.is_empty()
                || has_pending_work
                || now.duration_since(sess.last_data_activity) < Duration::from_millis(1200);

            // Per-resolver AIMD total window: gentle on 1 resolver, scales effortlessly across 10-20!
            let aimd_pipe = pool.effective_total_cwnd(now, profile.pipeline);
            let target_pipeline = if !active {
                1
            } else if has_pending_work || consecutive_empty < 10 {
                aimd_pipe
            } else {
                (aimd_pipe / 3).max(2)
            };

            let should_poll_idle = active
                || now.duration_since(last_poll_at) >= Duration::from_millis(profile.idle_poll_ms);

            let mut sent_any = false;
            while inflight.len() < target_pipeline && should_poll_idle {
                if !active && !inflight.is_empty() {
                    break;
                }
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
                let (r_idx, resolver, q_carrier) = pool.pick_with_carrier(qnow, sess.carrier);
                let r_str = resolver.to_string();
                if !last_active_resolver.is_empty() && last_active_resolver != r_str && profile.pool_mode == PoolMode::Pinned {
                    logs.warn(
                        "failover",
                        format!("migrated live session sid=0x{:08x}: {last_active_resolver} -> {r_str} ({})", sess.sid, q_carrier.as_str()),
                    );
                    stats.set_active_link(
                        r_str.clone(),
                        q_carrier,
                        domain.clone(),
                        pool.healthy_count(qnow),
                        sess.effective_max_down,
                    );
                }
                last_active_resolver = r_str;

                let Ok(qwire) = build_query(
                    qid,
                    domain,
                    &pkt,
                    q_carrier,
                    profile.encoding,
                    profile.edns_udp_size,
                    profile.stealth,
                ) else {
                    break;
                };
                stats.queries_sent.fetch_add(1, Ordering::Relaxed);
                inflight.insert(qid, (qnow, r_idx));
                pool.on_send(r_idx);
                last_poll_at = qnow;
                sent_any = true;

                if let Some((tcp_tx, _)) = &tcp_rx_opt {
                    let tx = tcp_tx.clone();
                    let prot = protect.clone();
                    let qclone = qwire;
                    tokio::spawn(async move {
                        if let Ok(reply) =
                            send_query_tcp(resolver, &qclone, &prot, Duration::from_millis(3000))
                                .await
                        {
                            let _ = tx.send((qid, r_idx, reply)).await;
                        }
                    });
                } else if let Err(e) = sock.send_to(&qwire, resolver).await {
                    logs.debug("udp", format!("send_to {resolver} error: {e}"));
                    inflight.remove(&qid);
                    pool.on_inflight_done(r_idx);
                    pool.mark_fail(r_idx, qnow);
                }

                if !active {
                    break;
                }
            }

            let wait_dur = if active && (!inflight.is_empty() || sent_any) {
                Duration::from_millis(8)
            } else if active {
                Duration::from_millis(16)
            } else {
                Duration::from_millis(profile.idle_poll_ms.min(250))
            };

            let mut process_reply = |raw_dns: &[u8],
                                     rid: u16,
                                     sent_at: Instant,
                                     r_idx: usize,
                                     sess: &mut ActiveSession,
                                     pool: &mut ResolverPool| {
                let recv_at = Instant::now();
                let rtt = recv_at.saturating_duration_since(sent_at);
                match parse_data_response_detailed(raw_dns, rid, profile.encoding) {
                    Ok(raw) => {
                        let (accepted, had_data) =
                            handle_downstream_packet(sess, &raw, recv_at, &stats, &logs);
                        if accepted {
                            pool.mark_ok(r_idx);
                            pool.record_rtt(r_idx, rtt);
                            sess.send_arq.observe_rtt(rtt);
                            consecutive_refused = 0;
                            consecutive_tc = 0;
                            if had_data {
                                consecutive_empty = 0;
                            } else {
                                consecutive_empty = consecutive_empty.saturating_add(1);
                            }
                        }
                    }
                    Err(RespIssue::Truncated) => {
                        stats.truncated_replies.fetch_add(1, Ordering::Relaxed);
                        consecutive_tc = consecutive_tc.saturating_add(1);
                        if last_err_log_at.elapsed() >= Duration::from_secs(3) {
                            last_err_log_at = Instant::now();
                            logs.warn(
                                "dns",
                                format!(
                                    "resolver {} truncated DNS reply (TC=1, max_down={})",
                                    pool.slots[r_idx].addr, sess.effective_max_down
                                ),
                            );
                        }
                        if consecutive_tc >= 2 {
                            if let Some(smaller) = step_down_max_udp(sess.effective_max_down) {
                                logs.warn(
                                    "dns",
                                    format!(
                                        "stepping down max_down {}B -> {}B and reconnecting",
                                        sess.effective_max_down, smaller
                                    ),
                                );
                                max_down_cap = smaller;
                                fast_renegotiate = true;
                                session_lost = true;
                            }
                        }
                    }
                    Err(RespIssue::Rcode(RCODE_REFUSED)) => {
                        stats.server_refused.fetch_add(1, Ordering::Relaxed);
                        consecutive_refused = consecutive_refused.saturating_add(1);
                        if consecutive_refused >= 3 {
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
                        pool.mark_fail(r_idx, recv_at);
                        if last_err_log_at.elapsed() >= Duration::from_secs(4) {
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

            if let Some((_, ref mut tcp_rx)) = tcp_rx_opt {
                tokio::select! {
                    biased;
                    _ = tx_notify.notified() => {}
                    maybe_msg = tcp_rx.recv() => {
                        if let Some((rid, _, data)) = maybe_msg {
                            if let Some((sent_at, r_idx)) = inflight.remove(&rid) {
                                pool.on_inflight_done(r_idx);
                                process_reply(&data, rid, sent_at, r_idx, &mut sess, &mut pool);
                            } else if let Some((sent_at, r_idx)) = late_qids.remove(&rid) {
                                process_reply(&data, rid, sent_at, r_idx, &mut sess, &mut pool);
                            }
                        }
                        while let Ok((rid, _, data)) = tcp_rx.try_recv() {
                            if let Some((sent_at, r_idx)) = inflight.remove(&rid) {
                                pool.on_inflight_done(r_idx);
                                process_reply(&data, rid, sent_at, r_idx, &mut sess, &mut pool);
                            } else if let Some((sent_at, r_idx)) = late_qids.remove(&rid) {
                                process_reply(&data, rid, sent_at, r_idx, &mut sess, &mut pool);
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
                                if let Some((sent_at, r_idx)) = inflight.remove(&rid) {
                                    pool.on_inflight_done(r_idx);
                                    process_reply(&recv_buf[..n], rid, sent_at, r_idx, &mut sess, &mut pool);
                                } else if let Some((sent_at, r_idx)) = late_qids.remove(&rid) {
                                    process_reply(&recv_buf[..n], rid, sent_at, r_idx, &mut sess, &mut pool);
                                }
                            }
                        }
                        for _ in 0..UDP_DRAIN_BATCH {
                            let Some(n) = sock.try_recv_one(&mut recv_buf) else {
                                break;
                            };
                            if n >= 2 {
                                let rid = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
                                if let Some((sent_at, r_idx)) = inflight.remove(&rid) {
                                    pool.on_inflight_done(r_idx);
                                    process_reply(&recv_buf[..n], rid, sent_at, r_idx, &mut sess, &mut pool);
                                } else if let Some((sent_at, r_idx)) = late_qids.remove(&rid) {
                                    process_reply(&recv_buf[..n], rid, sent_at, r_idx, &mut sess, &mut pool);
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

            // Expire stalled in-flight queries into `late_qids` (still accepted if reply arrives late!)
            // with realistic timeout bounds and debounced AIMD backoff.
            let now2 = Instant::now();
            let q_timeout = sess
                .send_arq
                .rto()
                .mul_f32(2.2)
                .clamp(Duration::from_millis(2200), Duration::from_millis(5500));
            let mut expired = Vec::new();
            inflight.retain(|&qid, &mut (sent_at, r_idx)| {
                if now2.duration_since(sent_at) >= q_timeout {
                    expired.push((qid, sent_at, r_idx));
                    false
                } else {
                    true
                }
            });
            for (qid, sent_at, r_idx) in expired {
                pool.on_inflight_done(r_idx);
                late_qids.insert(qid, (sent_at, r_idx));
                if pool.mark_fail(r_idx, now2) {
                    logs.warn(
                        "failover",
                        format!(
                            "resolver {} backing off ({} verified healthy left)",
                            pool.slots[r_idx].addr,
                            pool.healthy_verified_count(now2)
                        ),
                    );
                }
            }
            late_qids.retain(|_, (sent_at, _)| now2.duration_since(*sent_at) < Duration::from_secs(8));

            if now2.duration_since(last_metrics_at) >= Duration::from_millis(200) {
                last_metrics_at = now2;
                let v_cnt = pool.verified_count();
                let hv_cnt = pool.healthy_verified_count(now2);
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

    #[test]
    fn resolver_pool_pinned_prefers_fastest_verified_and_fails_over() {
        let a: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let b: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let c: SocketAddr = "9.9.9.9:53".parse().unwrap();
        let mut pool = ResolverPool::new(&[a, b, c], PoolMode::Pinned);
        pool.apply_discovered(&[
            DiscoveredResolver {
                addr: b,
                carrier: Carrier::Txt,
                rtt_ms: 180,
                max_udp_payload: 1232,
                verified: true,
            },
            DiscoveredResolver {
                addr: c,
                carrier: Carrier::Svcb,
                rtt_ms: 95,
                max_udp_payload: 1232,
                verified: true,
            },
        ]);
        let now = Instant::now();
        // Pinned mode must stick strictly to fastest verified resolver (c), ignoring untested (a).
        let (idx_c, chosen1, c1) = pool.pick_with_carrier(now, Carrier::Txt);
        assert_eq!(chosen1, c);
        assert_eq!(c1, Carrier::Svcb);
        assert_eq!(pool.pick_with_carrier(now, Carrier::Txt).1, c);

        // Debounced strikes across separate intervals put c into cooldown and fail over to b (not untested a!).
        assert!(!pool.mark_fail(idx_c, now));
        assert!(!pool.mark_fail(idx_c, now + Duration::from_millis(1300)));
        assert!(pool.mark_fail(idx_c, now + Duration::from_millis(2600)));
        let (_, chosen2, c2) = pool.pick_with_carrier(now + Duration::from_millis(2700), Carrier::Null);
        assert_eq!(chosen2, b);
        assert_eq!(c2, Carrier::Txt);
    }
}

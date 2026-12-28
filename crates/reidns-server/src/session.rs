use crate::config::ServerConfig;
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use reidns_proto::arq::{RecvTracker, SendTracker, StreamReassembler};
use reidns_proto::crypto::{
    aead_open, aead_seal, ct_eq, derive_session_keys, generate_x25519_keypair, sign_handshake,
    ReplayWindow, SessionKeys,
};
use reidns_proto::fec::FecDecoder;
use reidns_proto::frame::{
    decode_subframes, encode_data_header, encode_subframes, lz4_compressed_len, lz4_max_pack_len,
    parse_data_header, DataPlaintext, Hello, HelloAck, SubFrame, TargetAddr, FLAG_COMPRESS,
    FLAG_EXT_WINDOW, FLAG_FEC, INNER_HDR_LEN, OUTER_DATA_HDR_LEN, PKT_CLOSE, PKT_DATA,
};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, Mutex, Notify};

const STREAM_RX_BUF_CAP: usize = 4 * 1024 * 1024;
const STREAM_IN_BUF_CAP: usize = 4 * 1024 * 1024;
const LEGACY_RWND_PKTS: u16 = 60;
const EXT_RWND_PKTS: u16 = 256;
const MAX_HELD_POLLS: usize = 192;
const RESP_CACHE_CAP: usize = 64;

pub enum ClientPktOutcome {
    Processed {
        had_work: bool,
        seq: u32,
        pkt_hash: [u8; 16],
    },
    CachedReply(Vec<u8>),
}

#[derive(Default)]
pub struct ServerStats {
    pub queries: AtomicU64,
    pub tunnel_pkts: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub benign_replies: AtomicU64,
    pub dropped_bad: AtomicU64,
    pub fec_recovered: AtomicU64,
    pub active_streams: AtomicU64,
}

impl ServerStats {
    fn dec_streams(&self, delta: u64) {
        let mut cur = self.active_streams.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(delta);
            match self.active_streams.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(v) => cur = v,
            }
        }
    }
}

struct UpstreamStream {
    reasm: StreamReassembler,
    in_buf: VecDeque<u8>,
    in_fin: bool,
    in_rst: bool,
    in_notify: Arc<Notify>,
    tx_buf: VecDeque<u8>,
    tx_offset: u32,
    tx_fin_pending: bool,
    tx_fin_offset: u32,
    tx_rst_pending: bool,
    closed_in_arq: bool,
    opened: bool,
}

impl UpstreamStream {
    fn new(opened: bool) -> Self {
        Self {
            reasm: StreamReassembler::default(),
            in_buf: VecDeque::new(),
            in_fin: false,
            in_rst: false,
            in_notify: Arc::new(Notify::new()),
            tx_buf: VecDeque::new(),
            tx_offset: 0,
            tx_fin_pending: false,
            tx_fin_offset: 0,
            tx_rst_pending: false,
            closed_in_arq: false,
            opened,
        }
    }

    fn append_inbound(&mut self, bytes: &[u8], fin: bool) -> bool {
        if !bytes.is_empty() {
            if self.in_buf.len() + bytes.len() > STREAM_IN_BUF_CAP {
                self.in_rst = true;
                self.in_notify.notify_one();
                return false;
            }
            self.in_buf.extend(bytes);
        }
        if fin {
            self.in_fin = true;
        }
        if !bytes.is_empty() || fin {
            self.in_notify.notify_one();
        }
        true
    }
}

struct SessionInner {
    keys: SessionKeys,
    cached_hello_hash: [u8; 32],
    cached_hello_ack: HelloAck,
    replay: ReplayWindow,
    recv_arq: RecvTracker,
    send_arq: SendTracker,
    fec_dec: FecDecoder,
    allow_compress: bool,
    allow_fec: bool,
    ext_window: bool,
    max_rwnd: u16,
    max_down: usize,
    peer_rwnd: u16,
    last_seen: Instant,
    streams: HashMap<u16, UpstreamStream>,
    ready_ring: VecDeque<u16>,
    ctrl_queue: VecDeque<SubFrame>,
    /// FIFO queue of parked empty polls released oldest-first ONLY when outbound work exists.
    held_polls: VecDeque<oneshot::Sender<()>>,
    /// Recent `(client_seq, pkt_hash16, encrypted_resp_payload)` ring so recursive resolver UDP
    /// retries receive an immediate idempotent reply instead of silent drop / SERVFAIL.
    resp_cache: VecDeque<(u32, [u8; 16], Vec<u8>)>,
    ever_received_data: bool,
    closed: bool,
    need_ack: bool,
}

impl SessionInner {
    /// Wakes exactly `count` oldest parked polls (FIFO ordering prevents empty-reply stampedes!).
    fn wake_held(&mut self, mut count: usize) {
        while count > 0 {
            let Some(tx) = self.held_polls.pop_front() else {
                break;
            };
            if tx.send(()).is_ok() {
                count -= 1;
            }
        }
    }

    fn wake_all_held(&mut self) {
        while let Some(tx) = self.held_polls.pop_front() {
            let _ = tx.send(());
        }
    }

    fn has_work_locked(&self) -> bool {
        !self.ctrl_queue.is_empty()
            || !self.ready_ring.is_empty()
            || self.need_ack
            || self.send_arq.has_retransmit_ready(Instant::now())
    }
}

pub struct Session {
    pub id: u32,
    inner: Mutex<SessionInner>,
    ext_window_flag: bool,
    pub closing: AtomicBool,
    stats: Arc<ServerStats>,
    cfg: Arc<ServerConfig>,
}

impl Session {
    pub fn new(
        hello: &Hello,
        hello_raw: &[u8],
        identity: &SigningKey,
        cfg: Arc<ServerConfig>,
        stats: Arc<ServerStats>,
    ) -> Option<Arc<Self>> {
        let (server_secret, server_ephem) = generate_x25519_keypair();
        let mut server_nonce = [0u8; 8];
        OsRng.fill_bytes(&mut server_nonce);

        let allow_compress = cfg.enable_compression && (hello.flags & FLAG_COMPRESS != 0);
        let allow_fec = cfg.enable_fec && (hello.flags & FLAG_FEC != 0);
        let ext_window = hello.flags & FLAG_EXT_WINDOW != 0;
        let max_rwnd = if ext_window { EXT_RWND_PKTS } else { LEGACY_RWND_PKTS };
        // Allow up to 4096B for TCP/53 framing; UDP replies are still capped by `max_udp_payload` per query.
        let max_down = (hello.max_down as usize).clamp(128, (cfg.max_udp_payload as usize).max(4096));
        let mut ack_flags = 0u8;
        if allow_compress {
            ack_flags |= FLAG_COMPRESS;
        }
        if allow_fec {
            ack_flags |= FLAG_FEC;
        }
        if ext_window {
            ack_flags |= FLAG_EXT_WINDOW;
        }

        let keys = derive_session_keys(
            &server_secret,
            &hello.client_ephem,
            hello.session_id,
            &hello.client_ephem,
            &server_ephem,
            &hello.client_nonce,
            &server_nonce,
        )
        .ok()?;
        let signature = sign_handshake(
            identity,
            hello.session_id,
            &hello.client_ephem,
            &server_ephem,
            &hello.client_nonce,
            &server_nonce,
        );
        let hello_hash = *blake3::hash(hello_raw).as_bytes();
        let cached_hello_ack = HelloAck {
            session_id: hello.session_id,
            server_ephem,
            server_nonce,
            max_up: 140,
            max_down: max_down as u16,
            flags: ack_flags,
            signature,
        };

        Some(Arc::new(Self {
            id: hello.session_id,
            inner: Mutex::new(SessionInner {
                keys,
                cached_hello_hash: hello_hash,
                cached_hello_ack,
                replay: ReplayWindow::default(),
                recv_arq: RecvTracker::default(),
                send_arq: SendTracker::new(allow_fec, max_rwnd as usize),
                fec_dec: FecDecoder::default(),
                allow_compress,
                allow_fec,
                ext_window,
                max_rwnd,
                max_down,
                peer_rwnd: max_rwnd,
                last_seen: Instant::now(),
                streams: HashMap::new(),
                ready_ring: VecDeque::new(),
                ctrl_queue: VecDeque::new(),
                held_polls: VecDeque::new(),
                resp_cache: VecDeque::with_capacity(RESP_CACHE_CAP),
                ever_received_data: false,
                closed: false,
                need_ack: false,
            }),
            ext_window_flag: ext_window,
            closing: AtomicBool::new(false),
            stats,
            cfg,
        }))
    }

    #[inline]
    pub fn uses_ext_window(&self) -> bool {
        self.ext_window_flag
    }

    pub async fn match_hello_retry(&self, hello_raw: &[u8]) -> Option<HelloAck> {
        let h = *blake3::hash(hello_raw).as_bytes();
        let mut guard = self.inner.lock().await;
        if ct_eq(&guard.cached_hello_hash, &h) && !guard.closed {
            guard.last_seen = Instant::now();
            return Some(guard.cached_hello_ack.clone());
        }
        None
    }

    pub async fn hello_ack(&self) -> HelloAck {
        self.inner.lock().await.cached_hello_ack.clone()
    }

    pub async fn is_idle(&self, idle_limit: Duration) -> bool {
        let guard = self.inner.lock().await;
        if guard.closed {
            return true;
        }
        let limit = if guard.ever_received_data {
            idle_limit
        } else {
            idle_limit.min(Duration::from_secs(20))
        };
        guard.last_seen.elapsed() > limit
    }

    pub async fn is_probe_stale(&self) -> bool {
        let guard = self.inner.lock().await;
        guard.closed || (!guard.ever_received_data && guard.last_seen.elapsed() >= Duration::from_secs(10))
    }

    pub async fn cache_response(&self, seq: u32, pkt_hash: [u8; 16], payload: Vec<u8>) {
        let mut guard = self.inner.lock().await;
        if guard.closed {
            return;
        }
        if guard.resp_cache.len() >= RESP_CACHE_CAP {
            guard.resp_cache.pop_front();
        }
        guard.resp_cache.push_back((seq, pkt_hash, payload));
    }

    pub async fn shutdown(&self) {
        let mut guard = self.inner.lock().await;
        guard.closed = true;
        self.closing.store(true, Ordering::Relaxed);
        let count = guard.streams.len() as u64;
        for (_, mut st) in guard.streams.drain() {
            st.in_rst = true;
            st.in_notify.notify_waiters();
        }
        guard.ready_ring.clear();
        guard.ctrl_queue.clear();
        guard.wake_all_held();
        if count > 0 {
            self.stats.dec_streams(count);
        }
    }

    /// Processes a client `DATA` or `CLOSE` packet, dispatches sub-frames, and returns whether
    /// the packet carried meaningful upstream work (or a cached reply for recursive DNS retries).
    pub async fn handle_client_packet(self: &Arc<Self>, pkt: &[u8]) -> Result<ClientPktOutcome, ()> {
        let (pkt_type, sid, seq) = parse_data_header(pkt).map_err(|_| ())?;
        if sid != self.id {
            return Err(());
        }
        let now = Instant::now();
        let full_hash = blake3::hash(pkt);
        let mut pkt_hash = [0u8; 16];
        pkt_hash.copy_from_slice(&full_hash.as_bytes()[..16]);

        let (plaintext, is_close) = {
            let mut guard = self.inner.lock().await;
            if guard.closed {
                return Err(());
            }
            // Only check replay window read-only before AEAD verification so spoofed packets cannot poison it.
            if !guard.replay.would_accept(seq) {
                if pkt_type == PKT_DATA {
                    let cached_opt = guard
                        .resp_cache
                        .iter()
                        .rev()
                        .find(|(s, h, _)| *s == seq && ct_eq(h, &pkt_hash))
                        .map(|(_, _, resp)| resp.clone());
                    if let Some(cached) = cached_opt {
                        guard.last_seen = now;
                        return Ok(ClientPktOutcome::CachedReply(cached));
                    }
                }
                return Err(());
            }
            let ct = &pkt[OUTER_DATA_HDR_LEN..];
            let pt_bytes = aead_open(&guard.keys.c2s, true, seq, &pkt[..OUTER_DATA_HDR_LEN], ct)
                .map_err(|_| ())?;
            guard.replay.record(seq);
            let pt = DataPlaintext::decode(&pt_bytes).map_err(|_| ())?;
            guard.recv_arq.record(seq);
            guard.peer_rwnd = pt.rwnd.max(4);
            guard.last_seen = now;
            if pkt_type == PKT_CLOSE {
                guard.closed = true;
                self.closing.store(true, Ordering::Relaxed);
                (pt, true)
            } else {
                guard.ever_received_data = true;
                (pt, false)
            }
        };

        self.stats
            .rx_bytes
            .fetch_add(plaintext.body.len() as u64, Ordering::Relaxed);

        if is_close {
            self.shutdown().await;
            return Ok(ClientPktOutcome::Processed {
                had_work: true,
                seq,
                pkt_hash,
            });
        }

        let frames = decode_subframes(&plaintext.body).map_err(|_| ())?;
        // Extract optional extended 256-bit SACK bitmap before processing ACKs.
        let mut ack_ext: Option<[u64; 3]> = None;
        let mut non_ack_frames = Vec::with_capacity(frames.len());
        for f in frames {
            match f {
                SubFrame::AckExt { words } => ack_ext = Some(words),
                other => non_ack_frames.push(other),
            }
        }
        {
            let mut guard = self.inner.lock().await;
            guard
                .send_arq
                .on_ack_ext(plaintext.ack_seq, plaintext.sack_bits, ack_ext, now);
        }
        if non_ack_frames.is_empty() {
            return Ok(ClientPktOutcome::Processed {
                had_work: false,
                seq,
                pkt_hash,
            });
        }
        let frames = non_ack_frames;

        // Separate FEC metadata from payload sub-frames for erasure recovery.
        let mut fec_tag: Option<(u16, u8)> = None;
        let mut normal_frames = Vec::with_capacity(frames.len());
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
                other => normal_frames.push(other),
            }
        }

        let mut recovered_batches = Vec::new();
        if fec_tag.is_some() || !parities.is_empty() {
            let mut guard = self.inner.lock().await;
            if let Some((gid, sidx)) = fec_tag {
                let raw_data = encode_subframes(&normal_frames);
                let rec = guard.fec_dec.insert_data(gid, sidx, &raw_data);
                if !rec.is_empty() {
                    self.stats
                        .fec_recovered
                        .fetch_add(rec.len() as u64, Ordering::Relaxed);
                    recovered_batches.extend(rec);
                }
            }
            for (gid, k, m, pidx, data) in parities {
                let rec = guard.fec_dec.insert_parity(gid, k, m, pidx, &data);
                if !rec.is_empty() {
                    self.stats
                        .fec_recovered
                        .fetch_add(rec.len() as u64, Ordering::Relaxed);
                    recovered_batches.extend(rec);
                }
            }
        }

        let mut saw_work = false;
        for f in normal_frames {
            if self.dispatch_subframe(f).await {
                saw_work = true;
            }
        }
        for rec_bytes in recovered_batches {
            if let Ok(rec_frames) = decode_subframes(&rec_bytes) {
                for f in rec_frames {
                    if self.dispatch_subframe(f).await {
                        saw_work = true;
                    }
                }
            }
        }

        if saw_work {
            let mut guard = self.inner.lock().await;
            guard.need_ack = true;
        }
        Ok(ClientPktOutcome::Processed {
            had_work: saw_work,
            seq,
            pkt_hash,
        })
    }

    async fn dispatch_subframe(self: &Arc<Self>, frame: SubFrame) -> bool {
        match frame {
            SubFrame::StreamOpen {
                stream_id,
                addr,
                port,
            } => {
                let notify_opt = {
                    let mut guard = self.inner.lock().await;
                    if guard.closed {
                        None
                    } else if let Some(existing) = guard.streams.get_mut(&stream_id) {
                        if existing.opened {
                            None
                        } else {
                            existing.opened = true;
                            let (data, fin) = existing.reasm.drain_pending();
                            existing.append_inbound(&data, fin);
                            Some(Arc::clone(&existing.in_notify))
                        }
                    } else if guard.streams.len() >= self.cfg.max_streams_per_session {
                        guard.ctrl_queue.push_back(SubFrame::StreamRst { stream_id });
                        guard.wake_held(1);
                        None
                    } else {
                        let st = UpstreamStream::new(true);
                        let n = Arc::clone(&st.in_notify);
                        guard.streams.insert(stream_id, st);
                        self.stats.active_streams.fetch_add(1, Ordering::Relaxed);
                        Some(n)
                    }
                };
                if let Some(in_notify) = notify_opt {
                    let sess = Arc::clone(self);
                    tokio::spawn(async move {
                        run_upstream_stream(sess, stream_id, addr, port, in_notify).await;
                    });
                }
                true
            }
            SubFrame::StreamData {
                stream_id,
                offset,
                data,
            } => {
                let overflow = {
                    let mut guard = self.inner.lock().await;
                    if guard.closed {
                        return false;
                    }
                    if !guard.streams.contains_key(&stream_id) {
                        if guard.streams.len() >= self.cfg.max_streams_per_session {
                            return false;
                        }
                        guard.streams.insert(stream_id, UpstreamStream::new(false));
                        self.stats.active_streams.fetch_add(1, Ordering::Relaxed);
                    }
                    let st = guard.streams.get_mut(&stream_id).unwrap();
                    if st.opened {
                        let (contig, fin) = st.reasm.push(offset, &data);
                        !st.append_inbound(&contig, fin)
                    } else {
                        st.reasm.push_buffered(offset, &data);
                        false
                    }
                };
                if overflow {
                    self.queue_rst(stream_id).await;
                }
                true
            }
            SubFrame::StreamFin {
                stream_id,
                final_offset,
            } => {
                let overflow = {
                    let mut guard = self.inner.lock().await;
                    if guard.closed {
                        return false;
                    }
                    if !guard.streams.contains_key(&stream_id) {
                        if guard.streams.len() >= self.cfg.max_streams_per_session {
                            return false;
                        }
                        guard.streams.insert(stream_id, UpstreamStream::new(false));
                        self.stats.active_streams.fetch_add(1, Ordering::Relaxed);
                    }
                    let st = guard.streams.get_mut(&stream_id).unwrap();
                    if st.opened {
                        let (bytes, fin) = st.reasm.mark_fin(final_offset);
                        !st.append_inbound(&bytes, fin)
                    } else {
                        st.reasm.set_fin_buffered(final_offset);
                        false
                    }
                };
                if overflow {
                    self.queue_rst(stream_id).await;
                }
                true
            }
            SubFrame::StreamRst { stream_id } => {
                let mut guard = self.inner.lock().await;
                if let Some(mut st) = guard.streams.remove(&stream_id) {
                    st.in_rst = true;
                    st.in_notify.notify_waiters();
                    self.stats.dec_streams(1);
                }
                true
            }
            SubFrame::Ping { ts_us, pad_len } => {
                let mut guard = self.inner.lock().await;
                guard.ctrl_queue.push_back(SubFrame::Pong {
                    ts_us,
                    rx_len: pad_len,
                });
                guard.wake_held(1);
                true
            }
            SubFrame::Pong { .. }
            | SubFrame::FecTag { .. }
            | SubFrame::FecParity { .. }
            | SubFrame::AckExt { .. } => false,
        }
    }

    async fn queue_rst(&self, stream_id: u16) {
        let mut guard = self.inner.lock().await;
        if let Some(st) = guard.streams.get_mut(&stream_id) {
            st.tx_rst_pending = true;
            st.closed_in_arq = true;
            guard.ready_ring.push_back(stream_id);
        }
        guard.wake_held(1);
    }

    async fn push_downstream(&self, stream_id: u16, data: &[u8]) -> bool {
        loop {
            let mut guard = self.inner.lock().await;
            if guard.closed {
                return false;
            }
            let Some(st) = guard.streams.get_mut(&stream_id) else {
                return false;
            };
            if st.tx_buf.len() + data.len() <= STREAM_RX_BUF_CAP {
                let was_empty = st.tx_buf.is_empty();
                st.tx_buf.extend(data);
                let queued_total = st.tx_buf.len();
                if was_empty {
                    guard.ready_ring.push_back(stream_id);
                }
                // Wake EXACTLY as many FIFO-parked polls as packets queued (zero wasted empty replies!).
                let est_pkt = guard.max_down.saturating_sub(64).max(400);
                let need = ((queued_total + est_pkt - 1) / est_pkt).clamp(1, 64);
                guard.wake_held(need);
                return true;
            }
            guard.wake_all_held();
            drop(guard);
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
    }

    async fn mark_downstream_fin(&self, stream_id: u16) {
        let mut guard = self.inner.lock().await;
        if let Some(st) = guard.streams.get_mut(&stream_id) {
            st.tx_fin_pending = true;
            st.tx_fin_offset = st.tx_offset.saturating_add(st.tx_buf.len() as u32);
            guard.ready_ring.push_back(stream_id);
            guard.wake_held(1);
        }
    }

    /// Packs a single encrypted response packet fitting within `max_carrier_payload`,
    /// parking empty polls FIFO oldest-first up to `hold_dur` so bursts leave immediately
    /// without waking idle polls unnecessarily.
    pub async fn build_response_packet(
        &self,
        max_carrier_payload: usize,
        hold_dur: Duration,
    ) -> Option<Vec<u8>> {
        if !hold_dur.is_zero() {
            let rx_opt = {
                let mut guard = self.inner.lock().await;
                if guard.closed {
                    return None;
                }
                if guard.has_work_locked() {
                    None
                } else {
                    if guard.held_polls.len() >= MAX_HELD_POLLS {
                        // Release oldest poll before exceeding cap so newer polls stay parked.
                        guard.wake_held(1);
                    }
                    let (tx, rx) = oneshot::channel();
                    guard.held_polls.push_back(tx);
                    Some(rx)
                }
            };
            if let Some(rx) = rx_opt {
                let _ = tokio::time::timeout(hold_dur, rx).await;
            }
        }

        let mut guard = self.inner.lock().await;
        if guard.closed {
            return None;
        }
        let max_total = max_carrier_payload.min(guard.max_down);
        let overhead = OUTER_DATA_HDR_LEN + reidns_proto::crypto::AEAD_TAG_LEN + INNER_HDR_LEN;
        if max_total <= overhead + 4 {
            return None;
        }
        let max_body = max_total - overhead;
        let max_pt_wire = max_total - OUTER_DATA_HDR_LEN - reidns_proto::crypto::AEAD_TAG_LEN;
        let now = Instant::now();
        guard.send_arq.gc_exhausted();

        let (ack_seq, sack_bits) = guard.recv_arq.ack_state();
        let rwnd = guard.max_rwnd;

        // Priority 1: retransmit an unacked/SACK-missed packet (auto-split if carrier/EDNS shrank!).
        if let Some(rt) = guard.send_arq.pop_retransmit_fitting(now, max_body) {
            let mut rt_wire_body = rt.body.clone();
            let mut used_ext = false;
            if guard.ext_window
                && guard.recv_arq.should_emit_ext_ack()
                && rt_wire_body.len() + 25 <= max_body
            {
                let mut tmp = Vec::with_capacity(25 + rt_wire_body.len());
                SubFrame::AckExt {
                    words: guard.recv_arq.ack_ext(),
                }
                .encode_into(&mut tmp);
                tmp.extend_from_slice(&rt_wire_body);
                rt_wire_body = tmp;
                used_ext = true;
            }
            let mut pt_wire = DataPlaintext {
                ack_seq,
                sack_bits,
                rwnd,
                body: rt_wire_body,
            }
            .encode(guard.allow_compress);
            if pt_wire.len() > max_pt_wire && used_ext {
                used_ext = false;
                pt_wire = DataPlaintext {
                    ack_seq,
                    sack_bits,
                    rwnd,
                    body: rt.body.clone(),
                }
                .encode(guard.allow_compress);
            }
            if pt_wire.len() <= max_pt_wire {
                if used_ext {
                    guard.recv_arq.mark_ext_ack_emitted();
                }
                let seq = guard.send_arq.alloc_seq();
                let hdr = encode_data_header(PKT_DATA, self.id, seq);
                let ct = aead_seal(&guard.keys.s2c, false, seq, &hdr, &pt_wire).ok()?;
                guard
                    .send_arq
                    .record_retransmit(seq, rt.body, rt.retries, now);
                let mut out = Vec::with_capacity(hdr.len() + ct.len());
                out.extend_from_slice(&hdr);
                out.extend_from_slice(&ct);
                guard.need_ack = false;
                self.stats
                    .tx_bytes
                    .fetch_add(out.len() as u64, Ordering::Relaxed);
                return Some(out);
            } else {
                guard
                    .send_arq
                    .record_retransmit(rt.seq, rt.body, rt.retries, now);
            }
        }

        let mut frames = Vec::new();
        let mut used = 0usize;

        // Priority 2: ephemeral extended 256-bit SACK (never stored in in_flight or FEC so it cannot go stale!).
        let mut ack_ext_wire = if guard.ext_window
            && guard.recv_arq.should_emit_ext_ack()
            && used + 25 <= max_body
        {
            used += 25;
            Some(SubFrame::AckExt {
                words: guard.recv_arq.ack_ext(),
            })
        } else {
            None
        };

        // Priority 3: control frames (Pong, StreamRst).
        while let Some(front) = guard.ctrl_queue.front() {
            let need = front.encoded_len();
            if used + need > max_body {
                break;
            }
            used += need;
            frames.push(guard.ctrl_queue.pop_front().unwrap());
        }

        // Priority 3: pending adaptive Reed-Solomon FEC parity shard.
        if let Some(parity) = guard.send_arq.pop_fec_parity(max_body.saturating_sub(used)) {
            used += parity.encoded_len();
            frames.push(parity);
        }

        // Priority 4: Deficit Round-Robin across active streams (fair multiplexing).
        let can_send_data = guard.send_arq.can_send(guard.peer_rwnd);
        let allow_compress = guard.allow_compress;
        let mut track_reliable = false;
        if can_send_data {
            let mut spins = guard.ready_ring.len();
            let mut to_remove = Vec::new();
            while spins > 0 && used + 12 < max_body {
                spins -= 1;
                let Some(stream_id) = guard.ready_ring.pop_front() else {
                    break;
                };
                let mut reenqueue = false;
                if let Some(st) = guard.streams.get_mut(&stream_id) {
                    if st.tx_rst_pending {
                        if used + 3 <= max_body {
                            frames.push(SubFrame::StreamRst { stream_id });
                            used += 3;
                            st.tx_rst_pending = false;
                            to_remove.push(stream_id);
                            track_reliable = true;
                        } else {
                            reenqueue = true;
                        }
                    } else if !st.tx_buf.is_empty() && used + 9 < max_body {
                        // Avoid splitting a single UDP packet across streams (saves 9B hdr & boosts LZ4);
                        // only cap quantum on large TCP/53 responses (>1200B) when multiple streams contend.
                        let budget = max_body - used - 9;
                        let quantum = if spins > 0 && budget > 1200 {
                            budget.min(1024)
                        } else {
                            budget
                        };
                        let mut take = st.tx_buf.len().min(quantum);
                        // LZ4-aware super-packing: packs up to 12 KiB of compressible HTML/JSON/JS/TLS
                        // into a single DNS response (fast 512B pre-check skips random/encrypted payloads
                        // in ~2us; exact wire-fit verification guarantees zero UDP overflow!).
                        if allow_compress && st.tx_buf.len() > budget && frames.is_empty() {
                            let max_comp_body = max_body.saturating_sub(used + 16);
                            if max_comp_body >= 64 {
                                let sample_len = st.tx_buf.len().min(512);
                                let sample: Vec<u8> = st.tx_buf.iter().take(sample_len).copied().collect();
                                if lz4_compressed_len(&sample) + 32 < sample_len {
                                    let try_cap = st.tx_buf.len().min((budget * 12).min(12288));
                                    let probe: Vec<u8> = st.tx_buf.iter().take(try_cap).copied().collect();
                                    let cand = lz4_max_pack_len(&probe, take, max_comp_body);
                                    if cand > take {
                                        let mut test_wire = Vec::with_capacity(36 + cand);
                                        if let Some(ref ext_f) = ack_ext_wire {
                                            ext_f.encode_into(&mut test_wire);
                                        }
                                        SubFrame::StreamData {
                                            stream_id,
                                            offset: st.tx_offset,
                                            data: probe[..cand].to_vec(),
                                        }
                                        .encode_into(&mut test_wire);
                                        let test_pt = DataPlaintext {
                                            ack_seq,
                                            sack_bits,
                                            rwnd,
                                            body: test_wire,
                                        }
                                        .encode(true);
                                        if test_pt.len() <= max_pt_wire {
                                            take = cand;
                                        }
                                    }
                                }
                            }
                        }
                        let data: Vec<u8> = st.tx_buf.drain(..take).collect();
                        let off = st.tx_offset;
                        st.tx_offset = st.tx_offset.saturating_add(take as u32);
                        let f = SubFrame::StreamData {
                            stream_id,
                            offset: off,
                            data,
                        };
                        used += f.encoded_len();
                        frames.push(f);
                        track_reliable = true;
                        // Coalesce StreamFin into the very same packet when the stream just finished!
                        if st.tx_fin_pending && st.tx_buf.is_empty() && used + 7 <= max_body {
                            frames.push(SubFrame::StreamFin {
                                stream_id,
                                final_offset: st.tx_fin_offset,
                            });
                            used += 7;
                            st.tx_fin_pending = false;
                            if st.closed_in_arq {
                                to_remove.push(stream_id);
                            }
                        } else if !st.tx_buf.is_empty() || st.tx_fin_pending {
                            reenqueue = true;
                        }
                    } else if st.tx_fin_pending && st.tx_buf.is_empty() && used + 7 <= max_body {
                        frames.push(SubFrame::StreamFin {
                            stream_id,
                            final_offset: st.tx_fin_offset,
                        });
                        used += 7;
                        st.tx_fin_pending = false;
                        track_reliable = true;
                        if st.closed_in_arq {
                            to_remove.push(stream_id);
                        }
                    }
                }
                if reenqueue {
                    guard.ready_ring.push_back(stream_id);
                }
            }
            for sid in to_remove {
                if guard.streams.remove(&sid).is_some() {
                    self.stats.dec_streams(1);
                }
            }
        }

        // Attach adaptive FEC tag when loss >= 2% and packet contains stream data.
        let mut raw_for_fec: Option<Vec<u8>> = None;
        if track_reliable && guard.allow_fec {
            let pre_body = encode_subframes(&frames);
            if let Some(tag) = guard.send_arq.next_fec_tag(pre_body.len(), max_body) {
                raw_for_fec = Some(pre_body);
                frames.push(tag);
            }
        }

        if guard.send_arq.needs_rekey() {
            guard.closed = true;
            return None;
        }
        let reliable_body = encode_subframes(&frames);
        let seq = guard.send_arq.alloc_seq();
        if let Some(fec_raw) = raw_for_fec {
            guard.send_arq.push_fec_data(&fec_raw);
        }
        if track_reliable {
            guard.send_arq.record_sent(seq, reliable_body.clone(), now);
        }
        guard.need_ack = false;

        let body = if let Some(ref ext_f) = ack_ext_wire {
            let mut wire = Vec::with_capacity(25 + reliable_body.len());
            ext_f.encode_into(&mut wire);
            wire.extend_from_slice(&reliable_body);
            wire
        } else {
            reliable_body.clone()
        };

        let hdr = encode_data_header(PKT_DATA, self.id, seq);
        let mut pt_wire = DataPlaintext {
            ack_seq,
            sack_bits,
            rwnd,
            body,
        }
        .encode(guard.allow_compress);
        if pt_wire.len() > max_pt_wire && ack_ext_wire.is_some() {
            ack_ext_wire = None;
            pt_wire = DataPlaintext {
                ack_seq,
                sack_bits,
                rwnd,
                body: reliable_body,
            }
            .encode(guard.allow_compress);
        }
        if ack_ext_wire.is_some() {
            guard.recv_arq.mark_ext_ack_emitted();
        }
        let ct = aead_seal(&guard.keys.s2c, false, seq, &hdr, &pt_wire).ok()?;
        let mut out = Vec::with_capacity(hdr.len() + ct.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&ct);
        self.stats
            .tx_bytes
            .fetch_add(out.len() as u64, Ordering::Relaxed);
        Some(out)
    }
}

fn is_disallowed_target_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_target_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
        }
    }
}

async fn resolve_targets(
    addr: &TargetAddr,
    port: u16,
    allow_private: bool,
) -> Vec<SocketAddr> {
    let mut addrs: Vec<SocketAddr> = match addr {
        TargetAddr::Ipv4(ip) => vec![SocketAddr::new(IpAddr::V4(*ip), port)],
        TargetAddr::Ipv6(ip) => vec![SocketAddr::new(IpAddr::V6(*ip), port)],
        TargetAddr::Domain(host) => match tokio::net::lookup_host((host.as_str(), port)).await {
            Ok(it) => it.collect(),
            Err(_) => return Vec::new(),
        },
    };
    if !allow_private {
        addrs.retain(|sa| !is_disallowed_target_ip(sa.ip()));
    }
    // Prefer IPv4 first on dual-stack lookups so IPv4-only VPSes don't fail immediately on AAAA.
    addrs.sort_by_key(|sa| sa.is_ipv6());
    addrs.dedup();
    addrs.truncate(8);
    addrs
}

async fn connect_any_target(addrs: &[SocketAddr], total_timeout: Duration) -> Option<TcpStream> {
    if addrs.is_empty() {
        return None;
    }
    let deadline = tokio::time::Instant::now() + total_timeout;
    let per_try = (total_timeout / (addrs.len().min(3) as u32)).max(Duration::from_millis(1200));
    for &target in addrs {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let budget = per_try.min(deadline - now);
        if let Ok(Ok(stream)) = tokio::time::timeout(budget, TcpStream::connect(target)).await {
            return Some(stream);
        }
    }
    None
}

async fn run_upstream_stream(
    sess: Arc<Session>,
    stream_id: u16,
    addr: TargetAddr,
    port: u16,
    in_notify: Arc<Notify>,
) {
    let targets = resolve_targets(&addr, port, sess.cfg.allow_private_targets).await;
    if targets.is_empty() {
        sess.queue_rst(stream_id).await;
        return;
    }
    let connect_timeout = Duration::from_millis(sess.cfg.connect_timeout_ms);
    let Some(stream) = connect_any_target(&targets, connect_timeout).await else {
        sess.queue_rst(stream_id).await;
        return;
    };
    let _ = stream.set_nodelay(true);
    let (mut rd, mut wr) = stream.into_split();

    let writer_sess = Arc::clone(&sess);
    let writer = tokio::spawn(async move {
        loop {
            let (chunk, fin, rst) = {
                let mut guard = writer_sess.inner.lock().await;
                if guard.closed {
                    (Vec::new(), false, true)
                } else if let Some(st) = guard.streams.get_mut(&stream_id) {
                    if st.in_rst {
                        (Vec::new(), false, true)
                    } else if !st.in_buf.is_empty() {
                        let mut out = Vec::with_capacity(st.in_buf.len());
                        while let Some(b) = st.in_buf.pop_front() {
                            out.push(b);
                        }
                        let do_fin = st.in_fin;
                        st.in_fin = false;
                        (out, do_fin, false)
                    } else if st.in_fin {
                        st.in_fin = false;
                        (Vec::new(), true, false)
                    } else {
                        (Vec::new(), false, false)
                    }
                } else {
                    (Vec::new(), false, true)
                }
            };
            if rst {
                break;
            }
            if !chunk.is_empty() && wr.write_all(&chunk).await.is_err() {
                writer_sess.queue_rst(stream_id).await;
                break;
            }
            if fin {
                let _ = wr.shutdown().await;
                break;
            }
            if chunk.is_empty() {
                in_notify.notified().await;
            }
        }
    });

    let mut buf = vec![0u8; 65536];
    loop {
        if sess.closing.load(Ordering::Relaxed) {
            break;
        }
        match rd.read(&mut buf).await {
            Ok(0) => {
                sess.mark_downstream_fin(stream_id).await;
                break;
            }
            Ok(n) => {
                if !sess.push_downstream(stream_id, &buf[..n]).await {
                    break;
                }
            }
            Err(_) => {
                sess.queue_rst(stream_id).await;
                break;
            }
        }
    }
    let mut writer = writer;
    if tokio::time::timeout(Duration::from_millis(150), &mut writer)
        .await
        .is_err()
    {
        writer.abort();
    }
}

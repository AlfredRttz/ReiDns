use crate::config::ServerConfig;
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use reidns_proto::arq::{RecvTracker, SendTracker, StreamReassembler};
use reidns_proto::crypto::{
    ct_eq, derive_session_keys, derive_session_keys_v2, generate_x25519_keypair, sign_handshake,
    sign_handshake_v2, verify_hello_psk_nonce, HandshakeParamsV2, ReplayWindow, SessionCipher,
};
use reidns_proto::fec::FecDecoder;
use reidns_proto::frame::{
    decode_subframes, encode_data_header, encode_subframes, lz4_pack_stream_plaintext,
    parse_data_header, DataPlaintext, Hello, HelloAck, SubFrame, TargetAddr, FLAG_COMPRESS,
    FLAG_CRYPTO_V2, FLAG_EXT_WINDOW, FLAG_FEC, FLAG_PSK, INNER_HDR_LEN, OUTER_DATA_HDR_LEN,
    PKT_CLOSE, PKT_DATA,
};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, Notify};

const STREAM_RX_BUF_CAP: usize = 4 * 1024 * 1024;
const STREAM_IN_BUF_CAP: usize = 4 * 1024 * 1024;
const LEGACY_RWND_PKTS: u16 = 60;
const EXT_RWND_PKTS: u16 = 256;
const MAX_HELD_POLLS: usize = 256;
const RESP_CACHE_CAP: usize = 64;

#[inline]
fn copy_deque_prefix(q: &VecDeque<u8>, len: usize) -> Vec<u8> {
    let n = len.min(q.len());
    let mut out = Vec::with_capacity(n);
    let (a, b) = q.as_slices();
    let take_a = a.len().min(n);
    out.extend_from_slice(&a[..take_a]);
    if take_a < n {
        out.extend_from_slice(&b[..(n - take_a)]);
    }
    out
}

pub enum ClientPktOutcome {
    Processed {
        had_work: bool,
        seq: u32,
        pkt_hash: [u8; 16],
    },
    CachedReply(Vec<u8>),
}

pub enum ResponsePlan {
    Ready(Vec<u8>),
    Park {
        rx: oneshot::Receiver<()>,
        wait: Duration,
    },
    Closed,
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
    port: u16,
    in_queue: bool,
}

impl UpstreamStream {
    fn new(opened: bool, port: u16) -> Self {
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
            port,
            in_queue: false,
        }
    }

    /// Interactive QoS classification: DNS (port 53), resets, and initial TLS/HTTP handshake
    /// response bytes (< 8 KiB) jump ahead of saturated bulk downloads!
    #[inline]
    fn is_priority(&self) -> bool {
        self.tx_rst_pending || self.port == 53 || self.tx_offset < 8192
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
    cached_hello_hash: [u8; 32],
    cached_hello_ack: HelloAck,
    replay: ReplayWindow,
    recv_arq: RecvTracker,
    send_arq: SendTracker,
    fec_dec: FecDecoder,
    peer_rwnd: u16,
    last_seen: Instant,
    streams: HashMap<u16, UpstreamStream>,
    prio_ring: VecDeque<u16>,
    ready_ring: VecDeque<u16>,
    prio_streak: u8,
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

    fn enqueue_stream(&mut self, stream_id: u16) {
        if let Some(st) = self.streams.get_mut(&stream_id) {
            if st.in_queue {
                return;
            }
            st.in_queue = true;
            if st.is_priority() {
                self.prio_ring.push_back(stream_id);
            } else {
                self.ready_ring.push_back(stream_id);
            }
        }
    }

    fn pop_next_stream(&mut self) -> Option<u16> {
        // Favor interactive streams (DNS / TLS ServerHello / HTTP headers) 3:1 over bulk transfers.
        if !self.prio_ring.is_empty() && (self.ready_ring.is_empty() || self.prio_streak < 3) {
            self.prio_streak = self.prio_streak.saturating_add(1);
            let sid = self.prio_ring.pop_front()?;
            if let Some(st) = self.streams.get_mut(&sid) {
                st.in_queue = false;
            }
            return Some(sid);
        }
        self.prio_streak = 0;
        let sid = self
            .ready_ring
            .pop_front()
            .or_else(|| self.prio_ring.pop_front())?;
        if let Some(st) = self.streams.get_mut(&sid) {
            st.in_queue = false;
        }
        Some(sid)
    }

    /// True ONLY when a response built right now will carry real work (not an empty bounce when
    /// `send_arq` is window-limited and should park until ACKs free slots!).
    #[inline]
    fn has_work_locked(&self, now: Instant) -> bool {
        !self.ctrl_queue.is_empty()
            || self.need_ack
            || self.send_arq.has_retransmit_ready(now)
            || self.send_arq.has_pending_fec()
            || (self.send_arq.can_send(self.peer_rwnd)
                && (!self.prio_ring.is_empty() || !self.ready_ring.is_empty()))
    }
}

enum OutboundBuild {
    Precompressed {
        seq: u32,
        hdr: [u8; OUTER_DATA_HDR_LEN],
        pt_wire: Vec<u8>,
    },
    Plain {
        seq: u32,
        hdr: [u8; OUTER_DATA_HDR_LEN],
        ack_seq: u32,
        sack_bits: u64,
        rwnd: u16,
        ack_ext_wire: Option<SubFrame>,
        reliable_body: Vec<u8>,
        max_pt_wire: usize,
    },
}

pub struct Session {
    pub id: u32,
    cipher: SessionCipher,
    allow_compress: bool,
    allow_fec: bool,
    ext_window: bool,
    max_rwnd: u16,
    max_down: usize,
    inner: Mutex<SessionInner>,
    pub closing: AtomicBool,
    stats: Arc<ServerStats>,
    cfg: Arc<ServerConfig>,
}

impl Session {
    #[inline]
    fn lock_inner(&self) -> MutexGuard<'_, SessionInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn new(
        hello: &Hello,
        hello_raw: &[u8],
        identity: &SigningKey,
        server_psk: Option<&[u8; 32]>,
        cfg: Arc<ServerConfig>,
        stats: Arc<ServerStats>,
    ) -> Option<Arc<Self>> {
        // When server has a Pre-Shared Key configured, enforce Crypto v2 + constant-time Hello MAC
        // BEFORE running X25519/Ed25519 or allocating any session state!
        let want_v2 = (hello.flags & FLAG_CRYPTO_V2) != 0;
        let client_psk_flag = (hello.flags & FLAG_PSK) != 0;
        if let Some(psk) = server_psk {
            if !want_v2 || !client_psk_flag {
                return None;
            }
            if !verify_hello_psk_nonce(
                psk,
                hello.session_id,
                &hello.client_ephem,
                &hello.client_nonce,
                hello.max_down,
                hello.flags,
            ) {
                return None;
            }
        } else if client_psk_flag {
            // Client expects a PSK that this server does not have configured: reject cleanly.
            return None;
        }

        let (server_secret, server_ephem) = generate_x25519_keypair();
        let mut server_nonce = [0u8; 8];
        OsRng.fill_bytes(&mut server_nonce);

        let allow_compress = cfg.enable_compression && (hello.flags & FLAG_COMPRESS != 0);
        let allow_fec = cfg.enable_fec && (hello.flags & FLAG_FEC != 0);
        let ext_window = hello.flags & FLAG_EXT_WINDOW != 0;
        let max_rwnd = if ext_window {
            EXT_RWND_PKTS
        } else {
            LEGACY_RWND_PKTS
        };
        // Allow up to 16 KiB for TCP/53 framing; UDP replies are capped by `max_udp_payload` per query.
        let max_down = (hello.max_down as usize).clamp(128, (cfg.max_udp_payload as usize).max(16384));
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
        if want_v2 {
            ack_flags |= FLAG_CRYPTO_V2;
        }
        if server_psk.is_some() {
            ack_flags |= FLAG_PSK;
        }

        let ack_max_up: u16 = 140;
        let ack_max_down: u16 = max_down as u16;
        let (cipher, signature) = if want_v2 {
            let server_pubkey = identity.verifying_key().to_bytes();
            let params = HandshakeParamsV2 {
                server_pubkey: &server_pubkey,
                session_id: hello.session_id,
                client_ephem: &hello.client_ephem,
                server_ephem: &server_ephem,
                client_nonce: &hello.client_nonce,
                server_nonce: &server_nonce,
                hello_max_down: hello.max_down,
                hello_flags: hello.flags,
                ack_max_up,
                ack_max_down,
                ack_flags,
                psk: server_psk,
            };
            let keys_v2 = derive_session_keys_v2(&server_secret, &hello.client_ephem, &params).ok()?;
            let sig = sign_handshake_v2(identity, &params);
            (SessionCipher::from_v2(&keys_v2), sig)
        } else {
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
            let sig = sign_handshake(
                identity,
                hello.session_id,
                &hello.client_ephem,
                &server_ephem,
                &hello.client_nonce,
                &server_nonce,
            );
            (SessionCipher::from_v1(&keys), sig)
        };
        let hello_hash = *blake3::hash(hello_raw).as_bytes();
        let cached_hello_ack = HelloAck {
            session_id: hello.session_id,
            server_ephem,
            server_nonce,
            max_up: ack_max_up,
            max_down: ack_max_down,
            flags: ack_flags,
            signature,
        };

        Some(Arc::new(Self {
            id: hello.session_id,
            cipher,
            allow_compress,
            allow_fec,
            ext_window,
            max_rwnd,
            max_down,
            inner: Mutex::new(SessionInner {
                cached_hello_hash: hello_hash,
                cached_hello_ack,
                replay: ReplayWindow::default(),
                recv_arq: RecvTracker::default(),
                send_arq: SendTracker::new(allow_fec, max_rwnd as usize),
                fec_dec: FecDecoder::default(),
                peer_rwnd: max_rwnd,
                last_seen: Instant::now(),
                streams: HashMap::new(),
                prio_ring: VecDeque::new(),
                ready_ring: VecDeque::new(),
                prio_streak: 0,
                ctrl_queue: VecDeque::new(),
                held_polls: VecDeque::new(),
                resp_cache: VecDeque::with_capacity(RESP_CACHE_CAP),
                ever_received_data: false,
                closed: false,
                need_ack: false,
            }),
            closing: AtomicBool::new(false),
            stats,
            cfg,
        }))
    }

    #[inline]
    pub fn uses_ext_window(&self) -> bool {
        self.ext_window
    }

    pub fn match_hello_retry(&self, hello_raw: &[u8]) -> Option<HelloAck> {
        let h = *blake3::hash(hello_raw).as_bytes();
        let mut guard = self.lock_inner();
        if ct_eq(&guard.cached_hello_hash, &h) && !guard.closed {
            guard.last_seen = Instant::now();
            return Some(guard.cached_hello_ack.clone());
        }
        None
    }

    pub fn hello_ack(&self) -> HelloAck {
        self.lock_inner().cached_hello_ack.clone()
    }

    pub fn is_idle(&self, idle_limit: Duration) -> bool {
        let guard = self.lock_inner();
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

    pub fn is_probe_stale(&self) -> bool {
        let guard = self.lock_inner();
        guard.closed
            || (!guard.ever_received_data && guard.last_seen.elapsed() >= Duration::from_secs(10))
    }

    pub fn shutdown(&self) {
        let mut guard = self.lock_inner();
        guard.closed = true;
        self.closing.store(true, Ordering::Relaxed);
        let count = guard.streams.len() as u64;
        for (_, mut st) in guard.streams.drain() {
            st.in_rst = true;
            st.in_notify.notify_waiters();
        }
        guard.prio_ring.clear();
        guard.ready_ring.clear();
        guard.ctrl_queue.clear();
        guard.wake_all_held();
        if count > 0 {
            self.stats.dec_streams(count);
        }
    }

    /// Processes a client `DATA` or `CLOSE` packet with **lock-free** AEAD decryption, LZ4
    /// decompression, and sub-frame decoding, then updates session state in a single brief
    /// `std::sync::Mutex` critical section.
    pub fn handle_client_packet(self: &Arc<Self>, pkt: &[u8]) -> Result<ClientPktOutcome, ()> {
        if self.closing.load(Ordering::Relaxed) {
            return Err(());
        }
        let (pkt_type, sid, seq) = parse_data_header(pkt).map_err(|_| ())?;
        if sid != self.id {
            return Err(());
        }
        let now = Instant::now();
        let full_hash = blake3::hash(pkt);
        let mut pkt_hash = [0u8; 16];
        pkt_hash.copy_from_slice(&full_hash.as_bytes()[..16]);

        // Lock-free cached AEAD verification (with v2 forward-secret epoch ratchet) + LZ4 decode!
        let ct = &pkt[OUTER_DATA_HDR_LEN..];
        let pt_bytes = self
            .cipher
            .c2s
            .open_packet(seq, &pkt[..OUTER_DATA_HDR_LEN], ct)
            .map_err(|_| ())?;
        let pt = DataPlaintext::decode(&pt_bytes).map_err(|_| ())?;
        let body_len = pt.body.len();

        let (ack_ext, fec_tag, normal_frames, parities) = if pkt_type == PKT_CLOSE {
            (None, None, Vec::new(), Vec::new())
        } else {
            let frames = decode_subframes(&pt.body).map_err(|_| ())?;
            let mut ack_ext: Option<[u64; 3]> = None;
            let mut fec_tag: Option<(u16, u8)> = None;
            let mut normal_frames = Vec::with_capacity(frames.len());
            let mut parities = Vec::new();
            for f in frames {
                match f {
                    SubFrame::AckExt { words } => ack_ext = Some(words),
                    SubFrame::FecTag {
                        group_id,
                        shard_idx,
                    } => fec_tag = Some((group_id, shard_idx)),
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
            (ack_ext, fec_tag, normal_frames, parities)
        };

        let mut to_spawn: Vec<(u16, TargetAddr, u16, Arc<Notify>)> = Vec::new();
        let (saw_work, is_close) = {
            let mut guard = self.lock_inner();
            if guard.closed {
                return Err(());
            }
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
            guard.replay.record(seq);
            guard.recv_arq.record(seq);
            guard.peer_rwnd = pt.rwnd.max(4);
            guard.last_seen = now;

            if pkt_type == PKT_CLOSE {
                guard.closed = true;
                self.closing.store(true, Ordering::Relaxed);
                (true, true)
            } else {
                guard.ever_received_data = true;
                let freed = guard
                    .send_arq
                    .on_ack_ext(pt.ack_seq, pt.sack_bits, ack_ext, now);
                // Immediately release parked polls when newly freed ARQ window slots unblock
                // queued downstream data (eliminates 200ms stalls at window saturation!).
                if freed > 0
                    && guard.send_arq.can_send(guard.peer_rwnd)
                    && (!guard.prio_ring.is_empty() || !guard.ready_ring.is_empty())
                {
                    guard.wake_held(freed.min(64));
                }

                let mut recovered_batches = Vec::new();
                if fec_tag.is_some() || !parities.is_empty() {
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

                let mut work = false;
                for f in normal_frames {
                    if self.dispatch_subframe_locked(&mut guard, f, &mut to_spawn) {
                        work = true;
                    }
                }
                for rec_bytes in recovered_batches {
                    if let Ok(rec_frames) = decode_subframes(&rec_bytes) {
                        for f in rec_frames {
                            if self.dispatch_subframe_locked(&mut guard, f, &mut to_spawn) {
                                work = true;
                            }
                        }
                    }
                }
                if work {
                    guard.need_ack = true;
                }
                (work, false)
            }
        };

        self.stats
            .rx_bytes
            .fetch_add(body_len as u64, Ordering::Relaxed);

        if is_close {
            self.shutdown();
            return Ok(ClientPktOutcome::Processed {
                had_work: true,
                seq,
                pkt_hash,
            });
        }

        for (stream_id, addr, port, in_notify) in to_spawn {
            let sess = Arc::clone(self);
            tokio::spawn(async move {
                run_upstream_stream(sess, stream_id, addr, port, in_notify).await;
            });
        }

        Ok(ClientPktOutcome::Processed {
            had_work: saw_work,
            seq,
            pkt_hash,
        })
    }

    fn dispatch_subframe_locked(
        &self,
        guard: &mut SessionInner,
        frame: SubFrame,
        to_spawn: &mut Vec<(u16, TargetAddr, u16, Arc<Notify>)>,
    ) -> bool {
        if guard.closed {
            return false;
        }
        match frame {
            SubFrame::StreamOpen {
                stream_id,
                addr,
                port,
            } => {
                if let Some(existing) = guard.streams.get_mut(&stream_id) {
                    if !existing.opened {
                        existing.opened = true;
                        existing.port = port;
                        let (data, fin) = existing.reasm.drain_pending();
                        existing.append_inbound(&data, fin);
                        to_spawn.push((stream_id, addr, port, Arc::clone(&existing.in_notify)));
                    }
                } else if guard.streams.len() >= self.cfg.max_streams_per_session {
                    guard.ctrl_queue.push_back(SubFrame::StreamRst { stream_id });
                    guard.wake_held(1);
                } else {
                    let st = UpstreamStream::new(true, port);
                    let n = Arc::clone(&st.in_notify);
                    guard.streams.insert(stream_id, st);
                    self.stats.active_streams.fetch_add(1, Ordering::Relaxed);
                    to_spawn.push((stream_id, addr, port, n));
                }
                true
            }
            SubFrame::StreamData {
                stream_id,
                offset,
                data,
            } => {
                if !guard.streams.contains_key(&stream_id) {
                    if guard.streams.len() >= self.cfg.max_streams_per_session {
                        return false;
                    }
                    guard
                        .streams
                        .insert(stream_id, UpstreamStream::new(false, 0));
                    self.stats.active_streams.fetch_add(1, Ordering::Relaxed);
                }
                let st = guard.streams.get_mut(&stream_id).unwrap();
                let overflow = if st.opened {
                    let (contig, fin) = st.reasm.push(offset, &data);
                    !st.append_inbound(&contig, fin)
                } else {
                    st.reasm.push_buffered(offset, &data);
                    false
                };
                if overflow {
                    st.tx_rst_pending = true;
                    st.closed_in_arq = true;
                    guard.enqueue_stream(stream_id);
                    guard.wake_held(1);
                }
                true
            }
            SubFrame::StreamFin {
                stream_id,
                final_offset,
            } => {
                if !guard.streams.contains_key(&stream_id) {
                    if guard.streams.len() >= self.cfg.max_streams_per_session {
                        return false;
                    }
                    guard
                        .streams
                        .insert(stream_id, UpstreamStream::new(false, 0));
                    self.stats.active_streams.fetch_add(1, Ordering::Relaxed);
                }
                let st = guard.streams.get_mut(&stream_id).unwrap();
                let overflow = if st.opened {
                    let (bytes, fin) = st.reasm.mark_fin(final_offset);
                    !st.append_inbound(&bytes, fin)
                } else {
                    st.reasm.set_fin_buffered(final_offset);
                    false
                };
                if overflow {
                    st.tx_rst_pending = true;
                    st.closed_in_arq = true;
                    guard.enqueue_stream(stream_id);
                    guard.wake_held(1);
                }
                true
            }
            SubFrame::StreamRst { stream_id } => {
                if let Some(mut st) = guard.streams.remove(&stream_id) {
                    st.in_rst = true;
                    st.in_notify.notify_waiters();
                    self.stats.dec_streams(1);
                }
                true
            }
            SubFrame::Ping { ts_us, pad_len } => {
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

    fn queue_rst(&self, stream_id: u16) {
        let mut guard = self.lock_inner();
        if let Some(st) = guard.streams.get_mut(&stream_id) {
            st.tx_rst_pending = true;
            st.closed_in_arq = true;
        }
        guard.enqueue_stream(stream_id);
        guard.wake_held(1);
    }

    async fn push_downstream(&self, stream_id: u16, data: &[u8]) -> bool {
        loop {
            let queued = {
                let mut guard = self.lock_inner();
                if guard.closed {
                    return false;
                }
                let Some(st) = guard.streams.get_mut(&stream_id) else {
                    return false;
                };
                if st.tx_buf.len() + data.len() <= STREAM_RX_BUF_CAP {
                    st.tx_buf.extend(data);
                    let queued_total = st.tx_buf.len();
                    guard.enqueue_stream(stream_id);
                    // Wake EXACTLY as many FIFO-parked polls as packets queued (zero empty stampedes!).
                    let est_pkt = self.max_down.saturating_sub(64).max(400);
                    let need = ((queued_total + est_pkt - 1) / est_pkt).clamp(1, 64);
                    guard.wake_held(need);
                    true
                } else {
                    guard.wake_all_held();
                    false
                }
            };
            if queued {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    fn mark_downstream_fin(&self, stream_id: u16) {
        let mut guard = self.lock_inner();
        if let Some(st) = guard.streams.get_mut(&stream_id) {
            st.tx_fin_pending = true;
            st.tx_fin_offset = st.tx_offset.saturating_add(st.tx_buf.len() as u32);
        }
        guard.enqueue_stream(stream_id);
        guard.wake_held(1);
    }

    /// Synchronous decision for the UDP fast path: if work is already ready (or `hold_dur == 0`),
    /// builds and encrypts the response immediately with ZERO task spawn; otherwise parks a
    /// `oneshot` capped by the soonest RACK/TLP retransmit deadline.
    pub fn try_build_or_park(
        &self,
        max_carrier_payload: usize,
        hold_dur: Duration,
        cache_key: Option<(u32, [u8; 16])>,
    ) -> ResponsePlan {
        if !hold_dur.is_zero() {
            let now = Instant::now();
            let mut guard = self.lock_inner();
            if guard.closed {
                return ResponsePlan::Closed;
            }
            if !guard.has_work_locked(now) {
                let wait = match guard.send_arq.time_until_next_retransmit(now) {
                    Some(rem) => hold_dur.min(rem.max(Duration::from_millis(2))),
                    None => hold_dur,
                };
                if guard.held_polls.len() >= MAX_HELD_POLLS {
                    guard.wake_held(1);
                }
                let (tx, rx) = oneshot::channel();
                guard.held_polls.push_back(tx);
                return ResponsePlan::Park { rx, wait };
            }
        }
        match self.build_response_now(max_carrier_payload, cache_key) {
            Some(pkt) => ResponsePlan::Ready(pkt),
            None => ResponsePlan::Closed,
        }
    }

    /// Builds a single encrypted response packet immediately. Runs `DataPlaintext::encode` (for
    /// non-precompressed packets) and ChaCha20-Poly1305 `aead_seal` **outside** `self.inner` lock.
    pub fn build_response_now(
        &self,
        max_carrier_payload: usize,
        cache_key: Option<(u32, [u8; 16])>,
    ) -> Option<Vec<u8>> {
        let max_total = max_carrier_payload.min(self.max_down);
        let overhead = OUTER_DATA_HDR_LEN + reidns_proto::crypto::AEAD_TAG_LEN + INNER_HDR_LEN;
        if max_total <= overhead + 4 {
            return None;
        }
        let max_body = max_total - overhead;
        let max_pt_wire = max_total - OUTER_DATA_HDR_LEN - reidns_proto::crypto::AEAD_TAG_LEN;
        let now = Instant::now();

        let plan = {
            let mut guard = self.lock_inner();
            if guard.closed {
                return None;
            }
            guard.send_arq.gc_exhausted();

            let (ack_seq, sack_bits) = guard.recv_arq.ack_state();
            let rwnd = self.max_rwnd;

            // Priority 1: retransmit an unacked/SACK/RACK/TLP packet (LZ4-aware so super-packed
            // compressible packets retransmit intact as 1 packet instead of splitting into 12!).
            let want_ext_ack = self.ext_window
                && if max_body >= 256 {
                    guard.recv_arq.has_ext_data()
                } else {
                    guard.recv_arq.should_emit_ext_ack()
                };
            if let Some(rt) =
                guard
                    .send_arq
                    .pop_retransmit_fitting_lz4(now, max_body, self.allow_compress)
            {
                let ack_ext_wire = if want_ext_ack && rt.body.len() + 25 <= max_body {
                    guard.recv_arq.mark_ext_ack_emitted();
                    Some(SubFrame::AckExt {
                        words: guard.recv_arq.ack_ext(),
                    })
                } else {
                    None
                };
                let seq = guard.send_arq.alloc_seq();
                let hdr = encode_data_header(PKT_DATA, self.id, seq);
                let reliable_body = rt.body.clone();
                guard
                    .send_arq
                    .record_retransmit(seq, rt.body, rt.retries, now);
                guard.need_ack = false;
                OutboundBuild::Plain {
                    seq,
                    hdr,
                    ack_seq,
                    sack_bits,
                    rwnd,
                    ack_ext_wire,
                    reliable_body,
                    max_pt_wire,
                }
            } else {
                let mut frames = Vec::new();
                let mut used = 0usize;

                // Priority 2: ephemeral extended 256-bit SACK (never stored in in_flight or FEC!).
                let ack_ext_wire = if want_ext_ack && used + 25 <= max_body {
                    used += 25;
                    guard.recv_arq.mark_ext_ack_emitted();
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

                // Priority 4: pending adaptive Reed-Solomon FEC parity shard.
                if let Some(parity) = guard.send_arq.pop_fec_parity(max_body.saturating_sub(used)) {
                    used += parity.encoded_len();
                    frames.push(parity);
                }

                // Priority 5: Interactive QoS + Deficit Round-Robin across active streams.
                let can_send_data = guard.send_arq.can_send(guard.peer_rwnd);
                let mut track_reliable = false;
                let mut precompressed_pt: Option<Vec<u8>> = None;

                if can_send_data {
                    // Reserve 10B ONLY when adaptive RS-FEC is active (`loss >= 2.5%` or mid-group)
                    // so full bulk packets actually carry `FecTag` and recover drops in 0 RTT!
                    let fec_reserve = if self.allow_fec {
                        guard.send_arq.fec_reserve_bytes()
                    } else {
                        0
                    };
                    let data_limit = max_body.saturating_sub(fec_reserve);
                    let mut spins = guard.prio_ring.len() + guard.ready_ring.len();
                    let mut to_remove = Vec::new();
                    while spins > 0 && used + 12 < data_limit {
                        spins -= 1;
                        let Some(stream_id) = guard.pop_next_stream() else {
                            break;
                        };
                        let mut reenqueue = false;
                        if let Some(st) = guard.streams.get_mut(&stream_id) {
                            if st.tx_rst_pending {
                                if used + 3 <= data_limit {
                                    frames.push(SubFrame::StreamRst { stream_id });
                                    used += 3;
                                    st.tx_rst_pending = false;
                                    to_remove.push(stream_id);
                                    track_reliable = true;
                                } else {
                                    reenqueue = true;
                                }
                            } else if !st.tx_buf.is_empty() && used + 9 < data_limit {
                                let budget = data_limit - used - 9;
                                let quantum = if spins > 0 && budget > 1200 {
                                    budget.min(1024)
                                } else {
                                    budget
                                };
                                let mut take = st.tx_buf.len().min(quantum);
                                // Single-pass LZ4 super-packer: packs up to 16 KiB (UDP) or 20 KiB
                                // (TCP/53) of compressible HTML/JSON/JS/TLS into 1 DNS reply with
                                // ZERO redundant re-compression!
                                if self.allow_compress && st.tx_buf.len() > budget && frames.is_empty() {
                                    let super_cap = if budget >= 2000 { 20480 } else { 16384 };
                                    let try_cap =
                                        st.tx_buf.len().min((budget * 14).min(super_cap));
                                    let probe = copy_deque_prefix(&st.tx_buf, try_cap);
                                    if let Some((cand, pt_wire)) = lz4_pack_stream_plaintext(
                                        ack_seq,
                                        sack_bits,
                                        rwnd,
                                        ack_ext_wire.as_ref(),
                                        stream_id,
                                        st.tx_offset,
                                        &probe,
                                        take,
                                        max_pt_wire,
                                    ) {
                                        take = cand;
                                        precompressed_pt = Some(pt_wire);
                                    }
                                }
                                let data = copy_deque_prefix(&st.tx_buf, take);
                                st.tx_buf.drain(..take);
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
                                // Coalesce StreamFin into the same packet when not super-packed.
                                if precompressed_pt.is_none()
                                    && st.tx_fin_pending
                                    && st.tx_buf.is_empty()
                                    && used + 7 <= max_body
                                {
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
                            } else if st.tx_fin_pending && st.tx_buf.is_empty() && used + 7 <= max_body
                            {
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
                            guard.enqueue_stream(stream_id);
                        }
                        if precompressed_pt.is_some() {
                            break;
                        }
                    }
                    for sid in to_remove {
                        if guard.streams.remove(&sid).is_some() {
                            self.stats.dec_streams(1);
                        }
                    }
                }

                // Attach adaptive FEC tag when loss >= 2.5% and packet is not LZ4-super-packed.
                let mut raw_for_fec: Option<Vec<u8>> = None;
                if track_reliable && self.allow_fec && precompressed_pt.is_none() {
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
                let hdr = encode_data_header(PKT_DATA, self.id, seq);

                if let Some(pt_wire) = precompressed_pt {
                    OutboundBuild::Precompressed { seq, hdr, pt_wire }
                } else {
                    OutboundBuild::Plain {
                        seq,
                        hdr,
                        ack_seq,
                        sack_bits,
                        rwnd,
                        ack_ext_wire,
                        reliable_body,
                        max_pt_wire,
                    }
                }
            }
        };

        // Lock-free LZ4 encoding (if needed) + ChaCha20-Poly1305 AEAD sealing!
        let (seq, hdr, pt_wire) = match plan {
            OutboundBuild::Precompressed { seq, hdr, pt_wire } => (seq, hdr, pt_wire),
            OutboundBuild::Plain {
                seq,
                hdr,
                ack_seq,
                sack_bits,
                rwnd,
                ack_ext_wire,
                reliable_body,
                max_pt_wire,
            } => {
                let body = if let Some(ref ext_f) = ack_ext_wire {
                    let mut wire = Vec::with_capacity(25 + reliable_body.len());
                    ext_f.encode_into(&mut wire);
                    wire.extend_from_slice(&reliable_body);
                    wire
                } else {
                    reliable_body.clone()
                };
                let mut pt_wire = DataPlaintext {
                    ack_seq,
                    sack_bits,
                    rwnd,
                    body,
                }
                .encode(self.allow_compress);
                if pt_wire.len() > max_pt_wire && ack_ext_wire.is_some() {
                    pt_wire = DataPlaintext {
                        ack_seq,
                        sack_bits,
                        rwnd,
                        body: reliable_body,
                    }
                    .encode(self.allow_compress);
                }
                if pt_wire.len() > max_pt_wire {
                    return None;
                }
                (seq, hdr, pt_wire)
            }
        };

        let out = self.cipher.s2c.seal_packet(seq, &hdr, &pt_wire).ok()?;

        if let Some((cseq, chash)) = cache_key {
            let mut guard = self.lock_inner();
            if guard.resp_cache.len() >= RESP_CACHE_CAP {
                guard.resp_cache.pop_front();
            }
            guard.resp_cache.push_back((cseq, chash, out.clone()));
        }
        self.stats
            .tx_bytes
            .fetch_add(out.len() as u64, Ordering::Relaxed);
        Some(out)
    }

    /// Async wrapper for TCP/53 and library callers: awaits parked poll if idle, then builds reply.
    #[allow(dead_code)]
    pub async fn build_response_packet(
        &self,
        max_carrier_payload: usize,
        hold_dur: Duration,
        cache_key: Option<(u32, [u8; 16])>,
    ) -> Option<Vec<u8>> {
        match self.try_build_or_park(max_carrier_payload, hold_dur, cache_key) {
            ResponsePlan::Ready(pkt) => Some(pkt),
            ResponsePlan::Closed => None,
            ResponsePlan::Park { rx, wait } => {
                let _ = tokio::time::timeout(wait, rx).await;
                self.build_response_now(max_carrier_payload, cache_key)
            }
        }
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

async fn resolve_targets(addr: &TargetAddr, port: u16, allow_private: bool) -> Vec<SocketAddr> {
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
        sess.queue_rst(stream_id);
        return;
    }
    let connect_timeout = Duration::from_millis(sess.cfg.connect_timeout_ms);
    let Some(stream) = connect_any_target(&targets, connect_timeout).await else {
        sess.queue_rst(stream_id);
        return;
    };
    let _ = stream.set_nodelay(true);
    let (mut rd, mut wr) = stream.into_split();

    let writer_sess = Arc::clone(&sess);
    let writer = tokio::spawn(async move {
        loop {
            let (chunk, fin, rst) = {
                let mut guard = writer_sess.lock_inner();
                if guard.closed {
                    (Vec::new(), false, true)
                } else if let Some(st) = guard.streams.get_mut(&stream_id) {
                    if st.in_rst {
                        (Vec::new(), false, true)
                    } else if !st.in_buf.is_empty() {
                        let out = copy_deque_prefix(&st.in_buf, st.in_buf.len());
                        st.in_buf.clear();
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
                writer_sess.queue_rst(stream_id);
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

    let mut buf = vec![0u8; 131072];
    loop {
        if sess.closing.load(Ordering::Relaxed) {
            break;
        }
        match rd.read(&mut buf).await {
            Ok(0) => {
                sess.mark_downstream_fin(stream_id);
                break;
            }
            Ok(n) => {
                if !sess.push_downstream(stream_id, &buf[..n]).await {
                    break;
                }
            }
            Err(_) => {
                sess.queue_rst(stream_id);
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

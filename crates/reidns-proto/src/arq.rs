use crate::fec::{adaptive_fec_params, encode_parity};
use crate::frame::{lz4_compressed_len, split_subframes_for_mtu, SubFrame};
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

/// Rotate session keys well before `u32` sequence space could ever wrap (prevents AEAD nonce reuse).
pub const SEQ_REKEY_THRESHOLD: u32 = 0xF000_0000;

#[derive(Debug, Clone)]
pub struct InFlight {
    pub seq: u32,
    /// Uncompressed sub-frame payload bytes (kept for selective retransmit & FEC).
    pub body: Vec<u8>,
    pub sent_at: Instant,
    pub retries: u8,
    /// Set immediately when the client's DNS query for `seq` times out or receives SERVFAIL/NXDOMAIN,
    /// triggering 0ms retransmission on the very next packet instead of waiting another full RTO!
    pub suspected_lost: bool,
}

/// Receiver-side packet tracker anchored at `highest_recv` with a 256-bit SACK bitmap
/// (`words[0]` = `highest_recv - 0..63`, `words[1..4]` = `highest_recv - 64..255` via optional
/// `SubFrame::AckExt` when `FLAG_EXT_WINDOW` is negotiated).
/// Fully backwards-compatible with 64-bit SACK peers.
#[derive(Debug, Clone, Default)]
pub struct RecvTracker {
    pub highest_recv: u32,
    words: [u64; 4],
    ext_emit_budget: u8,
}

impl RecvTracker {
    /// Records `seq` as received. Returns `true` if `seq` was newly accepted.
    pub fn record(&mut self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if self.highest_recv == 0 {
            self.highest_recv = seq;
            self.words = [1, 0, 0, 0];
            self.ext_emit_budget = 0;
            return true;
        }
        if seq > self.highest_recv {
            let shift = seq - self.highest_recv;
            if shift >= 256 {
                self.words = [1, 0, 0, 0];
            } else {
                let wshift = (shift / 64) as usize;
                let bshift = shift % 64;
                let mut next = [0u64; 4];
                for i in wshift..4 {
                    let mut v = self.words[i - wshift] << bshift;
                    if bshift > 0 && i > wshift {
                        v |= self.words[i - wshift - 1] >> (64 - bshift);
                    }
                    next[i] = v;
                }
                next[0] |= 1;
                self.words = next;
            }
            self.highest_recv = seq;
            // Only schedule periodic contiguous AckExt refresh every 16 packets so clean links
            // do NOT waste 25 bytes (~24% upload bandwidth!) on every single packet.
            if self.highest_recv > 64
                && self.highest_recv % 16 == 0
                && self.words[1..4].iter().any(|&w| w != 0)
            {
                self.ext_emit_budget = self.ext_emit_budget.max(2);
            }
            return true;
        }
        let diff = self.highest_recv - seq;
        if diff >= 256 {
            return false;
        }
        let w = (diff / 64) as usize;
        let b = diff % 64;
        let mask = 1u64 << b;
        if self.words[w] & mask != 0 {
            return false;
        }
        self.words[w] |= mask;
        // Out-of-order fill: refresh AckExt briefly so sender immediately clears the filled hole.
        if self.highest_recv > 64 && self.words[1..4].iter().any(|&w| w != 0) {
            self.ext_emit_budget = self.ext_emit_budget.max(2);
        }
        true
    }

    pub fn ack_state(&self) -> (u32, u64) {
        (self.highest_recv, self.words[0])
    }

    pub fn ack_ext(&self) -> [u64; 3] {
        [self.words[1], self.words[2], self.words[3]]
    }

    /// True when packets in `64..255` behind `highest_recv` have non-trivial SACK holes.
    pub fn has_ext_gaps(&self) -> bool {
        self.highest_recv > 64 && self.words[1..4].iter().any(|&w| w != u64::MAX && w != 0)
    }

    /// True whenever any received packets are tracked in the `64..255` extended SACK window.
    /// Wide server responses (>= 256B) emit `AckExt` continuously while this is true so large
    /// multi-resolver client upload windows (`cwnd > 64`) never miss an ACK in `64..255`.
    pub fn has_ext_data(&self) -> bool {
        self.highest_recv > 64 && self.words[1..4].iter().any(|&w| w != 0)
    }

    /// True whenever `SubFrame::AckExt` should be emitted on narrow upstream links: fires twice
    /// every 16 packets and twice after any out-of-order fill in `64..255`, without getting
    /// permanently stuck on 0-bits left by rekeyed lost packets!
    pub fn should_emit_ext_ack(&self) -> bool {
        self.highest_recv > 64
            && self.ext_emit_budget > 0
            && self.words[1..4].iter().any(|&w| w != 0)
    }

    pub fn mark_ext_ack_emitted(&mut self) {
        self.ext_emit_budget = self.ext_emit_budget.saturating_sub(1);
    }
}

/// Sender-side Selective-Repeat ARQ + RFC 8985 RACK/TLP + RTT/loss estimator + adaptive RS-FEC.
pub struct SendTracker {
    next_seq: u32,
    highest_acked: u32,
    max_acked_sent_at: Option<Instant>,
    pub in_flight: BTreeMap<u32, InFlight>,
    pub srtt: Duration,
    pub rttvar: Duration,
    rtt_seeded: bool,
    pub loss_ewma: f32,
    pub max_in_flight: usize,
    fec_enabled: bool,
    fec_group_id: u16,
    fec_k: u8,
    fec_m: u8,
    fec_block: Vec<Vec<u8>>,
    pending_parity: VecDeque<SubFrame>,
    pub packets_sent: u64,
    pub retransmits: u64,
    pub fec_generated: u64,
}

impl SendTracker {
    pub fn new(fec_enabled: bool, max_in_flight: usize) -> Self {
        Self::new_with_rtt(fec_enabled, max_in_flight, Duration::from_millis(160))
    }

    pub fn new_with_rtt(fec_enabled: bool, max_in_flight: usize, initial_srtt: Duration) -> Self {
        let srtt = initial_srtt.clamp(Duration::from_millis(15), Duration::from_millis(1500));
        let rttvar = (srtt / 3).clamp(Duration::from_millis(12), Duration::from_millis(500));
        Self {
            next_seq: 1,
            highest_acked: 0,
            max_acked_sent_at: None,
            in_flight: BTreeMap::new(),
            srtt,
            rttvar,
            rtt_seeded: false,
            loss_ewma: 0.0,
            max_in_flight: max_in_flight.max(8),
            fec_enabled,
            fec_group_id: 1,
            fec_k: 0,
            fec_m: 0,
            fec_block: Vec::new(),
            pending_parity: VecDeque::new(),
            packets_sent: 0,
            retransmits: 0,
            fec_generated: 0,
        }
    }

    pub fn seed_rtt(&mut self, rtt: Duration) {
        let clamped = rtt.clamp(Duration::from_millis(10), Duration::from_millis(2000));
        self.srtt = clamped;
        self.rttvar = (clamped / 3).clamp(Duration::from_millis(15), Duration::from_millis(600));
    }

    /// Feeds an external RTT sample (e.g. DNS query-response RTT) so SRTT/RTO stay accurate even
    /// when traffic is mostly unidirectional.
    pub fn observe_rtt(&mut self, sample: Duration) {
        if sample.is_zero() || sample > Duration::from_secs(5) {
            return;
        }
        self.update_rtt(sample);
    }

    pub fn alloc_seq(&mut self) -> u32 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        s
    }

    pub fn needs_rekey(&self) -> bool {
        self.next_seq >= SEQ_REKEY_THRESHOLD
    }

    pub fn rto(&self) -> Duration {
        let raw = self.srtt + self.rttvar.mul_f32(3.0);
        raw.clamp(Duration::from_millis(35), Duration::from_millis(2200))
    }

    /// RFC 8985 RACK reordering tolerance: wide enough to absorb parallel multi-resolver jitter
    /// (`2.5 * rttvar`, proportional to link SRTT) with zero spurious retransmits while catching
    /// real drops in ~1.25 RTT!
    #[inline]
    fn rack_reorder_window(&self) -> Duration {
        let min_win = (self.srtt / 2).clamp(Duration::from_millis(6), Duration::from_millis(25));
        let max_win = self.srtt.max(Duration::from_millis(60));
        self.rttvar.mul_f32(2.5).clamp(min_win, max_win)
    }

    /// RFC 8985 Tail-Loss Probe deadline for the last 1..4 unacked packets in a burst.
    #[inline]
    fn tlp_delay(&self) -> Duration {
        (self.srtt.mul_f32(1.5) + self.rttvar.mul_f32(2.0))
            .clamp(Duration::from_millis(25), Duration::from_millis(360))
    }

    /// Bytes to reserve from full bulk `StreamData` packets when adaptive FEC is active (`loss >= 2.5%`
    /// or mid-group), so full-MTU packets actually carry `FecTag` and recover drops in 0 RTT!
    /// Returns `0` on clean links (`loss < 2.5%`) for zero overhead.
    #[inline]
    pub fn fec_reserve_bytes(&self) -> usize {
        if !self.fec_enabled {
            return 0;
        }
        if !self.fec_block.is_empty() || self.loss_ewma >= 0.025 {
            10
        } else {
            0
        }
    }

    /// Immediately flags `seq` as lost when its underlying DNS query timed out or failed on a resolver.
    pub fn mark_suspected_lost(&mut self, seq: u32) {
        if let Some(pkt) = self.in_flight.get_mut(&seq) {
            pkt.suspected_lost = true;
        }
    }

    /// Returns how long until the next in-flight packet triggers RACK/TLP/RTO (used by server
    /// held-poll parking so a dropped tail packet never sits idle for the full `poll_hold_ms`!).
    pub fn time_until_next_retransmit(&self, now: Instant) -> Option<Duration> {
        if self.in_flight.is_empty() {
            return None;
        }
        if self.has_retransmit_ready(now) {
            return Some(Duration::ZERO);
        }
        let rto = self.rto();
        let tail_mode = self.in_flight.len() <= 4;
        let tlp = self.tlp_delay();
        let mut soonest: Option<Duration> = None;
        for pkt in self.in_flight.values() {
            let age = now.saturating_duration_since(pkt.sent_at);
            let cap_backoff = (1.0 + (pkt.retries.min(8) as f32) * 0.35).min(3.5);
            let mut target = rto.mul_f32(cap_backoff);
            if tail_mode && pkt.retries == 0 {
                target = target.min(tlp);
            }
            let rem = target.saturating_sub(age);
            soonest = Some(match soonest {
                Some(cur) => cur.min(rem),
                None => rem,
            });
        }
        soonest
    }

    pub fn can_send(&self, peer_rwnd: u16) -> bool {
        let cap = self.max_in_flight.min((peer_rwnd as usize).max(4));
        self.in_flight.len() < cap
    }

    /// Processes peer `(ack_seq, sack_bits)` anchored at `ack_seq` (`bit i` = `ack_seq - i`).
    /// Returns the number of newly acknowledged in-flight packets freed.
    pub fn on_ack(&mut self, ack_seq: u32, sack_bits: u64, now: Instant) -> usize {
        self.on_ack_ext(ack_seq, sack_bits, None, now)
    }

    /// Processes full 256-bit SACK state when `sack_ext` (`AckExt` covering offsets `64..255`) is supplied.
    /// Returns the number of newly acknowledged in-flight packets freed.
    pub fn on_ack_ext(
        &mut self,
        ack_seq: u32,
        sack_lo: u64,
        sack_ext: Option<[u64; 3]>,
        now: Instant,
    ) -> usize {
        if ack_seq == 0 {
            return 0;
        }
        let mut acked = Vec::new();
        for (&seq, _) in &self.in_flight {
            if seq <= ack_seq {
                let diff = ack_seq - seq;
                let hit = if diff < 64 {
                    (sack_lo & (1u64 << diff)) != 0
                } else if diff < 256 {
                    if let Some(ext) = sack_ext {
                        let w = ((diff - 64) / 64) as usize;
                        let b = (diff - 64) % 64;
                        (ext[w] & (1u64 << b)) != 0
                    } else {
                        false
                    }
                } else {
                    false
                };
                if hit {
                    acked.push(seq);
                }
            } else {
                break;
            }
        }
        let freed = acked.len();
        let mut got_sample = false;
        for seq in acked {
            if seq > self.highest_acked {
                self.highest_acked = seq;
            }
            if let Some(pkt) = self.in_flight.remove(&seq) {
                if pkt.retries == 0 {
                    if self.max_acked_sent_at.map(|t| pkt.sent_at > t).unwrap_or(true) {
                        self.max_acked_sent_at = Some(pkt.sent_at);
                    }
                    if !got_sample {
                        let sample = now.saturating_duration_since(pkt.sent_at);
                        self.update_rtt(sample);
                        got_sample = true;
                    }
                }
                // Gentle decay (0.97) keeps adaptive Cauchy FEC steadily engaged on 3-10% lossy ISP
                // paths while still decaying cleanly below 2.5% within ~40 packets on clean links.
                self.loss_ewma *= 0.97;
            }
        }
        freed
    }

    fn update_rtt(&mut self, sample: Duration) {
        if sample.is_zero() {
            return;
        }
        let s = sample.as_secs_f32().clamp(0.002, 2.5);
        if !self.rtt_seeded {
            self.rtt_seeded = true;
            self.srtt = Duration::from_secs_f32(s);
            self.rttvar = Duration::from_secs_f32((s * 0.35).clamp(0.004, 0.5));
            return;
        }
        let sr = self.srtt.as_secs_f32();
        let vr = self.rttvar.as_secs_f32();
        let diff = (sr - s).abs();
        let new_vr = 0.75 * vr + 0.25 * diff;
        let new_sr = 0.875 * sr + 0.125 * s;
        self.srtt = Duration::from_secs_f32(new_sr.clamp(0.002, 2.5));
        self.rttvar = Duration::from_secs_f32(new_vr.clamp(0.003, 1.0));
    }

    #[inline]
    fn find_retransmit_candidate(&self, now: Instant) -> Option<u32> {
        let rto = self.rto();
        let highest_acked = self.highest_acked;
        let max_acked_sent = self.max_acked_sent_at;
        let reorder_win = self.rack_reorder_window();
        let min_fast_age = (self.srtt + self.rttvar.mul_f32(2.5)).max(Duration::from_millis(45));
        let tail_mode = self.in_flight.len() <= 4;
        let tlp = self.tlp_delay();

        self.in_flight.iter().find_map(|(&seq, pkt)| {
            if pkt.suspected_lost {
                return Some(seq);
            }
            let age = now.saturating_duration_since(pkt.sent_at);
            // True RFC 8985 RACK: packet has aged >= 1 SRTT AND a packet sent >= reorder_win
            // later was already ACKed (zero false triggers under parallel multi-resolver jitter!).
            let rack_lost = highest_acked >= seq.saturating_add(3)
                && age >= self.srtt
                && max_acked_sent.is_some_and(|t| t >= pkt.sent_at + reorder_win);
            let ack_gap = highest_acked >= seq.saturating_add(4) && age >= min_fast_age;
            let tail_probe = tail_mode && pkt.retries == 0 && age >= tlp;
            let cap_backoff = (1.0 + (pkt.retries.min(8) as f32) * 0.35).min(3.5);
            let timed_out = age >= rto.mul_f32(cap_backoff);
            if rack_lost || ack_gap || tail_probe || timed_out {
                Some(seq)
            } else {
                None
            }
        })
    }

    /// Returns true if any in-flight packet is ready for RACK/TLP/suspected-loss/RTO retransmission.
    pub fn has_retransmit_ready(&self, now: Instant) -> bool {
        self.find_retransmit_candidate(now).is_some()
    }

    /// Returns the oldest packet requiring retransmission, splitting oversized `StreamData`
    /// batches cleanly when the active carrier/EDNS/QNAME shrunk below `rt.body.len()`.
    /// Guarantees no stream can ever permanently wedge after carrier rotation or QNAME narrowing.
    pub fn pop_retransmit_fitting(&mut self, now: Instant, max_body: usize) -> Option<InFlight> {
        self.pop_retransmit_fitting_lz4(now, max_body, false)
    }

    /// LZ4-aware variant of `pop_retransmit_fitting`: keeps super-packed compressible packets
    /// intact as a single retransmission when their LZ4-compressed size still fits `max_body`.
    pub fn pop_retransmit_fitting_lz4(
        &mut self,
        now: Instant,
        max_body: usize,
        allow_compress: bool,
    ) -> Option<InFlight> {
        let candidate = self.find_retransmit_candidate(now)?;
        let mut pkt = self.in_flight.remove(&candidate)?;
        pkt.suspected_lost = false;
        let fits_directly = pkt.body.len() <= max_body
            || (allow_compress && lz4_compressed_len(&pkt.body) <= max_body);
        if fits_directly {
            pkt.sent_at = now;
            pkt.retries += 1;
            self.retransmits += 1;
            self.loss_ewma = (self.loss_ewma * 0.95 + 0.05).min(0.6);
            return Some(pkt);
        }
        if let Some(mut chunks) = split_subframes_for_mtu(&pkt.body, max_body) {
            if !chunks.is_empty() {
                let first = chunks.remove(0);
                // Re-queue remaining split fragments with `suspected_lost = true` so they transmit
                // on the very next packets without waiting another full RTO!
                for rem in chunks {
                    let rseq = self.alloc_seq();
                    self.in_flight.insert(
                        rseq,
                        InFlight {
                            seq: rseq,
                            body: rem,
                            sent_at: now,
                            retries: pkt.retries,
                            suspected_lost: true,
                        },
                    );
                }
                pkt.body = first;
                pkt.sent_at = now;
                pkt.retries += 1;
                self.retransmits += 1;
                self.loss_ewma = (self.loss_ewma * 0.95 + 0.05).min(0.6);
                return Some(pkt);
            }
            // Packet only contained metadata (FecTag/AckExt) — safe to drop cleanly.
            return None;
        }
        // Unsplittable frame (e.g. long domain StreamOpen on a narrow QNAME slot): put back
        // untouched (without burning retry count or spiking loss!) so a wider slot can carry it.
        self.in_flight.insert(candidate, pkt);
        None
    }

    /// Returns the oldest packet requiring retransmission (RACK/TLP/suspected-loss/RTO).
    pub fn pop_retransmit(&mut self, now: Instant) -> Option<InFlight> {
        let candidate = self.find_retransmit_candidate(now)?;
        let mut pkt = self.in_flight.remove(&candidate)?;
        pkt.suspected_lost = false;
        pkt.sent_at = now;
        pkt.retries += 1;
        self.retransmits += 1;
        self.loss_ewma = (self.loss_ewma * 0.94 + 0.06).min(0.6);
        Some(pkt)
    }

    /// Re-inserts a retransmitted packet under its fresh monotonic outer sequence number.
    pub fn record_retransmit(&mut self, new_seq: u32, body: Vec<u8>, retries: u8, now: Instant) {
        self.in_flight.insert(
            new_seq,
            InFlight {
                seq: new_seq,
                body,
                sent_at: now,
                retries,
                suspected_lost: false,
            },
        );
    }

    pub fn gc_exhausted(&mut self) {
        self.in_flight.retain(|_, pkt| pkt.retries < 32);
    }

    pub fn record_sent(&mut self, seq: u32, body: Vec<u8>, now: Instant) {
        self.packets_sent += 1;
        self.in_flight.insert(
            seq,
            InFlight {
                seq,
                body,
                sent_at: now,
                retries: 0,
                suspected_lost: false,
            },
        );
    }

    /// Optional adaptive FEC tag for the next outgoing data packet.
    /// Ensures both the tag AND its resulting parity shard fit inside `max_body`.
    pub fn next_fec_tag(&mut self, raw_subframes_len: usize, max_body: usize) -> Option<SubFrame> {
        // Tag is 4B; parity frame adds 2B length prefix + 8B SubFrame::FecParity header = 10B.
        if !self.fec_enabled || raw_subframes_len + 10 > max_body {
            return None;
        }
        if self.fec_block.is_empty() {
            let (k, m) = adaptive_fec_params(self.loss_ewma, self.fec_enabled);
            self.fec_k = k;
            self.fec_m = m;
            if k == 0 || m == 0 {
                return None;
            }
        }
        let shard_idx = self.fec_block.len() as u8;
        Some(SubFrame::FecTag {
            group_id: self.fec_group_id,
            shard_idx,
        })
    }

    /// Feeds the **original (pre-tag)** sub-frame bytes of a tagged packet to compute Reed-Solomon parity.
    pub fn push_fec_data(&mut self, payload: &[u8]) {
        if self.fec_k == 0 || self.fec_m == 0 {
            return;
        }
        let mut framed = Vec::with_capacity(2 + payload.len());
        framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        framed.extend_from_slice(payload);
        self.fec_block.push(framed);

        if self.fec_block.len() == self.fec_k as usize {
            let max_len = self.fec_block.iter().map(Vec::len).max().unwrap_or(0);
            for v in &mut self.fec_block {
                v.resize(max_len, 0);
            }
            let refs: Vec<&[u8]> = self.fec_block.iter().map(Vec::as_slice).collect();
            if let Ok(parities) = encode_parity(&refs, self.fec_m as usize) {
                for (i, data) in parities.into_iter().enumerate() {
                    self.pending_parity.push_back(SubFrame::FecParity {
                        group_id: self.fec_group_id,
                        data_shards: self.fec_k,
                        parity_shards: self.fec_m,
                        parity_idx: i as u8,
                        data,
                    });
                    self.fec_generated += 1;
                }
            }
            self.fec_block.clear();
            self.fec_group_id = self.fec_group_id.wrapping_add(1).max(1);
        }
    }

    pub fn pop_fec_parity(&mut self, max_bytes: usize) -> Option<SubFrame> {
        while let Some(front) = self.pending_parity.front() {
            let need = front.encoded_len();
            if need <= max_bytes {
                return self.pending_parity.pop_front();
            }
            // Drop any stale parity shard that can never fit inside the current packet budget.
            if self.pending_parity.len() > 8 || need > max_bytes.saturating_add(64) {
                let _ = self.pending_parity.pop_front();
                continue;
            }
            return None;
        }
        None
    }

    #[inline]
    pub fn has_pending_fec(&self) -> bool {
        !self.pending_parity.is_empty()
    }

    pub fn clear_fec_overflow(&mut self, max_body: usize) {
        self.pending_parity.retain(|p| p.encoded_len() <= max_body);
    }
}

/// Per-stream byte-offset reassembler: handles out-of-order delivery, overlaps, duplicates,
/// and exact FIN positioning with zero cross-stream head-of-line blocking.
#[derive(Debug, Default)]
pub struct StreamReassembler {
    next_offset: u32,
    buffered: BTreeMap<u32, Vec<u8>>,
    buffered_bytes: usize,
    final_offset: Option<u32>,
    fin_delivered: bool,
}

impl StreamReassembler {
    const MAX_BUFFER_BYTES: usize = 4 * 1024 * 1024;

    /// Inserts `(offset, data)` and returns `(contiguous_bytes_to_deliver, fin_reached)`.
    pub fn push(&mut self, offset: u32, data: &[u8]) -> (Vec<u8>, bool) {
        if !data.is_empty() {
            let end = offset.saturating_add(data.len() as u32);
            if end > self.next_offset && self.buffered_bytes < Self::MAX_BUFFER_BYTES {
                let (ins_off, slice) = if offset < self.next_offset {
                    let skip = (self.next_offset - offset) as usize;
                    (self.next_offset, &data[skip..])
                } else {
                    (offset, data)
                };
                let replace = match self.buffered.get(&ins_off) {
                    Some(existing) => slice.len() > existing.len(),
                    None => true,
                };
                if replace {
                    if let Some(prev) = self.buffered.insert(ins_off, slice.to_vec()) {
                        self.buffered_bytes = self.buffered_bytes.saturating_sub(prev.len());
                    }
                    self.buffered_bytes += slice.len();
                }
            }
        }
        self.drain()
    }

    pub fn mark_fin(&mut self, final_offset: u32) -> (Vec<u8>, bool) {
        self.final_offset = Some(final_offset);
        self.drain()
    }

    /// Buffers data without advancing `next_offset` yet (used when data arrives before `STREAM_OPEN`).
    pub fn push_buffered(&mut self, offset: u32, data: &[u8]) {
        if data.is_empty() || self.buffered_bytes >= Self::MAX_BUFFER_BYTES {
            return;
        }
        let end = offset.saturating_add(data.len() as u32);
        if end <= self.next_offset {
            return;
        }
        let (ins_off, slice) = if offset < self.next_offset {
            let skip = (self.next_offset - offset) as usize;
            (self.next_offset, &data[skip..])
        } else {
            (offset, data)
        };
        let replace = match self.buffered.get(&ins_off) {
            Some(existing) => slice.len() > existing.len(),
            None => true,
        };
        if replace {
            if let Some(prev) = self.buffered.insert(ins_off, slice.to_vec()) {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(prev.len());
            }
            self.buffered_bytes += slice.len();
        }
    }

    pub fn set_fin_buffered(&mut self, final_offset: u32) {
        self.final_offset = Some(final_offset);
    }

    pub fn drain_pending(&mut self) -> (Vec<u8>, bool) {
        self.drain()
    }

    fn drain(&mut self) -> (Vec<u8>, bool) {
        let mut out = Vec::new();
        while let Some((&off, _)) = self.buffered.first_key_value() {
            if off > self.next_offset {
                break;
            }
            let chunk = self.buffered.pop_first().unwrap().1;
            self.buffered_bytes = self.buffered_bytes.saturating_sub(chunk.len());
            let end = off.saturating_add(chunk.len() as u32);
            if end <= self.next_offset {
                continue;
            }
            let skip = (self.next_offset - off) as usize;
            out.extend_from_slice(&chunk[skip..]);
            self.next_offset = end;
        }
        let fin = if !self.fin_delivered {
            if let Some(fo) = self.final_offset {
                if self.next_offset >= fo {
                    self.fin_delivered = true;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };
        (out, fin)
    }

    pub fn next_offset(&self) -> u32 {
        self.next_offset
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembler_orders_dedups_and_fires_fin() {
        let mut sr = StreamReassembler::default();
        assert_eq!(sr.push(5, b"WORLD"), (vec![], false));
        assert_eq!(sr.mark_fin(10), (vec![], false));
        assert_eq!(sr.push(0, b"HELLO"), (b"HELLOWORLD".to_vec(), true));
        // Duplicate chunk ignored cleanly.
        assert_eq!(sr.push(0, b"HELLO"), (vec![], false));
        assert_eq!(sr.next_offset(), 10);
    }

    #[test]
    fn recv_tracker_sack_and_advance() {
        let mut r = RecvTracker::default();
        assert!(r.record(1));
        assert!(r.record(3));
        assert!(r.record(5));
        let (ack, sack) = r.ack_state();
        assert_eq!(ack, 5);
        // bit 0 -> seq 5, bit 2 -> seq 3, bit 4 -> seq 1
        assert_eq!(sack, (1 << 0) | (1 << 2) | (1 << 4));
        assert!(r.record(2));
        let (ack2, sack2) = r.ack_state();
        assert_eq!(ack2, 5);
        assert_eq!(sack2, (1 << 0) | (1 << 2) | (1 << 3) | (1 << 4));
        // Even if seq 4 is rekeyed to seq 6, the window advances without stalling!
        assert!(r.record(6));
        let (ack3, sack3) = r.ack_state();
        assert_eq!(ack3, 6);
        assert_eq!(sack3, (1 << 0) | (1 << 1) | (1 << 3) | (1 << 4) | (1 << 5));
    }

    #[test]
    fn send_tracker_fast_retransmit_and_fec() {
        let mut s = SendTracker::new_with_rtt(true, 32, Duration::from_millis(50));
        let t0 = Instant::now();
        for i in 1..=6 {
            let seq = s.alloc_seq();
            assert_eq!(seq, i);
            s.record_sent(seq, vec![i as u8; 16], t0);
        }
        // Pipelining 6 unacked packets before any reply must NOT trigger spurious fast-retransmit.
        assert!(s.pop_retransmit(t0 + Duration::from_millis(40)).is_none());

        // ack_seq = 6, received 6,5,4,3,2 (bits 0..=4), missed 1 (bit 5 = 0).
        s.on_ack(6, 0b011111, t0 + Duration::from_millis(50));
        assert!(s.in_flight.contains_key(&1));
        assert!(s.has_retransmit_ready(t0 + Duration::from_millis(130)));
        let rt = s.pop_retransmit(t0 + Duration::from_millis(130)).unwrap();
        assert_eq!(rt.seq, 1);
        assert!(s.loss_ewma >= 0.05);
        let new_seq = s.alloc_seq();
        s.record_retransmit(new_seq, rt.body, rt.retries, t0 + Duration::from_millis(120));
        assert_eq!(s.in_flight.len(), 1);
        s.on_ack(new_seq, 0b1, t0 + Duration::from_millis(150));
        assert!(s.in_flight.is_empty());
    }

    #[test]
    fn recv_tracker_emits_ext_ack_on_contiguous_128_window() {
        let mut r = RecvTracker::default();
        for seq in 1..=128 {
            assert!(r.record(seq));
        }
        // All 64 packets in words[1] are received (u64::MAX): old has_ext_gaps() returned false,
        // starving senders with pipeline > 64! should_emit_ext_ack() MUST return true.
        assert!(r.should_emit_ext_ack());
        let (ack_seq, sack_lo) = r.ack_state();
        assert_eq!(ack_seq, 128);
        assert_eq!(sack_lo, u64::MAX);
        assert_eq!(r.ack_ext()[0], u64::MAX);
        for _ in 0..2 {
            r.mark_ext_ack_emitted();
        }
        assert!(!r.should_emit_ext_ack());
    }

    #[test]
    fn pop_retransmit_fitting_splits_oversized_stream_data_losslessly() {
        use crate::frame::{decode_subframes, encode_subframes};
        let mut s = SendTracker::new_with_rtt(false, 64, Duration::from_millis(50));
        let t0 = Instant::now();
        let big_payload: Vec<u8> = (0..180u8).collect();
        let body = encode_subframes(&[SubFrame::StreamData {
            stream_id: 9,
            offset: 100,
            data: big_payload.clone(),
        }]);
        let seq = s.alloc_seq();
        s.record_sent(seq, body, t0);

        // Carrier/QNAME shrank to max_body = 40 bytes -> must split losslessly across multiple packets!
        let mut reasm = StreamReassembler::default();
        let t1 = t0 + Duration::from_secs(2);
        let mut out_bytes = Vec::new();
        while let Some(rt) = s.pop_retransmit_fitting(t1, 40) {
            assert!(rt.body.len() <= 40, "split retransmit exceeded max_body: {}", rt.body.len());
            for f in decode_subframes(&rt.body).unwrap() {
                if let SubFrame::StreamData { stream_id, offset, data } = f {
                    assert_eq!(stream_id, 9);
                    let (c, _) = reasm.push(offset - 100, &data);
                    out_bytes.extend_from_slice(&c);
                }
            }
        }
        assert_eq!(out_bytes, big_payload);
    }
}

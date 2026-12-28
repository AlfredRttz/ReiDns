use rand_core::{OsRng, RngCore};
use reidns_proto::arq::{RecvTracker, SendTracker, StreamReassembler};
use reidns_proto::codec::max_upstream_payload;
use reidns_proto::config::ClientUri;
use reidns_proto::crypto::{
    aead_open, aead_seal, derive_session_keys, generate_x25519_keypair, parse_server_pubkey,
    verify_handshake, ReplayWindow, AEAD_TAG_LEN,
};
use reidns_proto::fec::FecDecoder;
use reidns_proto::frame::{
    decode_subframes, encode_data_header, encode_subframes, parse_data_header, DataPlaintext,
    Hello, HelloAck, SubFrame, TargetAddr, FLAG_COMPRESS, FLAG_EXT_WINDOW, FLAG_FEC,
    INNER_HDR_LEN, OUTER_DATA_HDR_LEN, PKT_CLOSE, PKT_DATA,
};
use reidns_proto::wire::{build_query, parse_data_response, parse_data_response_verified, Carrier};
use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find_map(|w| (w[0] == name).then(|| w[1].clone()))
}

fn rand_drop(loss: f64, seed: &mut u64) -> bool {
    if loss <= 0.0 {
        return false;
    }
    // xorshift64*
    let mut x = *seed;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *seed = x;
    let r = ((x.wrapping_mul(0x2545F4914F6CDD1D)) as f64) / (u64::MAX as f64);
    r < loss
}

async fn run_echo_server(listener: TcpListener) {
    loop {
        let Ok((mut s, _)) = listener.accept().await else {
            break;
        };
        let _ = s.set_nodelay(true);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
}

async fn run_carrier_bench(
    server_addr: SocketAddr,
    uri: &ClientUri,
    echo_addr: SocketAddr,
    carrier: Carrier,
    total_bytes: usize,
    loss_rate: f64,
    pipeline: usize,
) -> Result<(f64, Duration, u64, u64), String> {
    let domain = &uri.domains[0];
    let enc = uri.encoding;
    let server_pub = parse_server_pubkey(&uri.pubkey).map_err(|e| e.to_string())?;

    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?);
    let mut sid = OsRng.next_u32().max(1);
    if sid == 0 {
        sid = 1;
    }
    let (cli_sec, cli_pub) = generate_x25519_keypair();
    let mut cli_nonce = [0u8; 8];
    OsRng.fill_bytes(&mut cli_nonce);
    let hello = Hello {
        session_id: sid,
        client_ephem: cli_pub,
        client_nonce: cli_nonce,
        max_down: 1232,
        flags: FLAG_COMPRESS | FLAG_FEC | FLAG_EXT_WINDOW,
    };

    // Handshake with retry
    let mut qid = 1u16;
    let mut ack_opt = None;
    let mut buf = vec![0u8; 4096];
    for _ in 0..8 {
        let q = build_query(qid, domain, &hello.encode(), carrier, enc, 1232, false)
            .map_err(|e| e.to_string())?;
        sock.send_to(&q, server_addr).await.map_err(|e| e.to_string())?;
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(400), sock.recv_from(&mut buf)).await
        {
            if let Ok(raw) = parse_data_response(&buf[..n], qid, enc) {
                if let Ok(ack) = HelloAck::decode(&raw) {
                    ack_opt = Some(ack);
                    break;
                }
            }
        }
        qid = qid.wrapping_add(1);
    }
    let ack = ack_opt.ok_or_else(|| format!("handshake failed for carrier {}", carrier.as_str()))?;
    verify_handshake(
        &server_pub,
        &ack.signature,
        sid,
        &cli_pub,
        &ack.server_ephem,
        &cli_nonce,
        &ack.server_nonce,
    )
    .map_err(|e| e.to_string())?;
    let keys = derive_session_keys(
        &cli_sec,
        &ack.server_ephem,
        sid,
        &cli_pub,
        &ack.server_ephem,
        &cli_nonce,
        &ack.server_nonce,
    )
    .map_err(|e| e.to_string())?;
    let allow_compress = ack.flags & FLAG_COMPRESS != 0;
    let allow_fec = ack.flags & FLAG_FEC != 0;
    let ext_window = ack.flags & FLAG_EXT_WINDOW != 0;
    let max_rwnd = if ext_window { 256usize } else { 60usize };

    let max_up = max_upstream_payload(domain, enc, false);
    let up_overhead = OUTER_DATA_HDR_LEN + AEAD_TAG_LEN + INNER_HDR_LEN;
    let max_up_body = max_up.saturating_sub(up_overhead);
    let chunk_cap = max_up_body.saturating_sub(9).max(8);

    // Deterministic payload for byte-exact verification.
    let mut payload = vec![0u8; total_bytes];
    let mut rng_seed = 0xDEADBEEF_CAFEBABEu64;
    for b in &mut payload {
        rng_seed = rng_seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (rng_seed >> 33) as u8;
    }

    let mut send_arq = SendTracker::new(allow_fec, max_rwnd);
    let mut recv_arq = RecvTracker::default();
    let mut replay = ReplayWindow::default();
    let mut fec_dec = FecDecoder::default();
    let mut reasm = StreamReassembler::default();
    let mut received = Vec::with_capacity(total_bytes);
    let mut up_offset = 0usize;
    let mut opened = false;
    let mut fin_sent = false;
    let mut inflight_qids: HashMap<u16, Instant> = HashMap::new();
    let mut drop_seed = 0x1234_5678_9ABC_DEF1u64;
    let mut fec_rec_count = 0u64;

    let start = Instant::now();
    let deadline = start + Duration::from_secs(30);

    while received.len() < total_bytes && Instant::now() < deadline {
        // Send pipelined DNS queries up to `pipeline` in flight.
        while inflight_qids.len() < pipeline {
            let now = Instant::now();
            let (ack_seq, sack_bits) = recv_arq.ack_state();
            let mut rt_retries: Option<u8> = None;
            let body = if let Some(rt) = send_arq.pop_retransmit(now) {
                if rt.body.len() <= max_up_body {
                    rt_retries = Some(rt.retries);
                    rt.body
                } else {
                    send_arq.record_retransmit(rt.seq, rt.body, rt.retries, now);
                    Vec::new()
                }
            } else if !opened {
                opened = true;
                let addr = match echo_addr.ip() {
                    std::net::IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
                    std::net::IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
                };
                let b = encode_subframes(&[SubFrame::StreamOpen {
                    stream_id: 1,
                    addr,
                    port: echo_addr.port(),
                }]);
                b
            } else if let Some(parity) = send_arq.pop_fec_parity(max_up_body) {
                encode_subframes(&[parity])
            } else if up_offset < total_bytes && send_arq.can_send(max_rwnd as u16) {
                let take = (total_bytes - up_offset).min(chunk_cap);
                let data = payload[up_offset..up_offset + take].to_vec();
                let off = up_offset as u32;
                up_offset += take;
                let mut frames = vec![SubFrame::StreamData {
                    stream_id: 1,
                    offset: off,
                    data,
                }];
                let mut fec_raw = None;
                if allow_fec {
                    let pre = encode_subframes(&frames);
                    if let Some(tag) = send_arq.next_fec_tag(pre.len(), max_up_body) {
                        fec_raw = Some(pre);
                        frames.push(tag);
                    }
                }
                let encoded = encode_subframes(&frames);
                if let Some(r) = fec_raw {
                    send_arq.push_fec_data(&r);
                }
                encoded
            } else if up_offset >= total_bytes && !fin_sent {
                fin_sent = true;
                encode_subframes(&[SubFrame::StreamFin {
                    stream_id: 1,
                    final_offset: total_bytes as u32,
                }])
            } else {
                // Pure poll query to pull downstream echo bytes.
                Vec::new()
            };

            let seq = send_arq.alloc_seq();
            if let Some(retries) = rt_retries {
                send_arq.record_retransmit(seq, body.clone(), retries, now);
            } else if !body.is_empty() {
                send_arq.record_sent(seq, body.clone(), now);
            }
            let hdr = encode_data_header(PKT_DATA, sid, seq);
            let pt = DataPlaintext {
                ack_seq,
                sack_bits,
                rwnd: max_rwnd as u16,
                body,
            };
            let pt_wire = pt.encode(allow_compress);
            let ct = aead_seal(&keys.c2s, true, seq, &hdr, &pt_wire).map_err(|e| e.to_string())?;
            let mut pkt = Vec::with_capacity(hdr.len() + ct.len());
            pkt.extend_from_slice(&hdr);
            pkt.extend_from_slice(&ct);
            if pkt.len() > max_up {
                // Compression/tag pushed slightly over; skip compressing next time by breaking gracefully.
                let pt_raw = pt.encode(false);
                let ct2 = aead_seal(&keys.c2s, true, seq, &hdr, &pt_raw).map_err(|e| e.to_string())?;
                pkt.clear();
                pkt.extend_from_slice(&hdr);
                pkt.extend_from_slice(&ct2);
            }
            qid = qid.wrapping_add(1);
            if qid == 0 {
                qid = 1;
            }
            inflight_qids.insert(qid, now);
            if !rand_drop(loss_rate, &mut drop_seed) {
                let q = build_query(qid, domain, &pkt, carrier, enc, 1232, false)
                    .map_err(|e| e.to_string())?;
                sock.send_to(&q, server_addr).await.map_err(|e| e.to_string())?;
            }
            if up_offset >= total_bytes && fin_sent && send_arq.in_flight.is_empty() && inflight_qids.len() >= 2 {
                break;
            }
        }

        // Wait briefly for any response or expire timed-out DNS queries.
        let recv_res = tokio::time::timeout(Duration::from_millis(20), sock.recv_from(&mut buf)).await;
        if let Ok(Ok((n, _))) = recv_res {
            if n >= 2 {
                let rid = u16::from_be_bytes([buf[0], buf[1]]);
                inflight_qids.remove(&rid);
                if rand_drop(loss_rate, &mut drop_seed) {
                    continue;
                }
                if let Ok(raw) = parse_data_response_verified(&buf[..n], rid, None, enc, ext_window) {
                    if let Ok((pt_type, rsid, rseq)) = parse_data_header(&raw) {
                        if pt_type == PKT_DATA && rsid == sid && replay.would_accept(rseq) {
                            if let Ok(pt_bytes) = aead_open(
                                &keys.s2c,
                                false,
                                rseq,
                                &raw[..OUTER_DATA_HDR_LEN],
                                &raw[OUTER_DATA_HDR_LEN..],
                            ) {
                                replay.record(rseq);
                                if let Ok(pt) = DataPlaintext::decode(&pt_bytes) {
                                    recv_arq.record(rseq);
                                    if let Ok(frames) = decode_subframes(&pt.body) {
                                        let mut fec_tag = None;
                                        let mut ack_ext = None;
                                        let mut normal = Vec::new();
                                        let mut parities = Vec::new();
                                        for f in frames {
                                            match f {
                                                SubFrame::AckExt { words } => ack_ext = Some(words),
                                                SubFrame::FecTag { group_id, shard_idx } => {
                                                    fec_tag = Some((group_id, shard_idx))
                                                }
                                                SubFrame::FecParity {
                                                    group_id,
                                                    data_shards,
                                                    parity_shards,
                                                    parity_idx,
                                                    data,
                                                } => parities.push((
                                                    group_id,
                                                    data_shards,
                                                    parity_shards,
                                                    parity_idx,
                                                    data,
                                                )),
                                                other => normal.push(other),
                                            }
                                        }
                                        send_arq.on_ack_ext(
                                            pt.ack_seq,
                                            pt.sack_bits,
                                            ack_ext,
                                            Instant::now(),
                                        );
                                        if let Some((gid, sidx)) = fec_tag {
                                            let stripped = encode_subframes(&normal);
                                            for rec in fec_dec.insert_data(gid, sidx, &stripped) {
                                                fec_rec_count += 1;
                                                if let Ok(rframes) = decode_subframes(&rec) {
                                                    for rf in rframes {
                                                        if let SubFrame::StreamData { offset, data, .. } = rf {
                                                            let (c, _) = reasm.push(offset, &data);
                                                            received.extend_from_slice(&c);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        for f in normal {
                                            if let SubFrame::StreamData { offset, data, .. } = f {
                                                let (c, _) = reasm.push(offset, &data);
                                                received.extend_from_slice(&c);
                                            }
                                        }
                                        for (gid, k, m, pidx, data) in parities {
                                            for rec in fec_dec.insert_parity(gid, k, m, pidx, &data) {
                                                fec_rec_count += 1;
                                                if let Ok(rframes) = decode_subframes(&rec) {
                                                    for rf in rframes {
                                                        if let SubFrame::StreamData { offset, data, .. } = rf {
                                                            let (c, _) = reasm.push(offset, &data);
                                                            received.extend_from_slice(&c);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let now = Instant::now();
        inflight_qids.retain(|_, t| now.duration_since(*t) < Duration::from_millis(120));
    }

    // Close session cleanly.
    let seq = send_arq.alloc_seq();
    let hdr = encode_data_header(PKT_CLOSE, sid, seq);
    let pt = DataPlaintext {
        ack_seq: recv_arq.highest_recv,
        sack_bits: 0,
        rwnd: 48,
        body: Vec::new(),
    };
    if let Ok(ct) = aead_seal(&keys.c2s, true, seq, &hdr, &pt.encode(false)) {
        let mut pkt = Vec::with_capacity(hdr.len() + ct.len());
        pkt.extend_from_slice(&hdr);
        pkt.extend_from_slice(&ct);
        if let Ok(q) = build_query(qid.wrapping_add(1), domain, &pkt, carrier, enc, 1232, false) {
            let _ = sock.send_to(&q, server_addr).await;
        }
    }

    if received.len() < total_bytes {
        return Err(format!(
            "carrier {} timed out: got {}/{} bytes (up={}/{}, fin={}, in_flight={}, srtt={}ms, loss={:.2}, hrecv={}, reasm={}, rt={}, fec_rec={})",
            carrier.as_str(),
            received.len(),
            total_bytes,
            up_offset,
            total_bytes,
            fin_sent,
            send_arq.in_flight.len(),
            send_arq.srtt.as_millis(),
            send_arq.loss_ewma,
            recv_arq.highest_recv,
            reasm.next_offset(),
            send_arq.retransmits,
            fec_rec_count
        ));
    }
    if received[..total_bytes] != payload[..] {
        return Err(format!("carrier {} data corruption detected!", carrier.as_str()));
    }
    let elapsed = start.elapsed();
    // Bidirectional echo counts upload + download bytes.
    let kib_s = ((total_bytes as f64) * 2.0 / 1024.0) / elapsed.as_secs_f64();
    Ok((kib_s, elapsed, send_arq.retransmits, fec_rec_count))
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(server_str) = flag_val(&args, "--server") else {
        eprintln!(
            "Usage: reidns-bench --server <127.0.0.1:5353> --uri <reidns://...> [--bytes 65536] [--loss 0.0] [--carriers txt,null,svcb,https,aaaa,a,cname] [--pipeline 8]"
        );
        std::process::exit(2);
    };
    let Some(uri_str) = flag_val(&args, "--uri") else {
        eprintln!("missing --uri");
        std::process::exit(2);
    };
    let server_addr: SocketAddr = server_str.parse().expect("valid --server addr");
    let uri = ClientUri::parse(&uri_str).expect("valid reidns:// URI");
    let bytes: usize = flag_val(&args, "--bytes")
        .and_then(|s| s.parse().ok())
        .unwrap_or(65536);
    let loss: f64 = flag_val(&args, "--loss")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    let pipeline: usize = flag_val(&args, "--pipeline")
        .and_then(|s| s.parse().ok())
        .unwrap_or(8);
    let carriers_raw = flag_val(&args, "--carriers")
        .unwrap_or_else(|| "txt,null,svcb,https,aaaa,a,cname".into());

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(run_echo_server(echo_listener));

    println!(
        "ReiDns bench: server={server_addr} bytes={bytes} (echo 2x) loss={:.1}% pipeline={pipeline} enc={}",
        loss * 100.0,
        uri.encoding.as_str()
    );
    let mut failed = false;
    for name in carriers_raw.split(',') {
        let Some(carrier) = Carrier::parse(name.trim()) else {
            eprintln!("  skip unknown carrier: {name}");
            continue;
        };
        let test_bytes = if matches!(carrier, Carrier::Cname | Carrier::A) {
            bytes.min(16384)
        } else {
            bytes
        };
        match run_carrier_bench(server_addr, &uri, echo_addr, carrier, test_bytes, loss, pipeline).await {
            Ok((kib_s, elapsed, rt, fec)) => {
                println!(
                    "  PASS {:5}  {:8.1} KiB/s  ({:.2}s, {}B x2, rt={}, fec_rec={})",
                    carrier.as_str(),
                    kib_s,
                    elapsed.as_secs_f64(),
                    test_bytes,
                    rt,
                    fec
                );
            }
            Err(e) => {
                eprintln!("  FAIL {:5}  {e}", carrier.as_str());
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}

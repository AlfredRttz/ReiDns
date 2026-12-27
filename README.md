# ReiDns

High-speed, zero-bloat **DNS tunnel server** written from scratch in pure **Rust** (server-first architecture; `reidns-proto` is sans-IO and ready for Linux, Android, Windows, and macOS clients).

> Independent original design — not a fork or clone of Soar, CottenDNS, or dnstt.

## Architecture
- **`crates/reidns-proto`** — sans-IO core engine:
  - **Multi-carrier RFC 1035 + EDNS0 wire codec:** `TXT`, `NULL`, `SVCB`, `HTTPS`, `AAAA`, `A`, and `CNAME` with `0xC00C` response compression + benign `A`/`AAAA`/`NS`/`SOA` zone replies.
  - **Bijective Base36 (`0-9a-z`) + Base32 label codecs** with automatic 63-char label splitting (plus shorter label shaping for stealth mode).
  - **Modern audited crypto:** Ed25519 server identity + X25519 ephemeral key exchange + BLAKE3 key derivation + ChaCha20-Poly1305 AEAD + 64-bit sliding anti-replay window.
  - **QUIC-style stream-offset multiplexing:** `STREAM_DATA` carries per-stream byte offsets (no cross-stream head-of-line blocking, safe retransmits with fresh AEAD nonces, idempotent duplicate/overlap handling).
  - **Adaptive GF(2⁸) Cauchy Reed-Solomon FEC:** 0% overhead on clean links (`loss < 2%`), automatically stepping up to `RS(8,1)` / `RS(6,2)` / `RS(4,2)` on lossy/censored paths.
  - **Selective-Repeat ARQ (32-bit SACK)** + RFC 6298 RTT/RTO estimation + optional **LZ4** payload compression + **Deficit Round-Robin (DRR)** fairness across streams.
- **`crates/reidns-server`** — Linux production server:
  - Multi-socket **`SO_REUSEPORT` UDP/53** workers across all CPU cores + optional **TCP/53** fallback (up to 8 KiB frames).
  - Multi-domain support, idempotent `HELLO` retry, non-amplifying `PROBE`, SSRF guard (blocks private/loopback/metadata targets by default), idle session GC, live stats log, and hardened systemd unit.
- **`crates/reidns-bench`** — End-to-end echo & packet-loss benchmark harness validating every carrier byte-for-byte.

## Quick Linux Server Deploy
1. Point a delegated subdomain to your server IP:
   - `A   ns1.t1.example.com  ->  <SERVER_IP>`
   - `NS  t1.example.com      ->  ns1.t1.example.com`
2. Run the installer:
```bash
curl -fsSL https://raw.githubusercontent.com/AlfredRttz/ReiDns/main/deploy/install.sh | sudo bash -s -- --domain t1.example.com --ipv4 <SERVER_IP>
```
Or build manually:
```bash
cargo build --release -p reidns-server
sudo ./target/release/reidns-server init --domain t1.example.com --ipv4 <SERVER_IP>
sudo ./target/release/reidns-server run --config /etc/reidns/server.toml
```

## Test & Benchmark
```bash
cargo test --workspace
```

## License
MIT

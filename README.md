# ReiDns

High-speed, zero-bloat **DNS tunnel server & client** written from scratch in pure **Rust** + original **Android Jetpack Compose** client (`io.reidns.client`).

> Independent original design — not a fork or clone of any existing DNS tunnel server or Android client.

## Architecture
- **`crates/reidns-proto`** — sans-IO core engine:
  - **Multi-carrier RFC 1035 + EDNS0 wire codec:** `TXT`, `NULL`, `SVCB`, `HTTPS`, `AAAA`, `A`, and `CNAME` with `0xC00C` response compression + benign `A`/`AAAA`/`NS`/`SOA` zone replies.
  - **Bijective Base36 (`0-9a-z`) + Base32 label codecs** with automatic 63-char label splitting (plus shorter label shaping for stealth mode).
  - **Modern audited crypto:** Ed25519 server identity + X25519 ephemeral key exchange + BLAKE3 key derivation + ChaCha20-Poly1305 AEAD + 64-bit sliding anti-replay window.
  - **QUIC-style stream-offset multiplexing:** `STREAM_DATA` carries per-stream byte offsets (zero cross-stream head-of-line blocking).
  - **Adaptive GF(2⁸) Cauchy Reed-Solomon FEC** + **Selective-Repeat ARQ (SACK)** + optional **LZ4** compression + **DRR** stream fairness.
- **`crates/reidns-server`** — Linux production server (`SO_REUSEPORT` UDP/53 + optional TCP/53 fallback, SSRF guard, multi-domain, systemd unit).
- **`crates/reidns-client`** — Cross-platform Rust client engine (`libreidns.so` JNI library + `reidns-client` CLI binary):
  - **SOCKS5 (RFC 1928) + HTTP CONNECT / HTTP proxy** on localhost with remote DNS resolution inside the tunnel.
  - **In-process `smoltcp` userspace TUN stack** (no `tun2proxy` dependency) with **DNS-over-Tunnel** (UDP/53 → TCP/53 + TTL cache) and fast **QUIC UDP/443 fallback** (ICMP Port Unreachable).
  - **Native Resolver Lab & Carrier Scanner** using `PKT_PROBE` with cryptographic 4-byte server pubkey tag verification + multi-resolver pool striping/failover.
  - **Adaptive idle polling**, auto-carrier selection, optional TCP/53 framing, and automatic reconnect.
- **`android/`** — Original Kotlin + Jetpack Compose Android app (`io.reidns.client`, *Obsidian Signal* dark UI):
  - **Dual mode:** `VPN TUN` (system-wide with `VpnService.protect` + self-bypass loop guard) and `Local Proxy` (no VPN permission needed).
  - **Live Telemetry:** dual TX/RX sparkline, RTT, active carrier, loss EWMA, streams, retransmits, FEC recoveries, and structured live log viewer.
  - **Profile Manager:** `reidns://` URI import/export, deep-link handler, and manual editor.
  - **Resolver Lab:** parallel multi-carrier scan, server-tag verification badge, 1-tap `Use Top 3` / `Use Fastest`, custom resolver pool editing.
  - **Split Tunneling (Per-App):** All apps / Bypass selected / Only selected, Quick Settings Tile, foreground live notification, optional resume-on-boot.
- **`crates/reidns-bench`** — End-to-end echo & packet-loss benchmark harness validating every carrier byte-for-byte.

## Quick Linux Server Deploy
1. Point a delegated subdomain to your server IP:
   - `A   ns1.t1.example.com  ->  <SERVER_IP>`
   - `NS  t1.example.com      ->  ns1.t1.example.com`
2. Run the installer:
```bash
curl -fsSL https://raw.githubusercontent.com/AlfredRttz/ReiDns/main/deploy/install.sh | sudo bash -s -- --domain t1.example.com --ipv4 <SERVER_IP>
```

## Quick Client CLI Usage
```bash
# Scan resolvers & verify server key fingerprint across carriers
reidns-client probe --uri "reidns://..." --carriers txt,svcb,null,https,aaaa,a,cname

# Start local SOCKS5 (10808) + HTTP (10809) proxy with multi-resolver pool
reidns-client run --uri "reidns://..." --resolver 1.1.1.1,8.8.8.8 --socks 127.0.0.1:10808 --http 127.0.0.1:10809
```

## Build & Test
```bash
cargo test --workspace
cargo check -p reidns-client --lib --features android
```

GitHub Actions automatically builds and publishes:
- Android APKs: `ReiDns-arm64-v8a.apk`, `ReiDns-armeabi-v7a.apk`, `ReiDns-universal.apk`
- Linux static musl: `reidns-server`, `reidns-client`, `reidns-bench` (`x86_64` & `aarch64`)
- Windows static CRT: `reidns-client-windows-x86_64.exe`
- `SHA256SUMS.txt`

> Tip: Set repository secrets `SIGNING_KEYSTORE_B64`, `SIGNING_KEYSTORE_PASSWORD`, `SIGNING_KEY_ALIAS`, and `SIGNING_KEY_PASSWORD` for persistent in-place APK updates.

## License
GPL-3.0

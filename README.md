<p align="center">
  <img src="assets/reidns-logo-v2.png" alt="ReiDns Logo" width="340" />
</p>

<h1 align="center">ReiDns</h1>

<p align="center">
  <strong>High-speed, zero-bloat encrypted DNS tunnel engine &amp; Android client</strong><br />
  Pure Rust core · Crypto Suite v2 (Forward-Secret Ratchet + Optional 256-bit PQ-PSK) · Multi-AIMD Hyper-Turbo Engine
</p>

<p align="center">
  <a href="https://github.com/AlfredRttz/ReiDns/releases/latest">Latest Release (v0.1.0)</a> ·
  <a href="#cryptography-v2">Crypto v2</a> ·
  <a href="#android-client">Android App</a> ·
  <a href="#quick-linux-server-deploy">Server Deploy</a>
</p>

> Independent original design written from scratch in Rust + Kotlin Jetpack Compose — not a fork or clone of any existing DNS tunnel server or Android client. Licensed under **GPL-3.0**.

---

## Highlights (`v0.1.0`)

### Cryptography v2
- **Full-Transcript Ed25519 Authentication:** Binds server Ed25519 public key, ephemeral X25519 keys, client/server nonces, negotiated MTU/flags (`COMPRESS`, `FEC`, `EXT_WINDOW`, `CRYPTO_V2`, `PSK`), and PSK commitment into a single BLAKE3 transcript hash (immune to MITM parameter/flag downgrade & unknown-key-share attacks).
- **Forward-Secret Epoch Key Ratcheting:** One-way BLAKE3 hash-chain automatically rotates symmetric ChaCha20-Poly1305 keys every **65,536 packets**, immediately zeroizing retired chain keys in RAM while keeping a 2-epoch window for out-of-order packets (never mutating ratchet state before Poly1305 verifies).
- **RFC 8446-Style Per-Direction Nonce Salts:** Random 96-bit derived salts XORed per direction and sequence number.
- **Optional 256-bit Post-Quantum Pre-Shared Key (`?psk=`):** Mixed directly into BLAKE3 master secret derivation for **128-bit Grover post-quantum confidentiality** against Harvest-Now-Decrypt-Later — plus constant-time 4-byte keyed BLAKE3 `Hello` MAC verification inside `client_nonce` (**0 extra wire bytes**, fits QNAME=101) to reject active scanners before session allocation.
- **Backward Compatible:** Negotiated via `FLAG_CRYPTO_V2` (`0x08`) and `FLAG_PSK` (`0x10`).

### Hyper-Turbo Transport Engine
- **Zero-Allocation Hot Path:** Cached per-epoch `ChaCha20Poly1305` cipher with in-place AEAD (`encrypt_in_place_detached` / `decrypt_in_place_detached`), thread-local reusable LZ4 super-packer scratch buffers (`6 KiB` UL / `16 KiB` UDP DL / `20 KiB` TCP/53 DL), and stack-allocated Base36 limb encoding/decoding.
- **Adaptive Cauchy Reed-Solomon FEC:** Reserves 10 bytes only when measured loss `>= 2.5%` (zero overhead on clean links) so full-MTU transfers recover packet drops in **0 RTT**.
- **Multi-AIMD Parallel Striping:** Weighted least-loaded striping across all verified resolvers (`cwnd 32–128/node` in Turbo, `pipeline = 256`, `EDNS = 1400`), 8-socket UDP source-port dispersion, `SO_REUSEPORT` lock-free server workers (64-packet inline drain batch), RFC 8985 RACK + TLP, `12 KiB` RFC 7766 pipelined TCP/53 fallback, and Interactive QoS (`prio_ring`).
- **Userspace `smoltcp` TUN Stack:** Zero-sleep `eventfd` wakeup, RX checksum offload, `512 KiB` TCP windows, DNS-over-Tunnel with TTL cache, and instant QUIC UDP/443 fallback.

### Android Client (`io.reidns.client`)
- **Clean 3-Tab Interface:** Streamlined navigation across **Tunnel**, **Profiles**, and **Resolvers** with adaptive ReiDns branding and on-demand error logs.
- **Full Bilingual Support (English / فارسی):** True **RTL** layout mirroring with bundled **Vazirmatn** fonts (`Regular`, `Medium`, `SemiBold`, `Bold`) and LTR-preserved numeric/IP/URI inputs.
- **Direct In-App GitHub Auto-Updater:** Automatically checks GitHub Releases, selects the matching ABI APK (`arm64-v8a`, `armeabi-v7a`, or `universal`), streams download with progress bar, verifies **SHA-256** against `SHA256SUMS.txt`, and installs directly inside the app.
- **Dual Mode:** System-wide **VPN TUN** (`VpnService.protect` + self-bypass guard) and **Local Proxy** (SOCKS5 + HTTP).
- **Persistent Subscriptions & Offline QR:** Save HTTPS subscriptions with 1-tap refresh, generate/share QR codes for any `reidns://` profile, and import QR codes offline from gallery photos.
- **Resolver Lab & Presets:** Parallel multi-carrier scanner with full Ed25519 handshake + QNAME verification, `.txt` bulk import (up to 5,000+ IPs), and curated presets (Global Anycast, Privacy DNS, Regional / Iran).
- **Live Telemetry & Controls:** Step-by-step connection readiness bar, active Crypto Suite & ratchet epoch badges, dual TX/RX sparkline, live pool node pinning, DNS + HTTP health check, per-app **Split Tunneling**, **Traffic Profiles** (`Turbo` / `Balanced` / `Low Data`), and **Iran-Safe** mode.
- **Creator Attribution:** Minimal Settings creator card with direct **GitHub developer** link.

---

## Architecture
- **`crates/reidns-proto`** — Sans-IO core: RFC 1035/EDNS0 multi-carrier codec (`TXT`, `NULL`, `SVCB`, `HTTPS`, `AAAA`, `A`, `CNAME`), Base36/Base32 codecs, Crypto Suite v2 (Ed25519 + X25519 + BLAKE3 ratchet + PQ-PSK + ChaCha20-Poly1305), 256-bit SACK + RACK/TLP ARQ, GF(2⁸) LUT Cauchy RS-FEC, and single-pass LZ4 super-packer.
- **`crates/reidns-server`** — Linux production server (`SO_REUSEPORT` UDP/53 + pipelined TCP/53, SSRF guard, multi-domain, optional PSK enforcement, systemd unit).
- **`crates/reidns-client`** — Cross-platform Rust client (`libreidns.so` JNI + `reidns-client` CLI binary, SOCKS5/HTTP proxies, `smoltcp` TUN, native Resolver Lab).
- **`crates/reidns-bench`** — End-to-end echo, packet-loss, and byte-integrity benchmark suite.
- **`android/`** — Original Kotlin + Jetpack Compose Android client (`io.reidns.client`).
- **`crates/reidns-desktop`** — Native Rust Desktop GUI client for **Windows & Linux** (`eframe`/`egui`), matching the Android Espresso UI, Persian RTL + Vazirmatn font, Profiles/QR/Subscriptions, Resolver Lab, Settings, OTA update check, and Logs.

---

## Quick Linux Server Deploy (Interactive TUI)
Run the one-command installer — it launches an interactive **TUI control panel** (auto-detects public IP, configures `systemd-resolved` + firewall, verifies SHA-256, enables optional 256-bit PQ-PSK, prints DNS records + `reidns://` URI + QR):
```bash
curl -fsSL https://raw.githubusercontent.com/AlfredRttz/ReiDns/main/deploy/install.sh | sudo bash
```
After installation, re-open the TUI menu anytime with:
```bash
sudo reidns
```
Point the delegated subdomain shown in the menu to your server IP:
- `A   ns1.t1.example.com  ->  <SERVER_IP>`
- `NS  t1.example.com      ->  ns1.t1.example.com`

Non-interactive automation mode is also supported:
```bash
curl -fsSL https://raw.githubusercontent.com/AlfredRttz/ReiDns/main/deploy/install.sh | sudo bash -s -- --domain t1.example.com --ipv4 <SERVER_IP> --psk
```

## Quick Client CLI Usage
```bash
# Scan resolvers & verify server key fingerprint across carriers
reidns-client probe --uri "reidns://..." --carriers txt,svcb,null,https,aaaa,a,cname

# Start local SOCKS5 (10808) + HTTP (10809) proxy with Turbo multi-resolver pool
reidns-client run --uri "reidns://..." --resolver 1.1.1.1,8.8.8.8 --profile turbo --socks 127.0.0.1:10808 --http 127.0.0.1:10809
```

## Build & Test
```bash
cargo test --workspace
cargo check -p reidns-client --lib --features android
```

GitHub Actions automatically builds and publishes:
- Android APKs: `ReiDns-arm64-v8a.apk`, `ReiDns-armeabi-v7a.apk`, `ReiDns-universal.apk`
- Desktop GUI (Windows, Arch & Linux): `reidns-desktop-windows-x86_64.exe`, `reidns-desktop-0.1.0-1-x86_64.pkg.tar.zst` (Arch Linux: `sudo pacman -U ...`), `reidns-desktop_0.1.0_amd64.deb` (Debian/Ubuntu), `reidns-desktop-linux-x86_64.tar.gz`, `reidns-desktop-linux-x86_64`
- Linux static musl CLI/Server: `reidns-server`, `reidns-client`, `reidns-bench` (`x86_64` & `aarch64`)
- Windows static CRT CLI: `reidns-client-windows-x86_64.exe`
- `SHA256SUMS.txt`

## Author & License
Created by **Alfred** ([AlfredRttz](https://github.com/AlfredRttz)) · Licensed under [GPL-3.0](LICENSE).

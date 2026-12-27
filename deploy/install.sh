#!/usr/bin/env bash
set -euo pipefail

# One-command Linux installer for ReiDns server (static musl x86_64 / aarch64).
# Usage: sudo bash install.sh --domain t.example.com [--ipv4 203.0.113.10]

DOMAIN=""
IPV4=""
IPV6=""
REPO="AlfredRttz/ReiDns"
INSTALL_BIN="/usr/local/bin/reidns-server"
CFG_DIR="/etc/reidns"
SERVICE_PATH="/etc/systemd/system/reidns.service"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="${2:?}"; shift 2 ;;
    --ipv4) IPV4="${2:?}"; shift 2 ;;
    --ipv6) IPV6="${2:?}"; shift 2 ;;
    --help|-h)
      echo "Usage: sudo bash install.sh --domain <t.example.com[,t2.example.com]> [--ipv4 <IP>] [--ipv6 <IP>]"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$DOMAIN" ]]; then
  echo "Error: --domain <t.example.com> is required" >&2
  exit 2
fi
if [[ "$EUID" -ne 0 ]]; then
  echo "Error: run as root (sudo)" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ASSET="reidns-server-linux-x86_64" ;;
  aarch64|arm64) ASSET="reidns-server-linux-aarch64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

echo "[1/4] Downloading latest $ASSET from $REPO..."
URL="https://github.com/$REPO/releases/latest/download/$ASSET"
TMP="$(mktemp)"
curl -fsSL -o "$TMP" "$URL"
install -m 0755 "$TMP" "$INSTALL_BIN"
rm -f "$TMP"

echo "[2/4] Checking UDP/53 availability..."
if ss -tulnp 2>/dev/null | grep -q '127\.0\.0\.53:53'; then
  echo "  Detected systemd-resolved stub listener on 127.0.0.53:53; disabling stub listener..."
  mkdir -p /etc/systemd/resolved.conf.d
  cat > /etc/systemd/resolved.conf.d/reidns.conf <<EOF
[Resolve]
DNSStubListener=no
EOF
  systemctl restart systemd-resolved || true
  if [[ -L /etc/resolv.conf ]]; then
    ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf || true
  fi
fi

echo "[3/4] Initializing config and Ed25519 identity key..."
mkdir -p "$CFG_DIR"
INIT_ARGS=(init --domain "$DOMAIN" --config "$CFG_DIR/server.toml" --key "$CFG_DIR/server.key")
[[ -n "$IPV4" ]] && INIT_ARGS+=(--ipv4 "$IPV4")
[[ -n "$IPV6" ]] && INIT_ARGS+=(--ipv6 "$IPV6")
"$INSTALL_BIN" "${INIT_ARGS[@]}"

echo "[4/4] Installing and starting systemd service..."
cat > "$SERVICE_PATH" <<'EOF'
[Unit]
Description=ReiDns High-Speed DNS Tunnel Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/reidns-server run --config /etc/reidns/server.toml
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyPaths=/etc/reidns
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now reidns.service
systemctl --no-pager status reidns.service || true

echo ""
echo "Client URI (save this for the ReiDns client):"
"$INSTALL_BIN" print-uri --config "$CFG_DIR/server.toml"

#!/usr/bin/env bash
set -euo pipefail

# ReiDns Server — Interactive TUI Installer & Manager (Ubuntu / Debian / RHEL / Arch)
# One-command interactive TUI:
#   curl -fsSL https://raw.githubusercontent.com/AlfredRttz/ReiDns/main/deploy/install.sh | sudo bash
#
# Re-open menu anytime after install:
#   sudo reidns
#
# Non-interactive CLI mode:
#   sudo bash install.sh --domain t.example.com [--ipv4 203.0.113.10] [--ipv6 ...] [--psk]
#   sudo bash install.sh --uninstall

REPO="AlfredRttz/ReiDns"
INSTALL_BIN="/usr/local/bin/reidns-server"
MENU_BIN="/usr/local/bin/reidns"
CFG_DIR="/etc/reidns"
CFG_FILE="$CFG_DIR/server.toml"
KEY_FILE="$CFG_DIR/server.key"
SERVICE_NAME="reidns.service"
SERVICE_PATH="/etc/systemd/system/$SERVICE_NAME"
RAW_SCRIPT_URL="https://raw.githubusercontent.com/$REPO/main/deploy/install.sh"

# Espresso / Champagne-Gold ANSI palette matching ReiDns branding
if [[ -t 1 ]] || [[ -e /dev/tty ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_GOLD=$'\033[38;5;179m'
  C_AMBER=$'\033[38;5;215m'
  C_GREEN=$'\033[38;5;114m'
  C_RED=$'\033[38;5;203m'
  C_CYAN=$'\033[38;5;117m'
  C_CREAM=$'\033[38;5;223m'
else
  C_RESET=""; C_BOLD=""; C_DIM=""; C_GOLD=""; C_AMBER=""
  C_GREEN=""; C_RED=""; C_CYAN=""; C_CREAM=""
fi

DOMAIN=""
IPV4=""
IPV6=""
ENABLE_PSK=0
NON_INTERACTIVE=0
ACTION_UNINSTALL=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="${2:?}"; NON_INTERACTIVE=1; shift 2 ;;
    --ipv4) IPV4="${2:?}"; NON_INTERACTIVE=1; shift 2 ;;
    --ipv6) IPV6="${2:?}"; shift 2 ;;
    --psk) ENABLE_PSK=1; shift ;;
    --uninstall) ACTION_UNINSTALL=1; NON_INTERACTIVE=1; shift ;;
    --help|-h)
      cat <<'EOF'
ReiDns Server TUI Installer & Manager

Usage:
  sudo bash install.sh                         Open interactive TUI menu
  sudo reidns                                  Re-open menu after installation
  sudo bash install.sh --domain <d> [options]  Non-interactive install

Options:
  --domain <d1[,d2]>   Delegated tunnel domain(s)
  --ipv4 <IP>          Public server IPv4 address
  --ipv6 <IP>          Public server IPv6 address (optional)
  --psk                Enable 256-bit Post-Quantum Pre-Shared Key
  --uninstall          Remove ReiDns server and systemd service
EOF
      exit 0
      ;;
    *) echo "Unknown flag: $1 (try --help)" >&2; exit 2 ;;
  esac
done

require_root() {
  if [[ "$EUID" -ne 0 ]]; then
    echo "${C_RED}Error: Please run as root (e.g. sudo bash install.sh or sudo reidns).${C_RESET}" >&2
    exit 1
  fi
}

# Safe prompt that works even when piped via `curl ... | sudo bash`
tty_read() {
  local prompt="$1"
  local __var="$2"
  local val=""
  if [[ -r /dev/tty ]]; then
    printf "%s" "$prompt" > /dev/tty
    IFS= read -r val < /dev/tty || val=""
  else
    read -r -p "$prompt" val || val=""
  fi
  printf -v "$__var" '%s' "$val"
}

pause_tty() {
  local _dummy=""
  echo ""
  tty_read "${C_DIM}Press Enter to return to menu...${C_RESET}" _dummy
}

clear_screen() {
  if [[ -t 1 ]]; then
    clear 2>/dev/null || printf "\033[2J\033[H"
  fi
}

detect_arch_asset() {
  local arch
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) echo "reidns-server-linux-x86_64" ;;
    aarch64|arm64) echo "reidns-server-linux-aarch64" ;;
    *) echo "" ;;
  esac
}

detect_public_ipv4() {
  local ip=""
  if command -v curl >/dev/null 2>&1; then
    ip="$(curl -4fsSL --max-time 3 https://api.ipify.org 2>/dev/null || curl -4fsSL --max-time 3 https://ifconfig.me 2>/dev/null || true)"
  fi
  if [[ -z "$ip" ]] && command -v hostname >/dev/null 2>&1; then
    ip="$(hostname -I 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $i !~ /^(127|10|192\.168|172\.(1[6-9]|2[0-9]|3[0-1]))\./) {print $i; exit}}' || true)"
  fi
  if [[ -z "$ip" ]] && command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
  fi
  echo "${ip//[[:space:]]/}"
}

detect_public_ipv6() {
  local ip=""
  if command -v curl >/dev/null 2>&1; then
    ip="$(curl -6fsSL --max-time 3 https://api6.ipify.org 2>/dev/null || true)"
  fi
  echo "${ip//[[:space:]]/}"
}

get_cfg_domains() {
  [[ -f "$CFG_FILE" ]] || return 0
  awk '
    { sub(/#.*$/, "", $0) }
    /^[[:space:]]*domains[[:space:]]*=/ {
      line = $0
      sub(/^[^=]*=[[:space:]]*/, "", line)
      buf = line
      if (index(line, "]") > 0) { print buf; exit }
      in_arr = 1
      next
    }
    in_arr {
      buf = buf " " $0
      if (index($0, "]") > 0) { print buf; exit }
    }
  ' "$CFG_FILE" | tr -d '[]" \t\r' | sed 's/,,*/,/g; s/^,//; s/,$//'
}

has_psk_enabled() {
  [[ -f "$CFG_FILE" ]] || return 1
  grep -Eq '^[[:space:]]*psk[[:space:]]*=[[:space:]]*"[^"]+"' "$CFG_FILE"
}

get_service_state() {
  if [[ ! -x "$INSTALL_BIN" ]]; then
    echo "not_installed"
  elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
    echo "active"
  else
    echo "stopped"
  fi
}

get_installed_version() {
  if [[ -x "$INSTALL_BIN" ]]; then
    "$INSTALL_BIN" --version 2>/dev/null | awk '{print $2}' || echo "?"
  else
    echo "-"
  fi
}

download_binary() {
  local asset
  asset="$(detect_arch_asset)"
  if [[ -z "$asset" ]]; then
    echo "${C_RED}Unsupported CPU architecture: $(uname -m)${C_RESET}" >&2
    return 1
  fi
  local base_url="https://github.com/$REPO/releases/latest/download"
  local tmp_bin tmp_sums
  tmp_bin="$(mktemp)"
  tmp_sums="$(mktemp)"

  echo "${C_GOLD}Downloading ${asset}...${C_RESET}"
  if ! curl -fsSL --progress-bar -o "$tmp_bin" "$base_url/$asset"; then
    rm -f "$tmp_bin" "$tmp_sums"
    echo "${C_RED}Download failed from $base_url/$asset${C_RESET}" >&2
    return 1
  fi

  if curl -fsSL --max-time 10 -o "$tmp_sums" "$base_url/SHA256SUMS.txt" 2>/dev/null; then
    local expected actual
    expected="$(awk -v f="$asset" '$2==f || $2=="*"f {print tolower($1); exit}' "$tmp_sums")"
    if [[ -n "$expected" ]] && command -v sha256sum >/dev/null 2>&1; then
      actual="$(sha256sum "$tmp_bin" | awk '{print tolower($1)}')"
      if [[ "$expected" != "$actual" ]]; then
        rm -f "$tmp_bin" "$tmp_sums"
        echo "${C_RED}SHA-256 verification failed! Expected $expected, got $actual${C_RESET}" >&2
        return 1
      fi
      echo "${C_GREEN}SHA-256 verified OK.${C_RESET}"
    fi
  fi

  install -m 0755 "$tmp_bin" "$INSTALL_BIN"
  rm -f "$tmp_bin" "$tmp_sums"
}

install_menu_shortcut() {
  if [[ -f "${BASH_SOURCE[0]:-}" ]] && [[ -r "${BASH_SOURCE[0]}" ]] && grep -q "ReiDns Server — Interactive TUI" "${BASH_SOURCE[0]}" 2>/dev/null; then
    install -m 0755 "${BASH_SOURCE[0]}" "$MENU_BIN"
  else
    local tmp_m
    tmp_m="$(mktemp)"
    if curl -fsSL --max-time 15 -o "$tmp_m" "$RAW_SCRIPT_URL" 2>/dev/null && grep -q "ReiDns Server — Interactive TUI" "$tmp_m"; then
      install -m 0755 "$tmp_m" "$MENU_BIN"
    fi
    rm -f "$tmp_m"
  fi
}

free_port_53() {
  if command -v ss >/dev/null 2>&1 && ss -tulnp 2>/dev/null | grep -q '127\.0\.0\.53:53'; then
    echo "${C_AMBER}Detected systemd-resolved stub on 127.0.0.53:53 — disabling stub listener...${C_RESET}"
    mkdir -p /etc/systemd/resolved.conf.d
    cat > /etc/systemd/resolved.conf.d/reidns.conf <<'EOF'
[Resolve]
DNSStubListener=no
EOF
    systemctl restart systemd-resolved || true
    if [[ -L /etc/resolv.conf ]]; then
      ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf || true
    fi
  fi

  if command -v ss >/dev/null 2>&1; then
    local busy
    busy="$(ss -tulnp 2>/dev/null | awk '$5 ~ /:53$/ && $0 !~ /reidns-server/' || true)"
    if [[ -n "$busy" ]]; then
      echo "${C_AMBER}Warning: Another process may be bound to port 53:${C_RESET}"
      echo "$busy"
    fi
  fi
}

configure_firewall() {
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    echo "${C_GOLD}Opening 53/udp and 53/tcp in UFW...${C_RESET}"
    ufw allow 53/udp >/dev/null 2>&1 || true
    ufw allow 53/tcp >/dev/null 2>&1 || true
  elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
    echo "${C_GOLD}Opening 53/udp and 53/tcp in firewalld...${C_RESET}"
    firewall-cmd --permanent --add-service=dns >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

write_systemd_unit() {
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
  systemctl enable --now "$SERVICE_NAME"
}

print_qr_if_available() {
  local uri="$1"
  if command -v qrencode >/dev/null 2>&1; then
    echo ""
    echo "${C_GOLD}QR Code (scan or screenshot into ReiDns app):${C_RESET}"
    qrencode -t ansiutf8 "$uri" || true
  fi
}

print_client_details() {
  if [[ ! -x "$INSTALL_BIN" || ! -f "$CFG_FILE" ]]; then
    echo "${C_RED}ReiDns server is not installed yet.${C_RESET}"
    return 1
  fi
  local doms ip4 uri psk_state
  doms="$(get_cfg_domains)"
  ip4="$(awk -F'=' '/^[[:space:]]*public_ipv4[[:space:]]*=/{gsub(/[ "'\''\r]/,"",$2); print $2; exit}' "$CFG_FILE")"
  [[ -z "$ip4" ]] && ip4="$(detect_public_ipv4)"
  [[ -z "$ip4" ]] && ip4="<SERVER_IPV4>"
  if has_psk_enabled; then
    psk_state="${C_GREEN}ENABLED (256-bit PQ-PSK)${C_RESET}"
  else
    psk_state="${C_DIM}OFF (standard v2 ratchet)${C_RESET}"
  fi
  uri="$("$INSTALL_BIN" print-uri --config "$CFG_FILE")"

  echo ""
  echo "${C_GOLD}─────────────────── DNS RECORDS ───────────────────${C_RESET}"
  IFS=',' read -ra arr <<< "$doms"
  for d in "${arr[@]}"; do
    d="${d// /}"
    [[ -z "$d" ]] && continue
    printf "  ${C_CREAM}A${C_RESET}   ns1.%s  ->  ${C_GREEN}%s${C_RESET}\n" "$d" "$ip4"
    printf "  ${C_CREAM}NS${C_RESET}  %s      ->  ${C_GREEN}ns1.%s${C_RESET}\n" "$d" "$d"
  done
  echo ""
  echo "  ${C_DIM}Crypto:${C_RESET} Ed25519 + X25519 + BLAKE3 Ratchet · PQ-PSK: $psk_state"
  echo ""
  echo "${C_GOLD}─────────────────── CLIENT URI ────────────────────${C_RESET}"
  echo "${C_CYAN}${uri}${C_RESET}"
  echo "${C_GOLD}───────────────────────────────────────────────────${C_RESET}"
  print_qr_if_available "$uri"
}

perform_install() {
  local dom="$1" ip4="$2" ip6="$3" use_psk="$4"
  download_binary
  free_port_53
  configure_firewall
  mkdir -p "$CFG_DIR"

  local init_args=(init --domain "$dom" --config "$CFG_FILE" --key "$KEY_FILE")
  [[ -n "$ip4" ]] && init_args+=(--ipv4 "$ip4")
  [[ -n "$ip6" ]] && init_args+=(--ipv6 "$ip6")
  [[ "$use_psk" -eq 1 ]] && init_args+=(--psk)
  "$INSTALL_BIN" "${init_args[@]}" >/dev/null

  write_systemd_unit
  install_menu_shortcut
  sleep 0.5
  echo ""
  echo "${C_GREEN}${C_BOLD}✔ ReiDns server is installed and running!${C_RESET}"
  echo "${C_DIM}Tip: Run 'sudo reidns' anytime to open this management menu.${C_RESET}"
  print_client_details
}

tui_install_wizard() {
  clear_screen
  echo "${C_GOLD}${C_BOLD}╔══════════════════════════════════════════════════╗${C_RESET}"
  echo "${C_GOLD}${C_BOLD}║         ReiDns Server — Quick Setup Wizard       ║${C_RESET}"
  echo "${C_GOLD}${C_BOLD}╚══════════════════════════════════════════════════╝${C_RESET}"
  echo ""

  local existing_dom def_ip4 def_ip6 dom ip4 ip6 psk_ans use_psk=1
  existing_dom="$(get_cfg_domains)"
  def_ip4="$(detect_public_ipv4)"
  def_ip6="$(detect_public_ipv6)"

  while true; do
    if [[ -n "$existing_dom" ]]; then
      tty_read "${C_CREAM}Delegated domain(s) [${existing_dom}]: ${C_RESET}" dom
      dom="${dom:-$existing_dom}"
    else
      tty_read "${C_CREAM}Delegated domain(s) (e.g. t.example.com): ${C_RESET}" dom
    fi
    dom="${dom// /}"
    if [[ -n "$dom" && "$dom" == *.* ]]; then
      break
    fi
    echo "${C_RED}Please enter a valid domain name (e.g. t.example.com).${C_RESET}"
  done

  tty_read "${C_CREAM}Server public IPv4 [${def_ip4:-auto}]: ${C_RESET}" ip4
  ip4="${ip4:-$def_ip4}"

  if [[ -n "$def_ip6" ]]; then
    tty_read "${C_CREAM}Server public IPv6 (optional, Enter=skip) [${def_ip6}]: ${C_RESET}" ip6
  else
    tty_read "${C_CREAM}Server public IPv6 (optional, Enter=skip): ${C_RESET}" ip6
  fi

  tty_read "${C_CREAM}Enable 256-bit Post-Quantum PSK anti-probe? [Y/n]: ${C_RESET}" psk_ans
  case "${psk_ans,,}" in
    n|no) use_psk=0 ;;
    *) use_psk=1 ;;
  esac

  echo ""
  echo "${C_GOLD}Summary:${C_RESET}"
  echo "  Domain(s) : ${C_CREAM}${dom}${C_RESET}"
  echo "  IPv4      : ${C_CREAM}${ip4:-none}${C_RESET}"
  [[ -n "$ip6" ]] && echo "  IPv6      : ${C_CREAM}${ip6}${C_RESET}"
  echo "  PQ-PSK    : $( [[ $use_psk -eq 1 ]] && echo "${C_GREEN}ENABLED${C_RESET}" || echo "${C_DIM}DISABLED${C_RESET}" )"
  echo ""

  local confirm=""
  tty_read "${C_BOLD}Proceed with installation? [Y/n]: ${C_RESET}" confirm
  case "${confirm,,}" in
    n|no) echo "${C_DIM}Cancelled.${C_RESET}"; pause_tty; return 0 ;;
  esac

  echo ""
  perform_install "$dom" "$ip4" "$ip6" "$use_psk"
  pause_tty
}

tui_health_check() {
  clear_screen
  echo "${C_GOLD}${C_BOLD}=== ReiDns Server Health & DNS Delegation ===${C_RESET}"
  echo ""
  local state
  state="$(get_service_state)"
  echo "  Service state : $( [[ "$state" == "active" ]] && echo "${C_GREEN}ACTIVE${C_RESET}" || echo "${C_RED}${state^^}${C_RESET}" )"
  echo "  Binary version: $(get_installed_version)"

  if command -v ss >/dev/null 2>&1; then
    echo ""
    echo "${C_GOLD}Port 53 Listeners:${C_RESET}"
    ss -tulnp 2>/dev/null | grep -E ':53\b' || echo "  ${C_RED}Nothing listening on port 53!${C_RESET}"
  fi

  local doms
  doms="$(get_cfg_domains)"
  if [[ -n "$doms" ]]; then
    echo ""
    echo "${C_GOLD}DNS Delegation Check:${C_RESET}"
    IFS=',' read -ra arr <<< "$doms"
    for d in "${arr[@]}"; do
      d="${d// /}"
      [[ -z "$d" ]] && continue
      if command -v dig >/dev/null 2>&1; then
        local a_res ns_res
        a_res="$(dig +short +time=3 A "ns1.$d" @1.1.1.1 2>/dev/null | tr '\n' ' ')"
        ns_res="$(dig +short +time=3 NS "$d" @1.1.1.1 2>/dev/null | tr '\n' ' ')"
        echo "  A  ns1.$d -> ${a_res:-${C_RED}(not resolved yet)${C_RESET}}"
        echo "  NS $d     -> ${ns_res:-${C_RED}(not resolved yet)${C_RESET}}"
      elif command -v getent >/dev/null 2>&1; then
        local a_res
        a_res="$(getent ahostsv4 "ns1.$d" 2>/dev/null | awk '{print $1; exit}' || true)"
        echo "  A  ns1.$d -> ${a_res:-${C_RED}(not resolved yet)${C_RESET}}"
      else
        echo "  ${C_DIM}(install dnsutils / bind-tools for dig delegation checks)${C_RESET}"
        break
      fi
    done
  fi
  pause_tty
}

tui_service_control() {
  clear_screen
  echo "${C_GOLD}${C_BOLD}=== Service Control ($SERVICE_NAME) ===${C_RESET}"
  echo ""
  echo "  ${C_GOLD}[1]${C_RESET} Start service"
  echo "  ${C_GOLD}[2]${C_RESET} Stop service"
  echo "  ${C_GOLD}[3]${C_RESET} Restart service"
  echo "  ${C_GOLD}[4]${C_RESET} Show systemd status"
  echo "  ${C_GOLD}[0]${C_RESET} Back"
  echo ""
  local ch=""
  tty_read "Select: " ch
  case "$ch" in
    1) systemctl start "$SERVICE_NAME" && echo "${C_GREEN}Started.${C_RESET}" ;;
    2) systemctl stop "$SERVICE_NAME" && echo "${C_AMBER}Stopped.${C_RESET}" ;;
    3) systemctl restart "$SERVICE_NAME" && echo "${C_GREEN}Restarted.${C_RESET}" ;;
    4) systemctl --no-pager status "$SERVICE_NAME" || true ;;
    *) return 0 ;;
  esac
  pause_tty
}

tui_manage_psk() {
  if [[ ! -f "$CFG_FILE" || ! -x "$INSTALL_BIN" ]]; then
    echo "${C_RED}Install ReiDns first.${C_RESET}"
    pause_tty
    return
  fi
  clear_screen
  echo "${C_GOLD}${C_BOLD}=== Post-Quantum Pre-Shared Key (PQ-PSK) ===${C_RESET}"
  echo ""
  echo "  Current status: $( has_psk_enabled && echo "${C_GREEN}ENABLED${C_RESET}" || echo "${C_DIM}DISABLED${C_RESET}" )"
  echo ""
  echo "  ${C_GOLD}[1]${C_RESET} Enable / Rotate new 256-bit PQ-PSK"
  echo "  ${C_GOLD}[2]${C_RESET} Disable PQ-PSK (allow v2 clients without PSK)"
  echo "  ${C_GOLD}[0]${C_RESET} Back"
  echo ""
  local ch=""
  tty_read "Select: " ch
  case "$ch" in
    1)
      local new_psk
      new_psk="$("$INSTALL_BIN" gen-psk)"
      if grep -q '^[[:space:]]*psk[[:space:]]*=' "$CFG_FILE"; then
        sed -i "s|^[[:space:]]*psk[[:space:]]*=.*|psk = \"${new_psk}\"|" "$CFG_FILE"
      else
        printf '\npsk = "%s"\n' "$new_psk" >> "$CFG_FILE"
      fi
      systemctl restart "$SERVICE_NAME" || true
      echo "${C_GREEN}New PQ-PSK applied and service restarted! Re-import your URI in the app:${C_RESET}"
      print_client_details
      ;;
    2)
      sed -i '/^[[:space:]]*psk[[:space:]]*=/d' "$CFG_FILE"
      systemctl restart "$SERVICE_NAME" || true
      echo "${C_AMBER}PQ-PSK disabled and service restarted. Updated URI:${C_RESET}"
      print_client_details
      ;;
    *) return 0 ;;
  esac
  pause_tty
}

tui_update_binary() {
  clear_screen
  echo "${C_GOLD}${C_BOLD}=== Update ReiDns Server Binary ===${C_RESET}"
  echo ""
  echo "  Current: $(get_installed_version)"
  echo ""
  download_binary
  install_menu_shortcut
  if [[ -f "$SERVICE_PATH" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl restart "$SERVICE_NAME" || true
    echo "${C_GREEN}Updated to $(get_installed_version) and restarted (config & keys preserved).${C_RESET}"
  else
    echo "${C_GREEN}Updated binary to $(get_installed_version).${C_RESET}"
  fi
  pause_tty
}

tui_edit_config() {
  if [[ ! -f "$CFG_FILE" ]]; then
    echo "${C_RED}Config not found ($CFG_FILE). Install first.${C_RESET}"
    pause_tty
    return
  fi
  local ed=""
  if command -v nano >/dev/null 2>&1; then ed="nano"
  elif command -v vi >/dev/null 2>&1; then ed="vi"
  fi
  if [[ -z "$ed" ]]; then
    echo "${C_RED}No editor (nano/vi) found.${C_RESET}"
    pause_tty
    return
  fi
  "$ed" "$CFG_FILE"
  if "$INSTALL_BIN" print-uri --config "$CFG_FILE" >/dev/null 2>&1; then
    systemctl restart "$SERVICE_NAME" || true
    echo "${C_GREEN}Config valid — service restarted!${C_RESET}"
  else
    echo "${C_RED}Config validation failed! Please check syntax in $CFG_FILE.${C_RESET}"
  fi
  pause_tty
}

perform_uninstall() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "$SERVICE_NAME" 2>/dev/null || true
    systemctl disable "$SERVICE_NAME" 2>/dev/null || true
  fi
  rm -f "$SERVICE_PATH" "$INSTALL_BIN" "$MENU_BIN"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
  fi
  echo "${C_AMBER}ReiDns binary and systemd service removed.${C_RESET}"
}

tui_uninstall() {
  clear_screen
  echo "${C_RED}${C_BOLD}=== Uninstall ReiDns Server ===${C_RESET}"
  echo ""
  local confirm="" rm_cfg=""
  tty_read "Remove ReiDns service and binary? [y/N]: " confirm
  case "${confirm,,}" in
    y|yes)
      tty_read "Also delete config and Ed25519 key in $CFG_DIR? [y/N]: " rm_cfg
      perform_uninstall
      case "${rm_cfg,,}" in
        y|yes) rm -rf "$CFG_DIR"; echo "${C_RED}Deleted $CFG_DIR.${C_RESET}" ;;
        *) echo "${C_DIM}Preserved $CFG_DIR.${C_RESET}" ;;
      esac
      echo "${C_DIM}Note: If you want systemd-resolved stub back, remove /etc/systemd/resolved.conf.d/reidns.conf and restart systemd-resolved.${C_RESET}"
      exit 0
      ;;
    *) echo "${C_DIM}Cancelled.${C_RESET}"; pause_tty ;;
  esac
}

draw_main_menu() {
  local state ver doms status_badge psk_badge
  state="$(get_service_state)"
  ver="$(get_installed_version)"
  doms="$(get_cfg_domains)"
  [[ -z "$doms" ]] && doms="-"

  case "$state" in
    active)        status_badge="${C_GREEN}● ACTIVE${C_RESET}" ;;
    stopped)       status_badge="${C_AMBER}○ STOPPED${C_RESET}" ;;
    not_installed) status_badge="${C_DIM}✗ NOT INSTALLED${C_RESET}" ;;
  esac

  if [[ -f "$CFG_FILE" ]]; then
    if has_psk_enabled; then
      psk_badge="${C_GREEN}PQ-PSK ON${C_RESET}"
    else
      psk_badge="${C_DIM}PQ-PSK OFF${C_RESET}"
    fi
  else
    psk_badge="${C_DIM}-${C_RESET}"
  fi

  clear_screen
  echo "${C_GOLD}${C_BOLD}╔══════════════════════════════════════════════════╗${C_RESET}"
  echo "${C_GOLD}${C_BOLD}║           ReiDns Server Control Panel            ║${C_RESET}"
  echo "${C_GOLD}${C_BOLD}╚══════════════════════════════════════════════════╝${C_RESET}"
  printf "  Status : %b   ${C_DIM}|${C_RESET}   Core: ${C_CREAM}%s${C_RESET}   ${C_DIM}|${C_RESET}   %b\n" "$status_badge" "$ver" "$psk_badge"
  printf "  Domain : ${C_CYAN}%s${C_RESET}\n" "$doms"
  echo "${C_GOLD}────────────────────────────────────────────────────${C_RESET}"
  echo "  ${C_GOLD}[1]${C_RESET} ${C_BOLD}Quick Install / Reconfigure${C_RESET}  ${C_DIM}(1-min wizard)${C_RESET}"
  echo "  ${C_GOLD}[2]${C_RESET} Show Client URI, DNS Records & QR"
  echo "  ${C_GOLD}[3]${C_RESET} Check DNS Delegation & Port 53 Health"
  echo "  ${C_GOLD}[4]${C_RESET} Start / Stop / Restart Service"
  echo "  ${C_GOLD}[5]${C_RESET} View Live Server Logs ${C_DIM}(Ctrl+C returns)${C_RESET}"
  echo "  ${C_GOLD}[6]${C_RESET} Manage Post-Quantum PSK ${C_DIM}(enable/rotate/off)${C_RESET}"
  echo "  ${C_GOLD}[7]${C_RESET} Update Server Binary ${C_DIM}(keeps config & keys)${C_RESET}"
  echo "  ${C_GOLD}[8]${C_RESET} Edit Config / Domains"
  echo "  ${C_RED}[9]${C_RESET} Uninstall ReiDns Server"
  echo "  ${C_DIM}[0]${C_RESET} Exit"
  echo "${C_GOLD}────────────────────────────────────────────────────${C_RESET}"
}

run_tui() {
  while true; do
    draw_main_menu
    local choice=""
    tty_read "${C_CREAM}Select an option [0-9]: ${C_RESET}" choice
    case "$choice" in
      1) tui_install_wizard ;;
      2) clear_screen; print_client_details || true; pause_tty ;;
      3) tui_health_check ;;
      4) tui_service_control ;;
      5)
        clear_screen
        echo "${C_GOLD}Streaming logs for $SERVICE_NAME (press Ctrl+C to return)...${C_RESET}"
        echo ""
        (trap 'exit 0' INT; journalctl -u "$SERVICE_NAME" -f -n 50) || true
        ;;
      6) tui_manage_psk ;;
      7) tui_update_binary ;;
      8) tui_edit_config ;;
      9) tui_uninstall ;;
      0|q|Q) echo ""; exit 0 ;;
      *) echo "${C_AMBER}Invalid choice. Enter 0-9.${C_RESET}"; sleep 1 ;;
    esac
  done
}

# ── Entry point ──────────────────────────────────────────────────────────────
require_root

if [[ "$ACTION_UNINSTALL" -eq 1 ]]; then
  perform_uninstall
  exit 0
fi

if [[ "$NON_INTERACTIVE" -eq 1 ]]; then
  if [[ -z "$DOMAIN" ]]; then
    echo "Error: --domain <t.example.com> is required in non-interactive mode." >&2
    exit 2
  fi
  [[ -z "$IPV4" ]] && IPV4="$(detect_public_ipv4)"
  perform_install "$DOMAIN" "$IPV4" "$IPV6" "$ENABLE_PSK"
  exit 0
fi

run_tui

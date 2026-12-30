use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use reidns_proto::codec::LabelEncoding;
use reidns_proto::config::ClientUri;
use reidns_proto::wire::Carrier;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// Curated global public anycast DNS resolvers for quick setup and scanning.
pub const DEFAULT_RESOLVERS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
    "94.140.15.15",
    "76.76.2.0",
    "185.228.168.9",
    "45.90.28.0",
    "194.242.2.2",
];

/// Traffic shaping profile controlling concurrency, burst aggressiveness, and idle keepalives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficProfile {
    Turbo,
    Balanced,
    Low,
}

impl TrafficProfile {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "balanced" | "normal" => Self::Balanced,
            "low" | "saver" | "lite" => Self::Low,
            _ => Self::Turbo,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Turbo => "turbo",
            Self::Balanced => "balanced",
            Self::Low => "low",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientConfig {
    /// Full `reidns://<pubkey>@<domain1,domain2>?...` URI.
    pub uri: String,
    /// Recursive resolver(s) or direct server address(es), e.g. `["1.1.1.1", "8.8.8.8:53"]`.
    pub resolvers: Vec<String>,
    /// Optional larger candidate pool (e.g. imported from a 70–5000 line `.txt` file) used for
    /// automatic live discovery and failover when active resolvers fail.
    pub candidate_resolvers: Vec<String>,
    /// Phone's current network DNS servers (discovered locally, tried first during auto-discovery).
    pub system_dns: Vec<String>,
    /// Previously verified working resolvers persisted locally for instant reconnects.
    pub cached_resolvers: Vec<String>,
    /// Starting safe DNS QNAME length (101 chars works across restrictive Iranian resolvers).
    pub safe_qname: usize,
    /// Maximum DNS QNAME length probed upward automatically (up to RFC 1035 limit 253).
    pub max_qname: usize,
    /// Conservative Iran-safe preset: locks QNAME=101, max_answer=512, stealth labels=true.
    pub iran_safe: bool,
    /// Automatically scan candidate list to find handshake-verified live resolvers on connect/failure.
    pub auto_discover: bool,
    /// Carrier override (`"auto"` or `"txt"|"null"|"svcb"|"https"|"cname"|"aaaa"|"a"`).
    /// When empty, uses the URI's carrier (or `"auto"`).
    pub carrier: String,
    /// Label encoding override (`""` uses URI encoding, or `"base36"` / `"base32"`).
    pub encoding: String,
    /// Tunnel shaping mode (`""` uses URI mode, or `"speed"` / `"stealth"`).
    pub mode: String,
    /// Traffic profile (`"turbo"` full speed, `"balanced"`, or `"low"` data/burst saver).
    pub traffic_profile: String,
    /// Target throughput reduction percentage (`10..=90`, default `35`) when `traffic_profile == "low"`.
    pub low_reduction_pct: u8,
    /// Concurrent pipelined DNS queries kept in flight while traffic is active.
    pub pipeline: usize,
    /// Idle poll interval in milliseconds when no tunnel streams are active.
    pub idle_poll_ms: u64,
    /// Enable adaptive GF(2^8) Cauchy Reed-Solomon FEC.
    pub enable_fec: bool,
    /// Enable LZ4 payload compression.
    pub enable_compression: bool,
    /// Use RFC 1035 TCP/53 framing instead of UDP/53 (when resolvers/server permit).
    pub tcp_dns: bool,
    /// Advertised EDNS0 UDP payload size (512..=4096).
    pub edns_udp_size: u16,
    /// Automatic reconnect on dropped sessions or persistent timeouts.
    pub auto_reconnect: bool,
    /// Local SOCKS5 bind address (e.g. `"127.0.0.1:10808"`; empty disables).
    pub socks_bind: String,
    /// Local HTTP CONNECT / HTTP proxy bind address (e.g. `"127.0.0.1:10809"`; empty disables).
    pub http_bind: String,
    /// Remote DNS server reached over the encrypted tunnel (TCP/53) when handling VPN DNS queries.
    pub remote_dns: String,
    /// TUN interface MTU for VPN mode.
    pub tun_mtu: usize,
    /// Immediately reply ICMP Port Unreachable to UDP/443 (QUIC) for instant HTTPS TCP fallback.
    pub block_quic: bool,
    /// Optional local IPv4 address assigned to the Android TUN interface.
    pub tun_ipv4: String,
    /// Optional local IPv6 address assigned to the Android TUN interface (empty disables IPv6).
    pub tun_ipv6: String,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            uri: String::new(),
            resolvers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            candidate_resolvers: Vec::new(),
            system_dns: Vec::new(),
            cached_resolvers: Vec::new(),
            safe_qname: 101,
            max_qname: 253,
            iran_safe: false,
            auto_discover: true,
            carrier: String::new(),
            encoding: String::new(),
            mode: String::new(),
            traffic_profile: "turbo".into(),
            low_reduction_pct: 35,
            pipeline: 256,
            idle_poll_ms: 450,
            enable_fec: true,
            enable_compression: true,
            tcp_dns: false,
            edns_udp_size: 1400,
            auto_reconnect: true,
            socks_bind: "127.0.0.1:10808".into(),
            http_bind: "127.0.0.1:10809".into(),
            remote_dns: "1.1.1.1:53".into(),
            tun_mtu: 1400,
            block_quic: true,
            tun_ipv4: "10.77.0.2".into(),
            tun_ipv6: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedProfile {
    pub uri: ClientUri,
    pub pubkey_tag: [u8; 4],
    pub system_dns: Vec<SocketAddr>,
    pub cached_resolvers: Vec<SocketAddr>,
    pub resolvers: Vec<SocketAddr>,
    pub candidate_resolvers: Vec<SocketAddr>,
    pub safe_qname: usize,
    pub max_qname: usize,
    pub iran_safe: bool,
    pub auto_discover: bool,
    pub carrier: Option<Carrier>,
    pub encoding: LabelEncoding,
    pub stealth: bool,
    pub traffic_profile: TrafficProfile,
    pub low_reduction_pct: u8,
    pub pipeline: usize,
    pub idle_poll_ms: u64,
    pub enable_fec: bool,
    pub enable_compression: bool,
    pub tcp_dns: bool,
    pub edns_udp_size: u16,
    pub auto_reconnect: bool,
    pub remote_dns: SocketAddr,
}

impl ClientConfig {
    pub fn resolve(&self) -> Result<ResolvedProfile, String> {
        let uri = ClientUri::parse(&self.uri).map_err(|e| format!("invalid URI: {e}"))?;
        let mut system_dns = Vec::new();
        for raw in &self.system_dns {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(sa) = parse_resolver_addr(trimmed) {
                if !system_dns.contains(&sa) {
                    system_dns.push(sa);
                }
            }
        }
        let mut cached_resolvers = Vec::new();
        for raw in &self.cached_resolvers {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(sa) = parse_resolver_addr(trimmed) {
                if !cached_resolvers.contains(&sa) {
                    cached_resolvers.push(sa);
                }
            }
        }
        let mut resolvers = Vec::new();
        for raw in &self.resolvers {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(sa) = parse_resolver_addr(trimmed) {
                if !resolvers.contains(&sa) {
                    resolvers.push(sa);
                }
            }
        }
        // Build deduplicated candidate list: cached first, system_dns next, resolvers, then imported pool.
        let mut candidate_resolvers = Vec::new();
        for raw in self
            .cached_resolvers
            .iter()
            .chain(self.system_dns.iter())
            .chain(self.resolvers.iter())
            .chain(self.candidate_resolvers.iter())
        {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(sa) = parse_resolver_addr(trimmed) {
                if !candidate_resolvers.contains(&sa) {
                    candidate_resolvers.push(sa);
                }
            }
        }
        if resolvers.is_empty() {
            if let Some(&first) = candidate_resolvers.first() {
                resolvers.push(first);
            } else {
                return Err("at least one resolver is required".into());
            }
        }

        let carrier_raw = self.carrier.trim().to_ascii_lowercase();
        let carrier = if carrier_raw.is_empty() {
            uri.carrier
        } else if carrier_raw == "auto" {
            None
        } else {
            Some(
                Carrier::parse(&carrier_raw)
                    .ok_or_else(|| format!("unknown carrier '{carrier_raw}'"))?,
            )
        };

        let enc_raw = self.encoding.trim().to_ascii_lowercase();
        let encoding = if enc_raw.is_empty() {
            uri.encoding
        } else {
            LabelEncoding::parse(&enc_raw)
                .ok_or_else(|| format!("unknown encoding '{enc_raw}'"))?
        };

        let mode_raw = if self.mode.trim().is_empty() {
            uri.mode.to_ascii_lowercase()
        } else {
            self.mode.trim().to_ascii_lowercase()
        };
        let stealth = self.iran_safe || mode_raw == "stealth";
        let max_qname = if self.iran_safe {
            101
        } else {
            self.max_qname.clamp(101, 253)
        };
        let safe_qname = if self.iran_safe {
            101
        } else {
            self.safe_qname.clamp(101, max_qname)
        };
        let edns_cap = if self.iran_safe {
            512
        } else {
            self.edns_udp_size.clamp(512, 4096)
        };

        let tag_full = blake3::hash(&uri.pubkey);
        let mut pubkey_tag = [0u8; 4];
        pubkey_tag.copy_from_slice(&tag_full.as_bytes()[..4]);

        let remote_dns = parse_resolver_addr(if self.remote_dns.trim().is_empty() {
            "1.1.1.1:53"
        } else {
            self.remote_dns.trim()
        })?;

        let traffic_profile = TrafficProfile::parse(&self.traffic_profile);
        let low_reduction_pct = self.low_reduction_pct.clamp(10, 90);
        let base_pipe = self.pipeline.clamp(1, 256);
        let eff_pipe = match traffic_profile {
            TrafficProfile::Turbo => base_pipe,
            TrafficProfile::Balanced => base_pipe.min(96),
            TrafficProfile::Low => {
                let keep = (100u32.saturating_sub(low_reduction_pct as u32)).max(10);
                (((base_pipe as u32) * keep) / 100).clamp(8, 64) as usize
            }
        };
        let eff_idle_poll = match traffic_profile {
            TrafficProfile::Low => self.idle_poll_ms.max(900).clamp(100, 5000),
            _ => self.idle_poll_ms.clamp(100, 5000),
        };

        Ok(ResolvedProfile {
            uri,
            pubkey_tag,
            system_dns,
            cached_resolvers,
            resolvers,
            candidate_resolvers,
            safe_qname,
            max_qname,
            iran_safe: self.iran_safe,
            auto_discover: self.auto_discover,
            carrier,
            encoding,
            stealth,
            traffic_profile,
            low_reduction_pct,
            pipeline: eff_pipe,
            idle_poll_ms: eff_idle_poll,
            enable_fec: self.enable_fec,
            enable_compression: self.enable_compression,
            tcp_dns: self.tcp_dns,
            edns_udp_size: edns_cap,
            auto_reconnect: self.auto_reconnect,
            remote_dns,
        })
    }
}

pub fn parse_resolver_addr(raw: &str) -> Result<SocketAddr, String> {
    let s = raw.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    Err(format!("invalid resolver address: '{s}'"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UriSummary {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub pubkey_b64: String,
    pub fingerprint: String,
    pub domains: Vec<String>,
    pub carrier: String,
    pub encoding: String,
    pub mode: String,
    pub has_psk: bool,
    pub psk_b64: String,
}

pub fn parse_uri_summary(raw: &str) -> UriSummary {
    match ClientUri::parse(raw) {
        Ok(u) => {
            let pk_b64 = URL_SAFE_NO_PAD.encode(u.pubkey);
            let fp_hash = blake3::hash(&u.pubkey);
            let fp_hex = fp_hash
                .as_bytes()
                .iter()
                .take(4)
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let psk_b64 = u.psk.map(|p| URL_SAFE_NO_PAD.encode(p)).unwrap_or_default();
            UriSummary {
                valid: true,
                error: None,
                pubkey_b64: pk_b64,
                fingerprint: fp_hex,
                domains: u.domains,
                carrier: u.carrier.map(Carrier::as_str).unwrap_or("auto").into(),
                encoding: u.encoding.as_str().into(),
                mode: u.mode,
                has_psk: u.psk.is_some(),
                psk_b64,
            }
        }
        Err(e) => UriSummary {
            valid: false,
            error: Some(e.to_string()),
            pubkey_b64: String::new(),
            fingerprint: String::new(),
            domains: Vec::new(),
            carrier: "auto".into(),
            encoding: "base36".into(),
            mode: "speed".into(),
            has_psk: false,
            psk_b64: String::new(),
        },
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BuildUriInput {
    pub pubkey_b64: String,
    pub domains: Vec<String>,
    #[serde(default = "default_auto")]
    pub carrier: String,
    #[serde(default = "default_b36")]
    pub encoding: String,
    #[serde(default = "default_speed")]
    pub mode: String,
    #[serde(default)]
    pub psk_b64: String,
}

fn default_auto() -> String {
    "auto".into()
}
fn default_b36() -> String {
    "base36".into()
}
fn default_speed() -> String {
    "speed".into()
}

pub fn build_uri_from_input(inp: &BuildUriInput) -> Result<String, String> {
    let pk_vec = URL_SAFE_NO_PAD
        .decode(inp.pubkey_b64.trim())
        .map_err(|_| "invalid base64url pubkey".to_string())?;
    let pubkey: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| "pubkey must decode to 32 bytes".to_string())?;
    let domains: Vec<String> = inp
        .domains
        .iter()
        .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    if domains.is_empty() {
        return Err("at least one domain is required".into());
    }
    let carrier = if inp.carrier.trim().is_empty() || inp.carrier.eq_ignore_ascii_case("auto") {
        None
    } else {
        Some(
            Carrier::parse(inp.carrier.trim())
                .ok_or_else(|| format!("unknown carrier '{}'", inp.carrier))?,
        )
    };
    let encoding = LabelEncoding::parse(inp.encoding.trim())
        .ok_or_else(|| format!("unknown encoding '{}'", inp.encoding))?;
    let mode = if inp.mode.eq_ignore_ascii_case("stealth") {
        "stealth".to_string()
    } else {
        "speed".to_string()
    };
    let psk = if inp.psk_b64.trim().is_empty() {
        None
    } else {
        let dec = URL_SAFE_NO_PAD
            .decode(inp.psk_b64.trim())
            .map_err(|_| "invalid base64url PSK".to_string())?;
        let arr: [u8; 32] = dec
            .try_into()
            .map_err(|_| "PSK must decode to 32 bytes".to_string())?;
        Some(arr)
    };
    Ok(ClientUri {
        pubkey,
        domains,
        carrier,
        encoding,
        mode,
        psk,
    }
    .to_uri())
}

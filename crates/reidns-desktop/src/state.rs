use crate::sysproxy::discover_system_dns;
use reidns::{parse_uri_summary, ClientConfig};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub const GLOBAL_PRESET_RESOLVERS: &[&str] = &[
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "94.140.14.14", "94.140.15.15", "208.67.222.222", "208.67.220.220",
    "185.228.168.9", "76.76.2.0", "64.6.64.6", "84.200.69.80",
];

pub const PRIVACY_PRESET_RESOLVERS: &[&str] = &[
    "9.9.9.9", "149.112.112.112", "94.140.14.14", "94.140.15.15",
    "194.242.2.2", "194.242.2.3", "45.90.28.0", "45.90.30.0",
    "84.200.69.80", "84.200.70.40", "185.228.168.168", "76.76.2.0",
];

pub const IRAN_PRESET_RESOLVERS: &[&str] = &[
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
    "178.22.122.100", "185.51.200.2", "10.202.10.202", "10.202.10.102",
    "78.157.42.100", "78.157.42.101", "185.55.226.26", "185.55.225.25",
    "94.140.14.14", "208.67.222.222", "4.2.2.4", "195.46.39.39",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppLanguage {
    En,
    Fa,
}

impl Default for AppLanguage {
    fn default() -> Self {
        Self::En
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopTunnelMode {
    SystemProxy,
    LocalProxy,
}

impl Default for DesktopTunnelMode {
    fn default() -> Self {
        Self::SystemProxy
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub uri: String,
    #[serde(default)]
    pub created_at_ms: u64,
}

impl ServerProfile {
    pub fn summary(&self) -> reidns::UriSummary {
        parse_uri_summary(&self.uri)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub last_updated_ms: u64,
    #[serde(default)]
    pub profile_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub language: AppLanguage,
    pub tunnel_mode: DesktopTunnelMode,
    pub socks_port: u16,
    pub http_port: u16,
    pub traffic_profile: String,
    pub iran_safe: bool,
    pub auto_discover: bool,
    pub auto_reconnect: bool,
    pub carrier_override: String,
    pub tcp_dns: bool,
    pub enable_fec: bool,
    pub enable_compression: bool,
    pub auto_check_updates: bool,
    pub remote_dns: String,
    pub pipeline: usize,
    pub edns_udp_size: u16,
    pub idle_poll_ms: u64,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: AppLanguage::En,
            tunnel_mode: DesktopTunnelMode::SystemProxy,
            socks_port: 10808,
            http_port: 10809,
            traffic_profile: "turbo".into(),
            iran_safe: false,
            auto_discover: true,
            auto_reconnect: true,
            carrier_override: "auto".into(),
            tcp_dns: false,
            enable_fec: true,
            enable_compression: true,
            auto_check_updates: true,
            remote_dns: "1.1.1.1:53".into(),
            pipeline: 256,
            edns_udp_size: 1400,
            idle_poll_ms: 450,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DesktopState {
    pub profiles: Vec<ServerProfile>,
    pub active_profile_id: Option<String>,
    pub subscriptions: Vec<Subscription>,
    pub active_resolvers: Vec<String>,
    pub candidate_resolvers: Vec<String>,
    pub candidate_source_name: String,
    pub cached_resolvers: Vec<String>,
    pub selected_carriers: Vec<String>,
    pub settings: AppSettings,
    pub dismissed_update_tag: Option<String>,
}

impl Default for DesktopState {
    fn default() -> Self {
        Self {
            profiles: Vec::new(),
            active_profile_id: None,
            subscriptions: Vec::new(),
            active_resolvers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            candidate_resolvers: GLOBAL_PRESET_RESOLVERS.iter().map(|s| (*s).to_string()).collect(),
            candidate_source_name: "Global Anycast".into(),
            cached_resolvers: Vec::new(),
            selected_carriers: vec!["txt".into(), "null".into(), "svcb".into(), "https".into()],
            settings: AppSettings::default(),
            dismissed_update_tag: None,
        }
    }
}

impl DesktopState {
    pub fn config_path() -> PathBuf {
        #[cfg(windows)]
        {
            if let Ok(appdata) = std::env::var("APPDATA") {
                return PathBuf::from(appdata).join("ReiDns").join("desktop.json");
            }
        }
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("reidns").join("desktop.json");
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".config").join("reidns").join("desktop.json");
        }
        PathBuf::from("reidns-desktop.json")
    }

    pub fn load() -> Self {
        let path = Self::config_path();
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(mut st) = serde_json::from_str::<Self>(&raw) {
                st.active_resolvers = dedup_normalized(&st.active_resolvers);
                st.candidate_resolvers = dedup_normalized(&st.candidate_resolvers);
                st.cached_resolvers = dedup_normalized(&st.cached_resolvers);
                if st.active_resolvers.is_empty() {
                    st.active_resolvers = vec!["1.1.1.1".into(), "8.8.8.8".into()];
                }
                return st;
            }
        }
        Self::default()
    }

    pub fn save(&self) {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = fs::write(&path, json);
        }
    }

    pub fn active_profile(&self) -> Option<&ServerProfile> {
        if let Some(id) = self.active_profile_id.as_deref() {
            if let Some(p) = self.profiles.iter().find(|p| p.id == id) {
                return Some(p);
            }
        }
        self.profiles.first()
    }

    pub fn remember_verified_resolver(&mut self, addr: &str) {
        let norm = normalize_resolver(addr);
        if norm.is_empty() {
            return;
        }
        self.cached_resolvers.retain(|x| normalize_resolver(x) != norm);
        self.cached_resolvers.insert(0, norm);
        self.cached_resolvers.truncate(24);
    }

    pub fn build_client_config(&self, uri: &str) -> ClientConfig {
        let carrier = if self.settings.carrier_override == "auto" {
            String::new()
        } else {
            self.settings.carrier_override.clone()
        };
        let socks_bind = if self.settings.socks_port == 0 {
            String::new()
        } else {
            format!("127.0.0.1:{}", self.settings.socks_port)
        };
        let http_bind = if self.settings.http_port == 0 {
            String::new()
        } else {
            format!("127.0.0.1:{}", self.settings.http_port)
        };
        ClientConfig {
            uri: uri.to_string(),
            resolvers: self.active_resolvers.clone(),
            candidate_resolvers: self.candidate_resolvers.clone(),
            system_dns: discover_system_dns(),
            cached_resolvers: self.cached_resolvers.clone(),
            iran_safe: self.settings.iran_safe,
            auto_discover: self.settings.auto_discover,
            auto_reconnect: self.settings.auto_reconnect,
            carrier,
            traffic_profile: self.settings.traffic_profile.clone(),
            pipeline: self.settings.pipeline,
            idle_poll_ms: self.settings.idle_poll_ms,
            enable_fec: self.settings.enable_fec,
            enable_compression: self.settings.enable_compression,
            tcp_dns: self.settings.tcp_dns,
            edns_udp_size: self.settings.edns_udp_size,
            socks_bind,
            http_bind,
            remote_dns: self.settings.remote_dns.clone(),
            ..ClientConfig::default()
        }
    }
}

pub fn normalize_resolver(raw: &str) -> String {
    let t = raw.trim();
    if let Some(stripped) = t.strip_suffix(":53") {
        if !stripped.contains(':') {
            return stripped.to_string();
        }
    }
    t.to_string()
}

pub fn dedup_normalized(list: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in list {
        let n = normalize_resolver(item);
        if !n.is_empty() && !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn new_id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{seq}", now_ms())
}

pub fn parse_ip_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let cleaned = line.split('#').next().unwrap_or("").trim();
        for tok in cleaned.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
            let t = normalize_resolver(tok);
            if !t.is_empty() && reidns::parse_resolver_addr(&t).is_ok() && !out.contains(&t) {
                out.push(t);
            }
        }
    }
    out
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_rate(bps: u64) -> String {
    let bytes_per_sec = bps as f64 / 8.0;
    if bytes_per_sec >= 1024.0 * 1024.0 {
        format!("{:.2} MB/s", bytes_per_sec / (1024.0 * 1024.0))
    } else if bytes_per_sec >= 1024.0 {
        format!("{:.1} KB/s", bytes_per_sec / 1024.0)
    } else {
        format!("{:.0} B/s", bytes_per_sec)
    }
}

pub fn format_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

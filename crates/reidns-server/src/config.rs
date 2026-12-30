use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::SigningKey;
use reidns_proto::codec::LabelEncoding;
use reidns_proto::config::ClientUri;
use reidns_proto::crypto::generate_server_identity;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub listen: Vec<String>,
    pub enable_tcp: bool,
    pub workers: usize,
    pub domains: Vec<String>,
    pub identity_key_file: String,
    pub public_ipv4: Option<Ipv4Addr>,
    pub public_ipv6: Option<Ipv6Addr>,
    pub encoding: String,
    pub max_udp_payload: u16,
    pub max_sessions: usize,
    pub max_streams_per_session: usize,
    pub session_idle_secs: u64,
    pub poll_hold_ms: u64,
    pub connect_timeout_ms: u64,
    pub allow_private_targets: bool,
    pub enable_compression: bool,
    pub enable_fec: bool,
    pub stats_interval_secs: u64,
    /// Optional 256-bit Pre-Shared Key (base64url, 32 bytes) for post-quantum confidentiality
    /// and constant-time Hello authentication against active scanners.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: vec!["0.0.0.0:53".to_string()],
            enable_tcp: true,
            workers: 0,
            domains: vec!["t.example.com".to_string()],
            identity_key_file: "/etc/reidns/server.key".to_string(),
            public_ipv4: None,
            public_ipv6: None,
            encoding: "base36".to_string(),
            max_udp_payload: 1400,
            max_sessions: 2048,
            max_streams_per_session: 256,
            session_idle_secs: 120,
            poll_hold_ms: 200,
            connect_timeout_ms: 8000,
            allow_private_targets: false,
            enable_compression: true,
            enable_fec: true,
            stats_interval_secs: 30,
            psk: None,
        }
    }
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let mut cfg: Self = toml::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))?;
        cfg.domains = cfg
            .domains
            .into_iter()
            .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        if cfg.domains.is_empty() {
            return Err("config must contain at least one domain".into());
        }
        cfg.max_udp_payload = cfg.max_udp_payload.clamp(512, 4096);
        if cfg.max_sessions == 0 {
            cfg.max_sessions = 2048;
        }
        if cfg.max_streams_per_session == 0 {
            cfg.max_streams_per_session = 256;
        }
        let _ = cfg.psk_bytes()?;
        Ok(cfg)
    }

    pub fn psk_bytes(&self) -> Result<Option<[u8; 32]>, String> {
        let Some(ref raw) = self.psk else {
            return Ok(None);
        };
        let t = raw.trim();
        if t.is_empty() {
            return Ok(None);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(t)
            .map_err(|_| "invalid base64url psk in config".to_string())?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| "psk must decode to 32 bytes".to_string())?;
        Ok(Some(arr))
    }

    pub fn label_encoding(&self) -> LabelEncoding {
        LabelEncoding::parse(&self.encoding).unwrap_or(LabelEncoding::Base36)
    }

    pub fn load_identity_key(&self) -> Result<SigningKey, String> {
        let path = Path::new(&self.identity_key_file);
        let mut raw = fs::read_to_string(path).map_err(|e| format!("read key {}: {e}", path.display()))?;
        let mut decoded = URL_SAFE_NO_PAD
            .decode(raw.trim())
            .map_err(|_| "invalid base64url identity key".to_string())?;
        raw.clear();
        let mut seed: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| "identity key must decode to 32 bytes".to_string())?;
        decoded.fill(0);
        let key = SigningKey::from_bytes(&seed);
        seed.fill(0);
        Ok(key)
    }

    pub fn client_uri(&self, pubkey: [u8; 32]) -> ClientUri {
        ClientUri {
            pubkey,
            domains: self.domains.clone(),
            carrier: None,
            encoding: self.label_encoding(),
            mode: "speed".into(),
            psk: self.psk_bytes().ok().flatten(),
        }
    }
}

pub fn write_new_identity_key(path: &Path) -> Result<SigningKey, String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
    }
    let key = generate_server_identity();
    let encoded = URL_SAFE_NO_PAD.encode(key.to_bytes());
    fs::write(path, format!("{encoded}\n")).map_err(|e| format!("write key {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

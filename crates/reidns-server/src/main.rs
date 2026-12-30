mod config;
mod server;
mod session;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use crate::config::{write_new_identity_key, ServerConfig};
use crate::server::{run_server, ServerState};
use reidns_proto::crypto::generate_psk;
use std::env;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!(
        "ReiDns Server v{VERSION} — High-speed DNS tunnel server (Rust, Crypto v2 + PQ-PSK)\n\n\
         Usage:\n\
           reidns-server init --domain <t.example.com> [--listen 0.0.0.0:53] [--config /etc/reidns/server.toml] [--key /etc/reidns/server.key] [--ipv4 <IP>] [--ipv6 <IP>] [--psk | --psk-value <b64url>]\n\
           reidns-server run [--config /etc/reidns/server.toml]\n\
           reidns-server print-uri [--config /etc/reidns/server.toml]\n\
           reidns-server gen-psk\n\
           reidns-server --version\n"
    );
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find_map(|w| (w[0] == name).then(|| w[1].clone()))
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let mut domains = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--domain" && i + 1 < args.len() {
            for d in args[i + 1].split(',') {
                let clean = d.trim().trim_matches('.').to_ascii_lowercase();
                if !clean.is_empty() {
                    domains.push(clean);
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    if domains.is_empty() {
        return Err("missing --domain <t.example.com>".into());
    }
    let cfg_path = PathBuf::from(
        flag_val(args, "--config").unwrap_or_else(|| "/etc/reidns/server.toml".into()),
    );
    let key_path = PathBuf::from(
        flag_val(args, "--key").unwrap_or_else(|| "/etc/reidns/server.key".into()),
    );
    let listen = flag_val(args, "--listen").unwrap_or_else(|| "0.0.0.0:53".into());
    let public_ipv4: Option<Ipv4Addr> = flag_val(args, "--ipv4").and_then(|s| s.parse().ok());
    let public_ipv6: Option<Ipv6Addr> = flag_val(args, "--ipv6").and_then(|s| s.parse().ok());
    let psk = if let Some(v) = flag_val(args, "--psk-value") {
        let dec = URL_SAFE_NO_PAD
            .decode(v.trim())
            .map_err(|_| "invalid base64url --psk-value".to_string())?;
        if dec.len() != 32 {
            return Err("--psk-value must decode to 32 bytes".into());
        }
        Some(v.trim().to_string())
    } else if args.iter().any(|a| a == "--psk") {
        Some(URL_SAFE_NO_PAD.encode(generate_psk()))
    } else {
        None
    };

    let key = if key_path.exists() {
        let cfg = ServerConfig {
            identity_key_file: key_path.to_string_lossy().into_owned(),
            ..ServerConfig::default()
        };
        cfg.load_identity_key()?
    } else {
        write_new_identity_key(&key_path)?
    };

    let cfg = ServerConfig {
        listen: vec![listen],
        domains,
        identity_key_file: key_path.to_string_lossy().into_owned(),
        public_ipv4,
        public_ipv6,
        psk,
        ..ServerConfig::default()
    };

    if let Some(parent) = cfg_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
    }
    let toml_out = toml::to_string_pretty(&cfg).map_err(|e| format!("encode toml: {e}"))?;
    fs::write(&cfg_path, toml_out).map_err(|e| format!("write {}: {e}", cfg_path.display()))?;

    let pubkey = key.verifying_key().to_bytes();
    println!("Config written: {}", cfg_path.display());
    println!("Key written:    {}", key_path.display());
    println!("\nDNS records required for each tunnel domain:");
    for d in &cfg.domains {
        let ip_hint = cfg
            .public_ipv4
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "<YOUR_SERVER_IPV4>".into());
        println!("  A   ns1.{d}  -> {ip_hint}");
        println!("  NS  {d}      -> ns1.{d}");
    }
    println!("\nClient URI:\n  {}\n", cfg.client_uri(pubkey).to_uri());
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" {
        print_help();
        return;
    }
    if args[1] == "--version" || args[1] == "-V" {
        println!("reidns-server {VERSION}");
        return;
    }

    let res = match args[1].as_str() {
        "init" => cmd_init(&args[2..]),
        "gen-psk" => {
            println!("{}", URL_SAFE_NO_PAD.encode(generate_psk()));
            Ok(())
        }
        "print-uri" => {
            let path = PathBuf::from(
                flag_val(&args[2..], "--config")
                    .unwrap_or_else(|| "/etc/reidns/server.toml".into()),
            );
            ServerConfig::load(&path).and_then(|cfg| {
                let key = cfg.load_identity_key()?;
                println!("{}", cfg.client_uri(key.verifying_key().to_bytes()).to_uri());
                Ok(())
            })
        }
        "run" => {
            let path = PathBuf::from(
                flag_val(&args[2..], "--config")
                    .unwrap_or_else(|| "/etc/reidns/server.toml".into()),
            );
            match ServerConfig::load(&path).and_then(|cfg| {
                let key = cfg.load_identity_key()?;
                Ok((cfg, key))
            }) {
                Ok((cfg, key)) => run_server(ServerState::new(cfg, key)).await,
                Err(e) => Err(e),
            }
        }
        other => Err(format!("unknown command: {other} (try --help)")),
    };

    if let Err(e) = res {
        eprintln!("[reidns-server] error: {e}");
        std::process::exit(1);
    }
}

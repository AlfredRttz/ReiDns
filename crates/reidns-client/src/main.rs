use reidns::config::{parse_uri_summary, ClientConfig, DEFAULT_RESOLVERS};
use reidns::logs::LogBuffer;
use reidns::probe::probe_resolvers;
use reidns::proxy::{spawn_http_proxy_server, spawn_socks5_server};
use reidns::tunnel::spawn_tunnel;
use reidns::VERSION;
use reidns_proto::wire::Carrier;
use std::env;
use std::fs;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find_map(|w| (w[0] == name).then(|| w[1].clone()))
}

fn flag_vals(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter_map(|w| (w[0] == name).then(|| w[1].clone()))
        .collect()
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn print_help() {
    println!(
        "ReiDns Client v{VERSION} — Fast encrypted DNS tunnel client (SOCKS5 + HTTP + Scanner)\n\n\
         Usage:\n\
           reidns-client run --uri <reidns://...> [--resolver <ip[:port],...>] [--resolvers-file <list.txt>]\n\
             --no-auto-discover           Disable automatic scanning of candidate list\n\
             --socks <127.0.0.1:10808>    Local SOCKS5 listen address (\"off\" disables)\n\
             --http <127.0.0.1:10809>     Local HTTP proxy listen address (\"off\" disables)\n\
             --carrier <auto|txt|null|svcb|https|cname|aaaa|a>\n\
             --enc <base36|base32>\n\
             --mode <speed|stealth>\n\
             --profile <turbo|balanced|low>\n\
             --pipeline <256>             Max concurrent DNS queries in flight (1-256)\n\
             --edns <1400>                Advertised EDNS0 UDP payload size (512-4096)\n\
             --idle-poll-ms <450>         Idle long-poll keepalive interval\n\
             --iran-safe                  Conservative mode (QNAME=101, ANS=512, stealth)\n\
             --tcp-dns                    Use RFC 1035 TCP/53 framing\n\
             --no-fec                     Disable adaptive Reed-Solomon FEC\n\
             --no-compress                Disable LZ4 compression\n\
             --stats-secs <5>             Live telemetry interval (0 disables)\n\n\
           reidns-client probe --uri <reidns://...> [--resolvers <ip1,ip2> | --file <list.txt>]\n\
             --carriers <txt,svcb,null,https,aaaa,a,cname>\n\
             --timeout-ms <1200>\n\
             --concurrency <24>\n\
             --json\n\n\
           reidns-client parse-uri --uri <reidns://...>\n\
           reidns-client --version\n"
    );
}

async fn cmd_run(args: &[String]) -> Result<(), String> {
    let uri = flag_val(args, "--uri").ok_or("missing --uri <reidns://...>")?;
    let mut resolvers: Vec<String> = flag_vals(args, "--resolver")
        .into_iter()
        .chain(flag_vals(args, "--resolvers"))
        .flat_map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
        })
        .collect();
    let candidate_resolvers: Vec<String> = if let Some(path) = flag_val(args, "--resolvers-file") {
        let raw = fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
        raw.lines()
            .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    } else {
        Vec::new()
    };
    if resolvers.is_empty() {
        if !candidate_resolvers.is_empty() {
            resolvers = candidate_resolvers.iter().take(4).cloned().collect();
        } else {
            resolvers = vec!["1.1.1.1".into(), "8.8.8.8".into()];
        }
    }

    let mut cfg = ClientConfig {
        uri,
        resolvers,
        candidate_resolvers,
        auto_discover: !has_flag(args, "--no-auto-discover"),
        carrier: flag_val(args, "--carrier").unwrap_or_default(),
        encoding: flag_val(args, "--enc").unwrap_or_default(),
        mode: flag_val(args, "--mode").unwrap_or_default(),
        traffic_profile: flag_val(args, "--profile").unwrap_or_else(|| "turbo".into()),
        pipeline: flag_val(args, "--pipeline")
            .and_then(|s| s.parse().ok())
            .unwrap_or(256),
        edns_udp_size: flag_val(args, "--edns")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1400),
        idle_poll_ms: flag_val(args, "--idle-poll-ms")
            .and_then(|s| s.parse().ok())
            .unwrap_or(450),
        iran_safe: has_flag(args, "--iran-safe"),
        enable_fec: !has_flag(args, "--no-fec"),
        enable_compression: !has_flag(args, "--no-compress"),
        tcp_dns: has_flag(args, "--tcp-dns"),
        ..ClientConfig::default()
    };
    if let Some(s) = flag_val(args, "--socks") {
        cfg.socks_bind = if s.eq_ignore_ascii_case("off") {
            String::new()
        } else {
            s
        };
    }
    if let Some(h) = flag_val(args, "--http") {
        cfg.http_bind = if h.eq_ignore_ascii_case("off") {
            String::new()
        } else {
            h
        };
    }

    let profile = cfg.resolve()?;
    let logs = Arc::new(LogBuffer::new(true));
    let handle = spawn_tunnel(profile, Arc::clone(&logs), None);
    let client = handle.client.clone();

    let socks_task = if !cfg.socks_bind.is_empty() {
        Some(spawn_socks5_server(&cfg.socks_bind, client.clone(), Arc::clone(&logs)).await?.1)
    } else {
        None
    };
    let http_task = if !cfg.http_bind.is_empty() {
        Some(spawn_http_proxy_server(&cfg.http_bind, client.clone(), Arc::clone(&logs)).await?.1)
    } else {
        None
    };

    let stats_secs: u64 = flag_val(args, "--stats-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let stats_task = if stats_secs > 0 {
        let sc = client.clone();
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(stats_secs));
            tick.tick().await;
            loop {
                tick.tick().await;
                let s = sc.snapshot();
                eprintln!(
                    "[reidns:stats] state={:?} carrier={} rtt={}ms loss={:.1}% streams={} tx={}B rx={}B rt={} fec={} resolver={} ({}/{})",
                    s.state,
                    if s.active_carrier.is_empty() { "-" } else { &s.active_carrier },
                    s.rtt_ms,
                    s.loss_pct,
                    s.active_streams,
                    s.tx_bytes,
                    s.rx_bytes,
                    s.retransmits,
                    s.fec_recovered,
                    if s.active_resolver.is_empty() { "-" } else { &s.active_resolver },
                    s.healthy_resolvers,
                    s.total_resolvers,
                );
            }
        }))
    } else {
        None
    };

    let _ = tokio::signal::ctrl_c().await;
    if let Some(t) = stats_task {
        t.abort();
    }
    if let Some(t) = socks_task {
        t.abort();
    }
    if let Some(t) = http_task {
        t.abort();
    }
    handle.shutdown().await;
    Ok(())
}

async fn cmd_probe(args: &[String]) -> Result<(), String> {
    let uri = flag_val(args, "--uri").ok_or("missing --uri <reidns://...>")?;
    let resolvers: Vec<String> = if let Some(path) = flag_val(args, "--file") {
        let raw = fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
        raw.lines()
            .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    } else if let Some(raw) = flag_val(args, "--resolvers") {
        raw.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()
    } else {
        DEFAULT_RESOLVERS.iter().map(|s| s.to_string()).collect()
    };

    let carriers: Vec<Carrier> = flag_val(args, "--carriers")
        .unwrap_or_else(|| "txt,svcb,null,https,aaaa,a,cname".into())
        .split(',')
        .filter_map(|s| Carrier::parse(s.trim()))
        .collect();
    let timeout_ms: u64 = flag_val(args, "--timeout-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1200);
    let concurrency: usize = flag_val(args, "--concurrency")
        .and_then(|s| s.parse().ok())
        .unwrap_or(24);
    let as_json = has_flag(args, "--json");

    let results = probe_resolvers(
        &uri,
        &resolvers,
        &carriers,
        Duration::from_millis(timeout_ms),
        concurrency,
        Arc::new(AtomicBool::new(false)),
    )
    .await?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&results).unwrap_or_else(|_| "[]".into()));
    } else {
        println!("ReiDns Resolver Probe ({} tested):", results.len());
        for r in &results {
            if r.reachable {
                let tag = if r.verified { "VER" } else { "PRB" };
                println!(
                    "  {tag}  {:21}  {:4}ms  best={:5}  udp={}B  q={}  carriers=[{}]  {}{}",
                    r.resolver,
                    r.best_rtt_ms,
                    r.best_carrier.as_deref().unwrap_or("-"),
                    r.max_udp_payload,
                    r.max_qname,
                    r.working_carriers.join(","),
                    if r.supports_fec { "FEC " } else { "" },
                    if r.supports_compress { "LZ4" } else { "" },
                );
            } else {
                println!(
                    "  FAIL {:21}  {}",
                    r.resolver,
                    r.error.as_deref().unwrap_or("unreachable")
                );
            }
        }
    }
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
        println!("reidns-client {VERSION}");
        return;
    }
    let res = match args[1].as_str() {
        "run" => cmd_run(&args[2..]).await,
        "probe" => cmd_probe(&args[2..]).await,
        "parse-uri" => {
            match flag_val(&args[2..], "--uri") {
                Some(u) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&parse_uri_summary(&u))
                            .unwrap_or_else(|_| "{}".into())
                    );
                    Ok(())
                }
                None => Err("missing --uri <reidns://...>".into()),
            }
        }
        other => Err(format!("unknown command: {other} (try --help)")),
    };
    if let Err(e) = res {
        eprintln!("[reidns-client] error: {e}");
        std::process::exit(1);
    }
}

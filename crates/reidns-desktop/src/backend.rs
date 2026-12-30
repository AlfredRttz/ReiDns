use crate::state::parse_ip_lines;
use reidns::probe::{probe_resolvers_ex, ProbeProgress};
use reidns::proxy::{spawn_http_proxy_server, spawn_socks5_server};
use reidns::tunnel::{spawn_tunnel, SelfTestReport};
use reidns::{
    parse_resolver_addr, ClientConfig, EngineState, LogBuffer, LogEntry, ResolverProbeResult,
    TelemetrySnapshot, TunnelClient, TunnelHandle,
};
use reidns_proto::wire::Carrier;
use serde::Deserialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

pub const REPO_URL: &str = "https://github.com/AlfredRttz/ReiDns";
const LATEST_RELEASE_API: &str = "https://api.github.com/repos/AlfredRttz/ReiDns/releases/latest";

#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub tag_name: String,
    pub version_name: String,
    pub download_url: String,
    pub html_url: String,
}

#[derive(Default, Clone)]
pub struct UpdateState {
    pub checking: bool,
    pub up_to_date: bool,
    pub available: Option<UpdateInfo>,
    pub error: Option<String>,
}

struct ActiveSession {
    handle: TunnelHandle,
    client: TunnelClient,
    socks_task: Option<JoinHandle<()>>,
    http_task: Option<JoinHandle<()>>,
    socks_addr: String,
    http_addr: String,
}

pub struct Backend {
    rt: Arc<Runtime>,
    pub logs: Arc<LogBuffer>,
    session: Arc<Mutex<Option<ActiveSession>>>,
    last_error: Arc<Mutex<Option<String>>>,
    pub probe_progress: Arc<ProbeProgress>,
    probe_cancel: Arc<AtomicBool>,
    probe_results: Arc<Mutex<Vec<ResolverProbeResult>>>,
    probe_error: Arc<Mutex<Option<String>>>,
    pub self_test: Arc<Mutex<Option<SelfTestReport>>>,
    pub testing_health: Arc<AtomicBool>,
    pub update_state: Arc<Mutex<UpdateState>>,
    pub fetched_subs: Arc<Mutex<Vec<(String, Result<Vec<String>, String>)>>>,
}

impl Backend {
    pub fn new() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("failed to build tokio runtime");
        Self {
            rt: Arc::new(rt),
            logs: Arc::new(LogBuffer::new(false)),
            session: Arc::new(Mutex::new(None)),
            last_error: Arc::new(Mutex::new(None)),
            probe_progress: Arc::new(ProbeProgress::default()),
            probe_cancel: Arc::new(AtomicBool::new(false)),
            probe_results: Arc::new(Mutex::new(Vec::new())),
            probe_error: Arc::new(Mutex::new(None)),
            self_test: Arc::new(Mutex::new(None)),
            testing_health: Arc::new(AtomicBool::new(false)),
            update_state: Arc::new(Mutex::new(UpdateState::default())),
            fetched_subs: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn is_active(&self) -> bool {
        self.session.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    pub fn active_endpoints(&self) -> (String, String) {
        self.session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| (s.socks_addr.clone(), s.http_addr.clone())))
            .unwrap_or_default()
    }

    pub fn snapshot(&self) -> Option<TelemetrySnapshot> {
        self.session.lock().ok().and_then(|g| g.as_ref().map(|s| s.client.snapshot()))
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    pub fn clear_error(&self) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = None;
        }
    }

    pub fn log_entries(&self) -> Vec<LogEntry> {
        self.logs.since(0)
    }

    pub fn connect(&self, cfg: ClientConfig) {
        self.disconnect();
        self.clear_error();
        let profile = match cfg.resolve() {
            Ok(p) => p,
            Err(e) => {
                self.logs.error("desktop", format!("config error: {e}"));
                if let Ok(mut g) = self.last_error.lock() {
                    *g = Some(e);
                }
                return;
            }
        };

        let logs = Arc::clone(&self.logs);
        let session_arc = Arc::clone(&self.session);
        let last_err = Arc::clone(&self.last_error);
        let socks_bind = cfg.socks_bind.clone();
        let http_bind = cfg.http_bind.clone();

        self.rt.spawn(async move {
            let handle = spawn_tunnel(profile, Arc::clone(&logs), None);
            let client = handle.client.clone();

            let mut socks_task = None;
            let mut socks_addr = String::new();
            if !socks_bind.trim().is_empty() {
                match spawn_socks5_server(&socks_bind, client.clone(), Arc::clone(&logs)).await {
                    Ok((addr, task)) => {
                        socks_addr = addr.to_string();
                        socks_task = Some(task);
                    }
                    Err(e) => {
                        logs.error("socks5", e.clone());
                        if let Ok(mut g) = last_err.lock() {
                            *g = Some(e);
                        }
                    }
                }
            }

            let mut http_task = None;
            let mut http_addr = String::new();
            if !http_bind.trim().is_empty() {
                match spawn_http_proxy_server(&http_bind, client.clone(), Arc::clone(&logs)).await {
                    Ok((addr, task)) => {
                        http_addr = addr.to_string();
                        http_task = Some(task);
                    }
                    Err(e) => {
                        logs.error("http", e.clone());
                        if let Ok(mut g) = last_err.lock() {
                            *g = Some(e);
                        }
                    }
                }
            }

            if let Ok(mut g) = session_arc.lock() {
                *g = Some(ActiveSession {
                    handle,
                    client,
                    socks_task,
                    http_task,
                    socks_addr,
                    http_addr,
                });
            }
        });
    }

    pub fn disconnect(&self) {
        let taken = self.session.lock().ok().and_then(|mut g| g.take());
        if let Some(s) = taken {
            if let Some(t) = s.socks_task {
                t.abort();
            }
            if let Some(t) = s.http_task {
                t.abort();
            }
            self.rt.spawn(async move {
                s.handle.shutdown().await;
            });
            self.logs.info("desktop", "disconnected");
        }
    }

    pub fn reconnect(&self, cfg: ClientConfig) {
        self.connect(cfg);
    }

    pub fn pin_resolver(&self, ip: &str) {
        if let Ok(sa) = parse_resolver_addr(ip) {
            if let Ok(g) = self.session.lock() {
                if let Some(s) = g.as_ref() {
                    s.client.pin_resolver(sa);
                    self.logs.info("desktop", format!("pinned resolver {sa}"));
                }
            }
        }
    }

    pub fn run_self_test(&self, remote_dns: &str) {
        if self.testing_health.swap(true, Ordering::SeqCst) {
            return;
        }
        let client = self.session.lock().ok().and_then(|g| g.as_ref().map(|s| s.client.clone()));
        let Some(client) = client else {
            self.testing_health.store(false, Ordering::SeqCst);
            return;
        };
        let dns_addr = parse_resolver_addr(remote_dns)
            .unwrap_or_else(|_| "1.1.1.1:53".parse().expect("valid fallback dns"));
        let report_arc = Arc::clone(&self.self_test);
        let flag = Arc::clone(&self.testing_health);
        let logs = Arc::clone(&self.logs);

        self.rt.spawn(async move {
            let report = client.self_test(dns_addr, Duration::from_secs(6)).await;
            logs.info(
                "selftest",
                format!(
                    "ping={}ms dns_ok={} http_ok={} status={}",
                    report.tunnel_ping_ms, report.dns_ok, report.http_ok, report.http_status
                ),
            );
            if let Ok(mut g) = report_arc.lock() {
                *g = Some(report);
            }
            flag.store(false, Ordering::SeqCst);
        });
    }

    pub fn start_probe(&self, uri: String, resolvers: Vec<String>, carrier_names: Vec<String>) {
        if self.probe_progress.snapshot().running {
            return;
        }
        self.probe_cancel.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.probe_error.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.probe_results.lock() {
            g.clear();
        }
        let carriers: Vec<Carrier> = carrier_names
            .iter()
            .filter_map(|c| Carrier::parse(c))
            .collect();
        let progress = Arc::clone(&self.probe_progress);
        let cancel = Arc::clone(&self.probe_cancel);
        let results_arc = Arc::clone(&self.probe_results);
        let err_arc = Arc::clone(&self.probe_error);
        let logs = Arc::clone(&self.logs);

        self.rt.spawn(async move {
            match probe_resolvers_ex(
                &uri,
                &resolvers,
                &carriers,
                Duration::from_millis(1200),
                24,
                cancel,
                None,
                Some(Arc::clone(&progress)),
                true,
            )
            .await
            {
                Ok(list) => {
                    logs.info("probe", format!("scan complete: {} results", list.len()));
                    if let Ok(mut g) = results_arc.lock() {
                        *g = list;
                    }
                }
                Err(e) => {
                    logs.error("probe", e.clone());
                    if let Ok(mut g) = err_arc.lock() {
                        *g = Some(e);
                    }
                }
            }
            progress.finish();
        });
    }

    pub fn cancel_probe(&self) {
        self.probe_cancel.store(true, Ordering::SeqCst);
    }

    pub fn probe_results(&self) -> Vec<ResolverProbeResult> {
        let done = self.probe_results.lock().map(|g| g.clone()).unwrap_or_default();
        if !done.is_empty() {
            done
        } else {
            self.probe_progress.live_results_snapshot()
        }
    }

    pub fn clear_probe_results(&self) {
        if let Ok(mut g) = self.probe_results.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.probe_error.lock() {
            *g = None;
        }
    }

    pub fn probe_error(&self) -> Option<String> {
        self.probe_error.lock().ok().and_then(|g| g.clone())
    }

    pub fn check_updates(&self) {
        if let Ok(mut g) = self.update_state.lock() {
            if g.checking {
                return;
            }
            g.checking = true;
            g.error = None;
            g.up_to_date = false;
        }
        let state_arc = Arc::clone(&self.update_state);
        std::thread::spawn(move || {
            let res = fetch_latest_release();
            if let Ok(mut g) = state_arc.lock() {
                g.checking = false;
                match res {
                    Ok(Some(info)) => {
                        g.available = Some(info);
                        g.up_to_date = false;
                    }
                    Ok(None) => {
                        g.available = None;
                        g.up_to_date = true;
                    }
                    Err(e) => {
                        g.error = Some(e);
                    }
                }
            }
        });
    }

    pub fn fetch_subscription(&self, sub_id: String, url: String) {
        let out_arc = Arc::clone(&self.fetched_subs);
        std::thread::spawn(move || {
            let res = ureq::get(&url)
                .set("User-Agent", "ReiDns-Desktop/0.1.0")
                .timeout(Duration::from_secs(12))
                .call()
                .map_err(|e| format!("fetch failed: {e}"))
                .and_then(|r| r.into_string().map_err(|e| format!("read failed: {e}")))
                .map(|body| {
                    body.lines()
                        .map(str::trim)
                        .filter(|l| l.starts_with("reidns://"))
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                });
            if let Ok(mut g) = out_arc.lock() {
                g.push((sub_id, res));
            }
        });
    }

    pub fn drain_fetched_subs(&self) -> Vec<(String, Result<Vec<String>, String>)> {
        self.fetched_subs
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    pub fn engine_state_label(&self, snap: &Option<TelemetrySnapshot>) -> EngineState {
        if let Some(s) = snap {
            s.state
        } else if self.last_error().is_some() {
            EngineState::Error
        } else {
            EngineState::Idle
        }
    }

    #[allow(dead_code)]
    pub fn _parse_ips_helper(s: &str) -> Vec<String> {
        parse_ip_lines(s)
    }
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

fn parse_semver(s: &str) -> Option<(u32, u32, u32)> {
    let clean = s.trim().trim_start_matches('v');
    let mut parts = clean.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty());
    let a = parts.next()?.parse().ok()?;
    let b = parts.next().unwrap_or("0").parse().ok()?;
    let c = parts.next().unwrap_or("0").parse().ok()?;
    Some((a, b, c))
}

fn fetch_latest_release() -> Result<Option<UpdateInfo>, String> {
    let rel: GhRelease = ureq::get(LATEST_RELEASE_API)
        .set("User-Agent", "ReiDns-Desktop/0.1.0")
        .set("Accept", "application/vnd.github+json")
        .timeout(Duration::from_secs(10))
        .call()
        .map_err(|e| format!("GitHub check failed: {e}"))?
        .into_json()
        .map_err(|e| format!("Invalid GitHub JSON: {e}"))?;

    let cur = parse_semver(reidns::VERSION).unwrap_or((0, 1, 0));
    let remote = parse_semver(&rel.tag_name).unwrap_or((0, 1, 0));
    if remote <= cur {
        return Ok(None);
    }

    let wanted = if cfg!(windows) {
        "reidns-desktop-windows-x86_64.exe"
    } else {
        "reidns-desktop-linux-x86_64"
    };
    let download_url = rel
        .assets
        .iter()
        .find(|a| a.name == wanted || a.name.contains("reidns-desktop"))
        .map(|a| a.browser_download_url.clone())
        .unwrap_or_else(|| rel.html_url.clone());

    Ok(Some(UpdateInfo {
        version_name: rel.tag_name.trim_start_matches('v').to_string(),
        tag_name: rel.tag_name,
        download_url,
        html_url: rel.html_url,
    }))
}

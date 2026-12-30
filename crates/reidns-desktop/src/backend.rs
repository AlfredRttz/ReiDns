use crate::qr::decode_qr_image;
use crate::state::{parse_ip_lines, DesktopTunnelMode};
use crate::sysproxy::SystemProxyGuard;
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
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub const REPO_URL: &str = "https://github.com/AlfredRttz/ReiDns";
const LATEST_RELEASE_API: &str = "https://api.github.com/repos/AlfredRttz/ReiDns/releases/latest";

#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub tag_name: String,
    pub version_name: String,
    pub download_url: String,
}

#[derive(Default, Clone)]
pub struct UpdateState {
    pub checking: bool,
    pub up_to_date: bool,
    pub available: Option<UpdateInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub enum DialogEvent {
    ResolversLoaded { name: String, ips: Vec<String> },
    QrDecoded(Result<String, String>),
    DiagnosticsSaved(Result<String, String>),
}

struct ActiveSession {
    handle: TunnelHandle,
    client: TunnelClient,
    socks_task: Option<JoinHandle<()>>,
    http_task: Option<JoinHandle<()>>,
    socks_addr: String,
    http_addr: String,
    sys_proxy: SystemProxyGuard,
}

impl ActiveSession {
    async fn shutdown(mut self) {
        self.sys_proxy.disable();
        if let Some(t) = self.socks_task.take() {
            t.abort();
            let _ = t.await;
        }
        if let Some(t) = self.http_task.take() {
            t.abort();
            let _ = t.await;
        }
        self.handle.shutdown().await;
    }
}

enum SessionCmd {
    Connect {
        cfg: ClientConfig,
        mode: DesktopTunnelMode,
    },
    Disconnect,
    PinResolver(String),
}

pub struct Backend {
    rt: Arc<Runtime>,
    pub logs: Arc<LogBuffer>,
    cmd_tx: mpsc::UnboundedSender<SessionCmd>,
    active_client: Arc<Mutex<Option<TunnelClient>>>,
    endpoints: Arc<Mutex<(String, String)>>,
    active_flag: Arc<AtomicBool>,
    connecting_flag: Arc<AtomicBool>,
    sys_proxy_active: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
    pub probe_progress: Arc<ProbeProgress>,
    probe_cancel: Arc<AtomicBool>,
    probe_results: Arc<Mutex<Vec<ResolverProbeResult>>>,
    probe_error: Arc<Mutex<Option<String>>>,
    pub self_test: Arc<Mutex<Option<SelfTestReport>>>,
    pub testing_health: Arc<AtomicBool>,
    pub update_state: Arc<Mutex<UpdateState>>,
    fetched_subs: Arc<Mutex<Vec<(String, Result<Vec<String>, String>)>>>,
    dialog_events: Arc<Mutex<Vec<DialogEvent>>>,
}

impl Backend {
    pub fn new() -> Self {
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .expect("failed to build tokio runtime"),
        );
        let logs = Arc::new(LogBuffer::new(false));
        let active_client = Arc::new(Mutex::new(None));
        let endpoints = Arc::new(Mutex::new((String::new(), String::new())));
        let active_flag = Arc::new(AtomicBool::new(false));
        let connecting_flag = Arc::new(AtomicBool::new(false));
        let sys_proxy_active = Arc::new(AtomicBool::new(false));
        let last_error = Arc::new(Mutex::new(None));
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SessionCmd>();

        // Dedicated serialized actor prevents EADDRINUSE races and orphan sockets on reconnect!
        {
            let logs = Arc::clone(&logs);
            let active_client = Arc::clone(&active_client);
            let endpoints = Arc::clone(&endpoints);
            let active_flag = Arc::clone(&active_flag);
            let connecting_flag = Arc::clone(&connecting_flag);
            let sys_proxy_active = Arc::clone(&sys_proxy_active);
            let last_error = Arc::clone(&last_error);

            rt.spawn(async move {
                let mut current: Option<ActiveSession> = None;

                while let Some(cmd) = cmd_rx.recv().await {
                    match cmd {
                        SessionCmd::Disconnect => {
                            connecting_flag.store(false, Ordering::SeqCst);
                            active_flag.store(false, Ordering::SeqCst);
                            sys_proxy_active.store(false, Ordering::SeqCst);
                            if let Ok(mut g) = active_client.lock() {
                                *g = None;
                            }
                            if let Ok(mut g) = endpoints.lock() {
                                *g = (String::new(), String::new());
                            }
                            if let Some(sess) = current.take() {
                                sess.shutdown().await;
                                logs.info("desktop", "disconnected cleanly");
                            }
                        }
                        SessionCmd::PinResolver(ip) => {
                            if let Ok(sa) = parse_resolver_addr(&ip) {
                                if let Some(sess) = current.as_ref() {
                                    sess.client.pin_resolver(sa);
                                    logs.info("desktop", format!("pinned resolver {sa}"));
                                }
                            }
                        }
                        SessionCmd::Connect { cfg, mode } => {
                            // Always tear down & await previous listeners cleanly BEFORE re-binding!
                            if let Some(sess) = current.take() {
                                sys_proxy_active.store(false, Ordering::SeqCst);
                                if let Ok(mut g) = active_client.lock() {
                                    *g = None;
                                }
                                sess.shutdown().await;
                            }
                            if let Ok(mut g) = last_error.lock() {
                                *g = None;
                            }
                            connecting_flag.store(true, Ordering::SeqCst);
                            active_flag.store(true, Ordering::SeqCst);

                            let profile = match cfg.resolve() {
                                Ok(p) => p,
                                Err(e) => {
                                    logs.error("desktop", format!("config error: {e}"));
                                    if let Ok(mut g) = last_error.lock() {
                                        *g = Some(e);
                                    }
                                    connecting_flag.store(false, Ordering::SeqCst);
                                    active_flag.store(false, Ordering::SeqCst);
                                    continue;
                                }
                            };

                            let handle = spawn_tunnel(profile, Arc::clone(&logs), None);
                            let client = handle.client.clone();

                            let mut socks_task = None;
                            let mut socks_addr = String::new();
                            let mut socks_port = 0u16;
                            if !cfg.socks_bind.trim().is_empty() {
                                match spawn_socks5_server(&cfg.socks_bind, client.clone(), Arc::clone(&logs)).await {
                                    Ok((addr, task)) => {
                                        socks_addr = addr.to_string();
                                        socks_port = addr.port();
                                        socks_task = Some(task);
                                    }
                                    Err(e) => {
                                        logs.error("socks5", e.clone());
                                        if let Ok(mut g) = last_error.lock() {
                                            *g = Some(e);
                                        }
                                    }
                                }
                            }

                            let mut http_task = None;
                            let mut http_addr = String::new();
                            let mut http_port = 0u16;
                            if !cfg.http_bind.trim().is_empty() {
                                match spawn_http_proxy_server(&cfg.http_bind, client.clone(), Arc::clone(&logs)).await {
                                    Ok((addr, task)) => {
                                        http_addr = addr.to_string();
                                        http_port = addr.port();
                                        http_task = Some(task);
                                    }
                                    Err(e) => {
                                        logs.error("http", e.clone());
                                        if let Ok(mut g) = last_error.lock() {
                                            *g = Some(e);
                                        }
                                    }
                                }
                            }

                            let mut sys_proxy = SystemProxyGuard::default();
                            if mode == DesktopTunnelMode::SystemProxy && (socks_port > 0 || http_port > 0) {
                                match sys_proxy.enable(socks_port, http_port) {
                                    Ok(()) => {
                                        if sys_proxy.is_active() {
                                            logs.info("sysproxy", format!("OS system proxy enabled (HTTP:{http_port}, SOCKS5:{socks_port})"));
                                        } else {
                                            logs.info("sysproxy", "desktop proxy daemon not detected; local proxy active");
                                        }
                                    }
                                    Err(e) => {
                                        logs.warn("sysproxy", e);
                                    }
                                }
                            }
                            sys_proxy_active.store(sys_proxy.is_active(), Ordering::SeqCst);

                            if let Ok(mut g) = active_client.lock() {
                                *g = Some(client.clone());
                            }
                            if let Ok(mut g) = endpoints.lock() {
                                *g = (socks_addr.clone(), http_addr.clone());
                            }
                            connecting_flag.store(false, Ordering::SeqCst);

                            current = Some(ActiveSession {
                                handle,
                                client,
                                socks_task,
                                http_task,
                                socks_addr,
                                http_addr,
                                sys_proxy,
                            });
                        }
                    }
                }

                if let Some(sess) = current.take() {
                    sess.shutdown().await;
                }
            });
        }

        Self {
            rt,
            logs,
            cmd_tx,
            active_client,
            endpoints,
            active_flag,
            connecting_flag,
            sys_proxy_active,
            last_error,
            probe_progress: Arc::new(ProbeProgress::default()),
            probe_cancel: Arc::new(AtomicBool::new(false)),
            probe_results: Arc::new(Mutex::new(Vec::new())),
            probe_error: Arc::new(Mutex::new(None)),
            self_test: Arc::new(Mutex::new(None)),
            testing_health: Arc::new(AtomicBool::new(false)),
            update_state: Arc::new(Mutex::new(UpdateState::default())),
            fetched_subs: Arc::new(Mutex::new(Vec::new())),
            dialog_events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active_flag.load(Ordering::SeqCst)
    }

    pub fn is_connecting(&self) -> bool {
        self.connecting_flag.load(Ordering::SeqCst)
    }

    pub fn is_sys_proxy_active(&self) -> bool {
        self.sys_proxy_active.load(Ordering::SeqCst)
    }

    pub fn active_endpoints(&self) -> (String, String) {
        self.endpoints.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn snapshot(&self) -> Option<TelemetrySnapshot> {
        self.active_client.lock().ok().and_then(|g| g.as_ref().map(|c| c.snapshot()))
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    pub fn log_entries(&self) -> Vec<LogEntry> {
        self.logs.since(0)
    }

    pub fn connect(&self, cfg: ClientConfig, mode: DesktopTunnelMode) {
        self.connecting_flag.store(true, Ordering::SeqCst);
        self.active_flag.store(true, Ordering::SeqCst);
        let _ = self.cmd_tx.send(SessionCmd::Connect { cfg, mode });
    }

    pub fn disconnect(&self) {
        self.connecting_flag.store(false, Ordering::SeqCst);
        self.active_flag.store(false, Ordering::SeqCst);
        let _ = self.cmd_tx.send(SessionCmd::Disconnect);
    }

    pub fn disconnect_blocking(&self) {
        self.disconnect();
        // Give the session actor brief time to cleanly restore OS proxy & drop sockets before exit
        std::thread::sleep(Duration::from_millis(250));
    }

    pub fn reconnect(&self, cfg: ClientConfig, mode: DesktopTunnelMode) {
        self.connect(cfg, mode);
    }

    pub fn pin_resolver(&self, ip: &str) {
        let _ = self.cmd_tx.send(SessionCmd::PinResolver(ip.to_string()));
    }

    pub fn run_self_test(&self, remote_dns: &str) {
        if self.testing_health.swap(true, Ordering::SeqCst) {
            return;
        }
        let client = self.active_client.lock().ok().and_then(|g| g.clone());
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
        // Reset synchronously BEFORE spawning so UI never flashes stale results!
        self.probe_progress.reset(resolvers.len(), "probing");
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
        self.probe_progress.reset(0, "idle");
        self.probe_progress.finish();
    }

    pub fn probe_error(&self) -> Option<String> {
        self.probe_error.lock().ok().and_then(|g| g.clone())
    }

    // Non-blocking async file dialogs executed inside the Tokio runtime (prevents Linux/Windows UI freezes & panics!)
    pub fn pick_resolvers_file(&self) {
        let evs = Arc::clone(&self.dialog_events);
        self.rt.spawn(async move {
            if let Some(fh) = rfd::AsyncFileDialog::new()
                .add_filter("Resolver List", &["txt", "list", "csv"])
                .pick_file()
                .await
            {
                let name = fh.file_name();
                let bytes = fh.read().await;
                let text = String::from_utf8_lossy(&bytes);
                let ips = parse_ip_lines(&text);
                if let Ok(mut g) = evs.lock() {
                    g.push(DialogEvent::ResolversLoaded { name, ips });
                }
            }
        });
    }

    pub fn pick_qr_image(&self) {
        let evs = Arc::clone(&self.dialog_events);
        self.rt.spawn(async move {
            if let Some(fh) = rfd::AsyncFileDialog::new()
                .add_filter("QR Image", &["png", "jpg", "jpeg"])
                .pick_file()
                .await
            {
                let path = fh.path().to_path_buf();
                let res = tokio::task::spawn_blocking(move || decode_qr_image(&path))
                    .await
                    .unwrap_or_else(|e| Err(format!("QR task error: {e}")));
                if let Ok(mut g) = evs.lock() {
                    g.push(DialogEvent::QrDecoded(res));
                }
            }
        });
    }

    pub fn save_diagnostics(&self, content: String) {
        let evs = Arc::clone(&self.dialog_events);
        self.rt.spawn(async move {
            if let Some(fh) = rfd::AsyncFileDialog::new()
                .set_file_name("reidns-diagnostics.txt")
                .save_file()
                .await
            {
                let path = fh.path().to_path_buf();
                let res = std::fs::write(&path, content)
                    .map(|_| path.display().to_string())
                    .map_err(|e| format!("Save failed: {e}"));
                if let Ok(mut g) = evs.lock() {
                    g.push(DialogEvent::DiagnosticsSaved(res));
                }
            }
        });
    }

    pub fn drain_dialog_events(&self) -> Vec<DialogEvent> {
        self.dialog_events
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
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

    pub fn engine_state(&self, snap: &Option<TelemetrySnapshot>) -> EngineState {
        if let Some(s) = snap {
            s.state
        } else if self.is_connecting() {
            EngineState::Probing
        } else if self.last_error().is_some() {
            EngineState::Error
        } else {
            EngineState::Idle
        }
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
    }))
}

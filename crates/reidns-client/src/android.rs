use crate::config::{build_uri_from_input, parse_uri_summary, BuildUriInput, ClientConfig};
use crate::logs::LogBuffer;
use crate::probe::{probe_resolvers_ex, ProbeProgress};
use crate::proxy::{spawn_http_proxy_server, spawn_socks5_server};
use crate::tun::{spawn_tun_loop, TunConfig, TunHandle};
use crate::tunnel::{spawn_tunnel, EngineState, ProtectSocketFn, TelemetrySnapshot, TunnelHandle};
use crate::VERSION;
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use reidns_proto::wire::Carrier;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

struct RunningEngine {
    tunnel: TunnelHandle,
    remote_dns: std::net::SocketAddr,
    socks_task: Option<JoinHandle<()>>,
    http_task: Option<JoinHandle<()>>,
    tun: Option<TunHandle>,
}

struct GlobalState {
    rt: Runtime,
    engine: Mutex<Option<RunningEngine>>,
    active_protect: Mutex<Option<ProtectSocketFn>>,
    last_logs: Arc<LogBuffer>,
    probe_cancel: Mutex<Option<Arc<AtomicBool>>>,
    probe_progress: Arc<ProbeProgress>,
}

fn state() -> &'static GlobalState {
    static STATE: OnceLock<GlobalState> = OnceLock::new();
    STATE.get_or_init(|| {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 4))
            .unwrap_or(3);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .expect("tokio runtime");
        GlobalState {
            rt,
            engine: Mutex::new(None),
            active_protect: Mutex::new(None),
            last_logs: Arc::new(LogBuffer::new(false)),
            probe_cancel: Mutex::new(None),
            probe_progress: Arc::new(ProbeProgress::default()),
        }
    })
}

fn jstr_to_string(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s)
        .map(|js| js.into())
        .unwrap_or_default()
}

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn make_protect_fn(jvm: JavaVM, vpn_ref: GlobalRef) -> ProtectSocketFn {
    Arc::new(move |fd: i32| -> bool {
        let Ok(mut env) = jvm.attach_current_thread_as_daemon() else {
            return false;
        };
        env.call_method(
            vpn_ref.as_obj(),
            "protect",
            "(I)Z",
            &[JValue::Int(fd as jint)],
        )
        .and_then(|v| v.z())
        .unwrap_or(false)
    })
}

fn stop_inner() {
    let st = state();
    if let Ok(mut p) = st.active_protect.lock() {
        *p = None;
    }
    let taken = st.engine.lock().ok().and_then(|mut g| g.take());
    if let Some(eng) = taken {
        if let Some(t) = eng.tun {
            t.stop();
        }
        if let Some(h) = eng.socks_task {
            h.abort();
        }
        if let Some(h) = eng.http_task {
            h.abort();
        }
        st.rt.block_on(eng.tunnel.shutdown());
    }
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeVersion(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| to_jstring(&mut env, VERSION)))
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeStart(
    mut env: JNIEnv,
    _cls: JClass,
    config_json: JString,
    tun_fd: jint,
    vpn_service: JObject,
) -> jint {
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        stop_inner();
        let raw_json = jstr_to_string(&mut env, &config_json);
        let cfg: ClientConfig =
            serde_json::from_str(&raw_json).map_err(|e| format!("bad config JSON: {e}"))?;
        let profile = cfg.resolve()?;

        let protect = if !vpn_service.is_null() {
            let jvm = env.get_java_vm().map_err(|e| format!("get_java_vm: {e}"))?;
            let gref = env
                .new_global_ref(vpn_service)
                .map_err(|e| format!("new_global_ref: {e}"))?;
            Some(make_protect_fn(jvm, gref))
        } else {
            None
        };

        let st = state();
        if let Ok(mut p) = st.active_protect.lock() {
            *p = protect.clone();
        }
        let logs = Arc::clone(&st.last_logs);
        logs.info("engine", format!("starting ReiDns client v{VERSION}"));

        let remote_dns = profile.remote_dns;
        let _guard = st.rt.enter();
        let tunnel_handle = spawn_tunnel(profile, Arc::clone(&logs), protect);
        let client = tunnel_handle.client.clone();

        let socks_task = if !cfg.socks_bind.trim().is_empty() {
            let (_addr, task) =
                st.rt
                    .block_on(spawn_socks5_server(cfg.socks_bind.trim(), client.clone(), Arc::clone(&logs)))?;
            Some(task)
        } else {
            None
        };

        let http_task = if !cfg.http_bind.trim().is_empty() {
            let (_addr, task) = st.rt.block_on(spawn_http_proxy_server(
                cfg.http_bind.trim(),
                client.clone(),
                Arc::clone(&logs),
            ))?;
            Some(task)
        } else {
            None
        };

        let tun = if tun_fd >= 0 {
            let v4: Ipv4Addr = cfg
                .tun_ipv4
                .parse()
                .unwrap_or_else(|_| Ipv4Addr::new(10, 77, 0, 2));
            let v6: Option<Ipv6Addr> = if cfg.tun_ipv6.trim().is_empty() {
                None
            } else {
                cfg.tun_ipv6.trim().parse().ok()
            };
            let tcfg = TunConfig {
                mtu: cfg.tun_mtu,
                tun_ipv4: v4,
                tun_ipv6: v6,
                remote_dns,
                block_quic: cfg.block_quic,
            };
            Some(spawn_tun_loop(
                tun_fd as i32,
                tcfg,
                client,
                st.rt.handle().clone(),
                Arc::clone(&logs),
            )?)
        } else {
            None
        };

        if let Ok(mut g) = st.engine.lock() {
            *g = Some(RunningEngine {
                tunnel: tunnel_handle,
                remote_dns,
                socks_task,
                http_task,
                tun,
            });
        }
        Ok(())
    }));

    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            state().last_logs.error("engine", format!("start failed: {e}"));
            if tun_fd >= 0 {
                unsafe {
                    libc::close(tun_fd as i32);
                }
            }
            1
        }
        Err(_) => {
            state().last_logs.error("engine", "native panic in nativeStart");
            if tun_fd >= 0 {
                unsafe {
                    libc::close(tun_fd as i32);
                }
            }
            2
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeStop(
    _env: JNIEnv,
    _cls: JClass,
) {
    let _ = catch_unwind(AssertUnwindSafe(stop_inner));
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeIsRunning(
    _env: JNIEnv,
    _cls: JClass,
) -> jboolean {
    let running = catch_unwind(AssertUnwindSafe(|| {
        state()
            .engine
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|e| !e.tunnel.client.is_stopped()))
            .unwrap_or(false)
    }))
    .unwrap_or(false);
    if running { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeGetStatusJson(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(|| {
        let snap = state()
            .engine
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|e| e.tunnel.client.snapshot()))
            .unwrap_or(TelemetrySnapshot {
                state: EngineState::Idle,
                connect_progress: 0,
                connect_stage: "idle".into(),
                transfer_verified: false,
                traffic_profile: "turbo".into(),
                server_ping_ms: 0,
                connected_since_ms: 0,
                active_resolver: String::new(),
                active_carrier: String::new(),
                active_domain: String::new(),
                healthy_resolvers: 0,
                total_resolvers: 0,
                tx_bytes: 0,
                rx_bytes: 0,
                tx_bps: 0,
                rx_bps: 0,
                rtt_ms: 0,
                rto_ms: 0,
                loss_pct: 0.0,
                queries_sent: 0,
                responses_ok: 0,
                retransmits: 0,
                fec_recovered: 0,
                active_streams: 0,
                total_streams: 0,
                reconnects: 0,
                effective_max_down: 0,
                active_pipeline: 0,
                dns_errors: 0,
                truncated_replies: 0,
                server_refused: 0,
                verified_resolvers: 0,
                candidate_count: 0,
                standby_resolvers: 0,
                transport: "UDP".into(),
                crypto_suite: String::new(),
                rekey_epochs: 0,
                ext_window: false,
                qname_cap: 101,
                pacer_ms: 0,
                timeout_streak: 0,
                pool_entries: Vec::new(),
                last_error: String::new(),
            });
        serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into())
    }))
    .unwrap_or_else(|_| "{}".into());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeGetLogsJson(
    mut env: JNIEnv,
    _cls: JClass,
    since_id: jlong,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(|| {
        let entries = state().last_logs.since(since_id.max(0) as u64);
        serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into())
    }))
    .unwrap_or_else(|_| "[]".into());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeClearLogs(
    _env: JNIEnv,
    _cls: JClass,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        state().last_logs.clear();
    }));
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeProbeResolversJson(
    mut env: JNIEnv,
    _cls: JClass,
    uri: JString,
    resolvers_csv: JString,
    carriers_csv: JString,
    timeout_ms: jint,
    concurrency: jint,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        let uri_s = jstr_to_string(&mut env, &uri);
        let res_s = jstr_to_string(&mut env, &resolvers_csv);
        let car_s = jstr_to_string(&mut env, &carriers_csv);
        let resolvers: Vec<String> = res_s
            .split(|c| c == ',' || c == '\n' || c == ' ')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let carriers: Vec<Carrier> = car_s
            .split(',')
            .filter_map(|s| Carrier::parse(s.trim()))
            .collect();

        let cancel = Arc::new(AtomicBool::new(false));
        if let Ok(mut g) = state().probe_cancel.lock() {
            *g = Some(Arc::clone(&cancel));
        }
        let active_protect = state().active_protect.lock().ok().and_then(|g| g.clone());
        let progress = Arc::clone(&state().probe_progress);

        let res = state().rt.block_on(probe_resolvers_ex(
            &uri_s,
            &resolvers,
            &carriers,
            Duration::from_millis(timeout_ms.clamp(250, 5000) as u64),
            concurrency.clamp(4, 24) as usize,
            cancel,
            active_protect,
            Some(progress),
            true,
        ));
        match res {
            Ok(list) => serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()),
            Err(e) => serde_json::json!({ "error": e }).to_string(),
        }
    }))
    .unwrap_or_else(|_| "[]".into());
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeGetProbeProgressJson(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        let snap = state().probe_progress.snapshot();
        serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into())
    }))
    .unwrap_or_else(|_| "{}".into());
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeGetProbeLiveResultsJson(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        let list = state().probe_progress.live_results_snapshot();
        serde_json::to_string(&list).unwrap_or_else(|_| "[]".into())
    }))
    .unwrap_or_else(|_| "[]".into());
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeCancelProbe(
    _env: JNIEnv,
    _cls: JClass,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Ok(g) = state().probe_cancel.lock() {
            if let Some(flag) = g.as_ref() {
                flag.store(true, Ordering::Relaxed);
            }
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeParseUriJson(
    mut env: JNIEnv,
    _cls: JClass,
    uri: JString,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        let raw = jstr_to_string(&mut env, &uri);
        serde_json::to_string(&parse_uri_summary(&raw)).unwrap_or_else(|_| "{}".into())
    }))
    .unwrap_or_else(|_| "{}".into());
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeBuildUri(
    mut env: JNIEnv,
    _cls: JClass,
    input_json: JString,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        let raw = jstr_to_string(&mut env, &input_json);
        let parsed: BuildUriInput = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => return String::new(),
        };
        build_uri_from_input(&parsed).unwrap_or_default()
    }))
    .unwrap_or_default();
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeUpdateSystemDns(
    mut env: JNIEnv,
    _cls: JClass,
    dns_csv: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let raw = jstr_to_string(&mut env, &dns_csv);
        let list: Vec<std::net::SocketAddr> = raw
            .split(|c| c == ',' || c == '\n' || c == ' ')
            .filter_map(|s| crate::config::parse_resolver_addr(s).ok())
            .collect();
        if let Ok(g) = state().engine.lock() {
            if let Some(eng) = g.as_ref() {
                eng.tunnel.client.update_system_dns(list);
            }
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativePinResolver(
    mut env: JNIEnv,
    _cls: JClass,
    addr_str: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let raw = jstr_to_string(&mut env, &addr_str);
        if let Ok(addr) = crate::config::parse_resolver_addr(&raw) {
            if let Ok(g) = state().engine.lock() {
                if let Some(eng) = g.as_ref() {
                    eng.tunnel.client.pin_resolver(addr);
                }
            }
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeOnNetworkChanged(
    _env: JNIEnv,
    _cls: JClass,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Ok(g) = state().engine.lock() {
            if let Some(eng) = g.as_ref() {
                eng.tunnel.client.request_network_reset();
            }
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_io_reidns_client_nativebridge_ReiDnsNative_nativeRunSelfTestJson(
    mut env: JNIEnv,
    _cls: JClass,
    timeout_ms: jint,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        let pair = state()
            .engine
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|e| (e.tunnel.client.clone(), e.remote_dns)));
        let Some((client, remote_dns)) = pair else {
            return serde_json::json!({
                "tunnel_ping_ms": 0,
                "dns_ok": false,
                "dns_error": "tunnel not running",
                "http_ok": false,
                "http_error": "tunnel not running"
            })
            .to_string();
        };
        let dur = Duration::from_millis(timeout_ms.clamp(2000, 15000) as u64);
        let report = state().rt.block_on(client.self_test(remote_dns, dur));
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".into())
    }))
    .unwrap_or_else(|_| "{}".into());
    to_jstring(&mut env, &out)
}

use crate::backend::{Backend, REPO_URL};
use crate::qr::build_qr_texture;
use crate::state::{
    format_bytes, format_duration, format_rate, new_id, now_ms, parse_ip_lines, AppLanguage,
    DesktopState, ServerProfile, Subscription, GLOBAL_PRESET_RESOLVERS, IRAN_PRESET_RESOLVERS,
};
use crate::strings::{strings_for, Strings};
use crate::theme::{
    bento_frame, bento_frame_fill, AMBER, AMBER_DIM, BORDER, BORDER_BRIGHT, CARD, COFFEE,
    COFFEE_DEEP, COFFEE_DIM, CORAL, CORAL_DIM, ELEVATED, ICE, TEXT_MUTED, TEXT_PRIMARY,
    TEXT_SECONDARY, VOID,
};
use egui::{
    Align, Align2, Color32, FontId, Layout, Pos2, RichText, Rounding, ScrollArea, Sense, Stroke,
    TextureHandle, Ui, Vec2,
};
use reidns::{
    build_uri_from_input, BuildUriInput, EngineState, LogLevel, TelemetrySnapshot,
};
use std::collections::VecDeque;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Tunnel,
    Profiles,
    Resolvers,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubPage {
    None,
    Settings,
    Logs,
}

const SPARKLINE_LEN: usize = 60;
const ALL_CARRIERS: &[&str] = &["txt", "null", "svcb", "https", "cname", "aaaa", "a"];

pub struct ReiDnsDesktopApp {
    state: DesktopState,
    backend: Backend,
    tab: Tab,
    sub_page: SubPage,

    // Live telemetry history
    rx_hist: VecDeque<u64>,
    tx_hist: VecDeque<u64>,
    last_sample_ms: u64,

    // Toast notification
    toast: Option<(String, u64)>,

    // Profiles tab state
    uri_input: String,
    uri_name: String,
    show_manual: bool,
    m_name: String,
    m_domain: String,
    m_pubkey: String,
    m_carrier: String,
    m_encoding: String,
    m_mode: String,
    m_psk: String,
    sub_name: String,
    sub_url: String,
    qr_modal: Option<(String, String, TextureHandle)>,

    // Resolvers tab state
    ip_input: String,
    show_update_modal: bool,

    // Settings string buffers
    socks_text: String,
    http_text: String,
    dns_text: String,
    pipe_text: String,
    edns_text: String,

    // Logs filter
    log_filter: String,
}

impl ReiDnsDesktopApp {
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        let state = DesktopState::load();
        let backend = Backend::new();
        if state.settings.auto_check_updates {
            backend.check_updates();
        }
        let socks_text = state.settings.socks_port.to_string();
        let http_text = state.settings.http_port.to_string();
        let dns_text = state.settings.remote_dns.clone();
        let pipe_text = state.settings.pipeline.to_string();
        let edns_text = state.settings.edns_udp_size.to_string();

        Self {
            state,
            backend,
            tab: Tab::Tunnel,
            sub_page: SubPage::None,
            rx_hist: VecDeque::from(vec![0; SPARKLINE_LEN]),
            tx_hist: VecDeque::from(vec![0; SPARKLINE_LEN]),
            last_sample_ms: 0,
            toast: None,
            uri_input: String::new(),
            uri_name: String::new(),
            show_manual: false,
            m_name: String::new(),
            m_domain: String::new(),
            m_pubkey: String::new(),
            m_carrier: "auto".into(),
            m_encoding: "base36".into(),
            m_mode: "speed".into(),
            m_psk: String::new(),
            sub_name: String::new(),
            sub_url: String::new(),
            qr_modal: None,
            ip_input: String::new(),
            show_update_modal: false,
            socks_text,
            http_text,
            dns_text,
            pipe_text,
            edns_text,
            log_filter: String::new(),
        }
    }

    fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), now_ms()));
    }

    fn save_state(&self) {
        self.state.save();
    }

    fn poll_background(&mut self, snap: &Option<TelemetrySnapshot>) {
        let now = now_ms();
        if now.saturating_sub(self.last_sample_ms) >= 1000 {
            self.last_sample_ms = now;
            let (rx, tx) = snap.as_ref().map(|s| (s.rx_bps, s.tx_bps)).unwrap_or((0, 0));
            if self.rx_hist.len() >= SPARKLINE_LEN {
                self.rx_hist.pop_front();
            }
            if self.tx_hist.len() >= SPARKLINE_LEN {
                self.tx_hist.pop_front();
            }
            self.rx_hist.push_back(rx);
            self.tx_hist.push_back(tx);
        }

        for (sub_id, res) in self.backend.drain_fetched_subs() {
            match res {
                Ok(uris) => {
                    let count = uris.len();
                    for u in uris {
                        if !self.state.profiles.iter().any(|p| p.uri == u) {
                            let sum = reidns::parse_uri_summary(&u);
                            let name = sum.domains.first().cloned().unwrap_or_else(|| "Server".into());
                            self.state.profiles.push(ServerProfile {
                                id: new_id("subp"),
                                name,
                                uri: u,
                                created_at_ms: now_ms(),
                            });
                        }
                    }
                    if self.state.active_profile_id.is_none() {
                        self.state.active_profile_id = self.state.profiles.first().map(|p| p.id.clone());
                    }
                    if let Some(sub) = self.state.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                        sub.last_updated_ms = now_ms();
                        sub.profile_count = count;
                    }
                    self.save_state();
                    self.show_toast(format!("Subscription synced: {count} profile(s)"));
                }
                Err(e) => self.show_toast(e),
            }
        }

        if let Some((_, ts)) = &self.toast {
            if now.saturating_sub(*ts) > 3200 {
                self.toast = None;
            }
        }
    }

    fn toggle_connect(&mut self, s: &Strings) {
        if self.backend.is_active() {
            self.backend.disconnect();
            return;
        }
        let Some(p) = self.state.active_profile().cloned() else {
            self.show_toast(s.no_profile);
            self.tab = Tab::Profiles;
            return;
        };
        let cfg = self.state.build_client_config(&p.uri);
        self.backend.connect(cfg);
    }

    fn open_qr(&mut self, ctx: &egui::Context, title: String, uri: String) {
        match build_qr_texture(ctx, "qr_modal_tex", &uri) {
            Ok(tex) => self.qr_modal = Some((title, uri, tex)),
            Err(e) => self.show_toast(e),
        }
    }
}

impl eframe::App for ReiDnsDesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let snap = self.backend.snapshot();
        self.poll_background(&snap);
        let s = strings_for(self.state.settings.language);

        let is_busy = self.backend.is_active()
            || self.backend.probe_progress.snapshot().running
            || self.backend.update_state.lock().map(|u| u.checking).unwrap_or(false)
            || self.toast.is_some();
        if is_busy {
            ctx.request_repaint_after(Duration::from_millis(250));
        }

        // Bottom Navigation Bar (exact 3 tabs matching Android MainActivity.kt)
        if self.sub_page == SubPage::None {
            egui::TopBottomPanel::bottom("nav_bar")
                .frame(
                    egui::Frame::none()
                        .fill(CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .inner_margin(egui::Margin::symmetric(10.0, 8.0)),
                )
                .show(ctx, |ui| {
                    ui.columns(3, |cols| {
                        let items = [
                            (Tab::Tunnel, s.tab_tunnel),
                            (Tab::Profiles, s.tab_profiles),
                            (Tab::Resolvers, s.tab_resolvers),
                        ];
                        for (idx, (t, lbl)) in items.iter().enumerate() {
                            let selected = self.tab == *t;
                            let fill = if selected { COFFEE_DIM } else { Color32::TRANSPARENT };
                            let fg = if selected { COFFEE } else { TEXT_MUTED };
                            cols[idx].vertical_centered(|ui| {
                                let btn = egui::Button::new(
                                    RichText::new(s.t(lbl)).color(fg).size(12.5).strong(),
                                )
                                .fill(fill)
                                .stroke(Stroke::NONE)
                                .rounding(Rounding::same(12.0))
                                .min_size(Vec2::new(ui.available_width() - 6.0, 34.0));
                                if ui.add(btn).clicked() {
                                    self.tab = *t;
                                }
                            });
                        }
                    });
                });
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(VOID).inner_margin(egui::Margin::same(14.0)))
            .show(ctx, |ui| {
                ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    match self.sub_page {
                        SubPage::Settings => self.render_settings(ui, &s),
                        SubPage::Logs => self.render_logs(ui, &s, &snap),
                        SubPage::None => match self.tab {
                            Tab::Tunnel => self.render_tunnel(ui, ctx, &s, &snap),
                            Tab::Profiles => self.render_profiles(ui, ctx, &s),
                            Tab::Resolvers => self.render_resolvers(ui, &s),
                        },
                    }
                    ui.add_space(10.0);
                });
            });

        // Toast pill
        if let Some((msg, _)) = &self.toast {
            let text = s.t(msg);
            egui::Area::new(egui::Id::new("toast_area"))
                .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, -68.0))
                .show(ctx, |ui| {
                    bento_frame_fill(ELEVATED, COFFEE).show(ui, |ui| {
                        ui.label(RichText::new(text).color(TEXT_PRIMARY).size(12.5));
                    });
                });
        }

        // QR Code Modal
        if let Some((title, uri, tex)) = self.qr_modal.clone() {
            let mut open = true;
            egui::Window::new(s.t(&title))
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .open(&mut open)
                .show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        let size = Vec2::splat(256.0);
                        ui.image((tex.id(), size));
                        ui.add_space(8.0);
                        if ui.button(s.t(s.copy)).clicked() {
                            ctx.copy_text(uri.clone());
                            self.show_toast(s.copied);
                        }
                        if ui.button(s.t(s.close)).clicked() {
                            self.qr_modal = None;
                        }
                    });
                });
            if !open {
                self.qr_modal = None;
            }
        }

        // Update Modal
        if self.show_update_modal {
            let info = self.backend.update_state.lock().ok().and_then(|u| u.available.clone());
            if let Some(info) = info {
                let mut open = true;
                egui::Window::new(format!("{} · v{}", s.t(s.update_available), info.version_name))
                    .collapsible(false)
                    .resizable(false)
                    .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.label(RichText::new(format!("ReiDns {} ({})", info.version_name, info.tag_name)).strong());
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add(
                                    egui::Button::new(RichText::new(s.t(s.open_release)).color(TEXT_PRIMARY).strong())
                                        .fill(COFFEE_DEEP),
                                )
                                .clicked()
                            {
                                let _ = webbrowser::open(&info.download_url);
                            }
                            if ui.button(s.t(s.close)).clicked() {
                                self.show_update_modal = false;
                            }
                        });
                    });
                if !open {
                    self.show_update_modal = false;
                }
            } else {
                self.show_update_modal = false;
            }
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.backend.disconnect();
        self.state.save();
    }
}

impl ReiDnsDesktopApp {
    fn render_tunnel(&mut self, ui: &mut Ui, ctx: &egui::Context, s: &Strings, snap: &Option<TelemetrySnapshot>) {
        let eng_state = self.backend.engine_state_label(snap);
        let is_connected = matches!(eng_state, EngineState::Connected);
        let is_busy = matches!(eng_state, EngineState::Probing | EngineState::Handshaking | EngineState::Reconnecting);
        let accent = match eng_state {
            EngineState::Connected => COFFEE,
            EngineState::Probing | EngineState::Handshaking | EngineState::Reconnecting => AMBER,
            EngineState::Error => CORAL,
            _ => TEXT_MUTED,
        };
        let state_text = match eng_state {
            EngineState::Connected => {
                if snap.as_ref().map(|x| x.transfer_verified).unwrap_or(false) {
                    s.online
                } else {
                    s.verifying
                }
            }
            EngineState::Probing => {
                if snap.as_ref().map(|x| x.connect_stage.as_str()) == Some("scanning") {
                    s.scanning
                } else {
                    s.probing
                }
            }
            EngineState::Handshaking => s.handshaking,
            EngineState::Reconnecting => s.reconnecting,
            EngineState::Error => s.error,
            _ => s.standby,
        };

        // Header Bar (minimal — matches Android TunnelScreen.kt, no logo beside title)
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("ReiDns")
                    .font(FontId::new(24.0, egui::FontFamily::Name("bold".into())))
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            badge(ui, &s.t(state_text), accent);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button(s.t(s.settings)).clicked() {
                    self.sub_page = SubPage::Settings;
                }
                if is_connected || is_busy {
                    if ui.button(s.t(s.reconnect)).clicked() {
                        if let Some(p) = self.state.active_profile().cloned() {
                            self.backend.reconnect(self.state.build_client_config(&p.uri));
                        }
                    }
                }
            });
        });
        ui.add_space(10.0);

        // Update Available Banner
        let avail = self.backend.update_state.lock().ok().and_then(|u| u.available.clone());
        if let Some(info) = avail {
            if self.state.dismissed_update_tag.as_deref() != Some(&info.tag_name) {
                bento_frame_fill(AMBER_DIM, AMBER).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("{} · v{}", s.t(s.update_available), info.version_name))
                                .color(AMBER)
                                .strong(),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("×").clicked() {
                                self.state.dismissed_update_tag = Some(info.tag_name.clone());
                                self.save_state();
                            }
                            if ui.small_button(s.t(s.open_release)).clicked() {
                                self.show_update_modal = true;
                            }
                        });
                    });
                });
                ui.add_space(8.0);
            }
        }

        // Hero Circular Power Button + Progress + Uptime
        bento_frame(if is_connected { COFFEE } else { BORDER }).show(ui, |ui| {
            ui.vertical_centered(|ui| {
                let time = ui.input(|i| i.time) as f32;
                let pulse = if is_connected || is_busy { (time * 3.0).sin() * 0.5 + 0.5 } else { 0.0 };
                let btn_size = 136.0;
                let (rect, resp) = ui.allocate_exact_size(Vec2::splat(btn_size), Sense::click());
                let center = rect.center();
                let painter = ui.painter();

                // Outer glow ring
                let outer_r = btn_size * 0.46 + pulse * 5.0;
                painter.circle_stroke(center, outer_r, Stroke::new(2.0_f32, accent.linear_multiply(0.35 + pulse * 0.4)));
                // Main disc
                let disc_fill = if is_connected {
                    COFFEE_DIM
                } else if is_busy {
                    AMBER_DIM
                } else if eng_state == EngineState::Error {
                    CORAL_DIM
                } else {
                    ELEVATED
                };
                painter.circle_filled(center, btn_size * 0.40, disc_fill);
                painter.circle_stroke(center, btn_size * 0.40, Stroke::new(2.0_f32, accent));

                // Minimal vector power icon
                let icon_r = 20.0;
                let segs = 28;
                let start = -std::f32::consts::FRAC_PI_2 + 0.55;
                let end = start + std::f32::consts::TAU - 1.10;
                let pts: Vec<Pos2> = (0..=segs)
                    .map(|k| {
                        let a = start + (end - start) * (k as f32 / segs as f32);
                        Pos2::new(center.x + icon_r * a.cos(), center.y + icon_r * a.sin())
                    })
                    .collect();
                painter.add(egui::Shape::line(pts, Stroke::new(3.8_f32, accent)));
                painter.line_segment(
                    [Pos2::new(center.x, center.y - icon_r - 3.0), Pos2::new(center.x, center.y - 3.0)],
                    Stroke::new(3.8_f32, accent),
                );

                if resp.clicked() {
                    self.toggle_connect(s);
                }

                ui.add_space(6.0);
                let action_lbl = if is_connected || is_busy { s.disconnect } else { s.connect };
                ui.label(RichText::new(s.t(action_lbl)).color(TEXT_PRIMARY).size(15.0).strong());

                let uptime_secs = snap
                    .as_ref()
                    .filter(|x| x.state == EngineState::Connected && x.connected_since_ms > 0)
                    .map(|x| now_ms().saturating_sub(x.connected_since_ms) / 1000)
                    .unwrap_or(0);
                ui.label(
                    RichText::new(format_duration(uptime_secs))
                        .monospace()
                        .color(TEXT_SECONDARY)
                        .size(13.0),
                );

                if is_busy {
                    let pct = snap.as_ref().map(|x| x.connect_progress as f32 / 100.0).unwrap_or(0.15);
                    ui.add_space(6.0);
                    ui.add(egui::ProgressBar::new(pct).fill(AMBER).desired_width(240.0));
                }

                if let Some(err) = self.backend.last_error().or_else(|| {
                    snap.as_ref()
                        .filter(|x| !x.last_error.is_empty() && x.state == EngineState::Error)
                        .map(|x| x.last_error.clone())
                }) {
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).color(CORAL).size(11.5));
                    if ui.small_button(s.t(s.logs)).clicked() {
                        self.sub_page = SubPage::Logs;
                    }
                }
            });
        });
        ui.add_space(8.0);

        // Active Server Profile Card
        bento_frame(BORDER).show(ui, |ui| {
            ui.horizontal(|ui| {
                section_label(ui, &s.t(s.active_server));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button(s.t(s.tab_profiles)).clicked() {
                        self.tab = Tab::Profiles;
                    }
                });
            });
            if let Some(p) = self.state.active_profile().cloned() {
                let sum = p.summary();
                ui.label(RichText::new(&p.name).color(TEXT_PRIMARY).size(15.0).strong());
                ui.label(
                    RichText::new(sum.domains.join(", "))
                        .monospace()
                        .color(TEXT_SECONDARY)
                        .size(12.0),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    badge(ui, "CRYPTO v2", COFFEE);
                    if sum.has_psk {
                        badge(ui, s.pq_psk_on, AMBER);
                    }
                    if !sum.carrier.is_empty() && sum.carrier != "auto" {
                        badge(ui, &sum.carrier.to_ascii_uppercase(), ICE);
                    }
                    if let Some(sn) = snap {
                        if !sn.active_carrier.is_empty() {
                            badge(ui, &sn.active_carrier.to_ascii_uppercase(), COFFEE);
                        }
                    }
                });
            } else {
                ui.label(RichText::new(s.t(s.no_profile)).color(TEXT_MUTED));
            }
        });
        ui.add_space(8.0);

        // Live Telemetry Metrics + Sparkline
        let (rx_bps, tx_bps, rx_tot, tx_tot, rtt, loss, fec, healthy, total_pool) = match snap {
            Some(sn) => (
                sn.rx_bps,
                sn.tx_bps,
                sn.rx_bytes,
                sn.tx_bytes,
                sn.rtt_ms,
                sn.loss_pct,
                sn.fec_recovered,
                sn.healthy_resolvers,
                sn.total_resolvers,
            ),
            None => (0, 0, 0, 0, 0, 0.0, 0, 0, self.state.active_resolvers.len()),
        };

        bento_frame(BORDER).show(ui, |ui| {
            ui.columns(2, |cols| {
                metric_cell(&mut cols[0], &s.t(s.dl_speed), &format_rate(rx_bps), COFFEE);
                metric_cell(&mut cols[1], &s.t(s.ul_speed), &format_rate(tx_bps), AMBER);
            });
            ui.add_space(6.0);
            draw_sparkline(ui, &self.rx_hist, &self.tx_hist);
            ui.add_space(6.0);
            ui.columns(4, |cols| {
                metric_cell(&mut cols[0], &s.t(s.total_rx), &format_bytes(rx_tot), TEXT_PRIMARY);
                metric_cell(&mut cols[1], &s.t(s.total_tx), &format_bytes(tx_tot), TEXT_PRIMARY);
                metric_cell(&mut cols[2], &s.t(s.rtt_label), &format!("{rtt} ms"), ICE);
                metric_cell(&mut cols[3], &s.t(s.loss_label), &format!("{loss:.1}%"), if loss > 5.0 { CORAL } else { TEXT_PRIMARY });
            });
            ui.add_space(4.0);
            ui.columns(2, |cols| {
                metric_cell(&mut cols[0], &s.t(s.fec_label), &fec.to_string(), TEXT_SECONDARY);
                metric_cell(&mut cols[1], &s.t(s.pool_label), &format!("{healthy}/{total_pool}"), COFFEE);
            });
        });
        ui.add_space(8.0);

        // Local Proxy Endpoints Card
        let (active_socks, active_http) = self.backend.active_endpoints();
        let socks_str = if !active_socks.is_empty() {
            active_socks
        } else {
            format!("127.0.0.1:{}", self.state.settings.socks_port)
        };
        let http_str = if !active_http.is_empty() {
            active_http
        } else {
            format!("127.0.0.1:{}", self.state.settings.http_port)
        };
        bento_frame(BORDER).show(ui, |ui| {
            section_label(ui, &s.t(s.local_proxies));
            ui.horizontal(|ui| {
                ui.label(RichText::new("SOCKS5").color(TEXT_MUTED).size(11.5).monospace());
                ui.label(RichText::new(&socks_str).color(TEXT_PRIMARY).monospace());
                if ui.small_button(s.t(s.copy)).clicked() {
                    ctx.copy_text(format!("socks5://{socks_str}"));
                    self.show_toast(s.copied);
                }
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("HTTP  ").color(TEXT_MUTED).size(11.5).monospace());
                ui.label(RichText::new(&http_str).color(TEXT_PRIMARY).monospace());
                if ui.small_button(s.t(s.copy)).clicked() {
                    ctx.copy_text(format!("http://{http_str}"));
                    self.show_toast(s.copied);
                }
            });
            ui.label(RichText::new(s.t(s.desktop_proxy_hint)).color(TEXT_MUTED).size(11.0));
        });
        ui.add_space(8.0);

        // Active Resolver Chips + Quick Actions
        bento_frame(BORDER).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let mut pin_ip: Option<String> = None;
                for ip in &self.state.active_resolvers {
                    let is_active = snap.as_ref().map(|x| x.active_resolver.starts_with(ip)).unwrap_or(false);
                    let fill = if is_active { COFFEE_DIM } else { ELEVATED };
                    let stroke = if is_active { COFFEE } else { BORDER };
                    if ui
                        .add(egui::Button::new(RichText::new(ip).monospace().size(11.5).color(if is_active { COFFEE } else { TEXT_SECONDARY })).fill(fill).stroke(Stroke::new(1.0_f32, stroke)))
                        .clicked()
                    {
                        pin_ip = Some(ip.clone());
                    }
                }
                if let Some(ip) = pin_ip {
                    self.backend.pin_resolver(&ip);
                    self.show_toast(format!("Pinned {ip}"));
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let testing = self.backend.testing_health.load(std::sync::atomic::Ordering::Relaxed);
                if ui.add_enabled(is_connected && !testing, egui::Button::new(s.t(s.health_check))).clicked() {
                    self.backend.run_self_test(&self.state.settings.remote_dns);
                }
                if ui.button(s.t(s.import_resolvers)).clicked() {
                    if let Some(path) = rfd::FileDialog::new().add_filter("Text", &["txt", "list"]).pick_file() {
                        if let Ok(content) = std::fs::read_to_string(&path) {
                            let ips = parse_ip_lines(&content);
                            if !ips.is_empty() {
                                let count = ips.len();
                                self.state.candidate_resolvers = ips;
                                self.save_state();
                                self.tab = Tab::Resolvers;
                                self.show_toast(format!("Loaded {count} IPs"));
                            }
                        }
                    }
                }
                if ui.button(s.t(s.logs)).clicked() {
                    self.sub_page = SubPage::Logs;
                }
            });
            if let Some(rep) = self.backend.self_test.lock().ok().and_then(|g| g.clone()) {
                ui.add_space(4.0);
                let col = if rep.dns_ok && rep.http_ok { COFFEE } else { AMBER };
                ui.label(
                    RichText::new(format!(
                        "Ping {}ms · DNS {} ({}ms) · HTTP {} ({}, {}ms)",
                        rep.tunnel_ping_ms,
                        if rep.dns_ok { "OK" } else { "FAIL" },
                        rep.dns_rtt_ms,
                        if rep.http_ok { "OK" } else { "FAIL" },
                        rep.http_status,
                        rep.http_rtt_ms
                    ))
                    .monospace()
                    .color(col)
                    .size(11.0),
                );
            }
        });
    }

    fn render_profiles(&mut self, ui: &mut Ui, ctx: &egui::Context, s: &Strings) {
        ui.label(
            RichText::new(s.t(s.profiles_title))
                .font(FontId::new(22.0, egui::FontFamily::Name("bold".into())))
                .color(TEXT_PRIMARY),
        );
        ui.add_space(8.0);

        // Import URI card
        bento_frame(BORDER).show(ui, |ui| {
            section_label(ui, &s.t(s.import_uri));
            ui.add(egui::TextEdit::singleline(&mut self.uri_name).hint_text("Profile name (optional)").desired_width(f32::INFINITY));
            ui.add(egui::TextEdit::singleline(&mut self.uri_input).hint_text("reidns://...").desired_width(f32::INFINITY));
            ui.horizontal(|ui| {
                if ui
                    .add(egui::Button::new(RichText::new(s.t(s.import_btn)).color(TEXT_PRIMARY).strong()).fill(COFFEE_DEEP))
                    .clicked()
                {
                    let uri = self.uri_input.trim().to_string();
                    let sum = reidns::parse_uri_summary(&uri);
                    if !sum.valid {
                        self.show_toast(sum.error.unwrap_or_else(|| "Invalid reidns:// URI".into()));
                    } else {
                        let name = if self.uri_name.trim().is_empty() {
                            sum.domains.first().cloned().unwrap_or_else(|| "ReiDns Server".into())
                        } else {
                            self.uri_name.trim().to_string()
                        };
                        let id = new_id("p");
                        self.state.profiles.push(ServerProfile {
                            id: id.clone(),
                            name,
                            uri,
                            created_at_ms: now_ms(),
                        });
                        self.state.active_profile_id = Some(id);
                        self.uri_input.clear();
                        self.uri_name.clear();
                        self.save_state();
                        self.show_toast("Imported!");
                    }
                }
                if ui.button(s.t(s.manual_add)).clicked() {
                    self.show_manual = !self.show_manual;
                }
            });

            if self.show_manual {
                ui.separator();
                ui.add(egui::TextEdit::singleline(&mut self.m_name).hint_text("Name").desired_width(f32::INFINITY));
                ui.add(egui::TextEdit::singleline(&mut self.m_domain).hint_text("Domain (e.g. t.example.com)").desired_width(f32::INFINITY));
                ui.add(egui::TextEdit::singleline(&mut self.m_pubkey).hint_text("Server Ed25519 PubKey (base64url)").desired_width(f32::INFINITY));
                ui.add(egui::TextEdit::singleline(&mut self.m_psk).hint_text("PQ-PSK (optional base64url)").desired_width(f32::INFINITY));
                ui.horizontal_wrapped(|ui| {
                    for &c in &["auto", "txt", "null", "svcb", "https", "cname", "aaaa", "a"] {
                        let sel = self.m_carrier == c;
                        if ui.add(egui::Button::new(c.to_ascii_uppercase()).fill(if sel { COFFEE_DIM } else { ELEVATED }).stroke(Stroke::new(1.0_f32, if sel { COFFEE } else { BORDER }))).clicked() {
                            self.m_carrier = c.to_string();
                        }
                    }
                });
                ui.horizontal(|ui| {
                    for enc in ["base36", "base32"] {
                        let sel = self.m_encoding == enc;
                        if ui.add(egui::Button::new(enc).fill(if sel { COFFEE_DIM } else { ELEVATED }).stroke(Stroke::new(1.0_f32, if sel { COFFEE } else { BORDER }))).clicked() {
                            self.m_encoding = enc.to_string();
                        }
                    }
                    for mode in ["speed", "stealth"] {
                        let sel = self.m_mode == mode;
                        if ui.add(egui::Button::new(mode).fill(if sel { COFFEE_DIM } else { ELEVATED }).stroke(Stroke::new(1.0_f32, if sel { COFFEE } else { BORDER }))).clicked() {
                            self.m_mode = mode.to_string();
                        }
                    }
                });
                if ui.button(s.t(s.save)).clicked() {
                    let inp = BuildUriInput {
                        pubkey_b64: self.m_pubkey.trim().to_string(),
                        domains: vec![self.m_domain.trim().to_string()],
                        carrier: self.m_carrier.clone(),
                        encoding: self.m_encoding.clone(),
                        mode: self.m_mode.clone(),
                        psk_b64: self.m_psk.trim().to_string(),
                    };
                    match build_uri_from_input(&inp) {
                        Ok(uri) => {
                            let id = new_id("m");
                            let name = if self.m_name.trim().is_empty() {
                                self.m_domain.trim().to_string()
                            } else {
                                self.m_name.trim().to_string()
                            };
                            self.state.profiles.push(ServerProfile { id: id.clone(), name, uri, created_at_ms: now_ms() });
                            self.state.active_profile_id = Some(id);
                            self.show_manual = false;
                            self.m_name.clear();
                            self.m_domain.clear();
                            self.m_pubkey.clear();
                            self.m_psk.clear();
                            self.save_state();
                            self.show_toast("Saved!");
                        }
                        Err(e) => self.show_toast(e),
                    }
                }
            }
        });
        ui.add_space(8.0);

        // Profile list
        let mut select_id = None;
        let mut delete_id = None;
        let mut dup_profile = None;
        let mut qr_req = None;
        let mut copy_req = None;

        for p in &self.state.profiles {
            let active = self.state.active_profile_id.as_deref() == Some(&p.id);
            let sum = p.summary();
            bento_frame_fill(if active { COFFEE_DIM } else { CARD }, if active { COFFEE } else { BORDER }).show(ui, |ui| {
                ui.horizontal(|ui| {
                    if ui.selectable_label(active, RichText::new(&p.name).strong().color(TEXT_PRIMARY)).clicked() {
                        select_id = Some(p.id.clone());
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button(s.t(s.delete)).clicked() {
                            delete_id = Some(p.id.clone());
                        }
                        if ui.small_button(s.t(s.show_qr)).clicked() {
                            qr_req = Some((p.name.clone(), p.uri.clone()));
                        }
                        if ui.small_button(s.t(s.copy)).clicked() {
                            copy_req = Some(p.uri.clone());
                        }
                        if ui.small_button(s.t(s.duplicate)).clicked() {
                            dup_profile = Some(p.clone());
                        }
                    });
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new(sum.domains.join(", ")).monospace().size(11.5).color(TEXT_SECONDARY));
                    if sum.has_psk {
                        badge(ui, s.pq_psk_on, AMBER);
                    }
                });
            });
            ui.add_space(6.0);
        }

        if let Some(id) = select_id {
            self.state.active_profile_id = Some(id);
            self.save_state();
        }
        if let Some(id) = delete_id {
            self.state.profiles.retain(|p| p.id != id);
            if self.state.active_profile_id.as_deref() == Some(&id) {
                self.state.active_profile_id = self.state.profiles.first().map(|p| p.id.clone());
            }
            self.save_state();
        }
        if let Some(mut dp) = dup_profile {
            dp.id = new_id("dup");
            dp.name = format!("{} (copy)", dp.name);
            self.state.profiles.push(dp);
            self.save_state();
        }
        if let Some(u) = copy_req {
            ctx.copy_text(u);
            self.show_toast(s.copied);
        }
        if let Some((t, u)) = qr_req {
            self.open_qr(ctx, t, u);
        }

        // Subscriptions Card
        ui.add_space(8.0);
        bento_frame(BORDER).show(ui, |ui| {
            section_label(ui, &s.t(s.subscriptions));
            ui.add(egui::TextEdit::singleline(&mut self.sub_name).hint_text("Subscription name").desired_width(f32::INFINITY));
            ui.add(egui::TextEdit::singleline(&mut self.sub_url).hint_text("https://.../sub.txt").desired_width(f32::INFINITY));
            if ui.button(s.t(s.add_sub)).clicked() {
                let url = self.sub_url.trim().to_string();
                if url.starts_with("https://") || url.starts_with("http://") {
                    let id = new_id("sub");
                    let name = if self.sub_name.trim().is_empty() { "Subscription".into() } else { self.sub_name.trim().to_string() };
                    self.state.subscriptions.push(Subscription { id: id.clone(), name, url: url.clone(), last_updated_ms: 0, profile_count: 0 });
                    self.save_state();
                    self.backend.fetch_subscription(id, url);
                    self.sub_name.clear();
                    self.sub_url.clear();
                } else {
                    self.show_toast("Enter an https:// URL");
                }
            }
            let mut del_sub = None;
            let mut ref_sub = None;
            for sub in &self.state.subscriptions {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{} ({})", sub.name, sub.profile_count)).color(TEXT_PRIMARY));
                    if ui.small_button(s.t(s.refresh)).clicked() {
                        ref_sub = Some((sub.id.clone(), sub.url.clone()));
                    }
                    if ui.small_button(s.t(s.delete)).clicked() {
                        del_sub = Some(sub.id.clone());
                    }
                });
            }
            if let Some((id, url)) = ref_sub {
                self.backend.fetch_subscription(id, url);
            }
            if let Some(id) = del_sub {
                self.state.subscriptions.retain(|x| x.id != id);
                self.save_state();
            }
        });
    }

    fn render_resolvers(&mut self, ui: &mut Ui, s: &Strings) {
        ui.label(
            RichText::new(s.t(s.resolvers_title))
                .font(FontId::new(22.0, egui::FontFamily::Name("bold".into())))
                .color(TEXT_PRIMARY),
        );
        ui.add_space(8.0);

        let prog = self.backend.probe_progress.snapshot();
        bento_frame(BORDER).show(ui, |ui| {
            // Carrier chips
            ui.horizontal_wrapped(|ui| {
                for &c in ALL_CARRIERS {
                    let sel = self.state.selected_carriers.iter().any(|x| x == c);
                    let fill = if sel { COFFEE_DIM } else { ELEVATED };
                    let stroke = if sel { COFFEE } else { BORDER };
                    if ui
                        .add(egui::Button::new(RichText::new(c.to_ascii_uppercase()).color(if sel { COFFEE } else { TEXT_SECONDARY }).size(11.5)).fill(fill).stroke(Stroke::new(1.0_f32, stroke)))
                        .clicked()
                    {
                        if sel {
                            self.state.selected_carriers.retain(|x| x != c);
                        } else {
                            self.state.selected_carriers.push(c.to_string());
                        }
                        self.save_state();
                    }
                }
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button(s.t(s.auto_preset_global)).clicked() {
                    self.state.candidate_resolvers = GLOBAL_PRESET_RESOLVERS.iter().map(|x| (*x).to_string()).collect();
                    self.save_state();
                }
                if ui.button(s.t(s.auto_preset_iran)).clicked() {
                    self.state.candidate_resolvers = IRAN_PRESET_RESOLVERS.iter().map(|x| (*x).to_string()).collect();
                    self.save_state();
                }
                if ui.button(s.t(s.import_resolvers)).clicked() {
                    if let Some(path) = rfd::FileDialog::new().add_filter("Text", &["txt", "list"]).pick_file() {
                        if let Ok(content) = std::fs::read_to_string(&path) {
                            let ips = parse_ip_lines(&content);
                            if !ips.is_empty() {
                                let n = ips.len();
                                self.state.candidate_resolvers = ips;
                                self.save_state();
                                self.show_toast(format!("Loaded {n} IPs"));
                            }
                        }
                    }
                }
                if ui.button(s.t(s.reset_defaults)).clicked() {
                    self.state.candidate_resolvers = GLOBAL_PRESET_RESOLVERS.iter().map(|x| (*x).to_string()).collect();
                    self.state.active_resolvers = vec!["1.1.1.1".into(), "8.8.8.8".into()];
                    self.save_state();
                }
            });
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.ip_input).hint_text("1.1.1.1, 8.8.8.8").desired_width(220.0));
                if ui.button(s.t(s.add_ip)).clicked() {
                    let added = parse_ip_lines(&self.ip_input);
                    for ip in added {
                        if !self.state.candidate_resolvers.contains(&ip) {
                            self.state.candidate_resolvers.push(ip);
                        }
                    }
                    self.ip_input.clear();
                    self.save_state();
                }
            });
            if ui.checkbox(&mut self.state.settings.auto_discover, s.t(s.auto_discover)).changed() {
                self.save_state();
            }
            ui.horizontal(|ui| {
                if prog.running {
                    if ui.add(egui::Button::new(s.t(s.cancel_scan)).fill(CORAL_DIM)).clicked() {
                        self.backend.cancel_probe();
                    }
                } else if ui
                    .add(egui::Button::new(RichText::new(s.t(s.start_scan)).color(TEXT_PRIMARY).strong()).fill(COFFEE_DEEP))
                    .clicked()
                {
                    if let Some(p) = self.state.active_profile().cloned() {
                        self.backend.start_probe(p.uri, self.state.candidate_resolvers.clone(), self.state.selected_carriers.clone());
                    } else {
                        self.show_toast(s.no_profile);
                    }
                }
                if ui.button(s.t(s.clear_results)).clicked() {
                    self.backend.clear_probe_results();
                }
                ui.label(RichText::new(format!("{} IPs", self.state.candidate_resolvers.len())).color(TEXT_MUTED).size(11.5));
            });

            if prog.running && prog.total > 0 {
                let frac = prog.done as f32 / prog.total as f32;
                ui.add(
                    egui::ProgressBar::new(frac)
                        .fill(COFFEE)
                        .text(format!("{}/{} · alive {} · verified {}", prog.done, prog.total, prog.alive, prog.verified)),
                );
            }
            if let Some(err) = self.backend.probe_error() {
                ui.label(RichText::new(err).color(CORAL).size(11.5));
            }
        });
        ui.add_space(8.0);

        let results = self.backend.probe_results();
        if !results.is_empty() {
            if ui
                .add(egui::Button::new(RichText::new(s.t(s.use_top_connect)).color(TEXT_PRIMARY).strong()).fill(COFFEE_DEEP).min_size(Vec2::new(ui.available_width(), 34.0)))
                .clicked()
            {
                let top: Vec<String> = results
                    .iter()
                    .filter(|r| r.verified || r.reachable)
                    .take(6)
                    .map(|r| r.resolver.clone())
                    .collect();
                if !top.is_empty() {
                    self.state.active_resolvers = top;
                    self.save_state();
                    if let Some(p) = self.state.active_profile().cloned() {
                        self.backend.connect(self.state.build_client_config(&p.uri));
                        self.tab = Tab::Tunnel;
                    }
                }
            }
            ui.add_space(6.0);
        }

        for r in results.iter().take(60) {
            let accent = if r.verified { COFFEE } else if r.reachable { AMBER } else { TEXT_MUTED };
            let active = self.state.active_resolvers.iter().any(|x| x == &r.resolver);
            bento_frame_fill(CARD, if active { COFFEE } else { BORDER }).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&r.resolver).monospace().color(TEXT_PRIMARY).strong());
                    badge(ui, &format!("{} ms", r.best_rtt_ms), accent);
                    if let Some(bc) = &r.best_carrier {
                        badge(ui, &bc.to_ascii_uppercase(), ICE);
                    }
                    if r.verified {
                        badge(ui, "OK", COFFEE);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let lbl = if active { "✓" } else { "+" };
                        if ui.small_button(lbl).clicked() {
                            if active {
                                self.state.active_resolvers.retain(|x| x != &r.resolver);
                            } else {
                                self.state.active_resolvers.push(r.resolver.clone());
                            }
                            self.save_state();
                        }
                    });
                });
            });
            ui.add_space(4.0);
        }
    }

    fn render_settings(&mut self, ui: &mut Ui, s: &Strings) {
        ui.horizontal(|ui| {
            if ui.button(s.t(s.back)).clicked() {
                self.sub_page = SubPage::None;
            }
            ui.label(
                RichText::new(s.t(s.settings))
                    .font(FontId::new(22.0, egui::FontFamily::Name("bold".into())))
                    .color(TEXT_PRIMARY),
            );
        });
        ui.add_space(8.0);

        // App Updates Card
        let u_state = self.backend.update_state.lock().map(|u| u.clone()).unwrap_or_default();
        bento_frame(if u_state.available.is_some() { AMBER } else { BORDER }).show(ui, |ui| {
            ui.horizontal(|ui| {
                let txt = if let Some(av) = &u_state.available {
                    format!("{}: v{}", s.t(s.update_available), av.version_name)
                } else if u_state.checking {
                    s.t(s.checking_updates)
                } else if u_state.up_to_date {
                    format!("{} · v{}", s.t(s.up_to_date), reidns::VERSION)
                } else if let Some(e) = &u_state.error {
                    e.clone()
                } else {
                    format!("v{}", reidns::VERSION)
                };
                ui.label(RichText::new(txt).color(if u_state.available.is_some() { AMBER } else { TEXT_PRIMARY }).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if u_state.available.is_some() {
                        if ui.button(s.t(s.open_release)).clicked() {
                            self.show_update_modal = true;
                        }
                    } else if ui.add_enabled(!u_state.checking, egui::Button::new(s.t(s.check_updates))).clicked() {
                        self.backend.check_updates();
                    }
                });
            });
            if ui.checkbox(&mut self.state.settings.auto_check_updates, s.t(s.auto_check_updates)).changed() {
                self.save_state();
            }
        });
        ui.add_space(8.0);

        // Language Selector (EN / FA)
        bento_frame(BORDER).show(ui, |ui| {
            section_label(ui, &s.t(s.language_label));
            ui.horizontal(|ui| {
                for (lang, label) in [(AppLanguage::En, "English"), (AppLanguage::Fa, "فارسی")] {
                    let sel = self.state.settings.language == lang;
                    let text = if lang == AppLanguage::Fa { crate::rtl::shape_text(label) } else { label.to_string() };
                    if ui
                        .add(
                            egui::Button::new(RichText::new(text).color(if sel { TEXT_PRIMARY } else { TEXT_SECONDARY }).strong())
                                .fill(if sel { COFFEE_DEEP } else { ELEVATED })
                                .min_size(Vec2::new(110.0, 32.0)),
                        )
                        .clicked()
                    {
                        self.state.settings.language = lang;
                        self.save_state();
                    }
                }
            });
        });
        ui.add_space(8.0);

        // Engine & Traffic Settings
        bento_frame(BORDER).show(ui, |ui| {
            section_label(ui, &s.t(s.traffic_profile));
            ui.horizontal(|ui| {
                for prof in ["turbo", "balanced", "low"] {
                    let sel = self.state.settings.traffic_profile == prof;
                    if ui
                        .add(egui::Button::new(prof.to_ascii_uppercase()).fill(if sel { COFFEE_DIM } else { ELEVATED }).stroke(Stroke::new(1.0_f32, if sel { COFFEE } else { BORDER })))
                        .clicked()
                    {
                        self.state.settings.traffic_profile = prof.to_string();
                        self.save_state();
                    }
                }
            });
            if ui.checkbox(&mut self.state.settings.iran_safe, s.t(s.iran_safe)).changed() {
                self.save_state();
            }
            if ui.checkbox(&mut self.state.settings.tcp_dns, s.t(s.tcp_dns_fallback)).changed() {
                self.save_state();
            }
            if ui.checkbox(&mut self.state.settings.enable_fec, s.t(s.enable_fec)).changed() {
                self.save_state();
            }
            if ui.checkbox(&mut self.state.settings.enable_compression, s.t(s.enable_compression)).changed() {
                self.save_state();
            }
            ui.add_space(4.0);
            section_label(ui, &s.t(s.carrier_override));
            ui.horizontal_wrapped(|ui| {
                for &c in &["auto", "txt", "null", "svcb", "https", "cname", "aaaa", "a"] {
                    let sel = self.state.settings.carrier_override == c;
                    if ui
                        .add(egui::Button::new(c.to_ascii_uppercase()).fill(if sel { COFFEE_DIM } else { ELEVATED }).stroke(Stroke::new(1.0_f32, if sel { COFFEE } else { BORDER })))
                        .clicked()
                    {
                        self.state.settings.carrier_override = c.to_string();
                        self.save_state();
                    }
                }
            });
        });
        ui.add_space(8.0);

        // Local Proxy Ports
        bento_frame(BORDER).show(ui, |ui| {
            section_label(ui, &s.t(s.proxy_ports));
            ui.horizontal(|ui| {
                ui.label("SOCKS5:");
                if ui.add(egui::TextEdit::singleline(&mut self.socks_text).desired_width(80.0)).changed() {
                    if let Ok(p) = self.socks_text.parse::<u16>() {
                        self.state.settings.socks_port = p;
                        self.save_state();
                    }
                }
                ui.label("HTTP:");
                if ui.add(egui::TextEdit::singleline(&mut self.http_text).desired_width(80.0)).changed() {
                    if let Ok(p) = self.http_text.parse::<u16>() {
                        self.state.settings.http_port = p;
                        self.save_state();
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label("Remote DNS:");
                if ui.add(egui::TextEdit::singleline(&mut self.dns_text).desired_width(140.0)).changed() {
                    self.state.settings.remote_dns = self.dns_text.clone();
                    self.save_state();
                }
            });
            ui.horizontal(|ui| {
                ui.label("Pipeline:");
                if ui.add(egui::TextEdit::singleline(&mut self.pipe_text).desired_width(70.0)).changed() {
                    if let Ok(v) = self.pipe_text.parse::<usize>() {
                        self.state.settings.pipeline = v.clamp(1, 256);
                        self.save_state();
                    }
                }
                ui.label("EDNS:");
                if ui.add(egui::TextEdit::singleline(&mut self.edns_text).desired_width(70.0)).changed() {
                    if let Ok(v) = self.edns_text.parse::<u16>() {
                        self.state.settings.edns_udp_size = v.clamp(512, 4096);
                        self.save_state();
                    }
                }
            });
        });
        ui.add_space(8.0);

        // Creator Card (EXACT match to Android SettingsScreen.kt — Made by Alfred + GitHub developer button)
        bento_frame(COFFEE).show(ui, |ui| {
            section_label(ui, &s.t(s.creator_section));
            ui.label(RichText::new(s.t(s.creator_name)).color(TEXT_PRIMARY).size(13.5).strong());
            ui.add_space(6.0);
            if ui
                .add(
                    egui::Button::new(RichText::new(s.t(s.github_developer)).color(TEXT_PRIMARY).strong())
                        .fill(COFFEE_DEEP)
                        .min_size(Vec2::new(ui.available_width(), 36.0))
                        .rounding(Rounding::same(12.0)),
                )
                .clicked()
            {
                let _ = webbrowser::open(REPO_URL);
            }
        });
    }

    fn render_logs(&mut self, ui: &mut Ui, s: &Strings, snap: &Option<TelemetrySnapshot>) {
        ui.horizontal(|ui| {
            if ui.button(s.t(s.back)).clicked() {
                self.sub_page = SubPage::None;
            }
            ui.label(
                RichText::new(s.t(s.logs))
                    .font(FontId::new(22.0, egui::FontFamily::Name("bold".into())))
                    .color(TEXT_PRIMARY),
            );
        });
        ui.add_space(8.0);

        let entries = self.backend.log_entries();
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.log_filter).hint_text("Filter...").desired_width(140.0));
            if ui.button(s.t(s.copy_logs)).clicked() {
                let text = entries
                    .iter()
                    .map(|e| format!("[{:?}] [{}] {}", e.level, e.tag, e.msg))
                    .collect::<Vec<_>>()
                    .join("\n");
                ui.ctx().copy_text(text);
                self.show_toast(s.copied);
            }
            if ui.button(s.t(s.export_diag)).clicked() {
                if let Some(path) = rfd::FileDialog::new().set_file_name("reidns-diagnostics.txt").save_file() {
                    let diag = format!(
                        "ReiDns Desktop v{}\nState: {:?}\nActive Resolvers: {:?}\nLogs:\n{}",
                        reidns::VERSION,
                        snap.as_ref().map(|x| x.state),
                        self.state.active_resolvers,
                        entries.iter().map(|e| format!("[{:?}] [{}] {}", e.level, e.tag, e.msg)).collect::<Vec<_>>().join("\n")
                    );
                    let _ = std::fs::write(&path, diag);
                    self.show_toast("Saved diagnostics");
                }
            }
            if ui.button(s.t(s.clear_logs)).clicked() {
                self.backend.logs.clear();
            }
        });
        ui.add_space(6.0);

        let q = self.log_filter.trim().to_ascii_lowercase();
        bento_frame(BORDER).show(ui, |ui| {
            for e in entries.iter().rev().take(200) {
                if !q.is_empty() && !e.msg.to_ascii_lowercase().contains(&q) && !e.tag.to_ascii_lowercase().contains(&q) {
                    continue;
                }
                let col = match e.level {
                    LogLevel::Error => CORAL,
                    LogLevel::Warn => AMBER,
                    LogLevel::Info => TEXT_PRIMARY,
                    LogLevel::Debug => TEXT_MUTED,
                };
                ui.label(RichText::new(format!("[{}] {}", e.tag, e.msg)).monospace().color(col).size(11.0));
            }
        });
    }
}

fn section_label(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).color(TEXT_MUTED).size(10.5).strong());
}

fn badge(ui: &mut Ui, text: &str, accent: Color32) {
    egui::Frame::none()
        .fill(accent.linear_multiply(0.18))
        .stroke(Stroke::new(1.0_f32, accent.linear_multiply(0.55)))
        .rounding(Rounding::same(8.0))
        .inner_margin(egui::Margin::symmetric(7.0, 2.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(accent).size(10.5).strong());
        });
}

fn metric_cell(ui: &mut Ui, label: &str, value: &str, val_color: Color32) {
    ui.vertical(|ui| {
        ui.label(RichText::new(label).color(TEXT_MUTED).size(9.5).strong());
        ui.label(RichText::new(value).monospace().color(val_color).size(14.0).strong());
    });
}

fn draw_sparkline(ui: &mut Ui, rx: &VecDeque<u64>, tx: &VecDeque<u64>) {
    let desired = Vec2::new(ui.available_width(), 56.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(10.0), Color32::from_rgb(0x14, 0x0D, 0x08));
    painter.rect_stroke(rect, Rounding::same(10.0), Stroke::new(1.0_f32, BORDER_BRIGHT));

    let max_val = rx.iter().chain(tx.iter()).copied().max().unwrap_or(1).max(1024) as f32;
    let draw_series = |data: &VecDeque<u64>, col: Color32| {
        if data.len() < 2 {
            return;
        }
        let n = (data.len() - 1) as f32;
        let pts: Vec<Pos2> = data
            .iter()
            .enumerate()
            .map(|(i, &v)| {
                let x = rect.left() + 4.0 + (rect.width() - 8.0) * (i as f32 / n);
                let y = rect.bottom() - 4.0 - (rect.height() - 8.0) * ((v as f32) / max_val).clamp(0.0, 1.0);
                Pos2::new(x, y)
            })
            .collect();
        painter.add(egui::Shape::line(pts, Stroke::new(1.8_f32, col)));
    };
    draw_series(tx, AMBER);
    draw_series(rx, COFFEE);
}

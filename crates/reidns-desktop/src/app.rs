use crate::backend::{Backend, DialogEvent, REPO_URL};
use crate::qr::build_qr_texture;
use crate::state::{
    format_bytes, format_duration, format_rate, new_id, normalize_resolver, now_ms, parse_ip_lines,
    AppLanguage, DesktopState, DesktopTunnelMode, ServerProfile, Subscription,
    GLOBAL_PRESET_RESOLVERS, IRAN_PRESET_RESOLVERS, PRIVACY_PRESET_RESOLVERS,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResultFilter {
    All,
    Verified,
    Alive,
    Fail,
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
    last_remembered_resolver: String,

    // Toast notification
    toast: Option<(String, u64)>,

    // Profiles tab state
    profile_query: String,
    show_import_modal: bool,
    uri_input: String,
    uri_name: String,
    show_manual_modal: bool,
    editing_profile_id: Option<String>,
    m_name: String,
    m_domain: String,
    m_pubkey: String,
    m_carrier: String,
    m_encoding: String,
    m_mode: String,
    m_psk: String,
    show_sub_modal: bool,
    sub_name: String,
    sub_url: String,
    qr_modal: Option<(String, String, TextureHandle)>,

    // Resolvers tab state
    ip_input: String,
    result_filter: ResultFilter,
    sort_by_carriers: bool,
    expanded_resolver: Option<String>,
    show_update_modal: bool,

    // Settings state
    show_carrier_override: bool,
    settings_dirty: bool,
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
        let show_carrier_override =
            !state.settings.carrier_override.is_empty() && state.settings.carrier_override != "auto";

        Self {
            state,
            backend,
            tab: Tab::Tunnel,
            sub_page: SubPage::None,
            rx_hist: VecDeque::from(vec![0; SPARKLINE_LEN]),
            tx_hist: VecDeque::from(vec![0; SPARKLINE_LEN]),
            last_sample_ms: 0,
            last_remembered_resolver: String::new(),
            toast: None,
            profile_query: String::new(),
            show_import_modal: false,
            uri_input: String::new(),
            uri_name: String::new(),
            show_manual_modal: false,
            editing_profile_id: None,
            m_name: String::new(),
            m_domain: String::new(),
            m_pubkey: String::new(),
            m_carrier: "auto".into(),
            m_encoding: "base36".into(),
            m_mode: "speed".into(),
            m_psk: String::new(),
            show_sub_modal: false,
            sub_name: String::new(),
            sub_url: String::new(),
            qr_modal: None,
            ip_input: String::new(),
            result_filter: ResultFilter::All,
            sort_by_carriers: false,
            expanded_resolver: None,
            show_update_modal: false,
            show_carrier_override,
            settings_dirty: false,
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

    fn import_uri_str(&mut self, raw_uri: &str, custom_name: Option<&str>, s: &Strings) -> bool {
        let uri = raw_uri.trim().to_string();
        let sum = reidns::parse_uri_summary(&uri);
        if !sum.valid {
            self.show_toast(sum.error.unwrap_or_else(|| s.invalid_uri.to_string()));
            return false;
        }
        let name = custom_name
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| sum.domains.first().cloned().unwrap_or_else(|| "ReiDns Server".into()));
        let id = new_id("p");
        self.state.profiles.push(ServerProfile {
            id: id.clone(),
            name,
            uri,
            created_at_ms: now_ms(),
        });
        self.state.active_profile_id = Some(id);
        self.save_state();
        self.show_toast(s.imported_ok);
        true
    }

    fn open_manual_editor(&mut self, existing: Option<&ServerProfile>) {
        if let Some(p) = existing {
            let sum = p.summary();
            self.editing_profile_id = Some(p.id.clone());
            self.m_name = p.name.clone();
            self.m_domain = sum.domains.join(", ");
            self.m_pubkey = sum.pubkey_b64;
            self.m_carrier = if sum.carrier.is_empty() { "auto".into() } else { sum.carrier };
            self.m_encoding = if sum.encoding.is_empty() { "base36".into() } else { sum.encoding };
            self.m_mode = if sum.mode.is_empty() { "speed".into() } else { sum.mode };
            self.m_psk = sum.psk_b64;
        } else {
            self.editing_profile_id = None;
            self.m_name.clear();
            self.m_domain.clear();
            self.m_pubkey.clear();
            self.m_carrier = "auto".into();
            self.m_encoding = "base36".into();
            self.m_mode = "speed".into();
            self.m_psk.clear();
        }
        self.show_manual_modal = true;
    }

    fn poll_background(&mut self, snap: &Option<TelemetrySnapshot>, s: &Strings) {
        let now = now_ms();
        if now.saturating_sub(self.last_sample_ms) >= 1000 {
            self.last_sample_ms = now;
            let (rx, tx) = snap.as_ref().map(|x| (x.rx_bps, x.tx_bps)).unwrap_or((0, 0));
            if self.rx_hist.len() >= SPARKLINE_LEN {
                self.rx_hist.pop_front();
            }
            if self.tx_hist.len() >= SPARKLINE_LEN {
                self.tx_hist.pop_front();
            }
            self.rx_hist.push_back(rx);
            self.tx_hist.push_back(tx);
        }

        // Persist newly verified resolver into cache for faster future reconnects (like Android)
        if let Some(sn) = snap {
            if sn.state == EngineState::Connected && sn.transfer_verified && !sn.active_resolver.is_empty() {
                let norm = normalize_resolver(&sn.active_resolver);
                if norm != self.last_remembered_resolver {
                    self.last_remembered_resolver = norm.clone();
                    self.state.remember_verified_resolver(&norm);
                    self.save_state();
                }
            }
        }

        // Drain async file dialog events (zero UI blocking!)
        for ev in self.backend.drain_dialog_events() {
            match ev {
                DialogEvent::ResolversLoaded { name, ips } => {
                    if !ips.is_empty() {
                        let count = ips.len();
                        self.state.candidate_resolvers = ips.clone();
                        self.state.candidate_source_name = name.clone();
                        self.save_state();
                        self.tab = Tab::Resolvers;
                        if let Some(p) = self.state.active_profile().cloned() {
                            self.backend.start_probe(p.uri, ips, self.state.selected_carriers.clone());
                        }
                        self.show_toast(format!("{count} IPs ({name})"));
                    } else {
                        self.show_toast(s.invalid_uri);
                    }
                }
                DialogEvent::QrDecoded(res) => match res {
                    Ok(uri) => {
                        self.import_uri_str(&uri, None, s);
                    }
                    Err(e) => self.show_toast(e),
                },
                DialogEvent::DiagnosticsSaved(res) => match res {
                    Ok(_) => self.show_toast(s.diag_saved),
                    Err(e) => self.show_toast(e),
                },
            }
        }

        // Drain subscription fetches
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
                    if let Some(sub) = self.state.subscriptions.iter_mut().find(|x| x.id == sub_id) {
                        sub.last_updated_ms = now_ms();
                        sub.profile_count = count;
                    }
                    self.save_state();
                    self.show_toast(format!("+{count}"));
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
        self.backend.connect(cfg, self.state.settings.tunnel_mode);
        self.settings_dirty = false;
    }

    fn reconnect_active(&mut self) {
        if let Some(p) = self.state.active_profile().cloned() {
            let cfg = self.state.build_client_config(&p.uri);
            self.backend.reconnect(cfg, self.state.settings.tunnel_mode);
            self.settings_dirty = false;
        }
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
        let s = strings_for(self.state.settings.language);
        self.poll_background(&snap, &s);

        let is_busy = self.backend.is_active()
            || self.backend.is_connecting()
            || self.backend.probe_progress.snapshot().running
            || self.backend.testing_health.load(std::sync::atomic::Ordering::Relaxed)
            || self.backend.update_state.lock().map(|u| u.checking).unwrap_or(false)
            || self.toast.is_some();
        if is_busy {
            ctx.request_repaint_after(Duration::from_millis(200));
        }

        // Bottom Navigation Bar (exact 3 tabs matching Android MainActivity.kt, mirrored in RTL)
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
                        let items = if s.is_fa {
                            [
                                (Tab::Resolvers, s.tab_resolvers),
                                (Tab::Profiles, s.tab_profiles),
                                (Tab::Tunnel, s.tab_tunnel),
                            ]
                        } else {
                            [
                                (Tab::Tunnel, s.tab_tunnel),
                                (Tab::Profiles, s.tab_profiles),
                                (Tab::Resolvers, s.tab_resolvers),
                            ]
                        };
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
                                .min_size(Vec2::new(ui.available_width() - 6.0, 36.0));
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
                .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, -70.0))
                .show(ctx, |ui| {
                    bento_frame_fill(ELEVATED, COFFEE).show(ui, |ui| {
                        ui.label(RichText::new(text).color(TEXT_PRIMARY).size(12.5));
                    });
                });
        }

        // Modals
        self.render_modals(ctx, &s);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.backend.disconnect_blocking();
        self.state.save();
    }
}

impl ReiDnsDesktopApp {
    fn render_modals(&mut self, ctx: &egui::Context, s: &Strings) {
        // Import URI Modal
        if self.show_import_modal {
            let mut open = true;
            egui::Window::new(s.t(s.import_uri))
                .collapsible(false)
                .resizable(false)
                .default_width(370.0)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .open(&mut open)
                .show(ctx, |ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.uri_name).hint_text(s.t(s.name_hint)).desired_width(f32::INFINITY));
                    ui.add_space(4.0);
                    ui.add(egui::TextEdit::multiline(&mut self.uri_input).hint_text("reidns://...").desired_rows(3).desired_width(f32::INFINITY));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(egui::Button::new(RichText::new(s.t(s.import_btn)).color(TEXT_PRIMARY).strong()).fill(COFFEE_DEEP))
                            .clicked()
                        {
                            let uri = self.uri_input.clone();
                            let name = self.uri_name.clone();
                            if self.import_uri_str(&uri, Some(&name), s) {
                                self.uri_input.clear();
                                self.uri_name.clear();
                                self.show_import_modal = false;
                            }
                        }
                        if ui.button(s.t(s.close)).clicked() {
                            self.show_import_modal = false;
                        }
                    });
                });
            if !open {
                self.show_import_modal = false;
            }
        }

        // Manual Add / Edit Profile Modal
        if self.show_manual_modal {
            let mut open = true;
            let title = if self.editing_profile_id.is_some() { s.edit_btn } else { s.manual_add };
            egui::Window::new(s.t(title))
                .collapsible(false)
                .resizable(false)
                .default_width(380.0)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .open(&mut open)
                .show(ctx, |ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.m_name).hint_text(s.t(s.name_hint)).desired_width(f32::INFINITY));
                    ui.add(egui::TextEdit::singleline(&mut self.m_domain).hint_text(s.t(s.domain_hint)).desired_width(f32::INFINITY));
                    ui.add(egui::TextEdit::singleline(&mut self.m_pubkey).hint_text(s.t(s.pubkey_hint)).desired_width(f32::INFINITY));
                    ui.add(egui::TextEdit::singleline(&mut self.m_psk).hint_text(s.t(s.psk_hint)).desired_width(f32::INFINITY));
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        for &c in &["auto", "txt", "null", "svcb", "https", "cname", "aaaa", "a"] {
                            let sel = self.m_carrier == c;
                            if ui
                                .add(
                                    egui::Button::new(RichText::new(c.to_ascii_uppercase()).size(11.0))
                                        .fill(if sel { COFFEE_DIM } else { ELEVATED })
                                        .stroke(Stroke::new(1.0_f32, if sel { COFFEE } else { BORDER })),
                                )
                                .clicked()
                            {
                                self.m_carrier = c.to_string();
                            }
                        }
                    });
                    ui.horizontal(|ui| {
                        for enc in ["base36", "base32"] {
                            let sel = self.m_encoding == enc;
                            if ui
                                .add(
                                    egui::Button::new(enc)
                                        .fill(if sel { COFFEE_DIM } else { ELEVATED })
                                        .stroke(Stroke::new(1.0_f32, if sel { COFFEE } else { BORDER })),
                                )
                                .clicked()
                            {
                                self.m_encoding = enc.to_string();
                            }
                        }
                        for mode in ["speed", "stealth"] {
                            let sel = self.m_mode == mode;
                            if ui
                                .add(
                                    egui::Button::new(mode)
                                        .fill(if sel { COFFEE_DIM } else { ELEVATED })
                                        .stroke(Stroke::new(1.0_f32, if sel { COFFEE } else { BORDER })),
                                )
                                .clicked()
                            {
                                self.m_mode = mode.to_string();
                            }
                        }
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(egui::Button::new(RichText::new(s.t(s.save)).color(TEXT_PRIMARY).strong()).fill(COFFEE_DEEP))
                            .clicked()
                        {
                            let domains: Vec<String> = self
                                .m_domain
                                .split(',')
                                .map(|d| d.trim().to_string())
                                .filter(|d| !d.is_empty())
                                .collect();
                            let inp = BuildUriInput {
                                pubkey_b64: self.m_pubkey.trim().to_string(),
                                domains: domains.clone(),
                                carrier: self.m_carrier.clone(),
                                encoding: self.m_encoding.clone(),
                                mode: self.m_mode.clone(),
                                psk_b64: self.m_psk.trim().to_string(),
                            };
                            match build_uri_from_input(&inp) {
                                Ok(uri) => {
                                    let name = if self.m_name.trim().is_empty() {
                                        domains.first().cloned().unwrap_or_else(|| "ReiDns Server".into())
                                    } else {
                                        self.m_name.trim().to_string()
                                    };
                                    if let Some(eid) = self.editing_profile_id.clone() {
                                        if let Some(p) = self.state.profiles.iter_mut().find(|x| x.id == eid) {
                                            p.name = name;
                                            p.uri = uri;
                                        }
                                    } else {
                                        let id = new_id("m");
                                        self.state.profiles.push(ServerProfile {
                                            id: id.clone(),
                                            name,
                                            uri,
                                            created_at_ms: now_ms(),
                                        });
                                        self.state.active_profile_id = Some(id);
                                    }
                                    self.show_manual_modal = false;
                                    self.save_state();
                                    self.show_toast(s.saved_ok);
                                }
                                Err(e) => self.show_toast(e),
                            }
                        }
                        if ui.button(s.t(s.close)).clicked() {
                            self.show_manual_modal = false;
                        }
                    });
                });
            if !open {
                self.show_manual_modal = false;
            }
        }

        // Add Subscription Modal
        if self.show_sub_modal {
            let mut open = true;
            egui::Window::new(s.t(s.subscriptions))
                .collapsible(false)
                .resizable(false)
                .default_width(370.0)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .open(&mut open)
                .show(ctx, |ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.sub_name).hint_text(s.t(s.sub_name_hint)).desired_width(f32::INFINITY));
                    ui.add(egui::TextEdit::singleline(&mut self.sub_url).hint_text(s.t(s.sub_url_hint)).desired_width(f32::INFINITY));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(egui::Button::new(RichText::new(s.t(s.add_sub)).color(TEXT_PRIMARY).strong()).fill(COFFEE_DEEP))
                            .clicked()
                        {
                            let url = self.sub_url.trim().to_string();
                            if url.starts_with("https://") || url.starts_with("http://") {
                                let id = new_id("sub");
                                let name = if self.sub_name.trim().is_empty() {
                                    "Subscription".into()
                                } else {
                                    self.sub_name.trim().to_string()
                                };
                                self.state.subscriptions.push(Subscription {
                                    id: id.clone(),
                                    name,
                                    url: url.clone(),
                                    last_updated_ms: 0,
                                    profile_count: 0,
                                });
                                self.save_state();
                                self.backend.fetch_subscription(id, url);
                                self.sub_name.clear();
                                self.sub_url.clear();
                                self.show_sub_modal = false;
                            } else {
                                self.show_toast(s.invalid_url);
                            }
                        }
                        if ui.button(s.t(s.close)).clicked() {
                            self.show_sub_modal = false;
                        }
                    });
                });
            if !open {
                self.show_sub_modal = false;
            }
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
                        ui.image((tex.id(), Vec2::splat(256.0)));
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add(egui::Button::new(RichText::new(s.t(s.copy)).color(TEXT_PRIMARY).strong()).fill(COFFEE_DEEP))
                                .clicked()
                            {
                                ctx.copy_text(uri.clone());
                                self.show_toast(s.copied);
                            }
                            if ui.button(s.t(s.close)).clicked() {
                                self.qr_modal = None;
                            }
                        });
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
                                .add(egui::Button::new(RichText::new(s.t(s.open_release)).color(TEXT_PRIMARY).strong()).fill(COFFEE_DEEP))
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

    fn render_tunnel(&mut self, ui: &mut Ui, ctx: &egui::Context, s: &Strings, snap: &Option<TelemetrySnapshot>) {
        let eng_state = self.backend.engine_state(snap);
        let is_connected = matches!(eng_state, EngineState::Connected);
        let is_busy = matches!(
            eng_state,
            EngineState::Probing | EngineState::Handshaking | EngineState::Reconnecting
        );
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

        // Header Bar (exact Android TunnelScreen: clean "ReiDns" + status badge + Reconnect + Settings)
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
                        self.reconnect_active();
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
                            if ui.small_button("X").clicked() {
                                self.state.dismissed_update_tag = Some(info.tag_name.clone());
                                self.save_state();
                            }
                            if ui
                                .add(egui::Button::new(RichText::new(s.t(s.update_now)).color(TEXT_PRIMARY).size(11.5)).fill(COFFEE_DEEP))
                                .clicked()
                            {
                                self.show_update_modal = true;
                            }
                        });
                    });
                });
                ui.add_space(8.0);
            }
        }

        // Clickable Active Profile Selector Pill (matching Android TunnelScreen)
        let profile_resp = bento_frame(BORDER)
            .show(ui, |ui| {
                let active_prof = self.state.active_profile().cloned();
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        if let Some(p) = &active_prof {
                            let sum = p.summary();
                            ui.label(RichText::new(&p.name).color(TEXT_PRIMARY).size(14.5).strong());
                            ui.label(
                                RichText::new(sum.domains.join(", "))
                                    .monospace()
                                    .color(TEXT_SECONDARY)
                                    .size(11.5),
                            );
                        } else {
                            rtl_label(ui, s, s.no_profile, 14.0, TEXT_PRIMARY, true);
                            rtl_label_wrap(ui, s, s.tap_to_import, 11.5, TEXT_MUTED, 44);
                        }
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some(p) = &active_prof {
                            let sum = p.summary();
                            let carrier_lbl = if self.state.settings.carrier_override.is_empty()
                                || self.state.settings.carrier_override == "auto"
                            {
                                "AUTO".to_string()
                            } else {
                                self.state.settings.carrier_override.to_ascii_uppercase()
                            };
                            badge(ui, &carrier_lbl, ICE);
                            badge(ui, &self.state.settings.traffic_profile.to_ascii_uppercase(), COFFEE);
                            if sum.has_psk {
                                badge(ui, s.pq_psk_on, AMBER);
                            }
                        }
                    });
                });
            })
            .response
            .interact(Sense::click());
        if profile_resp.clicked() {
            self.tab = Tab::Profiles;
        }
        ui.add_space(8.0);

        // Error Banner when disconnected with error (exact Android parity)
        let err_msg = self.backend.last_error().or_else(|| {
            snap.as_ref()
                .filter(|x| !x.last_error.is_empty() && !is_connected)
                .map(|x| x.last_error.clone())
        });
        if let Some(err) = err_msg {
            bento_frame_fill(CORAL_DIM, CORAL).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(err).monospace().color(TEXT_PRIMARY).size(11.0));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button(s.t(s.logs)).clicked() {
                            self.sub_page = SubPage::Logs;
                        }
                    });
                });
            });
            ui.add_space(8.0);
        }

        // Main Signal Power Card (exact Android layout!)
        bento_frame(if is_connected { COFFEE } else { BORDER }).show(ui, |ui| {
            // Segmented Mode Switch: System Proxy / Local Proxy
            let cur_mode = self.state.settings.tunnel_mode;
            if let Some(new_mode) = segmented_two(
                ui,
                &s.t(s.mode_sys_proxy),
                &s.t(s.mode_local_proxy),
                cur_mode == DesktopTunnelMode::SystemProxy,
            ) {
                let target = if new_mode {
                    DesktopTunnelMode::SystemProxy
                } else {
                    DesktopTunnelMode::LocalProxy
                };
                if target != self.state.settings.tunnel_mode {
                    self.state.settings.tunnel_mode = target;
                    self.save_state();
                    if self.backend.is_active() {
                        self.reconnect_active();
                    }
                }
            }
            ui.add_space(16.0);

            ui.vertical_centered(|ui| {
                let time = ui.input(|i| i.time) as f32;
                let pulse = if is_connected || is_busy {
                    (time * 3.0).sin() * 0.5 + 0.5
                } else {
                    0.0
                };
                let outer_size = 166.0;
                let (rect, resp) = ui.allocate_exact_size(Vec2::splat(outer_size), Sense::click());
                let center = rect.center();
                let painter = ui.painter();

                // Outer animated halo ring (matching Android 164dp outer ring)
                let halo_r = 76.0 + if is_busy { pulse * 5.0 } else { 0.0 };
                painter.circle_filled(
                    center,
                    halo_r,
                    accent.linear_multiply(if is_connected { 0.07 } else { 0.03 }),
                );
                painter.circle_stroke(
                    center,
                    halo_r,
                    Stroke::new(
                        1.2_f32,
                        accent.linear_multiply(if is_connected || is_busy { 0.25 + pulse * 0.45 } else { 0.20 }),
                    ),
                );

                // Inner interactive disc (matching Android 134dp button)
                let inner_r = 62.0;
                let disc_fill = if is_connected {
                    accent.linear_multiply(0.18)
                } else if is_busy {
                    AMBER_DIM
                } else if eng_state == EngineState::Error {
                    CORAL_DIM
                } else {
                    accent.linear_multiply(0.08)
                };
                painter.circle_filled(center, inner_r, disc_fill);
                painter.circle_stroke(center, inner_r, Stroke::new(2.0_f32, accent.linear_multiply(0.85)));

                // Crisp vector power icon centered slightly above button label
                let icon_center = Pos2::new(center.x, center.y - 11.0);
                let icon_r = 19.0;
                let segs = 28;
                let start = -std::f32::consts::FRAC_PI_2 + 0.55;
                let end = start + std::f32::consts::TAU - 1.10;
                let pts: Vec<Pos2> = (0..=segs)
                    .map(|k| {
                        let a = start + (end - start) * (k as f32 / segs as f32);
                        Pos2::new(icon_center.x + icon_r * a.cos(), icon_center.y + icon_r * a.sin())
                    })
                    .collect();
                let icon_col = if is_connected { COFFEE } else { TEXT_PRIMARY };
                painter.add(egui::Shape::line(pts, Stroke::new(3.6_f32, icon_col)));
                painter.line_segment(
                    [
                        Pos2::new(icon_center.x, icon_center.y - icon_r - 3.0),
                        Pos2::new(icon_center.x, icon_center.y - 2.0),
                    ],
                    Stroke::new(3.6_f32, icon_col),
                );

                // Action label INSIDE the circular power disc (exact Android parity!)
                let btn_lbl = if is_connected {
                    s.disconnect
                } else if is_busy {
                    s.stop
                } else {
                    s.connect
                };
                painter.text(
                    Pos2::new(center.x, center.y + 24.0),
                    Align2::CENTER_CENTER,
                    s.t(btn_lbl),
                    FontId::new(11.5, egui::FontFamily::Name("bold".into())),
                    if is_connected { COFFEE } else { TEXT_SECONDARY },
                );

                if resp.clicked() {
                    self.toggle_connect(s);
                }

                // Live Step-by-Step Connection Readiness Progress Bar
                let show_prog = is_busy
                    || (is_connected && !snap.as_ref().map(|x| x.transfer_verified).unwrap_or(false));
                if show_prog {
                    ui.add_space(10.0);
                    let prog_u8 = snap.as_ref().map(|x| x.connect_progress).unwrap_or(12);
                    let frac = (prog_u8 as f32 / 100.0).clamp(0.06, 1.0);
                    ui.add(egui::ProgressBar::new(frac).fill(accent).desired_width(ui.available_width()));
                    ui.horizontal(|ui| {
                        let stg = snap.as_ref().map(|x| x.connect_stage.as_str()).unwrap_or("probing");
                        ui.label(RichText::new(s.stage_label(stg)).color(accent).size(11.0));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(format!("{prog_u8}%")).monospace().color(TEXT_SECONDARY).size(11.0));
                        });
                    });
                }

                ui.add_space(10.0);

                // Status dot + uptime / resolver / candidates summary
                let uptime_secs = snap
                    .as_ref()
                    .filter(|x| x.state == EngineState::Connected && x.connected_since_ms > 0)
                    .map(|x| now_ms().saturating_sub(x.connected_since_ms) / 1000)
                    .unwrap_or(0);
                let summary_line = if is_connected {
                    let ping_part = snap
                        .as_ref()
                        .filter(|x| x.server_ping_ms > 0)
                        .map(|x| format!(" · {}ms", x.server_ping_ms))
                        .unwrap_or_default();
                    let res = snap
                        .as_ref()
                        .filter(|x| !x.active_resolver.is_empty())
                        .map(|x| x.active_resolver.clone())
                        .unwrap_or_else(|| self.state.active_resolvers.first().cloned().unwrap_or_default());
                    format!("{}{ping_part} · {res}", format_duration(uptime_secs))
                } else {
                    format!(
                        "{} {} ({}) · Multi-AIMD",
                        self.state.candidate_resolvers.len(),
                        s.t(s.candidates),
                        self.state.candidate_source_name
                    )
                };
                ui.horizontal(|ui| {
                    let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                    ui.painter().circle_filled(dot_rect.center(), 4.0, accent);
                    ui.label(RichText::new(summary_line).monospace().color(TEXT_SECONDARY).size(11.5));
                });

                // Connected telemetry badges row (exact Android parity)
                if let Some(sn) = snap {
                    if is_connected {
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            if !sn.crypto_suite.is_empty() {
                                let clbl = match sn.crypto_suite.as_str() {
                                    "v2-pq-psk" => "V2·PQ-PSK",
                                    "v2-ratchet" => "V2·RATCHET",
                                    _ => "V1",
                                };
                                let ep = if sn.rekey_epochs > 0 {
                                    format!("{clbl} E{}", sn.rekey_epochs)
                                } else {
                                    clbl.to_string()
                                };
                                badge(ui, &ep, if sn.crypto_suite == "v2-pq-psk" { AMBER } else { COFFEE });
                            }
                            if !sn.active_carrier.is_empty() {
                                badge(ui, &sn.active_carrier.to_ascii_uppercase(), ICE);
                            }
                            badge(ui, &format!("Q{}/{}B", sn.qname_cap, sn.effective_max_down), COFFEE);
                            if sn.ext_window {
                                badge(ui, "EXT-256", COFFEE);
                            }
                            if sn.transport.eq_ignore_ascii_case("TCP") {
                                badge(ui, "TCP/53", AMBER);
                            }
                            if self.state.settings.iran_safe {
                                badge(ui, "IRAN-SAFE", AMBER);
                            }
                            if sn.standby_resolvers > 0 {
                                badge(ui, &format!("+{} BAK", sn.standby_resolvers), TEXT_MUTED);
                            }
                            if sn.timeout_streak > 0 {
                                badge(ui, &format!("STRIKE {}/4", sn.timeout_streak), CORAL);
                            }
                        });
                    }
                }
            });
        });
        ui.add_space(8.0);

        // Live Resolver Pool Card (when connected with pool entries — exact Android parity!)
        if let Some(sn) = snap {
            if is_connected && !sn.pool_entries.is_empty() {
                bento_frame(BORDER).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        section_label(ui, &s.t(s.live_pool));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{} node(s) · Multi-AIMD", sn.pool_entries.len()))
                                    .monospace()
                                    .color(TEXT_MUTED)
                                    .size(10.5),
                            );
                        });
                    });
                    ui.add_space(4.0);
                    let mut entries = sn.pool_entries.clone();
                    entries.sort_by_key(|e| (!e.locked, !e.verified, if e.rtt_ms > 0 { e.rtt_ms } else { u32::MAX }));
                    for entry in entries.iter().take(8) {
                        bento_frame_fill(
                            if entry.locked { COFFEE_DIM } else { ELEVATED },
                            if entry.locked { COFFEE } else { BORDER },
                        )
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&entry.addr).monospace().color(TEXT_PRIMARY).strong().size(12.0));
                                badge(ui, &format!("{}ms", entry.rtt_ms), if entry.verified { COFFEE } else { AMBER });
                                ui.label(
                                    RichText::new(format!("loss {:.0}%", entry.loss_pct))
                                        .monospace()
                                        .color(TEXT_MUTED)
                                        .size(10.5),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let pin_lbl = if entry.locked { "PINNED" } else { "PIN" };
                                    if ui.small_button(pin_lbl).clicked() {
                                        self.backend.pin_resolver(&entry.addr);
                                        self.show_toast(format!("Pinned {}", entry.addr));
                                    }
                                });
                            });
                        });
                        ui.add_space(4.0);
                    }
                });
                ui.add_space(8.0);
            }
        }

        // Live Telemetry Metrics + Dual Sparkline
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
                metric_cell(
                    &mut cols[3],
                    &s.t(s.loss_label),
                    &format!("{loss:.1}%"),
                    if loss > 5.0 { CORAL } else { TEXT_PRIMARY },
                );
            });
            ui.add_space(4.0);
            ui.columns(2, |cols| {
                metric_cell(&mut cols[0], &s.t(s.fec_label), &fec.to_string(), TEXT_SECONDARY);
                metric_cell(&mut cols[1], &s.t(s.pool_label), &format!("{healthy}/{total_pool}"), COFFEE);
            });
        });
        ui.add_space(8.0);

        // Local Proxy Endpoints + System Proxy Status Card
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
            ui.horizontal(|ui| {
                section_label(ui, &s.t(s.local_proxies));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.backend.is_sys_proxy_active() {
                        badge(ui, &s.t(s.sys_proxy_on), COFFEE);
                    }
                });
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("SOCKS5").color(TEXT_MUTED).size(11.5).monospace());
                ui.label(RichText::new(&socks_str).color(TEXT_PRIMARY).monospace());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button(s.t(s.copy)).clicked() {
                        ctx.copy_text(format!("socks5://{socks_str}"));
                        self.show_toast(s.copied);
                    }
                });
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("HTTP  ").color(TEXT_MUTED).size(11.5).monospace());
                ui.label(RichText::new(&http_str).color(TEXT_PRIMARY).monospace());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button(s.t(s.copy)).clicked() {
                        ctx.copy_text(format!("http://{http_str}"));
                        self.show_toast(s.copied);
                    }
                });
            });
            rtl_label_wrap(ui, s, s.desktop_proxy_hint, 11.0, TEXT_MUTED, 52);
        });
        ui.add_space(8.0);

        // Quick Actions + Health Check Report
        bento_frame(BORDER).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let testing = self.backend.testing_health.load(std::sync::atomic::Ordering::Relaxed);
                if ui.add_enabled(is_connected && !testing, egui::Button::new(s.t(s.health_check))).clicked() {
                    self.backend.run_self_test(&self.state.settings.remote_dns);
                }
                if ui.button(s.t(s.import_resolvers)).clicked() {
                    self.backend.pick_resolvers_file();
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
        // Header + "+ New" button (exact Android ProfilesScreen)
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(s.t(s.profiles_title))
                    .font(FontId::new(22.0, egui::FontFamily::Name("bold".into())))
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(
                        egui::Button::new(RichText::new(s.t(s.new_btn)).color(TEXT_PRIMARY).strong())
                            .fill(COFFEE_DEEP),
                    )
                    .clicked()
                {
                    self.open_manual_editor(None);
                }
            });
        });
        ui.add_space(8.0);

        // Quick Import Bar: URI / QR Photo / Subscription / Resolver .txt
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(
                    egui::Button::new(RichText::new(s.t(s.import_uri)).color(COFFEE).strong())
                        .fill(CARD)
                        .stroke(Stroke::new(1.0_f32, COFFEE)),
                )
                .clicked()
            {
                self.show_import_modal = true;
            }
            if ui.button(s.t(s.qr_photo_btn)).clicked() {
                self.backend.pick_qr_image();
            }
            if ui.button(s.t(s.subscription_btn)).clicked() {
                self.show_sub_modal = true;
            }
            if ui.button(s.t(s.import_resolvers)).clicked() {
                self.backend.pick_resolvers_file();
            }
        });
        ui.add_space(8.0);

        // Search input
        if self.state.profiles.len() > 2 {
            ui.add(
                egui::TextEdit::singleline(&mut self.profile_query)
                    .hint_text(s.t(s.search_hint))
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(6.0);
        }

        // Profile cards
        let q = self.profile_query.trim().to_ascii_lowercase();
        let mut select_id = None;
        let mut edit_prof = None;
        let mut delete_id = None;
        let mut dup_profile = None;
        let mut qr_req = None;
        let mut copy_req = None;

        if self.state.profiles.is_empty() {
            bento_frame(BORDER).show(ui, |ui| {
                rtl_label(ui, s, s.no_profile, 14.0, TEXT_PRIMARY, true);
                rtl_label_wrap(ui, s, s.tap_to_import, 11.5, TEXT_MUTED, 46);
            });
        }

        for p in &self.state.profiles {
            let sum = p.summary();
            if !q.is_empty()
                && !p.name.to_ascii_lowercase().contains(&q)
                && !sum.domains.iter().any(|d| d.to_ascii_lowercase().contains(&q))
            {
                continue;
            }
            let active = self.state.active_profile_id.as_deref() == Some(&p.id);
            bento_frame_fill(if active { COFFEE_DIM } else { CARD }, if active { COFFEE } else { BORDER }).show(ui, |ui| {
                ui.horizontal(|ui| {
                    if ui
                        .selectable_label(active, RichText::new(&p.name).strong().size(14.0).color(TEXT_PRIMARY))
                        .clicked()
                    {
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
                        if ui.small_button(s.t(s.edit_btn)).clicked() {
                            edit_prof = Some(p.clone());
                        }
                        if ui.small_button(s.t(s.duplicate)).clicked() {
                            dup_profile = Some(p.clone());
                        }
                    });
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(sum.domains.join(", ")).monospace().size(11.5).color(TEXT_SECONDARY));
                    if !sum.fingerprint.is_empty() {
                        badge(ui, &sum.fingerprint, TEXT_MUTED);
                    }
                    if sum.has_psk {
                        badge(ui, s.pq_psk_on, AMBER);
                    }
                    if !sum.carrier.is_empty() && sum.carrier != "auto" {
                        badge(ui, &sum.carrier.to_ascii_uppercase(), ICE);
                    }
                });
            });
            ui.add_space(6.0);
        }

        if let Some(id) = select_id {
            self.state.active_profile_id = Some(id);
            self.save_state();
        }
        if let Some(p) = edit_prof {
            self.open_manual_editor(Some(&p));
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
            dp.name = format!("{} (2)", dp.name);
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

        // Persistent HTTPS Subscriptions Card
        if !self.state.subscriptions.is_empty() {
            ui.add_space(8.0);
            bento_frame(BORDER).show(ui, |ui| {
                section_label(ui, &s.t(s.subscriptions));
                let mut del_sub = None;
                let mut ref_sub = None;
                for sub in &self.state.subscriptions {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{} ({})", sub.name, sub.profile_count)).color(TEXT_PRIMARY).strong());
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button(s.t(s.delete)).clicked() {
                                del_sub = Some(sub.id.clone());
                            }
                            if ui.small_button(s.t(s.refresh)).clicked() {
                                ref_sub = Some((sub.id.clone(), sub.url.clone()));
                            }
                        });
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
    }

    fn render_resolvers(&mut self, ui: &mut Ui, s: &Strings) {
        let prog = self.backend.probe_progress.snapshot();

        // Header + Scan/Stop CTA (exact Android ResolversScreen)
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(s.t(s.resolvers_title))
                        .font(FontId::new(22.0, egui::FontFamily::Name("bold".into())))
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new(format!(
                        "{} · {} {}",
                        self.state.candidate_source_name,
                        self.state.candidate_resolvers.len(),
                        s.t(s.candidates)
                    ))
                    .monospace()
                    .color(TEXT_SECONDARY)
                    .size(11.0),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if prog.running {
                    if ui
                        .add(egui::Button::new(RichText::new(s.t(s.cancel_scan)).color(TEXT_PRIMARY).strong()).fill(CORAL))
                        .clicked()
                    {
                        self.backend.cancel_probe();
                    }
                } else if ui
                    .add(egui::Button::new(RichText::new(s.t(s.start_scan)).color(TEXT_PRIMARY).strong()).fill(COFFEE_DEEP))
                    .clicked()
                {
                    if let Some(p) = self.state.active_profile().cloned() {
                        self.backend.start_probe(
                            p.uri,
                            self.state.candidate_resolvers.clone(),
                            self.state.selected_carriers.clone(),
                        );
                    } else {
                        self.show_toast(s.no_profile);
                    }
                }
            });
        });
        ui.add_space(8.0);

        // Controls Card
        bento_frame(BORDER).show(ui, |ui| {
            // Carrier chips
            ui.horizontal_wrapped(|ui| {
                for &c in ALL_CARRIERS {
                    let sel = self.state.selected_carriers.iter().any(|x| x == c);
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(c.to_ascii_uppercase())
                                    .color(if sel { COFFEE } else { TEXT_SECONDARY })
                                    .size(11.0),
                            )
                            .fill(if sel { COFFEE_DIM } else { ELEVATED })
                            .stroke(Stroke::new(1.0_f32, if sel { COFFEE } else { BORDER })),
                        )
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

            // Curated presets + Import + Reset
            ui.horizontal_wrapped(|ui| {
                if ui.button(s.t(s.preset_global)).clicked() {
                    self.state.candidate_resolvers = GLOBAL_PRESET_RESOLVERS.iter().map(|x| (*x).to_string()).collect();
                    self.state.candidate_source_name = "Global Anycast".into();
                    self.save_state();
                }
                if ui.button(s.t(s.preset_privacy)).clicked() {
                    self.state.candidate_resolvers = PRIVACY_PRESET_RESOLVERS.iter().map(|x| (*x).to_string()).collect();
                    self.state.candidate_source_name = "Privacy DNS".into();
                    self.save_state();
                }
                if ui.button(s.t(s.preset_iran)).clicked() {
                    self.state.candidate_resolvers = IRAN_PRESET_RESOLVERS.iter().map(|x| (*x).to_string()).collect();
                    self.state.candidate_source_name = "Iran ISP Mix".into();
                    self.save_state();
                }
                if ui.button(s.t(s.import_resolvers)).clicked() {
                    self.backend.pick_resolvers_file();
                }
                if ui.button(s.t(s.reset_defaults)).clicked() {
                    self.state.candidate_resolvers = GLOBAL_PRESET_RESOLVERS.iter().map(|x| (*x).to_string()).collect();
                    self.state.candidate_source_name = "Global Anycast".into();
                    self.state.active_resolvers = vec!["1.1.1.1".into(), "8.8.8.8".into()];
                    self.save_state();
                }
                if ui.button(s.t(s.clear_results)).clicked() {
                    self.backend.clear_probe_results();
                }
            });

            // Manual IP input
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.ip_input).hint_text("1.1.1.1, 8.8.8.8").desired_width(240.0));
                if ui.button(s.t(s.add_ip)).clicked() {
                    for ip in parse_ip_lines(&self.ip_input) {
                        if !self.state.candidate_resolvers.contains(&ip) {
                            self.state.candidate_resolvers.push(ip);
                        }
                    }
                    self.ip_input.clear();
                    self.save_state();
                }
            });

            if rtl_checkbox(ui, s, &mut self.state.settings.auto_discover, s.auto_discover) {
                self.save_state();
            }

            if prog.running && prog.total > 0 {
                let frac = (prog.done as f32 / prog.total as f32).clamp(0.02, 1.0);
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

        let all_results = self.backend.probe_results();
        if !all_results.is_empty() {
            // Apply Top Verified & Connect CTA
            if ui
                .add(
                    egui::Button::new(RichText::new(s.t(s.use_top_connect)).color(TEXT_PRIMARY).strong())
                        .fill(COFFEE_DEEP)
                        .min_size(Vec2::new(ui.available_width(), 36.0)),
                )
                .clicked()
            {
                let top: Vec<String> = all_results
                    .iter()
                    .filter(|r| r.verified || r.reachable)
                    .take(6)
                    .map(|r| normalize_resolver(&r.resolver))
                    .collect();
                if !top.is_empty() {
                    for ip in &top {
                        self.state.remember_verified_resolver(ip);
                    }
                    self.state.active_resolvers = top;
                    self.save_state();
                    if let Some(p) = self.state.active_profile().cloned() {
                        self.backend.connect(self.state.build_client_config(&p.uri), self.state.settings.tunnel_mode);
                        self.tab = Tab::Tunnel;
                    }
                }
            }
            ui.add_space(6.0);

            // Filter & Sort Bar (exact Android parity)
            ui.horizontal_wrapped(|ui| {
                for (f, lbl) in [
                    (ResultFilter::All, s.filter_all),
                    (ResultFilter::Verified, s.filter_verified),
                    (ResultFilter::Alive, s.filter_alive),
                    (ResultFilter::Fail, s.filter_fail),
                ] {
                    let sel = self.result_filter == f;
                    if ui
                        .add(
                            egui::Button::new(RichText::new(s.t(lbl)).size(11.0).color(if sel { COFFEE } else { TEXT_SECONDARY }))
                                .fill(if sel { COFFEE_DIM } else { ELEVATED })
                                .stroke(Stroke::new(1.0_f32, if sel { COFFEE } else { BORDER })),
                        )
                        .clicked()
                    {
                        self.result_filter = f;
                    }
                }
                let sort_lbl = if self.sort_by_carriers { s.sort_carriers } else { s.sort_rtt };
                if ui.small_button(s.t(sort_lbl)).clicked() {
                    self.sort_by_carriers = !self.sort_by_carriers;
                }
            });
            ui.add_space(6.0);
        }

        let mut filtered: Vec<_> = all_results
            .into_iter()
            .filter(|r| match self.result_filter {
                ResultFilter::All => true,
                ResultFilter::Verified => r.verified,
                ResultFilter::Alive => r.reachable,
                ResultFilter::Fail => !r.reachable,
            })
            .collect();
        if self.sort_by_carriers {
            filtered.sort_by_key(|r| (!r.verified, !r.reachable, std::cmp::Reverse(r.working_carriers.len()), if r.reachable { r.best_rtt_ms } else { u32::MAX }));
        } else {
            filtered.sort_by_key(|r| (!r.verified, !r.reachable, if r.reachable { r.best_rtt_ms } else { u32::MAX }));
        }

        for r in filtered.iter().take(80) {
            let norm_ip = normalize_resolver(&r.resolver);
            let accent = if r.verified { COFFEE } else if r.reachable { AMBER } else { TEXT_MUTED };
            let active = self.state.active_resolvers.iter().any(|x| normalize_resolver(x) == norm_ip);
            let expanded = self.expanded_resolver.as_deref() == Some(norm_ip.as_str());

            bento_frame_fill(CARD, if active { COFFEE } else { BORDER }).show(ui, |ui| {
                ui.horizontal(|ui| {
                    if ui.selectable_label(expanded, RichText::new(&norm_ip).monospace().color(TEXT_PRIMARY).strong()).clicked() {
                        self.expanded_resolver = if expanded { None } else { Some(norm_ip.clone()) };
                    }
                    if r.reachable {
                        badge(ui, &format!("{}ms", r.best_rtt_ms), accent);
                    }
                    if let Some(bc) = &r.best_carrier {
                        badge(ui, &bc.to_ascii_uppercase(), ICE);
                    }
                    if r.verified {
                        badge(ui, "VERIFIED", COFFEE);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let lbl = if active { "ACTIVE" } else { "+ ADD" };
                        if ui
                            .add(
                                egui::Button::new(RichText::new(lbl).size(10.5).color(if active { COFFEE } else { TEXT_SECONDARY }))
                                    .fill(if active { COFFEE_DIM } else { ELEVATED }),
                            )
                            .clicked()
                        {
                            if active {
                                self.state.active_resolvers.retain(|x| normalize_resolver(x) != norm_ip);
                            } else {
                                self.state.active_resolvers.push(norm_ip.clone());
                            }
                            self.save_state();
                        }
                    });
                });

                if expanded {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "max_qname={} · max_udp={}B · carriers: {}",
                            r.max_qname,
                            r.max_udp_payload,
                            r.working_carriers.join(", ")
                        ))
                        .monospace()
                        .color(TEXT_SECONDARY)
                        .size(11.0),
                    );
                    for d in &r.details {
                        let col = if d.ok { COFFEE } else { TEXT_MUTED };
                        ui.label(
                            RichText::new(format!(
                                "  {:5} {:4} {:4}ms  {}B",
                                d.carrier.to_ascii_uppercase(),
                                if d.ok { "OK" } else { "FAIL" },
                                d.rtt_ms,
                                d.max_udp_payload
                            ))
                            .monospace()
                            .color(col)
                            .size(10.5),
                        );
                    }
                }
            });
            ui.add_space(4.0);
        }
    }

    fn render_settings(&mut self, ui: &mut Ui, s: &Strings) {
        ui.horizontal(|ui| {
            let back_txt = if s.is_fa {
                format!("{} →", s.t(s.back))
            } else {
                format!("← {}", s.t(s.back))
            };
            if ui.button(back_txt).clicked() {
                self.sub_page = SubPage::None;
            }
            ui.label(
                RichText::new(s.t(s.settings))
                    .font(FontId::new(22.0, egui::FontFamily::Name("bold".into())))
                    .color(TEXT_PRIMARY),
            );
            if self.settings_dirty && self.backend.is_active() {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(egui::Button::new(RichText::new(s.t(s.apply_reconnect)).color(TEXT_PRIMARY).strong()).fill(COFFEE_DEEP))
                        .clicked()
                    {
                        self.reconnect_active();
                    }
                });
            }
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
                ui.label(
                    RichText::new(txt)
                        .color(if u_state.available.is_some() { AMBER } else { TEXT_PRIMARY })
                        .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if u_state.available.is_some() {
                        if ui
                            .add(egui::Button::new(RichText::new(s.t(s.open_release)).color(TEXT_PRIMARY)).fill(COFFEE_DEEP))
                            .clicked()
                        {
                            self.show_update_modal = true;
                        }
                    } else if ui.add_enabled(!u_state.checking, egui::Button::new(s.t(s.check_updates))).clicked() {
                        self.backend.check_updates();
                    }
                });
            });
            if rtl_checkbox(ui, s, &mut self.state.settings.auto_check_updates, s.auto_check_updates) {
                self.save_state();
            }
        });
        ui.add_space(8.0);

        // Language Segmented Switch (EN / FA)
        bento_frame(BORDER).show(ui, |ui| {
            rtl_section_label(ui, s, s.language_label);
            ui.add_space(4.0);
            if let Some(pick_en) = segmented_two(
                ui,
                "English",
                &crate::rtl::shape_text("فارسی"),
                self.state.settings.language == AppLanguage::En,
            ) {
                self.state.settings.language = if pick_en { AppLanguage::En } else { AppLanguage::Fa };
                self.save_state();
            }
        });
        ui.add_space(8.0);

        // Traffic Speed Profile & Tunnel Engine (exact Android parity)
        bento_frame(BORDER).show(ui, |ui| {
            rtl_section_label(ui, s, s.traffic_profile);
            ui.add_space(4.0);
            if let Some(idx) = segmented_three(
                ui,
                "TURBO",
                "BALANCED",
                "LOW",
                match self.state.settings.traffic_profile.as_str() {
                    "balanced" => 1,
                    "low" => 2,
                    _ => 0,
                },
            ) {
                self.state.settings.traffic_profile = ["turbo", "balanced", "low"][idx].to_string();
                self.settings_dirty = true;
                self.save_state();
            }
            ui.add_space(4.0);
            rtl_label(ui, s, &s.profile_desc(&self.state.settings.traffic_profile), 11.0, COFFEE, false);
            ui.add_space(6.0);

            // Collapsible DNS Carrier Override
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    rtl_label(ui, s, s.carrier_override, 12.0, TEXT_PRIMARY, true);
                    let desc = if self.state.settings.carrier_override.is_empty()
                        || self.state.settings.carrier_override == "auto"
                    {
                        s.t(s.carrier_auto_desc)
                    } else {
                        self.state.settings.carrier_override.to_ascii_uppercase()
                    };
                    ui.label(RichText::new(desc).color(TEXT_MUTED).size(10.5));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let lbl = if self.show_carrier_override { s.hide_btn } else { s.show_btn };
                    if ui.small_button(s.t(lbl)).clicked() {
                        self.show_carrier_override = !self.show_carrier_override;
                    }
                });
            });
            if self.show_carrier_override {
                ui.horizontal_wrapped(|ui| {
                    for &c in &["auto", "txt", "null", "svcb", "https", "cname", "aaaa", "a"] {
                        let sel = self.state.settings.carrier_override == c;
                        if ui
                            .add(
                                egui::Button::new(RichText::new(c.to_ascii_uppercase()).size(11.0))
                                    .fill(if sel { COFFEE_DIM } else { ELEVATED })
                                    .stroke(Stroke::new(1.0_f32, if sel { COFFEE } else { BORDER })),
                            )
                            .clicked()
                        {
                            self.state.settings.carrier_override = c.to_string();
                            self.settings_dirty = true;
                            self.save_state();
                        }
                    }
                });
            }
            ui.add_space(4.0);
            if rtl_checkbox(ui, s, &mut self.state.settings.iran_safe, s.iran_safe) {
                self.settings_dirty = true;
                self.save_state();
            }
            if rtl_checkbox(ui, s, &mut self.state.settings.enable_fec, s.enable_fec) {
                self.settings_dirty = true;
                self.save_state();
            }
            if rtl_checkbox(ui, s, &mut self.state.settings.enable_compression, s.enable_compression) {
                self.settings_dirty = true;
                self.save_state();
            }
            if rtl_checkbox(ui, s, &mut self.state.settings.tcp_dns, s.tcp_dns_fallback) {
                self.settings_dirty = true;
                self.save_state();
            }
            if rtl_checkbox(ui, s, &mut self.state.settings.auto_reconnect, s.auto_reconnect) {
                self.settings_dirty = true;
                self.save_state();
            }
            if rtl_checkbox(ui, s, &mut self.state.settings.auto_discover, s.auto_discover) {
                self.settings_dirty = true;
                self.save_state();
            }
        });
        ui.add_space(8.0);

        // Local Proxy Ports & Tunnel DNS
        bento_frame(BORDER).show(ui, |ui| {
            rtl_section_label(ui, s, s.proxy_ports);
            ui.horizontal(|ui| {
                ui.label(RichText::new("SOCKS5").monospace().color(TEXT_SECONDARY));
                if ui.add(egui::TextEdit::singleline(&mut self.socks_text).desired_width(75.0)).changed() {
                    if let Ok(p) = self.socks_text.parse::<u16>() {
                        self.state.settings.socks_port = p;
                        self.settings_dirty = true;
                        self.save_state();
                    }
                }
                ui.label(RichText::new("HTTP").monospace().color(TEXT_SECONDARY));
                if ui.add(egui::TextEdit::singleline(&mut self.http_text).desired_width(75.0)).changed() {
                    if let Ok(p) = self.http_text.parse::<u16>() {
                        self.state.settings.http_port = p;
                        self.settings_dirty = true;
                        self.save_state();
                    }
                }
            });
            ui.add_space(4.0);
            rtl_section_label(ui, s, s.tunnel_dns_label);
            ui.horizontal(|ui| {
                if ui.add(egui::TextEdit::singleline(&mut self.dns_text).desired_width(140.0)).changed() {
                    self.state.settings.remote_dns = self.dns_text.clone();
                    self.settings_dirty = true;
                    self.save_state();
                }
                for preset in ["1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"] {
                    let sel = self.state.settings.remote_dns == preset;
                    if ui
                        .add(
                            egui::Button::new(RichText::new(preset).monospace().size(10.5))
                                .fill(if sel { COFFEE_DIM } else { ELEVATED })
                                .stroke(Stroke::new(1.0_f32, if sel { COFFEE } else { BORDER })),
                        )
                        .clicked()
                    {
                        self.dns_text = preset.to_string();
                        self.state.settings.remote_dns = preset.to_string();
                        self.settings_dirty = true;
                        self.save_state();
                    }
                }
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Pipeline").monospace().color(TEXT_SECONDARY).size(11.5));
                if ui.add(egui::TextEdit::singleline(&mut self.pipe_text).desired_width(64.0)).changed() {
                    if let Ok(v) = self.pipe_text.parse::<usize>() {
                        self.state.settings.pipeline = v.clamp(1, 256);
                        self.settings_dirty = true;
                        self.save_state();
                    }
                }
                ui.label(RichText::new("EDNS").monospace().color(TEXT_SECONDARY).size(11.5));
                if ui.add(egui::TextEdit::singleline(&mut self.edns_text).desired_width(64.0)).changed() {
                    if let Ok(v) = self.edns_text.parse::<u16>() {
                        self.state.settings.edns_udp_size = v.clamp(512, 4096);
                        self.settings_dirty = true;
                        self.save_state();
                    }
                }
            });
        });
        ui.add_space(8.0);

        // Minimal Creator Card (exact match to Android SettingsScreen.kt — no raw URL!)
        bento_frame(COFFEE.linear_multiply(0.65)).show(ui, |ui| {
            rtl_section_label(ui, s, s.creator_section);
            ui.add_space(2.0);
            rtl_label(ui, s, s.creator_name, 13.5, TEXT_PRIMARY, true);
            ui.add_space(8.0);
            if ui
                .add(
                    egui::Button::new(RichText::new(s.github_developer).color(TEXT_PRIMARY).strong())
                        .fill(COFFEE_DEEP)
                        .min_size(Vec2::new(ui.available_width(), 38.0))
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
            let back_txt = if s.is_fa {
                format!("{} →", s.t(s.back))
            } else {
                format!("← {}", s.t(s.back))
            };
            if ui.button(back_txt).clicked() {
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
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.log_filter)
                    .hint_text(s.t(s.filter_logs_hint))
                    .desired_width(140.0),
            );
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
                let diag = format!(
                    "ReiDns Desktop v{}\nState: {:?}\nActive Resolvers: {:?}\nCached Resolvers: {:?}\nLogs:\n{}",
                    reidns::VERSION,
                    snap.as_ref().map(|x| x.state),
                    self.state.active_resolvers,
                    self.state.cached_resolvers,
                    entries
                        .iter()
                        .map(|e| format!("[{:?}] [{}] {}", e.level, e.tag, e.msg))
                        .collect::<Vec<_>>()
                        .join("\n")
                );
                self.backend.save_diagnostics(diag);
            }
            if ui.button(s.t(s.clear_logs)).clicked() {
                self.backend.logs.clear();
            }
        });
        ui.add_space(6.0);

        let q = self.log_filter.trim().to_ascii_lowercase();
        bento_frame(BORDER).show(ui, |ui| {
            for e in entries.iter().rev().take(250) {
                if !q.is_empty()
                    && !e.msg.to_ascii_lowercase().contains(&q)
                    && !e.tag.to_ascii_lowercase().contains(&q)
                {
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

fn rtl_section_label(ui: &mut Ui, s: &Strings, raw: &str) {
    let txt = s.t(raw);
    if s.is_fa {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(txt).color(TEXT_MUTED).size(11.0).strong());
        });
    } else {
        ui.label(RichText::new(txt).color(TEXT_MUTED).size(10.5).strong());
    }
}

fn rtl_label(ui: &mut Ui, s: &Strings, raw: &str, size: f32, color: Color32, bold: bool) {
    let txt = if crate::rtl::has_rtl(raw) { s.t(raw) } else { raw.to_string() };
    let mut rt = RichText::new(txt).color(color).size(size);
    if bold {
        rt = rt.strong();
    }
    if s.is_fa {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(rt);
        });
    } else {
        ui.label(rt);
    }
}

fn rtl_label_wrap(ui: &mut Ui, s: &Strings, raw: &str, size: f32, color: Color32, max_chars: usize) {
    let txt = s.t_wrap(raw, max_chars);
    if s.is_fa {
        ui.with_layout(Layout::top_down(Align::Max), |ui| {
            for line in txt.lines() {
                ui.label(RichText::new(line).color(color).size(size));
            }
        });
    } else {
        ui.label(RichText::new(txt).color(color).size(size));
    }
}

fn rtl_checkbox(ui: &mut Ui, s: &Strings, val: &mut bool, raw_label: &str) -> bool {
    let lbl = s.t(raw_label);
    if s.is_fa {
        let mut changed = false;
        ui.horizontal(|ui| {
            changed = ui.checkbox(val, "").changed();
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.label(RichText::new(lbl).color(TEXT_PRIMARY).size(12.5)).clicked() {
                    *val = !*val;
                    changed = true;
                }
            });
        });
        changed
    } else {
        ui.checkbox(val, RichText::new(lbl).color(TEXT_PRIMARY).size(12.5)).changed()
    }
}

fn segmented_two(ui: &mut Ui, left: &str, right: &str, left_selected: bool) -> Option<bool> {
    let mut picked = None;
    bento_frame_fill(ELEVATED, BORDER).show(ui, |ui| {
        ui.columns(2, |cols| {
            let b1 = egui::Button::new(
                RichText::new(left)
                    .color(if left_selected { TEXT_PRIMARY } else { TEXT_SECONDARY })
                    .size(12.0)
                    .strong(),
            )
            .fill(if left_selected { COFFEE_DEEP } else { Color32::TRANSPARENT })
            .stroke(Stroke::NONE)
            .rounding(Rounding::same(10.0))
            .min_size(Vec2::new(cols[0].available_width(), 30.0));
            if cols[0].add(b1).clicked() {
                picked = Some(true);
            }

            let b2 = egui::Button::new(
                RichText::new(right)
                    .color(if !left_selected { TEXT_PRIMARY } else { TEXT_SECONDARY })
                    .size(12.0)
                    .strong(),
            )
            .fill(if !left_selected { COFFEE_DEEP } else { Color32::TRANSPARENT })
            .stroke(Stroke::NONE)
            .rounding(Rounding::same(10.0))
            .min_size(Vec2::new(cols[1].available_width(), 30.0));
            if cols[1].add(b2).clicked() {
                picked = Some(false);
            }
        });
    });
    picked
}

fn segmented_three(ui: &mut Ui, a: &str, b: &str, c: &str, selected: usize) -> Option<usize> {
    let mut picked = None;
    bento_frame_fill(ELEVATED, BORDER).show(ui, |ui| {
        ui.columns(3, |cols| {
            for (idx, lbl) in [a, b, c].iter().enumerate() {
                let sel = selected == idx;
                let btn = egui::Button::new(
                    RichText::new(*lbl)
                        .color(if sel { TEXT_PRIMARY } else { TEXT_SECONDARY })
                        .size(11.5)
                        .strong(),
                )
                .fill(if sel { COFFEE_DEEP } else { Color32::TRANSPARENT })
                .stroke(Stroke::NONE)
                .rounding(Rounding::same(10.0))
                .min_size(Vec2::new(cols[idx].available_width(), 30.0));
                if cols[idx].add(btn).clicked() {
                    picked = Some(idx);
                }
            }
        });
    });
    picked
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

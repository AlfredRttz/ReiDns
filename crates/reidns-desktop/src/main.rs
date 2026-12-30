#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod backend;
mod qr;
mod rtl;
mod state;
mod strings;
mod sysproxy;
mod theme;

use egui::{FontData, FontDefinitions, FontFamily};
use std::sync::Arc;

const LOGO_PNG: &[u8] = include_bytes!("../../../android/app/src/main/res/drawable-nodpi/reidns_logo_mark.png");
const FONT_VAZIR_REG: &[u8] = include_bytes!("../../../android/app/src/main/res/font/vazirmatn_regular.ttf");
const FONT_VAZIR_MED: &[u8] = include_bytes!("../../../android/app/src/main/res/font/vazirmatn_medium.ttf");
const FONT_VAZIR_BOLD: &[u8] = include_bytes!("../../../android/app/src/main/res/font/vazirmatn_bold.ttf");

fn load_icon() -> Option<Arc<egui::IconData>> {
    let img = image::load_from_memory(LOGO_PNG).ok()?.into_rgba8();
    let (width, height) = img.dimensions();
    Some(Arc::new(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    }))
}

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    fonts
        .font_data
        .insert("vazirmatn_reg".to_owned(), FontData::from_static(FONT_VAZIR_REG));
    fonts
        .font_data
        .insert("vazirmatn_med".to_owned(), FontData::from_static(FONT_VAZIR_MED));
    fonts
        .font_data
        .insert("vazirmatn_bold".to_owned(), FontData::from_static(FONT_VAZIR_BOLD));

    if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
        prop.insert(0, "vazirmatn_med".to_owned());
        prop.insert(1, "vazirmatn_reg".to_owned());
    }
    if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
        mono.push("vazirmatn_reg".to_owned());
    }
    fonts
        .families
        .entry(FontFamily::Name("bold".into()))
        .or_default()
        .insert(0, "vazirmatn_bold".to_owned());

    ctx.set_fonts(fonts);
}

fn main() -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("ReiDns")
        .with_app_id("io.reidns.desktop")
        .with_inner_size([460.0, 840.0])
        .with_min_inner_size([400.0, 620.0]);
    if let Some(icon) = load_icon() {
        viewport = viewport.with_icon(icon);
    }

    // Safe OpenGL defaults (0 MSAA / 0 depth / Preferred hardware with software fallback)
    // prevent black windows on Windows VMs, Intel iGPUs, and Arch Linux Wayland/NVIDIA setups.
    let options = eframe::NativeOptions {
        viewport,
        hardware_acceleration: eframe::HardwareAcceleration::Preferred,
        multisampling: 0,
        depth_buffer: 0,
        stencil_buffer: 0,
        ..Default::default()
    };

    eframe::run_native(
        "ReiDns",
        options,
        Box::new(|cc| {
            setup_fonts(&cc.egui_ctx);
            theme::apply_espresso_theme(&cc.egui_ctx);
            Ok(Box::new(app::ReiDnsDesktopApp::new(cc)))
        }),
    )
}

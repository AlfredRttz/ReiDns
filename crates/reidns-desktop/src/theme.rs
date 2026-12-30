use egui::{Color32, Margin, Rounding, Stroke, Style, Visuals};

// Exact Espresso / Champagne-Gold SignalColors palette matching Android Theme.kt
pub const VOID: Color32 = Color32::from_rgb(0x12, 0x0B, 0x07);
pub const CARD: Color32 = Color32::from_rgb(0x1C, 0x12, 0x0C);
pub const ELEVATED: Color32 = Color32::from_rgb(0x28, 0x1B, 0x13);
pub const BORDER: Color32 = Color32::from_rgb(0x3C, 0x28, 0x1C);
pub const BORDER_BRIGHT: Color32 = Color32::from_rgb(0x5A, 0x3D, 0x2B);

pub const COFFEE: Color32 = Color32::from_rgb(0xAD, 0x74, 0x46);
pub const COFFEE_DEEP: Color32 = Color32::from_rgb(0x6E, 0x40, 0x20);
pub const COFFEE_DIM: Color32 = Color32::from_rgb(0x3A, 0x23, 0x14);
pub const AMBER: Color32 = Color32::from_rgb(0xD6, 0x9A, 0x52);
pub const AMBER_DIM: Color32 = Color32::from_rgb(0x38, 0x23, 0x0E);
pub const CORAL: Color32 = Color32::from_rgb(0xD9, 0x5B, 0x5B);
pub const CORAL_DIM: Color32 = Color32::from_rgb(0x38, 0x17, 0x15);
pub const ICE: Color32 = Color32::from_rgb(0xC2, 0xA3, 0x82);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xF5, 0xED, 0xE5);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(0xBF, 0xA8, 0x94);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x83, 0x6C, 0x5A);

pub fn apply_espresso_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.window_fill = VOID;
    visuals.panel_fill = VOID;
    visuals.faint_bg_color = CARD;
    visuals.extreme_bg_color = Color32::from_rgb(0x0D, 0x08, 0x05);
    visuals.code_bg_color = Color32::from_rgb(0x16, 0x0E, 0x09);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.window_rounding = Rounding::same(16.0);
    visuals.menu_rounding = Rounding::same(12.0);
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.hyperlink_color = AMBER;
    visuals.warn_fg_color = AMBER;
    visuals.error_fg_color = CORAL;

    visuals.selection.bg_fill = COFFEE_DEEP;
    visuals.selection.stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);

    let r10 = Rounding::same(10.0);
    visuals.widgets.noninteractive.bg_fill = CARD;
    visuals.widgets.noninteractive.weak_bg_fill = CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.rounding = r10;

    visuals.widgets.inactive.bg_fill = ELEVATED;
    visuals.widgets.inactive.weak_bg_fill = ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.rounding = r10;

    visuals.widgets.hovered.bg_fill = COFFEE_DIM;
    visuals.widgets.hovered.weak_bg_fill = COFFEE_DIM;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, COFFEE);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.2_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.rounding = r10;

    visuals.widgets.active.bg_fill = COFFEE_DEEP;
    visuals.widgets.active.weak_bg_fill = COFFEE_DEEP;
    visuals.widgets.active.bg_stroke = Stroke::new(1.2_f32, AMBER);
    visuals.widgets.active.fg_stroke = Stroke::new(1.2_f32, TEXT_PRIMARY);
    visuals.widgets.active.rounding = r10;

    visuals.widgets.open.bg_fill = ELEVATED;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, BORDER_BRIGHT);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.open.rounding = r10;

    let mut style: Style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.window_margin = Margin::same(14.0);
    style.spacing.scroll.bar_width = 7.0;
    ctx.set_style(style);
}

pub fn bento_frame(border_color: Color32) -> egui::Frame {
    egui::Frame::none()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, border_color))
        .rounding(Rounding::same(16.0))
        .inner_margin(Margin::same(14.0))
}

pub fn bento_frame_fill(fill: Color32, border_color: Color32) -> egui::Frame {
    egui::Frame::none()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border_color))
        .rounding(Rounding::same(14.0))
        .inner_margin(Margin::same(12.0))
}

use egui::{Color32, ColorImage, TextureHandle, TextureOptions};
use qrcode::QrCode;

pub fn build_qr_texture(ctx: &egui::Context, name: &str, data: &str) -> Result<TextureHandle, String> {
    let code = QrCode::new(data.as_bytes()).map_err(|e| format!("QR encode error: {e}"))?;
    let w = code.width();
    let quiet = 3usize;
    let scale = 6usize;
    let side = (w + quiet * 2) * scale;
    let mut pixels = vec![Color32::WHITE; side * side];

    for y in 0..w {
        for x in 0..w {
            if code[(x, y)] == qrcode::Color::Dark {
                let px = (x + quiet) * scale;
                let py = (y + quiet) * scale;
                for dy in 0..scale {
                    for dx in 0..scale {
                        pixels[(py + dy) * side + (px + dx)] = Color32::from_rgb(0x12, 0x0B, 0x07);
                    }
                }
            }
        }
    }

    let img = ColorImage {
        size: [side, side],
        pixels,
    };
    Ok(ctx.load_texture(name, img, TextureOptions::NEAREST))
}

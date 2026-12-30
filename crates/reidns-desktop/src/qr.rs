use egui::{Color32, ColorImage, TextureHandle, TextureOptions};
use qrcode::QrCode;
use std::path::Path;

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

/// Decodes a `reidns://` URI from a PNG/JPEG QR code image file (matching Android gallery import).
pub fn decode_qr_image(path: &Path) -> Result<String, String> {
    let dyn_img = image::open(path).map_err(|e| format!("Failed to open image: {e}"))?;
    let gray = dyn_img.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(gray);
    let grids = prepared.detect_grids();
    for grid in grids {
        if let Ok((_, content)) = grid.decode() {
            let trimmed = content.trim().to_string();
            if trimmed.starts_with("reidns://") {
                return Ok(trimmed);
            }
            if let Some(line) = trimmed.lines().map(str::trim).find(|l| l.starts_with("reidns://")) {
                return Ok(line.to_string());
            }
        }
    }
    Err("No valid reidns:// QR code found in image".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_valid_qr_without_panic() {
        let code = QrCode::new(b"reidns://test@t.example.com").unwrap();
        assert!(code.width() >= 21);
    }
}

use unicode_bidi::{BidiInfo, Level};

/// Presentation Forms table: (isolated, final, initial, medial). 0 = form unavailable.
fn letter_forms(c: char) -> Option<(u32, u32, u32, u32)> {
    Some(match c {
        '\u{0621}' => (0xFE80, 0, 0, 0),                // ء
        '\u{0622}' => (0xFE81, 0xFE82, 0, 0),           // آ
        '\u{0623}' => (0xFE83, 0xFE84, 0, 0),           // أ
        '\u{0624}' => (0xFE85, 0xFE86, 0, 0),           // ؤ
        '\u{0625}' => (0xFE87, 0xFE88, 0, 0),           // إ
        '\u{0626}' => (0xFE89, 0xFE8A, 0xFE8B, 0xFE8C), // ئ
        '\u{0627}' => (0xFE8D, 0xFE8E, 0, 0),           // ا
        '\u{0628}' => (0xFE8F, 0xFE90, 0xFE91, 0xFE92), // ب
        '\u{0629}' => (0xFE93, 0xFE94, 0, 0),           // ة
        '\u{062A}' => (0xFE95, 0xFE96, 0xFE97, 0xFE98), // ت
        '\u{062B}' => (0xFE99, 0xFE9A, 0xFE9B, 0xFE9C), // ث
        '\u{062C}' => (0xFE9D, 0xFE9E, 0xFE9F, 0xFEA0), // ج
        '\u{062D}' => (0xFEA1, 0xFEA2, 0xFEA3, 0xFEA4), // ح
        '\u{062E}' => (0xFEA5, 0xFEA6, 0xFEA7, 0xFEA8), // خ
        '\u{062F}' => (0xFEA9, 0xFEAA, 0, 0),           // د
        '\u{0630}' => (0xFEAB, 0xFEAC, 0, 0),           // ذ
        '\u{0631}' => (0xFEAD, 0xFEAE, 0, 0),           // ر
        '\u{0632}' => (0xFEAF, 0xFEB0, 0, 0),           // ز
        '\u{0633}' => (0xFEB1, 0xFEB2, 0xFEB3, 0xFEB4), // س
        '\u{0634}' => (0xFEB5, 0xFEB6, 0xFEB7, 0xFEB8), // ش
        '\u{0635}' => (0xFEB9, 0xFEBA, 0xFEBB, 0xFEBC), // ص
        '\u{0636}' => (0xFEBD, 0xFEBE, 0xFEBF, 0xFEC0), // ض
        '\u{0637}' => (0xFEC1, 0xFEC2, 0xFEC3, 0xFEC4), // ط
        '\u{0638}' => (0xFEC5, 0xFEC6, 0xFEC7, 0xFEC8), // ظ
        '\u{0639}' => (0xFEC9, 0xFECA, 0xFECB, 0xFECC), // ع
        '\u{063A}' => (0xFECD, 0xFECE, 0xFECF, 0xFED0), // غ
        '\u{0640}' => (0x0640, 0x0640, 0x0640, 0x0640), // tatweel
        '\u{0641}' => (0xFED1, 0xFED2, 0xFED3, 0xFED4), // ف
        '\u{0642}' => (0xFED5, 0xFED6, 0xFED7, 0xFED8), // ق
        '\u{0643}' => (0xFED9, 0xFEDA, 0xFEDB, 0xFEDC), // ك
        '\u{0644}' => (0xFEDD, 0xFEDE, 0xFEDF, 0xFEE0), // ل
        '\u{0645}' => (0xFEE1, 0xFEE2, 0xFEE3, 0xFEE4), // م
        '\u{0646}' => (0xFEE5, 0xFEE6, 0xFEE7, 0xFEE8), // ن
        '\u{0647}' => (0xFEE9, 0xFEEA, 0xFEEB, 0xFEEC), // ه
        '\u{0648}' => (0xFEED, 0xFEEE, 0, 0),           // و
        '\u{0649}' => (0xFEEF, 0xFEF0, 0, 0),           // ى
        '\u{064A}' => (0xFEF1, 0xFEF2, 0xFEF3, 0xFEF4), // ي
        // Persian letters (Arabic Presentation Forms-A)
        '\u{067E}' => (0xFB56, 0xFB57, 0xFB58, 0xFB59), // پ
        '\u{0686}' => (0xFB7A, 0xFB7B, 0xFB7C, 0xFB7D), // چ
        '\u{0698}' => (0xFB8A, 0xFB8B, 0, 0),           // ژ
        '\u{06A9}' => (0xFB8E, 0xFB8F, 0xFB90, 0xFB91), // ک
        '\u{06AF}' => (0xFB92, 0xFB93, 0xFB94, 0xFB95), // گ
        '\u{06CC}' => (0xFBFC, 0xFBFD, 0xFBFE, 0xFBFF), // ی
        _ => return None,
    })
}

fn is_transparent(c: char) -> bool {
    matches!(c, '\u{064B}'..='\u{065F}' | '\u{0670}')
}

fn joins_next(c: char) -> bool {
    matches!(letter_forms(c), Some((_, _, init, _)) if init != 0)
}

fn joins_prev(c: char) -> bool {
    matches!(letter_forms(c), Some((_, fin, _, _)) if fin != 0)
}

fn lam_alef(alef: char, connected_prev: bool) -> Option<char> {
    let pair = match alef {
        '\u{0622}' => (0xFEF5, 0xFEF6),
        '\u{0623}' => (0xFEF7, 0xFEF8),
        '\u{0625}' => (0xFEF9, 0xFEFA),
        '\u{0627}' => (0xFEFB, 0xFEFC),
        _ => return None,
    };
    char::from_u32(if connected_prev { pair.1 } else { pair.0 })
}

fn mirror_char(c: char) -> char {
    match c {
        '(' => ')',
        ')' => '(',
        '[' => ']',
        ']' => '[',
        '{' => '}',
        '}' => '{',
        '<' => '>',
        '>' => '<',
        _ => c,
    }
}

pub fn has_rtl(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\u{0600}'..='\u{06FF}'
                | '\u{0750}'..='\u{077F}'
                | '\u{FB50}'..='\u{FDFF}'
                | '\u{FE70}'..='\u{FEFF}'
        )
    })
}

/// Reshapes Persian/Arabic contextual letter forms and applies Unicode BiDi visual reordering
/// for a single visual line so stock egui/Vazirmatn renders connected, properly ordered RTL text.
pub fn shape_line(line: &str) -> String {
    if !has_rtl(line) {
        return line.to_string();
    }
    let chars: Vec<char> = line.chars().collect();
    let mut shaped = String::with_capacity(line.len() * 2);

    let prev_non_transparent = |idx: usize| -> Option<char> {
        let mut j = idx;
        while j > 0 {
            j -= 1;
            let ch = chars[j];
            if is_transparent(ch) {
                continue;
            }
            return Some(ch);
        }
        None
    };

    let next_non_transparent = |idx: usize| -> Option<char> {
        let mut j = idx + 1;
        while j < chars.len() {
            let ch = chars[j];
            if is_transparent(ch) {
                j += 1;
                continue;
            }
            return Some(ch);
        }
        None
    };

    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\u{200C}' {
            i += 1;
            continue;
        }
        if c == '\u{0644}' {
            if let Some(nxt) = next_non_transparent(i) {
                let conn_prev = prev_non_transparent(i).map(joins_next).unwrap_or(false);
                if let Some(lig) = lam_alef(nxt, conn_prev) {
                    shaped.push(lig);
                    i += 1;
                    while i < chars.len() && is_transparent(chars[i]) {
                        shaped.push(chars[i]);
                        i += 1;
                    }
                    i += 1;
                    continue;
                }
            }
        }

        if let Some((iso, fin, init, med)) = letter_forms(c) {
            let conn_prev = prev_non_transparent(i).map(joins_next).unwrap_or(false) && fin != 0;
            let conn_next = next_non_transparent(i).map(joins_prev).unwrap_or(false) && init != 0;
            let code = match (conn_prev, conn_next) {
                (true, true) if med != 0 => med,
                (true, _) if fin != 0 => fin,
                (_, true) if init != 0 => init,
                _ => iso,
            };
            shaped.push(char::from_u32(code).unwrap_or(c));
        } else {
            shaped.push(c);
        }
        i += 1;
    }

    let bidi = BidiInfo::new(&shaped, Some(Level::rtl()));
    if let Some(para) = bidi.paragraphs.first() {
        let line_range = para.range.clone();
        let (levels, runs) = bidi.visual_runs(para, line_range);
        let mut out = String::with_capacity(shaped.len());
        for run in runs {
            let slice = &shaped[run.clone()];
            if levels[run.start].is_rtl() {
                for ch in slice.chars().rev() {
                    out.push(mirror_char(ch));
                }
            } else {
                out.push_str(slice);
            }
        }
        out
    } else {
        shaped
    }
}

pub fn shape_text(text: &str) -> String {
    if !has_rtl(text) {
        return text.to_string();
    }
    text.lines().map(shape_line).collect::<Vec<_>>().join("\n")
}

/// Wraps RTL text logically by word count/char width BEFORE BiDi visual reordering,
/// preventing egui's LTR wrapper from reversing line order on multi-line Persian labels.
pub fn shape_wrapped(text: &str, max_chars: usize) -> String {
    if !has_rtl(text) {
        return text.to_string();
    }
    let cap = max_chars.max(12);
    let mut lines = Vec::new();
    for para in text.lines() {
        let mut cur = String::new();
        let mut cur_len = 0usize;
        for word in para.split_whitespace() {
            let wlen = word.chars().count();
            if cur_len > 0 && cur_len + 1 + wlen > cap {
                lines.push(shape_line(&cur));
                cur.clear();
                cur_len = 0;
            }
            if cur_len > 0 {
                cur.push(' ');
                cur_len += 1;
            }
            cur.push_str(word);
            cur_len += wlen;
        }
        if !cur.is_empty() || para.is_empty() {
            lines.push(shape_line(&cur));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_pure_ltr_untouched() {
        assert_eq!(shape_text("127.0.0.1:10808"), "127.0.0.1:10808");
        assert_eq!(shape_text("ReiDns v0.1.0"), "ReiDns v0.1.0");
    }

    #[test]
    fn shapes_persian_letters_and_zwnj() {
        let s = shape_line("سلام");
        assert_ne!(s, "سلام");
        assert_eq!(s.chars().next(), Some('\u{FEE1}'));
        assert!(s.contains('\u{FEFC}'));
        let w = shape_line("ساخته‌شده");
        assert!(!w.is_empty());
        assert!(w.contains('\u{FEEA}') || w.contains('\u{FEE9}'));
    }

    #[test]
    fn preserves_ltr_tokens_in_rtl_sentence() {
        let out = shape_line("پورت SOCKS5");
        assert!(out.contains("SOCKS5"), "expected intact SOCKS5 in {out:?}");
    }

    #[test]
    fn wraps_persian_logically_before_bidi() {
        let out = shape_wrapped("ابتدا یک پروفایل سرور اضافه یا وارد کنید سپس متصل شوید", 22);
        let parts: Vec<&str> = out.lines().collect();
        assert!(parts.len() >= 2, "expected multiple wrapped lines, got {out:?}");
        // First logical word "ابتدا" must be on line 0, not pushed to the last line!
        let first_word = shape_line("ابتدا");
        assert!(parts[0].contains(&first_word), "line 0 should contain first word: {parts:?}");
    }
}

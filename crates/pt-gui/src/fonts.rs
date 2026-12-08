//! CJK font fallback.
//!
//! egui's bundled fonts (Hack / Ubuntu-Light / Noto Emoji) only cover Latin,
//! Cyrillic and a handful of symbols, so any CJK text -- terminal output,
//! SFTP file names, UI labels -- is drawn as "tofu" boxes. This module looks
//! for a system CJK font and appends it as the lowest-priority fallback for
//! both the proportional and the monospace family, which fixes the terminal
//! grid and the regular widgets at once.

use eframe::egui;
use egui::epaint::text::{FontInsert, FontPriority, InsertFontFamily};
use std::path::PathBuf;

/// Font files that ship with Windows / macOS / common Linux desktop setups.
/// `.ttc` collections are fine: `FontData::index` selects the face inside the
/// file (ab_glyph supports collections).
const SYSTEM_FONTS: &[&str] = &[
    // Windows
    "msyh.ttc",      // Microsoft YaHei (微软雅黑, Win8+)
    "msyh.ttf",      // Microsoft YaHei (Win7 layout)
    "simhei.ttf",    // SimHei (黑体)
    "simsun.ttc",    // SimSun (宋体)
    "Deng.ttf",      // DengXian (等线)
    // macOS
    "/System/Library/Fonts/PingFang.ttc",
    "/System/Library/Fonts/Hiragino Sans GB.ttc",
    "/System/Library/Fonts/STHeiti Light.ttc",
    // Linux
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    "/usr/share/fonts/truetype/arphic/uming.ttc",
];

/// Resolve the candidate list to existing absolute paths, Windows font names
/// first (they live in `%WINDIR%\Fonts`, not in the list directory itself).
fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let win_fonts = std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .map(|w| w.join("Fonts"))
        .unwrap_or_else(|| PathBuf::from("C:/Windows/Fonts"));
    for name in SYSTEM_FONTS {
        let p = if name.starts_with('/') {
            PathBuf::from(name)
        } else {
            win_fonts.join(name)
        };
        if p.is_file() {
            out.push(p);
        }
    }
    out
}

/// Install the first usable CJK font as a fallback. Returns the font path that
/// was installed, or `None` when no system font could be found/read.
pub fn install(ctx: &egui::Context) -> Option<PathBuf> {
    for path in candidates() {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let mut data = egui::FontData::from_owned(bytes);
        data.index = 0;
        ctx.add_font(FontInsert::new(
            "cjk-fallback",
            data,
            vec![
                InsertFontFamily {
                    family: egui::FontFamily::Proportional,
                    priority: FontPriority::Lowest,
                },
                InsertFontFamily {
                    family: egui::FontFamily::Monospace,
                    priority: FontPriority::Lowest,
                },
            ],
        ));
        return Some(path);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The whole point of the fallback: after installing it, egui must be able
    /// to resolve CJK codepoints in both families (terminal uses Monospace,
    /// SFTP list and buttons use Proportional).
    #[test]
    fn cjk_fallback_covers_chinese() {
        let ctx = egui::Context::default();
        let Some(path) = install(&ctx) else {
            eprintln!("no system CJK font available, skipping");
            return;
        };
        eprintln!("using font: {}", path.display());
        // Fonts only exist after a pass; the inserted font becomes active on
        // the pass after that.
        let _ = ctx.run(Default::default(), |_| {});
        let _ = ctx.run(Default::default(), |_| {});
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            let id = egui::FontId::new(14.0, family.clone());
            let ok = ctx.fonts_mut(|f| f.has_glyphs(&id, "中文测试目录"));
            assert!(ok, "{family:?} has no CJK glyphs");
        }
    }
}

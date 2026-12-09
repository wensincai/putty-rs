//! Xresources terminal colour schemes.
//!
//! 192 embedded schemes from iTerm2-Color-Schemes and Tabby (MIT), copied from
//! Motty's `internal/workbench/schemes` with its LICENSE. See
//! `assets/schemes/LICENSE` for the upstream copyright notices.

use eframe::egui;

use crate::schemes_data::{SchemeFile, SCHEME_FILES};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scheme {
    pub name: String,
    pub foreground: egui::Color32,
    pub background: egui::Color32,
    pub cursor: egui::Color32,
    pub colors: [egui::Color32; 16],
}

fn parse_hex(s: &str) -> Option<egui::Color32> {
    let s = s.trim().trim_start_matches('#');
    match s.len() {
        3 => {
            let r = u8::from_str_radix(&s[0..1], 16).ok()? * 17;
            let g = u8::from_str_radix(&s[1..2], 16).ok()? * 17;
            let b = u8::from_str_radix(&s[2..3], 16).ok()? * 17;
            Some(egui::Color32::from_rgb(r, g, b))
        }
        6 => {
            let r = u8::from_str_radix(&s[0..2], 16).ok()?;
            let g = u8::from_str_radix(&s[2..4], 16).ok()?;
            let b = u8::from_str_radix(&s[4..6], 16).ok()?;
            Some(egui::Color32::from_rgb(r, g, b))
        }
        12 => {
            let r = u8::from_str_radix(&s[0..2], 16).ok()?;
            let g = u8::from_str_radix(&s[4..6], 16).ok()?;
            let b = u8::from_str_radix(&s[8..10], 16).ok()?;
            Some(egui::Color32::from_rgb(r, g, b))
        }
        _ => None,
    }
}

/// Parse an Xresources file. Returns `None` when the required keys are absent
/// or a colour cannot be decoded, so a bad scheme cannot break the UI.
pub fn parse(name: &str, text: &str) -> Option<Scheme> {
    let mut foreground = None;
    let mut background = None;
    let mut cursor = None;
    let mut colors = [None; 16];
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().trim_start_matches('*').trim_start_matches('.');
        let value = value.trim();
        match key {
            "foreground" => foreground = parse_hex(value),
            "background" => background = parse_hex(value),
            "cursorColor" => cursor = parse_hex(value),
            _ if key.starts_with("color") => {
                if let Ok(i) = key[5..].parse::<usize>() {
                    if i < 16 {
                        colors[i] = parse_hex(value);
                    }
                }
            }
            _ => {}
        }
    }
    let colors = colors.into_iter().collect::<Option<Vec<_>>>()?;
    let mut array = [egui::Color32::BLACK; 16];
    array.copy_from_slice(&colors);
    Some(Scheme {
        name: name.to_string(),
        foreground: foreground?,
        background: background?,
        cursor: cursor.unwrap_or(foreground?),
        colors: array,
    })
}

pub fn all() -> Vec<Scheme> {
    SCHEME_FILES
        .iter()
        .filter_map(|SchemeFile { name, text }| parse(name, text))
        .collect()
}

impl Scheme {
    pub fn palette(&self, idx: u8) -> egui::Color32 {
        if idx < 16 {
            self.colors[idx as usize]
        } else {
            crate::palette(idx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sample_xresources() {
        let text = "! comment\n*.foreground: #f8f8f2\n*.background: #1e1f29\n*.cursorColor: #bbb\n*.color0: #000000\n*.color15: #fff\n";
        // A partial palette is rejected: every ANSI colour must be present.
        assert!(parse("partial", text).is_none());
    }

    #[test]
    fn all_schemes_parse() {
        let schemes = all();
        assert!(
            schemes.len() >= 190,
            "only {} schemes parsed",
            schemes.len()
        );
        assert!(schemes.iter().any(|s| s.name == "Dracula"));
        assert!(schemes
            .iter()
            .all(|s| s.colors[0] != egui::Color32::TRANSPARENT));
    }

    #[test]
    fn hex_forms() {
        assert_eq!(parse_hex("#fff"), Some(egui::Color32::WHITE));
        assert_eq!(parse_hex("#ff0000"), Some(egui::Color32::RED));
        assert_eq!(parse_hex("nope"), None);
    }
}

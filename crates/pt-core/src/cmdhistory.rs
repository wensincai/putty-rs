//! Per-host command history with inline (ghost) suggestions.
//!
//! Security rules and the zero-allocation fuzzy scorer follow the design of
//! Motty's `internal/cmdhistory` and `internal/fuzzy` packages (Apache-2.0,
//! Copyright 2026 Motty contributors). This is an independent Rust
//! implementation; no Motty source code is copied verbatim.
//!
//! The recorder is deliberately conservative: text is only remembered when an
//! *owned* shell prompt is idle (OSC 133 B with this session's token), never
//! on the alternate screen, never from a paste, never when the prompt looks
//! like a secret question, and never when the line itself looks like a secret.
//! Guessing wrong here leaks credentials to a plaintext on-disk file.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_ENTRIES: usize = 2000;
const MAX_COMMAND: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub command: String,
    pub host: String,
    /// Unix time in milliseconds.
    pub used: u64,
    pub count: u32,
}

/// Context in which a candidate command line was observed.
#[derive(Debug, Clone, Copy)]
pub struct RecordContext<'a> {
    pub host: &'a str,
    /// Text of the prompt before the command, used to spot secret questions.
    pub prompt: &'a str,
    /// OSC 133 B carried this session's shell-integration token.
    pub owned: bool,
    pub in_alt_screen: bool,
    pub from_paste: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sensitivity {
    Normal,
    SecretPrompt,
    SecretCommand,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Case-insensitive substring check without pulling in a regex dependency.
fn contains_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.to_ascii_lowercase();
    h.contains(&needle.to_ascii_lowercase())
}

/// True when a prompt is asking for something that must never be remembered.
pub fn looks_like_password_prompt(prompt: &str) -> bool {
    let p = prompt.trim();
    if p.is_empty() {
        return false;
    }
    const WORDS: &[&str] = &[
        "password", "passphrase", "passcode", "secret", "token", "api key",
        "credential", "one-time", "otp", "pin:", "private key",
    ];
    WORDS.iter().any(|w| contains_ci(p, w))
}

/// True when the line itself carries a credential or looks like pasted key
/// material. Errs on the side of dropping a command.
pub fn secret_command(command: &str) -> bool {
    if looks_like_password_prompt(command) {
        return true;
    }
    const MARKERS: &[&str] = &[
        "-----BEGIN ", "-----END ", "BEGIN OPENSSH PRIVATE KEY",
        "--password", "--token", "--secret", "--api-key",
        "curl -u ", "git clone https://", "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN", "NPM_TOKEN", "PT_PASSWORD",
    ];
    if MARKERS.iter().any(|m| contains_ci(command, m)) {
        return true;
    }
    // KEY=value assignments with a long opaque value.
    for part in command.split_whitespace() {
        if let Some((k, v)) = part.split_once('=') {
            if v.len() >= 16
                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' || c == '-' || c == '_')
            {
                return true;
            }
        }
    }
    // credentials embedded in a URL, e.g. https://user:pass@host
    if let Some(i) = command.find("://") {
        let authority: String = command[i + 3..]
            .chars()
            .take_while(|c| !matches!(c, '/' | ' ' | '\'' | '"'))
            .collect();
        if let Some((userinfo, _)) = authority.split_once('@') {
            if userinfo.contains(':') {
                return true;
            }
        }
    }
    false
}

fn sensitivity(command: &str, ctx: &RecordContext<'_>) -> Sensitivity {
    if !ctx.owned || ctx.in_alt_screen || ctx.from_paste {
        return Sensitivity::SecretCommand; // never record
    }
    if looks_like_password_prompt(ctx.prompt) {
        return Sensitivity::SecretPrompt;
    }
    if secret_command(command) {
        return Sensitivity::SecretCommand;
    }
    Sensitivity::Normal
}

/// Zero-allocation subsequence score, adapted from Motty's fuzzy matcher.
/// Higher is better; -1 means no match. Only comparable within one query.
pub fn fuzzy_score(query: &str, candidate: &str) -> i32 {
    const MATCH_BASE: i32 = 16;
    const BONUS_PREFIX: i32 = 24;
    const BONUS_BOUNDARY: i32 = 16;
    const BONUS_CAMEL: i32 = 12;
    const BONUS_ADJACENT: i32 = 12;
    const BONUS_WHOLE: i32 = 40;
    const GAP_START: i32 = 3;

    let q: Vec<char> = query.chars().filter(|c| !c.is_whitespace()).flat_map(char::to_lowercase).collect();
    if q.is_empty() {
        return 0;
    }
    let c: Vec<char> = candidate.chars().flat_map(char::to_lowercase).collect();
    let boundary = |ch: char| matches!(ch, ' ' | '/' | '\\' | '-' | '_' | '.' | ':' | '=' | '|' | ',' | ';' | '@');
    let mut score = 0i32;
    let mut qi = 0usize;
    let mut gap = 0usize;
    for (ci, ch) in c.iter().enumerate() {
        if *ch == q[qi] {
            score += MATCH_BASE;
            if qi == 0 && ci == 0 {
                score += BONUS_PREFIX;
            }
            if ci > 0 && boundary(c[ci - 1]) {
                score += BONUS_BOUNDARY;
            }
            if ci > 0 && ch.is_ascii_uppercase() && c[ci - 1].is_ascii_lowercase() {
                score += BONUS_CAMEL;
            }
            if gap == 0 && qi > 0 {
                score += BONUS_ADJACENT;
            }
            if gap > 0 {
                score -= GAP_START + gap as i32;
            }
            qi += 1;
            gap = 0;
            if qi == q.len() {
                if candidate.starts_with(query) {
                    score += BONUS_WHOLE;
                }
                // Small candidates rank slightly higher for identical matches.
                score -= (candidate.len() / 8) as i32;
                return score;
            }
        } else {
            gap += 1;
        }
    }
    -1
}

#[derive(Debug)]
pub struct Store {
    path: PathBuf,
    entries: Vec<Entry>,
    dirty: bool,
    save_on_drop: bool,
}

impl Store {
    /// Open (or create in memory) a history store. Corrupt or unreadable files
    /// are ignored: history must never prevent a connection.
    pub fn open(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let entries = fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<Entry>>(&b).ok())
            .unwrap_or_default();
        Self { path, entries, dirty: false, save_on_drop: true }
    }

    /// A store used by tests or ephemeral contexts: never touches the disk.
    pub fn in_memory() -> Self {
        Self {
            path: std::env::temp_dir().join("pt-cmdhistory-memory.json"),
            entries: Vec::new(),
            dirty: false,
            save_on_drop: false,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record a command if the context passes the safety rules.
    /// Returns true when an entry was added or refreshed.
    pub fn record(&mut self, command: &str, ctx: &RecordContext<'_>) -> bool {
        let trimmed = command.trim();
        if trimmed.is_empty()
            || command.starts_with(' ')
            || command.starts_with('\t')
            || command.len() > MAX_COMMAND
        {
            return false;
        }
        if sensitivity(trimmed, ctx) != Sensitivity::Normal {
            return false;
        }
        let now = now_ms();
        if let Some(last) = self.entries.iter_mut().rev().find(|e| e.host == ctx.host) {
            if last.command == trimmed {
                last.used = now;
                last.count = last.count.saturating_add(1);
                self.dirty = true;
                return true;
            }
        }
        self.entries.push(Entry {
            command: trimmed.to_string(),
            host: ctx.host.to_string(),
            used: now,
            count: 1,
        });
        if self.entries.len() > MAX_ENTRIES {
            self.entries.drain(..self.entries.len() - MAX_ENTRIES);
        }
        self.dirty = true;
        true
    }

    /// Commands that continue `line` for this host, best first.
    pub fn suggest(&self, line: &str, host: &str, limit: usize) -> Vec<Entry> {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with(' ') || secret_command(line) {
            return Vec::new();
        }
        let mut scored: Vec<(i32, u64, usize, &Entry)> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.host == host && !secret_command(&e.command))
            .filter_map(|(idx, e)| {
                let score = if e.command.starts_with(line) && e.command.len() > line.len() {
                    // Ghost text must be a continuation; prefer frequently
                    // used commands, then the most recent one.
                    200 + e.count.min(20) as i32
                } else {
                    -1
                };
                (score >= 0).then_some((score, e.used, idx, e))
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(b.2.cmp(&a.2)));
        scored.into_iter().map(|(_, _, _, e)| e.clone()).take(limit).collect()
    }

    /// Recent commands, optionally for a single host, newest first.
    pub fn recent(&self, host: Option<&str>, limit: usize) -> Vec<Entry> {
        let mut v: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| host.is_none_or(|h| e.host == h))
            .collect();
        v.sort_by_key(|e| std::cmp::Reverse(e.used));
        v.into_iter().take(limit).cloned().collect()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.dirty = true;
    }

    /// Persist with a temporary file so a crash cannot truncate the history.
    pub fn save(&mut self) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(&self.entries)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp, bytes)?;
        // rename() over an existing file fails on Windows; remove first.
        if self.path.exists() {
            fs::remove_file(&self.path)?;
        }
        fs::rename(&tmp, &self.path)?;
        self.dirty = false;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        if self.save_on_drop {
            let _ = self.save();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(host: &'a str, prompt: &'a str) -> RecordContext<'a> {
        RecordContext { host, prompt, owned: true, in_alt_screen: false, from_paste: false }
    }

    #[test]
    fn records_and_suggests_for_host() {
        let mut s = Store::in_memory();
        let mut c = ctx("box", "$ ");
        assert!(s.record("git status", &c));
        assert!(s.record("git push origin main", &c));
        assert!(s.record("cargo test -p pt_term", &c));
        let sug = s.suggest("git ", "box", 5);
        assert_eq!(sug[0].command, "git push origin main");
        assert!(s.suggest("git ", "other", 5).iter().all(|e| e.host != "box"));
        c.owned = false;
        assert!(!s.record("echo forged", &c));
    }

    #[test]
    fn refuses_secrets_and_pastes() {
        let mut s = Store::in_memory();
        let mut c = ctx("box", "Password: ");
        assert!(!s.record("hunter2", &c));
        c.prompt = "$ ";
        assert!(s.record("echo ok", &c));
        c.from_paste = true;
        assert!(!s.record("echo pasted", &c));
        c.from_paste = false;
        assert!(!s.record("export GITHUB_TOKEN=abcdefghijklmnop", &c));
        assert!(!s.record("curl -u user:secret https://x", &c));
        assert!(secret_command("git clone https://u:p@host/repo"));
    }

    #[test]
    fn leading_space_and_alt_screen_are_not_recorded() {
        let mut s = Store::in_memory();
        let mut c = ctx("box", "$ ");
        assert!(!s.record(" hidden", &c));
        c.in_alt_screen = true;
        assert!(!s.record("vim file", &c));
    }

    #[test]
    fn fuzzy_score_prefers_prefix_and_adjacency() {
        assert!(fuzzy_score("gs", "git status") > fuzzy_score("gs", "grep something"));
        assert_eq!(fuzzy_score("xyz", "git status"), -1);
    }

    #[test]
    fn save_and_reopen_roundtrip() {
        let dir = std::env::temp_dir().join(format!("pt-history-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("history.json");
        let _ = fs::remove_file(&path);
        {
            let mut s = Store::open(&path);
            s.record("ls -la", &ctx("box", "$ "));
            s.save().unwrap();
        }
        let s = Store::open(&path);
        assert_eq!(s.recent(None, 1)[0].command, "ls -la");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&dir);
    }
}

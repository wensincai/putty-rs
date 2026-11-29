//! Shell integration events (OSC 7 / OSC 9;9 / OSC 133).
//!
//! Design adapted from Motty's `internal/term/cwd.go` and the OSC 133 handling
//! in `internal/term/parser.go` (Apache-2.0, Copyright 2026 Motty contributors).
//! Only the *protocol shape* is reused; this is an independent Rust
//! implementation.
//!
//! A shell that opts in emits `OSC 133;A` (prompt start), `OSC 133;B` (prompt
//! ready), `OSC 133;C` (command start) and `OSC 133;D;<code>` (command done).
//! Markers can carry a per-session token, e.g. `OSC 133;B;motty=<token>`.
//! When a token is configured, markers without a matching token are ignored:
//! a program running inside the terminal must not be able to forge a prompt
//! event and make the client record arbitrary text as a shell command.

/// A working directory reported by the shell. Treated strictly as data:
/// nothing here touches the filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cwd {
    /// Machine name from `file://host/path`; may be empty.
    pub host: String,
    /// Absolute, control-character-free path.
    pub path: String,
}

/// An event emitted while parsing remote output. `owned` is true when the
/// marker carried this session's token (or when no token is configured and the
/// marker arrived while our prompt was being drawn). Consumers that act on
/// the event — command history, folder following — should require `owned`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellEvent {
    PromptStart { owned: bool },
    PromptReady { owned: bool },
    CommandStart { owned: bool },
    CommandFinished { code: i32, owned: bool },
    CwdChanged { cwd: Cwd, owned: bool },
}

const MAX_CWD: usize = 2048;

/// Parse `file://host/path` from OSC 7.
pub fn parse_osc7(value: &str) -> Option<Cwd> {
    let rest = value.strip_prefix("file://")?;
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if path.is_empty() || value.len() > MAX_CWD {
        return None;
    }
    if value.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(Cwd { host: percent_decode(host), path: percent_decode(path) })
}

/// Parse the native-path form used by Windows Terminal / ConEmu (OSC 9;9).
pub fn parse_windows_cwd(value: &str) -> Option<Cwd> {
    let v = value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(value);
    let drive = v.len() >= 3
        && v.as_bytes()[0].is_ascii_alphabetic()
        && v.as_bytes()[1] == b':'
        && (v.as_bytes()[2] == b'\\' || v.as_bytes()[2] == b'/');
    let unc = v.starts_with("\\\\") && v.len() > 2;
    if (!drive && !unc) || v.len() > MAX_CWD || v.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(Cwd { host: String::new(), path: v.to_string() })
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(a), Some(b)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(a * 16 + b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc7_parses_host_and_path() {
        assert_eq!(
            parse_osc7("file://server/home/alice"),
            Some(Cwd { host: "server".into(), path: "/home/alice".into() })
        );
        assert_eq!(
            parse_osc7("file://host/C:/Users/me"),
            Some(Cwd { host: "host".into(), path: "/C:/Users/me".into() })
        );
    }

    #[test]
    fn osc7_percent_decodes_and_rejects_controls() {
        let c = parse_osc7("file://h/home/a%20b").unwrap();
        assert_eq!(c.path, "/home/a b");
        assert_eq!(parse_osc7("file://h/home/a\nb"), None);
        assert_eq!(parse_osc7("file://h/"), Some(Cwd { host: "h".into(), path: "/".into() }));
        assert_eq!(parse_osc7("garbage"), None);
    }

    #[test]
    fn windows_cwd_accepts_drive_and_unc() {
        assert!(parse_windows_cwd(r"C:\Users\me").is_some());
        assert!(parse_windows_cwd(r"\\wsl.localhost\Ubuntu\home\me").is_some());
        assert_eq!(parse_windows_cwd("/home/me"), None);
    }
}

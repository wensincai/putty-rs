//! Reconnect policy and context-restore commands.
//!
//! All decisions that can be unit-tested live here: when to retry, how long
//! to wait, which failures are worth retrying, and how to turn the last known
//! remote directory into a shell command. The GUI owns timers and the actual
//! dial; this module never touches the network or the filesystem.

use crate::error::PtError;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Why a session task ended. Only an unexpected loss is worth retrying:
/// an explicit user close and a remote `exit` are deliberate endings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    Lost,
    RemoteExit,
    User,
}

/// Per-session retry settings. Serialised as milliseconds so `sessions.json`
/// stays human-readable; `#[serde(default)]` keeps old files valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReconnectPolicy {
    pub enabled: bool,
    /// Number of automatic retries after a lost connection.
    pub max_attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        ReconnectPolicy {
            enabled: true,
            max_attempts: 10,
            base_delay_ms: 2_000,
            max_delay_ms: 60_000,
        }
    }
}

impl ReconnectPolicy {
    /// Exponential backoff for the 1-based retry number, capped at
    /// `max_delay_ms`. Arithmetic saturates: no panic on absurd config values.
    pub fn delay(&self, attempt: u32) -> Duration {
        let n = attempt.saturating_sub(1).min(30);
        let ms = (self.base_delay_ms as u128)
            .saturating_mul(1u128 << n)
            .min(self.max_delay_ms as u128);
        Duration::from_millis(ms.min(u64::MAX as u128) as u64)
    }

    /// `attempts_done` counts failed attempts already made in this outage.
    pub fn should_reconnect(&self, reason: CloseReason, attempts_done: u32) -> bool {
        self.enabled && reason == CloseReason::Lost && attempts_done < self.max_attempts
    }
}

/// Authentication, host-key and configuration failures will simply repeat
/// (and may pop the same prompt again), so they stop the retry loop and ask
/// the user to act. Network / channel / protocol failures are retryable.
pub fn retryable_error(err: &PtError) -> bool {
    !matches!(
        err,
        PtError::Config(_) | PtError::HostKey(_) | PtError::Auth(_)
    )
}

/// Build the command that restores a directory in the new shell.
///
/// The leading space keeps it out of `HISTCONTROL=ignorespace` history and the
/// trailing CR submits it. POSIX paths are single-quoted; native Windows
/// paths use `cd /d` with doubled quotes for cmd.exe. A remote directory is
/// data, never executed as part of the path itself.
pub fn restore_command(cwd: &str) -> Option<String> {
    let cwd = cwd.trim();
    if cwd.is_empty()
        || cwd.contains(['\r', '\n', '\0'])
        || cwd.len() > 4096
    {
        return None;
    }
    let bytes = cwd.as_bytes();
    let windows = cwd.starts_with("\\\\")
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':');
    if windows {
        let escaped = cwd.replace('"', "\"\"");
        Some(format!(" cd /d \"{escaped}\" 2>nul\r"))
    } else {
        // POSIX single-quote escaping: inside a single-quoted string, `'\''`
        // closes the quote, emits a literal quote, and reopens it.
        let escaped = cwd.replace('\'', "'\\''");
        Some(format!(" cd -- '{escaped}' 2>/dev/null\r"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn backoff_doubles_and_caps() {
        let p = ReconnectPolicy::default();
        assert_eq!(p.delay(1), Duration::from_secs(2));
        assert_eq!(p.delay(2), Duration::from_secs(4));
        assert_eq!(p.delay(3), Duration::from_secs(8));
        assert_eq!(p.delay(20), Duration::from_secs(60));
        // Huge attempt numbers must not overflow.
        assert_eq!(p.delay(u32::MAX), Duration::from_secs(60));
    }

    #[test]
    fn zero_base_delay_stays_zero() {
        let p = ReconnectPolicy { base_delay_ms: 0, ..Default::default() };
        assert_eq!(p.delay(1), Duration::ZERO);
        assert_eq!(p.delay(u32::MAX), Duration::ZERO);
    }

    #[test]
    fn only_lost_connections_retry_until_limit() {
        let p = ReconnectPolicy { max_attempts: 2, ..Default::default() };
        assert!(p.should_reconnect(CloseReason::Lost, 0));
        assert!(p.should_reconnect(CloseReason::Lost, 1));
        assert!(!p.should_reconnect(CloseReason::Lost, 2));
        assert!(!p.should_reconnect(CloseReason::RemoteExit, 0));
        assert!(!p.should_reconnect(CloseReason::User, 0));
        let off = ReconnectPolicy { enabled: false, ..p };
        assert!(!off.should_reconnect(CloseReason::Lost, 0));
    }

    #[test]
    fn non_retryable_errors() {
        assert!(!retryable_error(&PtError::Auth("bad password".into())));
        assert!(!retryable_error(&PtError::HostKey("changed".into())));
        assert!(!retryable_error(&PtError::Config("no host".into())));
        assert!(retryable_error(&PtError::Connect("refused".into())));
        assert!(retryable_error(&PtError::Channel("closed".into())));
        assert!(retryable_error(&PtError::Protocol("bad packet".into())));
        assert!(retryable_error(&PtError::Io(io::Error::other("reset"))));
    }

    #[test]
    fn restore_command_quotes_both_shells() {
        assert_eq!(
            restore_command("/home/me/my project").as_deref(),
            Some(" cd -- '/home/me/my project' 2>/dev/null\r")
        );
        assert_eq!(
            restore_command("/home/me/it's").as_deref(),
            Some(" cd -- '/home/me/it'\\''s' 2>/dev/null\r")
        );
        assert_eq!(
            restore_command(r"C:\Users\me\proj").as_deref(),
            Some(" cd /d \"C:\\Users\\me\\proj\" 2>nul\r")
        );
        assert_eq!(
            restore_command(r"\\server\share").as_deref(),
            Some(" cd /d \"\\\\server\\share\" 2>nul\r")
        );
        assert_eq!(restore_command(""), None);
        assert_eq!(restore_command("/tmp/bad\npath"), None);
    }

    #[test]
    fn policy_deserialises_with_defaults() {
        let p: ReconnectPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(p, ReconnectPolicy::default());
        let p: ReconnectPolicy =
            serde_json::from_str(r#"{"enabled":false,"max_attempts":3}"#).unwrap();
        assert!(!p.enabled);
        assert_eq!(p.max_attempts, 3);
        assert_eq!(p.base_delay_ms, 2_000);
    }
}

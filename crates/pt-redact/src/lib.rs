//! Outbound redaction gate.
//!
//! Terminal output can contain anything: `cat ~/.aws/credentials`,
//! `env | grep TOKEN`, mail addresses, internal IPs, or `echo $OPENAI_API_KEY`
//! in CI. Once such text is pasted into a prompt sent to a third-party model,
//! the leak has no logs and cannot be recalled.
//!
//! Redaction therefore has to be the **last gate before data leaves the
//! process**, not an optional display filter. All rules use a single
//! [`PLACEHOLDER`]; typed markers like `[REDACTED:EMAIL]` would also tell the
//! receiver that an email was here, which is information we do not want to
//! give away.
//!
//! Two entry points:
//! - [`redact`] — general purpose; consecutive removed PEM lines collapse
//!   into one placeholder.
//! - [`redact_lines`] — preserves line count (one placeholder per removed
//!   line) for file reads / grep output where line numbers must still line up
//!   with the real file.
//!
//! No regex rule crosses a line boundary (no `\s` that can eat `\n`), so the
//! only structural difference between the two entry points is PEM scanning.

use regex::{Captures, Regex};
use std::sync::OnceLock;

/// Unified placeholder for every sensitive fragment.
pub const PLACEHOLDER: &str = "[REDACTED]";

struct Rule {
    re: Regex,
    /// true: replace only capture group `v` (the value), leaving the key and
    /// separators intact so the surrounding context stays readable. In that
    /// case [`keep_value`] lets obviously non-secret values through (type
    /// names, function calls, variable references).
    keep_name: bool,
}

/// Keys treated as credential names. Arbitrary `XXX_` / `xxx.` / `xxx-`
/// prefixes are allowed (`DB_PASSWORD`, `spring.datasource.password`), but no
/// trailing letters, so `password_file=` and `check_password(` do not match.
const SECRET_NAMES: &str = r"(?:[A-Za-z0-9_.\-]*[_.\-])?(?:token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key|secret|password|passwd|passphrase|pwd|Authorization|auth)";

/// Rule order matters: specific token prefixes (`sk-`, `Bearer`, `AKIA`) come
/// before broad email / IP rules, otherwise the IP rule consumes address-like
/// strings and the specific rules never see them.
///
/// PEM private keys are handled by the line scanner instead: they are
/// multi-line, and a scrollback buffer often contains only half of one.
fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        // Three value shapes: double quoted, single quoted, bare. All bounded
        // in length. The regex crate has no backreferences, so `=(['"]?)X\1`
        // cannot enforce matching quotes; quotes may contain spaces but are
        // confined to one line so an unclosed quote cannot swallow the screen.
        // Bare values do not start with `=` (`password == x` is a comparison).
        let value_eq = r#"(?P<v>"[^"\n]{0,256}"|'[^'\n]{0,256}'|[^\s&"'<>`=][^\s&"'<>`]{0,511})"#;
        // `key: value` (YAML / INI / HTTP headers): value may contain spaces
        // and runs to end of line.
        let value_colon = r#"(?P<v>"[^"\n]{0,256}"|'[^'\n]{0,256}'|[^\s"'#][^\r\n]{0,255})"#;
        let kv_eq = format!(r#"(?i)\b{SECRET_NAMES}["']?[ \t]*=[ \t]*{value_eq}"#);
        // Colon form is anchored at line start (with optional indentation,
        // YAML list `- ` and quotes) to avoid `fn f(password: &str)`.
        let kv_colon = format!(r#"(?im)^[ \t]*(?:-[ \t]+)?["']?{SECRET_NAMES}["']?[ \t]*:[ \t]*{value_colon}"#);
        // Same, but "line start" is an escaped `\n` inside a JSON string
        // (tool arguments like `"content":"db:\n  password: x\n"`). The value
        // stops at the next backslash / quote so JSON structure survives.
        let value_esc = r#"(?P<v>\\"[^"\\\n]{0,256}\\"|[^\s"'#\\][^\r\n\\"]{0,255})"#;
        let kv_colon_esc = format!(r#"(?i)\\n[ \t]*(?:-[ \t]+)?{SECRET_NAMES}[ \t]*:[ \t]*{value_esc}"#);
        // Single-line JSON: `{"password":"x","user":"y"}`.
        let kv_json = format!(r#"(?i)"{SECRET_NAMES}"[ \t]*:[ \t]*(?P<v>"[^"\n]{{0,256}}")"#);

        // Environment-variable style names: uppercase with no separator
        // (`PGPASSWORD`, `NPMTOKEN`) or with a `_KEY_BASE` style suffix
        // (`SECRET_KEY_BASE`). Uppercase only, so `mysecret` is left alone.
        let kv_env = format!(
            r#"\b(?:[A-Z][A-Z0-9_]*)?(?:PASSWORD|PASSWD|TOKEN|SECRET)(?:_KEY_BASE|_KEY|_BASE)?["']?[ \t]*=[ \t]*{value_eq}"#
        );
        let patterns: Vec<(String, bool)> = vec![
            // URL userinfo: `scheme://user:pw@host` (empty username allowed).
            (r#"\b[A-Za-z][A-Za-z0-9+.\-]*://[^\s/:@'"]*:(?P<v>[^\s/@'"]+)@"#.into(), true),
            // `mysql -pSecret` / `-p'Secret'`; a bare `-p` is interactive.
            (r#"(?:^|[\s;|&(])(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n]*?[ \t]-p(?P<v>'[^'\n]*'|"[^"\n]*"|[^\s'"\-][^\s]*)"#.into(), true),
            (r#"\bsshpass\b[^\n]*?[ \t]-p[ \t]*(?P<v>'[^'\n]*'|"[^"\n]*"|[^\s'"\-][^\s]*)"#.into(), true),
            (r#"\bdocker\b[^\n]*?\blogin\b[^\n]*?[ \t](?:-p|--password)(?:[ \t]+|=)(?P<v>'[^'\n]*'|"[^"\n]*"|[^\s'"\-][^\s]*)"#.into(), true),
            (r#"-pass(?:in|out)[ \t]+pass:(?P<v>'[^'\n]*'|"[^"\n]*"|[^\s'"]+)"#.into(), true),
            (r#"(?i)<(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)>(?P<v>[^<\n]{1,256})</"#.into(), true),
            (r#"\bcurl\b[^\n]*?[ \t](?:-u|--user)(?:[ \t]+|=)["']?[^\s:'"]*:(?P<v>[^\s'"]+)"#.into(), true),
            // Bearer token (space / tab only, never crosses a line).
            (r#"(?i)bearer[ \t]+[A-Za-z0-9._~+/=\-]{8,}"#.into(), false),
            // Provider-prefixed keys; leading word boundary so `task-xxxx`
            // does not match.
            (r#"\bsk-[A-Za-z0-9_\-]{16,}"#.into(), false),
            (r#"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}"#.into(), false),
            (r#"\bgh[pousr]_[A-Za-z0-9]{30,}"#.into(), false),
            (r#"\bgithub_pat_[A-Za-z0-9_]{22,}"#.into(), false),
            (r#"\bglpat-[A-Za-z0-9_\-]{20,}"#.into(), false),
            (r#"\bxox[abposr]-[A-Za-z0-9\-]{10,}"#.into(), false),
            (r#"\bAIza[0-9A-Za-z_\-]{35}"#.into(), false),
            // JWT: three base64url segments, header always starts with `eyJ`.
            (r#"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"#.into(), false),
            (r#"AKIA[0-9A-Z]{16}"#.into(), false),
            // /etc/shadow crypt hashes up to the next `:`.
            (r#"\$(?:1|2[abxy]?|5|6|7|y|gy|sha1|md5)\$[A-Za-z0-9./$=,+\-]{8,}"#.into(), false),
            (kv_json, true),
            (kv_colon, true),
            (kv_colon_esc, true),
            (kv_eq, true),
            (kv_env, true),
            (r#"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"#.into(), false),
            (r#"\b(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}\b"#.into(), false),
        ];

        patterns
            .into_iter()
            .map(|(pattern, keep_name)| Rule {
                // A bad regex is a programming error, not runtime input, and
                // `all_patterns_compile` locks this down. Panicking is fine.
                re: Regex::new(&pattern).unwrap_or_else(|e| {
                    panic!("redaction regex failed to compile, pattern `{pattern}`: {e}")
                }),
                keep_name,
            })
            .collect()
    })
}

/// A value that is obviously not a secret: type annotations, literals,
/// already-redacted placeholders, variable references, calls, lookups.
/// Only applies to "key + value" rules: better to let these fixed shapes
/// through than to garble `password: &str`.
///
/// Let through: `$VAR` `$(cmd)` `${VAR}`, `name(…`, `cfg[`, `a.b.c`, and a
/// value equal to its key (`self.secret = secret`). Still redacted: quoted
/// literals (`"hunter2"`) and bare high-entropy values.
fn keep_value(raw: &str, key: &str) -> bool {
    static SHAPES: OnceLock<[Regex; 3]> = OnceLock::new();
    let [call_open, lookup_open, dotted] = SHAPES.get_or_init(|| {
        [
            Regex::new(r"^[A-Za-z_][A-Za-z0-9_:.]*\(").expect("call shape"),
            Regex::new(r"^[A-Za-z_][A-Za-z0-9_.]*\[").expect("lookup shape"),
            Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$").expect("dotted shape"),
        ]
    });
    let t = raw.trim().trim_end_matches([',', ';']);
    if let Some(rest) = t.strip_prefix('$') {
        if rest.starts_with(|c: char| c == '(' || c == '{' || c == '_' || c.is_ascii_alphabetic()) {
            return true;
        }
    }
    if call_open.is_match(t) || lookup_open.is_match(t) {
        return true;
    }
    // Property path: every segment is at least two chars and has no long
    // alphanumeric mix (`s.abc123…`, `hvs.CAES…` are tokens, not paths).
    if dotted.is_match(t)
        && t.split('.').all(|seg| {
            let mixed = seg.chars().any(|c| c.is_ascii_digit())
                && seg.chars().any(|c| c.is_ascii_alphabetic());
            seg.len() >= 2 && !(mixed && seg.len() >= 6)
        })
    {
        return true;
    }
    let name = key.rsplit(['.', '>', ' ', '\t']).next().unwrap_or(key);
    // `PWD` / `OLDPWD` hold paths, not passwords.
    if (name.eq_ignore_ascii_case("PWD") || name.eq_ignore_ascii_case("OLDPWD"))
        && (t.starts_with('/') || t.starts_with('~') || t.starts_with("\"/") || t.starts_with("'/"))
    {
        return true;
    }
    if !name.is_empty() && t.eq_ignore_ascii_case(name) {
        return true;
    }
    static CALL: OnceLock<Regex> = OnceLock::new();
    let call = CALL.get_or_init(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_:.]*\(.*\)[;,]?$").expect("call shape"));
    if call.is_match(raw.trim()) {
        return true;
    }
    let v = raw.trim().trim_end_matches([',', ';', ')', '{']).trim();
    let v = v.trim_start_matches('&').trim_start_matches("mut ").trim();
    if v.is_empty() || v == PLACEHOLDER || v.contains(PLACEHOLDER) {
        return true;
    }
    const WORDS: &[&str] = &[
        "str", "String", "string", "number", "bool", "boolean", "any", "unknown", "None", "null",
        "nil", "undefined", "true", "false", "True", "False", "\"\"", "''", "Option<String>",
        "Option<&str>", "SecretString", "Secret<String>", "Zeroizing<String>",
    ];
    WORDS.contains(&v)
}

/// Replace only the `v` group of a "key + value" rule.
fn replace_kv(re: &Regex, text: &str) -> String {
    re.replace_all(text, |caps: &Captures| {
        let all = caps.get(0).expect("whole match always exists");
        let Some(v) = caps.name("v") else { return all.as_str().to_string() };
        let s = all.as_str();
        let (a, b) = (v.start() - all.start(), v.end() - all.start());
        let key = s[..a].trim_end_matches(['=', ':', ' ', '\t', '"', '\'']).trim();
        if keep_value(v.as_str(), key) {
            return all.as_str().to_string();
        }
        format!("{}{PLACEHOLDER}{}", &s[..a], &s[b..])
    })
    .into_owned()
}

/// Deliberately uses `contains` rather than `^`: scrollback starts in the
/// middle of a line, and shell prompts often share the line with the marker.
/// Better to drop the whole line (prompt included) than miss a real key.
fn is_begin_line(line: &str) -> bool {
    line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----")
}

fn is_end_line(line: &str) -> bool {
    line.contains("-----END") && line.contains("PRIVATE KEY-----")
}

/// Minimum length of a real PEM base64 body line (real ones are 64 chars).
const PEM_BODY_MIN_LEN: usize = 16;

/// The body part of a line after stripping tool-added prefixes:
/// grep `path:12:`, `cat -n` line numbers, diff `+`/`-`, JSON quotes and
/// trailing `\n`. The remainder must be base64 only, so ordinary English
/// cannot keep the scanner inside a block by accident.
fn body_of(line: &str) -> Option<&str> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"^(?:[^\s:]+:\d+[:\-])?\s*(?:\d+\t)?\s*[+\-]?\s*["']?([A-Za-z0-9+/=]+)(?:\\n)?["']?,?\s*$"#)
            .expect("PEM body regex")
    });
    re.captures(line).and_then(|c| c.get(1)).map(|m| m.as_str())
}

/// Find PEM private key blocks, including fragments cut by scrollback.
/// Returns (lines with their endings, one flag per line).
///
/// A regex like `-----BEGIN [\s\S]*?-----END` only matches complete blocks;
/// scrollback routinely chops off one end, while the base64 body is the
/// actual secret. So scan line by line: with BEGIN seen, delete through the
/// end of input if END never arrives; with END seen, walk back over the
/// contiguous base64 body even when BEGIN was cut off.
fn pem_lines(text: &str) -> (Vec<&str>, Vec<bool>) {
    // split_inclusive keeps `\n` / `\r\n` for lossless reconstruction.
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut dropped = vec![false; lines.len()];

    let mut block_start: Option<usize> = None;
    let mut saw_begin = false;
    let mut saw_long_body = false;

    for (i, raw_line) in lines.iter().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            // Some formats insert a blank line after BEGIN.
            continue;
        }

        if is_begin_line(line) {
            block_start = Some(i);
            saw_begin = true;
            saw_long_body = false;
            continue;
        }

        if is_end_line(line) {
            // BEGIN present -> whole block. No BEGIN but a real long base64
            // body right above -> truncated lower half, delete that too.
            let start = if saw_begin || saw_long_body {
                block_start.unwrap_or(i)
            } else {
                i
            };
            for d in dropped.iter_mut().take(i + 1).skip(start) {
                *d = true;
            }
            block_start = None;
            saw_begin = false;
            saw_long_body = false;
            continue;
        }

        if let Some(body) = body_of(line) {
            if block_start.is_none() {
                block_start = Some(i);
            }
            if body.len() >= PEM_BODY_MIN_LEN {
                saw_long_body = true;
            }
            continue;
        }

        // Neither marker nor body: the block ends here. BEGIN without END is
        // a truncated upper half, so delete what we have confirmed.
        if saw_begin {
            if let Some(s) = block_start {
                for d in dropped.iter_mut().take(i).skip(s) {
                    *d = true;
                }
            }
        }
        block_start = None;
        saw_begin = false;
        saw_long_body = false;
    }

    // BEGIN still pending at EOF: the tail was cut by the buffer.
    if saw_begin {
        if let Some(s) = block_start {
            for d in dropped.iter_mut().skip(s) {
                *d = true;
            }
        }
    }
    (lines, dropped)
}

/// `collapse`: merge consecutive dropped lines into one placeholder;
/// otherwise keep line count.
fn redact_pem(text: &str, collapse: bool) -> String {
    let (lines, dropped) = pem_lines(text);
    if !dropped.iter().any(|d| *d) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut in_run = false;
    for (i, line) in lines.iter().enumerate() {
        if dropped[i] {
            if !(collapse && in_run) {
                out.push_str(PLACEHOLDER);
                // Preserve the original line ending, including `\r\n`.
                out.push_str(&line[line.trim_end_matches(['\n', '\r']).len()..]);
            }
            in_run = true;
        } else {
            in_run = false;
            out.push_str(line);
        }
    }
    out
}

fn apply_rules(mut out: String) -> String {
    for rule in rules() {
        out = if rule.keep_name {
            replace_kv(&rule.re, &out)
        } else {
            rule.re.replace_all(&out, PLACEHOLDER).into_owned()
        };
    }
    out
}

/// Redact one piece of text. Apply only at the outbound boundary (e.g.
/// before an LLM request); keep the original for local display.
pub fn redact(text: &str) -> String {
    // PEM first: its base64 body must not be picked over by the IP / email
    // rules afterwards.
    apply_rules(redact_pem(text, true))
}

/// Like [`redact`], but preserving line count: each removed PEM line gets its
/// own placeholder, so line numbers still match the original file.
pub fn redact_lines(text: &str) -> String {
    apply_rules(redact_pem(text, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_patterns_compile() {
        assert_eq!(redact(""), "");
    }

    #[test]
    fn redacts_openai_key() {
        assert_eq!(
            redact("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234"),
            format!("OPENAI_API_KEY={PLACEHOLDER}")
        );
        assert_eq!(
            redact("Authorization: Bearer sk-abcdefgh12345678"),
            format!("Authorization: {PLACEHOLDER}")
        );
    }

    #[test]
    fn redacts_bearer_token() {
        assert_eq!(
            redact("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload-x"),
            format!("Authorization: {PLACEHOLDER}")
        );
        assert_eq!(
            redact("curl -H 'bearer abc.def_ghi-jkl' https://x"),
            format!("curl -H '{PLACEHOLDER}' https://x")
        );
    }

    #[test]
    fn redacts_aws_access_key() {
        assert_eq!(
            redact("aws_access_key_id = AKIAIOSFODNN7EXAMPLE"),
            format!("aws_access_key_id = {PLACEHOLDER}")
        );
        // Too short to be an AWS key; avoid eating ordinary words.
        assert_eq!(redact("AKIASHORT"), "AKIASHORT");
    }

    #[test]
    fn redacts_pem_private_key() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890\n-----END RSA PRIVATE KEY-----";
        assert_eq!(redact(pem), format!("{PLACEHOLDER}\n"));
    }

    #[test]
    fn redacts_openssh_private_key() {
        let pem = concat!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n",
            "-----END OPENSSH PRIVATE KEY-----\n"
        );
        assert!(!redact(pem).contains("b3BlbnNzaC1rZXktdjE"));
        assert_eq!(redact(pem), format!("{PLACEHOLDER}\n"));
    }

    /// Scrollback cut from the head: only END and its body survived.
    #[test]
    fn redacts_head_truncated_key() {
        let tail = concat!(
            "MIIEPjCCBGSgAwIBAgIRAJ9OZ4bSbJTrkKgBnRviF1owDQYJKoZIhvcNAQELBQAw\n",
            "uTgvZXhhbXBsZS5jb20vcGF0aC90by9jZXJ0aWZpY2F0ZS1hdXRob3JpdHktMQ\n",
            "-----END RSA PRIVATE KEY-----\n",
            "$ neofetch\n"
        );
        let out = redact(tail);
        assert!(!out.contains("MIIEPjCCBGSgAwIBAg"), "body leaked: {out}");
        assert_eq!(out, format!("{PLACEHOLDER}\n$ neofetch\n"));
    }

    /// The opposite: BEGIN with no END in sight.
    #[test]
    fn redacts_tail_truncated_key() {
        let tail = concat!(
            "$ cat ~/.ssh/id_rsa\n",
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
        );
        let out = redact(tail);
        assert!(!out.contains("b3BlbnNzaC1rZXktdjE"), "body leaked: {out}");
        assert_eq!(out, format!("$ cat ~/.ssh/id_rsa\n{PLACEHOLDER}\n"));
    }

    #[test]
    fn recognizes_begin_marker_with_prompt_prefix() {
        let out = redact("host:~$ -----BEGIN PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo\n");
        assert!(!out.contains("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo"));
        assert_eq!(out, format!("{PLACEHOLDER}\n"));
    }

    #[test]
    fn does_not_eat_ordinary_output() {
        let text = "$ ls -la\ntotal 8\n-rw-------  1 user  staff  3243 Jan  1 00:00 id_rsa\n$ uptime\n";
        assert_eq!(redact_pem(text, true), text);
    }

    #[test]
    fn redacts_email() {
        assert_eq!(
            redact("联系 alice.wu@example.com 获取详情"),
            format!("联系 {PLACEHOLDER} 获取详情")
        );
    }

    #[test]
    fn redacts_ipv4() {
        assert_eq!(
            redact("ssh root@host via 192.168.31.7 failed"),
            format!("ssh root@host via {PLACEHOLDER} failed")
        );
        assert_eq!(redact("192.300.1.1"), "192.300.1.1");
    }

    #[test]
    fn redacts_query_parameters_but_keeps_names() {
        assert_eq!(
            redact("https://api.x.com/v1/me?token=abc123&page=2"),
            format!("https://api.x.com/v1/me?token={PLACEHOLDER}&page=2")
        );
        assert_eq!(
            redact("--api_key=secret value --other=keepme"),
            format!("--api_key={PLACEHOLDER} value --other=keepme")
        );
        assert_eq!(redact("password='hunter2'"), format!("password={PLACEHOLDER}"));
        assert_eq!(redact("password=\"my secret pw\""), format!("password={PLACEHOLDER}"));
    }

    #[test]
    fn keeps_ordinary_text_intact() {
        let text = "$ ls -la\ntotal 8\ndrwxr-xr-x  2 user staff   64 Jan  1 00:00 src\n";
        assert_eq!(redact(text), text);
    }

    #[test]
    fn keeps_versions_and_decimals_readable_enough() {
        // Known side effect: dotted version numbers look like IPv4 and are
        // redacted too. Prefer false positives over leaks.
        assert!(redact("nginx 1.2.3.4").contains(PLACEHOLDER));
    }

    #[test]
    fn is_idempotent() {
        let once = redact("key sk-abcdefgh12345678 to a@b.com at 10.0.0.1");
        let twice = redact(&once);
        assert_eq!(once, twice);
        assert!(!once.contains("a@b.com"));
    }

    #[test]
    fn never_panics_on_weird_input() {
        let weird = "\u{1b}[31m---\u{0}-----BEGIN \u{7f}PRIVATE KEY----- %%%%% \r\n\t";
        assert!(!redact(weird).is_empty());
    }

    #[test]
    fn preserves_crlf_line_endings() {
        let text = "line-one\r\nline-two\r\n";
        assert_eq!(redact_pem(text, true), text);
    }

    const ED25519: &str = concat!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n",
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n",
        "QyNTUxOQAAACDqVZ1vYw5cX0xr8b7mJ3lK9pQh2Zr4uT1sY8eWnB0dEwAAAJgAAAAAAAAA\n",
        "AAAAAAtzc2gtZWQyNTUxOQAAACDqVZ1vYw5cX0xr8b7mJ3lK9pQh2Zr4uT1sY8eWnB0dEw\n",
        "AAAEB0dGVzdC1rZXktb25seS1ub3QtcmVhbA==\n",
        "-----END OPENSSH PRIVATE KEY-----\n"
    );

    fn assert_no_body(out: &str) {
        for body in ["b3BlbnNzaC1rZXktdjE", "QyNTUxOQAAACDqVZ1v", "AAAAAAtzc2gtZWQy", "AAAEB0dGVzdC1rZXkt"] {
            assert!(!out.contains(body), "body leaked {body}:\n{out}");
        }
    }

    /// Line numbers, grep prefixes and diff `+` must not let the body through.
    #[test]
    fn pem_body_with_tool_prefixes_is_caught() {
        let numbered: String =
            ED25519.lines().enumerate().map(|(i, l)| format!("{:>6}\t{l}\n", i + 1)).collect();
        assert_no_body(&redact(&numbered));
        assert_no_body(&redact_lines(&numbered));
        let grep: String = ED25519.lines().enumerate().map(|(i, l)| format!("/home/me/.ssh/id_ed25519:{}:{l}\n", i + 1)).collect();
        assert_no_body(&redact(&grep));
        let diff: String = ED25519.lines().map(|l| format!("+{l}\n")).collect();
        assert_no_body(&redact(&diff));
        let yaml: String = ED25519.lines().map(|l| format!("    {l}\n")).collect();
        assert_no_body(&redact(&format!("tls:\n  key: |\n{yaml}done: 1\n")));
    }

    #[test]
    fn redact_lines_keeps_line_count() {
        let text = format!("before\n{ED25519}after\n");
        let out = redact_lines(&text);
        assert_eq!(out.lines().count(), text.lines().count(), "{out}");
        assert_no_body(&out);
        assert!(out.starts_with("before\n") && out.ends_with("after\n"));
        assert_eq!(out.matches(PLACEHOLDER).count(), 6);
        let crlf = "x\r\n-----BEGIN RSA PRIVATE KEY-----\r\nMIIEowIBAAKCAQEA1234567890\r\n-----END RSA PRIVATE KEY-----\r\ny\r\n";
        assert_eq!(redact_lines(crlf), format!("x\r\n{0}\r\n{0}\r\n{0}\r\ny\r\n", PLACEHOLDER));
    }

    #[test]
    fn prefixed_and_spaced_secret_names() {
        assert_eq!(redact("DB_PASSWORD=hunter2"), format!("DB_PASSWORD={PLACEHOLDER}"));
        assert_eq!(redact("export GITHUB_TOKEN=abc123"), format!("export GITHUB_TOKEN={PLACEHOLDER}"));
        assert_eq!(redact("db.password = s3cret"), format!("db.password = {PLACEHOLDER}"));
        assert_eq!(redact("[db]\npassword = s3cret\n"), format!("[db]\npassword = {PLACEHOLDER}\n"));
        assert_eq!(redact("db:\n  password: my secret pw\n"), format!("db:\n  password: {PLACEHOLDER}\n"));
        assert_eq!(redact("  - api_key: \"abc\""), format!("  - api_key: {PLACEHOLDER}"));
        assert_eq!(redact(r#"{"user":"a","password":"x y"}"#), format!(r#"{{"user":"a","password":{PLACEHOLDER}}}"#));
        assert_eq!(redact("Secret_Key=AbC"), format!("Secret_Key={PLACEHOLDER}"));
        let args = r#"{"path":"/a.yml","content":"db:\n  password: S3cret pw\n  host: x\n"}"#;
        assert_eq!(
            redact(args),
            format!(r#"{{"path":"/a.yml","content":"db:\n  password: {PLACEHOLDER}\n  host: x\n"}}"#)
        );
    }

    #[test]
    fn code_using_password_as_identifier_survives() {
        let code = "fn check_password(password: &str) -> bool {\n    let ok = verify_password(password);\n    if password == stored { return true; }\n    let password = read_pw();\n    ok\n}\n";
        assert_eq!(redact(code), code);
        let ts = "interface Login {\n  password: string;\n  token?: string;\n}\n";
        assert_eq!(redact(ts), ts);
        assert_eq!(redact("password_file=/run/secrets/db"), "password_file=/run/secrets/db");
        assert_eq!(redact("debug: true\nauth: false\n"), "debug: true\nauth: false\n");
    }

    /// Table driven: the secret substring must disappear in positive cases;
    /// negative cases must remain byte-for-byte unchanged.
    #[test]
    fn redaction_table() {
        let positives: &[(&str, &str)] = &[
            ("PGPASSWORD=xyz123 psql -h db", "xyz123"),
            ("export PGPASSWORD=abc987", "abc987"),
            ("MYSQL_PWD=foo42 mysql", "foo42"),
            ("SECRET_KEY_BASE=deadbeef1234cafe", "deadbeef1234cafe"),
            ("DJANGO_SECRET_KEY=abcd1234", "abcd1234"),
            ("NPMTOKEN=npm_xyz777", "npm_xyz777"),
            ("APITOKEN=tok999", "tok999"),
            ("VAULT_TOKEN=s.abcdef123", "s.abcdef123"),
            ("SLACK_WEBHOOK_SECRET=whs3cr3t", "whs3cr3t"),
            ("GH_TOKEN=gho_short1", "gho_short1"),
            ("HEROKU_API_KEY=her0ku", "her0ku"),
            ("SECRET=plainsecret", "plainsecret"),
            ("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG", "wJalrXUtnFEMI"),
            ("client_secret=cl1ent", "cl1ent"),
            ("mysql -u root -pS3cret db", "S3cret"),
            ("mysql -uroot -p'S3 cret' db", "S3 cret"),
            ("mysqldump --password=S3cret db", "S3cret"),
            ("mariadb -h x -pHunter22", "Hunter22"),
            ("curl -u admin:S3cret https://x", "S3cret"),
            ("curl --user admin:Pw0rd https://x", "Pw0rd"),
            ("curl -s -u 'admin:Qw3rty' https://x", "Qw3rty"),
            ("curl --user=admin:Zx9 https://x", "Zx9"),
            ("postgres://app:S3cretPg@db:5432/app", "S3cretPg"),
            ("mysql://root:MyPw@localhost/db", "MyPw"),
            ("https://user:HttpPw@example.com/path", "HttpPw"),
            ("redis://:RedisPw@cache:6379", "RedisPw"),
            ("git clone https://bob:ghTok3n@git.example.com/r.git", "ghTok3n"),
            ("password=hunter2", "hunter2"),
            ("password: hunter3", "hunter3"),
            (r#"{"password": "jsonpw"}"#, "jsonpw"),
            (r#"PASSWORD="quoted literal""#, "quoted literal"),
            ("api_key = 'abcdef'", "abcdef"),
            (r#"self.password = "litpw""#, "litpw"),
            ("config.password = 'cfgpw'", "cfgpw"),
            (r#"secret = "abc123""#, "abc123"),
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("pwd: yamlpw", "yamlpw"),
            ("token=tkn_123", "tkn_123"),
            ("--api_key=secretvalue", "secretvalue"),
            ("db.password = s3cret", "s3cret"),
            (concat!("sk_", "live_51Habcdefghijklmnop"), "51Habcdefghijklmnop"),
            (concat!("STRIPE=sk_", "test_FAKEfakeFAKEfake00000000"), "FAKEfakeFAKEfake00000000"),
            (concat!("rk_", "live_abcdefghijklmn"), "abcdefghijklmn"),
            ("sshpass -p 'Ssh Pw1' ssh root@h", "Ssh Pw1"),
            ("sshpass -pSshPw2 ssh h", "SshPw2"),
            ("docker login -u bob -p DockPw1 registry.io", "DockPw1"),
            ("docker login --username bob --password DockPw2 r.io", "DockPw2"),
            ("docker login --password=DockPw3 r.io", "DockPw3"),
            ("openssl pkcs12 -export -passout pass:SslOut1 -out a.p12", "SslOut1"),
            ("openssl rsa -in k.pem -passin pass:SslIn2", "SslIn2"),
            ("<password>XmlPw1</password>", "XmlPw1"),
            ("<Secret>XmlSec2</Secret>", "XmlSec2"),
            ("<token>XmlTok3</token>", "XmlTok3"),
            ("export PWD=hunterpwd", "hunterpwd"),
        ];
        for (raw, leak) in positives {
            let out = redact(raw);
            assert!(!out.contains(leak), "should redact: {raw} -> {out}");
            assert!(out.contains(PLACEHOLDER), "{raw} -> {out}");
        }
        let negatives: &[&str] = &[
            r#"config.password = cfg.get("db.password")"#,
            "auth = Auth(user, pw)",
            "self.secret = secret",
            "pwd=$(pwd)",
            "PASSWORD=$DB_PASSWORD",
            r#"password = os.environ["DB_PASSWORD"]"#,
            r#"token = request.headers.get("X-Token")"#,
            "secret = settings.SECRET_KEY",
            "password = getpass.getpass()",
            "api_key=${API_KEY}",
            "let password = read_pw();",
            "fn check_password(password: &str) -> bool {",
            "password_file=/run/secrets/db",
            "if password == stored { return true; }",
            "auth: false",
            "git clone https://github.com/x/y.git",
            "TOKEN_TTL=3600",
            "mysql -h db -P 3306 -u root -p",
            r#"curl -u "$USER:$PASS" https://x"#,
            "password = password",
            "export PWD=/home/me",
            "OLDPWD=/var/www",
            "PWD=~/src",
            "pk_live_abcdefghijklmnop",
            "docker login registry.io",
            "sshpass -f /run/secret.txt ssh h",
            "openssl rsa -in k.pem -passin env:KEY_PASS",
            "<password></password>",
        ];
        for raw in negatives {
            assert_eq!(redact(raw), *raw, "should stay intact: {raw}");
        }
    }

    #[test]
    fn shadow_hashes_are_redacted() {
        let line = "root:$6$Zr8qBx1L$Qk4pU2c9dYJ0oF1vXxjv5w8m3eTq7Lr2sN6aH4bG9yK1zC0iD5fE8hJ3kM7nP2qR6tV9wX4yZ1:19700:0:99999:7:::";
        let out = redact(line);
        assert!(!out.contains("Qk4pU2c9dYJ0") && !out.contains("Zr8qBx1L"), "{out}");
        assert!(out.starts_with("root:") && out.ends_with(":19700:0:99999:7:::"), "{out}");
        let y = redact("me:$y$j9T$3Lx9Qn1hV0pS$Wb8sT2kq/E4uM9fR1dY7cN0zA6gH3jL5pX2vB8nK1mQ:19800:0:99999:7:::");
        assert!(!y.contains("Wb8sT2kq"), "{y}");
        assert_eq!(redact("daemon:*:19000:0:99999:7:::"), "daemon:*:19000:0:99999:7:::");
    }

    #[test]
    fn common_token_formats() {
        for (raw, leak) in [
            ("ghp_0123456789abcdefghijABCDEFGHIJ012345", "0123456789abcdefghij"),
            ("github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnop"),
            ("xoxb-1234567890-abcdefghijkl", "abcdefghijkl"),
            ("glpat-abcdefghij0123456789", "abcdefghij0123"),
            ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "dozjgNryP4J3"),
        ] {
            let out = redact(&format!("value {raw} end"));
            assert!(!out.contains(leak), "{raw} -> {out}");
            assert_eq!(out, format!("value {PLACEHOLDER} end"));
        }
        assert_eq!(redact("task-runner sk-short"), "task-runner sk-short");
    }

    /// putty-rs specific: real session output mixes ANSI escapes, prompts,
    /// and secrets in the same scrollback chunk.
    #[test]
    fn redacts_mixed_terminal_scrollback() {
        let text = concat!(
            "\u{1b}[32muser@host\u{1b}[0m:~$ cat .aws/credentials\n",
            "[default]\n",
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
            "\u{1b}[32muser@host\u{1b}[0m:~$ echo $OPENAI_API_KEY\n",
            "sk-proj-abcdefghijklmnopqrstuvwxyz1234\n",
        );
        let out = redact(text);
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!out.contains("wJalrXUtnFEMI"));
        assert!(!out.contains("sk-proj-abcdefghijklmnopqrstuvwxyz1234"));
        assert!(out.contains("user@host"));
        assert_eq!(out.lines().count(), text.lines().count());
    }
}

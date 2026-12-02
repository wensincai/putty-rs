//! SSH session establishment: dial → host key check → authentication.
//!
//! This is the Rust counterpart of PuTTY's `ssh.c` + `common.c` +
//! `userauth2-client.c` orchestration, minus the protocol bits that `russh`
//! already owns. Everything the caller needs to make a trust decision is
//! surfaced (`HostKeyInfo`), and every failure is explained
//! ([`crate::error::PtError`]).

use crate::auth::{self, AuthReport};
use crate::config::{AuthMethod, HostKeyPolicy, SessionProfile};
use crate::error::{PtError, Result};
use crate::known_hosts::{self, KnownHosts, Verdict};
use crate::totp::TotpAutofill;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;

use russh::client::{self, Handle};
use russh::keys::PublicKeyOrCertificate;

/// How the host key was accepted, for logging and UI display.
#[derive(Debug, Clone)]
pub struct HostKeyInfo {
    pub key_type: String,
    pub fingerprint: String,
    /// `Some("added to known_hosts")` when TOFU appended the key.
    pub note: Option<String>,
}

/// SSH-level keepalives. `secs`/`max` correspond to OpenSSH's
/// `ServerAliveInterval` and `ServerAliveCountMax`.
#[derive(Debug, Clone, Copy)]
pub struct KeepaliveConfig {
    pub enabled: bool,
    pub secs: u64,
    pub max: u32,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self { enabled: true, secs: 30, max: 3 }
    }
}

/// Details shown to the user before a new host key is trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyPrompt {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint: String,
}

/// A host-key confirmation request returns a future rather than a plain bool.
///
/// The original synchronous callback made the GUI block a tokio worker in
/// `rx.recv()` while the user read the fingerprint — with the GUI runtime's
/// two workers, a single confirmation halved the capacity for live sessions.
/// A future lets the SSH task suspend without occupying a worker; the UI
/// thread stays free to repaint the modal.
pub type HostKeyPromptFuture = Pin<Box<dyn Future<Output = bool> + Send>>;
pub type HostKeyPromptFn = Arc<dyn Fn(HostKeyPrompt) -> HostKeyPromptFuture + Send + Sync>;

pub struct ConnectOptions {
    pub profile: SessionProfile,
    pub host_key_policy: HostKeyPolicy,
    /// Called before a new key is appended to known_hosts. Returning false
    /// aborts the connection *before any credentials are sent*.
    pub host_key_prompt: Option<HostKeyPromptFn>,
    pub keepalive: KeepaliveConfig,
    /// Password for password auth; `None` means "ask the prompt callback".
    pub password: Option<String>,
    /// Called lazily only if password auth is actually attempted.
    pub password_prompt: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
    pub key_passphrase: Option<String>,
    /// One TOTP seed for this connection attempt. Shared across every
    /// keyboard-interactive round so a time step is never reused.
    pub totp: Option<Arc<TotpAutofill>>,
    pub connect_timeout: Duration,
}

impl ConnectOptions {
    pub fn new(profile: SessionProfile) -> Self {
        ConnectOptions {
            profile,
            host_key_policy: HostKeyPolicy::default(),
            host_key_prompt: None,
            keepalive: KeepaliveConfig::default(),
            password: None,
            password_prompt: None,
            key_passphrase: None,
            totp: None,
            connect_timeout: Duration::from_secs(20),
        }
    }
}

pub struct Connected {
    pub handle: Handle<ClientHandler>,
    pub host_key: HostKeyInfo,
    pub auth_report: AuthReport,
}

#[derive(Default)]
struct HostKeyState {
    info: Option<HostKeyInfo>,
    error: Option<String>,
}

/// Client handler that performs the known_hosts / TOFU policy check.
pub struct ClientHandler {
    policy: HostKeyPolicy,
    known: KnownHosts,
    host: String,
    port: u16,
    state: Arc<Mutex<HostKeyState>>,
    host_key_prompt: Option<HostKeyPromptFn>,
}

impl ClientHandler {
    fn new(
        policy: HostKeyPolicy,
        known: KnownHosts,
        host: String,
        port: u16,
        state: Arc<Mutex<HostKeyState>>,
        host_key_prompt: Option<HostKeyPromptFn>,
    ) -> Self {
        ClientHandler { policy, known, host, port, state, host_key_prompt }
    }
}

fn key_parts(k: &PublicKeyOrCertificate) -> (String, String) {
    let text = match k {
        PublicKeyOrCertificate::PublicKey { key, .. } => key.to_openssh().unwrap_or_default(),
        // Certificates are stringified in the same "type blob" shape.
        PublicKeyOrCertificate::Certificate(c) => c.to_openssh().unwrap_or_default(),
    };
    let mut it = text.split_whitespace();
    (
        it.next().unwrap_or("unknown").to_string(),
        it.next().unwrap_or_default().to_string(),
    )
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let (key_type, key_b64) = key_parts(server_public_key);
        let fingerprint = known_hosts::fingerprint_sha256(&key_b64);

        let verdict = match self.known.check(&self.host, self.port, &key_type, &key_b64) {
            Ok(v) => v,
            Err(e) => {
                self.state.lock().unwrap().error = Some(format!("known_hosts: {e}"));
                return Ok(false);
            }
        };

        let is_new = matches!(verdict, Verdict::Unknown);
        match known_hosts::evaluate(
            self.policy,
            &verdict,
            &self.host,
            self.port,
            &fingerprint,
        ) {
            Err(reason) => {
                self.state.lock().unwrap().error = Some(reason);
                Ok(false)
            }
            Ok(_) => {
                let mut note = None;
                if is_new && self.policy == HostKeyPolicy::AcceptNew {
                    if let Some(prompt) = &self.host_key_prompt {
                        let request = HostKeyPrompt {
                            host: self.host.clone(),
                            port: self.port,
                            key_type: key_type.clone(),
                            fingerprint: fingerprint.clone(),
                        };
                        if !prompt(request).await {
                            self.state.lock().unwrap().error =
                                Some(format!("host key for {} not trusted by user", self.host));
                            return Ok(false);
                        }
                    }
                    match self.known.append(&self.host, self.port, &key_type, &key_b64) {
                        Ok(()) => {
                            note = Some(format!("added to {}", self.known.path().display()));
                        }
                        Err(e) => {
                            // Do not fail the connection on a read-only home; warn instead.
                            tracing::warn!(error = %e, "could not append host key");
                            note = Some(format!("not saved: {e}"));
                        }
                    }
                }
                let mut st = self.state.lock().unwrap();
                st.info = Some(HostKeyInfo { key_type, fingerprint, note });
                Ok(true)
            }
        }
    }
}

/// Establish an authenticated SSH session.
pub async fn connect(opts: ConnectOptions) -> Result<Connected> {
    let profile = &opts.profile;
    if profile.host.trim().is_empty() {
        return Err(PtError::Config("host is empty".into()));
    }
    if profile.user.trim().is_empty() {
        return Err(PtError::Config("user is empty (use user@host)".into()));
    }

    let dial = crate::proxy::dial(
        profile.proxy.as_ref(),
        &profile.host,
        profile.port,
    );
    let stream = tokio::time::timeout(opts.connect_timeout, dial)
        .await
        .map_err(|_| {
            PtError::Connect(format!(
                "{}:{} timed out after {:?}",
                profile.host, profile.port, opts.connect_timeout
            ))
        })??;
    stream.set_nodelay(true).ok();
    tracing::debug!(host = %profile.host, port = profile.port, "tcp connected");

    let cfg = client::Config {
        nodelay: true,
        keepalive_interval: opts
            .keepalive
            .enabled
            .then(|| Duration::from_secs(opts.keepalive.secs.max(5))),
        keepalive_max: opts.keepalive.max.max(1) as usize,
        inactivity_timeout: None,
        ..Default::default()
    };

    let shared = Arc::new(Mutex::new(HostKeyState::default()));
    let known = KnownHosts::from_env_or_default();
    let handler = ClientHandler::new(
        opts.host_key_policy,
        known,
        profile.host.clone(),
        profile.port,
        shared.clone(),
        opts.host_key_prompt.clone(),
    );

    let mut handle = match client::connect_stream(Arc::new(cfg), stream, handler).await {
        Ok(h) => h,
        Err(e) => {
            let st = shared.lock().unwrap();
            if let Some(reason) = &st.error {
                return Err(PtError::HostKey(reason.clone()));
            }
            return Err(PtError::Protocol(format!("ssh handshake failed: {e}")));
        }
    };

    let host_key = shared
        .lock()
        .unwrap()
        .info
        .clone()
        .ok_or_else(|| PtError::Protocol("server did not present a host key".into()))?;
    tracing::info!(
        host = %profile.host,
        key_type = %host_key.key_type,
        fingerprint = %host_key.fingerprint,
        "host key accepted"
    );

    let mut report = AuthReport::default();
    authenticate(&mut handle, &opts, &mut report).await?;
    Ok(Connected { handle, host_key, auth_report: report })
}

async fn authenticate(
    handle: &mut Handle<ClientHandler>,
    opts: &ConnectOptions,
    report: &mut AuthReport,
) -> Result<()> {
    let profile = &opts.profile;
    let user = profile.user.clone();
    let mut asked_password = false;

    for method in &profile.auth.order {
        match method {
            AuthMethod::PublicKey => {
                let Some(path) = profile.auth.default_key() else {
                    report.record(AuthMethod::PublicKey, "no key found (~/.ssh/id_*)", false);
                    continue;
                };
                let key = match auth::load_key(&path, opts.key_passphrase.as_deref()) {
                    Ok(k) => k,
                    Err(e) => {
                        report.record(AuthMethod::PublicKey, format!("{}", e), false);
                        continue;
                    }
                };
                let hash = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
                let key = auth::with_hash_alg(key, hash);
                let name = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                match handle.authenticate_publickey(user.clone(), key).await {
                    Ok(r) if r.success() => {
                        report.record(AuthMethod::PublicKey, format!("key {name}"), true);
                        return Ok(());
                    }
                    Ok(_) => report.record(AuthMethod::PublicKey, format!("key {name}: refused"), false),
                    Err(e) => report.record(AuthMethod::PublicKey, format!("key {name}: {e}"), false),
                }
            }
            AuthMethod::Agent => {
                match agent_auth(handle, &user).await {
                    Ok(Some(desc)) => {
                        report.record(AuthMethod::Agent, desc, true);
                        return Ok(());
                    }
                    Ok(None) => report.record(AuthMethod::Agent, "no usable identity", false),
                    Err(e) => report.record(AuthMethod::Agent, format!("{e}"), false),
                }
            }
            AuthMethod::Password => {
                let pw = match (&opts.password, &opts.password_prompt) {
                    (Some(p), _) => Some(p.clone()),
                    (None, Some(prompt)) if !asked_password => {
                        asked_password = true;
                        prompt().map(|p| p.to_string())
                    }
                    _ => None,
                };
                let Some(pw) = pw else {
                    report.record(AuthMethod::Password, "no password supplied", false);
                    continue;
                };
                match handle.authenticate_password(user.clone(), pw).await {
                    Ok(r) if r.success() => {
                        report.record(AuthMethod::Password, "accepted", true);
                        return Ok(());
                    }
                    Ok(r) => {
                        // RFC 4252 partial success: the password was accepted
                        // but another factor is still required. The next
                        // method in `order` is normally keyboard-interactive,
                        // which is where the TOTP seed gets used.
                        let partial = matches!(
                            r,
                            russh::client::AuthResult::Failure { partial_success: true, .. }
                        );
                        report.record(
                            AuthMethod::Password,
                            if partial { "accepted; second factor required" } else { "server refused" },
                            false,
                        );
                    }
                    Err(e) => report.record(AuthMethod::Password, format!("{e}"), false),
                }
            }
            AuthMethod::KeyboardInteractive => {
                // Same password source as the password method: an explicit
                // password, or the prompt callback (asked at most once across
                // both methods). Each non-echoing prompt gets the password.
                let pw = match (&opts.password, &opts.password_prompt) {
                    (Some(p), _) => Some(p.clone()),
                    (None, Some(prompt)) if !asked_password => {
                        asked_password = true;
                        prompt().map(|p| p.to_string())
                    }
                    _ => None,
                };
                let Some(pw) = pw else {
                    report.record(AuthMethod::KeyboardInteractive, "no password supplied", false);
                    continue;
                };
                match keyboard_interactive(handle, &user, &pw, opts.totp.as_deref()).await {
                    Ok(true) => {
                        report.record(AuthMethod::KeyboardInteractive, "accepted", true);
                        return Ok(());
                    }
                    Ok(false) => {
                        report.record(AuthMethod::KeyboardInteractive, "server refused", false)
                    }
                    Err(e) => report.record(AuthMethod::KeyboardInteractive, format!("{e}"), false),
                }
            }
        }
    }

    Err(PtError::Auth(
        report.failure_message(&user, &profile.host),
    ))
}

/// Is this prompt asking for a one-time code?
///
/// Two details matter and both have been got wrong before:
///
/// 1. **Do not look at `echo`.** OTP fields are often echoed on bastion hosts;
///    requiring `echo == false` misses all of them.
/// 2. **Check before the password heuristic.** "OTP password:" is common in
///    PAM modules; asking "is this a password?" first would send the account
///    password into a field that is frequently logged.
fn asks_for_otp(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    [
        "otp", "mfa", "2fa", "one-time", "onetime", "one time", "verif",
        "passcode", "authenticator", "google auth", "totp", "dynamic code",
    ]
    .iter()
    .any(|k| t.contains(k))
        || text.contains("验证码")
        || text.contains("动态口令")
        || text.contains("动态码")
        || text.contains("一次性")
}

/// Only non-echoing, password-looking prompts get the saved password.
fn asks_for_password(text: &str, echo: bool) -> bool {
    if echo {
        return false;
    }
    let t = text.to_ascii_lowercase();
    t.contains("password") || t.contains("passwd") || t.contains("密码")
}

/// Keyboard-interactive (RFC 4256): answer every round locally.
///
/// Password-looking prompts get the saved password; OTP-looking prompts get a
/// code from the configured seed. A failed auto-submit is detected by the
/// server asking again (KBI retries come as another INFO_REQUEST, not a
/// FAILURE) and irreversibly downgrades this connection to "prefilled only":
/// repeated wrong codes lock accounts, and a wrong seed or clock skew will not
/// fix itself by retrying.
async fn keyboard_interactive(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    password: &str,
    totp: Option<&TotpAutofill>,
) -> Result<bool> {
    use russh::client::KeyboardInteractiveAuthResponse as Resp;

    let mut resp = handle
        .authenticate_keyboard_interactive_start(user, None)
        .await
        .map_err(|e| PtError::Auth(format!("keyboard-interactive: {e}")))?;
    let mut saw_challenge = false;
    let mut auto_submitted = false;

    for _ in 0..16 {
        match resp {
            Resp::Success => return Ok(true),
            Resp::Failure { partial_success, .. } => {
                if saw_challenge && auto_submitted {
                    if let Some(t) = totp {
                        t.disable_auto();
                    }
                }
                if partial_success {
                    tracing::debug!("keyboard-interactive: server requires another method");
                }
                return Ok(false);
            }
            Resp::InfoRequest { name, instructions, prompts } => {
                if auto_submitted {
                    tracing::warn!("auto-submitted TOTP code was rejected; not auto-submitting again");
                    if let Some(t) = totp {
                        t.disable_auto();
                    }
                }
                auto_submitted = false;
                // Log only the questions, never the answers.
                tracing::info!(
                    name = %name,
                    instructions = %instructions,
                    prompts = ?prompts.iter().map(|p| (p.prompt.as_str(), p.echo)).collect::<Vec<_>>(),
                    "keyboard-interactive: server prompts"
                );

                if prompts.is_empty() {
                    resp = handle
                        .authenticate_keyboard_interactive_respond(Vec::new())
                        .await
                        .map_err(|e| PtError::Auth(format!("keyboard-interactive: {e}")))?;
                    continue;
                }

                let mut answers = Vec::with_capacity(prompts.len());
                let mut all_filled = true;
                let mut any_otp = false;
                for p in &prompts {
                    let is_otp = asks_for_otp(&p.prompt);
                    let is_password = !is_otp && asks_for_password(&p.prompt, p.echo);
                    if !is_password {
                        saw_challenge = true;
                    }
                    let answer = if is_password {
                        password.to_string()
                    } else if is_otp {
                        match totp {
                            Some(t) if t.auto_submit() => {
                                any_otp = true;
                                t.next_code().await
                            }
                            Some(_) => {
                                // Auto-submit was already rejected once. With
                                // no interactive KBI prompt to hand the code
                                // back to the user, sending another computed
                                // code would just burn login attempts.
                                tracing::warn!("TOTP auto-submit is disabled for this connection; leaving the OTP field empty");
                                all_filled = false;
                                String::new()
                            }
                            None => {
                                tracing::warn!("server asked for an OTP but no TOTP seed is configured");
                                all_filled = false;
                                String::new()
                            }
                        }
                    } else {
                        tracing::warn!(prompt = %p.prompt, "unrecognised prompt; answering empty");
                        all_filled = false;
                        String::new()
                    };
                    answers.push(answer);
                }

                if all_filled && any_otp && totp.is_some_and(|t| t.auto_submit()) {
                    tracing::info!("keyboard-interactive: auto-submitting a locally computed TOTP code");
                    auto_submitted = true;
                }
                resp = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(|e| PtError::Auth(format!("keyboard-interactive: {e}")))?;
            }
        }
    }
    Err(PtError::Auth(
        "keyboard-interactive: too many prompt rounds".into(),
    ))
}

/// Try every identity the agent offers. `Ok(None)` means "agent reachable but
/// no identity was accepted".
///
/// The loop is a macro because `AgentClient<S>` is generic over the transport
/// (Unix socket vs Windows named pipe / Pageant), and `authenticate_publickey_with`
/// needs the concrete type for its `Signer` bound.
macro_rules! agent_identities {
    ($handle:ident, $user:ident, $agent:ident) => {{
        let ids = $agent
            .request_identities()
            .await
            .map_err(|e| PtError::Auth(format!("ssh-agent list failed: {e}")))?;
        let mut accepted = None;
        for id in ids {
            // Certificate identities are skipped: they need the certificate
            // itself to be offered, which this build does not support yet.
            let russh::keys::agent::AgentIdentity::PublicKey { key, comment } = &id else {
                continue;
            };
            match $handle
                .authenticate_publickey_with($user.to_string(), key.clone(), None, &mut $agent)
                .await
            {
                Ok(r) if r.success() => {
                    accepted = Some(format!("agent identity {comment}"));
                    break;
                }
                Ok(_) => continue,
                Err(e) => return Err(PtError::Auth(format!("agent sign failed: {e}"))),
            }
        }
        Ok(accepted)
    }};
}

#[cfg(unix)]
async fn agent_auth(
    handle: &mut Handle<ClientHandler>,
    user: &str,
) -> Result<Option<String>> {
    use russh::keys::agent::client::AgentClient;
    let mut agent = AgentClient::connect_env()
        .await
        .map_err(|e| PtError::Auth(format!("ssh-agent unavailable: {e}")))?;
    agent_identities!(handle, user, agent)
}

#[cfg(windows)]
async fn agent_auth(
    handle: &mut Handle<ClientHandler>,
    user: &str,
) -> Result<Option<String>> {
    use russh::keys::agent::client::AgentClient;
    // Prefer the OpenSSH for Windows agent pipe, then Pageant. A reachable
    // pipe that answers garbage (service half-dead, "early eof") must not
    // stop us from trying Pageant — collect reasons and only fail at the end.
    let mut why = Vec::new();
    let pipe_result: Result<Option<String>> =
        match AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await {
            Ok(mut agent) => agent_identities!(handle, user, agent),
            Err(e) => Err(PtError::Auth(format!("openssh-agent pipe: {e}"))),
        };
    match pipe_result {
        Ok(Some(desc)) => return Ok(Some(desc)),
        Ok(None) => why.push("openssh-agent pipe: no usable identity".into()),
        Err(e) => why.push(format!("openssh-agent pipe: {e}")),
    }
    let pageant_result: Result<Option<String>> =
        match AgentClient::connect_pageant().await {
            Ok(mut agent) => agent_identities!(handle, user, agent),
            Err(e) => Err(PtError::Auth(format!("Pageant: {e}"))),
        };
    match pageant_result {
        Ok(Some(desc)) => return Ok(Some(desc)),
        Ok(None) => why.push("Pageant: no usable identity".into()),
        Err(e) => why.push(format!("Pageant: {e}")),
    }
    Err(PtError::Auth(why.join("; ")))
}

/// Convenience helper used by tests and the CLI banner.
pub fn describe_target(p: &SessionProfile) -> String {
    let mut s = p.target();
    if let Some(proxy) = &p.proxy {
        s.push_str(&format!(" via {}", proxy.label()));
    }
    s
}

/// Re-export so downstream crates do not need to name the russh type.
pub type ClientTcp = TcpStream;

#[cfg(test)]
mod tests {
    use super::{asks_for_otp, asks_for_password};

    #[test]
    fn otp_prompts_are_recognised_regardless_of_echo() {
        for p in [
            "OTP code:",
            "Enter verification code",
            "One-time password:",
            "2FA token",
            "动态口令",
            "验证码",
        ] {
            assert!(asks_for_otp(p), "{p}");
        }
        assert!(!asks_for_otp("Password:"));
    }

    #[test]
    fn otp_beats_password_for_pam_style_prompts() {
        let p = "OTP password:";
        assert!(asks_for_otp(p));
        // On its own this still looks like a password — which is exactly why
        // callers must check asks_for_otp first.
        assert!(asks_for_password(p, false));
        assert!(asks_for_password("Password:", false));
        assert!(!asks_for_password("New password (visible):", true));
    }
}

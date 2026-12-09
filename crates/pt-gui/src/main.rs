//! `pt-gui` — graphical front end (egui) for the PuTTY→Rust rewrite.
//!
//! Counterpart of PuTTY's `unix/window.c` (GTK) and `windows/window.c` (Win32).
//! Rendering is a character grid owned by `pt-term`; the SSH session runs on a
//! tokio runtime and talks to the UI through channels, so the UI never blocks
//! on network I/O.

#![forbid(unsafe_code)]
// GUI 程序不需要 Windows 自动附加的控制台窗口；release 构建改用 windows 子系统
// 隐藏它。debug 构建保留控制台，便于直接看到 panic 输出。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod creds;
mod fonts;
mod scheme;
mod schemes_data;
mod sftp_ui;

use eframe::egui;
use pt_core::cmdhistory::{RecordContext, Store as CmdHistory};
use pt_core::config::{Config, SessionProfile};
use pt_core::reconnect::{restore_command, retryable_error, CloseReason, ReconnectPolicy};
use pt_core::shell::{run_shell, InputMsg, ShellChunk, ShellOptions};
use pt_core::totp::{parse_secret, TotpAutofill};
use pt_core::vault::{self, Field};
use pt_core::{ConnectOptions, HostKeyPrompt, KeepaliveConfig, PtError};
use pt_dragout as drag_out;
use pt_term::{Cell, Color, Screen, ShellEvent};
use scheme::Scheme;
use sftp_ui::{
    PickKind, RetryJob, SftpAction, SftpCmd, SftpEvent, SftpPanel, UploadFile, ViewMode,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use tokio::sync::oneshot;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 640.0])
            .with_min_inner_size([640.0, 400.0])
            .with_title("pt — SSH client (PuTTY rewrite)"),
        ..Default::default()
    };
    eframe::run_native("pt-gui", options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

/// Events from an SSH task to the UI thread, tagged with the owning tab and
/// the connection generation. Events from an older attempt are ignored: a
/// late `Output` or `Closed` must never mutate a freshly redialled tab.
enum UiEvent {
    Output {
        tab: u64,
        gen: u64,
        data: Vec<u8>,
    },
    Connected {
        tab: u64,
        gen: u64,
        fingerprint: String,
    },
    Closed {
        tab: u64,
        gen: u64,
        status: Option<u32>,
        reason: CloseReason,
    },
    Failed {
        tab: u64,
        gen: u64,
        message: String,
        retryable: bool,
        auth_failed: bool,
    },
    HostKeyRequest {
        tab: u64,
        gen: u64,
        request: HostKeyPrompt,
        reply: oneshot::Sender<bool>,
    },
    /// A result from the SFTP actor. `(tab, gen)` is checked before applying
    /// it, exactly like terminal output, so a redialled tab never receives a
    /// listing from the previous connection.
    Sftp {
        tab: u64,
        gen: u64,
        ev: SftpEvent,
    },
    /// Result of a native file/folder picker. The dialog runs in a tokio task
    /// so the UI thread never blocks on the Windows common dialog.
    SftpPick {
        tab: u64,
        gen: u64,
        kind: PickKind,
        path: Option<PathBuf>,
    },
}

/// Pending fingerprint confirmation shown to the user.
struct HostKeyDialog {
    tab: u64,
    gen: u64,
    request: HostKeyPrompt,
    reply: oneshot::Sender<bool>,
}

/// Selection shape: PuTTY's normal flow selection, or the rectangular
/// (column) selection started with Alt/Ctrl+Alt drag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelKind {
    Stream,
    Rect,
}

type Selection = ((usize, usize), (usize, usize), SelKind);

struct Session {
    screen: Screen,
    input: tokio::sync::mpsc::UnboundedSender<InputMsg>,
    connected: bool,
    error: Option<String>,
    scroll: usize,
    selection: Option<Selection>,
    drag_anchor: Option<((usize, usize), SelKind)>,
    fingerprint: String,
    /// Last mouse cell, for mouse-reporting motion edge detection (1003).
    last_mouse: Option<(usize, usize)>,
    /// Target whose password came from the OS credential store, so a rejected
    /// secret can be dropped and the user asked for a fresh one.
    stored_pw_target: Option<String>,
    /// Row/column where the current shell prompt started (OSC 133 A/B).
    prompt_row: Option<usize>,
    prompt_col: usize,
    prompt_text: String,
    /// Ghost text accepted with Right or End.
    ghost: Option<String>,
    /// Remote cwd from an owned OSC 7 / OSC 9;9 marker. Kept for status
    /// display and for reconnect context restore; never touches the local fs.
    cwd: Option<String>,
    /// Everything needed to redial without asking the user again. Secrets
    /// stay in memory only; the profile itself never contains passwords.
    profile: SessionProfile,
    password: Option<String>,
    reconnect: ReconnectPolicy,
    /// Incremented on every dial (including retries) to filter stale events.
    gen: u64,
    /// Set when the user explicitly disconnects, so the task can tell a
    /// deliberate close from a dropped link.
    closing: Arc<AtomicBool>,
    /// Failed attempts in the current outage; drives exponential backoff.
    reconnect_attempts: u32,
    /// Deadline for the next automatic retry, driven by the egui repaint loop.
    reconnect_at: Option<Instant>,
    /// Send the saved `cd` once the new shell reaches a trusted prompt.
    restore_on_prompt: bool,
    /// Remote file browser state for this connection generation. The actor
    /// lives in the SSH task; this panel only holds its command sender.
    sftp: SftpPanel,
}

/// One terminal tab: a live (or failing) SSH session and its UI state.
/// The counterpart of one PuTTY window.
struct Tab {
    id: u64,
    /// Shown on the tab strip; `user@host[:port]` captured at connect time.
    title: String,
    status: String,
    session: Option<Session>,
    /// Which view the central panel shows for this tab.
    view: ViewMode,
}

struct Form {
    name: String,
    host: String,
    port: u16,
    user: String,
    key: String,
    proxy: String,
    password: String,
    /// TOTP seed (bare base32 or otpauth:// URI), stored as a secret.
    totp: String,
    cols: u16,
    rows: u16,
    keepalive_secs: u64,
    keepalive_max: u32,
    key_passphrase: String,
    /// Must match the token emitted by the remote shell-integration snippet.
    /// Empty accepts untagged OSC 133 markers (iTerm2 style).
    shell_token: String,
    auto_reconnect: bool,
    edit_index: Option<usize>,
}

impl Default for Form {
    fn default() -> Self {
        Form {
            name: String::new(),
            host: String::new(),
            port: 22,
            user: std::env::var("USERNAME")
                .or_else(|_| std::env::var("USER"))
                .unwrap_or_default(),
            key: String::new(),
            proxy: String::new(),
            password: String::new(),
            totp: String::new(),
            cols: 80,
            rows: 24,
            keepalive_secs: 30,
            keepalive_max: 3,
            key_passphrase: String::new(),
            shell_token: String::new(),
            auto_reconnect: true,
            edit_index: None,
        }
    }
}

struct App {
    cfg: Config,
    /// Open terminal tabs; several sessions can run at the same time.
    tabs: Vec<Tab>,
    /// Currently shown tab, if any.
    active_tab: Option<u64>,
    next_tab_id: u64,
    rt: tokio::runtime::Runtime,
    evt_tx: Sender<UiEvent>,
    evt_rx: Receiver<UiEvent>,
    form: Form,
    show_form: bool,
    /// Global notices (config save failures, …) not tied to a tab.
    status: String,
    theme_dark: bool,
    /// A saved session waiting for its password before connecting.
    pw_dialog: Option<PwDialog>,
    /// Target of the session whose password was read from the credential
    /// store for the current connection attempt.
    stored_pw_target: Option<String>,
    /// Per-host command history; passwords and pasted lines are never stored.
    history: CmdHistory,
    host_key_dialog: Option<HostKeyDialog>,
    vault_dialog: Option<VaultDialog>,
    schemes: Vec<Scheme>,
    /// Native window handle. OLE drag-out needs capture on a window owned by
    /// the thread that calls `DoDragDrop`, and that window is this one.
    hwnd: Option<isize>,
}

/// Everything one SSH task needs to dial a tab. Grouping these avoids a
/// long positional argument list and makes a retry a first-class operation.
struct Dial {
    tab: u64,
    gen: u64,
    profile: SessionProfile,
    password: Option<String>,
    closing: Arc<AtomicBool>,
    input: UnboundedReceiver<InputMsg>,
    ctx: egui::Context,
}

/// Password asked at connect time; only persisted to the OS credential store
/// when the user ticks "Remember password".
struct PwDialog {
    profile: SessionProfile,
    text: String,
    remember: bool,
}

/// All fields for every vault operation live in one dialog to keep the UI
/// state simple; only the ones relevant to the current state are shown.
#[derive(Default)]
struct VaultDialog {
    master: String,
    confirm: String,
    old: String,
    new: String,
    remember: bool,
    message: String,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        // egui 自带字库不含汉字，未装 fallback 时中文（终端 / SFTP / 界面）
        // 会全部画成方块。必须在第一帧之前注册。
        let cjk_font = fonts::install(&cc.egui_ctx);
        let mut style = (*cc.egui_ctx.style()).clone();
        style.visuals = egui::Visuals::dark();
        cc.egui_ctx.set_style(style);
        let cfg = Config::load().unwrap_or_default();
        let mut startup_status = String::new();
        if cjk_font.is_none() {
            startup_status =
                "No CJK font found on this system — Chinese text may show as boxes.".into();
        }
        match vault::init(creds::vault_dek_load()) {
            Ok(st) if st.enabled && !st.unlocked => {
                startup_status =
                    "Vault is locked — open Vault to unlock it before connecting.".into();
            }
            Err(e) => startup_status = format!("vault: {e}"),
            _ => {}
        }
        let history_path = Config::path()
            .map(|p| p.with_file_name("command_history.json"))
            .unwrap_or_else(|_| std::path::PathBuf::from("command_history.json"));
        let history = CmdHistory::open(history_path);
        let schemes = scheme::all();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .expect("tokio runtime");
        let (evt_tx, evt_rx) = channel();
        let hwnd = {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            cc.window_handle().ok().and_then(|h| match h.as_raw() {
                RawWindowHandle::Win32(w) => Some(w.hwnd.get()),
                _ => None,
            })
        };
        // winit's own drop target refuses the whole window and throws the drop
        // point away, so incoming drags are handled by a target of our own
        // (installed here, queried from `sftp_ui`).
        if let Some(hwnd) = hwnd {
            match drag_out::install_drop_target(hwnd) {
                Ok(()) => {
                    let ctx = cc.egui_ctx.clone();
                    drag_out::set_repaint_hook(move || ctx.request_repaint());
                }
                Err(e) => {
                    if !startup_status.is_empty() {
                        startup_status.push(' ');
                    }
                    startup_status.push_str(&format!("Drop target: {e}"));
                }
            }
        }
        // Windows refuses to deliver a drag from a normal-integrity Explorer
        // to an elevated window (UIPI): no drop callback at all, just the
        // "no entry" cursor. Only the user can fix that, so say it plainly.
        if drag_out::running_elevated() {
            if !startup_status.is_empty() {
                startup_status.push(' ');
            }
            startup_status.push_str(
                "Running as administrator: Windows blocks drops from Explorer — \
                 start the app from the Start menu instead.",
            );
        }
        App {
            cfg,
            tabs: Vec::new(),
            active_tab: None,
            next_tab_id: 1,
            rt,
            evt_tx,
            evt_rx,
            form: Form::default(),
            show_form: false,
            status: startup_status,
            theme_dark: true,
            pw_dialog: None,
            stored_pw_target: None,
            history,
            host_key_dialog: None,
            vault_dialog: None,
            schemes,
            hwnd,
        }
    }

    /// Close a tab: hard-close the shell, cancel any pending retry, drop the
    /// tab and focus the nearest remaining one.
    fn close_tab(&mut self, id: u64) {
        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) {
            if let Some(s) = &mut t.session {
                s.closing.store(true, Ordering::SeqCst);
                s.reconnect_at = None;
                // Tell the SFTP actor to stop and drop its command sender;
                // stale results would otherwise race a possible redial.
                s.sftp.reset_connection();
                let _ = s.input.send(InputMsg::Close);
            }
        }
        if self.host_key_dialog.as_ref().is_some_and(|d| d.tab == id) {
            self.host_key_dialog = None;
        }
        self.tabs.retain(|t| t.id != id);
        if self.active_tab == Some(id) {
            self.active_tab = self.tabs.last().map(|t| t.id);
        }
    }

    /// Connect straight away when a key is configured or a remembered password
    /// exists in the OS credential store; otherwise ask for one.
    fn start_connect(&mut self, profile: SessionProfile, ctx: egui::Context) {
        if vault::is_enabled() && !vault::status().unlocked {
            self.status = "Vault is locked — unlock it from the Vault window first.".into();
            self.vault_dialog = Some(VaultDialog::default());
            return;
        }
        if profile.auth.key_path.is_some() {
            self.connect(profile, None, ctx);
        } else if let Some(pw) =
            creds::get(Field::Password, creds::login_account(&profile.target()))
        {
            self.connect_stored(profile, pw, ctx);
        } else {
            self.pw_dialog = Some(PwDialog {
                profile,
                text: String::new(),
                remember: true,
            });
        }
    }

    /// Like [`App::start_connect`], but with a password typed into the session
    /// form (used by "Save & connect"); empty means ask in the dialog. A typed
    /// password is remembered in the credential store — that is what users
    /// expect "Save & connect" to do.
    fn start_connect_with(&mut self, profile: SessionProfile, pw: String, ctx: egui::Context) {
        if pw.is_empty() {
            self.start_connect(profile, ctx);
        } else {
            if let Err(e) = creds::set(
                Field::Password,
                creds::login_account(&profile.target()),
                &pw,
            ) {
                self.status = format!("cannot remember password: {e}");
            }
            self.connect(profile, Some(pw), ctx);
        }
    }

    fn connect_stored(&mut self, profile: SessionProfile, pw: String, ctx: egui::Context) {
        self.stored_pw_target = Some(profile.target());
        self.connect(profile, Some(pw), ctx);
    }

    fn connect(&mut self, profile: SessionProfile, password: Option<String>, ctx: egui::Context) {
        let target = profile.target();
        let policy = profile.reconnect.unwrap_or_default();
        let cols = profile.terminal.cols;
        let rows = profile.terminal.rows;
        // A sender is needed before the task exists; `start_session` replaces
        // it with the receiver that actually belongs to the first dial.
        let (itx, _irx) = unbounded_channel::<InputMsg>();
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        let mut screen = Screen::new(cols, rows, profile.terminal.scrollback);
        if let Some(token) = profile.shell_token.clone() {
            screen.set_shell_token(token);
        }
        self.tabs.push(Tab {
            id,
            title: target.clone(),
            status: format!("connecting to {target}…"),
            session: Some(Session {
                screen,
                input: itx,
                connected: false,
                error: None,
                scroll: 0,
                selection: None,
                drag_anchor: None,
                fingerprint: String::new(),
                last_mouse: None,
                stored_pw_target: self.stored_pw_target.take(),
                prompt_row: None,
                prompt_col: 0,
                prompt_text: String::new(),
                ghost: None,
                cwd: None,
                profile,
                password,
                reconnect: policy,
                gen: 0,
                closing: Arc::new(AtomicBool::new(false)),
                reconnect_attempts: 0,
                reconnect_at: None,
                restore_on_prompt: false,
                sftp: SftpPanel::default(),
            }),
            view: ViewMode::Terminal,
        });
        self.active_tab = Some(id);
        self.start_session(id, ctx);
    }

    /// Dial an existing tab once. Secrets are re-read here on every attempt:
    /// the vault may have been unlocked since the previous failure, and a
    /// rejected password must not be reused blindly.
    fn start_session(&mut self, id: u64, ctx: egui::Context) {
        let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) else {
            return;
        };
        let Some(s) = t.session.as_mut() else { return };
        s.gen = s.gen.wrapping_add(1);
        s.closing.store(false, Ordering::SeqCst);
        s.reconnect_at = None;
        s.connected = false;
        s.error = None;
        s.restore_on_prompt = false;
        // A new connection generation gets a new SFTP actor; the old channel
        // is closed and its results are filtered out by `gen` anyway.
        s.sftp.reset_connection();
        s.prompt_row = None;
        s.prompt_col = 0;
        s.prompt_text.clear();
        s.ghost = None;
        let (itx, irx) = unbounded_channel::<InputMsg>();
        s.input = itx;
        let gen = s.gen;
        let profile = s.profile.clone();
        let password = s.password.clone();
        let closing = Arc::clone(&s.closing);
        self.spawn_session(Dial {
            tab: id,
            gen,
            profile,
            password,
            closing,
            input: irx,
            ctx,
        });
    }

    /// Redial a disconnected tab, preserving its screen and scrollback.
    fn reconnect_tab(&mut self, id: u64, ctx: egui::Context) {
        {
            let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) else {
                return;
            };
            let Some(s) = t.session.as_mut() else { return };
            if s.connected {
                return;
            }
            // A manual reconnect cancels the pending automatic retry.
            s.reconnect_at = None;
            s.screen.begin_reconnect();
            s.scroll = 0;
            s.selection = None;
            s.drag_anchor = None;
            let title = t.title.clone();
            t.status = format!("reconnecting to {title}…");
        }
        self.start_session(id, ctx);
    }

    /// Retry whose deadline has elapsed. Driven by the egui paint loop so no
    /// extra timer thread is needed; `request_repaint_after` wakes the UI.
    fn poll_reconnects(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        let due: Vec<u64> = self
            .tabs
            .iter()
            .filter_map(|t| {
                let s = t.session.as_ref()?;
                matches!(s.reconnect_at, Some(at) if at <= now).then_some(t.id)
            })
            .collect();
        for id in due {
            self.reconnect_tab(id, ctx.clone());
        }
    }

    fn spawn_session(&mut self, dial: Dial) {
        let Dial {
            tab: id,
            gen,
            profile,
            password,
            closing,
            input: irx,
            ctx,
        } = dial;
        let target = profile.target();
        let mut profile = profile;
        // sessions.json is plaintext: refill secrets from the OS store here
        // instead of ever serialising them into a session profile.
        if let Some(proxy) = &mut profile.proxy {
            if proxy.pass.is_none() {
                proxy.pass = creds::get(Field::Password, &creds::proxy_account(&target));
            }
        }
        let key_passphrase = creds::get(Field::Passphrase, &creds::key_account(&target));
        // The seed never leaves the back end: it is read from the vault (or
        // credential store), parsed here, and handed to SSH as an Arc shared
        // by every keyboard-interactive round. A fresh instance per attempt
        // matters: a rejected auto-submission disables TOTP irreversibly.
        let totp = creds::get(Field::Totp, &creds::totp_account(&target)).and_then(|seed| {
            match parse_secret(&seed) {
                Ok(cfg) => Some(Arc::new(TotpAutofill::new(cfg))),
                Err(e) => {
                    tracing::warn!(error = %e, "TOTP seed is invalid; ignoring it for this connection");
                    None
                }
            }
        });

        let cols = profile.terminal.cols;
        let rows = profile.terminal.rows;
        let evt = self.evt_tx.clone();
        let evt_prompt = self.evt_tx.clone();
        let ctx_prompt = ctx.clone();
        let ctx2 = ctx.clone();
        let term = profile.terminal.term.clone();
        let keepalive = KeepaliveConfig {
            enabled: self.cfg.defaults.keepalive,
            secs: profile
                .keepalive_secs
                .unwrap_or(self.cfg.defaults.keepalive_secs),
            max: profile
                .keepalive_max
                .unwrap_or(self.cfg.defaults.keepalive_max),
        };
        self.rt.spawn(async move {
            let mut opts = ConnectOptions::new(profile);
            opts.password = password;
            opts.key_passphrase = key_passphrase;
            opts.totp = totp;
            opts.keepalive = keepalive;
            opts.host_key_prompt = Some(Arc::new(move |req: HostKeyPrompt| {
                let (tx, rx) = oneshot::channel();
                if evt_prompt
                    .send(UiEvent::HostKeyRequest {
                        tab: id,
                        gen,
                        request: req,
                        reply: tx,
                    })
                    .is_err()
                {
                    return Box::pin(async { false });
                }
                ctx_prompt.request_repaint();
                // Suspend the SSH task instead of blocking a tokio worker:
                // the UI thread sends the answer when the modal is dismissed.
                Box::pin(async move { rx.await.unwrap_or(false) })
            }));
            let result = async {
                let connected = pt_core::connect(opts).await?;
                let _ = evt.send(UiEvent::Connected {
                    tab: id,
                    gen,
                    fingerprint: connected.host_key.fingerprint.clone(),
                });
                ctx2.request_repaint();
                let handle = Arc::new(connected.handle);
                let shell_opts = ShellOptions {
                    term,
                    cols: cols.max(1),
                    rows: rows.max(1),
                    want_pty: true,
                };

                // One SFTP command channel per connection generation. The GUI
                // only ever holds the sender; the `Arc<Handle>` stays here in
                // the connection owner and is shared with the shell task.
                // Opening a subsystem needs `&Handle`, so no mutex is needed.
                let (sftp_tx, sftp_rx) = unbounded_channel::<SftpCmd>();
                let cancel = Arc::new(sftp_ui::CancelFlag::default());
                let emit: sftp_ui::Emit = Arc::new({
                    let evt = evt.clone();
                    let ctx = ctx2.clone();
                    move |ev: SftpEvent| {
                        let _ = evt.send(UiEvent::Sftp { tab: id, gen, ev });
                        ctx.request_repaint();
                    }
                });
                let _ = evt.send(UiEvent::Sftp {
                    tab: id,
                    gen,
                    ev: SftpEvent::Ready {
                        tx: sftp_tx.clone(),
                        cancel: Arc::clone(&cancel),
                    },
                });
                ctx2.request_repaint();
                drop(sftp_tx); // the GUI now owns the only sender

                // The shell owns the connection lifetime; when it finishes the
                // actor is told to stop so `join!` cannot wait forever on an
                // idle command channel.
                let (shell_done_tx, shell_done_rx) = oneshot::channel::<()>();
                let sftp_fut = sftp_ui::run_sftp_actor(
                    Arc::clone(&handle),
                    sftp_rx,
                    shell_done_rx,
                    cancel,
                    Arc::clone(&emit),
                );
                let evt_out = evt.clone();
                let ctx_out = ctx2.clone();
                let shell_fut = async move {
                    let r = run_shell(&handle, &shell_opts, irx, move |chunk| {
                        let bytes = match chunk {
                            ShellChunk::Stdout(d) | ShellChunk::Stderr(d) => d,
                        };
                        let _ = evt_out.send(UiEvent::Output {
                            tab: id,
                            gen,
                            data: bytes,
                        });
                        ctx_out.request_repaint();
                    })
                    .await;
                    let _ = shell_done_tx.send(());
                    r
                };
                let (shell_result, _) = tokio::join!(shell_fut, sftp_fut);
                shell_result
            }
            .await;
            match result {
                Ok(status) => {
                    // A remote `exit` is a normal ending; only an unexpected
                    // channel close without an exit status is a dropped link.
                    let reason = if closing.load(Ordering::SeqCst) {
                        CloseReason::User
                    } else if status.is_some() {
                        CloseReason::RemoteExit
                    } else {
                        CloseReason::Lost
                    };
                    let _ = evt.send(UiEvent::Closed {
                        tab: id,
                        gen,
                        status,
                        reason,
                    });
                }
                Err(e) => {
                    let retryable = retryable_error(&e);
                    let auth_failed = matches!(&e, PtError::Auth(_));
                    let _ = evt.send(UiEvent::Failed {
                        tab: id,
                        gen,
                        message: e.to_string(),
                        retryable,
                        auth_failed,
                    });
                }
            }
            ctx2.request_repaint();
        });
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.evt_rx.try_recv() {
            match ev {
                UiEvent::Output { tab, gen, data } => {
                    // Owned strings are collected here and applied to the
                    // history store after the tab borrow ends.
                    let mut pending: Vec<(String, String, String, bool)> = Vec::new();
                    let mut restored: Option<String> = None;
                    if let Some(t) = self
                        .tabs
                        .iter_mut()
                        .find(|t| t.id == tab && t.session.as_ref().is_some_and(|s| s.gen == gen))
                    {
                        if let Some(s) = &mut t.session {
                            s.screen.feed(&data);
                            for r in s.screen.take_responses() {
                                let _ = s.input.send(InputMsg::Data(r));
                            }
                            for ev in s.screen.take_shell_events() {
                                match ev {
                                    ShellEvent::PromptStart { .. } => {
                                        let c = s.screen.cursor();
                                        s.prompt_row = Some(c.row);
                                        s.prompt_col = c.col;
                                        s.prompt_text = s.screen.line_text(c.row);
                                        s.ghost = None;
                                    }
                                    ShellEvent::PromptReady { owned } => {
                                        let c = s.screen.cursor();
                                        s.prompt_row = Some(c.row);
                                        s.prompt_col = c.col;
                                        s.prompt_text = s.screen.line_text(c.row);
                                        s.ghost = None;
                                        // Restore the last known directory only
                                        // at a trusted prompt of the new shell.
                                        if owned && s.restore_on_prompt {
                                            s.restore_on_prompt = false;
                                            if let Some(cmd) =
                                                s.cwd.as_deref().and_then(restore_command)
                                            {
                                                let _ =
                                                    s.input.send(InputMsg::Data(cmd.into_bytes()));
                                                restored = s.cwd.clone();
                                            }
                                        }
                                    }
                                    ShellEvent::CommandStart { owned } => {
                                        if let Some(row) = s.prompt_row.take() {
                                            let line = s.screen.line_text(row);
                                            let command: String =
                                                line.chars().skip(s.prompt_col).collect();
                                            let command = command.trim().to_string();
                                            if !command.is_empty() {
                                                pending.push((
                                                    t.title.clone(),
                                                    command,
                                                    s.prompt_text.clone(),
                                                    owned,
                                                ));
                                            }
                                        }
                                        s.ghost = None;
                                    }
                                    ShellEvent::CommandFinished { .. } => s.ghost = None,
                                    ShellEvent::CwdChanged { cwd, owned } => {
                                        // Only trust a marker carrying our token
                                        // (or an untagged one when no token is set).
                                        // `Cwd` is data: nothing touches the fs.
                                        if owned {
                                            let title = t.title.clone();
                                            s.cwd = Some(cwd.path.clone());
                                            t.status = format!("{title} — cwd: {}", cwd.path);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(dir) = restored {
                            t.status = format!("{} — restored cwd: {dir}", t.title);
                        }
                    }
                    for (host, command, prompt, owned) in pending {
                        let ctx = RecordContext {
                            host: &host,
                            prompt: &prompt,
                            owned,
                            in_alt_screen: false,
                            from_paste: false,
                        };
                        self.history.record(&command, &ctx);
                    }
                }
                UiEvent::Connected {
                    tab,
                    gen,
                    fingerprint,
                } => {
                    if let Some(t) = self
                        .tabs
                        .iter_mut()
                        .find(|t| t.id == tab && t.session.as_ref().is_some_and(|s| s.gen == gen))
                    {
                        t.status = format!("connected ({fingerprint})");
                        if let Some(s) = &mut t.session {
                            s.connected = true;
                            s.fingerprint = fingerprint;
                            s.reconnect_attempts = 0;
                            // On a redial the saved cwd is injected once the
                            // new shell signals a trusted prompt.
                            s.restore_on_prompt = s.gen > 1 && s.cwd.is_some();
                        }
                    }
                }
                UiEvent::Closed {
                    tab,
                    gen,
                    status,
                    reason,
                } => {
                    tracing::info!(?status, ?reason, "session closed");
                    let idx = self.tabs.iter().position(|t| {
                        t.id == tab && t.session.as_ref().is_some_and(|s| s.gen == gen)
                    });
                    let Some(idx) = idx else { continue };
                    if reason != CloseReason::Lost {
                        // Explicit close and remote `exit` are deliberate: the
                        // tab has nothing left to show.
                        self.tabs.remove(idx);
                        if self.active_tab == Some(tab) {
                            self.active_tab = self.tabs.last().map(|t| t.id);
                        }
                        continue;
                    }
                    // Unexpected loss: keep the tab and its scrollback, and
                    // schedule a retry with exponential backoff.
                    let t = &mut self.tabs[idx];
                    let Some(s) = t.session.as_mut() else {
                        continue;
                    };
                    s.connected = false;
                    s.error = None;
                    let policy = s.reconnect;
                    let attempts = s.reconnect_attempts;
                    let next = attempts + 1;
                    let (retry, delay, at) = if policy.should_reconnect(CloseReason::Lost, attempts)
                    {
                        let d = policy.delay(next);
                        (true, d, Some(Instant::now() + d))
                    } else {
                        (false, Duration::ZERO, None)
                    };
                    s.reconnect_attempts = next;
                    s.reconnect_at = at;
                    let title = t.title.clone();
                    t.status = if retry {
                        format!(
                            "connection lost — retry {next}/{} in {}s",
                            policy.max_attempts,
                            delay.as_secs()
                        )
                    } else {
                        format!("connection lost ({title}) — click Reconnect to try again")
                    };
                    if retry {
                        ctx.request_repaint_after(delay);
                    }
                }
                UiEvent::HostKeyRequest {
                    tab,
                    gen,
                    request,
                    reply,
                } => {
                    if let Some(t) = self
                        .tabs
                        .iter_mut()
                        .find(|t| t.id == tab && t.session.as_ref().is_some_and(|s| s.gen == gen))
                    {
                        t.status = format!("confirm host key for {}", t.title);
                        self.host_key_dialog = Some(HostKeyDialog {
                            tab,
                            gen,
                            request,
                            reply,
                        });
                        ctx.request_repaint();
                    } else {
                        // Tab gone or redialled: drop the answer so the SSH
                        // task unblocks instead of waiting for a stale modal.
                        drop(reply);
                    }
                }
                UiEvent::Failed {
                    tab,
                    gen,
                    message,
                    retryable,
                    auth_failed,
                } => {
                    let idx = self.tabs.iter().position(|t| {
                        t.id == tab && t.session.as_ref().is_some_and(|s| s.gen == gen)
                    });
                    let Some(idx) = idx else { continue };
                    let t = &mut self.tabs[idx];
                    let (retry, delay, stale_pw) = {
                        let Some(s) = t.session.as_mut() else {
                            continue;
                        };
                        s.connected = false;
                        s.error = Some(message.clone());
                        // Only a rejected *password* is stale. A host-key
                        // mismatch or a network drop says nothing about it.
                        let stale = if auth_failed {
                            s.stored_pw_target.take()
                        } else {
                            None
                        };
                        let policy = s.reconnect;
                        let attempts = s.reconnect_attempts;
                        let next = attempts + 1;
                        if retryable && policy.should_reconnect(CloseReason::Lost, attempts) {
                            let d = policy.delay(next);
                            s.reconnect_attempts = next;
                            s.reconnect_at = Some(Instant::now() + d);
                            (true, d, stale)
                        } else {
                            s.reconnect_at = None;
                            (false, Duration::ZERO, stale)
                        }
                    };
                    t.status = if let Some(target) = stale_pw {
                        creds::delete(Field::Password, creds::login_account(&target));
                        format!(
                            "error: {message} — the remembered password was rejected and cleared; click Reconnect to re-enter"
                        )
                    } else if retry {
                        format!(
                            "error: {message} — retry {}/{} in {}s",
                            t.session
                                .as_ref()
                                .map(|s| s.reconnect_attempts)
                                .unwrap_or(0),
                            t.session
                                .as_ref()
                                .map(|s| s.reconnect.max_attempts)
                                .unwrap_or(0),
                            delay.as_secs()
                        )
                    } else {
                        format!("error: {message} — click Reconnect to try again")
                    };
                    if retry {
                        ctx.request_repaint_after(delay);
                    }
                }
                UiEvent::Sftp { tab, gen, ev } => {
                    if let Some(t) = self
                        .tabs
                        .iter_mut()
                        .find(|t| t.id == tab && t.session.as_ref().is_some_and(|s| s.gen == gen))
                    {
                        if let Some(s) = &mut t.session {
                            s.sftp.apply(ev);
                        }
                        ctx.request_repaint();
                    }
                }
                UiEvent::SftpPick {
                    tab,
                    gen,
                    kind,
                    path,
                } => {
                    if let Some(t) = self
                        .tabs
                        .iter_mut()
                        .find(|t| t.id == tab && t.session.as_ref().is_some_and(|s| s.gen == gen))
                    {
                        if let (Some(s), Some(p)) = (&mut t.session, path) {
                            let text = p.to_string_lossy().into_owned();
                            match kind {
                                PickKind::Upload => s.sftp.upload_path = text,
                                PickKind::LocalDir => s.sftp.local_dir = text,
                            }
                        }
                        ctx.request_repaint();
                    }
                }
            }
        }
    }

    /// Turn drawing intents into SFTP commands. Native file dialogs are the
    /// only actions that need the runtime, so they are collected and launched
    /// after the tab borrow is released.
    fn handle_sftp_actions(&mut self, tab: u64, actions: Vec<SftpAction>, ctx: &egui::Context) {
        let mut picks = Vec::new();
        let gen = {
            let Some(t) = self.tabs.iter_mut().find(|t| t.id == tab) else {
                return;
            };
            let Some(s) = t.session.as_mut() else { return };
            let gen = s.gen;
            let p = &mut s.sftp;
            for a in actions {
                match a {
                    SftpAction::List(path) => p.request_list(path),
                    SftpAction::Home => p.send(SftpCmd::Home),
                    SftpAction::Up => {
                        let path = sftp_ui::parent_remote(&p.cwd);
                        p.request_list(path);
                    }
                    SftpAction::Refresh => {
                        let path = p.cwd.clone();
                        p.request_list(path);
                    }
                    SftpAction::Download { remote, local } => {
                        let op = p.next_op();
                        p.add_transfer(op, format!("get {remote}"));
                        p.set_retry(
                            op,
                            RetryJob::Download {
                                remote: remote.clone(),
                                local: local.clone(),
                            },
                        );
                        p.send(SftpCmd::Download {
                            op,
                            remote,
                            local,
                            atomic: true,
                        });
                    }
                    SftpAction::Upload { local, remote } => {
                        let op = p.next_op();
                        p.add_transfer(op, format!("put {remote}"));
                        // Remember where a retry would have to write.
                        p.set_retry(
                            op,
                            RetryJob::Upload {
                                remote_dir: sftp_ui::parent_remote(&remote),
                                dirs: Vec::new(),
                                files: vec![UploadFile {
                                    local: local.clone(),
                                    relative: remote
                                        .rsplit('/')
                                        .next()
                                        .unwrap_or(&remote)
                                        .to_string(),
                                }],
                            },
                        );
                        let conflict = p.conflict;
                        p.send(SftpCmd::Upload {
                            op,
                            local,
                            remote,
                            atomic: true,
                            conflict,
                        });
                    }
                    SftpAction::UploadBatch { roots, remote_dir } => {
                        if !roots.is_empty() {
                            let op = p.next_op();
                            let n = roots.len();
                            p.add_transfer(op, format!("upload {n} item(s)"));
                            // The drop directory is pinned to the transfer so
                            // a retry after navigating away still lands in the
                            // folder the user dropped on.
                            p.set_retry(
                                op,
                                RetryJob::Upload {
                                    remote_dir: remote_dir.clone(),
                                    dirs: Vec::new(),
                                    files: Vec::new(),
                                },
                            );
                            let conflict = p.conflict;
                            p.send(SftpCmd::UploadBatch {
                                op,
                                roots,
                                remote_dir,
                                conflict,
                            });
                        }
                    }
                    SftpAction::Retry(id) => {
                        let job = p
                            .transfers
                            .iter()
                            .find(|t| t.id == id)
                            .and_then(|t| t.retry.clone());
                        if let Some(job) = job {
                            let op = p.next_op();
                            let label = job.label();
                            match job.clone() {
                                RetryJob::Upload {
                                    remote_dir,
                                    dirs,
                                    files,
                                } => {
                                    if files.is_empty() && dirs.is_empty() {
                                        p.message = Some("nothing to retry".into());
                                    } else {
                                        p.add_transfer(op, label);
                                        p.set_retry(op, job);
                                        let conflict = p.conflict;
                                        p.send(SftpCmd::UploadItems {
                                            op,
                                            remote_dir,
                                            dirs,
                                            files,
                                            conflict,
                                        });
                                    }
                                }
                                RetryJob::Download { remote, local } => {
                                    p.add_transfer(op, label);
                                    p.set_retry(op, job);
                                    p.send(SftpCmd::Download {
                                        op,
                                        remote,
                                        local,
                                        atomic: true,
                                    });
                                }
                            }
                        }
                    }
                    SftpAction::DragOut {
                        remote,
                        name,
                        size,
                        mtime,
                    } => {
                        // Virtual file: the drag starts now, while the button
                        // is still held, and Explorer pulls the bytes while it
                        // copies. No staging download, so the drop target is
                        // whatever folder the user releases over.
                        if let Some(cmd_tx) = p.tx.clone() {
                            drag_out::log(format!("DragOut action for {remote} ({size} bytes)"));
                            let staged =
                                drag_out::cache_path(&remote, &name, (size, mtime.unwrap_or(0)));
                            let cached = drag_out::cached(&staged, size).then_some(staged.clone());
                            let cancel = Arc::new(AtomicBool::new(false));
                            let open_remote = remote.clone();
                            let open_cancel = cancel.clone();
                            let open: drag_out::OpenFn = Arc::new(move || {
                                let (tx, rx) = tokio::sync::mpsc::channel(8);
                                cmd_tx
                                    .send(SftpCmd::StreamFile {
                                        remote: open_remote.clone(),
                                        tx,
                                        cancel: open_cancel.clone(),
                                    })
                                    .map_err(|_| "SFTP channel closed".to_string())?;
                                let stream = DragStream {
                                    rx,
                                    buf: Vec::new(),
                                    pos: 0,
                                    done: false,
                                    cancel: open_cancel.clone(),
                                };
                                Ok(Box::new(stream) as Box<dyn std::io::Read + Send>)
                            });
                            let file = drag_out::VirtualFile {
                                name: name.clone(),
                                size: Some(size),
                                cached,
                                open,
                            };
                            let started = match self.hwnd {
                                Some(hwnd) => drag_out::start_virtual_in_window(file, hwnd),
                                None => Err("no window handle for drag-out".to_string()),
                            };
                            // `DoDragDrop` runs a nested OLE loop on this very
                            // thread and swallows the mouse-up that ends the
                            // gesture. egui never sees the release, so it keeps
                            // believing the primary button is down: every later
                            // click is treated as a drag in progress and the
                            // wheel stays bound to whatever was hovered when the
                            // drag began (the "focus stuck on the transfers
                            // box" symptom). Drop the stale button state.
                            ctx.input_mut(|i| i.pointer = egui::PointerState::default());
                            ctx.request_repaint();
                            match started {
                                Ok(()) => {
                                    p.message = Some(format!("drag finished — {name}"));
                                }
                                Err(e) => p.message = Some(format!("drag out: {e}")),
                            }
                        } else {
                            p.message = Some("SFTP is not ready yet".into());
                        }
                    }
                    SftpAction::Mkdir(name) => {
                        if let Some(n) = sftp_ui::safe_name(&name) {
                            let path = sftp_ui::join_remote(&p.cwd, n);
                            p.send(SftpCmd::Mkdir { path });
                        }
                    }
                    SftpAction::Rename { from, to } => {
                        if let (Some(f), Some(t)) =
                            (sftp_ui::safe_name(&from), sftp_ui::safe_name(&to))
                        {
                            let from = sftp_ui::join_remote(&p.cwd, f);
                            let to = sftp_ui::join_remote(&p.cwd, t);
                            p.send(SftpCmd::Rename { from, to });
                        }
                    }
                    SftpAction::Remove { path, recursive } => {
                        if let Some(n) = sftp_ui::safe_name(&path) {
                            let path = sftp_ui::join_remote(&p.cwd, n);
                            p.send(SftpCmd::Remove { path, recursive });
                        }
                    }
                    SftpAction::Cancel(op) => {
                        // The flag is shared with the running transfer: flip
                        // it directly instead of queueing behind a busy actor.
                        // Ignore a stale button press for a finished transfer.
                        let running = p.transfers.iter().any(|t| {
                            t.id == op && matches!(t.state, sftp_ui::TransferState::Running)
                        });
                        if running {
                            if let Some(c) = &p.cancel {
                                c.cancel(op);
                            }
                        }
                    }
                    SftpAction::Pick(kind) => picks.push(kind),
                }
            }
            gen
        };
        for kind in picks {
            self.pick_path(tab, gen, kind, ctx);
        }
    }

    /// Run the native picker on a tokio task; the result returns as an event
    /// tagged with `(tab, gen)` so a closed or redialled tab ignores it.
    fn pick_path(&mut self, tab: u64, gen: u64, kind: PickKind, ctx: &egui::Context) {
        let evt = self.evt_tx.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            let picked = match kind {
                PickKind::Upload => rfd::AsyncFileDialog::new()
                    .pick_file()
                    .await
                    .map(|f| f.path().to_path_buf()),
                PickKind::LocalDir => rfd::AsyncFileDialog::new()
                    .pick_folder()
                    .await
                    .map(|f| f.path().to_path_buf()),
            };
            let _ = evt.send(UiEvent::SftpPick {
                tab,
                gen,
                kind,
                path: picked,
            });
            ctx.request_repaint();
        });
    }

    fn save_form(&mut self) {
        let f = &self.form;
        if f.host.trim().is_empty() {
            self.status = "host is required".into();
            return;
        }
        let mut p = self
            .form
            .edit_index
            .and_then(|i| self.cfg.sessions.get(i).cloned())
            .unwrap_or_else(|| SessionProfile::new("", &f.host, &f.user));
        p.name = if f.name.trim().is_empty() {
            format!("{}@{}", f.user, f.host)
        } else {
            f.name.clone()
        };
        p.host = f.host.trim().to_string();
        p.port = f.port;
        p.user = f.user.trim().to_string();
        p.auth.key_path = if f.key.trim().is_empty() {
            None
        } else {
            Some(std::path::PathBuf::from(f.key.trim()))
        };
        let target = p.target();
        p.proxy = if f.proxy.trim().is_empty() {
            None
        } else {
            let mut px = pt_core::ProxyConfig::parse(f.proxy.trim()).ok();
            if let Some(proxy) = px.as_mut() {
                if let Some(pass) = proxy.pass.take() {
                    if let Err(e) =
                        creds::set(Field::Password, &creds::proxy_account(&target), &pass)
                    {
                        self.status = format!("cannot remember proxy password: {e}");
                    }
                }
            }
            px
        };
        p.terminal.cols = f.cols;
        p.terminal.rows = f.rows;
        p.keepalive_secs = Some(f.keepalive_secs);
        p.keepalive_max = Some(f.keepalive_max);
        p.shell_token = if f.shell_token.trim().is_empty() {
            None
        } else {
            Some(f.shell_token.trim().to_string())
        };
        p.reconnect = Some(ReconnectPolicy {
            enabled: f.auto_reconnect,
            ..ReconnectPolicy::default()
        });
        // Non-empty secret fields mean "remember this". Empty keeps whatever
        // is already in the credential store — never write them to the config.
        if !f.password.is_empty() {
            if let Err(e) = creds::set(Field::Password, creds::login_account(&target), &f.password)
            {
                self.status = format!("cannot remember password: {e}");
            }
        }
        if !f.key_passphrase.is_empty() {
            if let Err(e) = creds::set(
                Field::Passphrase,
                &creds::key_account(&target),
                &f.key_passphrase,
            ) {
                self.status = format!("cannot remember key passphrase: {e}");
            }
        }
        if !f.totp.is_empty() {
            if let Err(e) = creds::set(Field::Totp, &creds::totp_account(&target), &f.totp) {
                self.status = format!("cannot remember TOTP seed: {e}");
            }
        }
        match self.form.edit_index {
            Some(i) => self.cfg.sessions[i] = p,
            None => self.cfg.sessions.push(p),
        }
        if let Err(e) = self.cfg.save() {
            self.status = format!("cannot save sessions: {e}");
        }
        self.show_form = false;
    }
}

fn palette(idx: u8) -> egui::Color32 {
    // PuTTY's default 16 colours, then the xterm 256-colour cube.
    const ANSI: [(u8, u8, u8); 16] = [
        (0, 0, 0),
        (187, 0, 0),
        (0, 187, 0),
        (187, 187, 0),
        (0, 0, 187),
        (187, 0, 187),
        (0, 187, 187),
        (187, 187, 187),
        (85, 85, 85),
        (255, 85, 85),
        (85, 255, 85),
        (255, 255, 85),
        (85, 85, 255),
        (255, 85, 255),
        (85, 255, 255),
        (255, 255, 255),
    ];
    if idx < 16 {
        let (r, g, b) = ANSI[idx as usize];
        return egui::Color32::from_rgb(r, g, b);
    }
    if idx >= 232 {
        let v = 8 + (idx - 232) * 10;
        return egui::Color32::from_rgb(v, v, v);
    }
    let i = idx - 16;
    let r = i / 36;
    let g = (i % 36) / 6;
    let b = i % 6;
    let f = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
    egui::Color32::from_rgb(f(r), f(g), f(b))
}

fn color_of(c: Color, default: egui::Color32, scheme: Option<&Scheme>) -> egui::Color32 {
    match c {
        Color::Default => default,
        Color::Indexed(i) => scheme.map_or_else(|| palette(i), |s| s.palette(i)),
        Color::Rgb(r, g, b) => egui::Color32::from_rgb(r, g, b),
    }
}

fn cell_colors(cell: &Cell, scheme: Option<&Scheme>) -> (egui::Color32, egui::Color32) {
    let default_fg = scheme.map_or(egui::Color32::from_rgb(204, 204, 204), |s| s.foreground);
    let default_bg = scheme.map_or(egui::Color32::from_rgb(12, 12, 12), |s| s.background);
    let mut fg = color_of(cell.attrs.fg, default_fg, scheme);
    let mut bg = color_of(cell.attrs.bg, default_bg, scheme);
    if cell.attrs.reverse {
        std::mem::swap(&mut fg, &mut bg);
    }
    if cell.attrs.bold {
        fg = fg.linear_multiply(1.25);
    }
    if cell.attrs.dim {
        fg = fg.linear_multiply(0.6);
    }
    (fg, bg)
}

/// Text as the remote shell expects: LF becomes CR (Enter sends CR), and when
/// the application enabled bracketed paste mode, wrap it so vim/readline treat
/// it as one blob instead of executing embedded newlines.
fn paste_bytes(text: &str, bracketed: bool) -> Vec<u8> {
    let text = text
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r");
    if bracketed {
        let mut b = b"\x1b[200~".to_vec();
        b.extend_from_slice(text.as_bytes());
        b.extend_from_slice(b"\x1b[201~");
        b
    } else {
        text.into_bytes()
    }
}

/// Read the OS clipboard; a fresh handle per call keeps it simple and safe.
fn clipboard_text() -> Option<String> {
    arboard::Clipboard::new()
        .ok()?
        .get_text()
        .ok()
        .filter(|s| !s.is_empty())
}

/// Copy the current selection (if any) to the clipboard.
fn copy_selection(sess: &Session, ui: &egui::Ui) {
    let Some(((x0, y0), (x1, y1), kind)) = sess.selection else {
        return;
    };
    let (ax, ay, bx, by) = if (y0, x0) <= (y1, x1) {
        (x0, y0, x1, y1)
    } else {
        (x1, y1, x0, y0)
    };
    let mut text = String::new();
    for y in ay..=by {
        let line = sess.screen.line(y);
        // Stream selections span from the anchor to the end column across
        // rows; rectangular selections clip every row to the same columns.
        let (start, end) = match kind {
            SelKind::Stream => (
                if y == ay { ax } else { 0 },
                if y == by {
                    bx
                } else {
                    line.len().saturating_sub(1)
                },
            ),
            SelKind::Rect => (ax, bx),
        };
        let s: String = line
            .iter()
            .skip(start)
            .take(end.saturating_sub(start) + 1)
            .filter(|c| c.width != 0)
            .map(|c| c.ch)
            .collect();
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(s.trim_end());
    }
    ui.ctx().copy_text(text);
}

/// Whether a clipboard-copy keyboard event should interrupt the remote job.
///
/// On Windows/Linux egui-winit folds Ctrl+C *and* Ctrl+Shift+C into `Event::Copy`
/// (its `is_copy_command` early-returns, so no `Event::Key` is emitted). Only the
/// live Shift modifier tells them apart. A bare Ctrl+C always means ^C — a
/// terminal must be able to interrupt `less`/`top`/`tail -f` even when a single
/// click has left a one-cell selection behind. Copying is Ctrl+Shift+C, as the
/// sidebar says. On macOS `Event::Copy` is ⌘C (always copy); Ctrl+C arrives as
/// a plain Key event and is handled by the `Event::Key` arm below.
fn copy_event_interrupts(shift: bool) -> bool {
    cfg!(not(target_os = "macos")) && !shift
}

/// A one-cell selection (both ends equal) is just a focus click, not something
/// the user deliberately selected. Only a real, spanning selection is eligible
/// for the Windows-console "select then Enter to copy" gesture.
fn selection_is_real(sel: Option<Selection>) -> bool {
    matches!(sel, Some((a, b, _)) if a != b)
}

/// Send one mouse event to the remote application. `btn` follows the xterm
/// convention (0/1/2 buttons, +4 shift/+8 alt/+16 ctrl applied here, +32 for
/// motion, 64/65 wheel). Encodes SGR (1006) when enabled, X10 otherwise.
fn mouse_report(
    sess: &Session,
    btn: u8,
    (x, y): (usize, usize),
    release: bool,
    mods: egui::Modifiers,
) {
    let mut b = btn;
    if mods.shift {
        b += 4;
    }
    if mods.alt {
        b += 8;
    }
    if mods.ctrl {
        b += 16;
    }
    let seq = if sess.screen.modes().mouse_sgr {
        let mut s = format!("\x1b[<{b};{};{}", x + 1, y + 1);
        s.push(if release { 'm' } else { 'M' });
        s.into_bytes()
    } else {
        let mut v = b"\x1b[M".to_vec();
        v.push((b + 32).clamp(32, 223));
        v.push((x as u32 + 33).clamp(33, 255) as u8);
        v.push((y as u32 + 33).clamp(33, 255) as u8);
        v
    };
    let _ = sess.input.send(InputMsg::Data(seq));
}

/// Map an egui key press to the byte sequence a terminal expects.
fn key_bytes(key: egui::Key, mods: egui::Modifiers, app_cursor: bool) -> Option<Vec<u8>> {
    use egui::Key::*;

    // ---- Ctrl combos → C0 controls --------------------------------------
    // Ctrl-A..Z are 0x01..0x1a; the classic aliases too:
    // Ctrl+[ = Esc, Ctrl+] = GS, Ctrl+\ = FS, Ctrl+2..8 (readline/vim habits).
    // AltGr shows up as ctrl+alt on Windows, so exclude alt from this arm.
    if mods.ctrl && !mods.alt {
        // Arrows with Ctrl fall through to the xterm modifier encoding.
        let c: Option<u8> = match key {
            A => Some(0x01),
            B => Some(0x02),
            C => Some(0x03),
            D => Some(0x04),
            E => Some(0x05),
            F => Some(0x06),
            G => Some(0x07),
            H => Some(0x08),
            I => Some(0x09),
            J => Some(0x0a),
            K => Some(0x0b),
            L => Some(0x0c),
            M => Some(0x0d),
            N => Some(0x0e),
            O => Some(0x0f),
            P => Some(0x10),
            Q => Some(0x11),
            R => Some(0x12),
            S => Some(0x13),
            T => Some(0x14),
            U => Some(0x15),
            V => Some(0x16),
            W => Some(0x17),
            X => Some(0x18),
            Y => Some(0x19),
            Z => Some(0x1a),
            Space => Some(0x00),
            Num2 => Some(0x00),
            Num3 => Some(0x1b),
            Num4 => Some(0x1c),
            Num5 => Some(0x1d),
            Num6 => Some(0x1e),
            Num7 => Some(0x1f),
            Num8 => Some(0x7f),
            OpenBracket => Some(0x1b),
            CloseBracket => Some(0x1d),
            Backslash => Some(0x1c),
            // Arrows with Ctrl fall through to the xterm modifier encoding.
            _ => None,
        };
        if let Some(c) = c {
            return Some(vec![c]);
        }
    }

    // ---- Tab / Shift+Tab -------------------------------------------------
    // Shift+Tab is backtab (CSI Z): menu completion in bash, visual mode jump.
    if key == Tab {
        return Some(if mods.shift {
            b"\x1b[Z".to_vec()
        } else {
            b"\t".to_vec()
        });
    }

    // ---- Arrows, with xterm modifier parameters --------------------------
    // Ctrl+Left/Right = word jump in readline ("1;5"); Alt+arrows likewise
    // ("1;3"). Plain arrows follow application cursor keypad mode.
    let dir: Option<char> = match key {
        ArrowUp => Some('A'),
        ArrowDown => Some('B'),
        ArrowRight => Some('C'),
        ArrowLeft => Some('D'),
        _ => None,
    };
    if let Some(c) = dir {
        if mods.alt || mods.ctrl {
            let param = match (mods.ctrl, mods.alt) {
                (true, true) => "1;7",
                (true, false) => "1;5",
                (false, true) => "1;3",
                (false, false) => unreachable!(),
            };
            return Some(format!("\x1b[{param}{c}").into_bytes());
        }
        return Some(if app_cursor {
            format!("\x1bO{c}").into_bytes()
        } else {
            format!("\x1b[{c}").into_bytes()
        });
    }

    // ---- Alt+Backspace → ESC DEL (kill word backwards in readline) -------
    if key == Backspace {
        return Some(if mods.alt {
            b"\x1b\x7f".to_vec()
        } else {
            vec![0x7f]
        });
    }

    let seq: Vec<u8> = match key {
        Enter => b"\r".to_vec(),
        Escape => vec![0x1b],
        Home => b"\x1b[H".to_vec(),
        End => b"\x1b[F".to_vec(),
        PageUp => b"\x1b[5~".to_vec(),
        PageDown => b"\x1b[6~".to_vec(),
        Insert => b"\x1b[2~".to_vec(),
        Delete => b"\x1b[3~".to_vec(),
        F1 => b"\x1bOP".to_vec(),
        F2 => b"\x1bOQ".to_vec(),
        F3 => b"\x1bOR".to_vec(),
        F4 => b"\x1bOS".to_vec(),
        F5 => b"\x1b[15~".to_vec(),
        F6 => b"\x1b[17~".to_vec(),
        F7 => b"\x1b[18~".to_vec(),
        F8 => b"\x1b[19~".to_vec(),
        F9 => b"\x1b[20~".to_vec(),
        F10 => b"\x1b[21~".to_vec(),
        F11 => b"\x1b[23~".to_vec(),
        F12 => b"\x1b[24~".to_vec(),
        _ => return None,
    };
    Some(seq)
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Only the SFTP file list accepts a drop; re-published by `draw_sftp`.
        drag_out::clear_drop_zone();
        self.poll_reconnects(ctx);
        self.drain_events(ctx);
        let status = self
            .active_tab
            .and_then(|id| self.tabs.iter().find(|t| t.id == id))
            .map(|t| t.status.clone())
            .unwrap_or_else(|| self.status.clone());

        egui::TopBottomPanel::top("menu").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("pt");
                ui.separator();
                if ui.button("New session…").clicked() {
                    self.form = Form::default();
                    self.show_form = true;
                }
                let vault_label = match vault::status() {
                    s if !s.enabled => "Vault…",
                    s if s.unlocked => "Vault (open)",
                    _ => "Vault (locked)",
                };
                if ui.button(vault_label).clicked() {
                    self.vault_dialog = Some(VaultDialog::default());
                }
                let can_reconnect = self
                    .active_tab
                    .and_then(|id| self.tabs.iter().find(|t| t.id == id))
                    .and_then(|t| t.session.as_ref())
                    .is_some_and(|s| !s.connected);
                if ui
                    .add_enabled(can_reconnect, egui::Button::new("Reconnect"))
                    .clicked()
                {
                    if let Some(id) = self.active_tab {
                        self.reconnect_tab(id, ctx.clone());
                    }
                }
                if ui
                    .add_enabled(self.active_tab.is_some(), egui::Button::new("Disconnect"))
                    .clicked()
                {
                    if let Some(id) = self.active_tab {
                        self.close_tab(id);
                    }
                }
                let active = self
                    .active_tab
                    .and_then(|id| self.tabs.iter().find(|t| t.id == id));
                let can_sftp = active
                    .and_then(|t| t.session.as_ref())
                    .is_some_and(|s| s.connected);
                let in_sftp = active.is_some_and(|t| t.view == ViewMode::Sftp);
                if ui
                    .add_enabled(
                        can_sftp || in_sftp,
                        egui::Button::new(if in_sftp { "Terminal" } else { "SFTP" }),
                    )
                    .clicked()
                {
                    if let Some(id) = self.active_tab {
                        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) {
                            t.view = if t.view == ViewMode::Sftp {
                                ViewMode::Terminal
                            } else {
                                ViewMode::Sftp
                            };
                        }
                    }
                }
                let mut dark = self.theme_dark;
                if ui.checkbox(&mut dark, "Dark").changed() {
                    self.theme_dark = dark;
                    let mut style = (*ctx.style()).clone();
                    style.visuals = if dark {
                        egui::Visuals::dark()
                    } else {
                        egui::Visuals::light()
                    };
                    ctx.set_style(style);
                }
                ui.separator();
                ui.label("Scheme");
                let default_scheme = "PuTTY default".to_string();
                let mut selected = self
                    .cfg
                    .defaults
                    .scheme
                    .clone()
                    .unwrap_or_else(|| default_scheme.clone());
                let names: Vec<String> = self.schemes.iter().map(|s| s.name.clone()).collect();
                egui::ComboBox::from_id_salt("colour-scheme")
                    .selected_text(&selected)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut selected, default_scheme.clone(), &default_scheme);
                        for name in &names {
                            ui.selectable_value(&mut selected, name.clone(), name);
                        }
                    });
                if selected != self.cfg.defaults.scheme.clone().unwrap_or(default_scheme) {
                    self.cfg.defaults.scheme = (selected != "PuTTY default").then_some(selected);
                    let _ = self.cfg.save();
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(&status);
                });
            });
        });

        // ---- tab strip: one tab per live session ----------------------------
        if !self.tabs.is_empty() {
            egui::TopBottomPanel::top("tabs")
                .frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(6, 2)))
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        let mut close_id = None;
                        let mut select_id = None;
                        // Dark theme: pastel green/red status text works on the
                        // dark selected tab. Light theme: black text with a
                        // filled/hollow dot keeps the status readable on egui's
                        // light-blue selection background.
                        let dark_mode = ui.visuals().dark_mode;
                        for t in &self.tabs {
                            let selected = self.active_tab == Some(t.id);
                            let connected = t.session.as_ref().is_some_and(|s| s.connected);
                            let label = if dark_mode {
                                let color = if connected {
                                    egui::Color32::from_rgb(140, 220, 140)
                                } else {
                                    egui::Color32::from_rgb(235, 130, 120)
                                };
                                egui::RichText::new(&t.title).color(color)
                            } else {
                                let marker = if connected { "● " } else { "○ " };
                                egui::RichText::new(format!("{}{}", marker, t.title))
                                    .color(egui::Color32::from_rgb(20, 20, 20))
                            };
                            if ui.selectable_label(selected, label).clicked() {
                                select_id = Some(t.id);
                            }
                            // × (U+00D7) is the only cross glyph present in the
                            // bundled fonts; U+2715 ✕ is not.
                            if ui
                                .add(
                                    egui::Button::new(egui::RichText::new("×").weak())
                                        .frame(false)
                                        .small(),
                                )
                                .on_hover_text("close this tab")
                                .clicked()
                            {
                                close_id = Some(t.id);
                            }
                            ui.separator();
                        }
                        if let Some(id) = select_id {
                            self.active_tab = Some(id);
                        }
                        if let Some(id) = close_id {
                            self.close_tab(id);
                        }
                    });
                });
        }

        egui::SidePanel::left("sessions")
            .resizable(true)
            .default_width(200.0)
            .show(ctx, |ui| {
                ui.label(egui::RichText::new("Saved sessions").strong());
                ui.separator();
                let mut connect_idx = None;
                let mut edit_idx = None;
                let mut delete_idx = None;
                for (i, s) in self.cfg.sessions.iter().enumerate() {
                    ui.horizontal(|ui| {
                        if ui.small_button("▶").on_hover_text("connect").clicked() {
                            connect_idx = Some(i);
                        }
                        let label = if s.name.is_empty() {
                            s.target()
                        } else {
                            s.name.clone()
                        };
                        if ui.selectable_label(false, label).clicked() {
                            connect_idx = Some(i);
                        }
                        // ✎ (U+270E) is missing from the bundled fonts; ✏ (U+270F)
                        // is covered by emoji-icon-font.
                        if ui.small_button("✏").clicked() {
                            edit_idx = Some(i);
                        }
                        if ui.small_button("✖").clicked() {
                            delete_idx = Some(i);
                        }
                    });
                }
                if let Some(i) = connect_idx {
                    let profile = self.cfg.sessions[i].clone();
                    self.start_connect(profile, ctx.clone());
                }
                if let Some(i) = edit_idx {
                    let s = &self.cfg.sessions[i];
                    self.form = Form {
                        name: s.name.clone(),
                        host: s.host.clone(),
                        port: s.port,
                        user: s.user.clone(),
                        key: s
                            .auth
                            .key_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                        proxy: s.proxy.as_ref().map(|p| p.label()).unwrap_or_default(),
                        password: String::new(),
                        totp: String::new(),
                        cols: s.terminal.cols,
                        rows: s.terminal.rows,
                        keepalive_secs: s
                            .keepalive_secs
                            .unwrap_or(self.cfg.defaults.keepalive_secs),
                        keepalive_max: s.keepalive_max.unwrap_or(self.cfg.defaults.keepalive_max),
                        key_passphrase: String::new(),
                        shell_token: s.shell_token.clone().unwrap_or_default(),
                        auto_reconnect: s.reconnect.map(|p| p.enabled).unwrap_or(true),
                        edit_index: Some(i),
                    };
                    self.show_form = true;
                }
                if let Some(i) = delete_idx {
                    let t = self.cfg.sessions[i].target();
                    creds::delete(Field::Password, creds::login_account(&t));
                    creds::delete(Field::Password, &creds::proxy_account(&t));
                    creds::delete(Field::Passphrase, &creds::key_account(&t));
                    creds::delete(Field::Totp, &creds::totp_account(&t));
                    self.cfg.sessions.remove(i);
                    let _ = self.cfg.save();
                }
                ui.separator();
                ui.label(
                    egui::RichText::new(
                        "Click the terminal first so it has keyboard focus.\n\
                         Select text, then Enter to copy; Ctrl+Shift+C also works.",
                    )
                    .small()
                    .weak(),
                );
            });

        let mut pending_sftp: Option<(u64, Vec<SftpAction>)> = None;
        egui::CentralPanel::default().show(ctx, |ui| {
            let Some(idx) = self
                .active_tab
                .and_then(|id| self.tabs.iter().position(|t| t.id == id))
            else {
                ui.centered_and_justified(|ui| {
                    ui.label("No session. Use “New session…” or pick a saved one.");
                });
                return;
            };
            let font_size = self.cfg.defaults.terminal.font_size;
            let hwnd = self.hwnd;
            let history = &self.history;
            let active_scheme = self
                .cfg
                .defaults
                .scheme
                .as_deref()
                .and_then(|name| self.schemes.iter().find(|s| s.name == name));
            let tab = &mut self.tabs[idx];
            let host = tab.title.clone();
            let view = tab.view;
            let tab_id = tab.id;
            match &mut tab.session {
                Some(sess) => match view {
                    ViewMode::Terminal => {
                        draw_terminal(sess, &host, font_size, ui, history, active_scheme)
                    }
                    ViewMode::Sftp => {
                        let actions = sftp_ui::draw_sftp(ui, &mut sess.sftp, hwnd);
                        if !actions.is_empty() {
                            pending_sftp = Some((tab_id, actions));
                        }
                    }
                },
                None => {
                    ui.centered_and_justified(|ui| {
                        ui.label(&tab.status);
                    });
                }
            }
        });
        if let Some((id, actions)) = pending_sftp {
            self.handle_sftp_actions(id, actions, ctx);
        }

        if self.show_form {
            let mut open = self.show_form;
            egui::Window::new("Session")
                .open(&mut open)
                .default_width(430.0)
                .show(ctx, |ui| {
                    egui::Grid::new("form")
                        .num_columns(2)
                        .spacing([8.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Name");
                            ui.text_edit_singleline(&mut self.form.name);
                            ui.end_row();
                            ui.label("Host");
                            ui.text_edit_singleline(&mut self.form.host);
                            ui.end_row();
                            ui.label("Port");
                            ui.add(egui::DragValue::new(&mut self.form.port).range(1..=65535));
                            ui.end_row();
                            ui.label("User");
                            ui.text_edit_singleline(&mut self.form.user);
                            ui.end_row();
                            ui.label("Key file");
                            ui.text_edit_singleline(&mut self.form.key);
                            ui.end_row();
                            ui.label("Proxy");
                            ui.text_edit_singleline(&mut self.form.proxy);
                            ui.end_row();
                            ui.label("Password");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.form.password).password(true),
                            );
                            ui.end_row();
                            ui.label("Key passphrase");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.form.key_passphrase)
                                    .password(true),
                            );
                            ui.end_row();
                            ui.label("TOTP seed");
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.form.totp).password(true),
                                );
                                ui.label(
                                    egui::RichText::new("(base32 or otpauth:// URI)")
                                        .small()
                                        .weak(),
                                );
                            });
                            ui.end_row();
                            ui.label("Shell token");
                            ui.horizontal(|ui| {
                                ui.text_edit_singleline(&mut self.form.shell_token);
                                ui.label(
                                    egui::RichText::new("(only if remote shell sends it)")
                                        .small()
                                        .weak(),
                                );
                            });
                            ui.end_row();
                            ui.label("Size");
                            ui.horizontal(|ui| {
                                ui.add(egui::DragValue::new(&mut self.form.cols).range(20..=400));
                                ui.label("×");
                                ui.add(egui::DragValue::new(&mut self.form.rows).range(5..=200));
                            });
                            ui.end_row();
                            ui.label("Keepalive interval (s)");
                            ui.add(
                                egui::DragValue::new(&mut self.form.keepalive_secs).range(5..=3600),
                            );
                            ui.end_row();
                            ui.label("Keepalive max misses");
                            ui.add(
                                egui::DragValue::new(&mut self.form.keepalive_max).range(1..=20),
                            );
                            ui.end_row();
                            ui.label("Auto reconnect");
                            ui.checkbox(
                                &mut self.form.auto_reconnect,
                                "Retry a dropped link (2s → 60s, max 10)",
                            );
                            ui.end_row();
                        });
                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui.button("Save").clicked() {
                            self.save_form();
                        }
                        if ui.button("Save & connect").clicked() {
                            self.save_form();
                            if let Some(p) = self.cfg.sessions.last().cloned() {
                                let pw = std::mem::take(&mut self.form.password);
                                self.start_connect_with(p, pw, ctx.clone());
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            self.show_form = false;
                        }
                    });
                });
            self.show_form = open;
        }

        // Connect-time password dialog for saved sessions without a
        // remembered password. The password is only written to the OS
        // credential store (never to sessions.json) when "Remember" is ticked.
        if self.pw_dialog.is_some() {
            let mut open = true;
            let mut submit = false;
            let mut cancel = false;
            if let Some(d) = &mut self.pw_dialog {
                egui::Window::new(format!("Password — {}", d.profile.target()))
                    .open(&mut open)
                    .default_width(380.0)
                    .show(ctx, |ui| {
                        ui.label("Password (leave empty if the server accepts your key):");
                        let resp = ui.add(egui::TextEdit::singleline(&mut d.text).password(true));
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            submit = true;
                        }
                        ui.checkbox(
                            &mut d.remember,
                            "Remember password (Windows Credential Manager, encrypted)",
                        );
                        ui.separator();
                        ui.horizontal(|ui| {
                            if ui.button("Connect").clicked() {
                                submit = true;
                            }
                            if ui.button("Cancel").clicked() {
                                cancel = true;
                            }
                        });
                    });
                if cancel {
                    open = false;
                }
            }
            match self.pw_dialog.take() {
                Some(d) if submit => {
                    let pw = if d.text.is_empty() {
                        None
                    } else {
                        Some(d.text)
                    };
                    if let Some(p) = &pw {
                        if d.remember {
                            match creds::set(
                                Field::Password,
                                creds::login_account(&d.profile.target()),
                                p,
                            ) {
                                Ok(()) => self.stored_pw_target = None,
                                Err(e) => {
                                    self.status = format!("cannot remember password: {e}");
                                }
                            }
                        }
                    }
                    self.connect(d.profile, pw, ctx.clone());
                }
                Some(d) if open => self.pw_dialog = Some(d),
                _ => {}
            }
        }

        // Master-password vault. All operations are synchronous file/Argon2
        // work; the dialog runs on the UI thread only while the user clicks,
        // and no SSH task is waiting on it.
        if self.vault_dialog.is_some() {
            let mut open = true;
            let mut action: Option<&'static str> = None;
            if let Some(d) = &mut self.vault_dialog {
                let st = vault::status();
                egui::Window::new("Vault")
                    .open(&mut open)
                    .default_width(430.0)
                    .show(ctx, |ui| {
                        ui.label(format!(
                            "Status: {}",
                            if !st.enabled {
                                "not enabled"
                            } else if st.unlocked {
                                "unlocked"
                            } else {
                                "locked"
                            }
                        ));
                        ui.separator();
                        if !st.enabled {
                            ui.label(
                                "Encrypt every saved secret with a master password. The data \
                                 then lives beside sessions.json and can be copied to another \
                                 machine and opened with the same password.",
                            );
                            ui.label(
                                egui::RichText::new(
                                    "There is no recovery if the master password is lost.",
                                )
                                .strong(),
                            );
                            ui.label("Master password");
                            ui.add(egui::TextEdit::singleline(&mut d.master).password(true));
                            ui.label("Confirm master password");
                            ui.add(egui::TextEdit::singleline(&mut d.confirm).password(true));
                            if ui.button("Enable vault").clicked() {
                                action = Some("enable");
                            }
                        } else if !st.unlocked {
                            ui.label("Enter the master password to read saved credentials.");
                            ui.add(egui::TextEdit::singleline(&mut d.master).password(true));
                            if ui.button("Unlock").clicked() {
                                action = Some("unlock");
                            }
                        } else {
                            if ui.button("Lock now").clicked() {
                                action = Some("lock");
                            }
                            ui.separator();
                            ui.label("Current password");
                            ui.add(egui::TextEdit::singleline(&mut d.old).password(true));
                            ui.label("New password");
                            ui.add(egui::TextEdit::singleline(&mut d.new).password(true));
                            if ui.button("Change master password").clicked() {
                                action = Some("change");
                            }
                        }
                        if st.enabled {
                            ui.separator();
                            ui.checkbox(&mut d.remember, "Remember this vault on this machine");
                            ui.label(
                                egui::RichText::new(
                                    "Stores the vault key in the OS credential store: anyone \
                                     who can read it has every secret. Off by default.",
                                )
                                .small()
                                .weak(),
                            );
                            ui.horizontal(|ui| {
                                if ui.button("Apply").clicked() {
                                    action = Some("remember");
                                }
                                if ui.button("Forget").clicked() {
                                    action = Some("forget");
                                }
                            });
                        }
                        if !d.message.is_empty() {
                            ui.separator();
                            ui.label(&d.message);
                        }
                    });
            }
            if !open {
                self.vault_dialog = None;
            }
            if let Some(action) = action {
                let (master, confirm, old, new, remember) = self
                    .vault_dialog
                    .as_ref()
                    .map(|d| {
                        (
                            d.master.clone(),
                            d.confirm.clone(),
                            d.old.clone(),
                            d.new.clone(),
                            d.remember,
                        )
                    })
                    .unwrap_or_default();
                let result: Result<String, String> = match action {
                    "enable" => {
                        if master.is_empty() || master != confirm {
                            Err("master passwords must match and cannot be empty".into())
                        } else {
                            vault::enable(&master).and_then(|_| {
                                let targets: Vec<String> =
                                    self.cfg.sessions.iter().map(|p| p.target()).collect();
                                let n = creds::migrate_to_vault(&targets)?;
                                if remember {
                                    if let Some(k) = vault::dek() {
                                        creds::vault_dek_save(k)?;
                                    }
                                }
                                Ok(format!("vault enabled; migrated {n} stored secret(s)"))
                            })
                        }
                    }
                    "unlock" => vault::unlock(&master).map(|()| "vault unlocked".into()),
                    "lock" => {
                        vault::lock();
                        Ok("vault locked".into())
                    }
                    "change" => {
                        vault::change_master(&old, &new).map(|()| "master password changed".into())
                    }
                    "remember" => match vault::dek() {
                        Some(k) => creds::vault_dek_save(k)
                            .map(|()| "this machine will unlock the vault automatically".into()),
                        None => Err("unlock the vault first".into()),
                    },
                    "forget" => {
                        creds::vault_dek_forget();
                        Ok("this machine no longer remembers the vault".into())
                    }
                    _ => unreachable!(),
                };
                self.status = match &result {
                    Ok(m) => m.clone(),
                    Err(e) => e.clone(),
                };
                if let Some(d) = &mut self.vault_dialog {
                    d.message = match result {
                        Ok(m) => m,
                        Err(e) => e,
                    };
                    d.master.clear();
                    d.confirm.clear();
                    d.old.clear();
                    d.new.clear();
                }
            }
        }

        // Host-key confirmation: the SSH task suspends on a oneshot while the
        // UI thread keeps repainting, so no tokio worker is blocked.
        if let Some(d) = self.host_key_dialog.take() {
            let mut open = true;
            let mut answer: Option<bool> = None;
            egui::Window::new(format!("Confirm host key — session {}", d.tab))
                .open(&mut open)
                .default_width(460.0)
                .show(ctx, |ui| {
                    ui.label(format!("Host: {}:{}", d.request.host, d.request.port));
                    ui.label(format!("Key type: {}", d.request.key_type));
                    ui.label("SHA256 fingerprint:");
                    ui.monospace(&d.request.fingerprint);
                    ui.separator();
                    ui.label(
                        "Only accept if you verified this fingerprint out of band. \
                         The key will be saved to known_hosts.",
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Trust and connect").clicked() {
                            answer = Some(true);
                        }
                        if ui.button("Cancel").clicked() {
                            answer = Some(false);
                        }
                    });
                });
            if !open && answer.is_none() {
                answer = Some(false);
            }
            match answer {
                Some(a) => {
                    // The tab may have been closed or redialled while the
                    // modal was open: never apply an answer to a stale task.
                    let live = self.tabs.iter().any(|t| {
                        t.id == d.tab && t.session.as_ref().is_some_and(|s| s.gen == d.gen)
                    });
                    let _ = d.reply.send(if live { a } else { false });
                }
                None => self.host_key_dialog = Some(d),
            }
        }
    }
}

/// Draw one session's terminal grid and route its input. A free function so
/// the borrow of the tab does not go through `App`.
fn draw_terminal(
    sess: &mut Session,
    host: &str,
    font_size: f32,
    ui: &mut egui::Ui,
    history: &CmdHistory,
    scheme: Option<&Scheme>,
) {
    let font = egui::FontId::monospace(font_size);
    let (cw, ch) = {
        let g = ui
            .painter()
            .layout_no_wrap("M".to_owned(), font.clone(), egui::Color32::WHITE);
        (g.size().x.max(1.0), g.size().y.max(1.0))
    };
    let (cols, rows) = sess.screen.size();

    // Resize the emulator when the panel no longer fits the grid.
    let avail = ui.available_size();
    let fit_cols = ((avail.x / cw).floor() as usize).clamp(20, 400);
    let fit_rows = ((avail.y / ch).floor() as usize).clamp(5, 200);
    if fit_cols != cols || fit_rows != rows {
        sess.screen.resize(fit_cols as u16, fit_rows as u16);
        let _ = sess.input.send(InputMsg::Resize {
            cols: fit_cols as u16,
            rows: fit_rows as u16,
        });
    }
    let (cols, rows) = sess.screen.size();

    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(cols as f32 * cw, rows as f32 * ch),
        egui::Sense::click_and_drag(),
    );
    let painter = ui.painter_at(rect);
    let base_bg = scheme.map_or(egui::Color32::from_rgb(12, 12, 12), |s| s.background);
    painter.rect_filled(rect, 0.0, base_bg);

    // scrollback offset: 0 = live screen
    let scroll = sess.scroll.min(sess.screen.scrollback_len());
    let total_rows = sess.screen.scrollback_len() + rows;
    let first = total_rows.saturating_sub(rows + scroll);
    for y in 0..rows {
        let abs = first + y;
        let line: &[Cell] = if abs < sess.screen.scrollback_len() {
            sess.screen.scrollback_line(abs).unwrap_or(&[])
        } else {
            sess.screen.line(abs - sess.screen.scrollback_len())
        };
        for (x, cell) in line.iter().enumerate().take(cols) {
            if cell.width == 0 {
                continue; // right half of a wide char
            }
            let (fg, bg) = cell_colors(cell, scheme);
            let pos = egui::pos2(rect.left() + x as f32 * cw, rect.top() + y as f32 * ch);
            if bg != base_bg {
                painter.rect_filled(egui::Rect::from_min_size(pos, egui::vec2(cw, ch)), 0.0, bg);
            }
            if cell.ch != ' ' {
                painter.text(
                    pos,
                    egui::Align2::LEFT_TOP,
                    cell.ch.to_string(),
                    font.clone(),
                    fg,
                );
            }
        }
    }

    // selection highlight
    if let Some(((x0, y0), (x1, y1), kind)) = sess.selection {
        let (ax, ay, bx, by) = if (y0, x0) <= (y1, x1) {
            (x0, y0, x1, y1)
        } else {
            (x1, y1, x0, y0)
        };
        for y in ay..=by {
            let (start, end) = match kind {
                SelKind::Stream => (
                    if y == ay { ax } else { 0 },
                    if y == by { bx } else { cols - 1 },
                ),
                SelKind::Rect => (ax, bx),
            };
            let r = egui::Rect::from_min_max(
                egui::pos2(rect.left() + start as f32 * cw, rect.top() + y as f32 * ch),
                egui::pos2(
                    rect.left() + (end + 1) as f32 * cw,
                    rect.top() + (y + 1) as f32 * ch,
                ),
            );
            painter.rect_filled(
                r,
                0.0,
                egui::Color32::from_rgba_unmultiplied(90, 140, 220, 90),
            );
        }
    }

    // cursor
    if scroll == 0 && sess.screen.cursor().visible {
        let c = sess.screen.cursor();
        let pos = egui::pos2(
            rect.left() + c.col as f32 * cw,
            rect.top() + c.row as f32 * ch,
        );
        painter.rect_filled(
            egui::Rect::from_min_size(pos, egui::vec2(cw, ch)),
            0.0,
            scheme
                .map(|s| s.cursor.gamma_multiply(0.6))
                .unwrap_or(egui::Color32::from_rgba_unmultiplied(200, 200, 200, 110)),
        );
    }

    // ---- inline command suggestion: dim continuation of the current line
    sess.ghost = None;
    if scroll == 0 && sess.screen.at_prompt() && sess.selection.is_none() {
        let c = sess.screen.cursor();
        if let Some(row) = sess.prompt_row {
            if row == c.row && c.col >= sess.prompt_col {
                let line = sess.screen.line_text(c.row);
                let prefix: String = line
                    .chars()
                    .skip(sess.prompt_col)
                    .take(c.col - sess.prompt_col)
                    .collect();
                if let Some(entry) = history.suggest(&prefix, host, 1).first() {
                    if entry.command.len() > prefix.len() {
                        let rest = entry.command[prefix.len()..].to_string();
                        let pos = egui::pos2(
                            rect.left() + c.col as f32 * cw,
                            rect.top() + c.row as f32 * ch,
                        );
                        painter.text(
                            pos,
                            egui::Align2::LEFT_TOP,
                            &rest,
                            font.clone(),
                            egui::Color32::from_rgba_unmultiplied(180, 180, 180, 110),
                        );
                        sess.ghost = Some(rest);
                    }
                }
            }
        }
    }

    // ---- input
    if resp.clicked() || resp.secondary_clicked() || resp.middle_clicked() {
        resp.request_focus();
    }
    let focused = resp.has_focus();
    if focused {
        // egui reserves Tab (focus navigation), Escape (drop focus) and
        // the arrow keys (cardinal focus movement) for itself, which makes
        // a terminal useless: Tab never completes, and pressing Esc in vim
        // silently removes keyboard focus from the terminal widget. Lock
        // them to this widget — it is a terminal, they are terminal keys.
        ui.memory_mut(|m| {
            m.set_focus_lock_filter(
                resp.id,
                egui::EventFilter {
                    tab: true,
                    escape: true,
                    horizontal_arrows: true,
                    vertical_arrows: true,
                },
            );
        });
    }
    let modes = sess.screen.modes();
    let app_cursor = modes.app_cursor_keys;
    let bracketed_paste = modes.bracketed_paste;
    // The application asked for mouse events (vim `mouse=a`, htop, mc, …).
    // Shift bypasses it back to local selection, like PuTTY/xterm.
    let mouse_reporting = modes.mouse_btn || modes.mouse_btn_event || modes.mouse_any;
    let cur_mods = ui.input(|i| i.modifiers);
    let events = ui.input(|i| i.events.clone());
    for ev in events {
        match ev {
            egui::Event::Text(t) if focused => {
                sess.ghost = None;
                // Alt+char is the Meta prefix (Alt-b/Alt-f word jump in
                // readline). AltGr reports ctrl+alt, so exclude it.
                let bytes = if cur_mods.alt && !cur_mods.ctrl {
                    let mut b = vec![0x1b];
                    b.extend_from_slice(&t.into_bytes());
                    b
                } else {
                    t.into_bytes()
                };
                let _ = sess.input.send(InputMsg::Data(bytes));
            }
            // IME commits (Chinese/Japanese/…) arrive here, not as Text.
            egui::Event::Ime(egui::ImeEvent::Commit(t)) if focused => {
                sess.ghost = None;
                let _ = sess.input.send(InputMsg::Data(t.into_bytes()));
            }
            egui::Event::Key {
                key,
                pressed: true,
                modifiers,
                ..
            } if focused => {
                if modifiers.ctrl && modifiers.shift {
                    if key == egui::Key::C {
                        copy_selection(sess, ui);
                    }
                    continue;
                }
                // Ctrl+V: egui only synthesizes Paste for Shift+Insert on
                // Windows, so intercept Ctrl+V and paste ourselves.
                if modifiers.ctrl && !modifiers.shift && key == egui::Key::V {
                    if let Some(text) = clipboard_text() {
                        let _ = sess
                            .input
                            .send(InputMsg::Data(paste_bytes(&text, bracketed_paste)));
                    }
                    continue;
                }
                // Ctrl+C (macOS, where ⌘C is the copy shortcut): always send
                // ^C to interrupt the foreground job. On Windows/Linux this
                // arm is unreachable — egui-winit consumes Ctrl+C as Event::Copy
                // and the arm above handles it. Copying is Ctrl+Shift+C there.
                if modifiers.ctrl && !modifiers.shift && key == egui::Key::C {
                    let _ = sess.input.send(InputMsg::Data(vec![0x03]));
                    continue;
                }
                // Shift+PageUp/PageDown: local scrollback, like PuTTY.
                if modifiers.shift && !modifiers.ctrl {
                    match key {
                        egui::Key::PageUp => {
                            let max = sess.screen.scrollback_len() as i64;
                            sess.scroll = (sess.scroll as i64 + sess.screen.size().1 as i64)
                                .clamp(0, max) as usize;
                            continue;
                        }
                        egui::Key::PageDown => {
                            sess.scroll = sess.scroll.saturating_sub(sess.screen.size().1);
                            continue;
                        }
                        _ => {}
                    }
                }
                // Accept the dim suggestion with Right or End, like Motty.
                let ghost = sess.ghost.take();
                if let Some(text) = ghost.as_ref() {
                    let plain =
                        !modifiers.ctrl && !modifiers.alt && !modifiers.shift && !modifiers.mac_cmd;
                    if plain && matches!(key, egui::Key::ArrowRight | egui::Key::End) {
                        let _ = sess.input.send(InputMsg::Data(text.as_bytes().to_vec()));
                        continue;
                    }
                }
                sess.ghost = ghost;
                // Windows-console (PowerShell/cmd QuickEdit) convention:
                // select text with the mouse, then press Enter to copy it.
                // A plain click leaves a one-cell selection that must NOT swallow
                // Enter — the shell still needs it to run commands. Escape cancels
                // the selection without copying. Both need a *real* selection and
                // no modifier keys, so they never interfere with Ctrl/Meta combos.
                let plain =
                    !modifiers.ctrl && !modifiers.alt && !modifiers.shift && !modifiers.mac_cmd;
                if plain && selection_is_real(sess.selection) {
                    match key {
                        egui::Key::Enter => {
                            copy_selection(sess, ui);
                            sess.selection = None;
                            sess.drag_anchor = None;
                            pt_dragout::log("terminal: Enter copied selection (PowerShell style)");
                            continue;
                        }
                        egui::Key::Escape => {
                            sess.selection = None;
                            sess.drag_anchor = None;
                            continue;
                        }
                        _ => {}
                    }
                }
                if let Some(bytes) = key_bytes(key, modifiers, app_cursor) {
                    let _ = sess.input.send(InputMsg::Data(bytes));
                }
            }
            // Windows/Linux: Ctrl+C (and Ctrl+Shift+C, Ctrl+Insert) land here
            // because egui-winit consumes the Key event for clipboard shortcuts.
            // Ctrl+Shift+C copies; a bare Ctrl+C must go down the SSH channel as
            // ^C so the foreground pager/process exits — regardless of any
            // single-cell selection a focus click may have left behind.
            egui::Event::Copy if focused => {
                if copy_event_interrupts(cur_mods.shift) {
                    pt_dragout::log("terminal: Ctrl+C (no Shift) -> sending ^C 0x03 to SSH");
                    let _ = sess.input.send(InputMsg::Data(vec![0x03]));
                } else {
                    copy_selection(sess, ui);
                }
            }
            egui::Event::Paste(s) if focused => {
                let _ = sess
                    .input
                    .send(InputMsg::Data(paste_bytes(&s, bracketed_paste)));
            }
            _ => {}
        }
    }

    // ---- mouse
    let cell_at = |p: egui::Pos2| -> (usize, usize) {
        let x = ((p.x - rect.left()) / cw).floor().max(0.0) as usize;
        let y = ((p.y - rect.top()) / ch).floor().max(0.0) as usize;
        (x.min(cols - 1), y.min(rows - 1))
    };

    if mouse_reporting && !cur_mods.shift {
        // The remote application owns the mouse: forward raw events.
        if resp.hovered() {
            // wheel → buttons 64 (up) / 65 (down)
            let delta = ui.input(|i| i.raw_scroll_delta.y);
            if delta != 0.0 {
                if let Some(p) = ui.input(|i| i.pointer.latest_pos()) {
                    let steps = ((delta.abs() / ch).round() as usize).clamp(1, 10);
                    let b = if delta > 0.0 { 64u8 } else { 65u8 };
                    let c = cell_at(p);
                    for _ in 0..steps {
                        mouse_report(sess, b, c, false, cur_mods);
                    }
                }
            }
            // true press/release edges while the pointer is over the grid
            for (btn, code) in [
                (egui::PointerButton::Primary, 0u8),
                (egui::PointerButton::Middle, 1u8),
                (egui::PointerButton::Secondary, 2u8),
            ] {
                let (pos, pressed, released) = ui.input(|i| {
                    (
                        i.pointer.latest_pos(),
                        i.pointer.button_pressed(btn),
                        i.pointer.button_released(btn),
                    )
                });
                if let Some(p) = pos {
                    let c = cell_at(p);
                    if pressed {
                        mouse_report(sess, code, c, false, cur_mods);
                    }
                    if released {
                        mouse_report(sess, code, c, true, cur_mods);
                    }
                }
            }
        }
        // motion: 1002 = while dragging, 1003 = all movement
        if let Some(p) = resp.interact_pointer_pos() {
            let c = cell_at(p);
            let moved = sess.last_mouse != Some(c);
            let dragging_motion = modes.mouse_btn_event && resp.dragged();
            let free_motion = modes.mouse_any && (moved || resp.dragged());
            if moved && (dragging_motion || free_motion) {
                let b = if resp.dragged() { 32u8 } else { 35u8 };
                mouse_report(sess, b, c, false, cur_mods);
            }
            if moved {
                sess.last_mouse = Some(c);
            }
        }
    } else {
        // ---- local selection, PuTTY-style
        if let Some(pos) = resp.interact_pointer_pos() {
            let cell = cell_at(pos);
            if resp.drag_started() {
                // Alt (or Ctrl+Alt) drag = rectangular selection, PuTTY-style
                let kind = if cur_mods.alt {
                    SelKind::Rect
                } else {
                    SelKind::Stream
                };
                sess.drag_anchor = Some((cell, kind));
                sess.selection = Some((cell, cell, kind));
            } else if resp.dragged() {
                if let Some((a, kind)) = sess.drag_anchor {
                    sess.selection = Some((a, cell, kind));
                }
            }
        }
        if resp.drag_stopped() {
            sess.drag_anchor = None;
            // Explicit-copy mode (Windows-console PowerShell style): dragging
            // only highlights. Enter copies, Ctrl+Shift+C also copies. Never
            // overwrite the system clipboard on selection — the user may have
            // copied something elsewhere intending to paste it in here.
        }

        // right-click pastes (PuTTY Windows default)
        if resp.secondary_clicked() {
            if let Some(text) = clipboard_text() {
                let _ = sess
                    .input
                    .send(InputMsg::Data(paste_bytes(&text, bracketed_paste)));
            }
        }
        // middle-click / Shift+click extend the selection
        if resp.middle_clicked() || (resp.clicked() && cur_mods.shift) {
            if let (Some(((x0, y0), _, kind)), Some(pos)) =
                (sess.selection, resp.interact_pointer_pos())
            {
                sess.selection = Some(((x0, y0), cell_at(pos), kind));
            }
        } else if resp.triple_clicked() {
            // triple-click selects the whole row
            if let Some(pos) = resp.interact_pointer_pos() {
                let (_, y) = cell_at(pos);
                sess.selection = Some(((0, y), (cols - 1, y), SelKind::Stream));
            }
        } else if resp.double_clicked() {
            // double-click selects the word under the cursor
            if let Some(pos) = resp.interact_pointer_pos() {
                let (x, y) = cell_at(pos);
                let (a, b) = sess.screen.word_span(y, x);
                sess.selection = Some(((a, y), (b, y), SelKind::Stream));
            }
        } else if resp.clicked() && !cur_mods.shift {
            // plain click: start a fresh single-cell selection
            if let Some(pos) = resp.interact_pointer_pos() {
                let cell = cell_at(pos);
                sess.drag_anchor = Some((cell, SelKind::Stream));
                sess.selection = Some((cell, cell, SelKind::Stream));
            }
        }
    }

    // ---- scrollback (local; skipped when the app consumes the wheel)
    if resp.hovered() {
        let delta = ui.input(|i| i.raw_scroll_delta.y);
        if delta != 0.0 && (!mouse_reporting || cur_mods.shift) {
            let step = (delta / ch).round() as i64;
            let max = sess.screen.scrollback_len() as i64;
            sess.scroll = ((sess.scroll as i64 + step).clamp(0, max)) as usize;
        }
    }
}

/// Bridges the SFTP actor's chunk channel to the blocking `Read` the drag-out
/// `IStream` calls into. The OLE thread is allowed to block: Explorer waits on
/// it while copying, and the bounded channel keeps memory flat.
struct DragStream {
    rx: tokio::sync::mpsc::Receiver<pt_core::sftp::StreamMsg>,
    buf: Vec<u8>,
    pos: usize,
    done: bool,
    /// Flipped on drop, so an abandoned copy stops the SFTP read.
    cancel: Arc<AtomicBool>,
}

impl std::io::Read for DragStream {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.buf.len() {
            if self.done {
                return Ok(0);
            }
            match self.rx.blocking_recv() {
                Some(pt_core::sftp::StreamMsg::Data(data)) => {
                    self.buf = data;
                    self.pos = 0;
                }
                Some(pt_core::sftp::StreamMsg::End) => {
                    self.done = true;
                    return Ok(0);
                }
                Some(pt_core::sftp::StreamMsg::Error(e)) => {
                    self.done = true;
                    return Err(std::io::Error::other(e));
                }
                None => {
                    self.done = true;
                    return Ok(0);
                }
            }
        }
        let n = (self.buf.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Drop for DragStream {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kb(k: egui::Key, mods: egui::Modifiers, app_cursor: bool) -> Option<Vec<u8>> {
        key_bytes(k, mods, app_cursor)
    }

    #[test]
    fn copy_event_semantics() {
        // On Windows/Linux a bare Ctrl+C means ^C even when a focus click left
        // a one-cell selection behind — that is why "has selection" is not
        // consulted here at all.
        assert_eq!(copy_event_interrupts(false), cfg!(not(target_os = "macos")));
        // Ctrl+Shift+C is the documented copy shortcut — never ^C.
        assert!(!copy_event_interrupts(true));
    }

    #[test]
    fn only_spanning_selection_is_copyable() {
        use SelKind::Stream;
        // A focus click leaves a one-cell selection — Enter must still reach
        // the shell, so it is not eligible for select-then-Enter copying.
        assert!(!selection_is_real(Some(((3, 7), (3, 7), Stream))));
        // A real drag, horizontal or vertical, is eligible.
        assert!(selection_is_real(Some(((3, 7), (3, 12), Stream))));
        assert!(selection_is_real(Some(((3, 7), (9, 2), Stream))));
        assert!(!selection_is_real(None));
    }

    #[test]
    fn control_keys_map_to_c0() {
        assert_eq!(kb(egui::Key::C, mods_ctrl(), false).unwrap(), vec![0x03]); // Ctrl-C
        assert_eq!(kb(egui::Key::D, mods_ctrl(), false).unwrap(), vec![0x04]); // Ctrl-D
        assert_eq!(
            kb(egui::Key::Space, mods_ctrl(), false).unwrap(),
            vec![0x00]
        );
    }

    #[test]
    fn navigation_sequences() {
        let mods = egui::Modifiers::default();
        assert_eq!(
            kb(egui::Key::ArrowUp, mods, false).unwrap(),
            b"\x1b[A".to_vec()
        );
        assert_eq!(
            kb(egui::Key::Delete, mods, false).unwrap(),
            b"\x1b[3~".to_vec()
        );
        assert_eq!(kb(egui::Key::Enter, mods, false).unwrap(), b"\r".to_vec());
        assert_eq!(kb(egui::Key::Backspace, mods, false).unwrap(), vec![0x7f]);
        assert_eq!(kb(egui::Key::Escape, mods, false).unwrap(), vec![0x1b]);
    }

    #[test]
    fn modified_keys() {
        let mods = egui::Modifiers::default();
        // Shift+Tab is backtab, not tab.
        let shift = egui::Modifiers {
            shift: true,
            ..Default::default()
        };
        assert_eq!(
            kb(egui::Key::Tab, shift, false).unwrap(),
            b"\x1b[Z".to_vec()
        );
        assert_eq!(kb(egui::Key::Tab, mods, false).unwrap(), b"\t".to_vec());
        // Ctrl+[ is ESC; Ctrl+] is GS; Ctrl+\ is FS.
        assert_eq!(
            kb(egui::Key::OpenBracket, mods_ctrl(), false).unwrap(),
            vec![0x1b]
        );
        assert_eq!(
            kb(egui::Key::CloseBracket, mods_ctrl(), false).unwrap(),
            vec![0x1d]
        );
        assert_eq!(
            kb(egui::Key::Backslash, mods_ctrl(), false).unwrap(),
            vec![0x1c]
        );
        // Modified arrows: Ctrl+Right = word jump, Alt+Up likewise.
        assert_eq!(
            kb(egui::Key::ArrowRight, mods_ctrl(), false).unwrap(),
            b"\x1b[1;5C".to_vec()
        );
        let alt = egui::Modifiers {
            alt: true,
            ..Default::default()
        };
        assert_eq!(
            kb(egui::Key::ArrowUp, alt, false).unwrap(),
            b"\x1b[1;3A".to_vec()
        );
        // Alt+Backspace = ESC DEL (kill word).
        assert_eq!(
            kb(egui::Key::Backspace, alt, false).unwrap(),
            b"\x1b\x7f".to_vec()
        );
    }

    #[test]
    fn paste_wraps_in_bracketed_mode() {
        assert_eq!(paste_bytes("a\nb", false), b"a\rb".to_vec());
        assert_eq!(
            paste_bytes("a\nb", true),
            b"\x1b[200~a\rb\x1b[201~".to_vec()
        );
        assert_eq!(paste_bytes("x\r\ny", false), b"x\ry".to_vec());
    }

    fn mods_ctrl() -> egui::Modifiers {
        egui::Modifiers {
            ctrl: true,
            ..Default::default()
        }
    }

    #[test]
    fn app_cursor_mode_changes_arrows() {
        let mods = egui::Modifiers::default();
        assert_eq!(
            key_bytes(egui::Key::ArrowUp, mods, true).unwrap(),
            b"\x1bOA".to_vec()
        );
    }

    #[test]
    fn mouse_report_sgr_and_x10() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut sess = Session {
            screen: Screen::new(80, 24, 100),
            input: tx,
            connected: false,
            error: None,
            scroll: 0,
            selection: None,
            drag_anchor: None,
            fingerprint: String::new(),
            last_mouse: None,
            stored_pw_target: None,
            prompt_row: None,
            prompt_col: 0,
            prompt_text: String::new(),
            ghost: None,
            cwd: None,
            profile: SessionProfile::new("test", "host", "user"),
            password: None,
            reconnect: ReconnectPolicy::default(),
            gen: 1,
            closing: Arc::new(AtomicBool::new(false)),
            reconnect_attempts: 0,
            reconnect_at: None,
            restore_on_prompt: false,
            sftp: SftpPanel::default(),
        };
        // X10 fallback (no 1006): "ESC [ M" + byte(32+btn) + col + row
        mouse_report(&sess, 0, (10, 5), false, egui::Modifiers::default());
        match rx.try_recv().unwrap() {
            InputMsg::Data(b) => assert_eq!(b, vec![0x1b, b'[', b'M', 32, 43, 38]),
            _ => panic!("expected data"),
        }
        // SGR encoding after the app enables mode 1006
        sess.screen.feed(b"\x1b[?1006h");
        mouse_report(&sess, 0, (10, 5), false, egui::Modifiers::default());
        match rx.try_recv().unwrap() {
            InputMsg::Data(b) => assert_eq!(b, b"\x1b[<0;11;6M".to_vec()),
            _ => panic!("expected data"),
        }
        // release with Ctrl: button code 0 + 16
        let ctrl = egui::Modifiers {
            ctrl: true,
            ..Default::default()
        };
        mouse_report(&sess, 0, (0, 0), true, ctrl);
        match rx.try_recv().unwrap() {
            InputMsg::Data(b) => assert_eq!(b, b"\x1b[<16;1;1m".to_vec()),
            _ => panic!("expected data"),
        }
        // wheel down = button 65
        mouse_report(&sess, 65, (3, 3), false, egui::Modifiers::default());
        match rx.try_recv().unwrap() {
            InputMsg::Data(b) => assert_eq!(b, b"\x1b[<65;4;4M".to_vec()),
            _ => panic!("expected data"),
        }
    }

    #[test]
    fn palette_endpoints() {
        assert_eq!(palette(0), egui::Color32::from_rgb(0, 0, 0));
        assert_eq!(palette(15), egui::Color32::from_rgb(255, 255, 255));
        assert_eq!(palette(232), egui::Color32::from_rgb(8, 8, 8));
        assert_eq!(palette(255), egui::Color32::from_rgb(238, 238, 238));
    }
}

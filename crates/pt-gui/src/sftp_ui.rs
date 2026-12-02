//! SFTP file browser for `pt-gui`: UI state, egui drawing and the background
//! command actor.
//!
//! russh's `Handle` is not `Clone`, so the connection owner keeps one
//! `Arc<Handle<ClientHandler>>` and hands clones to the shell task and to this
//! SFTP actor. Opening the subsystem only needs `channel_open_session()`, which
//! takes `&self`, so no mutex is required and the two channels stay independent.
//! The GUI never awaits network I/O: it sends `SftpCmd` over an unbounded
//! channel and receives `SftpEvent` tagged with `(tab, gen)`.
//!
//! Cancellation is a shared `CancelFlag` held by both sides: the GUI flips it
//! directly (without going through the busy actor) and the actor `select!`s on
//! it so a long transfer is dropped at the next await point.

use eframe::egui;
use pt_core::session::ClientHandler;
use pt_core::sftp::{Entry, SftpClient};
use russh::client::Handle;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::{oneshot, Notify};

/// A request id that is always accepted, used for the initial home listing.
pub const FORCE_REQ: u64 = u64::MAX;

/// Progress is throttled: a 256 KiB chunk must not repaint the whole UI on
/// every read.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(120);

/// Event sink owned by the actor. `Arc<dyn Fn>` keeps it `Send + Sync` so the
/// same sink can be borrowed by a transfer future across an await point.
pub type Emit = Arc<dyn Fn(SftpEvent) + Send + Sync + 'static>;

fn send(emit: &Emit, ev: SftpEvent) {
    (emit.as_ref())(ev);
}

// ---------------------------------------------------------------------------
// Shared cancellation
// ---------------------------------------------------------------------------

/// Flipped directly by the GUI, scoped to one operation id. An actor only
/// ever runs one transfer at a time, but several can be queued: a cancel for
/// a queued transfer must not interrupt the one currently in flight.
/// `notify_one` keeps a permit so a cancel racing the start of a transfer is
/// not lost.
#[derive(Default)]
pub struct CancelFlag {
    flag: AtomicBool,
    target: AtomicU64,
    notify: Notify,
}

impl CancelFlag {
    pub fn cancel(&self, op: u64) {
        self.target.store(op, Ordering::SeqCst);
        self.flag.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    pub fn cancelled(&self, op: u64) -> bool {
        self.flag.load(Ordering::SeqCst) && self.target.load(Ordering::SeqCst) == op
    }

    /// Forget a cancel that belongs to this operation once it has finished.
    pub fn clear(&self, op: u64) {
        if self.cancelled(op) {
            self.flag.store(false, Ordering::SeqCst);
        }
    }

    /// Wait until this specific operation is cancelled. Wakes for other ops
    /// simply loop again so the running transfer is left alone.
    pub async fn wait_for(&self, op: u64) {
        loop {
            let notified = self.notify.notified();
            if self.cancelled(op) {
                return;
            }
            notified.await;
            if self.cancelled(op) {
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Commands (GUI -> actor) and events (actor -> GUI)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum SftpCmd {
    Home,
    List {
        req: u64,
        path: String,
    },
    Download {
        op: u64,
        remote: String,
        local: PathBuf,
        atomic: bool,
    },
    Upload {
        op: u64,
        local: PathBuf,
        remote: String,
        atomic: bool,
    },
    Mkdir {
        path: String,
    },
    Remove {
        path: String,
        recursive: bool,
    },
    Rename {
        from: String,
        to: String,
    },
    Close,
}

pub enum SftpEvent {
    Ready {
        tx: UnboundedSender<SftpCmd>,
        cancel: Arc<CancelFlag>,
    },
    Home {
        path: String,
    },
    Listed {
        req: u64,
        path: String,
        result: Result<Vec<Entry>, String>,
    },
    Progress {
        op: u64,
        done: u64,
        total: u64,
    },
    Done {
        op: u64,
        bytes: u64,
    },
    Failed {
        op: u64,
        message: String,
    },
    Cancelled {
        op: u64,
    },
    Notice {
        message: String,
        refresh: bool,
    },
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickKind {
    Upload,
    LocalDir,
}

// ---------------------------------------------------------------------------
// The background actor
// ---------------------------------------------------------------------------

/// Lazily open the SFTP subsystem on the first command. Returning `None` means
/// the server refused it; the command is answered with an error so the GUI does
/// not stay stuck in a loading state.
async fn ensure<'a>(
    client: &'a mut Option<SftpClient>,
    handle: &Arc<Handle<ClientHandler>>,
    emit: &Emit,
) -> Option<&'a SftpClient> {
    if client.is_none() {
        match SftpClient::open(handle).await {
            Ok(c) => *client = Some(c),
            Err(e) => {
                send(
                    emit,
                    SftpEvent::Notice {
                        message: format!("SFTP unavailable: {e}"),
                        refresh: false,
                    },
                );
                return None;
            }
        }
    }
    client.as_ref()
}

fn transfer_progress(emit: &Emit, op: u64) -> impl FnMut(u64, u64) + '_ {
    let mut last = Instant::now() - PROGRESS_INTERVAL;
    move |done, total| {
        if last.elapsed() >= PROGRESS_INTERVAL {
            last = Instant::now();
            send(emit, SftpEvent::Progress { op, done, total });
        }
    }
}

/// One command loop per SSH connection. `done` fires when the shell ends, so
/// the SFTP channel cannot outlive the connection that owns the `Handle`.
pub async fn run_sftp_actor(
    handle: Arc<Handle<ClientHandler>>,
    mut rx: UnboundedReceiver<SftpCmd>,
    mut done: oneshot::Receiver<()>,
    cancel: Arc<CancelFlag>,
    emit: Emit,
) {
    let mut client: Option<SftpClient> = None;
    loop {
        let cmd = tokio::select! {
            biased;
            _ = &mut done => break,
            maybe = rx.recv() => match maybe {
                Some(c) => c,
                None => break,
            },
        };
        match cmd {
            SftpCmd::Close => break,
            SftpCmd::Home => {
                let Some(c) = ensure(&mut client, &handle, &emit).await else {
                    continue;
                };
                match c.home().await {
                    Ok(path) => {
                        send(&emit, SftpEvent::Home { path: path.clone() });
                        let result = c.list(&path).await.map_err(|e| e.to_string());
                        send(
                            &emit,
                            SftpEvent::Listed {
                                req: FORCE_REQ,
                                path,
                                result,
                            },
                        );
                    }
                    Err(e) => send(
                        &emit,
                        SftpEvent::Notice {
                            message: format!("home: {e}"),
                            refresh: false,
                        },
                    ),
                }
            }
            SftpCmd::List { req, path } => {
                let Some(c) = ensure(&mut client, &handle, &emit).await else {
                    send(
                        &emit,
                        SftpEvent::Listed {
                            req,
                            path,
                            result: Err("SFTP subsystem unavailable".into()),
                        },
                    );
                    continue;
                };
                let result = c.list(&path).await.map_err(|e| e.to_string());
                send(&emit, SftpEvent::Listed { req, path, result });
            }
            SftpCmd::Mkdir { path } => {
                let Some(c) = ensure(&mut client, &handle, &emit).await else {
                    continue;
                };
                match c.mkdir_all(&path).await {
                    Ok(()) => send(
                        &emit,
                        SftpEvent::Notice {
                            message: format!("created {path}"),
                            refresh: true,
                        },
                    ),
                    Err(e) => send(
                        &emit,
                        SftpEvent::Notice {
                            message: e.to_string(),
                            refresh: false,
                        },
                    ),
                }
            }
            SftpCmd::Remove { path, recursive } => {
                let Some(c) = ensure(&mut client, &handle, &emit).await else {
                    continue;
                };
                match c.remove(&path, recursive).await {
                    Ok(()) => send(
                        &emit,
                        SftpEvent::Notice {
                            message: format!("removed {path}"),
                            refresh: true,
                        },
                    ),
                    Err(e) => send(
                        &emit,
                        SftpEvent::Notice {
                            message: e.to_string(),
                            refresh: false,
                        },
                    ),
                }
            }
            SftpCmd::Rename { from, to } => {
                let Some(c) = ensure(&mut client, &handle, &emit).await else {
                    continue;
                };
                match c.rename(&from, &to).await {
                    Ok(()) => send(
                        &emit,
                        SftpEvent::Notice {
                            message: format!("renamed to {to}"),
                            refresh: true,
                        },
                    ),
                    Err(e) => send(
                        &emit,
                        SftpEvent::Notice {
                            message: e.to_string(),
                            refresh: false,
                        },
                    ),
                }
            }
            SftpCmd::Download {
                op,
                remote,
                local,
                atomic,
            } => {
                // A queued transfer can be cancelled before the actor reaches
                // it; skip it without touching any other operation's state.
                if cancel.cancelled(op) {
                    send(&emit, SftpEvent::Cancelled { op });
                    cancel.clear(op);
                    continue;
                }
                let Some(c) = ensure(&mut client, &handle, &emit).await else {
                    send(
                        &emit,
                        SftpEvent::Failed {
                            op,
                            message: "SFTP subsystem unavailable".into(),
                        },
                    );
                    continue;
                };
                let mut progress = transfer_progress(&emit, op);
                let xfer = async {
                    if atomic {
                        c.get_atomic(&remote, &local, &mut progress).await
                    } else {
                        c.get(&remote, &local, false, &mut progress).await
                    }
                };
                let outcome = tokio::select! {
                    biased;
                    _ = cancel.wait_for(op) => Err("cancelled".to_string()),
                    r = xfer => r.map_err(|e| e.to_string()),
                };
                finish_transfer(&emit, &cancel, op, outcome);
            }
            SftpCmd::Upload {
                op,
                local,
                remote,
                atomic,
            } => {
                if cancel.cancelled(op) {
                    send(&emit, SftpEvent::Cancelled { op });
                    cancel.clear(op);
                    continue;
                }
                let Some(c) = ensure(&mut client, &handle, &emit).await else {
                    send(
                        &emit,
                        SftpEvent::Failed {
                            op,
                            message: "SFTP subsystem unavailable".into(),
                        },
                    );
                    continue;
                };
                let mut progress = transfer_progress(&emit, op);
                let xfer = async {
                    if atomic {
                        c.put_atomic(&local, &remote, &mut progress).await
                    } else {
                        c.put(&local, &remote, false, &mut progress).await
                    }
                };
                let outcome = tokio::select! {
                    biased;
                    _ = cancel.wait_for(op) => Err("cancelled".to_string()),
                    r = xfer => r.map_err(|e| e.to_string()),
                };
                let succeeded = outcome.is_ok();
                let was_cancelled = cancel.cancelled(op);
                finish_transfer(&emit, &cancel, op, outcome);
                if succeeded && !was_cancelled {
                    send(
                        &emit,
                        SftpEvent::Notice {
                            message: format!("uploaded {}", local.display()),
                            refresh: true,
                        },
                    );
                }
            }
        }
    }
    send(&emit, SftpEvent::Closed);
}

fn finish_transfer(emit: &Emit, cancel: &CancelFlag, op: u64, outcome: Result<u64, String>) {
    let was_cancelled = cancel.cancelled(op);
    match outcome {
        Ok(bytes) => {
            send(
                emit,
                SftpEvent::Progress {
                    op,
                    done: bytes,
                    total: bytes,
                },
            );
            send(emit, SftpEvent::Done { op, bytes });
        }
        Err(message) => {
            if was_cancelled {
                send(emit, SftpEvent::Cancelled { op });
            } else {
                send(emit, SftpEvent::Failed { op, message });
            }
        }
    }
    cancel.clear(op);
}

// ---------------------------------------------------------------------------
// GUI state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Terminal,
    Sftp,
}

#[derive(Clone)]
pub enum SftpDialog {
    Mkdir,
    Rename { from: String },
    Delete { path: String, is_dir: bool },
}

pub enum TransferState {
    Running,
    Done,
    Failed(String),
    Cancelled,
}

pub struct Transfer {
    pub id: u64,
    pub label: String,
    pub done: u64,
    pub total: u64,
    pub state: TransferState,
}

/// Everything the SFTP view owns. Stored in `Session`, so a redial can reset
/// it and stale events are filtered by the same `(tab, gen)` rule.
pub struct SftpPanel {
    pub tx: Option<UnboundedSender<SftpCmd>>,
    pub cancel: Option<Arc<CancelFlag>>,
    pub cwd: String,
    pub path_edit: String,
    pub entries: Vec<Entry>,
    pub selected: Option<usize>,
    pub pending_req: Option<u64>,
    pub loading: bool,
    pub error: Option<String>,
    pub message: Option<String>,
    pub local_dir: String,
    pub upload_path: String,
    pub dialog: Option<SftpDialog>,
    pub dialog_input: String,
    pub transfers: Vec<Transfer>,
    /// Whether the initial `home` request has been issued for this actor.
    /// Keeps plain terminal sessions from opening an unused SFTP channel.
    home_requested: bool,
    req: u64,
    op: u64,
}

impl Default for SftpPanel {
    fn default() -> Self {
        SftpPanel {
            tx: None,
            cancel: None,
            cwd: String::new(),
            path_edit: String::new(),
            entries: Vec::new(),
            selected: None,
            pending_req: None,
            loading: false,
            error: None,
            message: None,
            local_dir: default_local_dir(),
            upload_path: String::new(),
            dialog: None,
            dialog_input: String::new(),
            transfers: Vec::new(),
            home_requested: false,
            req: 0,
            op: 0,
        }
    }
}

fn default_local_dir() -> String {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|p| PathBuf::from(p).join("Downloads"))
        .filter(|p| p.is_dir())
        .or_else(|| std::env::current_dir().ok())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

impl SftpPanel {
    /// A new dial gets a new actor: drop the old channel, entries and progress.
    pub fn reset_connection(&mut self) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(SftpCmd::Close);
        }
        self.tx = None;
        self.cancel = None;
        self.entries.clear();
        self.selected = None;
        self.pending_req = None;
        self.loading = false;
        self.error = None;
        self.message = None;
        self.cwd.clear();
        self.path_edit.clear();
        self.transfers.clear();
        self.dialog = None;
        self.home_requested = false;
    }

    pub fn send(&self, cmd: SftpCmd) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(cmd);
        }
    }

    pub fn request_list(&mut self, path: String) {
        if path.is_empty() || self.tx.is_none() {
            return;
        }
        self.req = self.req.wrapping_add(1);
        if self.req == FORCE_REQ {
            self.req = 0;
        }
        let req = self.req;
        self.pending_req = Some(req);
        self.loading = true;
        self.error = None;
        self.send(SftpCmd::List { req, path });
    }

    pub fn next_op(&mut self) -> u64 {
        self.op = self.op.wrapping_add(1);
        self.op
    }

    pub fn add_transfer(&mut self, id: u64, label: String) {
        // Keep the panel small: drop finished entries beyond the last 12.
        if self.transfers.len() >= 16 {
            self.transfers
                .retain(|t| matches!(t.state, TransferState::Running));
            self.transfers.truncate(12);
        }
        self.transfers.push(Transfer {
            id,
            label,
            done: 0,
            total: 0,
            state: TransferState::Running,
        });
    }

    pub fn selected_entry(&self) -> Option<&Entry> {
        self.selected.and_then(|i| self.entries.get(i))
    }

    /// Apply one actor event. The caller has already checked `(tab, gen)`.
    pub fn apply(&mut self, ev: SftpEvent) {
        match ev {
            SftpEvent::Ready { tx, cancel } => {
                self.tx = Some(tx);
                self.cancel = Some(cancel);
                self.error = None;
                self.message = None;
                self.home_requested = false;
                // The subsystem is opened lazily when the SFTP view is first
                // shown: a pure terminal session never requests an extra
                // channel, and servers that disable SFTP are not disturbed.
            }
            SftpEvent::Home { path } => {
                self.home_requested = true;
                self.cwd = path.clone();
                self.path_edit = path;
                self.loading = true;
            }
            SftpEvent::Listed { req, path, result } => {
                if req != FORCE_REQ && self.pending_req != Some(req) {
                    return; // a late listing from a directory we left
                }
                self.pending_req = None;
                self.loading = false;
                self.cwd = path.clone();
                self.path_edit = path;
                self.selected = None;
                match result {
                    Ok(entries) => {
                        self.entries = entries;
                        self.error = None;
                    }
                    Err(e) => {
                        self.entries.clear();
                        self.error = Some(e);
                    }
                }
            }
            SftpEvent::Progress { op, done, total } => {
                if let Some(t) = self.transfers.iter_mut().find(|t| t.id == op) {
                    t.done = done;
                    t.total = total;
                }
            }
            SftpEvent::Done { op, bytes } => {
                if let Some(t) = self.transfers.iter_mut().find(|t| t.id == op) {
                    t.done = bytes;
                    t.total = t.total.max(bytes);
                    t.state = TransferState::Done;
                }
            }
            SftpEvent::Failed { op, message } => {
                if let Some(t) = self.transfers.iter_mut().find(|t| t.id == op) {
                    t.state = TransferState::Failed(message);
                }
            }
            SftpEvent::Cancelled { op } => {
                if let Some(t) = self.transfers.iter_mut().find(|t| t.id == op) {
                    t.state = TransferState::Cancelled;
                }
            }
            SftpEvent::Notice { message, refresh } => {
                self.message = Some(message);
                self.error = None;
                if refresh {
                    let path = self.cwd.clone();
                    self.request_list(path);
                }
            }
            SftpEvent::Closed => {
                self.reset_connection();
                self.message = Some("SFTP channel closed".into());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------------

/// Intents produced while drawing; `App` turns them into commands so the draw
/// code never touches the network or the tokio runtime.
pub enum SftpAction {
    List(String),
    Home,
    Up,
    Refresh,
    Download { remote: String, local: PathBuf },
    Upload { local: PathBuf, remote: String },
    Mkdir(String),
    Rename { from: String, to: String },
    Remove { path: String, recursive: bool },
    Cancel(u64),
    Pick(PickKind),
}

pub fn draw_sftp(ui: &mut egui::Ui, panel: &mut SftpPanel) -> Vec<SftpAction> {
    let mut actions = Vec::new();
    let ready = panel.tx.is_some();
    // First time the view is shown, ask the actor for the login directory.
    // `home_requested` is set here (not by the event) so a repaint cannot
    // issue the request twice before the answer arrives.
    if ready && !panel.home_requested {
        panel.home_requested = true;
        panel.loading = true;
        actions.push(SftpAction::Home);
    }

    ui.horizontal(|ui| {
        ui.label("Remote path:");
        let resp = ui.add(
            egui::TextEdit::singleline(&mut panel.path_edit)
                .hint_text("/home/user")
                .desired_width(260.0),
        );
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.add_enabled(ready, egui::Button::new("Go")).clicked() || enter {
            actions.push(SftpAction::List(panel.path_edit.trim().to_string()));
        }
        if ui.add_enabled(ready, egui::Button::new("Up")).clicked() {
            actions.push(SftpAction::Up);
        }
        if ui.add_enabled(ready, egui::Button::new("Home")).clicked() {
            actions.push(SftpAction::Home);
        }
        if ui
            .add_enabled(ready, egui::Button::new("Refresh"))
            .clicked()
        {
            actions.push(SftpAction::Refresh);
        }
        if panel.loading {
            ui.spinner();
            ui.label("loading…");
        }
    });

    if let Some(e) = &panel.error {
        ui.label(egui::RichText::new(e).color(egui::Color32::from_rgb(235, 130, 120)));
    } else if let Some(m) = &panel.message {
        ui.label(egui::RichText::new(m).weak());
    }
    if !ready {
        ui.label(egui::RichText::new("SFTP is not available for this connection yet.").weak());
    }
    ui.separator();

    egui::ScrollArea::vertical()
        .max_height(260.0)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("sftp-entries")
                .num_columns(4)
                .striped(true)
                .spacing([12.0, 2.0])
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("Name").strong());
                    ui.label(egui::RichText::new("Size").strong());
                    ui.label(egui::RichText::new("Mode").strong());
                    ui.label(egui::RichText::new("Type").strong());
                    ui.end_row();
                    for (i, e) in panel.entries.iter().enumerate() {
                        let icon = if e.is_dir {
                            "[dir]"
                        } else if e.is_symlink {
                            "[lnk]"
                        } else {
                            "[file]"
                        };
                        let r = ui.selectable_label(
                            panel.selected == Some(i),
                            format!("{icon} {}", e.name),
                        );
                        if r.clicked() {
                            panel.selected = Some(i);
                        }
                        if r.double_clicked() && e.is_dir {
                            actions.push(SftpAction::List(join_remote(&panel.cwd, &e.name)));
                        }
                        ui.label(if e.is_dir {
                            String::new()
                        } else {
                            human_size(e.size)
                        });
                        ui.label(e.mode_string());
                        ui.label(if e.is_dir {
                            "directory"
                        } else if e.is_symlink {
                            "symlink"
                        } else {
                            "file"
                        });
                        ui.end_row();
                    }
                });
        });

    ui.separator();
    let selected = panel.selected_entry().cloned();
    ui.horizontal(|ui| {
        let can_download = ready && selected.as_ref().is_some_and(|e| !e.is_dir);
        if ui
            .add_enabled(can_download, egui::Button::new("Download"))
            .clicked()
        {
            if let Some(e) = &selected {
                if let Some(name) = safe_name(&e.name) {
                    actions.push(SftpAction::Download {
                        remote: join_remote(&panel.cwd, &e.name),
                        local: PathBuf::from(&panel.local_dir).join(name),
                    });
                }
            }
        }
        if ui
            .add_enabled(ready, egui::Button::new("New folder"))
            .clicked()
        {
            panel.dialog = Some(SftpDialog::Mkdir);
            panel.dialog_input.clear();
        }
        if ui
            .add_enabled(ready && selected.is_some(), egui::Button::new("Rename"))
            .clicked()
        {
            if let Some(e) = &selected {
                panel.dialog_input = e.name.clone();
                panel.dialog = Some(SftpDialog::Rename {
                    from: e.name.clone(),
                });
            }
        }
        if ui
            .add_enabled(ready && selected.is_some(), egui::Button::new("Delete"))
            .clicked()
        {
            if let Some(e) = &selected {
                panel.dialog = Some(SftpDialog::Delete {
                    path: e.name.clone(),
                    is_dir: e.is_dir,
                });
            }
        }
    });

    if let Some(d) = panel.dialog.clone() {
        ui.horizontal(|ui| {
            match &d {
                SftpDialog::Mkdir => {
                    ui.label("New folder:");
                    ui.add(
                        egui::TextEdit::singleline(&mut panel.dialog_input).desired_width(180.0),
                    );
                    if ui.button("Create").clicked() {
                        let name = panel.dialog_input.trim().to_string();
                        if !name.is_empty() {
                            actions.push(SftpAction::Mkdir(name));
                        }
                        panel.dialog = None;
                    }
                }
                SftpDialog::Rename { from } => {
                    ui.label("Rename to:");
                    ui.add(
                        egui::TextEdit::singleline(&mut panel.dialog_input).desired_width(180.0),
                    );
                    if ui.button("Rename").clicked() {
                        let to = panel.dialog_input.trim().to_string();
                        if !to.is_empty() {
                            actions.push(SftpAction::Rename {
                                from: from.clone(),
                                to,
                            });
                        }
                        panel.dialog = None;
                    }
                }
                SftpDialog::Delete { path, is_dir } => {
                    let suffix = if *is_dir { " (recursively)" } else { "" };
                    ui.label(format!("Delete '{path}'{suffix}?"));
                    if ui.button("Delete").clicked() {
                        actions.push(SftpAction::Remove {
                            path: path.clone(),
                            recursive: *is_dir,
                        });
                        panel.dialog = None;
                    }
                }
            }
            if ui.button("Cancel").clicked() {
                panel.dialog = None;
            }
        });
    }

    ui.separator();
    ui.horizontal(|ui| {
        ui.label("Local folder:");
        ui.add(egui::TextEdit::singleline(&mut panel.local_dir).desired_width(240.0));
        if ui.button("Browse…").clicked() {
            actions.push(SftpAction::Pick(PickKind::LocalDir));
        }
    });
    ui.horizontal(|ui| {
        ui.label("Upload file:");
        ui.add(egui::TextEdit::singleline(&mut panel.upload_path).desired_width(240.0));
        if ui.button("Browse…").clicked() {
            actions.push(SftpAction::Pick(PickKind::Upload));
        }
        let can_upload = ready && !panel.upload_path.trim().is_empty();
        if ui
            .add_enabled(can_upload, egui::Button::new("Upload"))
            .clicked()
        {
            let local = PathBuf::from(panel.upload_path.trim());
            if let Some(name) = local
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(safe_name)
            {
                actions.push(SftpAction::Upload {
                    local: local.clone(),
                    remote: join_remote(&panel.cwd, name),
                });
            }
        }
    });

    if !panel.transfers.is_empty() {
        ui.separator();
        ui.label(egui::RichText::new("Transfers").strong());
        egui::ScrollArea::vertical()
            .max_height(120.0)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for t in &panel.transfers {
                    ui.horizontal(|ui| {
                        let frac = if t.total > 0 {
                            (t.done as f32 / t.total as f32).min(1.0)
                        } else {
                            0.0
                        };
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .desired_width(160.0)
                                .show_percentage(),
                        );
                        ui.label(&t.label);
                        match &t.state {
                            TransferState::Running => {
                                if ui.button("Cancel").clicked() {
                                    actions.push(SftpAction::Cancel(t.id));
                                }
                            }
                            TransferState::Done => {
                                ui.label(egui::RichText::new("done").weak());
                            }
                            TransferState::Cancelled => {
                                ui.label(egui::RichText::new("cancelled").weak());
                            }
                            TransferState::Failed(m) => {
                                ui.label(
                                    egui::RichText::new(m)
                                        .color(egui::Color32::from_rgb(235, 130, 120)),
                                );
                            }
                        }
                    });
                }
            });
    }

    actions
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/// Join a POSIX remote path. Names are validated by `safe_name` before use.
pub fn join_remote(cwd: &str, name: &str) -> String {
    let base = cwd.trim_end_matches('/');
    if base.is_empty() {
        format!("/{name}")
    } else {
        format!("{base}/{name}")
    }
}

pub fn parent_remote(cwd: &str) -> String {
    let t = cwd.trim_end_matches('/');
    match t.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => t[..i].to_string(),
    }
}

pub fn human_size(n: u64) -> String {
    const K: f64 = 1024.0;
    let b = n as f64;
    if b < K {
        format!("{n} B")
    } else if b < K * K {
        format!("{:.1} KiB", b / K)
    } else if b < K * K * K {
        format!("{:.1} MiB", b / (K * K))
    } else {
        format!("{:.2} GiB", b / (K * K * K))
    }
}

/// Reject names that could escape the current directory or inject control
/// characters into a path. The listing comes from a remote server, so it is
/// untrusted input.
pub fn safe_name(name: &str) -> Option<&str> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(char::is_control)
    {
        None
    } else {
        Some(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_and_climbs_remote_paths() {
        assert_eq!(join_remote("/home/u", "f.txt"), "/home/u/f.txt");
        assert_eq!(join_remote("/home/u/", "f.txt"), "/home/u/f.txt");
        assert_eq!(join_remote("/", "f.txt"), "/f.txt");
        assert_eq!(join_remote("", "f.txt"), "/f.txt");
        assert_eq!(parent_remote("/home/u/docs"), "/home/u");
        assert_eq!(parent_remote("/home"), "/");
        assert_eq!(parent_remote("/"), "/");
        assert_eq!(parent_remote("relative"), "/");
    }

    #[test]
    fn human_size_units() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(1024 * 1024), "1.0 MiB");
        assert_eq!(human_size(3 * 1024 * 1024 * 1024), "3.00 GiB");
    }

    #[test]
    fn rejects_unsafe_names() {
        assert_eq!(safe_name("a.txt"), Some("a.txt"));
        assert_eq!(safe_name(".."), None);
        assert_eq!(safe_name("../etc/passwd"), None);
        assert_eq!(safe_name("dir\\file"), None);
        assert_eq!(safe_name("a\u{1b}[31m"), None);
        assert_eq!(safe_name(""), None);
    }

    #[test]
    fn panel_ignores_stale_listings() {
        let mut p = SftpPanel {
            req: 7,
            pending_req: Some(7),
            ..Default::default()
        };
        p.apply(SftpEvent::Listed {
            req: 6,
            path: "/old".into(),
            result: Ok(vec![]),
        });
        assert_eq!(p.pending_req, Some(7));
        assert!(p.entries.is_empty());
        assert_eq!(p.cwd, "");
        p.apply(SftpEvent::Listed {
            req: FORCE_REQ,
            path: "/home".into(),
            result: Ok(vec![]),
        });
        assert_eq!(p.cwd, "/home");
        assert!(p.pending_req.is_none());
    }

    #[test]
    fn reset_connection_drops_state() {
        let mut p = SftpPanel {
            cwd: "/tmp".into(),
            ..Default::default()
        };
        p.add_transfer(1, "x".into());
        p.reset_connection();
        assert!(p.tx.is_none());
        assert!(p.cancel.is_none());
        assert!(p.transfers.is_empty());
        // The path is cleared so the next actor re-issues `home` instead of
        // showing an empty panel with a stale directory label.
        assert!(p.cwd.is_empty());
        assert!(!p.home_requested);
    }

    #[test]
    fn cancel_is_scoped_to_one_operation() {
        let f = CancelFlag::default();
        f.cancel(2);
        assert!(!f.cancelled(1));
        assert!(f.cancelled(2));
        f.clear(2);
        assert!(!f.cancelled(2));
        f.cancel(1);
        assert!(f.cancelled(1));
        f.clear(2); // clearing a different op must not erase op 1
        assert!(f.cancelled(1));
    }

    #[test]
    fn wait_for_ignores_cancels_for_other_operations() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let flag = Arc::new(CancelFlag::default());
        let waiter_flag = Arc::clone(&flag);
        rt.block_on(async move {
            let mut handle = tokio::spawn(async move { waiter_flag.wait_for(1).await });
            tokio::task::yield_now().await;
            flag.cancel(2);
            // op 1 must still be waiting: cancelling a queued transfer cannot
            // interrupt the one actually running.
            assert!(tokio::time::timeout(Duration::from_millis(20), &mut handle)
                .await
                .is_err());
            flag.cancel(1);
            assert!(tokio::time::timeout(Duration::from_millis(500), handle)
                .await
                .unwrap()
                .is_ok());
        });
    }

    #[test]
    fn ready_does_not_open_subsystem_until_view_is_shown() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut p = SftpPanel::default();
        p.apply(SftpEvent::Ready {
            tx,
            cancel: Arc::new(CancelFlag::default()),
        });
        // `Ready` only attaches the actor; it must not queue a Home command.
        assert!(rx.try_recv().is_err());
        assert!(!p.home_requested);
        p.request_list("/tmp".into());
        match rx.try_recv().unwrap() {
            SftpCmd::List { .. } => {}
            other => panic!("unexpected command: {other:?}"),
        }
    }
}

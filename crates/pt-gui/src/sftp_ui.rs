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
use std::path::{Path, PathBuf};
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
// Batch upload planning
// ---------------------------------------------------------------------------

/// One local file and the POSIX path it will occupy below the drop directory.
#[derive(Clone, Debug)]
pub struct UploadFile {
    pub local: PathBuf,
    pub relative: String,
}

/// What an upload does when the remote target already exists.
///
/// `Overwrite` is the default because it matches `scp`/`rsync` and the atomic
/// writer never damages the old file: bytes land in a sibling partial and only
/// a fully synced partial is renamed over the target. `Skip` costs one `stat`
/// per file and leaves existing files untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictPolicy {
    #[default]
    Overwrite,
    Skip,
}

impl ConflictPolicy {
    pub fn label(self) -> &'static str {
        match self {
            ConflictPolicy::Overwrite => "replace",
            ConflictPolicy::Skip => "skip",
        }
    }
}

/// Everything needed to re-run a failed transfer without the original drop.
#[derive(Clone, Debug)]
pub enum RetryJob {
    Upload {
        remote_dir: String,
        dirs: Vec<String>,
        files: Vec<UploadFile>,
    },
    Download {
        remote: String,
        local: PathBuf,
    },
}

impl RetryJob {
    /// Wording for the transfer row so a retry is distinguishable from the
    /// first attempt.
    pub fn label(&self) -> String {
        match self {
            RetryJob::Upload { files, .. } => {
                format!("retry {} file(s)", files.len().max(1))
            }
            RetryJob::Download { remote, .. } => format!("retry get {remote}"),
        }
    }
}

/// The result of walking the dropped roots before any network work starts.
/// Directories are stored in pre-order so `mkdir_all` can create parents
/// before children; files are uploaded afterwards.
#[derive(Default)]
struct UploadPlan {
    dirs: Vec<String>,
    files: Vec<UploadFile>,
    bytes: u64,
    skipped: Vec<String>,
}

/// Walk dropped paths without following symlinks. A directory is represented
/// by its relative path (never an absolute local path), so the remote tree
/// preserves the dropped folder structure.
fn plan_uploads(roots: &[PathBuf]) -> UploadPlan {
    let mut plan = UploadPlan::default();
    for root in roots {
        let Some(name) = root
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(safe_name)
        else {
            plan.skipped
                .push(format!("{}: invalid name", root.display()));
            continue;
        };
        let meta = match std::fs::symlink_metadata(root) {
            Ok(m) => m,
            Err(e) => {
                plan.skipped.push(format!("{}: {e}", root.display()));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            plan.skipped.push(format!("{}: symlink", root.display()));
        } else if meta.is_dir() {
            plan.dirs.push(name.to_string());
            walk_local_dir(root, name, &mut plan);
        } else if meta.is_file() {
            plan.files.push(UploadFile {
                local: root.clone(),
                relative: name.to_string(),
            });
            plan.bytes += meta.len();
        } else {
            plan.skipped
                .push(format!("{}: not a regular file", root.display()));
        }
    }
    plan
}

fn walk_local_dir(dir: &Path, prefix: &str, plan: &mut UploadPlan) {
    let mut entries: Vec<_> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(Result::ok).collect(),
        Err(e) => {
            plan.skipped.push(format!("{}: {e}", dir.display()));
            return;
        }
    };
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let Some(name) = entry
            .file_name()
            .to_str()
            .and_then(safe_name)
            .map(str::to_owned)
        else {
            plan.skipped
                .push(format!("{}: invalid name", path.display()));
            continue;
        };
        let relative = format!("{prefix}/{name}");
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                plan.skipped.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            // Following directory symlinks can loop forever; upload a link as
            // a file is not meaningful either, so report it and move on.
            plan.skipped.push(format!("{}: symlink", path.display()));
        } else if meta.is_dir() {
            plan.dirs.push(relative.clone());
            walk_local_dir(&path, &relative, plan);
        } else if meta.is_file() {
            plan.files.push(UploadFile {
                local: path,
                relative,
            });
            plan.bytes += meta.len();
        } else {
            plan.skipped
                .push(format!("{}: not a regular file", path.display()));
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
    /// Stream a remote file to a drag-out `IStream` instead of a local file.
    StreamFile {
        remote: String,
        tx: tokio::sync::mpsc::Sender<pt_core::sftp::StreamMsg>,
        cancel: Arc<std::sync::atomic::AtomicBool>,
    },
    Upload {
        op: u64,
        local: PathBuf,
        remote: String,
        atomic: bool,
        conflict: ConflictPolicy,
    },
    /// Upload several dropped files and folders below `remote_dir`.
    UploadBatch {
        op: u64,
        roots: Vec<PathBuf>,
        remote_dir: String,
        conflict: ConflictPolicy,
    },
    /// Upload an explicit plan: used to retry only the items that failed, so
    /// a retry never re-sends files that already made it across.
    UploadItems {
        op: u64,
        remote_dir: String,
        dirs: Vec<String>,
        files: Vec<UploadFile>,
        conflict: ConflictPolicy,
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
    /// The destination already existed and the policy said to leave it alone.
    Skipped {
        op: u64,
    },
    /// A batch has been walked; totals are known before any upload starts.
    BatchPlan {
        op: u64,
        files: u64,
        dirs: u64,
        bytes: u64,
    },
    /// The item currently being uploaded, for the queue detail line.
    BatchItem {
        op: u64,
        index: u64,
        total: u64,
        label: String,
    },
    BatchFinished {
        op: u64,
        uploaded: u64,
        failed: Vec<String>,
        /// Items that failed, kept so the GUI can offer a retry that re-sends
        /// only what is missing.
        failed_files: Vec<UploadFile>,
        failed_dirs: Vec<String>,
        skipped: Vec<String>,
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

/// Aggregate progress for a batch: `put_atomic` reports bytes of the current
/// file, while the queue shows completed bytes across the whole drop.
fn batch_progress(emit: &Emit, op: u64, base: u64, total: u64) -> impl FnMut(u64, u64) + '_ {
    let mut last = Instant::now() - PROGRESS_INTERVAL;
    move |done, _file_total| {
        if last.elapsed() >= PROGRESS_INTERVAL {
            last = Instant::now();
            send(
                emit,
                SftpEvent::Progress {
                    op,
                    done: base + done,
                    total,
                },
            );
        }
    }
}

/// Result of one batch (or retry) pass. Split so the GUI can rebuild the exact
/// retry set while the message list stays human readable.
struct UploadOutcome {
    uploaded: u64,
    failed: Vec<String>,
    failed_files: Vec<UploadFile>,
    failed_dirs: Vec<String>,
    skipped: Vec<String>,
    cancelled: bool,
}

impl UploadOutcome {
    fn new(skipped: Vec<String>) -> Self {
        UploadOutcome {
            uploaded: 0,
            failed: Vec::new(),
            failed_files: Vec::new(),
            failed_dirs: Vec::new(),
            skipped,
            cancelled: false,
        }
    }
}

/// Run one plan: create the directories, then push every file.
///
/// A failing item never aborts the rest of the batch, but anything that does
/// fail is remembered so a retry can target it. Progress is measured in
/// settled bytes, which includes skipped files, so the bar still reaches 100%.
#[allow(clippy::too_many_arguments)]
async fn upload_plan(
    c: &SftpClient,
    cancel: &CancelFlag,
    emit: &Emit,
    op: u64,
    remote_dir: &str,
    dirs: &[String],
    files: &[UploadFile],
    total_bytes: u64,
    conflict: ConflictPolicy,
    skipped: Vec<String>,
) -> UploadOutcome {
    let mut out = UploadOutcome::new(skipped);
    let mut settled = 0u64;
    for dir in dirs {
        if cancel.cancelled(op) {
            out.cancelled = true;
            return out;
        }
        let remote = join_remote(remote_dir, dir);
        if let Err(e) = c.mkdir_all(&remote).await {
            out.failed.push(format!("{dir}: {e}"));
            out.failed_dirs.push(dir.clone());
        }
    }
    let total_files = files.len() as u64;
    for (i, file) in files.iter().enumerate() {
        if cancel.cancelled(op) {
            out.cancelled = true;
            return out;
        }
        send(
            emit,
            SftpEvent::BatchItem {
                op,
                index: i as u64 + 1,
                total: total_files,
                label: file.relative.clone(),
            },
        );
        let remote = join_remote(remote_dir, &file.relative);
        if conflict == ConflictPolicy::Skip && c.exists(&remote).await {
            out.skipped.push(format!("{}: exists", file.relative));
            settled += std::fs::metadata(&file.local).map(|m| m.len()).unwrap_or(0);
            send(
                emit,
                SftpEvent::Progress {
                    op,
                    done: settled,
                    total: total_bytes,
                },
            );
            continue;
        }
        let mut progress = batch_progress(emit, op, settled, total_bytes);
        let xfer = c.put_atomic(&file.local, &remote, &mut progress);
        let outcome = tokio::select! {
            biased;
            _ = cancel.wait_for(op) => Err("cancelled".to_string()),
            r = xfer => r.map_err(|e| e.to_string()),
        };
        match outcome {
            Ok(bytes) => {
                out.uploaded += bytes;
                settled += bytes;
            }
            Err(message) => {
                if cancel.cancelled(op) {
                    out.cancelled = true;
                    return out;
                }
                out.failed.push(format!("{}: {message}", file.relative));
                out.failed_files.push(file.clone());
            }
        }
    }
    out
}

fn finish_batch(emit: &Emit, cancel: &CancelFlag, op: u64, out: UploadOutcome) {
    if out.cancelled {
        send(emit, SftpEvent::Cancelled { op });
        cancel.clear(op);
        return;
    }
    send(
        emit,
        SftpEvent::BatchFinished {
            op,
            uploaded: out.uploaded,
            failed: out.failed,
            failed_files: out.failed_files,
            failed_dirs: out.failed_dirs,
            skipped: out.skipped,
        },
    );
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
            SftpCmd::StreamFile {
                remote,
                tx,
                cancel: stream_cancel,
            } => {
                // No transfer row and no events: the drag thread owns this
                // one. Errors go back through the stream so Explorer reports
                // the copy as failed instead of hanging.
                let Some(c) = ensure(&mut client, &handle, &emit).await else {
                    let _ = tx
                        .send(pt_core::sftp::StreamMsg::Error(
                            "SFTP subsystem unavailable".into(),
                        ))
                        .await;
                    continue;
                };
                if let Err(e) = c.get_stream(&remote, &tx, &stream_cancel).await {
                    let _ = tx
                        .send(pt_core::sftp::StreamMsg::Error(e.to_string()))
                        .await;
                }
            }
            SftpCmd::Upload {
                op,
                local,
                remote,
                atomic,
                conflict,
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
                if conflict == ConflictPolicy::Skip && c.exists(&remote).await {
                    send(&emit, SftpEvent::Skipped { op });
                    continue;
                }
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
            SftpCmd::UploadBatch {
                op,
                roots,
                remote_dir,
                conflict,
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
                // Walking a large tree must not stall the actor's runtime
                // thread. Send the roots to a blocking worker and keep the
                // network client here for the upload phase.
                let plan = match tokio::task::spawn_blocking(move || plan_uploads(&roots)).await {
                    Ok(p) => p,
                    Err(e) => {
                        send(
                            &emit,
                            SftpEvent::Failed {
                                op,
                                message: format!("scan failed: {e}"),
                            },
                        );
                        continue;
                    }
                };
                send(
                    &emit,
                    SftpEvent::BatchPlan {
                        op,
                        files: plan.files.len() as u64,
                        dirs: plan.dirs.len() as u64,
                        bytes: plan.bytes,
                    },
                );
                let out = upload_plan(
                    c,
                    &cancel,
                    &emit,
                    op,
                    &remote_dir,
                    &plan.dirs,
                    &plan.files,
                    plan.bytes,
                    conflict,
                    plan.skipped,
                )
                .await;
                finish_batch(&emit, &cancel, op, out);
            }
            SftpCmd::UploadItems {
                op,
                remote_dir,
                dirs,
                files,
                conflict,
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
                let bytes = files
                    .iter()
                    .map(|f| std::fs::metadata(&f.local).map(|m| m.len()).unwrap_or(0))
                    .sum();
                send(
                    &emit,
                    SftpEvent::BatchPlan {
                        op,
                        files: files.len() as u64,
                        dirs: dirs.len() as u64,
                        bytes,
                    },
                );
                let out = upload_plan(
                    c,
                    &cancel,
                    &emit,
                    op,
                    &remote_dir,
                    &dirs,
                    &files,
                    bytes,
                    conflict,
                    Vec::new(),
                )
                .await;
                finish_batch(&emit, &cancel, op, out);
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
    /// Destination existed and the conflict policy said to leave it alone.
    Skipped,
}

pub struct Transfer {
    pub id: u64,
    pub label: String,
    /// Current item for a batch upload; empty for single transfers.
    pub detail: Option<String>,
    pub done: u64,
    pub total: u64,
    pub state: TransferState,
    /// Set for transfers that can be re-issued after a failure.
    pub retry: Option<RetryJob>,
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
    /// What an upload does when the remote file exists. Kept on the panel so
    /// the choice survives consecutive drops.
    pub conflict: ConflictPolicy,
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
            conflict: ConflictPolicy::default(),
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

    pub fn add_transfer(&mut self, id: u64, label: String) -> &mut Transfer {
        // Keep the panel small: drop finished entries beyond the last 12.
        if self.transfers.len() >= 16 {
            self.transfers
                .retain(|t| matches!(t.state, TransferState::Running));
            self.transfers.truncate(12);
        }
        self.transfers.push(Transfer {
            id,
            label,
            detail: None,
            done: 0,
            total: 0,
            state: TransferState::Running,
            retry: None,
        });
        self.transfers.last_mut().expect("just pushed")
    }

    /// Remember how to re-issue a transfer, so a failure shows Retry.
    pub fn set_retry(&mut self, id: u64, job: RetryJob) {
        if let Some(t) = self.transfers.iter_mut().find(|t| t.id == id) {
            t.retry = Some(job);
        }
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
            SftpEvent::Skipped { op } => {
                if let Some(t) = self.transfers.iter_mut().find(|t| t.id == op) {
                    t.state = TransferState::Skipped;
                }
            }
            SftpEvent::BatchPlan {
                op,
                files,
                dirs,
                bytes,
            } => {
                if let Some(t) = self.transfers.iter_mut().find(|t| t.id == op) {
                    t.total = bytes;
                    t.label = format!("upload {files} file(s), {dirs} folder(s)");
                    t.detail = Some("scanning complete".into());
                }
            }
            SftpEvent::BatchItem {
                op,
                index,
                total,
                label,
            } => {
                if let Some(t) = self.transfers.iter_mut().find(|t| t.id == op) {
                    t.detail = Some(format!("{index}/{total}  {label}"));
                }
            }
            SftpEvent::BatchFinished {
                op,
                uploaded,
                failed,
                failed_files,
                failed_dirs,
                skipped,
            } => {
                // The drop directory is remembered when the batch starts, so
                // navigating away during the upload cannot misdirect a retry.
                let remote_dir = self
                    .transfers
                    .iter()
                    .find(|t| t.id == op)
                    .and_then(|t| match &t.retry {
                        Some(RetryJob::Upload { remote_dir, .. }) => Some(remote_dir.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| self.cwd.clone());
                if let Some(t) = self.transfers.iter_mut().find(|t| t.id == op) {
                    t.done = uploaded;
                    t.detail = None;
                    if failed.is_empty() {
                        t.state = TransferState::Done;
                    } else {
                        t.state = TransferState::Failed(format!("{} item(s) failed", failed.len()));
                        // Only the missing items are kept: a retry must not
                        // re-send what already landed.
                        t.retry = Some(RetryJob::Upload {
                            remote_dir: remote_dir.clone(),
                            dirs: failed_dirs,
                            files: failed_files,
                        });
                    }
                }
                let mut note = if failed.is_empty() {
                    "upload finished".to_string()
                } else {
                    format!(
                        "upload finished with {} failure(s): {}",
                        failed.len(),
                        failed
                            .iter()
                            .take(2)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join("; ")
                    )
                };
                if !skipped.is_empty() {
                    note.push_str(&format!("; {} skipped", skipped.len()));
                    if let Some(first) = skipped.first() {
                        note.push_str(&format!(" ({first})"));
                    }
                }
                self.message = Some(note);
                self.error = None;
                let path = self.cwd.clone();
                self.request_list(path);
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
    Download {
        remote: String,
        local: PathBuf,
    },
    Upload {
        local: PathBuf,
        remote: String,
    },
    UploadBatch {
        roots: Vec<PathBuf>,
        remote_dir: String,
    },
    /// The user started dragging a remote file out of the window.
    DragOut {
        remote: String,
        name: String,
        size: u64,
        mtime: Option<u32>,
    },
    /// The file is staged locally and the shell drag may take over.
    /// Re-issue a failed transfer with only the items that did not arrive.
    Retry(u64),
    Mkdir(String),
    Rename {
        from: String,
        to: String,
    },
    Remove {
        path: String,
        recursive: bool,
    },
    Cancel(u64),
    Pick(PickKind),
}

pub fn draw_sftp(ui: &mut egui::Ui, panel: &mut SftpPanel, hwnd: Option<isize>) -> Vec<SftpAction> {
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
    ui.label(
        egui::RichText::new(
            "Tip: drag files or folders from Explorer into this panel to upload; drag a file name out to copy it to Explorer.",
        )
        .weak(),
    );
    ui.horizontal(|ui| {
        ui.label("If the remote file exists:");
        egui::ComboBox::from_id_salt("sftp-conflict")
            .selected_text(panel.conflict.label())
            .width(90.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut panel.conflict, ConflictPolicy::Overwrite, "replace");
                ui.selectable_value(&mut panel.conflict, ConflictPolicy::Skip, "skip");
            });
    });

    if let Some(e) = &panel.error {
        ui.label(egui::RichText::new(e).color(egui::Color32::from_rgb(235, 130, 120)));
    } else if let Some(m) = &panel.message {
        ui.label(egui::RichText::new(m).weak());
    }
    if !ready {
        ui.label(egui::RichText::new("SFTP is not available for this connection yet.").weak());
    }
    // Live progress belongs next to the status line, not in a box that keeps
    // its height after the transfer finished. Only running rows show here;
    // history moved into the "Transfers" button next to the action row.
    if let Some(t) = panel
        .transfers
        .iter()
        .find(|t| matches!(t.state, TransferState::Running))
    {
        let running = panel
            .transfers
            .iter()
            .filter(|t| matches!(t.state, TransferState::Running))
            .count();
        let frac = transfer_fraction(t);
        ui.horizontal(|ui| {
            let mut bar = egui::ProgressBar::new(frac)
                .desired_width(240.0)
                .text(format!("{} {:.0}%", t.label, frac * 100.0));
            if t.total == 0 {
                bar = bar.animate(true);
            }
            ui.add(bar);
            if let Some(d) = &t.detail {
                ui.label(egui::RichText::new(d).weak());
            }
            if running > 1 {
                ui.label(egui::RichText::new(format!("+{} more", running - 1)).weak());
            }
        });
    }
    ui.separator();

    // The file list is the only part that should grow with the window. The
    // rows below it (action buttons, local/upload pickers, the optional rename
    // dialog) are a fixed height, so reserve that instead of pinning the list
    // to 260 px — which left dead space on a tall window and squeezed the list
    // to eight rows on a short one while a permanent transfers box kept its
    // 120 px.
    let list_h = list_height(ui.available_height(), panel.dialog.is_some());

    egui::ScrollArea::vertical()
        .max_height(list_h)
        .auto_shrink([false, false])
        // Drag-to-scroll would swallow the press-and-move that starts a
        // drag-out from a file row.
        .scroll_source(egui::scroll_area::ScrollSource {
            drag: false,
            ..Default::default()
        })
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

                    // Synthetic ".." row. SFTP servers (OpenSSH included) do
                    // not return "." / ".." entries, but WinSCP/FileZilla and
                    // every file manager offer one; same action as the Up
                    // button. Not selectable and not draggable: it is a
                    // navigation shortcut, not a real remote entry.
                    if panel.cwd != "/" && !panel.cwd.is_empty() {
                        let r = ui.add(
                            egui::Button::selectable(false, "[dir] ..").sense(egui::Sense::click()),
                        );
                        if r.double_clicked() {
                            actions.push(SftpAction::Up);
                        }
                        ui.label("");
                        ui.label("");
                        ui.label("directory");
                        ui.end_row();
                    }

                    for (i, e) in panel.entries.iter().enumerate() {
                        // Some non-standard servers do emit dot entries; the
                        // synthetic row above already covers "..", and a "."
                        // row would only join to a no-op path.
                        if e.name == "." || e.name == ".." {
                            continue;
                        }
                        let icon = if e.is_dir {
                            "[dir]"
                        } else if e.is_symlink {
                            "[lnk]"
                        } else {
                            "[file]"
                        };
                        // Drag sense on the name cell: a press-and-move on a
                        // file stages it locally and hands it to the shell.
                        let r = ui.add(
                            egui::Button::selectable(
                                panel.selected == Some(i),
                                format!("{icon} {}", e.name),
                            )
                            .sense(egui::Sense::click_and_drag()),
                        );
                        if r.clicked() {
                            panel.selected = Some(i);
                        }
                        if r.double_clicked() && e.is_dir {
                            actions.push(SftpAction::List(join_remote(&panel.cwd, &e.name)));
                        }
                        if r.drag_started() && !e.is_dir {
                            pt_dragout::log(format!(
                                "egui drag_started on {:?} (size {:?})",
                                e.name, e.size
                            ));
                            if let Some(name) = safe_name(&e.name) {
                                actions.push(SftpAction::DragOut {
                                    remote: join_remote(&panel.cwd, &e.name),
                                    name: name.to_string(),
                                    size: e.size,
                                    mtime: e.mtime,
                                });
                            }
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
    // ---- dropping files from the desktop uploads into the current remote
    // directory. The zone is the panel *as drawn this frame*, so a drop on the
    // terminal above can never start an upload by accident.
    // `dropped_files` carries native paths on Windows/macOS/Linux; folders are
    // walked by the actor and re-created remotely.
    //
    // The accept decision and the cursor point come from our own OLE drop
    // target on Windows: winit discards the drop point and never emits a
    // cursor move, so egui's pointer freezes for the whole drag and every
    // hover test would use a stale position (it also refused the whole window,
    // which is what made Explorer show the “no entry” cursor).
    let zone = ui.min_rect();
    let can_accept = ready && panel.dialog.is_none();
    let scale = ui.ctx().pixels_per_point();
    let native = pt_dragout::set_drop_zone(if can_accept {
        Some(pt_dragout::Rect {
            x: zone.min.x * scale,
            y: zone.min.y * scale,
            w: zone.width() * scale,
            h: zone.height() * scale,
        })
    } else {
        None
    });
    let (hover_count, dropping_here, dropped, dropped_here) = match native {
        Some(p) => (
            p.hovering.unwrap_or(0),
            p.hovering.is_some() && p.inside,
            p.dropped,
            p.dropped_inside,
        ),
        None => {
            // egui fallback (macOS / Linux, or a drag target we could not
            // install): winit reports the hovered files and only the cursor
            // has to be sampled separately.
            let dragging = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
            let cursor = if dragging {
                let s = scale as f64;
                hwnd.and_then(pt_dragout::cursor_in_window)
                    .map(|(x, y)| egui::pos2((x / s) as f32, (y / s) as f32))
                    .or_else(|| ui.ctx().pointer_hover_pos())
            } else {
                None
            };
            let over = can_accept && cursor.is_some_and(|p| zone.contains(p));
            let (hovered, dropped) = ui.ctx().input(|i| {
                (
                    if over { i.raw.hovered_files.len() } else { 0 },
                    i.raw
                        .dropped_files
                        .iter()
                        .filter_map(|f| f.path.clone())
                        .collect::<Vec<PathBuf>>(),
                )
            });
            (hovered, over, dropped, over)
        }
    };
    if hover_count > 0 && dropping_here {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Copy);
        let accent = egui::Color32::from_rgb(96, 165, 250);
        ui.painter().rect_filled(
            zone,
            6.0,
            egui::Color32::from_rgba_unmultiplied(96, 165, 250, 24),
        );
        ui.painter().rect_stroke(
            zone,
            6.0,
            egui::Stroke::new(2.0_f32, accent),
            egui::StrokeKind::Inside,
        );
        let target = if panel.cwd.is_empty() {
            "current directory".to_string()
        } else {
            panel.cwd.clone()
        };
        ui.painter().text(
            zone.center_top() + egui::vec2(0.0, 10.0),
            egui::Align2::CENTER_TOP,
            format!("release to upload {hover_count} item(s) → {target}"),
            egui::FontId::proportional(14.0),
            accent,
        );
    }
    if !dropped.is_empty() {
        // Logged unconditionally: a drop that lands on the terminal (or while
        // the SFTP view is showing a dialog) is silently ignored, and this is
        // the only trace of it.
        pt_dragout::log(format!(
            "drop: {} item(s) here={dropped_here} zone={zone:?} cwd={:?}",
            dropped.len(),
            panel.cwd
        ));
    }
    if !dropped.is_empty() && dropped_here {
        if panel.cwd.is_empty() {
            panel.message = Some("connect first: no remote directory yet".into());
        } else {
            panel.message = Some(format!(
                "uploading {} item(s) to {}",
                dropped.len(),
                panel.cwd
            ));
            actions.push(SftpAction::UploadBatch {
                roots: dropped,
                remote_dir: panel.cwd.clone(),
            });
        }
    } else if !dropped.is_empty() {
        panel.message = Some("dropped outside this folder list — nothing uploaded".into());
    }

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
        // Transfer history used to be its own always-visible box at the
        // bottom of the panel; it now lives here and only takes space while
        // it is open.
        if !panel.transfers.is_empty() {
            let running = panel
                .transfers
                .iter()
                .filter(|t| matches!(t.state, TransferState::Running))
                .count();
            let text = if running > 0 {
                format!("Transfers ({running} running)")
            } else {
                format!("Transfers ({})", panel.transfers.len())
            };
            ui.menu_button(text, |ui| {
                ui.set_min_width(460.0);
                egui::ScrollArea::vertical()
                    .max_height(240.0)
                    .show(ui, |ui| {
                        draw_transfer_rows(ui, &panel.transfers, &mut actions);
                    });
            });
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

    actions
}

/// Height for the file list: everything the panel still has, minus the fixed
/// rows underneath it (action buttons, the optional rename dialog, the local
/// and upload pickers).
///
/// The list never shrinks below 96 px — a window too short for that clips the
/// footer instead of leaving the list with no visible row at all.
fn list_height(available: f32, has_dialog: bool) -> f32 {
    let footer = if has_dialog { 142.0 } else { 116.0 };
    (available - footer).max(96.0)
}

/// One row per transfer: bar, label, then whatever the state allows
/// (cancel / retry) or says (done / skipped / error).
///
/// Shared by the "Transfers" menu button and, indirectly, the live bar above
/// the list, so a finished row looks the same wherever it is seen.
fn draw_transfer_rows(ui: &mut egui::Ui, transfers: &[Transfer], actions: &mut Vec<SftpAction>) {
    if transfers.is_empty() {
        ui.label(egui::RichText::new("no transfers yet").weak());
        return;
    }
    for t in transfers {
        ui.horizontal(|ui| {
            ui.add(
                egui::ProgressBar::new(transfer_fraction(t))
                    .desired_width(160.0)
                    .show_percentage(),
            );
            ui.label(&t.label);
            if let Some(d) = &t.detail {
                ui.label(egui::RichText::new(d).weak());
            }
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
                TransferState::Skipped => {
                    ui.label(egui::RichText::new("skipped (exists)").weak());
                }
                TransferState::Failed(m) => {
                    ui.label(egui::RichText::new(m).color(egui::Color32::from_rgb(235, 130, 120)));
                    if t.retry.is_some() && ui.button("Retry").clicked() {
                        actions.push(SftpAction::Retry(t.id));
                    }
                }
            }
        });
    }
}

/// Progress in `0.0..=1.0`; a finished transfer is always full, even when the
/// server never reported a total size.
fn transfer_fraction(t: &Transfer) -> f32 {
    if matches!(t.state, TransferState::Done) {
        1.0
    } else if t.total > 0 {
        (t.done as f32 / t.total as f32).clamp(0.0, 1.0)
    } else {
        0.0
    }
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

    /// The list must take the slack of a tall window and still leave the
    /// footer's rows on screen when the window is only just tall enough.
    #[test]
    fn list_height_absorbs_the_slack() {
        assert_eq!(list_height(600.0, false), 484.0);
        assert_eq!(
            list_height(600.0, true),
            458.0,
            "an open rename dialog costs its own row"
        );
        // Exactly the footer: the list keeps its 96 px minimum.
        assert_eq!(list_height(116.0, false), 96.0);
        // Too short for both: the list wins, the footer is clipped.
        assert_eq!(list_height(80.0, false), 96.0);
    }

    /// A finished transfer is full even when the server never sent a size, and
    /// a running one with an unknown total must not read as "complete".
    #[test]
    fn transfer_fraction_covers_unknown_totals() {
        let mut t = Transfer {
            id: 1,
            label: "upload 1 file(s)".into(),
            detail: None,
            done: 0,
            total: 0,
            state: TransferState::Running,
            retry: None,
        };
        assert_eq!(transfer_fraction(&t), 0.0);

        t.done = 5;
        assert_eq!(
            transfer_fraction(&t),
            0.0,
            "no total means no progress to show"
        );

        t.state = TransferState::Done;
        assert_eq!(transfer_fraction(&t), 1.0);

        t.state = TransferState::Running;
        t.total = 10;
        t.done = 25; // a server may report more bytes than the advertised size
        assert_eq!(
            transfer_fraction(&t),
            1.0,
            "progress must stay inside 0..=1"
        );
    }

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

    #[test]
    fn plans_nested_upload_tree() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base =
            std::env::temp_dir().join(format!("pt-sftp-plan-{}-{stamp}", std::process::id()));
        let docs = base.join("docs");
        std::fs::create_dir_all(docs.join("sub")).unwrap();
        std::fs::write(docs.join("a.txt"), b"12345").unwrap();
        std::fs::write(docs.join("sub").join("b.txt"), b"67").unwrap();

        let plan = plan_uploads(std::slice::from_ref(&docs));
        assert_eq!(plan.dirs, vec!["docs", "docs/sub"]);
        assert_eq!(plan.files.len(), 2);
        assert_eq!(plan.bytes, 7);
        assert!(plan.skipped.is_empty());
        let names: Vec<_> = plan.files.iter().map(|f| f.relative.as_str()).collect();
        assert_eq!(names, vec!["docs/a.txt", "docs/sub/b.txt"]);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn batch_events_update_one_transfer() {
        let mut p = SftpPanel::default();
        p.add_transfer(9, "upload 2 item(s)".into());
        p.apply(SftpEvent::BatchPlan {
            op: 9,
            files: 2,
            dirs: 1,
            bytes: 100,
        });
        assert_eq!(p.transfers[0].total, 100);
        p.apply(SftpEvent::BatchItem {
            op: 9,
            index: 2,
            total: 2,
            label: "docs/b.txt".into(),
        });
        assert_eq!(p.transfers[0].detail.as_deref(), Some("2/2  docs/b.txt"));
        p.apply(SftpEvent::BatchFinished {
            op: 9,
            uploaded: 90,
            failed: Vec::new(),
            failed_files: Vec::new(),
            failed_dirs: Vec::new(),
            skipped: Vec::new(),
        });
        assert_eq!(p.transfers[0].done, 90);
        assert!(matches!(p.transfers[0].state, TransferState::Done));
        assert!(p.transfers[0].detail.is_none());
        assert!(p.transfers[0].retry.is_none());
        assert!(p.message.as_deref().unwrap().contains("upload finished"));
    }

    #[test]
    fn batch_failures_are_reported_without_stopping_the_queue() {
        let mut p = SftpPanel::default();
        p.add_transfer(10, "upload 2 item(s)".into());
        p.apply(SftpEvent::BatchFinished {
            op: 10,
            uploaded: 50,
            failed: vec!["b.txt: permission denied".into()],
            failed_files: vec![UploadFile {
                local: PathBuf::from("/local/b.txt"),
                relative: "docs/b.txt".into(),
            }],
            failed_dirs: Vec::new(),
            skipped: vec!["link: symlink".into()],
        });
        assert!(matches!(
            p.transfers[0].state,
            TransferState::Failed(ref m) if m.contains("1 item")
        ));
        let message = p.message.as_deref().unwrap();
        assert!(message.contains("1 failure"));
        assert!(message.contains("1 skipped"));
    }

    #[test]
    fn failed_batch_keeps_only_the_missing_items_for_retry() {
        let mut p = SftpPanel::default();
        p.add_transfer(11, "upload 3 item(s)".into());
        p.set_retry(
            11,
            RetryJob::Upload {
                remote_dir: "/srv/drop".into(),
                dirs: Vec::new(),
                files: Vec::new(),
            },
        );
        p.apply(SftpEvent::BatchFinished {
            op: 11,
            uploaded: 10,
            failed: vec!["b.txt: permission denied".into()],
            failed_files: vec![UploadFile {
                local: PathBuf::from("/local/b.txt"),
                relative: "docs/b.txt".into(),
            }],
            failed_dirs: vec!["docs".into()],
            skipped: Vec::new(),
        });
        // Navigation after the fact must not change where a retry lands.
        p.cwd = "/elsewhere".into();
        match p.transfers[0].retry.clone().unwrap() {
            RetryJob::Upload {
                remote_dir,
                dirs,
                files,
            } => {
                assert_eq!(remote_dir, "/srv/drop");
                assert_eq!(dirs, vec!["docs".to_string()]);
                assert_eq!(files.len(), 1);
                assert_eq!(files[0].relative, "docs/b.txt");
                assert_eq!(files[0].local, PathBuf::from("/local/b.txt"));
            }
            other => panic!("unexpected retry job: {other:?}"),
        }
        assert!(p.transfers[0]
            .retry
            .as_ref()
            .unwrap()
            .label()
            .contains("retry"));
    }

    #[test]
    fn skip_policy_marks_the_transfer_skipped() {
        let mut p = SftpPanel::default();
        p.add_transfer(12, "put /srv/a.txt".into());
        p.apply(SftpEvent::Skipped { op: 12 });
        assert!(matches!(p.transfers[0].state, TransferState::Skipped));
    }

    #[test]
    fn conflict_policy_defaults_to_replace() {
        assert_eq!(ConflictPolicy::default(), ConflictPolicy::Overwrite);
        assert_eq!(ConflictPolicy::default().label(), "replace");
        assert_eq!(ConflictPolicy::Skip.label(), "skip");
    }
}

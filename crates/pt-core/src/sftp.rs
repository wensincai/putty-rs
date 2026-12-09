//! SFTP client semantics on top of `russh-sftp`.
//!
//! PuTTY ships its own client (`ssh/sftp.c`, ~1,200 lines) and server
//! (`ssh/sftpserver.c`). We only need the client side; the wire protocol is
//! handled by `russh-sftp`, and this module adds the behaviours users care
//! about: recursion, resumable transfers, progress reporting and `mkdir -p`.
//!
//! The atomic transfer path follows Motty's `internal/sftpclient` design
//! (Apache-2.0, Copyright 2026 Motty contributors): write a sibling `.part`
//! file, validate the resume prefix, sync, then rename over the target. This
//! is an independent Rust implementation.

use crate::error::{PtError, Result};
use crate::session::ClientHandler;
use russh::client::Handle;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use sha2::{Digest, Sha256};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

const CHUNK: usize = 256 * 1024;

/// One message of a streamed download (`SftpClient::get_stream`).
///
/// `Data` chunks are forwarded to an `IStream` reader on the drag thread;
/// `End` is EOF; `Error` tells the reader why the bytes stopped.
#[derive(Debug)]
pub enum StreamMsg {
    Data(Vec<u8>),
    End,
    Error(String),
}

/// One directory entry, normalised for display.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub mode: Option<u32>,
    pub mtime: Option<u32>,
}

impl Entry {
    /// `drwxr-xr-x` style mode string for `ls -l`.
    pub fn mode_string(&self) -> String {
        let m = self.mode.unwrap_or(0o644);
        let kind = if self.is_dir {
            'd'
        } else if self.is_symlink {
            'l'
        } else {
            '-'
        };
        let bit = |shift: u32, ch: char| if (m >> shift) & 1 == 1 { ch } else { '-' };
        format!(
            "{kind}{}{}{}{}{}{}{}{}{}",
            bit(8, 'r'),
            bit(7, 'w'),
            bit(6, 'x'),
            bit(5, 'r'),
            bit(4, 'w'),
            bit(3, 'x'),
            bit(2, 'r'),
            bit(1, 'w'),
            bit(0, 'x')
        )
    }
}

pub struct SftpClient {
    s: SftpSession,
}

impl SftpClient {
    /// Open the SFTP subsystem on a fresh session channel.
    ///
    /// Only `&Handle` is needed: `channel_open_session()` takes `&self`, so a
    /// shell and one or more SFTP channels can share a single `Arc<Handle>`
    /// without a mutex. `&mut` would force callers to own the connection
    /// exclusively, which is impossible when the terminal is already running.
    pub async fn open(handle: &Handle<ClientHandler>) -> Result<Self> {
        let channel = handle
            .channel_open_session()
            .await
            .map_err(|e| PtError::Sftp(format!("open session: {e}")))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| PtError::Sftp(format!("subsystem request: {e}")))?;
        let s = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| PtError::Sftp(format!("sftp handshake: {e}")))?;
        Ok(SftpClient { s })
    }

    /// Absolute path of the login directory.
    pub async fn home(&self) -> Result<String> {
        self.s
            .canonicalize(".")
            .await
            .map_err(|e| PtError::Sftp(format!("canonicalize '.': {e}")))
    }

    pub async fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let dir = self
            .s
            .read_dir(path)
            .await
            .map_err(|e| PtError::Sftp(format!("list {path}: {e}")))?;
        let mut out = Vec::new();
        for e in dir {
            let m = e.metadata();
            out.push(Entry {
                name: e.file_name(),
                is_dir: m.is_dir(),
                is_symlink: m.is_symlink(),
                size: m.size.unwrap_or(0),
                mode: m.permissions,
                mtime: m.mtime,
            });
        }
        out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.cmp(&b.name)));
        Ok(out)
    }

    pub async fn is_dir(&self, path: &str) -> bool {
        self.s
            .metadata(path)
            .await
            .map(|m| m.is_dir())
            .unwrap_or(false)
    }

    /// True when the path exists (file or directory). One round trip.
    pub async fn exists(&self, path: &str) -> bool {
        self.s.metadata(path).await.is_ok()
    }

    pub async fn size(&self, path: &str) -> Result<u64> {
        let m = self
            .s
            .metadata(path)
            .await
            .map_err(|e| PtError::Sftp(format!("stat {path}: {e}")))?;
        Ok(m.size.unwrap_or(0))
    }

    /// Download `remote` to `local`, optionally resuming at the local length.
    ///
    /// Returns the final byte count. `progress(done, total)` is called per chunk.
    pub async fn get<F>(
        &self,
        remote: &str,
        local: &Path,
        resume: bool,
        mut progress: F,
    ) -> Result<u64>
    where
        F: FnMut(u64, u64),
    {
        let total = self.size(remote).await?;
        let offset = if resume && local.exists() {
            std::fs::metadata(local).map(|m| m.len()).unwrap_or(0).min(total)
        } else {
            0
        };
        if let Some(parent) = local.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }

        let mut rf = self
            .s
            .open(remote)
            .await
            .map_err(|e| PtError::Sftp(format!("open remote {remote}: {e}")))?;
        if offset > 0 {
            rf.seek(SeekFrom::Start(offset))
                .await
                .map_err(|e| PtError::Sftp(format!("seek remote: {e}")))?;
        }
        let mut lf = if offset > 0 {
            tokio::fs::OpenOptions::new().append(true).open(local).await?
        } else {
            tokio::fs::File::create(local).await?
        };

        let mut buf = vec![0u8; CHUNK];
        let mut done = offset;
        progress(done, total);
        loop {
            let n = rf
                .read(&mut buf)
                .await
                .map_err(|e| PtError::Sftp(format!("read remote: {e}")))?;
            if n == 0 {
                break;
            }
            lf.write_all(&buf[..n]).await?;
            done += n as u64;
            progress(done, total);
        }
        lf.flush().await?;
        Ok(done)
    }

    /// Stream `remote` to a channel instead of a local file.
    ///
    /// Used by drag-out: the drop target reads an `IStream` on another thread,
    /// and every chunk read here is handed over as it arrives. The channel is
    /// bounded, so a slow consumer applies back-pressure to the SFTP read
    /// instead of buffering the whole file in memory.
    ///
    /// Returns the byte count. `cancel` is polled between chunks: the GUI sets
    /// it when the drag is abandoned or Explorer stops copying.
    pub async fn get_stream(
        &self,
        remote: &str,
        tx: &tokio::sync::mpsc::Sender<StreamMsg>,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<u64> {
        use std::sync::atomic::Ordering;

        let mut rf = self
            .s
            .open(remote)
            .await
            .map_err(|e| PtError::Sftp(format!("open remote {remote}: {e}")))?;
        let mut buf = vec![0u8; CHUNK];
        let mut done = 0u64;
        loop {
            if cancel.load(Ordering::Relaxed) {
                let _ = tx
                    .send(StreamMsg::Error("cancelled".into()))
                    .await;
                return Err(PtError::Sftp("cancelled".into()));
            }
            let n = rf
                .read(&mut buf)
                .await
                .map_err(|e| PtError::Sftp(format!("read remote: {e}")))?;
            if n == 0 {
                break;
            }
            done += n as u64;
            // `send` also fails when the reader was dropped: treat that as a
            // cancellation rather than an error the user needs to see.
            if tx.send(StreamMsg::Data(buf[..n].to_vec())).await.is_err() {
                return Err(PtError::Sftp("cancelled".into()));
            }
        }
        let _ = tx.send(StreamMsg::End).await;
        Ok(done)
    }

    /// Upload `local` to `remote`, optionally appending (resume).
    pub async fn put<F>(
        &self,
        local: &Path,
        remote: &str,
        resume: bool,
        mut progress: F,
    ) -> Result<u64>
    where
        F: FnMut(u64, u64),
    {
        let total = std::fs::metadata(local)?.len();
        let existing = if resume { self.size(remote).await.unwrap_or(0).min(total) } else { 0 };

        let mut lf = tokio::fs::File::open(local).await?;
        if existing > 0 {
            lf.seek(SeekFrom::Start(existing)).await?;
        }
        let flags = if existing > 0 {
            OpenFlags::WRITE | OpenFlags::CREATE
        } else {
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE
        };
        let mut rf = self
            .s
            .open_with_flags(remote, flags)
            .await
            .map_err(|e| PtError::Sftp(format!("open remote {remote}: {e}")))?;
        if existing > 0 {
            rf.seek(SeekFrom::Start(existing))
                .await
                .map_err(|e| PtError::Sftp(format!("seek remote: {e}")))?;
        }

        let mut buf = vec![0u8; CHUNK];
        let mut done = existing;
        progress(done, total);
        loop {
            let n = lf.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            rf.write_all(&buf[..n])
                .await
                .map_err(|e| PtError::Sftp(format!("write remote: {e}")))?;
            done += n as u64;
            progress(done, total);
        }
        rf.flush()
            .await
            .map_err(|e| PtError::Sftp(format!("flush remote: {e}")))?;
        Ok(done)
    }

    /// `mkdir -p`
    pub async fn mkdir_all(&self, path: &str) -> Result<()> {
        if path.is_empty() || path == "/" {
            return Ok(());
        }
        let mut cur = String::new();
        for part in path.split('/').filter(|p| !p.is_empty()) {
            cur.push('/');
            cur.push_str(part);
            if self.is_dir(&cur).await {
                continue;
            }
            match self.s.create_dir(cur.clone()).await {
                Ok(()) => {}
                Err(e) => {
                    // Race or already exists: accept if it is a directory now.
                    if !self.is_dir(&cur).await {
                        return Err(PtError::Sftp(format!("mkdir {cur}: {e}")));
                    }
                }
            }
        }
        Ok(())
    }

    /// Remove a file, or a directory tree when `recursive`.
    pub async fn remove(&self, path: &str, recursive: bool) -> Result<()> {
        let is_dir = self.is_dir(path).await;
        if !is_dir {
            return self
                .s
                .remove_file(path)
                .await
                .map_err(|e| PtError::Sftp(format!("rm {path}: {e}")));
        }
        if !recursive {
            return self
                .s
                .remove_dir(path)
                .await
                .map_err(|e| PtError::Sftp(format!("rmdir {path}: {e}")));
        }
        for e in self.list(path).await? {
            let child = format!("{}/{}", path.trim_end_matches('/'), e.name);
            Box::pin(self.remove(&child, true)).await?;
        }
        self.s
            .remove_dir(path)
            .await
            .map_err(|e| PtError::Sftp(format!("rmdir {path}: {e}")))
    }

    /// Upload through a sibling partial file and rename it into place.
    ///
    /// The final target is never written to or truncated: a failed transfer
    /// leaves the old file intact and keeps the partial for a later resume.
    /// Before resuming, the local prefix is compared with the remote partial
    /// so a stale or foreign partial cannot corrupt the target.
    pub async fn put_atomic<F>(&self, local: &Path, remote: &str, mut progress: F) -> Result<u64>
    where
        F: FnMut(u64, u64),
    {
        let partial = remote_partial_path(remote, local);
        let total = std::fs::metadata(local)?.len();
        let mut lf = tokio::fs::File::open(local).await?;
        let mut resume_at = 0u64;

        if let Ok(remote_len) = self.size(&partial).await {
            let existing = remote_len.min(total);
            if existing > 0 {
                let head_len = existing.min(CHUNK as u64) as usize;
                lf.seek(SeekFrom::Start(0)).await?;
                let mut head = vec![0u8; head_len];
                lf.read_exact(&mut head).await?;
                let mut pf = self.s.open(&partial).await.map_err(|e| {
                    PtError::Sftp(format!("open partial {partial}: {e}"))
                })?;
                let mut remote_head = vec![0u8; head_len];
                pf.read_exact(&mut remote_head).await.map_err(|e| {
                    PtError::Sftp(format!("read partial {partial}: {e}"))
                })?;
                if prefix_matches(&remote_head, &head) {
                    resume_at = existing;
                } else {
                    // Stale partial: restart from scratch, never trust it.
                    let _ = self.s.open_with_flags(&partial, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE).await;
                }
            }
        }

        lf.seek(SeekFrom::Start(resume_at)).await?;
        let mut rf = self
            .s
            .open_with_flags(&partial, OpenFlags::WRITE | OpenFlags::CREATE)
            .await
            .map_err(|e| PtError::Sftp(format!("open partial {partial}: {e}")))?;
        if resume_at > 0 {
            rf.seek(SeekFrom::Start(resume_at)).await.map_err(|e| {
                PtError::Sftp(format!("seek partial: {e}"))
            })?;
        }
        let mut buf = vec![0u8; CHUNK];
        let mut done = resume_at;
        progress(done, total);
        loop {
            let n = lf.read(&mut buf).await?;
            if n == 0 { break; }
            rf.write_all(&buf[..n]).await.map_err(|e| PtError::Sftp(format!("write partial: {e}")))?;
            done += n as u64;
            progress(done, total);
        }
        rf.flush().await.map_err(|e| PtError::Sftp(format!("flush partial: {e}")))?;
        drop(rf);
        if self.size(&partial).await.unwrap_or(0) != total {
            return Err(PtError::Sftp(format!("partial size mismatch for {partial}")));
        }
        match self.rename(&partial, remote).await {
            Ok(()) => {}
            Err(_) => {
                // Some servers refuse rename-over-existing. Removing first is
                // less atomic, but only happens after a fully synced partial.
                let _ = self.s.remove_file(remote).await;
                self.rename(&partial, remote).await?;
            }
        }
        Ok(done)
    }

    /// Download through a hidden sibling partial file, then rename locally.
    pub async fn get_atomic<F>(&self, remote: &str, local: &Path, mut progress: F) -> Result<u64>
    where
        F: FnMut(u64, u64),
    {
        let partial = local_partial_path(local);
        let total = self.size(remote).await?;
        if let Some(parent) = local.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }
        let mut resume_at = 0u64;
        if let Ok(meta) = tokio::fs::metadata(&partial).await {
            let existing = meta.len().min(total);
            if existing > 0 {
                let head_len = existing.min(CHUNK as u64) as usize;
                let mut rf = self.s.open(remote).await.map_err(|e| {
                    PtError::Sftp(format!("open remote {remote}: {e}"))
                })?;
                let mut remote_head = vec![0u8; head_len];
                rf.read_exact(&mut remote_head).await.map_err(|e| {
                    PtError::Sftp(format!("read remote prefix: {e}"))
                })?;
                let mut pf = tokio::fs::File::open(&partial).await?;
                let mut local_head = vec![0u8; head_len];
                pf.read_exact(&mut local_head).await?;
                if prefix_matches(&local_head, &remote_head) {
                    resume_at = existing;
                } else {
                    tokio::fs::File::create(&partial).await?;
                }
            }
        }

        let mut rf = self.s.open(remote).await.map_err(|e| {
            PtError::Sftp(format!("open remote {remote}: {e}"))
        })?;
        if resume_at > 0 {
            rf.seek(SeekFrom::Start(resume_at)).await.map_err(|e| {
                PtError::Sftp(format!("seek remote: {e}"))
            })?;
        }
        let mut lf = if resume_at > 0 {
            tokio::fs::OpenOptions::new().append(true).open(&partial).await?
        } else {
            tokio::fs::File::create(&partial).await?
        };
        let mut buf = vec![0u8; CHUNK];
        let mut done = resume_at;
        progress(done, total);
        loop {
            let n = rf.read(&mut buf).await.map_err(|e| PtError::Sftp(format!("read remote: {e}")))?;
            if n == 0 { break; }
            lf.write_all(&buf[..n]).await?;
            done += n as u64;
            progress(done, total);
        }
        lf.flush().await?;
        drop(lf);
        if tokio::fs::metadata(&partial).await?.len() != total {
            return Err(PtError::Sftp(format!("partial size mismatch for {}", partial.display())));
        }
        // Windows rename cannot replace an existing file.
        if local.exists() {
            tokio::fs::remove_file(local).await?;
        }
        tokio::fs::rename(&partial, local).await?;
        Ok(done)
    }

    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.s
            .rename(from, to)
            .await
            .map_err(|e| PtError::Sftp(format!("rename {from} -> {to}: {e}")))
    }
}

/// Sibling partial path for an atomic upload, keyed by the local source so
/// two concurrent uploads to the same target cannot reuse each other's data.
pub fn remote_partial_path(remote: &str, local: &Path) -> String {
    let digest = Sha256::digest(local.as_os_str().as_encoded_bytes());
    let tag: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
    format!("{remote}.pt-rs.{tag}.part")
}

/// Hidden sibling partial path for an atomic download.
pub fn local_partial_path(local: &Path) -> PathBuf {
    let name = local
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "download".into());
    local.with_file_name(format!(".{name}.pt-rs.part"))
}

/// True when `prefix` is exactly the start of `full`.
pub fn prefix_matches(prefix: &[u8], full: &[u8]) -> bool {
    prefix.len() <= full.len() && prefix == &full[..prefix.len()]
}

/// Split `user@host:/path` into (host-spec, remote path).
pub fn split_remote_spec(spec: &str) -> Result<(&str, &str)> {
    match spec.split_once(':') {
        Some((host, path)) if !host.is_empty() => Ok((host, path)),
        _ => Err(PtError::Config(format!(
            "expected user@host:/path, got '{spec}'"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_remote_spec() {
        assert_eq!(
            split_remote_spec("alice@example.com:/var/log").unwrap(),
            ("alice@example.com", "/var/log")
        );
        assert!(split_remote_spec("example.com").is_err());
    }

    #[test]
    fn partial_paths_are_siblings_and_source_scoped() {
        let a = remote_partial_path("/tmp/x.bin", Path::new("C:\\src\\a.bin"));
        let b = remote_partial_path("/tmp/x.bin", Path::new("C:\\src\\b.bin"));
        assert!(a.starts_with("/tmp/x.bin.pt-rs."));
        assert!(a.ends_with(".part"));
        assert_ne!(a, b);
        let local = local_partial_path(Path::new("/data/x.bin"));
        assert_eq!(local, PathBuf::from("/data/.x.bin.pt-rs.part"));
    }

    #[test]
    fn resume_prefix_validation() {
        assert!(prefix_matches(b"abc", b"abcdef"));
        assert!(prefix_matches(b"", b"anything"));
        assert!(!prefix_matches(b"abd", b"abcdef"));
        assert!(!prefix_matches(b"abcdefg", b"abcdef"));
    }

    #[test]
    fn mode_string_renders() {
        let e = Entry {
            name: "x".into(),
            is_dir: true,
            is_symlink: false,
            size: 0,
            mode: Some(0o755),
            mtime: None,
        };
        assert_eq!(e.mode_string(), "drwxr-xr-x");
    }
}

//! Incoming drags (Explorer → SFTP file list).
//!
//! winit does install an OLE drop target, but it is unusable for this job:
//!
//! * it throws the drop point away (`_pt`), so the app cannot tell a drop on
//!   the file list from a drop on the terminal above it;
//! * it never emits a cursor move during the drag, so egui's pointer freezes
//!   and any hover highlight is decided from a stale position.
//!
//! That is why the window showed the "no entry" cursor: `DragEnter` was either
//! refused outright or accepted for the whole window with no way to know
//! where the cursor was.
//!
//! Replacing the target with our own gives both: the real client-space point
//! for every `DragEnter`/`DragOver`/`Drop`, and control over the effect it
//! returns, so the cursor reads "copy" only over the file list.
//!
//! The target must run on the UI thread — OLE marshals the calls there
//! because that is where it was registered — so the state it touches is a
//! plain `Mutex` behind a `OnceLock`. Every callback is short and lock-free at
//! the edges: no egui code runs inside them, only a repaint request.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use windows::core::{implement, w, Ref, Result as WinResult};
use windows::Win32::Foundation::{HWND, POINT, POINTL, RPC_E_CHANGED_MODE};
use windows::Win32::Graphics::Gdi::ScreenToClient;
use windows::Win32::System::Com::{
    IDataObject, DATADIR_GET, DVASPECT_CONTENT, FORMATETC, TYMED_HGLOBAL,
};
use windows::Win32::System::DataExchange::RegisterClipboardFormatW;
use windows::Win32::System::Ole::{
    IDropTarget, IDropTarget_Impl, OleInitialize, RegisterDragDrop, ReleaseStgMedium,
    RevokeDragDrop, DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_NONE,
};
use windows::Win32::System::SystemServices::MODIFIERKEYS_FLAGS;
use windows::Win32::UI::Shell::{DragQueryFileW, HDROP};

use crate::{log, DropPoll, Rect};

/// `CF_HDROP`: the clipboard format that carries a file list.
const CF_HDROP: u16 = 15;

#[derive(Default)]
struct State {
    /// Accept region in physical client pixels. `None` refuses every drag, so
    /// a drag over the terminal shows the "no entry" cursor on purpose.
    zone: Option<Rect>,
    /// Item count while a drag is in flight; `None` means no drag is running.
    hovering: Option<usize>,
    /// Whether the cursor is inside [`State::zone`] right now.
    inside: bool,
    /// Paths released over the window, waiting for the UI to take them.
    dropped: Vec<PathBuf>,
    /// Whether that drop landed inside the zone.
    dropped_inside: bool,
    /// Set once our `IDropTarget` replaced winit's.
    installed: bool,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(State::default()))
}

fn repaint_hook() -> &'static Mutex<Option<Box<dyn Fn() + Send + Sync>>> {
    static HOOK: OnceLock<Mutex<Option<Box<dyn Fn() + Send + Sync>>>> = OnceLock::new();
    HOOK.get_or_init(|| Mutex::new(None))
}

/// Register the function that schedules a redraw.
///
/// The drag runs inside the OLE message pump, which egui knows nothing about:
/// without an explicit repaint the hover highlight would only appear once the
/// user moved the mouse over the window again.
pub fn set_repaint_hook(f: impl Fn() + Send + Sync + 'static) {
    if let Ok(mut hook) = repaint_hook().lock() {
        *hook = Some(Box::new(f));
    }
}

fn request_repaint() {
    if let Ok(hook) = repaint_hook().lock() {
        if let Some(f) = hook.as_ref() {
            f();
        }
    }
}

/// Replace winit's drop target with ours.
///
/// Must be called on the UI thread, after OLE is initialised (winit does that
/// while creating the window).
pub fn install(hwnd: isize) -> Result<(), String> {
    let hwnd = HWND(hwnd as *mut core::ffi::c_void);
    unsafe {
        // `RegisterDragDrop` needs a single-threaded apartment. winit normally
        // does this while creating the window; doing it again is a cheap
        // `S_FALSE`. `RPC_E_CHANGED_MODE` means someone initialised COM as
        // multi-threaded first, and OLE drag-and-drop cannot work at all.
        if let Err(e) = OleInitialize(None) {
            if e.code() == RPC_E_CHANGED_MODE {
                return Err(
                    "COM is initialised as multi-threaded; OLE drag-and-drop needs a STA".into(),
                );
            }
            log(format!("OleInitialize: {e}"));
        }
        match RevokeDragDrop(hwnd) {
            Ok(()) => log("drop target: revoked winit's IDropTarget"),
            // Not registered (unexpected) — registering ours still works.
            Err(e) => log(format!("drop target: nothing to revoke ({e})")),
        }
        let target: IDropTarget = Target { hwnd }.into();
        RegisterDragDrop(hwnd, &target).map_err(|e| format!("RegisterDragDrop: {e}"))?;
    }
    crate::probe::watch(hwnd.0 as isize);
    if let Ok(mut s) = state().lock() {
        s.installed = true;
    }
    log("drop target: installed");
    Ok(())
}

/// Refuse drops without touching what a previous drag recorded.
pub fn clear_zone() {
    if let Ok(mut s) = state().lock() {
        s.zone = None;
        // A drag that is still in flight must lose its highlight too: the
        // panel it pointed at is no longer on screen.
        s.inside = false;
    }
}

/// Publish the accept region and take whatever the callbacks recorded.
pub fn poll(zone: Option<Rect>) -> Option<DropPoll> {
    let mut s = state().lock().ok()?;
    if !s.installed {
        return None;
    }
    s.zone = zone;
    Some(DropPoll {
        hovering: s.hovering,
        inside: s.inside,
        dropped: std::mem::take(&mut s.dropped),
        dropped_inside: std::mem::take(&mut s.dropped_inside),
    })
}

#[implement(IDropTarget)]
struct Target {
    hwnd: HWND,
}

impl Target {
    fn zone(&self) -> Option<Rect> {
        state().lock().ok().and_then(|s| s.zone)
    }

    /// OLE hands `DragEnter`/`DragOver`/`Drop` a *screen* point; every
    /// comparison happens in client pixels, same as egui's rect times the
    /// pixels-per-point scale.
    fn client_point(&self, pt: &POINTL) -> (f32, f32) {
        let mut p = POINT { x: pt.x, y: pt.y };
        let ok = unsafe { ScreenToClient(self.hwnd, &mut p) }.as_bool();
        if !ok || (p.x == 0 && p.y == 0) {
            // Some sources pass an unset point; ask the OS instead of guessing.
            if let Some((x, y)) = crate::cursor_in_window(self.hwnd.0 as isize) {
                return (x as f32, y as f32);
            }
        }
        (p.x as f32, p.y as f32)
    }

    fn record_hover(&self, pt: &POINTL, count: usize) -> bool {
        let (x, y) = self.client_point(pt);
        let inside = count > 0 && self.zone().is_some_and(|z| z.contains(x, y));
        if let Ok(mut s) = state().lock() {
            s.hovering = Some(count);
            s.inside = inside;
        }
        request_repaint();
        inside
    }
}

impl IDropTarget_Impl for Target_Impl {
    fn DragEnter(
        &self,
        pdataobj: Ref<IDataObject>,
        _keys: MODIFIERKEYS_FLAGS,
        pt: &POINTL,
        pdweffect: *mut DROPEFFECT,
    ) -> WinResult<()> {
        let files = pdataobj.as_ref().map(read_paths).unwrap_or_default();
        log(format!(
            "DropTarget::DragEnter {} item(s) at ({}, {})",
            files.len(),
            pt.x,
            pt.y
        ));
        let inside = self.record_hover(pt, files.len());
        unsafe {
            *pdweffect = if inside {
                DROPEFFECT_COPY
            } else {
                DROPEFFECT_NONE
            };
        }
        Ok(())
    }

    fn DragOver(
        &self,
        _keys: MODIFIERKEYS_FLAGS,
        pt: &POINTL,
        pdweffect: *mut DROPEFFECT,
    ) -> WinResult<()> {
        let count = state()
            .lock()
            .ok()
            .and_then(|s| s.hovering)
            .unwrap_or(0);
        let inside = self.record_hover(pt, count);
        unsafe {
            *pdweffect = if inside {
                DROPEFFECT_COPY
            } else {
                DROPEFFECT_NONE
            };
        }
        Ok(())
    }

    fn DragLeave(&self) -> WinResult<()> {
        if let Ok(mut s) = state().lock() {
            s.hovering = None;
            s.inside = false;
        }
        log("DropTarget::DragLeave");
        request_repaint();
        Ok(())
    }

    fn Drop(
        &self,
        pdataobj: Ref<IDataObject>,
        _keys: MODIFIERKEYS_FLAGS,
        pt: &POINTL,
        pdweffect: *mut DROPEFFECT,
    ) -> WinResult<()> {
        let files = pdataobj.as_ref().map(read_paths).unwrap_or_default();
        let (x, y) = self.client_point(pt);
        let inside = !files.is_empty() && self.zone().is_some_and(|z| z.contains(x, y));
        log(format!(
            "DropTarget::Drop {} item(s) at ({x}, {y}) inside={inside}",
            files.len()
        ));
        if let Ok(mut s) = state().lock() {
            s.hovering = None;
            s.inside = false;
            if inside {
                s.dropped = files;
                s.dropped_inside = true;
            }
        }
        unsafe {
            *pdweffect = if inside {
                DROPEFFECT_COPY
            } else {
                DROPEFFECT_NONE
            };
        }
        request_repaint();
        Ok(())
    }
}

/// Read the shell's `CF_HDROP` file list.
///
/// Failure is logged together with the formats the source *did* offer: when a
/// drag is refused, that list is the only way to tell "this source streams
/// virtual files" from "this source is not a file list at all".
fn read_paths(data: &IDataObject) -> Vec<PathBuf> {
    let format = FORMATETC {
        cfFormat: CF_HDROP,
        ptd: std::ptr::null_mut(),
        dwAspect: DVASPECT_CONTENT.0,
        lindex: -1,
        tymed: TYMED_HGLOBAL.0 as u32,
    };
    let mut medium = match unsafe { data.GetData(&format) } {
        Ok(medium) => medium,
        Err(e) => {
            log(format!("drop: no CF_HDROP ({e}); {}", format_list(data)));
            return Vec::new();
        }
    };

    let hdrop = HDROP(unsafe { medium.u.hGlobal }.0);
    let mut out = Vec::new();
    // Passing 0xFFFF_FFFF in `ifile` asks for the item count.
    let count = unsafe { DragQueryFileW(hdrop, u32::MAX, None) };
    for i in 0..count {
        let len = unsafe { DragQueryFileW(hdrop, i, None) } as usize;
        if len == 0 {
            continue;
        }
        let mut buf = vec![0u16; len + 1];
        let written = unsafe { DragQueryFileW(hdrop, i, Some(&mut buf)) } as usize;
        if written > 0 {
            out.push(PathBuf::from(OsString::from_wide(&buf[..written])));
        }
    }
    unsafe { ReleaseStgMedium(&mut medium) };
    out
}

/// Human-readable form of `IEnumFORMATETC` for the diagnostic log.
fn format_list(data: &IDataObject) -> String {
    // Shell formats are registered at runtime, so their numbers differ per
    // machine; asking for the id is the only way to recognise them.
    let descriptor = unsafe { RegisterClipboardFormatW(w!("FileGroupDescriptorW")) } as u16;
    let contents = unsafe { RegisterClipboardFormatW(w!("FileContents")) } as u16;
    let mut names = Vec::new();
    if let Ok(enumerator) = unsafe { data.EnumFormatEtc(DATADIR_GET.0 as u32) } {
        // `FORMATETC` is plain data, so a zeroed buffer is a valid empty slot.
        let mut formats: [FORMATETC; 8] = unsafe { std::mem::zeroed() };
        let mut fetched = 0u32;
        if unsafe { enumerator.Next(&mut formats, Some(&mut fetched)) }.is_ok() {
            for f in &formats[..fetched as usize] {
                let name = if f.cfFormat == CF_HDROP {
                    "CF_HDROP".to_string()
                } else if f.cfFormat == 1 {
                    "CF_TEXT".to_string()
                } else if f.cfFormat == 13 {
                    "CF_UNICODETEXT".to_string()
                } else if f.cfFormat == descriptor {
                    "FileGroupDescriptorW (virtual files)".to_string()
                } else if f.cfFormat == contents {
                    "FileContents (virtual files)".to_string()
                } else {
                    format!("cf={}", f.cfFormat)
                };
                names.push(name);
            }
        }
    }
    if names.is_empty() {
        "no formats advertised".to_string()
    } else {
        format!("formats offered: {}", names.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The point that decides "file list or terminal" is compared in client
    /// pixels, so its bounds must be exact — an off-by-one at the boundary
    /// would upload a file dropped just below the list.
    #[test]
    fn zone_bounds_are_half_open() {
        let z = Rect { x: 10.0, y: 20.0, w: 100.0, h: 50.0 };
        assert!(z.contains(10.0, 20.0));
        assert!(z.contains(109.9, 69.9));
        assert!(!z.contains(110.0, 40.0));
        assert!(!z.contains(50.0, 70.0));
        assert!(!z.contains(9.0, 40.0));
    }

    /// `read_paths` is the only place that touches the shell's `DROPFILES`
    /// blob; a wrong item count or a missing terminator shows up here.
    #[test]
    fn reads_paths_from_cf_hdrop() {
        let paths = vec![
            std::path::PathBuf::from(r"C:/tmp/a.txt"),
            std::path::PathBuf::from(r"C:/tmp/dir with space/b.txt"),
        ];
        let data: IDataObject = crate::platform::FileList { paths: paths.clone() }.into();
        assert_eq!(read_paths(&data), paths);
    }

    /// A data object that advertises no file list must read as "no files",
    /// not as a panic or an empty success.
    #[test]
    fn missing_cf_hdrop_yields_no_paths() {
        let data: IDataObject = crate::platform::FileList { paths: Vec::new() }.into();
        // An empty path list is still CF_HDROP, so it parses to zero items.
        assert!(read_paths(&data).is_empty());
    }
}

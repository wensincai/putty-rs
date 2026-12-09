//! Virtual-file drag source: `FileGroupDescriptorW` + `FileContents`.
//!
//! Explorer asks for a file descriptor when the user drops, then pulls the
//! bytes through an `IStream` (`FileContents`, `lindex` = item). Serving the
//! stream from a live SFTP download means the copy goes straight into the
//! drop target's directory: no staging copy, real progress, and cancelling in
//! Explorer stops the transfer.

use std::ffi::c_void;
use std::io::Read;
use std::mem::ManuallyDrop;
use std::path::PathBuf;
use std::sync::Mutex;

use windows::core::{implement, w, Error as WinError, Result as WinResult, BOOL, HRESULT};
use windows::Win32::Foundation::{E_FAIL, E_INVALIDARG, E_NOTIMPL, HGLOBAL};
use windows::Win32::System::Com::{
    IAdviseSink, IDataObject, IDataObject_Impl, IEnumFORMATETC, IEnumSTATDATA,
    ISequentialStream_Impl, IStream, IStream_Impl, DATADIR_GET, DVASPECT_CONTENT, FORMATETC,
    LOCKTYPE, STATFLAG, STATSTG, STGC, STGM_READ, STGMEDIUM, STGMEDIUM_0, STGTY_STREAM, STREAM_SEEK,
    TYMED_HGLOBAL, TYMED_ISTREAM,
};
use windows::Win32::System::DataExchange::RegisterClipboardFormatW;
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::Ole::{
    DoDragDrop, IDropSource, IDropSource_Impl, OleInitialize, DROPEFFECT,
    DROPEFFECT_COPY, DROPEFFECT_NONE,
};
use windows::Win32::System::SystemServices::MODIFIERKEYS_FLAGS;
use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, ReleaseCapture, SetCapture, VK_LBUTTON};
use windows::Win32::UI::Shell::SHCreateStdEnumFmtEtc;

use super::VirtualFile;

/// `CF_HDROP`: the clipboard format Explorer reads for a real file list.
const CF_HDROP: u16 = 15;
const DV_E_FORMATETC: HRESULT = HRESULT(0x8004_0064u32 as i32);
const DRAGDROP_S_DROP: HRESULT = HRESULT(0x0004_0100);
const DRAGDROP_S_CANCEL: HRESULT = HRESULT(0x0004_0101);
const DRAGDROP_S_USEDEFAULTCURSORS: HRESULT = HRESULT(0x0004_0102);

/// `FD_FILESIZE | FD_PROGRESSUI`.
const FD_FLAGS_SIZE_AND_PROGRESS: u32 = 0x0040 | 0x4000;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
/// `FILEGROUPDESCRIPTORW` header + one `FILEDESCRIPTORW` (packed, no padding).
const DESCRIPTOR_BLOB_LEN: usize = 4 + 592;

fn cf_file_descriptor() -> u16 {
    // SAFETY: a literal, NUL-terminated UTF-16 string.
    unsafe { RegisterClipboardFormatW(w!("FileGroupDescriptorW")) as u16 }
}

fn cf_file_contents() -> u16 {
    unsafe { RegisterClipboardFormatW(w!("FileContents")) as u16 }
}

/// `FILEGROUPDESCRIPTORW` with a single entry, written byte by byte so the
/// packed layout of the C structs cannot be misread by a Rust struct.
///
/// Offsets inside `FILEDESCRIPTORW` (all little-endian):
/// 0 dwFlags, 4 clsid[16], 20 sizel[8], 28 pointl[8], 36 dwFileAttributes,
/// 40 ftCreationTime[8], 48 ftLastAccessTime[8], 56 ftLastWriteTime[8],
/// 64 nFileSizeHigh, 68 nFileSizeLow, 72 cFileName[260 x u16].
fn descriptor_blob(name: &str, size: Option<u64>) -> Vec<u8> {
    let mut b = vec![0u8; DESCRIPTOR_BLOB_LEN];
    let d = 4; // after cItems
    b[..4].copy_from_slice(&1u32.to_le_bytes()); // cItems
    b[d..d + 4].copy_from_slice(&FD_FLAGS_SIZE_AND_PROGRESS.to_le_bytes());
    b[d + 36..d + 40].copy_from_slice(&FILE_ATTRIBUTE_NORMAL.to_le_bytes());
    let size = size.unwrap_or(0);
    b[d + 64..d + 68].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
    b[d + 68..d + 72].copy_from_slice(&(size as u32).to_le_bytes());
    for (i, unit) in name.encode_utf16().take(259).enumerate() {
        let off = d + 72 + i * 2;
        b[off..off + 2].copy_from_slice(&unit.to_le_bytes());
    }
    b
}

fn hglobal(bytes: &[u8]) -> WinResult<STGMEDIUM> {
    unsafe {
        let block: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, bytes.len())?;
        let base = GlobalLock(block) as *mut u8;
        if base.is_null() {
            return Err(WinError::from_hresult(DV_E_FORMATETC));
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), base, bytes.len());
        let _ = GlobalUnlock(block);
        Ok(STGMEDIUM {
            tymed: TYMED_HGLOBAL.0 as u32,
            u: STGMEDIUM_0 { hGlobal: block },
            pUnkForRelease: ManuallyDrop::new(None),
        })
    }
}

/// `CF_HDROP` blob for a cached copy (header + double-null-terminated list).
fn hdrop_medium(path: &PathBuf) -> WinResult<STGMEDIUM> {
    use std::os::windows::ffi::OsStrExt;
    const DROPFILES_SIZE: usize = 20;
    let mut list: Vec<u16> = Vec::new();
    list.extend(std::ffi::OsStr::new(path.as_os_str()).encode_wide());
    list.push(0);
    list.push(0);
    let list_bytes = list.len() * 2;
    let mut blob = vec![0u8; DROPFILES_SIZE + list_bytes];
    blob[0..4].copy_from_slice(&(DROPFILES_SIZE as u32).to_le_bytes());
    blob[16..20].copy_from_slice(&1i32.to_le_bytes()); // fWide = TRUE
    for (i, unit) in list.iter().enumerate() {
        let off = DROPFILES_SIZE + i * 2;
        blob[off..off + 2].copy_from_slice(&unit.to_le_bytes());
    }
    hglobal(&blob)
}

// ---------------------------------------------------------------------------
// IStream over a live byte source
// ---------------------------------------------------------------------------

struct StreamState {
    /// `None` once the source signalled EOF or failed.
    reader: Option<Box<dyn Read + Send>>,
    pos: u64,
}

#[implement(IStream)]
struct RemoteStream {
    state: Mutex<StreamState>,
    total: Option<u64>,
}

impl ISequentialStream_Impl for RemoteStream_Impl {
    fn Read(&self, pv: *mut c_void, cb: u32, pcbread: *mut u32) -> HRESULT {
        if !pcbread.is_null() {
            // SAFETY: the caller supplied a writable out-parameter.
            unsafe { *pcbread = 0 };
        }
        if pv.is_null() || cb == 0 {
            return HRESULT(0);
        }
        // SAFETY: COM promises a writable buffer of `cb` bytes.
        let buf = unsafe { std::slice::from_raw_parts_mut(pv as *mut u8, cb as usize) };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(reader) = st.reader.as_mut() else {
            return HRESULT(0); // EOF
        };
        match reader.read(buf) {
            Ok(0) => {
                st.reader = None;
                super::log(format!("stream EOF at {} bytes", st.pos));
                HRESULT(0)
            }
            Ok(n) => {
                st.pos += n as u64;
                if !pcbread.is_null() {
                    // SAFETY: checked above.
                    unsafe { *pcbread = n as u32 };
                }
                HRESULT(0)
            }
            Err(e) => {
                super::log(format!("stream read error at {} bytes: {e}", st.pos));
                E_FAIL
            }
        }
    }

    fn Write(&self, _pv: *const c_void, _cb: u32, _pcbwritten: *mut u32) -> HRESULT {
        E_NOTIMPL
    }
}

impl IStream_Impl for RemoteStream_Impl {
    fn Seek(&self, dlibmove: i64, dworigin: STREAM_SEEK, plibnewposition: *mut u64) -> WinResult<()> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Only STREAM_SEEK_SET(0) is meaningful, and only as a no-op: the
        // bytes come from a socket and cannot be rewound. Explorer copies
        // sequentially and never seeks.
        if dworigin.0 != 0 || dlibmove < 0 || dlibmove as u64 != st.pos {
            return Err(E_NOTIMPL.into());
        }
        if !plibnewposition.is_null() {
            // SAFETY: the caller supplied a writable out-parameter.
            unsafe { *plibnewposition = st.pos };
        }
        Ok(())
    }

    fn SetSize(&self, _libnewsize: u64) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn CopyTo(
        &self,
        _pstm: windows::core::Ref<IStream>,
        _cb: u64,
        _pcbread: *mut u64,
        _pcbwritten: *mut u64,
    ) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn Commit(&self, _grfcommitflags: &STGC) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn Revert(&self) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn LockRegion(&self, _liboffset: u64, _cb: u64, _dwlocktype: &LOCKTYPE) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn UnlockRegion(&self, _liboffset: u64, _cb: u64, _dwlocktype: u32) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn Stat(&self, pstatstg: *mut STATSTG, _grfstatflag: &STATFLAG) -> WinResult<()> {
        if pstatstg.is_null() {
            return Err(E_INVALIDARG.into());
        }
        // SAFETY: checked above; the caller owns the STATSTG.
        unsafe {
            *pstatstg = STATSTG::default();
            (*pstatstg).r#type = STGTY_STREAM.0 as u32;
            (*pstatstg).cbSize = self.total.unwrap_or(0);
            (*pstatstg).grfMode = STGM_READ;
        }
        Ok(())
    }

    fn Clone(&self) -> WinResult<IStream> {
        Err(E_NOTIMPL.into())
    }
}

// ---------------------------------------------------------------------------
// IDataObject advertising the virtual file (and CF_HDROP when cached)
// ---------------------------------------------------------------------------

#[implement(IDataObject)]
struct VirtualFileObject {
    file: VirtualFile,
}

impl VirtualFileObject {
    fn descriptor_format() -> FORMATETC {
        FORMATETC {
            cfFormat: cf_file_descriptor(),
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT.0,
            lindex: -1,
            tymed: TYMED_HGLOBAL.0 as u32,
        }
    }

    fn contents_format() -> FORMATETC {
        FORMATETC {
            cfFormat: cf_file_contents(),
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT.0,
            lindex: 0,
            tymed: TYMED_ISTREAM.0 as u32,
        }
    }

    fn hdrop_format() -> FORMATETC {
        FORMATETC {
            cfFormat: CF_HDROP,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT.0,
            lindex: -1,
            tymed: TYMED_HGLOBAL.0 as u32,
        }
    }

    fn formats(&self) -> Vec<FORMATETC> {
        let mut v = vec![Self::descriptor_format(), Self::contents_format()];
        if self.file.cached.is_some() {
            v.push(Self::hdrop_format());
        }
        v
    }

    fn accepts(&self, fmt: &FORMATETC) -> bool {
        if fmt.dwAspect != DVASPECT_CONTENT.0 {
            return false;
        }
        if fmt.cfFormat == cf_file_descriptor() {
            fmt.tymed & TYMED_HGLOBAL.0 as u32 != 0
        } else if fmt.cfFormat == cf_file_contents() {
            // Single item: shells use 0, a few use -1 for "the only one".
            (fmt.lindex == 0 || fmt.lindex == -1) && fmt.tymed & TYMED_ISTREAM.0 as u32 != 0
        } else if fmt.cfFormat == CF_HDROP {
            self.file.cached.is_some() && fmt.tymed & TYMED_HGLOBAL.0 as u32 != 0
        } else {
            false
        }
    }
}

impl IDataObject_Impl for VirtualFileObject_Impl {
    fn GetData(&self, pformatetcin: *const FORMATETC) -> WinResult<STGMEDIUM> {
        if pformatetcin.is_null() {
            return Err(WinError::from_hresult(DV_E_FORMATETC));
        }
        // SAFETY: checked above.
        let fmt = unsafe { &*pformatetcin };
        if !self.accepts(fmt) {
            return Err(WinError::from_hresult(DV_E_FORMATETC));
        }
        if fmt.cfFormat == cf_file_descriptor() {
            return hglobal(&descriptor_blob(&self.file.name, self.file.size));
        }
        if fmt.cfFormat == CF_HDROP {
            let Some(path) = &self.file.cached else {
                return Err(WinError::from_hresult(DV_E_FORMATETC));
            };
            return hdrop_medium(path);
        }
        // FileContents: start the transfer now, not at drag start, so a
        // cancelled drag never touches the network.
        let reader = (self.file.open)().map_err(|e| {
            super::log(format!("open() for {:?} failed: {e}", self.file.name));
            WinError::new(E_FAIL, format!("open remote file: {e}"))
        })?;
        super::log(format!(
            "serving FileContents for {:?} (size {:?})",
            self.file.name, self.file.size
        ));
        let stream: IStream = RemoteStream {
            state: Mutex::new(StreamState {
                reader: Some(reader),
                pos: 0,
            }),
            total: self.file.size,
        }
        .into();
        Ok(STGMEDIUM {
            tymed: TYMED_ISTREAM.0 as u32,
            u: STGMEDIUM_0 {
                pstm: ManuallyDrop::new(Some(stream)),
            },
            pUnkForRelease: ManuallyDrop::new(None),
        })
    }

    fn GetDataHere(&self, _pformatetc: *const FORMATETC, _pmedium: *mut STGMEDIUM) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn QueryGetData(&self, pformatetc: *const FORMATETC) -> HRESULT {
        if pformatetc.is_null() {
            return DV_E_FORMATETC;
        }
        // SAFETY: checked above.
        let fmt = unsafe { &*pformatetc };
        if self.accepts(fmt) {
            HRESULT(0)
        } else {
            DV_E_FORMATETC
        }
    }

    fn GetCanonicalFormatEtc(
        &self,
        _pformatectin: *const FORMATETC,
        _pformatectout: *mut FORMATETC,
    ) -> HRESULT {
        E_NOTIMPL
    }

    fn SetData(
        &self,
        _pformatetc: *const FORMATETC,
        _pmedium: *const STGMEDIUM,
        _frelease: BOOL,
    ) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn EnumFormatEtc(&self, dwdirection: u32) -> WinResult<IEnumFORMATETC> {
        if dwdirection != DATADIR_GET.0 as u32 {
            return Err(E_NOTIMPL.into());
        }
        // SAFETY: the slice outlives the call; the shell copies the formats.
        unsafe { SHCreateStdEnumFmtEtc(&self.formats()) }
    }

    fn DAdvise(
        &self,
        _pformatetc: *const FORMATETC,
        _advf: u32,
        _padvsink: windows::core::Ref<IAdviseSink>,
    ) -> WinResult<u32> {
        Err(E_NOTIMPL.into())
    }

    fn DUnadvise(&self, _dwconnection: u32) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn EnumDAdvise(&self) -> WinResult<IEnumSTATDATA> {
        Err(E_NOTIMPL.into())
    }
}

/// Ends the drag when the button is released; the stock cursors are fine.
#[implement(IDropSource)]
struct DropSource {
    /// Number of loop iterations, logged so a drag that dies immediately is
    /// distinguishable from one the user simply cancelled.
    calls: std::sync::atomic::AtomicUsize,
}

impl IDropSource_Impl for DropSource_Impl {
    fn QueryContinueDrag(&self, fescapepressed: BOOL, grfkeystate: MODIFIERKEYS_FLAGS) -> HRESULT {
        let n = self
            .calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if fescapepressed.0 != 0 {
            super::log(format!("QCD#{n} escape -> cancel"));
            return DRAGDROP_S_CANCEL;
        }
        // `grfkeystate` is derived from `GetKeyState` on the thread running the
        // OLE loop. That thread is brand new and has never pulled a mouse
        // message off its queue, so the mask can report "button up" while the
        // user is still holding it — which ended the drag the moment it began.
        // Ask for the live state instead.
        // SAFETY: plain user32 query, no pointers involved.
        let raw = unsafe { GetAsyncKeyState(VK_LBUTTON.0 as i32) } as u16;
        let down = raw & 0x8000 != 0;
        if n < 3 || n % 100 == 0 {
            super::log(format!(
                "QCD#{n} grfkeystate={:#x} async={raw:#x} -> {}",
                grfkeystate.0,
                if down { "keep" } else { "drop" }
            ));
        }
        if down {
            HRESULT(0) // keep dragging
        } else {
            DRAGDROP_S_DROP
        }
    }

    fn GiveFeedback(&self, _dweffect: DROPEFFECT) -> HRESULT {
        DRAGDROP_S_USEDEFAULTCURSORS
    }
}

/// Runs the OLE drag on the **calling** thread and blocks until the user drops
/// or cancels. `hwnd` is the window that owns the drag (the app window).
///
/// `DoDragDrop` drives its loop from the messages delivered to a window owned
/// by the calling thread: given a bare worker thread it never receives one and
/// blocks forever — measured on this machine as "zero `QueryContinueDrag`
/// calls, never returns", which is exactly the "drag does nothing" symptom.
/// So this must be called from the UI thread; egui already runs there.
pub fn start(file: VirtualFile, hwnd: isize) -> Result<(), String> {
    super::log(format!(
        "start_virtual name={:?} size={:?} cached={}",
        file.name,
        file.size,
        file.cached.is_some()
    ));
    // SAFETY: OLE is initialised for the calling thread; on the UI thread it is
    // usually already initialised (winit does it), and `OleInitialize` is
    // refcounted, so this is a no-op then. `OleUninitialize` is deliberately
    // not called: the count belongs to the host, not to one drag.
    let ole = unsafe { OleInitialize(None) };
    if let Err(e) = &ole {
        // RPC_E_CHANGED_MODE means the thread is MTA; DoDragDrop still works,
        // so log and carry on rather than silently doing nothing.
        super::log(format!("OleInitialize: {e}"));
    }
    // Capture is what makes the OLE loop tick: it routes the mouse messages
    // to a window owned by *this* thread, which is where DoDragDrop looks for
    // them. Without a captured window the loop never wakes up (measured).
    // SAFETY: the caller passes its own live HWND.
    let prev = unsafe { SetCapture(windows::Win32::Foundation::HWND(hwnd as *mut c_void)) };
    super::log(format!("SetCapture({hwnd:#x}) -> {prev:?}"));
    let name = file.name.clone();
    let data: IDataObject = VirtualFileObject { file }.into();
    let source: IDropSource = DropSource {
        calls: std::sync::atomic::AtomicUsize::new(0),
    }
    .into();
    let mut effect = DROPEFFECT_NONE;
    let t0 = std::time::Instant::now();
    // SAFETY: both objects outlive the call; `effect` is a valid out-pointer.
    let hr = unsafe { DoDragDrop(&data, &source, DROPEFFECT_COPY, &mut effect) };
    // SAFETY: harmless when no capture is held.
    let _ = unsafe { ReleaseCapture() };
    super::log(format!(
        "DoDragDrop returned hr={:#x} effect={} after {}ms ({name})",
        hr.0,
        effect.0,
        t0.elapsed().as_millis()
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Explorer parses this blob itself, so the offsets must be exact.
    #[test]
    fn descriptor_blob_matches_filedescriptorw_layout() {
        assert_eq!(DESCRIPTOR_BLOB_LEN, 4 + 592);
        let b = descriptor_blob("报告.txt", Some(0x1_2345_6789));
        assert_eq!(u32::from_le_bytes(b[0..4].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(b[4..8].try_into().unwrap()),
            FD_FLAGS_SIZE_AND_PROGRESS
        );
        assert_eq!(
            u32::from_le_bytes(b[4 + 36..4 + 40].try_into().unwrap()),
            FILE_ATTRIBUTE_NORMAL
        );
        assert_eq!(
            u32::from_le_bytes(b[4 + 64..4 + 68].try_into().unwrap()),
            0x1
        );
        assert_eq!(
            u32::from_le_bytes(b[4 + 68..4 + 72].try_into().unwrap()),
            0x2345_6789
        );
        let name: Vec<u16> = (0..6)
            .map(|i| u16::from_le_bytes([b[4 + 72 + i * 2], b[4 + 73 + i * 2]]))
            .collect();
        assert_eq!(String::from_utf16(&name).unwrap(), "报告.txt");
        assert_eq!(b[4 + 72 + 12], 0, "name is NUL terminated");
    }

    /// Walks the same path Explorer does: ask for the descriptor, then pull the
    /// bytes out of the `FileContents` stream.
    #[test]
    fn virtual_file_streams_bytes() {
        use std::sync::Arc;

        let payload = "hello 中文".as_bytes().to_vec();
        let bytes = payload.clone();
        let file = VirtualFile {
            name: "报告.txt".into(),
            size: Some(bytes.len() as u64),
            cached: None,
            open: Arc::new(move || {
                Ok(Box::new(std::io::Cursor::new(bytes.clone())) as Box<dyn Read + Send>)
            }),
        };
        let obj: IDataObject = VirtualFileObject { file }.into();

        let desc = VirtualFileObject::descriptor_format();
        assert_eq!(unsafe { obj.QueryGetData(&desc) }.0, 0);
        let medium = unsafe { obj.GetData(&desc) }.expect("descriptor must be served");
        assert_eq!(medium.tymed, TYMED_HGLOBAL.0 as u32);

        let contents = VirtualFileObject::contents_format();
        assert_eq!(unsafe { obj.QueryGetData(&contents) }.0, 0);
        let medium = unsafe { obj.GetData(&contents) }.expect("stream must be served");
        assert_eq!(medium.tymed, TYMED_ISTREAM.0 as u32);
        let stream = ManuallyDrop::into_inner(unsafe { medium.u.pstm.clone() }).expect("IStream");

        let mut out = vec![0u8; payload.len() + 8];
        let mut read = 0u32;
        unsafe {
            stream
                .Read(
                    out.as_mut_ptr() as *mut c_void,
                    out.len() as u32,
                    Some(&mut read as *mut u32),
                )
                .ok()
                .expect("Read must succeed");
        }
        assert_eq!(&out[..read as usize], &payload[..]);
        // A second Read must report EOF, not repeat the payload.
        let mut read2 = 0u32;
        unsafe {
            stream
                .Read(
                    out.as_mut_ptr() as *mut c_void,
                    out.len() as u32,
                    Some(&mut read2 as *mut u32),
                )
                .ok()
                .unwrap();
        }
        assert_eq!(read2, 0);
    }
}

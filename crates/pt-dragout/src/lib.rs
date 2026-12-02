//! Drag a staged local file out of a window.
//!
//! egui has no concept of a native drag *source*, so the drop is handed to
//! OLE: `DoDragDrop` with an `IDropSource` and an `IDataObject` that
//! advertises `CF_HDROP`. That is the same mechanism Explorer uses, so the
//! drop target gets real file paths and does the copy itself.
//!
//! The OLE loop pumps window messages, so it runs on its own single-use STA
//! thread: running it on the UI thread could re-enter the host's event loop
//! while its application state is mutably borrowed.
//!
//! Remote files are staged in [`cache_dir`] first — the shell copies from a
//! real path, so the file has to exist before the drag starts.
//!
//! The FFI lives here rather than in `pt-gui` so the GUI crate can keep
//! `#![forbid(unsafe_code)]`.

use std::path::{Path, PathBuf};

/// Staging directory for dragged-out files.
pub fn cache_dir() -> PathBuf {
    std::env::temp_dir().join("pt-gui-drag")
}

/// Staging path for one remote file. The remote path *and* its version (size
/// plus mtime) are hashed, so two files with the same base name cannot
/// collide, and a file that changed remotely is staged again instead of
/// handing the drop target stale bytes. The visible name — extension included
/// — stays intact.
pub fn cache_path(remote: &str, name: &str, version: (u64, u32)) -> PathBuf {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    remote.hash(&mut h);
    version.hash(&mut h);
    cache_dir().join(format!("{:016x}-{name}", h.finish()))
}

/// True when the staged copy is still current, so a drag can start at once.
pub fn cached(path: &Path, size: u64) -> bool {
    std::fs::metadata(path)
        .map(|m| m.is_file() && m.len() == size)
        .unwrap_or(false)
}

/// Hand `paths` to the shell and return immediately.
pub fn start(paths: &[PathBuf]) -> Result<(), String> {
    if paths.is_empty() {
        return Err("nothing to drag".into());
    }
    #[cfg(windows)]
    {
        platform::start(paths)
    }
    #[cfg(not(windows))]
    {
        let _ = paths;
        Err("dragging a file out of the window is only implemented on Windows".into())
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;

    use windows::core::{implement, Ref, Result as WinResult, BOOL, HRESULT};
    use windows::Win32::Foundation::{E_NOTIMPL, HGLOBAL};
    use windows::Win32::System::Com::{
        IAdviseSink, IDataObject, IDataObject_Impl, IEnumFORMATETC, IEnumSTATDATA, DATADIR_GET,
        DVASPECT_CONTENT, FORMATETC, STGMEDIUM, STGMEDIUM_0, TYMED_HGLOBAL,
    };
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use windows::Win32::System::Ole::{
        DoDragDrop, IDropSource, IDropSource_Impl, OleInitialize, OleUninitialize, DROPEFFECT,
        DROPEFFECT_COPY, DROPEFFECT_NONE,
    };
    use windows::Win32::System::SystemServices::MODIFIERKEYS_FLAGS;
    use windows::Win32::UI::Shell::SHCreateStdEnumFmtEtc;

    /// `CF_HDROP`: the clipboard format Explorer reads for a file list.
    const CF_HDROP: u16 = 15;
    /// `sizeof(DROPFILES)`: DWORD + POINT + two BOOLs.
    const DROPFILES_SIZE: usize = 20;
    const DV_E_FORMATETC: HRESULT = HRESULT(0x8004_0064u32 as i32);
    // Drag-and-drop status codes; these `0x0004_xxxx` values are successes but
    // are not exported as named constants by the bindings.
    const DRAGDROP_S_DROP: HRESULT = HRESULT(0x0004_0100);
    const DRAGDROP_S_CANCEL: HRESULT = HRESULT(0x0004_0101);
    const DRAGDROP_S_USEDEFAULTCURSORS: HRESULT = HRESULT(0x0004_0102);
    const MK_LBUTTON: u32 = 0x0001;

    /// A file list exposed as `CF_HDROP`.
    ///
    /// The shell's `SHCreateDataObject` only takes child item ids relative to
    /// a parent folder and came back with no formats for absolute paths, so
    /// the data object is built here instead: a `DROPFILES` header followed by
    /// a double-null-terminated UTF-16 path list, all inside one `HGLOBAL`
    /// that the drop target frees with `ReleaseStgMedium`.
    #[implement(IDataObject)]
    struct FileList {
        paths: Vec<PathBuf>,
    }

    impl FileList {
        fn format() -> FORMATETC {
            FORMATETC {
                cfFormat: CF_HDROP,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: -1,
                tymed: TYMED_HGLOBAL.0 as u32,
            }
        }

        fn matches(fmt: *const FORMATETC) -> bool {
            if fmt.is_null() {
                return false;
            }
            let f = unsafe { &*fmt };
            f.cfFormat == CF_HDROP
                && f.dwAspect == DVASPECT_CONTENT.0
                && f.tymed & TYMED_HGLOBAL.0 as u32 != 0
        }

        /// Pack the paths into movable global memory.
        fn hdrop(&self) -> WinResult<STGMEDIUM> {
            let mut list: Vec<u16> = Vec::new();
            for p in &self.paths {
                list.extend(OsStr::encode_wide(p.as_os_str()));
                list.push(0);
            }
            list.push(0); // the path list is double-null terminated
            let list_bytes = list.len() * 2;

            unsafe {
                let block: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, DROPFILES_SIZE + list_bytes)?;
                let base = GlobalLock(block) as *mut u8;
                if base.is_null() {
                    return Err(windows::core::Error::from_hresult(DV_E_FORMATETC));
                }
                std::ptr::write_bytes(base, 0, DROPFILES_SIZE);
                // DROPFILES { pFiles, pt, fNC, fWide }
                (base as *mut u32).write(DROPFILES_SIZE as u32);
                (base.add(16) as *mut i32).write(1); // fWide = TRUE
                std::ptr::copy_nonoverlapping(
                    list.as_ptr() as *const u8,
                    base.add(DROPFILES_SIZE),
                    list_bytes,
                );
                let _ = GlobalUnlock(block);
                Ok(STGMEDIUM {
                    tymed: TYMED_HGLOBAL.0 as u32,
                    u: STGMEDIUM_0 { hGlobal: block },
                    pUnkForRelease: std::mem::ManuallyDrop::new(None),
                })
            }
        }
    }

    impl IDataObject_Impl for FileList_Impl {
        fn GetData(&self, pformatetcin: *const FORMATETC) -> WinResult<STGMEDIUM> {
            if !FileList::matches(pformatetcin) {
                return Err(windows::core::Error::from_hresult(DV_E_FORMATETC));
            }
            self.hdrop()
        }

        fn GetDataHere(
            &self,
            _pformatetc: *const FORMATETC,
            _pmedium: *mut STGMEDIUM,
        ) -> WinResult<()> {
            Err(E_NOTIMPL.into())
        }

        fn QueryGetData(&self, pformatetc: *const FORMATETC) -> HRESULT {
            if FileList::matches(pformatetc) {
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
            unsafe { SHCreateStdEnumFmtEtc(&[FileList::format()]) }
        }

        fn DAdvise(
            &self,
            _pformatetc: *const FORMATETC,
            _advf: u32,
            _padvsink: Ref<IAdviseSink>,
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

    /// Tells OLE when the drag ends and asks it to draw the stock cursor.
    #[implement(IDropSource)]
    struct DropSource;

    impl IDropSource_Impl for DropSource_Impl {
        fn QueryContinueDrag(
            &self,
            fescapepressed: BOOL,
            grfkeystate: MODIFIERKEYS_FLAGS,
        ) -> HRESULT {
            if fescapepressed.0 != 0 {
                DRAGDROP_S_CANCEL
            } else if grfkeystate.0 & MK_LBUTTON == 0 {
                // Button released: hand the drop to the target.
                DRAGDROP_S_DROP
            } else {
                HRESULT(0)
            }
        }

        fn GiveFeedback(&self, _dweffect: DROPEFFECT) -> HRESULT {
            DRAGDROP_S_USEDEFAULTCURSORS
        }
    }

    pub fn start(paths: &[PathBuf]) -> Result<(), String> {
        let paths: Vec<PathBuf> = paths.to_vec();
        std::thread::Builder::new()
            .name("pt-drag-out".into())
            .spawn(move || {
                if let Err(e) = drag(&paths) {
                    tracing::warn!("drag-out failed: {e}");
                }
            })
            .map_err(|e| format!("spawn drag thread: {e}"))?;
        Ok(())
    }

    fn drag(paths: &[PathBuf]) -> Result<(), String> {
        unsafe {
            // The thread is fresh, so this takes the STA path (S_FALSE, when
            // it was already initialised, is still a success code).
            OleInitialize(None).map_err(|e| format!("OLE init: {e}"))?;
            let result = run(paths);
            OleUninitialize();
            result
        }
    }

    unsafe fn run(paths: &[PathBuf]) -> Result<(), String> {
        let data: IDataObject = FileList {
            paths: paths.to_vec(),
        }
        .into();
        let source: IDropSource = DropSource.into();
        let mut effect = DROPEFFECT_NONE;
        let hr = unsafe { DoDragDrop(&data, &source, DROPEFFECT_COPY, &mut effect) };
        hr.ok().map_err(|e| format!("drop failed: {e}"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Reads the `DROPFILES` blob back out of the data object, exactly the
        /// way a drop target does — this is the part that must be byte-exact.
        fn paths_from(medium: &STGMEDIUM) -> Vec<String> {
            unsafe {
                let base = GlobalLock(medium.u.hGlobal) as *const u8;
                assert!(!base.is_null());
                let offset = *(base as *const u32) as usize;
                assert_eq!(offset, DROPFILES_SIZE, "pFiles must point past the header");
                assert_eq!(*(base.add(16) as *const i32), 1, "fWide must be TRUE");

                let mut out = Vec::new();
                let mut p = base.add(offset) as *const u16;
                loop {
                    let mut len = 0usize;
                    while *p.add(len) != 0 {
                        len += 1;
                    }
                    if len == 0 {
                        break; // empty string = end of the list
                    }
                    let s = std::slice::from_raw_parts(p, len);
                    out.push(String::from_utf16_lossy(s));
                    p = p.add(len + 1);
                }
                let _ = GlobalUnlock(medium.u.hGlobal);
                out
            }
        }

        #[test]
        fn data_object_advertises_cf_hdrop() {
            let obj: IDataObject = FileList {
                paths: vec![PathBuf::from(r"C:\temp\a.txt")],
            }
            .into();
            let fmt = FileList::format();
            assert_eq!(unsafe { obj.QueryGetData(&fmt) }.0, 0);

            let medium = unsafe { obj.GetData(&fmt) }.expect("GetData must succeed");
            assert_eq!(medium.tymed, TYMED_HGLOBAL.0 as u32);
            assert_eq!(
                paths_from(&medium),
                vec![r"C:\temp\a.txt".to_string()],
                "the blob must carry the staged path"
            );
            // The block is intentionally not freed here: in production the
            // drop target releases it through `ReleaseStgMedium`.
        }

        #[test]
        fn data_object_rejects_other_formats() {
            let obj: IDataObject = FileList {
                paths: vec![PathBuf::from(r"C:\temp\a.txt")],
            }
            .into();
            let mut fmt = FileList::format();
            fmt.cfFormat = 1; // CF_TEXT
            assert_ne!(unsafe { obj.QueryGetData(&fmt) }.0, 0);
            assert!(unsafe { obj.GetData(&fmt) }.is_err());
        }

        #[test]
        fn blob_holds_every_path() {
            let obj: IDataObject = FileList {
                paths: vec![
                    PathBuf::from(r"C:\temp\a.txt"),
                    PathBuf::from(r"C:\temp\with space\b.txt"),
                ],
            }
            .into();
            let fmt = FileList::format();
            let medium = unsafe { obj.GetData(&fmt) }.unwrap();
            assert_eq!(
                paths_from(&medium),
                vec![
                    r"C:\temp\a.txt".to_string(),
                    r"C:\temp\with space\b.txt".to_string()
                ]
            );
            // The block is intentionally not freed here: in production the
            // drop target releases it through `ReleaseStgMedium`.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_paths_are_unique_per_remote_file() {
        let v = (12u64, 1_700_000_000u32);
        let a = cache_path("/home/u/a/report.txt", "report.txt", v);
        let b = cache_path("/home/u/b/report.txt", "report.txt", v);
        assert_ne!(a, b, "same name in different directories must not collide");
        assert!(a
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with("-report.txt"));
        assert!(a.starts_with(cache_dir()));
        // Same input is stable, so a second drag reuses the staged copy.
        assert_eq!(a, cache_path("/home/u/a/report.txt", "report.txt", v));
        // A file that changed remotely is staged to a new path.
        assert_ne!(
            a,
            cache_path("/home/u/a/report.txt", "report.txt", (13, 1_700_000_000))
        );
        assert_ne!(
            a,
            cache_path("/home/u/a/report.txt", "report.txt", (12, 1_700_000_001))
        );
    }

    #[test]
    fn cached_copy_must_match_size() {
        let dir = std::env::temp_dir().join(format!("pt-drag-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("x.bin");
        std::fs::write(&f, b"12345").unwrap();
        assert!(cached(&f, 5));
        assert!(!cached(&f, 6));
        assert!(!cached(&dir.join("missing"), 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_drag_is_rejected() {
        assert!(start(&[]).is_err());
    }
}

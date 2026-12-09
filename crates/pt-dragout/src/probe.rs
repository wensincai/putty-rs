//! Why did no `DragEnter` arrive?
//!
//! When a drag is refused *before* OLE ever calls the target, the log is
//! silent — the only way to tell a wrong window handle from a Windows
//! integrity-level block (UIPI) is to watch what the cursor is actually over
//! while the button is held.
//!
//! This probe is deliberately dumb: a 120 ms sampler that records the window
//! under the cursor (and whether our process is elevated) while the left
//! button is down. It writes only on change, so a drag leaves a handful of
//! lines.

use std::ffi::c_void;
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, POINT, RECT};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_LBUTTON};
use windows::Win32::UI::WindowsAndMessaging::{
    GetAncestor, GetClassNameW, GetCursorPos, GetWindowLongW, GetWindowRect, WindowFromPoint,
    GA_ROOT, GWL_EXSTYLE, GWL_STYLE,
};

use crate::log;

/// Start the sampler for the window that registered the drop target.
pub fn watch(registered: isize) {
    std::thread::Builder::new()
        .name("pt-drop-probe".into())
        .spawn(move || run(registered))
        .ok();
}

fn run(registered: isize) {
    let hwnd = HWND(registered as *mut c_void);
    let mut rect = RECT::default();
    // SAFETY: plain queries against a handle we do not own; failures fall back
    // to zeroed values and are visible in the log.
    let ok = unsafe { GetWindowRect(hwnd, &mut rect) }.is_ok();
    log(format!(
        "probe: registered hwnd={registered:#x} class={} rect_ok={ok} rect=({}, {}, {}, {}) \
         style={:#x} exstyle={:#x} elevated={}",
        class_of(hwnd),
        rect.left,
        rect.right,
        rect.top,
        rect.bottom,
        unsafe { GetWindowLongW(hwnd, GWL_STYLE) },
        unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) },
        is_elevated(),
    ));

    let mut last = String::new();
    loop {
        std::thread::sleep(Duration::from_millis(120));
        let down = unsafe { GetAsyncKeyState(VK_LBUTTON.0 as i32) as u16 & 0x8000 } != 0;
        if !down {
            if !last.is_empty() {
                log("probe: button released");
                last.clear();
            }
            continue;
        }
        let mut p = POINT::default();
        if unsafe { GetCursorPos(&mut p) }.is_err() {
            continue;
        }
        // `WindowFromPoint` returns the innermost window; OLE walks up from it
        // looking for a registered drop target, so both are worth logging.
        let hit = unsafe { WindowFromPoint(p) };
        let root = unsafe { GetAncestor(hit, GA_ROOT) };
        let line = format!(
            "probe: cursor=({}, {}) hit={:#x} class={} root={:#x} root_class={} in_window={}",
            p.x,
            p.y,
            hit.0 as isize,
            class_of(hit),
            root.0 as isize,
            class_of(root),
            root.0 as isize == registered,
        );
        if line != last {
            log(line.clone());
            last = line;
        }
    }
}

fn class_of(hwnd: HWND) -> String {
    let mut buf = [0u16; 256];
    let n = unsafe { GetClassNameW(hwnd, &mut buf) };
    if n <= 0 {
        return "<none>".into();
    }
    String::from_utf16_lossy(&buf[..n as usize])
}

/// Windows refuses drags between different integrity levels, and an elevated
/// target silently refuses every drag from a normal Explorer — no callback, no
/// error, just the "no entry" cursor.
pub(crate) fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

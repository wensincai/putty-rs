//! Diagnostic probe: what does `DoDragDrop` need to actually run?
//!
//! Creates a real Win32 window on the main thread, takes mouse capture, then
//! starts a virtual-file drag from that same thread while a helper thread
//! moves the cursor and cancels with Escape. Nothing is ever dropped.
//!
//! `%TEMP%\pt-dragout.log` shows how many `QueryContinueDrag` iterations the
//! loop managed — zero means the loop never woke up.
//!
//! Run with: `cargo run -p pt-dragout --example drag_probe`

use std::io::Read;
use std::sync::Arc;

use windows::core::w;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
    SetCapture, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEINPUT, VIRTUAL_KEY, VK_ESCAPE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, RegisterClassW, SetCursorPos, ShowWindow,
    CS_HREDRAW, CS_VREDRAW, SW_SHOWNA, WNDCLASSW, WS_OVERLAPPEDWINDOW, WS_POPUP,
};

fn send(input: INPUT) {
    // SAFETY: `input` is a fully initialised INPUT record.
    unsafe {
        SendInput(&[input], std::mem::size_of::<INPUT>() as i32);
    }
}

fn mouse(flags: windows::Win32::UI::Input::KeyboardAndMouse::MOUSE_EVENT_FLAGS) {
    send(INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouseData: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    });
}

fn key(vk: VIRTUAL_KEY, up: bool) {
    send(INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: if up {
                    KEYEVENTF_KEYUP
                } else {
                    Default::default()
                },
                time: 0,
                dwExtraInfo: 0,
            },
        },
    });
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    DefWindowProcW(hwnd, msg, wp, lp)
}

fn main() {
    pt_dragout::log("=== probe start (windowed) ===");
    let hwnd = unsafe {
        let class = w!("pt-drag-probe");
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            hInstance: Default::default(),
            lpszClassName: class,
            ..Default::default()
        };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            Default::default(),
            class,
            w!("probe"),
            WS_OVERLAPPEDWINDOW | WS_POPUP,
            0,
            0,
            120,
            80,
            None,
            None,
            None,
            None,
        )
        .expect("window");
        let _ = ShowWindow(hwnd, SW_SHOWNA);
        hwnd
    };

    unsafe {
        let _ = SetCursorPos(5, 5);
    }
    std::thread::sleep(std::time::Duration::from_millis(100));
    mouse(MOUSEEVENTF_LEFTDOWN);
    std::thread::sleep(std::time::Duration::from_millis(150));
    // Capture routes mouse input to our window, which is what a real drag
    // source relies on; a thread with no capture window never sees a message.
    // SAFETY: `hwnd` is a live window we created.
    let prev = unsafe { SetCapture(hwnd) };
    pt_dragout::log(format!("SetCapture -> {prev:?}"));

    std::thread::spawn(|| {
        for step in 1..=20 {
            unsafe {
                let _ = SetCursorPos(5 + step * 8, 5 + step * 4);
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
        key(VK_ESCAPE, false);
        key(VK_ESCAPE, true);
        std::thread::sleep(std::time::Duration::from_millis(150));
        mouse(MOUSEEVENTF_LEFTUP);
    });

    let bytes = vec![0u8; 4096];
    let data = bytes.clone();
    let file = pt_dragout::VirtualFile {
        name: "probe.txt".into(),
        size: Some(bytes.len() as u64),
        cached: None,
        open: Arc::new(move || {
            Ok(Box::new(std::io::Cursor::new(data.clone())) as Box<dyn Read + Send>)
        }),
    };
    let t0 = std::time::Instant::now();
    let r = pt_dragout::start_virtual_in_window(file, hwnd.0 as isize);
    println!("start_virtual -> {r:?} after {}ms", t0.elapsed().as_millis());

    let log =
        std::fs::read_to_string(std::env::temp_dir().join("pt-dragout.log")).unwrap_or_default();
    let tail: Vec<&str> = log.lines().rev().take(10).collect();
    for line in tail.into_iter().rev() {
        println!("{line}");
    }
}

use std::io::{self, Write};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, PostQuitMessage,
    RegisterClassW, SetForegroundWindow, ShowWindow, TranslateMessage, CW_USEDEFAULT, MSG,
    SW_SHOW, WA_INACTIVE, WM_ACTIVATE, WM_ACTIVATEAPP, WM_APP, WM_DESTROY, WM_KILLFOCUS,
    WNDCLASSW, WS_CHILD, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

const WM_PING_TOP: u32 = WM_APP + 1;
const WM_PING_CHILD: u32 = WM_APP + 2;

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn emit_line(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

unsafe extern "system" fn top_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_KILLFOCUS => {
            emit_line("EVENT WM_KILLFOCUS");
            0
        }
        WM_ACTIVATE => {
            if (wparam & 0xFFFF) == (WA_INACTIVE as usize) {
                emit_line("EVENT WM_ACTIVATE_INACTIVE");
            } else {
                emit_line("EVENT WM_ACTIVATE_ACTIVE");
            }
            0
        }
        WM_ACTIVATEAPP => {
            if wparam == 0 {
                emit_line("EVENT WM_ACTIVATEAPP_FALSE");
            } else {
                emit_line("EVENT WM_ACTIVATEAPP_TRUE");
            }
            0
        }
        WM_PING_TOP => {
            emit_line("PONG TOP");
            1
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe extern "system" fn child_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_PING_CHILD => {
            emit_line("PONG CHILD");
            1
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn main() {
    let focus_stealer = std::env::args().any(|a| a == "--focus-stealer");

    unsafe {
        let hinstance = GetModuleHandleW(std::ptr::null());
        let top_class = wide_null("YumeShelfDummyTopWindow");
        let child_class = wide_null("YumeShelfDummyChildWindow");

        let wc_top = WNDCLASSW {
            lpfnWndProc: Some(top_wnd_proc),
            hInstance: hinstance,
            lpszClassName: top_class.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc_top);

        let wc_child = WNDCLASSW {
            lpfnWndProc: Some(child_wnd_proc),
            hInstance: hinstance,
            lpszClassName: child_class.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc_child);

        let title = wide_null(if focus_stealer {
            "Dummy Focus Stealer"
        } else {
            "Dummy Win32 Target"
        });

        let hwnd = CreateWindowExW(
            0,
            top_class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            320,
            240,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null(),
        );
        assert!(!hwnd.is_null(), "CreateWindowExW(top) failed");

        let child_title = wide_null("Child");
        let child_hwnd = CreateWindowExW(
            0,
            child_class.as_ptr(),
            child_title.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            10,
            10,
            100,
            30,
            hwnd,
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null(),
        );
        assert!(!child_hwnd.is_null(), "CreateWindowExW(child) failed");

        ShowWindow(hwnd, SW_SHOW);
        if focus_stealer {
            SetForegroundWindow(hwnd);
        }

        emit_line(&format!(
            "READY pid={} hwnd={} child_hwnd={}",
            std::process::id(),
            hwnd as usize,
            child_hwnd as usize
        ));

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, GetWindowThreadProcessId, RegisterWindowMessageW, CWPSTRUCT, WA_INACTIVE,
    WM_ACTIVATE, WM_ACTIVATEAPP, WM_KILLFOCUS, WM_NCDESTROY,
};

pub const UNSUBCLASS_MESSAGE_NAME: &str = "YumeShelf.BackgroundWin32.Unsubclass";
const SUBCLASS_ID: usize = 0x5953_4247;

static TEARDOWN_ACTIVE: AtomicBool = AtomicBool::new(false);
static UNSUBCLASS_MSG_ID: OnceLock<u32> = OnceLock::new();
static SUBCLASSED_HWNDS: OnceLock<Mutex<HashMap<isize, u32>>> = OnceLock::new();

fn subclassed_map() -> &'static Mutex<HashMap<isize, u32>> {
    SUBCLASSED_HWNDS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_unsubclass_message_id() -> u32 {
    *UNSUBCLASS_MSG_ID.get_or_init(|| {
        let wide: Vec<u16> = UNSUBCLASS_MESSAGE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe { RegisterWindowMessageW(wide.as_ptr()) }
    })
}

/// Pure predicate determining whether a Win32 window message represents a
/// focus-loss notification that should be suppressed.
pub fn should_suppress_message(msg: u32, wparam: usize) -> bool {
    match msg {
        WM_KILLFOCUS => true,
        WM_ACTIVATE => (wparam & 0xFFFF) == (WA_INACTIVE as usize),
        WM_ACTIVATEAPP => wparam == 0,
        _ => false,
    }
}

fn remove_all_subclasses_for_current_thread() {
    let current_tid = unsafe { GetCurrentThreadId() };
    let drained: Vec<HWND> = {
        let mut guard = match subclassed_map().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut to_remove = Vec::new();
        guard.retain(|&raw_hwnd, &mut owner_tid| {
            let hwnd = raw_hwnd as HWND;
            let live_tid = unsafe { GetWindowThreadProcessId(hwnd, std::ptr::null_mut()) };
            if live_tid == current_tid || (live_tid == 0 && owner_tid == current_tid) {
                to_remove.push(hwnd);
                false
            } else {
                true
            }
        });
        to_remove
    };

    for hwnd in drained {
        unsafe {
            RemoveWindowSubclass(hwnd, Some(subclass_proc), SUBCLASS_ID);
        }
    }
}

fn try_install_subclass(hwnd: HWND) {
    if hwnd.is_null() || TEARDOWN_ACTIVE.load(Ordering::Acquire) {
        return;
    }

    let current_tid = unsafe { GetCurrentThreadId() };
    let hwnd_tid = unsafe { GetWindowThreadProcessId(hwnd, std::ptr::null_mut()) };
    if hwnd_tid == 0 || hwnd_tid != current_tid {
        return;
    }

    let raw_hwnd = hwnd as isize;
    let should_install = {
        let mut guard = match subclassed_map().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.contains_key(&raw_hwnd) {
            false
        } else {
            guard.insert(raw_hwnd, current_tid);
            true
        }
    };

    if !should_install {
        return;
    }

    let installed = unsafe { SetWindowSubclass(hwnd, Some(subclass_proc), SUBCLASS_ID, 0) };
    if installed == 0 {
        let mut guard = match subclassed_map().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.remove(&raw_hwnd);
    }
}

unsafe extern "system" fn subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _uid_subclass: usize,
    _ref_data: usize,
) -> LRESULT {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let unsubclass_msg = get_unsubclass_message_id();
        if unsubclass_msg != 0 && msg == unsubclass_msg {
            TEARDOWN_ACTIVE.store(true, Ordering::Release);
            remove_all_subclasses_for_current_thread();
            return DefSubclassProc(hwnd, msg, wparam, lparam);
        }

        if msg == WM_NCDESTROY {
            let raw_hwnd = hwnd as isize;
            {
                let mut guard = match subclassed_map().lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard.remove(&raw_hwnd);
            }
            RemoveWindowSubclass(hwnd, Some(subclass_proc), SUBCLASS_ID);
            return DefSubclassProc(hwnd, msg, wparam, lparam);
        }

        if !TEARDOWN_ACTIVE.load(Ordering::Acquire) && should_suppress_message(msg, wparam) {
            return 0;
        }

        DefSubclassProc(hwnd, msg, wparam, lparam)
    }));

    match result {
        Ok(res) => res,
        Err(_) => DefSubclassProc(hwnd, msg, wparam, lparam),
    }
}

#[no_mangle]
pub unsafe extern "system" fn CallWndProc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if code >= 0 && lparam != 0 {
            let cwp = &*(lparam as *const CWPSTRUCT);
            let unsubclass_msg = get_unsubclass_message_id();

            if unsubclass_msg != 0 && cwp.message == unsubclass_msg {
                TEARDOWN_ACTIVE.store(true, Ordering::Release);
                remove_all_subclasses_for_current_thread();
            } else if !TEARDOWN_ACTIVE.load(Ordering::Acquire) && cwp.message != WM_NCDESTROY {
                try_install_subclass(cwp.hwnd);
            }
        }

        CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam)
    }));

    match result {
        Ok(res) => res,
        Err(_) => CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{WA_ACTIVE, WA_CLICKACTIVE, WM_SETFOCUS};

    #[test]
    fn suppresses_wm_killfocus() {
        assert!(should_suppress_message(WM_KILLFOCUS, 0));
        assert!(should_suppress_message(WM_KILLFOCUS, 0x1234));
    }

    #[test]
    fn suppresses_wm_activate_only_when_inactive() {
        assert!(should_suppress_message(WM_ACTIVATE, WA_INACTIVE as usize));
        assert!(should_suppress_message(WM_ACTIVATE, 0x0001_0000));
        assert!(!should_suppress_message(WM_ACTIVATE, WA_ACTIVE as usize));
        assert!(!should_suppress_message(WM_ACTIVATE, WA_CLICKACTIVE as usize));
        assert!(!should_suppress_message(
            WM_ACTIVATE,
            0x0001_0000 | (WA_ACTIVE as usize)
        ));
    }

    #[test]
    fn suppresses_wm_activateapp_only_when_false() {
        assert!(should_suppress_message(WM_ACTIVATEAPP, 0));
        assert!(!should_suppress_message(WM_ACTIVATEAPP, 1));
    }

    #[test]
    fn forwards_wm_ncdestroy_and_other_messages() {
        assert!(!should_suppress_message(WM_NCDESTROY, 0));
        assert!(!should_suppress_message(WM_SETFOCUS, 0));
    }
}

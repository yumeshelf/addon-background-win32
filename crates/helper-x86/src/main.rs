use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, BOOL, FALSE, HANDLE, HMODULE, HWND, LPARAM, TRUE, WAIT_FAILED,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{
    OpenEventW, OpenProcess, WaitForMultipleObjects, INFINITE, PROCESS_SYNCHRONIZE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetWindowThreadProcessId, RegisterWindowMessageW,
    SendMessageTimeoutW, SetWindowsHookExW, UnhookWindowsHookEx, HHOOK, HOOKPROC,
    SMTO_ABORTIFHUNG, SMTO_NORMAL, WH_CALLWNDPROC,
};

const DEFAULT_TIMEOUT_MS: u64 = 60_000;
const PROCESS_POLL_INTERVAL_MS: u32 = 100;
const UNSUBCLASS_TIMEOUT_MS: u32 = 2_000;
const HOOK_DLL_NAME: &str = "background-win32-hook-x86.dll";
const UNSUBCLASS_MESSAGE_NAME: &str = "YumeShelf.BackgroundWin32.Unsubclass";

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct LoadedLibrary(HMODULE);

impl Drop for LoadedLibrary {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

struct InstalledHook(HHOOK);

impl Drop for InstalledHook {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                UnhookWindowsHookEx(self.0);
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct HelperConfig {
    pid: u32,
    host_pid: Option<u32>,
    shutdown_event: Option<String>,
    timeout_ms: u64,
}

fn parse_args<I, S>(args: I) -> Result<HelperConfig>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let _program = iter.next();

    let mut pid: Option<u32> = None;
    let mut host_pid: Option<u32> = None;
    let mut shutdown_event: Option<String> = None;
    let mut timeout_ms: u64 = DEFAULT_TIMEOUT_MS;

    while let Some(arg) = iter.next() {
        match arg.as_ref() {
            "--pid" => {
                let val = iter
                    .next()
                    .ok_or_else(|| anyhow!("--pid requires a numeric process ID"))?;
                pid = Some(
                    val.as_ref()
                        .parse::<u32>()
                        .with_context(|| format!("invalid --pid value: {}", val.as_ref()))?,
                );
            }
            "--host-pid" => {
                let val = iter
                    .next()
                    .ok_or_else(|| anyhow!("--host-pid requires a numeric process ID"))?;
                host_pid = Some(
                    val.as_ref()
                        .parse::<u32>()
                        .with_context(|| format!("invalid --host-pid value: {}", val.as_ref()))?,
                );
            }
            "--shutdown-event" => {
                let val = iter
                    .next()
                    .ok_or_else(|| anyhow!("--shutdown-event requires an event name"))?;
                shutdown_event = Some(val.as_ref().to_string());
            }
            "--timeout-ms" => {
                let val = iter
                    .next()
                    .ok_or_else(|| anyhow!("--timeout-ms requires a millisecond value"))?;
                timeout_ms = val
                    .as_ref()
                    .parse::<u64>()
                    .with_context(|| format!("invalid --timeout-ms value: {}", val.as_ref()))?;
            }
            other => {
                return Err(anyhow!("unknown argument: {other}"));
            }
        }
    }

    let pid = pid.ok_or_else(|| anyhow!("missing required --pid argument"))?;
    Ok(HelperConfig {
        pid,
        host_pid,
        shutdown_event,
        timeout_ms,
    })
}

fn resolve_colocated_dll_path(exe_path: &Path, dll_name: &str) -> Result<PathBuf> {
    let exe_dir = exe_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("missing executable parent directory"))?;
    Ok(exe_dir.join(dll_name))
}

fn wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

struct FindThreadState {
    target_pid: u32,
    found_tid: u32,
}

unsafe extern "system" fn enum_find_gui_thread(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let state = &mut *(lparam as *mut FindThreadState);
    let mut pid: u32 = 0;
    let tid = GetWindowThreadProcessId(hwnd, &mut pid);
    if tid != 0 && pid == state.target_pid {
        state.found_tid = tid;
        return FALSE;
    }
    TRUE
}

fn find_target_gui_thread(target_pid: u32) -> Option<u32> {
    let mut state = FindThreadState {
        target_pid,
        found_tid: 0,
    };
    unsafe {
        EnumWindows(
            Some(enum_find_gui_thread),
            &mut state as *mut FindThreadState as LPARAM,
        );
    }
    if state.found_tid != 0 {
        Some(state.found_tid)
    } else {
        None
    }
}

struct CollectThreadsState {
    target_pid: u32,
    threads: HashMap<u32, HWND>,
}

unsafe extern "system" fn enum_child_windows_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let state = &mut *(lparam as *mut CollectThreadsState);
    let mut pid: u32 = 0;
    let tid = GetWindowThreadProcessId(hwnd, &mut pid);
    if tid != 0 && pid == state.target_pid {
        state.threads.entry(tid).or_insert(hwnd);
    }
    TRUE
}

unsafe extern "system" fn enum_top_windows_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let state = &mut *(lparam as *mut CollectThreadsState);
    let mut pid: u32 = 0;
    let tid = GetWindowThreadProcessId(hwnd, &mut pid);
    if tid != 0 && pid == state.target_pid {
        state.threads.entry(tid).or_insert(hwnd);
        EnumChildWindows(hwnd, Some(enum_child_windows_cb), lparam);
    }
    TRUE
}

fn broadcast_synchronized_unsubclass(target_pid: u32) {
    let msg_id = unsafe { RegisterWindowMessageW(wide_null(UNSUBCLASS_MESSAGE_NAME).as_ptr()) };
    if msg_id == 0 {
        return;
    }

    let mut state = CollectThreadsState {
        target_pid,
        threads: HashMap::new(),
    };
    unsafe {
        EnumWindows(
            Some(enum_top_windows_cb),
            &mut state as *mut CollectThreadsState as LPARAM,
        );
    }

    for hwnd in state.threads.into_values() {
        let mut _result: usize = 0;
        unsafe {
            SendMessageTimeoutW(
                hwnd,
                msg_id,
                0,
                0,
                SMTO_NORMAL | SMTO_ABORTIFHUNG,
                UNSUBCLASS_TIMEOUT_MS,
                &mut _result,
            );
        }
    }
}

fn run() -> Result<()> {
    let config = parse_args(std::env::args())?;

    let host_guard = if let Some(host_pid) = config.host_pid {
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, FALSE, host_pid) };
        if handle.is_null() {
            // Host already exited before companion startup: fail closed cleanly.
            return Ok(());
        }
        Some(OwnedHandle(handle))
    } else {
        None
    };

    let target_handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, FALSE, config.pid) };
    if target_handle.is_null() {
        return Ok(());
    }
    let target_guard = OwnedHandle(target_handle);

    let shutdown_guard = if let Some(ref event_name) = config.shutdown_event {
        let handle = unsafe { OpenEventW(PROCESS_SYNCHRONIZE, FALSE, wide_null(event_name).as_ptr()) };
        if handle.is_null() {
            return Err(anyhow!(
                "OpenEventW failed for {}: {}",
                event_name,
                std::io::Error::last_os_error()
            ));
        }
        Some(OwnedHandle(handle))
    } else {
        None
    };

    let mut wait_handles: Vec<HANDLE> = vec![target_guard.0];
    if let Some(ref h) = host_guard {
        wait_handles.push(h.0);
    }
    if let Some(ref s) = shutdown_guard {
        wait_handles.push(s.0);
    }

    let deadline = Instant::now() + Duration::from_millis(config.timeout_ms);
    let thread_id = loop {
        if let Some(tid) = find_target_gui_thread(config.pid) {
            break tid;
        }
        if Instant::now() >= deadline {
            return Err(anyhow!(
                "timed out after {}ms waiting for GUI window in PID {}",
                config.timeout_ms,
                config.pid
            ));
        }

        let wait_res = unsafe {
            WaitForMultipleObjects(
                wait_handles.len() as u32,
                wait_handles.as_ptr(),
                FALSE,
                PROCESS_POLL_INTERVAL_MS,
            )
        };
        let count = wait_handles.len() as u32;
        if wait_res >= WAIT_OBJECT_0 && wait_res < WAIT_OBJECT_0 + count {
            return Ok(());
        } else if wait_res == WAIT_TIMEOUT {
            continue;
        } else if wait_res == WAIT_FAILED {
            return Err(anyhow!(
                "WaitForMultipleObjects failed while polling GUI thread: {}",
                std::io::Error::last_os_error()
            ));
        }
    };

    let dll_path = resolve_colocated_dll_path(&std::env::current_exe()?, HOOK_DLL_NAME)?;
    let hmodule = unsafe {
        LoadLibraryExW(
            wide_null(&dll_path).as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if hmodule.is_null() {
        return Err(anyhow!(
            "LoadLibraryExW failed for {}: {}",
            dll_path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let _dll_guard = LoadedLibrary(hmodule);

    let proc_ptr = unsafe { GetProcAddress(hmodule, b"CallWndProc\0".as_ptr()) };
    let hook_proc: HOOKPROC = match proc_ptr {
        Some(f) => unsafe { Some(std::mem::transmute(f)) },
        None => {
            return Err(anyhow!(
                "GetProcAddress(CallWndProc) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    };

    assert!(thread_id != 0, "global hooks (dwThreadId == 0) are prohibited");
    let hhook = unsafe { SetWindowsHookExW(WH_CALLWNDPROC, hook_proc, hmodule, thread_id) };
    if hhook.is_null() {
        return Err(anyhow!(
            "SetWindowsHookExW failed for tid {}: {}",
            thread_id,
            std::io::Error::last_os_error()
        ));
    }
    let _hook_guard = InstalledHook(hhook);

    let wait_res = unsafe {
        WaitForMultipleObjects(
            wait_handles.len() as u32,
            wait_handles.as_ptr(),
            FALSE,
            INFINITE,
        )
    };
    if wait_res == WAIT_FAILED {
        eprintln!(
            "WaitForMultipleObjects failed during active hook wait: {}",
            std::io::Error::last_os_error()
        );
    }

    broadcast_synchronized_unsubclass(config.pid);
    drop(_hook_guard);
    drop(_dll_guard);
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("background-win32-helper-x86 error: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_colocated_dll_path() {
        let exe = Path::new(r"C:\YumeShelf\addons\background-win32\background-win32-helper-x86.exe");
        let dll = resolve_colocated_dll_path(exe, HOOK_DLL_NAME).unwrap();
        assert_eq!(
            dll,
            PathBuf::from(r"C:\YumeShelf\addons\background-win32\background-win32-hook-x86.dll")
        );
    }

    #[test]
    fn errors_when_exe_has_no_parent_dir() {
        assert!(resolve_colocated_dll_path(Path::new("helper.exe"), HOOK_DLL_NAME).is_err());
    }

    #[test]
    fn parses_helper_cli_args() {
        let cfg = parse_args([
            "helper",
            "--pid",
            "1234",
            "--host-pid",
            "5678",
            "--shutdown-event",
            "Local\\YumeShelf.BgWin32.Shutdown.5678.1234.abcd",
            "--timeout-ms",
            "15000",
        ])
        .unwrap();
        assert_eq!(
            cfg,
            HelperConfig {
                pid: 1234,
                host_pid: Some(5678),
                shutdown_event: Some("Local\\YumeShelf.BgWin32.Shutdown.5678.1234.abcd".into()),
                timeout_ms: 15000,
            }
        );
    }
}

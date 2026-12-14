use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, BOOL, FALSE, HANDLE, HMODULE, HWND, LPARAM, TRUE, WAIT_FAILED,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::SystemInformation::{
    IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_UNKNOWN,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, IsWow64Process2, OpenProcess, QueryFullProcessImageNameW, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject, INFINITE, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetWindowThreadProcessId, RegisterWindowMessageW,
    SendMessageTimeoutW, SetWindowsHookExW, UnhookWindowsHookEx, HHOOK, HOOKPROC,
    SMTO_ABORTIFHUNG, SMTO_NORMAL, WH_CALLWNDPROC,
};

const DEFAULT_TIMEOUT_MS: u64 = 60_000;
const PROCESS_POLL_INTERVAL_MS: u32 = 100;
const UNSUBCLASS_TIMEOUT_MS: u32 = 2_000;
const HELPER_SHUTDOWN_TIMEOUT_MS: u32 = 5_000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const HOOK_DLL_X64_NAME: &str = "background-win32-hook-x64.dll";
const HELPER_X86_NAME: &str = "background-win32-helper-x86.exe";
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
enum AttachTarget {
    Pid(u32),
    Exe(String),
}

#[derive(Debug, PartialEq, Eq)]
struct LauncherConfig {
    target: AttachTarget,
    host_pid: Option<u32>,
    timeout_ms: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum TargetArch {
    NativeX64,
    Wow64X86,
    Unsupported(u16),
}

fn classify_target_arch(process_machine: u16) -> TargetArch {
    if process_machine == IMAGE_FILE_MACHINE_UNKNOWN {
        TargetArch::NativeX64
    } else if process_machine == IMAGE_FILE_MACHINE_I386 {
        TargetArch::Wow64X86
    } else {
        TargetArch::Unsupported(process_machine)
    }
}

fn normalize_windows_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let replaced = trimmed.replace('/', "\\");
    let stripped = replaced.strip_prefix(r"\\?\").unwrap_or(&replaced);
    stripped.to_lowercase()
}

fn resolve_colocated_dll_path(exe_path: &Path, dll_name: &str) -> Result<PathBuf> {
    let exe_dir = exe_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("missing executable parent directory"))?;
    Ok(exe_dir.join(dll_name))
}

fn parse_config<I, S, F>(args: I, env_lookup: F) -> Result<LauncherConfig>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    F: Fn(&str) -> Option<String>,
{
    let mut iter = args.into_iter();
    let _program = iter.next();

    let mut pid: Option<u32> = None;
    let mut exe: Option<String> = None;
    let mut host_pid: Option<u32> = None;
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
            "--exe" => {
                let val = iter
                    .next()
                    .ok_or_else(|| anyhow!("--exe requires a path"))?;
                exe = Some(val.as_ref().to_string());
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

    if host_pid.is_none() {
        if let Some(raw_host_pid) = env_lookup("YUMESHELF_HOST_PID") {
            let trimmed = raw_host_pid.trim();
            if !trimmed.is_empty() {
                host_pid = Some(
                    trimmed
                        .parse::<u32>()
                        .with_context(|| format!("invalid YUMESHELF_HOST_PID: {trimmed}"))?,
                );
            }
        }
    }

    let target = if let Some(p) = pid {
        AttachTarget::Pid(p)
    } else if let Some(e) = exe {
        AttachTarget::Exe(e)
    } else if let Some(env_exe) = env_lookup("YUMESHELF_GAME_EXE") {
        let trimmed = env_exe.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("YUMESHELF_GAME_EXE is empty and neither --pid nor --exe was provided"));
        }
        AttachTarget::Exe(trimmed.to_string())
    } else {
        return Err(anyhow!(
            "missing target: pass --pid <pid>, --exe <path>, or set YUMESHELF_GAME_EXE"
        ));
    };

    Ok(LauncherConfig {
        target,
        host_pid,
        timeout_ms,
    })
}

fn wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn query_process_image_path(pid: u32) -> Option<String> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if handle.is_null() {
        return None;
    }
    let _guard = OwnedHandle(handle);

    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };
    if ok == 0 || size == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..size as usize]))
}

fn find_process_by_exe(normalized_target_exe: &str) -> Result<Option<u32>> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Err(anyhow!(
            "CreateToolhelp32Snapshot failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let _snap_guard = OwnedHandle(snap);

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } == 0 {
        return Ok(None);
    }

    let self_pid = std::process::id();
    loop {
        let pid = entry.th32ProcessID;
        if pid != 0 && pid != self_pid {
            if let Some(img_path) = query_process_image_path(pid) {
                if normalize_windows_path(&img_path) == normalized_target_exe {
                    return Ok(Some(pid));
                }
            }
        }
        if unsafe { Process32NextW(snap, &mut entry) } == 0 {
            break;
        }
    }

    Ok(None)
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

fn generate_shutdown_event_name(launcher_pid: u32, target_pid: u32) -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|e| anyhow!("CSPRNG failure: {e}"))?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!(
        "Local\\YumeShelf.BgWin32.Shutdown.{launcher_pid}.{target_pid}.{hex}"
    ))
}

fn delegate_to_helper_x86(
    target_pid: u32,
    host_guard: Option<&OwnedHandle>,
    remaining_timeout_ms: u64,
) -> Result<()> {
    let current_exe = std::env::current_exe()?;
    let helper_path = resolve_colocated_dll_path(&current_exe, HELPER_X86_NAME)?;
    let launcher_pid = std::process::id();
    let event_name = generate_shutdown_event_name(launcher_pid, target_pid)?;

    let event_handle = unsafe {
        CreateEventW(
            std::ptr::null(),
            TRUE,
            FALSE,
            wide_null(&event_name).as_ptr(),
        )
    };
    if event_handle.is_null() {
        return Err(anyhow!(
            "CreateEventW failed for {}: {}",
            event_name,
            std::io::Error::last_os_error()
        ));
    }
    let shutdown_event = OwnedHandle(event_handle);

    let mut child = Command::new(&helper_path)
        .args([
            "--pid",
            &target_pid.to_string(),
            "--host-pid",
            &launcher_pid.to_string(),
            "--shutdown-event",
            &event_name,
            "--timeout-ms",
            &remaining_timeout_ms.to_string(),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .with_context(|| format!("failed to spawn {}", helper_path.display()))?;

    let child_handle = child.as_raw_handle() as HANDLE;
    let mut wait_handles: Vec<HANDLE> = vec![child_handle];
    if let Some(host) = host_guard {
        wait_handles.push(host.0);
    }

    let wait_res = unsafe {
        WaitForMultipleObjects(
            wait_handles.len() as u32,
            wait_handles.as_ptr(),
            FALSE,
            INFINITE,
        )
    };

    if wait_res == WAIT_OBJECT_0 {
        let status = child.wait()?;
        if !status.success() {
            return Err(anyhow!("helper-x86 exited with status {status}"));
        }
        return Ok(());
    }

    // Host exited (WAIT_OBJECT_0 + 1) or wait failed: signal helper-x86 to teardown cleanly.
    unsafe {
        SetEvent(shutdown_event.0);
    }
    let graceful = unsafe { WaitForSingleObject(child_handle, HELPER_SHUTDOWN_TIMEOUT_MS) };
    if graceful != WAIT_OBJECT_0 {
        let _ = child.kill();
    }
    let _ = child.wait();
    Ok(())
}

fn attach_x64(
    target_pid: u32,
    target_guard: &OwnedHandle,
    host_guard: Option<&OwnedHandle>,
    deadline: Instant,
    timeout_ms: u64,
) -> Result<()> {
    let mut wait_handles: Vec<HANDLE> = vec![target_guard.0];
    if let Some(host) = host_guard {
        wait_handles.push(host.0);
    }

    let thread_id = loop {
        if let Some(tid) = find_target_gui_thread(target_pid) {
            break tid;
        }
        if Instant::now() >= deadline {
            return Err(anyhow!(
                "timed out after {}ms waiting for GUI window in PID {}",
                timeout_ms,
                target_pid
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

    let dll_path = resolve_colocated_dll_path(&std::env::current_exe()?, HOOK_DLL_X64_NAME)?;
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

    broadcast_synchronized_unsubclass(target_pid);
    drop(_hook_guard);
    drop(_dll_guard);
    Ok(())
}

fn run() -> Result<()> {
    let config = parse_config(std::env::args(), |k| std::env::var(k).ok())?;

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

    let deadline = Instant::now() + Duration::from_millis(config.timeout_ms);

    let target_pid = match config.target {
        AttachTarget::Pid(pid) => pid,
        AttachTarget::Exe(ref exe_path) => {
            let normalized = normalize_windows_path(exe_path);
            loop {
                if let Some(pid) = find_process_by_exe(&normalized)? {
                    break pid;
                }
                if Instant::now() >= deadline {
                    return Err(anyhow!(
                        "timed out after {}ms waiting for process matching {}",
                        config.timeout_ms,
                        exe_path
                    ));
                }
                if let Some(ref host) = host_guard {
                    let wait_res =
                        unsafe { WaitForSingleObject(host.0, PROCESS_POLL_INTERVAL_MS) };
                    if wait_res == WAIT_OBJECT_0 {
                        return Ok(());
                    } else if wait_res == WAIT_FAILED {
                        return Err(anyhow!(
                            "WaitForSingleObject(host) failed: {}",
                            std::io::Error::last_os_error()
                        ));
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(PROCESS_POLL_INTERVAL_MS as u64));
                }
            }
        }
    };

    let target_handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            FALSE,
            target_pid,
        )
    };
    if target_handle.is_null() {
        return Ok(());
    }
    let target_guard = OwnedHandle(target_handle);

    let mut process_machine: u16 = IMAGE_FILE_MACHINE_UNKNOWN;
    let mut native_machine: u16 = IMAGE_FILE_MACHINE_UNKNOWN;
    let wow_ok = unsafe {
        IsWow64Process2(
            target_guard.0,
            &mut process_machine,
            &mut native_machine,
        )
    };
    if wow_ok == 0 {
        return Err(anyhow!(
            "IsWow64Process2 failed for PID {}: {}",
            target_pid,
            std::io::Error::last_os_error()
        ));
    }

    match classify_target_arch(process_machine) {
        TargetArch::NativeX64 => {
            attach_x64(
                target_pid,
                &target_guard,
                host_guard.as_ref(),
                deadline,
                config.timeout_ms,
            )
        }
        TargetArch::Wow64X86 => {
            let remaining_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64;
            delegate_to_helper_x86(target_pid, host_guard.as_ref(), remaining_ms.max(1))
        }
        TargetArch::Unsupported(machine) => Err(anyhow!(
            "unsupported target process machine architecture: 0x{machine:04x}"
        )),
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("background-win32-launcher error: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_pid_takes_precedence_over_exe_and_env() {
        let cfg = parse_config(
            ["launcher", "--pid", "4321", "--exe", r"C:\Games\App.exe"],
            |k| match k {
                "YUMESHELF_GAME_EXE" => Some(r"C:\Games\Env.exe".into()),
                "YUMESHELF_HOST_PID" => Some("9000".into()),
                _ => None,
            },
        )
        .unwrap();
        assert_eq!(
            cfg,
            LauncherConfig {
                target: AttachTarget::Pid(4321),
                host_pid: Some(9000),
                timeout_ms: DEFAULT_TIMEOUT_MS,
            }
        );
    }

    #[test]
    fn cli_exe_takes_precedence_over_env_and_supports_timeout_override() {
        let cfg = parse_config(
            [
                "launcher",
                "--exe",
                r"C:\Games\Cli.exe",
                "--host-pid",
                "1111",
                "--timeout-ms",
                "5000",
            ],
            |k| match k {
                "YUMESHELF_GAME_EXE" => Some(r"C:\Games\Env.exe".into()),
                "YUMESHELF_HOST_PID" => Some("2222".into()),
                _ => None,
            },
        )
        .unwrap();
        assert_eq!(
            cfg,
            LauncherConfig {
                target: AttachTarget::Exe(r"C:\Games\Cli.exe".into()),
                host_pid: Some(1111),
                timeout_ms: 5000,
            }
        );
    }

    #[test]
    fn falls_back_to_yumeshelf_game_exe_env() {
        let cfg = parse_config(["launcher"], |k| match k {
            "YUMESHELF_GAME_EXE" => Some(r"C:\Games\FromEnv.exe".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            cfg,
            LauncherConfig {
                target: AttachTarget::Exe(r"C:\Games\FromEnv.exe".into()),
                host_pid: None,
                timeout_ms: DEFAULT_TIMEOUT_MS,
            }
        );
    }

    #[test]
    fn normalizes_windows_paths_across_case_separators_whitespace_and_extended_prefix() {
        let expected = r"c:\games\app.exe";
        assert_eq!(normalize_windows_path(r"C:\Games\App.exe"), expected);
        assert_eq!(normalize_windows_path(r"c:\games\app.exe"), expected);
        assert_eq!(normalize_windows_path("C:/Games/App.exe"), expected);
        assert_eq!(normalize_windows_path("  C:\\Games\\App.exe \t\r\n"), expected);
        assert_eq!(normalize_windows_path(r"\\?\C:\Games\App.exe"), expected);
    }

    #[test]
    fn resolves_colocated_dll_path_and_errors_on_missing_parent() {
        let exe = Path::new(r"C:\YumeShelf\addons\background-win32\background-win32-launcher.exe");
        let dll = resolve_colocated_dll_path(exe, HOOK_DLL_X64_NAME).unwrap();
        assert_eq!(
            dll,
            PathBuf::from(r"C:\YumeShelf\addons\background-win32\background-win32-hook-x64.dll")
        );
        assert!(resolve_colocated_dll_path(Path::new("launcher.exe"), HOOK_DLL_X64_NAME).is_err());
    }

    #[test]
    fn dispatches_x64_and_wow64_x86_architectures() {
        assert_eq!(
            classify_target_arch(IMAGE_FILE_MACHINE_UNKNOWN),
            TargetArch::NativeX64
        );
        assert_eq!(
            classify_target_arch(IMAGE_FILE_MACHINE_I386),
            TargetArch::Wow64X86
        );
        assert_eq!(classify_target_arch(0xAA64), TargetArch::Unsupported(0xAA64));
    }
}

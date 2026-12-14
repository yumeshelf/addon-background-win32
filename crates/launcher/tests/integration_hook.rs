use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, SMTO_ABORTIFHUNG, SMTO_NORMAL, WA_INACTIVE, WM_ACTIVATE, WM_ACTIVATEAPP,
    WM_APP, WM_KILLFOCUS, WM_NULL,
};

const WM_PING_TOP: u32 = WM_APP + 1;
const WM_PING_CHILD: u32 = WM_APP + 2;

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().expect("child already taken").id()
    }

    fn take_stdout(&mut self) -> std::process::ChildStdout {
        self.child
            .as_mut()
            .expect("child already taken")
            .stdout
            .take()
            .expect("stdout was not piped")
    }

    fn take_stderr(&mut self) -> std::process::ChildStderr {
        self.child
            .as_mut()
            .expect("child already taken")
            .stderr
            .take()
            .expect("stderr was not piped")
    }

    fn wait_for_exit(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        let child = self.child.as_mut().expect("child already taken");
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let mut bytes = [0u8; 8];
        getrandom::getrandom(&mut bytes).expect("getrandom failed");
        let mut hex = String::with_capacity(16);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let dir = std::env::temp_dir().join(format!("{prefix}-{hex}"));
        fs::create_dir_all(&dir).expect("failed to create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn stage_addon_binaries(stage_dir: &Path) -> PathBuf {
    let root = workspace_root();
    let x64_dir = root.join("target").join("x86_64-pc-windows-msvc").join("release");
    let x86_dir = root.join("target").join("i686-pc-windows-msvc").join("release");

    let copies = [
        (x64_dir.join("background-win32-launcher.exe"), "background-win32-launcher.exe"),
        (x64_dir.join("background_win32_hook.dll"), "background-win32-hook-x64.dll"),
        (x86_dir.join("background-win32-helper-x86.exe"), "background-win32-helper-x86.exe"),
        (x86_dir.join("background_win32_hook.dll"), "background-win32-hook-x86.dll"),
    ];

    for (src, dst_name) in copies {
        assert!(
            src.exists(),
            "missing built artifact {} (run dual-arch release builds first)",
            src.display()
        );
        fs::copy(&src, stage_dir.join(dst_name))
            .unwrap_or_else(|e| panic!("failed to copy {} -> {}: {e}", src.display(), dst_name));
    }

    stage_dir.join("background-win32-launcher.exe")
}

fn dummy_app_binary(is_x86: bool) -> PathBuf {
    let root = workspace_root();
    let target = if is_x86 {
        "i686-pc-windows-msvc"
    } else {
        "x86_64-pc-windows-msvc"
    };
    let exe = root.join("target").join(target).join("release").join("dummy-win32-app.exe");
    assert!(
        exe.exists(),
        "missing built dummy-win32-app at {}",
        exe.display()
    );
    exe
}

struct DummyReady {
    pid: u32,
    hwnd: HWND,
    child_hwnd: HWND,
}

fn spawn_line_reader(stdout: std::process::ChildStdout) -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    rx
}

fn spawn_stderr_collector(mut stderr: std::process::ChildStderr) -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = String::new();
        let _ = stderr.read_to_string(&mut buf);
        let _ = tx.send(buf);
    });
    rx
}

fn read_ready_line(rx: &Receiver<String>, timeout: Duration) -> DummyReady {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            panic!("timed out waiting for READY line from dummy-win32-app");
        }
        let line = rx
            .recv_timeout(remaining)
            .expect("dummy-win32-app closed stdout before READY");
        if let Some(rest) = line.strip_prefix("READY ") {
            let mut pid = 0u32;
            let mut hwnd = 0usize;
            let mut child_hwnd = 0usize;
            for part in rest.split_whitespace() {
                if let Some(v) = part.strip_prefix("pid=") {
                    pid = v.parse().unwrap();
                } else if let Some(v) = part.strip_prefix("hwnd=") {
                    hwnd = v.parse().unwrap();
                } else if let Some(v) = part.strip_prefix("child_hwnd=") {
                    child_hwnd = v.parse().unwrap();
                }
            }
            assert!(pid != 0 && hwnd != 0 && child_hwnd != 0, "malformed READY line: {line}");
            return DummyReady {
                pid,
                hwnd: hwnd as HWND,
                child_hwnd: child_hwnd as HWND,
            };
        }
    }
}

fn send_msg(hwnd: HWND, msg: u32, wparam: usize, lparam: isize) -> bool {
    let mut _res: usize = 0;
    let ok = unsafe {
        SendMessageTimeoutW(
            hwnd,
            msg,
            wparam,
            lparam,
            SMTO_NORMAL | SMTO_ABORTIFHUNG,
            2000,
            &mut _res,
        )
    };
    ok != 0
}

fn wait_for_line(rx: &Receiver<String>, expected: &str, timeout: Duration) -> Vec<String> {
    let deadline = Instant::now() + timeout;
    let mut seen = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            panic!("timed out waiting for '{expected}'; seen lines: {seen:?}");
        }
        match rx.recv_timeout(remaining) {
            Ok(line) => {
                let matched = line.trim() == expected;
                seen.push(line);
                if matched {
                    return seen;
                }
            }
            Err(_) => {
                panic!("channel closed/timed out waiting for '{expected}'; seen lines: {seen:?}");
            }
        }
    }
}

fn drain_lines(rx: &Receiver<String>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(line) = rx.try_recv() {
        out.push(line);
    }
    out
}

fn dir_entries(dir: &Path) -> HashSet<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect()
}

fn wait_until_hook_active(hwnd: HWND, rx: &Receiver<String>, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        drain_lines(rx);
        assert!(send_msg(hwnd, WM_KILLFOCUS, 0, 0), "WM_KILLFOCUS send failed");
        assert!(send_msg(hwnd, WM_PING_TOP, 0, 0), "WM_PING_TOP send failed");
        let lines = wait_for_line(rx, "PONG TOP", Duration::from_secs(2));
        if !lines.iter().any(|l| l == "EVENT WM_KILLFOCUS") {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for focus-loss hook to become active");
}

fn run_attach_and_target_exit_scenario(is_x86: bool, use_exe_env: bool) {
    let stage_dir = TempDirGuard::new("bgwin32-stage");
    let launcher_exe = stage_addon_binaries(stage_dir.path());

    let game_dir = TempDirGuard::new("bgwin32-game");
    let staged_dummy = game_dir.path().join("dummy-target.exe");
    fs::copy(dummy_app_binary(is_x86), &staged_dummy).unwrap();
    let entries_before = dir_entries(game_dir.path());

    let mut dummy = ChildGuard::new(
        Command::new(&staged_dummy)
            .stdout(Stdio::piped())
            .spawn()
            .expect("failed to spawn dummy-win32-app"),
    );
    let dummy_rx = spawn_line_reader(dummy.take_stdout());
    let ready = read_ready_line(&dummy_rx, Duration::from_secs(10));

    let mut cmd = Command::new(&launcher_exe);
    cmd.current_dir(std::env::temp_dir())
        .stderr(Stdio::piped());
    if use_exe_env {
        cmd.env("YUMESHELF_GAME_EXE", &staged_dummy);
    } else {
        cmd.args(["--pid", &ready.pid.to_string()]);
    }
    let mut launcher = ChildGuard::new(cmd.spawn().expect("failed to spawn launcher"));
    let launcher_stderr = spawn_stderr_collector(launcher.take_stderr());

    wait_until_hook_active(ready.hwnd, &dummy_rx, Duration::from_secs(10));

    // Spawn a second focus-stealer window and also dispatch explicit focus-loss messages.
    let mut stealer = ChildGuard::new(
        Command::new(dummy_app_binary(false))
            .arg("--focus-stealer")
            .stdout(Stdio::piped())
            .spawn()
            .expect("failed to spawn focus stealer"),
    );
    let stealer_rx = spawn_line_reader(stealer.take_stdout());
    let _ = read_ready_line(&stealer_rx, Duration::from_secs(5));

    drain_lines(&dummy_rx);
    assert!(send_msg(ready.hwnd, WM_KILLFOCUS, 0, 0));
    assert!(send_msg(ready.hwnd, WM_ACTIVATE, WA_INACTIVE as usize, 0));
    assert!(send_msg(ready.hwnd, WM_ACTIVATEAPP, 0, 0));
    assert!(send_msg(ready.hwnd, WM_PING_TOP, 0, 0));
    let lines = wait_for_line(&dummy_rx, "PONG TOP", Duration::from_secs(3));
    assert!(
        !lines.iter().any(|l| l.starts_with("EVENT WM_KILLFOCUS")
            || l.starts_with("EVENT WM_ACTIVATE_INACTIVE")
            || l.starts_with("EVENT WM_ACTIVATEAPP_FALSE")),
        "focus-loss event leaked while hooked: {lines:?}"
    );

    // Zero files written into game directory.
    assert_eq!(dir_entries(game_dir.path()), entries_before);

    // Target-exit teardown: kill dummy app and confirm launcher exits cleanly (0).
    dummy.kill_and_wait();
    let status = launcher.wait_for_exit(Duration::from_secs(10)).unwrap_or_else(|| {
        launcher.kill_and_wait();
        let err = launcher_stderr.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
        panic!("launcher timed out on target exit; stderr:\n{err}");
    });
    let err = launcher_stderr.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    assert!(
        status.success(),
        "launcher exited with {status} on target exit; stderr:\n{err}"
    );
}

fn run_live_target_host_exit_teardown(is_x86: bool) {
    let stage_dir = TempDirGuard::new("bgwin32-stage-host");
    let launcher_exe = stage_addon_binaries(stage_dir.path());

    let mut dummy = ChildGuard::new(
        Command::new(dummy_app_binary(is_x86))
            .stdout(Stdio::piped())
            .spawn()
            .expect("failed to spawn dummy-win32-app"),
    );
    let dummy_rx = spawn_line_reader(dummy.take_stdout());
    let ready = read_ready_line(&dummy_rx, Duration::from_secs(10));

    // Simulated YumeShelf host process.
    let mut sim_host = ChildGuard::new(
        Command::new(dummy_app_binary(false))
            .stdout(Stdio::piped())
            .spawn()
            .expect("failed to spawn simulated host"),
    );
    let sim_host_rx = spawn_line_reader(sim_host.take_stdout());
    let _ = read_ready_line(&sim_host_rx, Duration::from_secs(5));

    let mut launcher = ChildGuard::new(
        Command::new(&launcher_exe)
            .current_dir(std::env::temp_dir())
            .args(["--pid", &ready.pid.to_string()])
            .env("YUMESHELF_HOST_PID", sim_host.id().to_string())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn launcher"),
    );
    let launcher_stderr = spawn_stderr_collector(launcher.take_stderr());

    wait_until_hook_active(ready.hwnd, &dummy_rx, Duration::from_secs(10));

    // Force CallWndProc to lazily subclass the child HWND while the hook is active.
    assert!(send_msg(ready.child_hwnd, WM_NULL, 0, 0));
    assert!(send_msg(ready.child_hwnd, WM_PING_CHILD, 0, 0));
    let _ = wait_for_line(&dummy_rx, "PONG CHILD", Duration::from_secs(3));

    // Terminate simulated host while dummy Win32 window remains open.
    sim_host.kill_and_wait();

    // Await launcher clean exit (0) within bounded timeout.
    let status = launcher.wait_for_exit(Duration::from_secs(10)).unwrap_or_else(|| {
        launcher.kill_and_wait();
        let err = launcher_stderr.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
        panic!("launcher timed out on host exit; stderr:\n{err}");
    });
    let err = launcher_stderr.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    assert!(
        status.success(),
        "launcher exited with {status} on host exit; stderr:\n{err}"
    );

    // Post-teardown verification: both top-level and child HWNDs remain responsive without crashing,
    // and focus-loss events resume cleanly.
    drain_lines(&dummy_rx);
    assert!(send_msg(ready.child_hwnd, WM_PING_CHILD, 0, 0), "child HWND unresponsive after teardown");
    let _ = wait_for_line(&dummy_rx, "PONG CHILD", Duration::from_secs(3));

    assert!(send_msg(ready.hwnd, WM_KILLFOCUS, 0, 0));
    assert!(send_msg(ready.hwnd, WM_ACTIVATE, WA_INACTIVE as usize, 0));
    assert!(send_msg(ready.hwnd, WM_ACTIVATEAPP, 0, 0));
    assert!(send_msg(ready.hwnd, WM_PING_TOP, 0, 0));
    let lines = wait_for_line(&dummy_rx, "PONG TOP", Duration::from_secs(3));
    assert!(
        lines.iter().any(|l| l == "EVENT WM_KILLFOCUS"),
        "expected WM_KILLFOCUS after teardown; got {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l == "EVENT WM_ACTIVATE_INACTIVE"),
        "expected WM_ACTIVATE_INACTIVE after teardown; got {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l == "EVENT WM_ACTIVATEAPP_FALSE"),
        "expected WM_ACTIVATEAPP_FALSE after teardown; got {lines:?}"
    );
}

#[test]
fn x64_attach_pid_suppresses_focus_loss_and_exits_on_target_exit() {
    run_attach_and_target_exit_scenario(false, false);
}

#[test]
fn x64_attach_exe_env_suppresses_focus_loss_and_exits_on_target_exit() {
    run_attach_and_target_exit_scenario(false, true);
}

#[test]
fn x86_attach_pid_suppresses_focus_loss_and_exits_on_target_exit() {
    run_attach_and_target_exit_scenario(true, false);
}

#[test]
fn x86_attach_exe_env_suppresses_focus_loss_and_exits_on_target_exit() {
    run_attach_and_target_exit_scenario(true, true);
}

#[test]
fn x64_live_target_host_exit_teardown_unsubclasses_top_and_child_hwnds() {
    run_live_target_host_exit_teardown(false);
}

#[test]
fn x86_live_target_host_exit_teardown_unsubclasses_top_and_child_hwnds() {
    run_live_target_host_exit_teardown(true);
}

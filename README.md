# Background Runner (Win32 Hook)

Opt-in Windows companion add-on for YumeShelf that prevents unfocused Win32 games (Unity, Wolf RPG, Ren'Py, DirectX, classic RPG Maker) from pausing when their window loses focus.

## How It Works

1. `background-win32-launcher.exe` (x64) attaches to the target game by `--pid` or by polling for `--exe` / `YUMESHELF_GAME_EXE`.
2. It checks the target process architecture via `IsWow64Process2`:
   - 64-bit targets load `background-win32-hook-x64.dll` directly.
   - 32-bit WOW64 targets delegate to `background-win32-helper-x86.exe` and `background-win32-hook-x86.dll`.
3. Once a target GUI thread is discovered, the companion installs a thread-scoped `SetWindowsHookExW(WH_CALLWNDPROC)` hook (never a global hook) and subclasses target windows via `SetWindowSubclass`.
4. The subclass suppresses `WM_KILLFOCUS`, `WM_ACTIVATE` (`WA_INACTIVE`), and `WM_ACTIVATEAPP` (`0`) without writing any files into the game directory.
5. When either the game process or `YUMESHELF_HOST_PID` exits, the companion broadcasts a synchronized unsubclass message (`YumeShelf.BackgroundWin32.Unsubclass`) to every target UI thread before calling `UnhookWindowsHookEx` and exiting.

## Build

Requires Rust with `x86_64-pc-windows-msvc` and `i686-pc-windows-msvc` targets:

```powershell
cargo test --workspace
cargo build --release --target x86_64-pc-windows-msvc
cargo build --release --target i686-pc-windows-msvc -p background-win32-hook -p background-win32-helper-x86
```

## License

MIT

# Background Runner (Win32 Hook)

Windows companion add-on for [YumeShelf](https://github.com/yumeshelf/YumeShelf) that keeps Win32 games running when their window loses focus.

## Supported Engines

Unity, Wolf RPG, Ren'Py, Unreal Engine, Godot, Flash, and classic RPG Maker (XP, VX, VX Ace, 2000, 2003).

## How It Works

- Runs as a companion process alongside the game without writing files into the game directory.
- Detects whether the game is 64-bit or 32-bit and loads the matching hook DLL (`x64` or `x86`), scoped to the game's UI threads rather than a system-wide hook.
- Suppresses focus-loss window messages (`WM_KILLFOCUS`, `WM_ACTIVATE`, `WM_ACTIVATEAPP`) so the game continues running in the background.
- Unhooks and exits automatically when either the game or YumeShelf closes.

## Build

Requires Rust with the `x86_64-pc-windows-msvc` and `i686-pc-windows-msvc` targets:

```powershell
cargo test --workspace
cargo build --release --target x86_64-pc-windows-msvc
cargo build --release --target i686-pc-windows-msvc -p background-win32-hook -p background-win32-helper-x86
```

## License

MIT

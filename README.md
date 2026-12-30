# SSH Image Paste

A fast Rust Windows system-tray daemon that lets you press normal `Ctrl+V` (or `Ctrl+Shift+V`) or drag-and-drop any local file(s) into Windows Terminal (and WezTerm, Alacritty, mintty) when an SSH session is active.

It keeps a pre-warmed persistent `ssh.exe` worker per active host, streams clipboard screenshots (`CF_DIB` -> PNG) or any copied/dropped local file(s) directly to `/tmp/clip-...` or `/tmp/drop-HHMMSS-<name>` (with `umask 077` so it is `0600`), puts the remote path(s) in the Windows clipboard, and sends an atomic `Ctrl+V` paste into the terminal.

## Build

```powershell
.\build.ps1
```

## Run

```powershell
Start-Process .\SshImgPaste.exe
```

Look for the green dot icon in the Windows system tray:
- Right-click to see detected `ssh.exe` sessions, pause/resume, copy the last uploaded path, or manually pin a target host from `~/.ssh/config`.

## Auto-start on Login

```powershell
.\install-startup.ps1
```

To remove auto-start:

```powershell
.\install-startup.ps1 -Uninstall
```

## Notes

- Uses `ssh.exe -o BatchMode=yes`, so your SSH host needs key-based authentication (`ssh-agent` or passwordless/key auth).
- Supports clipboard screenshots/bitmaps (`CF_DIB`) and copying or dragging any regular local file(s) (single or multiple).
- **Portable SSH vs. local separation**:
  - Separate local terminal windows always pass `Ctrl+V` through untouched.
  - **SSH-only terminal windows**: `Ctrl+V` uploads automatically even if `tmux` changes the tab title.
  - **Mixed terminal windows** (local + SSH tabs in the same Windows Terminal window): `Ctrl+V` and File Explorer drag-and-drop only upload when the active tab title matches an SSH host (so local tabs like CLI agents or PowerShell keep normal pasting/dropping). Use `Ctrl+Shift+V` (or hold `Shift` while dragging) to explicitly upload to the active SSH host even if `tmux` hides the hostname.
- **Zero-CPU idle & clean teardown**: Sleeps with 0% CPU when no SSH session is active and no terminal is focused (waking via `EVENT_SYSTEM_FOREGROUND`), verifies worker readiness with a `READY` handshake, reaps dead/idle workers, and binds workers to a Windows Job Object (`KILL_ON_JOB_CLOSE`).
- **Optional `--auto-exit`**: Pass `.\SshImgPaste.exe --auto-exit` if you want the tray daemon itself to exit after 60s with no active SSH sessions.

use std::mem::zeroed;
use std::path::Path;

use windows_sys::Win32::Foundation::{CloseHandle, HWND, POINT};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetAncestor, GetCursorPos, GetForegroundWindow, GetWindowTextW, GetWindowThreadProcessId,
    WindowFromPoint, GA_ROOT,
};

pub fn is_supported_terminal(hwnd: HWND) -> Option<(u32, String)> {
    unsafe {
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return None;
        }

        let proc_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if proc_handle.is_null() {
            return None;
        }

        let mut exe_buf = [0u16; 520];
        let mut exe_len = exe_buf.len() as u32;
        let ok = QueryFullProcessImageNameW(proc_handle, 0, exe_buf.as_mut_ptr(), &mut exe_len);
        CloseHandle(proc_handle);
        if ok == 0 || exe_len == 0 {
            return None;
        }

        let exe_path = String::from_utf16_lossy(&exe_buf[..exe_len as usize]);
        let stem = Path::new(&exe_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");

        let supported = stem.eq_ignore_ascii_case("WindowsTerminal")
            || stem.eq_ignore_ascii_case("wezterm-gui")
            || stem.eq_ignore_ascii_case("alacritty")
            || stem.eq_ignore_ascii_case("mintty");
        if !supported {
            return None;
        }

        let mut title_buf = [0u16; 512];
        let tlen = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
        let title = if tlen > 0 {
            String::from_utf16_lossy(&title_buf[..tlen as usize])
        } else {
            String::new()
        };
        Some((pid, title))
    }
}

pub fn is_terminal_focused() -> bool {
    let fg = unsafe { GetForegroundWindow() };
    !fg.is_null() && is_supported_terminal(fg).is_some()
}

pub fn root_window_at_cursor() -> Option<HWND> {
    unsafe {
        let mut pt: POINT = zeroed();
        if GetCursorPos(&mut pt) == 0 {
            return None;
        }
        let under = WindowFromPoint(pt);
        if under.is_null() {
            return None;
        }
        let root = GetAncestor(under, GA_ROOT);
        if root.is_null() {
            None
        } else {
            Some(root)
        }
    }
}

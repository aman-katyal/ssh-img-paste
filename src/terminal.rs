use std::mem::zeroed;
use std::path::Path;

use windows_sys::Win32::Foundation::{CloseHandle, HWND, LPARAM, POINT, RECT};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetAncestor, GetCursorPos, GetForegroundWindow, GetWindowLongW, GetWindowRect,
    GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible, WindowFromPoint, GA_ROOT,
    GWL_EXSTYLE, WS_EX_TOOLWINDOW, WS_EX_TRANSPARENT,
};

pub fn process_stem_for_hwnd(hwnd: HWND) -> Option<(u32, String)> {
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
            .unwrap_or("")
            .to_string();
        if stem.is_empty() {
            None
        } else {
            Some((pid, stem))
        }
    }
}

pub fn is_supported_terminal(hwnd: HWND) -> Option<(u32, String)> {
    let (pid, stem) = process_stem_for_hwnd(hwnd)?;
    let supported = stem.eq_ignore_ascii_case("WindowsTerminal")
        || stem.eq_ignore_ascii_case("wezterm-gui")
        || stem.eq_ignore_ascii_case("alacritty")
        || stem.eq_ignore_ascii_case("mintty");
    if !supported {
        return None;
    }

    unsafe {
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

pub fn is_file_source_window(hwnd: HWND) -> bool {
    let Some((_pid, stem)) = process_stem_for_hwnd(hwnd) else {
        return false;
    };
    stem.eq_ignore_ascii_case("explorer")
        || stem.eq_ignore_ascii_case("Files")
        || stem.eq_ignore_ascii_case("Everything")
        || stem.eq_ignore_ascii_case("7zFM")
        || stem.eq_ignore_ascii_case("OneCommander")
        || stem.eq_ignore_ascii_case("Totalcmd")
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

struct HitTestState {
    pt: POINT,
    skip_hwnd: HWND,
    found: Option<(HWND, u32, String)>,
}

unsafe extern "system" fn enum_windows_cb(hwnd: HWND, lparam: LPARAM) -> i32 {
    let state = &mut *(lparam as *mut HitTestState);
    if hwnd == state.skip_hwnd || IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
        return 1;
    }

    let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
    if (ex_style & (WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW)) != 0 {
        return 1;
    }

    let mut r: RECT = zeroed();
    if GetWindowRect(hwnd, &mut r) == 0 {
        return 1;
    }
    if state.pt.x < r.left
        || state.pt.x > r.right
        || state.pt.y < r.top
        || state.pt.y > r.bottom
    {
        return 1;
    }

    if let Some((pid, title)) = is_supported_terminal(hwnd) {
        state.found = Some((hwnd, pid, title));
    }
    0
}

pub fn terminal_window_at_point(pt: POINT, skip_hwnd: HWND) -> Option<(HWND, u32, String)> {
    let mut state = HitTestState {
        pt,
        skip_hwnd,
        found: None,
    };
    unsafe {
        EnumWindows(Some(enum_windows_cb), &mut state as *mut _ as LPARAM);
    }
    state.found
}

use std::ffi::OsStr;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::Ordering;

use windows_sys::Win32::Foundation::{HWND, POINT};
use windows_sys::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, DeleteObject, GetDC, ReleaseDC, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, DIB_RGB_COLORS,
};
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_ERROR, NIIF_INFO, NIM_ADD,
    NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreateMenu, CreatePopupMenu, DestroyMenu, DestroyWindow,
    GetCursorPos, SetForegroundWindow, TrackPopupMenu, HICON, ICONINFO, MF_CHECKED, MF_GRAYED,
    MF_POPUP, MF_SEPARATOR, MF_STRING, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, WM_APP,
};

use crate::clipboard::set_clipboard_text;
use crate::AppState;

pub const WM_TRAY_ICON: u32 = WM_APP + 1;
const TRAY_ICON_ID: u32 = 1;

const CMD_PAUSE: u32 = 1001;
const CMD_COPY_LAST: u32 = 1002;
const CMD_EXIT: u32 = 1003;
const CMD_HOST_AUTO: u32 = 2000;
const CMD_HOST_BASE: u32 = 2001;

pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub fn copy_wide_slice(dst: &mut [u16], s: &str) {
    let wide: Vec<u16> = OsStr::new(s).encode_wide().collect();
    let len = wide.len().min(dst.len().saturating_sub(1));
    if len > 0 {
        dst[..len].copy_from_slice(&wide[..len]);
    }
    if !dst.is_empty() {
        dst[len] = 0;
    }
}

pub fn create_circle_icon(r: u8, g: u8, b: u8) -> HICON {
    unsafe {
        let mut bmi: BITMAPINFO = zeroed();
        bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = 16;
        bmi.bmiHeader.biHeight = -16;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        let mut bits: *mut std::ffi::c_void = null_mut();
        let hdc = GetDC(null_mut());
        let hbm_color = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        ReleaseDC(null_mut(), hdc);

        if hbm_color.is_null() || bits.is_null() {
            return null_mut();
        }

        let pixels = std::slice::from_raw_parts_mut(bits as *mut u32, 16 * 16);
        let fill = (0xFFu32 << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
        let border = 0xFF28_2828u32;

        for y in 0..16 {
            for x in 0..16 {
                let dx = (x as f32) - 7.5;
                let dy = (y as f32) - 7.5;
                let d2 = dx * dx + dy * dy;
                pixels[y * 16 + x] = if d2 <= 25.0 {
                    fill
                } else if d2 <= 36.0 {
                    border
                } else {
                    0
                };
            }
        }

        let mask_bits = [0u16; 16];
        let hbm_mask = CreateBitmap(
            16,
            16,
            1,
            1,
            mask_bits.as_ptr() as *const std::ffi::c_void,
        );

        let ii = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: hbm_mask,
            hbmColor: hbm_color,
        };
        let hicon = CreateIconIndirect(&ii);
        DeleteObject(hbm_color);
        if !hbm_mask.is_null() {
            DeleteObject(hbm_mask);
        }
        hicon
    }
}

pub fn add_tray_icon(hwnd: HWND, icon: HICON, tip: &str) {
    unsafe {
        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_ICON;
        nid.hIcon = icon;
        copy_wide_slice(&mut nid.szTip, tip);
        Shell_NotifyIconW(NIM_ADD, &nid);
    }
}

pub fn remove_tray_icon(hwnd: HWND) {
    unsafe {
        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

pub fn update_tray_icon(state: &AppState, icon: HICON, tip: &str) {
    let hwnd = state.hwnd.load(Ordering::Relaxed) as HWND;
    if hwnd.is_null() {
        return;
    }
    unsafe {
        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_ICON | NIF_TIP;
        nid.hIcon = icon;
        copy_wide_slice(&mut nid.szTip, tip);
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
}

pub fn show_balloon(state: &AppState, title: &str, msg: &str, is_error: bool) {
    let hwnd = state.hwnd.load(Ordering::Relaxed) as HWND;
    if hwnd.is_null() {
        return;
    }
    unsafe {
        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_INFO;
        copy_wide_slice(&mut nid.szInfoTitle, title);
        copy_wide_slice(&mut nid.szInfo, msg);
        nid.dwInfoFlags = if is_error { NIIF_ERROR } else { NIIF_INFO };
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
}

pub fn reset_idle_state(state: &AppState) {
    state.is_uploading.store(false, Ordering::Release);
    if state.paused.load(Ordering::Relaxed) {
        update_tray_icon(state, state.icon_paused, "SSH Image Paste (Paused)");
    } else {
        update_tray_icon(state, state.icon_active, "SSH Image Paste (Active)");
    }
}

pub fn show_context_menu(state: &AppState, hwnd: HWND) {
    unsafe {
        let menu = CreatePopupMenu();
        let host_submenu = CreateMenu();

        let session_count = state.sessions.read().map(|s| s.sessions.len()).unwrap_or(0);
        let manual = state.manual_host.read().ok().and_then(|m| m.clone());
        let mode_label = manual.as_deref().unwrap_or("Auto");
        let status_text = format!("SSH sessions: {} | Target: {}", session_count, mode_label);
        let status_w = to_wide(&status_text);
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, status_w.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, null());

        let pause_text = if state.paused.load(Ordering::Relaxed) {
            "Resume"
        } else {
            "Pause"
        };
        let pause_w = to_wide(pause_text);
        AppendMenuW(menu, MF_STRING, CMD_PAUSE as usize, pause_w.as_ptr());

        let auto_w = to_wide("Auto-detect (Recommended)");
        let auto_flags = MF_STRING | if manual.is_none() { MF_CHECKED } else { 0 };
        AppendMenuW(
            host_submenu,
            auto_flags,
            CMD_HOST_AUTO as usize,
            auto_w.as_ptr(),
        );
        AppendMenuW(host_submenu, MF_SEPARATOR, 0, null());

        let hosts = state
            .config_cache
            .lock()
            .map(|mut c| c.get_entries())
            .unwrap_or_default();

        for (i, entry) in hosts.iter().enumerate() {
            let alias_w = to_wide(&entry.alias);
            let checked = manual
                .as_deref()
                .map_or(false, |m| m.eq_ignore_ascii_case(&entry.alias));
            let flags = MF_STRING | if checked { MF_CHECKED } else { 0 };
            AppendMenuW(
                host_submenu,
                flags,
                (CMD_HOST_BASE as usize) + i,
                alias_w.as_ptr(),
            );
        }

        let target_w = to_wide("Target Host");
        AppendMenuW(menu, MF_POPUP, host_submenu as usize, target_w.as_ptr());

        let has_last = state
            .last_remote_path
            .lock()
            .map(|l| l.is_some())
            .unwrap_or(false);
        let copy_flags = MF_STRING | if has_last { 0 } else { MF_GRAYED };
        let copy_w = to_wide("Copy Last Path");
        AppendMenuW(menu, copy_flags, CMD_COPY_LAST as usize, copy_w.as_ptr());

        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        let exit_w = to_wide("Exit");
        AppendMenuW(menu, MF_STRING, CMD_EXIT as usize, exit_w.as_ptr());

        let mut pt: POINT = zeroed();
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        ) as u32;

        DestroyMenu(host_submenu);
        DestroyMenu(menu);

        if cmd == CMD_PAUSE {
            let next = !state.paused.load(Ordering::Relaxed);
            state.paused.store(next, Ordering::Relaxed);
            reset_idle_state(state);
        } else if cmd == CMD_COPY_LAST {
            if let Ok(last) = state.last_remote_path.lock() {
                if let Some(ref p) = *last {
                    let _ = set_clipboard_text(p);
                }
            }
        } else if cmd == CMD_HOST_AUTO {
            if let Ok(mut m) = state.manual_host.write() {
                *m = None;
            }
        } else if cmd >= CMD_HOST_BASE {
            let idx = (cmd - CMD_HOST_BASE) as usize;
            if let Some(entry) = hosts.get(idx) {
                if let Ok(mut m) = state.manual_host.write() {
                    *m = Some(entry.alias.clone());
                }
            }
        } else if cmd == CMD_EXIT {
            DestroyWindow(hwnd);
        }
    }
}

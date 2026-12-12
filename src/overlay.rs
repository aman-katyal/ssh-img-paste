use std::mem::zeroed;
use std::ptr::{null, null_mut};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, FillRect, InvalidateRect,
    SetBkMode, SetTextColor, DT_CENTER, DT_END_ELLIPSIS, DT_SINGLELINE, DT_VCENTER, PAINTSTRUCT,
    TRANSPARENT,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_LBUTTON};
use windows_sys::Win32::UI::Shell::{DragAcceptFiles, DragFinish, HDROP};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, FindWindowW, GetAncestor, GetCursorPos, GetWindowRect,
    KillTimer, RegisterClassW, SetForegroundWindow, SetLayeredWindowAttributes, SetTimer,
    SetWindowPos, ShowWindow, WindowFromPoint, GA_ROOT, HWND_TOPMOST, LWA_ALPHA, SWP_NOACTIVATE,
    SW_HIDE, SW_SHOWNOACTIVATE, WM_DROPFILES, WM_PAINT, WNDCLASSW, WS_EX_ACCEPTFILES,
    WS_EX_LAYERED, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
};

use crate::clipboard::{collect_hdrop_files, PastePayload};
use crate::ssh::resolve_target;
use crate::terminal::{is_supported_terminal, root_window_at_cursor};
use crate::tray::{show_balloon, to_wide};
use crate::{start_upload_payload, AppState, APP_STATE};

pub const TIMER_DRAG_POLL: usize = 1;

pub unsafe fn create_overlay_window(hinstance: HINSTANCE) -> HWND {
    let overlay_class = to_wide("SshImgPasteDropOverlay");
    let mut owc: WNDCLASSW = zeroed();
    owc.lpfnWndProc = Some(overlay_wnd_proc);
    owc.hInstance = hinstance;
    owc.lpszClassName = overlay_class.as_ptr();
    RegisterClassW(&owc);

    let overlay_hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_ACCEPTFILES | WS_EX_TOOLWINDOW,
        overlay_class.as_ptr(),
        overlay_class.as_ptr(),
        WS_POPUP,
        0,
        0,
        200,
        100,
        null_mut(),
        null_mut(),
        hinstance,
        null(),
    );
    SetLayeredWindowAttributes(overlay_hwnd, 0, 185, LWA_ALPHA);
    DragAcceptFiles(overlay_hwnd, 1);
    overlay_hwnd
}

pub fn hide_overlay(state: &AppState) {
    let overlay = state.overlay_hwnd.load(Ordering::Relaxed) as HWND;
    if !overlay.is_null() {
        unsafe { ShowWindow(overlay, SW_HIDE) };
    }
    if let Ok(mut dt) = state.drop_target.lock() {
        *dt = None;
    }
}

pub fn stop_drag_poll(state: &AppState, main_hwnd: HWND) {
    unsafe { KillTimer(main_hwnd, TIMER_DRAG_POLL) };
    hide_overlay(state);
}

pub fn handle_drag_start(state: &AppState, main_hwnd: HWND) {
    if state.paused.load(Ordering::Relaxed) || state.is_uploading.load(Ordering::Relaxed) {
        return;
    }

    let started_in_terminal = root_window_at_cursor()
        .and_then(is_supported_terminal)
        .is_some();
    if started_in_terminal {
        return;
    }

    let has_any_target = state
        .manual_host
        .read()
        .map(|m| m.is_some())
        .unwrap_or(false)
        || state
            .sessions
            .read()
            .map(|s| !s.sessions.is_empty())
            .unwrap_or(false);
    if has_any_target {
        unsafe { SetTimer(main_hwnd, TIMER_DRAG_POLL, 50, None) };
    }
}

fn is_ole_drag_active() -> bool {
    let class = to_wide("SysDragImage");
    unsafe { !FindWindowW(class.as_ptr(), null()).is_null() }
}

pub fn poll_drag_hover(state: &AppState, main_hwnd: HWND) {
    unsafe {
        if (GetAsyncKeyState(VK_LBUTTON as i32) as u16 & 0x8000) == 0 {
            stop_drag_poll(state, main_hwnd);
            return;
        }
        if !is_ole_drag_active() {
            hide_overlay(state);
            return;
        }

        let mut pt: POINT = zeroed();
        if GetCursorPos(&mut pt) == 0 {
            return;
        }

        let under = WindowFromPoint(pt);
        if under.is_null() {
            hide_overlay(state);
            return;
        }
        let root = GetAncestor(under, GA_ROOT);
        let overlay = state.overlay_hwnd.load(Ordering::Relaxed) as HWND;

        let term_hwnd = if root == overlay {
            let existing = state
                .drop_target
                .lock()
                .ok()
                .and_then(|dt| dt.as_ref().map(|(_, h)| *h as HWND));
            match existing {
                Some(h) => {
                    let mut r: RECT = zeroed();
                    if GetWindowRect(h, &mut r) != 0
                        && pt.x >= r.left
                        && pt.x <= r.right
                        && pt.y >= r.top
                        && pt.y <= r.bottom
                    {
                        h
                    } else {
                        hide_overlay(state);
                        return;
                    }
                }
                None => {
                    hide_overlay(state);
                    return;
                }
            }
        } else {
            root
        };

        let Some((term_pid, title)) = is_supported_terminal(term_hwnd) else {
            hide_overlay(state);
            return;
        };

        let target = {
            let sessions = state.sessions.read().ok();
            let manual = state.manual_host.read().ok();
            match (sessions, manual) {
                (Some(snap), Some(m)) => resolve_target(&title, term_pid, &snap, m.as_deref(), true),
                _ => None,
            }
        };

        let Some(target) = target else {
            hide_overlay(state);
            return;
        };

        let mut r: RECT = zeroed();
        if GetWindowRect(term_hwnd, &mut r) == 0 {
            hide_overlay(state);
            return;
        }

        let x = r.left + 8;
        let y = r.top + 44;
        let w = (r.right - r.left - 16).max(160);
        let h = (r.bottom - r.top - 52).max(80);

        if let Ok(mut txt) = state.overlay_text.lock() {
            *txt = format!("Drop file(s) to upload -> {}:/tmp/", target.display_name);
        }
        if let Ok(mut dt) = state.drop_target.lock() {
            *dt = Some((target, term_hwnd as isize));
        }

        SetWindowPos(overlay, HWND_TOPMOST, x, y, w, h, SWP_NOACTIVATE);
        InvalidateRect(overlay, null(), 1);
        ShowWindow(overlay, SW_SHOWNOACTIVATE);
    }
}

unsafe extern "system" fn overlay_wnd_proc(
    hwnd: HWND,
    msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    if let Some(state) = APP_STATE.get() {
        match msg {
            WM_PAINT => {
                let mut ps: PAINTSTRUCT = zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                let brush = CreateSolidBrush(0x0024_1C18);
                FillRect(hdc, &ps.rcPaint, brush);
                DeleteObject(brush);

                SetBkMode(hdc, TRANSPARENT as i32);
                SetTextColor(hdc, 0x00F0_F0F0);
                let text = state
                    .overlay_text
                    .lock()
                    .map(|t| t.clone())
                    .unwrap_or_else(|_| "Drop file(s) to upload".to_string());
                let mut wide = to_wide(&text);
                let mut rect = ps.rcPaint;
                DrawTextW(
                    hdc,
                    wide.as_mut_ptr(),
                    (wide.len() as i32) - 1,
                    &mut rect,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                EndPaint(hwnd, &ps);
                return 0;
            }
            WM_DROPFILES => {
                let hdrop = w_param as HDROP;
                let files_res = collect_hdrop_files(hdrop);
                DragFinish(hdrop);

                let main_hwnd = state.hwnd.load(Ordering::Relaxed) as HWND;
                let drop_info = state.drop_target.lock().ok().and_then(|mut dt| dt.take());
                stop_drag_poll(state, main_hwnd);

                match (files_res, drop_info) {
                    (Ok(files), Some((target, term_hwnd))) => {
                        if state
                            .is_uploading
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            SetForegroundWindow(term_hwnd as HWND);
                            start_upload_payload(
                                Arc::clone(state),
                                target,
                                term_hwnd,
                                PastePayload::LocalFiles(files),
                            );
                        }
                    }
                    (Err(err), _) => {
                        show_balloon(state, "SSH Image Paste Error", &err, true);
                    }
                    _ => {}
                }
                return 0;
            }
            _ => {}
        }
    }
    DefWindowProcW(hwnd, msg, w_param, l_param)
}

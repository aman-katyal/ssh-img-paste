#![cfg_attr(not(test), windows_subsystem = "windows")]

mod ssh;

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{copy_nonoverlapping, null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    GetLastError, CloseHandle, ERROR_ALREADY_EXISTS, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT,
    POINT, SYSTEMTIME, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BITMAPINFO, BITMAPINFOHEADER, BI_BITFIELDS, BI_RGB, CreateDIBSection, DeleteObject,
    DIB_RGB_COLORS, GetDC, ReleaseDC,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(
        lp_mutex_attributes: *const std::ffi::c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> HANDLE;
}
use windows_sys::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT,
    KEYEVENTF_KEYUP, VK_CONTROL, VK_LWIN, VK_MENU, VK_RWIN, VK_SHIFT, VK_V,
};
use windows_sys::Win32::UI::Shell::{
    DragQueryFileW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_ERROR,
    NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CallNextHookEx, CreateIconIndirect, CreateMenu, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW,
    GetCursorPos, GetForegroundWindow, GetMessageW, GetWindowTextW, GetWindowThreadProcessId,
    PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow, SetWindowsHookExW,
    TrackPopupMenu, TranslateMessage, UnhookWindowsHookEx, EVENT_SYSTEM_FOREGROUND, HHOOK, HICON,
    ICONINFO, KBDLLHOOKSTRUCT, MF_CHECKED, MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING, MSG,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, WH_KEYBOARD_LL, WINEVENT_OUTOFCONTEXT, WM_APP,
    WM_DESTROY, WM_KEYDOWN, WM_RBUTTONUP, WNDCLASSW,
};

use ssh::{
    list_active_ssh_sessions, resolve_target, ResolvedTarget, SshConfigCache, SshSession, WorkerPool,
};

const CF_BITMAP: u32 = 2;
const CF_DIB: u32 = 8;
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
const CF_DIBV5: u32 = 17;

const WM_TRAY_ICON: u32 = WM_APP + 1;
const WM_APP_PASTE: u32 = WM_APP + 2;
const WM_APP_UPLOAD_DONE: u32 = WM_APP + 3;
const WM_APP_UPLOAD_ERR: u32 = WM_APP + 4;
const WM_APP_QUIT: u32 = WM_APP + 5;

const TRAY_ICON_ID: u32 = 1;
const SELF_INJECTED_TAG: usize = 0x5349_5054;

const CMD_PAUSE: u32 = 1001;
const CMD_COPY_LAST: u32 = 1002;
const CMD_EXIT: u32 = 1003;
const CMD_HOST_AUTO: u32 = 2000;
const CMD_HOST_BASE: u32 = 2001;

struct AppState {
    hwnd: AtomicIsize,
    hook: AtomicIsize,
    win_event_hook: AtomicIsize,
    paused: AtomicBool,
    is_uploading: AtomicBool,
    auto_exit: bool,
    poller_wake: (Mutex<bool>, Condvar),
    manual_host: RwLock<Option<String>>,
    last_remote_path: Mutex<Option<String>>,
    sessions: RwLock<Vec<SshSession>>,
    config_cache: Mutex<SshConfigCache>,
    worker_pool: Arc<WorkerPool>,
    icon_active: HICON,
    icon_paused: HICON,
    icon_uploading: HICON,
    pending_paste: Mutex<Option<(ResolvedTarget, isize)>>,
    pending_result: Mutex<Option<Result<(String, isize), String>>>,
}

unsafe impl Send for AppState {}
unsafe impl Sync for AppState {}

static APP_STATE: OnceLock<Arc<AppState>> = OnceLock::new();

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn copy_wide_slice(dst: &mut [u16], s: &str) {
    let wide: Vec<u16> = OsStr::new(s).encode_wide().collect();
    let len = wide.len().min(dst.len().saturating_sub(1));
    if len > 0 {
        dst[..len].copy_from_slice(&wide[..len]);
    }
    if !dst.is_empty() {
        dst[len] = 0;
    }
}

fn create_circle_icon(r: u8, g: u8, b: u8) -> HICON {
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
        let hbm_mask = windows_sys::Win32::Graphics::Gdi::CreateBitmap(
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

fn update_tray_icon(state: &AppState, icon: HICON, tip: &str) {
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

fn show_balloon(state: &AppState, title: &str, msg: &str, is_error: bool) {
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

fn reset_idle_state(state: &AppState) {
    state.is_uploading.store(false, Ordering::Release);
    if state.paused.load(Ordering::Relaxed) {
        update_tray_icon(state, state.icon_paused, "SSH Image Paste (Paused)");
    } else {
        update_tray_icon(state, state.icon_active, "SSH Image Paste (Active)");
    }
}

fn is_supported_image_ext(path: &str) -> Option<String> {
    let ext = Path::new(path).extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" => Some(ext),
        _ => None,
    }
}

fn is_paste_modifier_state() -> bool {
    unsafe {
        let ctrl = (GetKeyState(VK_CONTROL as i32) as u16 & 0x8000) != 0;
        let alt = (GetKeyState(VK_MENU as i32) as u16 & 0x8000) != 0;
        let lwin = (GetKeyState(VK_LWIN as i32) as u16 & 0x8000) != 0;
        let rwin = (GetKeyState(VK_RWIN as i32) as u16 & 0x8000) != 0;
        ctrl && !alt && !lwin && !rwin
    }
}

fn has_clipboard_image_fast() -> bool {
    unsafe {
        if IsClipboardFormatAvailable(CF_BITMAP) != 0
            || IsClipboardFormatAvailable(CF_DIB) != 0
            || IsClipboardFormatAvailable(CF_DIBV5) != 0
        {
            return true;
        }
        if IsClipboardFormatAvailable(CF_HDROP) != 0
            && IsClipboardFormatAvailable(CF_UNICODETEXT) == 0
        {
            return try_peek_single_image_drop();
        }
        false
    }
}

fn try_peek_single_image_drop() -> bool {
    unsafe {
        if OpenClipboard(null_mut()) == 0 {
            return false;
        }
        let hdrop = GetClipboardData(CF_HDROP);
        let mut ok = false;
        if !hdrop.is_null() {
            let count = DragQueryFileW(hdrop, u32::MAX, null_mut(), 0);
            if count == 1 {
                let mut buf = [0u16; 520];
                let len = DragQueryFileW(hdrop, 0, buf.as_mut_ptr(), buf.len() as u32);
                if len > 0 {
                    let path = String::from_utf16_lossy(&buf[..len as usize]);
                    ok = is_supported_image_ext(&path).is_some();
                }
            }
        }
        CloseClipboard();
        ok
    }
}

fn is_supported_terminal(hwnd: HWND) -> Option<(u32, String)> {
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

unsafe extern "system" fn win_event_proc(
    _h_win_event_hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    _id_object: i32,
    _id_child: i32,
    _id_event_thread: u32,
    _dwms_event_time: u32,
) {
    if event == EVENT_SYSTEM_FOREGROUND && !hwnd.is_null() && is_supported_terminal(hwnd).is_some()
    {
        if let Some(state) = APP_STATE.get() {
            let (lock, cvar) = &state.poller_wake;
            if let Ok(mut wake) = lock.lock() {
                *wake = true;
                cvar.notify_one();
            }
        }
    }
}

unsafe extern "system" fn hook_callback(n_code: i32, w_param: WPARAM, l_param: LPARAM) -> LRESULT {
    if let Some(state) = APP_STATE.get() {
        if n_code >= 0 && !state.paused.load(Ordering::Relaxed) && w_param == WM_KEYDOWN as usize {
            let kb = &*(l_param as *const KBDLLHOOKSTRUCT);
            if kb.dwExtraInfo == SELF_INJECTED_TAG {
                return CallNextHookEx(state.hook.load(Ordering::Relaxed) as HHOOK, n_code, w_param, l_param);
            }

            if kb.vkCode == VK_V as u32 && is_paste_modifier_state() && has_clipboard_image_fast() {
                let fg_hwnd = GetForegroundWindow();
                if !fg_hwnd.is_null() {
                    if let Some((fg_pid, title)) = is_supported_terminal(fg_hwnd) {
                        let target = {
                            let sessions = state.sessions.read().ok();
                            let manual = state.manual_host.read().ok();
                            match (sessions, manual) {
                                (Some(s), Some(m)) => {
                                    resolve_target(&title, fg_pid, &s, m.as_deref())
                                }
                                _ => None,
                            }
                        };

                        if let Some(target) = target {
                            if state
                                .is_uploading
                                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                                .is_ok()
                            {
                                if let Ok(mut pending) = state.pending_paste.lock() {
                                    *pending = Some((target, fg_hwnd as isize));
                                }
                                let hwnd = state.hwnd.load(Ordering::Relaxed) as HWND;
                                PostMessageW(hwnd, WM_APP_PASTE, 0, 0);
                            }
                            return 1;
                        }
                    }
                }
            }
        }

        return CallNextHookEx(state.hook.load(Ordering::Relaxed) as HHOOK, n_code, w_param, l_param);
    }

    CallNextHookEx(null_mut(), n_code, w_param, l_param)
}

fn extract_clipboard_image() -> Result<(Vec<u8>, String), String> {
    unsafe {
        if OpenClipboard(null_mut()) == 0 {
            return Err("Could not open clipboard".to_string());
        }

        let res = (|| {
            let hdib = GetClipboardData(CF_DIB);
            if !hdib.is_null() {
                let size = GlobalSize(hdib);
                let ptr = GlobalLock(hdib);
                if ptr.is_null() || size < size_of::<BITMAPINFOHEADER>() {
                    if !ptr.is_null() {
                        GlobalUnlock(hdib);
                    }
                    return Err("Invalid clipboard DIB handle".to_string());
                }
                let dib_slice = std::slice::from_raw_parts(ptr as *const u8, size);
                let png_res = dib_to_png(dib_slice);
                GlobalUnlock(hdib);
                return Ok((png_res?, "png".to_string()));
            }

            let hdrop = GetClipboardData(CF_HDROP);
            if !hdrop.is_null() {
                let count = DragQueryFileW(hdrop, u32::MAX, null_mut(), 0);
                if count == 1 {
                    let mut buf = [0u16; 520];
                    let len = DragQueryFileW(hdrop, 0, buf.as_mut_ptr(), buf.len() as u32);
                    if len > 0 {
                        let path = String::from_utf16_lossy(&buf[..len as usize]);
                        if let Some(ext) = is_supported_image_ext(&path) {
                            let bytes = fs::read(&path)
                                .map_err(|e| format!("Failed to read image file: {}", e))?;
                            return Ok((bytes, ext));
                        }
                    }
                }
            }

            Err("No supported image found on clipboard".to_string())
        })();

        CloseClipboard();
        res
    }
}

pub fn dib_to_png(dib: &[u8]) -> Result<Vec<u8>, String> {
    if dib.len() < size_of::<BITMAPINFOHEADER>() {
        return Err("DIB buffer smaller than BITMAPINFOHEADER".to_string());
    }

    let bi_size = u32::from_le_bytes([dib[0], dib[1], dib[2], dib[3]]) as usize;
    let width = i32::from_le_bytes([dib[4], dib[5], dib[6], dib[7]]);
    let raw_height = i32::from_le_bytes([dib[8], dib[9], dib[10], dib[11]]);
    let bit_count = u16::from_le_bytes([dib[14], dib[15]]);
    let compression = u32::from_le_bytes([dib[16], dib[17], dib[18], dib[19]]);
    let clr_used = u32::from_le_bytes([dib[32], dib[33], dib[34], dib[35]]) as usize;

    if bi_size < 40 || bi_size > dib.len() {
        return Err("Unsupported DIB header size".to_string());
    }
    if width <= 0 || raw_height == 0 {
        return Err("Invalid DIB dimensions".to_string());
    }
    if bit_count != 24 && bit_count != 32 {
        return Err(format!("Unsupported DIB bit depth: {}", bit_count));
    }
    if compression != BI_RGB && compression != BI_BITFIELDS {
        return Err(format!("Unsupported DIB compression: {}", compression));
    }

    let top_down = raw_height < 0;
    let height = raw_height.unsigned_abs() as usize;
    let w = width as usize;

    let masks_bytes = if compression == BI_BITFIELDS && bi_size == 40 {
        12
    } else {
        0
    };
    let palette_bytes = clr_used * 4;
    let pixel_offset = bi_size + masks_bytes + palette_bytes;
    let bpp = (bit_count as usize) / 8;
    let stride = ((w * bpp) + 3) & !3;

    if pixel_offset + stride * height > dib.len() {
        return Err("Truncated DIB pixel data".to_string());
    }

    let pixels = &dib[pixel_offset..];
    let mut rgb_row = vec![0u8; w * 3];
    let mut out = Vec::with_capacity((w * height / 4).max(4096));
    {
        let mut encoder = png::Encoder::new(&mut out, w as u32, height as u32);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        encoder.set_filter(png::FilterType::NoFilter);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("PNG header error: {}", e))?;
        let mut stream = writer
            .stream_writer_with_size(w * 3)
            .map_err(|e| format!("PNG stream init error: {}", e))?;

        for y in 0..height {
            let src_y = if top_down { y } else { height - 1 - y };
            let row = &pixels[src_y * stride..src_y * stride + w * bpp];

            if bpp == 4 {
                for (src, dst) in row.chunks_exact(4).zip(rgb_row.chunks_exact_mut(3)) {
                    dst[0] = src[2];
                    dst[1] = src[1];
                    dst[2] = src[0];
                }
            } else {
                for (src, dst) in row.chunks_exact(3).zip(rgb_row.chunks_exact_mut(3)) {
                    dst[0] = src[2];
                    dst[1] = src[1];
                    dst[2] = src[0];
                }
            }

            stream
                .write_all(&rgb_row)
                .map_err(|e| format!("PNG encode error: {}", e))?;
        }

        stream
            .finish()
            .map_err(|e| format!("PNG finish error: {}", e))?;
    }

    Ok(out)
}

fn set_clipboard_text(text: &str) -> Result<(), String> {
    let wide = to_wide(text);
    let byte_len = wide.len() * 2;
    unsafe {
        if OpenClipboard(null_mut()) == 0 {
            return Err("Failed to open clipboard to set text".to_string());
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem.is_null() {
            CloseClipboard();
            return Err("GlobalAlloc failed".to_string());
        }
        let ptr = GlobalLock(hmem);
        if ptr.is_null() {
            CloseClipboard();
            return Err("GlobalLock failed".to_string());
        }
        copy_nonoverlapping(wide.as_ptr() as *const u8, ptr as *mut u8, byte_len);
        GlobalUnlock(hmem);
        if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
            CloseClipboard();
            return Err("SetClipboardData failed".to_string());
        }
        CloseClipboard();
    }
    Ok(())
}

fn wait_for_modifier_release(timeout_ms: u64) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(timeout_ms) {
        unsafe {
            let ctrl = (GetAsyncKeyState(VK_CONTROL as i32) as u16 & 0x8000) != 0;
            let shift = (GetAsyncKeyState(VK_SHIFT as i32) as u16 & 0x8000) != 0;
            if !ctrl && !shift {
                return;
            }
        }
        thread::sleep(Duration::from_millis(4));
    }
}

fn send_ctrl_v() -> bool {
    let make = |vk: u16, flags: u32| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: SELF_INJECTED_TAG,
            },
        },
    };

    let inputs = [
        make(VK_CONTROL, 0),
        make(VK_V, 0),
        make(VK_V, KEYEVENTF_KEYUP),
        make(VK_CONTROL, KEYEVENTF_KEYUP),
    ];

    let sent = unsafe { SendInput(inputs.len() as u32, inputs.as_ptr(), size_of::<INPUT>() as i32) };
    sent == inputs.len() as u32
}

fn remote_clip_path(ext: &str) -> String {
    let mut st: SYSTEMTIME = unsafe { zeroed() };
    unsafe { GetLocalTime(&mut st) };
    format!(
        "/tmp/clip-{:04}{:02}{:02}-{:02}{:02}{:02}-{:03}.{}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, ext
    )
}

fn handle_paste_on_ui(state: &Arc<AppState>) {
    let pending = state.pending_paste.lock().ok().and_then(|mut p| p.take());
    let Some((target, fg_hwnd)) = pending else {
        reset_idle_state(state);
        return;
    };

    let (bytes, ext) = match extract_clipboard_image() {
        Ok(data) => data,
        Err(err) => {
            show_balloon(state, "SSH Image Paste Error", &err, true);
            reset_idle_state(state);
            return;
        }
    };

    let tip = format!("SSH Image Paste (Uploading to {}...)", target.display_name);
    update_tray_icon(state, state.icon_uploading, &tip);

    let state_bg = Arc::clone(state);
    let _ = thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || {
            let remote_path = remote_clip_path(&ext);
            let result = state_bg
                .worker_pool
                .upload(&target, &remote_path, &bytes)
                .map(|()| (remote_path, fg_hwnd));

            if result.is_ok() {
                wait_for_modifier_release(600);
            }

            let msg_id = if result.is_ok() {
                WM_APP_UPLOAD_DONE
            } else {
                WM_APP_UPLOAD_ERR
            };
            if let Ok(mut pending_res) = state_bg.pending_result.lock() {
                *pending_res = Some(result);
            }
            let hwnd = state_bg.hwnd.load(Ordering::Relaxed) as HWND;
            unsafe { PostMessageW(hwnd, msg_id, 0, 0) };
        });
}

fn handle_upload_done_on_ui(state: &AppState) {
    let res = state.pending_result.lock().ok().and_then(|mut r| r.take());
    match res {
        Some(Ok((remote_path, fg_hwnd))) => {
            if let Ok(mut last) = state.last_remote_path.lock() {
                *last = Some(remote_path.clone());
            }
            if let Err(err) = set_clipboard_text(&remote_path) {
                show_balloon(state, "SSH Image Paste Error", &err, true);
            } else if unsafe { GetForegroundWindow() } == fg_hwnd as HWND {
                if !send_ctrl_v() {
                    let msg = format!(
                        "SendInput failed; path copied to clipboard: {}",
                        remote_path
                    );
                    show_balloon(state, "SSH Image Paste Error", &msg, true);
                }
            } else {
                let msg = format!(
                    "Uploaded to {} (copied to clipboard because terminal lost focus).",
                    remote_path
                );
                show_balloon(state, "SSH Image Paste", &msg, false);
            }
        }
        Some(Err(err)) => {
            show_balloon(state, "SSH Image Paste Error", &err, true);
        }
        None => {}
    }
    reset_idle_state(state);
}

fn show_context_menu(state: &AppState, hwnd: HWND) {
    unsafe {
        let menu = CreatePopupMenu();
        let host_submenu = CreateMenu();

        let session_count = state.sessions.read().map(|s| s.len()).unwrap_or(0);
        let manual = state
            .manual_host
            .read()
            .ok()
            .and_then(|m| m.clone());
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
        AppendMenuW(host_submenu, auto_flags, CMD_HOST_AUTO as usize, auto_w.as_ptr());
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

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    if let Some(state) = APP_STATE.get() {
        match msg {
            WM_TRAY_ICON => {
                if l_param as u32 == WM_RBUTTONUP {
                    show_context_menu(state, hwnd);
                }
                return 0;
            }
            WM_APP_PASTE => {
                handle_paste_on_ui(state);
                return 0;
            }
            WM_APP_UPLOAD_DONE | WM_APP_UPLOAD_ERR => {
                handle_upload_done_on_ui(state);
                return 0;
            }
            WM_APP_QUIT => {
                DestroyWindow(hwnd);
                return 0;
            }
            WM_DESTROY => {
                let hook = state.hook.swap(0, Ordering::Relaxed) as HHOOK;
                if !hook.is_null() {
                    UnhookWindowsHookEx(hook);
                }
                let we_hook = state.win_event_hook.swap(0, Ordering::Relaxed) as HWINEVENTHOOK;
                if !we_hook.is_null() {
                    UnhookWinEvent(we_hook);
                }
                let mut nid: NOTIFYICONDATAW = zeroed();
                nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = TRAY_ICON_ID;
                Shell_NotifyIconW(NIM_DELETE, &nid);
                state.worker_pool.shutdown_all();
                PostQuitMessage(0);
                return 0;
            }
            _ => {}
        }
    }
    DefWindowProcW(hwnd, msg, w_param, l_param)
}

fn start_poller(state: Arc<AppState>) {
    let _ = thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || {
            let mut pid_cache: HashMap<u32, SshSession> = HashMap::new();
            let mut idle_since: Option<Instant> = None;
            loop {
                let excluded: HashSet<u32> = state.worker_pool.worker_pids_snapshot();
                let config_entries = state
                    .config_cache
                    .lock()
                    .map(|mut c| c.get_entries())
                    .unwrap_or_default();
                let active = list_active_ssh_sessions(&excluded, &config_entries, &mut pid_cache);

                state.worker_pool.prewarm_sessions(&active);
                state.worker_pool.prune_idle(&active);

                let has_active = !active.is_empty();
                if let Ok(mut sessions) = state.sessions.write() {
                    *sessions = active;
                }

                if has_active {
                    idle_since = None;
                } else if state.auto_exit {
                    let start = *idle_since.get_or_insert_with(Instant::now);
                    if start.elapsed() >= Duration::from_secs(60) {
                        let hwnd = state.hwnd.load(Ordering::Relaxed) as HWND;
                        unsafe { PostMessageW(hwnd, WM_APP_QUIT, 0, 0) };
                        return;
                    }
                }

                let (lock, cvar) = &state.poller_wake;
                if let Ok(mut wake) = lock.lock() {
                    *wake = false;
                    if has_active || is_terminal_focused() {
                        let _ = cvar.wait_timeout(wake, Duration::from_millis(1500));
                    } else if state.auto_exit {
                        let elapsed = idle_since.map_or(Duration::ZERO, |t| t.elapsed());
                        let rem = Duration::from_secs(60).saturating_sub(elapsed);
                        let _ = cvar.wait_timeout(wake, rem.max(Duration::from_millis(250)));
                    } else {
                        while !*wake {
                            wake = match cvar.wait(wake) {
                                Ok(g) => g,
                                Err(e) => e.into_inner(),
                            };
                        }
                    }
                }
            }
        });
}

fn is_terminal_focused() -> bool {
    let fg = unsafe { GetForegroundWindow() };
    !fg.is_null() && is_supported_terminal(fg).is_some()
}

fn main() {
    unsafe {
        let mutex_name = to_wide(r"Local\SshImgPasteDaemon");
        let mutex = CreateMutexW(null(), 1, mutex_name.as_ptr());
        if mutex.is_null() || GetLastError() == ERROR_ALREADY_EXISTS {
            if !mutex.is_null() {
                CloseHandle(mutex);
            }
            return;
        }

        let hinstance: HINSTANCE = GetModuleHandleW(null());
        let class_name = to_wide("SshImgPasteHiddenWindow");

        let mut wc: WNDCLASSW = zeroed();
        wc.lpfnWndProc = Some(wnd_proc);
        wc.hInstance = hinstance;
        wc.lpszClassName = class_name.as_ptr();
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        );

        let icon_active = create_circle_icon(46, 204, 113);
        let icon_paused = create_circle_icon(149, 165, 166);
        let icon_uploading = create_circle_icon(241, 196, 15);

        let auto_exit = std::env::args().any(|a| a.eq_ignore_ascii_case("--auto-exit"));

        let state = Arc::new(AppState {
            hwnd: AtomicIsize::new(hwnd as isize),
            hook: AtomicIsize::new(0),
            win_event_hook: AtomicIsize::new(0),
            paused: AtomicBool::new(false),
            is_uploading: AtomicBool::new(false),
            auto_exit,
            poller_wake: (Mutex::new(false), Condvar::new()),
            manual_host: RwLock::new(None),
            last_remote_path: Mutex::new(None),
            sessions: RwLock::new(Vec::new()),
            config_cache: Mutex::new(SshConfigCache::new()),
            worker_pool: Arc::new(WorkerPool::new()),
            icon_active,
            icon_paused,
            icon_uploading,
            pending_paste: Mutex::new(None),
            pending_result: Mutex::new(None),
        });
        let _ = APP_STATE.set(Arc::clone(&state));

        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_ICON;
        nid.hIcon = icon_active;
        copy_wide_slice(&mut nid.szTip, "SSH Image Paste (Active)");
        Shell_NotifyIconW(NIM_ADD, &nid);

        let hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook_callback), hinstance, 0);
        state.hook.store(hook as isize, Ordering::Relaxed);
        if hook.is_null() {
            show_balloon(
                &state,
                "SSH Image Paste",
                "Failed to install keyboard hook.",
                true,
            );
        }

        let we_hook = SetWinEventHook(
            EVENT_SYSTEM_FOREGROUND,
            EVENT_SYSTEM_FOREGROUND,
            null_mut(),
            Some(win_event_proc),
            0,
            0,
            WINEVENT_OUTOFCONTEXT,
        );
        state.win_event_hook.store(we_hook as isize, Ordering::Relaxed);

        start_poller(Arc::clone(&state));

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        DestroyIcon(icon_active);
        DestroyIcon(icon_paused);
        DestroyIcon(icon_uploading);
        CloseHandle(mutex);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_input_struct_size() {
        let expected = if size_of::<usize>() == 8 { 40 } else { 28 };
        assert_eq!(size_of::<INPUT>(), expected);
    }

    #[test]
    fn test_dib_to_png_roundtrip() {
        let mut dib = vec![0u8; 40 + 4 * 4 * 2];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&2i32.to_le_bytes());
        dib[8..12].copy_from_slice(&(-2i32).to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());

        // Top-left pixel: BGRX = (0, 0, 255, 0) -> Red
        dib[40..44].copy_from_slice(&[0, 0, 255, 0]);
        // Top-right pixel: BGRX = (0, 255, 0, 0) -> Green
        dib[44..48].copy_from_slice(&[0, 255, 0, 0]);
        // Bottom-left pixel: BGRX = (255, 0, 0, 0) -> Blue
        dib[48..52].copy_from_slice(&[255, 0, 0, 0]);
        // Bottom-right pixel: BGRX = (255, 255, 255, 0) -> White
        dib[52..56].copy_from_slice(&[255, 255, 255, 0]);

        let png_bytes = dib_to_png(&dib).expect("dib_to_png should succeed");
        let decoder = png::Decoder::new(png_bytes.as_slice());
        let mut reader = decoder.read_info().expect("valid PNG header");
        let mut out = vec![0u8; reader.output_buffer_size()];
        let info = reader.next_frame(&mut out).expect("valid PNG frame");
        assert_eq!(info.width, 2);
        assert_eq!(info.height, 2);
        assert_eq!(&out[0..6], &[255, 0, 0, 0, 255, 0]);
        assert_eq!(&out[6..12], &[0, 0, 255, 255, 255, 255]);
    }

    #[test]
    fn test_dib_24bit_bottom_up_stride_roundtrip() {
        // 3x2 24-bit BGR bottom-up DIB: row = 9 bytes, padded to 12-byte stride.
        let stride = 12;
        let mut dib = vec![0u8; 40 + stride * 2];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&3i32.to_le_bytes());
        dib[8..12].copy_from_slice(&2i32.to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&24u16.to_le_bytes());

        // Bottom row in DIB (y=1 in image): Blue, White, Black
        dib[40..49].copy_from_slice(&[255, 0, 0, 255, 255, 255, 0, 0, 0]);
        // Top row in DIB (y=0 in image): Red, Green, Yellow
        dib[40 + stride..40 + stride + 9].copy_from_slice(&[0, 0, 255, 0, 255, 0, 0, 255, 255]);

        let png_bytes = dib_to_png(&dib).expect("24-bit dib_to_png should succeed");
        let decoder = png::Decoder::new(png_bytes.as_slice());
        let mut reader = decoder.read_info().expect("valid PNG header");
        let mut out = vec![0u8; reader.output_buffer_size()];
        let info = reader.next_frame(&mut out).expect("valid PNG frame");
        assert_eq!(info.width, 3);
        assert_eq!(info.height, 2);
        assert_eq!(&out[0..9], &[255, 0, 0, 0, 255, 0, 255, 255, 0]);
        assert_eq!(&out[9..18], &[0, 0, 255, 255, 255, 255, 0, 0, 0]);
    }

    #[test]
    fn test_dib_1080p_streaming() {
        let w = 1920usize;
        let h = 1080usize;
        let mut dib = vec![0u8; 40 + w * h * 4];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&(w as i32).to_le_bytes());
        dib[8..12].copy_from_slice(&(-(h as i32)).to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());

        let png_bytes = dib_to_png(&dib).expect("1080p streaming PNG should succeed");
        let decoder = png::Decoder::new(png_bytes.as_slice());
        let reader = decoder.read_info().expect("valid 1080p PNG header");
        assert_eq!(reader.info().width, 1920);
        assert_eq!(reader.info().height, 1080);
    }
}

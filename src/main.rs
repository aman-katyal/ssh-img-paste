#![cfg_attr(not(test), windows_subsystem = "windows")]

mod clipboard;
mod input;
mod overlay;
mod ssh;
mod terminal;
mod tray;

use std::collections::{HashMap, HashSet};
use std::mem::zeroed;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT,
    SYSTEMTIME, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_V;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyWindow,
    DispatchMessageW, GetForegroundWindow, GetMessageW, PostMessageW, PostQuitMessage,
    RegisterClassW, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx,
    EVENT_SYSTEM_CAPTURESTART, EVENT_SYSTEM_DRAGDROPEND, EVENT_SYSTEM_DRAGDROPSTART,
    EVENT_SYSTEM_FOREGROUND, HHOOK, HICON,
    KBDLLHOOKSTRUCT, MSG, WH_KEYBOARD_LL, WINEVENT_OUTOFCONTEXT, WM_APP, WM_DESTROY, WM_KEYDOWN,
    WM_RBUTTONUP, WM_TIMER, WNDCLASSW,
};

use clipboard::{
    extract_clipboard_payload, has_clipboard_payload_fast, set_clipboard_text, PastePayload,
};
use input::{paste_modifier_state, send_ctrl_v, wait_for_modifier_release, SELF_INJECTED_TAG};
use overlay::{
    create_overlay_window, handle_drag_start, poll_drag_hover, stop_drag_poll, TIMER_DRAG_POLL,
};
use ssh::{
    list_active_ssh_sessions, resolve_target, sanitize_remote_filename, ResolvedTarget,
    SessionSnapshot, SshConfigCache, SshSession, WorkerPool,
};
use terminal::{is_supported_terminal, is_terminal_focused};
use tray::{
    add_tray_icon, create_circle_icon, remove_tray_icon, reset_idle_state, show_balloon,
    show_context_menu, to_wide, update_tray_icon, WM_TRAY_ICON,
};

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(
        lp_mutex_attributes: *const std::ffi::c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> HANDLE;
}

const WM_APP_PASTE: u32 = WM_APP + 2;
const WM_APP_UPLOAD_DONE: u32 = WM_APP + 3;
const WM_APP_UPLOAD_ERR: u32 = WM_APP + 4;
const WM_APP_QUIT: u32 = WM_APP + 5;
const WM_APP_DRAG_START: u32 = WM_APP + 6;
const WM_APP_DRAG_END: u32 = WM_APP + 7;

pub struct AppState {
    pub hwnd: AtomicIsize,
    pub overlay_hwnd: AtomicIsize,
    pub hook: AtomicIsize,
    pub win_event_hook: AtomicIsize,
    pub drag_event_hook: AtomicIsize,
    pub paused: AtomicBool,
    pub is_uploading: AtomicBool,
    pub auto_exit: bool,
    pub poller_wake: (Mutex<bool>, Condvar),
    pub manual_host: RwLock<Option<String>>,
    pub last_remote_path: Mutex<Option<String>>,
    pub sessions: RwLock<SessionSnapshot>,
    pub config_cache: Mutex<SshConfigCache>,
    pub worker_pool: Arc<WorkerPool>,
    pub icon_active: HICON,
    pub icon_paused: HICON,
    pub icon_uploading: HICON,
    pub pending_paste: Mutex<Option<(ResolvedTarget, isize)>>,
    pub pending_result: Mutex<Option<Result<(String, isize), String>>>,
    pub drop_target: Mutex<Option<(ResolvedTarget, isize)>>,
    pub overlay_text: Mutex<String>,
}

unsafe impl Send for AppState {}
unsafe impl Sync for AppState {}

pub static APP_STATE: OnceLock<Arc<AppState>> = OnceLock::new();

unsafe extern "system" fn win_event_proc(
    _h_win_event_hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    _id_object: i32,
    _id_child: i32,
    _id_event_thread: u32,
    _dwms_event_time: u32,
) {
    if let Some(state) = APP_STATE.get() {
        if event == EVENT_SYSTEM_FOREGROUND && !hwnd.is_null() && is_supported_terminal(hwnd).is_some()
        {
            let (lock, cvar) = &state.poller_wake;
            if let Ok(mut wake) = lock.lock() {
                *wake = true;
                cvar.notify_one();
            }
        } else if event == EVENT_SYSTEM_CAPTURESTART || event == EVENT_SYSTEM_DRAGDROPSTART {
            let main_hwnd = state.hwnd.load(Ordering::Relaxed) as HWND;
            PostMessageW(main_hwnd, WM_APP_DRAG_START, 0, 0);
        } else if event == EVENT_SYSTEM_DRAGDROPEND {
            let main_hwnd = state.hwnd.load(Ordering::Relaxed) as HWND;
            PostMessageW(main_hwnd, WM_APP_DRAG_END, 0, 0);
        }
    }
}

unsafe extern "system" fn hook_callback(n_code: i32, w_param: WPARAM, l_param: LPARAM) -> LRESULT {
    if let Some(state) = APP_STATE.get() {
        if n_code >= 0 && !state.paused.load(Ordering::Relaxed) && w_param == WM_KEYDOWN as usize {
            let kb = &*(l_param as *const KBDLLHOOKSTRUCT);
            if kb.dwExtraInfo == SELF_INJECTED_TAG {
                return CallNextHookEx(
                    state.hook.load(Ordering::Relaxed) as HHOOK,
                    n_code,
                    w_param,
                    l_param,
                );
            }

            if kb.vkCode == VK_V as u32 {
                if let Some(shift_held) = paste_modifier_state() {
                    if has_clipboard_payload_fast() {
                        let fg_hwnd = GetForegroundWindow();
                        if !fg_hwnd.is_null() {
                            if let Some((fg_pid, title)) = is_supported_terminal(fg_hwnd) {
                                let target = {
                                    let sessions = state.sessions.read().ok();
                                    let manual = state.manual_host.read().ok();
                                    match (sessions, manual) {
                                        (Some(snap), Some(m)) => {
                                            resolve_target(&title, fg_pid, &snap, m.as_deref(), shift_held)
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
            }
        }

        return CallNextHookEx(
            state.hook.load(Ordering::Relaxed) as HHOOK,
            n_code,
            w_param,
            l_param,
        );
    }

    CallNextHookEx(null_mut(), n_code, w_param, l_param)
}

fn remote_clip_path(ext: &str) -> String {
    let mut st: SYSTEMTIME = unsafe { zeroed() };
    unsafe { GetLocalTime(&mut st) };
    format!(
        "/tmp/clip-{:04}{:02}{:02}-{:02}{:02}{:02}-{:03}.{}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, ext
    )
}

fn remote_drop_path(local_path: &Path) -> String {
    let mut st: SYSTEMTIME = unsafe { zeroed() };
    unsafe { GetLocalTime(&mut st) };
    let raw_name = local_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let safe = sanitize_remote_filename(raw_name);
    format!(
        "/tmp/drop-{:02}{:02}{:02}-{}",
        st.wHour, st.wMinute, st.wSecond, safe
    )
}

fn handle_paste_on_ui(state: &Arc<AppState>) {
    let pending = state.pending_paste.lock().ok().and_then(|mut p| p.take());
    let Some((target, fg_hwnd)) = pending else {
        reset_idle_state(state);
        return;
    };

    let payload = match extract_clipboard_payload() {
        Ok(data) => data,
        Err(err) => {
            show_balloon(state, "SSH Image Paste Error", &err, true);
            reset_idle_state(state);
            return;
        }
    };

    start_upload_payload(Arc::clone(state), target, fg_hwnd, payload);
}

pub fn start_upload_payload(
    state: Arc<AppState>,
    target: ResolvedTarget,
    fg_hwnd: isize,
    payload: PastePayload,
) {
    let tip = format!("SSH Image Paste (Uploading to {}...)", target.display_name);
    update_tray_icon(&state, state.icon_uploading, &tip);

    let _ = thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || {
            let result = match payload {
                PastePayload::PngBytes(bytes) => {
                    let remote_path = remote_clip_path("png");
                    state
                        .worker_pool
                        .upload(&target, &remote_path, &bytes)
                        .map(|()| (remote_path, fg_hwnd))
                }
                PastePayload::LocalFiles(paths) => {
                    let mut uploaded = Vec::with_capacity(paths.len());
                    let mut err_opt: Option<String> = None;
                    for p in &paths {
                        let remote_path = remote_drop_path(p);
                        if let Err(e) = state.worker_pool.upload_file(&target, &remote_path, p) {
                            err_opt = Some(e);
                            break;
                        }
                        uploaded.push(remote_path);
                    }
                    match err_opt {
                        Some(e) => Err(e),
                        None => Ok((uploaded.join(" "), fg_hwnd)),
                    }
                }
            };

            if result.is_ok() {
                wait_for_modifier_release(600);
            }

            let msg_id = if result.is_ok() {
                WM_APP_UPLOAD_DONE
            } else {
                WM_APP_UPLOAD_ERR
            };
            if let Ok(mut pending_res) = state.pending_result.lock() {
                *pending_res = Some(result);
            }
            let hwnd = state.hwnd.load(Ordering::Relaxed) as HWND;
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
            WM_APP_DRAG_START => {
                handle_drag_start(state, hwnd);
                return 0;
            }
            WM_APP_DRAG_END => {
                stop_drag_poll(state, hwnd);
                return 0;
            }
            WM_TIMER => {
                if w_param == TIMER_DRAG_POLL {
                    poll_drag_hover(state, hwnd);
                }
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
                let drag_hook = state.drag_event_hook.swap(0, Ordering::Relaxed) as HWINEVENTHOOK;
                if !drag_hook.is_null() {
                    UnhookWinEvent(drag_hook);
                }
                let overlay = state.overlay_hwnd.swap(0, Ordering::Relaxed) as HWND;
                if !overlay.is_null() {
                    DestroyWindow(overlay);
                }
                remove_tray_icon(hwnd);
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
                let snap = list_active_ssh_sessions(&excluded, &config_entries, &mut pid_cache);

                state.worker_pool.prewarm_sessions(&snap.sessions);
                state.worker_pool.prune_idle(&snap.sessions);

                let has_active = !snap.sessions.is_empty();
                if let Ok(mut sessions) = state.sessions.write() {
                    *sessions = snap;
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

        let overlay_hwnd = create_overlay_window(hinstance);
        let icon_active = create_circle_icon(46, 204, 113);
        let icon_paused = create_circle_icon(149, 165, 166);
        let icon_uploading = create_circle_icon(241, 196, 15);
        let auto_exit = std::env::args().any(|a| a.eq_ignore_ascii_case("--auto-exit"));

        let state = Arc::new(AppState {
            hwnd: AtomicIsize::new(hwnd as isize),
            overlay_hwnd: AtomicIsize::new(overlay_hwnd as isize),
            hook: AtomicIsize::new(0),
            win_event_hook: AtomicIsize::new(0),
            drag_event_hook: AtomicIsize::new(0),
            paused: AtomicBool::new(false),
            is_uploading: AtomicBool::new(false),
            auto_exit,
            poller_wake: (Mutex::new(false), Condvar::new()),
            manual_host: RwLock::new(None),
            last_remote_path: Mutex::new(None),
            sessions: RwLock::new(SessionSnapshot::default()),
            config_cache: Mutex::new(SshConfigCache::new()),
            worker_pool: Arc::new(WorkerPool::new()),
            icon_active,
            icon_paused,
            icon_uploading,
            pending_paste: Mutex::new(None),
            pending_result: Mutex::new(None),
            drop_target: Mutex::new(None),
            overlay_text: Mutex::new(String::new()),
        });
        let _ = APP_STATE.set(Arc::clone(&state));

        add_tray_icon(hwnd, icon_active, "SSH Image Paste (Active)");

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

        let drag_hook = SetWinEventHook(
            EVENT_SYSTEM_CAPTURESTART,
            EVENT_SYSTEM_DRAGDROPEND,
            null_mut(),
            Some(win_event_proc),
            0,
            0,
            WINEVENT_OUTOFCONTEXT,
        );
        state.drag_event_hook.store(drag_hook as isize, Ordering::Relaxed);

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

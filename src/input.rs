use std::mem::size_of;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT,
    KEYEVENTF_KEYUP, VK_CONTROL, VK_LWIN, VK_MENU, VK_RWIN, VK_SHIFT, VK_V,
};

pub const SELF_INJECTED_TAG: usize = 0x5349_5054;

pub fn paste_modifier_state() -> Option<bool> {
    unsafe {
        let ctrl = (GetKeyState(VK_CONTROL as i32) as u16 & 0x8000) != 0;
        let shift = (GetKeyState(VK_SHIFT as i32) as u16 & 0x8000) != 0;
        let alt = (GetKeyState(VK_MENU as i32) as u16 & 0x8000) != 0;
        let lwin = (GetKeyState(VK_LWIN as i32) as u16 & 0x8000) != 0;
        let rwin = (GetKeyState(VK_RWIN as i32) as u16 & 0x8000) != 0;
        if ctrl && !alt && !lwin && !rwin {
            Some(shift)
        } else {
            None
        }
    }
}

pub fn wait_for_modifier_release(timeout_ms: u64) {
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

pub fn send_ctrl_v() -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_input_struct_size() {
        let expected = if size_of::<usize>() == 8 { 40 } else { 28 };
        assert_eq!(size_of::<INPUT>(), expected);
    }
}

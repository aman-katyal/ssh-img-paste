use std::collections::{HashMap, HashSet};
use std::mem::{size_of, zeroed};

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

use super::config::SshHostEntry;

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut std::ffi::c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[repr(C)]
struct ProcessBasicInformation {
    reserved1: usize,
    peb_base_address: usize,
    reserved2: [usize; 2],
    unique_process_id: usize,
    reserved3: usize,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    #[cfg(target_pointer_width = "64")]
    _pad: u32,
    buffer: usize,
}

#[derive(Clone, Debug)]
pub struct SshSession {
    pub pid: u32,
    pub raw_destination: String,
    pub alias: String,
    pub hostname: String,
    pub short_hostname: String,
    pub user: Option<String>,
    pub preserved_flags: Vec<String>,
    pub started_at: u64,
    pub ancestor_pids: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TargetKey {
    pub destination: String,
    pub extra_args: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ResolvedTarget {
    pub destination: String,
    pub extra_args: Vec<String>,
    pub display_name: String,
}

impl ResolvedTarget {
    pub fn key(&self) -> TargetKey {
        TargetKey {
            destination: self.destination.clone(),
            extra_args: self.extra_args.clone(),
        }
    }
}

pub fn tokenize_windows_cmdline(command_line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    let mut chars = command_line.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '"' {
            if in_quotes && chars.peek() == Some(&'"') {
                current.push('"');
                chars.next();
            } else {
                in_quotes = !in_quotes;
            }
            has_token = true;
        } else if c.is_whitespace() && !in_quotes {
            if has_token {
                tokens.push(std::mem::take(&mut current));
                has_token = false;
            }
        } else {
            current.push(c);
            has_token = true;
        }
    }

    if has_token {
        tokens.push(current);
    }

    tokens
}

fn is_value_flag(flag: &str) -> bool {
    matches!(
        flag,
        "-B" | "-b"
            | "-c"
            | "-D"
            | "-E"
            | "-e"
            | "-F"
            | "-I"
            | "-i"
            | "-J"
            | "-L"
            | "-l"
            | "-m"
            | "-O"
            | "-o"
            | "-p"
            | "-Q"
            | "-R"
            | "-S"
            | "-W"
            | "-w"
    )
}

fn is_preserved_value_flag(flag: &str) -> bool {
    matches!(flag, "-p" | "-i" | "-F" | "-J" | "-l" | "-o")
}

fn is_preserved_bool_flag(flag: &str) -> bool {
    matches!(flag, "-4" | "-6")
}

pub fn parse_ssh_session(
    pid: u32,
    command_line: &str,
    started_at: u64,
    config_entries: &[SshHostEntry],
) -> Option<SshSession> {
    let tokens = tokenize_windows_cmdline(command_line);
    if tokens.len() < 2 {
        return None;
    }

    let mut preserved = Vec::new();
    let mut destination: Option<String> = None;
    let mut idx = 1;

    while idx < tokens.len() {
        let tok = &tokens[idx];
        if tok == "--" {
            if idx + 1 < tokens.len() {
                destination = Some(tokens[idx + 1].clone());
            }
            break;
        }

        if tok.starts_with('-') && tok.len() >= 2 {
            if tok.len() == 2 && is_value_flag(tok) {
                if idx + 1 < tokens.len() {
                    let val = &tokens[idx + 1];
                    if is_preserved_value_flag(tok) {
                        preserved.push(tok.clone());
                        preserved.push(val.clone());
                    }
                    idx += 2;
                    continue;
                }
                break;
            }

            let prefix = &tok[..2];
            if is_value_flag(prefix) {
                if is_preserved_value_flag(prefix) {
                    preserved.push(tok.clone());
                }
                idx += 1;
                continue;
            }

            if is_preserved_bool_flag(tok) {
                preserved.push(tok.clone());
            }
            idx += 1;
            continue;
        }

        destination = Some(tok.clone());
        break;
    }

    let dest = destination.filter(|s| !s.is_empty())?;
    let (parsed_user, host_part) = match dest.find('@') {
        Some(at) if at > 0 && at + 1 < dest.len() => (Some(dest[..at].to_string()), &dest[at + 1..]),
        _ => (None, dest.as_str()),
    };

    let matched = config_entries
        .iter()
        .find(|e| e.alias.eq_ignore_ascii_case(host_part));

    let hostname = matched
        .map(|e| e.hostname.clone())
        .unwrap_or_else(|| host_part.to_string());
    let user = parsed_user.or_else(|| matched.and_then(|e| e.user.clone()));
    let alias = matched
        .map(|e| e.alias.clone())
        .unwrap_or_else(|| host_part.to_string());
    let short_hostname = hostname
        .split('.')
        .next()
        .unwrap_or(&hostname)
        .to_string();

    Some(SshSession {
        pid,
        raw_destination: dest,
        alias,
        hostname,
        short_hostname,
        user,
        preserved_flags: preserved,
        started_at,
        ancestor_pids: Vec::new(),
    })
}

#[derive(Clone, Debug, Default)]
pub struct SessionSnapshot {
    pub sessions: Vec<SshSession>,
    pub window_ssh_only: HashMap<u32, bool>,
}

fn is_shell_exe(exe_name: &str) -> bool {
    exe_name.eq_ignore_ascii_case("pwsh.exe")
        || exe_name.eq_ignore_ascii_case("powershell.exe")
        || exe_name.eq_ignore_ascii_case("cmd.exe")
        || exe_name.eq_ignore_ascii_case("wsl.exe")
        || exe_name.eq_ignore_ascii_case("bash.exe")
        || exe_name.eq_ignore_ascii_case("zsh.exe")
        || exe_name.eq_ignore_ascii_case("fish.exe")
        || exe_name.eq_ignore_ascii_case("nu.exe")
}

pub fn list_active_ssh_sessions(
    excluded_pids: &HashSet<u32>,
    config_entries: &[SshHostEntry],
    cache: &mut HashMap<u32, SshSession>,
) -> SessionSnapshot {
    let mut live_pids = HashSet::new();
    let mut parent_map: HashMap<u32, u32> = HashMap::new();
    let mut shell_counts: HashMap<u32, usize> = HashMap::new();
    let mut newly_added = Vec::new();
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        cache.clear();
        return SessionSnapshot::default();
    }

    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snapshot, &mut entry) } != 0 {
        loop {
            let pid = entry.th32ProcessID;
            let ppid = entry.th32ParentProcessID;
            parent_map.insert(pid, ppid);

            let exe_name = utf16_cstr_to_string(&entry.szExeFile);
            if is_shell_exe(&exe_name) {
                *shell_counts.entry(ppid).or_insert(0) += 1;
            } else if !excluded_pids.contains(&pid) && exe_name.eq_ignore_ascii_case("ssh.exe") {
                live_pids.insert(pid);
                if !cache.contains_key(&pid) {
                    if let Some((cmd, started_at)) = read_process_info(pid) {
                        if let Some(session) =
                            parse_ssh_session(pid, &cmd, started_at, config_entries)
                        {
                            cache.insert(pid, session);
                            newly_added.push(pid);
                        }
                    }
                }
            }

            if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
                break;
            }
        }
    }

    unsafe { CloseHandle(snapshot) };
    for pid in newly_added {
        if let Some(session) = cache.get_mut(&pid) {
            session.ancestor_pids = collect_ancestors(pid, &parent_map);
        }
    }
    cache.retain(|pid, _| live_pids.contains(pid));

    let sessions: Vec<SshSession> = cache.values().cloned().collect();
    let mut ssh_counts: HashMap<u32, usize> = HashMap::new();
    for s in &sessions {
        for &anc in &s.ancestor_pids {
            *ssh_counts.entry(anc).or_insert(0) += 1;
        }
    }

    let mut window_ssh_only = HashMap::new();
    for (anc_pid, ssh_cnt) in ssh_counts {
        let shell_cnt = shell_counts.get(&anc_pid).copied().unwrap_or(0);
        window_ssh_only.insert(anc_pid, ssh_cnt >= shell_cnt);
    }

    SessionSnapshot {
        sessions,
        window_ssh_only,
    }
}

fn collect_ancestors(start_pid: u32, parent_map: &HashMap<u32, u32>) -> Vec<u32> {
    let mut ancestors = Vec::new();
    let mut cur = start_pid;
    for _ in 0..16 {
        let Some(&ppid) = parent_map.get(&cur) else {
            break;
        };
        if ppid == 0 || ppid == cur || ancestors.contains(&ppid) {
            break;
        }
        ancestors.push(ppid);
        cur = ppid;
    }
    ancestors
}

fn utf16_cstr_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn read_process_info(pid: u32) -> Option<(String, u64)> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let started_at = read_process_start_time(handle).unwrap_or(0);
    let cmd = read_process_command_line_from_handle(handle);
    unsafe { CloseHandle(handle) };
    cmd.map(|c| (c, started_at))
}

fn read_process_start_time(handle: HANDLE) -> Option<u64> {
    let mut creation: FILETIME = unsafe { zeroed() };
    let mut exit: FILETIME = unsafe { zeroed() };
    let mut kernel: FILETIME = unsafe { zeroed() };
    let mut user: FILETIME = unsafe { zeroed() };

    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    Some(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
}

fn read_process_command_line_from_handle(handle: HANDLE) -> Option<String> {
    let mut pbi: ProcessBasicInformation = unsafe { zeroed() };
    let mut ret_len = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            0,
            &mut pbi as *mut _ as *mut std::ffi::c_void,
            size_of::<ProcessBasicInformation>() as u32,
            &mut ret_len,
        )
    };
    if status != 0 || pbi.peb_base_address == 0 {
        return None;
    }

    #[cfg(target_pointer_width = "64")]
    const PROCESS_PARAMETERS_OFFSET: usize = 0x20;
    #[cfg(target_pointer_width = "64")]
    const COMMAND_LINE_OFFSET: usize = 0x70;

    #[cfg(target_pointer_width = "32")]
    const PROCESS_PARAMETERS_OFFSET: usize = 0x10;
    #[cfg(target_pointer_width = "32")]
    const COMMAND_LINE_OFFSET: usize = 0x40;

    let mut params_ptr: usize = 0;
    if !read_remote_struct(
        handle,
        pbi.peb_base_address + PROCESS_PARAMETERS_OFFSET,
        &mut params_ptr,
    ) || params_ptr == 0
    {
        return None;
    }

    let mut us: UnicodeString = unsafe { zeroed() };
    if !read_remote_struct(handle, params_ptr + COMMAND_LINE_OFFSET, &mut us) {
        return None;
    }
    if us.length == 0 || us.buffer == 0 {
        return Some(String::new());
    }

    let byte_len = (us.length as usize).min(32768);
    let u16_len = byte_len / 2;
    let mut buf = vec![0u16; u16_len];
    let mut bytes_read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            us.buffer as *const std::ffi::c_void,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            u16_len * 2,
            &mut bytes_read,
        )
    };
    if ok == 0 {
        return None;
    }
    let actual_u16 = bytes_read / 2;
    Some(String::from_utf16_lossy(&buf[..actual_u16]))
}

fn read_remote_struct<T>(handle: HANDLE, addr: usize, out: &mut T) -> bool {
    let mut bytes_read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            addr as *const std::ffi::c_void,
            out as *mut T as *mut std::ffi::c_void,
            size_of::<T>(),
            &mut bytes_read,
        )
    };
    ok != 0 && bytes_read == size_of::<T>()
}

pub fn resolve_target(
    window_title: &str,
    fg_pid: u32,
    snapshot: &SessionSnapshot,
    manual_override: Option<&str>,
    allow_unmatched_fallback: bool,
) -> Option<ResolvedTarget> {
    if let Some(host) = manual_override.filter(|s| !s.is_empty()) {
        return Some(ResolvedTarget {
            destination: host.to_string(),
            extra_args: Vec::new(),
            display_name: format!("{} (manual)", host),
        });
    }

    if snapshot.sessions.is_empty() {
        return None;
    }

    let title_lower = window_title.to_ascii_lowercase();
    let mut best: Option<&SshSession> = None;
    let mut best_score = 0u32;

    for s in &snapshot.sessions {
        if fg_pid != 0 && !s.ancestor_pids.contains(&fg_pid) {
            continue;
        }
        let score = score_session(&title_lower, s);
        if score > best_score || (score == best_score && best.map_or(true, |b| is_newer(s, b))) {
            best_score = score;
            best = Some(s);
        }
    }

    let chosen = best?;
    if best_score == 0 {
        let ssh_only = fg_pid == 0
            || snapshot
                .window_ssh_only
                .get(&fg_pid)
                .copied()
                .unwrap_or(false);
        if !allow_unmatched_fallback && !ssh_only {
            return None;
        }
    }

    Some(ResolvedTarget {
        destination: chosen.raw_destination.clone(),
        extra_args: chosen.preserved_flags.clone(),
        display_name: chosen.alias.clone(),
    })
}

fn is_newer(candidate: &SshSession, current: &SshSession) -> bool {
    if candidate.started_at != current.started_at {
        return candidate.started_at > current.started_at;
    }
    candidate.pid > current.pid
}

fn score_session(title_lower: &str, s: &SshSession) -> u32 {
    if title_lower.is_empty() {
        return 0;
    }
    let mut score = 0u32;

    if let Some(ref user) = s.user {
        let full = format!("{}@{}", user, s.hostname).to_ascii_lowercase();
        if title_lower.contains(&full) {
            score = score.max(100);
        }
        let short = format!("{}@{}", user, s.short_hostname).to_ascii_lowercase();
        if title_lower.contains(&short) {
            score = score.max(95);
        }
    }

    if !s.alias.is_empty() && title_lower.contains(&s.alias.to_ascii_lowercase()) {
        score = score.max(80);
    }
    if !s.hostname.is_empty() && title_lower.contains(&s.hostname.to_ascii_lowercase()) {
        score = score.max(70);
    }
    if s.short_hostname.len() >= 3
        && title_lower.contains(&s.short_hostname.to_ascii_lowercase())
    {
        score = score.max(50);
    }

    score
}

#[cfg(test)]
mod tests {
    use super::super::config::parse_ssh_config_str;
    use super::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    #[test]
    fn test_parse_ssh_session_flags() {
        let entries = parse_ssh_config_str(
            "Host devbox\n  HostName devbox.example.com\n  User alice\n",
        );
        let s1 = parse_ssh_session(
            101,
            r#""C:\Windows\System32\OpenSSH\ssh.exe" -p 2222 -i C:\keys\id_ed25519 -L 8080:localhost:8080 devbox"#,
            100,
            &entries,
        )
        .expect("session should parse");
        assert_eq!(s1.raw_destination, "devbox");
        assert_eq!(s1.short_hostname, "devbox");
        assert!(s1.preserved_flags.contains(&"-p".to_string()));
        assert!(s1.preserved_flags.contains(&"2222".to_string()));
        assert!(s1.preserved_flags.contains(&"-i".to_string()));
        assert!(!s1.preserved_flags.contains(&"-L".to_string()));

        let s2 = parse_ssh_session(102, "ssh.exe -J jumpbox gpu-node", 200, &entries)
            .expect("jump session should parse");
        assert_eq!(s2.raw_destination, "gpu-node");
        assert!(s2.preserved_flags.contains(&"-J".to_string()));
    }

    #[test]
    fn test_resolve_target() {
        let entries = parse_ssh_config_str(
            "Host devbox\n  HostName devbox.example.com\n  User alice\n",
        );
        let mut s1 = parse_ssh_session(101, "ssh devbox", 100, &entries).unwrap();
        s1.ancestor_pids = vec![10, 1];
        let mut s2 = parse_ssh_session(102, "ssh gpu-node", 200, &entries).unwrap();
        s2.ancestor_pids = vec![10, 1];

        let empty_snap = SessionSnapshot::default();
        assert!(resolve_target("Windows PowerShell", 1, &empty_snap, None, true).is_none());

        let mut mixed_snap = SessionSnapshot {
            sessions: vec![s1, s2],
            window_ssh_only: HashMap::new(),
        };
        mixed_snap.window_ssh_only.insert(1, false);

        assert!(resolve_target("Windows PowerShell", 999, &mixed_snap, None, true).is_none());
        assert!(resolve_target("Complete Final IPE and PDR |", 1, &mixed_snap, None, false).is_none());

        let shift_fallback =
            resolve_target("Complete Final IPE and PDR |", 1, &mixed_snap, None, true).unwrap();
        assert_eq!(shift_fallback.destination, "gpu-node");

        let matched =
            resolve_target("alice@devbox.example.com: ~/lab", 1, &mixed_snap, None, false).unwrap();
        assert_eq!(matched.destination, "devbox");

        mixed_snap.window_ssh_only.insert(1, true);
        let ssh_only_fallback =
            resolve_target("claude (tmux)", 1, &mixed_snap, None, false).unwrap();
        assert_eq!(ssh_only_fallback.destination, "gpu-node");

        let manual =
            resolve_target("Windows PowerShell", 999, &mixed_snap, Some("workstation"), false)
                .unwrap();
        assert_eq!(manual.destination, "workstation");
    }

    #[test]
    fn test_read_self_command_line() {
        let pid = unsafe { GetCurrentProcessId() };
        let (cmd, _started) = read_process_info(pid).expect("should read current process cmdline");
        assert!(!cmd.is_empty());
    }
}

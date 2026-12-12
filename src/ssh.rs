use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::mem::{size_of, zeroed};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, JobObjectExtendedLimitInformation, SetInformationJobObject,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(
        lp_job_attributes: *const std::ffi::c_void,
        lp_name: *const u16,
    ) -> HANDLE;
}
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshHostEntry {
    pub alias: String,
    pub hostname: String,
    pub user: Option<String>,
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

pub struct SshConfigCache {
    mtime: Option<SystemTime>,
    entries: Vec<SshHostEntry>,
}

impl SshConfigCache {
    pub fn new() -> Self {
        Self {
            mtime: None,
            entries: Vec::new(),
        }
    }

    pub fn get_entries(&mut self) -> Vec<SshHostEntry> {
        let Some(path) = ssh_config_path() else {
            return Vec::new();
        };

        let Ok(meta) = fs::metadata(&path) else {
            return Vec::new();
        };
        let modified = meta.modified().ok();
        if modified.is_some() && modified == self.mtime {
            return self.entries.clone();
        }

        if let Ok(content) = fs::read_to_string(&path) {
            let parsed = parse_ssh_config_str(&content);
            self.mtime = modified;
            self.entries = parsed;
        }
        self.entries.clone()
    }
}

fn ssh_config_path() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join(".ssh").join("config"))
}

pub fn parse_ssh_config_str(content: &str) -> Vec<SshHostEntry> {
    let mut result: Vec<SshHostEntry> = Vec::new();
    let mut current_group_indices: Vec<usize> = Vec::new();

    for raw_line in content.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        let Some((key, value)) = split_directive(line) else {
            continue;
        };

        if key.eq_ignore_ascii_case("Host") {
            current_group_indices.clear();
            for pat in value.split_whitespace() {
                if pat.starts_with('!') || pat.contains('*') || pat.contains('?') {
                    continue;
                }
                let idx = result.len();
                result.push(SshHostEntry {
                    alias: pat.to_string(),
                    hostname: pat.to_string(),
                    user: None,
                });
                current_group_indices.push(idx);
            }
        } else if key.eq_ignore_ascii_case("Match") {
            current_group_indices.clear();
        } else if key.eq_ignore_ascii_case("HostName") {
            for &idx in &current_group_indices {
                result[idx].hostname = value.to_string();
            }
        } else if key.eq_ignore_ascii_case("User") {
            for &idx in &current_group_indices {
                result[idx].user = Some(value.to_string());
            }
        }
    }

    result
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let sep = line.find(|c: char| c.is_whitespace() || c == '=')?;
    if sep == 0 {
        return None;
    }
    let key = line[..sep].trim();
    let mut rest = line[sep..].trim();
    if let Some(stripped) = rest.strip_prefix('=') {
        rest = stripped.trim();
    }
    if rest.len() >= 2 && rest.starts_with('"') && rest.ends_with('"') {
        rest = &rest[1..rest.len() - 1];
    }
    if key.is_empty() || rest.is_empty() {
        return None;
    }
    Some((key, rest))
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

pub fn list_active_ssh_sessions(
    excluded_pids: &HashSet<u32>,
    config_entries: &[SshHostEntry],
    cache: &mut HashMap<u32, SshSession>,
) -> Vec<SshSession> {
    let mut live_pids = HashSet::new();
    let mut parent_map: HashMap<u32, u32> = HashMap::new();
    let mut newly_added = Vec::new();
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        cache.clear();
        return Vec::new();
    }

    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snapshot, &mut entry) } != 0 {
        loop {
            let pid = entry.th32ProcessID;
            parent_map.insert(pid, entry.th32ParentProcessID);

            if !excluded_pids.contains(&pid) {
                let exe_name = utf16_cstr_to_string(&entry.szExeFile);
                if exe_name.eq_ignore_ascii_case("ssh.exe") {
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
    cache.values().cloned().collect()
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
    sessions: &[SshSession],
    manual_override: Option<&str>,
) -> Option<ResolvedTarget> {
    if let Some(host) = manual_override.filter(|s| !s.is_empty()) {
        return Some(ResolvedTarget {
            destination: host.to_string(),
            extra_args: Vec::new(),
            display_name: format!("{} (manual)", host),
        });
    }

    if sessions.is_empty() {
        return None;
    }

    let title_lower = window_title.to_ascii_lowercase();
    let mut best: Option<&SshSession> = None;
    let mut best_score = 0u32;

    for s in sessions {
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

pub struct JobObject {
    handle: HANDLE,
}

unsafe impl Send for JobObject {}
unsafe impl Sync for JobObject {}

impl JobObject {
    pub fn new() -> Option<Self> {
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &mut info as *mut _ as *mut std::ffi::c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(handle);
                return None;
            }
            Some(Self { handle })
        }
    }

    pub fn assign(&self, child: &Child) {
        unsafe {
            let proc_handle = child.as_raw_handle() as HANDLE;
            let _ = AssignProcessToJobObject(self.handle, proc_handle);
        }
    }
}

impl Drop for JobObject {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

struct PersistentWorker {
    pid: u32,
    child: Child,
    stdin: BufWriter<ChildStdin>,
    ack_rx: Receiver<Result<String, String>>,
    stderr_buf: Arc<Mutex<String>>,
    last_used: Instant,
}

impl PersistentWorker {
    fn spawn(
        target: &TargetKey,
        worker_pids: &Arc<Mutex<HashSet<u32>>>,
        job: Option<&JobObject>,
    ) -> Result<Self, String> {
        let ssh_exe = find_ssh_exe();
        let mut cmd = Command::new(&ssh_exe);
        cmd.creation_flags(CREATE_NO_WINDOW)
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "ServerAliveInterval=30",
                "-T",
            ])
            .args(&target.extra_args)
            .arg(&target.destination)
            .arg("umask 077; printf 'READY\\n'; while IFS=' ' read -r p n; do head -c \"$n\" > \"$p\" && printf 'OK\\n'; done")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to start ssh.exe: {}", e))?;

        if let Some(j) = job {
            j.assign(&child);
        }

        let pid = child.id();
        if let Ok(mut set) = worker_pids.lock() {
            set.insert(pid);
        }

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Failed to open ssh stdin".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Failed to open ssh stdout".to_string())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "Failed to open ssh stderr".to_string())?;

        let (ack_tx, ack_rx) = mpsc::channel();
        let _ = thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) => {
                            let _ = ack_tx.send(Err("SSH worker closed stdout".to_string()));
                            break;
                        }
                        Ok(_) => {
                            let trimmed = line.trim().to_string();
                            if ack_tx.send(Ok(trimmed)).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = ack_tx.send(Err(format!("SSH stdout read error: {}", e)));
                            break;
                        }
                    }
                }
            });

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_buf_clone = Arc::clone(&stderr_buf);
        let _ = thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                let mut reader = BufReader::new(stderr);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line) {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut buf) = stderr_buf_clone.lock() {
                        if buf.len() < 2048 {
                            buf.push_str(&line);
                        }
                    }
                    line.clear();
                }
            });

        let worker = Self {
            pid,
            child,
            stdin: BufWriter::with_capacity(64 * 1024, stdin),
            ack_rx,
            stderr_buf,
            last_used: Instant::now(),
        };

        match worker.ack_rx.recv_timeout(Duration::from_secs(6)) {
            Ok(Ok(ref line)) if line == "READY" => Ok(worker),
            Ok(Ok(other)) => {
                let msg = worker.with_stderr(format!("Unexpected SSH handshake: {}", other));
                worker.kill(worker_pids);
                Err(msg)
            }
            Ok(Err(e)) => {
                let msg = worker.with_stderr(e);
                worker.kill(worker_pids);
                Err(msg)
            }
            Err(_) => {
                let msg = worker.with_stderr("SSH handshake timed out after 6s".to_string());
                worker.kill(worker_pids);
                Err(msg)
            }
        }
    }

    fn send_file(&mut self, remote_path: &str, bytes: &[u8]) -> Result<(), String> {
        let header = format!("{} {}\n", remote_path, bytes.len());
        self.stdin
            .write_all(header.as_bytes())
            .and_then(|_| self.stdin.write_all(bytes))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("Write to SSH worker failed: {}", e))?;

        match self.ack_rx.recv_timeout(Duration::from_secs(15)) {
            Ok(Ok(line)) if line == "OK" => {
                self.last_used = Instant::now();
                Ok(())
            }
            Ok(Ok(other)) => Err(format!("Unexpected SSH worker response: {}", other)),
            Ok(Err(e)) => Err(self.with_stderr(e)),
            Err(_) => Err(self.with_stderr("SSH upload timed out after 15s".to_string())),
        }
    }

    fn with_stderr(&self, base: String) -> String {
        if let Ok(buf) = self.stderr_buf.lock() {
            let trimmed = buf.trim();
            if !trimmed.is_empty() {
                return format!("{}: {}", base, trimmed);
            }
        }
        base
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn kill(mut self, worker_pids: &Arc<Mutex<HashSet<u32>>>) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Ok(mut set) = worker_pids.lock() {
            set.remove(&self.pid);
        }
    }
}

pub struct WorkerPool {
    workers: Mutex<HashMap<TargetKey, PersistentWorker>>,
    connecting: Mutex<HashSet<TargetKey>>,
    failed_cooldown: Mutex<HashMap<TargetKey, Instant>>,
    worker_pids: Arc<Mutex<HashSet<u32>>>,
    job: Option<JobObject>,
}

impl WorkerPool {
    pub fn new() -> Self {
        Self {
            workers: Mutex::new(HashMap::new()),
            connecting: Mutex::new(HashSet::new()),
            failed_cooldown: Mutex::new(HashMap::new()),
            worker_pids: Arc::new(Mutex::new(HashSet::new())),
            job: JobObject::new(),
        }
    }

    pub fn worker_pids_snapshot(&self) -> HashSet<u32> {
        self.worker_pids
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    pub fn prewarm_sessions(self: &Arc<Self>, sessions: &[SshSession]) {
        for s in sessions {
            let key = TargetKey {
                destination: s.raw_destination.clone(),
                extra_args: s.preserved_flags.clone(),
            };

            let already_has = self
                .workers
                .lock()
                .map(|w| w.contains_key(&key))
                .unwrap_or(false);
            if already_has {
                continue;
            }

            let in_cooldown = self
                .failed_cooldown
                .lock()
                .map(|c| {
                    c.get(&key)
                        .map_or(false, |t| t.elapsed() < Duration::from_secs(60))
                })
                .unwrap_or(false);
            if in_cooldown {
                continue;
            }

            let inserted = self
                .connecting
                .lock()
                .map(|mut c| c.insert(key.clone()))
                .unwrap_or(false);
            if !inserted {
                continue;
            }

            let pool = Arc::clone(self);
            let _ = thread::Builder::new()
                .stack_size(128 * 1024)
                .spawn(move || {
                    let res = PersistentWorker::spawn(&key, &pool.worker_pids, pool.job.as_ref());
                    match res {
                        Ok(worker) => {
                            if let Ok(mut workers) = pool.workers.lock() {
                                if let Some(old) = workers.insert(key.clone(), worker) {
                                    old.kill(&pool.worker_pids);
                                }
                            }
                        }
                        Err(_) => {
                            if let Ok(mut cd) = pool.failed_cooldown.lock() {
                                cd.insert(key.clone(), Instant::now());
                            }
                        }
                    }
                    if let Ok(mut conn) = pool.connecting.lock() {
                        conn.remove(&key);
                    }
                });
        }
    }

    pub fn upload(
        &self,
        target: &ResolvedTarget,
        remote_path: &str,
        bytes: &[u8],
    ) -> Result<(), String> {
        let key = target.key();

        let existing = self
            .workers
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&key));

        if let Some(mut worker) = existing {
            if worker.is_alive() {
                match worker.send_file(remote_path, bytes) {
                    Ok(()) => {
                        if let Ok(mut map) = self.workers.lock() {
                            map.insert(key, worker);
                        }
                        return Ok(());
                    }
                    Err(_) => {
                        worker.kill(&self.worker_pids);
                    }
                }
            } else {
                worker.kill(&self.worker_pids);
            }
        }

        let mut fresh = PersistentWorker::spawn(&key, &self.worker_pids, self.job.as_ref())?;
        match fresh.send_file(remote_path, bytes) {
            Ok(()) => {
                if let Ok(mut map) = self.workers.lock() {
                    map.insert(key, fresh);
                }
                Ok(())
            }
            Err(err) => {
                fresh.kill(&self.worker_pids);
                if let Ok(mut cd) = self.failed_cooldown.lock() {
                    cd.insert(key, Instant::now());
                }
                Err(format!("Upload to {} failed: {}", target.destination, err))
            }
        }
    }

    pub fn prune_idle(&self, sessions: &[SshSession]) {
        let active_keys: HashSet<TargetKey> = sessions
            .iter()
            .map(|s| TargetKey {
                destination: s.raw_destination.clone(),
                extra_args: s.preserved_flags.clone(),
            })
            .collect();

        let mut to_kill = Vec::new();
        if let Ok(mut map) = self.workers.lock() {
            let mut stale = Vec::new();
            for (k, w) in map.iter_mut() {
                if !w.is_alive()
                    || (!active_keys.contains(k)
                        && w.last_used.elapsed() > Duration::from_secs(30))
                {
                    stale.push(k.clone());
                }
            }

            for k in stale {
                if let Some(w) = map.remove(&k) {
                    to_kill.push(w);
                }
            }
        }

        for w in to_kill {
            w.kill(&self.worker_pids);
        }
    }

    pub fn shutdown_all(&self) {
        let to_kill: Vec<PersistentWorker> = self
            .workers
            .lock()
            .map(|mut map| map.drain().map(|(_, v)| v).collect())
            .unwrap_or_default();
        for w in to_kill {
            w.kill(&self.worker_pids);
        }
    }
}

fn find_ssh_exe() -> String {
    let default_path = r"C:\Windows\System32\OpenSSH\ssh.exe";
    if std::path::Path::new(default_path).exists() {
        default_path.to_string()
    } else {
        "ssh.exe".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    #[test]
    fn test_parse_ssh_config() {
        let cfg = "\
# sample config
Host devbox
  HostName devbox.example.com
  User alice

Host jumpbox
  HostName jump.example.com
  User alice

Host *
  ServerAliveInterval 60
";
        let entries = parse_ssh_config_str(cfg);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].alias, "devbox");
        assert_eq!(entries[0].hostname, "devbox.example.com");
        assert_eq!(entries[0].user.as_deref(), Some("alice"));
    }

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
        let sessions = vec![s1, s2];

        assert!(resolve_target("Windows PowerShell", 1, &[], None).is_none());

        assert!(resolve_target("Windows PowerShell", 999, &sessions, None).is_none());

        let cmd_fallback =
            resolve_target(r"C:\WINDOWS\system32\cmd.exe", 1, &sessions, None).unwrap();
        assert_eq!(cmd_fallback.destination, "gpu-node");

        let matched =
            resolve_target("alice@devbox.example.com: ~/lab", 1, &sessions, None).unwrap();
        assert_eq!(matched.destination, "devbox");

        let generic = resolve_target("claude (tmux)", 1, &sessions, None).unwrap();
        assert_eq!(generic.destination, "gpu-node");

        let manual = resolve_target("Windows PowerShell", 999, &sessions, Some("workstation")).unwrap();
        assert_eq!(manual.destination, "workstation");
    }

    #[test]
    fn test_job_object_creation() {
        assert!(JobObject::new().is_some());
    }

    #[test]
    fn test_read_self_command_line() {
        let pid = unsafe { GetCurrentProcessId() };
        let (cmd, _started) = read_process_info(pid).expect("should read current process cmdline");
        assert!(!cmd.is_empty());
    }
}

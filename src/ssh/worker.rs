use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::mem::{size_of, zeroed};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, JobObjectExtendedLimitInformation, SetInformationJobObject,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

use super::session::{ResolvedTarget, SshSession, TargetKey};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(
        lp_job_attributes: *const std::ffi::c_void,
        lp_name: *const u16,
    ) -> HANDLE;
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

        self.wait_for_ok(Duration::from_secs(15))
    }

    fn send_file_path(&mut self, remote_path: &str, local_path: &Path) -> Result<(), String> {
        let mut file = File::open(local_path)
            .map_err(|e| format!("Failed to open '{}': {}", local_path.display(), e))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("Failed to stat '{}': {}", local_path.display(), e))?
            .len();

        let header = format!("{} {}\n", remote_path, file_len);
        self.stdin
            .write_all(header.as_bytes())
            .and_then(|_| std::io::copy(&mut file, &mut self.stdin).map(|_| ()))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("Stream to SSH worker failed: {}", e))?;

        self.wait_for_ok(Duration::from_secs(60))
    }

    fn wait_for_ok(&mut self, timeout: Duration) -> Result<(), String> {
        match self.ack_rx.recv_timeout(timeout) {
            Ok(Ok(line)) if line == "OK" => {
                self.last_used = Instant::now();
                Ok(())
            }
            Ok(Ok(other)) => Err(format!("Unexpected SSH worker response: {}", other)),
            Ok(Err(e)) => Err(self.with_stderr(e)),
            Err(_) => Err(self.with_stderr(format!(
                "SSH upload timed out after {}s",
                timeout.as_secs()
            ))),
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
        self.with_worker(target, |w| w.send_file(remote_path, bytes))
    }

    pub fn upload_file(
        &self,
        target: &ResolvedTarget,
        remote_path: &str,
        local_path: &Path,
    ) -> Result<(), String> {
        self.with_worker(target, |w| w.send_file_path(remote_path, local_path))
    }

    fn with_worker<F>(&self, target: &ResolvedTarget, op: F) -> Result<(), String>
    where
        F: Fn(&mut PersistentWorker) -> Result<(), String>,
    {
        let key = target.key();

        let existing = self
            .workers
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&key));

        if let Some(mut worker) = existing {
            if worker.is_alive() {
                match op(&mut worker) {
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
        match op(&mut fresh) {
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

pub fn sanitize_remote_filename(name: &str) -> String {
    let mut out = String::with_capacity(name.len().min(80));
    let mut prev_underscore = false;

    for ch in name.chars() {
        if out.len() >= 80 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
            if ch == '_' {
                if !prev_underscore {
                    out.push('_');
                    prev_underscore = true;
                }
            } else {
                out.push(ch);
                prev_underscore = false;
            }
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }

    let trimmed = out.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() {
        "file".to_string()
    } else {
        trimmed.to_string()
    }
}

fn find_ssh_exe() -> String {
    let default_path = r"C:\Windows\System32\OpenSSH\ssh.exe";
    if Path::new(default_path).exists() {
        default_path.to_string()
    } else {
        "ssh.exe".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_job_object_creation() {
        assert!(JobObject::new().is_some());
    }

    #[test]
    fn test_sanitize_remote_filename() {
        assert_eq!(sanitize_remote_filename("my report (1).pdf"), "my_report_1_.pdf");
        assert_eq!(sanitize_remote_filename("hello world.txt"), "hello_world.txt");
        assert_eq!(sanitize_remote_filename("a;rm -rf /`$x.bin"), "a_rm_-rf_x.bin");
        assert_eq!(sanitize_remote_filename("...___..."), "file");
        assert_eq!(sanitize_remote_filename(""), "file");
    }
}

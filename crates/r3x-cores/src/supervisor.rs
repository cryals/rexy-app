use chrono::Utc;
use parking_lot::Mutex;
use r3x_domain::{CoreId, LogCategory, LogEntry, LogLevel, R3xError};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;

pub fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

pub struct SupervisedProcess {
    pub pid: u32,
    child: Arc<AsyncMutex<Child>>,
    reader_tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for SupervisedProcess {
    fn drop(&mut self) {
        let mut tasks = self.reader_tasks.lock();
        for task in tasks.drain(..) {
            task.abort();
        }
    }
}

impl SupervisedProcess {
    pub fn spawn(
        core_id: CoreId,
        binary: &Path,
        args: &[String],
        work_dir: &Path,
        log_tx: mpsc::Sender<LogEntry>,
    ) -> Result<Self, R3xError> {
        Self::spawn_with_inherited_fd(core_id, binary, args, work_dir, log_tx, None)
    }

    pub fn spawn_with_inherited_fd(
        core_id: CoreId,
        binary: &Path,
        args: &[String],
        work_dir: &Path,
        log_tx: mpsc::Sender<LogEntry>,
        inherit_fd: Option<i32>,
    ) -> Result<Self, R3xError> {
        Self::spawn_with_env(core_id, binary, args, work_dir, &[], log_tx, inherit_fd)
    }

    pub fn spawn_with_env(
        core_id: CoreId,
        binary: &Path,
        args: &[String],
        work_dir: &Path,
        env_vars: &[(&str, &str)],
        log_tx: mpsc::Sender<LogEntry>,
        inherit_fd: Option<i32>,
    ) -> Result<Self, R3xError> {
        let mut cmd = Command::new(binary);
        cmd.args(args)
            .current_dir(work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in env_vars {
            cmd.env(k, v);
        }

        #[cfg(target_os = "windows")]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
            let _ = inherit_fd;
        }

        #[cfg(unix)]
        if let Some(fd) = inherit_fd.filter(|&fd| fd >= 0) {
            unsafe {
                cmd.pre_exec(move || {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 {
                        let _ = libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                    Ok(())
                });
            }
        }

        let mut child = cmd.spawn().map_err(|e| R3xError::CoreProcessFailed {
            core: core_id.to_string(),
            reason: format!("failed spawning {}: {e}", binary.display()),
        })?;

        let pid = child.id().unwrap_or(0);
        let source = core_id.display_name().to_owned();
        let mut reader_tasks = Vec::with_capacity(2);

        if let Some(stdout) = child.stdout.take() {
            let tx = log_tx.clone();
            let src = source.clone();
            reader_tasks.push(tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let clean = strip_ansi_codes(&line);
                    if clean.trim().is_empty() {
                        continue;
                    }
                    if tx
                        .send(LogEntry {
                            id: 0,
                            timestamp: Utc::now(),
                            category: LogCategory::Core,
                            level: LogLevel::Info,
                            source: src.clone(),
                            message: clean,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }));
        }

        if let Some(stderr) = child.stderr.take() {
            reader_tasks.push(tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let clean = strip_ansi_codes(&line);
                    if clean.trim().is_empty() {
                        continue;
                    }
                    if log_tx
                        .send(LogEntry {
                            id: 0,
                            timestamp: Utc::now(),
                            category: LogCategory::Core,
                            level: LogLevel::Warn,
                            source: source.clone(),
                            message: clean,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }));
        }

        Ok(Self {
            pid,
            child: Arc::new(AsyncMutex::new(child)),
            reader_tasks: Mutex::new(reader_tasks),
        })
    }

    #[must_use]
    pub fn is_alive(&self) -> bool {
        let Ok(mut guard) = self.child.try_lock() else {
            return false;
        };
        matches!(guard.try_wait(), Ok(None))
    }

    pub async fn terminate(&self) -> Result<(), R3xError> {
        {
            let mut tasks = self.reader_tasks.lock();
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        let mut guard = self.child.lock().await;
        if matches!(guard.try_wait(), Ok(Some(_))) {
            return Ok(());
        }
        guard
            .start_kill()
            .map_err(|e| R3xError::CoreProcessFailed {
                core: format!("pid-{}", self.pid),
                reason: format!("failed stopping core process: {e}"),
            })?;
        let _ = tokio::time::timeout(Duration::from_secs(3), guard.wait()).await;
        Ok(())
    }

    pub fn terminate_sync_best_effort(&self) {
        {
            let mut tasks = self.reader_tasks.lock();
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        if let Ok(mut guard) = self.child.try_lock() {
            if !matches!(guard.try_wait(), Ok(Some(_))) {
                let _ = guard.start_kill();
            }
            let _ = guard.try_wait();
        }
    }
}

pub async fn probe_tcp_ready(addr: SocketAddr, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

#[must_use]
pub fn read_process_metrics(pid: u32) -> (Option<f32>, Option<u64>) {
    static PROC_SYS: OnceLock<Mutex<Option<System>>> = OnceLock::new();
    if pid == 0 {
        return (None, None);
    }
    let cell = PROC_SYS.get_or_init(|| Mutex::new(System::new().ok()));
    let mut guard = cell.lock();
    let Some(ref mut sys) = *guard else {
        return (None, None);
    };
    let target = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::nothing().with_cpu().with_memory(),
    );
    let logical_cpus = std::thread::available_parallelism()
        .map(|n| n.get() as f32)
        .unwrap_or(1.0)
        .max(1.0);
    if let Some(proc_info) = sys.process(target) {
        (
            Some((proc_info.cpu_usage() / logical_cpus).clamp(0.0, 100.0)),
            Some(proc_info.memory()),
        )
    } else {
        (None, None)
    }
}

pub(crate) struct ProcessRegistry {
    processes: Mutex<HashMap<u32, Arc<SupervisedProcess>>>,
}

impl ProcessRegistry {
    pub fn new() -> Self {
        Self {
            processes: Mutex::new(HashMap::new()),
        }
    }

    pub fn insert(&self, proc_handle: Arc<SupervisedProcess>) {
        if proc_handle.pid > 0 {
            self.processes.lock().insert(proc_handle.pid, proc_handle);
        }
    }

    pub fn get(&self, pid: u32) -> Option<Arc<SupervisedProcess>> {
        if pid == 0 {
            return None;
        }
        self.processes.lock().get(&pid).cloned()
    }

    pub fn remove(&self, pid: u32) -> Option<Arc<SupervisedProcess>> {
        if pid == 0 {
            return None;
        }
        self.processes.lock().remove(&pid)
    }
}

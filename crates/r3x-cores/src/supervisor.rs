use chrono::Utc;
use parking_lot::Mutex;
use r3x_domain::{CoreId, LogCategory, LogEntry, LogLevel, R3xError};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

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
    child: Arc<Mutex<Child>>,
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
        let mut cmd = Command::new(binary);
        cmd.args(args)
            .current_dir(work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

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

        if let Some(stdout) = child.stdout.take() {
            let tx = log_tx.clone();
            let src = source.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let clean = strip_ansi_codes(&line);
                    if clean.trim().is_empty() {
                        continue;
                    }
                    let _ = tx
                        .send(LogEntry {
                            id: 0,
                            timestamp: Utc::now(),
                            category: LogCategory::Core,
                            level: LogLevel::Info,
                            source: src.clone(),
                            message: clean,
                        })
                        .await;
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let clean = strip_ansi_codes(&line);
                    if clean.trim().is_empty() {
                        continue;
                    }
                    let _ = log_tx
                        .send(LogEntry {
                            id: 0,
                            timestamp: Utc::now(),
                            category: LogCategory::Core,
                            level: LogLevel::Warn,
                            source: source.clone(),
                            message: clean,
                        })
                        .await;
                }
            });
        }

        Ok(Self {
            pid,
            child: Arc::new(Mutex::new(child)),
        })
    }

    #[must_use]
    pub fn is_alive(&self) -> bool {
        let mut guard = self.child.lock();
        matches!(guard.try_wait(), Ok(None))
    }

    pub fn terminate(&self) -> Result<(), R3xError> {
        let mut guard = self.child.lock();
        if matches!(guard.try_wait(), Ok(Some(_))) {
            return Ok(());
        }
        guard.start_kill().map_err(|e| R3xError::CoreProcessFailed {
            core: format!("pid-{}", self.pid),
            reason: format!("failed stopping core process: {e}"),
        })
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
    if pid == 0 {
        return (None, None);
    }
    let Ok(mut sys) = System::new() else {
        return (None, None);
    };
    let target = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::everything(),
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
        self.processes.lock().insert(proc_handle.pid, proc_handle);
    }

    pub fn get(&self, pid: u32) -> Option<Arc<SupervisedProcess>> {
        self.processes.lock().get(&pid).cloned()
    }

    pub fn remove(&self, pid: u32) -> Option<Arc<SupervisedProcess>> {
        self.processes.lock().remove(&pid)
    }
}

use chrono::Utc;
use parking_lot::Mutex;
use r3x_domain::{LogCategory, LogEntry, LogLevel, RingBuffer};
use r3x_security::Redactor;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::broadcast;

const MAX_COMBINED_ENTRIES: usize = 5000;
const MAX_CATEGORY_ENTRIES: usize = 1500;
const MAX_LOG_FILE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_ROTATED_FILES: usize = 5;

struct LogFileWriter {
    writer: BufWriter<File>,
    written_bytes: u64,
}

struct LogState {
    combined: RingBuffer<LogEntry>,
    by_category: HashMap<LogCategory, RingBuffer<LogEntry>>,
    log_dir: Option<PathBuf>,
    log_file: Option<LogFileWriter>,
}

pub struct LogHub {
    next_id: AtomicU64,
    state: Mutex<LogState>,
    tx: broadcast::Sender<LogEntry>,
}

fn ensure_private_log_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        let _ = builder.create(dir);
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = fs::create_dir_all(dir);
    }
}

fn open_private_log_file(path: &Path) -> Option<LogFileWriter> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    let existing_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    Some(LogFileWriter {
        writer: BufWriter::with_capacity(8192, file),
        written_bytes: existing_len,
    })
}

impl LogHub {
    #[must_use]
    pub fn new(log_dir: Option<PathBuf>) -> Self {
        if let Some(ref dir) = log_dir {
            ensure_private_log_dir(dir);
        }
        let (tx, _) = broadcast::channel(512);
        Self {
            next_id: AtomicU64::new(1),
            state: Mutex::new(LogState {
                combined: RingBuffer::new(MAX_COMBINED_ENTRIES),
                by_category: HashMap::new(),
                log_dir,
                log_file: None,
            }),
            tx,
        }
    }

    pub fn record(
        &self,
        category: LogCategory,
        level: LogLevel,
        source: impl Into<String>,
        message: impl AsRef<str>,
    ) -> LogEntry {
        let raw = LogEntry {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp: Utc::now(),
            category,
            level,
            source: source.into(),
            message: message.as_ref().to_owned(),
        };
        self.push_entry(raw)
    }

    pub fn push_entry(&self, entry: LogEntry) -> LogEntry {
        let mut clean = Redactor::redact_log_entry(&entry);
        if clean.id == 0 {
            clean.id = self.next_id.fetch_add(1, Ordering::Relaxed);
        }

        {
            let mut guard = self.state.lock();
            guard.combined.push(clean.clone());
            guard
                .by_category
                .entry(clean.category)
                .or_insert_with(|| RingBuffer::new(MAX_CATEGORY_ENTRIES))
                .push(clean.clone());

            Self::append_rotating_file(&mut guard, &clean);
        }

        let _ = self.tx.send(clean.clone());
        clean
    }

    fn append_rotating_file(state: &mut LogState, entry: &LogEntry) {
        let Some(ref dir) = state.log_dir else {
            return;
        };
        let need_rotate = state
            .log_file
            .as_ref()
            .is_some_and(|lf| lf.written_bytes >= MAX_LOG_FILE_BYTES);
        if need_rotate {
            if let Some(mut old) = state.log_file.take() {
                let _ = old.writer.flush();
            }
            let active = dir.join("r3x.log");
            for idx in (1..MAX_ROTATED_FILES).rev() {
                let src = dir.join(format!("r3x.log.{idx}"));
                let dst = dir.join(format!("r3x.log.{}", idx + 1));
                if src.exists() {
                    let _ = fs::rename(&src, &dst);
                }
            }
            let _ = fs::rename(&active, dir.join("r3x.log.1"));
        }

        if state.log_file.is_none() {
            let active = dir.join("r3x.log");
            if let Ok(meta) = fs::metadata(&active)
                && meta.len() >= MAX_LOG_FILE_BYTES
            {
                for idx in (1..MAX_ROTATED_FILES).rev() {
                    let src = dir.join(format!("r3x.log.{idx}"));
                    let dst = dir.join(format!("r3x.log.{}", idx + 1));
                    if src.exists() {
                        let _ = fs::rename(&src, &dst);
                    }
                }
                let _ = fs::rename(&active, dir.join("r3x.log.1"));
            }
            state.log_file = open_private_log_file(&active);
        }

        if let Some(ref mut lf) = state.log_file {
            let line = format!(
                "{} [{:?}] [{:?}] {}: {}\n",
                entry.timestamp.to_rfc3339(),
                entry.level,
                entry.category,
                entry.source,
                entry.message
            );
            if lf.writer.write_all(line.as_bytes()).is_ok() {
                lf.written_bytes = lf.written_bytes.saturating_add(line.len() as u64);
                if matches!(entry.level, LogLevel::Warn | LogLevel::Error) {
                    let _ = lf.writer.flush();
                }
            }
        }
    }

    #[must_use]
    pub fn len(&self, category: Option<LogCategory>) -> usize {
        let guard = self.state.lock();
        match category {
            Some(cat) => guard.by_category.get(&cat).map_or(0, |b| b.len()),
            None => guard.combined.len(),
        }
    }

    #[must_use]
    pub fn is_empty(&self, category: Option<LogCategory>) -> bool {
        self.len(category) == 0
    }

    #[must_use]
    pub fn recent(&self, category: Option<LogCategory>, limit: usize) -> Vec<LogEntry> {
        let guard = self.state.lock();
        match category {
            Some(cat) => match guard.by_category.get(&cat) {
                Some(buf) => {
                    let skip = buf.len().saturating_sub(limit);
                    buf.iter().skip(skip).cloned().collect()
                }
                None => Vec::new(),
            },
            None => {
                let skip = guard.combined.len().saturating_sub(limit);
                guard.combined.iter().skip(skip).cloned().collect()
            }
        }
    }

    pub fn clear(&self, category: Option<LogCategory>) {
        let mut guard = self.state.lock();
        match category {
            Some(cat) => {
                if let Some(buf) = guard.by_category.get_mut(&cat) {
                    buf.clear();
                }
            }
            None => {
                guard.combined.clear();
                guard.by_category.clear();
            }
        }
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<LogEntry> {
        self.tx.subscribe()
    }
}

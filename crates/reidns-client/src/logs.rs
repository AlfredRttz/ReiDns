use serde::Serialize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_ENTRIES: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    pub id: u64,
    pub ts_ms: u64,
    pub level: LogLevel,
    pub tag: String,
    pub msg: String,
}

pub struct LogBuffer {
    next_id: AtomicU64,
    entries: Mutex<VecDeque<LogEntry>>,
    echo_stderr: bool,
}

impl LogBuffer {
    pub fn new(echo_stderr: bool) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            entries: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            echo_stderr,
        }
    }

    pub fn push(&self, level: LogLevel, tag: &str, msg: impl Into<String>) {
        let msg = msg.into();
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if self.echo_stderr {
            let lvl = match level {
                LogLevel::Debug => "DBG",
                LogLevel::Info => "INF",
                LogLevel::Warn => "WRN",
                LogLevel::Error => "ERR",
            };
            eprintln!("[reidns:{tag}] {lvl} {msg}");
        }
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= MAX_LOG_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(LogEntry {
                id,
                ts_ms,
                level,
                tag: tag.to_string(),
                msg,
            });
        }
    }

    pub fn info(&self, tag: &str, msg: impl Into<String>) {
        self.push(LogLevel::Info, tag, msg);
    }

    pub fn warn(&self, tag: &str, msg: impl Into<String>) {
        self.push(LogLevel::Warn, tag, msg);
    }

    pub fn error(&self, tag: &str, msg: impl Into<String>) {
        self.push(LogLevel::Error, tag, msg);
    }

    pub fn debug(&self, tag: &str, msg: impl Into<String>) {
        self.push(LogLevel::Debug, tag, msg);
    }

    pub fn since(&self, since_id: u64) -> Vec<LogEntry> {
        self.entries
            .lock()
            .map(|g| g.iter().filter(|e| e.id > since_id).cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.entries.lock() {
            g.clear();
        }
    }
}

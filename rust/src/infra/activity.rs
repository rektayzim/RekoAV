use chrono::{DateTime, Local};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::OnceLock;

use super::paths::AppPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventKind {
    Detection,
    Scan,
    Update,
    Protection,
    Quarantine,
    Info,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ActivityEntry {
    pub time: DateTime<Local>,
    pub kind: EventKind,
    pub title: String,
    pub details: String,
    pub path: Option<String>,
    pub threat: Option<String>,
}

static LOG_BUF: OnceLock<Mutex<Vec<ActivityEntry>>> = OnceLock::new();

pub struct ActivityLog;

impl ActivityLog {
    fn buf() -> &'static Mutex<Vec<ActivityEntry>> {
        LOG_BUF.get_or_init(|| Mutex::new(Self::load_recent()))
    }

    fn load_recent() -> Vec<ActivityEntry> {
        let path = &AppPaths::get().activity_file;
        let Ok(raw) = fs::read_to_string(path) else {
            return Vec::new();
        };
        let lines: Vec<&str> = raw.lines().collect();
        let start = lines.len().saturating_sub(2500);
        let mut out = Vec::with_capacity(lines.len() - start);
        for line in &lines[start..] {
            if let Ok(e) = serde_json::from_str::<ActivityEntry>(line) {
                out.push(e);
            }
        }
        out
    }

    pub fn add(
        kind: EventKind,
        title: impl Into<String>,
        details: impl Into<String>,
        path: Option<String>,
        threat: Option<String>,
    ) {
        let entry = ActivityEntry {
            time: Local::now(),
            kind,
            title: title.into(),
            details: details.into(),
            path,
            threat,
        };
        let mut guard = Self::buf().lock();
        if let Ok(line) = serde_json::to_string(&entry)
            && let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&AppPaths::get().activity_file)
        {
            let _ = writeln!(f, "{}", line);
        }
        guard.push(entry);
        if guard.len() > 2500 {
            let drain = guard.len() - 2500;
            guard.drain(0..drain);
        }
    }

    pub fn snapshot() -> Vec<ActivityEntry> {
        Self::buf().lock().clone()
    }

    pub fn clear() {
        let mut guard = Self::buf().lock();
        guard.clear();
        let _ = fs::remove_file(&AppPaths::get().activity_file);
    }
}

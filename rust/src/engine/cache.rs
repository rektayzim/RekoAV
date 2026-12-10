use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::infra::paths::AppPaths;
use crate::infra::settings::{HeuristicLevel, SettingsStore};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct CacheEntry {
    size: u64,
    mtime_secs: i64,
    heur_level: u8,
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheBlob {
    fingerprint: String,
    entries: HashMap<String, CacheEntry>,
}

/// Kalıcı temiz dosya tarama önbelleği (değişmeyen temiz dosyaları hızlandırır).
pub struct ScanCache {
    fingerprint: RwLock<String>,
    entries: RwLock<HashMap<String, CacheEntry>>,
    dirty: AtomicBool,
}

impl ScanCache {
    pub fn new() -> Self {
        Self {
            fingerprint: RwLock::new(String::new()),
            entries: RwLock::new(HashMap::new()),
            dirty: AtomicBool::new(false),
        }
    }

    pub fn load(&self, current_fp: &str) {
        *self.fingerprint.write() = current_fp.to_string();
        let mut map = self.entries.write();
        map.clear();
        if let Ok(raw) = fs::read_to_string(&AppPaths::get().cache_file)
            && let Ok(blob) = serde_json::from_str::<CacheBlob>(&raw)
            && blob.fingerprint == current_fp
        {
            *map = blob.entries;
        }
    }

    pub fn invalidate_for_database(&self, new_fp: &str) {
        if *self.fingerprint.read() == new_fp {
            return;
        }
        *self.fingerprint.write() = new_fp.to_string();
        self.entries.write().clear();
        self.dirty.store(true, Ordering::Relaxed);
        self.save();
    }

    pub fn is_known_clean(&self, path: &str, size: u64, mtime_secs: i64, level: HeuristicLevel) -> bool {
        if !SettingsStore::snapshot().use_scan_cache {
            return false;
        }
        let key = path.to_ascii_lowercase();
        let g = self.entries.read();
        if let Some(e) = g.get(&key) {
            return e.size == size && e.mtime_secs == mtime_secs && e.heur_level >= level as u8;
        }
        false
    }

    pub fn mark_clean(&self, path: &str, size: u64, mtime_secs: i64, level: HeuristicLevel) {
        if !SettingsStore::snapshot().use_scan_cache {
            return;
        }
        let mut g = self.entries.write();
        if g.len() > 250_000 {
            return;
        }
        g.insert(
            path.to_ascii_lowercase(),
            CacheEntry {
                size,
                mtime_secs,
                heur_level: level as u8,
            },
        );
        self.dirty.store(true, Ordering::Relaxed);
    }

    pub fn clear(&self) {
        self.entries.write().clear();
        self.dirty.store(false, Ordering::Relaxed);
        let _ = fs::remove_file(&AppPaths::get().cache_file);
    }

    pub fn save(&self) {
        if !self.dirty.swap(false, Ordering::Relaxed) {
            return;
        }
        let blob = CacheBlob {
            fingerprint: self.fingerprint.read().clone(),
            entries: self.entries.read().clone(),
        };
        let path = &AppPaths::get().cache_file;
        let tmp = path.with_extension("bin.tmp");
        if let Ok(json) = serde_json::to_string(&blob)
            && fs::write(&tmp, json).is_ok()
        {
            let _ = fs::rename(&tmp, path);
        }
    }
}

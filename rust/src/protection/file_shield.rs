use chrono::{DateTime, Local};
use crossbeam_channel::{bounded, Sender};
use notify::{Event, EventKind as NotifyKind, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::engine::scanner::ScanCoordinator;
use crate::infra::activity::{ActivityLog, EventKind};
use crate::infra::paths::{is_under, AppPaths};
use crate::infra::settings::{SettingsStore, ThreatAction};
use crate::models::{DetectionSource, FileScanResult, ScanVerdict};
use crate::quarantine::QuarantineManager;

#[derive(Debug, Clone)]
pub struct RealTimeAlert {
    pub scan_result: FileScanResult,
    pub source: DetectionSource,
    pub auto_quarantined: bool,
    pub action_taken: String,
    pub timestamp: DateTime<Local>,
}

const TEMP_DOWNLOAD_EXTS: &[&str] = &[
    ".crdownload",
    ".part",
    ".tmp",
    ".opdownload",
    ".download",
    ".partial",
];

/// Native Windows ReadDirectoryChangesW gerçek zamanlı dosya kalkanı.
pub struct FileSystemShield {
    scanner: Arc<ScanCoordinator>,
    quarantine: Arc<QuarantineManager>,
    alert_tx: Sender<RealTimeAlert>,
    running: Arc<AtomicBool>,
    scanned_count: Arc<AtomicU64>,
    watched_count: Arc<AtomicUsize>,
    watcher: Mutex<Option<RecommendedWatcher>>,
}

impl FileSystemShield {
    pub fn new(
        scanner: Arc<ScanCoordinator>,
        quarantine: Arc<QuarantineManager>,
        alert_tx: Sender<RealTimeAlert>,
    ) -> Self {
        Self {
            scanner,
            quarantine,
            alert_tx,
            running: Arc::new(AtomicBool::new(false)),
            scanned_count: Arc::new(AtomicU64::new(0)),
            watched_count: Arc::new(AtomicUsize::new(0)),
            watcher: Mutex::new(None),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn scanned_count(&self) -> u64 {
        self.scanned_count.load(Ordering::Relaxed)
    }

    pub fn watched_count(&self) -> usize {
        self.watched_count.load(Ordering::Relaxed)
    }

    pub fn start(&self) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }

        let (tx, rx) = bounded::<PathBuf>(2048);
        let recent = Arc::new(Mutex::new(HashMap::<String, Instant>::new()));
        let run_flag = self.running.clone();

        let tx_ev = tx.clone();
        let recent_ev = recent.clone();
        let watcher_res = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            if !run_flag.load(Ordering::Relaxed) {
                return;
            }
            let Ok(ev) = res else {
                return;
            };
            if !matches!(ev.kind, NotifyKind::Create(_) | NotifyKind::Modify(_)) {
                return;
            }
            for p in ev.paths {
                enqueue_path(&p, &tx_ev, &recent_ev);
            }
        });

        let Ok(mut watcher) = watcher_res else {
            self.running.store(false, Ordering::SeqCst);
            return;
        };

        let dirs = protected_directories();
        let mut ok_dirs = 0usize;
        for d in &dirs {
            if watcher.watch(d, RecursiveMode::Recursive).is_ok() {
                ok_dirs += 1;
            }
        }
        self.watched_count.store(ok_dirs, Ordering::Relaxed);
        *self.watcher.lock() = Some(watcher);

        // Arka plan tarayıcı iş parçacığı
        let scanner = self.scanner.clone();
        let quarantine = self.quarantine.clone();
        let alert_tx = self.alert_tx.clone();
        let running = self.running.clone();
        let scanned_count = self.scanned_count.clone();

        thread::spawn(move || {
            while running.load(Ordering::Relaxed) {
                let Ok(path) = rx.recv_timeout(Duration::from_millis(400)) else {
                    continue;
                };
                if !running.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(320));
                if !path.is_file() || !wait_until_readable(&path) {
                    continue;
                }

                let res = scanner.scan_file(&path, true);
                if res.verdict != ScanVerdict::Skipped {
                    scanned_count.fetch_add(1, Ordering::Relaxed);
                }
                if res.is_threat()
                    && let Some(ref threat) = res.threat
                {
                    let action = SettingsStore::snapshot().auto_action;
                    let (auto_q, action_text) = match action {
                        ThreatAction::Quarantine => {
                            match quarantine.quarantine_file(&res, DetectionSource::RealTime) {
                                Ok(_) => (true, "Otomatik karantinaya alındı".to_string()),
                                Err(e) => (false, format!("Karantina başarısız: {e}")),
                            }
                        }
                        ThreatAction::Ask => (false, "Kullanıcı kararı bekleniyor".to_string()),
                        ThreatAction::ReportOnly => (false, "Bildirildi".to_string()),
                    };

                    ActivityLog::add(
                        EventKind::Detection,
                        format!("Canlı Koruma Engelledi: {}", threat.name),
                        format!("{} · {}", action_text, threat.engine_text()),
                        Some(res.path.clone()),
                        Some(threat.name.clone()),
                    );

                    let _ = alert_tx.try_send(RealTimeAlert {
                        scan_result: res,
                        source: DetectionSource::RealTime,
                        auto_quarantined: auto_q,
                        action_taken: action_text,
                        timestamp: Local::now(),
                    });
                }
            }
        });

        ActivityLog::add(
            EventKind::Protection,
            "Gerçek Zamanlı Koruma Başlatıldı",
            format!("{ok_dirs} kritik dizin native ReadDirectoryChangesW ile canlı izleniyor."),
            None,
            None,
        );
    }

    pub fn stop(&self) {
        if !self.running.swap(false, Ordering::SeqCst) {
            return;
        }
        *self.watcher.lock() = None;
        self.watched_count.store(0, Ordering::Relaxed);
        ActivityLog::add(
            EventKind::Protection,
            "Gerçek Zamanlı Koruma Duraklatıldı",
            "Dosya sistemi canlı izlemesi kapatıldı.",
            None,
            None,
        );
    }
}

fn enqueue_path(p: &Path, tx: &Sender<PathBuf>, recent: &Mutex<HashMap<String, Instant>>) {
    let s = p.to_string_lossy();
    if AppPaths::get().is_self_path(p) || SettingsStore::is_excluded(&s) {
        return;
    }
    if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
        let dot = format!(".{}", ext.to_ascii_lowercase());
        if TEMP_DOWNLOAD_EXTS.contains(&dot.as_str()) {
            return;
        }
    }

    let now = Instant::now();
    let key = s.to_ascii_lowercase();
    {
        let mut map = recent.lock();
        if let Some(prev) = map.get(&key)
            && now.duration_since(*prev) < Duration::from_secs(2)
        {
            return;
        }
        map.insert(key, now);
        if map.len() > 4000 {
            map.retain(|_, t| now.duration_since(*t) < Duration::from_secs(30));
        }
    }
    let _ = tx.try_send(p.to_path_buf());
}

fn wait_until_readable(path: &Path) -> bool {
    for _ in 0..5 {
        if let Ok(f) = File::open(path)
            && f.metadata().is_ok_and(|m| m.len() > 0)
        {
            return true;
        }
        thread::sleep(Duration::from_millis(250));
    }
    false
}

fn protected_directories() -> Vec<PathBuf> {
    let mut candidates = vec![env::temp_dir(), PathBuf::from(r"C:\Users\Public")];
    if let Some(profile) = env::var_os("USERPROFILE").map(PathBuf::from) {
        candidates.push(profile.join("Downloads"));
        candidates.push(profile.join("Desktop"));
        candidates.push(profile.join("Documents"));
    }
    if let Some(appdata) = env::var_os("APPDATA").map(PathBuf::from) {
        candidates.push(appdata.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
        candidates.push(appdata);
    }

    let mut out: Vec<PathBuf> = Vec::new();
    for c in candidates {
        if !c.is_dir() {
            continue;
        }
        let s = c.to_string_lossy();
        if !out.iter().any(|existing| is_under(&s, &existing.to_string_lossy())) {
            out.push(c);
        }
    }
    out
}

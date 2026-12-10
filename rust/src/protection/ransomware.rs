use chrono::{DateTime, Local};
use crossbeam_channel::Sender;
use notify::event::ModifyKind;
use notify::{Event, EventKind as NotifyKind, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::Mutex;
use std::collections::{HashSet, VecDeque};
use std::env;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sysinfo::{ProcessesToUpdate, System};

use crate::engine::signature::verify_signature;
use crate::infra::activity::{ActivityLog, EventKind};
use crate::infra::paths::AppPaths;
use crate::infra::settings::SettingsStore;

#[derive(Debug, Clone)]
pub struct RansomwareAlert {
    pub directory: String,
    pub affected_files: usize,
    pub reason: String,
    pub suspect_process: Option<String>,
    pub process_terminated: bool,
    pub timestamp: DateTime<Local>,
}

const RANSOM_EXTS: &[&str] = &[
    ".locked", ".encrypted", ".crypt", ".crypto", ".enc", ".lockbit", ".ryuk", ".wannacry",
    ".wcry", ".wncry", ".cerber", ".zepto", ".odin", ".akira", ".blackcat", ".alphv", ".play",
    ".clop", ".conti", ".revil", ".sodinokibi", ".djvu", ".stop", ".phobos", ".dharma", ".medusa",
    ".rhysida", ".bianlian",
];

const RANSOM_NOTES: &[&str] = &[
    "README_DECRYPT",
    "HOW_TO_DECRYPT",
    "RESTORE_FILES",
    "DECRYPT_INSTRUCTIONS",
    "YOUR_FILES_ARE_ENCRYPTED",
    "RECOVERY_KEY",
    "HELP_DECRYPT",
];

struct GuardState {
    events: VecDeque<(Instant, String)>,
    last_alert: Option<Instant>,
}

/// Fidye Yazılımı Kalkanı: kişisel klasörlerdeki ani toplu şifreleme / uzantı değiştirme kalıplarını engeller.
pub struct RansomwareGuard {
    alert_tx: Sender<RansomwareAlert>,
    running: Arc<AtomicBool>,
    folder_count: Arc<AtomicUsize>,
    watcher: Mutex<Option<RecommendedWatcher>>,
}

impl RansomwareGuard {
    pub fn new(alert_tx: Sender<RansomwareAlert>) -> Self {
        Self {
            alert_tx,
            running: Arc::new(AtomicBool::new(false)),
            folder_count: Arc::new(AtomicUsize::new(0)),
            watcher: Mutex::new(None),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn protected_folder_count(&self) -> usize {
        self.folder_count.load(Ordering::Relaxed)
    }

    pub fn start(&self) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let state = Arc::new(Mutex::new(GuardState {
            events: VecDeque::new(),
            last_alert: None,
        }));
        let running = self.running.clone();
        let alert_tx = self.alert_tx.clone();

        let watcher_res = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            if !running.load(Ordering::Relaxed) {
                return;
            }
            let Ok(ev) = res else {
                return;
            };
            let is_rename = matches!(ev.kind, NotifyKind::Modify(ModifyKind::Name(_)));
            let is_create = matches!(ev.kind, NotifyKind::Create(_));
            if !is_rename && !is_create {
                return;
            }
            for p in &ev.paths {
                inspect_ransom_event(p, is_rename, &state, &alert_tx);
            }
        });

        let Ok(mut watcher) = watcher_res else {
            self.running.store(false, Ordering::SeqCst);
            return;
        };

        let mut dirs = Vec::new();
        if let Some(profile) = env::var_os("USERPROFILE").map(PathBuf::from) {
            for sub in ["Documents", "Desktop", "Pictures", "Downloads", "Videos", "Music"] {
                let d = profile.join(sub);
                if d.is_dir() {
                    dirs.push(d);
                }
            }
        }

        let mut ok = 0usize;
        for d in dirs {
            if watcher.watch(&d, RecursiveMode::Recursive).is_ok() {
                ok += 1;
            }
        }
        self.folder_count.store(ok, Ordering::Relaxed);
        *self.watcher.lock() = Some(watcher);

        ActivityLog::add(
            EventKind::Protection,
            "Fidye Yazılımı Kalkanı Etkin",
            format!("{ok} kişisel klasör toplu şifrelemeye karşı korunuyor."),
            None,
            None,
        );
    }

    pub fn stop(&self) {
        if !self.running.swap(false, Ordering::SeqCst) {
            return;
        }
        *self.watcher.lock() = None;
        self.folder_count.store(0, Ordering::Relaxed);
    }
}

fn inspect_ransom_event(
    path: &Path,
    is_rename: bool,
    state: &Mutex<GuardState>,
    alert_tx: &Sender<RansomwareAlert>,
) {
    let s = path.to_string_lossy();
    if AppPaths::get().is_self_path(path) || SettingsStore::is_excluded(&s) {
        return;
    }
    let stem = path
        .file_stem()
        .and_then(|x| x.to_str())
        .unwrap_or_default()
        .to_ascii_uppercase();
    let ext = path
        .extension()
        .and_then(|x| x.to_str())
        .map(|x| format!(".{}", x.to_ascii_lowercase()))
        .unwrap_or_default();

    let (kind, weight) = if RANSOM_NOTES.iter().any(|n| stem.contains(n)) {
        ("ransom-note", 5usize)
    } else if RANSOM_EXTS.contains(&ext.as_str()) {
        ("ransom-ext", 3usize)
    } else if is_rename && stem.contains('.') {
        ("append-ext", 2usize)
    } else {
        return;
    };

    let now = Instant::now();
    let mut g = state.lock();
    for _ in 0..weight {
        g.events.push_back((now, s.to_string()));
    }
    while let Some((t, _)) = g.events.front() {
        if now.duration_since(*t) > Duration::from_secs(8) {
            g.events.pop_front();
        } else {
            break;
        }
    }

    let can_alert = g
        .last_alert
        .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(10));
    if g.events.len() >= 12 && can_alert {
        g.last_alert = Some(now);
        let distinct: HashSet<&str> = g.events.iter().map(|(_, p)| p.as_str()).collect();
        let affected = distinct.len();
        let dir = path
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| s.to_string());
        drop(g);

        let (suspect, killed) = if SettingsStore::snapshot().kill_ransomware_suspects {
            try_stop_suspect_process()
        } else {
            (None, false)
        };

        let reason = format!(
            "8 saniye içinde {affected} dosyada fidye yazılımı şifreleme/yeniden adlandırma kalıbı ({kind}) tespit edildi!"
        );
        ActivityLog::add(
            EventKind::Detection,
            "KRİTİK: Fidye Yazılımı Etkinliği!",
            format!(
                "{reason}{}",
                suspect
                    .as_deref()
                    .map(|p| format!(" Şüpheli süreç: {p} ({}).", if killed { "durduruldu" } else { "uyarıldı" }))
                    .unwrap_or_default()
            ),
            Some(dir.clone()),
            Some("Behavior.Ransomware.MassEncryption".into()),
        );
        let _ = alert_tx.try_send(RansomwareAlert {
            directory: dir,
            affected_files: affected,
            reason,
            suspect_process: suspect,
            process_terminated: killed,
            timestamp: Local::now(),
        });
    }
}

fn try_stop_suspect_process() -> (Option<String>, bool) {
    let self_pid = std::process::id();
    let win_dir = env::var("WINDIR")
        .unwrap_or_else(|_| r"C:\Windows".into())
        .to_ascii_lowercase();
    let pf = env::var("ProgramFiles")
        .unwrap_or_else(|_| r"C:\Program Files".into())
        .to_ascii_lowercase();
    let pf86 = env::var("ProgramFiles(x86)")
        .unwrap_or_else(|_| r"C:\Program Files (x86)".into())
        .to_ascii_lowercase();

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    // Körlemesine ilk imzasız süreci öldürmek yerine, aktif disk yazması yapan veya
    // riskli konumlardan (Temp/Downloads/AppData/Public) çalışan en yüksek yazılı baytlı süreci seç.
    let mut best: Option<(sysinfo::Pid, String, u64)> = None;
    for (pid, proc_) in sys.processes() {
        let id = pid.as_u32();
        if id <= 4 || id == self_pid {
            continue;
        }
        let Some(exe) = proc_.exe() else {
            continue;
        };
        let low = exe.to_string_lossy().to_ascii_lowercase();
        if AppPaths::get().is_self_path(exe)
            || SettingsStore::is_excluded(&low)
            || low.starts_with(&win_dir)
            || low.starts_with(&pf)
            || low.starts_with(&pf86)
        {
            continue;
        }
        let written = proc_.disk_usage().written_bytes;
        let risky_loc = low.contains("\\temp\\")
            || low.contains("\\downloads\\")
            || low.contains("\\appdata\\")
            || low.contains("\\users\\public\\");
        if written == 0 && !risky_loc {
            continue;
        }
        if verify_signature(exe).is_valid {
            continue;
        }
        let score = written.saturating_add(if risky_loc { 1024 } else { 0 });
        if best.as_ref().is_none_or(|(_, _, s)| score > *s) {
            let label = format!("{} (PID {id})", proc_.name().to_string_lossy());
            best = Some((*pid, label, score));
        }
    }

    if let Some((pid, label, _)) = best {
        let killed = sys.process(pid).is_some_and(|p| p.kill());
        return (Some(label), killed);
    }
    (None, false)
}

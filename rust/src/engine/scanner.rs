use chrono::Local;
use parking_lot::Mutex;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};
use sysinfo::{ProcessesToUpdate, System};
use walkdir::WalkDir;
use winreg::enums::HKEY_CURRENT_USER;
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

use crate::infra::activity::{ActivityLog, EventKind};
use crate::infra::paths::AppPaths;
use crate::infra::settings::SettingsStore;
use crate::models::{FileScanResult, ScanVerdict, Severity, Threat, ThreatEngine};

use super::cache::ScanCache;
use super::clamd::ClamAvDaemon;
use super::cloud::CloudIntelEngine;
use super::heuristic;
use super::rules::RuleEngine;
use super::signature::verify_signature;
use super::yara_engine::YaraEngine;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanType {
    Quick,
    Full,
    Custom,
    MemoryAndStartup,
}

impl ScanType {
    pub fn label(self) -> &'static str {
        match self {
            Self::Quick => "Hızlı Tarama",
            Self::Full => "Tam Tarama",
            Self::Custom => "Özel Tarama",
            Self::MemoryAndStartup => "Bellek ve Başlangıç Taraması",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanProgress {
    pub scan_type: ScanType,
    pub scanned_files: u64,
    pub total_estimated: u64,
    pub skipped_files: u64,
    pub threats_found: usize,
    pub current_file: String,
    pub elapsed: Duration,
    pub is_paused: bool,
    pub is_completed: bool,
    pub was_cancelled: bool,
}

#[derive(Debug, Clone)]
pub struct ScanSummary {
    pub scan_type: ScanType,
    pub scanned_files: u64,
    pub skipped_files: u64,
    pub threats: Vec<FileScanResult>,
    pub duration: Duration,
    pub was_cancelled: bool,
}

const SKIPPED_NAMES: &[&str] = &[
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "dumpstack.log.tmp",
    "ntuser.dat",
    "ntuser.dat.log1",
    "ntuser.dat.log2",
];

const SMART_EXTS: &[&str] = &[
    ".exe", ".dll", ".scr", ".sys", ".cpl", ".ocx", ".com", ".pif", ".msi", ".msp", ".msu",
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".lnk", ".reg", ".py", ".jar", ".class", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm",
    ".ppt", ".pptx", ".pptm", ".rtf", ".pdf", ".zip", ".rar", ".7z", ".cab", ".iso", ".img",
    ".gz", ".tar", ".html", ".htm", ".svg", ".txt", ".cfg", ".ini", ".json",
];

/// Rayon work-stealing çok iş parçacıklı tarama koordinatörü (7 katmanlı motor).
pub struct ScanCoordinator {
    clam: Arc<ClamAvDaemon>,
    rules: Arc<RuleEngine>,
    yara: Arc<YaraEngine>,
    cloud: Arc<CloudIntelEngine>,
    cache: Arc<ScanCache>,
    paused: AtomicBool,
    cancelled: AtomicBool,
}

impl ScanCoordinator {
    pub fn new(
        clam: Arc<ClamAvDaemon>,
        rules: Arc<RuleEngine>,
        yara: Arc<YaraEngine>,
        cloud: Arc<CloudIntelEngine>,
        cache: Arc<ScanCache>,
    ) -> Self {
        Self {
            clam,
            rules,
            yara,
            cloud,
            cache,
            paused: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
        }
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }
    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
    }
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.paused.store(false, Ordering::SeqCst);
    }

    pub fn scan_file(&self, path: &Path, bypass_cache: bool) -> FileScanResult {
        let path_str = path.to_string_lossy().to_string();
        if path_str.trim().is_empty()
            || AppPaths::get().is_self_path(path)
            || SettingsStore::is_excluded(&path_str)
        {
            return FileScanResult::skipped(path_str);
        }

        if let Some(name) = path.file_name().and_then(|s| s.to_str())
            && SKIPPED_NAMES.contains(&name.to_ascii_lowercase().as_str())
        {
            return FileScanResult::skipped(path_str);
        }

        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => return FileScanResult::failed(path_str, e.to_string()),
        };

        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() == 0 {
            return FileScanResult::skipped(path_str);
        }

        let file_size = meta.len();
        let settings = SettingsStore::snapshot();
        let max_bytes = (settings.max_file_size_mb.clamp(10, 500) as u64) * 1024 * 1024;
        if file_size > max_bytes {
            return FileScanResult::skipped(path_str);
        }

        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        // 1) Önbellek kontrolü
        if !bypass_cache
            && self
                .cache
                .is_known_clean(&path_str, file_size, mtime_secs, settings.heuristics)
        {
            return FileScanResult {
                path: path_str,
                verdict: ScanVerdict::Clean,
                threat: None,
                sha256: None,
                size: file_size,
                error: None,
                from_cache: true,
                heuristic_score: 0,
            };
        }

        // 2) Dosyayı aç + ilk 4 MB örneği oku + SHA-256 hesapla
        let mut f = match File::open(path) {
            Ok(f) => f,
            Err(e) => {
                // Win32 ERROR_VIRUS_INFECTED (225) / ERROR_VIRUS_DELETED (226)
                if matches!(e.raw_os_error(), Some(225 | 226)) {
                    return FileScanResult {
                        path: path_str,
                        verdict: ScanVerdict::Infected,
                        size: file_size,
                        sha256: None,
                        error: None,
                        from_cache: false,
                        heuristic_score: 100,
                        threat: Some(Threat {
                            name: "Malware.Win32.BlockedByKernelFilter".into(),
                            engine: ThreatEngine::Behavior,
                            category: "Malware".into(),
                            severity: Severity::High,
                            score: 100,
                            reasons: vec![
                                "Dosya açılırken Windows güvenlik filtresi tarafından zararlı (ERROR_VIRUS_INFECTED) olarak engellendi.".into(),
                            ],
                        }),
                    };
                }
                return FileScanResult::failed(path_str, e.to_string());
            }
        };

        let sample_len = (file_size as usize).min(4 * 1024 * 1024);
        let mut sample = vec![0u8; sample_len];
        let mut read_total = 0usize;
        while read_total < sample_len {
            match f.read(&mut sample[read_total..]) {
                Ok(0) => break,
                Ok(n) => read_total += n,
                Err(e) => {
                    if matches!(e.raw_os_error(), Some(225 | 226)) {
                        return FileScanResult {
                            path: path_str,
                            verdict: ScanVerdict::Infected,
                            size: file_size,
                            sha256: None,
                            error: None,
                            from_cache: false,
                            heuristic_score: 100,
                            threat: Some(Threat {
                                name: "Malware.Win32.BlockedByKernelFilter".into(),
                                engine: ThreatEngine::Behavior,
                                category: "Malware".into(),
                                severity: Severity::High,
                                score: 100,
                                reasons: vec![
                                    "Dosya okunurken Windows güvenlik filtresi tarafından engellendi.".into(),
                                ],
                            }),
                        };
                    }
                    return FileScanResult::failed(path_str, e.to_string());
                }
            }
        }
        sample.truncate(read_total);

        let sha256 = if file_size <= 25 * 1024 * 1024 {
            let mut hasher = Sha256::new();
            hasher.update(&sample);
            if file_size > read_total as u64 {
                let mut buf = [0u8; 65536];
                while let Ok(n) = f.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
            }
            Some(hex::encode(hasher.finalize()))
        } else {
            None
        };

        // Güvenilen hash kontrolü
        if let Some(ref h) = sha256
            && settings
                .trusted_hashes
                .iter()
                .any(|t| t.eq_ignore_ascii_case(h))
        {
            return FileScanResult {
                path: path_str,
                verdict: ScanVerdict::Clean,
                threat: None,
                sha256,
                size: file_size,
                error: None,
                from_cache: false,
                heuristic_score: 0,
            };
        }

        // 3) SHA-256 kara liste + abuse.ch MalwareBazaar sıfır-gün SHA-256 beslemesi (0 ms yerel)
        if let Some(ref h) = sha256
            && let Some(t) = self.rules.check_hash(h).or_else(|| self.cloud.check_local_feed(h))
        {
            return FileScanResult {
                path: path_str,
                verdict: ScanVerdict::Infected,
                threat: Some(t),
                sha256,
                size: file_size,
                error: None,
                from_cache: false,
                heuristic_score: 100,
            };
        }

        // 4) RekoAV özel kural motoru
        if let Some(t) = self.rules.scan_bytes(path, &sample, file_size) {
            return FileScanResult {
                path: path_str,
                verdict: ScanVerdict::Infected,
                heuristic_score: t.score,
                threat: Some(t),
                sha256: sha256.or_else(|| compute_sha256_file(path)),
                size: file_size,
                error: None,
                from_cache: false,
            };
        }

        // 5) Gerçek YARA-X motoru (gömülü 30 kural + kullanıcı .yar kuralları)
        if let Some(t) = self.yara.scan_bytes(&sample) {
            let trusted_pe = sample.len() >= 2
                && sample[0] == b'M'
                && sample[1] == b'Z'
                && verify_signature(path).is_trusted_vendor;
            if !trusted_pe {
                return FileScanResult {
                    path: path_str,
                    verdict: ScanVerdict::Infected,
                    heuristic_score: t.score,
                    threat: Some(t),
                    sha256: sha256.or_else(|| compute_sha256_file(path)),
                    size: file_size,
                    error: None,
                    from_cache: false,
                };
            }
        }

        // 6) ClamAV motoru (3.64M+ Cisco Talos imzası)
        if self.clam.is_ready()
            && let Some(t) = self.clam.scan_file(path)
        {
            return FileScanResult {
                path: path_str,
                verdict: ScanVerdict::Infected,
                threat: Some(t),
                sha256: sha256.or_else(|| compute_sha256_file(path)),
                size: file_size,
                error: None,
                from_cache: false,
                heuristic_score: 100,
            };
        }

        // 7) Sezgisel PE + Betik Analizi
        let (heur_threat, heur_score) =
            heuristic::analyze(path, &sample, file_size, settings.heuristics);
        if let Some(t) = heur_threat {
            return FileScanResult {
                path: path_str,
                verdict: ScanVerdict::Suspicious,
                threat: Some(t),
                sha256: sha256.or_else(|| compute_sha256_file(path)),
                size: file_size,
                error: None,
                from_cache: false,
                heuristic_score: heur_score,
            };
        }

        // 8) İsteğe bağlı VirusTotal API v3 canlı SHA-256 sorgusu (imzasız yürütülebilir/betiklerde)
        if settings.virustotal_enabled
            && let Some(ref h) = sha256
            && is_cloud_check_candidate(path, &sample)
            && !verify_signature(path).is_trusted_vendor
            && let Some(t) = self.cloud.check_virustotal_hash(h)
        {
            return FileScanResult {
                path: path_str,
                verdict: ScanVerdict::Infected,
                heuristic_score: t.score,
                threat: Some(t),
                sha256,
                size: file_size,
                error: None,
                from_cache: false,
            };
        }

        if self.clam.is_ready() {
            self.cache
                .mark_clean(&path_str, file_size, mtime_secs, settings.heuristics);
        }

        FileScanResult {
            path: path_str,
            verdict: ScanVerdict::Clean,
            threat: None,
            sha256,
            size: file_size,
            error: None,
            from_cache: false,
            heuristic_score: heur_score,
        }
    }

    pub fn run_scan<FP, FT>(
        &self,
        scan_type: ScanType,
        custom_paths: Option<Vec<PathBuf>>,
        on_progress: FP,
        on_threat: FT,
    ) -> ScanSummary
    where
        FP: Fn(ScanProgress) + Send + Sync + 'static,
        FT: Fn(FileScanResult) + Send + Sync + 'static,
    {
        self.paused.store(false, Ordering::SeqCst);
        self.cancelled.store(false, Ordering::SeqCst);
        let started = Instant::now();

        let desc = custom_paths
            .as_ref()
            .map(|v| {
                v.iter()
                    .take(3)
                    .map(|p| p.to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_else(|| "Sistem hedefleri taranıyor".into());
        ActivityLog::add(
            EventKind::Scan,
            format!("{} Başlatıldı", scan_type.label()),
            desc,
            None,
            None,
        );

        if !self.clam.is_ready() {
            on_progress(ScanProgress {
                scan_type,
                scanned_files: 0,
                total_estimated: 0,
                skipped_files: 0,
                threats_found: 0,
                current_file: "ClamAV imza motoru hazırlanıyor...".into(),
                elapsed: started.elapsed(),
                is_paused: false,
                is_completed: false,
                was_cancelled: false,
            });
            self.clam.ensure_started();
        }

        let targets = build_targets(scan_type, custom_paths);
        let smart_filter = matches!(scan_type, ScanType::Quick | ScanType::Full)
            && SettingsStore::snapshot().smart_scan;

        let files = collect_files(&targets, smart_filter, &self.cancelled);
        let total_estimated = files.len() as u64;

        let scanned = Arc::new(AtomicU64::new(0));
        let skipped = Arc::new(AtomicU64::new(0));
        let threats_count = Arc::new(AtomicUsize::new(0));
        let current_file = Arc::new(Mutex::new(String::from("Taranıyor...")));
        let threats = Arc::new(Mutex::new(Vec::<FileScanResult>::new()));
        let done_flag = Arc::new(AtomicBool::new(false));

        let on_progress = Arc::new(on_progress);
        let on_threat = Arc::new(on_threat);

        // Arka plan ilerleme bildirici (UI'ı saniyede ~8 kez besler)
        let p_scanned = scanned.clone();
        let p_skipped = skipped.clone();
        let p_threats = threats_count.clone();
        let p_cur = current_file.clone();
        let p_done = done_flag.clone();
        let p_cb = on_progress.clone();
        let reporter = thread::spawn(move || {
            while !p_done.load(Ordering::Relaxed) {
                p_cb(ScanProgress {
                    scan_type,
                    scanned_files: p_scanned.load(Ordering::Relaxed),
                    total_estimated,
                    skipped_files: p_skipped.load(Ordering::Relaxed),
                    threats_found: p_threats.load(Ordering::Relaxed),
                    current_file: p_cur.lock().clone(),
                    elapsed: started.elapsed(),
                    is_paused: false,
                    is_completed: false,
                    was_cancelled: false,
                });
                thread::sleep(Duration::from_millis(120));
            }
        });

        let bypass_cache = scan_type == ScanType::Custom;
        files.par_iter().for_each(|file| {
            if self.cancelled.load(Ordering::Relaxed) {
                return;
            }
            while self.paused.load(Ordering::Relaxed) {
                if self.cancelled.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }

            {
                let mut cur = current_file.lock();
                *cur = file.to_string_lossy().to_string();
            }

            let res = self.scan_file(file, bypass_cache);
            if res.verdict == ScanVerdict::Skipped {
                skipped.fetch_add(1, Ordering::Relaxed);
            } else {
                scanned.fetch_add(1, Ordering::Relaxed);
                if res.is_threat() {
                    if let Some(ref t) = res.threat {
                        ActivityLog::add(
                            EventKind::Detection,
                            format!("Tehdit Tespit Edildi: {}", t.name),
                            format!("{} · {}", t.engine_text(), t.reasons.join(" ")),
                            Some(res.path.clone()),
                            Some(t.name.clone()),
                        );
                    }
                    threats_count.fetch_add(1, Ordering::Relaxed);
                    threats.lock().push(res.clone());
                    on_threat(res);
                }
            }
        });

        done_flag.store(true, Ordering::SeqCst);
        let _ = reporter.join();
        self.cache.save();

        let was_cancelled = self.cancelled.load(Ordering::Relaxed);
        let final_scanned = scanned.load(Ordering::Relaxed);
        let final_skipped = skipped.load(Ordering::Relaxed);
        let final_threats = threats.lock().clone();
        let duration = started.elapsed();

        if !was_cancelled {
            SettingsStore::update(|s| {
                let now = Local::now();
                s.last_scan = Some(now);
                match scan_type {
                    ScanType::Quick => s.last_quick_scan = Some(now),
                    ScanType::Full => s.last_full_scan = Some(now),
                    _ => {}
                }
            });
        }

        let summary_msg = if was_cancelled {
            format!(
                "Tarama iptal edildi ({final_scanned} dosya tarandı, {} tehdit).",
                final_threats.len()
            )
        } else {
            format!(
                "Tamamlandı: {final_scanned} dosya tarandı, {} tehdit bulundu ({:.1} sn).",
                final_threats.len(),
                duration.as_secs_f64()
            )
        };
        ActivityLog::add(
            EventKind::Scan,
            format!(
                "{} {}",
                scan_type.label(),
                if was_cancelled { "İptal Edildi" } else { "Tamamlandı" }
            ),
            summary_msg,
            None,
            None,
        );

        on_progress(ScanProgress {
            scan_type,
            scanned_files: final_scanned,
            total_estimated: total_estimated.max(final_scanned),
            skipped_files: final_skipped,
            threats_found: final_threats.len(),
            current_file: if was_cancelled {
                "İptal edildi".into()
            } else {
                "Tarama tamamlandı".into()
            },
            elapsed: duration,
            is_paused: false,
            is_completed: true,
            was_cancelled,
        });

        ScanSummary {
            scan_type,
            scanned_files: final_scanned,
            skipped_files: final_skipped,
            threats: final_threats,
            duration,
            was_cancelled,
        }
    }
}

fn build_targets(scan_type: ScanType, custom: Option<Vec<PathBuf>>) -> Vec<PathBuf> {
    if scan_type == ScanType::Custom {
        return custom.unwrap_or_default();
    }

    let mut targets = Vec::new();
    let mut seen = HashSet::<String>::new();

    if matches!(scan_type, ScanType::MemoryAndStartup | ScanType::Quick) {
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::All, true);
        for proc_ in sys.processes().values() {
            if let Some(exe) = proc_.exe()
                && exe.exists()
                && seen.insert(exe.to_string_lossy().to_ascii_lowercase())
            {
                targets.push(exe.to_path_buf());
            }
        }
        for p in collect_startup_paths() {
            if seen.insert(p.to_string_lossy().to_ascii_lowercase()) {
                targets.push(p);
            }
        }
    }

    if scan_type == ScanType::Quick {
        let profile = env::var_os("USERPROFILE").map(PathBuf::from);
        let appdata = env::var_os("APPDATA").map(PathBuf::from);
        let mut quick = vec![env::temp_dir(), PathBuf::from(r"C:\Users\Public")];
        if let Some(p) = profile {
            quick.push(p.join("Downloads"));
            quick.push(p.join("Desktop"));
        }
        if let Some(a) = appdata {
            quick.push(a.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
        }
        for d in quick {
            if d.exists() && seen.insert(d.to_string_lossy().to_ascii_lowercase()) {
                targets.push(d);
            }
        }
    } else if scan_type == ScanType::Full {
        for letter in b'C'..=b'Z' {
            let root = PathBuf::from(format!("{}:\\", letter as char));
            if root.exists() {
                targets.push(root);
            }
        }
    }

    targets
}

pub fn collect_startup_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let keys = [
        (HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ];
    for (root, sub) in keys {
        if let Ok(k) = RegKey::predef(root).open_subkey(sub) {
            for (_, val) in k.enum_values().flatten() {
                let s = val.to_string();
                if let Some(exe) = extract_executable_path(&s) {
                    let p = PathBuf::from(exe);
                    if p.exists() {
                        out.push(p);
                    }
                }
            }
        }
    }
    out
}

pub fn extract_executable_path(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"')
        && let Some(end) = rest.find('"')
    {
        return Some(rest[..end].to_string());
    }
    let low = trimmed.to_ascii_lowercase();
    for m in [".exe", ".bat", ".cmd", ".vbs", ".ps1", ".dll", ".scr", ".com"] {
        if let Some(idx) = low.find(m) {
            return Some(trimmed[..idx + m.len()].trim().to_string());
        }
    }
    Some(trimmed.split_whitespace().next()?.to_string())
}

fn collect_files(targets: &[PathBuf], smart_filter: bool, cancelled: &AtomicBool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut visited = HashSet::<String>::new();
    let paths = AppPaths::get();

    for target in targets {
        if cancelled.load(Ordering::Relaxed) {
            break;
        }
        if target.is_file() {
            let k = target.to_string_lossy().to_ascii_lowercase();
            if !paths.is_self_path(target) && visited.insert(k) {
                out.push(target.clone());
            }
            continue;
        }
        if !target.is_dir() {
            continue;
        }

        let walker = WalkDir::new(target).follow_links(false).into_iter().filter_entry(|e| {
            if cancelled.load(Ordering::Relaxed) {
                return false;
            }
            let p = e.path();
            if paths.is_self_path(p) {
                return false;
            }
            let s = p.to_string_lossy();
            if SettingsStore::is_excluded(&s) {
                return false;
            }
            let low = s.to_ascii_lowercase();
            if low.ends_with("\\$recycle.bin")
                || low.ends_with("\\system volume information")
                || low.contains("\\windows\\winsxs\\")
            {
                return false;
            }
            true
        });

        for entry in walker.flatten() {
            if cancelled.load(Ordering::Relaxed) {
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            if smart_filter
                && let Some(ext) = p.extension().and_then(|e| e.to_str())
            {
                let dot = format!(".{}", ext.to_ascii_lowercase());
                if !SMART_EXTS.contains(&dot.as_str()) {
                    continue;
                }
            }
            let k = p.to_string_lossy().to_ascii_lowercase();
            if visited.insert(k) {
                out.push(p.to_path_buf());
            }
        }
    }
    out
}

fn is_cloud_check_candidate(path: &Path, sample: &[u8]) -> bool {
    if sample.len() >= 2 && sample[0] == b'M' && sample[1] == b'Z' {
        return true;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "exe" | "dll" | "scr" | "msi" | "ps1" | "bat" | "cmd" | "vbs" | "js" | "hta" | "lnk"
    )
}

fn compute_sha256_file(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

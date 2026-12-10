use chrono::{DateTime, Local};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::fs;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

use super::paths::{is_under, AppPaths};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppTheme {
    Dark,
    Light,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppLanguage {
    Turkish,
    English,
    Russian,
}

impl Default for AppLanguage {
    fn default() -> Self {
        Self::Turkish
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum HeuristicLevel {
    Off = 0,
    Low = 1,
    Medium = 2,
    High = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatAction {
    Quarantine,
    Ask,
    ReportOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct AppSettings {
    pub theme: AppTheme,
    pub language: AppLanguage,
    pub start_with_windows: bool,
    pub notifications: bool,
    pub context_menu: bool,
    pub minimize_to_tray: bool,

    pub real_time_protection: bool,
    pub behavior_monitor: bool,
    pub ransomware_guard: bool,
    pub kill_ransomware_suspects: bool,
    pub network_guard: bool,
    pub kill_c2_processes: bool,
    pub yara_engine: bool,
    pub cloud_intel: bool,
    pub virustotal_enabled: bool,
    pub heuristics: HeuristicLevel,
    pub auto_action: ThreatAction,

    pub scan_archives: bool,
    pub detect_pua: bool,
    pub smart_scan: bool,
    pub max_file_size_mb: u32,
    pub use_scan_cache: bool,

    pub auto_update: bool,
    pub update_interval_hours: u32,

    pub exclusions: Vec<String>,
    pub trusted_hashes: Vec<String>,

    pub last_quick_scan: Option<DateTime<Local>>,
    pub last_full_scan: Option<DateTime<Local>>,
    pub last_scan: Option<DateTime<Local>>,
    pub last_update: Option<DateTime<Local>>,
    pub first_run_done: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: AppTheme::Dark,
            language: AppLanguage::Turkish,
            start_with_windows: true,
            notifications: true,
            context_menu: true,
            minimize_to_tray: true,
            real_time_protection: true,
            behavior_monitor: true,
            ransomware_guard: true,
            kill_ransomware_suspects: true,
            network_guard: true,
            kill_c2_processes: true,
            yara_engine: true,
            cloud_intel: true,
            virustotal_enabled: false,
            heuristics: HeuristicLevel::Medium,
            auto_action: ThreatAction::Quarantine,
            scan_archives: true,
            detect_pua: false,
            smart_scan: true,
            max_file_size_mb: 150,
            use_scan_cache: true,
            auto_update: true,
            update_interval_hours: 4,
            exclusions: Vec::new(),
            trusted_hashes: Vec::new(),
            last_quick_scan: None,
            last_full_scan: None,
            last_scan: None,
            last_update: None,
            first_run_done: false,
        }
    }
}

static STORE: OnceLock<RwLock<AppSettings>> = OnceLock::new();

pub struct SettingsStore;

impl SettingsStore {
    fn lock() -> &'static RwLock<AppSettings> {
        STORE.get_or_init(|| RwLock::new(Self::load_from_disk()))
    }

    fn load_from_disk() -> AppSettings {
        let path = &AppPaths::get().settings_file;
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(parsed) = serde_json::from_str::<AppSettings>(&raw)
        {
            return parsed;
        }
        AppSettings::default()
    }

    pub fn snapshot() -> AppSettings {
        Self::lock().read().clone()
    }

    pub fn update<F: FnOnce(&mut AppSettings)>(f: F) {
        let snap = {
            let mut guard = Self::lock().write();
            f(&mut guard);
            guard.clone()
        };
        Self::save_snapshot(&snap);
    }

    fn save_snapshot(snap: &AppSettings) {
        let path = &AppPaths::get().settings_file;
        let tmp = path.with_extension("json.tmp");
        if let Ok(json) = serde_json::to_string_pretty(snap)
            && fs::write(&tmp, json).is_ok()
        {
            let _ = fs::rename(&tmp, path);
        }
    }

    pub fn is_excluded(path: &str) -> bool {
        let guard = Self::lock().read();
        let lower = path.to_lowercase();
        for ex in &guard.exclusions {
            let ex = ex.trim();
            if ex.is_empty() {
                continue;
            }
            if let Some(ext) = ex.strip_prefix("*.") {
                if lower.ends_with(&format!(".{}", ext.to_lowercase())) {
                    return true;
                }
            } else if is_under(path, ex) {
                return true;
            }
        }
        false
    }

    /// VirusTotal API anahtarını Windows DPAPI ile şifreleyerek kaydeder (settings.json'a düz metin yazılmaz).
    pub fn save_vt_api_key(key: &str) -> bool {
        let trimmed = key.trim();
        let path = AppPaths::get().config_dir.join(".vt.dpapi.key");
        if trimmed.is_empty() {
            let _ = fs::remove_file(&path);
            return true;
        }
        unsafe {
            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: trimmed.len() as u32,
                pbData: trimmed.as_ptr() as *mut u8,
            };
            let mut out_blob = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: null_mut(),
            };
            let ok = CryptProtectData(
                &in_blob,
                null(),
                null(),
                null_mut(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            );
            if ok == 0 || out_blob.pbData.is_null() {
                return false;
            }
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let saved = fs::write(&path, slice).is_ok();
            LocalFree(out_blob.pbData as *mut _);
            saved
        }
    }

    pub fn load_vt_api_key() -> Option<String> {
        let path = AppPaths::get().config_dir.join(".vt.dpapi.key");
        let enc = fs::read(&path).ok()?;
        if enc.is_empty() {
            return None;
        }
        unsafe {
            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: enc.len() as u32,
                pbData: enc.as_ptr() as *mut u8,
            };
            let mut out_blob = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: null_mut(),
            };
            let ok = CryptUnprotectData(
                &in_blob,
                null_mut(),
                null(),
                null_mut(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            );
            if ok == 0 || out_blob.pbData.is_null() {
                return None;
            }
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let s = String::from_utf8_lossy(slice).trim().to_string();
            LocalFree(out_blob.pbData as *mut _);
            if s.is_empty() { None } else { Some(s) }
        }
    }

    pub fn has_vt_api_key() -> bool {
        AppPaths::get().config_dir.join(".vt.dpapi.key").is_file()
    }
}

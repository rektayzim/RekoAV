use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Uygulamanın kullandığı tüm klasör yolları (sıfır tahsisli tekil önbellek).
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub database_dir: PathBuf,
    pub config_dir: PathBuf,
    pub yara_rules_dir: PathBuf,
    pub cloud_feeds_dir: PathBuf,
    pub settings_file: PathBuf,
    pub activity_file: PathBuf,
    pub cache_file: PathBuf,
    pub custom_rules_file: PathBuf,
    pub app_dir: PathBuf,
    pub engine_dir: Option<PathBuf>,
    pub install_root: PathBuf,
}

static PATHS: OnceLock<AppPaths> = OnceLock::new();

impl AppPaths {
    pub fn get() -> &'static Self {
        PATHS.get_or_init(Self::init)
    }

    fn init() -> Self {
        let local_app = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| env::temp_dir().join("RekoAVData"));
        let data_dir = ensure(local_app.join("RekoAV"));
        let quarantine_dir = ensure(data_dir.join("Quarantine"));
        let logs_dir = ensure(data_dir.join("Logs"));
        let database_dir = ensure(data_dir.join("clamav-db"));
        let config_dir = ensure(data_dir.join("Config"));
        let yara_rules_dir = ensure(data_dir.join("yara-rules"));
        let cloud_feeds_dir = ensure(data_dir.join("cloud-feeds"));

        let app_dir = env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

        // Güvenlik: Yalnızca kendi yürütülebilir konumunun dizin ağacından motor yükle
        // (güvenilmeyen mevcut çalışma dizininden / CWD binary hijacking engeli).
        let engine_dir = find_engine_dir(&app_dir);

        let install_root = engine_dir
            .as_ref()
            .and_then(|e| e.parent()?.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| app_dir.clone());

        Self {
            settings_file: data_dir.join("settings.json"),
            activity_file: logs_dir.join("activity.jsonl"),
            cache_file: data_dir.join("scancache.bin"),
            custom_rules_file: data_dir.join("custom-rules.json"),
            data_dir,
            quarantine_dir,
            logs_dir,
            database_dir,
            config_dir,
            yara_rules_dir,
            cloud_feeds_dir,
            app_dir,
            engine_dir,
            install_root,
        }
    }

    pub fn bundled_db_dir(&self) -> Option<PathBuf> {
        self.engine_dir.as_ref().map(|d| d.join("db"))
    }

    pub fn is_self_path(&self, path: &Path) -> bool {
        let s = path.to_string_lossy();
        is_under(&s, &self.data_dir.to_string_lossy())
            || is_under(&s, &self.install_root.to_string_lossy())
            || is_under(&s, &self.app_dir.to_string_lossy())
    }
}

fn ensure(p: PathBuf) -> PathBuf {
    let _ = fs::create_dir_all(&p);
    p
}

fn find_engine_dir(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    for _ in 0..10 {
        let dir = cur?;
        let candidate = dir.join("engine").join("clamav");
        if candidate.join("clamd.exe").exists() {
            return Some(candidate);
        }
        cur = dir.parent();
    }
    None
}

pub fn is_under(path: &str, root: &str) -> bool {
    if path.is_empty() || root.is_empty() {
        return false;
    }
    let p = path.replace('/', "\\").to_lowercase();
    let r = root.replace('/', "\\").trim_end_matches('\\').to_lowercase();
    p == r || p.starts_with(&(r + "\\"))
}

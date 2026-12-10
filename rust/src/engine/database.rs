use chrono::{DateTime, Local, TimeZone, Utc};
use parking_lot::Mutex;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::infra::activity::{ActivityLog, EventKind};
use crate::infra::native::CREATE_NO_WINDOW;
use crate::infra::paths::AppPaths;
use crate::infra::settings::SettingsStore;

#[derive(Debug, Clone)]
pub struct DbFileInfo {
    pub file_name: String,
    pub version: u32,
    pub signatures: u64,
    pub build_time_utc: Option<DateTime<Utc>>,
    pub builder: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DatabaseSummary {
    pub total_signatures: u64,
    pub files: Vec<DbFileInfo>,
    pub latest_build_utc: Option<DateTime<Utc>>,
    pub fingerprint: String,
}

impl DatabaseSummary {
    pub fn has_database(&self) -> bool {
        self.total_signatures > 0
    }
}

#[derive(Debug, Clone)]
pub struct UpdateResult {
    pub success: bool,
    pub updated: bool,
    pub message: String,
    pub summary: DatabaseSummary,
}

pub struct DatabaseUpdater {
    lock: Mutex<()>,
}

impl DatabaseUpdater {
    pub fn new() -> Self {
        Self {
            lock: Mutex::new(()),
        }
    }

    pub fn ensure_database_seeded(&self) {
        let paths = AppPaths::get();
        let Some(bundled) = paths.bundled_db_dir() else {
            return;
        };
        if !bundled.exists() {
            return;
        }
        let _ = fs::create_dir_all(&paths.database_dir);
        let Ok(entries) = fs::read_dir(&bundled) else {
            return;
        };

        for entry in entries.flatten() {
            let src = entry.path();
            if !src.is_file() {
                continue;
            }
            let Some(name) = src.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let ext = src
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();
            if !matches!(ext.as_str(), "cvd" | "cld" | "sign" | "dat") {
                continue;
            }

            if ext == "cvd"
                && let Some(stem) = src.file_stem().and_then(|s| s.to_str())
                && paths.database_dir.join(format!("{stem}.cld")).exists()
            {
                continue;
            }

            let dst = paths.database_dir.join(name);
            let should_copy = if !dst.exists() {
                true
            } else {
                let s_mod = src.metadata().and_then(|m| m.modified()).ok();
                let d_mod = dst.metadata().and_then(|m| m.modified()).ok();
                match (s_mod, d_mod) {
                    (Some(s), Some(d)) => s > d,
                    _ => false,
                }
            };
            if should_copy {
                let _ = fs::copy(&src, &dst);
            }
        }
    }

    pub fn inspect_database(&self) -> DatabaseSummary {
        self.ensure_database_seeded();
        let db_dir = &AppPaths::get().database_dir;
        let mut files = Vec::new();
        let mut total = 0u64;
        let mut latest: Option<DateTime<Utc>> = None;

        if let Ok(entries) = fs::read_dir(db_dir) {
            let mut paths: Vec<_> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("cvd") || e.eq_ignore_ascii_case("cld"))
                })
                .collect();
            paths.sort();

            for p in paths {
                if let Some(info) = read_cvd_header(&p) {
                    total += info.signatures;
                    if let Some(bt) = info.build_time_utc
                        && latest.is_none_or(|cur| bt > cur)
                    {
                        latest = Some(bt);
                    }
                    files.push(info);
                }
            }
        }

        let fingerprint: String = files
            .iter()
            .map(|f| format!("{}:{};", f.file_name, f.version))
            .collect();

        DatabaseSummary {
            total_signatures: total,
            files,
            latest_build_utc: latest,
            fingerprint,
        }
    }

    pub fn update<F: FnMut(String)>(&self, mut on_output: F) -> UpdateResult {
        let _guard = self.lock.lock();
        let paths = AppPaths::get();
        let Some(engine_dir) = &paths.engine_dir else {
            return UpdateResult {
                success: false,
                updated: false,
                message: "ClamAV motor klasörü bulunamadı.".into(),
                summary: self.inspect_database(),
            };
        };

        let freshclam = engine_dir.join("freshclam.exe");
        if !freshclam.exists() {
            return UpdateResult {
                success: false,
                updated: false,
                message: "freshclam.exe bulunamadı.".into(),
                summary: self.inspect_database(),
            };
        }

        self.ensure_database_seeded();
        let before = self.inspect_database();

        let conf_path = paths.config_dir.join("freshclam.conf");
        let safe_db_dir: String = paths
            .database_dir
            .to_string_lossy()
            .chars()
            .filter(|&c| c != '\r' && c != '\n' && c != '"')
            .collect();
        let conf = format!(
            "DatabaseDirectory \"{safe_db_dir}\"\r\nDatabaseMirror database.clamav.net\r\nConnectTimeout 30\r\nReceiveTimeout 60\r\nScriptedUpdates yes\r\n"
        );
        let _ = fs::write(&conf_path, conf);

        let child = Command::new(&freshclam)
            .arg(format!("--config-file={}", conf_path.display()))
            .arg(format!("--datadir={}", paths.database_dir.display()))
            .current_dir(engine_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();

        let Ok(mut child) = child else {
            return UpdateResult {
                success: false,
                updated: false,
                message: "freshclam.exe başlatılamadı.".into(),
                summary: before,
            };
        };

        // stdout ve stderr'i eş zamanlı oku (tampon kilitlenmesini / deadlock'ı önler)
        let (tx_out, rx_out) = crossbeam_channel::unbounded::<String>();
        let t_out = child.stdout.take().map(|stdout| {
            let tx = tx_out.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    let t = line.trim().to_string();
                    if !t.is_empty() {
                        let _ = tx.send(t);
                    }
                }
            })
        });
        let t_err = child.stderr.take().map(|stderr| {
            let tx = tx_out.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    let t = line.trim().to_string();
                    if !t.is_empty() {
                        let _ = tx.send(t);
                    }
                }
            })
        });
        drop(tx_out);

        while let Ok(line) = rx_out.recv() {
            on_output(line);
        }
        if let Some(h) = t_out {
            let _ = h.join();
        }
        if let Some(h) = t_err {
            let _ = h.join();
        }

        let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
        let after = self.inspect_database();
        let changed = after.fingerprint != before.fingerprint;

        if code == 0 || code == 1 {
            SettingsStore::update(|s| s.last_update = Some(Local::now()));
            let msg = if changed {
                format!("Veritabanı güncellendi ({} imza).", format_num(after.total_signatures))
            } else {
                format!("Veritabanı zaten güncel ({} imza).", format_num(after.total_signatures))
            };
            ActivityLog::add(EventKind::Update, "Veritabanı Güncellemesi", &msg, None, None);
            UpdateResult {
                success: true,
                updated: changed,
                message: msg,
                summary: after,
            }
        } else {
            let msg = format!("Güncelleme başarısız (kod {code}). İnternet bağlantısını kontrol edin.");
            ActivityLog::add(EventKind::Error, "Veritabanı Güncelleme Hatası", &msg, None, None);
            UpdateResult {
                success: false,
                updated: false,
                message: msg,
                summary: after,
            }
        }
    }
}

fn read_cvd_header(path: &Path) -> Option<DbFileInfo> {
    let mut f = File::open(path).ok()?;
    let mut buf = [0u8; 512];
    let n = f.read(&mut buf).ok()?;
    if n < 32 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let trimmed = text.trim_end_matches(['\0', ' ']);
    if !trimmed.starts_with("ClamAV-VDB:") {
        return None;
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() < 9 {
        return None;
    }
    let len = parts.len();
    let stime: i64 = parts[len - 1].parse().unwrap_or(0);
    let builder = parts[len - 2].to_string();
    let sigs: u64 = parts[len - 6].parse().unwrap_or(0);
    let version: u32 = parts[len - 7].parse().unwrap_or(0);
    let build_time_utc = if stime > 0 {
        Utc.timestamp_opt(stime, 0).single()
    } else {
        None
    };

    Some(DbFileInfo {
        file_name: path.file_name()?.to_string_lossy().to_string(),
        version,
        signatures: sigs,
        build_time_utc,
        builder: Some(builder),
    })
}

pub fn format_num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(ch);
    }
    out
}

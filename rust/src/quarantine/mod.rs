use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use chrono::{DateTime, Local};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

use crate::infra::activity::{ActivityLog, EventKind};
use crate::infra::native::{force_delete_file, kill_by_image_path, ForceDeleteOutcome};
use crate::infra::paths::AppPaths;
use crate::infra::settings::SettingsStore;
use crate::models::{DetectionSource, FileScanResult, Severity};

const MAGIC: &[u8; 4] = b"RQV2";
const MAX_QUARANTINE_BYTES: u64 = 150 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub threat_name: String,
    pub engine: String,
    pub category: String,
    pub severity: Severity,
    pub sha256: Option<String>,
    pub original_size: u64,
    pub quarantined_at: DateTime<Local>,
    pub source: DetectionSource,
    pub vault_file: String,
}

/// Kimlik doğrulamalı AES-256-GCM şifreli karantina kasası (RQV2).
pub struct QuarantineManager {
    gate: Mutex<()>,
    master_key: [u8; 32],
}

impl QuarantineManager {
    pub fn new() -> Self {
        Self {
            gate: Mutex::new(()),
            master_key: load_or_create_master_key(),
        }
    }

    pub fn quarantine_file(
        &self,
        scan: &FileScanResult,
        source: DetectionSource,
    ) -> Result<QuarantineItem, String> {
        let src = Path::new(&scan.path);
        if AppPaths::get().is_self_path(src) {
            return Err("Uygulama dosyaları karantinaya alınamaz.".into());
        }
        let meta = fs::symlink_metadata(src)
            .map_err(|_| "Dosya zaten silinmiş veya erişilemiyor.".to_string())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("Sembolik bağlantılar veya klasörler karantinaya alınamaz.".into());
        }
        if meta.len() > MAX_QUARANTINE_BYTES {
            return Err("Dosya karantina boyut sınırını (150 MB) aşıyor.".into());
        }

        let _guard = self.gate.lock();
        kill_by_image_path(src);

        let plaintext = fs::read(src).map_err(|e| format!("Dosya okunamadı: {e}"))?;
        let orig_size = plaintext.len() as u64;

        let id = random_hex_id();
        let q_dir = &AppPaths::get().quarantine_dir;
        let vault_path = q_dir.join(format!("{id}.kqv"));
        let meta_path = q_dir.join(format!("{id}.json"));

        // AES-256-GCM şifreleme
        let cipher = Aes256Gcm::new_from_slice(&self.master_key)
            .map_err(|e| format!("Şifreleme anahtarı hatası: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|_| "AES-256-GCM şifreleme başarısız.".to_string())?;

        let mut blob = Vec::with_capacity(4 + 12 + ciphertext.len());
        blob.extend_from_slice(MAGIC);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);
        fs::write(&vault_path, &blob).map_err(|e| format!("Karantina dosyası yazılamadı: {e}"))?;

        // Orijinal dosyayı zorla kaldır (öznitelikleri temizle, retry ve reboot fallback)
        match force_delete_file(src) {
            ForceDeleteOutcome::Deleted | ForceDeleteOutcome::ScheduledOnReboot(_) => {}
            ForceDeleteOutcome::Failed { reason, needs_admin } => {
                let _ = fs::remove_file(&vault_path);
                let hint = if needs_admin {
                    " (Yönetici izni gerekiyor)"
                } else {
                    ""
                };
                return Err(format!("Orijinal dosya kaldırılamadı{hint}: {reason}"));
            }
        }

        let threat = scan.threat.as_ref();
        let item = QuarantineItem {
            id: id.clone(),
            original_path: scan.path.clone(),
            file_name: src
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("dosya")
                .to_string(),
            threat_name: threat
                .map(|t| t.name.clone())
                .unwrap_or_else(|| "Malware.Generic".into()),
            engine: threat
                .map(|t| t.engine_text().to_string())
                .unwrap_or_else(|| "RekoAV".into()),
            category: threat
                .map(|t| t.category.clone())
                .unwrap_or_else(|| "Malware".into()),
            severity: threat.map(|t| t.severity).unwrap_or(Severity::High),
            sha256: scan.sha256.clone(),
            original_size: orig_size,
            quarantined_at: Local::now(),
            source,
            vault_file: vault_path.to_string_lossy().to_string(),
        };

        if let Ok(json) = serde_json::to_string_pretty(&item) {
            let _ = fs::write(&meta_path, json);
        }

        ActivityLog::add(
            EventKind::Quarantine,
            format!("Karantinaya Alındı: {}", item.file_name),
            format!("{} ({})", item.threat_name, item.engine),
            Some(scan.path.clone()),
            Some(item.threat_name.clone()),
        );

        Ok(item)
    }

    pub fn list_items(&self) -> Vec<QuarantineItem> {
        let _guard = self.gate.lock();
        let q_dir = &AppPaths::get().quarantine_dir;
        let Ok(entries) = fs::read_dir(q_dir) else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json")
                && let Ok(raw) = fs::read_to_string(&p)
                && let Ok(item) = serde_json::from_str::<QuarantineItem>(&raw)
                && is_valid_quarantine_id(&item.id)
                && q_dir.join(format!("{}.kqv", item.id)).is_file()
            {
                items.push(item);
            }
        }
        items.sort_by(|a, b| b.quarantined_at.cmp(&a.quarantined_at));
        items
    }

    pub fn restore(&self, id: &str, add_to_exclusions: bool) -> Result<PathBuf, String> {
        if !is_valid_quarantine_id(id) {
            return Err("Geçersiz karantina kimliği.".into());
        }
        let _guard = self.gate.lock();
        let q_dir = &AppPaths::get().quarantine_dir;
        let meta_path = q_dir.join(format!("{id}.json"));
        let vault_path = q_dir.join(format!("{id}.kqv"));
        let raw = fs::read_to_string(&meta_path)
            .map_err(|_| "Karantina meta dosyası bulunamadı.".to_string())?;
        let item: QuarantineItem = serde_json::from_str(&raw)
            .map_err(|e| format!("Karantina kaydı okunamadı: {e}"))?;

        let blob = fs::read(&vault_path)
            .map_err(|e| format!("Şifreli karantina dosyası okunamadı: {e}"))?;
        if blob.len() < 16 || &blob[..4] != MAGIC {
            return Err("Geçersiz veya eski biçimli karantina dosyası.".into());
        }

        let cipher = Aes256Gcm::new_from_slice(&self.master_key)
            .map_err(|e| format!("Şifre çözme anahtarı hatası: {e}"))?;
        let nonce = Nonce::from_slice(&blob[4..16]);
        let plaintext = cipher
            .decrypt(nonce, &blob[16..])
            .map_err(|_| "AES-256-GCM kimlik doğrulama/şifre çözme başarısız.".to_string())?;

        let mut target = PathBuf::from(&item.original_path);
        if AppPaths::get().is_self_path(&target) {
            return Err("Uygulama dizinine geri yükleme engellendi.".into());
        }
        if fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err("Hedef yol bir sembolik bağlantı olduğu için geri yükleme engellendi.".into());
        }

        if add_to_exclusions {
            SettingsStore::update(|s| {
                if let Some(ref h) = item.sha256
                    && !s.trusted_hashes.iter().any(|x| x.eq_ignore_ascii_case(h))
                {
                    s.trusted_hashes.push(h.clone());
                }
                if !s
                    .exclusions
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(&item.original_path))
                {
                    s.exclusions.push(item.original_path.clone());
                }
            });
        }

        if let Some(parent) = target.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if target.exists() {
            let stem = target
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("restored");
            let ext = target
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| format!(".{e}"))
                .unwrap_or_default();
            target = target.with_file_name(format!("{stem}_restored{ext}"));
        }

        fs::write(&target, &plaintext).map_err(|e| format!("Geri yazılamadı: {e}"))?;
        let _ = fs::remove_file(&vault_path);
        let _ = fs::remove_file(&meta_path);

        ActivityLog::add(
            EventKind::Quarantine,
            format!("Karantinadan Geri Yüklendi: {}", item.file_name),
            if add_to_exclusions {
                "Dosya geri yüklendi ve güvenilenlere eklendi."
            } else {
                "Dosya orijinal konumuna geri yüklendi."
            },
            Some(target.to_string_lossy().to_string()),
            Some(item.threat_name),
        );

        Ok(target)
    }

    pub fn delete_permanently(&self, id: &str) -> Result<(), String> {
        if !is_valid_quarantine_id(id) {
            return Err("Geçersiz karantina kimliği.".into());
        }
        let _guard = self.gate.lock();
        let q_dir = &AppPaths::get().quarantine_dir;
        let meta_path = q_dir.join(format!("{id}.json"));
        let vault_path = q_dir.join(format!("{id}.kqv"));

        let name = fs::read_to_string(&meta_path)
            .ok()
            .and_then(|r| serde_json::from_str::<QuarantineItem>(&r).ok())
            .map(|i| i.file_name)
            .unwrap_or_else(|| id.to_string());

        let _ = fs::remove_file(&meta_path);
        let _ = fs::remove_file(&vault_path);

        ActivityLog::add(
            EventKind::Quarantine,
            format!("Kalıcı Olarak Silindi: {name}"),
            "Karantina öğesi kalıcı olarak temizlendi.",
            None,
            None,
        );
        Ok(())
    }

    pub fn clear_all(&self) -> usize {
        let items = self.list_items();
        let mut count = 0;
        for item in items {
            if self.delete_permanently(&item.id).is_ok() {
                count += 1;
            }
        }
        count
    }
}

fn is_valid_quarantine_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Windows DPAPI (mevcut kullanıcı kapsamı) ile korunan 256-bit karantina anahtarı.
fn load_or_create_master_key() -> [u8; 32] {
    let q_dir = &AppPaths::get().quarantine_dir;
    let dpapi_file = q_dir.join(".vault.dpapi.key");
    let legacy_file = q_dir.join(".vault.gcm.key");

    if let Ok(enc) = fs::read(&dpapi_file)
        && let Some(raw) = dpapi_unprotect(&enc)
        && raw.len() == 32
    {
        let mut k = [0u8; 32];
        k.copy_from_slice(&raw);
        return k;
    }

    // Eski düz-metin anahtar varsa mevcut karantina dosyalarını bozmadan DPAPI'ye göç ettir
    if let Ok(raw) = fs::read(&legacy_file)
        && raw.len() == 32
    {
        let mut k = [0u8; 32];
        k.copy_from_slice(&raw);
        if let Some(enc) = dpapi_protect(&k)
            && fs::write(&dpapi_file, &enc).is_ok()
        {
            let _ = fs::remove_file(&legacy_file);
        }
        return k;
    }

    let mut k = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut k);
    if let Some(enc) = dpapi_protect(&k) {
        let _ = fs::write(&dpapi_file, &enc);
    }
    k
}

fn dpapi_protect(plain: &[u8]) -> Option<Vec<u8>> {
    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: plain.len() as u32,
            pbData: plain.as_ptr() as *mut u8,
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
            return None;
        }
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let res = slice.to_vec();
        LocalFree(out_blob.pbData as *mut _);
        Some(res)
    }
}

fn dpapi_unprotect(cipher: &[u8]) -> Option<Vec<u8>> {
    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: cipher.len() as u32,
            pbData: cipher.as_ptr() as *mut u8,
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
        let res = slice.to_vec();
        LocalFree(out_blob.pbData as *mut _);
        Some(res)
    }
}

fn random_hex_id() -> String {
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}

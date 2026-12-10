use chrono::{DateTime, Local};
use parking_lot::{Mutex, RwLock};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Networking::WinHttp::{
    WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
    WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE,
    WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

use crate::infra::activity::{ActivityLog, EventKind};
use crate::infra::native::to_wide_null;
use crate::infra::paths::AppPaths;
use crate::infra::settings::SettingsStore;
use crate::models::{Severity, Threat, ThreatEngine};

#[derive(Debug, Clone)]
pub struct CloudIntelStats {
    pub malwarebazaar_hashes: usize,
    pub feodo_c2_ips: usize,
    pub vt_cache_entries: usize,
    pub last_feed_sync: Option<DateTime<Local>>,
}

#[derive(Debug, Clone)]
struct VtCacheEntry {
    malicious: u64,
    label: Option<String>,
}

struct CloudState {
    mb_hashes: HashSet<String>,
    c2_ips: HashSet<Ipv4Addr>,
    last_sync: Option<DateTime<Local>>,
}

struct VtLimiter {
    last_call: Option<Instant>,
    cache: HashMap<String, VtCacheEntry>,
}

/// Bulut Tehdit İstihbaratı Motoru:
/// 1) abuse.ch MalwareBazaar canlı sıfır-gün SHA-256 beslemesi (API anahtarsız, 0 ms yerel arama)
/// 2) abuse.ch Feodo Tracker aktif C2/Botnet IP kara listesi (Ağ Kalkanı için)
/// 3) İsteğe bağlı VirusTotal API v3 canlı SHA-256 sorgusu (DPAPI korumalı kullanıcı anahtarı)
pub struct CloudIntelEngine {
    state: RwLock<CloudState>,
    vt: Mutex<VtLimiter>,
}

impl CloudIntelEngine {
    pub fn new() -> Self {
        let eng = Self {
            state: RwLock::new(CloudState {
                mb_hashes: HashSet::new(),
                c2_ips: HashSet::new(),
                last_sync: None,
            }),
            vt: Mutex::new(VtLimiter {
                last_call: None,
                cache: HashMap::new(),
            }),
        };
        eng.load_cached_feeds();
        eng
    }

    pub fn stats(&self) -> CloudIntelStats {
        let g = self.state.read();
        let vt_len = self.vt.lock().cache.len();
        CloudIntelStats {
            malwarebazaar_hashes: g.mb_hashes.len(),
            feodo_c2_ips: g.c2_ips.len(),
            vt_cache_entries: vt_len,
            last_feed_sync: g.last_sync,
        }
    }

    pub fn is_known_c2_ip(&self, ip: Ipv4Addr) -> bool {
        if !SettingsStore::snapshot().cloud_intel {
            return false;
        }
        self.state.read().c2_ips.contains(&ip)
    }

    /// Diskte önbelleklenmiş MalwareBazaar ve Feodo beslemelerini belleğe yükler.
    pub fn load_cached_feeds(&self) {
        let dir = &AppPaths::get().cloud_feeds_dir;
        let mb_path = dir.join("malwarebazaar_sha256.txt");
        let feodo_path = dir.join("feodo_c2_ips.txt");

        let mut mb = HashSet::new();
        if let Ok(raw) = fs::read_to_string(&mb_path) {
            parse_sha256_feed(&raw, &mut mb);
        }

        let mut ips = HashSet::new();
        if let Ok(raw) = fs::read_to_string(&feodo_path) {
            parse_ip_feed(&raw, &mut ips);
        }

        let last_sync = mb_path
            .metadata()
            .or_else(|_| feodo_path.metadata())
            .and_then(|m| m.modified())
            .ok()
            .map(DateTime::<Local>::from);

        let mut g = self.state.write();
        g.mb_hashes = mb;
        g.c2_ips = ips;
        g.last_sync = last_sync;
    }

    /// Canlı sıfır-gün SHA-256 zararlı hash beslemesi ve Botnet/C2 IP kara listelerini HTTPS ile günceller.
    pub fn refresh_feeds<F: FnMut(String)>(&self, mut on_output: F) -> (usize, usize) {
        if !SettingsStore::snapshot().cloud_intel {
            return (0, 0);
        }
        let dir = &AppPaths::get().cloud_feeds_dir;
        let _ = fs::create_dir_all(dir);

        on_output("Canlı sıfır-gün zararlı SHA-256 beslemesi indiriliyor...".into());
        let mut mb_count = 0usize;
        match winhttp_get(
            "raw.githubusercontent.com",
            "/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
            &[],
            20_000,
            12 * 1024 * 1024,
        ) {
            Ok((200, body)) => {
                let text = String::from_utf8_lossy(&body);
                let mut set = HashSet::new();
                parse_sha256_feed(&text, &mut set);
                if !set.is_empty() {
                    let _ = fs::write(dir.join("malwarebazaar_sha256.txt"), &body);
                    mb_count = set.len();
                    let mut g = self.state.write();
                    g.mb_hashes = set;
                    g.last_sync = Some(Local::now());
                    on_output(format!(
                        "Bulut SHA-256 beslemesi güncel: {mb_count} aktif zararlı hash yüklendi."
                    ));
                }
            }
            Ok((code, _)) => on_output(format!("SHA-256 beslemesi HTTP yanıtı: {code}")),
            Err(e) => on_output(format!("SHA-256 beslemesi bağlantı uyarısı: {e}")),
        }

        on_output("Botnet/C2 IP kara listesi indiriliyor (Feodo Tracker + Emerging Threats)...".into());
        let mut merged_ips = HashSet::new();
        for (host, path) in [
            ("feodotracker.abuse.ch", "/downloads/ipblocklist.txt"),
            ("rules.emergingthreats.net", "/blockrules/compromised-ips.txt"),
        ] {
            if let Ok((200, body)) = winhttp_get(host, path, &[], 15_000, 2 * 1024 * 1024) {
                let text = String::from_utf8_lossy(&body);
                parse_ip_feed(&text, &mut merged_ips);
            }
        }

        let c2_count = merged_ips.len();
        if c2_count > 0 {
            let mut dump = String::with_capacity(c2_count * 16);
            for ip in &merged_ips {
                dump.push_str(&ip.to_string());
                dump.push('\n');
            }
            let _ = fs::write(dir.join("feodo_c2_ips.txt"), dump);
            let mut g = self.state.write();
            g.c2_ips = merged_ips;
            g.last_sync = Some(Local::now());
            on_output(format!(
                "Ağ C2 kara listesi güncel: {c2_count} aktif zararlı IP korumada."
            ));
        }

        if mb_count > 0 || c2_count > 0 {
            ActivityLog::add(
                EventKind::Update,
                "Bulut Tehdit İstihbaratı Güncellendi",
                format!("Bulut SHA-256: {mb_count} hash | C2 IP: {c2_count} IP"),
                None,
                None,
            );
        }

        (mb_count, c2_count)
    }

    /// 0 ms yerel MalwareBazaar sıfır-gün SHA-256 eşleşmesi.
    pub fn check_local_feed(&self, sha256: &str) -> Option<Threat> {
        if !SettingsStore::snapshot().cloud_intel {
            return None;
        }
        let key = sha256.trim().to_ascii_lowercase();
        if key.len() != 64 {
            return None;
        }
        if self.state.read().mb_hashes.contains(&key) {
            return Some(Threat {
                name: "Cloud.MalwareBazaar.ZeroDay".into(),
                engine: ThreatEngine::CloudIntel,
                category: "Malware".into(),
                severity: Severity::Critical,
                score: 100,
                reasons: vec![format!(
                    "[abuse.ch MalwareBazaar] Aktif sıfır-gün zararlı SHA-256 eşleşmesi ({}...)",
                    &key[..12]
                )],
            });
        }
        None
    }

    /// İsteğe bağlı VirusTotal API v3 canlı SHA-256 hash sorgusu (rate-limit + önbellekli).
    /// Yalnızca dosyanın hash'ini gönderir; dosyanın kendisi asla yüklenmez.
    pub fn check_virustotal_hash(&self, sha256: &str) -> Option<Threat> {
        let s = SettingsStore::snapshot();
        if !s.virustotal_enabled {
            return None;
        }
        let key_hex = sha256.trim().to_ascii_lowercase();
        if key_hex.len() != 64 || !key_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }

        // Önbellek + hız sınırı kontrolü (ücretsiz VT API: 4 istek/dakika -> 15.5 sn aralık)
        {
            let mut vt = self.vt.lock();
            if let Some(cached) = vt.cache.get(&key_hex) {
                return vt_entry_to_threat(cached);
            }
            if let Some(prev) = vt.last_call
                && prev.elapsed() < Duration::from_millis(15_500)
            {
                return None;
            }
            vt.last_call = Some(Instant::now());
        }

        let api_key = SettingsStore::load_vt_api_key()?;
        let path = format!("/api/v3/files/{key_hex}");
        let header = format!("x-apikey: {api_key}");
        let Ok((status, body)) = winhttp_get(
            "www.virustotal.com",
            &path,
            &[header.as_str(), "Accept: application/json"],
            8_000,
            512 * 1024,
        ) else {
            return None;
        };

        let entry = if status == 200 {
            parse_vt_response(&body).unwrap_or(VtCacheEntry {
                malicious: 0,
                label: None,
            })
        } else if status == 404 {
            VtCacheEntry {
                malicious: 0,
                label: None,
            }
        } else {
            return None;
        };

        let threat = vt_entry_to_threat(&entry);
        let mut vt = self.vt.lock();
        if vt.cache.len() > 2000 {
            vt.cache.clear();
        }
        vt.cache.insert(key_hex, entry);
        threat
    }

    /// Kullanıcının girdiği VirusTotal API anahtarını zararsız EICAR SHA-256 sorgusuyla doğrular.
    pub fn test_virustotal_key(api_key: &str) -> Result<String, String> {
        let key = api_key.trim();
        if key.len() < 32 {
            return Err("API anahtarı çok kısa görünüyor.".into());
        }
        let header = format!("x-apikey: {key}");
        // EICAR'ın standart SHA-256 hash'i
        let path = "/api/v3/files/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        let (status, body) = winhttp_get(
            "www.virustotal.com",
            path,
            &[header.as_str(), "Accept: application/json"],
            10_000,
            512 * 1024,
        )?;
        match status {
            200 => {
                let mal = parse_vt_response(&body).map(|e| e.malicious).unwrap_or(0);
                Ok(format!(
                    "VirusTotal API bağlantısı doğrulandı (EICAR testi: {mal} motor tespit etti)."
                ))
            }
            401 | 403 => Err("Geçersiz VirusTotal API anahtarı (HTTP 401/403).".into()),
            429 => Err("VirusTotal dakika/günlük hız sınırı aşıldı (HTTP 429).".into()),
            other => Err(format!("Beklenmedik VirusTotal yanıtı: HTTP {other}")),
        }
    }
}

fn vt_entry_to_threat(e: &VtCacheEntry) -> Option<Threat> {
    // Tek motorlu yanlış pozitifleri önlemek için en az 3 motorun zararlı demesini şart koş
    if e.malicious < 3 {
        return None;
    }
    let name = e
        .label
        .as_deref()
        .map(|l| format!("Cloud.VirusTotal.{l}"))
        .unwrap_or_else(|| "Cloud.VirusTotal.Malware".into());
    let severity = if e.malicious >= 10 {
        Severity::Critical
    } else {
        Severity::High
    };
    Some(Threat {
        name,
        engine: ThreatEngine::CloudIntel,
        category: "Malware".into(),
        severity,
        score: (70 + (e.malicious as i32 * 3)).min(100),
        reasons: vec![format!(
            "[VirusTotal Bulut] {} antivirüs motoru bu dosyanın SHA-256 özetini zararlı olarak işaretledi.",
            e.malicious
        )],
    })
}

fn parse_vt_response(body: &[u8]) -> Option<VtCacheEntry> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let attrs = v.get("data")?.get("attributes")?;
    let malicious = attrs
        .get("last_analysis_stats")?
        .get("malicious")?
        .as_u64()
        .unwrap_or(0);
    let label = attrs
        .get("popular_threat_classification")
        .and_then(|c| c.get("suggested_threat_label"))
        .and_then(|l| l.as_str())
        .map(|s| s.to_string());
    Some(VtCacheEntry { malicious, label })
}

fn parse_sha256_feed(raw: &str, out: &mut HashSet<String>) {
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
            out.insert(t.to_ascii_lowercase());
        }
    }
}

fn parse_ip_feed(raw: &str, out: &mut HashSet<Ipv4Addr>) {
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Ok(ip) = t.parse::<Ipv4Addr>()
            && !ip.is_loopback()
            && !ip.is_private()
            && !ip.is_unspecified()
        {
            out.insert(ip);
        }
    }
}

/// Sıfır dış bağımlılıklı, Windows sistem TLS ve proxy destekli güvenli HTTPS GET (WinHTTP).
fn winhttp_get(
    host: &str,
    path: &str,
    headers: &[&str],
    timeout_ms: i32,
    max_bytes: usize,
) -> Result<(u16, Vec<u8>), String> {
    unsafe {
        let ua = to_wide_null("RekoAV-Lite/2.1");
        let h_session = WinHttpOpen(
            ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        );
        if h_session.is_null() {
            return Err("WinHTTP oturumu açılamadı.".into());
        }
        WinHttpSetTimeouts(h_session, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

        let host_w = to_wide_null(host);
        let h_connect = WinHttpConnect(h_session, host_w.as_ptr(), 443, 0);
        if h_connect.is_null() {
            WinHttpCloseHandle(h_session);
            return Err("Sunucuya bağlanılamadı.".into());
        }

        let verb_w = to_wide_null("GET");
        let path_w = to_wide_null(path);
        let h_req = WinHttpOpenRequest(
            h_connect,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        );
        if h_req.is_null() {
            WinHttpCloseHandle(h_connect);
            WinHttpCloseHandle(h_session);
            return Err("HTTPS isteği oluşturulamadı.".into());
        }

        for h in headers {
            let hw = to_wide_null(h);
            WinHttpAddRequestHeaders(
                h_req,
                hw.as_ptr(),
                u32::MAX,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            );
        }

        let sent = WinHttpSendRequest(h_req, null(), 0, null(), 0, 0, 0);
        if sent == 0 || WinHttpReceiveResponse(h_req, null_mut()) == 0 {
            WinHttpCloseHandle(h_req);
            WinHttpCloseHandle(h_connect);
            WinHttpCloseHandle(h_session);
            return Err("HTTPS yanıtı alınamadı (internet bağlantısını kontrol edin).".into());
        }

        let mut status_code: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            &mut status_code as *mut _ as *mut _,
            &mut status_len,
            null_mut(),
        );

        let mut body = Vec::new();
        loop {
            let mut avail: u32 = 0;
            if WinHttpQueryDataAvailable(h_req, &mut avail) == 0 || avail == 0 {
                break;
            }
            let to_read = (avail as usize).min(65536);
            if body.len().saturating_add(to_read) > max_bytes {
                break;
            }
            let start = body.len();
            body.resize(start + to_read, 0);
            let mut read: u32 = 0;
            if WinHttpReadData(
                h_req,
                body[start..].as_mut_ptr() as *mut _,
                to_read as u32,
                &mut read,
            ) == 0
            {
                body.truncate(start);
                break;
            }
            body.truncate(start + read as usize);
            if read == 0 {
                break;
            }
        }

        WinHttpCloseHandle(h_req);
        WinHttpCloseHandle(h_connect);
        WinHttpCloseHandle(h_session);
        Ok((status_code as u16, body))
    }
}

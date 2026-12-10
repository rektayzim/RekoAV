use parking_lot::{Mutex, RwLock};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::infra::activity::{ActivityLog, EventKind};
use crate::infra::native::{KillOnCloseJob, CREATE_NO_WINDOW};
use crate::infra::paths::AppPaths;
use crate::infra::settings::SettingsStore;
use crate::models::{Severity, Threat, ThreatEngine};

use super::database::{format_num, DatabaseUpdater};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonState {
    Stopped,
    Starting,
    Ready,
    Error,
}

#[derive(Debug, Clone)]
pub struct DaemonStatus {
    pub state: DaemonState,
    pub message: String,
    pub engine_version: Option<String>,
}

struct ProcessSlot {
    child: Option<Child>,
    port: u16,
}

/// Yerel ClamAV daemon (clamd.exe) yöneticisi — sıfır-ek-yüklü TCP zSCAN / zINSTREAM istemcisi.
pub struct ClamAvDaemon {
    db_updater: Arc<DatabaseUpdater>,
    job: KillOnCloseJob,
    lifecycle: Mutex<()>,
    proc_slot: Mutex<ProcessSlot>,
    status: RwLock<DaemonStatus>,
}

impl ClamAvDaemon {
    pub fn new(db_updater: Arc<DatabaseUpdater>) -> Self {
        Self {
            db_updater,
            job: KillOnCloseJob::new(),
            lifecycle: Mutex::new(()),
            proc_slot: Mutex::new(ProcessSlot {
                child: None,
                port: 0,
            }),
            status: RwLock::new(DaemonStatus {
                state: DaemonState::Stopped,
                message: "Motor başlatılmadı".into(),
                engine_version: None,
            }),
        }
    }

    pub fn status(&self) -> DaemonStatus {
        self.status.read().clone()
    }

    pub fn is_ready(&self) -> bool {
        if self.status.read().state != DaemonState::Ready {
            return false;
        }
        let mut slot = self.proc_slot.lock();
        if let Some(child) = slot.child.as_mut() {
            return child.try_wait().ok().flatten().is_none();
        }
        false
    }

    fn set_status(&self, state: DaemonState, msg: impl Into<String>, ver: Option<String>) {
        let mut g = self.status.write();
        g.state = state;
        g.message = msg.into();
        if ver.is_some() {
            g.engine_version = ver;
        }
    }

    pub fn ensure_started(&self) -> bool {
        if self.is_ready() {
            return true;
        }
        let _guard = self.lifecycle.lock();
        if self.is_ready() {
            return true;
        }

        let paths = AppPaths::get();
        let Some(engine_dir) = &paths.engine_dir else {
            self.set_status(DaemonState::Error, "ClamAV motoru bulunamadı (engine\\clamav).", None);
            return false;
        };
        let clamd_exe = engine_dir.join("clamd.exe");
        if !clamd_exe.exists() {
            self.set_status(DaemonState::Error, "clamd.exe bulunamadı.", None);
            return false;
        }

        let summary = self.db_updater.inspect_database();
        if !summary.has_database() {
            self.set_status(DaemonState::Error, "İmza veritabanı eksik; lütfen güncelleyin.", None);
            return false;
        }

        self.stop_internal();
        self.set_status(
            DaemonState::Starting,
            format!("İmza motoru yükleniyor ({} imza)...", format_num(summary.total_signatures)),
            None,
        );

        let port = find_free_loopback_port();
        let conf_path = write_clamd_conf(port);

        let child = Command::new(&clamd_exe)
            .arg(format!("--config-file={}", conf_path.display()))
            .current_dir(engine_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();

        let Ok(child) = child else {
            self.set_status(DaemonState::Error, "clamd.exe başlatılamadı.", None);
            return false;
        };

        self.job.assign(&child);
        {
            let mut slot = self.proc_slot.lock();
            slot.child = Some(child);
            slot.port = port;
        }

        let deadline = Instant::now() + Duration::from_secs(75);
        while Instant::now() < deadline {
            {
                let mut slot = self.proc_slot.lock();
                if let Some(c) = slot.child.as_mut()
                    && let Ok(Some(exit)) = c.try_wait()
                {
                    self.set_status(
                        DaemonState::Error,
                        format!("İmza motoru beklenmedik şekilde kapandı ({exit})."),
                        None,
                    );
                    return false;
                }
            }

            if ping_port(port) {
                let ver = send_simple_cmd(port, b"zVERSION\0", Duration::from_secs(3));
                self.set_status(
                    DaemonState::Ready,
                    format!("ClamAV hazır ({} imza)", format_num(summary.total_signatures)),
                    ver.clone(),
                );
                ActivityLog::add(
                    EventKind::Info,
                    "İmza Motoru Hazır",
                    format!(
                        "{} — {} imza belleğe yüklendi.",
                        ver.as_deref().unwrap_or("ClamAV"),
                        format_num(summary.total_signatures)
                    ),
                    None,
                    None,
                );
                return true;
            }

            thread::sleep(Duration::from_millis(400));
        }

        self.set_status(DaemonState::Error, "İmza motoru zaman aşımına uğradı.", None);
        false
    }

    pub fn reload_database(&self) -> bool {
        if !self.is_ready() {
            return self.ensure_started();
        }
        let port = self.proc_slot.lock().port;
        if let Some(resp) = send_simple_cmd(port, b"zRELOAD\0", Duration::from_secs(45))
            && resp.to_ascii_uppercase().contains("RELOADING")
        {
            thread::sleep(Duration::from_millis(1200));
            for _ in 0..40 {
                if ping_port(port) {
                    let summary = self.db_updater.inspect_database();
                    let ver = send_simple_cmd(port, b"zVERSION\0", Duration::from_secs(3));
                    self.set_status(
                        DaemonState::Ready,
                        format!("ClamAV hazır ({} imza)", format_num(summary.total_signatures)),
                        ver,
                    );
                    return true;
                }
                thread::sleep(Duration::from_millis(500));
            }
        }
        self.stop();
        self.ensure_started()
    }

    pub fn scan_file(&self, path: &Path) -> Option<Threat> {
        if !self.is_ready() {
            return None;
        }
        let port = self.proc_slot.lock().port;
        let path_str = path.to_string_lossy();

        // Yalnızca güvenli yazdırılabilir ASCII yollarda sıfır-kopyalı zSCAN dene;
        // kontrol karakteri / Unicode / ERROR durumunda zINSTREAM akışına geç.
        let safe_ascii = !path_str.is_empty()
            && path_str.bytes().all(|b| (0x20..0x7F).contains(&b));
        if safe_ascii {
            let mut cmd = Vec::with_capacity(path_str.len() + 7);
            cmd.extend_from_slice(b"zSCAN ");
            cmd.extend_from_slice(path_str.as_bytes());
            cmd.push(0);
            if let Some(resp) = send_simple_cmd(port, &cmd, Duration::from_secs(45)) {
                if resp.ends_with(" OK") {
                    return None;
                }
                if resp.ends_with(" FOUND") {
                    return Some(parse_found_response(&resp));
                }
            }
        }

        scan_file_via_instream(port, path)
    }

    pub fn scan_bytes(&self, data: &[u8]) -> Option<Threat> {
        if !self.is_ready() || data.is_empty() {
            return None;
        }
        let port = self.proc_slot.lock().port;
        scan_bytes_via_instream(port, data)
    }

    pub fn stop(&self) {
        let _guard = self.lifecycle.lock();
        self.stop_internal();
    }

    fn stop_internal(&self) {
        let mut slot = self.proc_slot.lock();
        if let Some(mut c) = slot.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        slot.port = 0;
        if self.status.read().state != DaemonState::Error {
            self.set_status(DaemonState::Stopped, "İmza motoru durduruldu", None);
        }
    }
}

impl Drop for ClamAvDaemon {
    fn drop(&mut self) {
        self.stop_internal();
    }
}

fn scan_file_via_instream(port: u16, path: &Path) -> Option<Threat> {
    let mut f = File::open(path).ok()?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));

    stream.write_all(b"zINSTREAM\0").ok()?;
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        stream.write_all(&(n as u32).to_be_bytes()).ok()?;
        stream.write_all(&buf[..n]).ok()?;
    }
    stream.write_all(&0u32.to_be_bytes()).ok()?;
    stream.flush().ok()?;

    let resp = read_null_terminated(&mut stream)?;
    if resp.ends_with(" FOUND") {
        return Some(parse_found_response(&resp));
    }
    None
}

fn scan_bytes_via_instream(port: u16, data: &[u8]) -> Option<Threat> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(45)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(45)));

    stream.write_all(b"zINSTREAM\0").ok()?;
    for chunk in data.chunks(65536) {
        stream.write_all(&(chunk.len() as u32).to_be_bytes()).ok()?;
        stream.write_all(chunk).ok()?;
    }
    stream.write_all(&0u32.to_be_bytes()).ok()?;
    stream.flush().ok()?;

    let resp = read_null_terminated(&mut stream)?;
    if resp.ends_with(" FOUND") {
        return Some(parse_found_response(&resp));
    }
    None
}

fn ping_port(port: u16) -> bool {
    send_simple_cmd(port, b"zPING\0", Duration::from_secs(2))
        .is_some_and(|r| r.eq_ignore_ascii_case("PONG"))
}

fn send_simple_cmd(port: u16, cmd: &[u8], timeout: Duration) -> Option<String> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream.write_all(cmd).ok()?;
    stream.flush().ok()?;
    read_null_terminated(&mut stream)
}

fn read_null_terminated(stream: &mut TcpStream) -> Option<String> {
    let mut out = Vec::with_capacity(256);
    let mut buf = [0u8; 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(pos) = buf[..n].iter().position(|&b| b == 0) {
                    out.extend_from_slice(&buf[..pos]);
                    break;
                }
                out.extend_from_slice(&buf[..n]);
                if out.len() > 8192 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&out).trim().to_string())
    }
}

fn parse_found_response(resp: &str) -> Threat {
    let after_colon = resp.rsplit_once(':').map(|(_, r)| r.trim()).unwrap_or(resp.trim());
    let sig = after_colon
        .strip_suffix(" FOUND")
        .unwrap_or(after_colon)
        .trim()
        .to_string();
    let (category, severity) = classify_signature(&sig);
    Threat {
        name: sig.clone(),
        engine: ThreatEngine::ClamAV,
        category: category.to_string(),
        severity,
        score: 100,
        reasons: vec![format!("ClamAV/Talos zararlı yazılım imzası eşleşti: {sig}")],
    }
}

fn classify_signature(sig: &str) -> (&'static str, Severity) {
    let u = sig.to_ascii_uppercase();
    if u.contains("EICAR") {
        return ("Test-File", Severity::High);
    }
    if u.contains("RANSOM") {
        return ("Ransomware", Severity::Critical);
    }
    if u.contains("ROOTKIT") || u.contains("BOOTKIT") {
        return ("Rootkit", Severity::Critical);
    }
    if u.contains("BACKDOOR") || u.contains("RAT.") {
        return ("Backdoor", Severity::Critical);
    }
    if u.contains("EXPLOIT") || u.contains("CVE-") {
        return ("Exploit", Severity::Critical);
    }
    if u.contains("SPYWARE") || u.contains("STEALER") || u.contains("KEYLOG") {
        return ("Spyware", Severity::High);
    }
    if u.contains("WORM") {
        return ("Worm", Severity::High);
    }
    if u.contains("TROJAN") || u.contains("DROPPER") || u.contains("DOWNLOADER") {
        return ("Trojan", Severity::High);
    }
    if u.contains("ADWARE") || u.contains("PUA.") || u.contains("COINMINER") {
        return ("PUA", Severity::Medium);
    }
    if u.contains("PHISH") {
        return ("Phishing", Severity::Medium);
    }
    ("Malware", Severity::High)
}

fn write_clamd_conf(port: u16) -> std::path::PathBuf {
    let paths = AppPaths::get();
    let s = SettingsStore::snapshot();
    let max_mb = s.max_file_size_mb.clamp(20, 400);
    let db_dir: String = paths
        .database_dir
        .to_string_lossy()
        .replace('\\', "/")
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '"')
        .collect();
    let conf_path = paths.config_dir.join("clamd.conf");

    let content = format!(
        "DatabaseDirectory \"{db_dir}\"\r\n\
         TCPSocket {port}\r\n\
         TCPAddr 127.0.0.1\r\n\
         Foreground yes\r\n\
         MaxThreads 8\r\n\
         MaxConnectionQueueLength 64\r\n\
         MaxScanSize {}M\r\n\
         MaxFileSize {max_mb}M\r\n\
         StreamMaxLength {max_mb}M\r\n\
         ScanPE yes\r\n\
         ScanELF yes\r\n\
         ScanOLE2 yes\r\n\
         ScanPDF yes\r\n\
         ScanHTML yes\r\n\
         ScanMail yes\r\n\
         ScanArchive {}\r\n\
         DetectPUA {}\r\n\
         Bytecode yes\r\n\
         AlertBrokenExecutables no\r\n",
        (max_mb * 2).min(500),
        if s.scan_archives { "yes" } else { "no" },
        if s.detect_pua { "yes" } else { "no" }
    );
    let _ = fs::write(&conf_path, content);
    conf_path
}

fn find_free_loopback_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(33101)
}

use chrono::{DateTime, Local};
use crossbeam_channel::Sender;
use regex::Regex;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use winreg::RegKey;

use crate::engine::scanner::{extract_executable_path, ScanCoordinator};
use crate::engine::signature::verify_signature;
use crate::infra::activity::{ActivityLog, EventKind};
use crate::infra::native::kill_pid;
use crate::infra::paths::AppPaths;
use crate::infra::settings::{SettingsStore, ThreatAction};
use crate::models::{DetectionSource, Severity, Threat, ThreatEngine};
use crate::quarantine::QuarantineManager;

use super::file_shield::RealTimeAlert;

#[derive(Debug, Clone)]
pub struct BehaviorAlert {
    pub pid: u32,
    pub process_name: String,
    pub image_path: Option<String>,
    pub command_line: String,
    pub threat: Threat,
    pub terminated: bool,
    pub timestamp: DateTime<Local>,
}

#[derive(Debug, Clone)]
pub struct StartupEntry {
    pub name: String,
    pub location: String,
    pub command: String,
    pub resolved_path: Option<String>,
    pub is_signed: bool,
    pub publisher: Option<String>,
}

struct CmdRule {
    name: &'static str,
    category: &'static str,
    severity: Severity,
    regex: Regex,
    reason: &'static str,
}

static CMD_RULES: OnceLock<Vec<CmdRule>> = OnceLock::new();

fn cmd_rules() -> &'static [CmdRule] {
    CMD_RULES.get_or_init(|| {
        vec![
            CmdRule {
                name: "Behavior.Ransomware.ShadowDeletion",
                category: "Ransomware",
                severity: Severity::Critical,
                regex: Regex::new(r"(?i)(vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|bcdedit(\.exe)?\s+/set\s+\{default\}\s+recoveryenabled\s+no|wbadmin\s+delete\s+catalog)").unwrap(),
                reason: "Gölge kopya / Windows kurtarma yedeklerini silen fidye yazılımı komutu!",
            },
            CmdRule {
                name: "Behavior.Exploit.DefenseTampering",
                category: "Exploit",
                severity: Severity::Critical,
                regex: Regex::new(r#"(?i)(Set-MpPreference\s+.*-DisableRealtimeMonitoring\s+(\$true|1)|Add-MpPreference\s+.*-ExclusionPath\s+['"]?(C:\\|\$env:|%))"#).unwrap(),
                reason: "Antivirüs / Windows Defender korumasını kapatma girişimi!",
            },
            CmdRule {
                name: "Behavior.Trojan.PowerShellDownloadCradle",
                category: "Trojan",
                severity: Severity::High,
                regex: Regex::new(r"(?i)(IEX|Invoke-Expression|Invoke-Command|\[scriptblock\]::Create).*(DownloadString|DownloadData|WebClient|Invoke-WebRequest|Invoke-RestMethod|https?://|FromBase64String|TCPClient)").unwrap(),
                reason: "PowerShell üzerinden uzaktan veya bellekte zararlı kod çalıştırma girişimi.",
            },
            CmdRule {
                name: "Behavior.Trojan.LolbinDownload",
                category: "Trojan",
                severity: Severity::High,
                regex: Regex::new(r"(?i)(certutil(\.exe)?\s+.*-urlcache\s+.*https?://|mshta(\.exe)?\s+https?://|regsvr32(\.exe)?\s+.*(/i:|/u\s+/n\s+/i:)https?://|bitsadmin(\.exe)?\s+/transfer\s+.*https?://)").unwrap(),
                reason: "Windows sistem aracı (LOLBin) üzerinden internetten zararlı indirme girişimi.",
            },
            CmdRule {
                name: "Behavior.Spyware.LsassMemoryDump",
                category: "Spyware",
                severity: Severity::Critical,
                regex: Regex::new(r"(?i)(comsvcs\.dll.*MiniDump|procdump.*lsass|sekurlsa::logonpasswords)").unwrap(),
                reason: "LSASS sürecinden sistem parolası dökümü (credential dump) girişimi!",
            },
        ]
    })
}

static ENC_CMD_RX: OnceLock<Regex> = OnceLock::new();

pub fn inspect_command_line(cmd: &str) -> Option<Threat> {
    for r in cmd_rules() {
        if r.regex.is_match(cmd) {
            return Some(Threat {
                name: r.name.into(),
                engine: ThreatEngine::Behavior,
                category: r.category.into(),
                severity: r.severity,
                score: 95,
                reasons: vec![r.reason.into()],
            });
        }
    }

    // PowerShell -EncodedCommand varsa Base64 UTF-16LE yükünü çözüp GERÇEK içeriği denetle (yanlış pozitifleri önler)
    let enc_rx = ENC_CMD_RX.get_or_init(|| {
        Regex::new(r"(?i)-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand)\s+([A-Za-z0-9+/=]{24,})").unwrap()
    });
    if let Some(caps) = enc_rx.captures(cmd)
        && let Some(b64) = caps.get(1)
        && let Some(decoded) = decode_ps_base64(b64.as_str())
    {
        for r in cmd_rules() {
            if r.regex.is_match(&decoded) {
                return Some(Threat {
                    name: "Behavior.Trojan.EncodedPowerShellDownload".into(),
                    engine: ThreatEngine::Behavior,
                    category: r.category.into(),
                    severity: r.severity,
                    score: 98,
                    reasons: vec![format!("{} (Base64 çözülen içerik zararlı)", r.reason)],
                });
            }
        }
        // Ayrıca çözülen içerikte AMSI bypass veya gizli indirme/kabuk kombinasyonu var mı?
        let low = decoded.to_ascii_lowercase();
        if (low.contains("amsiutils") && low.contains("amsiinitfailed"))
            || (low.contains("tcpclient") && low.contains("getstream"))
        {
            return Some(Threat {
                name: "Behavior.Exploit.EncodedPowerShellPayload".into(),
                engine: ThreatEngine::Behavior,
                category: "Exploit".into(),
                severity: Severity::Critical,
                score: 98,
                reasons: vec!["Base64 kodlanmış PowerShell içinde AMSI bypass veya ters kabuk tespit edildi.".into()],
            });
        }
    }

    None
}

fn decode_ps_base64(input: &str) -> Option<String> {
    let bytes = decode_base64_bytes(input)?;
    if bytes.len() >= 2 && bytes.len() % 2 == 0 {
        let zeros_odd = bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        if zeros_odd * 2 >= bytes.len() / 2 {
            let u16s: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return Some(String::from_utf16_lossy(&u16s));
        }
    }
    Some(String::from_utf8_lossy(&bytes).to_string())
}

fn decode_base64_bytes(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b' ' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Native Win32 süreç & komut satırı davranış izleyicisi (WMI yükü olmadan sıfır-gecikme sysinfo).
pub struct ProcessBehaviorMonitor {
    scanner: Arc<ScanCoordinator>,
    quarantine: Arc<QuarantineManager>,
    behavior_tx: Sender<BehaviorAlert>,
    rt_tx: Sender<RealTimeAlert>,
    running: Arc<AtomicBool>,
}

impl ProcessBehaviorMonitor {
    pub fn new(
        scanner: Arc<ScanCoordinator>,
        quarantine: Arc<QuarantineManager>,
        behavior_tx: Sender<BehaviorAlert>,
        rt_tx: Sender<RealTimeAlert>,
    ) -> Self {
        Self {
            scanner,
            quarantine,
            behavior_tx,
            rt_tx,
            running: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn start(&self) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let scanner = self.scanner.clone();
        let quarantine = self.quarantine.clone();
        let behavior_tx = self.behavior_tx.clone();
        let rt_tx = self.rt_tx.clone();
        let running = self.running.clone();

        thread::spawn(move || {
            let mut sys = System::new();
            let refresh_kind = ProcessRefreshKind::nothing()
                .with_exe(UpdateKind::OnlyIfNotSet)
                .with_cmd(UpdateKind::OnlyIfNotSet);
            sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);

            let mut seen: HashSet<u32> = sys.processes().keys().map(|p| p.as_u32()).collect();
            let self_pid = std::process::id();

            while running.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(450));
                if !running.load(Ordering::Relaxed) {
                    break;
                }

                sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);
                let mut current = HashSet::new();
                let mut fresh = Vec::new();

                for (pid, proc_) in sys.processes() {
                    let id = pid.as_u32();
                    current.insert(id);
                    if id <= 4 || id == self_pid {
                        continue;
                    }
                    if seen.insert(id) {
                        let name = proc_.name().to_string_lossy().to_string();
                        let exe = proc_.exe().map(Path::to_path_buf);
                        let cmd = proc_
                            .cmd()
                            .iter()
                            .map(|s| s.to_string_lossy())
                            .collect::<Vec<_>>()
                            .join(" ");
                        fresh.push((id, name, exe, cmd));
                    }
                }
                seen.retain(|id| current.contains(id));

                for (pid, name, exe_opt, cmd) in fresh {
                    if !running.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some(ref exe) = exe_opt {
                        let s = exe.to_string_lossy();
                        if AppPaths::get().is_self_path(exe) || SettingsStore::is_excluded(&s) {
                            continue;
                        }
                    }

                    // 1) Canlı komut satırı kuralı
                    if !cmd.is_empty()
                        && let Some(threat) = inspect_command_line(&cmd)
                    {
                        let terminated = if SettingsStore::snapshot().auto_action == ThreatAction::Quarantine {
                            kill_pid(pid)
                        } else {
                            false
                        };
                        ActivityLog::add(
                            EventKind::Detection,
                            format!("Zararlı Davranış Engellendi: {}", threat.name),
                            format!(
                                "{name} (PID {pid}) — {}",
                                if terminated { "Süreç sonlandırıldı" } else { "Tespit edildi" }
                            ),
                            exe_opt.as_ref().map(|p| p.to_string_lossy().to_string()),
                            Some(threat.name.clone()),
                        );
                        let _ = behavior_tx.try_send(BehaviorAlert {
                            pid,
                            process_name: name,
                            image_path: exe_opt.map(|p| p.to_string_lossy().to_string()),
                            command_line: cmd,
                            threat,
                            terminated,
                            timestamp: Local::now(),
                        });
                        continue;
                    }

                    // 2) İmzasız yeni yürütülebilir tarama
                    if let Some(exe) = exe_opt
                        && exe.is_file()
                    {
                        let sig = verify_signature(&exe);
                        if !sig.is_valid || !sig.is_trusted_vendor {
                            let res = scanner.scan_file(&exe, false);
                            if res.is_threat() {
                                let (auto_q, action_text) = if SettingsStore::snapshot().auto_action
                                    == ThreatAction::Quarantine
                                {
                                    kill_pid(pid);
                                    match quarantine
                                        .quarantine_file(&res, DetectionSource::ProcessMonitor)
                                    {
                                        Ok(_) => (true, "Süreç durduruldu ve karantinaya alındı".into()),
                                        Err(e) => (false, e),
                                    }
                                } else {
                                    (false, "Bildirildi".into())
                                };
                                let _ = rt_tx.try_send(RealTimeAlert {
                                    scan_result: res,
                                    source: DetectionSource::ProcessMonitor,
                                    auto_quarantined: auto_q,
                                    action_taken: action_text,
                                    timestamp: Local::now(),
                                });
                            }
                        }
                    }
                }
            }
        });

        ActivityLog::add(
            EventKind::Protection,
            "Davranış İzleyici Etkin",
            "Süreç başlatma ve şüpheli komut satırı izlemesi çalışıyor.",
            None,
            None,
        );
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }
}

/// Windows Başlangıç (Persistence) öğelerini ve dijital imzalarını denetler.
pub fn audit_startup_items() -> Vec<StartupEntry> {
    let mut list = Vec::new();
    let reg_keys = [
        (HKEY_CURRENT_USER, "HKCU\\Run", r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (HKEY_CURRENT_USER, "HKCU\\RunOnce", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (HKEY_LOCAL_MACHINE, "HKLM\\Run", r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (HKEY_LOCAL_MACHINE, "HKLM\\RunOnce", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (HKEY_LOCAL_MACHINE, "HKLM\\WOW6432\\Run", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ];

    for (root, label, sub) in reg_keys {
        if let Ok(k) = RegKey::predef(root).open_subkey(sub) {
            for (val_name, val) in k.enum_values().flatten() {
                let cmd = val.to_string();
                let exe = extract_executable_path(&cmd);
                let sig = exe
                    .as_deref()
                    .map(Path::new)
                    .filter(|p| p.is_file())
                    .map(verify_signature);
                list.push(StartupEntry {
                    name: val_name,
                    location: label.into(),
                    command: cmd,
                    resolved_path: exe,
                    is_signed: sig.as_ref().is_some_and(|s| s.is_valid),
                    publisher: sig.and_then(|s| s.publisher),
                });
            }
        }
    }

    let mut folders = Vec::new();
    if let Some(a) = env::var_os("APPDATA").map(PathBuf::from) {
        folders.push((
            "Kullanıcı Başlangıç",
            a.join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        ));
    }
    if let Some(pd) = env::var_os("PROGRAMDATA").map(PathBuf::from) {
        folders.push((
            "Ortak Başlangıç",
            pd.join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        ));
    }
    for (label, dir) in folders {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_string();
                if name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let sig = verify_signature(&p);
                let s = p.to_string_lossy().to_string();
                list.push(StartupEntry {
                    name,
                    location: label.into(),
                    command: s.clone(),
                    resolved_path: Some(s),
                    is_signed: sig.is_valid,
                    publisher: sig.publisher,
                });
            }
        }
    }

    list
}

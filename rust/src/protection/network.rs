use chrono::{DateTime, Local};
use crossbeam_channel::Sender;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::{ProcessesToUpdate, System};

use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

use crate::engine::cloud::CloudIntelEngine;
use crate::engine::signature::verify_signature;
use crate::infra::activity::{ActivityLog, EventKind};
use crate::infra::native::kill_pid;
use crate::infra::paths::AppPaths;
use crate::infra::settings::SettingsStore;

#[derive(Debug, Clone)]
pub struct NetworkAlert {
    pub pid: u32,
    pub process_name: String,
    pub image_path: Option<String>,
    pub remote_ip: String,
    pub remote_port: u16,
    pub terminated: bool,
    pub timestamp: DateTime<Local>,
}

/// Native Win32 `GetExtendedTcpTable` tabanlı canlı Botnet / C2 Ağ Kalkanı.
/// Çekirdek sürücüsü veya yönetici izni gerektirmeden süreç-bazlı zararlı C2 bağlantılarını yakalar.
pub struct NetworkGuard {
    cloud: Arc<CloudIntelEngine>,
    alert_tx: Sender<NetworkAlert>,
    running: Arc<AtomicBool>,
    blocked_count: Arc<AtomicU64>,
    inspected_count: Arc<AtomicU64>,
}

impl NetworkGuard {
    pub fn new(cloud: Arc<CloudIntelEngine>, alert_tx: Sender<NetworkAlert>) -> Self {
        Self {
            cloud,
            alert_tx,
            running: Arc::new(AtomicBool::new(false)),
            blocked_count: Arc::new(AtomicU64::new(0)),
            inspected_count: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn blocked_count(&self) -> u64 {
        self.blocked_count.load(Ordering::Relaxed)
    }

    pub fn inspected_count(&self) -> u64 {
        self.inspected_count.load(Ordering::Relaxed)
    }

    pub fn start(&self) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let cloud = self.cloud.clone();
        let alert_tx = self.alert_tx.clone();
        let running = self.running.clone();
        let blocked_count = self.blocked_count.clone();
        let inspected_count = self.inspected_count.clone();

        thread::spawn(move || {
            let self_pid = std::process::id();
            let mut recent_alerts: HashMap<(u32, Ipv4Addr), Instant> = HashMap::new();

            while running.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(1500));
                if !running.load(Ordering::Relaxed) {
                    break;
                }

                let conns = enumerate_tcp_ipv4_connections();
                inspected_count.fetch_add(conns.len() as u64, Ordering::Relaxed);

                let now = Instant::now();
                recent_alerts.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));

                for (pid, remote_ip, remote_port) in conns {
                    if pid <= 4 || pid == self_pid {
                        continue;
                    }
                    if !cloud.is_known_c2_ip(remote_ip) {
                        continue;
                    }
                    if recent_alerts.contains_key(&(pid, remote_ip)) {
                        continue;
                    }
                    recent_alerts.insert((pid, remote_ip), now);

                    let (proc_name, exe_path) = inspect_process(pid);
                    if let Some(ref p) = exe_path {
                        let ps = p.to_string_lossy();
                        if AppPaths::get().is_self_path(p) || SettingsStore::is_excluded(&ps) {
                            continue;
                        }
                    }

                    // Yalnızca imzasız veya güvenilmeyen süreçleri otomatik sonlandır
                    let should_kill = SettingsStore::snapshot().kill_c2_processes
                        && exe_path
                            .as_deref()
                            .is_none_or(|p| !verify_signature(p).is_trusted_vendor);
                    let terminated = if should_kill { kill_pid(pid) } else { false };
                    blocked_count.fetch_add(1, Ordering::Relaxed);

                    let ip_str = remote_ip.to_string();
                    ActivityLog::add(
                        EventKind::Detection,
                        format!("Zararlı C2 Ağ Bağlantısı: {ip_str}:{remote_port}"),
                        format!(
                            "{proc_name} (PID {pid}) — {} [abuse.ch Feodo C2]",
                            if terminated {
                                "Süreç durduruldu"
                            } else {
                                "Tespit edildi"
                            }
                        ),
                        exe_path.as_ref().map(|p| p.to_string_lossy().to_string()),
                        Some(format!("Network.C2.Feodo.{ip_str}")),
                    );

                    let _ = alert_tx.try_send(NetworkAlert {
                        pid,
                        process_name: proc_name,
                        image_path: exe_path.map(|p| p.to_string_lossy().to_string()),
                        remote_ip: ip_str,
                        remote_port,
                        terminated,
                        timestamp: Local::now(),
                    });
                }
            }
        });

        ActivityLog::add(
            EventKind::Protection,
            "Ağ & C2 Koruma Kalkanı Etkin",
            "Aktif TCP bağlantıları botnet/C2 kara listesine karşı canlı izleniyor.",
            None,
            None,
        );
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }
}

fn inspect_process(pid: u32) -> (String, Option<std::path::PathBuf>) {
    let mut sys = System::new();
    let spid = sysinfo::Pid::from_u32(pid);
    sys.refresh_processes(ProcessesToUpdate::Some(&[spid]), true);
    if let Some(p) = sys.process(spid) {
        (
            p.name().to_string_lossy().to_string(),
            p.exe().map(|e| e.to_path_buf()),
        )
    } else {
        (format!("PID {pid}"), None)
    }
}

/// Windows IP Helper API ile tüm dış IPv4 TCP bağlantılarını (PID, RemoteIP, RemotePort) döner.
pub fn enumerate_tcp_ipv4_connections() -> Vec<(u32, Ipv4Addr, u16)> {
    unsafe {
        let mut size: u32 = 0;
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 || size > 16 * 1024 * 1024 {
            return Vec::new();
        }
        let mut buf = vec![0u8; size as usize];
        let ret = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != 0 {
            return Vec::new();
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        let max_rows = (buf.len().saturating_sub(4)) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let safe_count = count.min(max_rows);

        let mut out = Vec::with_capacity(safe_count);
        for i in 0..safe_count {
            let row = &*rows_ptr.add(i);
            let ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            if ip.is_unspecified() || ip.is_loopback() || ip.is_private() {
                continue;
            }
            let port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
            if port == 0 {
                continue;
            }
            out.push((row.dwOwningPid, ip, port));
        }
        out
    }
}

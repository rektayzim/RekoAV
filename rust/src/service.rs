use crossbeam_channel::{unbounded, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::engine::cache::ScanCache;
use crate::engine::clamd::ClamAvDaemon;
use crate::engine::cloud::CloudIntelEngine;
use crate::engine::database::{DatabaseUpdater, UpdateResult};
use crate::engine::rules::RuleEngine;
use crate::engine::scanner::ScanCoordinator;
use crate::engine::yara_engine::YaraEngine;
use crate::infra::settings::SettingsStore;
use crate::integration;
use crate::protection::behavior::{BehaviorAlert, ProcessBehaviorMonitor};
use crate::protection::file_shield::{FileSystemShield, RealTimeAlert};
use crate::protection::network::{NetworkAlert, NetworkGuard};
use crate::protection::ransomware::{RansomwareAlert, RansomwareGuard};
use crate::quarantine::QuarantineManager;

#[derive(Debug, Clone)]
pub enum LiveAlert {
    RealTime(RealTimeAlert),
    Behavior(BehaviorAlert),
    Ransomware(RansomwareAlert),
    Network(NetworkAlert),
}

pub struct RekoService {
    pub db_updater: Arc<DatabaseUpdater>,
    pub clam: Arc<ClamAvDaemon>,
    pub rules: Arc<RuleEngine>,
    pub yara: Arc<YaraEngine>,
    pub cloud: Arc<CloudIntelEngine>,
    pub cache: Arc<ScanCache>,
    pub scanner: Arc<ScanCoordinator>,
    pub quarantine: Arc<QuarantineManager>,
    pub file_shield: Arc<FileSystemShield>,
    pub behavior_monitor: Arc<ProcessBehaviorMonitor>,
    pub ransomware_guard: Arc<RansomwareGuard>,
    pub network_guard: Arc<NetworkGuard>,
    pub alerts_rx: Receiver<LiveAlert>,
    _rt_tx: Sender<RealTimeAlert>,
}

impl RekoService {
    pub fn new() -> Arc<Self> {
        let db_updater = Arc::new(DatabaseUpdater::new());
        let clam = Arc::new(ClamAvDaemon::new(db_updater.clone()));
        let rules = Arc::new(RuleEngine::new());
        let yara = Arc::new(YaraEngine::new());
        let cloud = Arc::new(CloudIntelEngine::new());
        let cache = Arc::new(ScanCache::new());
        let scanner = Arc::new(ScanCoordinator::new(
            clam.clone(),
            rules.clone(),
            yara.clone(),
            cloud.clone(),
            cache.clone(),
        ));
        let quarantine = Arc::new(QuarantineManager::new());

        let (live_tx, live_rx) = unbounded::<LiveAlert>();
        let (rt_tx, rt_rx) = unbounded::<RealTimeAlert>();
        let (beh_tx, beh_rx) = unbounded::<BehaviorAlert>();
        let (ran_tx, ran_rx) = unbounded::<RansomwareAlert>();
        let (net_tx, net_rx) = unbounded::<NetworkAlert>();

        let l1 = live_tx.clone();
        thread::spawn(move || {
            while let Ok(a) = rt_rx.recv() {
                let _ = l1.send(LiveAlert::RealTime(a));
            }
        });
        let l2 = live_tx.clone();
        thread::spawn(move || {
            while let Ok(a) = beh_rx.recv() {
                let _ = l2.send(LiveAlert::Behavior(a));
            }
        });
        let l3 = live_tx.clone();
        thread::spawn(move || {
            while let Ok(a) = ran_rx.recv() {
                let _ = l3.send(LiveAlert::Ransomware(a));
            }
        });
        let l4 = live_tx;
        thread::spawn(move || {
            while let Ok(a) = net_rx.recv() {
                let _ = l4.send(LiveAlert::Network(a));
            }
        });

        let file_shield = Arc::new(FileSystemShield::new(
            scanner.clone(),
            quarantine.clone(),
            rt_tx.clone(),
        ));
        let behavior_monitor = Arc::new(ProcessBehaviorMonitor::new(
            scanner.clone(),
            quarantine.clone(),
            beh_tx,
            rt_tx.clone(),
        ));
        let ransomware_guard = Arc::new(RansomwareGuard::new(ran_tx));
        let network_guard = Arc::new(NetworkGuard::new(cloud.clone(), net_tx));

        Arc::new(Self {
            db_updater,
            clam,
            rules,
            yara,
            cloud,
            cache,
            scanner,
            quarantine,
            file_shield,
            behavior_monitor,
            ransomware_guard,
            network_guard,
            alerts_rx: live_rx,
            _rt_tx: rt_tx,
        })
    }

    pub fn initialize(self: &Arc<Self>, start_background: bool) {
        let db = self.db_updater.inspect_database();
        self.cache.load(&db.fingerprint);

        if start_background {
            self.apply_protection_settings();
            self.apply_windows_integration();

            let clam = self.clam.clone();
            thread::spawn(move || {
                clam.ensure_started();
            });

            // İlk açılışta veya 12 saatten eskiyse MalwareBazaar + Feodo C2 beslemesini sessizce tazele
            let cloud = self.cloud.clone();
            thread::spawn(move || {
                let st = cloud.stats();
                let stale = st.malwarebazaar_hashes == 0
                    || st.feodo_c2_ips == 0
                    || st
                        .last_feed_sync
                        .is_none_or(|t| (chrono::Local::now() - t).num_hours() >= 12);
                if stale && SettingsStore::snapshot().cloud_intel {
                    let _ = cloud.refresh_feeds(|_| {});
                }
            });

            // Otomatik güncelleme döngüsü
            let svc = self.clone();
            thread::spawn(move || loop {
                thread::sleep(Duration::from_secs(30 * 60));
                let s = SettingsStore::snapshot();
                if !s.auto_update {
                    continue;
                }
                let interval_secs = (s.update_interval_hours.clamp(1, 48) as i64) * 3600;
                let due = match s.last_update {
                    None => true,
                    Some(last) => (chrono::Local::now() - last).num_seconds() >= interval_secs,
                };
                if due {
                    let _ = svc.update_database_and_reload(|_| {});
                }
            });
        }
    }

    pub fn apply_protection_settings(&self) {
        let s = SettingsStore::snapshot();
        if s.real_time_protection {
            self.file_shield.start();
        } else {
            self.file_shield.stop();
        }
        if s.behavior_monitor {
            self.behavior_monitor.start();
        } else {
            self.behavior_monitor.stop();
        }
        if s.ransomware_guard {
            self.ransomware_guard.start();
        } else {
            self.ransomware_guard.stop();
        }
        if s.network_guard {
            self.network_guard.start();
        } else {
            self.network_guard.stop();
        }
    }

    pub fn apply_windows_integration(&self) {
        let s = SettingsStore::snapshot();
        integration::set_start_with_windows(s.start_with_windows);
        integration::set_context_menu(s.context_menu);
    }

    pub fn update_database_and_reload<F: FnMut(String)>(&self, mut on_output: F) -> UpdateResult {
        let res = self.db_updater.update(&mut on_output);
        if res.success {
            self.cache.invalidate_for_database(&res.summary.fingerprint);
            if res.updated || !self.clam.is_ready() {
                on_output("ClamAV motoru yeni imzalarla yeniden yükleniyor...".into());
                self.clam.reload_database();
            }
        }

        // Bulut IOC beslemeleri (MalwareBazaar sıfır-gün SHA-256 + Feodo C2 IP) ve YARA-X kurallarını yenile
        if SettingsStore::snapshot().cloud_intel {
            let _ = self.cloud.refresh_feeds(&mut on_output);
        }
        on_output("YARA-X kural motoru yeniden derleniyor...".into());
        self.yara.reload();
        on_output(format!(
            "YARA-X hazır: {} aktif kural ({} özel kural dosyası).",
            self.yara.rule_count(),
            self.yara.custom_file_count()
        ));

        res
    }

    pub fn shutdown(&self) {
        self.file_shield.stop();
        self.behavior_monitor.stop();
        self.ransomware_guard.stop();
        self.network_guard.stop();
        self.cache.save();
        self.clam.stop();
    }
}

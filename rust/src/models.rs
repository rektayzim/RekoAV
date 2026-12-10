use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatEngine {
    ClamAV,
    YaraX,
    CloudIntel,
    Heuristic,
    Rules,
    Behavior,
    Ransomware,
    Network,
    Hash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanVerdict {
    Clean,
    Infected,
    Suspicious,
    Error,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetectionSource {
    OnDemandScan,
    RealTime,
    ProcessMonitor,
    Behavior,
    Ransomware,
    NetworkGuard,
    ContextMenu,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Threat {
    pub name: String,
    pub engine: ThreatEngine,
    pub severity: Severity,
    pub category: String,
    pub score: i32,
    pub reasons: Vec<String>,
}

impl Threat {
    pub fn engine_text(&self) -> &'static str {
        match self.engine {
            ThreatEngine::ClamAV => "İmza (ClamAV)",
            ThreatEngine::YaraX => "YARA-X Motoru",
            ThreatEngine::CloudIntel => "Bulut İstihbaratı",
            ThreatEngine::Heuristic => "Sezgisel analiz",
            ThreatEngine::Rules => "RekoAV kuralları",
            ThreatEngine::Behavior => "Davranış analizi",
            ThreatEngine::Ransomware => "Fidye yazılımı koruması",
            ThreatEngine::Network => "Ağ / C2 Kalkanı",
            ThreatEngine::Hash => "Hash listesi",
        }
    }

    pub fn severity_text(&self) -> &'static str {
        match self.severity {
            Severity::Low => "Düşük",
            Severity::Medium => "Orta",
            Severity::High => "Yüksek",
            Severity::Critical => "Kritik",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileScanResult {
    pub path: String,
    pub verdict: ScanVerdict,
    pub threat: Option<Threat>,
    pub sha256: Option<String>,
    pub size: u64,
    pub error: Option<String>,
    pub from_cache: bool,
    pub heuristic_score: i32,
}

impl FileScanResult {
    pub fn is_threat(&self) -> bool {
        matches!(self.verdict, ScanVerdict::Infected | ScanVerdict::Suspicious)
    }

    pub fn skipped(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            verdict: ScanVerdict::Skipped,
            threat: None,
            sha256: None,
            size: 0,
            error: None,
            from_cache: false,
            heuristic_score: 0,
        }
    }

    pub fn failed(path: impl Into<String>, err: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            verdict: ScanVerdict::Error,
            threat: None,
            sha256: None,
            size: 0,
            error: Some(err.into()),
            from_cache: false,
            heuristic_score: 0,
        }
    }
}

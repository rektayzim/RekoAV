use parking_lot::RwLock;
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use crate::infra::activity::{ActivityLog, EventKind};
use crate::infra::paths::AppPaths;
use crate::infra::settings::SettingsStore;
use crate::models::{Severity, Threat, ThreatEngine};

const EMBEDDED_YARA_RULES: &str = include_str!("../../rules/reko-yara.yar");

struct YaraState {
    rules: Option<Arc<yara_x::Rules>>,
    builtin_count: usize,
    custom_files: usize,
    total_rules: usize,
    last_error: Option<String>,
}

/// VirusTotal resmi Rust YARA-X motoru (gömülü 30 kural + kullanıcı .yar/.yara klasörü).
pub struct YaraEngine {
    state: RwLock<YaraState>,
}

impl YaraEngine {
    pub fn new() -> Self {
        let eng = Self {
            state: RwLock::new(YaraState {
                rules: None,
                builtin_count: 0,
                custom_files: 0,
                total_rules: 0,
                last_error: None,
            }),
        };
        eng.reload();
        eng
    }

    pub fn rule_count(&self) -> usize {
        self.state.read().total_rules
    }

    pub fn custom_file_count(&self) -> usize {
        self.state.read().custom_files
    }

    pub fn last_error(&self) -> Option<String> {
        self.state.read().last_error.clone()
    }

    pub fn reload(&self) {
        let mut compiler = yara_x::Compiler::new();
        let mut err_msg: Option<String> = None;

        if let Err(e) = compiler.add_source(EMBEDDED_YARA_RULES) {
            err_msg = Some(format!("Gömülü YARA derleme hatası: {e}"));
        }

        // Kullanıcı / topluluk YARA kurallarını (%LOCALAPPDATA%\RekoAV\yara-rules\*.yar[a]) yükle
        let yara_dir = &AppPaths::get().yara_rules_dir;
        let mut custom_loaded = 0usize;
        if let Ok(entries) = fs::read_dir(yara_dir) {
            let mut paths: Vec<_> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|ext| {
                                ext.eq_ignore_ascii_case("yar")
                                    || ext.eq_ignore_ascii_case("yara")
                            })
                })
                .collect();
            paths.sort();

            for p in paths {
                // Tek dosya için boyut sınırı (10 MB) — kötü niyetli/bozuk kural DoS engeli
                if p.metadata().is_ok_and(|m| m.len() <= 10 * 1024 * 1024)
                    && let Ok(src) = fs::read_to_string(&p)
                {
                    if compiler.add_source(src.as_str()).is_ok() {
                        custom_loaded += 1;
                    }
                }
            }
        }

        let built = compiler.build();
        let total = built.iter().count();
        let builtin = count_rules_in_source(EMBEDDED_YARA_RULES);

        {
            let mut g = self.state.write();
            g.rules = Some(Arc::new(built));
            g.builtin_count = builtin;
            g.custom_files = custom_loaded;
            g.total_rules = total;
            g.last_error = err_msg.clone();
        }

        if let Some(err) = err_msg {
            ActivityLog::add(EventKind::Error, "YARA-X Kural Hatası", err, None, None);
        }
    }

    /// Bellek tamponunu YARA-X kurallarıyla paralel-güvenli (5 sn zaman aşımıyla) tarar.
    pub fn scan_bytes(&self, data: &[u8]) -> Option<Threat> {
        if data.is_empty() || !SettingsStore::snapshot().yara_engine {
            return None;
        }
        let rules = self.state.read().rules.clone()?;
        let mut scanner = yara_x::Scanner::new(&rules);
        scanner.set_timeout(Duration::from_secs(5));

        let results = scanner.scan(data).ok()?;
        let mut best: Option<Threat> = None;

        for rule in results.matching_rules() {
            let id = rule.identifier().to_string();
            let mut category = "Malware".to_string();
            let mut severity = Severity::High;
            let mut description = format!("YARA-X kuralı eşleşti: {id}");

            for (k, v) in rule.metadata() {
                if let yara_x::MetaValue::String(s) = v {
                    match k {
                        "category" => category = s.to_string(),
                        "description" => description = s.to_string(),
                        "severity" => {
                            severity = match s.to_ascii_lowercase().as_str() {
                                "critical" => Severity::Critical,
                                "high" => Severity::High,
                                "medium" => Severity::Medium,
                                "low" => Severity::Low,
                                _ => Severity::High,
                            };
                        }
                        _ => {}
                    }
                }
            }

            let score = match severity {
                Severity::Critical => 98,
                Severity::High => 92,
                Severity::Medium => 78,
                Severity::Low => 60,
            };

            let cand = Threat {
                name: format!("YARA:{category}.{id}"),
                engine: ThreatEngine::YaraX,
                category,
                severity,
                score,
                reasons: vec![format!("[YARA-X] {description}")],
            };

            if best.as_ref().is_none_or(|b| cand.severity > b.severity) {
                best = Some(cand);
            }
        }

        best
    }
}

fn count_rules_in_source(src: &str) -> usize {
    src.lines()
        .filter(|l| l.trim_start().starts_with("rule "))
        .count()
}

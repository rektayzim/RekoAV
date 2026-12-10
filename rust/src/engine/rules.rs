use parking_lot::RwLock;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::infra::paths::AppPaths;
use crate::models::{Severity, Threat, ThreatEngine};

const EMBEDDED_RULES_JSON: &str = include_str!("../../rules/reko-rules.json");

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPattern {
    #[serde(rename = "type")]
    kind: String,
    value: String,
    #[serde(default = "default_true")]
    ignore_case: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRule {
    id: String,
    name: String,
    category: String,
    severity: Severity,
    description: String,
    extensions: Option<Vec<String>>,
    #[serde(default = "default_max_size")]
    max_size_bytes: u64,
    #[serde(default = "default_match_mode")]
    match_mode: String,
    #[serde(default = "default_min_matches")]
    min_matches: usize,
    patterns: Vec<RawPattern>,
}

fn default_max_size() -> u64 {
    10 * 1024 * 1024
}
fn default_match_mode() -> String {
    "any".to_string()
}
fn default_min_matches() -> usize {
    1
}

#[derive(Debug, Clone, Deserialize)]
struct HashThreatInfo {
    name: String,
    category: String,
    severity: Severity,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRulePack {
    version: String,
    #[serde(default)]
    rules: Vec<RawRule>,
    #[serde(default)]
    bad_hashes: HashMap<String, HashThreatInfo>,
}

enum CompiledPattern {
    Regex(Regex),
    Exact(String),
    CaseInsensitive(String),
}

struct CompiledRule {
    id: String,
    name: String,
    category: String,
    severity: Severity,
    description: String,
    extensions: Option<HashSet<String>>,
    max_size_bytes: u64,
    match_mode: MatchMode,
    min_matches: usize,
    patterns: Vec<CompiledPattern>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MatchMode {
    Any,
    All,
    AtLeast,
}

struct RuleState {
    version: String,
    rules: Vec<CompiledRule>,
    bad_hashes: HashMap<String, HashThreatInfo>,
}

/// Gömülü + kullanıcı tanımlı YARA tarzı kural ve SHA-256 hash motoru (linear-time regex).
pub struct RuleEngine {
    state: RwLock<RuleState>,
}

impl RuleEngine {
    pub fn new() -> Self {
        let engine = Self {
            state: RwLock::new(RuleState {
                version: "1.0".into(),
                rules: Vec::new(),
                bad_hashes: HashMap::new(),
            }),
        };
        engine.reload();
        engine
    }

    pub fn rule_count(&self) -> usize {
        self.state.read().rules.len()
    }

    pub fn hash_count(&self) -> usize {
        self.state.read().bad_hashes.len()
    }

    pub fn version(&self) -> String {
        self.state.read().version.clone()
    }

    pub fn reload(&self) {
        let mut compiled = Vec::new();
        let mut hashes = HashMap::new();
        let mut version = "1.0".to_string();

        if let Ok(pack) = serde_json::from_str::<RawRulePack>(EMBEDDED_RULES_JSON) {
            version = pack.version.clone();
            merge_pack(pack, &mut compiled, &mut hashes);
        }

        let custom = &AppPaths::get().custom_rules_file;
        if let Ok(raw) = fs::read_to_string(custom)
            && let Ok(pack) = serde_json::from_str::<RawRulePack>(&raw)
        {
            merge_pack(pack, &mut compiled, &mut hashes);
        }

        let mut g = self.state.write();
        g.version = version;
        g.rules = compiled;
        g.bad_hashes = hashes;
    }

    pub fn check_hash(&self, sha256: &str) -> Option<Threat> {
        let g = self.state.read();
        let key = sha256.to_ascii_lowercase();
        let info = g.bad_hashes.get(&key)?;
        Some(Threat {
            name: info.name.clone(),
            engine: ThreatEngine::Hash,
            category: info.category.clone(),
            severity: info.severity,
            score: 100,
            reasons: vec![format!(
                "Bilinen zararlı SHA-256 eşleşmesi ({}...)",
                &key[..key.len().min(12)]
            )],
        })
    }

    pub fn scan_bytes(&self, file_path: &Path, data: &[u8], full_file_size: u64) -> Option<Threat> {
        if data.is_empty() {
            return None;
        }
        let ext = file_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_default();

        let g = self.state.read();
        let mut decoded_text: Option<String> = None;
        let mut decoded_lower: Option<String> = None;

        for rule in &g.rules {
            if full_file_size > rule.max_size_bytes {
                continue;
            }
            if let Some(exts) = &rule.extensions
                && !exts.contains(&ext)
            {
                continue;
            }

            let text = decoded_text.get_or_insert_with(|| decode_scannable_text(data));
            let required = match rule.match_mode {
                MatchMode::Any => 1,
                MatchMode::All => rule.patterns.len(),
                MatchMode::AtLeast => rule.min_matches.max(1),
            };

            let mut matched = 0usize;
            for pat in &rule.patterns {
                let hit = match pat {
                    CompiledPattern::Regex(rx) => rx.is_match(text),
                    CompiledPattern::Exact(s) => text.contains(s.as_str()),
                    CompiledPattern::CaseInsensitive(s_low) => {
                        let low = decoded_lower.get_or_insert_with(|| text.to_ascii_lowercase());
                        low.contains(s_low.as_str())
                    }
                };
                if hit {
                    matched += 1;
                    if matched >= required {
                        return Some(Threat {
                            name: rule.name.clone(),
                            engine: ThreatEngine::Rules,
                            category: rule.category.clone(),
                            severity: rule.severity,
                            score: 95,
                            reasons: vec![format!("[{}] {}", rule.id, rule.description)],
                        });
                    }
                } else if rule.match_mode == MatchMode::All {
                    break;
                }
            }
        }
        None
    }
}

fn merge_pack(
    pack: RawRulePack,
    out: &mut Vec<CompiledRule>,
    hashes: &mut HashMap<String, HashThreatInfo>,
) {
    for (k, v) in pack.bad_hashes {
        hashes.insert(k.trim().to_ascii_lowercase(), v);
    }

    for r in pack.rules {
        if r.name.trim().is_empty() || r.patterns.is_empty() {
            continue;
        }
        let mut pats = Vec::new();
        for p in r.patterns {
            if p.value.is_empty() {
                continue;
            }
            if p.kind.eq_ignore_ascii_case("regex") {
                if let Ok(rx) = RegexBuilder::new(&p.value)
                    .size_limit(2 * 1024 * 1024)
                    .dfa_size_limit(2 * 1024 * 1024)
                    .build()
                {
                    pats.push(CompiledPattern::Regex(rx));
                }
            } else if p.ignore_case {
                pats.push(CompiledPattern::CaseInsensitive(p.value.to_ascii_lowercase()));
            } else {
                pats.push(CompiledPattern::Exact(p.value));
            }
        }
        if pats.is_empty() {
            continue;
        }
        let exts = r.extensions.and_then(|v| {
            if v.is_empty() {
                None
            } else {
                Some(v.into_iter().map(|e| e.to_ascii_lowercase()).collect())
            }
        });
        let mode = match r.match_mode.to_ascii_lowercase().as_str() {
            "all" => MatchMode::All,
            "atleast" => MatchMode::AtLeast,
            _ => MatchMode::Any,
        };
        out.push(CompiledRule {
            id: r.id,
            name: r.name,
            category: r.category,
            severity: r.severity,
            description: r.description,
            extensions: exts,
            max_size_bytes: r.max_size_bytes,
            match_mode: mode,
            min_matches: r.min_matches,
            patterns: pats,
        });
    }
}

/// UTF-16LE veya UTF-8/ASCII ikili veriden taranabilir metin üretir (sıfır baytları ayıklar).
pub fn decode_scannable_text(data: &[u8]) -> String {
    let slice = &data[..data.len().min(2 * 1024 * 1024)];
    if slice.len() >= 2 && slice[0] == 0xFF && slice[1] == 0xFE {
        let u16s: Vec<u16> = slice[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }

    let mut out = String::with_capacity(slice.len().min(512 * 1024));
    for &b in slice {
        if b == 0 {
            continue;
        }
        out.push(b as char);
    }
    out
}

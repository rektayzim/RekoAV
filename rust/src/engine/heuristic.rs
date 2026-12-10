use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

use crate::infra::settings::HeuristicLevel;
use crate::models::{Severity, Threat, ThreatEngine};

use super::rules::decode_scannable_text;
use super::signature::{verify_signature, SignatureStatus};

const EXEC_EXTS: &[&str] = &[".exe", ".dll", ".scr", ".sys", ".cpl", ".ocx", ".com", ".pif"];
const SCRIPT_EXTS: &[&str] = &[
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".py", ".lnk",
    ".reg",
];
const DECOY_DOC_EXTS: &[&str] = &[
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".txt",
    ".mp4", ".mp3", ".zip", ".rar",
];
const PACKER_SECTIONS: &[&str] = &[
    "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".enigma",
    ".petite", ".mpress", "MEW", ".nsp0", ".nsp1", ".packed", ".crypter",
];

struct ScriptRegexes {
    base64_blob: Regex,
    encoded_cmd: Regex,
    hidden_win: Regex,
    obf_char: Regex,
}

static SCRIPT_RX: OnceLock<ScriptRegexes> = OnceLock::new();

fn script_rx() -> &'static ScriptRegexes {
    SCRIPT_RX.get_or_init(|| ScriptRegexes {
        base64_blob: Regex::new(r"[A-Za-z0-9+/]{180,}={0,2}").unwrap(),
        encoded_cmd: Regex::new(
            r"(?i)-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[A-Za-z0-9+/=]{24,}",
        )
        .unwrap(),
        hidden_win: Regex::new(
            r"(?i)(-w(?:indowstyle)?\s+hidden|-nop(?:rofile)?|-ep\s+bypass|-exec(?:utionpolicy)?\s+bypass)",
        )
        .unwrap(),
        obf_char: Regex::new(r"(?i)(\[char\]\s*\d+\s*\+\s*){6,}|(chr\(\d+\)\s*[&+]\s*){6,}")
            .unwrap(),
    })
}

/// Sıfır-kopyalı PE32/PE32+ ve betik statik sezgisel analiz motoru.
pub fn analyze(
    file_path: &Path,
    data: &[u8],
    file_size: u64,
    level: HeuristicLevel,
) -> (Option<Threat>, i32) {
    if level == HeuristicLevel::Off || data.is_empty() {
        return (None, 0);
    }

    let threshold = match level {
        HeuristicLevel::Off => return (None, 0),
        HeuristicLevel::Low => 85,
        HeuristicLevel::Medium => 65,
        HeuristicLevel::High => 45,
    };

    let file_name = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let ext = file_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| format!(".{}", s.to_ascii_lowercase()))
        .unwrap_or_default();

    let mut score = 0i32;
    let mut reasons = Vec::new();
    let mut category = "Suspicious";

    // 1) Unicode RTLO dosya adı aldatmacası
    if file_name.contains('\u{202E}') || file_name.contains('\u{202D}') {
        score += 75;
        category = "Trojan";
        reasons.push("Dosya adında gizli Unicode yön değiştirme (RTLO) aldatmacası var.".into());
    }

    // 2) Çift uzantı (fatura.pdf.exe, foto.jpg.scr)
    if EXEC_EXTS.contains(&ext.as_str()) || SCRIPT_EXTS.contains(&ext.as_str()) {
        if let Some(stem) = file_path.file_stem().and_then(|s| s.to_str())
            && let Some(inner) = Path::new(stem).extension().and_then(|s| s.to_str())
        {
            let inner_dot = format!(".{}", inner.to_ascii_lowercase());
            if DECOY_DOC_EXTS.contains(&inner_dot.as_str()) {
                score += 45;
                category = "Trojan";
                reasons.push(format!(
                    "Çift uzantı aldatmacası tespit edildi ({inner_dot}{ext})."
                ));
            }
        }
    }

    // 3) PE (MZ) dosyası mı?
    let is_pe_header = data.len() >= 64 && data[0] == b'M' && data[1] == b'Z';
    if is_pe_header && (EXEC_EXTS.contains(&ext.as_str()) || DECOY_DOC_EXTS.contains(&ext.as_str())) {
        if DECOY_DOC_EXTS.contains(&ext.as_str()) {
            score += 60;
            category = "Trojan";
            reasons.push(format!(
                "Belge uzantılı ({ext}) dosyanın içinde yürütülebilir PE programı gizli."
            ));
        }

        let sig = verify_signature(file_path);
        if sig.is_valid && sig.is_trusted_vendor {
            return (None, 0);
        }

        analyze_pe(
            file_path,
            data,
            file_size,
            &sig,
            &mut score,
            &mut category,
            &mut reasons,
        );
    } else if SCRIPT_EXTS.contains(&ext.as_str()) {
        analyze_script(
            file_path,
            &ext,
            data,
            &mut score,
            &mut category,
            &mut reasons,
        );
    }

    if score >= threshold && !reasons.is_empty() {
        let severity = if score >= 90 {
            Severity::Critical
        } else if score >= 75 {
            Severity::High
        } else {
            Severity::Medium
        };
        return (
            Some(Threat {
                name: format!("HEUR:{category}.Win32.Generic"),
                engine: ThreatEngine::Heuristic,
                severity,
                category: category.to_string(),
                score: score.min(100),
                reasons,
            }),
            score,
        );
    }

    (None, score)
}

fn analyze_pe(
    file_path: &Path,
    data: &[u8],
    file_size: u64,
    sig: &SignatureStatus,
    score: &mut i32,
    category: &mut &'static str,
    reasons: &mut Vec<String>,
) {
    let pe_off = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    let Some(opt_start) = pe_off.checked_add(24) else {
        return;
    };
    if opt_start >= data.len() {
        return;
    }
    if &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return;
    }

    let num_sections = u16::from_le_bytes([data[pe_off + 6], data[pe_off + 7]]) as usize;
    let opt_size = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;
    let Some(sec_start) = opt_start.checked_add(opt_size) else {
        return;
    };
    if sec_start > data.len() || opt_size < 28 {
        return;
    }

    let magic = u16::from_le_bytes([data[opt_start], data[opt_start + 1]]);
    if magic != 0x10B && magic != 0x20B {
        return;
    }

    let entry_rva = u32::from_le_bytes([
        data[opt_start + 16],
        data[opt_start + 17],
        data[opt_start + 18],
        data[opt_start + 19],
    ]);

    let mut has_rwx = false;
    let mut has_packer = false;
    let mut has_high_entropy_code = false;
    let mut entry_in_last = false;
    let mut max_raw_end = 0u64;

    let safe_sections = num_sections.min(64);
    for i in 0..safe_sections {
        let Some(off) = i.checked_mul(40).and_then(|d| sec_start.checked_add(d)) else {
            break;
        };
        if off.checked_add(40).is_none_or(|end| end > data.len()) {
            break;
        }
        let name_raw = &data[off..off + 8];
        let name_end = name_raw.iter().position(|&b| b == 0).unwrap_or(8);
        let sec_name = String::from_utf8_lossy(&name_raw[..name_end]);

        let v_size = u32::from_le_bytes([data[off + 8], data[off + 9], data[off + 10], data[off + 11]]);
        let v_addr = u32::from_le_bytes([data[off + 12], data[off + 13], data[off + 14], data[off + 15]]);
        let r_size = u32::from_le_bytes([data[off + 16], data[off + 17], data[off + 18], data[off + 19]]);
        let r_ptr = u32::from_le_bytes([data[off + 20], data[off + 21], data[off + 22], data[off + 23]]);
        let chars = u32::from_le_bytes([data[off + 36], data[off + 37], data[off + 38], data[off + 39]]);

        max_raw_end = max_raw_end.max(r_ptr as u64 + r_size as u64);

        let is_exec = (chars & 0x2000_0000) != 0;
        let is_write = (chars & 0x8000_0000) != 0;
        if is_exec && is_write {
            has_rwx = true;
        }

        if PACKER_SECTIONS
            .iter()
            .any(|p| sec_name.to_ascii_lowercase().starts_with(&p.to_ascii_lowercase()))
        {
            has_packer = true;
        }

        if i == safe_sections - 1
            && safe_sections > 1
            && entry_rva >= v_addr
            && entry_rva < v_addr.saturating_add(v_size.max(r_size))
        {
            entry_in_last = true;
        }

        if is_exec && r_size >= 4096 && (r_ptr as usize) < data.len() {
            let start = r_ptr as usize;
            let avail = (r_size as usize).min(data.len() - start).min(262_144);
            if avail >= 4096 && calculate_entropy(&data[start..start + avail]) >= 7.35 {
                has_high_entropy_code = true;
            }
        }
    }

    if has_rwx {
        *score += 25;
        reasons.push("Hem yazılabilir hem çalıştırılabilir (RWX) şüpheli PE bölümü.".into());
    }
    if has_packer {
        *score += 20;
        reasons.push("Bilinen paketleyici/şifreleyici (packer) bölüm adı tespit edildi.".into());
    }
    if has_high_entropy_code {
        *score += 25;
        reasons.push("Kod bölümünde çok yüksek entropi (şifrelenmiş/sıkıştırılmış yük belirtisi).".into());
    }
    if entry_in_last && has_high_entropy_code {
        *score += 15;
        reasons.push("Giriş noktası (EntryPoint) son bölümde ve yüksek entropili.".into());
    }

    // Yüksek entropili büyük overlay
    if max_raw_end > 0 && file_size > max_raw_end + 256 * 1024 && (max_raw_end as usize) < data.len() {
        let st = max_raw_end as usize;
        let avail = (data.len() - st).min(131_072);
        if avail >= 4096 && calculate_entropy(&data[st..st + avail]) >= 7.5 {
            *score += 15;
            reasons.push("Dosya sonunda büyük, yüksek entropili ek veri (overlay) tespit edildi.".into());
        }
    }

    let path_str = file_path.to_string_lossy();
    if !sig.is_valid && is_risky_location(&path_str) {
        *score += 10;
    } else if sig.is_valid {
        *score = (*score - 25).max(0);
    }

    // Şüpheli Windows API kombinasyonları
    let text = decode_scannable_text(&data[..data.len().min(1_500_000)]);
    let lower = text.to_ascii_lowercase();

    let has_alloc = text.contains("VirtualAllocEx");
    let has_write = text.contains("WriteProcessMemory");
    let has_remote = text.contains("CreateRemoteThread")
        || text.contains("NtUnmapViewOfSection")
        || text.contains("QueueUserAPC");
    if has_alloc && has_write && has_remote {
        *score += 45;
        *category = "Trojan";
        reasons.push(
            "Süreç enjeksiyonu / Process Hollowing API kombinasyonu (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread).".into(),
        );
    }

    if text.contains("SetWindowsHookEx")
        && text.contains("GetAsyncKeyState")
        && (text.contains("GetForegroundWindow") || text.contains("GetClipboardData"))
    {
        *score += 40;
        *category = "Spyware";
        reasons.push("Tuş kaydedici (Keylogger) API kombinasyonu tespit edildi.".into());
    }

    if text.contains("MiniDumpWriteDump")
        && text.contains("SeDebugPrivilege")
        && lower.contains("lsass")
    {
        *score += 55;
        *category = "Spyware";
        reasons.push("LSASS kimlik bilgisi dökümü göstergeleri tespit edildi.".into());
    }

    if (text.contains("CryptEncrypt") || text.contains("BCryptEncrypt"))
        && (lower.contains("vssadmin") || lower.contains("shadowcopy"))
    {
        *score += 65;
        *category = "Ransomware";
        reasons.push("Dosya şifreleme API'si ve gölge kopya silme komutu birlikte bulunuyor.".into());
    }

    if text.contains("CryptUnprotectData")
        && lower.contains("login data")
        && (lower.contains("discord") || lower.contains("telegram") || lower.contains("webhook"))
    {
        *score += 55;
        *category = "Spyware";
        reasons.push("Tarayıcı şifre çözme (CryptUnprotectData) ve dışa aktarım belirtisi.".into());
    }
}

fn analyze_script(
    file_path: &Path,
    ext: &str,
    data: &[u8],
    score: &mut i32,
    category: &mut &'static str,
    reasons: &mut Vec<String>,
) {
    let text = decode_scannable_text(data);
    if text.trim().is_empty() {
        return;
    }
    let lower = text.to_ascii_lowercase();
    let rx = script_rx();

    if ext == ".lnk" {
        let has_shell = lower.contains("powershell")
            || lower.contains("mshta")
            || lower.contains("wscript")
            || lower.contains("cmd.exe");
        if has_shell
            && (rx.hidden_win.is_match(&text)
                || rx.encoded_cmd.is_match(&text)
                || lower.contains("http://")
                || lower.contains("https://"))
        {
            *score += 75;
            *category = "Trojan";
            reasons.push("Windows kısayolu (.lnk) gizli betik veya uzak URL çalıştırıyor.".into());
        }
        return;
    }

    if rx.encoded_cmd.is_match(&text) {
        *score += 35;
        *category = "Trojan";
        reasons.push("Base64 ile kodlanmış PowerShell komutu (-EncodedCommand).".into());
    }
    if rx.hidden_win.is_match(&text) {
        *score += 20;
        reasons.push("Pencere gizleme / yürütme ilkesi atlatma bayrakları (-WindowStyle Hidden / -ep bypass).".into());
    }
    if rx.obf_char.is_match(&text) {
        *score += 30;
        reasons.push("Karakter kodu birleştirme ile yoğun kod gizleme (obfuscation).".into());
    }
    if rx.base64_blob.is_match(&text)
        && (lower.contains("frombase64string") || lower.contains("b64decode") || lower.contains("atob("))
    {
        *score += 30;
        reasons.push("Uzun Base64 yükü ve çalışma zamanı çözme çağrısı.".into());
    }

    let has_dyn = lower.contains("invoke-expression")
        || lower.contains("eval(")
        || lower.contains("exec(")
        || lower.contains("wscript.shell");
    let has_net = lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("webclient")
        || lower.contains("xmlhttp");
    if has_dyn && has_net {
        *score += 30;
        *category = "Trojan";
        reasons.push("Ağ isteği ile dinamik kod çalıştırma kombinasyonu.".into());
    }

    if ext == ".hta" && has_dyn {
        *score += 45;
        *category = "Trojan";
        reasons.push("HTML Uygulaması (.hta) kabuk komutu yürütüyor.".into());
    }

    if *score > 0 && is_risky_location(&file_path.to_string_lossy()) {
        *score += 10;
    }
}

pub fn calculate_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c == 0 {
            continue;
        }
        let p = (c as f64) / len;
        ent -= p * p.log2();
    }
    ent
}

fn is_risky_location(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.contains("\\temp\\")
        || low.contains("\\downloads\\")
        || low.contains("\\appdata\\roaming\\")
        || low.contains("\\users\\public\\")
        || low.contains("\\startup\\")
}

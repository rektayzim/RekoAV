use std::env;
use std::ptr::{null, null_mut};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use winreg::RegKey;

use crate::infra::native::{is_elevated, to_wide_null};

#[derive(Debug, Clone)]
pub struct WindowsSecurityInfo {
    pub defender_realtime_enabled: bool,
    pub summary_line: String,
    pub is_elevated: bool,
}

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const FILE_SHELL_KEY: &str = r"Software\Classes\*\shell\RekoAVScan";
const DIR_SHELL_KEY: &str = r"Software\Classes\Directory\shell\RekoAVScan";

pub fn set_start_with_windows(enable: bool) {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok((key, _)) = hkcu.create_subkey(RUN_KEY) else {
        return;
    };
    if enable {
        if let Ok(exe) = env::current_exe() {
            let _ = key.set_value("RekoAV", &format!("\"{}\" --minimized", exe.display()));
        }
    } else {
        let _ = key.delete_value("RekoAV");
    }
}

pub fn set_context_menu(enable: bool) {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if enable {
        let Ok(exe) = env::current_exe() else {
            return;
        };
        let exe_s = exe.display().to_string();
        register_shell_key(&hkcu, FILE_SHELL_KEY, &exe_s, "%1");
        register_shell_key(&hkcu, DIR_SHELL_KEY, &exe_s, "%V");
    } else {
        let _ = hkcu.delete_subkey_all(FILE_SHELL_KEY);
        let _ = hkcu.delete_subkey_all(DIR_SHELL_KEY);
    }
}

fn register_shell_key(hkcu: &RegKey, sub: &str, exe: &str, token: &str) {
    if let Ok((k, _)) = hkcu.create_subkey(sub) {
        let _ = k.set_value("", &"RekoAV ile Tara");
        let _ = k.set_value("Icon", &format!("\"{exe}\",0"));
        if let Ok((cmd, _)) = k.create_subkey("command") {
            let _ = cmd.set_value("", &format!("\"{exe}\" --scan \"{token}\""));
        }
    }
}

pub fn is_system_light_theme() -> bool {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        .and_then(|k| k.get_value::<u32, _>("AppsUseLightTheme"))
        .is_ok_and(|v| v == 1)
}

pub fn inspect_windows_security() -> WindowsSecurityInfo {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let rt_disabled = hklm
        .open_subkey(r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection")
        .and_then(|k| k.get_value::<u32, _>("DisableRealtimeMonitoring"))
        .unwrap_or(0)
        == 1;
    let defender_on = !rt_disabled;
    let elevated = is_elevated();

    let summary_line = format!(
        "Windows Defender Gerçek Zamanlı Koruma: {} · Yönetici yetkisi: {}",
        if defender_on { "Etkin" } else { "Kapalı" },
        if elevated { "Evet" } else { "Standart kullanıcı" }
    );

    WindowsSecurityInfo {
        defender_realtime_enabled: defender_on,
        summary_line,
        is_elevated: elevated,
    }
}

pub fn open_windows_defender_settings() {
    let verb = to_wide_null("open");
    let target = to_wide_null("windowsdefender://threatsettings");
    unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        );
    }
}

pub fn open_folder_in_explorer(dir: &std::path::Path) {
    let _ = std::fs::create_dir_all(dir);
    let verb = to_wide_null("open");
    let target = to_wide_null(&dir.to_string_lossy());
    unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        );
    }
}

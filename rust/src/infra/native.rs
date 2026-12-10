use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process::Child;
use std::thread;
use std::time::Duration;

use sysinfo::{ProcessesToUpdate, System};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    DeleteFileW, MoveFileExW, SetFileAttributesW, FILE_ATTRIBUTE_NORMAL,
    MOVEFILE_DELAY_UNTIL_REBOOT,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::{SHChangeNotify, SHCNE_DELETE, SHCNF_PATHW};

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Uygulama kapandığında clamd gibi alt süreçlerin otomatik kapanmasını sağlayan Win32 Job Object.
pub struct KillOnCloseJob {
    handle: HANDLE,
}

unsafe impl Send for KillOnCloseJob {}
unsafe impl Sync for KillOnCloseJob {}

impl KillOnCloseJob {
    pub fn new() -> Self {
        unsafe {
            let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if !h.is_null() {
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                SetInformationJobObject(
                    h,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const _,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
            }
            Self { handle: h }
        }
    }

    pub fn assign(&self, child: &Child) {
        if self.handle.is_null() {
            return;
        }
        unsafe {
            let ph = child.as_raw_handle() as HANDLE;
            AssignProcessToJobObject(self.handle, ph);
        }
    }
}

impl Drop for KillOnCloseJob {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = zeroed();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut _,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

pub fn kill_by_image_path(target: &Path) -> usize {
    let target_lower = target.to_string_lossy().to_lowercase();
    let target_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    let self_pid = std::process::id();
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let mut killed = 0;

    const SCRIPT_HOSTS: &[&str] = &[
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
    ];

    for (pid, proc_) in sys.processes() {
        let id = pid.as_u32();
        if id <= 4 || id == self_pid {
            continue;
        }
        let exe_match = proc_
            .exe()
            .is_some_and(|exe| exe.to_string_lossy().to_lowercase() == target_lower);

        let proc_name = proc_.name().to_string_lossy().to_lowercase();
        let script_host_match = SCRIPT_HOSTS.contains(&proc_name.as_str())
            && !target_name.is_empty()
            && proc_.cmd().iter().any(|arg| {
                let a = arg.to_string_lossy().to_lowercase();
                a.contains(&target_lower) || a.ends_with(&target_name)
            });

        if (exe_match || script_host_match) && proc_.kill() {
            killed += 1;
        }
    }
    killed
}

pub fn kill_pid(pid: u32) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return false;
    }
    let mut sys = System::new();
    let spid = sysinfo::Pid::from_u32(pid);
    sys.refresh_processes(ProcessesToUpdate::Some(&[spid]), true);
    sys.process(spid).is_some_and(|p| p.kill())
}

pub fn clear_file_attributes(path: &Path) {
    let wide = to_wide_null(&path.to_string_lossy());
    unsafe {
        SetFileAttributesW(wide.as_ptr(), FILE_ATTRIBUTE_NORMAL);
    }
    if let Ok(mut perms) = fs::metadata(path).map(|m| m.permissions()) {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }
}

pub fn notify_shell_deleted(path: &Path) {
    let wide = to_wide_null(&path.to_string_lossy());
    unsafe {
        SHChangeNotify(
            SHCNE_DELETE as i32,
            SHCNF_PATHW,
            wide.as_ptr() as *const _,
            std::ptr::null(),
        );
    }
}

pub fn delete_on_reboot(path: &Path) -> bool {
    let wide = to_wide_null(&path.to_string_lossy());
    unsafe { MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) != 0 }
}

#[derive(Debug, Clone)]
pub enum ForceDeleteOutcome {
    Deleted,
    ScheduledOnReboot(String),
    Failed { reason: String, needs_admin: bool },
}

fn is_critical_os_path(path: &Path) -> bool {
    let low = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let win_dir = std::env::var("WINDIR")
        .unwrap_or_else(|_| r"C:\Windows".into())
        .replace('/', "\\")
        .to_ascii_lowercase();
    let sys32 = format!("{win_dir}\\system32\\");
    let syswow = format!("{win_dir}\\syswow64\\");
    let winsxs = format!("{win_dir}\\winsxs\\");
    let explorer = format!("{win_dir}\\explorer.exe");
    low.starts_with(&sys32)
        || low.starts_with(&syswow)
        || low.starts_with(&winsxs)
        || low == explorer
}

/// Salt-okunur/gizli/sistem özniteliklerini temizleyerek, çalışan süreçleri durdurarak ve
/// yeniden deneyerek dosyayı kalıcı olarak siler; kilitliyse yeniden başlatmada silmeyi dener.
pub fn force_delete_file(path: &Path) -> ForceDeleteOutcome {
    if crate::infra::paths::AppPaths::get().is_self_path(path) {
        return ForceDeleteOutcome::Failed {
            reason: "Uygulama dosyaları silinemez.".into(),
            needs_admin: false,
        };
    }
    if is_critical_os_path(path) {
        return ForceDeleteOutcome::Failed {
            reason: "Kritik Windows sistem dosyası güvenlik nedeniyle silinmedi.".into(),
            needs_admin: false,
        };
    }

    let Ok(meta) = fs::symlink_metadata(path) else {
        return ForceDeleteOutcome::Deleted;
    };

    // Sembolik bağlantıda hedefe dokunma; yalnızca bağlantının kendisini kaldır
    if meta.file_type().is_symlink() {
        return match fs::remove_file(path) {
            Ok(()) => {
                notify_shell_deleted(path);
                ForceDeleteOutcome::Deleted
            }
            Err(e) => ForceDeleteOutcome::Failed {
                reason: e.to_string(),
                needs_admin: false,
            },
        };
    }

    let killed = kill_by_image_path(path);
    if killed > 0 {
        thread::sleep(Duration::from_millis(120));
    }

    clear_file_attributes(path);

    let wide = to_wide_null(&path.to_string_lossy());
    let mut last_err: Option<std::io::Error> = None;

    for attempt in 0..5 {
        if attempt > 0 {
            clear_file_attributes(path);
            thread::sleep(Duration::from_millis(80 * attempt as u64));
        }

        match fs::remove_file(path) {
            Ok(()) => {
                notify_shell_deleted(path);
                return ForceDeleteOutcome::Deleted;
            }
            Err(e) => {
                if !path.exists() {
                    notify_shell_deleted(path);
                    return ForceDeleteOutcome::Deleted;
                }
                // Win32 DeleteFileW yedeği (uzun/özel yollar ve öznitelikler için)
                let ok = unsafe { DeleteFileW(wide.as_ptr()) != 0 };
                if ok || !path.exists() {
                    notify_shell_deleted(path);
                    return ForceDeleteOutcome::Deleted;
                }
                last_err = Some(e);
            }
        }
    }

    let err_kind = last_err.as_ref().map(|e| e.kind());
    let os_code = last_err.as_ref().and_then(|e| e.raw_os_error());
    let reason = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "Bilinmeyen dosya silme hatası".into());

    if delete_on_reboot(path) {
        return ForceDeleteOutcome::ScheduledOnReboot(reason);
    }

    let needs_admin = !is_elevated()
        && (err_kind == Some(ErrorKind::PermissionDenied) || matches!(os_code, Some(5 | 32)));

    ForceDeleteOutcome::Failed {
        reason,
        needs_admin,
    }
}

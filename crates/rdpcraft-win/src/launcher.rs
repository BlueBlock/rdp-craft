//! Signature-safe `.rdp` saving, `rdpsign.exe` re-signing, drift-proof `mstsc.exe` launching,
//! and native Win32 Open/Save file dialogs.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use rdpcraft_core::display::{DisplayInfo, ResolvedMonitorPlan, resolve_binding};
use rdpcraft_core::policy::EffectivePolicy;
use rdpcraft_core::rdp::{RdpDocument, RdpValueType};
use rdpcraft_core::schema::is_display_only_key;
use serde::{Deserialize, Serialize};

use crate::displays::enumerate_displays;
use crate::gpo::{load_bindings_store, load_effective_policy, load_sidecar_binding};
use crate::paths::system32_exe;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaveResult {
    pub path: String,
    pub resigned: bool,
    pub signature_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchResult {
    pub launched_path: String,
    pub used_temp_copy: bool,
    pub resigned: bool,
    pub plan: Option<ResolvedMonitorPlan>,
    pub message: String,
}

/// Apply a resolved monitor plan onto an [`RdpDocument`] while respecting `RemoteApp` mode.
pub fn apply_monitor_plan(doc: &mut RdpDocument, plan: &ResolvedMonitorPlan) {
    let is_remoteapp = doc.is_remote_app();

    if plan.use_multimon {
        doc.set("use multimon", RdpValueType::Int, "1");
        if let Some(sel) = &plan.selectedmonitors {
            doc.set("selectedmonitors", RdpValueType::Str, sel.clone());
        }
        if !is_remoteapp {
            doc.set("screen mode id", RdpValueType::Int, "2");
        }
    } else {
        doc.set("use multimon", RdpValueType::Int, "0");
        doc.remove("selectedmonitors");
        if !is_remoteapp {
            doc.set("screen mode id", RdpValueType::Int, "1");
        }
    }

    if !is_remoteapp && let Some(wp) = &plan.winposstr {
        doc.set("winposstr", RdpValueType::Str, wp.clone());
    }
}

/// Apply GPO `EnforcedRdpKeys` baselines onto `doc`.
pub fn apply_enforced_policy_keys(doc: &mut RdpDocument, policy: &EffectivePolicy) {
    for rule in &policy.enforced_rdp_keys.value {
        let mut parts = rule.splitn(3, ':');
        if let (Some(key), Some(tag), Some(val)) = (parts.next(), parts.next(), parts.next())
            && let Some(vt) = RdpValueType::from_tag(tag)
        {
            doc.set(key, vt, val);
        }
    }
}

/// Validate proposed edits from `original` -> `updated` against GPO `DisplayKeysOnly` and `RequireSignedRdp`.
pub fn validate_save_policy(
    original: Option<&RdpDocument>,
    updated: &RdpDocument,
    policy: &EffectivePolicy,
    allow_strip_signature: bool,
) -> Result<(), String> {
    if policy.display_keys_only.value
        && let Some(orig) = original
    {
        for diff in orig.diff(updated) {
            if !is_display_only_key(&diff.key) {
                return Err(format!(
                    "Blocked by Group Policy (DisplayKeysOnly=1): cannot modify `{}`.",
                    diff.key
                ));
            }
        }
    }

    let touches_signed = original.is_some_and(|orig| {
        orig.signature_info().is_signed() && orig.diff(updated).iter().any(|d| d.touches_signscope)
    });
    let has_cert = policy.rdp_sign_cert_thumbprint.value.is_some();

    if policy.require_signed_rdp.value && !has_cert && (!updated.signature_info().is_signed() || touches_signed)
    {
        return Err(
            "Blocked by Group Policy (RequireSignedRdp=1): a configured signing certificate is required to save unsigned or signscope-modified .rdp files."
                .to_owned(),
        );
    }

    if touches_signed && !has_cert && !allow_strip_signature {
        return Err(
            "This save modifies keys covered by signscope and would invalidate the digital signature. Configure a signing cert or explicitly confirm saving unsigned."
                .to_owned(),
        );
    }

    Ok(())
}

/// Persist an `.rdp` document safely, honoring GPO baselines and optionally re-signing with `rdpsign.exe`.
pub fn save_rdp_document(
    path: &Path,
    original: Option<&RdpDocument>,
    doc: &RdpDocument,
    policy: &EffectivePolicy,
    resign_if_configured: bool,
    allow_strip_signature: bool,
) -> Result<SaveResult, String> {
    let mut to_write = doc.clone();
    apply_enforced_policy_keys(&mut to_write, policy);
    validate_save_policy(original, &to_write, policy, allow_strip_signature)?;

    let touches_signscope = original.is_some_and(|orig| {
        orig.signature_info().is_signed()
            && orig.diff(&to_write).iter().any(|d| d.touches_signscope)
    });

    if touches_signscope && !resign_if_configured {
        to_write.remove("signature");
        to_write.remove("signscope");
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }

    fs::write(path, to_write.to_bytes())
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;

    let mut resigned = false;
    let mut signature_warning = None;

    if resign_if_configured
        && let Some(thumb) = policy.rdp_sign_cert_thumbprint.value.as_deref()
    {
        run_rdpsign(path, thumb)?;
        resigned = true;
    } else if touches_signscope {
        signature_warning = Some(
            "Saved without digital signature because signscope-covered keys changed and no signing certificate was applied."
                .to_owned(),
        );
    }

    Ok(SaveResult {
        path: path.display().to_string(),
        resigned,
        signature_warning,
    })
}

/// Run Windows `rdpsign.exe /v /sha256 <thumbprint> <path>`.
pub fn run_rdpsign(path: &Path, thumbprint: &str) -> Result<(), String> {
    let rdpsign = system32_exe("rdpsign.exe");
    if !rdpsign.is_file() {
        return Err(format!("rdpsign.exe not found at {}", rdpsign.display()));
    }
    let clean = rdpcraft_core::policy::normalize_thumbprint(thumbprint);
    let out = Command::new(&rdpsign)
        .args(["/v", "/sha256", &clean])
        .arg(path)
        .output()
        .map_err(|e| format!("failed to run rdpsign.exe: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "rdpsign.exe failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .trim()
        .to_owned())
    }
}

/// Resolve pinned monitors for `path`, safely update (or stage an ephemeral copy if signed), and spawn `mstsc.exe`.
pub fn launch_rdp_file(path: &Path) -> Result<LaunchResult, String> {
    let bytes =
        fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let orig = RdpDocument::parse_bytes(&bytes)
        .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;

    let policy = load_effective_policy().effective;
    let live: Vec<DisplayInfo> = enumerate_displays().map_err(|e| e.to_string())?;
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let store = load_bindings_store().ok().unwrap_or_default();
    let sidecar = load_sidecar_binding(&canonical).ok().flatten();
    let binding = store.lookup(&canonical, orig.get_str("full address"), sidecar.as_ref());

    let mut updated = orig.clone();
    let plan = binding.as_ref().map(|b| {
        let p = resolve_binding(&b.binding, &live);
        apply_monitor_plan(&mut updated, &p);
        p
    });
    apply_enforced_policy_keys(&mut updated, &policy);

    let diffs = orig.diff(&updated);
    let mut used_temp_copy = false;
    let mut resigned = false;

    let launch_target = if diffs.is_empty() {
        path.to_path_buf()
    } else {
        let touches_sig = orig.signature_info().is_signed()
            && diffs.iter().any(|d| d.touches_signscope);
        let has_cert = policy.rdp_sign_cert_thumbprint.value.is_some();

        if orig.signature_info().is_signed() && !has_cert {
            if policy.require_signed_rdp.value {
                return Err(
                    "Cannot launch with updated monitor settings: file is signed and GPO RequireSignedRdp=1 blocks unsigned temporary copies."
                        .to_owned(),
                );
            }
            // Never silently corrupt a signed .rdp file on disk: write an ephemeral launch copy.
            let temp_dir = std::env::temp_dir().join("RdpCraft");
            fs::create_dir_all(&temp_dir)
                .map_err(|e| format!("failed to create temp dir: {e}"))?;
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("session");
            let temp_file = temp_dir.join(format!("{stem}-resolved.rdp"));
            if touches_sig {
                updated.remove("signature");
                updated.remove("signscope");
            }
            fs::write(&temp_file, updated.to_bytes())
                .map_err(|e| format!("failed to write temp launch file: {e}"))?;
            used_temp_copy = true;
            temp_file
        } else {
            let res = save_rdp_document(path, Some(&orig), &updated, &policy, has_cert, true)?;
            resigned = res.resigned;
            path.to_path_buf()
        }
    };

    let mstsc = system32_exe("mstsc.exe");
    crate::process::spawn_detached_no_inherit(&mstsc, &[launch_target.as_os_str()], false)
        .map_err(|e| format!("failed to spawn mstsc.exe: {e}"))?;

    crate::connections::record_recent_file(path);

    let msg = if let Some(p) = &plan {
        format!("Launched mstsc.exe ({})", p.reason)
    } else {
        "Launched mstsc.exe with existing .rdp settings".to_owned()
    };

    Ok(LaunchResult {
        launched_path: launch_target.display().to_string(),
        used_temp_copy,
        resigned,
        plan,
        message: msg,
    })
}

/// Apply Windows 11 dark-mode titlebar + subtle Mica backdrop to an arbitrary HWND.
pub fn apply_win11_window_chrome(hwnd_raw: isize, dark_mode: bool) {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::mem::size_of;

        use windows::Win32::Foundation::HWND;
        use windows::Win32::Graphics::Dwm::{
            DWM_SYSTEMBACKDROP_TYPE, DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_USE_IMMERSIVE_DARK_MODE,
            DWMSBT_MAINWINDOW, DwmSetWindowAttribute,
        };

        let hwnd = HWND(hwnd_raw as *mut c_void);
        let dark_val: i32 = i32::from(dark_mode);
        let backdrop: DWM_SYSTEMBACKDROP_TYPE = DWMSBT_MAINWINDOW;
        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const dark_val).cast(),
                u32::try_from(size_of::<i32>()).unwrap_or(4),
            );
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_SYSTEMBACKDROP_TYPE,
                (&raw const backdrop).cast(),
                u32::try_from(size_of::<DWM_SYSTEMBACKDROP_TYPE>()).unwrap_or(4),
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd_raw, dark_mode);
    }
}

/// Apply the embedded `RdpCraft` Win32 PE icon resource (ID `1`, falling back to sibling
/// `rdpcraft.ico`) to a window's titlebar (`ICON_SMALL`) and Taskbar / Alt+Tab (`ICON_BIG`).
pub fn apply_window_icon(hwnd_raw: isize) {
    #[cfg(windows)]
    {
        use std::ffi::c_void;

        use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
        use windows::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows::Win32::UI::WindowsAndMessaging::{
            GetSystemMetrics, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_LOADFROMFILE, LR_SHARED,
            LoadImageW, SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON, SendMessageW, WM_SETICON,
        };
        use windows::core::PCWSTR;

        let hwnd = HWND(hwnd_raw as *mut c_void);
        let small_w = unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16);
        let small_h = unsafe { GetSystemMetrics(SM_CYSMICON) }.max(16);
        let big_w = unsafe { GetSystemMetrics(SM_CXICON) }.max(32);
        let big_h = unsafe { GetSystemMetrics(SM_CYICON) }.max(32);

        let mut hsmall = std::ptr::null_mut();
        let mut hbig = std::ptr::null_mut();

        if let Ok(hmod) = unsafe { GetModuleHandleW(PCWSTR::null()) } {
            // Win32 MAKEINTRESOURCEW(1) passes integer resource ID 1 in the low word.
            let res_id = PCWSTR(std::ptr::without_provenance::<u16>(1));
            if let Ok(h) = unsafe {
                LoadImageW(Some(hmod.into()), res_id, IMAGE_ICON, small_w, small_h, LR_SHARED)
            } {
                hsmall = h.0;
            }
            if let Ok(h) = unsafe {
                LoadImageW(Some(hmod.into()), res_id, IMAGE_ICON, big_w, big_h, LR_SHARED)
            } {
                hbig = h.0;
            }
        }

        if (hsmall.is_null() || hbig.is_null())
            && let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
            && let Ok(ico_path) = crate::shell_menu::ensure_icon_file(dir)
        {
            let wide = crate::gpo::to_wide_null(&ico_path.display().to_string());
            if hsmall.is_null()
                && let Ok(h) = unsafe {
                    LoadImageW(
                        None,
                        PCWSTR(wide.as_ptr()),
                        IMAGE_ICON,
                        small_w,
                        small_h,
                        LR_LOADFROMFILE,
                    )
                }
            {
                hsmall = h.0;
            }
            if hbig.is_null()
                && let Ok(h) = unsafe {
                    LoadImageW(
                        None,
                        PCWSTR(wide.as_ptr()),
                        IMAGE_ICON,
                        big_w,
                        big_h,
                        LR_LOADFROMFILE,
                    )
                }
            {
                hbig = h.0;
            }
        }

        if !hsmall.is_null() {
            unsafe {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(usize::try_from(ICON_SMALL).unwrap_or(0))),
                    Some(LPARAM(hsmall as isize)),
                );
            }
        }
        if !hbig.is_null() {
            unsafe {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(usize::try_from(ICON_BIG).unwrap_or(1))),
                    Some(LPARAM(hbig as isize)),
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd_raw;
    }
}

/// Show a native Win32 error dialog when launched interactively without an attached stderr handle
/// (such as from Start Menu or File Explorer) so GUI startup errors never vanish silently.
pub fn show_gui_error_if_no_console(title: &str, message: &str) {
    #[cfg(windows)]
    {
        use windows::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};
        use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
        use windows::core::PCWSTR;

        let has_stderr = unsafe { GetStdHandle(STD_ERROR_HANDLE) }
            .is_ok_and(|h| !h.is_invalid() && !h.0.is_null());
        if has_stderr {
            return;
        }

        let t = crate::gpo::to_wide_null(title);
        let m = crate::gpo::to_wide_null(message);
        unsafe {
            let _ = MessageBoxW(
                None,
                PCWSTR(m.as_ptr()),
                PCWSTR(t.as_ptr()),
                MB_OK | MB_ICONERROR,
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (title, message);
    }
}

/// Native Win32 Open `.rdp` file dialog.
pub fn pick_open_rdp_dialog() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        open_save_dialog(false, None)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Native Win32 Save `.rdp` file dialog.
pub fn pick_save_rdp_dialog(default_name: Option<&str>) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        open_save_dialog(true, default_name)
    }
    #[cfg(not(windows))]
    {
        let _ = default_name;
        None
    }
}

#[cfg(windows)]
fn open_save_dialog(is_save: bool, default_name: Option<&str>) -> Option<PathBuf> {
    use std::mem::size_of;

    use windows::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY,
        OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows::core::{PCWSTR, PWSTR};

    let filter: Vec<u16> = "Remote Desktop Files (*.rdp)\0*.rdp\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let def_ext: Vec<u16> = "rdp\0".encode_utf16().collect();
    let mut file_buf = vec![0u16; 1024];
    if let Some(name) = default_name {
        let encoded: Vec<u16> = name.encode_utf16().collect();
        let copy_len = encoded.len().min(file_buf.len() - 1);
        file_buf[..copy_len].copy_from_slice(&encoded[..copy_len]);
    }

    let mut ofn = OPENFILENAMEW {
        lStructSize: u32::try_from(size_of::<OPENFILENAMEW>()).unwrap_or(0),
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: u32::try_from(file_buf.len()).unwrap_or(1024),
        lpstrDefExt: PCWSTR(def_ext.as_ptr()),
        Flags: if is_save {
            OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST
        } else {
            OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY
        },
        ..Default::default()
    };

    let ok = unsafe {
        if is_save {
            GetSaveFileNameW(&raw mut ofn)
        } else {
            GetOpenFileNameW(&raw mut ofn)
        }
    };
    if !ok.as_bool() {
        return None;
    }

    let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    let chosen = String::from_utf16_lossy(&file_buf[..end]);
    (!chosen.is_empty()).then(|| PathBuf::from(chosen))
}

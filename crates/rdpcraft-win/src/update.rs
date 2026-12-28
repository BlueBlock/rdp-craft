//! Privacy-respecting update check and opt-in SHA-256 verified MSI updater via native Windows
//! `WinHttp` and Windows CNG (`bcrypt.dll`) — zero extra HTTP or crypto crates.
//!
//! - Uses native OS proxy configuration (`WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY`) and Windows
//!   Trusted Root Certificate Store (so internal corporate ADCS `UpdateFeedUrl` endpoints work
//!   out of the box).
//! - Sends zero telemetry, machine IDs, or `.rdp` metadata (only `User-Agent: RdpCraft/<ver>`).
//! - Caches version checks for 24 hours in `%LOCALAPPDATA%\RdpCraft\update-cache.json`.
//! - Never runs automatically during headless CLI, `launch`, `sync`, or `tray`.
//! - Opt-in installation (`rdpcraft update --install` or Editor **Install Update**) requires a
//!   strict SHA-256 checksum match against `SHA256SUMS` or an Enterprise manifest `msi_sha256`
//!   before launching `msiexec.exe /i <msi> /qb /norestart` (honoring standard Windows UAC and
//!   GPO `DisableSelfUpdate` / `DisableUpdateCheck`).

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rdpcraft_core::policy::EffectivePolicy;
use rdpcraft_core::update::{
    InstallUpdateResult, ParsedHttpUrl, UPDATE_CACHE_TTL_SECS, UpdateCheckCache, UpdateCheckResult,
    UpdateStatusKind, parse_sha256sums_for_asset, parse_update_feed_json, resolve_feed_url,
    sanitize_msi_filename, validate_download_url, validate_http_url, validate_release_url,
};

use crate::audit::{AuditLevel, audit_log_path, emit_audit_event};
use crate::paths::{system32_exe, update_cache_path, updates_cache_dir};

const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_MSI_BYTES: u64 = 64 * 1024 * 1024;

/// Check whether a newer version of `RdpCraft` is available, honoring GPO `DisableUpdateCheck`,
/// `DisableSelfUpdate`, custom `UpdateFeedUrl`, and the 24-hour local cache.
pub fn check_for_updates(
    policy: &EffectivePolicy,
    current_version: &str,
    force_refresh: bool,
) -> UpdateCheckResult {
    let now_s = unix_now_s();
    let (feed_url, is_custom_feed) = resolve_feed_url(policy.update_feed_url.value.as_deref());

    if policy.disable_update_check.value {
        return UpdateCheckResult::disabled(current_version, &feed_url, is_custom_feed, now_s);
    }

    let parsed_feed = match validate_http_url(&feed_url, is_custom_feed) {
        Ok(u) => u,
        Err(err) => {
            return UpdateCheckResult::error(
                current_version,
                &feed_url,
                is_custom_feed,
                now_s,
                format!("Invalid update feed URL: {err}"),
            );
        }
    };

    if !force_refresh
        && let Some(cached) = load_cache()
        && cached.is_fresh(now_s, &feed_url, current_version, UPDATE_CACHE_TTL_SECS)
    {
        let mut res = cached.into_result(is_custom_feed);
        apply_self_update_capability(&mut res, policy);
        return res;
    }

    let body = match winhttp_get(&parsed_feed, current_version, true) {
        Ok(text) => text,
        Err(err) => {
            return UpdateCheckResult::error(
                current_version,
                &feed_url,
                is_custom_feed,
                now_s,
                err,
            );
        }
    };

    match parse_update_feed_json(&body, &feed_url, is_custom_feed, current_version, now_s) {
        Ok((mut result, cache)) => {
            apply_self_update_capability(&mut result, policy);
            let _ = save_cache(&cache);
            result
        }
        Err(err) => UpdateCheckResult::error(current_version, &feed_url, is_custom_feed, now_s, err),
    }
}

/// Post-install lifecycle options when launching a verified MSI self-update.
#[derive(Debug, Clone, Default)]
pub struct UpdateRelaunchOptions {
    /// Automatically reopen the visual editor after Windows Installer finishes.
    pub relaunch_editor: bool,
    /// Optional `.rdp` file path that was open in the editor so it reopens right back to it.
    pub reopen_file: Option<PathBuf>,
}

/// Download the latest release's `.msi` installer, verify its SHA-256 digest natively via Windows
/// CNG (`bcrypt.dll`), and launch `msiexec.exe /i <msi> /qb /norestart /L*v <log>` detached so
/// `rdpcraft.exe` / `rdpcraft.com` exit immediately and release file handles in `Program Files`.
///
/// When `dry_run` is `true`, verifies feed availability, download URL trust, and expected SHA-256
/// checksum without downloading the `.msi` or launching `msiexec.exe`.
pub fn install_update(
    policy: &EffectivePolicy,
    current_version: &str,
    dry_run: bool,
) -> Result<InstallUpdateResult, String> {
    install_update_with_options(
        policy,
        current_version,
        dry_run,
        &UpdateRelaunchOptions::default(),
    )
}

/// Variant of [`install_update`] that can automatically reopen the visual editor (and previously
/// open `.rdp` file) and restore the background tray watcher once Windows Installer finishes.
pub fn install_update_with_options(
    policy: &EffectivePolicy,
    current_version: &str,
    dry_run: bool,
    relaunch: &UpdateRelaunchOptions,
) -> Result<InstallUpdateResult, String> {
    if policy.disable_update_check.value {
        return Err(
            "Blocked by Group Policy (DisableUpdateCheck=1): update checks and installs are disabled."
                .to_owned(),
        );
    }
    if policy.disable_self_update.value {
        return Err(
            "Blocked by Group Policy (DisableSelfUpdate=1): in-app and CLI MSI downloads are disabled."
                .to_owned(),
        );
    }
    if is_running_from_windows_apps() {
        return Err(
            "RdpCraft is running as a Store / Full MSIX package; update it via Microsoft Store or Intune."
                .to_owned(),
        );
    }

    let check = check_for_updates(policy, current_version, true);
    match check.status {
        UpdateStatusKind::DisabledByPolicy | UpdateStatusKind::Error => {
            return Err(check
                .error
                .unwrap_or_else(|| "Unable to check update feed.".to_owned()));
        }
        UpdateStatusKind::UpToDate => {
            let latest = check
                .latest_version
                .clone()
                .unwrap_or_else(|| check.current_version.clone());
            return Ok(InstallUpdateResult {
                installed_from_version: check.current_version.clone(),
                target_version: latest.clone(),
                msi_asset_name: check.msi_asset_name.unwrap_or_default(),
                msi_download_url: check.msi_download_url.unwrap_or_default(),
                msi_path: None,
                msi_log_path: None,
                sha256: check.msi_sha256.unwrap_or_default(),
                dry_run,
                launched: false,
                message: format!("RdpCraft v{} is already up to date (latest: v{latest}).", check.current_version),
            });
        }
        UpdateStatusKind::UpdateAvailable => {}
    }

    if !check.self_update_supported {
        return Err(check.self_update_disabled_reason.unwrap_or_else(|| {
            "This release feed does not provide a SHA-256 verified x64 MSI installer.".to_owned()
        }));
    }

    let target_version = check
        .latest_version
        .clone()
        .ok_or_else(|| "Update feed did not report a target version.".to_owned())?;
    let msi_url = check
        .msi_download_url
        .clone()
        .ok_or_else(|| "Update feed did not include an x64 MSI download URL.".to_owned())?;
    let raw_name = check
        .msi_asset_name
        .clone()
        .ok_or_else(|| "Update feed did not include a valid MSI filename.".to_owned())?;
    let asset_name = sanitize_msi_filename(&raw_name)
        .ok_or_else(|| format!("Refused unsafe MSI filename '{raw_name}'."))?;

    let parsed_msi = validate_download_url(&msi_url, &check.feed_url, check.is_custom_feed)?;
    let expected_sha256 = resolve_expected_sha256(&check, &asset_name, current_version)?;

    if dry_run {
        return Ok(InstallUpdateResult {
            installed_from_version: check.current_version,
            target_version: target_version.clone(),
            msi_asset_name: asset_name,
            msi_download_url: msi_url,
            msi_path: None,
            msi_log_path: None,
            sha256: expected_sha256,
            dry_run: true,
            launched: false,
            message: format!(
                "Dry run: ready to download and verify v{target_version} MSI before launching msiexec."
            ),
        });
    }

    download_verify_and_launch_msi(
        policy,
        &check.current_version,
        &target_version,
        &asset_name,
        &msi_url,
        &parsed_msi,
        &expected_sha256,
        relaunch,
    )
}

#[allow(clippy::too_many_arguments)]
fn download_verify_and_launch_msi(
    policy: &EffectivePolicy,
    current_version: &str,
    target_version: &str,
    asset_name: &str,
    msi_url: &str,
    parsed_msi: &ParsedHttpUrl,
    expected_sha256: &str,
    relaunch: &UpdateRelaunchOptions,
) -> Result<InstallUpdateResult, String> {
    let updates_dir = updates_cache_dir();
    fs::create_dir_all(&updates_dir)
        .map_err(|e| format!("failed to create {}: {e}", updates_dir.display()))?;

    let tmp_path = updates_dir.join(format!("{asset_name}.download"));
    let final_path = updates_dir.join(asset_name);
    let _ = fs::remove_file(&tmp_path);

    let computed_sha256 = match winhttp_download_and_sha256(parsed_msi, current_version, &tmp_path) {
        Ok(hash) => hash,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    if computed_sha256 != expected_sha256 {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "SHA-256 verification failed for {asset_name} (expected {expected_sha256}, got {computed_sha256}). Refused to run installer."
        ));
    }

    let _ = fs::remove_file(&final_path);
    fs::rename(&tmp_path, &final_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to finalize verified installer {}: {e}", final_path.display())
    })?;
    cleanup_old_msi_files(&updates_dir, asset_name);

    emit_audit_event(
        policy,
        AuditLevel::Info,
        2100,
        "self_update_launch",
        &format!(
            "Launching verified MSI update {asset_name} (v{current_version} -> v{target_version}, sha256={computed_sha256})"
        ),
    );

    let msi_log = audit_log_path()
        .parent()
        .map_or_else(|| updates_dir.join("msi-upgrade.log"), |d| d.join("msi-upgrade.log"));
    if let Some(parent) = msi_log.parent() {
        let _ = fs::create_dir_all(parent);
    }

    // Stop the resident tray watcher before msiexec starts so Program Files binaries are unlocked,
    // then let the detached update helper restart it automatically once Windows Installer exits.
    let tray_was_running = crate::tray::is_tray_running();
    if tray_was_running {
        let _ = crate::tray::stop_tray_background();
    }

    launch_msi_with_relaunch_helper(&final_path, &msi_log, relaunch, tray_was_running)?;

    let message = if relaunch.relaunch_editor {
        format!(
            "SHA-256 verified ({}). Launching Windows Installer for v{target_version} - RdpCraft will close and automatically reopen once the update finishes.",
            &computed_sha256[..12]
        )
    } else {
        format!(
            "SHA-256 verified ({}). Launched Windows Installer for v{target_version} - exiting RdpCraft so files can be updated cleanly.",
            &computed_sha256[..12]
        )
    };

    Ok(InstallUpdateResult {
        installed_from_version: current_version.to_owned(),
        target_version: target_version.to_owned(),
        msi_asset_name: asset_name.to_owned(),
        msi_download_url: msi_url.to_owned(),
        msi_path: Some(final_path.display().to_string()),
        msi_log_path: Some(msi_log.display().to_string()),
        sha256: computed_sha256,
        dry_run: false,
        launched: true,
        message,
    })
}

/// Launch Windows Installer through a hidden detached `System32` PowerShell waiter so the old
/// `rdpcraft.exe` exits cleanly before MSI file replacement, the update cache resets on success,
/// and the editor (with its previously open `.rdp` file) and/or tray watcher reopen automatically.
fn launch_msi_with_relaunch_helper(
    msi_path: &Path,
    msi_log: &Path,
    relaunch: &UpdateRelaunchOptions,
    restart_tray: bool,
) -> Result<(), String> {
    let msiexec = system32_exe("msiexec.exe");

    #[cfg(windows)]
    {
        let ps_exe = system32_exe(r"WindowsPowerShell\v1.0\powershell.exe");
        if ps_exe.is_file() {
            let orig_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("rdpcraft.exe"));
            let cache_path = update_cache_path();
            let script = build_msi_update_helper_script(
                std::process::id(),
                &msiexec,
                msi_path,
                msi_log,
                &cache_path,
                &orig_exe,
                relaunch,
                restart_tray,
            );
            let encoded = crate::shell_menu::encode_powershell_utf16le_base64(&script);
            let args = [
                std::ffi::OsStr::new("-NoProfile"),
                std::ffi::OsStr::new("-NonInteractive"),
                std::ffi::OsStr::new("-WindowStyle"),
                std::ffi::OsStr::new("Hidden"),
                std::ffi::OsStr::new("-EncodedCommand"),
                std::ffi::OsStr::new(&encoded),
            ];
            return crate::process::spawn_detached_no_inherit(&ps_exe, &args, true)
                .map(|_| ())
                .map_err(|e| format!("failed to launch update helper {}: {e}", ps_exe.display()));
        }
    }

    #[cfg(not(windows))]
    let _ = (relaunch, restart_tray);

    crate::process::spawn_detached_no_inherit(
        &msiexec,
        &[
            std::ffi::OsStr::new("/i"),
            msi_path.as_os_str(),
            std::ffi::OsStr::new("/qb"),
            std::ffi::OsStr::new("/norestart"),
            std::ffi::OsStr::new("/L*v"),
            msi_log.as_os_str(),
        ],
        false,
    )
    .map(|_| ())
    .map_err(|e| format!("failed to launch {}: {e}", msiexec.display()))
}

#[allow(clippy::too_many_arguments)]
fn build_msi_update_helper_script(
    wait_pid: u32,
    msiexec: &Path,
    msi_path: &Path,
    msi_log: &Path,
    cache_path: &Path,
    orig_exe: &Path,
    relaunch: &UpdateRelaunchOptions,
    restart_tray: bool,
) -> String {
    use crate::shell_menu::ps_single_quote;

    let clean_path = |p: &Path| p.display().to_string().replace('"', "");
    let msiexec_q = ps_single_quote(&clean_path(msiexec));
    let msi_q = ps_single_quote(&clean_path(msi_path));
    let log_q = ps_single_quote(&clean_path(msi_log));
    let cache_q = ps_single_quote(&clean_path(cache_path));
    let orig_q = ps_single_quote(&clean_path(orig_exe));
    let reopen_q = relaunch
        .reopen_file
        .as_deref()
        .map_or_else(|| "''".to_owned(), |p| ps_single_quote(&clean_path(p)));
    let relaunch_ed = if relaunch.relaunch_editor { "$true" } else { "$false" };
    let relaunch_tr = if restart_tray { "$true" } else { "$false" };

    format!(
        "$ErrorActionPreference = 'SilentlyContinue'; \
         try {{ Wait-Process -Id {wait_pid} -Timeout 15 -ErrorAction SilentlyContinue }} catch {{}}; \
         Start-Sleep -Milliseconds 350; \
         $msiexec = {msiexec_q}; \
         $msiPath = {msi_q}; \
         $logPath = {log_q}; \
         $cachePath = {cache_q}; \
         $origExe = {orig_q}; \
         $reopenFile = {reopen_q}; \
         $relaunchEditor = {relaunch_ed}; \
         $restartTray = {relaunch_tr}; \
         $exitCode = 1223; \
         try {{ \
           $p = Start-Process -FilePath $msiexec -ArgumentList \"/i `\"$msiPath`\" /qb /norestart /L*v `\"$logPath`\"\" -Wait -PassThru; \
           if ($p) {{ $exitCode = $p.ExitCode }} \
         }} catch {{ $exitCode = 1223 }}; \
         $targetExe = $origExe; \
         if ($exitCode -eq 0 -or $exitCode -eq 3010) {{ \
           Remove-Item -LiteralPath $cachePath -Force -ErrorAction SilentlyContinue; \
           $pfExe = Join-Path $env:ProgramFiles 'RdpCraft\\rdpcraft.exe'; \
           if (Test-Path -LiteralPath $pfExe) {{ $targetExe = $pfExe }} \
         }}; \
         if (Test-Path -LiteralPath $targetExe) {{ \
           $workDir = Split-Path -Parent $targetExe; \
           if ($restartTray) {{ Start-Process -FilePath $targetExe -ArgumentList 'tray' -WorkingDirectory $workDir | Out-Null }}; \
           if ($relaunchEditor) {{ \
             if ($reopenFile -and (Test-Path -LiteralPath $reopenFile)) {{ \
               Start-Process -FilePath $targetExe -ArgumentList \"edit `\"$reopenFile`\"\" -WorkingDirectory $workDir | Out-Null \
             }} else {{ \
               Start-Process -FilePath $targetExe -WorkingDirectory $workDir | Out-Null \
             }} \
           }} \
         }}"
    )
}

/// Safely open a validated release URL in the user's default browser via `ShellExecuteW`.
pub fn open_release_url(url: &str, policy: &EffectivePolicy) -> Result<(), String> {
    let (feed_url, is_custom_feed) = resolve_feed_url(policy.update_feed_url.value.as_deref());
    let safe_url = validate_release_url(url, &feed_url, is_custom_feed)?;

    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        use windows::core::PCWSTR;

        use crate::gpo::to_wide_null;

        let verb = to_wide_null("open");
        let target = to_wide_null(&safe_url);
        let rc = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(target.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (rc.0 as isize) <= 32 {
            return Err(format!(
                "ShellExecuteW failed to open release URL (code {})",
                rc.0 as isize
            ));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = safe_url;
        Err("opening browser URLs is Windows-only".to_owned())
    }
}

fn apply_self_update_capability(res: &mut UpdateCheckResult, policy: &EffectivePolicy) {
    if policy.disable_update_check.value {
        res.self_update_supported = false;
        res.self_update_disabled_reason =
            Some("Disabled by Group Policy (DisableUpdateCheck=1).".to_owned());
        return;
    }
    if policy.disable_self_update.value {
        res.self_update_supported = false;
        res.self_update_disabled_reason =
            Some("In-app installer downloads are disabled by Group Policy (DisableSelfUpdate=1).".to_owned());
        return;
    }
    if is_running_from_windows_apps() {
        res.self_update_supported = false;
        res.self_update_disabled_reason =
            Some("Managed by Microsoft Store / Full MSIX package.".to_owned());
        return;
    }
    if !res.has_verified_msi_source() {
        res.self_update_supported = false;
        res.self_update_disabled_reason = Some(
            "Update feed did not include both an x64 MSI installer and a SHA-256 checksum."
                .to_owned(),
        );
        return;
    }
    res.self_update_supported = true;
    res.self_update_disabled_reason = None;
}

fn is_running_from_windows_apps() -> bool {
    std::env::current_exe().is_ok_and(|p| {
        let lower = p.to_string_lossy().to_ascii_lowercase();
        lower.contains("\\windowsapps\\") || lower.contains("/windowsapps/")
    })
}

fn resolve_expected_sha256(
    check: &UpdateCheckResult,
    asset_name: &str,
    current_version: &str,
) -> Result<String, String> {
    if let Some(inline) = &check.msi_sha256 {
        return Ok(inline.clone());
    }
    let sums_url = check
        .sha256sums_url
        .as_deref()
        .ok_or_else(|| "No SHA-256 checksum or SHA256SUMS asset available for verification.".to_owned())?;
    let parsed_sums = validate_download_url(sums_url, &check.feed_url, check.is_custom_feed)?;
    let sums_text = winhttp_get(&parsed_sums, current_version, false)?;
    parse_sha256sums_for_asset(&sums_text, asset_name)
        .ok_or_else(|| format!("SHA256SUMS did not contain a valid SHA-256 entry for {asset_name}."))
}

fn cleanup_old_msi_files(dir: &Path, keep_name: &str) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.eq_ignore_ascii_case(keep_name)
            && (name_str.to_ascii_lowercase().ends_with(".msi")
                || name_str.to_ascii_lowercase().ends_with(".download"))
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn unix_now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn load_cache() -> Option<UpdateCheckCache> {
    let path = update_cache_path();
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn save_cache(cache: &UpdateCheckCache) -> Result<(), String> {
    let path = update_cache_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let body = serde_json::to_string_pretty(cache).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, body).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&path);
    fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

#[cfg(windows)]
struct WinHttpHandle(*mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = windows::Win32::Networking::WinHttp::WinHttpCloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn winhttp_open_request(
    url: &ParsedHttpUrl,
    current_version: &str,
    accept_json: bool,
    timeouts_ms: (i32, i32, i32, i32),
) -> Result<(WinHttpHandle, WinHttpHandle, WinHttpHandle), String> {
    use windows::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_FLAG_SECURE,
        WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_OPTION_REDIRECT_POLICY,
        WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP, WinHttpAddRequestHeaders,
        WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpReceiveResponse,
        WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
    };
    use windows::core::PCWSTR;

    use crate::gpo::to_wide_null;

    let ua = to_wide_null(&format!("RdpCraft/{current_version}"));
    let session_raw = unsafe {
        WinHttpOpen(
            PCWSTR(ua.as_ptr()),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if session_raw.is_null() {
        return Err("WinHttpOpen failed".to_owned());
    }
    let session = WinHttpHandle(session_raw);

    unsafe {
        let _ = WinHttpSetTimeouts(
            session.0,
            timeouts_ms.0,
            timeouts_ms.1,
            timeouts_ms.2,
            timeouts_ms.3,
        );
    }

    let host_w = to_wide_null(&url.host);
    let connect_raw = unsafe { WinHttpConnect(session.0, PCWSTR(host_w.as_ptr()), url.port, 0) };
    if connect_raw.is_null() {
        return Err(format!("WinHttpConnect failed for {}", url.host));
    }
    let connect = WinHttpHandle(connect_raw);

    let verb_w = to_wide_null("GET");
    let path_w = to_wide_null(&url.path_and_query);
    let flags = if url.is_https {
        WINHTTP_FLAG_SECURE
    } else {
        WINHTTP_OPEN_REQUEST_FLAGS(0)
    };

    let req_raw = unsafe {
        WinHttpOpenRequest(
            connect.0,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        )
    };
    if req_raw.is_null() {
        return Err("WinHttpOpenRequest failed".to_owned());
    }
    let request = WinHttpHandle(req_raw);

    // Explicitly block HTTPS -> HTTP redirect downgrades.
    let redir_policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP.to_ne_bytes();
    let _ = unsafe {
        WinHttpSetOption(
            Some(request.0.cast_const()),
            WINHTTP_OPTION_REDIRECT_POLICY,
            Some(&redir_policy),
        )
    };

    if accept_json {
        let accept_hdr = "Accept: application/vnd.github+json, application/json\r\n";
        let accept_w: Vec<u16> = accept_hdr.encode_utf16().collect();
        let _ = unsafe { WinHttpAddRequestHeaders(request.0, &accept_w, WINHTTP_ADDREQ_FLAG_ADD) };
    }

    unsafe { WinHttpSendRequest(request.0, None, None, 0, 0, 0) }
        .map_err(|e| format!("unable to reach {}: {e}", url.host))?;
    unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) }
        .map_err(|e| format!("no response from {}: {e}", url.host))?;

    winhttp_assert_ok_status(request.0)?;

    Ok((session, connect, request))
}

#[cfg(windows)]
fn winhttp_assert_ok_status(request: *mut std::ffi::c_void) -> Result<(), String> {
    use windows::Win32::Networking::WinHttp::{
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpQueryHeaders,
    };
    use windows::core::PCWSTR;

    let mut status_code = 0u32;
    let mut status_len = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
    unsafe {
        WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&raw mut status_code).cast()),
            &raw mut status_len,
            std::ptr::null_mut(),
        )
    }
    .map_err(|e| format!("failed reading HTTP status: {e}"))?;

    if status_code != 200 {
        return Err(format!("update server returned HTTP {status_code}"));
    }
    Ok(())
}

#[cfg(windows)]
fn winhttp_get(
    url: &ParsedHttpUrl,
    current_version: &str,
    accept_json: bool,
) -> Result<String, String> {
    use windows::Win32::Networking::WinHttp::{WinHttpQueryDataAvailable, WinHttpReadData};

    let (_session, _connect, request) =
        winhttp_open_request(url, current_version, accept_json, (3_000, 3_000, 3_000, 5_000))?;

    let mut body = Vec::new();
    loop {
        let mut avail = 0u32;
        unsafe { WinHttpQueryDataAvailable(request.0, &raw mut avail) }
            .map_err(|e| format!("WinHttpQueryDataAvailable failed: {e}"))?;
        if avail == 0 {
            break;
        }
        let to_read = usize::try_from(avail).unwrap_or(0);
        if body.len().saturating_add(to_read) > MAX_RESPONSE_BYTES {
            return Err("update feed response exceeded 256 KB safety limit".to_owned());
        }
        let mut chunk = vec![0u8; to_read];
        let mut read = 0u32;
        unsafe { WinHttpReadData(request.0, chunk.as_mut_ptr().cast(), avail, &raw mut read) }
            .map_err(|e| format!("WinHttpReadData failed: {e}"))?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read as usize]);
    }

    String::from_utf8(body).map_err(|e| format!("update response was not valid UTF-8: {e}"))
}

#[cfg(windows)]
struct CngSha256 {
    handle: windows::Win32::Security::Cryptography::BCRYPT_HASH_HANDLE,
}

#[cfg(windows)]
impl CngSha256 {
    fn new() -> Result<Self, String> {
        use windows::Win32::Security::Cryptography::{
            BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCryptCreateHash,
        };

        let mut handle = BCRYPT_HASH_HANDLE::default();
        let st = unsafe { BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &raw mut handle, None, None, 0) };
        if st.is_err() {
            return Err(format!("BCryptCreateHash failed (NTSTATUS 0x{:08x})", st.0));
        }
        Ok(Self { handle })
    }

    fn update(&mut self, data: &[u8]) -> Result<(), String> {
        use windows::Win32::Security::Cryptography::BCryptHashData;

        if data.is_empty() {
            return Ok(());
        }
        let st = unsafe { BCryptHashData(self.handle, data, 0) };
        if st.is_err() {
            return Err(format!("BCryptHashData failed (NTSTATUS 0x{:08x})", st.0));
        }
        Ok(())
    }

    fn finish_hex(self) -> Result<String, String> {
        use std::fmt::Write as _;
        use windows::Win32::Security::Cryptography::BCryptFinishHash;

        let mut digest = [0u8; 32];
        let st = unsafe { BCryptFinishHash(self.handle, &mut digest, 0) };
        if st.is_err() {
            return Err(format!("BCryptFinishHash failed (NTSTATUS 0x{:08x})", st.0));
        }
        let mut hex = String::with_capacity(64);
        for b in digest {
            let _ = write!(hex, "{b:02x}");
        }
        Ok(hex)
    }
}

#[cfg(windows)]
impl Drop for CngSha256 {
    fn drop(&mut self) {
        if !self.handle.is_invalid() && !self.handle.0.is_null() {
            unsafe {
                let _ = windows::Win32::Security::Cryptography::BCryptDestroyHash(self.handle);
            }
        }
    }
}

#[cfg(windows)]
fn winhttp_download_and_sha256(
    url: &ParsedHttpUrl,
    current_version: &str,
    dest_path: &Path,
) -> Result<String, String> {
    use windows::Win32::Networking::WinHttp::{WinHttpQueryDataAvailable, WinHttpReadData};

    let (_session, _connect, request) =
        winhttp_open_request(url, current_version, false, (5_000, 10_000, 10_000, 30_000))?;

    let mut file = File::create(dest_path)
        .map_err(|e| format!("failed to create {}: {e}", dest_path.display()))?;
    let mut hasher = CngSha256::new()?;
    let mut total_bytes = 0u64;
    let mut buf = vec![0u8; 64 * 1024];

    loop {
        let mut avail = 0u32;
        unsafe { WinHttpQueryDataAvailable(request.0, &raw mut avail) }
            .map_err(|e| format!("WinHttpQueryDataAvailable failed: {e}"))?;
        if avail == 0 {
            break;
        }
        let chunk_len = usize::try_from(avail).unwrap_or(0).min(buf.len());
        let to_read_u32 = u32::try_from(chunk_len).unwrap_or(0);
        let mut read = 0u32;
        unsafe { WinHttpReadData(request.0, buf.as_mut_ptr().cast(), to_read_u32, &raw mut read) }
            .map_err(|e| format!("WinHttpReadData failed: {e}"))?;
        if read == 0 {
            break;
        }

        let slice = &buf[..read as usize];
        total_bytes = total_bytes.saturating_add(u64::from(read));
        if total_bytes > MAX_MSI_BYTES {
            return Err("installer download exceeded 64 MB safety limit".to_owned());
        }
        file.write_all(slice)
            .map_err(|e| format!("failed writing {}: {e}", dest_path.display()))?;
        hasher.update(slice)?;
    }

    if total_bytes == 0 {
        return Err("downloaded installer was empty (0 bytes)".to_owned());
    }
    file.flush()
        .map_err(|e| format!("failed flushing {}: {e}", dest_path.display()))?;
    drop(file);

    hasher.finish_hex()
}

#[cfg(not(windows))]
fn winhttp_get(
    _url: &ParsedHttpUrl,
    _current_version: &str,
    _accept_json: bool,
) -> Result<String, String> {
    Err("WinHTTP update checks are Windows-only".to_owned())
}

#[cfg(not(windows))]
fn winhttp_download_and_sha256(
    _url: &ParsedHttpUrl,
    _current_version: &str,
    _dest_path: &Path,
) -> Result<String, String> {
    Err("WinHTTP verified installer downloads are Windows-only".to_owned())
}

#[cfg(all(test, windows))]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{CngSha256, UpdateRelaunchOptions, build_msi_update_helper_script};

    #[test]
    fn cng_sha256_matches_nist_vector() {
        let mut h = CngSha256::new().expect("CNG SHA-256 init");
        h.update(b"abc").expect("hash update");
        let hex = h.finish_hex().expect("hash finish");
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn msi_update_helper_script_escapes_paths_and_honors_relaunch_flags() {
        let script = build_msi_update_helper_script(
            4242,
            Path::new(r"C:\Windows\System32\msiexec.exe"),
            Path::new(r"C:\Users\O'Brien\AppData\Local\RdpCraft\updates\RdpCraft-0.1.8-x64.msi"),
            Path::new(r"C:\Users\O'Brien\AppData\Local\RdpCraft\logs\msi-upgrade.log"),
            Path::new(r"C:\Users\O'Brien\AppData\Local\RdpCraft\update-cache.json"),
            Path::new(r"C:\Program Files\RdpCraft\rdpcraft.exe"),
            &UpdateRelaunchOptions {
                relaunch_editor: true,
                reopen_file: Some(PathBuf::from(r"C:\Users\O'Brien\Desktop\prod 01.rdp")),
            },
            true,
        );
        assert!(script.contains("Wait-Process -Id 4242"));
        assert!(script.contains("O''Brien"));
        assert!(script.contains("$relaunchEditor = $true"));
        assert!(script.contains("$restartTray = $true"));
        assert!(script.contains("Remove-Item -LiteralPath $cachePath"));

        let cli_script = build_msi_update_helper_script(
            100,
            Path::new(r"C:\Windows\System32\msiexec.exe"),
            Path::new(r"C:\Temp\RdpCraft.msi"),
            Path::new(r"C:\Temp\msi.log"),
            Path::new(r"C:\Temp\cache.json"),
            Path::new(r"C:\Program Files\RdpCraft\rdpcraft.exe"),
            &UpdateRelaunchOptions::default(),
            false,
        );
        assert!(cli_script.contains("$relaunchEditor = $false"));
        assert!(cli_script.contains("$restartTray = $false"));
        assert!(cli_script.contains("$reopenFile = ''"));
    }
}

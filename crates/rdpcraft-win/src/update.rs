//! Privacy-respecting update check via native Windows `WinHttp` (zero extra HTTP crates).
//!
//! - Uses native OS proxy configuration (`WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY`) and Windows
//!   Trusted Root Certificate Store (so internal corporate ADCS `UpdateFeedUrl` endpoints work
//!   out of the box).
//! - Sends zero telemetry, machine IDs, or `.rdp` metadata (only `User-Agent: RdpCraft/<ver>`).
//! - Caches results for 24 hours in `%LOCALAPPDATA%\RdpCraft\update-cache.json`.
//! - Never runs automatically during headless CLI, `launch`, `sync`, or `tray`.

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use rdpcraft_core::policy::EffectivePolicy;
use rdpcraft_core::update::{
    ParsedHttpUrl, UPDATE_CACHE_TTL_SECS, UpdateCheckCache, UpdateCheckResult,
    parse_update_feed_json, resolve_feed_url, validate_http_url, validate_release_url,
};

use crate::paths::update_cache_path;

const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Check whether a newer version of `RdpCraft` is available, honoring GPO `DisableUpdateCheck`,
/// custom `UpdateFeedUrl`, and the 24-hour local cache.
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
        return cached.into_result(is_custom_feed);
    }

    let body = match winhttp_get(&parsed_feed, current_version) {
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
        Ok((result, cache)) => {
            let _ = save_cache(&cache);
            result
        }
        Err(err) => UpdateCheckResult::error(current_version, &feed_url, is_custom_feed, now_s, err),
    }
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
fn winhttp_get(url: &ParsedHttpUrl, current_version: &str) -> Result<String, String> {
    use std::ffi::c_void;

    use windows::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_FLAG_SECURE,
        WINHTTP_OPEN_REQUEST_FLAGS, WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect,
        WinHttpOpen, WinHttpOpenRequest, WinHttpReceiveResponse, WinHttpSendRequest,
        WinHttpSetTimeouts,
    };
    use windows::core::PCWSTR;

    use crate::gpo::to_wide_null;

    struct WinHttpHandle(*mut c_void);

    impl Drop for WinHttpHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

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

    // Keep timeouts short so offline / air-gapped laptops fail fast without hanging UI or CLI.
    unsafe {
        let _ = WinHttpSetTimeouts(session.0, 3_000, 3_000, 3_000, 5_000);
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

    let accept_hdr = "Accept: application/vnd.github+json, application/json\r\n";
    let accept_w: Vec<u16> = accept_hdr.encode_utf16().collect();
    let _ = unsafe { WinHttpAddRequestHeaders(request.0, &accept_w, WINHTTP_ADDREQ_FLAG_ADD) };

    unsafe { WinHttpSendRequest(request.0, None, None, 0, 0, 0) }
        .map_err(|e| format!("unable to reach update feed: {e}"))?;
    unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) }
        .map_err(|e| format!("no response from update feed: {e}"))?;

    winhttp_read_utf8_body(request.0)
}

#[cfg(windows)]
fn winhttp_read_utf8_body(request: *mut std::ffi::c_void) -> Result<String, String> {
    use windows::Win32::Networking::WinHttp::{
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpQueryDataAvailable,
        WinHttpQueryHeaders, WinHttpReadData,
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
        return Err(format!("update feed returned HTTP {status_code}"));
    }

    let mut body = Vec::new();
    loop {
        let mut avail = 0u32;
        unsafe { WinHttpQueryDataAvailable(request, &raw mut avail) }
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
        unsafe { WinHttpReadData(request, chunk.as_mut_ptr().cast(), avail, &raw mut read) }
            .map_err(|e| format!("WinHttpReadData failed: {e}"))?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read as usize]);
    }

    String::from_utf8(body).map_err(|e| format!("update feed was not valid UTF-8: {e}"))
}

#[cfg(not(windows))]
fn winhttp_get(_url: &ParsedHttpUrl, _current_version: &str) -> Result<String, String> {
    Err("WinHTTP update checks are Windows-only".to_owned())
}

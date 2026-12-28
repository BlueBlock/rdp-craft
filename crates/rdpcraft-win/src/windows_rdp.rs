//! Live `mstsc.exe` session discovery, `RAIL_WINDOW` exclusion, single-monitor window snap-back,
//! and 1-click multi-monitor seamless re-anchor.

use std::path::{Path, PathBuf};

use rdpcraft_core::display::{DisplayInfo, Rect, WindowMode, resolve_binding};
use rdpcraft_core::policy::BindingsStore;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditLevel, emit_audit_event};
use crate::displays::enumerate_displays;
use crate::gpo::{load_bindings_store, load_effective_policy};
use crate::launcher::launch_rdp_file;

/// Win32 window class used by full-desktop `mstsc.exe` sessions.
pub const TSC_SHELL_CLASS: &str = "TscShellContainerClass";
/// Win32 window class used by seamless `RemoteApp` windows (explicitly excluded from snap-back).
pub const RAIL_WINDOW_CLASS: &str = "RAIL_WINDOW";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowShowState {
    Normal,
    Minimized,
    Maximized,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRdpSession {
    pub hwnd: isize,
    pub pid: u32,
    pub title: String,
    pub bounds: Rect,
    pub show_state: WindowShowState,
    pub current_mstsc_ids: Vec<u32>,
    pub matched_rdp_path: Option<String>,
    pub target_mstsc_ids: Vec<u32>,
    pub is_multi_monitor_target: bool,
    pub is_drifted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReanchorAction {
    pub hwnd: isize,
    pub title: String,
    pub rdp_path: Option<String>,
    pub action: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReanchorReport {
    pub inspected_sessions: usize,
    pub moved_single_monitor: usize,
    pub reanchored_multi_monitor: usize,
    pub skipped: usize,
    pub dry_run: bool,
    pub actions: Vec<ReanchorAction>,
}

/// Inspect all active full-desktop `mstsc.exe` (`TscShellContainerClass`) windows and correlate
/// them against saved `bindings.toml` rules. Explicitly ignores seamless `RAIL_WINDOW` apps.
pub fn inspect_active_rdp_sessions() -> Result<Vec<ActiveRdpSession>, String> {
    let live = enumerate_displays().map_err(|e| e.to_string())?;
    let store = load_bindings_store().unwrap_or_default();
    let raw = enum_tsc_windows();

    let mut sessions = Vec::with_capacity(raw.len());
    for w in raw {
        let current_ids = overlapping_mstsc_ids(&w.bounds, &live);
        let matched = match_window_to_binding(&w.title, &store);

        let (matched_path, target_ids, is_multi_target, is_drifted) =
            if let Some((path, binding)) = matched {
                let plan = resolve_binding(binding, &live);
                let is_multi =
                    binding.window_mode == WindowMode::Fullscreen && plan.mstsc_ids.len() > 1;
                let drifted = if plan.mstsc_ids.is_empty()
                    || w.show_state == WindowShowState::Minimized
                {
                    false
                } else if is_multi {
                    let mut cur_sorted = current_ids.clone();
                    let mut tgt_sorted = plan.mstsc_ids.clone();
                    cur_sorted.sort_unstable();
                    tgt_sorted.sort_unstable();
                    cur_sorted != tgt_sorted
                } else {
                    let center_id = center_display_id(&w.bounds, &live);
                    center_id != plan.mstsc_ids.first().copied()
                };
                (Some(path), plan.mstsc_ids, is_multi, drifted)
            } else {
                (None, Vec::new(), current_ids.len() > 1, false)
            };

        sessions.push(ActiveRdpSession {
            hwnd: w.hwnd,
            pid: w.pid,
            title: w.title,
            bounds: w.bounds,
            show_state: w.show_state,
            current_mstsc_ids: current_ids,
            matched_rdp_path: matched_path,
            target_mstsc_ids: target_ids,
            is_multi_monitor_target: is_multi_target,
            is_drifted,
        });
    }

    Ok(sessions)
}

/// Snap drifted single-monitor/windowed `TscShellContainerClass` windows back to their pinned
/// physical displays, and optionally re-launch drifted multi-monitor sessions for seamless takeover.
pub fn reanchor_sessions(
    include_multi_monitor_reconnect: bool,
    dry_run: bool,
) -> Result<ReanchorReport, String> {
    let policy = load_effective_policy().effective;
    let live = enumerate_displays().map_err(|e| e.to_string())?;
    let sessions = inspect_active_rdp_sessions()?;

    let mut report = ReanchorReport {
        inspected_sessions: sessions.len(),
        moved_single_monitor: 0,
        reanchored_multi_monitor: 0,
        skipped: 0,
        dry_run,
        actions: Vec::new(),
    };

    for s in sessions {
        if !s.is_drifted {
            continue;
        }
        if s.is_multi_monitor_target {
            reanchor_multi_session(&s, &policy, include_multi_monitor_reconnect, dry_run, &mut report);
        } else {
            snap_single_session(&s, &live, &policy, dry_run, &mut report);
        }
    }

    Ok(report)
}

fn reanchor_multi_session(
    s: &ActiveRdpSession,
    policy: &rdpcraft_core::policy::EffectivePolicy,
    include_multi_monitor_reconnect: bool,
    dry_run: bool,
    report: &mut ReanchorReport,
) {
    if !include_multi_monitor_reconnect {
        report.skipped += 1;
        report.actions.push(ReanchorAction {
            hwnd: s.hwnd,
            title: s.title.clone(),
            rdp_path: s.matched_rdp_path.clone(),
            action: "skipped_multi_monitor".to_owned(),
            detail: "Multi-monitor fullscreen mstsc requires seamless reconnect (`--multi-monitor` or tray Re-anchor)".to_owned(),
        });
        return;
    }

    let Some(rdp_path) = &s.matched_rdp_path else {
        return;
    };

    if dry_run {
        report.reanchored_multi_monitor += 1;
        report.actions.push(ReanchorAction {
            hwnd: s.hwnd,
            title: s.title.clone(),
            rdp_path: Some(rdp_path.clone()),
            action: "would_reanchor_reconnect".to_owned(),
            detail: format!(
                "Would re-launch mstsc.exe with resolved monitors {:?}",
                s.target_mstsc_ids
            ),
        });
        return;
    }

    match launch_rdp_file(Path::new(rdp_path)) {
        Ok(res) => {
            report.reanchored_multi_monitor += 1;
            emit_audit_event(
                policy,
                AuditLevel::Info,
                2002,
                "session_reanchored",
                &format!("Re-anchored multi-monitor RDP session ({})", res.message),
            );
            report.actions.push(ReanchorAction {
                hwnd: s.hwnd,
                title: s.title.clone(),
                rdp_path: Some(rdp_path.clone()),
                action: "reanchored_reconnect".to_owned(),
                detail: res.message,
            });
        }
        Err(err) => {
            report.skipped += 1;
            report.actions.push(ReanchorAction {
                hwnd: s.hwnd,
                title: s.title.clone(),
                rdp_path: Some(rdp_path.clone()),
                action: "error".to_owned(),
                detail: err,
            });
        }
    }
}

fn snap_single_session(
    s: &ActiveRdpSession,
    live: &[DisplayInfo],
    policy: &rdpcraft_core::policy::EffectivePolicy,
    dry_run: bool,
    report: &mut ReanchorReport,
) {
    if policy.disable_live_window_move.value {
        report.skipped += 1;
        report.actions.push(ReanchorAction {
            hwnd: s.hwnd,
            title: s.title.clone(),
            rdp_path: s.matched_rdp_path.clone(),
            action: "blocked_by_policy".to_owned(),
            detail: "Blocked by Group Policy (DisableLiveWindowMove=1)".to_owned(),
        });
        return;
    }

    let Some(target_id) = s.target_mstsc_ids.first().copied() else {
        return;
    };
    let Some(target_display) = live.iter().find(|d| d.mstsc_id == target_id) else {
        return;
    };

    if dry_run {
        report.moved_single_monitor += 1;
        report.actions.push(ReanchorAction {
            hwnd: s.hwnd,
            title: s.title.clone(),
            rdp_path: s.matched_rdp_path.clone(),
            action: "would_snap_window".to_owned(),
            detail: format!(
                "Would move window from {:?} to mstsc_id={} ({})",
                s.current_mstsc_ids, target_display.mstsc_id, target_display.friendly_name
            ),
        });
        return;
    }

    if move_window_to_display(
        s.hwnd,
        target_display,
        s.show_state == WindowShowState::Maximized,
    ) {
        report.moved_single_monitor += 1;
        emit_audit_event(
            policy,
            AuditLevel::Info,
            2001,
            "window_snapped_back",
            &format!(
                "Snapped drifted mstsc window back to mstsc_id={} ({}x{})",
                target_display.mstsc_id,
                target_display.bounds.width(),
                target_display.bounds.height()
            ),
        );
        report.actions.push(ReanchorAction {
            hwnd: s.hwnd,
            title: s.title.clone(),
            rdp_path: s.matched_rdp_path.clone(),
            action: "snapped_window".to_owned(),
            detail: format!(
                "Moved window back to mstsc_id={} ({})",
                target_display.mstsc_id, target_display.friendly_name
            ),
        });
    } else {
        report.skipped += 1;
        report.actions.push(ReanchorAction {
            hwnd: s.hwnd,
            title: s.title.clone(),
            rdp_path: s.matched_rdp_path.clone(),
            action: "move_failed".to_owned(),
            detail: "Win32 SetWindowPos failed (window may be elevated or closed)".to_owned(),
        });
    }
}

fn match_window_to_binding<'a>(
    title: &str,
    store: &'a BindingsStore,
) -> Option<(String, &'a rdpcraft_core::display::MonitorBinding)> {
    // mstsc.exe titles follow "<file_stem> - <host> - Remote Desktop Connection" or "<host> - Remote Desktop Connection"
    let prefix = title
        .rsplit_once(" - Remote Desktop Connection")
        .map_or(title, |(left, _)| left)
        .trim()
        .to_ascii_lowercase();
    if prefix.is_empty() {
        return None;
    }

    for (path_key, binding) in &store.bindings {
        let stem = PathBuf::from(path_key)
            .file_stem()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if !stem.is_empty() && (prefix == stem || prefix.starts_with(&format!("{stem} - "))) {
            return Some((path_key.clone(), binding));
        }
        if let Some(host) = &binding.host_hint {
            let h = host.trim().to_ascii_lowercase();
            let host_only = h.split(':').next().unwrap_or(&h);
            if !host_only.is_empty()
                && (prefix == h
                    || prefix == host_only
                    || prefix.ends_with(&format!(" - {h}"))
                    || prefix.ends_with(&format!(" - {host_only}")))
            {
                return Some((path_key.clone(), binding));
            }
        }
    }
    None
}

fn overlapping_mstsc_ids(rect: &Rect, live: &[DisplayInfo]) -> Vec<u32> {
    live.iter()
        .filter(|d| rect.intersects(&d.bounds))
        .map(|d| d.mstsc_id)
        .collect()
}

fn center_display_id(rect: &Rect, live: &[DisplayInfo]) -> Option<u32> {
    let cx = rect.left + rect.width() / 2;
    let cy = rect.top + rect.height() / 2;
    live.iter()
        .find(|d| {
            cx >= d.bounds.left
                && cx < d.bounds.right
                && cy >= d.bounds.top
                && cy < d.bounds.bottom
        })
        .map(|d| d.mstsc_id)
}

#[derive(Debug)]
struct RawTscWindow {
    hwnd: isize,
    pid: u32,
    title: String,
    bounds: Rect,
    show_state: WindowShowState,
}

#[cfg(windows)]
fn enum_tsc_windows() -> Vec<RawTscWindow> {
    use std::mem::size_of;

    use windows::Win32::Foundation::{CloseHandle, HWND, LPARAM, RECT};
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetClassNameW, GetWindowPlacement, GetWindowRect, GetWindowTextW,
        GetWindowThreadProcessId, IsWindowVisible, SW_SHOWMAXIMIZED, SW_SHOWMINIMIZED,
        WINDOWPLACEMENT,
    };
    use windows::core::{BOOL, PWSTR};

    unsafe extern "system" fn proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
            return BOOL(1);
        }

        let mut class_buf = [0u16; 128];
        let clen = usize::try_from(unsafe { GetClassNameW(hwnd, &mut class_buf) }).unwrap_or(0);
        if clen == 0 {
            return BOOL(1);
        }
        let class_name = String::from_utf16_lossy(&class_buf[..clen]);
        // Strict allowlist: ONLY full-desktop TscShellContainerClass; never touch RAIL_WINDOW.
        if class_name != TSC_SHELL_CLASS || class_name == RAIL_WINDOW_CLASS {
            return BOOL(1);
        }

        let mut pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&raw mut pid));
        }
        if pid == 0 || !is_mstsc_process(pid) {
            return BOOL(1);
        }

        let mut title_buf = [0u16; 512];
        let tlen = usize::try_from(unsafe { GetWindowTextW(hwnd, &mut title_buf) }).unwrap_or(0);
        let title = String::from_utf16_lossy(&title_buf[..tlen]);

        let mut rect = RECT::default();
        if unsafe { GetWindowRect(hwnd, &raw mut rect) }.is_err() {
            return BOOL(1);
        }

        let mut wp = WINDOWPLACEMENT {
            length: u32::try_from(size_of::<WINDOWPLACEMENT>()).unwrap_or(0),
            ..Default::default()
        };
        let _ = unsafe { GetWindowPlacement(hwnd, &raw mut wp) };
        let show_state = if wp.showCmd == u32::try_from(SW_SHOWMINIMIZED.0).unwrap_or(2) {
            WindowShowState::Minimized
        } else if wp.showCmd == u32::try_from(SW_SHOWMAXIMIZED.0).unwrap_or(3) {
            WindowShowState::Maximized
        } else {
            WindowShowState::Normal
        };

        let list = unsafe { &mut *(lparam.0 as *mut Vec<RawTscWindow>) };
        list.push(RawTscWindow {
            hwnd: hwnd.0 as isize,
            pid,
            title,
            bounds: Rect::new(rect.left, rect.top, rect.right, rect.bottom),
            show_state,
        });
        BOOL(1)
    }

    fn is_mstsc_process(pid: u32) -> bool {
        let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
        else {
            return false;
        };
        let mut buf = [0u16; 512];
        let mut len = u32::try_from(buf.len()).unwrap_or(512);
        let ok = unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &raw mut len,
            )
        };
        unsafe {
            let _ = CloseHandle(handle);
        }
        if ok.is_err() {
            return false;
        }
        let exe = String::from_utf16_lossy(&buf[..len as usize]);
        Path::new(&exe)
            .file_name()
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("mstsc.exe"))
    }

    let mut out = Vec::<RawTscWindow>::new();
    unsafe {
        let _ = EnumWindows(Some(proc), LPARAM((&raw mut out) as isize));
    }
    out
}

#[cfg(not(windows))]
fn enum_tsc_windows() -> Vec<RawTscWindow> {
    Vec::new()
}

#[cfg(windows)]
fn move_window_to_display(hwnd_raw: isize, target: &DisplayInfo, was_maximized: bool) -> bool {
    use std::ffi::c_void;

    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
        SW_RESTORE, SW_SHOWMAXIMIZED, SWP_NOACTIVATE, SWP_NOZORDER, SetWindowPos, ShowWindow,
    };

    let hwnd = HWND(hwnd_raw as *mut c_void);
    let w = target.work_area;
    if was_maximized {
        unsafe {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
    }
    let ok = unsafe {
        SetWindowPos(
            hwnd,
            None,
            w.left,
            w.top,
            w.width().max(400),
            w.height().max(300),
            SWP_NOZORDER | SWP_NOACTIVATE,
        )
    }
    .is_ok();
    if ok && was_maximized {
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOWMAXIMIZED);
        }
    }
    ok
}

#[cfg(not(windows))]
fn move_window_to_display(_hwnd_raw: isize, _target: &DisplayInfo, _was_maximized: bool) -> bool {
    false
}

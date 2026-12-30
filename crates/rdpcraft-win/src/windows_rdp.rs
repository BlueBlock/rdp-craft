//! Live `mstsc.exe` session discovery, `RAIL_WINDOW` exclusion, fullscreen-aware live window
//! moving across monitors, single-monitor snap-back, and multi-monitor seamless re-anchor.

use std::fs;
use std::path::{Path, PathBuf};

use rdpcraft_core::display::{
    DisplayInfo, MoveTarget, Rect, WindowMode, WinPosStr, is_rect_covering_display,
    resolve_binding, select_target_display, significant_overlapping_mstsc_ids,
};
use rdpcraft_core::policy::{BindingsStore, EffectivePolicy};
use rdpcraft_core::rdp::{RdpDocument, RdpValueType};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditLevel, emit_audit_event};
use crate::displays::enumerate_displays;
use crate::gpo::{load_bindings_store, load_effective_policy};
use crate::launcher::{apply_enforced_policy_keys, launch_rdp_file, run_rdpsign};
use crate::paths::system32_exe;

/// Win32 window class used by full-desktop `mstsc.exe` sessions.
pub const TSC_SHELL_CLASS: &str = "TscShellContainerClass";
/// Win32 window class used by seamless `RemoteApp` windows (explicitly excluded from moves/snap-back).
pub const RAIL_WINDOW_CLASS: &str = "RAIL_WINDOW";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowShowState {
    Normal,
    Minimized,
    Maximized,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRdpSession {
    pub hwnd: isize,
    pub pid: u32,
    pub title: String,
    pub bounds: Rect,
    pub show_state: WindowShowState,
    pub is_fullscreen: bool,
    pub is_foreground: bool,
    pub is_multi_monitor_span: bool,
    /// True when the session runs in `mstsc.exe` `use multimon:i:1` mode (even on a single
    /// `selectedmonitors` display), which locks window movement in-place and uses seamless reconnect.
    pub is_multimon_mode: bool,
    /// True when the `mstsc.exe` process is running elevated (Administrator).
    pub is_elevated: bool,
    pub current_mstsc_ids: Vec<u32>,
    /// `.rdp` file path extracted from the live `mstsc.exe` command line (when launched from a file).
    pub launched_rdp_path: Option<String>,
    pub matched_rdp_path: Option<String>,
    pub target_mstsc_ids: Vec<u32>,
    pub is_multi_monitor_target: bool,
    pub is_drifted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSelector {
    pub hwnd: Option<isize>,
    pub title_match: Option<String>,
    pub active_only: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveSessionOptions {
    /// Allow launching a temporary single-monitor `.rdp` copy to seamlessly take over a
    /// multi-monitor spanned fullscreen session (honors `RequireSignedRdp` GPO).
    pub allow_reconnect: bool,
    /// Preview the target session and display without modifying any window.
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveSessionResult {
    pub hwnd: isize,
    pub title: String,
    pub rdp_path: Option<String>,
    pub was_fullscreen: bool,
    pub is_fullscreen_after: bool,
    pub from_mstsc_ids: Vec<u32>,
    pub to_mstsc_id: u32,
    pub to_display_name: String,
    pub action: String,
    pub detail: String,
    pub dry_run: bool,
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
        let current_ids = significant_overlapping_mstsc_ids(&w.bounds, &live);
        let is_fullscreen = detect_fullscreen_state(w.show_state, w.has_caption, &w.bounds, &live);
        let is_multi_span = is_fullscreen && current_ids.len() > 1;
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
                (None, Vec::new(), is_multi_span, false)
            };

        let launched_rdp_path = query_process_rdp_path(w.pid);
        let is_elevated = is_process_elevated(w.pid).unwrap_or(false);
        let rdp_file_multimon = launched_rdp_path
            .as_deref()
            .is_some_and(rdp_file_uses_multimon);
        let is_multimon_mode = is_multi_span || (is_fullscreen && rdp_file_multimon);

        sessions.push(ActiveRdpSession {
            hwnd: w.hwnd,
            pid: w.pid,
            title: w.title,
            bounds: w.bounds,
            show_state: w.show_state,
            is_fullscreen,
            is_foreground: w.is_foreground,
            is_multi_monitor_span: is_multi_span,
            is_multimon_mode,
            is_elevated,
            current_mstsc_ids: current_ids,
            launched_rdp_path,
            matched_rdp_path: matched_path,
            target_mstsc_ids: target_ids,
            is_multi_monitor_target: is_multi_target,
            is_drifted,
        });
    }

    Ok(sessions)
}

/// Dynamically move a live `mstsc.exe` session (single-monitor fullscreen, maximized, or windowed)
/// to another physical monitor without disconnecting.
pub fn move_active_session(
    selector: &SessionSelector,
    target: MoveTarget,
    options: MoveSessionOptions,
) -> Result<MoveSessionResult, String> {
    let policy = load_effective_policy().effective;
    if policy.disable_live_window_move.value {
        return Err("Blocked by Group Policy (DisableLiveWindowMove=1).".to_owned());
    }

    let live = enumerate_displays().map_err(|e| e.to_string())?;
    let sessions = inspect_active_rdp_sessions()?;
    let session = select_session(&sessions, selector)?;

    let current_primary_id = center_display_id(&session.bounds, &live)
        .or_else(|| session.current_mstsc_ids.first().copied());
    let target_display = select_target_display(&live, current_primary_id, target)?;

    // Short-circuit if this single-monitor session is already squarely on the requested monitor.
    if !session.is_multi_monitor_span
        && session.show_state != WindowShowState::Minimized
        && session.current_mstsc_ids.len() == 1
        && session.current_mstsc_ids[0] == target_display.mstsc_id
    {
        return Ok(MoveSessionResult {
            hwnd: session.hwnd,
            title: session.title.clone(),
            rdp_path: session.matched_rdp_path.clone(),
            was_fullscreen: session.is_fullscreen,
            is_fullscreen_after: session.is_fullscreen,
            from_mstsc_ids: session.current_mstsc_ids.clone(),
            to_mstsc_id: target_display.mstsc_id,
            to_display_name: target_display.friendly_name.clone(),
            action: "already_on_target".to_owned(),
            detail: format!(
                "Session is already on mstsc_id={} ({}).",
                target_display.mstsc_id, target_display.friendly_name
            ),
            dry_run: options.dry_run,
        });
    }

    if session.is_multimon_mode {
        return reconnect_session_to_display(session, target_display, &policy, options);
    }

    if session.is_elevated && !is_current_process_elevated() {
        return Err(
            "Cannot move this mstsc.exe window in-place because it is running elevated (as Administrator) while RdpCraft is not."
                .to_owned(),
        );
    }

    if options.dry_run {
        let mode_label = if session.is_fullscreen {
            "fullscreen"
        } else if session.show_state == WindowShowState::Maximized {
            "maximized"
        } else {
            "windowed"
        };
        return Ok(MoveSessionResult {
            hwnd: session.hwnd,
            title: session.title.clone(),
            rdp_path: session
                .launched_rdp_path
                .clone()
                .or_else(|| session.matched_rdp_path.clone()),
            was_fullscreen: session.is_fullscreen,
            is_fullscreen_after: session.is_fullscreen,
            from_mstsc_ids: session.current_mstsc_ids.clone(),
            to_mstsc_id: target_display.mstsc_id,
            to_display_name: target_display.friendly_name.clone(),
            action: "would_move".to_owned(),
            detail: format!(
                "Would move {mode_label} session from {:?} to mstsc_id={} ({} {}x{}).",
                session.current_mstsc_ids,
                target_display.mstsc_id,
                target_display.friendly_name,
                target_display.bounds.width(),
                target_display.bounds.height()
            ),
            dry_run: true,
        });
    }

    let outcome = move_window_to_display_detailed(
        session.hwnd,
        target_display,
        session.is_fullscreen,
        session.show_state,
    );
    if matches!(outcome, MoveWindowOutcome::Failed(_))
        && options.allow_reconnect
        && (session.launched_rdp_path.is_some() || session.matched_rdp_path.is_some())
    {
        return reconnect_session_to_display(session, target_display, &policy, options);
    }
    finish_single_session_move(session, target_display, &policy, outcome)
}

fn finish_single_session_move(
    session: &ActiveRdpSession,
    target_display: &DisplayInfo,
    policy: &EffectivePolicy,
    outcome: MoveWindowOutcome,
) -> Result<MoveSessionResult, String> {
    let build = |was_fs: bool, is_fs_after: bool, action: &str, detail: String| MoveSessionResult {
        hwnd: session.hwnd,
        title: session.title.clone(),
        rdp_path: session.matched_rdp_path.clone(),
        was_fullscreen: was_fs,
        is_fullscreen_after: is_fs_after,
        from_mstsc_ids: session.current_mstsc_ids.clone(),
        to_mstsc_id: target_display.mstsc_id,
        to_display_name: target_display.friendly_name.clone(),
        action: action.to_owned(),
        detail,
        dry_run: false,
    };

    match outcome {
        MoveWindowOutcome::MovedFullscreen { via_toggle } => {
            emit_move_audit(policy, target_display, true, "moved_fullscreen");
            let detail = if via_toggle {
                format!(
                    "Moved fullscreen session to mstsc_id={} ({} {}x{}) and re-engaged fullscreen (Dynamic Resolution).",
                    target_display.mstsc_id,
                    target_display.friendly_name,
                    target_display.bounds.width(),
                    target_display.bounds.height()
                )
            } else {
                format!(
                    "Moved fullscreen session cleanly to mstsc_id={} ({} {}x{}).",
                    target_display.mstsc_id,
                    target_display.friendly_name,
                    target_display.bounds.width(),
                    target_display.bounds.height()
                )
            };
            Ok(build(true, true, "moved_fullscreen", detail))
        }
        MoveWindowOutcome::MovedDirectBorderless => {
            emit_move_audit(policy, target_display, true, "moved_direct_borderless");
            Ok(build(
                true,
                true,
                "moved_fullscreen",
                format!(
                    "Moved borderless fullscreen window to mstsc_id={} ({} {}x{}).",
                    target_display.mstsc_id,
                    target_display.friendly_name,
                    target_display.bounds.width(),
                    target_display.bounds.height()
                ),
            ))
        }
        MoveWindowOutcome::MovedWindowedFallback => {
            emit_move_audit(policy, target_display, true, "moved_windowed_fallback");
            Ok(build(
                true,
                false,
                "moved_windowed_fallback",
                format!(
                    "Moved session to mstsc_id={} ({}), but mstsc stayed maximized instead of borderless fullscreen (press Ctrl+Alt+Break inside RDP to toggle fullscreen).",
                    target_display.mstsc_id, target_display.friendly_name
                ),
            ))
        }
        MoveWindowOutcome::MovedWindowed => {
            emit_move_audit(policy, target_display, false, "moved_windowed");
            Ok(build(
                false,
                false,
                "moved_windowed",
                format!(
                    "Moved RDP window to mstsc_id={} ({}).",
                    target_display.mstsc_id, target_display.friendly_name
                ),
            ))
        }
        MoveWindowOutcome::Failed(reason) => Err(reason),
    }
}

fn reconnect_session_to_display(
    session: &ActiveRdpSession,
    target_display: &DisplayInfo,
    policy: &EffectivePolicy,
    options: MoveSessionOptions,
) -> Result<MoveSessionResult, String> {
    let source_rdp_path = session
        .launched_rdp_path
        .as_deref()
        .or(session.matched_rdp_path.as_deref());

    if !options.allow_reconnect {
        return Ok(MoveSessionResult {
            hwnd: session.hwnd,
            title: session.title.clone(),
            rdp_path: source_rdp_path.map(ToOwned::to_owned),
            was_fullscreen: true,
            is_fullscreen_after: true,
            from_mstsc_ids: session.current_mstsc_ids.clone(),
            to_mstsc_id: target_display.mstsc_id,
            to_display_name: target_display.friendly_name.clone(),
            action: "requires_reconnect".to_owned(),
            detail: format!(
                "mstsc.exe locks `use multimon:i:1` sessions to their launch monitor(s) ({:?}). Re-run without `--no-reconnect` to seamlessly move to mstsc_id={} ({}) without closing remote apps.",
                session.current_mstsc_ids, target_display.mstsc_id, target_display.friendly_name
            ),
            dry_run: options.dry_run,
        });
    }

    let Some(rdp_path) = source_rdp_path else {
        return Err(
            "This session is running in mstsc multi-monitor mode (`use multimon:i:1`) and was not launched from a discoverable .rdp file, so it cannot be seamlessly moved to another monitor."
                .to_owned(),
        );
    };

    let bytes = fs::read(rdp_path)
        .map_err(|e| format!("failed to read source .rdp file {rdp_path}: {e}"))?;
    let mut doc = RdpDocument::parse_bytes(&bytes)
        .map_err(|e| format!("failed to parse source .rdp file {rdp_path}: {e}"))?;

    let signing_cert = policy.rdp_sign_cert_thumbprint.value.as_deref();
    if policy.require_signed_rdp.value && signing_cert.is_none() {
        return Err(
            "Blocked by Group Policy (RequireSignedRdp=1): cannot launch a temporary monitor-move copy without a configured signing certificate."
                .to_owned(),
        );
    }

    if options.dry_run {
        return Ok(MoveSessionResult {
            hwnd: session.hwnd,
            title: session.title.clone(),
            rdp_path: Some(rdp_path.to_owned()),
            was_fullscreen: true,
            is_fullscreen_after: true,
            from_mstsc_ids: session.current_mstsc_ids.clone(),
            to_mstsc_id: target_display.mstsc_id,
            to_display_name: target_display.friendly_name.clone(),
            action: "would_reconnect_single".to_owned(),
            detail: format!(
                "Would seamlessly move {rdp_path} to mstsc_id={} ({} {}x{}) via temporary .rdp takeover (original file untouched).",
                target_display.mstsc_id,
                target_display.friendly_name,
                target_display.bounds.width(),
                target_display.bounds.height()
            ),
            dry_run: true,
        });
    }

    let (temp_path, file_name) =
        write_temp_move_rdp(&mut doc, rdp_path, target_display, policy, signing_cert)?;

    let mstsc = system32_exe("mstsc.exe");
    crate::process::spawn_detached_no_inherit(&mstsc, &[temp_path.as_os_str()], true)
        .map_err(|e| format!("failed to launch mstsc.exe for seamless reconnect: {e}"))?;

    emit_move_audit(policy, target_display, true, "reconnected_single");

    Ok(MoveSessionResult {
        hwnd: session.hwnd,
        title: session.title.clone(),
        rdp_path: Some(rdp_path.to_owned()),
        was_fullscreen: true,
        is_fullscreen_after: true,
        from_mstsc_ids: session.current_mstsc_ids.clone(),
        to_mstsc_id: target_display.mstsc_id,
        to_display_name: target_display.friendly_name.clone(),
        action: "reconnected_single".to_owned(),
        detail: format!(
            "Moving {file_name} to mstsc_id={} ({} {}x{}) via seamless reconnect (remote apps stay open; original .rdp untouched).",
            target_display.mstsc_id,
            target_display.friendly_name,
            target_display.bounds.width(),
            target_display.bounds.height()
        ),
        dry_run: false,
    })
}

fn write_temp_move_rdp(
    doc: &mut RdpDocument,
    rdp_path: &str,
    target_display: &DisplayInfo,
    policy: &EffectivePolicy,
    signing_cert: Option<&str>,
) -> Result<(PathBuf, String), String> {
    // Pin explicitly via `use multimon:i:1` + `selectedmonitors:s:<target_id>` so mstsc.exe
    // unconditionally opens fullscreen on the exact target display across any resolution/DPI/coords.
    doc.set("use multimon", RdpValueType::Int, "1");
    doc.set(
        "selectedmonitors",
        RdpValueType::Str,
        target_display.mstsc_id.to_string(),
    );
    doc.set("screen mode id", RdpValueType::Int, "2");
    doc.set(
        "desktopwidth",
        RdpValueType::Int,
        target_display.bounds.width().to_string(),
    );
    doc.set(
        "desktopheight",
        RdpValueType::Int,
        target_display.bounds.height().to_string(),
    );
    let wp = WinPosStr::on_display(target_display, true);
    doc.set("winposstr", RdpValueType::Str, wp.format_value());
    apply_enforced_policy_keys(doc, policy);
    doc.remove("signature");
    doc.remove("signscope");

    // Preserve the original .rdp filename inside a target-monitor subdir so mstsc's window title
    // keeps the friendly connection name and subsequent moves can read the temp file again.
    let temp_root = std::env::temp_dir().join("RdpCraft");
    prune_stale_temp_move_files(&temp_root);
    let target_dir = temp_root.join(format!("move-m{}", target_display.mstsc_id));
    fs::create_dir_all(&target_dir)
        .map_err(|e| format!("failed to create temp dir {}: {e}", target_dir.display()))?;
    let file_name = Path::new(rdp_path)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("session.rdp")
        .to_owned();
    let temp_path = target_dir.join(&file_name);
    fs::write(&temp_path, doc.to_bytes())
        .map_err(|e| format!("failed to write temp reconnect file: {e}"))?;

    if let Some(thumb) = signing_cert {
        run_rdpsign(&temp_path, thumb)?;
    }

    Ok((temp_path, file_name))
}

fn prune_stale_temp_move_files(temp_root: &Path) {
    let cutoff = std::time::Duration::from_hours(24);
    let Ok(entries) = fs::read_dir(temp_root) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if !name.starts_with("move-") {
            continue;
        }
        let path = entry.path();
        let is_old = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age > cutoff);
        if is_old {
            if path.is_dir() {
                let _ = fs::remove_dir_all(&path);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn rdp_file_uses_multimon(path: &str) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let Ok(doc) = RdpDocument::parse_bytes(&bytes) else {
        return false;
    };
    doc.get_str("use multimon")
        .is_some_and(|v| v.trim() == "1")
}

/// Extract the `.rdp` file path from a Windows `mstsc.exe` command line string.
pub fn extract_rdp_path_from_cmdline(cmdline: &str) -> Option<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;

    for ch in cmdline.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    // Skip argv[0] (`mstsc.exe`) and return the first argument ending in `.rdp`.
    tokens
        .into_iter()
        .skip(1)
        .find(|arg| arg.to_ascii_lowercase().ends_with(".rdp"))
}

fn emit_move_audit(
    policy: &EffectivePolicy,
    target_display: &DisplayInfo,
    was_fullscreen: bool,
    outcome: &str,
) {
    emit_audit_event(
        policy,
        AuditLevel::Info,
        2003,
        "session_moved",
        &format!(
            "Moved RDP session ({outcome}, fullscreen={was_fullscreen}) to mstsc_id={} ({}x{})",
            target_display.mstsc_id,
            target_display.bounds.width(),
            target_display.bounds.height()
        ),
    );
}

/// Select which active RDP session a move operation should target.
pub fn select_session<'a>(
    sessions: &'a [ActiveRdpSession],
    selector: &SessionSelector,
) -> Result<&'a ActiveRdpSession, String> {
    if sessions.is_empty() {
        return Err(
            "No active full-desktop mstsc.exe (TscShellContainerClass) sessions found.".to_owned(),
        );
    }

    if let Some(target_hwnd) = selector.hwnd {
        return sessions
            .iter()
            .find(|s| s.hwnd == target_hwnd)
            .ok_or_else(|| format!("No active mstsc.exe session found with hwnd=0x{target_hwnd:X}."));
    }

    if let Some(query) = selector
        .title_match
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let q = query.to_ascii_lowercase();
        let matches: Vec<&ActiveRdpSession> = sessions
            .iter()
            .filter(|s| {
                s.title.to_ascii_lowercase().contains(&q)
                    || s.matched_rdp_path
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(&q))
            })
            .collect();
        if matches.is_empty() {
            return Err(format!(
                "No active mstsc.exe session matched '{query}'."
            ));
        }
        return Ok(matches
            .iter()
            .copied()
            .find(|s| s.is_foreground)
            .or_else(|| {
                matches
                    .iter()
                    .copied()
                    .find(|s| s.show_state != WindowShowState::Minimized)
            })
            .unwrap_or(matches[0]));
    }

    if selector.active_only {
        return sessions
            .iter()
            .find(|s| s.is_foreground)
            .ok_or_else(|| "No active foreground mstsc.exe session found.".to_owned());
    }

    Ok(sessions
        .iter()
        .find(|s| s.is_foreground)
        .or_else(|| {
            sessions
                .iter()
                .find(|s| s.show_state != WindowShowState::Minimized)
        })
        .unwrap_or(&sessions[0]))
}

/// Detect whether a `TscShellContainerClass` window is in true borderless fullscreen mode.
pub fn detect_fullscreen_state(
    show_state: WindowShowState,
    has_caption: bool,
    bounds: &Rect,
    live: &[DisplayInfo],
) -> bool {
    show_state != WindowShowState::Minimized
        && !has_caption
        && live.iter().any(|d| is_rect_covering_display(bounds, d))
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
    policy: &EffectivePolicy,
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
    policy: &EffectivePolicy,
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

    if let MoveWindowOutcome::Failed(reason) =
        move_window_to_display_detailed(s.hwnd, target_display, s.is_fullscreen, s.show_state)
    {
        report.skipped += 1;
        report.actions.push(ReanchorAction {
            hwnd: s.hwnd,
            title: s.title.clone(),
            rdp_path: s.matched_rdp_path.clone(),
            action: "move_failed".to_owned(),
            detail: reason,
        });
    } else {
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
    has_caption: bool,
    is_foreground: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MoveWindowOutcome {
    MovedFullscreen { via_toggle: bool },
    MovedDirectBorderless,
    MovedWindowedFallback,
    MovedWindowed,
    Failed(String),
}

#[cfg(windows)]
fn query_process_rdp_path(pid: u32) -> Option<String> {
    let cmd = query_process_command_line(pid)?;
    let path = extract_rdp_path_from_cmdline(&cmd)?;
    Path::new(&path).is_file().then_some(path)
}

#[cfg(not(windows))]
fn query_process_rdp_path(_pid: u32) -> Option<String> {
    None
}

#[cfg(windows)]
fn query_process_command_line(pid: u32) -> Option<String> {
    use std::ffi::c_void;

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            process_handle: HANDLE,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let result = (|| {
        let mut buf = vec![0u8; 4096];
        let mut ret_len = 0u32;
        let mut status = unsafe {
            NtQueryInformationProcess(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr().cast::<c_void>(),
                u32::try_from(buf.len()).unwrap_or(4096),
                &raw mut ret_len,
            )
        };
        if status < 0 && ret_len > 0 && ret_len <= 65_536 {
            buf.resize(ret_len as usize, 0);
            status = unsafe {
                NtQueryInformationProcess(
                    handle,
                    PROCESS_COMMAND_LINE_INFORMATION,
                    buf.as_mut_ptr().cast::<c_void>(),
                    ret_len,
                    &raw mut ret_len,
                )
            };
        }
        if status < 0 || buf.len() < std::mem::size_of::<UnicodeString>() {
            return None;
        }
        // SAFETY: `buf` is at least `size_of::<UnicodeString>()` bytes and populated by ntdll.
        let us = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<UnicodeString>()) };
        if us.length == 0 || us.buffer.is_null() || us.length % 2 != 0 {
            return None;
        }
        let base_addr = buf.as_ptr() as usize;
        let buf_end = base_addr + buf.len();
        let str_addr = us.buffer as usize;
        let byte_len = usize::from(us.length);
        if str_addr < base_addr || str_addr.saturating_add(byte_len) > buf_end {
            return None;
        }
        let slice = unsafe { std::slice::from_raw_parts(us.buffer, byte_len / 2) };
        Some(String::from_utf16_lossy(slice))
    })();
    unsafe {
        let _ = CloseHandle(handle);
    }
    result
}

#[cfg(windows)]
fn is_process_elevated(pid: u32) -> Option<bool> {
    use std::ffi::c_void;
    use std::mem::size_of;

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut token = HANDLE::default();
    let opened = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &raw mut token) };
    unsafe {
        let _ = CloseHandle(proc_handle);
    }
    opened.ok()?;

    let mut elev = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elev).cast::<c_void>()),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(4),
            &raw mut ret_len,
        )
    };
    unsafe {
        let _ = CloseHandle(token);
    }
    ok.ok().map(|()| elev.TokenIsElevated != 0)
}

#[cfg(not(windows))]
fn is_process_elevated(_pid: u32) -> Option<bool> {
    None
}

fn is_current_process_elevated() -> bool {
    is_process_elevated(std::process::id()).unwrap_or(false)
}

#[cfg(windows)]
fn is_mstsc_process(pid: u32) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows::core::PWSTR;

    let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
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

#[cfg(windows)]
fn enum_tsc_windows() -> Vec<RawTscWindow> {
    use std::mem::size_of;

    use windows::Win32::Foundation::{HWND, LPARAM, RECT};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GWL_STYLE, GetClassNameW, GetForegroundWindow, GetWindowLongPtrW,
        GetWindowPlacement, GetWindowRect, GetWindowTextW, GetWindowThreadProcessId,
        IsWindowVisible, SW_SHOWMAXIMIZED, SW_SHOWMINIMIZED, WINDOWPLACEMENT, WS_CAPTION,
    };
    use windows::core::BOOL;

    struct EnumCtx {
        fg_hwnd: HWND,
        fg_pid: u32,
        out: Vec<RawTscWindow>,
    }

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

        let style = u32::try_from(unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } & 0xFFFF_FFFF)
            .unwrap_or(0);
        let has_caption = (style & WS_CAPTION.0) == WS_CAPTION.0;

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

        let ctx = unsafe { &mut *(lparam.0 as *mut EnumCtx) };
        let is_foreground = hwnd == ctx.fg_hwnd || (ctx.fg_pid != 0 && ctx.fg_pid == pid);

        ctx.out.push(RawTscWindow {
            hwnd: hwnd.0 as isize,
            pid,
            title,
            bounds: Rect::new(rect.left, rect.top, rect.right, rect.bottom),
            show_state,
            has_caption,
            is_foreground,
        });
        BOOL(1)
    }

    let fg_hwnd = unsafe { GetForegroundWindow() };
    let mut fg_pid = 0u32;
    if !fg_hwnd.0.is_null() {
        unsafe {
            GetWindowThreadProcessId(fg_hwnd, Some(&raw mut fg_pid));
        }
    }

    let mut ctx = EnumCtx {
        fg_hwnd,
        fg_pid,
        out: Vec::new(),
    };
    unsafe {
        let _ = EnumWindows(Some(proc), LPARAM((&raw mut ctx) as isize));
    }
    ctx.out
}

#[cfg(not(windows))]
fn enum_tsc_windows() -> Vec<RawTscWindow> {
    Vec::new()
}

#[cfg(windows)]
mod win32_move {
    use std::ffi::c_void;
    use std::thread;
    use std::time::{Duration, Instant};

    use rdpcraft_core::display::{
        DisplayInfo, Rect, compute_windowed_rect_on_display, is_rect_covering_display,
    };
    use windows::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBD_EVENT_FLAGS, KEYBDINPUT,
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, SendInput, VIRTUAL_KEY, VK_CANCEL, VK_CONTROL,
        VK_LWIN, VK_MENU, VK_PAUSE, VK_RWIN, VK_SHIFT,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GWL_STYLE, GetWindowLongPtrW, GetWindowRect, HWND_TOP, IsWindow, SC_MAXIMIZE, SC_RESTORE,
        SMTO_ABORTIFHUNG, SMTO_NORMAL, SW_RESTORE, SW_SHOWMAXIMIZED, SWP_FRAMECHANGED,
        SWP_NOACTIVATE, SWP_NOZORDER, SWP_SHOWWINDOW, SendMessageTimeoutW, SetForegroundWindow,
        SetWindowPos, ShowWindow, WM_SYSCOMMAND, WS_CAPTION,
    };

    use super::{MoveWindowOutcome, WindowShowState};

    fn read_rect(hwnd: HWND) -> Option<Rect> {
        let mut r = RECT::default();
        unsafe { GetWindowRect(hwnd, &raw mut r) }.ok()?;
        Some(Rect::new(r.left, r.top, r.right, r.bottom))
    }

    fn has_caption(hwnd: HWND) -> bool {
        let style = u32::try_from(unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } & 0xFFFF_FFFF)
            .unwrap_or(0);
        (style & WS_CAPTION.0) == WS_CAPTION.0
    }

    fn is_on_target_display(hwnd: HWND, target: &DisplayInfo) -> bool {
        read_rect(hwnd).is_some_and(|r| {
            let cx = r.left + r.width() / 2;
            let cy = r.top + r.height() / 2;
            cx >= target.bounds.left
                && cx < target.bounds.right
                && cy >= target.bounds.top
                && cy < target.bounds.bottom
        })
    }

    fn is_fullscreen_on_target(hwnd: HWND, target: &DisplayInfo) -> bool {
        !has_caption(hwnd)
            && read_rect(hwnd).is_some_and(|r| is_rect_covering_display(&r, target))
    }

    fn poll_until<F: Fn() -> bool>(timeout_ms: u64, pred: F) -> bool {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        pred()
    }

    fn send_syscommand(hwnd: HWND, cmd: u32) -> bool {
        let mut result = 0usize;
        unsafe {
            SendMessageTimeoutW(
                hwnd,
                WM_SYSCOMMAND,
                WPARAM(cmd as usize),
                LPARAM(0),
                SMTO_ABORTIFHUNG | SMTO_NORMAL,
                1500,
                Some(&raw mut result),
            )
            .0 != 0
        }
    }

    fn wait_for_modifiers_released(max_wait_ms: u64) {
        let keys = [VK_SHIFT, VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN];
        let deadline = Instant::now() + Duration::from_millis(max_wait_ms);
        while Instant::now() < deadline {
            let any_down = keys.iter().any(|vk| {
                (unsafe { GetAsyncKeyState(i32::from(vk.0)) }.cast_unsigned() & 0x8000) != 0
            });
            if !any_down {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn send_ctrl_alt_break(hwnd: HWND, use_pause_vk: bool) {
        let _ = unsafe { SetForegroundWindow(hwnd) };
        wait_for_modifiers_released(400);
        thread::sleep(Duration::from_millis(25));

        let (vk, scan) = if use_pause_vk {
            (VK_PAUSE, 0x45u16)
        } else {
            (VK_CANCEL, 0x46u16)
        };

        let mk = |k: VIRTUAL_KEY, sc: u16, flags: KEYBD_EVENT_FLAGS| INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: k,
                    wScan: sc,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };

        let inputs = [
            mk(VK_CONTROL, 0x1D, KEYBD_EVENT_FLAGS(0)),
            mk(VK_MENU, 0x38, KEYBD_EVENT_FLAGS(0)),
            mk(vk, scan, KEYEVENTF_EXTENDEDKEY),
            mk(vk, scan, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP),
            mk(VK_MENU, 0x38, KEYEVENTF_KEYUP),
            mk(VK_CONTROL, 0x1D, KEYEVENTF_KEYUP),
        ];
        unsafe {
            let _ = SendInput(
                &inputs,
                i32::try_from(std::mem::size_of::<INPUT>()).unwrap_or(40),
            );
        }
    }

    fn place_windowed_on_target(hwnd: HWND, target: &DisplayInfo, inset_for_restore: bool) -> bool {
        let cur = read_rect(hwnd).unwrap_or(target.work_area);
        let dest = compute_windowed_rect_on_display(&cur, &target.work_area, inset_for_restore);
        let flags = if inset_for_restore {
            SWP_SHOWWINDOW
        } else {
            SWP_NOZORDER | SWP_NOACTIVATE
        };
        let insert_after = if inset_for_restore {
            Some(HWND_TOP)
        } else {
            None
        };

        let ok1 = unsafe {
            SetWindowPos(
                hwnd,
                insert_after,
                dest.left,
                dest.top,
                dest.width(),
                dest.height(),
                flags,
            )
        }
        .is_ok();
        if !ok1 {
            return false;
        }
        thread::sleep(Duration::from_millis(60));

        // Second pass for per-monitor DPI v2 rescales when crossing mismatched DPI displays.
        if !is_on_target_display(hwnd, target) {
            let _ = unsafe {
                SetWindowPos(
                    hwnd,
                    insert_after,
                    dest.left,
                    dest.top,
                    dest.width(),
                    dest.height(),
                    flags,
                )
            };
            thread::sleep(Duration::from_millis(60));
        }
        is_on_target_display(hwnd, target)
    }

    pub(super) fn move_window_to_display(
        hwnd_raw: isize,
        target: &DisplayInfo,
        was_fullscreen: bool,
        initial_show_state: WindowShowState,
    ) -> MoveWindowOutcome {
        let hwnd = HWND(hwnd_raw as *mut c_void);
        if !unsafe { IsWindow(Some(hwnd)) }.as_bool() {
            return MoveWindowOutcome::Failed("Target RDP window no longer exists.".to_owned());
        }

        if !was_fullscreen {
            return move_windowed_or_maximized(hwnd, target, initial_show_state);
        }
        move_single_fullscreen(hwnd, target)
    }

    fn move_windowed_or_maximized(
        hwnd: HWND,
        target: &DisplayInfo,
        initial_show_state: WindowShowState,
    ) -> MoveWindowOutcome {
        let was_maximized = initial_show_state == WindowShowState::Maximized;
        if initial_show_state == WindowShowState::Minimized || was_maximized {
            unsafe {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            }
            thread::sleep(Duration::from_millis(50));
        }

        if !place_windowed_on_target(hwnd, target, false) {
            return MoveWindowOutcome::Failed(
                "Win32 SetWindowPos failed (mstsc.exe may be running elevated / as Administrator)."
                    .to_owned(),
            );
        }

        if was_maximized {
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOWMAXIMIZED);
            }
        }
        MoveWindowOutcome::MovedWindowed
    }

    fn move_single_fullscreen(hwnd: HWND, target: &DisplayInfo) -> MoveWindowOutcome {
        let _ = send_syscommand(hwnd, SC_RESTORE);
        let mut restored_windowed = poll_until(420, || has_caption(hwnd));

        if !restored_windowed {
            send_ctrl_alt_break(hwnd, false);
            restored_windowed = poll_until(420, || has_caption(hwnd));
        }
        if !restored_windowed {
            send_ctrl_alt_break(hwnd, true);
            restored_windowed = poll_until(320, || has_caption(hwnd));
        }

        if !restored_windowed {
            let b = target.bounds;
            let ok = unsafe {
                SetWindowPos(
                    hwnd,
                    Some(HWND_TOP),
                    b.left,
                    b.top,
                    b.width(),
                    b.height(),
                    SWP_FRAMECHANGED | SWP_SHOWWINDOW,
                )
            }
            .is_ok();
            thread::sleep(Duration::from_millis(60));
            if ok && is_on_target_display(hwnd, target) {
                return MoveWindowOutcome::MovedDirectBorderless;
            }
            return MoveWindowOutcome::Failed(
                "Win32 fullscreen move failed (mstsc.exe may be running elevated / as Administrator)."
                    .to_owned(),
            );
        }

        if !place_windowed_on_target(hwnd, target, true) {
            let _ = send_syscommand(hwnd, SC_MAXIMIZE);
            return MoveWindowOutcome::Failed(
                "Win32 SetWindowPos failed after restoring fullscreen (mstsc.exe may be running elevated)."
                    .to_owned(),
            );
        }

        let _ = send_syscommand(hwnd, SC_MAXIMIZE);
        if poll_until(450, || is_fullscreen_on_target(hwnd, target)) {
            return MoveWindowOutcome::MovedFullscreen { via_toggle: false };
        }

        send_ctrl_alt_break(hwnd, false);
        if poll_until(550, || is_fullscreen_on_target(hwnd, target)) {
            return MoveWindowOutcome::MovedFullscreen { via_toggle: true };
        }

        send_ctrl_alt_break(hwnd, true);
        if poll_until(400, || is_fullscreen_on_target(hwnd, target)) {
            return MoveWindowOutcome::MovedFullscreen { via_toggle: true };
        }

        if is_on_target_display(hwnd, target) {
            return MoveWindowOutcome::MovedWindowedFallback;
        }

        MoveWindowOutcome::Failed(
            "Window did not settle on target display after fullscreen transition.".to_owned(),
        )
    }
}

#[cfg(windows)]
fn move_window_to_display_detailed(
    hwnd_raw: isize,
    target: &DisplayInfo,
    was_fullscreen: bool,
    initial_show_state: WindowShowState,
) -> MoveWindowOutcome {
    win32_move::move_window_to_display(hwnd_raw, target, was_fullscreen, initial_show_state)
}

#[cfg(not(windows))]
fn move_window_to_display_detailed(
    _hwnd_raw: isize,
    _target: &DisplayInfo,
    _was_fullscreen: bool,
    _initial_show_state: WindowShowState,
) -> MoveWindowOutcome {
    MoveWindowOutcome::Failed("Live window moving is Windows-only.".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_display(id: u32, left: i32, w: i32, h: i32) -> DisplayInfo {
        DisplayInfo {
            mstsc_id: id,
            gdi_device_name: format!(r"\\.\DISPLAY{}", id + 1),
            friendly_name: format!("Display {id}"),
            monitor_device_path: None,
            edid_vendor_id: None,
            edid_product_id: None,
            adapter_luid_high: 0,
            adapter_luid_low: 1,
            target_id: Some(id),
            bounds: Rect::new(left, 0, left + w, h),
            work_area: Rect::new(left, 0, left + w, h - 40),
            dpi_x: 96,
            dpi_y: 96,
            scale_percent: 100,
            is_primary: left == 0,
            is_internal: false,
        }
    }

    fn mk_session(
        hwnd: isize,
        title: &str,
        fg: bool,
        show: WindowShowState,
        fullscreen: bool,
    ) -> ActiveRdpSession {
        ActiveRdpSession {
            hwnd,
            pid: 1234,
            title: title.to_owned(),
            bounds: Rect::new(0, 0, 1920, 1080),
            show_state: show,
            is_fullscreen: fullscreen,
            is_foreground: fg,
            is_multi_monitor_span: false,
            is_multimon_mode: false,
            is_elevated: false,
            current_mstsc_ids: vec![0],
            launched_rdp_path: None,
            matched_rdp_path: Some(format!(r"C:\RDP\{title}.rdp")),
            target_mstsc_ids: vec![0],
            is_multi_monitor_target: false,
            is_drifted: false,
        }
    }

    #[test]
    fn detect_fullscreen_distinguishes_borderless_fullscreen_from_maximized() {
        let d0 = mk_display(0, 0, 2560, 1440);
        let live = vec![d0];

        // Borderless fullscreen covers full monitor bounds (0..2560, 0..1440)
        assert!(detect_fullscreen_state(
            WindowShowState::Normal,
            false,
            &Rect::new(0, 0, 2560, 1440),
            &live
        ));
        // Maximized windowed mstsc still has WS_CAPTION -> NOT fullscreen
        assert!(!detect_fullscreen_state(
            WindowShowState::Maximized,
            true,
            &Rect::new(-8, -8, 2568, 1408),
            &live
        ));
        // Minimized window -> never fullscreen
        assert!(!detect_fullscreen_state(
            WindowShowState::Minimized,
            false,
            &Rect::new(0, 0, 2560, 1440),
            &live
        ));
    }

    #[test]
    fn session_selector_prefers_foreground_then_topmost_non_minimized_and_matches_substring() {
        let sessions = vec![
            mk_session(0x10, "app-server - Remote Desktop Connection", false, WindowShowState::Minimized, false),
            mk_session(0x20, "prod-jump01 - Remote Desktop Connection", false, WindowShowState::Normal, true),
            mk_session(0x30, "dev-box - Remote Desktop Connection", true, WindowShowState::Normal, true),
        ];

        // Default prefers foreground
        let picked = select_session(&sessions, &SessionSelector::default()).unwrap();
        assert_eq!(picked.hwnd, 0x30);

        // Exact hwnd
        let by_hwnd = select_session(
            &sessions,
            &SessionSelector {
                hwnd: Some(0x20),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(by_hwnd.hwnd, 0x20);

        // Case-insensitive title match
        let by_match = select_session(
            &sessions,
            &SessionSelector {
                title_match: Some("PROD-JUMP".to_owned()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(by_match.hwnd, 0x20);

        // Active-only fails cleanly when none is foreground
        let bg_only = vec![
            mk_session(0x10, "min-box", false, WindowShowState::Minimized, false),
            mk_session(0x20, "open-box", false, WindowShowState::Normal, true),
        ];
        assert!(
            select_session(
                &bg_only,
                &SessionSelector {
                    active_only: true,
                    ..Default::default()
                }
            )
            .is_err()
        );
        // Default falls back to topmost non-minimized (0x20, skipping minimized 0x10)
        assert_eq!(
            select_session(&bg_only, &SessionSelector::default())
                .unwrap()
                .hwnd,
            0x20
        );
    }

    #[test]
    fn extracts_rdp_path_from_quoted_and_unquoted_mstsc_cmdlines() {
        assert_eq!(
            extract_rdp_path_from_cmdline(r#""mstsc.exe" "C:\Users\demo\Desktop\VSFGOV.rdp""#).as_deref(),
            Some(r"C:\Users\demo\Desktop\VSFGOV.rdp")
        );
        assert_eq!(
            extract_rdp_path_from_cmdline(r#"C:\Windows\System32\mstsc.exe "C:\My RDP\Prod Jump.rdp" /f"#).as_deref(),
            Some(r"C:\My RDP\Prod Jump.rdp")
        );
        assert_eq!(
            extract_rdp_path_from_cmdline(r"mstsc.exe C:\RDP\host.rdp").as_deref(),
            Some(r"C:\RDP\host.rdp")
        );
        assert!(extract_rdp_path_from_cmdline(r"mstsc.exe /v:192.0.2.10").is_none());
    }
}

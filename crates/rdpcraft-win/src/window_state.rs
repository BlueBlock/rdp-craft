//! Per-machine editor window size, position, maximized state, and physical monitor persistence.

use std::fs;
use std::path::Path;

use rdpcraft_core::display::{
    ResolvedWindowPlacement, SavedWindowPlacement, capture_window_placement,
    resolve_window_placement,
};

use crate::displays::enumerate_displays;
use crate::paths::editor_window_state_path;

/// Minimum editor window dimensions enforced when restoring saved placement.
pub const MIN_EDITOR_WIDTH: i32 = 760;
pub const MIN_EDITOR_HEIGHT: i32 = 560;

/// Load the saved per-machine editor window placement from `%LOCALAPPDATA%\RdpCraft\window-state.json`.
/// Returns `None` if absent or malformed so startup always falls back cleanly.
pub fn load_editor_window_state() -> Option<SavedWindowPlacement> {
    load_window_state_from(&editor_window_state_path())
}

/// Resolve saved placement against live physical displays (matching hardware identity first,
/// clamping inside `work_area`, and falling back to the primary monitor if unplugged).
pub fn load_resolved_editor_window_placement(
    live: &[rdpcraft_core::display::DisplayInfo],
) -> Option<ResolvedWindowPlacement> {
    let saved = load_editor_window_state()?;
    resolve_window_placement(&saved, live, MIN_EDITOR_WIDTH, MIN_EDITOR_HEIGHT)
}

/// Atomically persist the editor window placement to `%LOCALAPPDATA%\RdpCraft\window-state.json`.
pub fn save_editor_window_state(state: &SavedWindowPlacement) -> Result<(), String> {
    save_window_state_to(&editor_window_state_path(), state)
}

/// Capture and save the live `HWND`'s current monitor, size, position, and maximized state.
pub fn capture_and_save_editor_window_state(hwnd_raw: isize) -> Result<SavedWindowPlacement, String> {
    let captured = capture_hwnd_window_state(hwnd_raw)
        .ok_or_else(|| "Unable to read editor window placement from Win32.".to_owned())?;
    save_editor_window_state(&captured)?;
    Ok(captured)
}

fn load_window_state_from(path: &Path) -> Option<SavedWindowPlacement> {
    if !path.is_file() {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str::<SavedWindowPlacement>(&text).ok()
}

fn save_window_state_to(path: &Path, state: &SavedWindowPlacement) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| format!("failed to serialize window state: {e}"))?;
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    fs::write(&tmp, json).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    let _ = fs::remove_file(path);
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to replace {}: {err}", path.display()));
    }
    Ok(())
}

/// Read the `HWND`'s true restored rect, active monitor rect, and maximized flag via Win32
/// `GetWindowPlacement` + `GetWindowRect` and bind it to the hosting display's hardware identity.
#[cfg(windows)]
pub fn capture_hwnd_window_state(hwnd_raw: isize) -> Option<SavedWindowPlacement> {
    use std::ffi::c_void;
    use std::mem::size_of;

    use rdpcraft_core::display::Rect;
    use windows::Win32::Foundation::{HWND, RECT};
    use windows::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromRect,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetWindowPlacement, GetWindowRect, IsWindow, SW_SHOWMAXIMIZED, SW_SHOWMINIMIZED,
        WINDOWPLACEMENT, WPF_RESTORETOMAXIMIZED,
    };

    if hwnd_raw == 0 {
        return None;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    if !unsafe { IsWindow(Some(hwnd)) }.as_bool() {
        return None;
    }

    let mut wp = WINDOWPLACEMENT {
        length: u32::try_from(size_of::<WINDOWPLACEMENT>()).unwrap_or(0),
        ..Default::default()
    };
    unsafe { GetWindowPlacement(hwnd, &raw mut wp) }.ok()?;

    let show_min = u32::try_from(SW_SHOWMINIMIZED.0).unwrap_or(2);
    let show_max = u32::try_from(SW_SHOWMAXIMIZED.0).unwrap_or(3);
    let is_minimized = wp.showCmd == show_min;
    let is_maximized = wp.showCmd == show_max
        || (is_minimized && (wp.flags.0 & WPF_RESTORETOMAXIMIZED.0) != 0);

    // Convert WINDOWPLACEMENT.rcNormalPosition (workspace coordinates) to virtual screen coords.
    let mut nr = wp.rcNormalPosition;
    let hmon = unsafe { MonitorFromRect(&raw const nr, MONITOR_DEFAULTTONEAREST) };
    let mut mi = MONITORINFO {
        cbSize: u32::try_from(size_of::<MONITORINFO>()).unwrap_or(0),
        ..Default::default()
    };
    if !hmon.0.is_null() && unsafe { GetMonitorInfoW(hmon, &raw mut mi) }.as_bool() {
        let dx = mi.rcWork.left - mi.rcMonitor.left;
        let dy = mi.rcWork.top - mi.rcMonitor.top;
        nr.left += dx;
        nr.right += dx;
        nr.top += dy;
        nr.bottom += dy;
    }
    let normal_from_wp = Rect::new(nr.left, nr.top, nr.right, nr.bottom);

    let mut active_win_rect = RECT::default();
    let active_rect = if !is_minimized && unsafe { GetWindowRect(hwnd, &raw mut active_win_rect) }.is_ok() {
        Rect::new(
            active_win_rect.left,
            active_win_rect.top,
            active_win_rect.right,
            active_win_rect.bottom,
        )
    } else {
        normal_from_wp
    };

    let normal_bounds = if !is_minimized && !is_maximized {
        active_rect
    } else {
        normal_from_wp
    };
    if normal_bounds.width() < 200 || normal_bounds.height() < 150 {
        return None;
    }

    let live = enumerate_displays().unwrap_or_default();
    Some(capture_window_placement(
        normal_bounds,
        active_rect,
        is_maximized,
        &live,
    ))
}

#[cfg(not(windows))]
pub fn capture_hwnd_window_state(_hwnd_raw: isize) -> Option<SavedWindowPlacement> {
    None
}

/// Apply a resolved window position and size to a hidden `HWND` (with a cross-DPI second pass so
/// moving across different DPI monitors never distorts the final dimensions).
#[cfg(windows)]
pub fn apply_hwnd_window_placement(hwnd_raw: isize, resolved: &ResolvedWindowPlacement) -> bool {
    use std::ffi::c_void;

    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
        SWP_NOACTIVATE, SWP_NOZORDER, SetWindowPos,
    };

    if hwnd_raw == 0 {
        return false;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    let b = resolved.bounds;
    let w = b.width().max(MIN_EDITOR_WIDTH);
    let h = b.height().max(MIN_EDITOR_HEIGHT);

    // First pass moves the window onto the target monitor (triggering WM_DPICHANGED if DPI differs);
    // second pass enforces the exact saved physical pixel bounds on that monitor's DPI.
    let ok1 = unsafe {
        SetWindowPos(
            hwnd,
            None,
            b.left,
            b.top,
            w,
            h,
            SWP_NOZORDER | SWP_NOACTIVATE,
        )
    }
    .is_ok();
    if !ok1 {
        return false;
    }
    unsafe {
        SetWindowPos(
            hwnd,
            None,
            b.left,
            b.top,
            w,
            h,
            SWP_NOZORDER | SWP_NOACTIVATE,
        )
    }
    .is_ok()
}

#[cfg(not(windows))]
pub fn apply_hwnd_window_placement(_hwnd_raw: isize, _resolved: &ResolvedWindowPlacement) -> bool {
    false
}

/// Reveal the editor window directly in its restored show state (`Maximized` or `Normal`) with
/// zero initial jump or flicker.
#[cfg(windows)]
pub fn show_hwnd_window(hwnd_raw: isize, maximized: bool) {
    use std::ffi::c_void;

    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
        SW_SHOWMAXIMIZED, SW_SHOWNORMAL, SetForegroundWindow, ShowWindow,
    };

    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    unsafe {
        let _ = ShowWindow(
            hwnd,
            if maximized {
                SW_SHOWMAXIMIZED
            } else {
                SW_SHOWNORMAL
            },
        );
        let _ = SetForegroundWindow(hwnd);
    }
}

#[cfg(not(windows))]
pub fn show_hwnd_window(_hwnd_raw: isize, _maximized: bool) {}

#[cfg(test)]
mod tests {
    use rdpcraft_core::display::Rect;

    use super::*;

    #[test]
    fn window_state_json_round_trips_and_tolerates_corrupt_files() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "rdpcraft-winstate-test-{}",
            std::process::id()
        ));
        let path = tmp_dir.join("window-state.json");
        let _ = fs::remove_dir_all(&tmp_dir);

        let sample = SavedWindowPlacement {
            schema_version: 1,
            monitor_fingerprint: Some("path:monitor-2".to_owned()),
            monitor_device_path: Some(r"\\?\DISPLAY#DEL#2".to_owned()),
            edid_vendor_id: Some(0x10AC),
            edid_product_id: Some(0xD123),
            bounds: Rect::new(2660, 80, 2660 + 1320, 80 + 860),
            work_area_offset_x: 100,
            work_area_offset_y: 80,
            maximized: true,
        };
        save_window_state_to(&path, &sample).expect("save window state");
        let loaded = load_window_state_from(&path).expect("load window state");
        assert_eq!(loaded, sample);

        // Corrupt JSON gracefully returns None
        fs::write(&path, "{ not valid json").unwrap();
        assert!(load_window_state_from(&path).is_none());

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}

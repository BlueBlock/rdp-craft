//! Display topology model, contiguity validation, `winposstr` math, and EDID/spatial monitor matching.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// Virtual desktop rectangle using Windows pixel coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    pub const fn width(&self) -> i32 {
        self.right - self.left
    }

    pub const fn height(&self) -> i32 {
        self.bottom - self.top
    }

    /// True if `self` and `other` share a positive-length horizontal or vertical edge
    /// (Windows `mstsc.exe` contiguity rule: touching only at a corner is NOT contiguous).
    pub fn shares_edge_with(&self, other: &Self) -> bool {
        let touches_vertically =
            (self.right == other.left || other.right == self.left)
                && self.top.max(other.top) < self.bottom.min(other.bottom);
        let touches_horizontally =
            (self.bottom == other.top || other.bottom == self.top)
                && self.left.max(other.left) < self.right.min(other.right);
        touches_vertically || touches_horizontally
    }

    /// True if `self` and `other` have non-empty area overlap.
    pub fn intersects(&self, other: &Self) -> bool {
        self.left.max(other.left) < self.right.min(other.right)
            && self.top.max(other.top) < self.bottom.min(other.bottom)
    }

    /// Union bounding box across a slice of rects.
    pub fn union_all(rects: &[Self]) -> Option<Self> {
        let first = *rects.first()?;
        let mut acc = first;
        for r in &rects[1..] {
            acc.left = acc.left.min(r.left);
            acc.top = acc.top.min(r.top);
            acc.right = acc.right.max(r.right);
            acc.bottom = acc.bottom.max(r.bottom);
        }
        Some(acc)
    }
}

/// Snapshot of a single active Windows display correlated with `mstsc /l` indexing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayInfo {
    /// Zero-based index matching `mstsc /l` ordering.
    pub mstsc_id: u32,
    /// Win32 GDI device name (e.g., `\\.\DISPLAY1`).
    pub gdi_device_name: String,
    /// Human-readable display name from CCD/EDID or GDI fallback.
    pub friendly_name: String,
    /// Stable CCD `monitorDevicePath` (when available).
    pub monitor_device_path: Option<String>,
    /// EDID 3-letter/16-bit manufacturer ID (when available).
    pub edid_vendor_id: Option<u16>,
    /// EDID 16-bit product code (when available).
    pub edid_product_id: Option<u16>,
    /// Adapter LUID high part.
    pub adapter_luid_high: i32,
    /// Adapter LUID low part.
    pub adapter_luid_low: u32,
    /// CCD target ID on the adapter.
    pub target_id: Option<u32>,
    /// Full monitor bounds in virtual desktop pixels.
    pub bounds: Rect,
    /// Usable work area excluding taskbar.
    pub work_area: Rect,
    /// Effective horizontal DPI.
    pub dpi_x: u32,
    /// Effective vertical DPI.
    pub dpi_y: u32,
    /// Rounded display scaling percentage (e.g., 100, 125, 150, 200).
    pub scale_percent: u32,
    /// True if this is the local Windows primary display.
    pub is_primary: bool,
    /// True if CCD reports an internal/embedded panel (laptop LCD / eDP / LVDS).
    pub is_internal: bool,
}

impl DisplayInfo {
    /// Stable non-volatile identity string suitable for matching across sleep/dock/driver resets.
    pub fn stable_fingerprint(&self) -> String {
        if let Some(path) = self
            .monitor_device_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            return format!("path:{}", path.to_ascii_lowercase());
        }
        if let (Some(v), Some(p)) = (self.edid_vendor_id, self.edid_product_id)
            && (v != 0 || p != 0)
        {
            return format!(
                "edid:{v:04x}:{p:04x}:{}",
                self.friendly_name.to_ascii_lowercase()
            );
        }
        format!(
            "gdi:{}:{}x{}",
            self.gdi_device_name.to_ascii_lowercase(),
            self.bounds.width(),
            self.bounds.height()
        )
    }

    /// Build a [`MonitorTarget`] pinning rule from this live display.
    pub fn to_target(&self) -> MonitorTarget {
        MonitorTarget {
            monitor_device_path: self.monitor_device_path.clone(),
            edid_vendor_id: self.edid_vendor_id,
            edid_product_id: self.edid_product_id,
            friendly_name: Some(self.friendly_name.clone()),
            preferred_width: Some(self.bounds.width()),
            preferred_height: Some(self.bounds.height()),
        }
    }
}

/// Result of checking Windows `mstsc.exe` contiguity across a selected subset of monitors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContiguityResult {
    pub is_contiguous: bool,
    pub selected_count: usize,
    pub connected_component_count: usize,
}

/// Validate that all selected monitors form a single edge-connected component.
pub fn check_contiguity(displays: &[&DisplayInfo]) -> ContiguityResult {
    let n = displays.len();
    if n <= 1 {
        return ContiguityResult {
            is_contiguous: true,
            selected_count: n,
            connected_component_count: usize::from(n > 0),
        };
    }

    let mut visited = vec![false; n];
    let mut components = 0usize;

    for start in 0..n {
        if visited[start] {
            continue;
        }
        components += 1;
        let mut queue = VecDeque::new();
        visited[start] = true;
        queue.push_back(start);

        while let Some(curr) = queue.pop_front() {
            for next in 0..n {
                if !visited[next]
                    && displays[curr]
                        .bounds
                        .shares_edge_with(&displays[next].bounds)
                {
                    visited[next] = true;
                    queue.push_back(next);
                }
            }
        }
    }

    ContiguityResult {
        is_contiguous: components == 1,
        selected_count: n,
        connected_component_count: components,
    }
}

/// Check whether selected displays have mixed DPI scaling or mismatched resolutions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixedDpiAdvisory {
    pub has_mixed_dpi: bool,
    pub has_mismatched_resolution: bool,
    pub scales: Vec<u32>,
}

pub fn analyze_mixed_dpi(displays: &[&DisplayInfo]) -> MixedDpiAdvisory {
    let mut scales: Vec<u32> = displays.iter().map(|d| d.scale_percent).collect();
    scales.sort_unstable();
    scales.dedup();

    let has_mismatched_resolution = displays.windows(2).any(|pair| {
        pair[0].bounds.width() != pair[1].bounds.width()
            || pair[0].bounds.height() != pair[1].bounds.height()
    });

    MixedDpiAdvisory {
        has_mixed_dpi: scales.len() > 1,
        has_mismatched_resolution,
        scales,
    }
}

/// Parsed representation of `winposstr:s:0,<show_cmd>,<left>,<top>,<right>,<bottom>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinPosStr {
    pub flags: i32,
    /// Windows `SW_*` show command: typically `1` (normal) or `3` (maximized).
    pub show_cmd: i32,
    pub rect: Rect,
}

impl WinPosStr {
    /// Parse a raw `winposstr` value string (without the `winposstr:s:` prefix).
    pub fn parse(raw: &str) -> Option<Self> {
        let parts: Vec<i32> = raw
            .split(',')
            .map(|p| p.trim().parse::<i32>().ok())
            .collect::<Option<Vec<_>>>()?;
        if parts.len() != 6 {
            return None;
        }
        let rect = Rect::new(parts[2], parts[3], parts[4], parts[5]);
        if rect.width() <= 0 || rect.height() <= 0 {
            return None;
        }
        Some(Self {
            flags: parts[0],
            show_cmd: parts[1],
            rect,
        })
    }

    /// Format back to the `.rdp` string value (`0,<show_cmd>,<left>,<top>,<right>,<bottom>`).
    pub fn format_value(&self) -> String {
        format!(
            "{},{},{},{},{},{}",
            self.flags,
            self.show_cmd,
            self.rect.left,
            self.rect.top,
            self.rect.right,
            self.rect.bottom
        )
    }

    /// True if at least some portion of the window rect intersects at least one active display.
    pub fn is_visible_on(&self, displays: &[DisplayInfo]) -> bool {
        if displays.is_empty() {
            return true;
        }
        displays.iter().any(|d| self.rect.intersects(&d.bounds))
    }

    /// Compute a centered or maximized `WinPosStr` on a target display's work area.
    pub fn on_display(display: &DisplayInfo, maximized: bool) -> Self {
        let show_cmd = if maximized { 3 } else { 1 };
        Self {
            flags: 0,
            show_cmd,
            rect: display.work_area,
        }
    }
}

/// Durable hardware target identifying a physical monitor across reboots, docks, and GPU resets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_device_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edid_vendor_id: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edid_product_id: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_width: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_height: Option<i32>,
}

/// Portable spatial fallback rule when pinned hardware is disconnected or non-contiguous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackRule {
    #[default]
    PrimaryOnly,
    Leftmost { count: usize },
    Rightmost { count: usize },
    AllExternal,
    AllMonitors,
}

/// Desired window mode associated with a monitor binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowMode {
    #[default]
    Fullscreen,
    Windowed,
    WindowedMaximized,
}

/// Stored monitor-pinning rule for a single `.rdp` file (kept outside the `.rdp` file itself).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MonitorBinding {
    /// Ordered hardware targets; index 0 becomes the remote primary display.
    #[serde(default)]
    pub targets: Vec<MonitorTarget>,
    /// Portable fallback rule when pinned displays are unavailable or non-contiguous.
    #[serde(default)]
    pub fallback: FallbackRule,
    /// Fullscreen vs windowed mode.
    #[serde(default)]
    pub window_mode: WindowMode,
    /// Optional target host fingerprint (`full address` lowercase) to survive `.rdp` file renames.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_hint: Option<String>,
}

/// Outcome of resolving a [`MonitorBinding`] against live active displays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedMonitorPlan {
    /// Resolved `mstsc /l` IDs in order (index 0 = remote primary).
    pub mstsc_ids: Vec<u32>,
    /// Whether `use multimon:i:1` should be enabled.
    pub use_multimon: bool,
    /// Formatted `selectedmonitors:s:` value (if multi-monitor subset is targeted).
    pub selectedmonitors: Option<String>,
    /// Computed `winposstr:s:` value when targeting windowed or single-monitor placement.
    pub winposstr: Option<String>,
    /// True if all pinned targets matched live hardware and passed contiguity.
    pub exact_hardware_match: bool,
    /// Human-readable explanation of how resolution succeeded or fell back.
    pub reason: String,
    pub contiguity: ContiguityResult,
    pub mixed_dpi: MixedDpiAdvisory,
}

/// Resolve a [`MonitorBinding`] against the current live Windows displays.
pub fn resolve_binding(
    binding: &MonitorBinding,
    live_displays: &[DisplayInfo],
) -> ResolvedMonitorPlan {
    if live_displays.is_empty() {
        return ResolvedMonitorPlan {
            mstsc_ids: Vec::new(),
            use_multimon: false,
            selectedmonitors: None,
            winposstr: None,
            exact_hardware_match: false,
            reason: "No active displays detected".to_owned(),
            contiguity: ContiguityResult {
                is_contiguous: true,
                selected_count: 0,
                connected_component_count: 0,
            },
            mixed_dpi: MixedDpiAdvisory {
                has_mixed_dpi: false,
                has_mismatched_resolution: false,
                scales: Vec::new(),
            },
        };
    }

    let mut matched: Vec<&DisplayInfo> = Vec::new();
    let mut used_ids: Vec<u32> = Vec::new();

    for target in &binding.targets {
        if let Some(found) = match_target(target, live_displays, &used_ids) {
            used_ids.push(found.mstsc_id);
            matched.push(found);
        }
    }

    let all_matched = !binding.targets.is_empty() && matched.len() == binding.targets.len();
    let matched_contiguity = check_contiguity(&matched);

    let (chosen, exact_hardware_match, reason) = if all_matched && matched_contiguity.is_contiguous
    {
        (
            matched,
            true,
            format!(
                "Matched all {} pinned physical display(s)",
                binding.targets.len()
            ),
        )
    } else {
        let fallback_reason = if binding.targets.is_empty() {
            format!("Applied spatial rule {:?}", binding.fallback)
        } else if !all_matched {
            format!(
                "Only {}/{} pinned displays are connected; applied fallback {:?}",
                matched.len(),
                binding.targets.len(),
                binding.fallback
            )
        } else {
            format!(
                "Matched displays are non-contiguous ({} disconnected groups); applied fallback {:?}",
                matched_contiguity.connected_component_count, binding.fallback
            )
        };
        let fallback_displays = apply_fallback(binding.fallback, live_displays);
        (fallback_displays, false, fallback_reason)
    };

    let contiguity = check_contiguity(&chosen);
    let mixed_dpi = analyze_mixed_dpi(&chosen);
    let mstsc_ids: Vec<u32> = chosen.iter().map(|d| d.mstsc_id).collect();

    let (use_multimon, selectedmonitors, winposstr) = match binding.window_mode {
        WindowMode::Fullscreen => {
            if mstsc_ids.is_empty() {
                (false, None, None)
            } else {
                let list = mstsc_ids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                // Setting `use multimon:i:1` alongside `selectedmonitors:s:` works cleanly for both
                // 1-monitor fullscreen pinning (to a non-primary monitor) and multi-monitor subsets.
                let primary_winpos = chosen.first().map(|d| WinPosStr::on_display(d, true).format_value());
                (true, Some(list), primary_winpos)
            }
        }
        WindowMode::Windowed => {
            let wp = chosen
                .first()
                .map(|d| WinPosStr::on_display(d, false).format_value());
            (false, None, wp)
        }
        WindowMode::WindowedMaximized => {
            let wp = chosen
                .first()
                .map(|d| WinPosStr::on_display(d, true).format_value());
            (false, None, wp)
        }
    };

    ResolvedMonitorPlan {
        mstsc_ids,
        use_multimon,
        selectedmonitors,
        winposstr,
        exact_hardware_match,
        reason,
        contiguity,
        mixed_dpi,
    }
}

fn match_target<'a>(
    target: &MonitorTarget,
    live: &'a [DisplayInfo],
    used_ids: &[u32],
) -> Option<&'a DisplayInfo> {
    // 1. Exact monitorDevicePath match (strongest, survives sleep/dock/driver resets).
    if let Some(target_path) = target
        .monitor_device_path
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        && let Some(found) = live.iter().find(|d| {
            !used_ids.contains(&d.mstsc_id)
                && d.monitor_device_path
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(target_path))
        })
    {
        return Some(found);
    }

    // 2. EDID vendor + product + friendly name match.
    if let (Some(tv), Some(tp)) = (target.edid_vendor_id, target.edid_product_id)
        && (tv != 0 || tp != 0)
        && let Some(found) = live.iter().find(|d| {
            !used_ids.contains(&d.mstsc_id)
                && d.edid_vendor_id == Some(tv)
                && d.edid_product_id == Some(tp)
                && target
                    .friendly_name
                    .as_deref()
                    .is_none_or(|n| d.friendly_name.eq_ignore_ascii_case(n))
        })
    {
        return Some(found);
    }

    // 3. Friendly name + resolution match (helpful for virtual/RDP displays without EDID).
    if let Some(name) = target.friendly_name.as_deref().filter(|s| !s.is_empty())
        && let Some(found) = live.iter().find(|d| {
            !used_ids.contains(&d.mstsc_id)
                && d.friendly_name.eq_ignore_ascii_case(name)
                && target
                    .preferred_width
                    .is_none_or(|w| d.bounds.width() == w)
                && target
                    .preferred_height
                    .is_none_or(|h| d.bounds.height() == h)
        })
    {
        return Some(found);
    }

    None
}

fn apply_fallback(rule: FallbackRule, live: &[DisplayInfo]) -> Vec<&DisplayInfo> {
    let mut sorted_x: Vec<&DisplayInfo> = live.iter().collect();
    sorted_x.sort_by_key(|d| (d.bounds.left, d.bounds.top, d.mstsc_id));

    match rule {
        FallbackRule::PrimaryOnly => live
            .iter()
            .find(|d| d.is_primary)
            .or_else(|| live.first())
            .into_iter()
            .collect(),
        FallbackRule::Leftmost { count } => {
            let take = count.max(1).min(sorted_x.len());
            sorted_x.into_iter().take(take).collect()
        }
        FallbackRule::Rightmost { count } => {
            let take = count.max(1).min(sorted_x.len());
            let skip = sorted_x.len().saturating_sub(take);
            sorted_x.into_iter().skip(skip).collect()
        }
        FallbackRule::AllExternal => {
            let ext: Vec<&DisplayInfo> = sorted_x.iter().copied().filter(|d| !d.is_internal).collect();
            if !ext.is_empty() && check_contiguity(&ext).is_contiguous {
                ext
            } else {
                apply_fallback(FallbackRule::PrimaryOnly, live)
            }
        }
        FallbackRule::AllMonitors => sorted_x,
    }
}

/// Target display selection for live RDP session moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveTarget {
    /// Cycle to the next physical display to the right (wrapping around left-to-right).
    Next,
    /// Cycle to the previous physical display to the left (wrapping around left-to-right).
    Prev,
    /// Jump directly to a specific zero-based `mstsc /l` monitor ID.
    MonitorId(u32),
}

/// Sort active displays in natural physical left-to-right, top-to-bottom order.
pub fn ordered_displays_spatial(displays: &[DisplayInfo]) -> Vec<&DisplayInfo> {
    let mut sorted: Vec<&DisplayInfo> = displays.iter().collect();
    sorted.sort_by_key(|d| (d.bounds.left, d.bounds.top, d.mstsc_id));
    sorted
}

/// Resolve the target display for a live session move given the session's current display.
pub fn select_target_display(
    displays: &[DisplayInfo],
    current_mstsc_id: Option<u32>,
    target: MoveTarget,
) -> Result<&DisplayInfo, String> {
    if displays.is_empty() {
        return Err("No active Windows displays detected.".to_owned());
    }

    match target {
        MoveTarget::MonitorId(id) => displays.iter().find(|d| d.mstsc_id == id).ok_or_else(|| {
            let valid: Vec<String> = ordered_displays_spatial(displays)
                .iter()
                .map(|d| format!("{} ({})", d.mstsc_id, d.friendly_name))
                .collect();
            format!(
                "Display mstsc_id={id} not found. Active displays: {}",
                valid.join(", ")
            )
        }),
        MoveTarget::Next | MoveTarget::Prev => {
            if displays.len() < 2 {
                return Err(
                    "Only 1 active display detected; connect 2+ displays to move sessions between monitors."
                        .to_owned(),
                );
            }
            let ordered = ordered_displays_spatial(displays);
            let len = ordered.len();
            let cur_idx = current_mstsc_id
                .and_then(|cur| ordered.iter().position(|d| d.mstsc_id == cur));
            let next_idx = match (cur_idx, target) {
                (Some(idx), MoveTarget::Next) => (idx + 1) % len,
                (Some(idx), MoveTarget::Prev) => (idx + len - 1) % len,
                (None, MoveTarget::Next) => 0,
                (None, MoveTarget::Prev) => len - 1,
                (_, MoveTarget::MonitorId(_)) => unreachable!(),
            };
            Ok(ordered[next_idx])
        }
    }
}

/// Return `mstsc_id`s of displays significantly overlapped by `rect`.
///
/// Requires at least a `32x32` pixel intersection so Windows 11's 7–16 px DWM invisible resize
/// border on a maximized single-monitor window never produces a false multi-monitor overlap.
/// Falls back to the single largest-overlap display for tiny windows.
pub fn significant_overlapping_mstsc_ids(rect: &Rect, live: &[DisplayInfo]) -> Vec<u32> {
    const MIN_OVERLAP_PX: i32 = 32;

    let mut ids = Vec::new();
    let mut best_fallback: Option<(i64, u32)> = None;

    for d in live {
        let ow = (rect.right.min(d.bounds.right) - rect.left.max(d.bounds.left)).max(0);
        let oh = (rect.bottom.min(d.bounds.bottom) - rect.top.max(d.bounds.top)).max(0);
        if ow >= MIN_OVERLAP_PX && oh >= MIN_OVERLAP_PX {
            ids.push(d.mstsc_id);
        } else if ow > 0 && oh > 0 {
            let area = i64::from(ow) * i64::from(oh);
            if best_fallback.is_none_or(|(best_area, _)| area > best_area) {
                best_fallback = Some((area, d.mstsc_id));
            }
        }
    }

    if ids.is_empty()
        && let Some((_, id)) = best_fallback
    {
        ids.push(id);
    }
    ids
}

/// True if `rect` covers the entire physical bounds of `display` within a ±4 px DPI tolerance.
pub fn is_rect_covering_display(rect: &Rect, display: &DisplayInfo) -> bool {
    const TOLERANCE_PX: i32 = 4;
    rect.left <= display.bounds.left + TOLERANCE_PX
        && rect.top <= display.bounds.top + TOLERANCE_PX
        && rect.right >= display.bounds.right - TOLERANCE_PX
        && rect.bottom >= display.bounds.bottom - TOLERANCE_PX
}

/// Compute a safe, centered windowed rectangle squarely inside `target_work_area`.
///
/// When `inset_for_restore` is `true` (used during fullscreen-exit -> move -> re-fullscreen
/// transitions), ensures at least a 48 px margin around the window so it never straddles an
/// adjacent monitor edge across mismatched resolutions or DPI scales.
pub fn compute_windowed_rect_on_display(
    current: &Rect,
    target_work_area: &Rect,
    inset_for_restore: bool,
) -> Rect {
    let work_w = target_work_area.width().max(320);
    let work_h = target_work_area.height().max(240);
    let margin = if inset_for_restore { 96 } else { 0 };
    let max_w = (work_w - margin).max(work_w.min(480));
    let max_h = (work_h - margin).max(work_h.min(320));

    let desired_w = if inset_for_restore {
        (work_w * 4 / 5).clamp(work_w.min(480), max_w)
    } else {
        current.width().clamp(work_w.min(480), max_w)
    };
    let desired_h = if inset_for_restore {
        (work_h * 4 / 5).clamp(work_h.min(320), max_h)
    } else {
        current.height().clamp(work_h.min(320), max_h)
    };

    let left = target_work_area.left + (work_w - desired_w) / 2;
    let top = target_work_area.top + (work_h - desired_h) / 2;
    Rect::new(left, top, left + desired_w, top + desired_h)
}

/// Parse a comma-separated `selectedmonitors:s:` string into zero-based monitor IDs.
pub fn parse_selected_monitors(raw: &str) -> Result<Vec<u32>, String> {
    let mut ids = Vec::new();
    for token in raw.split(',') {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        let id = trimmed
            .parse::<u32>()
            .map_err(|_| format!("invalid monitor ID '{trimmed}'"))?;
        ids.push(id);
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_display(id: u32, left: i32, top: i32, w: i32, h: i32, scale: u32, path: &str) -> DisplayInfo {
        DisplayInfo {
            mstsc_id: id,
            gdi_device_name: format!(r"\\.\DISPLAY{}", id + 1),
            friendly_name: format!("Monitor {id}"),
            monitor_device_path: Some(path.to_owned()),
            edid_vendor_id: Some(0x10AC),
            edid_product_id: Some(u16::try_from(0xD000 + id).unwrap()),
            adapter_luid_high: 0,
            adapter_luid_low: 1,
            target_id: Some(id),
            bounds: Rect::new(left, top, left + w, top + h),
            work_area: Rect::new(left, top, left + w, top + h - 40),
            dpi_x: (96 * scale) / 100,
            dpi_y: (96 * scale) / 100,
            scale_percent: scale,
            is_primary: left == 0 && top == 0,
            is_internal: false,
        }
    }

    #[test]
    fn contiguity_detects_adjacent_vs_gapped_and_corner_touch() {
        let d0 = mk_display(0, 0, 0, 2560, 1440, 100, "p0");
        let d1 = mk_display(1, 2560, 0, 2560, 1440, 100, "p1");
        let d2 = mk_display(2, 5120, 0, 2560, 1440, 100, "p2");
        let corner = mk_display(3, 2560, 1440, 1920, 1080, 100, "p3");

        assert!(check_contiguity(&[&d0, &d1]).is_contiguous);
        assert!(check_contiguity(&[&d0, &d1, &d2]).is_contiguous);
        assert!(!check_contiguity(&[&d0, &d2]).is_contiguous);
        assert!(!check_contiguity(&[&d0, &corner]).is_contiguous);
    }

    #[test]
    fn resolves_drifted_mstsc_ids_by_stable_device_path_and_preserves_remote_primary() {
        // Suppose monitor IDs shifted after dock: old monitor A is now mstsc_id=2, old monitor B is now mstsc_id=1.
        let d0 = mk_display(0, -1920, 0, 1920, 1080, 125, r"\\?\DISPLAY#LGD#laptop");
        let d1 = mk_display(1, 0, 0, 2560, 1440, 100, r"\\?\DISPLAY#DEL#right");
        let d2 = mk_display(2, 2560, 0, 2560, 1440, 100, r"\\?\DISPLAY#DEL#far_right");
        let live = vec![d0, d1.clone(), d2.clone()];

        let binding = MonitorBinding {
            // User wants d2 as remote primary (index 0), plus d1.
            targets: vec![d2.to_target(), d1.to_target()],
            fallback: FallbackRule::PrimaryOnly,
            window_mode: WindowMode::Fullscreen,
            host_hint: None,
        };

        let plan = resolve_binding(&binding, &live);
        assert!(plan.exact_hardware_match);
        assert_eq!(plan.mstsc_ids, vec![2, 1]);
        assert_eq!(plan.selectedmonitors.as_deref(), Some("2,1"));
        assert!(plan.use_multimon);
        assert!(plan.contiguity.is_contiguous);
    }

    #[test]
    fn falls_back_when_pinned_monitors_are_non_contiguous() {
        let d0 = mk_display(0, 0, 0, 1920, 1080, 100, "p0");
        let d1 = mk_display(1, 1920, 0, 1920, 1080, 100, "p1");
        let d2 = mk_display(2, 3840, 0, 1920, 1080, 100, "p2");
        let live = vec![d0.clone(), d1, d2.clone()];

        let binding = MonitorBinding {
            targets: vec![d0.to_target(), d2.to_target()],
            fallback: FallbackRule::Leftmost { count: 2 },
            window_mode: WindowMode::Fullscreen,
            host_hint: None,
        };

        let plan = resolve_binding(&binding, &live);
        assert!(!plan.exact_hardware_match);
        assert_eq!(plan.mstsc_ids, vec![0, 1]);
        assert!(plan.contiguity.is_contiguous);
    }

    #[test]
    fn winposstr_parses_formats_and_detects_offscreen() {
        let wp = WinPosStr::parse("0,1,100,100,1500,900").unwrap();
        assert_eq!(wp.format_value(), "0,1,100,100,1500,900");
        let d0 = mk_display(0, 0, 0, 1920, 1080, 100, "p0");
        assert!(wp.is_visible_on(std::slice::from_ref(&d0)));

        let offscreen = WinPosStr::parse("0,1,4000,100,5200,900").unwrap();
        assert!(!offscreen.is_visible_on(&[d0]));
    }

    #[test]
    fn spatial_cycling_respects_physical_left_to_right_order_and_wraps() {
        // Primary monitor (id=0) sits in the middle; id=2 is on the left (x=-2560); id=1 is on the right.
        let d0 = mk_display(0, 0, 0, 2560, 1440, 100, "mid");
        let d1 = mk_display(1, 2560, 0, 1920, 1080, 100, "right");
        let d2 = mk_display(2, -2560, 0, 2560, 1440, 125, "left");
        let live = vec![d0, d1, d2];

        let ordered_ids: Vec<u32> = ordered_displays_spatial(&live)
            .iter()
            .map(|d| d.mstsc_id)
            .collect();
        assert_eq!(ordered_ids, vec![2, 0, 1]);

        assert_eq!(select_target_display(&live, Some(2), MoveTarget::Next).unwrap().mstsc_id, 0);
        assert_eq!(select_target_display(&live, Some(0), MoveTarget::Next).unwrap().mstsc_id, 1);
        assert_eq!(select_target_display(&live, Some(1), MoveTarget::Next).unwrap().mstsc_id, 2);
        assert_eq!(select_target_display(&live, Some(2), MoveTarget::Prev).unwrap().mstsc_id, 1);
        assert_eq!(select_target_display(&live, Some(0), MoveTarget::Prev).unwrap().mstsc_id, 2);
        assert_eq!(select_target_display(&live, Some(0), MoveTarget::MonitorId(1)).unwrap().mstsc_id, 1);
        assert!(select_target_display(&live, Some(0), MoveTarget::MonitorId(9)).is_err());
    }

    #[test]
    fn single_monitor_cycling_returns_clear_error() {
        let live = vec![mk_display(0, 0, 0, 1920, 1080, 100, "only")];
        assert!(select_target_display(&live, Some(0), MoveTarget::Next).is_err());
        assert!(select_target_display(&live, Some(0), MoveTarget::Prev).is_err());
        assert_eq!(select_target_display(&live, Some(0), MoveTarget::MonitorId(0)).unwrap().mstsc_id, 0);
    }

    #[test]
    fn significant_overlap_ignores_dwm_invisible_border_overhang() {
        let d0 = mk_display(0, 0, 0, 1920, 1080, 100, "left");
        let d1 = mk_display(1, 1920, 0, 2560, 1440, 100, "right");
        let live = vec![d0.clone(), d1.clone()];

        // Maximized window on d0 with 8px DWM invisible border spilling into d1 (1920..1928)
        let maximized_d0 = Rect::new(-8, -8, 1928, 1048);
        assert_eq!(significant_overlapping_mstsc_ids(&maximized_d0, &live), vec![0]);

        // True multi-monitor span across both displays
        let spanned = Rect::new(0, 0, 4480, 1080);
        assert_eq!(significant_overlapping_mstsc_ids(&spanned, &live), vec![0, 1]);

        // Fullscreen coverage check with ±4px tolerance
        assert!(is_rect_covering_display(&Rect::new(0, 0, 1920, 1080), &d0));
        assert!(is_rect_covering_display(&Rect::new(2, 2, 1918, 1078), &d0));
        assert!(!is_rect_covering_display(&Rect::new(0, 0, 1920, 1040), &d0));
    }

    #[test]
    fn windowed_rect_centers_cleanly_inside_smaller_or_portrait_monitor() {
        let huge_src = Rect::new(0, 0, 3840, 2160);
        let portrait_work = Rect::new(2560, 0, 2560 + 1080, 1880);

        let restored = compute_windowed_rect_on_display(&huge_src, &portrait_work, true);
        assert!(restored.left >= portrait_work.left + 40);
        assert!(restored.right <= portrait_work.right - 40);
        assert!(restored.top >= portrait_work.top + 40);
        assert!(restored.bottom <= portrait_work.bottom - 40);
    }
}

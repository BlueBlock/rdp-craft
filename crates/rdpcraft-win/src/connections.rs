//! Recent, pinned, and watched `.rdp` connection discovery for the Editor Quick-Switcher and
//! pure-Win32 Tray Watcher `Quick Launch` submenu.
//!
//! Stores per-user recent `.rdp` file paths locally in `%APPDATA%\RdpCraft\recent.json` (zero
//! credentials, zero network I/O) and merges them with `%APPDATA%\RdpCraft\bindings.toml` and any
//! GPO/user `WatchedDirectories`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use rdpcraft_core::display::WindowMode;
use rdpcraft_core::policy::{BindingsStore, EffectivePolicy};
use serde::{Deserialize, Serialize};

use crate::gpo::load_bindings_store;
use crate::paths::user_recent_path;

/// Maximum number of recent `.rdp` file paths persisted in `recent.json`.
pub const MAX_RECENT_FILES: usize = 25;

/// Upper bound on `.rdp` files scanned across `WatchedDirectories` to keep UI/tray instant.
const MAX_WATCHED_SCAN_FILES: usize = 60;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RecentStore {
    #[serde(default = "default_recent_schema")]
    schema_version: u32,
    #[serde(default)]
    paths: Vec<String>,
}

const fn default_recent_schema() -> u32 {
    1
}

/// Unified connection row surfaced in the Editor **Connections** modal and Tray **Quick Launch** menu.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionEntry {
    pub name: String,
    pub path: String,
    pub parent_dir: String,
    pub exists: bool,
    pub is_pinned: bool,
    pub is_recent: bool,
    pub is_watched: bool,
    pub pinned_monitor_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_mode: Option<WindowMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_hint: Option<String>,
}

/// Record an `.rdp` file path at the front of `%APPDATA%\RdpCraft\recent.json` (best-effort).
pub fn record_recent_file(path: &Path) {
    let normalized = display_clean_path(path);
    if normalized.is_empty() {
        return;
    }
    let store_path = user_recent_path();
    let mut store = load_recent_store_from(&store_path);
    push_recent_path(&mut store.paths, &normalized, MAX_RECENT_FILES);
    let _ = save_recent_store_to(&store_path, &store);
}

/// Remove a specific `.rdp` file path from `%APPDATA%\RdpCraft\recent.json`.
pub fn remove_recent_file(path: &Path) -> Result<(), String> {
    let target_key = BindingsStore::normalize_path_key(path);
    let store_path = user_recent_path();
    let mut store = load_recent_store_from(&store_path);
    store
        .paths
        .retain(|p| BindingsStore::normalize_path_key(Path::new(p)) != target_key);
    save_recent_store_to(&store_path, &store)
}

/// Return a deduplicated, prioritized list of recent, pinned, and watched `.rdp` connections.
pub fn list_connections(policy: &EffectivePolicy) -> Vec<ConnectionEntry> {
    let recent = load_recent_store_from(&user_recent_path()).paths;
    let bindings = load_bindings_store().unwrap_or_default();
    let watched = scan_watched_rdp_paths(&policy.watched_directories.value);
    merge_connections(&recent, &bindings, &watched, Path::is_file)
}

/// Escape `&` characters for Win32 `AppendMenuW` labels and strip control characters.
pub fn format_win32_menu_label(label: &str) -> String {
    let mut out = String::with_capacity(label.len() + 4);
    for ch in label.chars() {
        if ch.is_control() {
            continue;
        }
        if ch == '&' {
            out.push_str("&&");
        } else {
            out.push(ch);
        }
    }
    out
}

fn display_clean_path(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy();
    raw.strip_prefix(r"\\?\").unwrap_or(&raw).trim().to_owned()
}

fn push_recent_path(paths: &mut Vec<String>, candidate: &str, cap: usize) {
    let key = BindingsStore::normalize_path_key(Path::new(candidate));
    paths.retain(|existing| BindingsStore::normalize_path_key(Path::new(existing)) != key);
    paths.insert(0, candidate.to_owned());
    if paths.len() > cap {
        paths.truncate(cap);
    }
}

fn load_recent_store_from(path: &Path) -> RecentStore {
    let Ok(raw) = fs::read_to_string(path) else {
        return RecentStore::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_recent_store_to(path: &Path, store: &RecentStore) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(store)
        .map_err(|e| format!("failed to serialize recent.json: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, text)
        .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path)
        .map_err(|e| format!("failed to replace {}: {e}", path.display()))?;
    Ok(())
}

fn scan_watched_rdp_paths(dirs: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in dirs {
        if out.len() >= MAX_WATCHED_SCAN_FILES {
            break;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if out.len() >= MAX_WATCHED_SCAN_FILES {
                break;
            }
            let p = entry.path();
            if p.is_file()
                && p.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rdp"))
            {
                out.push(p);
            }
        }
    }
    out
}

fn merge_connections<F>(
    recent_paths: &[String],
    bindings: &BindingsStore,
    watched_paths: &[PathBuf],
    exists_fn: F,
) -> Vec<ConnectionEntry>
where
    F: Fn(&Path) -> bool,
{
    let mut map: BTreeMap<String, (usize, ConnectionEntry)> = BTreeMap::new();

    for (idx, raw) in recent_paths.iter().enumerate() {
        let p = Path::new(raw);
        let key = BindingsStore::normalize_path_key(p);
        let mut entry = build_base_entry(p, raw, exists_fn(p));
        entry.is_recent = true;
        map.entry(key).or_insert((idx, entry));
    }

    for (norm_key, binding) in &bindings.bindings {
        let p = Path::new(norm_key);
        let entry_slot = map.entry(norm_key.clone()).or_insert_with(|| {
            (
                usize::MAX - 2,
                build_base_entry(p, norm_key, exists_fn(p)),
            )
        });
        entry_slot.1.is_pinned = true;
        entry_slot.1.pinned_monitor_count = binding.targets.len();
        entry_slot.1.window_mode = Some(binding.window_mode);
        if entry_slot.1.host_hint.is_none() {
            entry_slot.1.host_hint.clone_from(&binding.host_hint);
        }
    }

    for wpath in watched_paths {
        let clean = {
            let s = wpath.to_string_lossy();
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned()
        };
        let key = BindingsStore::normalize_path_key(wpath);
        let entry_slot = map.entry(key).or_insert_with(|| {
            (
                usize::MAX - 1,
                build_base_entry(wpath, &clean, exists_fn(wpath)),
            )
        });
        entry_slot.1.is_watched = true;
    }

    let mut rows: Vec<(usize, ConnectionEntry)> = map.into_values().collect();
    rows.sort_by(|(rank_a, a), (rank_b, b)| {
        b.exists
            .cmp(&a.exists)
            .then_with(|| rank_a.cmp(rank_b))
            .then_with(|| b.is_pinned.cmp(&a.is_pinned))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    rows.into_iter().map(|(_, entry)| entry).collect()
}

fn build_base_entry(path: &Path, display_path: &str, exists: bool) -> ConnectionEntry {
    let name = path.file_name().map_or_else(
        || display_path.to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let parent_dir = path
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    ConnectionEntry {
        name,
        path: display_path.to_owned(),
        parent_dir,
        exists,
        is_pinned: false,
        is_recent: false,
        is_watched: false,
        pinned_monitor_count: 0,
        window_mode: None,
        host_hint: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdpcraft_core::display::{FallbackRule, MonitorBinding, MonitorTarget};

    #[test]
    fn recent_push_deduplicates_case_insensitively_and_caps_len() {
        let mut paths = vec![
            r"C:\Connections\alpha.rdp".to_owned(),
            r"C:\Connections\beta.rdp".to_owned(),
        ];
        push_recent_path(&mut paths, r"c:\connections\BETA.rdp", 2);
        assert_eq!(
            paths,
            vec![
                r"c:\connections\BETA.rdp".to_owned(),
                r"C:\Connections\alpha.rdp".to_owned()
            ]
        );
        push_recent_path(&mut paths, r"C:\Connections\gamma.rdp", 2);
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0], r"C:\Connections\gamma.rdp");
    }

    #[test]
    fn merges_recent_pinned_and_watched_without_duplicates_and_orders_existing_first() {
        let recent = vec![
            r"C:\Connections\jump01.rdp".to_owned(),
            r"C:\Connections\gone.rdp".to_owned(),
        ];
        let mut store = BindingsStore::default();
        store.bindings.insert(
            r"c:\connections\jump01.rdp".to_owned(),
            MonitorBinding {
                targets: vec![MonitorTarget {
                    edid_vendor_id: Some(0x10AC),
                    edid_product_id: Some(0xA123),
                    monitor_device_path: None,
                    friendly_name: Some("DELL U2723QE".to_owned()),
                    preferred_width: Some(2560),
                    preferred_height: Some(1440),
                }],
                fallback: FallbackRule::PrimaryOnly,
                window_mode: WindowMode::Fullscreen,
                host_hint: Some("jump01.example.invalid".to_owned()),
            },
        );
        store.bindings.insert(
            r"c:\connections\lab02.rdp".to_owned(),
            MonitorBinding::default(),
        );
        let watched = vec![
            PathBuf::from(r"C:\Connections\jump01.rdp"),
            PathBuf::from(r"C:\Connections\watched03.rdp"),
        ];

        let merged = merge_connections(&recent, &store, &watched, |p| {
            !p.to_string_lossy().to_ascii_lowercase().contains("gone")
        });

        assert_eq!(merged.len(), 4);
        assert_eq!(merged[0].name, "jump01.rdp");
        assert!(merged[0].is_recent && merged[0].is_pinned && merged[0].is_watched);
        assert_eq!(merged[0].pinned_monitor_count, 1);
        assert_eq!(merged[1].name, "lab02.rdp");
        assert_eq!(merged[2].name, "watched03.rdp");
        assert_eq!(merged[3].name, "gone.rdp");
        assert!(!merged[3].exists);
    }

    #[test]
    fn win32_menu_label_escapes_ampersands_and_strips_controls() {
        assert_eq!(format_win32_menu_label("R&D\r\nJump.rdp"), "R&&DJump.rdp");
    }
}

//! Standard Windows file paths for `RdpCraft` user configuration, bindings, and sidecars.

use std::path::{Path, PathBuf};

/// Return `%APPDATA%\RdpCraft` (falling back to `.rdpcraft` in current directory if unset).
pub fn user_config_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA")
        && !appdata.trim().is_empty()
    {
        return PathBuf::from(appdata).join("RdpCraft");
    }
    PathBuf::from(".rdpcraft")
}

/// Path to `%APPDATA%\RdpCraft\config.toml`.
pub fn user_config_path() -> PathBuf {
    user_config_dir().join("config.toml")
}

/// Path to `%APPDATA%\RdpCraft\bindings.toml`.
pub fn user_bindings_path() -> PathBuf {
    user_config_dir().join("bindings.toml")
}

/// Path to `%APPDATA%\RdpCraft\recent.json`.
pub fn user_recent_path() -> PathBuf {
    user_config_dir().join("recent.json")
}

/// Path to optional portable sidecar `<file>.rdp.toml` next to an `.rdp` file.
pub fn sidecar_path_for(rdp_path: &Path) -> PathBuf {
    let mut os = rdp_path.as_os_str().to_os_string();
    os.push(".toml");
    PathBuf::from(os)
}

/// Default Windows `mstsc.exe` user template (`%USERPROFILE%\Documents\Default.rdp`).
pub fn default_mstsc_rdp_path() -> Option<PathBuf> {
    let profile = std::env::var("USERPROFILE").ok()?;
    let candidate = PathBuf::from(profile).join("Documents").join("Default.rdp");
    candidate.is_file().then_some(candidate)
}

/// Locate a Windows System32 executable cleanly via `%SystemRoot%`.
pub fn system32_exe(name: &str) -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    PathBuf::from(root).join("System32").join(name)
}

/// Path to the 24-hour update check cache (`%LOCALAPPDATA%\RdpCraft\update-cache.json`).
pub fn update_cache_path() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        return PathBuf::from(local)
            .join("RdpCraft")
            .join("update-cache.json");
    }
    std::env::temp_dir().join("RdpCraft").join("update-cache.json")
}

/// Per-machine editor window position, size, and monitor placement (`%LOCALAPPDATA%\RdpCraft\window-state.json`).
pub fn editor_window_state_path() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        return PathBuf::from(local)
            .join("RdpCraft")
            .join("window-state.json");
    }
    std::env::temp_dir()
        .join("RdpCraft")
        .join("window-state.json")
}

/// Writable per-user `WebView2` user-data directory (`%LOCALAPPDATA%\RdpCraft\WebView2`).
///
/// Explicitly passing this to `wry::WebContext` prevents `Edge WebView2` from attempting to
/// create `rdpcraft.exe.WebView2` inside a read-only `C:\Program Files\RdpCraft` directory.
pub fn webview2_data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        return PathBuf::from(local).join("RdpCraft").join("WebView2");
    }
    std::env::temp_dir().join("RdpCraft").join("WebView2")
}

/// Writable per-user directory for SHA-256 verified update installers (`%LOCALAPPDATA%\RdpCraft\updates`).
pub fn updates_cache_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        return PathBuf::from(local).join("RdpCraft").join("updates");
    }
    std::env::temp_dir().join("RdpCraft").join("updates")
}

//! Windows Group Policy (`HKLM` > `HKCU`) registry reader and local TOML config/bindings loader.

use std::fs;
use std::path::Path;

use rdpcraft_core::policy::{BindingsStore, EffectivePolicy, PolicyLayer, SidecarBinding};

use crate::paths::{sidecar_path_for, user_bindings_path, user_config_path};

/// Registry subkey path under both `HKLM` and `HKCU` for `RdpCraft` Group Policy settings.
pub const GPO_SUBKEY: &str = r"Software\Policies\RdpCraft";

/// Raw snapshot of all three policy input layers alongside the merged [`EffectivePolicy`].
#[derive(Debug, Clone)]
pub struct LoadedPolicySet {
    pub hklm: PolicyLayer,
    pub hkcu: PolicyLayer,
    pub user: PolicyLayer,
    pub effective: EffectivePolicy,
    pub user_config_warning: Option<String>,
}

/// Load `HKLM`, `HKCU`, and `%APPDATA%\RdpCraft\config.toml`, returning the merged [`EffectivePolicy`].
pub fn load_effective_policy() -> LoadedPolicySet {
    let hklm = read_gpo_layer(true);
    let hkcu = read_gpo_layer(false);
    let (user, user_config_warning) = load_user_config();
    let effective = EffectivePolicy::merge(&hklm, &hkcu, &user);

    LoadedPolicySet {
        hklm,
        hkcu,
        user,
        effective,
        user_config_warning,
    }
}

/// Load `%APPDATA%\RdpCraft\bindings.toml` (returning empty store if absent).
pub fn load_bindings_store() -> Result<BindingsStore, String> {
    let path = user_bindings_path();
    if !path.is_file() {
        return Ok(BindingsStore::default());
    }
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("invalid TOML in {}: {e}", path.display()))
}

/// Atomically persist `%APPDATA%\RdpCraft\bindings.toml`.
pub fn save_bindings_store(store: &BindingsStore) -> Result<(), String> {
    let path = user_bindings_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let body = toml::to_string_pretty(store)
        .map_err(|e| format!("failed to serialize bindings store: {e}"))?;
    let tmp = path.with_extension("toml.tmp");
    fs::write(&tmp, body).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &path)
        .map_err(|e| format!("failed to replace {}: {e}", path.display()))?;
    Ok(())
}

/// Load an optional adjacent `<file>.rdp.toml` sidecar if present.
pub fn load_sidecar_binding(rdp_path: &Path) -> Result<Option<SidecarBinding>, String> {
    let path = sidecar_path_for(rdp_path);
    if !path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read sidecar {}: {e}", path.display()))?;
    let parsed: SidecarBinding = toml::from_str(&text)
        .map_err(|e| format!("invalid TOML in sidecar {}: {e}", path.display()))?;
    Ok(Some(parsed))
}

/// Export an opt-in portable `<file>.rdp.toml` sidecar beside an `.rdp` file.
pub fn save_sidecar_binding(rdp_path: &Path, sidecar: &SidecarBinding) -> Result<std::path::PathBuf, String> {
    let path = sidecar_path_for(rdp_path);
    let body = toml::to_string_pretty(sidecar)
        .map_err(|e| format!("failed to serialize sidecar: {e}"))?;
    fs::write(&path, body).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(path)
}

/// Atomically persist user preferences into `%APPDATA%\RdpCraft\config.toml`.
pub fn save_user_config_layer(layer: &PolicyLayer) -> Result<(), String> {
    let path = user_config_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let body = toml::to_string_pretty(layer)
        .map_err(|e| format!("failed to serialize user config: {e}"))?;
    let tmp = path.with_extension("toml.tmp");
    fs::write(&tmp, body).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    let _ = fs::remove_file(&path);
    fs::rename(&tmp, &path)
        .map_err(|e| format!("failed to replace {}: {e}", path.display()))?;
    Ok(())
}

fn load_user_config() -> (PolicyLayer, Option<String>) {
    let path = user_config_path();
    if !path.is_file() {
        return (PolicyLayer::default(), None);
    }
    match fs::read_to_string(&path) {
        Ok(text) => match toml::from_str::<PolicyLayer>(&text) {
            Ok(layer) => (layer, None),
            Err(err) => (
                PolicyLayer::default(),
                Some(format!("Invalid user config {}: {err}", path.display())),
            ),
        },
        Err(err) => (
            PolicyLayer::default(),
            Some(format!("Unable to read user config {}: {err}", path.display())),
        ),
    }
}

#[cfg(windows)]
fn read_gpo_layer(is_hklm: bool) -> PolicyLayer {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW,
    };
    use windows::core::PCWSTR;

    let root = if is_hklm {
        HKEY_LOCAL_MACHINE
    } else {
        HKEY_CURRENT_USER
    };
    let subkey_wide = to_wide_null(GPO_SUBKEY);
    let mut hkey = HKEY::default();

    let rc = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(subkey_wide.as_ptr()),
            Some(0),
            KEY_READ,
            &raw mut hkey,
        )
    };
    if rc != ERROR_SUCCESS {
        return PolicyLayer::default();
    }

    let layer = PolicyLayer {
        rdp_sign_cert_thumbprint: reg_read_string(hkey, "RdpSignCertThumbprint"),
        allowed_signing_thumbprints: reg_read_multi_string(hkey, "AllowedSigningThumbprints"),
        require_signed_rdp: reg_read_bool(hkey, "RequireSignedRdp"),
        display_keys_only: reg_read_bool(hkey, "DisplayKeysOnly"),
        enforced_rdp_keys: reg_read_multi_string(hkey, "EnforcedRdpKeys"),
        default_template_path: reg_read_string(hkey, "DefaultTemplatePath"),
        watched_directories: reg_read_multi_string(hkey, "WatchedDirectories"),
        tray_auto_start: reg_read_bool(hkey, "TrayAutoStart"),
        disable_live_window_move: reg_read_bool(hkey, "DisableLiveWindowMove"),
        disable_ai_prompt_copy: reg_read_bool(hkey, "DisableAiPromptCopy"),
        audit_event_log_enabled: reg_read_bool(hkey, "AuditEventLogEnabled"),
        log_level: reg_read_string(hkey, "LogLevel"),
        disable_update_check: reg_read_bool(hkey, "DisableUpdateCheck"),
        disable_self_update: reg_read_bool(hkey, "DisableSelfUpdate"),
        update_feed_url: reg_read_string(hkey, "UpdateFeedUrl"),
        move_hotkeys_enabled: None,
    };

    unsafe {
        let _ = RegCloseKey(hkey);
    }

    layer
}

#[cfg(not(windows))]
fn read_gpo_layer(_is_hklm: bool) -> PolicyLayer {
    PolicyLayer::default()
}

#[cfg(windows)]
pub(crate) fn reg_read_string(
    hkey: windows::Win32::System::Registry::HKEY,
    name: &str,
) -> Option<String> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE, RegQueryValueExW};
    use windows::core::PCWSTR;

    let wide_name = to_wide_null(name);
    let mut val_type = REG_VALUE_TYPE(0);
    let mut byte_len = 0u32;

    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&raw mut val_type),
            None,
            Some(&raw mut byte_len),
        )
    };
    if rc != ERROR_SUCCESS || byte_len == 0 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
        return None;
    }

    let mut buf = vec![0u8; byte_len as usize];
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&raw mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&raw mut byte_len),
        )
    };
    if rc2 != ERROR_SUCCESS {
        return None;
    }

    let units: Vec<u16> = buf[..byte_len as usize]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    let s = String::from_utf16_lossy(&units[..end]).trim().to_owned();
    (!s.is_empty()).then_some(s)
}

#[cfg(windows)]
fn reg_read_bool(hkey: windows::Win32::System::Registry::HKEY, name: &str) -> Option<bool> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{REG_DWORD, REG_VALUE_TYPE, RegQueryValueExW};
    use windows::core::PCWSTR;

    let wide_name = to_wide_null(name);
    let mut val_type = REG_VALUE_TYPE(0);
    let mut value = 0u32;
    let mut byte_len = 4u32;

    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&raw mut val_type),
            Some((&raw mut value).cast::<u8>()),
            Some(&raw mut byte_len),
        )
    };
    if rc != ERROR_SUCCESS || val_type != REG_DWORD || byte_len != 4 {
        return None;
    }
    Some(value != 0)
}

#[cfg(windows)]
fn reg_read_multi_string(
    hkey: windows::Win32::System::Registry::HKEY,
    name: &str,
) -> Option<Vec<String>> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{REG_MULTI_SZ, REG_SZ, REG_VALUE_TYPE, RegQueryValueExW};
    use windows::core::PCWSTR;

    let wide_name = to_wide_null(name);
    let mut val_type = REG_VALUE_TYPE(0);
    let mut byte_len = 0u32;

    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&raw mut val_type),
            None,
            Some(&raw mut byte_len),
        )
    };
    if rc != ERROR_SUCCESS
        || byte_len == 0
        || (val_type != REG_MULTI_SZ && val_type != REG_SZ)
    {
        return None;
    }

    let mut buf = vec![0u8; byte_len as usize];
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&raw mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&raw mut byte_len),
        )
    };
    if rc2 != ERROR_SUCCESS {
        return None;
    }

    let units: Vec<u16> = buf[..byte_len as usize]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();

    if val_type == REG_SZ {
        let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
        let single = String::from_utf16_lossy(&units[..end]);
        let items: Vec<String> = single
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        return (!items.is_empty()).then_some(items);
    }

    let mut items = Vec::new();
    for segment in units.split(|&u| u == 0) {
        if segment.is_empty() {
            continue;
        }
        let s = String::from_utf16_lossy(segment).trim().to_owned();
        if !s.is_empty() {
            items.push(s);
        }
    }
    (!items.is_empty()).then_some(items)
}

#[cfg(windows)]
pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

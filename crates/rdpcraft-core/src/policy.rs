//! Enterprise GPO (`HKLM` > `HKCU`), user config, and hybrid `.rdp` binding precedence engine.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::display::MonitorBinding;

/// Provenance of an effective policy or setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    ComputerGpoHklm,
    UserGpoHkcu,
    UserConfig,
    Sidecar,
    Default,
}

impl PolicySource {
    /// True if enforced by Group Policy (`HKLM` or `HKCU`) and therefore locked in the UI.
    pub const fn is_gpo(self) -> bool {
        matches!(self, Self::ComputerGpoHklm | Self::UserGpoHkcu)
    }
}

/// Wrapper recording the resolved value, its source, and whether GPO locks it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyValue<T> {
    pub value: T,
    pub source: PolicySource,
    pub locked: bool,
}

impl<T> PolicyValue<T> {
    pub const fn new(value: T, source: PolicySource) -> Self {
        Self {
            value,
            source,
            locked: source.is_gpo(),
        }
    }
}

/// Raw policy or user configuration layer loaded from `HKLM`, `HKCU`, or `%APPDATA%\RdpCraft\config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PolicyLayer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdp_sign_cert_thumbprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_signing_thumbprints: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_signed_rdp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_keys_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced_rdp_keys: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_template_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watched_directories: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tray_auto_start: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_live_window_move: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_ai_prompt_copy: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_event_log_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_update_check: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_self_update: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_feed_url: Option<String>,
    /// User preference (default `true` unless `DisableLiveWindowMove=1`): register global tray
    /// move hotkeys (`Ctrl+Alt+Shift+Left` / `Right`) to throw an active RDP session across monitors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_hotkeys_enabled: Option<bool>,
}

/// Resolved effective policy with full provenance for `rdpcraft policy --json` and UI lock badges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePolicy {
    pub rdp_sign_cert_thumbprint: PolicyValue<Option<String>>,
    pub allowed_signing_thumbprints: PolicyValue<Vec<String>>,
    pub require_signed_rdp: PolicyValue<bool>,
    pub display_keys_only: PolicyValue<bool>,
    pub enforced_rdp_keys: PolicyValue<Vec<String>>,
    pub default_template_path: PolicyValue<Option<String>>,
    pub watched_directories: PolicyValue<Vec<String>>,
    pub tray_auto_start: PolicyValue<bool>,
    pub disable_live_window_move: PolicyValue<bool>,
    pub disable_ai_prompt_copy: PolicyValue<bool>,
    pub audit_event_log_enabled: PolicyValue<bool>,
    pub log_level: PolicyValue<String>,
    pub disable_update_check: PolicyValue<bool>,
    pub disable_self_update: PolicyValue<bool>,
    pub update_feed_url: PolicyValue<Option<String>>,
}

impl Default for EffectivePolicy {
    fn default() -> Self {
        Self::merge(&PolicyLayer::default(), &PolicyLayer::default(), &PolicyLayer::default())
    }
}

impl EffectivePolicy {
    /// Merge layers with strict precedence: `HKLM GPO` → `HKCU GPO` → `User Config` → `Default`.
    pub fn merge(hklm: &PolicyLayer, hkcu: &PolicyLayer, user: &PolicyLayer) -> Self {
        Self {
            rdp_sign_cert_thumbprint: resolve_opt(
                hklm.rdp_sign_cert_thumbprint.as_ref().map(|s| normalize_thumbprint(s)),
                hkcu.rdp_sign_cert_thumbprint.as_ref().map(|s| normalize_thumbprint(s)),
                user.rdp_sign_cert_thumbprint.as_ref().map(|s| normalize_thumbprint(s)),
            ),
            allowed_signing_thumbprints: resolve_val(
                hklm.allowed_signing_thumbprints
                    .as_ref()
                    .map(|v| v.iter().map(|s| normalize_thumbprint(s)).collect()),
                hkcu.allowed_signing_thumbprints
                    .as_ref()
                    .map(|v| v.iter().map(|s| normalize_thumbprint(s)).collect()),
                user.allowed_signing_thumbprints
                    .as_ref()
                    .map(|v| v.iter().map(|s| normalize_thumbprint(s)).collect()),
                Vec::new(),
            ),
            require_signed_rdp: resolve_val(
                hklm.require_signed_rdp,
                hkcu.require_signed_rdp,
                user.require_signed_rdp,
                false,
            ),
            display_keys_only: resolve_val(
                hklm.display_keys_only,
                hkcu.display_keys_only,
                user.display_keys_only,
                false,
            ),
            enforced_rdp_keys: resolve_val(
                hklm.enforced_rdp_keys.clone(),
                hkcu.enforced_rdp_keys.clone(),
                user.enforced_rdp_keys.clone(),
                Vec::new(),
            ),
            default_template_path: resolve_opt(
                hklm.default_template_path.clone(),
                hkcu.default_template_path.clone(),
                user.default_template_path.clone(),
            ),
            watched_directories: resolve_val(
                hklm.watched_directories.clone(),
                hkcu.watched_directories.clone(),
                user.watched_directories.clone(),
                Vec::new(),
            ),
            tray_auto_start: resolve_val(
                hklm.tray_auto_start,
                hkcu.tray_auto_start,
                user.tray_auto_start,
                false,
            ),
            disable_live_window_move: resolve_val(
                hklm.disable_live_window_move,
                hkcu.disable_live_window_move,
                user.disable_live_window_move,
                false,
            ),
            disable_ai_prompt_copy: resolve_val(
                hklm.disable_ai_prompt_copy,
                hkcu.disable_ai_prompt_copy,
                user.disable_ai_prompt_copy,
                false,
            ),
            audit_event_log_enabled: resolve_val(
                hklm.audit_event_log_enabled,
                hkcu.audit_event_log_enabled,
                user.audit_event_log_enabled,
                false,
            ),
            log_level: resolve_val(
                hklm.log_level.clone(),
                hkcu.log_level.clone(),
                user.log_level.clone(),
                "info".to_owned(),
            ),
            disable_update_check: resolve_val(
                hklm.disable_update_check,
                hkcu.disable_update_check,
                user.disable_update_check,
                false,
            ),
            disable_self_update: resolve_val(
                hklm.disable_self_update,
                hkcu.disable_self_update,
                user.disable_self_update,
                false,
            ),
            update_feed_url: resolve_opt(
                clean_opt_str(hklm.update_feed_url.as_deref()),
                clean_opt_str(hkcu.update_feed_url.as_deref()),
                clean_opt_str(user.update_feed_url.as_deref()),
            ),
        }
    }

    /// True if any policy field is enforced by Group Policy (`HKLM` or `HKCU`).
    pub fn any_gpo_enforced(&self) -> bool {
        self.rdp_sign_cert_thumbprint.locked
            || self.allowed_signing_thumbprints.locked
            || self.require_signed_rdp.locked
            || self.display_keys_only.locked
            || self.enforced_rdp_keys.locked
            || self.default_template_path.locked
            || self.watched_directories.locked
            || self.tray_auto_start.locked
            || self.disable_live_window_move.locked
            || self.disable_ai_prompt_copy.locked
            || self.audit_event_log_enabled.locked
            || self.log_level.locked
            || self.disable_update_check.locked
            || self.disable_self_update.locked
            || self.update_feed_url.locked
    }
}

fn clean_opt_str(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn resolve_val<T>(hklm: Option<T>, hkcu: Option<T>, user: Option<T>, default: T) -> PolicyValue<T> {
    if let Some(v) = hklm {
        PolicyValue::new(v, PolicySource::ComputerGpoHklm)
    } else if let Some(v) = hkcu {
        PolicyValue::new(v, PolicySource::UserGpoHkcu)
    } else if let Some(v) = user {
        PolicyValue::new(v, PolicySource::UserConfig)
    } else {
        PolicyValue::new(default, PolicySource::Default)
    }
}

fn resolve_opt<T>(
    hklm: Option<T>,
    hkcu: Option<T>,
    user: Option<T>,
) -> PolicyValue<Option<T>> {
    if let Some(v) = hklm {
        PolicyValue::new(Some(v), PolicySource::ComputerGpoHklm)
    } else if let Some(v) = hkcu {
        PolicyValue::new(Some(v), PolicySource::UserGpoHkcu)
    } else if let Some(v) = user {
        PolicyValue::new(Some(v), PolicySource::UserConfig)
    } else {
        PolicyValue::new(None, PolicySource::Default)
    }
}

/// Normalize a SHA-1/SHA-256 certificate thumbprint by stripping spaces and uppercasing hex.
pub fn normalize_thumbprint(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Local `%APPDATA%\RdpCraft\bindings.toml` store mapping `.rdp` files to durable monitor rules.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BindingsStore {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Map of normalized canonical `.rdp` path (lowercase) -> [`MonitorBinding`].
    #[serde(default)]
    pub bindings: BTreeMap<String, MonitorBinding>,
}

const fn default_schema_version() -> u32 {
    1
}

/// Optional portable adjacent `<file>.rdp.toml` sidecar (read-only seed for shared/synced folders).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarBinding {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub binding: MonitorBinding,
}

/// Result of looking up the effective monitor binding for an `.rdp` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedBindingLookup {
    pub binding: MonitorBinding,
    pub source: PolicySource,
}

impl BindingsStore {
    /// Normalize a path key consistently on Windows (case-insensitive, stripped `\\?\`).
    pub fn normalize_path_key(path: &Path) -> String {
        let s = path.to_string_lossy();
        let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
        trimmed.to_ascii_lowercase()
    }

    /// Look up a binding using deterministic precedence:
    /// 1. Local `%APPDATA%\RdpCraft\bindings.toml` by exact path
    /// 2. Local store fallback by matching `host_hint` (`full address`) + file name
    /// 3. Adjacent `<file>.rdp.toml` sidecar (if provided)
    pub fn lookup(
        &self,
        rdp_path: &Path,
        host_hint: Option<&str>,
        sidecar: Option<&SidecarBinding>,
    ) -> Option<ResolvedBindingLookup> {
        let key = Self::normalize_path_key(rdp_path);
        if let Some(binding) = self.bindings.get(&key) {
            return Some(ResolvedBindingLookup {
                binding: binding.clone(),
                source: PolicySource::UserConfig,
            });
        }

        if let Some(host) = host_hint.map(str::trim).filter(|s| !s.is_empty()) {
            let file_name = extract_file_name_lower(&rdp_path.to_string_lossy());
            for (stored_key, binding) in &self.bindings {
                let stored_name = extract_file_name_lower(stored_key);
                if file_name.is_some()
                    && stored_name == file_name
                    && binding
                        .host_hint
                        .as_deref()
                        .is_some_and(|h| h.eq_ignore_ascii_case(host))
                {
                    return Some(ResolvedBindingLookup {
                        binding: binding.clone(),
                        source: PolicySource::UserConfig,
                    });
                }
            }
        }

        sidecar.map(|sc| ResolvedBindingLookup {
            binding: sc.binding.clone(),
            source: PolicySource::Sidecar,
        })
    }
}

/// Extract a lowercase filename from either Windows (`\`) or POSIX (`/`) paths identically on all OSes.
fn extract_file_name_lower(raw: &str) -> Option<String> {
    let trimmed = raw.trim_end_matches(['\\', '/']);
    let leaf = trimmed.rsplit(['\\', '/']).next()?;
    (!leaf.is_empty()).then(|| leaf.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display::FallbackRule;

    #[test]
    fn enforces_hklm_over_hkcu_over_user_over_default() {
        let hklm = PolicyLayer {
            require_signed_rdp: Some(true),
            rdp_sign_cert_thumbprint: Some("aa bb:cc".to_owned()),
            ..Default::default()
        };
        let hkcu = PolicyLayer {
            require_signed_rdp: Some(false),
            display_keys_only: Some(true),
            ..Default::default()
        };
        let user = PolicyLayer {
            display_keys_only: Some(false),
            tray_auto_start: Some(true),
            ..Default::default()
        };

        let eff = EffectivePolicy::merge(&hklm, &hkcu, &user);
        assert!(eff.require_signed_rdp.value);
        assert_eq!(eff.require_signed_rdp.source, PolicySource::ComputerGpoHklm);
        assert!(eff.require_signed_rdp.locked);
        assert_eq!(eff.rdp_sign_cert_thumbprint.value.as_deref(), Some("AABBCC"));

        assert!(eff.display_keys_only.value);
        assert_eq!(eff.display_keys_only.source, PolicySource::UserGpoHkcu);
        assert!(eff.display_keys_only.locked);

        assert!(eff.tray_auto_start.value);
        assert_eq!(eff.tray_auto_start.source, PolicySource::UserConfig);
        assert!(!eff.tray_auto_start.locked);

        assert!(!eff.disable_ai_prompt_copy.value);
        assert_eq!(eff.disable_ai_prompt_copy.source, PolicySource::Default);
    }

    #[test]
    fn hybrid_binding_lookup_prefers_local_over_sidecar_and_survives_move() {
        let mut store = BindingsStore::default();
        let local_binding = MonitorBinding {
            fallback: FallbackRule::Leftmost { count: 2 },
            host_hint: Some("srv01.example.invalid".to_owned()),
            ..Default::default()
        };
        store.bindings.insert(
            BindingsStore::normalize_path_key(Path::new(r"C:\Old\srv01.rdp")),
            local_binding.clone(),
        );
        let sidecar = SidecarBinding {
            schema_version: 1,
            binding: MonitorBinding {
                fallback: FallbackRule::AllExternal,
                ..Default::default()
            },
        };

        // Moved file matches by filename + host_hint before falling back to sidecar.
        let found = store
            .lookup(
                Path::new(r"C:\New\srv01.rdp"),
                Some("SRV01.EXAMPLE.INVALID"),
                Some(&sidecar),
            )
            .unwrap();
        assert_eq!(found.source, PolicySource::UserConfig);
        assert_eq!(found.binding.fallback, FallbackRule::Leftmost { count: 2 });

        // Unseen file falls back to adjacent sidecar cleanly.
        let from_sidecar = store
            .lookup(Path::new(r"\\share\rdp\jump.rdp"), None, Some(&sidecar))
            .unwrap();
        assert_eq!(from_sidecar.source, PolicySource::Sidecar);
        assert_eq!(from_sidecar.binding.fallback, FallbackRule::AllExternal);
    }
}

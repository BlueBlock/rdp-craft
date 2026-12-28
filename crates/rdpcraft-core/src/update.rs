//! Pure-Rust update-check feed parser, `SemVer` comparator, URL safety validator, and 24h cache model.
//!
//! Supports both the public GitHub Releases API JSON format and a lightweight Enterprise JSON
//! manifest hosted on an internal URL (`UpdateFeedUrl` GPO policy):
//!
//! ```json
//! {
//!   "version": "0.2.0",
//!   "release_url": "https://intranet.example.invalid/rdpcraft/v0.2.0",
//!   "winget_id": "BlueBlock.RdpCraft",
//!   "notes_summary": "Internal approved release"
//! }
//! ```

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

/// Default public GitHub Releases API endpoint for `RdpCraft`.
pub const DEFAULT_UPDATE_FEED_URL: &str =
    "https://api.github.com/repos/BlueBlock/rdp-craft/releases/latest";

/// Default human-facing GitHub Releases page fallback.
pub const DEFAULT_RELEASES_PAGE_URL: &str =
    "https://github.com/BlueBlock/rdp-craft/releases/latest";

/// Default `WinGet` package identifier for upgrade hints.
pub const DEFAULT_WINGET_ID: &str = "BlueBlock.RdpCraft";

/// Default update check cache TTL (24 hours).
pub const UPDATE_CACHE_TTL_SECS: u64 = 86_400;

/// Parsed HTTP/HTTPS URL components for native `WinHTTP` requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

/// Outcome category for an update check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatusKind {
    UpToDate,
    UpdateAvailable,
    DisabledByPolicy,
    Error,
}

/// Structured update-check result returned by CLI (`rdpcraft update --json`) and Editor IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub status: UpdateStatusKind,
    pub current_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    pub update_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub winget_command: Option<String>,
    pub feed_url: String,
    pub is_custom_feed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    pub checked_at_unix_s: u64,
    pub from_cache: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl UpdateCheckResult {
    /// Deterministic CLI exit code: `0` up-to-date, `1` update available, `2` error or disabled by policy.
    pub const fn exit_code(&self) -> i32 {
        match self.status {
            UpdateStatusKind::UpToDate => 0,
            UpdateStatusKind::UpdateAvailable => 1,
            UpdateStatusKind::DisabledByPolicy | UpdateStatusKind::Error => 2,
        }
    }

    /// Construct a policy-disabled result without performing any network or cache I/O.
    pub fn disabled(current_version: &str, feed_url: &str, is_custom_feed: bool, now_s: u64) -> Self {
        Self {
            status: UpdateStatusKind::DisabledByPolicy,
            current_version: normalize_version_str(current_version),
            latest_version: None,
            update_available: false,
            release_url: None,
            winget_command: None,
            feed_url: feed_url.to_owned(),
            is_custom_feed,
            notes_summary: None,
            published_at: None,
            checked_at_unix_s: now_s,
            from_cache: false,
            error: Some(
                "Update checks are disabled by Group Policy or configuration (DisableUpdateCheck=1)."
                    .to_owned(),
            ),
        }
    }

    /// Construct a non-fatal error result (offline, timeout, invalid feed).
    pub fn error(
        current_version: &str,
        feed_url: &str,
        is_custom_feed: bool,
        now_s: u64,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status: UpdateStatusKind::Error,
            current_version: normalize_version_str(current_version),
            latest_version: None,
            update_available: false,
            release_url: None,
            winget_command: None,
            feed_url: feed_url.to_owned(),
            is_custom_feed,
            notes_summary: None,
            published_at: None,
            checked_at_unix_s: now_s,
            from_cache: false,
            error: Some(message.into()),
        }
    }
}

/// On-disk 24h update check cache stored in `%LOCALAPPDATA%\RdpCraft\update-cache.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckCache {
    pub checked_at_unix_s: u64,
    pub feed_url: String,
    pub current_version: String,
    pub latest_version: String,
    pub release_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winget_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
}

impl UpdateCheckCache {
    /// True when the cached entry is younger than `ttl_secs` and matches the active feed + version.
    pub fn is_fresh(
        &self,
        now_unix_s: u64,
        expected_feed_url: &str,
        expected_current_version: &str,
        ttl_secs: u64,
    ) -> bool {
        now_unix_s >= self.checked_at_unix_s
            && (now_unix_s - self.checked_at_unix_s) < ttl_secs
            && self.feed_url == expected_feed_url
            && normalize_version_str(&self.current_version)
                == normalize_version_str(expected_current_version)
    }

    /// Hydrate an [`UpdateCheckResult`] from a validated cache entry.
    pub fn into_result(self, is_custom_feed: bool) -> UpdateCheckResult {
        let update_available = is_newer_version(&self.current_version, &self.latest_version);
        let winget_command = self
            .winget_id
            .as_deref()
            .filter(|id| is_safe_winget_id(id))
            .map(|id| format!("winget upgrade {id}"));

        UpdateCheckResult {
            status: if update_available {
                UpdateStatusKind::UpdateAvailable
            } else {
                UpdateStatusKind::UpToDate
            },
            current_version: normalize_version_str(&self.current_version),
            latest_version: Some(normalize_version_str(&self.latest_version)),
            update_available,
            release_url: Some(self.release_url),
            winget_command,
            feed_url: self.feed_url,
            is_custom_feed,
            notes_summary: self.notes_summary,
            published_at: self.published_at,
            checked_at_unix_s: self.checked_at_unix_s,
            from_cache: true,
            error: None,
        }
    }
}

/// Resolve the active update feed URL and whether it is a custom Enterprise override.
pub fn resolve_feed_url(configured: Option<&str>) -> (String, bool) {
    match configured.map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => (custom.to_owned(), custom != DEFAULT_UPDATE_FEED_URL),
        None => (DEFAULT_UPDATE_FEED_URL.to_owned(), false),
    }
}

/// Strictly validate an HTTP(S) URL for `WinHTTP` fetch or safe external browser navigation.
///
/// Rejects non-HTTP(S) schemes (`javascript:`, `file:`, `ms-msdt:`, etc.), embedded userinfo
/// (`user:pass@host`), whitespace, and control characters.
pub fn validate_http_url(raw: &str, allow_http: bool) -> Result<ParsedHttpUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("URL is empty or exceeds 2048 characters".to_owned());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\'') {
        return Err("URL contains invalid whitespace, quotes, or control characters".to_owned());
    }

    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        if !allow_http {
            return Err("only https:// URLs are permitted".to_owned());
        }
        (false, r)
    } else {
        return Err("URL must start with https:// (or http:// when explicitly permitted)".to_owned());
    };

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let suffix = &rest[idx..];
            let pq = if suffix.starts_with('?') {
                format!("/{suffix}")
            } else {
                suffix.to_owned()
            };
            (&rest[..idx], pq)
        }
        None => (rest, "/".to_owned()),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err("URL authority is empty or contains disallowed credentials".to_owned());
    }

    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal: [::1]:8443
        let end = stripped
            .find(']')
            .ok_or_else(|| "malformed IPv6 host literal".to_owned())?;
        let host_part = &stripped[..end];
        let after = &stripped[end + 1..];
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| "invalid port number in URL".to_owned())?
        } else if after.is_empty() {
            default_port
        } else {
            return Err("unexpected characters after IPv6 literal".to_owned());
        };
        (host_part.to_owned(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| "invalid port number in URL".to_owned())?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };

    if host.is_empty() {
        return Err("URL host is empty".to_owned());
    }

    Ok(ParsedHttpUrl {
        is_https,
        host,
        port,
        path_and_query,
    })
}

/// Validate a release URL before opening it in the default browser via `ShellExecuteW`.
pub fn validate_release_url(url: &str, feed_url: &str, is_custom_feed: bool) -> Result<String, String> {
    let allow_http = is_custom_feed && feed_url.trim().starts_with("http://");
    let _ = validate_http_url(url, allow_http)?;
    Ok(url.trim().to_owned())
}

/// Parse a GitHub Releases API JSON response or a custom Enterprise JSON manifest.
pub fn parse_update_feed_json(
    body: &str,
    feed_url: &str,
    is_custom_feed: bool,
    current_version: &str,
    now_unix_s: u64,
) -> Result<(UpdateCheckResult, UpdateCheckCache), String> {
    let val: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("invalid update feed JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "update feed root must be a JSON object".to_owned())?;

    // Ignore drafts if a GitHub release object was served directly.
    if obj.get("draft").and_then(serde_json::Value::as_bool) == Some(true) {
        return Err("latest feed entry is marked as draft".to_owned());
    }

    let raw_ver = obj
        .get("tag_name")
        .or_else(|| obj.get("version"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "update feed JSON missing `tag_name` or `version`".to_owned())?;

    // Ensure the advertised version parses cleanly as SemVer.
    let _ = parse_semver(raw_ver)
        .ok_or_else(|| format!("update feed advertised invalid version '{raw_ver}'"))?;
    let latest_version = normalize_version_str(raw_ver);

    let fallback_url = if is_custom_feed {
        feed_url
    } else {
        DEFAULT_RELEASES_PAGE_URL
    };
    let raw_release_url = obj
        .get("html_url")
        .or_else(|| obj.get("release_url"))
        .or_else(|| obj.get("url"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_url);

    let release_url = validate_release_url(raw_release_url, feed_url, is_custom_feed)?;

    let winget_id = obj
        .get("winget_id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|id| is_safe_winget_id(id))
        .map(ToOwned::to_owned)
        .or_else(|| (!is_custom_feed).then(|| DEFAULT_WINGET_ID.to_owned()));

    let notes_summary = obj
        .get("notes_summary")
        .or_else(|| obj.get("notes"))
        .or_else(|| obj.get("body"))
        .and_then(serde_json::Value::as_str)
        .and_then(extract_notes_summary);

    let published_at = obj
        .get("published_at")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .map(ToOwned::to_owned);

    let cache = UpdateCheckCache {
        checked_at_unix_s: now_unix_s,
        feed_url: feed_url.to_owned(),
        current_version: normalize_version_str(current_version),
        latest_version: latest_version.clone(),
        release_url: release_url.clone(),
        winget_id: winget_id.clone(),
        notes_summary: notes_summary.clone(),
        published_at: published_at.clone(),
    };

    let update_available = is_newer_version(current_version, &latest_version);
    let winget_command = winget_id.map(|id| format!("winget upgrade {id}"));

    let result = UpdateCheckResult {
        status: if update_available {
            UpdateStatusKind::UpdateAvailable
        } else {
            UpdateStatusKind::UpToDate
        },
        current_version: normalize_version_str(current_version),
        latest_version: Some(latest_version),
        update_available,
        release_url: Some(release_url),
        winget_command,
        feed_url: feed_url.to_owned(),
        is_custom_feed,
        notes_summary,
        published_at,
        checked_at_unix_s: now_unix_s,
        from_cache: false,
        error: None,
    };

    Ok((result, cache))
}

/// Strip leading `v`/`V` and surrounding whitespace from a version string.
pub fn normalize_version_str(raw: &str) -> String {
    raw.trim()
        .strip_prefix(['v', 'V'])
        .unwrap_or_else(|| raw.trim())
        .to_owned()
}

/// Structured `SemVer` triple with optional prerelease tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parse a `v?Major.Minor.Patch[-prerelease][+build]` version string.
pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let clean = normalize_version_str(raw);
    let without_build = clean.split('+').next()?;
    let (core, prerelease) = match without_build.split_once('-') {
        Some((c, pre)) if !pre.is_empty() => (c, Some(pre.to_owned())),
        Some(_) => return None,
        None => (without_build, None),
    };

    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next().map_or(Some(0), |p| p.parse::<u64>().ok())?;
    if parts.next().is_some() {
        return None;
    }

    Some(SemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

/// Return `true` iff `latest` is strictly newer than `current` according to `SemVer` ordering.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

fn is_safe_winget_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn extract_notes_summary(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim().trim_start_matches('#').trim();
        if trimmed.is_empty() {
            continue;
        }
        let cleaned: String = trimmed
            .chars()
            .filter(|c| !c.is_control())
            .take(260)
            .collect();
        if !cleaned.is_empty() {
            return Some(cleaned);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_with_v_prefix_and_prerelease() {
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.1.0", "0.2.0"));
        assert!(is_newer_version("0.2.0-rc.1", "0.2.0"));
        assert!(!is_newer_version("0.1.0", "v0.1.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(!is_newer_version("0.2.0", "0.2.0-rc.1"));
    }

    #[test]
    fn parses_github_releases_json_and_sets_winget_hint() {
        let body = r###"{
            "tag_name": "v0.2.0",
            "html_url": "https://github.com/BlueBlock/rdp-craft/releases/tag/v0.2.0",
            "published_at": "2026-12-29T12:00:00Z",
            "body": "## Highlights\nAdded quick-pick monitor launcher."
        }"###;
        let (res, cache) =
            parse_update_feed_json(body, DEFAULT_UPDATE_FEED_URL, false, "0.1.0", 1_700_000_000)
                .expect("valid github JSON");

        assert_eq!(res.status, UpdateStatusKind::UpdateAvailable);
        assert!(res.update_available);
        assert_eq!(res.latest_version.as_deref(), Some("0.2.0"));
        assert_eq!(
            res.winget_command.as_deref(),
            Some("winget upgrade BlueBlock.RdpCraft")
        );
        assert_eq!(res.exit_code(), 1);
        assert!(cache.is_fresh(
            1_700_010_000,
            DEFAULT_UPDATE_FEED_URL,
            "0.1.0",
            UPDATE_CACHE_TTL_SECS
        ));
        assert!(!cache.is_fresh(
            1_700_090_000,
            DEFAULT_UPDATE_FEED_URL,
            "0.1.0",
            UPDATE_CACHE_TTL_SECS
        ));
    }

    #[test]
    fn parses_enterprise_custom_manifest_and_omits_default_winget_when_unset() {
        let feed = "https://updates.corp.example.invalid/rdpcraft/latest.json";
        let body = r#"{
            "version": "0.1.0",
            "release_url": "https://updates.corp.example.invalid/rdpcraft/0.1.0",
            "notes_summary": "Approved corporate build"
        }"#;
        let (res, _cache) =
            parse_update_feed_json(body, feed, true, "0.1.0", 1_700_000_000).expect("valid corp JSON");

        assert_eq!(res.status, UpdateStatusKind::UpToDate);
        assert!(!res.update_available);
        assert!(res.is_custom_feed);
        assert_eq!(res.winget_command, None);
        assert_eq!(res.exit_code(), 0);
    }

    #[test]
    fn rejects_unsafe_url_schemes_in_feed_and_release_url() {
        assert!(validate_http_url("javascript:alert(1)", true).is_err());
        assert!(validate_http_url("file:///C:/Windows/System32/cmd.exe", true).is_err());
        assert!(validate_http_url("ms-msdt:/id", true).is_err());
        assert!(validate_http_url("http://insecure.example.invalid/a", false).is_err());
        assert!(validate_http_url("https://user:pass@example.invalid/a", true).is_err());

        let hostile_body = r#"{
            "version": "9.9.9",
            "release_url": "file:///C:/evil.exe"
        }"#;
        assert!(
            parse_update_feed_json(hostile_body, DEFAULT_UPDATE_FEED_URL, false, "0.1.0", 10)
                .is_err()
        );
    }
}

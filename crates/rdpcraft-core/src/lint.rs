//! Deterministic `.rdp` configuration linter covering display geometry, `RemoteApp`, signatures, and GPO baselines.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::display::{
    DisplayInfo, WinPosStr, analyze_mixed_dpi, check_contiguity, parse_selected_monitors,
};
use crate::policy::EffectivePolicy;
use crate::rdp::{RdpDocument, RdpLine};
use crate::schema::is_ignored_in_remoteapp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintFinding {
    pub code: String,
    pub severity: LintSeverity,
    pub key: Option<String>,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintReport {
    pub findings: Vec<LintFinding>,
    pub error_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub is_remote_app: bool,
    pub is_signed: bool,
}

impl LintReport {
    /// Deterministic CLI exit code: `0` clean (no errors/warnings), `1` warnings/errors found.
    pub fn exit_code(&self) -> i32 {
        i32::from(self.error_count > 0 || self.warning_count > 0)
    }
}

/// Lint an [`RdpDocument`] against optional live displays and effective GPO policies.
#[allow(clippy::too_many_lines)]
pub fn lint_document(
    doc: &RdpDocument,
    live_displays: Option<&[DisplayInfo]>,
    policy: &EffectivePolicy,
) -> LintReport {
    let mut findings = Vec::new();
    let is_remote_app = doc.is_remote_app();
    let sig = doc.signature_info();

    // RDP001: malformed raw lines (non-empty lines that are not `key:type:value`)
    for (idx, line) in doc.lines.iter().enumerate() {
        if let RdpLine::Raw { text } = line {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                findings.push(LintFinding {
                    code: "RDP001".to_owned(),
                    severity: LintSeverity::Error,
                    key: None,
                    message: format!("Line {} is not a valid name:type:value .rdp entry", idx + 1),
                    remediation: "Format entries as `<name>:<i|s|b>:<value>` or remove stray text."
                        .to_owned(),
                });
            }
        }
    }

    // RDP002: duplicate keys (case-insensitive)
    let mut seen_keys = HashSet::<String>::new();
    let mut reported_dupes = HashSet::<String>::new();
    for entry in doc.entries() {
        let lower = entry.key.to_ascii_lowercase();
        if !seen_keys.insert(lower.clone()) && reported_dupes.insert(lower) {
            findings.push(LintFinding {
                code: "RDP002".to_owned(),
                severity: LintSeverity::Warning,
                key: Some(entry.key.clone()),
                message: format!("Duplicate key '{}' appears multiple times; mstsc uses the last value.", entry.key),
                remediation: "Remove duplicate entries so behavior is unambiguous.".to_owned(),
            });
        }
    }

    // RDP003 / RDP004 / RDP005: selectedmonitors checks
    if let Some(sel_raw) = doc.get_str("selectedmonitors").map(str::trim).filter(|s| !s.is_empty()) {
        if doc.get_int("use multimon") != Some(1) {
            findings.push(LintFinding {
                code: "RDP003".to_owned(),
                severity: LintSeverity::Error,
                key: Some("selectedmonitors".to_owned()),
                message: "selectedmonitors is set, but `use multimon:i:1` is missing or disabled."
                    .to_owned(),
                remediation: "Set `use multimon:i:1` so mstsc.exe honors selectedmonitors."
                    .to_owned(),
            });
        }

        match parse_selected_monitors(sel_raw) {
            Err(err) => {
                findings.push(LintFinding {
                    code: "RDP004".to_owned(),
                    severity: LintSeverity::Error,
                    key: Some("selectedmonitors".to_owned()),
                    message: format!("Malformed selectedmonitors value '{sel_raw}': {err}."),
                    remediation: "Use comma-separated zero-based integer monitor IDs (e.g., `0,1`)."
                        .to_owned(),
                });
            }
            Ok(ids) => {
                if let Some(live) = live_displays {
                    let mut selected_displays = Vec::new();
                    let mut missing_ids = Vec::new();
                    for id in &ids {
                        if let Some(d) = live.iter().find(|d| d.mstsc_id == *id) {
                            selected_displays.push(d);
                        } else {
                            missing_ids.push(id.to_string());
                        }
                    }

                    if !missing_ids.is_empty() {
                        findings.push(LintFinding {
                            code: "RDP004".to_owned(),
                            severity: LintSeverity::Error,
                            key: Some("selectedmonitors".to_owned()),
                            message: format!(
                                "selectedmonitors references monitor ID(s) not present in the current display layout: {}.",
                                missing_ids.join(", ")
                            ),
                            remediation: "Re-resolve monitor IDs via RdpCraft or pin physical monitors by EDID/device path."
                                .to_owned(),
                        });
                    } else if selected_displays.len() > 1 {
                        let contig = check_contiguity(&selected_displays);
                        if !contig.is_contiguous {
                            findings.push(LintFinding {
                                code: "RDP004".to_owned(),
                                severity: LintSeverity::Error,
                                key: Some("selectedmonitors".to_owned()),
                                message: format!(
                                    "Selected monitors ({sel_raw}) are not physically contiguous ({} disconnected groups); mstsc.exe will silently fall back to 1 monitor.",
                                    contig.connected_component_count
                                ),
                                remediation: "Choose monitors that share a physical screen edge in Windows Display Settings."
                                    .to_owned(),
                            });
                        }

                        let dpi = analyze_mixed_dpi(&selected_displays);
                        if dpi.has_mixed_dpi || dpi.has_mismatched_resolution {
                            let scales_str = dpi
                                .scales
                                .iter()
                                .map(|s| format!("{s}%"))
                                .collect::<Vec<_>>()
                                .join(" / ");
                            findings.push(LintFinding {
                                code: "RDP005".to_owned(),
                                severity: LintSeverity::Info,
                                key: Some("selectedmonitors".to_owned()),
                                message: format!(
                                    "Selected monitors have mixed scaling ({scales_str}) or mismatched resolutions; cursor transitions or older Windows Server targets may scale unevenly."
                                ),
                                remediation: "Align display scaling or verify `dynamic resolution:i:1` if remote apps appear blurry."
                                    .to_owned(),
                            });
                        }
                    }
                }
            }
        }
    }

    // RDP006: winposstr validation & off-screen check
    if let Some(wp_raw) = doc.get_str("winposstr").map(str::trim).filter(|s| !s.is_empty()) {
        match WinPosStr::parse(wp_raw) {
            None => {
                findings.push(LintFinding {
                    code: "RDP006".to_owned(),
                    severity: LintSeverity::Warning,
                    key: Some("winposstr".to_owned()),
                    message: format!("winposstr '{wp_raw}' is malformed or has non-positive dimensions."),
                    remediation: "Use `0,<showCmd>,<left>,<top>,<right>,<bottom>` with right > left and bottom > top."
                        .to_owned(),
                });
            }
            Some(wp) => {
                if let Some(live) = live_displays
                    && !wp.is_visible_on(live)
                {
                    findings.push(LintFinding {
                        code: "RDP006".to_owned(),
                        severity: LintSeverity::Warning,
                        key: Some("winposstr".to_owned()),
                        message: format!(
                            "winposstr bounds ({},{}..{},{}) lie completely outside the current virtual desktop.",
                            wp.rect.left, wp.rect.top, wp.rect.right, wp.rect.bottom
                        ),
                        remediation: "Recalculate window placement for your active display topology."
                            .to_owned(),
                    });
                }
            }
        }
    }

    // RDP007: overly broad local drive redirection
    if let Some(drives) = doc.get_str("drivestoredirect")
        && drives.trim() == "*"
    {
        findings.push(LintFinding {
            code: "RDP007".to_owned(),
            severity: LintSeverity::Warning,
            key: Some("drivestoredirect".to_owned()),
            message: "All local drives (`drivestoredirect:s:*`) are redirected to the remote host."
                .to_owned(),
            remediation: "Restrict redirection to specific drive letters (e.g., `D:\\;`) or disable drive redirection."
                .to_owned(),
        });
    }

    // RDP008 / RDP009: client-side RemoteApp checks
    if is_remote_app {
        let has_prog = doc
            .get_str("remoteapplicationprogram")
            .is_some_and(|v| !v.trim().is_empty());
        if !has_prog {
            findings.push(LintFinding {
                code: "RDP008".to_owned(),
                severity: LintSeverity::Error,
                key: Some("remoteapplicationprogram".to_owned()),
                message: "remoteapplicationmode:i:1 is enabled, but remoteapplicationprogram is missing or empty."
                    .to_owned(),
                remediation: "Set `remoteapplicationprogram:s:||<Alias>` or disable remoteapplicationmode."
                    .to_owned(),
            });
        }

        for entry in doc.entries() {
            if is_ignored_in_remoteapp(&entry.key) {
                findings.push(LintFinding {
                    code: "RDP009".to_owned(),
                    severity: LintSeverity::Info,
                    key: Some(entry.key.clone()),
                    message: format!(
                        "`{}` is ignored by mstsc.exe in RemoteApp mode (`remoteapplicationmode:i:1`).",
                        entry.key
                    ),
                    remediation: "Use `use multimon:i:1` + `selectedmonitors` to scope RemoteApp displays instead."
                        .to_owned(),
                });
            }
        }
    }

    // RDP010: signature / April 2026 compliance check
    if !sig.is_signed() {
        let (severity, msg) = if policy.require_signed_rdp.value {
            (
                LintSeverity::Error,
                "Unsigned or incomplete signature: policy RequireSignedRdp requires a valid rdpsign.exe signature.".to_owned(),
            )
        } else if sig.has_signature ^ sig.has_signscope {
            (
                LintSeverity::Warning,
                "Incomplete signature block (signature:s: and signscope:s: must both be present)."
                    .to_owned(),
            )
        } else {
            (
                LintSeverity::Warning,
                "Unsigned .rdp file: Windows updates from April 2026+ prompt on every launch and disable local redirection by default."
                    .to_owned(),
            )
        };
        findings.push(LintFinding {
            code: "RDP010".to_owned(),
            severity,
            key: Some("signature".to_owned()),
            message: msg,
            remediation: "Sign the file with `rdpsign.exe` using a trusted local or corporate Code Signing certificate."
                .to_owned(),
        });
    }

    // RDP011: GPO EnforcedRdpKeys compliance
    for rule in &policy.enforced_rdp_keys.value {
        let mut parts = rule.splitn(3, ':');
        if let (Some(req_key), Some(req_type), Some(req_val)) =
            (parts.next(), parts.next(), parts.next())
        {
            let actual = doc.get(req_key);
            let matches = actual.is_some_and(|e| {
                e.value_type.tag().eq_ignore_ascii_case(
                    &req_type.chars().next().unwrap_or_default(),
                ) && e.value == req_val
            });
            if !matches {
                findings.push(LintFinding {
                    code: "RDP011".to_owned(),
                    severity: LintSeverity::Error,
                    key: Some(req_key.to_owned()),
                    message: format!("Policy EnforcedRdpKeys requires `{rule}`."),
                    remediation: format!("Update `{req_key}` to match the enforced policy value."),
                });
            }
        }
    }

    // RDP012: legacy embedded password 51 check
    if doc.get("password 51").is_some() {
        findings.push(LintFinding {
            code: "RDP012".to_owned(),
            severity: LintSeverity::Warning,
            key: Some("password 51".to_owned()),
            message: "Legacy `password 51` credential blob is embedded directly inside this .rdp file."
                .to_owned(),
            remediation: "Remove `password 51` and rely on Windows Credential Manager instead."
                .to_owned(),
        });
    }

    let error_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Warning)
        .count();
    let info_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Info)
        .count();

    LintReport {
        findings,
        error_count,
        warning_count,
        info_count,
        is_remote_app,
        is_signed: sig.is_signed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PolicyLayer;
    use crate::rdp::RdpEncoding;

    #[test]
    fn flags_selectedmonitors_without_multimon_and_broad_drives_and_unsigned() {
        let raw = "full address:s:192.0.2.5\r\nselectedmonitors:s:0,1\r\ndrivestoredirect:s:*\r\n";
        let doc = RdpDocument::parse_text(raw, RdpEncoding::Utf8);
        let report = lint_document(&doc, None, &EffectivePolicy::default());

        assert!(report.findings.iter().any(|f| f.code == "RDP003"));
        assert!(report.findings.iter().any(|f| f.code == "RDP007"));
        assert!(report.findings.iter().any(|f| f.code == "RDP010"));
        assert_eq!(report.exit_code(), 1);
    }

    #[test]
    fn flags_remoteapp_missing_program_and_ignored_desktop_keys() {
        let raw = "remoteapplicationmode:i:1\r\nwinposstr:s:0,1,0,0,1280,720\r\nsignscope:s:Full Address\r\nsignature:s:AQAB\r\n";
        let doc = RdpDocument::parse_text(raw, RdpEncoding::Utf8);
        let report = lint_document(&doc, None, &EffectivePolicy::default());

        assert!(report.is_remote_app);
        assert!(report.findings.iter().any(|f| f.code == "RDP008"));
        assert!(report.findings.iter().any(|f| f.code == "RDP009"));
    }

    #[test]
    fn enforces_gpo_required_keys_and_require_signed() {
        let raw = "full address:s:host.example.invalid\r\nenablecredsspsupport:i:0\r\n";
        let doc = RdpDocument::parse_text(raw, RdpEncoding::Utf8);
        let hklm = PolicyLayer {
            require_signed_rdp: Some(true),
            enforced_rdp_keys: Some(vec!["enablecredsspsupport:i:1".to_owned()]),
            ..Default::default()
        };
        let policy = EffectivePolicy::merge(&hklm, &PolicyLayer::default(), &PolicyLayer::default());
        let report = lint_document(&doc, None, &policy);

        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "RDP010" && f.severity == LintSeverity::Error)
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "RDP011" && f.severity == LintSeverity::Error)
        );
    }
}

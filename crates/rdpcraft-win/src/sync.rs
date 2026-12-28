//! Watched-folder `.rdp` display synchronization (`rdpcraft sync` and tray `WM_DISPLAYCHANGE`).
//!
//! Resolves pinned physical monitor bindings against live active displays and updates `.rdp`
//! files while strictly preserving valid digital signatures and GPO compliance rules.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use rdpcraft_core::display::resolve_binding;
use rdpcraft_core::policy::BindingsStore;
use rdpcraft_core::rdp::RdpDocument;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditLevel, emit_audit_event};
use crate::displays::enumerate_displays;
use crate::gpo::{load_bindings_store, load_effective_policy, load_sidecar_binding};
use crate::launcher::{apply_enforced_policy_keys, apply_monitor_plan, save_rdp_document};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncOutcome {
    Updated,
    WouldUpdate,
    Unchanged,
    NoBinding,
    SkippedSigned,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFileItem {
    pub path: String,
    pub outcome: SyncOutcome,
    pub resigned: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub dry_run: bool,
    pub scanned: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub skipped_signed: usize,
    pub no_binding: usize,
    pub errors: usize,
    pub items: Vec<SyncFileItem>,
}

impl SyncReport {
    /// Deterministic exit code: `0` clean, `1` skipped-signed warnings, `2` errors.
    pub fn exit_code(&self) -> i32 {
        if self.errors > 0 {
            2
        } else {
            i32::from(self.skipped_signed > 0)
        }
    }
}

/// Synchronize `.rdp` files across explicit directories, GPO/user `WatchedDirectories`,
/// and (optionally) all explicitly bound `.rdp` files in `%APPDATA%\RdpCraft\bindings.toml`.
pub fn sync_watched_rdp_files(
    extra_dirs: &[PathBuf],
    include_bound_files: bool,
    dry_run: bool,
) -> Result<SyncReport, String> {
    let policy = load_effective_policy().effective;
    let live = enumerate_displays().map_err(|e| e.to_string())?;
    let store = load_bindings_store().unwrap_or_default();

    let targets = collect_target_rdp_files(extra_dirs, &policy.watched_directories.value, &store, include_bound_files);

    let mut report = SyncReport {
        dry_run,
        scanned: targets.len(),
        updated: 0,
        unchanged: 0,
        skipped_signed: 0,
        no_binding: 0,
        errors: 0,
        items: Vec::with_capacity(targets.len()),
    };

    let has_cert = policy.rdp_sign_cert_thumbprint.value.is_some();

    for path in targets {
        let item = sync_single_file(&path, &store, &live, &policy, has_cert, dry_run);
        match item.outcome {
            SyncOutcome::Updated | SyncOutcome::WouldUpdate => report.updated += 1,
            SyncOutcome::Unchanged => report.unchanged += 1,
            SyncOutcome::SkippedSigned => report.skipped_signed += 1,
            SyncOutcome::NoBinding => report.no_binding += 1,
            SyncOutcome::Error => report.errors += 1,
        }
        report.items.push(item);
    }

    if !dry_run && (report.updated > 0 || report.skipped_signed > 0 || report.errors > 0) {
        emit_audit_event(
            &policy,
            if report.errors > 0 {
                AuditLevel::Error
            } else if report.skipped_signed > 0 {
                AuditLevel::Warn
            } else {
                AuditLevel::Info
            },
            1001,
            "rdp_sync_completed",
            &format!(
                "Scanned {} .rdp file(s): {} updated, {} unchanged, {} skipped_signed, {} errors",
                report.scanned, report.updated, report.unchanged, report.skipped_signed, report.errors
            ),
        );
    }

    Ok(report)
}

fn collect_target_rdp_files(
    extra_dirs: &[PathBuf],
    policy_dirs: &[String],
    store: &BindingsStore,
    include_bound_files: bool,
) -> Vec<PathBuf> {
    let mut files = BTreeSet::<PathBuf>::new();

    let dirs: Vec<PathBuf> = if extra_dirs.is_empty() {
        policy_dirs.iter().map(PathBuf::from).collect()
    } else {
        extra_dirs.to_vec()
    };

    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file()
                    && p.extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("rdp"))
                {
                    let canonical = fs::canonicalize(&p).unwrap_or(p);
                    files.insert(canonical);
                }
            }
        }
    }

    if include_bound_files {
        for key in store.bindings.keys() {
            let p = PathBuf::from(key);
            if p.is_file() {
                let canonical = fs::canonicalize(&p).unwrap_or(p);
                files.insert(canonical);
            }
        }
    }

    files.into_iter().collect()
}

fn sync_single_file(
    path: &Path,
    store: &BindingsStore,
    live: &[rdpcraft_core::display::DisplayInfo],
    policy: &rdpcraft_core::policy::EffectivePolicy,
    has_cert: bool,
    dry_run: bool,
) -> SyncFileItem {
    let path_str = path.display().to_string();
    let Ok(bytes) = fs::read(path) else {
        return SyncFileItem {
            path: path_str,
            outcome: SyncOutcome::Error,
            resigned: false,
            detail: "Failed to read .rdp file".to_owned(),
        };
    };
    let Ok(orig) = RdpDocument::parse_bytes(&bytes) else {
        return SyncFileItem {
            path: path_str,
            outcome: SyncOutcome::Error,
            resigned: false,
            detail: "Failed to parse .rdp file".to_owned(),
        };
    };

    let sidecar = load_sidecar_binding(path).ok().flatten();
    let Some(lookup) = store.lookup(path, orig.get_str("full address"), sidecar.as_ref()) else {
        return SyncFileItem {
            path: path_str,
            outcome: SyncOutcome::NoBinding,
            resigned: false,
            detail: "No monitor binding or .rdp.toml sidecar configured".to_owned(),
        };
    };

    let plan = resolve_binding(&lookup.binding, live);
    let mut updated = orig.clone();
    apply_monitor_plan(&mut updated, &plan);
    apply_enforced_policy_keys(&mut updated, policy);

    let diffs = orig.diff(&updated);
    if diffs.is_empty() {
        return SyncFileItem {
            path: path_str,
            outcome: SyncOutcome::Unchanged,
            resigned: false,
            detail: format!("Already up to date ({})", plan.reason),
        };
    }

    // Never silently break an existing digital signature in background/headless sync.
    if orig.signature_info().is_signed() && !has_cert {
        return SyncFileItem {
            path: path_str,
            outcome: SyncOutcome::SkippedSigned,
            resigned: false,
            detail: "Skipped signed .rdp file because no RdpSignCertThumbprint is configured"
                .to_owned(),
        };
    }

    if dry_run {
        return SyncFileItem {
            path: path_str,
            outcome: SyncOutcome::WouldUpdate,
            resigned: has_cert,
            detail: format!(
                "Would update {} key(s): {} ({})",
                diffs.len(),
                diffs
                    .iter()
                    .map(|d| d.key.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                plan.reason
            ),
        };
    }

    match save_rdp_document(path, Some(&orig), &updated, policy, has_cert, false) {
        Ok(res) => SyncFileItem {
            path: path_str,
            outcome: SyncOutcome::Updated,
            resigned: res.resigned,
            detail: format!(
                "Updated {} key(s){} ({})",
                diffs.len(),
                if res.resigned { " + re-signed" } else { "" },
                plan.reason
            ),
        },
        Err(err) => SyncFileItem {
            path: path_str,
            outcome: SyncOutcome::Error,
            resigned: false,
            detail: err,
        },
    }
}

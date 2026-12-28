#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! `RdpCraft` main executable (`rdpcraft.exe`).
//!
//! Slice 1 implements the deterministic CLI surface (`displays`, `inspect`, `lint`, `policy`,
//! `doctor`, and `launch --dry-run`). Paired with `rdpcraft.com` (from `rdpcraft-shim`),
//! terminal/PowerShell invocations get native stdout/stderr piping while Explorer/tray launches
//! never flash a console window.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rdpcraft_core::display::{
    DisplayInfo, ResolvedMonitorPlan, check_contiguity, resolve_binding,
};
use rdpcraft_core::lint::{LintReport, LintSeverity, lint_document};
use rdpcraft_core::policy::{EffectivePolicy, ResolvedBindingLookup};
use rdpcraft_core::rdp::{RdpDocument, RdpEncoding, SignatureInfo};
use rdpcraft_core::redact::{build_ai_prompt, build_scrubbed_report};
use rdpcraft_win::displays::enumerate_displays;
use rdpcraft_win::doctor::run_doctor;
use rdpcraft_win::gpo::{load_bindings_store, load_effective_policy, load_sidecar_binding};
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(
    name = "rdpcraft",
    version,
    about = "Windows .rdp editor, drift-proof monitor anchor, and Enterprise GPO launcher"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect live Windows displays, EDID/device paths, DPI scaling, and mstsc /l indices.
    Displays {
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect parsed keys, `RemoteApp` mode, monitor binding, and signature status of an .rdp file.
    Inspect {
        /// Path to the .rdp file.
        file: PathBuf,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
        /// Print a strictly scrubbed, share-safe textual report (redacts hosts, users, IPs, paths).
        #[arg(long)]
        scrub: bool,
        /// Print a prompt-injection-hardened BYO-Agent prompt wrapping the scrubbed report (honors GPO `DisableAiPromptCopy`).
        #[arg(long)]
        ai_prompt: bool,
    },
    /// Lint an .rdp file against live displays and active GPO policies (exit 0 clean, 1 findings, 2 error).
    Lint {
        /// Path to the .rdp file.
        file: PathBuf,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
        /// Skip querying live Windows displays.
        #[arg(long)]
        offline: bool,
    },
    /// Preview or launch an .rdp file with drift-proof monitor resolution.
    Launch {
        /// Path to the .rdp file.
        file: PathBuf,
        /// Resolve and print the launch plan without modifying files or starting mstsc.exe.
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect effective Computer (HKLM) and User (HKCU) GPO policies and source precedence.
    Policy {
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run endpoint readiness checks for helpdesk troubleshooting and Intune Proactive Remediations.
    Doctor {
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
}

fn attach_parent_console_if_needed() {
    #[cfg(windows)]
    {
        use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn main() -> ExitCode {
    attach_parent_console_if_needed();
    let cli = Cli::parse();

    let code = match cli.command {
        Commands::Displays { json } => cmd_displays(json),
        Commands::Inspect {
            file,
            json,
            scrub,
            ai_prompt,
        } => cmd_inspect(&file, json, scrub, ai_prompt),
        Commands::Lint {
            file,
            json,
            offline,
        } => cmd_lint(&file, json, offline),
        Commands::Launch {
            file,
            dry_run,
            json,
        } => cmd_launch(&file, dry_run, json),
        Commands::Policy { json } => cmd_policy(json),
        Commands::Doctor { json } => cmd_doctor(json),
    };

    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(2))
}

#[derive(Serialize)]
struct DisplaysOutput {
    display_count: usize,
    all_contiguous: bool,
    displays: Vec<DisplayRow>,
}

#[derive(Serialize)]
struct DisplayRow {
    #[serde(flatten)]
    info: DisplayInfo,
    stable_fingerprint: String,
}

fn cmd_displays(json: bool) -> i32 {
    let displays = match enumerate_displays() {
        Ok(list) => list,
        Err(err) => {
            eprintln!("error: {err}");
            return 2;
        }
    };

    let refs: Vec<&DisplayInfo> = displays.iter().collect();
    let contiguity = check_contiguity(&refs);
    let rows: Vec<DisplayRow> = displays
        .into_iter()
        .map(|info| {
            let fp = info.stable_fingerprint();
            DisplayRow {
                info,
                stable_fingerprint: fp,
            }
        })
        .collect();

    let out = DisplaysOutput {
        display_count: rows.len(),
        all_contiguous: contiguity.is_contiguous,
        displays: rows,
    };

    if json {
        print_json(&out);
    } else if out.displays.is_empty() {
        println!("No active displays detected.");
    } else {
        println!(
            "Active Windows displays ({} total, all contiguous: {}):",
            out.display_count, out.all_contiguous
        );
        for d in &out.displays {
            let primary_tag = if d.info.is_primary { " [PRIMARY]" } else { "" };
            let internal_tag = if d.info.is_internal { " [INTERNAL]" } else { "" };
            println!(
                "  mstsc_id={} | {} | {}{}{}",
                d.info.mstsc_id, d.info.gdi_device_name, d.info.friendly_name, primary_tag, internal_tag
            );
            println!(
                "    bounds: ({}, {})..({}, {}) [{}x{}] @ {}% ({} DPI)",
                d.info.bounds.left,
                d.info.bounds.top,
                d.info.bounds.right,
                d.info.bounds.bottom,
                d.info.bounds.width(),
                d.info.bounds.height(),
                d.info.scale_percent,
                d.info.dpi_x
            );
            if let (Some(v), Some(p)) = (d.info.edid_vendor_id, d.info.edid_product_id) {
                println!("    edid: vendor=0x{v:04X} product=0x{p:04X}");
            }
            if let Some(path) = &d.info.monitor_device_path {
                println!("    device_path: {path}");
            }
            println!("    fingerprint: {}", d.stable_fingerprint);
        }
    }

    0
}

#[derive(Serialize)]
struct InspectOutput {
    path: String,
    encoding: RdpEncoding,
    entry_count: usize,
    is_remote_app: bool,
    signature: SignatureInfo,
    binding: Option<ResolvedBindingLookup>,
    entries: Vec<InspectEntry>,
}

#[derive(Serialize)]
struct InspectEntry {
    key: String,
    value_type: char,
    value: String,
}

fn cmd_inspect(path: &Path, json: bool, scrub: bool, ai_prompt: bool) -> i32 {
    let doc = match load_rdp(path) {
        Ok(d) => d,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };

    let policy_set = load_effective_policy();
    let live = enumerate_displays().ok();

    if ai_prompt {
        if policy_set.effective.disable_ai_prompt_copy.value {
            eprintln!("error: AI prompt generation is disabled by Group Policy (DisableAiPromptCopy=1).");
            return 2;
        }
        let lint = lint_document(&doc, live.as_deref(), &policy_set.effective);
        let report = build_scrubbed_report(&doc, &lint, live.as_deref());
        println!("{}", build_ai_prompt(&report, env!("CARGO_PKG_VERSION")));
        return 0;
    }

    if scrub {
        let lint = lint_document(&doc, live.as_deref(), &policy_set.effective);
        println!("{}", build_scrubbed_report(&doc, &lint, live.as_deref()));
        return 0;
    }

    let binding = lookup_effective_binding(path, &doc);
    let output = InspectOutput {
        path: path.display().to_string(),
        encoding: doc.encoding,
        entry_count: doc.entries().count(),
        is_remote_app: doc.is_remote_app(),
        signature: doc.signature_info(),
        binding,
        entries: doc
            .entries()
            .map(|e| InspectEntry {
                key: e.key.clone(),
                value_type: e.value_type.tag(),
                value: e.value.clone(),
            })
            .collect(),
    };

    if json {
        print_json(&output);
    } else {
        println!("File: {}", output.path);
        println!(
            "Encoding: {:?} | Entries: {} | Mode: {} | Signed: {}",
            output.encoding,
            output.entry_count,
            if output.is_remote_app {
                "RemoteApp"
            } else {
                "Desktop"
            },
            output.signature.is_signed()
        );
        if !output.signature.signscope_keys.is_empty() {
            println!("Signscope: {}", output.signature.signscope_keys.join(", "));
        }
        if let Some(b) = &output.binding {
            println!(
                "Pinned binding ({:?}): {} target(s), fallback={:?}, mode={:?}",
                b.source,
                b.binding.targets.len(),
                b.binding.fallback,
                b.binding.window_mode
            );
        }
        for e in &output.entries {
            println!("  {}:{}:{}", e.key, e.value_type, e.value);
        }
    }

    0
}

fn cmd_lint(path: &Path, json: bool, offline: bool) -> i32 {
    let doc = match load_rdp(path) {
        Ok(d) => d,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };

    let policy_set = load_effective_policy();
    let live = if offline {
        None
    } else {
        enumerate_displays().ok()
    };

    let report: LintReport = lint_document(&doc, live.as_deref(), &policy_set.effective);

    if json {
        print_json(&report);
    } else {
        println!(
            "Lint {} -> {} error(s), {} warning(s), {} info (mode={}, signed={})",
            path.display(),
            report.error_count,
            report.warning_count,
            report.info_count,
            if report.is_remote_app {
                "RemoteApp"
            } else {
                "Desktop"
            },
            report.is_signed
        );
        for f in &report.findings {
            let sev = match f.severity {
                LintSeverity::Error => "ERROR",
                LintSeverity::Warning => "WARN ",
                LintSeverity::Info => "INFO ",
            };
            println!("  [{sev}] {} ({}): {}", f.code, f.key.as_deref().unwrap_or("-"), f.message);
            println!("          fix: {}", f.remediation);
        }
    }

    report.exit_code()
}

#[derive(Serialize)]
struct LaunchDryRunOutput {
    path: String,
    dry_run: bool,
    has_binding: bool,
    binding_source: Option<rdpcraft_core::policy::PolicySource>,
    resolved_plan: Option<ResolvedMonitorPlan>,
    existing_selectedmonitors: Option<String>,
    existing_use_multimon: Option<i64>,
    is_signed: bool,
}

fn cmd_launch(path: &Path, dry_run: bool, json: bool) -> i32 {
    let doc = match load_rdp(path) {
        Ok(d) => d,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };

    if !dry_run {
        eprintln!(
            "Live launch execution arrives in Slice 3; pass `--dry-run` in Slice 1 to inspect the resolved monitor plan."
        );
        return 2;
    }

    let live = match enumerate_displays() {
        Ok(list) => list,
        Err(err) => {
            eprintln!("error: {err}");
            return 2;
        }
    };

    let binding = lookup_effective_binding(path, &doc);
    let plan = binding
        .as_ref()
        .map(|b| resolve_binding(&b.binding, &live));

    let out = LaunchDryRunOutput {
        path: path.display().to_string(),
        dry_run: true,
        has_binding: binding.is_some(),
        binding_source: binding.as_ref().map(|b| b.source),
        resolved_plan: plan,
        existing_selectedmonitors: doc.get_str("selectedmonitors").map(ToOwned::to_owned),
        existing_use_multimon: doc.get_int("use multimon"),
        is_signed: doc.signature_info().is_signed(),
    };

    if json {
        print_json(&out);
    } else {
        println!("Dry-run launch plan for {}:", out.path);
        if let Some(p) = &out.resolved_plan {
            println!("  reason: {}", p.reason);
            println!("  use multimon: {}", i32::from(p.use_multimon));
            println!(
                "  selectedmonitors: {}",
                p.selectedmonitors.as_deref().unwrap_or("<none>")
            );
            println!(
                "  winposstr: {}",
                p.winposstr.as_deref().unwrap_or("<none>")
            );
            println!("  contiguous: {}", p.contiguity.is_contiguous);
        } else {
            println!("  No saved monitor binding found; would launch with existing .rdp settings.");
            println!(
                "  existing use multimon={:?}, selectedmonitors={:?}",
                out.existing_use_multimon, out.existing_selectedmonitors
            );
        }
    }

    0
}

#[derive(Serialize)]
struct PolicyOutput {
    any_gpo_enforced: bool,
    user_config_warning: Option<String>,
    effective: EffectivePolicy,
}

fn cmd_policy(json: bool) -> i32 {
    let loaded = load_effective_policy();
    let out = PolicyOutput {
        any_gpo_enforced: loaded.effective.any_gpo_enforced(),
        user_config_warning: loaded.user_config_warning,
        effective: loaded.effective,
    };

    if json {
        print_json(&out);
    } else {
        println!(
            "Effective RdpCraft Policy (any GPO enforced: {}):",
            out.any_gpo_enforced
        );
        if let Some(w) = &out.user_config_warning {
            println!("  [WARN] {w}");
        }
        let e = &out.effective;
        println!(
            "  RdpSignCertThumbprint    = {:?} ({:?}, locked={})",
            e.rdp_sign_cert_thumbprint.value,
            e.rdp_sign_cert_thumbprint.source,
            e.rdp_sign_cert_thumbprint.locked
        );
        println!(
            "  AllowedSigningThumbprints= {:?} ({:?}, locked={})",
            e.allowed_signing_thumbprints.value,
            e.allowed_signing_thumbprints.source,
            e.allowed_signing_thumbprints.locked
        );
        println!(
            "  RequireSignedRdp         = {} ({:?}, locked={})",
            e.require_signed_rdp.value, e.require_signed_rdp.source, e.require_signed_rdp.locked
        );
        println!(
            "  DisplayKeysOnly          = {} ({:?}, locked={})",
            e.display_keys_only.value, e.display_keys_only.source, e.display_keys_only.locked
        );
        println!(
            "  EnforcedRdpKeys          = {:?} ({:?}, locked={})",
            e.enforced_rdp_keys.value, e.enforced_rdp_keys.source, e.enforced_rdp_keys.locked
        );
        println!(
            "  DefaultTemplatePath      = {:?} ({:?}, locked={})",
            e.default_template_path.value,
            e.default_template_path.source,
            e.default_template_path.locked
        );
        println!(
            "  WatchedDirectories       = {:?} ({:?}, locked={})",
            e.watched_directories.value,
            e.watched_directories.source,
            e.watched_directories.locked
        );
        println!(
            "  TrayAutoStart            = {} ({:?}, locked={})",
            e.tray_auto_start.value, e.tray_auto_start.source, e.tray_auto_start.locked
        );
        println!(
            "  DisableLiveWindowMove    = {} ({:?}, locked={})",
            e.disable_live_window_move.value,
            e.disable_live_window_move.source,
            e.disable_live_window_move.locked
        );
        println!(
            "  DisableAiPromptCopy      = {} ({:?}, locked={})",
            e.disable_ai_prompt_copy.value,
            e.disable_ai_prompt_copy.source,
            e.disable_ai_prompt_copy.locked
        );
        println!(
            "  AuditEventLogEnabled     = {} ({:?}, locked={})",
            e.audit_event_log_enabled.value,
            e.audit_event_log_enabled.source,
            e.audit_event_log_enabled.locked
        );
        println!(
            "  LogLevel                 = {} ({:?}, locked={})",
            e.log_level.value, e.log_level.source, e.log_level.locked
        );
    }

    0
}

fn cmd_doctor(json: bool) -> i32 {
    let report = run_doctor();

    if json {
        print_json(&report);
    } else {
        println!("RdpCraft Doctor (overall: {:?}):", report.overall);
        for check in &report.checks {
            println!("  [{:?}] {}: {}", check.status, check.id, check.summary);
            if let Some(detail) = &check.detail {
                println!("         {detail}");
            }
        }
    }

    report.exit_code()
}

fn load_rdp(path: &Path) -> Result<RdpDocument, String> {
    let bytes =
        fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    RdpDocument::parse_bytes(&bytes)
        .map_err(|e| format!("failed to parse {}: {e}", path.display()))
}

fn lookup_effective_binding(path: &Path, doc: &RdpDocument) -> Option<ResolvedBindingLookup> {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let store = load_bindings_store().ok().unwrap_or_default();
    let sidecar = load_sidecar_binding(&canonical).ok().flatten();
    store.lookup(&canonical, doc.get_str("full address"), sidecar.as_ref())
}

fn print_json<T: Serialize>(value: &T) {
    match serde_json::to_string_pretty(value) {
        Ok(s) => println!("{s}"),
        Err(err) => eprintln!("error serializing JSON: {err}"),
    }
}

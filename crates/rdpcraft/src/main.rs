#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! `RdpCraft` main executable (`rdpcraft.exe`).
//!
//! Slice 1 implements the deterministic CLI surface (`displays`, `inspect`, `lint`, `policy`,
//! `doctor`, and `launch --dry-run`). Paired with `rdpcraft.com` (from `rdpcraft-shim`),
//! terminal/PowerShell invocations get native stdout/stderr piping while Explorer/tray launches
//! never flash a console window.

mod editor;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rdpcraft_core::display::{
    DisplayInfo, MoveTarget, ResolvedMonitorPlan, check_contiguity, resolve_binding,
};
use rdpcraft_core::lint::{LintReport, LintSeverity, lint_document};
use rdpcraft_core::policy::{EffectivePolicy, ResolvedBindingLookup};
use rdpcraft_core::rdp::{RdpDocument, RdpEncoding, SignatureInfo};
use rdpcraft_core::redact::{build_ai_prompt, build_scrubbed_report};
use rdpcraft_win::displays::enumerate_displays;
use rdpcraft_win::doctor::run_doctor;
use rdpcraft_win::gpo::{load_bindings_store, load_effective_policy, load_sidecar_binding};
use rdpcraft_win::launcher::launch_rdp_file;
use rdpcraft_win::paths::system32_exe;
use rdpcraft_win::shell_menu::{
    MenuScope, SparseInstallOptions, default_sparse_stage_dir, install_classic_menu,
    install_sparse_menu, shell_menu_status, uninstall_shell_menu,
};
use rdpcraft_win::sync::sync_watched_rdp_files;
use rdpcraft_win::tray::{
    run_tray_watcher, set_tray_autostart, set_tray_move_hotkeys, start_tray_background,
    stop_tray_background, tray_status,
};
use rdpcraft_win::update::{check_for_updates, install_update};
use rdpcraft_win::windows_rdp::{
    MoveSessionOptions, SessionSelector, inspect_active_rdp_sessions, move_active_session,
    reanchor_sessions,
};
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(
    name = "rdpcraft",
    version,
    about = "Windows .rdp editor, drift-proof monitor anchor, and Enterprise GPO launcher"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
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
    /// Open an `.rdp` file in the on-demand `WebView2` `RdpCraft` editor.
    Edit {
        /// Path to the .rdp file.
        file: PathBuf,
        /// Open a separate editor window instead of focusing/reusing an already-open `RdpCraft` window.
        #[arg(long)]
        new_window: bool,
    },
    /// Open the `RdpCraft` editor seeded with a new `.rdp` file (from corporate template or `Default.rdp`).
    New {
        /// Optional target file path.
        file: Option<PathBuf>,
        /// Open a separate editor window instead of focusing/reusing an already-open `RdpCraft` window.
        #[arg(long)]
        new_window: bool,
    },
    /// Sign or re-sign an `.rdp` file via Windows `rdpsign.exe`.
    Sign {
        /// Path to the .rdp file.
        file: PathBuf,
        /// Override certificate thumbprint (otherwise uses GPO / user `RdpSignCertThumbprint`).
        #[arg(long)]
        thumbprint: Option<String>,
        /// Print the signing command without modifying the file.
        #[arg(long)]
        dry_run: bool,
    },
    /// Headless batch sync of watched and pinned `.rdp` files against live displays.
    Sync {
        /// Optional explicit directory (repeatable; otherwise uses GPO/user `WatchedDirectories`).
        #[arg(long = "dir")]
        dirs: Vec<PathBuf>,
        /// Also include all `.rdp` files explicitly saved in `%APPDATA%\RdpCraft\bindings.toml`.
        #[arg(long)]
        include_bound: bool,
        /// Preview proposed changes without writing `.rdp` files.
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run or manage the pure-Win32 system-tray watcher (`WM_DISPLAYCHANGE` + wake debounce, zero idle `WebView2`).
    Tray {
        /// Display settle debounce in milliseconds before auto-sync and snap-back.
        #[arg(long, default_value_t = 2000)]
        debounce_ms: u32,
        /// Inspect whether the tray watcher is running and whether sign-in autostart is enabled.
        #[arg(long)]
        status: bool,
        /// Start the tray watcher detached in the background.
        #[arg(long)]
        start: bool,
        /// Gracefully stop the running tray watcher.
        #[arg(long)]
        stop: bool,
        /// Configure per-user sign-in startup (`HKCU\...\Run\RdpCraftTray`): `on` or `off`.
        #[arg(long, value_enum)]
        autostart: Option<ToggleArg>,
        /// Enable or disable global tray move hotkeys (`Ctrl+Alt+Shift+Left`/`Right`): `on` or `off`.
        #[arg(long, value_enum)]
        hotkeys: Option<ToggleArg>,
        /// Output structured JSON (for `--status`, `--start`, `--stop`, `--autostart`, or `--hotkeys`).
        #[arg(long)]
        json: bool,
    },
    /// Inspect live `mstsc.exe` (`TscShellContainerClass`) windows and check whether any drifted.
    Sessions {
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Dynamically move an open `mstsc.exe` session (fullscreen or windowed) to another monitor.
    Move {
        /// Move to the next physical monitor to the right (wraps around; default if no target flag is set).
        #[arg(long, conflicts_with_all = ["prev", "monitor"])]
        next: bool,
        /// Move to the previous physical monitor to the left (wraps around).
        #[arg(long, conflicts_with_all = ["next", "monitor"])]
        prev: bool,
        /// Move directly to a specific zero-based `mstsc /l` monitor ID (from `rdpcraft displays`).
        #[arg(long, conflicts_with_all = ["next", "prev"])]
        monitor: Option<u32>,
        /// Target a specific window handle (decimal or `0x...` hex from `rdpcraft sessions`).
        #[arg(long)]
        hwnd: Option<String>,
        /// Case-insensitive substring match against session window title or `.rdp` filename/host.
        #[arg(long = "match")]
        title_match: Option<String>,
        /// Only act if an `mstsc.exe` window is currently in the foreground.
        #[arg(long)]
        active_only: bool,
        /// Disable automatic seamless reconnect fallback when moving `use multimon:i:1` sessions.
        #[arg(long)]
        no_reconnect: bool,
        /// Kept for backwards compatibility (seamless reconnect is now enabled by default).
        #[arg(long, hide = true)]
        reconnect: bool,
        /// Preview which session and monitor would be targeted without moving any window.
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Snap drifted single-monitor RDP windows back (or pass `--multi-monitor` for seamless reconnect).
    Reanchor {
        /// Also re-launch drifted multi-monitor fullscreen sessions to take them over on the right screens.
        #[arg(long)]
        multi_monitor: bool,
        /// Preview actions without moving windows or launching `mstsc.exe`.
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Manage Windows 11 top-level (Sparse/MSIX) and classic `.rdp` File Explorer context menus.
    ShellMenu {
        #[command(subcommand)]
        action: ShellMenuCommands,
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
    /// Check GitHub Releases (or GPO `UpdateFeedUrl`) for a newer version of `RdpCraft`, or install it.
    Update {
        /// Allow returning the local 24-hour cached result instead of querying the feed live.
        #[arg(long)]
        cached: bool,
        /// Download the SHA-256 verified MSI installer and launch Windows Installer (`msiexec /qb`).
        #[arg(long)]
        install: bool,
        /// Preview `--install` URL and expected SHA-256 checksum without downloading or launching `msiexec`.
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ShellMenuModeArg {
    Sparse,
    Classic,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ShellUninstallModeArg {
    All,
    Sparse,
    Classic,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ScopeArg {
    User,
    Machine,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ToggleArg {
    On,
    Off,
}

impl From<ScopeArg> for MenuScope {
    fn from(value: ScopeArg) -> Self {
        match value {
            ScopeArg::User => Self::User,
            ScopeArg::Machine => Self::Machine,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ShellMenuCommands {
    /// Inspect Win11 top-level MSIX/Sparse and classic `HKCU`/`HKLM` registration status.
    Status {
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Register the `RdpCraft` context menu on `.rdp` files.
    Install {
        /// Registration mode: `sparse` (Win11 top-level) or `classic` (Win10 / Win11 overflow).
        #[arg(long, value_enum, default_value_t = ShellMenuModeArg::Sparse)]
        mode: ShellMenuModeArg,
        /// Register loose sparse manifest in Windows Developer Mode (zero cert required).
        #[arg(long)]
        dev_mode: bool,
        /// Pack and sign sparse MSIX using a local per-machine self-signed Code Signing cert.
        #[arg(long)]
        self_sign: bool,
        /// Pack and sign sparse MSIX using an existing corporate/PKI certificate thumbprint.
        #[arg(long)]
        cert_thumbprint: Option<String>,
        /// Registry scope for `--mode classic` (`user` = `HKCU`, `machine` = `HKLM`).
        #[arg(long, value_enum, default_value_t = ScopeArg::User)]
        scope: ScopeArg,
        /// Directory containing `rdpcraft.exe` and `rdpcraft_shell_ext.dll` (defaults to current exe dir).
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Directory used to stage sparse manifest/assets/MSIX.
        #[arg(long)]
        stage_dir: Option<PathBuf>,
        /// Preview steps without modifying the system.
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Remove `RdpCraft` context menu registrations.
    Uninstall {
        /// Which registration(s) to remove.
        #[arg(long, value_enum, default_value_t = ShellUninstallModeArg::All)]
        mode: ShellUninstallModeArg,
        /// Registry scope for classic removal (`user` = `HKCU`, `machine` = `HKLM`).
        #[arg(long, value_enum, default_value_t = ScopeArg::User)]
        scope: ScopeArg,
        /// Preview steps without modifying the system.
        #[arg(long)]
        dry_run: bool,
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
        None => editor::run_editor(None, false),
        Some(Commands::Displays { json }) => cmd_displays(json),
        Some(Commands::Inspect {
            file,
            json,
            scrub,
            ai_prompt,
        }) => cmd_inspect(&file, json, scrub, ai_prompt),
        Some(Commands::Lint {
            file,
            json,
            offline,
        }) => cmd_lint(&file, json, offline),
        Some(Commands::Launch {
            file,
            dry_run,
            json,
        }) => cmd_launch(&file, dry_run, json),
        Some(Commands::Edit { file, new_window }) => editor::run_editor(Some(file), new_window),
        Some(Commands::New { file, new_window }) => editor::run_editor(file, new_window),
        Some(Commands::Sign {
            file,
            thumbprint,
            dry_run,
        }) => cmd_sign(&file, thumbprint.as_deref(), dry_run),
        Some(Commands::Sync {
            dirs,
            include_bound,
            dry_run,
            json,
        }) => cmd_sync(&dirs, include_bound, dry_run, json),
        Some(Commands::Tray {
            debounce_ms,
            status,
            start,
            stop,
            autostart,
            hotkeys,
            json,
        }) => cmd_tray(debounce_ms, status, start, stop, autostart, hotkeys, json),
        Some(Commands::Sessions { json }) => cmd_sessions(json),
        Some(Commands::Move {
            next,
            prev,
            monitor,
            hwnd,
            title_match,
            active_only,
            no_reconnect,
            reconnect,
            dry_run,
            json,
        }) => cmd_move(
            next,
            prev,
            monitor,
            hwnd.as_deref(),
            title_match,
            active_only,
            !no_reconnect || reconnect,
            dry_run,
            json,
        ),
        Some(Commands::Reanchor {
            multi_monitor,
            dry_run,
            json,
        }) => cmd_reanchor(multi_monitor, dry_run, json),
        Some(Commands::ShellMenu { action }) => cmd_shell_menu(action),
        Some(Commands::Policy { json }) => cmd_policy(json),
        Some(Commands::Doctor { json }) => cmd_doctor(json),
        Some(Commands::Update {
            cached,
            install,
            dry_run,
            json,
        }) => {
            if install || dry_run {
                cmd_update_install(dry_run, json)
            } else {
                cmd_update_check(cached, json)
            }
        }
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
        return match launch_rdp_file(path) {
            Ok(res) => {
                if json {
                    print_json(&res);
                } else {
                    println!("{}", res.message);
                }
                0
            }
            Err(err) => {
                eprintln!("error: {err}");
                2
            }
        };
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

fn cmd_sign(path: &Path, thumbprint_override: Option<&str>, dry_run: bool) -> i32 {
    let policy = load_effective_policy().effective;
    let thumb = if policy.rdp_sign_cert_thumbprint.locked {
        policy.rdp_sign_cert_thumbprint.value
    } else {
        thumbprint_override
            .map(rdpcraft_core::policy::normalize_thumbprint)
            .or(policy.rdp_sign_cert_thumbprint.value)
    };

    let Some(thumbprint) = thumb else {
        eprintln!(
            "error: no signing certificate thumbprint configured (pass --thumbprint <sha256> or set RdpSignCertThumbprint)."
        );
        return 2;
    };

    let rdpsign = system32_exe("rdpsign.exe");
    if !rdpsign.is_file() {
        eprintln!("error: rdpsign.exe not found at {}", rdpsign.display());
        return 2;
    }

    if dry_run {
        println!(
            "Dry-run: \"{}\" /v /sha256 {} \"{}\"",
            rdpsign.display(),
            thumbprint,
            path.display()
        );
        return 0;
    }

    match std::process::Command::new(&rdpsign)
        .args(["/v", "/sha256", &thumbprint])
        .arg(path)
        .status()
    {
        Ok(status) if status.success() => {
            println!("Signed {} cleanly with rdpsign.exe.", path.display());
            0
        }
        Ok(status) => {
            eprintln!(
                "error: rdpsign.exe exited with code {}",
                status.code().unwrap_or(2)
            );
            2
        }
        Err(err) => {
            eprintln!("error: failed to run rdpsign.exe: {err}");
            2
        }
    }
}

fn cmd_sync(dirs: &[PathBuf], include_bound: bool, dry_run: bool, json: bool) -> i32 {
    match sync_watched_rdp_files(dirs, include_bound, dry_run) {
        Ok(report) => {
            if json {
                print_json(&report);
            } else {
                println!(
                    "RdpCraft Sync (dry_run={}): scanned={}, updated={}, unchanged={}, skipped_signed={}, no_binding={}, errors={}",
                    report.dry_run,
                    report.scanned,
                    report.updated,
                    report.unchanged,
                    report.skipped_signed,
                    report.no_binding,
                    report.errors
                );
                for item in &report.items {
                    println!("  [{:?}] {}: {}", item.outcome, item.path, item.detail);
                }
            }
            report.exit_code()
        }
        Err(err) => {
            eprintln!("error: {err}");
            2
        }
    }
}

#[allow(clippy::fn_params_excessive_bools)]
fn cmd_tray(
    debounce_ms: u32,
    status: bool,
    start: bool,
    stop: bool,
    autostart: Option<ToggleArg>,
    hotkeys: Option<ToggleArg>,
    json: bool,
) -> i32 {
    if !status && !start && !stop && autostart.is_none() && hotkeys.is_none() {
        return match run_tray_watcher(debounce_ms) {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("error: {err}");
                2
            }
        };
    }

    let result = if let Some(toggle) = autostart {
        set_tray_autostart(matches!(toggle, ToggleArg::On))
    } else if let Some(toggle) = hotkeys {
        set_tray_move_hotkeys(matches!(toggle, ToggleArg::On))
    } else if start {
        start_tray_background()
    } else if stop {
        stop_tray_background()
    } else {
        Ok(tray_status())
    };

    match result {
        Ok(st) => {
            if json {
                print_json(&st);
            } else {
                println!(
                    "RdpCraft Tray Watcher: {}",
                    if st.running { "running" } else { "stopped" }
                );
                println!(
                    "  Start at Sign-In : {}{}",
                    if st.autostart_registered {
                        "enabled"
                    } else {
                        "disabled"
                    },
                    if st.gpo_locked {
                        format!(
                            " (GPO locked={})",
                            st.gpo_enforced_value.unwrap_or(false)
                        )
                    } else {
                        String::new()
                    }
                );
                println!(
                    "  Move Hotkeys     : {} ({}){}",
                    if st.live_window_move_blocked_by_gpo {
                        "blocked by GPO"
                    } else if st.move_hotkeys_enabled {
                        "enabled"
                    } else {
                        "disabled"
                    },
                    st.move_hotkeys_shortcut,
                    if st.running && st.move_hotkeys_enabled {
                        if st.move_hotkeys_registered {
                            " [registered]"
                        } else {
                            " [shortcut conflict]"
                        }
                    } else {
                        ""
                    }
                );
                if let Some(cmd) = &st.autostart_command {
                    println!("  Startup Command  : {cmd}");
                }
                println!(
                    "  Watched Folders  : {}",
                    if st.watched_directories.is_empty() {
                        "(pinned files only)".to_owned()
                    } else {
                        st.watched_directories.join(", ")
                    }
                );
            }
            0
        }
        Err(err) => {
            if json {
                print_json(&serde_json::json!({ "ok": false, "error": err }));
            } else {
                eprintln!("error: {err}");
            }
            2
        }
    }
}

fn cmd_sessions(json: bool) -> i32 {
    match inspect_active_rdp_sessions() {
        Ok(sessions) => {
            if json {
                print_json(&sessions);
            } else if sessions.is_empty() {
                println!("No active full-desktop mstsc.exe (TscShellContainerClass) windows found.");
            } else {
                println!("Active mstsc.exe windows ({}):", sessions.len());
                for s in &sessions {
                    let mode_tag = if s.is_multi_monitor_span {
                        "MULTI-SPAN"
                    } else if s.is_multimon_mode {
                        "FULLSCREEN/MULTIMON"
                    } else if s.is_fullscreen {
                        "FULLSCREEN"
                    } else {
                        match s.show_state {
                            rdpcraft_win::windows_rdp::WindowShowState::Maximized => "MAXIMIZED",
                            rdpcraft_win::windows_rdp::WindowShowState::Minimized => "MINIMIZED",
                            rdpcraft_win::windows_rdp::WindowShowState::Normal => "WINDOWED",
                        }
                    };
                    let fg_tag = if s.is_foreground { " [ACTIVE]" } else { "" };
                    println!(
                        "  hwnd=0x{:X} pid={} [{mode_tag}]{fg_tag} | {} | current={:?} target={:?} drifted={}",
                        s.hwnd, s.pid, s.title, s.current_mstsc_ids, s.target_mstsc_ids, s.is_drifted
                    );
                }
            }
            0
        }
        Err(err) => {
            eprintln!("error: {err}");
            2
        }
    }
}

fn parse_hwnd_arg(raw: &str) -> Result<isize, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        isize::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex --hwnd value '{trimmed}'"))
    } else {
        trimmed
            .parse::<isize>()
            .map_err(|_| format!("invalid --hwnd value '{trimmed}' (expected decimal or 0x... hex)"))
    }
}

#[allow(clippy::fn_params_excessive_bools, clippy::too_many_arguments)]
fn cmd_move(
    next: bool,
    prev: bool,
    monitor: Option<u32>,
    hwnd_arg: Option<&str>,
    title_match: Option<String>,
    active_only: bool,
    reconnect: bool,
    dry_run: bool,
    json: bool,
) -> i32 {
    let parsed_hwnd = match hwnd_arg.map(parse_hwnd_arg).transpose() {
        Ok(h) => h,
        Err(err) => {
            if json {
                print_json(&serde_json::json!({ "ok": false, "error": err }));
            } else {
                eprintln!("error: {err}");
            }
            return 2;
        }
    };

    let target = if let Some(id) = monitor {
        MoveTarget::MonitorId(id)
    } else if prev {
        MoveTarget::Prev
    } else {
        let _ = next;
        MoveTarget::Next
    };

    let selector = SessionSelector {
        hwnd: parsed_hwnd,
        title_match,
        active_only,
    };
    let options = MoveSessionOptions {
        allow_reconnect: reconnect,
        dry_run,
    };

    match move_active_session(&selector, target, options) {
        Ok(res) => {
            if json {
                print_json(&res);
            } else {
                println!("[{}] {} — {}", res.action, res.title, res.detail);
            }
            i32::from(res.action == "requires_reconnect" || res.action == "moved_windowed_fallback")
        }
        Err(err) => {
            if json {
                print_json(&serde_json::json!({ "ok": false, "error": err }));
            } else {
                eprintln!("error: {err}");
            }
            2
        }
    }
}

fn cmd_reanchor(multi_monitor: bool, dry_run: bool, json: bool) -> i32 {
    match reanchor_sessions(multi_monitor, dry_run) {
        Ok(report) => {
            if json {
                print_json(&report);
            } else {
                println!(
                    "RdpCraft Re-anchor (dry_run={}): inspected={}, snapped={}, reanchored_multi={}, skipped={}",
                    report.dry_run,
                    report.inspected_sessions,
                    report.moved_single_monitor,
                    report.reanchored_multi_monitor,
                    report.skipped
                );
                for act in &report.actions {
                    println!("  [{}] {} — {}", act.action, act.title, act.detail);
                }
            }
            0
        }
        Err(err) => {
            eprintln!("error: {err}");
            2
        }
    }
}

fn cmd_shell_menu(action: ShellMenuCommands) -> i32 {
    match action {
        ShellMenuCommands::Status { json } => {
            print_shell_menu_status(&shell_menu_status(), json);
            0
        }
        ShellMenuCommands::Install {
            mode,
            dev_mode,
            self_sign,
            cert_thumbprint,
            scope,
            bin_dir,
            stage_dir,
            dry_run,
            json,
        } => {
            let Ok(current_exe) = std::env::current_exe() else {
                eprintln!("error: unable to resolve current executable");
                return 2;
            };
            let resolved_bin_dir = bin_dir
                .or_else(|| current_exe.parent().map(Path::to_path_buf))
                .unwrap_or_else(|| PathBuf::from("."));

            let res = match mode {
                ShellMenuModeArg::Classic => {
                    let include_sign = load_effective_policy()
                        .effective
                        .rdp_sign_cert_thumbprint
                        .value
                        .is_some();
                    install_classic_menu(
                        scope.into(),
                        &resolved_bin_dir.join("rdpcraft.exe"),
                        include_sign,
                        dry_run,
                    )
                }
                ShellMenuModeArg::Sparse => install_sparse_menu(&SparseInstallOptions {
                    bin_dir: resolved_bin_dir,
                    stage_dir: stage_dir.unwrap_or_else(default_sparse_stage_dir),
                    dev_mode,
                    self_sign,
                    cert_thumbprint,
                    dry_run,
                }),
            };
            print_shell_menu_result(res, json)
        }
        ShellMenuCommands::Uninstall {
            mode,
            scope,
            dry_run,
            json,
        } => {
            let (rm_sparse, rm_classic) = match mode {
                ShellUninstallModeArg::All => (true, true),
                ShellUninstallModeArg::Sparse => (true, false),
                ShellUninstallModeArg::Classic => (false, true),
            };
            print_shell_menu_result(
                uninstall_shell_menu(rm_sparse, rm_classic, scope.into(), dry_run),
                json,
            )
        }
    }
}

fn print_shell_menu_status(st: &rdpcraft_win::shell_menu::ShellMenuStatus, json: bool) {
    if json {
        print_json(st);
        return;
    }
    println!("RdpCraft Shell Context Menu Status:");
    println!(
        "  Win11 top-level (MSIX/Sparse): {}",
        if st.win11_top_level.installed {
            format!(
                "INSTALLED ({}, sig={}, dev_mode={})",
                st.win11_top_level
                    .package_full_name
                    .as_deref()
                    .unwrap_or("BlueBlock.RdpCraft"),
                st.win11_top_level
                    .signature_kind
                    .as_deref()
                    .unwrap_or("unknown"),
                st.win11_top_level.is_development_mode
            )
        } else {
            "not installed".to_owned()
        }
    );
    if let Some(loc) = &st.win11_top_level.install_location {
        println!("    install_location: {loc}");
    }
    println!(
        "  Classic menu (HKCU / HKLM):    {} / {}",
        st.classic_hkcu_registered, st.classic_hklm_registered
    );
    println!("  Windows Developer Mode:        {}", st.developer_mode_enabled);
    println!(
        "  Windows SDK makeappx / signtool: {} / {}",
        st.makeappx_path.as_deref().unwrap_or("not found"),
        st.signtool_path.as_deref().unwrap_or("not found")
    );
}

fn print_shell_menu_result(
    res: Result<rdpcraft_win::shell_menu::ShellMenuActionResult, String>,
    json: bool,
) -> i32 {
    match res {
        Ok(out) => {
            if json {
                print_json(&out);
            } else {
                println!("{} [{}]", out.message, out.mode);
                for step in &out.steps {
                    println!("  - {step}");
                }
            }
            0
        }
        Err(err) => {
            eprintln!("error: {err}");
            2
        }
    }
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
        println!(
            "  DisableUpdateCheck       = {} ({:?}, locked={})",
            e.disable_update_check.value,
            e.disable_update_check.source,
            e.disable_update_check.locked
        );
        println!(
            "  DisableSelfUpdate        = {} ({:?}, locked={})",
            e.disable_self_update.value,
            e.disable_self_update.source,
            e.disable_self_update.locked
        );
        println!(
            "  UpdateFeedUrl            = {:?} ({:?}, locked={})",
            e.update_feed_url.value, e.update_feed_url.source, e.update_feed_url.locked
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

fn cmd_update_install(dry_run: bool, json: bool) -> i32 {
    let policy = load_effective_policy().effective;
    match install_update(&policy, env!("CARGO_PKG_VERSION"), dry_run) {
        Ok(res) => {
            if json {
                print_json(&res);
            } else {
                println!("{}", res.message);
                if !res.sha256.is_empty() {
                    println!("  SHA-256: {}", res.sha256);
                }
                if let Some(path) = &res.msi_path {
                    println!("  MSI:     {path}");
                }
                if let Some(log) = &res.msi_log_path {
                    println!("  Log:     {log}");
                }
            }
            0
        }
        Err(err) => {
            if json {
                print_json(&serde_json::json!({ "ok": false, "error": err }));
            } else {
                eprintln!("error: {err}");
            }
            2
        }
    }
}

fn cmd_update_check(cached: bool, json: bool) -> i32 {
    let policy = load_effective_policy().effective;
    let res = check_for_updates(&policy, env!("CARGO_PKG_VERSION"), !cached);

    if json {
        print_json(&res);
    } else {
        match res.status {
            rdpcraft_core::update::UpdateStatusKind::UpToDate => {
                println!(
                    "RdpCraft v{} is up to date (latest: v{}{}).",
                    res.current_version,
                    res.latest_version.as_deref().unwrap_or(&res.current_version),
                    if res.from_cache { ", cached" } else { "" }
                );
            }
            rdpcraft_core::update::UpdateStatusKind::UpdateAvailable => {
                println!(
                    "Update available: v{} -> v{} ({})",
                    res.current_version,
                    res.latest_version.as_deref().unwrap_or("unknown"),
                    if res.is_custom_feed {
                        "custom Enterprise feed"
                    } else {
                        "GitHub Releases"
                    }
                );
                if res.self_update_supported {
                    println!("  Install: rdpcraft update --install");
                }
                if let Some(url) = &res.release_url {
                    println!("  Release: {url}");
                }
                if let Some(cmd) = &res.winget_command {
                    println!("  WinGet:  {cmd}");
                }
                if let Some(notes) = &res.notes_summary {
                    println!("  Summary: {notes}");
                }
            }
            rdpcraft_core::update::UpdateStatusKind::DisabledByPolicy
            | rdpcraft_core::update::UpdateStatusKind::Error => {
                eprintln!(
                    "error: {}",
                    res.error.as_deref().unwrap_or("update check failed")
                );
            }
        }
    }

    res.exit_code()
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

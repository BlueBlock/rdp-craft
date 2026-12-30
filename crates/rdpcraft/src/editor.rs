//! On-demand native Windows `WebView2` (`wry` + `tao`) editor window and JSON-RPC IPC bridge.
//!
//! All HTML, CSS, SVG, and JS assets are compiled directly into `rdpcraft.exe` via `include_str!`
//! (100% offline, zero third-party CDNs, zero Node runtime shipped).

use std::fs;
use std::path::{Path, PathBuf};

use rdpcraft_core::display::{
    DisplayInfo, FallbackRule, MonitorBinding, MoveTarget, WindowMode, ordered_displays_spatial,
};
use rdpcraft_core::lint::{LintReport, lint_document};
use rdpcraft_core::policy::{BindingsStore, EffectivePolicy, SidecarBinding};
use rdpcraft_core::rdp::{RdpDiffItem, RdpDocument, RdpEncoding, RdpValueType, SignatureInfo};
use rdpcraft_core::redact::build_scrubbed_report;
use rdpcraft_core::schema::RDP_KEY_CATALOG;
use rdpcraft_win::audit::{AuditLevel, audit_log_path, emit_audit_event};
use rdpcraft_win::connections::{list_connections, record_recent_file, remove_recent_file};
use rdpcraft_win::displays::enumerate_displays;
use rdpcraft_win::drives::{LocalDriveInfo, list_local_drives};
use rdpcraft_win::gpo::{
    load_bindings_store, load_effective_policy, load_sidecar_binding, save_bindings_store,
    save_sidecar_binding,
};
use rdpcraft_win::identify::flash_identify_overlays;
use rdpcraft_win::launcher::{
    apply_win11_window_chrome, apply_window_icon, launch_rdp_file, pick_open_rdp_dialog,
    pick_save_rdp_dialog, run_rdpsign, save_rdp_document, show_gui_error_if_no_console,
};
use rdpcraft_win::paths::{default_mstsc_rdp_path, webview2_data_dir};
use rdpcraft_win::shell_menu::{
    MenuScope, SparseInstallOptions, default_sparse_stage_dir, install_sparse_menu,
    shell_menu_status, uninstall_shell_menu,
};
use rdpcraft_win::single_instance::{
    EditorSingletonGuard, acquire_editor_singleton, focus_existing_hwnd, try_focus_existing_editor,
};
use rdpcraft_win::tray::{
    set_tray_autostart, set_tray_move_hotkeys, start_tray_background, stop_tray_background,
    tray_status,
};
use rdpcraft_win::update::{
    UpdateRelaunchOptions, check_for_updates, install_update_with_options, open_release_url,
};
use rdpcraft_win::window_state::{
    apply_hwnd_window_placement, capture_and_save_editor_window_state,
    load_resolved_editor_window_placement, show_hwnd_window,
};
use rdpcraft_win::windows_rdp::{
    MoveSessionOptions, SessionSelector, inspect_active_rdp_sessions, move_active_session,
    reanchor_sessions,
};
use serde::{Deserialize, Serialize};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::WindowBuilder;
use wry::{WebContext, WebViewBuilder};

const INDEX_HTML_RAW: &str = include_str!("../ui/index.html");
const STYLES_CSS: &str = include_str!("../ui/styles.css");
const APP_JS: &str = include_str!("../ui/app.js");

#[derive(Debug)]
enum UserEvent {
    IpcMessage(String),
    IpcResponse(String),
    SetTitle(String),
    ActivateAndOpen(Option<String>),
    ExitForUpdate,
}

#[derive(Debug, Deserialize)]
struct IpcRequest {
    id: u64,
    action: String,
    #[serde(default)]
    payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UiEntry {
    key: String,
    value_type: String,
    value: String,
}

#[derive(Debug, Serialize)]
struct UiSignature {
    is_signed: bool,
    has_signature: bool,
    has_signscope: bool,
    signscope_keys: Vec<String>,
}

impl From<SignatureInfo> for UiSignature {
    fn from(s: SignatureInfo) -> Self {
        Self {
            is_signed: s.is_signed(),
            has_signature: s.has_signature,
            has_signscope: s.has_signscope,
            signscope_keys: s.signscope_keys,
        }
    }
}

#[derive(Debug, Serialize)]
struct UiCatalogItem {
    key: &'static str,
    value_type: char,
    category: rdpcraft_core::schema::RdpKeyCategory,
    label: &'static str,
    description: &'static str,
    display_only_allowed: bool,
    ignored_in_remoteapp: bool,
}

#[derive(Debug, Serialize)]
struct EditorStateDto {
    app_version: &'static str,
    file_name: String,
    file_path: Option<String>,
    encoding: RdpEncoding,
    entries: Vec<UiEntry>,
    catalog: Vec<UiCatalogItem>,
    displays: Vec<DisplayInfo>,
    drives: Vec<LocalDriveInfo>,
    signature: UiSignature,
    lint: LintReport,
    diffs: Vec<RdpDiffItem>,
    scrubbed_report: String,
    any_gpo_enforced: bool,
    policy: EffectivePolicy,
    binding: Option<MonitorBinding>,
}

struct EditorSession {
    file_path: Option<PathBuf>,
    original_doc: Option<RdpDocument>,
    current_doc: RdpDocument,
    displays: Vec<DisplayInfo>,
    drives: Vec<LocalDriveInfo>,
    policy: EffectivePolicy,
}

impl EditorSession {
    fn open(initial_path: Option<PathBuf>) -> Result<Self, String> {
        let policy = load_effective_policy().effective;
        let displays = enumerate_displays().unwrap_or_default();
        let drives = list_local_drives();

        let (file_path, original_doc, current_doc) = if let Some(path) = initial_path {
            let bytes =
                fs::read(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let doc = RdpDocument::parse_bytes(&bytes)
                .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
            record_recent_file(&path);
            (Some(path), Some(doc.clone()), doc)
        } else {
            let seeded = seed_new_document(&policy);
            (None, None, seeded)
        };

        Ok(Self {
            file_path,
            original_doc,
            current_doc,
            displays,
            drives,
            policy,
        })
    }

    fn build_dto(&self) -> EditorStateDto {
        let lint = lint_document(&self.current_doc, Some(&self.displays), &self.policy);
        let diffs = self
            .original_doc
            .as_ref()
            .map_or_else(Vec::new, |orig| orig.diff(&self.current_doc));
        let scrubbed_report =
            build_scrubbed_report(&self.current_doc, &lint, Some(&self.displays));

        let binding = self.file_path.as_ref().and_then(|p| {
            let canonical = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            let store = load_bindings_store().ok().unwrap_or_default();
            let sidecar = load_sidecar_binding(&canonical).ok().flatten();
            store
                .lookup(&canonical, self.current_doc.get_str("full address"), sidecar.as_ref())
                .map(|r| r.binding)
        });

        let file_name = self.file_path.as_ref().map_or_else(
            || "untitled.rdp".to_owned(),
            |p| {
                p.file_name()
                    .map_or_else(|| "untitled.rdp".to_owned(), |n| n.to_string_lossy().into_owned())
            },
        );

        let entries = self
            .current_doc
            .entries()
            .map(|e| UiEntry {
                key: e.key.clone(),
                value_type: e.value_type.tag().to_string(),
                value: e.value.clone(),
            })
            .collect();

        let catalog = RDP_KEY_CATALOG
            .iter()
            .map(|c| UiCatalogItem {
                key: c.key,
                value_type: c.value_type.tag(),
                category: c.category,
                label: c.label,
                description: c.description,
                display_only_allowed: c.display_only_allowed,
                ignored_in_remoteapp: c.ignored_in_remoteapp,
            })
            .collect();

        EditorStateDto {
            app_version: env!("CARGO_PKG_VERSION"),
            file_name,
            file_path: self.file_path.as_ref().map(|p| p.display().to_string()),
            encoding: self.current_doc.encoding,
            entries,
            catalog,
            displays: self.displays.clone(),
            drives: self.drives.clone(),
            signature: self.current_doc.signature_info().into(),
            lint,
            diffs,
            scrubbed_report,
            any_gpo_enforced: self.policy.any_gpo_enforced(),
            policy: self.policy.clone(),
            binding,
        }
    }

    fn apply_ui_entries(&mut self, entries: &[UiEntry]) {
        // Start from a clone of original (or current) to preserve raw/blank lines & encoding, then reconcile keys.
        let mut next = self
            .original_doc
            .clone()
            .unwrap_or_else(|| self.current_doc.clone());

        let incoming_keys: Vec<String> = entries
            .iter()
            .map(|e| e.key.to_ascii_lowercase())
            .collect();

        let existing_keys: Vec<String> = next.entries().map(|e| e.key.clone()).collect();
        for key in existing_keys {
            if !incoming_keys.contains(&key.to_ascii_lowercase()) {
                next.remove(&key);
            }
        }

        for item in entries {
            if let Some(vt) = RdpValueType::from_tag(&item.value_type) {
                next.set(item.key.clone(), vt, item.value.clone());
            }
        }

        self.current_doc = next;
    }

    fn build_binding_from_payload(&self, payload: &serde_json::Value) -> MonitorBinding {
        let ids: Vec<u32> = payload
            .get("selected_mstsc_ids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_u64().and_then(|n| u32::try_from(n).ok()))
                    .collect()
            })
            .unwrap_or_default();

        let targets = ids
            .iter()
            .filter_map(|id| self.displays.iter().find(|d| d.mstsc_id == *id))
            .map(DisplayInfo::to_target)
            .collect();

        let window_mode = match payload.get("window_mode").and_then(|v| v.as_str()) {
            Some("windowed") => WindowMode::Windowed,
            Some("windowed_maximized") => WindowMode::WindowedMaximized,
            _ => WindowMode::Fullscreen,
        };

        let fallback = match payload.get("fallback").and_then(|v| v.as_str()) {
            Some("leftmost_2") => FallbackRule::Leftmost { count: 2 },
            Some("rightmost_2") => FallbackRule::Rightmost { count: 2 },
            Some("all_external") => FallbackRule::AllExternal,
            Some("all_monitors") => FallbackRule::AllMonitors,
            _ => FallbackRule::PrimaryOnly,
        };

        MonitorBinding {
            targets,
            fallback,
            window_mode,
            host_hint: self.current_doc.get_str("full address").map(ToOwned::to_owned),
        }
    }

    fn persist_binding(target_path: &Path, binding: MonitorBinding) -> Result<(), String> {
        let canonical = fs::canonicalize(target_path).unwrap_or_else(|_| target_path.to_path_buf());
        let mut store = load_bindings_store().unwrap_or_default();
        store
            .bindings
            .insert(BindingsStore::normalize_path_key(&canonical), binding);
        save_bindings_store(&store)
    }
}

/// Launch the native on-demand `WebView2` editor window (focusing/reusing an existing editor
/// instance unless `allow_new_window` is `true`).
pub fn run_editor(initial_path: Option<PathBuf>, allow_new_window: bool) -> i32 {
    let mut singleton_guard =
        match acquire_or_handoff_editor(initial_path.as_deref(), allow_new_window) {
            EditorStartAction::HandedOff => return 0,
            EditorStartAction::Proceed(guard) => guard,
        };

    let mut session = match EditorSession::open(initial_path) {
        Ok(s) => s,
        Err(err) => {
            report_startup_error(
                &EffectivePolicy::default(),
                &format!("Failed to open editor: {err}"),
            );
            return 2;
        }
    };

    rdpcraft_win::set_process_app_user_model_id();
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let async_proxy = event_loop.create_proxy();
    let ipc_proxy = event_loop.create_proxy();

    if let Some(ref mut guard) = singleton_guard {
        let _ = guard.register_ipc_receiver(move |open_path| {
            let _ = ipc_proxy.send_event(UserEvent::ActivateAndOpen(open_path));
        });
    }

    let Some((window, hwnd_raw, restored_maximized)) = build_editor_window(&session, &event_loop)
    else {
        return 2;
    };

    let Some(mut web_context) = init_webview_context(&session.policy) else {
        return 2;
    };

    let Some(webview) = build_editor_webview(&session.policy, &mut web_context, &window, proxy)
    else {
        return 2;
    };

    if hwnd_raw != 0 {
        show_hwnd_window(hwnd_raw, restored_maximized);
    }

    let mut saved_window_state = false;
    let mut ui_ready = false;
    let mut pending_external_open: Option<String> = None;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            }
            | Event::UserEvent(UserEvent::ExitForUpdate) => {
                persist_window_state_once(hwnd_raw, &mut saved_window_state);
                let _ = singleton_guard.take();
                *control_flow = ControlFlow::Exit;
            }
            Event::LoopDestroyed => {
                persist_window_state_once(hwnd_raw, &mut saved_window_state);
                let _ = singleton_guard.take();
            }
            Event::UserEvent(UserEvent::ActivateAndOpen(opt_path)) => {
                focus_existing_hwnd(hwnd_raw);
                if let Some(path_str) = opt_path {
                    if ui_ready {
                        dispatch_external_open(&webview, &path_str);
                    } else {
                        pending_external_open = Some(path_str);
                    }
                }
            }
            Event::UserEvent(UserEvent::IpcMessage(raw)) => {
                if let Some(response) =
                    handle_ipc_request(&mut session, &raw, hwnd_raw, &async_proxy)
                    && let Ok(json_str) = serde_json::to_string(&response)
                {
                    let script = format!("window.__rdpcraftReceive({json_str});");
                    let _ = webview.evaluate_script(&script);
                }
                if !ui_ready
                    && serde_json::from_str::<IpcRequest>(&raw)
                        .is_ok_and(|req| req.action == "init")
                {
                    ui_ready = true;
                    if let Some(path_str) = pending_external_open.take() {
                        dispatch_external_open(&webview, &path_str);
                    }
                }
            }
            Event::UserEvent(UserEvent::IpcResponse(json_str)) => {
                let script = format!("window.__rdpcraftReceive({json_str});");
                let _ = webview.evaluate_script(&script);
            }
            Event::UserEvent(UserEvent::SetTitle(new_title)) => {
                window.set_title(&new_title);
            }
            _ => {}
        }
    });
}

fn build_editor_window(
    session: &EditorSession,
    event_loop: &tao::event_loop::EventLoop<UserEvent>,
) -> Option<(tao::window::Window, isize, bool)> {
    let title = session.file_path.as_ref().map_or_else(
        || "RdpCraft — New .rdp File".to_owned(),
        |p| {
            format!(
                "RdpCraft — {}",
                p.file_name().unwrap_or_default().to_string_lossy()
            )
        },
    );

    let restored_placement = load_resolved_editor_window_placement(&session.displays);
    let restored_maximized = restored_placement.as_ref().is_some_and(|p| p.maximized);

    let window = match WindowBuilder::new()
        .with_title(title)
        .with_inner_size(LogicalSize::new(1240.0, 820.0))
        .with_min_inner_size(LogicalSize::new(760.0, 560.0))
        .with_visible(!cfg!(windows))
        .build(event_loop)
    {
        Ok(w) => w,
        Err(err) => {
            report_startup_error(
                &session.policy,
                &format!("Failed to create editor window: {err}"),
            );
            return None;
        }
    };

    let hwnd_raw = window_hwnd(&window);
    if hwnd_raw != 0 {
        apply_win11_window_chrome(hwnd_raw, true);
        apply_window_icon(hwnd_raw);
        if let Some(ref placement) = restored_placement {
            let _ = apply_hwnd_window_placement(hwnd_raw, placement);
        }
    }
    Some((window, hwnd_raw, restored_maximized))
}

fn build_editor_webview(
    policy: &EffectivePolicy,
    web_context: &mut WebContext,
    window: &tao::window::Window,
    proxy: tao::event_loop::EventLoopProxy<UserEvent>,
) -> Option<wry::WebView> {
    match WebViewBuilder::new_with_web_context(web_context)
        .with_html(build_bundled_html())
        .with_ipc_handler(move |req| {
            let _ = proxy.send_event(UserEvent::IpcMessage(req.into_body()));
        })
        .build(window)
    {
        Ok(wv) => Some(wv),
        Err(err) => {
            report_startup_error(
                policy,
                &format!(
                    "Failed to initialize Microsoft Edge WebView2 Runtime: {err}\n\nCheck `rdpcraft doctor` and ensure Microsoft Edge WebView2 Runtime is installed."
                ),
            );
            None
        }
    }
}

fn dispatch_external_open(webview: &wry::WebView, path_str: &str) {
    if let Ok(encoded) = serde_json::to_string(path_str) {
        let script =
            format!("if (window.__rdpcraftExternalOpen) window.__rdpcraftExternalOpen({encoded});");
        let _ = webview.evaluate_script(&script);
    }
}

enum EditorStartAction {
    HandedOff,
    Proceed(Option<EditorSingletonGuard>),
}

fn acquire_or_handoff_editor(
    initial_path: Option<&Path>,
    allow_new_window: bool,
) -> EditorStartAction {
    if allow_new_window {
        return EditorStartAction::Proceed(None);
    }
    if let Some(guard) = acquire_editor_singleton() {
        return EditorStartAction::Proceed(Some(guard));
    }
    if try_focus_existing_editor(initial_path) {
        return EditorStartAction::HandedOff;
    }
    EditorStartAction::Proceed(None)
}

fn init_webview_context(policy: &EffectivePolicy) -> Option<WebContext> {
    let wv_data_dir = webview2_data_dir();
    if let Err(err) = fs::create_dir_all(&wv_data_dir) {
        report_startup_error(
            policy,
            &format!(
                "Failed to prepare WebView2 user-data directory {}: {err}",
                wv_data_dir.display()
            ),
        );
        return None;
    }
    Some(WebContext::new(Some(wv_data_dir)))
}

fn persist_window_state_once(hwnd_raw: isize, saved: &mut bool) {
    if !*saved && hwnd_raw != 0 {
        let _ = capture_and_save_editor_window_state(hwnd_raw);
        *saved = true;
    }
}

fn report_startup_error(policy: &EffectivePolicy, msg: &str) {
    eprintln!("error: {msg}");
    emit_audit_event(policy, AuditLevel::Error, 2001, "editor_startup_error", msg);
    let log_hint = audit_log_path();
    let dialog_msg = format!("{msg}\n\nLog: {}", log_hint.display());
    show_gui_error_if_no_console("RdpCraft — Startup Error", &dialog_msg);
}

fn handle_ipc_request(
    session: &mut EditorSession,
    raw: &str,
    hwnd_raw: isize,
    proxy: &tao::event_loop::EventLoopProxy<UserEvent>,
) -> Option<serde_json::Value> {
    let req: IpcRequest = match serde_json::from_str(raw) {
        Ok(r) => r,
        Err(err) => {
            return Some(serde_json::json!({ "id": 0, "ok": false, "error": format!("Invalid IPC JSON: {err}") }));
        }
    };

    // Run update checks and downloads on a detached worker thread so WinHTTP never blocks WebView2.
    if req.action == "check_update" {
        let force = req
            .payload
            .get("force")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let policy = session.policy.clone();
        let req_id = req.id;
        let tx = proxy.clone();
        std::thread::spawn(move || {
            let res = check_for_updates(&policy, env!("CARGO_PKG_VERSION"), force);
            let envelope = match serde_json::to_value(&res) {
                Ok(data) => serde_json::json!({ "id": req_id, "ok": true, "data": data }),
                Err(err) => serde_json::json!({ "id": req_id, "ok": false, "error": err.to_string() }),
            };
            if let Ok(json_str) = serde_json::to_string(&envelope) {
                let _ = tx.send_event(UserEvent::IpcResponse(json_str));
            }
        });
        return None;
    }

    if req.action == "install_update" {
        let policy = session.policy.clone();
        let reopen_file = session.file_path.clone();
        let req_id = req.id;
        let tx = proxy.clone();
        std::thread::spawn(move || {
            let outcome = install_update_with_options(
                &policy,
                env!("CARGO_PKG_VERSION"),
                false,
                &UpdateRelaunchOptions {
                    relaunch_editor: true,
                    reopen_file,
                },
            );
            let should_exit = outcome.as_ref().is_ok_and(|r| r.launched);
            let envelope = match outcome {
                Ok(res) => match serde_json::to_value(&res) {
                    Ok(data) => serde_json::json!({ "id": req_id, "ok": true, "data": data }),
                    Err(err) => serde_json::json!({ "id": req_id, "ok": false, "error": err.to_string() }),
                },
                Err(error) => serde_json::json!({ "id": req_id, "ok": false, "error": error }),
            };
            if let Ok(json_str) = serde_json::to_string(&envelope) {
                let _ = tx.send_event(UserEvent::IpcResponse(json_str));
            }
            if should_exit {
                // Brief pause so the modal shows the SHA-256 verified status before closing cleanly
                // so Windows Installer replaces rdpcraft.exe with zero files-in-use prompts.
                std::thread::sleep(std::time::Duration::from_millis(600));
                let _ = tx.send_event(UserEvent::ExitForUpdate);
            }
        });
        return None;
    }

    if matches!(
        req.action.as_str(),
        "shell_menu_status" | "install_shell_menu" | "uninstall_shell_menu"
    ) {
        spawn_shell_menu_task(req.action, req.id, proxy.clone());
        return None;
    }

    if matches!(
        req.action.as_str(),
        "tray_status" | "tray_start" | "tray_stop" | "tray_set_autostart" | "tray_set_hotkeys"
    ) {
        spawn_tray_task(req.action, req.payload, req.id, proxy.clone());
        return None;
    }

    if matches!(
        req.action.as_str(),
        "list_sessions" | "move_session" | "reanchor_sessions"
    ) {
        spawn_sessions_task(req.action, req.payload, req.id, proxy.clone());
        return None;
    }

    let result = dispatch_action(session, &req.action, &req.payload, hwnd_raw, proxy);
    Some(match result {
        Ok(data) => serde_json::json!({ "id": req.id, "ok": true, "data": data }),
        Err(error) => serde_json::json!({ "id": req.id, "ok": false, "error": error }),
    })
}

fn spawn_shell_menu_task(
    action: String,
    req_id: u64,
    tx: tao::event_loop::EventLoopProxy<UserEvent>,
) {
    std::thread::spawn(move || {
        let outcome: Result<serde_json::Value, String> = match action.as_str() {
            "shell_menu_status" => {
                serde_json::to_value(shell_menu_status()).map_err(|e| e.to_string())
            }
            "install_shell_menu" => {
                let st = shell_menu_status();
                let bin_dir = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(Path::to_path_buf))
                    .unwrap_or_else(|| PathBuf::from("."));
                let opts = SparseInstallOptions {
                    bin_dir,
                    stage_dir: default_sparse_stage_dir(),
                    dev_mode: st.developer_mode_enabled,
                    self_sign: !st.developer_mode_enabled,
                    cert_thumbprint: None,
                    dry_run: false,
                };
                install_sparse_menu(&opts).and_then(|res| {
                    serde_json::to_value(serde_json::json!({
                        "result": res,
                        "status": shell_menu_status(),
                    }))
                    .map_err(|e| e.to_string())
                })
            }
            "uninstall_shell_menu" => {
                uninstall_shell_menu(true, false, MenuScope::User, false).and_then(|res| {
                    serde_json::to_value(serde_json::json!({
                        "result": res,
                        "status": shell_menu_status(),
                    }))
                    .map_err(|e| e.to_string())
                })
            }
            _ => Err("unsupported shell menu action".to_owned()),
        };
        let envelope = match outcome {
            Ok(data) => serde_json::json!({ "id": req_id, "ok": true, "data": data }),
            Err(error) => serde_json::json!({ "id": req_id, "ok": false, "error": error }),
        };
        if let Ok(json_str) = serde_json::to_string(&envelope) {
            let _ = tx.send_event(UserEvent::IpcResponse(json_str));
        }
    });
}

fn spawn_tray_task(
    action: String,
    payload: serde_json::Value,
    req_id: u64,
    tx: tao::event_loop::EventLoopProxy<UserEvent>,
) {
    std::thread::spawn(move || {
        let outcome: Result<serde_json::Value, String> = match action.as_str() {
            "tray_status" => serde_json::to_value(tray_status()).map_err(|e| e.to_string()),
            "tray_start" => start_tray_background()
                .and_then(|st| serde_json::to_value(st).map_err(|e| e.to_string())),
            "tray_stop" => stop_tray_background()
                .and_then(|st| serde_json::to_value(st).map_err(|e| e.to_string())),
            "tray_set_autostart" => {
                let enabled = payload
                    .get("enabled")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                set_tray_autostart(enabled)
                    .and_then(|st| serde_json::to_value(st).map_err(|e| e.to_string()))
            }
            "tray_set_hotkeys" => {
                let enabled = payload
                    .get("enabled")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                set_tray_move_hotkeys(enabled)
                    .and_then(|st| serde_json::to_value(st).map_err(|e| e.to_string()))
            }
            _ => Err("unsupported tray action".to_owned()),
        };
        let envelope = match outcome {
            Ok(data) => serde_json::json!({ "id": req_id, "ok": true, "data": data }),
            Err(error) => serde_json::json!({ "id": req_id, "ok": false, "error": error }),
        };
        if let Ok(json_str) = serde_json::to_string(&envelope) {
            let _ = tx.send_event(UserEvent::IpcResponse(json_str));
        }
    });
}

fn build_sessions_payload() -> Result<serde_json::Value, String> {
    let displays = enumerate_displays().unwrap_or_default();
    let ordered: Vec<DisplayInfo> = ordered_displays_spatial(&displays)
        .into_iter()
        .cloned()
        .collect();
    let sessions = inspect_active_rdp_sessions()?;
    let policy = load_effective_policy().effective;
    serde_json::to_value(serde_json::json!({
        "sessions": sessions,
        "displays": ordered,
        "blocked_by_gpo": policy.disable_live_window_move.value,
    }))
    .map_err(|e| e.to_string())
}

fn spawn_sessions_task(
    action: String,
    payload: serde_json::Value,
    req_id: u64,
    tx: tao::event_loop::EventLoopProxy<UserEvent>,
) {
    std::thread::spawn(move || {
        let outcome: Result<serde_json::Value, String> = match action.as_str() {
            "list_sessions" => build_sessions_payload(),
            "move_session" => {
                let hwnd = payload
                    .get("hwnd")
                    .and_then(serde_json::Value::as_i64)
                    .and_then(|v| isize::try_from(v).ok());
                let target = match payload.get("target") {
                    Some(v) if v.as_str() == Some("prev") => MoveTarget::Prev,
                    Some(v) if v.as_str() == Some("next") => MoveTarget::Next,
                    Some(v) => v
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .map_or(MoveTarget::Next, MoveTarget::MonitorId),
                    None => MoveTarget::Next,
                };
                let allow_reconnect = payload
                    .get("allow_reconnect")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                let selector = SessionSelector {
                    hwnd,
                    ..Default::default()
                };
                let opts = MoveSessionOptions {
                    allow_reconnect,
                    dry_run: false,
                };
                move_active_session(&selector, target, opts).and_then(|res| {
                    let snapshot =
                        build_sessions_payload().unwrap_or_else(|_| serde_json::json!({}));
                    serde_json::to_value(serde_json::json!({
                        "result": res,
                        "snapshot": snapshot,
                    }))
                    .map_err(|e| e.to_string())
                })
            }
            "reanchor_sessions" => {
                let multi = payload
                    .get("multi_monitor")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                reanchor_sessions(multi, false).and_then(|report| {
                    let snapshot =
                        build_sessions_payload().unwrap_or_else(|_| serde_json::json!({}));
                    serde_json::to_value(serde_json::json!({
                        "report": report,
                        "snapshot": snapshot,
                    }))
                    .map_err(|e| e.to_string())
                })
            }
            _ => Err("unsupported sessions action".to_owned()),
        };
        let envelope = match outcome {
            Ok(data) => serde_json::json!({ "id": req_id, "ok": true, "data": data }),
            Err(error) => serde_json::json!({ "id": req_id, "ok": false, "error": error }),
        };
        if let Ok(json_str) = serde_json::to_string(&envelope) {
            let _ = tx.send_event(UserEvent::IpcResponse(json_str));
        }
    });
}

fn dispatch_action(
    session: &mut EditorSession,
    action: &str,
    payload: &serde_json::Value,
    hwnd_raw: isize,
    proxy: &tao::event_loop::EventLoopProxy<UserEvent>,
) -> Result<serde_json::Value, String> {
    match action {
        "init" => serde_json::to_value(session.build_dto()).map_err(|e| e.to_string()),
        "set_theme" => {
            let dark = payload
                .get("dark")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            if hwnd_raw != 0 {
                apply_win11_window_chrome(hwnd_raw, dark);
            }
            Ok(serde_json::json!({ "ok": true }))
        }
        "identify_monitors" => {
            flash_identify_overlays(session.displays.clone(), 2500);
            Ok(serde_json::json!({ "ok": true }))
        }
        "refresh_displays" => {
            session.displays = enumerate_displays().map_err(|e| e.to_string())?;
            Ok(serde_json::json!({ "displays": session.displays }))
        }
        "analyze" => handle_analyze_action(session, payload),
        "new_document" => {
            session.file_path = None;
            session.original_doc = None;
            session.current_doc = seed_new_document(&session.policy);
            let _ = proxy.send_event(UserEvent::SetTitle("RdpCraft — New .rdp File".to_owned()));
            serde_json::to_value(session.build_dto()).map_err(|e| e.to_string())
        }
        "open_dialog" => {
            let Some(chosen) = pick_open_rdp_dialog() else {
                return Ok(serde_json::Value::Null);
            };
            open_rdp_into_session(session, chosen, proxy)
        }
        "list_connections" => {
            serde_json::to_value(list_connections(&session.policy)).map_err(|e| e.to_string())
        }
        "open_path" => {
            let raw_path = payload
                .get("path")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "missing connection path".to_owned())?;
            open_rdp_into_session(session, PathBuf::from(raw_path), proxy)
        }
        "launch_path" => {
            let raw_path = payload
                .get("path")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "missing connection path".to_owned())?;
            let launch = launch_rdp_file(Path::new(raw_path))?;
            Ok(serde_json::json!({ "message": launch.message }))
        }
        "remove_recent" => {
            let raw_path = payload
                .get("path")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "missing connection path".to_owned())?;
            remove_recent_file(Path::new(raw_path))?;
            serde_json::to_value(list_connections(&session.policy)).map_err(|e| e.to_string())
        }
        "save" | "save_and_launch" => {
            handle_save_action(session, payload, action == "save_and_launch", proxy)
        }
        "resign_now" => handle_resign_now(session),
        "export_sidecar" => {
            let Some(path) = &session.file_path else {
                return Err("Save the .rdp file first before exporting a portable sidecar.".to_owned());
            };
            let mut binding = session.build_binding_from_payload(payload);
            binding.targets.clear();
            let sidecar_path = save_sidecar_binding(
                path,
                &SidecarBinding {
                    schema_version: 1,
                    binding,
                },
            )?;
            Ok(serde_json::json!({
                "message": format!("Exported portable sidecar {}", sidecar_path.display()),
            }))
        }
        "open_release_url" => {
            let url = payload
                .get("url")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "missing release URL".to_owned())?;
            open_release_url(url, &session.policy)?;
            Ok(serde_json::json!({ "ok": true }))
        }
        _ => Err(format!("Unknown IPC action '{action}'")),
    }
}

fn handle_analyze_action(
    session: &mut EditorSession,
    payload: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let entries: Vec<UiEntry> = serde_json::from_value(
        payload
            .get("entries")
            .cloned()
            .unwrap_or(serde_json::Value::Array(Vec::new())),
    )
    .map_err(|e| format!("invalid entries payload: {e}"))?;
    session.apply_ui_entries(&entries);
    let lint = lint_document(&session.current_doc, Some(&session.displays), &session.policy);
    let diffs = session
        .original_doc
        .as_ref()
        .map_or_else(Vec::new, |orig| orig.diff(&session.current_doc));
    let scrubbed_report = build_scrubbed_report(&session.current_doc, &lint, Some(&session.displays));
    let signature: UiSignature = session.current_doc.signature_info().into();
    Ok(serde_json::json!({
        "lint": lint,
        "diffs": diffs,
        "scrubbed_report": scrubbed_report,
        "signature": signature,
    }))
}

fn handle_resign_now(session: &mut EditorSession) -> Result<serde_json::Value, String> {
    let Some(path) = session.file_path.clone() else {
        return Err("Save the .rdp file first before signing.".to_owned());
    };
    let Some(thumb) = session.policy.rdp_sign_cert_thumbprint.value.as_deref() else {
        return Err("No RdpSignCertThumbprint configured.".to_owned());
    };
    run_rdpsign(&path, thumb)?;
    let bytes = fs::read(&path).map_err(|e| e.to_string())?;
    let doc = RdpDocument::parse_bytes(&bytes).map_err(|e| e.to_string())?;
    session.original_doc = Some(doc.clone());
    session.current_doc = doc;
    Ok(serde_json::json!({ "state": session.build_dto() }))
}

fn open_rdp_into_session(
    session: &mut EditorSession,
    chosen: PathBuf,
    proxy: &tao::event_loop::EventLoopProxy<UserEvent>,
) -> Result<serde_json::Value, String> {
    let bytes =
        fs::read(&chosen).map_err(|e| format!("failed to read {}: {e}", chosen.display()))?;
    let doc = RdpDocument::parse_bytes(&bytes)
        .map_err(|e| format!("failed to parse {}: {e}", chosen.display()))?;
    record_recent_file(&chosen);
    let title = format!(
        "RdpCraft — {}",
        chosen.file_name().unwrap_or_default().to_string_lossy()
    );
    let _ = proxy.send_event(UserEvent::SetTitle(title));
    session.file_path = Some(chosen);
    session.original_doc = Some(doc.clone());
    session.current_doc = doc;
    serde_json::to_value(session.build_dto()).map_err(|e| e.to_string())
}

fn handle_save_action(
    session: &mut EditorSession,
    payload: &serde_json::Value,
    and_launch: bool,
    proxy: &tao::event_loop::EventLoopProxy<UserEvent>,
) -> Result<serde_json::Value, String> {
    let entries: Vec<UiEntry> = serde_json::from_value(
        payload
            .get("entries")
            .cloned()
            .unwrap_or(serde_json::Value::Array(Vec::new())),
    )
    .map_err(|e| format!("invalid entries payload: {e}"))?;
    session.apply_ui_entries(&entries);
    let resign = payload
        .get("resign")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    let target_path = if let Some(existing) = &session.file_path {
        existing.clone()
    } else {
        let Some(chosen) = pick_save_rdp_dialog(Some("connection.rdp")) else {
            return Err("Save canceled.".to_owned());
        };
        chosen
    };

    let save_res = save_rdp_document(
        &target_path,
        session.original_doc.as_ref(),
        &session.current_doc,
        &session.policy,
        resign,
        true,
    )?;

    let binding = session.build_binding_from_payload(payload);
    EditorSession::persist_binding(&target_path, binding)?;
    record_recent_file(&target_path);

    let reloaded_bytes = fs::read(&target_path)
        .map_err(|e| format!("saved, but failed to reload {}: {e}", target_path.display()))?;
    let reloaded = RdpDocument::parse_bytes(&reloaded_bytes)
        .map_err(|e| format!("reloaded .rdp parse error: {e}"))?;
    let title = format!(
        "RdpCraft — {}",
        target_path.file_name().unwrap_or_default().to_string_lossy()
    );
    let _ = proxy.send_event(UserEvent::SetTitle(title));
    session.file_path = Some(target_path.clone());
    session.original_doc = Some(reloaded.clone());
    session.current_doc = reloaded;

    let mut msg = if save_res.resigned {
        format!("Saved & re-signed {}.", target_path.display())
    } else if let Some(warn) = save_res.signature_warning {
        format!("Saved {} ({warn})", target_path.display())
    } else {
        format!("Saved {} and monitor binding.", target_path.display())
    };

    if and_launch {
        let launch = launch_rdp_file(&target_path)?;
        msg = format!("{msg} {}", launch.message);
    }

    Ok(serde_json::json!({
        "message": msg,
        "state": session.build_dto(),
    }))
}

fn seed_new_document(policy: &EffectivePolicy) -> RdpDocument {
    // 1. Corporate GPO DefaultTemplatePath if configured & readable.
    if let Some(tpl) = policy.default_template_path.value.as_deref()
        && let Ok(bytes) = fs::read(tpl)
        && let Ok(doc) = RdpDocument::parse_bytes(&bytes)
    {
        return doc;
    }

    // 2. Windows Default.rdp if present.
    if let Some(default_rdp) = default_mstsc_rdp_path()
        && let Ok(bytes) = fs::read(default_rdp)
        && let Ok(doc) = RdpDocument::parse_bytes(&bytes)
    {
        return doc;
    }

    // 3. Clean sensible defaults.
    let mut doc = RdpDocument::default();
    doc.set("full address", RdpValueType::Str, "");
    doc.set("screen mode id", RdpValueType::Int, "2");
    doc.set("use multimon", RdpValueType::Int, "1");
    doc.set("session bpp", RdpValueType::Int, "32");
    doc.set("compression", RdpValueType::Int, "1");
    doc.set("keyboardhook", RdpValueType::Int, "2");
    doc.set("audiomode", RdpValueType::Int, "0");
    doc.set("redirectclipboard", RdpValueType::Int, "1");
    doc.set("enablecredsspsupport", RdpValueType::Int, "1");
    doc.set("dynamic resolution", RdpValueType::Int, "1");
    doc
}

fn build_bundled_html() -> String {
    INDEX_HTML_RAW
        .replace("/*__RDPCRAFT_CSS__*/", STYLES_CSS)
        .replace("<link rel=\"stylesheet\" href=\"styles.css\" />", "")
        .replace("/*__RDPCRAFT_JS__*/", APP_JS)
        .replace("<script src=\"app.js\"></script>", "")
}

#[cfg(windows)]
fn window_hwnd(window: &tao::window::Window) -> isize {
    use tao::platform::windows::WindowExtWindows;
    window.hwnd()
}

#[cfg(not(windows))]
fn window_hwnd(_window: &tao::window::Window) -> isize {
    0
}

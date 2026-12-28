//! Pure-Win32 resident system-tray watcher (`rdpcraft tray`).
//!
//! Uses zero `WebView2` and zero GPU overhead while idle (~2–4 MB RAM). Listens to top-level
//! broadcast messages (`WM_DISPLAYCHANGE`, `WM_POWERBROADCAST`, `GUID_CONSOLE_DISPLAY_STATE`, and
//! Explorer `TaskbarCreated`), debounces `DisplayPort` EDID settle, syncs watched `.rdp` files, and
//! snaps drifted single-monitor/windowed `TscShellContainerClass` windows back cleanly.

use std::path::PathBuf;

/// Launch the pure-Win32 tray watcher loop (blocks until user selects Quit).
pub fn run_tray_watcher(debounce_ms: u32) -> Result<(), String> {
    #[cfg(windows)]
    {
        run_tray_win32(debounce_ms.clamp(250, 30_000))
    }
    #[cfg(not(windows))]
    {
        let _ = debounce_ms;
        Err("System tray watcher is Windows-only".to_owned())
    }
}

#[cfg(windows)]
const TRAY_CALLBACK_MSG: u32 = windows::Win32::UI::WindowsAndMessaging::WM_APP + 10;
#[cfg(windows)]
const DEBOUNCE_TIMER_ID: usize = 42;
#[cfg(windows)]
const TRAY_ICON_ID: u32 = 1;

#[cfg(windows)]
const CMD_OPEN_EDITOR: usize = 1001;
#[cfg(windows)]
const CMD_IDENTIFY: usize = 1002;
#[cfg(windows)]
const CMD_SYNC_NOW: usize = 1003;
#[cfg(windows)]
const CMD_SNAP_WINDOWS: usize = 1004;
#[cfg(windows)]
const CMD_REANCHOR_MULTI: usize = 1005;
#[cfg(windows)]
const CMD_QUIT: usize = 1099;

#[cfg(windows)]
struct TrayState {
    debounce_ms: u32,
    taskbar_created_msg: u32,
    hicon: windows::Win32::UI::WindowsAndMessaging::HICON,
    exe_path: PathBuf,
}

#[cfg(windows)]
fn run_tray_win32(debounce_ms: u32) -> Result<(), String> {
    use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HINSTANCE};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Power::{
        RegisterPowerSettingNotification, UnregisterPowerSettingNotification,
    };
    use windows::Win32::System::SystemServices::GUID_CONSOLE_DISPLAY_STATE;
    use windows::Win32::System::Threading::{CreateMutexW, ReleaseMutex};
    use windows::Win32::UI::WindowsAndMessaging::{
        DEVICE_NOTIFY_WINDOW_HANDLE, DestroyIcon, DestroyWindow, DispatchMessageW, GWLP_USERDATA,
        GetMessageW, MSG, RegisterWindowMessageW, SetWindowLongPtrW, TranslateMessage,
    };
    use windows::core::PCWSTR;

    use crate::audit::{AuditLevel, emit_audit_event};
    use crate::gpo::{load_effective_policy, to_wide_null};

    // Single-instance guard prevents duplicate tray icons.
    let mutex_name = to_wide_null(r"Local\RdpCraftTraySingleton");
    let mutex = unsafe { CreateMutexW(None, false, PCWSTR(mutex_name.as_ptr())) }
        .map_err(|e| format!("CreateMutexW failed: {e}"))?;
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe {
            let _ = CloseHandle(mutex);
        }
        return Err("RdpCraft tray watcher is already running.".to_owned());
    }

    let hinst: HINSTANCE = unsafe { GetModuleHandleW(PCWSTR::null()) }
        .map(Into::into)
        .map_err(|e| e.to_string())?;
    let hwnd = create_tray_message_window(hinst)?;

    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("rdpcraft.exe"));
    let hicon = load_tray_icon(&exe_path);
    let taskbar_msg_name = to_wide_null("TaskbarCreated");
    let taskbar_created_msg = unsafe { RegisterWindowMessageW(PCWSTR(taskbar_msg_name.as_ptr())) };

    let state = Box::new(TrayState {
        debounce_ms,
        taskbar_created_msg,
        hicon,
        exe_path,
    });
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (&raw const *state) as isize);
    }

    add_tray_icon(hwnd, hicon);
    let display_state_guid = GUID_CONSOLE_DISPLAY_STATE;
    let power_notify = unsafe {
        RegisterPowerSettingNotification(
            windows::Win32::Foundation::HANDLE(hwnd.0),
            &raw const display_state_guid,
            DEVICE_NOTIFY_WINDOW_HANDLE,
        )
        .ok()
    };

    let policy = load_effective_policy().effective;
    emit_audit_event(
        &policy,
        AuditLevel::Info,
        1000,
        "tray_started",
        &format!("RdpCraft tray watcher started (settle debounce={debounce_ms}ms)"),
    );

    let mut msg = MSG::default();
    while unsafe { GetMessageW(&raw mut msg, None, 0, 0) }.as_bool() {
        unsafe {
            let _ = TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
    }

    remove_tray_icon(hwnd);
    if let Some(p) = power_notify {
        unsafe {
            let _ = UnregisterPowerSettingNotification(p);
        }
    }
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let _ = DestroyWindow(hwnd);
        if !hicon.is_invalid() {
            let _ = DestroyIcon(hicon);
        }
        let _ = ReleaseMutex(mutex);
        let _ = CloseHandle(mutex);
    }
    drop(state);

    Ok(())
}

#[cfg(windows)]
fn create_tray_message_window(
    hinst: windows::Win32::Foundation::HINSTANCE,
) -> Result<windows::Win32::Foundation::HWND, String> {
    use std::ffi::c_void;

    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, RegisterClassW, WINDOW_EX_STYLE, WNDCLASSW, WS_OVERLAPPED,
    };
    use windows::core::PCWSTR;

    let class_name = crate::gpo::to_wide_null("RdpCraftTrayMessageWindow");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(tray_wnd_proc),
        hInstance: hinst,
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };
    unsafe {
        let _ = RegisterClassW(&raw const wc);
    }

    // Top-level invisible WS_OVERLAPPED window (NOT HWND_MESSAGE) so WM_DISPLAYCHANGE and
    // WM_POWERBROADCAST broadcasts are reliably delivered by Windows.
    unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(class_name.as_ptr()),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(hinst),
            None::<*const c_void>,
        )
    }
    .map_err(|e| format!("CreateWindowExW failed: {e}"))
}

#[cfg(windows)]
unsafe extern "system" fn tray_wnd_proc(
    hwnd: windows::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows::Win32::Foundation::WPARAM,
    lparam: windows::Win32::Foundation::LPARAM,
) -> windows::Win32::Foundation::LRESULT {
    use windows::Win32::Foundation::LRESULT;
    use windows::Win32::UI::WindowsAndMessaging::{
        DefWindowProcW, GWLP_USERDATA, GetWindowLongPtrW, KillTimer, PBT_APMRESUMEAUTOMATIC,
        PBT_APMRESUMESUSPEND, PBT_POWERSETTINGCHANGE, PostQuitMessage, SetTimer, WM_COMMAND,
        WM_DESTROY, WM_DISPLAYCHANGE, WM_LBUTTONDBLCLK, WM_POWERBROADCAST, WM_RBUTTONUP, WM_TIMER,
    };

    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const TrayState;
    if !ptr.is_null() {
        let state = unsafe { &*ptr };
        if msg == state.taskbar_created_msg && state.taskbar_created_msg != 0 {
            add_tray_icon(hwnd, state.hicon);
            return LRESULT(0);
        }

        match msg {
            WM_DISPLAYCHANGE => {
                unsafe {
                    SetTimer(Some(hwnd), DEBOUNCE_TIMER_ID, state.debounce_ms, None);
                }
                return LRESULT(0);
            }
            WM_POWERBROADCAST => {
                let code = u32::try_from(wparam.0).unwrap_or(0);
                if code == PBT_APMRESUMEAUTOMATIC
                    || code == PBT_APMRESUMESUSPEND
                    || code == PBT_POWERSETTINGCHANGE
                {
                    unsafe {
                        SetTimer(Some(hwnd), DEBOUNCE_TIMER_ID, state.debounce_ms, None);
                    }
                }
                return LRESULT(0);
            }
            WM_TIMER if wparam.0 == DEBOUNCE_TIMER_ID => {
                unsafe {
                    let _ = KillTimer(Some(hwnd), DEBOUNCE_TIMER_ID);
                }
                handle_display_settled(hwnd);
                return LRESULT(0);
            }
            TRAY_CALLBACK_MSG => {
                let mouse_msg = u32::try_from(lparam.0 & 0xFFFF).unwrap_or(0);
                if mouse_msg == WM_RBUTTONUP {
                    show_tray_context_menu(hwnd);
                } else if mouse_msg == WM_LBUTTONDBLCLK {
                    spawn_editor_detached(&state.exe_path);
                }
                return LRESULT(0);
            }
            WM_COMMAND => {
                let cmd_id = wparam.0 & 0xFFFF;
                handle_menu_command(hwnd, state, cmd_id);
                return LRESULT(0);
            }
            WM_DESTROY => {
                unsafe {
                    PostQuitMessage(0);
                }
                return LRESULT(0);
            }
            _ => {}
        }
    }

    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

#[cfg(windows)]
fn handle_display_settled(hwnd: windows::Win32::Foundation::HWND) {
    let policy = crate::gpo::load_effective_policy().effective;
    crate::audit::emit_audit_event(
        &policy,
        crate::audit::AuditLevel::Debug,
        1002,
        "display_change_settled",
        "Display topology settled; syncing watched .rdp files and checking active RDP windows",
    );

    let synced = crate::sync::sync_watched_rdp_files(&[], true, false).ok();
    let reanchored = crate::windows_rdp::reanchor_sessions(false, false).ok();

    let updated = synced.as_ref().map_or(0, |r| r.updated);
    let moved = reanchored.as_ref().map_or(0, |r| r.moved_single_monitor);
    if updated > 0 || moved > 0 {
        show_tray_balloon(
            hwnd,
            "RdpCraft Display Sync",
            &format!(
                "Updated {updated} .rdp file(s) and snapped {moved} drifted RDP window(s)."
            ),
        );
    }
}

#[cfg(windows)]
fn handle_menu_command(
    hwnd: windows::Win32::Foundation::HWND,
    state: &TrayState,
    cmd_id: usize,
) {
    use windows::Win32::UI::WindowsAndMessaging::PostQuitMessage;

    match cmd_id {
        CMD_OPEN_EDITOR => spawn_editor_detached(&state.exe_path),
        CMD_IDENTIFY => {
            if let Ok(displays) = crate::displays::enumerate_displays() {
                crate::identify::flash_identify_overlays(displays, 2500);
            }
        }
        CMD_SYNC_NOW => {
            if let Ok(r) = crate::sync::sync_watched_rdp_files(&[], true, false) {
                show_tray_balloon(
                    hwnd,
                    "RdpCraft Sync",
                    &format!(
                        "Scanned {}: {} updated, {} unchanged, {} skipped signed.",
                        r.scanned, r.updated, r.unchanged, r.skipped_signed
                    ),
                );
            }
        }
        CMD_SNAP_WINDOWS => {
            if let Ok(r) = crate::windows_rdp::reanchor_sessions(false, false) {
                show_tray_balloon(
                    hwnd,
                    "RdpCraft Window Snap",
                    &format!(
                        "Inspected {} RDP window(s); snapped {} back to pinned displays.",
                        r.inspected_sessions, r.moved_single_monitor
                    ),
                );
            }
        }
        CMD_REANCHOR_MULTI => {
            if let Ok(r) = crate::windows_rdp::reanchor_sessions(true, false) {
                show_tray_balloon(
                    hwnd,
                    "RdpCraft Re-anchor",
                    &format!(
                        "Snapped {} single-monitor and re-anchored {} multi-monitor session(s).",
                        r.moved_single_monitor, r.reanchored_multi_monitor
                    ),
                );
            }
        }
        CMD_QUIT => unsafe {
            PostQuitMessage(0);
        },
        _ => {}
    }
}

#[cfg(windows)]
fn show_tray_context_menu(hwnd: windows::Win32::Foundation::HWND) {
    use windows::Win32::Foundation::{LPARAM, POINT, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos, MF_SEPARATOR, MF_STRING,
        PostMessageW, SetForegroundWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TrackPopupMenuEx,
        WM_NULL,
    };
    use windows::core::PCWSTR;

    use crate::gpo::to_wide_null;

    let Ok(menu) = (unsafe { CreatePopupMenu() }) else {
        return;
    };

    let items: &[(usize, Option<&str>)] = &[
        (CMD_OPEN_EDITOR, Some("Open RdpCraft Editor...")),
        (CMD_IDENTIFY, Some("Identify Monitors")),
        (0, None),
        (CMD_SYNC_NOW, Some("Sync Watched .rdp Files Now")),
        (CMD_SNAP_WINDOWS, Some("Snap Drifted RDP Windows Back")),
        (CMD_REANCHOR_MULTI, Some("Re-anchor Multi-Monitor Sessions")),
        (0, None),
        (CMD_QUIT, Some("Quit RdpCraft Tray")),
    ];

    for &(id, label) in items {
        if let Some(text) = label {
            let wide = to_wide_null(text);
            unsafe {
                let _ = AppendMenuW(menu, MF_STRING, id, PCWSTR(wide.as_ptr()));
            }
        } else {
            unsafe {
                let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
            }
        }
    }

    let mut pt = POINT::default();
    unsafe {
        let _ = GetCursorPos(&raw mut pt);
        let _ = SetForegroundWindow(hwnd);
        let _ = TrackPopupMenuEx(
            menu,
            (TPM_LEFTALIGN | TPM_BOTTOMALIGN).0,
            pt.x,
            pt.y,
            hwnd,
            None,
        );
        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(menu);
    }
}

#[cfg(windows)]
fn load_tray_icon(exe_path: &std::path::Path) -> windows::Win32::UI::WindowsAndMessaging::HICON {
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, HICON, IDI_APPLICATION, IMAGE_ICON, LR_DEFAULTCOLOR, LR_LOADFROMFILE,
        LoadIconW, LoadImageW, SM_CXSMICON, SM_CYSMICON,
    };
    use windows::core::PCWSTR;

    use crate::gpo::to_wide_null;

    let cx = unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16);
    let cy = unsafe { GetSystemMetrics(SM_CYSMICON) }.max(16);

    // Prefer the embedded Win32 PE icon resource (ID 1) at exact DPI-scaled tray dimensions.
    if let Ok(hmod) = unsafe { GetModuleHandleW(PCWSTR::null()) }
        && let Ok(handle) = unsafe {
            LoadImageW(
                Some(hmod.into()),
                PCWSTR(std::ptr::without_provenance::<u16>(1)),
                IMAGE_ICON,
                cx,
                cy,
                LR_DEFAULTCOLOR,
            )
        }
    {
        return HICON(handle.0);
    }

    let ico_path = exe_path
        .parent()
        .and_then(|d| crate::shell_menu::ensure_icon_file(d).ok())
        .or_else(|| {
            let stage = crate::shell_menu::default_sparse_stage_dir();
            let _ = std::fs::create_dir_all(&stage);
            crate::shell_menu::ensure_icon_file(&stage).ok()
        });

    if let Some(p) = ico_path {
        let wide = to_wide_null(&p.display().to_string());
        if let Ok(handle) = unsafe {
            LoadImageW(
                None,
                PCWSTR(wide.as_ptr()),
                IMAGE_ICON,
                cx,
                cy,
                LR_LOADFROMFILE,
            )
        } {
            return HICON(handle.0);
        }
    }

    unsafe { LoadIconW(None, IDI_APPLICATION).unwrap_or_default() }
}

#[cfg(windows)]
fn add_tray_icon(
    hwnd: windows::Win32::Foundation::HWND,
    hicon: windows::Win32::UI::WindowsAndMessaging::HICON,
) {
    use std::mem::size_of;

    use windows::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NOTIFYICONDATAW, Shell_NotifyIconW,
    };

    let mut nid = NOTIFYICONDATAW {
        cbSize: u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
        hWnd: hwnd,
        uID: TRAY_ICON_ID,
        uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
        uCallbackMessage: TRAY_CALLBACK_MSG,
        hIcon: hicon,
        ..Default::default()
    };
    copy_wide_into(&mut nid.szTip, "RdpCraft — Display & RDP Anchor");
    unsafe {
        let _ = Shell_NotifyIconW(NIM_ADD, &raw const nid);
    }
}

#[cfg(windows)]
fn remove_tray_icon(hwnd: windows::Win32::Foundation::HWND) {
    use std::mem::size_of;

    use windows::Win32::UI::Shell::{NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW};

    let nid = NOTIFYICONDATAW {
        cbSize: u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
        hWnd: hwnd,
        uID: TRAY_ICON_ID,
        ..Default::default()
    };
    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &raw const nid);
    }
}

#[cfg(windows)]
fn show_tray_balloon(hwnd: windows::Win32::Foundation::HWND, title: &str, body: &str) {
    use std::mem::size_of;

    use windows::Win32::UI::Shell::{
        NIF_INFO, NIIF_INFO, NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
    };

    let mut nid = NOTIFYICONDATAW {
        cbSize: u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
        hWnd: hwnd,
        uID: TRAY_ICON_ID,
        uFlags: NIF_INFO,
        dwInfoFlags: NIIF_INFO,
        ..Default::default()
    };
    copy_wide_into(&mut nid.szInfoTitle, title);
    copy_wide_into(&mut nid.szInfo, body);
    unsafe {
        let _ = Shell_NotifyIconW(NIM_MODIFY, &raw const nid);
    }
}

#[cfg(windows)]
fn copy_wide_into(dest: &mut [u16], text: &str) {
    let encoded: Vec<u16> = text.encode_utf16().collect();
    let max_len = dest.len().saturating_sub(1);
    let n = encoded.len().min(max_len);
    dest[..n].copy_from_slice(&encoded[..n]);
    dest[n] = 0;
}

#[cfg(windows)]
fn spawn_editor_detached(exe_path: &std::path::Path) {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;
    let _ = Command::new(exe_path)
        .arg("new")
        .creation_flags(CREATE_NO_WINDOW_FLAG)
        .spawn();
}

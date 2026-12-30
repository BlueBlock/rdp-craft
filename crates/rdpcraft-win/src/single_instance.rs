//! Single-instance guard and `WM_COPYDATA` activation/open-file handoff for the `RdpCraft`
//! editor window.
//!
//! Ensures clicking Start Menu, double-clicking the tray icon, or right-clicking *Edit in `RdpCraft`*
//! on an `.rdp` file focuses the already-open editor window (and loads the requested `.rdp` file)
//! instead of spawning duplicate editor windows.

use std::path::Path;

/// Magic `COPYDATASTRUCT.dwData` tag identifying an `RdpCraft` editor open-file / focus handoff.
#[cfg(windows)]
const COPYDATA_MAGIC_OPEN: usize = 0x5244_5043; // "RDPC"
#[cfg(windows)]
const EDITOR_MUTEX_NAME: &str = r"Local\RdpCraftEditorSingleton";
#[cfg(windows)]
const EDITOR_IPC_CLASS_NAME: &str = "RdpCraftEditorInstanceWindow";
#[cfg(windows)]
const MAX_HANDOFF_BYTES: usize = 32_768;

/// Attempt to hand off activation (and an optional `.rdp` file path) to an already-running
/// `RdpCraft` editor instance.
///
/// Returns `true` if an existing editor window accepted the handoff (caller should exit `0`),
/// or `false` if no other editor instance is active (or failed to respond).
#[cfg(windows)]
pub fn try_focus_existing_editor(open_path: Option<&Path>) -> bool {
    use std::ffi::c_void;
    use std::thread;
    use std::time::{Duration, Instant};

    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::System::DataExchange::COPYDATASTRUCT;
    use windows::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, FindWindowExW, GetWindowThreadProcessId, HWND_MESSAGE,
        SMTO_ABORTIFHUNG, SMTO_NORMAL, SendMessageTimeoutW, WM_COPYDATA,
    };
    use windows::core::PCWSTR;

    let class_w = crate::gpo::to_wide_null(EDITOR_IPC_CLASS_NAME);
    let deadline = Instant::now() + Duration::from_millis(600);
    let mut target = HWND::default();
    while Instant::now() < deadline {
        if let Ok(hwnd) = unsafe {
            FindWindowExW(
                Some(HWND_MESSAGE),
                None,
                PCWSTR(class_w.as_ptr()),
                PCWSTR::null(),
            )
        } && !hwnd.0.is_null()
        {
            target = hwnd;
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    if target.0.is_null() {
        return false;
    }

    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(target, Some(&raw mut pid));
        if pid != 0 {
            let _ = AllowSetForegroundWindow(pid);
        }
    }

    let payload = open_path.map(resolve_handoff_path).unwrap_or_default();
    let payload_bytes = payload.as_bytes();
    let cds = COPYDATASTRUCT {
        dwData: COPYDATA_MAGIC_OPEN,
        cbData: u32::try_from(payload_bytes.len()).unwrap_or(0),
        lpData: if payload_bytes.is_empty() {
            std::ptr::null_mut()
        } else {
            payload_bytes.as_ptr().cast_mut().cast::<c_void>()
        },
    };

    let mut result = 0usize;
    let sent = unsafe {
        SendMessageTimeoutW(
            target,
            WM_COPYDATA,
            WPARAM(0),
            LPARAM((&raw const cds) as isize),
            SMTO_ABORTIFHUNG | SMTO_NORMAL,
            2000,
            Some(&raw mut result),
        )
    };
    sent.0 != 0 && result != 0
}

#[cfg(not(windows))]
pub fn try_focus_existing_editor(_open_path: Option<&Path>) -> bool {
    false
}

/// Acquire the per-session editor single-instance mutex (`Local\RdpCraftEditorSingleton`).
///
/// Returns `Some(guard)` if this process is the primary editor instance, or `None` if another
/// editor instance already holds the mutex.
#[cfg(windows)]
pub fn acquire_editor_singleton() -> Option<EditorSingletonGuard> {
    use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::core::PCWSTR;

    let name_w = crate::gpo::to_wide_null(EDITOR_MUTEX_NAME);
    let handle = unsafe { CreateMutexW(None, false, PCWSTR(name_w.as_ptr())) }.ok()?;
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }
    Some(EditorSingletonGuard {
        mutex_handle: handle.0 as isize,
        ipc_hwnd: 0,
        callback_ptr: 0,
    })
}

#[cfg(not(windows))]
pub fn acquire_editor_singleton() -> Option<EditorSingletonGuard> {
    Some(EditorSingletonGuard {
        mutex_handle: 0,
        ipc_hwnd: 0,
        callback_ptr: 0,
    })
}

/// RAII guard owning the editor single-instance mutex and hidden `WM_COPYDATA` receiver window.
#[derive(Debug)]
pub struct EditorSingletonGuard {
    mutex_handle: isize,
    ipc_hwnd: isize,
    callback_ptr: isize,
}

impl EditorSingletonGuard {
    /// Register the hidden `RdpCraftEditorInstanceWindow` message receiver on the UI thread.
    ///
    /// Whenever another `rdpcraft.exe` instance hands off focus (and an optional `.rdp` path),
    /// `on_activate` is invoked on the UI thread with `Option<String>`.
    #[cfg(windows)]
    pub fn register_ipc_receiver<F>(&mut self, on_activate: F) -> Result<(), String>
    where
        F: Fn(Option<String>) + 'static,
    {
        use std::ffi::c_void;

        use windows::Win32::Foundation::HINSTANCE;
        use windows::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, GWLP_USERDATA, HWND_MESSAGE, RegisterClassW, SetWindowLongPtrW,
            WINDOW_EX_STYLE, WINDOW_STYLE, WNDCLASSW,
        };
        use windows::core::PCWSTR;

        let hinst: HINSTANCE = unsafe { GetModuleHandleW(PCWSTR::null()) }
            .map(Into::into)
            .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;

        let class_w = crate::gpo::to_wide_null(EDITOR_IPC_CLASS_NAME);
        let wc = WNDCLASSW {
            lpfnWndProc: Some(editor_ipc_wnd_proc),
            hInstance: hinst,
            lpszClassName: PCWSTR(class_w.as_ptr()),
            ..Default::default()
        };
        unsafe {
            let _ = RegisterClassW(&raw const wc);
        }

        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_w.as_ptr()),
                PCWSTR::null(),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                Some(HWND_MESSAGE),
                None,
                Some(hinst),
                None::<*const c_void>,
            )
        }
        .map_err(|e| format!("CreateWindowExW(editor IPC) failed: {e}"))?;

        let boxed: Box<Box<dyn Fn(Option<String>)>> = Box::new(Box::new(on_activate));
        let raw_cb = Box::into_raw(boxed) as isize;
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_cb);
        }
        self.ipc_hwnd = hwnd.0 as isize;
        self.callback_ptr = raw_cb;
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn register_ipc_receiver<F>(&mut self, _on_activate: F) -> Result<(), String>
    where
        F: Fn(Option<String>) + 'static,
    {
        Ok(())
    }
}

impl Drop for EditorSingletonGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            use std::ffi::c_void;

            use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
            use windows::Win32::UI::WindowsAndMessaging::{
                DestroyWindow, GWLP_USERDATA, SetWindowLongPtrW,
            };

            if self.ipc_hwnd != 0 {
                let hwnd = HWND(self.ipc_hwnd as *mut c_void);
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    let _ = DestroyWindow(hwnd);
                }
                self.ipc_hwnd = 0;
            }
            if self.callback_ptr != 0 {
                // SAFETY: Allocated via `Box::into_raw` in `register_ipc_receiver` and detached above.
                unsafe {
                    let _ = Box::from_raw(self.callback_ptr as *mut Box<dyn Fn(Option<String>)>);
                }
                self.callback_ptr = 0;
            }
            if self.mutex_handle != 0 {
                let h = HANDLE(self.mutex_handle as *mut c_void);
                unsafe {
                    let _ = CloseHandle(h);
                }
                self.mutex_handle = 0;
            }
        }
    }
}

#[cfg(windows)]
unsafe extern "system" fn editor_ipc_wnd_proc(
    hwnd: windows::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows::Win32::Foundation::WPARAM,
    lparam: windows::Win32::Foundation::LPARAM,
) -> windows::Win32::Foundation::LRESULT {
    use windows::Win32::Foundation::LRESULT;
    use windows::Win32::System::DataExchange::COPYDATASTRUCT;
    use windows::Win32::UI::WindowsAndMessaging::{
        DefWindowProcW, GWLP_USERDATA, GetWindowLongPtrW, WM_COPYDATA,
    };

    if msg == WM_COPYDATA {
        let cb_ptr =
            unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const Box<dyn Fn(Option<String>)>;
        let cds_ptr = lparam.0 as *const COPYDATASTRUCT;
        if !cb_ptr.is_null() && !cds_ptr.is_null() {
            let cds = unsafe { &*cds_ptr };
            if cds.dwData == COPYDATA_MAGIC_OPEN {
                let path = parse_copydata_path(cds.lpData.cast::<u8>(), cds.cbData as usize);
                unsafe {
                    (&*cb_ptr)(path);
                }
                return LRESULT(1);
            }
        }
    }

    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// Restore (if minimized) and bring an existing editor `HWND` cleanly to the foreground.
#[cfg(windows)]
pub fn focus_existing_hwnd(hwnd_raw: isize) {
    use std::ffi::c_void;

    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, IsIconic, SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindow,
    };

    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    unsafe {
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
    }
}

#[cfg(not(windows))]
pub fn focus_existing_hwnd(_hwnd_raw: isize) {}

fn resolve_handoff_path(path: &Path) -> String {
    if path.is_absolute() {
        return path.to_string_lossy().into_owned();
    }
    std::env::current_dir()
        .map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
        .to_string_lossy()
        .into_owned()
}

fn parse_copydata_path(ptr: *const u8, len: usize) -> Option<String> {
    if ptr.is_null() || len == 0 || len > MAX_HANDOFF_BYTES {
        return None;
    }
    // SAFETY: Caller supplies a valid Win32 WM_COPYDATA buffer of `len` bytes.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    let text = String::from_utf8_lossy(bytes).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_copydata_path_handles_valid_empty_and_oversized_payloads() {
        let path = r"C:\Users\demo\Desktop\MGMT.rdp";
        assert_eq!(
            parse_copydata_path(path.as_ptr(), path.len()).as_deref(),
            Some(path)
        );
        assert!(parse_copydata_path(std::ptr::null(), 0).is_none());
        assert!(parse_copydata_path(b"   ".as_ptr(), 3).is_none());
        assert!(parse_copydata_path(path.as_ptr(), MAX_HANDOFF_BYTES + 1).is_none());
    }

    #[test]
    fn resolve_handoff_path_absolutizes_relative_paths() {
        let resolved = resolve_handoff_path(Path::new("sample.rdp"));
        assert!(Path::new(&resolved).is_absolute());
        assert!(resolved.ends_with("sample.rdp"));
    }
}

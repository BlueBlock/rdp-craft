//! Windows Win32 integration layer for `RdpCraft`.
//!
//! Provides per-monitor DPI-aware display enumeration (`QueryDisplayConfig` + `EnumDisplayMonitors`),
//! `HKLM` / `HKCU` Group Policy registry reading, Windows Certificate Store verification,
//! and endpoint health checks (`rdpcraft doctor`).

pub mod audit;
pub mod connections;
pub mod displays;
pub mod doctor;
pub mod drives;
pub mod gpo;
pub mod identify;
pub mod launcher;
pub mod msix_native;
pub mod paths;
pub mod process;
pub mod shell_menu;
pub mod single_instance;
pub mod sync;
pub mod tray;
pub mod update;
pub mod window_state;
pub mod windows_rdp;

/// Stable Windows `AppUserModelID` matching the Start Menu shortcut's `System.AppUserModel.ID`
/// so Windows 11 Start Menu & Taskbar pins stay bound across MSI upgrades.
pub const APP_USER_MODEL_ID: &str = "BlueBlock.RdpCraft";

/// Bind the current process to [`APP_USER_MODEL_ID`] before creating any top-level window.
pub fn set_process_app_user_model_id() {
    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
        use windows::core::PCWSTR;

        let wide = gpo::to_wide_null(APP_USER_MODEL_ID);
        unsafe {
            let _ = SetCurrentProcessExplicitAppUserModelID(PCWSTR(wide.as_ptr()));
        }
    }
}

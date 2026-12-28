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
pub mod sync;
pub mod tray;
pub mod update;
pub mod windows_rdp;

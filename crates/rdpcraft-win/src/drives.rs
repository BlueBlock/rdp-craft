//! Enumerate local Windows logical drives for the friendly `drivestoredirect` checkbox picker.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDriveInfo {
    /// Drive token matching Microsoft's `.rdp` `drivestoredirect` syntax (e.g., `C:\`).
    pub token: String,
    /// Single uppercase drive letter (e.g., `C`).
    pub letter: String,
    /// Volume label when available (e.g., `Windows`, `Data`).
    pub label: String,
    /// Human-readable drive category (`Fixed`, `Removable`, `Network`, `Optical`, `RAM`).
    pub kind: String,
}

/// Enumerate active local logical drives (fast, zero network blocking).
pub fn list_local_drives() -> Vec<LocalDriveInfo> {
    #[cfg(windows)]
    {
        list_local_drives_win32()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(windows)]
fn list_local_drives_win32() -> Vec<LocalDriveInfo> {
    use windows::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
    };
    use windows::core::PCWSTR;

    let mut buf = vec![0u16; 512];
    let len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) } as usize;
    if len == 0 || len > buf.len() {
        return Vec::new();
    }

    let mut drives = Vec::new();
    for segment in buf[..len].split(|&u| u == 0) {
        if segment.len() < 2 {
            continue;
        }
        let token = String::from_utf16_lossy(segment);
        let letter = token.chars().next().unwrap_or('?').to_ascii_uppercase().to_string();
        let wide: Vec<u16> = segment.iter().copied().chain(std::iter::once(0)).collect();
        let dtype = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
        let kind = match dtype {
            2 => "Removable",
            3 => "Fixed",
            4 => "Network",
            5 => "Optical",
            6 => "RAM",
            _ => continue,
        };

        // Avoid blocking on disconnected network shares or empty optical drives.
        let label = if dtype == 3 || dtype == 2 || dtype == 6 {
            let mut vol_name = [0u16; 128];
            let ok = unsafe {
                GetVolumeInformationW(
                    PCWSTR(wide.as_ptr()),
                    Some(&mut vol_name),
                    None,
                    None,
                    None,
                    None,
                )
            };
            if ok.is_ok() {
                let end = vol_name.iter().position(|&c| c == 0).unwrap_or(vol_name.len());
                String::from_utf16_lossy(&vol_name[..end]).trim().to_owned()
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        drives.push(LocalDriveInfo {
            token,
            letter,
            label,
            kind: kind.to_owned(),
        });
    }
    drives
}

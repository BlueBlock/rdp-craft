//! Live Windows display enumeration correlating Win32 CCD (`QueryDisplayConfig`),
//! `EnumDisplayMonitors`, and per-monitor DPI to `mstsc /l` indices.

use rdpcraft_core::display::{DisplayInfo, Rect};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DisplayError {
    #[error("Win32 display enumeration failed: {0}")]
    Win32(String),
}

/// Enable Per-Monitor V2 DPI awareness so Win32 monitor coordinates match physical `mstsc /l` pixels.
pub fn enable_per_monitor_dpi_awareness() {
    #[cfg(windows)]
    {
        use windows::Win32::UI::HiDpi::{
            DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
        };
        unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        }
    }
}

/// Enumerate active Windows displays with CCD hardware identity, DPI scaling, and `mstsc /l` IDs.
pub fn enumerate_displays() -> Result<Vec<DisplayInfo>, DisplayError> {
    #[cfg(windows)]
    {
        enable_per_monitor_dpi_awareness();
        enumerate_displays_win32()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

#[cfg(windows)]
#[derive(Debug, Clone)]
struct CcdTargetMeta {
    friendly_name: String,
    monitor_device_path: Option<String>,
    edid_vendor_id: Option<u16>,
    edid_product_id: Option<u16>,
    adapter_luid_high: i32,
    adapter_luid_low: u32,
    target_id: u32,
    is_internal: bool,
}

#[cfg(windows)]
struct RawMonitor {
    hmonitor: windows::Win32::Graphics::Gdi::HMONITOR,
    gdi_device_name: String,
    bounds: Rect,
    work_area: Rect,
    is_primary: bool,
}

#[cfg(windows)]
fn enumerate_displays_win32() -> Result<Vec<DisplayInfo>, DisplayError> {
    use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};

    let ccd_by_gdi = query_ccd_targets();
    let raw_monitors = enum_active_monitors()?;

    let mut results = Vec::with_capacity(raw_monitors.len());
    for (idx, raw) in raw_monitors.into_iter().enumerate() {
        let mut dpi_x = 96u32;
        let mut dpi_y = 96u32;
        unsafe {
            let _ = GetDpiForMonitor(raw.hmonitor, MDT_EFFECTIVE_DPI, &raw mut dpi_x, &raw mut dpi_y);
        }
        if dpi_x == 0 {
            dpi_x = 96;
        }
        if dpi_y == 0 {
            dpi_y = 96;
        }
        let scale_percent = (dpi_x.saturating_mul(100).saturating_add(48)) / 96;

        let ccd = ccd_by_gdi.get(&raw.gdi_device_name.to_ascii_uppercase());
        let (gdi_friendly, gdi_device_id) = query_gdi_device_fallback(&raw.gdi_device_name);

        let friendly_name = ccd
            .map(|c| c.friendly_name.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| (!gdi_friendly.is_empty()).then_some(gdi_friendly))
            .unwrap_or_else(|| raw.gdi_device_name.clone());

        let monitor_device_path = ccd
            .and_then(|c| c.monitor_device_path.clone())
            .or_else(|| (!gdi_device_id.is_empty()).then_some(gdi_device_id));

        results.push(DisplayInfo {
            mstsc_id: u32::try_from(idx).unwrap_or(u32::MAX),
            gdi_device_name: raw.gdi_device_name,
            friendly_name,
            monitor_device_path,
            edid_vendor_id: ccd.and_then(|c| c.edid_vendor_id),
            edid_product_id: ccd.and_then(|c| c.edid_product_id),
            adapter_luid_high: ccd.map_or(0, |c| c.adapter_luid_high),
            adapter_luid_low: ccd.map_or(0, |c| c.adapter_luid_low),
            target_id: ccd.map(|c| c.target_id),
            bounds: raw.bounds,
            work_area: raw.work_area,
            dpi_x,
            dpi_y,
            scale_percent,
            is_primary: raw.is_primary,
            is_internal: ccd.is_some_and(|c| c.is_internal),
        });
    }

    Ok(results)
}

#[cfg(windows)]
fn query_ccd_targets() -> std::collections::HashMap<String, CcdTargetMeta> {
    use std::collections::HashMap;
    use std::mem::size_of;

    use windows::Win32::Devices::Display::{
        DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME,
        DISPLAYCONFIG_DEVICE_INFO_HEADER, DISPLAYCONFIG_MODE_INFO,
        DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DISPLAYPORT_EMBEDDED,
        DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL, DISPLAYCONFIG_OUTPUT_TECHNOLOGY_LVDS,
        DISPLAYCONFIG_OUTPUT_TECHNOLOGY_UDI_EMBEDDED, DISPLAYCONFIG_PATH_INFO,
        DISPLAYCONFIG_SOURCE_DEVICE_NAME, DISPLAYCONFIG_TARGET_DEVICE_NAME,
        DisplayConfigGetDeviceInfo, GetDisplayConfigBufferSizes, QDC_ONLY_ACTIVE_PATHS,
        QueryDisplayConfig,
    };
    use windows::Win32::Foundation::WIN32_ERROR;

    let mut ccd_by_gdi = HashMap::new();
    let mut path_count = 0u32;
    let mut mode_count = 0u32;

    let size_rc = unsafe {
        GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &raw mut path_count, &raw mut mode_count)
    };
    if size_rc != WIN32_ERROR(0) || path_count == 0 {
        return ccd_by_gdi;
    }

    let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
    let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];

    let query_rc = unsafe {
        QueryDisplayConfig(
            QDC_ONLY_ACTIVE_PATHS,
            &raw mut path_count,
            paths.as_mut_ptr(),
            &raw mut mode_count,
            modes.as_mut_ptr(),
            None,
        )
    };
    if query_rc != WIN32_ERROR(0) {
        return ccd_by_gdi;
    }

    paths.truncate(path_count as usize);
    for path in &paths {
        let mut src_name = DISPLAYCONFIG_SOURCE_DEVICE_NAME {
            header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                r#type: DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME,
                size: u32::try_from(size_of::<DISPLAYCONFIG_SOURCE_DEVICE_NAME>()).unwrap_or(0),
                adapterId: path.sourceInfo.adapterId,
                id: path.sourceInfo.id,
            },
            ..Default::default()
        };
        if unsafe { DisplayConfigGetDeviceInfo(&raw mut src_name.header) } != 0 {
            continue;
        }
        let gdi_name = utf16_z_to_string(&src_name.viewGdiDeviceName);
        if gdi_name.is_empty() {
            continue;
        }

        let mut tgt_name = DISPLAYCONFIG_TARGET_DEVICE_NAME {
            header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                r#type: DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME,
                size: u32::try_from(size_of::<DISPLAYCONFIG_TARGET_DEVICE_NAME>()).unwrap_or(0),
                adapterId: path.targetInfo.adapterId,
                id: path.targetInfo.id,
            },
            ..Default::default()
        };
        if unsafe { DisplayConfigGetDeviceInfo(&raw mut tgt_name.header) } != 0 {
            continue;
        }

        let friendly = utf16_z_to_string(&tgt_name.monitorFriendlyDeviceName);
        let dev_path = utf16_z_to_string(&tgt_name.monitorDevicePath);
        let is_internal = matches!(
            tgt_name.outputTechnology,
            DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL
                | DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DISPLAYPORT_EMBEDDED
                | DISPLAYCONFIG_OUTPUT_TECHNOLOGY_LVDS
                | DISPLAYCONFIG_OUTPUT_TECHNOLOGY_UDI_EMBEDDED
        );

        ccd_by_gdi
            .entry(gdi_name.to_ascii_uppercase())
            .or_insert(CcdTargetMeta {
                friendly_name: friendly,
                monitor_device_path: (!dev_path.is_empty()).then_some(dev_path),
                edid_vendor_id: (tgt_name.edidManufactureId != 0)
                    .then_some(tgt_name.edidManufactureId),
                edid_product_id: (tgt_name.edidProductCodeId != 0)
                    .then_some(tgt_name.edidProductCodeId),
                adapter_luid_high: path.targetInfo.adapterId.HighPart,
                adapter_luid_low: path.targetInfo.adapterId.LowPart,
                target_id: path.targetInfo.id,
                is_internal,
            });
    }

    ccd_by_gdi
}

#[cfg(windows)]
fn enum_active_monitors() -> Result<Vec<RawMonitor>, DisplayError> {
    use std::mem::size_of;

    use windows::Win32::Foundation::{LPARAM, RECT};
    use windows::Win32::Graphics::Gdi::{
        EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFOEXW,
    };
    use windows::Win32::UI::WindowsAndMessaging::MONITORINFOF_PRIMARY;
    use windows::core::BOOL;

    unsafe extern "system" fn enum_proc(
        hmonitor: HMONITOR,
        _hdc: HDC,
        _lprect: *mut RECT,
        lparam: LPARAM,
    ) -> BOOL {
        let monitors = unsafe { &mut *(lparam.0 as *mut Vec<RawMonitor>) };
        let mut info = MONITORINFOEXW::default();
        info.monitorInfo.cbSize = u32::try_from(size_of::<MONITORINFOEXW>()).unwrap_or(0);
        if unsafe { GetMonitorInfoW(hmonitor, &raw mut info.monitorInfo) }.as_bool() {
            let r = info.monitorInfo.rcMonitor;
            let w = info.monitorInfo.rcWork;
            monitors.push(RawMonitor {
                hmonitor,
                gdi_device_name: utf16_z_to_string(&info.szDevice),
                bounds: Rect::new(r.left, r.top, r.right, r.bottom),
                work_area: Rect::new(w.left, w.top, w.right, w.bottom),
                is_primary: (info.monitorInfo.dwFlags & MONITORINFOF_PRIMARY) != 0,
            });
        }
        BOOL(1)
    }

    let mut raw_monitors = Vec::<RawMonitor>::new();
    let enum_ok = unsafe {
        EnumDisplayMonitors(
            None,
            None,
            Some(enum_proc),
            LPARAM((&raw mut raw_monitors) as isize),
        )
    };
    if !enum_ok.as_bool() {
        return Err(DisplayError::Win32(
            "EnumDisplayMonitors returned FALSE".to_owned(),
        ));
    }

    Ok(raw_monitors)
}

#[cfg(windows)]
fn query_gdi_device_fallback(gdi_name: &str) -> (String, String) {
    use std::mem::size_of;

    use windows::Win32::Graphics::Gdi::{DISPLAY_DEVICEW, EnumDisplayDevicesW};
    use windows::core::PCWSTR;

    let wide: Vec<u16> = gdi_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut dd = DISPLAY_DEVICEW {
        cb: u32::try_from(size_of::<DISPLAY_DEVICEW>()).unwrap_or(0),
        ..Default::default()
    };
    if unsafe { EnumDisplayDevicesW(PCWSTR(wide.as_ptr()), 0, &raw mut dd, 0) }.as_bool() {
        return (
            utf16_z_to_string(&dd.DeviceString),
            utf16_z_to_string(&dd.DeviceID),
        );
    }

    let mut adapter_idx = 0u32;
    loop {
        let mut ad = DISPLAY_DEVICEW {
            cb: u32::try_from(size_of::<DISPLAY_DEVICEW>()).unwrap_or(0),
            ..Default::default()
        };
        if !unsafe { EnumDisplayDevicesW(PCWSTR::null(), adapter_idx, &raw mut ad, 0) }.as_bool() {
            break;
        }
        if utf16_z_to_string(&ad.DeviceName).eq_ignore_ascii_case(gdi_name) {
            return (
                utf16_z_to_string(&ad.DeviceString),
                utf16_z_to_string(&ad.DeviceID),
            );
        }
        adapter_idx += 1;
    }

    (String::new(), String::new())
}

#[cfg(windows)]
fn utf16_z_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_owned()
}

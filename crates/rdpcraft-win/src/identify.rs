//! Native Win32 "Identify Monitors" physical-screen flash overlays.
//!
//! Displays a crisp borderless topmost badge on each active physical display for ~2.5 seconds
//! showing its live `mstsc /l` index, friendly model name, resolution, and DPI scale.

use std::time::Duration;

use rdpcraft_core::display::DisplayInfo;

/// Spawn a non-blocking background thread that flashes an identify badge on every display.
pub fn flash_identify_overlays(displays: Vec<DisplayInfo>, duration_ms: u64) {
    #[cfg(windows)]
    {
        if displays.is_empty() {
            return;
        }
        std::thread::spawn(move || {
            let _ = show_overlays_blocking(
                &displays,
                Duration::from_millis(duration_ms.clamp(500, 8000)),
            );
        });
    }
    #[cfg(not(windows))]
    {
        let _ = (displays, duration_ms);
    }
}

#[cfg(windows)]
struct OverlayData {
    id: String,
    title: String,
    meta: String,
}

#[cfg(windows)]
fn create_ui_font(height: i32, weight: i32) -> windows::Win32::Graphics::Gdi::HFONT {
    use windows::Win32::Graphics::Gdi::{
        CreateFontW, FONT_CHARSET, FONT_CLIP_PRECISION, FONT_OUTPUT_PRECISION, FONT_QUALITY,
    };
    use windows::core::PCWSTR;

    let font_name = crate::gpo::to_wide_null("Segoe UI");
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            FONT_CHARSET(0),
            FONT_OUTPUT_PRECISION(0),
            FONT_CLIP_PRECISION(0),
            FONT_QUALITY(5),
            0,
            PCWSTR(font_name.as_ptr()),
        )
    }
}

#[cfg(windows)]
fn paint_overlay_window(hwnd: windows::Win32::Foundation::HWND) {
    use windows::Win32::Foundation::{COLORREF, RECT};
    use windows::Win32::Graphics::Gdi::{
        BeginPaint, CreatePen, CreateSolidBrush, DT_CENTER, DT_END_ELLIPSIS, DT_SINGLELINE,
        DT_VCENTER, DeleteObject, DrawTextW, EndPaint, FW_BOLD, FW_SEMIBOLD, FillRect, HGDIOBJ,
        PAINTSTRUCT, PS_SOLID, RoundRect, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GWLP_USERDATA, GetWindowLongPtrW};

    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const OverlayData;
    let mut ps = PAINTSTRUCT::default();
    let hdc = unsafe { BeginPaint(hwnd, &raw mut ps) };
    if hdc.is_invalid() {
        return;
    }

    let rc = ps.rcPaint;
    let bg = unsafe { CreateSolidBrush(COLORREF(0x002A_170F)) };
    let border = unsafe { CreatePen(PS_SOLID, 3, COLORREF(0x00F8_BD38)) };
    unsafe {
        FillRect(hdc, &raw const rc, bg);
        let old_b = SelectObject(hdc, HGDIOBJ(bg.0));
        let old_p = SelectObject(hdc, HGDIOBJ(border.0));
        let _ = RoundRect(hdc, rc.left + 2, rc.top + 2, rc.right - 2, rc.bottom - 2, 22, 22);
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
        let _ = DeleteObject(HGDIOBJ(bg.0));
        let _ = DeleteObject(HGDIOBJ(border.0));
        SetBkMode(hdc, TRANSPARENT);
    }

    if !ptr.is_null() {
        let data = unsafe { &*ptr };
        let big_font = create_ui_font(-78, i32::try_from(FW_BOLD.0).unwrap_or(700));
        let sub_font = create_ui_font(-22, i32::try_from(FW_SEMIBOLD.0).unwrap_or(600));
        let meta_font = create_ui_font(-17, 400);

        let mut id_w: Vec<u16> = data.id.encode_utf16().collect();
        let mut title_w: Vec<u16> = data.title.encode_utf16().collect();
        let mut meta_w: Vec<u16> = data.meta.encode_utf16().collect();

        let mut r_id = RECT {
            left: rc.left + 16,
            top: rc.top + 18,
            right: rc.right - 16,
            bottom: rc.top + 110,
        };
        let mut r_title = RECT {
            left: rc.left + 16,
            top: rc.top + 112,
            right: rc.right - 16,
            bottom: rc.top + 148,
        };
        let mut r_meta = RECT {
            left: rc.left + 16,
            top: rc.top + 150,
            right: rc.right - 16,
            bottom: rc.bottom - 14,
        };

        unsafe {
            let old_f = SelectObject(hdc, HGDIOBJ(big_font.0));
            SetTextColor(hdc, COLORREF(0x00F8_BD38));
            DrawTextW(hdc, &mut id_w, &raw mut r_id, DT_CENTER | DT_SINGLELINE | DT_VCENTER);

            SelectObject(hdc, HGDIOBJ(sub_font.0));
            SetTextColor(hdc, COLORREF(0x00FC_FAF8));
            DrawTextW(
                hdc,
                &mut title_w,
                &raw mut r_title,
                DT_CENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            SelectObject(hdc, HGDIOBJ(meta_font.0));
            SetTextColor(hdc, COLORREF(0x00B8_A394));
            DrawTextW(hdc, &mut meta_w, &raw mut r_meta, DT_CENTER | DT_SINGLELINE);

            SelectObject(hdc, old_f);
            let _ = DeleteObject(HGDIOBJ(big_font.0));
            let _ = DeleteObject(HGDIOBJ(sub_font.0));
            let _ = DeleteObject(HGDIOBJ(meta_font.0));
        }
    }

    unsafe {
        let _ = EndPaint(hwnd, &raw const ps);
    }
}

#[cfg(windows)]
unsafe extern "system" fn overlay_wnd_proc(
    hwnd: windows::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows::Win32::Foundation::WPARAM,
    lparam: windows::Win32::Foundation::LPARAM,
) -> windows::Win32::Foundation::LRESULT {
    use windows::Win32::Foundation::LRESULT;
    use windows::Win32::UI::WindowsAndMessaging::{
        DefWindowProcW, KillTimer, PostQuitMessage, WM_DESTROY, WM_ERASEBKGND, WM_PAINT, WM_TIMER,
    };

    match msg {
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            paint_overlay_window(hwnd);
            LRESULT(0)
        }
        WM_TIMER => {
            unsafe {
                let _ = KillTimer(Some(hwnd), 1);
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        WM_DESTROY => LRESULT(0),
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(windows)]
fn show_overlays_blocking(displays: &[DisplayInfo], duration: Duration) -> Result<(), String> {
    use std::ffi::c_void;
    use std::sync::Once;

    use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, GWLP_USERDATA, LWA_ALPHA, RegisterClassW,
        SW_SHOWNOACTIVATE, SetLayeredWindowAttributes, SetWindowLongPtrW, ShowWindow, WNDCLASSW,
        WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
    };
    use windows::core::PCWSTR;

    static REG: Once = Once::new();
    let class_name = crate::gpo::to_wide_null("RdpCraftIdentifyOverlay");
    let hinst: HINSTANCE = unsafe { GetModuleHandleW(PCWSTR::null()) }
        .map(Into::into)
        .map_err(|e| e.to_string())?;

    REG.call_once(|| {
        let wc = WNDCLASSW {
            lpfnWndProc: Some(overlay_wnd_proc),
            hInstance: hinst,
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        unsafe {
            let _ = RegisterClassW(&raw const wc);
        }
    });

    let mut windows_and_data: Vec<(HWND, Box<OverlayData>)> = Vec::with_capacity(displays.len());
    for d in displays {
        let card_w = 340;
        let card_h = 196;
        let x = d.bounds.left + (d.bounds.width() - card_w) / 2;
        let y = d.bounds.top + (d.bounds.height() - card_h) / 2;
        let primary_suffix = if d.is_primary { " · PRIMARY" } else { "" };

        let data = Box::new(OverlayData {
            id: format!("{}", d.mstsc_id),
            title: d.friendly_name.clone(),
            meta: format!(
                "{}x{} @ {}%{}",
                d.bounds.width(),
                d.bounds.height(),
                d.scale_percent,
                primary_suffix
            ),
        });

        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                PCWSTR(class_name.as_ptr()),
                PCWSTR::null(),
                WS_POPUP,
                x,
                y,
                card_w,
                card_h,
                None,
                None,
                Some(hinst),
                None::<*const c_void>,
            )
        };
        if let Ok(hwnd) = hwnd {
            unsafe {
                let ptr = (&raw const *data) as isize;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr);
                let _ = SetLayeredWindowAttributes(hwnd, COLORREF(0), 238, LWA_ALPHA);
                let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            }
            windows_and_data.push((hwnd, data));
        }
    }

    if let Some((first_hwnd, _)) = windows_and_data.first() {
        pump_overlay_messages(*first_hwnd, duration);
    }

    for (hwnd, data) in windows_and_data {
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let _ = DestroyWindow(hwnd);
        }
        drop(data);
    }

    Ok(())
}

#[cfg(windows)]
fn pump_overlay_messages(timer_hwnd: windows::Win32::Foundation::HWND, duration: Duration) {
    use windows::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, SetTimer, TranslateMessage, WM_QUIT,
    };

    let ms = u32::try_from(duration.as_millis()).unwrap_or(2500);
    unsafe {
        SetTimer(Some(timer_hwnd), 1, ms, None);
    }

    let start = std::time::Instant::now();
    let mut msg = MSG::default();
    while start.elapsed() < duration + Duration::from_millis(500) {
        let mut got_quit = false;
        while unsafe { PeekMessageW(&raw mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
            if msg.message == WM_QUIT {
                got_quit = true;
                break;
            }
            unsafe {
                let _ = TranslateMessage(&raw const msg);
                DispatchMessageW(&raw const msg);
            }
        }
        if got_quit {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

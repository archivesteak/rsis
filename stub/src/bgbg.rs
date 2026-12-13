//! Full-screen background gradient window (`BGGradient`).
//!
//! Exact port of `ref/nsis/Source/exehead/bgbg.c`.

use std::mem::zeroed;
use std::ptr::{null, null_mut};

use rsis::format::BgFont;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontIndirectW, DeleteObject, DrawTextW, EndPaint, FillRect, GetStockObject,
    SelectObject, SetBkMode, SetDCBrushColor, SetTextColor, DC_BRUSH, DT_LEFT, DT_NOPREFIX,
    DT_SINGLELINE, DT_TOP, HFONT, LOGFONTW, PAINTSTRUCT, TRANSPARENT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, GetClientRect, RegisterClassW, SystemParametersInfoW,
    GWLP_USERDATA, SPI_GETWORKAREA, SWP_NOACTIVATE, WINDOWPOS, WM_DESTROY, WM_PAINT,
    WM_WINDOWPOSCHANGING, WNDCLASSW, WS_EX_TOOLWINDOW, WS_POPUP,
};

use crate::state::{with_active_state, StubState};
use crate::tchar::to_wide;
use crate::ui::{get_window_long_ptr, set_window_long_ptr};

#[inline]
fn rgb_parts(color: i32) -> (i32, i32, i32) {
    let c = color as u32;
    (
        (c & 0xFF) as i32,
        ((c >> 8) & 0xFF) as i32,
        ((c >> 16) & 0xFF) as i32,
    )
}

#[inline]
fn make_rgb(r: i32, g: i32, b: i32) -> u32 {
    ((r & 0xFF) as u32) | (((g & 0xFF) as u32) << 8) | (((b & 0xFF) as u32) << 16)
}

fn bg_font_to_logfontw(font: &BgFont) -> LOGFONTW {
    let mut lf: LOGFONTW = unsafe { zeroed() };
    lf.lfHeight = font.height;
    lf.lfWidth = font.width;
    lf.lfEscapement = font.escapement;
    lf.lfOrientation = font.orientation;
    lf.lfWeight = font.weight;
    lf.lfItalic = font.italic;
    lf.lfUnderline = font.underline;
    lf.lfStrikeOut = font.strike_out;
    lf.lfCharSet = font.char_set;
    lf.lfOutPrecision = font.out_precision;
    lf.lfClipPrecision = font.clip_precision;
    lf.lfQuality = font.quality;
    lf.lfPitchAndFamily = font.pitch_and_family;
    for (i, cu) in font.face_name.encode_utf16().take(31).enumerate() {
        lf.lfFaceName[i] = cu;
    }
    lf
}

/// Window procedure for the background gradient window (`BG_WndProc`).
pub unsafe extern "system" fn bg_wnd_proc(
    hwnd: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    match u_msg {
        WM_WINDOWPOSCHANGING => {
            if l_param != 0 {
                let wp = &mut *(l_param as *mut WINDOWPOS);
                wp.flags |= SWP_NOACTIVATE;
                if let Some(parent) = with_active_state(|s| s.hwnd_parent()) {
                    wp.hwndInsertAfter = parent;
                }
            }
        }
        WM_DESTROY => {
            let hfont = set_window_long_ptr(hwnd, GWLP_USERDATA, 0) as HFONT;
            if !hfont.is_null() {
                DeleteObject(hfont as _);
            }
            return 0;
        }
        WM_PAINT => {
            // Snapshot colors, font, and caption under a short lock, then release before GDI calls.
            let paint_info = with_active_state(|state| {
                let core = state.lock_core();
                (
                    core.header.bg_color1,
                    core.header.bg_color2,
                    core.header.bg_textcolor,
                    core.caption.clone(),
                    state.bg_font.clone(),
                )
            });

            if let Some((bg_color1, bg_color2, bg_textcolor, caption, bg_font)) = paint_info {
                let mut ps: PAINTSTRUCT = zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut r: RECT = zeroed();
                GetClientRect(hwnd, &mut r);

                let ry = r.bottom;
                if ry > 0 {
                    let paint_left = ps.rcPaint.left.max(r.left);
                    let paint_right = ps.rcPaint.right.min(r.right);
                    // Align down to 4px strip boundary so interpolated band colors match pixel-for-pixel.
                    let paint_top = ps.rcPaint.top.max(0) & !3;
                    let paint_bottom = ps.rcPaint.bottom.min(ry);

                    if paint_left < paint_right && paint_top < paint_bottom {
                        let (r1, g1, b1) = rgb_parts(bg_color1);
                        let (r2, g2, b2) = rgb_parts(bg_color2);
                        let dc_brush = GetStockObject(DC_BRUSH);
                        let mut strip = RECT {
                            left: paint_left,
                            top: paint_top,
                            right: paint_right,
                            bottom: paint_top,
                        };
                        while strip.top < paint_bottom {
                            let rv = (r2 * strip.top + r1 * (ry - strip.top)) / ry;
                            let gv = (g2 * strip.top + g1 * (ry - strip.top)) / ry;
                            let bv = (b2 * strip.top + b1 * (ry - strip.top)) / ry;
                            SetDCBrushColor(hdc, make_rgb(rv, gv, bv));
                            strip.bottom = strip.top + 4;
                            FillRect(hdc, &strip, dc_brush as _);
                            strip.top += 4;
                        }
                    }
                }

                if bg_textcolor != -1 {
                    let mut cached_font = get_window_long_ptr(hwnd, GWLP_USERDATA) as HFONT;
                    if cached_font.is_null() {
                        let lf = bg_font_to_logfontw(&bg_font.unwrap_or_default());
                        cached_font = CreateFontIndirectW(&lf);
                        if !cached_font.is_null() {
                            set_window_long_ptr(hwnd, GWLP_USERDATA, cached_font as isize);
                        }
                    }
                    if !cached_font.is_null() {
                        let mut text_rect = RECT {
                            left: 16,
                            top: 8,
                            right: r.right,
                            bottom: r.bottom,
                        };
                        SetBkMode(hdc, TRANSPARENT as i32);
                        SetTextColor(hdc, bg_textcolor as u32);
                        let old_font = SelectObject(hdc, cached_font as _);
                        let cap_w = to_wide(&caption);
                        DrawTextW(
                            hdc,
                            cap_w.as_ptr(),
                            -1,
                            &mut text_rect,
                            DT_TOP | DT_LEFT | DT_SINGLELINE | DT_NOPREFIX,
                        );
                        SelectObject(hdc, old_font);
                    }
                }

                EndPaint(hwnd, &ps);
            }
            return 0;
        }
        _ => {}
    }

    DefWindowProcW(hwnd, u_msg, w_param, l_param)
}

/// Registers the `"_Nb"` window class and creates the hidden background gradient window
/// if `header.bg_color1 != -1`. Returns `false` if class registration failed.
pub fn create_bg_window(state: &StubState) -> bool {
    if !state.lock_core().header.has_bg_gradient() {
        return true;
    }
    let class_name = to_wide("_Nb");
    let hicon = state.hicon();
    unsafe {
        let mut wc: WNDCLASSW = zeroed();
        wc.lpfnWndProc = Some(bg_wnd_proc);
        wc.hInstance = state.hinstance;
        wc.hIcon = hicon;
        wc.lpszClassName = class_name.as_ptr();
        if RegisterClassW(&wc) == 0 {
            return false;
        }

        let mut vp: RECT = zeroed();
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut vp as *mut RECT as *mut _, 0);

        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class_name.as_ptr(),
            null(),
            WS_POPUP,
            vp.left,
            vp.top,
            vp.right - vp.left,
            vp.bottom - vp.top,
            null_mut(),
            null_mut(),
            state.hinstance,
            null(),
        );
        state.set_hwnd_bg(hwnd);
    }
    true
}

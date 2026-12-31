#![allow(dead_code, unused_imports)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};

use rsis_core::vm::{ImageFit, UiBackdrop, UiColorScheme, UiCornerPreference};
use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::Foundation::{BOOL, COLORREF, HMODULE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateDIBSection, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint,
    FillRect, GetDC, GetDeviceCaps, InvalidateRect, ReleaseDC, RoundRect, SelectObject, SetBkMode,
    SetTextColor, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, DT_CENTER, DT_END_ELLIPSIS,
    DT_LEFT, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, HBITMAP, HDC, LOGPIXELSX, PAINTSTRUCT, PS_SOLID,
    TRANSPARENT,
};
use windows_sys::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE,
    REG_DWORD,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetCapture, ReleaseCapture, SetCapture, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
    VK_RETURN, VK_SPACE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DefWindowProcW, GetClientRect, GetDlgCtrlID, GetParent, KillTimer, LoadCursorW, PostMessageW,
    RegisterClassW, SetCursor, SetTimer, BN_CLICKED, CS_HREDRAW, CS_VREDRAW, IDC_ARROW, IDC_HAND,
    WM_COMMAND, WM_ENABLE, WM_ERASEBKGND, WM_GETDLGCODE, WM_KEYDOWN, WM_KEYUP, WM_KILLFOCUS,
    WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCDESTROY, WM_PAINT, WM_SETCURSOR, WM_SETFOCUS,
    WM_SETTEXT, WM_SIZE, WM_TIMER, WNDCLASSW,
};

const DLGC_UNDEFPUSHBUTTON: isize = 0x0020;
const DLGC_BUTTON: isize = 0x2000;
const MAX_CANVAS_COMMANDS: usize = 4096;
const MAX_CANVAS_IMAGE_BYTES: usize = 32 * 1024 * 1024;

use crate::state::SmallMap;
use crate::tchar::{from_wide_ptr, to_wide};
use crate::win32_util::{get_system_proc, get_system_proc_ordinal, Win32Mutex};

const WM_MOUSELEAVE: u32 = 0x02A3;

const D2DERR_RECREATE_TARGET: i32 = 0x8899_000Cu32 as i32;
const DXGI_FORMAT_B8G8R8A8_UNORM: u32 = 87;
const D2D1_ALPHA_MODE_PREMULTIPLIED: u32 = 1;
const D2D1_ALPHA_MODE_IGNORE: u32 = 3;
const D2D1_FACTORY_TYPE_SINGLE_THREADED: u32 = 0;
const D2D1_BITMAP_INTERPOLATION_MODE_LINEAR: u32 = 1;
const D2D1_GAMMA_2_2: u32 = 0;
const D2D1_EXTEND_MODE_CLAMP: u32 = 0;
const D2D1_DRAW_TEXT_OPTIONS_CLIP: u32 = 0x0000_0002;
const DWRITE_FACTORY_TYPE_SHARED: u32 = 0;
const DWRITE_FONT_WEIGHT_NORMAL: u32 = 400;
const DWRITE_FONT_WEIGHT_SEMIBOLD: u32 = 600;
const DWRITE_FONT_STYLE_NORMAL: u32 = 0;
const DWRITE_FONT_STRETCH_NORMAL: u32 = 5;
const DWRITE_TEXT_ALIGNMENT_LEADING: u32 = 0;
const DWRITE_TEXT_ALIGNMENT_TRAILING: u32 = 1;
const DWRITE_TEXT_ALIGNMENT_CENTER: u32 = 2;
const DWRITE_PARAGRAPH_ALIGNMENT_NEAR: u32 = 0;
const DWRITE_PARAGRAPH_ALIGNMENT_CENTER: u32 = 2;
const DWRITE_WORD_WRAPPING_WRAP: u32 = 0;
const DWRITE_MEASURING_MODE_NATURAL: u32 = 0;
const WIC_DECODE_METADATA_CACHE_ON_LOAD: u32 = 1;

// Verified Windows SDK GUIDs
const IID_ID2D1_FACTORY: GUID = GUID {
    data1: 0x0615_2247,
    data2: 0x6f50,
    data3: 0x465a,
    data4: [0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07],
};
const IID_IDWRITE_FACTORY: GUID = GUID {
    data1: 0xb859_ee5a,
    data2: 0xd838,
    data3: 0x4b5b,
    data4: [0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48],
};
const CLSID_WIC_IMAGING_FACTORY: GUID = GUID {
    data1: 0xcaca_f262,
    data2: 0x9370,
    data3: 0x4615,
    data4: [0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a],
};
const IID_IWIC_IMAGING_FACTORY: GUID = GUID {
    data1: 0xec5e_c8a9,
    data2: 0xc395,
    data3: 0x4314,
    data4: [0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70],
};
const GUID_WIC_PIXEL_FORMAT_32BPP_PBGRA: GUID = GUID {
    data1: 0x6fdd_c324,
    data2: 0x4e03,
    data3: 0x4bfe,
    data4: [0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10],
};


// ============================================================================
// Color & Theme Palette Helpers
// ============================================================================

/// Converts `0xRRGGBB` to Win32 `COLORREF` (`0x00BBGGRR`).
#[inline]
pub const fn rgb_to_colorref(rgb: u32) -> COLORREF {
    let r = (rgb >> 16) & 0xFF;
    let g = (rgb >> 8) & 0xFF;
    let b = rgb & 0xFF;
    (b << 16) | (g << 8) | r
}

/// Lightens (`delta > 0`) or darkens (`delta < 0`) an `0xRRGGBB` color by `delta` (`-255..=255`).
pub fn adjust_rgb(rgb: u32, delta: i32) -> u32 {
    let r = (((rgb >> 16) & 0xFF) as i32 + delta).clamp(0, 255) as u32;
    let g = (((rgb >> 8) & 0xFF) as i32 + delta).clamp(0, 255) as u32;
    let b = ((rgb & 0xFF) as i32 + delta).clamp(0, 255) as u32;
    (r << 16) | (g << 8) | b
}

/// Resolved UI theme palette used by dark mode & rich Direct2D controls.
#[derive(Debug, Clone, Copy)]
pub struct UiThemePalette {
    pub dark_mode: bool,
    pub accent_rgb: u32,
    pub bg_rgb: u32,
    pub surface_rgb: u32,
    pub header_bg_rgb: u32,
    pub border_rgb: u32,
    pub text_rgb: u32,
    pub muted_text_rgb: u32,
    pub input_bg_rgb: u32,
}

impl UiThemePalette {
    pub fn for_mode(dark_mode: bool, accent_override: Option<u32>) -> Self {
        let accent_rgb = accent_override.unwrap_or_else(read_system_accent_rgb);
        if dark_mode {
            Self {
                dark_mode: true,
                accent_rgb,
                bg_rgb: 0x1F_1F_23,
                surface_rgb: 0x2A_2A_30,
                header_bg_rgb: 0x18_18_1C,
                border_rgb: 0x3D_3D_47,
                text_rgb: 0xF3_F3_F5,
                muted_text_rgb: 0xA4_A4_B2,
                input_bg_rgb: 0x26_26_2C,
            }
        } else {
            Self {
                dark_mode: false,
                accent_rgb,
                bg_rgb: 0xF0_F0_F0,
                surface_rgb: 0xFF_FF_FF,
                header_bg_rgb: 0xFF_FF_FF,
                border_rgb: 0xD8_D8_DE,
                text_rgb: 0x1B_1B_1F,
                muted_text_rgb: 0x5C_5C_66,
                input_bg_rgb: 0xFF_FF_FF,
            }
        }
    }
}

// ============================================================================
// System Theme, DWM, and UxTheme Dynamic Helpers
// ============================================================================

fn read_hkcu_dword(subkey: &str, value: &str) -> Option<u32> {
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value);
    let mut hkey: HKEY = null_mut();
    let status =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) };
    if status != 0 || hkey.is_null() {
        return None;
    }
    let mut reg_type: u32 = 0;
    let mut data: u32 = 0;
    let mut cb: u32 = size_of::<u32>() as u32;
    let q = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            null_mut(),
            &mut reg_type,
            &mut data as *mut u32 as *mut u8,
            &mut cb,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if q == 0 && reg_type == REG_DWORD && cb == 4 {
        Some(data)
    } else {
        None
    }
}

/// Returns `true` when Windows Apps Dark Mode is enabled (`AppsUseLightTheme == 0`).
pub fn detect_system_dark_mode() -> bool {
    read_hkcu_dword(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        "AppsUseLightTheme",
    )
    .is_some_and(|v| v == 0)
}

/// Resolves a [`UiColorScheme`] into concrete `dark_mode: bool`.
pub fn resolve_dark_mode(scheme: UiColorScheme) -> bool {
    match scheme {
        UiColorScheme::Light => false,
        UiColorScheme::Dark => true,
        UiColorScheme::System => detect_system_dark_mode(),
    }
}

/// Reads the Windows accent color (`0xRRGGBB`), defaulting to Fluent Blue (`0x0078D4`).
pub fn read_system_accent_rgb() -> u32 {
    if let Some(abgr) = read_hkcu_dword("Software\\Microsoft\\Windows\\DWM", "AccentColor") {
        let r = abgr & 0xFF;
        let g = (abgr >> 8) & 0xFF;
        let b = (abgr >> 16) & 0xFF;
        return (r << 16) | (g << 8) | b;
    }
    0x00_78_D4
}

/// Returns `true` iff the running OS is Windows 10 1903 (build 18362) or newer, where
/// undocumented `uxtheme.dll` ordinals 133/135/136 (`AllowDarkModeForWindow`,
/// `SetPreferredAppMode`, `FlushMenuThemes`) have their documented signatures.
fn supports_uxtheme_dark_ordinals() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let osi = crate::win32_util::init_os_info();
        osi.wv_maj > 10 || (osi.wv_maj == 10 && osi.wv_build >= 18362)
    })
}

/// Configures process-wide UxTheme dark mode preference (Windows 10 1903+ / Windows 11).
pub fn set_app_dark_mode(dark: bool) {
    if !supports_uxtheme_dark_ordinals() {
        return;
    }
    // uxtheme.dll ordinal 135: SetPreferredAppMode(PreferredAppMode)
    // 2 = ForceDark, 3 = ForceLight
    if let Some(fp) = get_system_proc_ordinal("UXTHEME", 135) {
        unsafe {
            let f: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(fp);
            f(if dark { 2 } else { 3 });
        }
    }
    // uxtheme.dll ordinal 136: FlushMenuThemes()
    if let Some(fp) = get_system_proc_ordinal("UXTHEME", 136) {
        unsafe {
            let f: unsafe extern "system" fn() = std::mem::transmute(fp);
            f();
        }
    }
}

/// Calls undocumented `uxtheme!AllowDarkModeForWindow` (ordinal 133) for Win10/11 dark chrome.
pub fn allow_dark_mode_for_window(hwnd: HWND, dark: bool) {
    if hwnd.is_null() || !supports_uxtheme_dark_ordinals() {
        return;
    }
    if let Some(fp) = get_system_proc_ordinal("UXTHEME", 133) {
        unsafe {
            let f: unsafe extern "system" fn(HWND, BOOL) -> BOOL = std::mem::transmute(fp);
            let _ = f(hwnd, i32::from(dark));
        }
    }
}

/// Strips UxTheme visual styles from a control so classic Win32 `WM_CTLCOLOR*` text colors apply
/// (used on `BS_GROUPBOX` in dark mode since `DarkMode_Explorer` lacks a dark GroupBox part).
pub fn strip_control_theme(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    let Some(fp) = get_system_proc("UXTHEME", "SetWindowTheme") else {
        return;
    };
    let set_theme: unsafe extern "system" fn(HWND, *const u16, *const u16) -> HRESULT =
        unsafe { std::mem::transmute(fp) };
    let empty = [0u16; 1];
    unsafe {
        let _ = set_theme(hwnd, empty.as_ptr(), empty.as_ptr());
    }
}

/// Applies Win10/11 DWM immersive dark mode, rounded corners, and Mica/Acrylic backdrop to `hwnd`.
pub fn apply_dwm_chrome(
    hwnd: HWND,
    dark: bool,
    backdrop: UiBackdrop,
    corner: UiCornerPreference,
) {
    if hwnd.is_null() {
        return;
    }
    let Some(fp) = get_system_proc("DWMAPI", "DwmSetWindowAttribute") else {
        return;
    };
    let set_attr: unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> HRESULT =
        unsafe { std::mem::transmute(fp) };

    // 1. Immersive dark title bar (attribute 20 on Win10 20H1+/Win11, fallback 19 on Win10 1903).
    const DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1: u32 = 19;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWA_SYSTEMBACKDROP_TYPE: u32 = 38;

    let dark_val: BOOL = i32::from(dark);
    unsafe {
        let hr = set_attr(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark_val as *const BOOL as *const c_void,
            size_of::<BOOL>() as u32,
        );
        if hr < 0 {
            let _ = set_attr(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1,
                &dark_val as *const BOOL as *const c_void,
                size_of::<BOOL>() as u32,
            );
        }
    }

    // 2. Window corner preference (Windows 11). Always send attribute so live switches can reset to default.
    let dwm_corner: u32 = match corner {
        UiCornerPreference::Default => 0,    // DWMWCP_DEFAULT
        UiCornerPreference::Square => 1,     // DWMWCP_DONOTROUND
        UiCornerPreference::Round => 2,      // DWMWCP_ROUND
        UiCornerPreference::RoundSmall => 3, // DWMWCP_ROUNDSMALL
    };
    unsafe {
        let _ = set_attr(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &dwm_corner as *const u32 as *const c_void,
            size_of::<u32>() as u32,
        );
    }

    // 3. System backdrop material (Windows 11 22H2+).
    if backdrop != UiBackdrop::None {
        let dwm_backdrop: u32 = match backdrop {
            UiBackdrop::None => 1,    // DWMSBT_NONE
            UiBackdrop::Mica => 2,    // DWMSBT_MAINWINDOW
            UiBackdrop::Acrylic => 3, // DWMSBT_TRANSIENTWINDOW
            UiBackdrop::MicaAlt => 4, // DWMSBT_TABBEDWINDOW
        };
        unsafe {
            let _ = set_attr(
                hwnd,
                DWMWA_SYSTEMBACKDROP_TYPE,
                &dwm_backdrop as *const u32 as *const c_void,
                size_of::<u32>() as u32,
            );
        }
    } else {
        let none_val: u32 = 1;
        unsafe {
            let _ = set_attr(
                hwnd,
                DWMWA_SYSTEMBACKDROP_TYPE,
                &none_val as *const u32 as *const c_void,
                size_of::<u32>() as u32,
            );
        }
    }
}

/// Applies `DarkMode_Explorer` (or restores `Explorer`) UxTheme styling to a child control.
pub fn apply_control_theme(hwnd: HWND, dark: bool) {
    if hwnd.is_null() {
        return;
    }
    let Some(fp) = get_system_proc("UXTHEME", "SetWindowTheme") else {
        return;
    };
    let set_theme: unsafe extern "system" fn(HWND, *const u16, *const u16) -> HRESULT =
        unsafe { std::mem::transmute(fp) };
    let theme = if dark {
        to_wide("DarkMode_Explorer")
    } else {
        to_wide("Explorer")
    };
    unsafe {
        let _ = set_theme(hwnd, theme.as_ptr(), null());
    }
}

/// Applies `DarkMode_CFD` (or `CFD`) theme for ComboBox controls in dark mode.
pub fn apply_combobox_theme(hwnd: HWND, dark: bool) {
    if hwnd.is_null() {
        return;
    }
    let Some(fp) = get_system_proc("UXTHEME", "SetWindowTheme") else {
        return;
    };
    let set_theme: unsafe extern "system" fn(HWND, *const u16, *const u16) -> HRESULT =
        unsafe { std::mem::transmute(fp) };
    let theme = if dark {
        to_wide("DarkMode_CFD")
    } else {
        to_wide("CFD")
    };
    unsafe {
        let _ = set_theme(hwnd, theme.as_ptr(), null());
    }
}


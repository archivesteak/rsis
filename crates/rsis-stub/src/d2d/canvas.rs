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

pub const RSIS_D2D_CLASS_NAME: &str = "RsisD2DCanvas";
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

use crate::win32_util::raii::ComPtr;
use super::theme::*;
use super::wic::*;

// ============================================================================
// Direct2D + DirectWrite Raw C Structs
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dColorF {
    r: f32,
    g: f32,
    b: f32,
    a: f32,
}

/// Converts `0xRRGGBB` + `alpha` (`0.0..=1.0`) to `D2dColorF`.
#[inline]
fn rgb_to_d2d(rgb: u32, alpha: f32) -> D2dColorF {
    let r = ((rgb >> 16) & 0xFF) as f32 / 255.0;
    let g = ((rgb >> 8) & 0xFF) as f32 / 255.0;
    let b = (rgb & 0xFF) as f32 / 255.0;
    D2dColorF { r, g, b, a: alpha }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dPoint2F {
    x: f32,
    y: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dRectF {
    left: f32,
    top: f32,
    right: f32,
    bottom: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dRoundedRect {
    rect: D2dRectF,
    radius_x: f32,
    radius_y: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dEllipse {
    point: D2dPoint2F,
    radius_x: f32,
    radius_y: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dSizeU {
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dPixelFormat {
    format: u32,
    alpha_mode: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dRenderTargetProperties {
    rt_type: u32,
    pixel_format: D2dPixelFormat,
    dpi_x: f32,
    dpi_y: f32,
    usage: u32,
    min_level: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dHwndRenderTargetProperties {
    hwnd: HWND,
    pixel_size: D2dSizeU,
    present_options: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dBitmapProperties {
    pixel_format: D2dPixelFormat,
    dpi_x: f32,
    dpi_y: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dGradientStop {
    position: f32,
    color: D2dColorF,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dLinearGradientBrushProperties {
    start_point: D2dPoint2F,
    end_point: D2dPoint2F,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dMatrix3x2F {
    m11: f32,
    m12: f32,
    m21: f32,
    m22: f32,
    m31: f32,
    m32: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dBrushProperties {
    opacity: f32,
    transform: D2dMatrix3x2F,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dLayerParameters {
    content_bounds: D2dRectF,
    geometric_mask: *mut c_void,
    mask_antialias_mode: u32,
    mask_transform: D2dMatrix3x2F,
    opacity: f32,
    opacity_brush: *mut c_void,
    layer_options: u32,
}

const IDENTITY_MATRIX: D2dMatrix3x2F = D2dMatrix3x2F {
    m11: 1.0,
    m12: 0.0,
    m21: 0.0,
    m22: 1.0,
    m31: 0.0,
    m32: 0.0,
};

const IDENTITY_BRUSH_PROPS: D2dBrushProperties = D2dBrushProperties {
    opacity: 1.0,
    transform: IDENTITY_MATRIX,
};

// ============================================================================
// Direct2D / DirectWrite Global Factories (Lazily Initialized on GUI Thread)
// ============================================================================

struct CachedTextFormatKey {
    font_name: String,
    size_bits: u32,
    bold: bool,
    h_align: u8,
    v_center: bool,
}

impl PartialEq for CachedTextFormatKey {
    fn eq(&self, other: &Self) -> bool {
        self.size_bits == other.size_bits
            && self.bold == other.bold
            && self.h_align == other.h_align
            && self.v_center == other.v_center
            && self.font_name == other.font_name
    }
}

struct D2dFactories {
    attempted: bool,
    d2d_factory: Option<ComPtr>,
    dwrite_factory: Option<ComPtr>,
    text_formats: Vec<(CachedTextFormatKey, ComPtr)>,
}

impl D2dFactories {
    const fn new() -> Self {
        Self {
            attempted: false,
            d2d_factory: None,
            dwrite_factory: None,
            text_formats: Vec::new(),
        }
    }

    fn ensure_init(&mut self) -> bool {
        if !self.attempted {
            self.attempted = true;
            if let Some(fp) = get_system_proc("D2D1", "D2D1CreateFactory") {
                let create_fn: unsafe extern "system" fn(
                    u32,
                    *const GUID,
                    *const c_void,
                    *mut *mut c_void,
                ) -> HRESULT = unsafe { std::mem::transmute(fp) };
                let mut fac: *mut c_void = null_mut();
                let hr = unsafe {
                    create_fn(
                        D2D1_FACTORY_TYPE_SINGLE_THREADED,
                        &IID_ID2D1_FACTORY,
                        null(),
                        &mut fac,
                    )
                };
                if hr >= 0 && !fac.is_null() {
                    self.d2d_factory = Some(ComPtr(fac));
                }
            }
            if let Some(fp) = get_system_proc("DWRITE", "DWriteCreateFactory") {
                let create_dw: unsafe extern "system" fn(
                    u32,
                    *const GUID,
                    *mut *mut c_void,
                ) -> HRESULT = unsafe { std::mem::transmute(fp) };
                let mut dw: *mut c_void = null_mut();
                let hr = unsafe {
                    create_dw(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWRITE_FACTORY, &mut dw)
                };
                if hr >= 0 && !dw.is_null() {
                    self.dwrite_factory = Some(ComPtr(dw));
                }
            }
        }
        self.d2d_factory.is_some()
    }
}

static D2D_FACTORIES: Win32Mutex<D2dFactories> = Win32Mutex::new(D2dFactories::new());
static D2D_CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);

/// Retained vector drawing command for programmable `Canvas` controls (`ctx.ui.canvas.*`).
#[derive(Clone)]
pub enum D2dCmd {
    Clear {
        color: u32,
        alpha: f32,
    },
    FillRect {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        color: u32,
        alpha: f32,
    },
    StrokeRect {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        color: u32,
        stroke_width: f32,
        alpha: f32,
    },
    FillGradient {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        from_color: u32,
        to_color: u32,
        angle_deg: f32,
    },
    FillCircle {
        cx: f32,
        cy: f32,
        r: f32,
        color: u32,
        alpha: f32,
    },
    StrokeCircle {
        cx: f32,
        cy: f32,
        r: f32,
        color: u32,
        stroke_width: f32,
        alpha: f32,
    },
    DrawLine {
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        color: u32,
        stroke_width: f32,
        alpha: f32,
    },
    DrawText {
        text: String,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        color: u32,
        font_name: String,
        font_size: f32,
        bold: bool,
        align: u8,
    },
    DrawImage {
        image: DecodedImage,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        opacity: f32,
    },
}

/// Visual behavior of an `RsisD2DCanvas` Win32 child window.
pub enum D2dWidgetMode {
    Canvas {
        bg_rgb: u32,
        custom_bg: bool,
        commands: Vec<D2dCmd>,
        image_bytes: usize,
    },
    Card {
        bg_rgb: u32,
        custom_bg: bool,
        gradient_to: Option<u32>,
        gradient_angle: u16,
        border_rgb: Option<u32>,
        border_radius: f32,
        parent_bg_rgb: u32,
        inside_card: bool,
    },
    AccentButton {
        label: String,
        bg_rgb: u32,
        custom_bg: bool,
        gradient_to: Option<u32>,
        gradient_angle: u16,
        text_rgb: u32,
        border_rgb: Option<u32>,
        border_radius: f32,
        font_name: String,
        font_size: f32,
        bold: bool,
        hovered: bool,
        pressed: bool,
        focused: bool,
        enabled: bool,
        parent_bg_rgb: u32,
        inside_card: bool,
    },
    ModernProgress {
        value: i32,
        min_val: i32,
        max_val: i32,
        marquee: bool,
        marquee_phase: f32,
        fill_rgb: u32,
        custom_fill: bool,
        track_rgb: u32,
        custom_track: bool,
        border_radius: f32,
        parent_bg_rgb: u32,
        inside_card: bool,
    },
    Image {
        decoded: Option<DecodedImage>,
        fit: ImageFit,
        border_radius: f32,
        parent_bg_rgb: u32,
        inside_card: bool,
    },
}

struct D2dWidgetEntry {
    mode: D2dWidgetMode,
    // Declare cached bitmaps BEFORE `render_target` so bitmaps release first on drop.
    cached_bitmap: Option<ComPtr>,
    cached_cmd_bitmaps: SmallMap<usize, ComPtr>,
    render_target: Option<ComPtr>,
    rt_w: u32,
    rt_h: u32,
    rt_dpi: f32,
    tracking_mouse: bool,
}

static D2D_WIDGETS: Win32Mutex<SmallMap<usize, D2dWidgetEntry>> = Win32Mutex::new(SmallMap::new());

/// Registers the `"RsisD2DCanvas"` Win32 window class once per process.
pub fn ensure_d2d_class_registered(hinstance: HMODULE) {
    if D2D_CLASS_REGISTERED.swap(true, Ordering::AcqRel) {
        return;
    }
    let class_w = to_wide(RSIS_D2D_CLASS_NAME);
    unsafe {
        let mut wc: WNDCLASSW = zeroed();
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = Some(d2d_canvas_wndproc);
        wc.hInstance = hinstance;
        wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        wc.lpszClassName = class_w.as_ptr();
        RegisterClassW(&wc);
    }
}

/// Attaches widget configuration to a freshly created `RsisD2DCanvas` HWND.
pub fn register_d2d_widget(hwnd: HWND, mode: D2dWidgetMode) {
    if hwnd.is_null() {
        return;
    }
    let needs_timer = matches!(
        mode,
        D2dWidgetMode::ModernProgress { marquee: true, .. }
    );
    {
        let mut map = D2D_WIDGETS.lock();
        map.insert(
            hwnd as usize,
            D2dWidgetEntry {
                mode,
                render_target: None,
                cached_bitmap: None,
                cached_cmd_bitmaps: SmallMap::new(),
                rt_w: 0,
                rt_h: 0,
                rt_dpi: 96.0,
                tracking_mouse: false,
            },
        );
    }
    if needs_timer {
        unsafe {
            SetTimer(hwnd, 1, 30, None);
        }
    }
    unsafe {
        InvalidateRect(hwnd, null(), 0);
    }
}

/// Updates progress value/max on a `ModernProgress` widget.
pub fn set_modern_progress(hwnd: HWND, value: i32, max_val: Option<i32>) -> bool {
    let mut updated = false;
    {
        let mut map = D2D_WIDGETS.lock();
        if let Some(entry) = map.get_mut(hwnd as usize) {
            if let D2dWidgetMode::ModernProgress {
                value: v,
                max_val: m,
                ..
            } = &mut entry.mode
            {
                *v = value;
                if let Some(new_max) = max_val {
                    if new_max > 0 {
                        *m = new_max;
                    }
                }
                updated = true;
            }
        }
    }
    if updated {
        unsafe {
            InvalidateRect(hwnd, null(), 0);
        }
    }
    updated
}

/// Toggles smooth marquee animation on a `ModernProgress` widget.
pub fn set_modern_progress_marquee(hwnd: HWND, on: bool, speed_ms: u32) -> bool {
    let mut updated = false;
    {
        let mut map = D2D_WIDGETS.lock();
        if let Some(entry) = map.get_mut(hwnd as usize) {
            if let D2dWidgetMode::ModernProgress { marquee, .. } = &mut entry.mode {
                *marquee = on;
                updated = true;
            }
        }
    }
    if updated {
        unsafe {
            if on {
                SetTimer(hwnd, 1, speed_ms.clamp(16, 200), None);
            } else {
                KillTimer(hwnd, 1);
            }
            InvalidateRect(hwnd, null(), 0);
        }
    }
    updated
}

/// Appends a drawing command to a `Canvas` widget (or clears it when `replace == true`),
/// enforcing memory and command count caps to avoid unbounded retention.
pub fn push_canvas_cmd(hwnd: HWND, cmd: D2dCmd, replace: bool) -> bool {
    let img_len = match &cmd {
        D2dCmd::DrawImage { image, .. } => image.pbgra.len(),
        _ => 0,
    };
    let mut updated = false;
    {
        let mut map = D2D_WIDGETS.lock();
        if let Some(entry) = map.get_mut(hwnd as usize) {
            if let D2dWidgetMode::Canvas {
                commands,
                image_bytes,
                ..
            } = &mut entry.mode
            {
                if replace {
                    commands.clear();
                    *image_bytes = 0;
                    entry.cached_cmd_bitmaps.clear();
                }
                if commands.len() >= MAX_CANVAS_COMMANDS {
                    return false;
                }
                let Some(next_bytes) = image_bytes.checked_add(img_len) else {
                    return false;
                };
                if next_bytes > MAX_CANVAS_IMAGE_BYTES {
                    return false;
                }
                *image_bytes = next_bytes;
                commands.push(cmd);
                updated = true;
            }
        }
    }
    if updated {
        unsafe {
            InvalidateRect(hwnd, null(), 0);
        }
    }
    updated
}

/// Forces an immediate repaint of a `Canvas` widget.
pub fn flush_canvas(hwnd: HWND) {
    if !hwnd.is_null() {
        unsafe {
            InvalidateRect(hwnd, null(), 0);
        }
    }
}

/// Updates parent background / theme colors on all active D2D widgets when theme changes live.
pub fn update_d2d_widgets_theme(palette: &UiThemePalette) {
    let hwnds: Vec<HWND> = {
        let mut map = D2D_WIDGETS.lock();
        let out: Vec<HWND> = map.iter().map(|(key, _)| *key as HWND).collect();
        for &h in &out {
            if let Some(entry) = map.get_mut(h as usize) {
                match &mut entry.mode {
                    D2dWidgetMode::Card {
                        bg_rgb,
                        custom_bg,
                        border_rgb,
                        parent_bg_rgb,
                        inside_card,
                        ..
                    } => {
                        *parent_bg_rgb = if *inside_card {
                            palette.surface_rgb
                        } else {
                            palette.bg_rgb
                        };
                        if !*custom_bg {
                            *bg_rgb = palette.surface_rgb;
                            *border_rgb = Some(palette.border_rgb);
                        }
                    }
                    D2dWidgetMode::AccentButton {
                        bg_rgb,
                        custom_bg,
                        parent_bg_rgb,
                        inside_card,
                        ..
                    } => {
                        *parent_bg_rgb = if *inside_card {
                            palette.surface_rgb
                        } else {
                            palette.bg_rgb
                        };
                        if !*custom_bg {
                            *bg_rgb = palette.accent_rgb;
                        }
                    }
                    D2dWidgetMode::ModernProgress {
                        fill_rgb,
                        custom_fill,
                        track_rgb,
                        custom_track,
                        parent_bg_rgb,
                        inside_card,
                        ..
                    } => {
                        *parent_bg_rgb = if *inside_card {
                            palette.surface_rgb
                        } else {
                            palette.bg_rgb
                        };
                        if !*custom_fill {
                            *fill_rgb = palette.accent_rgb;
                        }
                        if !*custom_track {
                            *track_rgb = if palette.dark_mode {
                                0x38_38_42
                            } else {
                                0xDD_DD_E4
                            };
                        }
                    }
                    D2dWidgetMode::Image {
                        parent_bg_rgb,
                        inside_card,
                        ..
                    } => {
                        *parent_bg_rgb = if *inside_card {
                            palette.surface_rgb
                        } else {
                            palette.bg_rgb
                        };
                    }
                    D2dWidgetMode::Canvas {
                        bg_rgb, custom_bg, ..
                    } => {
                        if !*custom_bg {
                            *bg_rgb = palette.bg_rgb;
                        }
                    }
                }
            }
        }
        out
    };
    for h in hwnds {
        unsafe {
            InvalidateRect(h, null(), 0);
        }
    }
}

/// Replaces the decoded image on an `Image` widget (`setControlImage`).
pub fn set_widget_image(hwnd: HWND, img: DecodedImage) -> bool {
    let mut updated = false;
    {
        let mut map = D2D_WIDGETS.lock();
        if let Some(entry) = map.get_mut(hwnd as usize) {
            if let D2dWidgetMode::Image { decoded, .. } = &mut entry.mode {
                *decoded = Some(img);
                entry.cached_bitmap = None;
                updated = true;
            }
        }
    }
    if updated {
        unsafe {
            InvalidateRect(hwnd, null(), 0);
        }
    }
    updated
}

/// Releases all Direct2D / DirectWrite factories cleanly before `OleUninitialize()`.
pub fn shutdown_d2d() {
    D2D_WIDGETS.lock().clear();
    let mut fac = D2D_FACTORIES.lock();
    fac.text_formats.clear();
    fac.dwrite_factory = None;
    fac.d2d_factory = None;
    fac.attempted = false;
}

// ============================================================================
// Direct2D Rendering Primitives
// ============================================================================

fn get_window_dpi(hwnd: HWND) -> f32 {
    if !hwnd.is_null() {
        if let Some(fp) = get_system_proc("USER32", "GetDpiForWindow") {
            let f: unsafe extern "system" fn(HWND) -> u32 = unsafe { std::mem::transmute(fp) };
            let dpi = unsafe { f(hwnd) };
            if dpi >= 48 {
                return dpi as f32;
            }
        }
        let hdc = unsafe { GetDC(hwnd) };
        if !hdc.is_null() {
            let dpi = unsafe { GetDeviceCaps(hdc, LOGPIXELSX as i32) };
            unsafe {
                ReleaseDC(hwnd, hdc);
            }
            if dpi >= 48 {
                return dpi as f32;
            }
        }
    }
    96.0
}

unsafe fn d2d_set_rt_dpi(rt: &ComPtr, dpi: f32) {
    // ID2D1RenderTarget::SetDpi [51]
    let set_dpi: unsafe extern "system" fn(*mut c_void, f32, f32) =
        std::mem::transmute(rt.vtable_entry(51));
    set_dpi(rt.as_ptr(), dpi, dpi);
}

unsafe fn d2d_create_hwnd_rt(
    factory: &ComPtr,
    hwnd: HWND,
    w: u32,
    h: u32,
    dpi: f32,
) -> Option<ComPtr> {
    let props = D2dRenderTargetProperties {
        rt_type: 0, // D2D1_RENDER_TARGET_TYPE_DEFAULT
        pixel_format: D2dPixelFormat {
            format: DXGI_FORMAT_B8G8R8A8_UNORM,
            alpha_mode: D2D1_ALPHA_MODE_IGNORE,
        },
        dpi_x: dpi,
        dpi_y: dpi,
        usage: 0,
        min_level: 0,
    };
    let hwnd_props = D2dHwndRenderTargetProperties {
        hwnd,
        pixel_size: D2dSizeU {
            width: w.max(1),
            height: h.max(1),
        },
        present_options: 0,
    };
    // ID2D1Factory::CreateHwndRenderTarget [14]
    let create_rt: unsafe extern "system" fn(
        *mut c_void,
        *const D2dRenderTargetProperties,
        *const D2dHwndRenderTargetProperties,
        *mut *mut c_void,
    ) -> HRESULT = std::mem::transmute(factory.vtable_entry(14));
    let mut rt_ptr: *mut c_void = null_mut();
    let hr = create_rt(factory.as_ptr(), &props, &hwnd_props, &mut rt_ptr);
    if hr < 0 || rt_ptr.is_null() {
        return None;
    }
    let rt = ComPtr(rt_ptr);
    d2d_set_rt_dpi(&rt, dpi);
    Some(rt)
}

unsafe fn d2d_resize_rt(rt: &ComPtr, w: u32, h: u32) -> bool {
    let sz = D2dSizeU {
        width: w.max(1),
        height: h.max(1),
    };
    // ID2D1HwndRenderTarget::Resize [58]
    let resize: unsafe extern "system" fn(*mut c_void, *const D2dSizeU) -> HRESULT =
        std::mem::transmute(rt.vtable_entry(58));
    resize(rt.as_ptr(), &sz) >= 0
}

unsafe fn d2d_solid_brush(rt: &ComPtr, color: u32, alpha: f32) -> Option<ComPtr> {
    let c = rgb_to_d2d(color, alpha);
    // ID2D1RenderTarget::CreateSolidColorBrush [8]
    let create: unsafe extern "system" fn(
        *mut c_void,
        *const D2dColorF,
        *const D2dBrushProperties,
        *mut *mut c_void,
    ) -> HRESULT = std::mem::transmute(rt.vtable_entry(8));
    let mut ptr: *mut c_void = null_mut();
    if create(rt.as_ptr(), &c, &IDENTITY_BRUSH_PROPS, &mut ptr) < 0 || ptr.is_null() {
        return None;
    }
    Some(ComPtr(ptr))
}

/// Pure-Rust zero-CRT `(sin(deg), cos(deg))` accurate to `< 1e-3` (avoids `libucrt` `sinf`/`cosf`/`fmodf`).
pub(crate) fn sin_cos_deg(angle_deg: f32) -> (f32, f32) {
    if !angle_deg.is_finite() {
        return (0.0, 1.0);
    }
    let deg = angle_deg as f64;
    let turns = deg / 360.0;
    let mut a = if turns.abs() >= 4_503_599_627_370_496.0 {
        0.0f32
    } else {
        let k = turns as i64;
        (deg - (k as f64) * 360.0) as f32
    };
    if a < 0.0 {
        a += 360.0;
    }
    if a >= 360.0 {
        a -= 360.0;
    }
    // Map to [-180, 180]
    if a > 180.0 {
        a -= 360.0;
    }
    let rad = a * (core::f32::consts::PI / 180.0);
    // Reduce into [-pi/2, pi/2] keeping sign for sin & cos
    let (r, cos_sign) = if rad > core::f32::consts::FRAC_PI_2 {
        (core::f32::consts::PI - rad, -1.0f32)
    } else if rad < -core::f32::consts::FRAC_PI_2 {
        (-core::f32::consts::PI - rad, -1.0f32)
    } else {
        (rad, 1.0f32)
    };
    let r2 = r * r;
    let s = r * (1.0 - r2 * (1.0 / 6.0 - r2 * (1.0 / 120.0 - r2 / 5040.0)));
    let c = cos_sign * (1.0 - r2 * (0.5 - r2 * (1.0 / 24.0 - r2 / 720.0)));
    (s, c)
}

unsafe fn d2d_linear_gradient_brush(
    rt: &ComPtr,
    rect: D2dRectF,
    from_rgb: u32,
    to_rgb: u32,
    angle_deg: f32,
) -> Option<ComPtr> {
    let stops = [
        D2dGradientStop {
            position: 0.0,
            color: rgb_to_d2d(from_rgb, 1.0),
        },
        D2dGradientStop {
            position: 1.0,
            color: rgb_to_d2d(to_rgb, 1.0),
        },
    ];
    // ID2D1RenderTarget::CreateGradientStopCollection [9]
    let create_stops: unsafe extern "system" fn(
        *mut c_void,
        *const D2dGradientStop,
        u32,
        u32,
        u32,
        *mut *mut c_void,
    ) -> HRESULT = std::mem::transmute(rt.vtable_entry(9));
    let mut stops_ptr: *mut c_void = null_mut();
    if create_stops(
        rt.as_ptr(),
        stops.as_ptr(),
        2,
        D2D1_GAMMA_2_2,
        D2D1_EXTEND_MODE_CLAMP,
        &mut stops_ptr,
    ) < 0
        || stops_ptr.is_null()
    {
        return None;
    }
    let stops_com = ComPtr(stops_ptr);

    let (dy, dx) = sin_cos_deg(angle_deg);
    let cx = (rect.left + rect.right) * 0.5;
    let cy = (rect.top + rect.bottom) * 0.5;
    let hw = (rect.right - rect.left) * 0.5;
    let hh = (rect.bottom - rect.top) * 0.5;
    let lg_props = D2dLinearGradientBrushProperties {
        start_point: D2dPoint2F {
            x: cx - dx * hw,
            y: cy - dy * hh,
        },
        end_point: D2dPoint2F {
            x: cx + dx * hw,
            y: cy + dy * hh,
        },
    };
    // ID2D1RenderTarget::CreateLinearGradientBrush [10]
    let create_brush: unsafe extern "system" fn(
        *mut c_void,
        *const D2dLinearGradientBrushProperties,
        *const D2dBrushProperties,
        *mut c_void,
        *mut *mut c_void,
    ) -> HRESULT = std::mem::transmute(rt.vtable_entry(10));
    let mut brush_ptr: *mut c_void = null_mut();
    if create_brush(
        rt.as_ptr(),
        &lg_props,
        &IDENTITY_BRUSH_PROPS,
        stops_com.as_ptr(),
        &mut brush_ptr,
    ) < 0
        || brush_ptr.is_null()
    {
        return None;
    }
    Some(ComPtr(brush_ptr))
}

unsafe fn d2d_clear(rt: &ComPtr, color: u32, alpha: f32) {
    let c = rgb_to_d2d(color, alpha);
    // ID2D1RenderTarget::Clear [47]
    let clear: unsafe extern "system" fn(*mut c_void, *const D2dColorF) =
        std::mem::transmute(rt.vtable_entry(47));
    clear(rt.as_ptr(), &c);
}

unsafe fn d2d_fill_rounded_or_rect(rt: &ComPtr, rect: D2dRectF, radius: f32, brush: &ComPtr) {
    if radius > 0.5 {
        let rr = D2dRoundedRect {
            rect,
            radius_x: radius,
            radius_y: radius,
        };
        // ID2D1RenderTarget::FillRoundedRectangle [19]
        let fill_rr: unsafe extern "system" fn(*mut c_void, *const D2dRoundedRect, *mut c_void) =
            std::mem::transmute(rt.vtable_entry(19));
        fill_rr(rt.as_ptr(), &rr, brush.as_ptr());
    } else {
        // ID2D1RenderTarget::FillRectangle [17]
        let fill_r: unsafe extern "system" fn(*mut c_void, *const D2dRectF, *mut c_void) =
            std::mem::transmute(rt.vtable_entry(17));
        fill_r(rt.as_ptr(), &rect, brush.as_ptr());
    }
}

unsafe fn d2d_stroke_rounded_or_rect(
    rt: &ComPtr,
    rect: D2dRectF,
    radius: f32,
    brush: &ComPtr,
    stroke_w: f32,
) {
    if radius > 0.5 {
        let rr = D2dRoundedRect {
            rect,
            radius_x: radius,
            radius_y: radius,
        };
        // ID2D1RenderTarget::DrawRoundedRectangle [18]
        let draw_rr: unsafe extern "system" fn(
            *mut c_void,
            *const D2dRoundedRect,
            *mut c_void,
            f32,
            *mut c_void,
        ) = std::mem::transmute(rt.vtable_entry(18));
        draw_rr(rt.as_ptr(), &rr, brush.as_ptr(), stroke_w, null_mut());
    } else {
        // ID2D1RenderTarget::DrawRectangle [16]
        let draw_r: unsafe extern "system" fn(
            *mut c_void,
            *const D2dRectF,
            *mut c_void,
            f32,
            *mut c_void,
        ) = std::mem::transmute(rt.vtable_entry(16));
        draw_r(rt.as_ptr(), &rect, brush.as_ptr(), stroke_w, null_mut());
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn d2d_draw_text(
    rt: &ComPtr,
    dwrite: &ComPtr,
    text_formats: &mut Vec<(CachedTextFormatKey, ComPtr)>,
    text: &str,
    rect: D2dRectF,
    color: u32,
    font_name: &str,
    font_size: f32,
    bold: bool,
    h_align: u8,
    v_center: bool,
) {
    if text.is_empty() {
        return;
    }
    let Some(brush) = d2d_solid_brush(rt, color, 1.0) else {
        return;
    };
    let fam_name = if font_name.is_empty() {
        "Segoe UI"
    } else {
        font_name
    };
    let eff_size = if font_size.is_finite() {
        font_size.max(8.0)
    } else {
        13.0
    };
    let key = CachedTextFormatKey {
        font_name: fam_name.to_string(),
        size_bits: eff_size.to_bits(),
        bold,
        h_align,
        v_center,
    };

    let fmt_idx = if let Some(pos) = text_formats.iter().position(|(k, _)| *k == key) {
        pos
    } else {
        let family = to_wide(fam_name);
        let locale = to_wide("en-US");
        let weight = if bold {
            DWRITE_FONT_WEIGHT_SEMIBOLD
        } else {
            DWRITE_FONT_WEIGHT_NORMAL
        };
        // IDWriteFactory::CreateTextFormat [15]
        let create_fmt: unsafe extern "system" fn(
            *mut c_void,
            *const u16,
            *mut c_void,
            u32,
            u32,
            u32,
            f32,
            *const u16,
            *mut *mut c_void,
        ) -> HRESULT = std::mem::transmute(dwrite.vtable_entry(15));
        let mut fmt_ptr: *mut c_void = null_mut();
        if create_fmt(
            dwrite.as_ptr(),
            family.as_ptr(),
            null_mut(),
            weight,
            DWRITE_FONT_STYLE_NORMAL,
            DWRITE_FONT_STRETCH_NORMAL,
            eff_size,
            locale.as_ptr(),
            &mut fmt_ptr,
        ) < 0
            || fmt_ptr.is_null()
        {
            return;
        }
        let fmt = ComPtr(fmt_ptr);

        // IDWriteTextFormat::SetTextAlignment [3]
        let set_align: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT =
            std::mem::transmute(fmt.vtable_entry(3));
        let dw_align = match h_align {
            1 => DWRITE_TEXT_ALIGNMENT_CENTER,
            2 => DWRITE_TEXT_ALIGNMENT_TRAILING,
            _ => DWRITE_TEXT_ALIGNMENT_LEADING,
        };
        let _ = set_align(fmt.as_ptr(), dw_align);

        // IDWriteTextFormat::SetParagraphAlignment [4]
        let set_palign: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT =
            std::mem::transmute(fmt.vtable_entry(4));
        let _ = set_palign(
            fmt.as_ptr(),
            if v_center {
                DWRITE_PARAGRAPH_ALIGNMENT_CENTER
            } else {
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR
            },
        );

        // IDWriteTextFormat::SetWordWrapping [5]
        let set_wrap: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT =
            std::mem::transmute(fmt.vtable_entry(5));
        let _ = set_wrap(fmt.as_ptr(), DWRITE_WORD_WRAPPING_WRAP);

        if text_formats.len() >= 32 {
            text_formats.remove(0);
        }
        text_formats.push((key, fmt));
        text_formats.len() - 1
    };

    let fmt = &text_formats[fmt_idx].1;
    let wide = to_wide(text);
    let len = wide.len().saturating_sub(1) as u32;
    // ID2D1RenderTarget::DrawText [27]
    let draw_text: unsafe extern "system" fn(
        *mut c_void,
        *const u16,
        u32,
        *mut c_void,
        *const D2dRectF,
        *mut c_void,
        u32,
        u32,
    ) = std::mem::transmute(rt.vtable_entry(27));
    draw_text(
        rt.as_ptr(),
        wide.as_ptr(),
        len,
        fmt.as_ptr(),
        &rect,
        brush.as_ptr(),
        D2D1_DRAW_TEXT_OPTIONS_CLIP,
        DWRITE_MEASURING_MODE_NATURAL,
    );
}

unsafe fn d2d_create_bitmap(rt: &ComPtr, img: &DecodedImage) -> Option<ComPtr> {
    if img.width == 0 || img.height == 0 || img.pbgra.is_empty() {
        return None;
    }
    let bp = D2dBitmapProperties {
        pixel_format: D2dPixelFormat {
            format: DXGI_FORMAT_B8G8R8A8_UNORM,
            alpha_mode: D2D1_ALPHA_MODE_PREMULTIPLIED,
        },
        dpi_x: 96.0,
        dpi_y: 96.0,
    };
    // ID2D1RenderTarget::CreateBitmap [4]
    let create_bmp: unsafe extern "system" fn(
        *mut c_void,
        D2dSizeU,
        *const c_void,
        u32,
        *const D2dBitmapProperties,
        *mut *mut c_void,
    ) -> HRESULT = std::mem::transmute(rt.vtable_entry(4));
    let mut bmp_ptr: *mut c_void = null_mut();
    if create_bmp(
        rt.as_ptr(),
        D2dSizeU {
            width: img.width,
            height: img.height,
        },
        img.pbgra.as_ptr() as *const c_void,
        img.width.checked_mul(4)?,
        &bp,
        &mut bmp_ptr,
    ) < 0
        || bmp_ptr.is_null()
    {
        return None;
    }
    Some(ComPtr(bmp_ptr))
}

unsafe fn d2d_draw_bitmap(rt: &ComPtr, bmp: &ComPtr, dst: D2dRectF, opacity: f32) {
    let eff_opacity = if opacity.is_finite() {
        opacity.clamp(0.0, 1.0)
    } else {
        1.0
    };
    // ID2D1RenderTarget::DrawBitmap [26]
    let draw_bmp: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const D2dRectF,
        f32,
        u32,
        *const D2dRectF,
    ) = std::mem::transmute(rt.vtable_entry(26));
    draw_bmp(
        rt.as_ptr(),
        bmp.as_ptr(),
        &dst,
        eff_opacity,
        D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
        null(),
    );
}

unsafe fn d2d_draw_pbgra_image(
    rt: &ComPtr,
    img: &DecodedImage,
    dst: D2dRectF,
    opacity: f32,
) {
    if let Some(bmp) = d2d_create_bitmap(rt, img) {
        d2d_draw_bitmap(rt, &bmp, dst, opacity);
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn render_d2d_mode(
    d2d_fac: &ComPtr,
    rt: &ComPtr,
    dwrite: Option<&ComPtr>,
    text_formats: &mut Vec<(CachedTextFormatKey, ComPtr)>,
    mode: &D2dWidgetMode,
    cached_bitmap: &mut Option<ComPtr>,
    cached_cmd_bitmaps: &mut SmallMap<usize, ComPtr>,
    w: f32,
    h: f32,
) {
    match mode {
        D2dWidgetMode::Card {
            bg_rgb,
            gradient_to,
            gradient_angle,
            border_rgb,
            border_radius,
            parent_bg_rgb,
            ..
        } => {
            d2d_clear(rt, *parent_bg_rgb, 1.0);
            let rect = D2dRectF {
                left: 0.5,
                top: 0.5,
                right: (w - 0.5).max(1.0),
                bottom: (h - 0.5).max(1.0),
            };
            let brush = if let Some(to) = *gradient_to {
                d2d_linear_gradient_brush(rt, rect, *bg_rgb, to, *gradient_angle as f32)
            } else {
                d2d_solid_brush(rt, *bg_rgb, 1.0)
            };
            if let Some(b) = brush {
                d2d_fill_rounded_or_rect(rt, rect, *border_radius, &b);
            }
            if let Some(brgb) = *border_rgb {
                if let Some(sb) = d2d_solid_brush(rt, brgb, 1.0) {
                    d2d_stroke_rounded_or_rect(rt, rect, *border_radius, &sb, 1.0);
                }
            }
        }
        D2dWidgetMode::AccentButton {
            label,
            bg_rgb,
            gradient_to,
            gradient_angle,
            text_rgb,
            border_rgb,
            border_radius,
            font_name,
            font_size,
            bold,
            hovered,
            pressed,
            focused,
            enabled,
            parent_bg_rgb,
            ..
        } => {
            d2d_clear(rt, *parent_bg_rgb, 1.0);
            let rect = D2dRectF {
                left: 0.5,
                top: 0.5,
                right: (w - 0.5).max(1.0),
                bottom: (h - 0.5).max(1.0),
            };
            let delta = if !*enabled {
                -45
            } else if *pressed {
                -22
            } else if *hovered {
                18
            } else {
                0
            };
            let fill_from = adjust_rgb(*bg_rgb, delta);
            let brush = if let Some(to) = *gradient_to {
                d2d_linear_gradient_brush(
                    rt,
                    rect,
                    fill_from,
                    adjust_rgb(to, delta),
                    *gradient_angle as f32,
                )
            } else {
                d2d_solid_brush(rt, fill_from, 1.0)
            };
            if let Some(b) = brush {
                d2d_fill_rounded_or_rect(rt, rect, *border_radius, &b);
            }
            if let Some(brgb) = *border_rgb {
                if let Some(sb) = d2d_solid_brush(rt, brgb, 1.0) {
                    d2d_stroke_rounded_or_rect(rt, rect, *border_radius, &sb, 1.0);
                }
            }
            if *focused && *enabled {
                let focus_rect = D2dRectF {
                    left: 2.5,
                    top: 2.5,
                    right: (w - 2.5).max(3.0),
                    bottom: (h - 2.5).max(3.0),
                };
                if let Some(fb) = d2d_solid_brush(rt, *text_rgb, 0.85) {
                    d2d_stroke_rounded_or_rect(
                        rt,
                        focus_rect,
                        (*border_radius - 2.0).max(0.0),
                        &fb,
                        1.5,
                    );
                }
            }
            if let Some(dw) = dwrite {
                let txt_col = if *enabled {
                    *text_rgb
                } else {
                    adjust_rgb(*text_rgb, -70)
                };
                d2d_draw_text(
                    rt,
                    dw,
                    text_formats,
                    label,
                    rect,
                    txt_col,
                    font_name,
                    *font_size,
                    *bold,
                    1,
                    true,
                );
            }
        }
        D2dWidgetMode::ModernProgress {
            value,
            min_val,
            max_val,
            marquee,
            marquee_phase,
            fill_rgb,
            track_rgb,
            border_radius,
            parent_bg_rgb,
            ..
        } => {
            d2d_clear(rt, *parent_bg_rgb, 1.0);
            let track = D2dRectF {
                left: 0.0,
                top: 0.0,
                right: w.max(1.0),
                bottom: h.max(1.0),
            };
            let r = (*border_radius).min(h * 0.5);
            if let Some(tb) = d2d_solid_brush(rt, *track_rgb, 1.0) {
                d2d_fill_rounded_or_rect(rt, track, r, &tb);
            }
            if *marquee {
                let seg_w = (w * 0.30).max(24.0);
                let travel = w + seg_w;
                let left = (*marquee_phase * travel) - seg_w;
                let fill_rect = D2dRectF {
                    left: left.max(0.0),
                    top: 0.0,
                    right: (left + seg_w).min(w),
                    bottom: h,
                };
                if fill_rect.right > fill_rect.left {
                    if let Some(fb) = d2d_linear_gradient_brush(
                        rt,
                        fill_rect,
                        adjust_rgb(*fill_rgb, -12),
                        adjust_rgb(*fill_rgb, 28),
                        0.0,
                    ) {
                        d2d_fill_rounded_or_rect(rt, fill_rect, r, &fb);
                    }
                }
            } else {
                let span = (*max_val as i64 - *min_val as i64).max(1) as f32;
                let frac = ((*value as i64 - *min_val as i64) as f32 / span).clamp(0.0, 1.0);
                let fw = w * frac;
                if fw > 0.5 {
                    let fill_rect = D2dRectF {
                        left: 0.0,
                        top: 0.0,
                        right: fw,
                        bottom: h,
                    };
                    if let Some(fb) = d2d_linear_gradient_brush(
                        rt,
                        fill_rect,
                        *fill_rgb,
                        adjust_rgb(*fill_rgb, 24),
                        0.0,
                    ) {
                        d2d_fill_rounded_or_rect(rt, fill_rect, r, &fb);
                    }
                }
            }
        }
        D2dWidgetMode::Image {
            decoded,
            fit,
            border_radius,
            parent_bg_rgb,
            ..
        } => {
            d2d_clear(rt, *parent_bg_rgb, 1.0);
            if let Some(img) = decoded {
                if cached_bitmap.is_none() {
                    *cached_bitmap = d2d_create_bitmap(rt, img);
                }
                let iw = img.width as f32;
                let ih = img.height as f32;
                let dst = match fit {
                    ImageFit::Stretch => D2dRectF {
                        left: 0.0,
                        top: 0.0,
                        right: w,
                        bottom: h,
                    },
                    ImageFit::Contain => {
                        let scale = (w / iw).min(h / ih);
                        let dw = iw * scale;
                        let dh = ih * scale;
                        let ox = (w - dw) * 0.5;
                        let oy = (h - dh) * 0.5;
                        D2dRectF {
                            left: ox,
                            top: oy,
                            right: ox + dw,
                            bottom: oy + dh,
                        }
                    }
                    ImageFit::Cover => {
                        let scale = (w / iw).max(h / ih);
                        let dw = iw * scale;
                        let dh = ih * scale;
                        let ox = (w - dw) * 0.5;
                        let oy = (h - dh) * 0.5;
                        D2dRectF {
                            left: ox,
                            top: oy,
                            right: ox + dw,
                            bottom: oy + dh,
                        }
                    }
                };
                let clip_rect = D2dRectF {
                    left: 0.0,
                    top: 0.0,
                    right: w,
                    bottom: h,
                };
                let mut used_rounded_layer = false;
                let mut layer_opt: Option<ComPtr> = None;
                if *border_radius > 0.5 {
                    let rr = D2dRoundedRect {
                        rect: clip_rect,
                        radius_x: *border_radius,
                        radius_y: *border_radius,
                    };
                    // ID2D1Factory::CreateRoundedRectangleGeometry [6]
                    let create_geom: unsafe extern "system" fn(
                        *mut c_void,
                        *const D2dRoundedRect,
                        *mut *mut c_void,
                    ) -> HRESULT = std::mem::transmute(d2d_fac.vtable_entry(6));
                    let mut geom_ptr: *mut c_void = null_mut();
                    if create_geom(d2d_fac.as_ptr(), &rr, &mut geom_ptr) >= 0 && !geom_ptr.is_null() {
                        let geom = ComPtr(geom_ptr);
                        // ID2D1RenderTarget::CreateLayer [13]
                        let create_layer: unsafe extern "system" fn(
                            *mut c_void,
                            *const c_void,
                            *mut *mut c_void,
                        ) -> HRESULT = std::mem::transmute(rt.vtable_entry(13));
                        let mut lp: *mut c_void = null_mut();
                        if create_layer(rt.as_ptr(), null(), &mut lp) >= 0 && !lp.is_null() {
                            let layer = ComPtr(lp);
                            let params = D2dLayerParameters {
                                content_bounds: clip_rect,
                                geometric_mask: geom.as_ptr(),
                                mask_antialias_mode: 0, // D2D1_ANTIALIAS_MODE_PER_PRIMITIVE
                                mask_transform: IDENTITY_MATRIX,
                                opacity: 1.0,
                                opacity_brush: null_mut(),
                                layer_options: 0,
                            };
                            // ID2D1RenderTarget::PushLayer [40]
                            let push_layer: unsafe extern "system" fn(
                                *mut c_void,
                                *const D2dLayerParameters,
                                *mut c_void,
                            ) = std::mem::transmute(rt.vtable_entry(40));
                            push_layer(rt.as_ptr(), &params, layer.as_ptr());
                            layer_opt = Some(layer);
                            used_rounded_layer = true;
                        }
                    }
                }
                if !used_rounded_layer {
                    // ID2D1RenderTarget::PushAxisAlignedClip [45]
                    let push_clip: unsafe extern "system" fn(*mut c_void, *const D2dRectF, u32) =
                        std::mem::transmute(rt.vtable_entry(45));
                    push_clip(rt.as_ptr(), &clip_rect, 0);
                }
                if let Some(ref bmp) = *cached_bitmap {
                    d2d_draw_bitmap(rt, bmp, dst, 1.0);
                } else {
                    d2d_draw_pbgra_image(rt, img, dst, 1.0);
                }
                if used_rounded_layer {
                    // ID2D1RenderTarget::PopLayer [41]
                    let pop_layer: unsafe extern "system" fn(*mut c_void) =
                        std::mem::transmute(rt.vtable_entry(41));
                    pop_layer(rt.as_ptr());
                    drop(layer_opt);
                } else {
                    // ID2D1RenderTarget::PopAxisAlignedClip [46]
                    let pop_clip: unsafe extern "system" fn(*mut c_void) =
                        std::mem::transmute(rt.vtable_entry(46));
                    pop_clip(rt.as_ptr());
                }
                if *border_radius > 0.5 {
                    if let Some(sb) = d2d_solid_brush(rt, *parent_bg_rgb, 0.35) {
                        d2d_stroke_rounded_or_rect(rt, clip_rect, *border_radius, &sb, 1.0);
                    }
                }
            }
        }
        D2dWidgetMode::Canvas {
            bg_rgb, commands, ..
        } => {
            d2d_clear(rt, *bg_rgb, 1.0);
            let resolve_dim = |origin: f32, dim: f32, total: f32| -> f32 {
                if dim <= 0.0 {
                    (total - origin + dim).max(1.0)
                } else {
                    dim
                }
            };
            for (cmd_idx, cmd) in commands.iter().enumerate() {
                match cmd {
                    D2dCmd::Clear { color, alpha } => {
                        if *alpha > 0.0 {
                            d2d_clear(rt, *color, *alpha);
                        }
                    }
                    D2dCmd::FillRect {
                        x,
                        y,
                        w: rw,
                        h: rh,
                        radius,
                        color,
                        alpha,
                    } => {
                        if let Some(b) = d2d_solid_brush(rt, *color, *alpha) {
                            let eff_w = resolve_dim(*x, *rw, w);
                            let eff_h = resolve_dim(*y, *rh, h);
                            let rect = D2dRectF {
                                left: *x,
                                top: *y,
                                right: *x + eff_w,
                                bottom: *y + eff_h,
                            };
                            d2d_fill_rounded_or_rect(rt, rect, *radius, &b);
                        }
                    }
                    D2dCmd::StrokeRect {
                        x,
                        y,
                        w: rw,
                        h: rh,
                        radius,
                        color,
                        stroke_width,
                        alpha,
                    } => {
                        if let Some(b) = d2d_solid_brush(rt, *color, *alpha) {
                            let eff_w = resolve_dim(*x, *rw, w);
                            let eff_h = resolve_dim(*y, *rh, h);
                            let rect = D2dRectF {
                                left: *x,
                                top: *y,
                                right: *x + eff_w,
                                bottom: *y + eff_h,
                            };
                            d2d_stroke_rounded_or_rect(rt, rect, *radius, &b, *stroke_width);
                        }
                    }
                    D2dCmd::FillGradient {
                        x,
                        y,
                        w: rw,
                        h: rh,
                        radius,
                        from_color,
                        to_color,
                        angle_deg,
                    } => {
                        let eff_w = resolve_dim(*x, *rw, w);
                        let eff_h = resolve_dim(*y, *rh, h);
                        let rect = D2dRectF {
                            left: *x,
                            top: *y,
                            right: *x + eff_w,
                            bottom: *y + eff_h,
                        };
                        if let Some(b) =
                            d2d_linear_gradient_brush(rt, rect, *from_color, *to_color, *angle_deg)
                        {
                            d2d_fill_rounded_or_rect(rt, rect, *radius, &b);
                        }
                    }
                    D2dCmd::FillCircle {
                        cx,
                        cy,
                        r,
                        color,
                        alpha,
                    } => {
                        if let Some(b) = d2d_solid_brush(rt, *color, *alpha) {
                            let el = D2dEllipse {
                                point: D2dPoint2F { x: *cx, y: *cy },
                                radius_x: *r,
                                radius_y: *r,
                            };
                            // ID2D1RenderTarget::FillEllipse [21]
                            let fill_el: unsafe extern "system" fn(
                                *mut c_void,
                                *const D2dEllipse,
                                *mut c_void,
                            ) = std::mem::transmute(rt.vtable_entry(21));
                            fill_el(rt.as_ptr(), &el, b.as_ptr());
                        }
                    }
                    D2dCmd::StrokeCircle {
                        cx,
                        cy,
                        r,
                        color,
                        stroke_width,
                        alpha,
                    } => {
                        if let Some(b) = d2d_solid_brush(rt, *color, *alpha) {
                            let el = D2dEllipse {
                                point: D2dPoint2F { x: *cx, y: *cy },
                                radius_x: *r,
                                radius_y: *r,
                            };
                            // ID2D1RenderTarget::DrawEllipse [20]
                            let draw_el: unsafe extern "system" fn(
                                *mut c_void,
                                *const D2dEllipse,
                                *mut c_void,
                                f32,
                                *mut c_void,
                            ) = std::mem::transmute(rt.vtable_entry(20));
                            draw_el(rt.as_ptr(), &el, b.as_ptr(), *stroke_width, null_mut());
                        }
                    }
                    D2dCmd::DrawLine {
                        x1,
                        y1,
                        x2,
                        y2,
                        color,
                        stroke_width,
                        alpha,
                    } => {
                        if let Some(b) = d2d_solid_brush(rt, *color, *alpha) {
                            // ID2D1RenderTarget::DrawLine [15]
                            let draw_ln: unsafe extern "system" fn(
                                *mut c_void,
                                D2dPoint2F,
                                D2dPoint2F,
                                *mut c_void,
                                f32,
                                *mut c_void,
                            ) = std::mem::transmute(rt.vtable_entry(15));
                            draw_ln(
                                rt.as_ptr(),
                                D2dPoint2F { x: *x1, y: *y1 },
                                D2dPoint2F { x: *x2, y: *y2 },
                                b.as_ptr(),
                                *stroke_width,
                                null_mut(),
                            );
                        }
                    }
                    D2dCmd::DrawText {
                        text,
                        x,
                        y,
                        w,
                        h,
                        color,
                        font_name,
                        font_size,
                        bold,
                        align,
                    } => {
                        if let Some(dw) = dwrite {
                            let rect = D2dRectF {
                                left: *x,
                                top: *y,
                                right: *x + *w,
                                bottom: *y + *h,
                            };
                            d2d_draw_text(
                                rt,
                                dw,
                                text_formats,
                                text,
                                rect,
                                *color,
                                font_name,
                                *font_size,
                                *bold,
                                *align,
                                false,
                            );
                        }
                    }
                    D2dCmd::DrawImage {
                        image,
                        x,
                        y,
                        w,
                        h,
                        opacity,
                    } => {
                        let dst = D2dRectF {
                            left: *x,
                            top: *y,
                            right: *x + *w,
                            bottom: *y + *h,
                        };
                        if cached_cmd_bitmaps.get(cmd_idx).is_none() {
                            if let Some(bmp) = d2d_create_bitmap(rt, image) {
                                cached_cmd_bitmaps.insert(cmd_idx, bmp);
                            }
                        }
                        if let Some(bmp) = cached_cmd_bitmaps.get(cmd_idx) {
                            d2d_draw_bitmap(rt, bmp, dst, *opacity);
                        } else {
                            d2d_draw_pbgra_image(rt, image, dst, *opacity);
                        }
                    }
                }
            }
        }
    }
}

/// Clean GDI fallback if Direct2D is unavailable on an ultra-minimal Windows environment.
unsafe fn paint_gdi_fallback(hdc: HDC, rc: &RECT, mode: &D2dWidgetMode) {
    let (bg, border, radius, text, text_col) = match mode {
        D2dWidgetMode::Card {
            bg_rgb,
            border_rgb,
            border_radius,
            ..
        } => (*bg_rgb, *border_rgb, *border_radius as i32, None, 0u32),
        D2dWidgetMode::AccentButton {
            label,
            bg_rgb,
            text_rgb,
            border_rgb,
            border_radius,
            ..
        } => (
            *bg_rgb,
            *border_rgb,
            *border_radius as i32,
            Some(label.as_str()),
            *text_rgb,
        ),
        D2dWidgetMode::ModernProgress { track_rgb, .. } => (*track_rgb, None, 4, None, 0u32),
        D2dWidgetMode::Image { parent_bg_rgb, .. } => (*parent_bg_rgb, None, 0, None, 0u32),
        D2dWidgetMode::Canvas { bg_rgb, .. } => (*bg_rgb, None, 0, None, 0u32),
    };
    let hbr = CreateSolidBrush(rgb_to_colorref(bg));
    if radius > 0 {
        let pen = CreatePen(PS_SOLID, 1, rgb_to_colorref(border.unwrap_or(bg)));
        let old_p = SelectObject(hdc, pen as _);
        let old_b = SelectObject(hdc, hbr as _);
        RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius * 2, radius * 2);
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
        DeleteObject(pen as _);
    } else {
        FillRect(hdc, rc, hbr);
    }
    DeleteObject(hbr as _);
    if let Some(lbl) = text {
        let w = to_wide(lbl);
        let mut trc = *rc;
        SetBkMode(hdc, TRANSPARENT as i32);
        SetTextColor(hdc, rgb_to_colorref(text_col));
        DrawTextW(
            hdc,
            w.as_ptr(),
            -1,
            &mut trc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }
    let _ = (DT_LEFT, DT_RIGHT);
}

unsafe extern "system" fn d2d_canvas_wndproc(
    hwnd: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    match u_msg {
        WM_ERASEBKGND => 1,
        WM_SIZE => {
            let w = (l_param as usize & 0xFFFF) as u32;
            let h = ((l_param as usize >> 16) & 0xFFFF) as u32;
            let mut map = D2D_WIDGETS.lock();
            if let Some(entry) = map.get_mut(hwnd as usize) {
                if let Some(ref rt) = entry.render_target {
                    if !d2d_resize_rt(rt, w, h) {
                        entry.cached_bitmap = None;
                        entry.cached_cmd_bitmaps.clear();
                        entry.render_target = None;
                    } else {
                        entry.rt_w = w;
                        entry.rt_h = h;
                    }
                }
            }
            drop(map);
            InvalidateRect(hwnd, null(), 0);
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = zeroed();
            GetClientRect(hwnd, &mut rc);
            let w = (rc.right - rc.left).max(1) as u32;
            let h = (rc.bottom - rc.top).max(1) as u32;

            let dpi = get_window_dpi(hwnd);
            let mut painted_d2d = false;
            {
                let mut fac = D2D_FACTORIES.lock();
                if fac.ensure_init() {
                    let fac_ref = &mut *fac;
                    if let Some(ref d2d_fac) = fac_ref.d2d_factory {
                        let dwrite_ref = fac_ref.dwrite_factory.as_ref();
                        let text_formats = &mut fac_ref.text_formats;
                        let mut map = D2D_WIDGETS.lock();
                        if let Some(entry) = map.get_mut(hwnd as usize) {
                            if entry.render_target.is_none() {
                                if let Some(rt) = d2d_create_hwnd_rt(d2d_fac, hwnd, w, h, dpi) {
                                    entry.cached_bitmap = None;
                                    entry.cached_cmd_bitmaps.clear();
                                    entry.render_target = Some(rt);
                                    entry.rt_w = w;
                                    entry.rt_h = h;
                                    entry.rt_dpi = dpi;
                                }
                            } else {
                                if entry.rt_w != w || entry.rt_h != h {
                                    if let Some(ref rt) = entry.render_target {
                                        if d2d_resize_rt(rt, w, h) {
                                            entry.rt_w = w;
                                            entry.rt_h = h;
                                        } else {
                                            entry.cached_bitmap = None;
                                            entry.cached_cmd_bitmaps.clear();
                                            entry.render_target = None;
                                        }
                                    }
                                }
                                if (entry.rt_dpi - dpi).abs() > 0.5 {
                                    if let Some(ref rt) = entry.render_target {
                                        d2d_set_rt_dpi(rt, dpi);
                                        entry.rt_dpi = dpi;
                                    }
                                }
                            }
                            if let Some(ref rt) = entry.render_target {
                                let scale = (entry.rt_dpi / 96.0).max(0.5);
                                let w_dip = w as f32 / scale;
                                let h_dip = h as f32 / scale;
                                // ID2D1RenderTarget::BeginDraw [48]
                                let begin_draw: unsafe extern "system" fn(*mut c_void) =
                                    std::mem::transmute(rt.vtable_entry(48));
                                // ID2D1RenderTarget::EndDraw [49]
                                let end_draw: unsafe extern "system" fn(
                                    *mut c_void,
                                    *mut u64,
                                    *mut u64,
                                ) -> HRESULT = std::mem::transmute(rt.vtable_entry(49));
                                begin_draw(rt.as_ptr());
                                render_d2d_mode(
                                    d2d_fac,
                                    rt,
                                    dwrite_ref,
                                    text_formats,
                                    &entry.mode,
                                    &mut entry.cached_bitmap,
                                    &mut entry.cached_cmd_bitmaps,
                                    w_dip,
                                    h_dip,
                                );
                                let hr = end_draw(rt.as_ptr(), null_mut(), null_mut());
                                if hr == D2DERR_RECREATE_TARGET {
                                    entry.cached_bitmap = None;
                                    entry.cached_cmd_bitmaps.clear();
                                    entry.render_target = None;
                                }
                                painted_d2d = hr >= 0;
                            }
                        }
                    }
                }
            }

            if !painted_d2d {
                let map = D2D_WIDGETS.lock();
                if let Some(entry) = map.get(hwnd as usize) {
                    paint_gdi_fallback(hdc, &rc, &entry.mode);
                }
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_TIMER => {
            let mut should_repaint = false;
            {
                let mut map = D2D_WIDGETS.lock();
                if let Some(entry) = map.get_mut(hwnd as usize) {
                    if let D2dWidgetMode::ModernProgress {
                        marquee: true,
                        marquee_phase,
                        ..
                    } = &mut entry.mode
                    {
                        *marquee_phase += 0.025;
                        if *marquee_phase >= 1.0 {
                            *marquee_phase -= 1.0;
                        }
                        should_repaint = true;
                    }
                }
            }
            if should_repaint {
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_SETCURSOR => {
            let is_hand = {
                let map = D2D_WIDGETS.lock();
                matches!(
                    map.get(hwnd as usize).map(|e| &e.mode),
                    Some(D2dWidgetMode::AccentButton { enabled: true, .. })
                )
            };
            if is_hand {
                SetCursor(LoadCursorW(null_mut(), IDC_HAND));
                return 1;
            }
            DefWindowProcW(hwnd, u_msg, w_param, l_param)
        }
        WM_MOUSEMOVE => {
            let (repaint, start_track) = {
                let mut map = D2D_WIDGETS.lock();
                if let Some(entry) = map.get_mut(hwnd as usize) {
                    if let D2dWidgetMode::AccentButton {
                        hovered,
                        enabled: true,
                        ..
                    } = &mut entry.mode
                    {
                        let changed = !*hovered;
                        *hovered = true;
                        let need_tme = !entry.tracking_mouse;
                        entry.tracking_mouse = true;
                        (changed, need_tme)
                    } else {
                        (false, false)
                    }
                } else {
                    (false, false)
                }
            };
            if start_track {
                let mut tme = TRACKMOUSEEVENT {
                    cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                TrackMouseEvent(&mut tme);
            }
            if repaint {
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_MOUSELEAVE => {
            let repaint = {
                let mut map = D2D_WIDGETS.lock();
                if let Some(entry) = map.get_mut(hwnd as usize) {
                    entry.tracking_mouse = false;
                    if let D2dWidgetMode::AccentButton {
                        hovered, pressed, ..
                    } = &mut entry.mode
                    {
                        let changed = *hovered || *pressed;
                        *hovered = false;
                        *pressed = false;
                        changed
                    } else {
                        false
                    }
                } else {
                    false
                }
            };
            if repaint {
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_LBUTTONDOWN => {
            let captured = {
                let mut map = D2D_WIDGETS.lock();
                if let Some(entry) = map.get_mut(hwnd as usize) {
                    if let D2dWidgetMode::AccentButton {
                        pressed,
                        enabled: true,
                        ..
                    } = &mut entry.mode
                    {
                        *pressed = true;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            };
            if captured {
                SetCapture(hwnd);
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_LBUTTONUP => {
            let (was_pressed, enabled) = {
                let mut map = D2D_WIDGETS.lock();
                if let Some(entry) = map.get_mut(hwnd as usize) {
                    if let D2dWidgetMode::AccentButton {
                        pressed, enabled, ..
                    } = &mut entry.mode
                    {
                        let p = *pressed;
                        *pressed = false;
                        (p, *enabled)
                    } else {
                        (false, false)
                    }
                } else {
                    (false, false)
                }
            };
            if was_pressed {
                ReleaseCapture();
                InvalidateRect(hwnd, null(), 0);
                if enabled {
                    let x = (l_param as usize & 0xFFFF) as i16 as i32;
                    let y = ((l_param as usize >> 16) & 0xFFFF) as i16 as i32;
                    let mut rc: RECT = zeroed();
                    GetClientRect(hwnd, &mut rc);
                    if x >= rc.left && x <= rc.right && y >= rc.top && y <= rc.bottom {
                        let parent = GetParent(hwnd);
                        let ctl_id = GetDlgCtrlID(hwnd) as usize;
                        if !parent.is_null() {
                            PostMessageW(
                                parent,
                                WM_COMMAND,
                                ((BN_CLICKED as usize) << 16) | (ctl_id & 0xFFFF),
                                hwnd as isize,
                            );
                        }
                    }
                }
            }
            0
        }
        WM_SETTEXT => {
            let text = from_wide_ptr(l_param as *const u16, 4096);
            let mut updated = false;
            {
                let mut map = D2D_WIDGETS.lock();
                if let Some(entry) = map.get_mut(hwnd as usize) {
                    if let D2dWidgetMode::AccentButton { label, .. } = &mut entry.mode {
                        *label = text;
                        updated = true;
                    }
                }
            }
            if updated {
                InvalidateRect(hwnd, null(), 0);
            }
            DefWindowProcW(hwnd, u_msg, w_param, l_param)
        }
        WM_GETDLGCODE => {
            let is_btn = {
                let map = D2D_WIDGETS.lock();
                matches!(
                    map.get(hwnd as usize).map(|e| &e.mode),
                    Some(D2dWidgetMode::AccentButton { .. })
                )
            };
            if is_btn {
                return DLGC_BUTTON | DLGC_UNDEFPUSHBUTTON;
            }
            DefWindowProcW(hwnd, u_msg, w_param, l_param)
        }
        WM_SETFOCUS => {
            let repaint = {
                let mut map = D2D_WIDGETS.lock();
                if let Some(entry) = map.get_mut(hwnd as usize) {
                    if let D2dWidgetMode::AccentButton { focused, .. } = &mut entry.mode {
                        let changed = !*focused;
                        *focused = true;
                        changed
                    } else {
                        false
                    }
                } else {
                    false
                }
            };
            if repaint {
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_KILLFOCUS => {
            let (repaint, release_cap) = {
                let mut map = D2D_WIDGETS.lock();
                if let Some(entry) = map.get_mut(hwnd as usize) {
                    if let D2dWidgetMode::AccentButton {
                        focused, pressed, ..
                    } = &mut entry.mode
                    {
                        let changed = *focused || *pressed;
                        let was_pressed = *pressed;
                        *focused = false;
                        *pressed = false;
                        (changed, was_pressed)
                    } else {
                        (false, false)
                    }
                } else {
                    (false, false)
                }
            };
            if release_cap && GetCapture() == hwnd {
                ReleaseCapture();
            }
            if repaint {
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_KEYDOWN => {
            let vk = w_param as u16;
            if vk == VK_SPACE {
                let repaint = {
                    let mut map = D2D_WIDGETS.lock();
                    if let Some(entry) = map.get_mut(hwnd as usize) {
                        if let D2dWidgetMode::AccentButton {
                            pressed,
                            enabled: true,
                            ..
                        } = &mut entry.mode
                        {
                            let changed = !*pressed;
                            *pressed = true;
                            changed
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                };
                if repaint {
                    InvalidateRect(hwnd, null(), 0);
                }
                return 0;
            }
            if vk == VK_RETURN {
                let fire = {
                    let map = D2D_WIDGETS.lock();
                    matches!(
                        map.get(hwnd as usize).map(|e| &e.mode),
                        Some(D2dWidgetMode::AccentButton { enabled: true, .. })
                    )
                };
                if fire {
                    let parent = GetParent(hwnd);
                    let ctl_id = GetDlgCtrlID(hwnd) as usize;
                    if !parent.is_null() {
                        PostMessageW(
                            parent,
                            WM_COMMAND,
                            ((BN_CLICKED as usize) << 16) | (ctl_id & 0xFFFF),
                            hwnd as isize,
                        );
                    }
                    return 0;
                }
            }
            DefWindowProcW(hwnd, u_msg, w_param, l_param)
        }
        WM_KEYUP => {
            if w_param as u16 == VK_SPACE {
                let fire = {
                    let mut map = D2D_WIDGETS.lock();
                    if let Some(entry) = map.get_mut(hwnd as usize) {
                        if let D2dWidgetMode::AccentButton {
                            pressed, enabled, ..
                        } = &mut entry.mode
                        {
                            let p = *pressed;
                            *pressed = false;
                            p && *enabled
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                };
                InvalidateRect(hwnd, null(), 0);
                if fire {
                    let parent = GetParent(hwnd);
                    let ctl_id = GetDlgCtrlID(hwnd) as usize;
                    if !parent.is_null() {
                        PostMessageW(
                            parent,
                            WM_COMMAND,
                            ((BN_CLICKED as usize) << 16) | (ctl_id & 0xFFFF),
                            hwnd as isize,
                        );
                    }
                }
                return 0;
            }
            DefWindowProcW(hwnd, u_msg, w_param, l_param)
        }
        WM_ENABLE => {
            let is_enabled = w_param != 0;
            let (updated, clear_capture) = {
                let mut map = D2D_WIDGETS.lock();
                if let Some(entry) = map.get_mut(hwnd as usize) {
                    if let D2dWidgetMode::AccentButton {
                        enabled,
                        hovered,
                        pressed,
                        ..
                    } = &mut entry.mode
                    {
                        *enabled = is_enabled;
                        let was_pressed = *pressed;
                        if !is_enabled {
                            *hovered = false;
                            *pressed = false;
                        }
                        (true, !is_enabled && was_pressed)
                    } else {
                        (false, false)
                    }
                } else {
                    (false, false)
                }
            };
            if clear_capture && GetCapture() == hwnd {
                ReleaseCapture();
            }
            if updated {
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_NCDESTROY => {
            KillTimer(hwnd, 1);
            D2D_WIDGETS.lock().remove(hwnd as usize);
            DefWindowProcW(hwnd, u_msg, w_param, l_param)
        }
        _ => DefWindowProcW(hwnd, u_msg, w_param, l_param),
    }
}

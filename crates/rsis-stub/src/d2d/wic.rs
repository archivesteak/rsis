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

use crate::win32_util::raii::ComPtr;

// ============================================================================
// WIC Image Decoder (PNG / JPEG / BMP / GIF / TIFF -> 32bpp PBGRA + HBITMAP)
// ============================================================================

/// Decoded 32-bit premultiplied BGRA bitmap ready for Direct2D or GDI DIB upload.
#[derive(Clone)]
pub struct DecodedImage {
    pub width: u32,
    pub height: u32,
    pub pbgra: Vec<u8>,
}

const MAX_WIC_PIXELS: u64 = 4096 * 4096;

unsafe fn decode_wic_decoder_to_pbgra(
    factory: &ComPtr,
    decoder: &ComPtr,
) -> Option<DecodedImage> {
    // IWICBitmapDecoder::GetFrame [13]
    let get_frame: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT =
        std::mem::transmute(decoder.vtable_entry(13));
    let mut frame_ptr: *mut c_void = null_mut();
    if get_frame(decoder.as_ptr(), 0, &mut frame_ptr) < 0 || frame_ptr.is_null() {
        return None;
    }
    let frame = ComPtr(frame_ptr);

    // IWICImagingFactory::CreateFormatConverter [10]
    let create_conv: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
        std::mem::transmute(factory.vtable_entry(10));
    let mut conv_ptr: *mut c_void = null_mut();
    if create_conv(factory.as_ptr(), &mut conv_ptr) < 0 || conv_ptr.is_null() {
        return None;
    }
    let conv = ComPtr(conv_ptr);

    // IWICFormatConverter::Initialize [8]
    let init_conv: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const GUID,
        u32,
        *mut c_void,
        f64,
        u32,
    ) -> HRESULT = std::mem::transmute(conv.vtable_entry(8));
    if init_conv(
        conv.as_ptr(),
        frame.as_ptr(),
        &GUID_WIC_PIXEL_FORMAT_32BPP_PBGRA,
        0, // WICBitmapDitherTypeNone
        null_mut(),
        0.0,
        0, // WICBitmapPaletteTypeCustom
    ) < 0
    {
        return None;
    }

    // IWICBitmapSource::GetSize [3]
    let get_size: unsafe extern "system" fn(*mut c_void, *mut u32, *mut u32) -> HRESULT =
        std::mem::transmute(conv.vtable_entry(3));
    let mut width = 0u32;
    let mut height = 0u32;
    if get_size(conv.as_ptr(), &mut width, &mut height) < 0 || width == 0 || height == 0 {
        return None;
    }
    if (width as u64) * (height as u64) > MAX_WIC_PIXELS {
        return None;
    }

    let stride = width.checked_mul(4)?;
    let byte_len = (stride as usize).checked_mul(height as usize)?;
    let mut pbgra = vec![0u8; byte_len];

    // IWICBitmapSource::CopyPixels [7]
    let copy_pixels: unsafe extern "system" fn(
        *mut c_void,
        *const c_void,
        u32,
        u32,
        *mut u8,
    ) -> HRESULT = std::mem::transmute(conv.vtable_entry(7));
    if copy_pixels(
        conv.as_ptr(),
        null(),
        stride,
        byte_len as u32,
        pbgra.as_mut_ptr(),
    ) < 0
    {
        return None;
    }

    Some(DecodedImage {
        width,
        height,
        pbgra,
    })
}

fn create_wic_factory() -> Option<ComPtr> {
    let mut factory_ptr: *mut c_void = null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_WIC_IMAGING_FACTORY,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IWIC_IMAGING_FACTORY,
            &mut factory_ptr,
        )
    };
    if hr < 0 || factory_ptr.is_null() {
        return None;
    }
    Some(ComPtr(factory_ptr))
}

/// Decodes an in-memory PNG/JPEG/BMP/GIF/TIFF image via OS WIC into 32bpp premultiplied BGRA.
pub fn decode_image_bytes_to_pbgra(bytes: &[u8]) -> Option<DecodedImage> {
    if bytes.is_empty() || bytes.len() > u32::MAX as usize {
        return None;
    }
    let factory = create_wic_factory()?;
    unsafe {
        // IWICImagingFactory::CreateStream [14]
        let create_stream: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
            std::mem::transmute(factory.vtable_entry(14));
        let mut stream_ptr: *mut c_void = null_mut();
        if create_stream(factory.as_ptr(), &mut stream_ptr) < 0 || stream_ptr.is_null() {
            return None;
        }
        let stream = ComPtr(stream_ptr);

        // IWICStream::InitializeFromMemory [16]
        let init_mem: unsafe extern "system" fn(*mut c_void, *mut u8, u32) -> HRESULT =
            std::mem::transmute(stream.vtable_entry(16));
        if init_mem(stream.as_ptr(), bytes.as_ptr() as *mut u8, bytes.len() as u32) < 0 {
            return None;
        }

        // IWICImagingFactory::CreateDecoderFromStream [4]
        let create_dec: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *const GUID,
            u32,
            *mut *mut c_void,
        ) -> HRESULT = std::mem::transmute(factory.vtable_entry(4));
        let mut dec_ptr: *mut c_void = null_mut();
        if create_dec(
            factory.as_ptr(),
            stream.as_ptr(),
            null(),
            WIC_DECODE_METADATA_CACHE_ON_LOAD,
            &mut dec_ptr,
        ) < 0
            || dec_ptr.is_null()
        {
            return None;
        }
        let decoder = ComPtr(dec_ptr);
        decode_wic_decoder_to_pbgra(&factory, &decoder)
    }
}

/// Decodes a PNG/JPEG/BMP file from disk via OS WIC into 32bpp premultiplied BGRA.
pub fn decode_image_file_to_pbgra(path: &str) -> Option<DecodedImage> {
    if path.is_empty() {
        return None;
    }
    let factory = create_wic_factory()?;
    let path_w = to_wide(path);
    unsafe {
        // IWICImagingFactory::CreateDecoderFromFilename [3]
        let create_dec: unsafe extern "system" fn(
            *mut c_void,
            *const u16,
            *const GUID,
            u32,
            u32,
            *mut *mut c_void,
        ) -> HRESULT = std::mem::transmute(factory.vtable_entry(3));
        let mut dec_ptr: *mut c_void = null_mut();
        const GENERIC_READ_ACCESS: u32 = 0x8000_0000;
        if create_dec(
            factory.as_ptr(),
            path_w.as_ptr(),
            null(),
            GENERIC_READ_ACCESS,
            WIC_DECODE_METADATA_CACHE_ON_LOAD,
            &mut dec_ptr,
        ) < 0
            || dec_ptr.is_null()
        {
            return None;
        }
        let decoder = ComPtr(dec_ptr);
        decode_wic_decoder_to_pbgra(&factory, &decoder)
    }
}

/// Converts a [`DecodedImage`] to a GDI `HBITMAP` (scaled to `target_w x target_h` when > 0),
/// alpha-compositing transparent pixels cleanly over `bg_rgb`.
pub fn pbgra_to_hbitmap(
    img: &DecodedImage,
    target_w: i32,
    target_h: i32,
    bg_rgb: u32,
) -> HBITMAP {
    let dst_w = if target_w > 0 {
        target_w as u32
    } else {
        img.width
    };
    let dst_h = if target_h > 0 {
        target_h as u32
    } else {
        img.height
    };
    if dst_w == 0
        || dst_h == 0
        || img.width == 0
        || img.height == 0
        || dst_w > i32::MAX as u32
        || dst_h > i32::MAX as u32
    {
        return null_mut();
    }
    let Some(pixel_count) = (dst_w as u64).checked_mul(dst_h as u64) else {
        return null_mut();
    };
    if pixel_count > MAX_WIC_PIXELS {
        return null_mut();
    }
    let Some(byte_len) = (dst_w as usize)
        .checked_mul(dst_h as usize)
        .and_then(|n| n.checked_mul(4))
    else {
        return null_mut();
    };
    let Some(src_len) = (img.width as usize)
        .checked_mul(img.height as usize)
        .and_then(|n| n.checked_mul(4))
    else {
        return null_mut();
    };
    if img.pbgra.len() < src_len {
        return null_mut();
    }

    let mut bmi: BITMAPINFO = unsafe { zeroed() };
    bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
    bmi.bmiHeader.biWidth = dst_w as i32;
    bmi.bmiHeader.biHeight = -(dst_h as i32); // top-down DIB
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    let mut bits: *mut c_void = null_mut();
    let hbmp = unsafe {
        CreateDIBSection(
            null_mut(),
            &bmi,
            DIB_RGB_COLORS,
            &mut bits,
            null_mut(),
            0,
        )
    };
    if hbmp.is_null() || bits.is_null() {
        return null_mut();
    }

    let bg_r = (bg_rgb >> 16) & 0xFF;
    let bg_g = (bg_rgb >> 8) & 0xFF;
    let bg_b = bg_rgb & 0xFF;
    let dst_slice = unsafe { std::slice::from_raw_parts_mut(bits as *mut u8, byte_len) };

    for y in 0..dst_h {
        let sy = ((y as u64 * img.height as u64) / dst_h as u64).min(img.height as u64 - 1) as u32;
        for x in 0..dst_w {
            let sx =
                ((x as u64 * img.width as u64) / dst_w as u64).min(img.width as u64 - 1) as u32;
            let src_off = ((sy * img.width + sx) * 4) as usize;
            let dst_off = ((y * dst_w + x) * 4) as usize;
            let sb = img.pbgra[src_off] as u32;
            let sg = img.pbgra[src_off + 1] as u32;
            let sr = img.pbgra[src_off + 2] as u32;
            let sa = img.pbgra[src_off + 3] as u32;
            let inv_a = 255 - sa;
            dst_slice[dst_off] = (sb + (bg_b * inv_a) / 255).min(255) as u8;
            dst_slice[dst_off + 1] = (sg + (bg_g * inv_a) / 255).min(255) as u8;
            dst_slice[dst_off + 2] = (sr + (bg_r * inv_a) / 255).min(255) as u8;
            dst_slice[dst_off + 3] = 255;
        }
    }

    hbmp
}


//! Zero-cost `#[repr(transparent)]` Win32 RAII resource wrappers & safe UI helpers.
//!
//! Eliminates manual `CloseHandle` / `FindClose` / `RegCloseKey` / `DeleteObject` /
//! `DestroyIcon` / `ReleaseDC` / `IUnknown::Release` pairing across `win32_util`, `d2d`, `vm`,
//! `ui`, and `upgrade` with zero binary-size overhead.

#![allow(dead_code)]

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Graphics::Gdi::{
    DeleteObject, GetDC, InvalidateRect, ReleaseDC, HDC, HGDIOBJ,
};
use windows_sys::Win32::Storage::FileSystem::FindClose;
use windows_sys::Win32::System::Registry::{RegCloseKey, HKEY};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, GetDlgItem, SetWindowTextW, ShowWindow, HICON,
};

use crate::tchar::to_wide;

/// RAII Win32 kernel `HANDLE` closed via `CloseHandle` on drop.
#[repr(transparent)]
pub struct OwnedHandle(HANDLE);

// SAFETY: Win32 kernel handles are process-global handles transferable across threads.
unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    #[inline]
    pub fn from_raw(h: HANDLE) -> Option<Self> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(h))
        }
    }

    #[inline]
    pub const fn as_raw(&self) -> HANDLE {
        self.0
    }

    #[inline]
    pub fn into_raw(self) -> HANDLE {
        let h = self.0;
        std::mem::forget(self);
        h
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = INVALID_HANDLE_VALUE;
        }
    }
}

/// RAII `FindFirstFileW` search handle closed via `FindClose` on drop.
#[repr(transparent)]
pub struct OwnedFindHandle(HANDLE);

unsafe impl Send for OwnedFindHandle {}

impl OwnedFindHandle {
    #[inline]
    pub fn from_raw(h: HANDLE) -> Option<Self> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(h))
        }
    }

    #[inline]
    pub const fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedFindHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                FindClose(self.0);
            }
            self.0 = INVALID_HANDLE_VALUE;
        }
    }
}

/// RAII Win32 registry `HKEY` closed via `RegCloseKey` on drop.
#[repr(transparent)]
pub struct OwnedRegKey(HKEY);

unsafe impl Send for OwnedRegKey {}

impl OwnedRegKey {
    #[inline]
    pub fn from_raw(h: HKEY) -> Option<Self> {
        if h.is_null() {
            None
        } else {
            Some(Self(h))
        }
    }

    #[inline]
    pub const fn as_raw(&self) -> HKEY {
        self.0
    }

    #[inline]
    pub fn into_raw(self) -> HKEY {
        let h = self.0;
        std::mem::forget(self);
        h
    }
}

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
            self.0 = null_mut();
        }
    }
}

/// RAII GDI object (`HBITMAP`, `HBRUSH`, `HFONT`, `HPEN`, `HRGN`) freed via `DeleteObject`.
#[repr(transparent)]
pub struct OwnedGdiObj(HGDIOBJ);

unsafe impl Send for OwnedGdiObj {}

impl OwnedGdiObj {
    #[inline]
    pub fn from_raw(obj: HGDIOBJ) -> Option<Self> {
        if obj.is_null() {
            None
        } else {
            Some(Self(obj))
        }
    }

    #[inline]
    pub const fn as_raw(&self) -> HGDIOBJ {
        self.0
    }

    #[inline]
    pub fn into_raw(self) -> HGDIOBJ {
        let obj = self.0;
        std::mem::forget(self);
        obj
    }
}

impl Drop for OwnedGdiObj {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                DeleteObject(self.0);
            }
            self.0 = null_mut();
        }
    }
}

/// RAII Win32 `HICON` freed via `DestroyIcon`.
#[repr(transparent)]
pub struct OwnedIcon(HICON);

unsafe impl Send for OwnedIcon {}

impl OwnedIcon {
    #[inline]
    pub fn from_raw(h: HICON) -> Option<Self> {
        if h.is_null() {
            None
        } else {
            Some(Self(h))
        }
    }

    #[inline]
    pub const fn as_raw(&self) -> HICON {
        self.0
    }

    #[inline]
    pub fn into_raw(self) -> HICON {
        let h = self.0;
        std::mem::forget(self);
        h
    }
}

impl Drop for OwnedIcon {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                DestroyIcon(self.0);
            }
            self.0 = null_mut();
        }
    }
}

/// RAII window `HDC` acquired via `GetDC` and released via `ReleaseDC`.
pub struct OwnedWindowDc {
    hwnd: HWND,
    hdc: HDC,
}

impl OwnedWindowDc {
    #[inline]
    pub fn acquire(hwnd: HWND) -> Option<Self> {
        let hdc = unsafe { GetDC(hwnd) };
        if hdc.is_null() {
            None
        } else {
            Some(Self { hwnd, hdc })
        }
    }

    #[inline]
    pub const fn hdc(&self) -> HDC {
        self.hdc
    }
}

impl Drop for OwnedWindowDc {
    fn drop(&mut self) {
        if !self.hdc.is_null() {
            unsafe {
                ReleaseDC(self.hwnd, self.hdc);
            }
            self.hdc = null_mut();
        }
    }
}

/// Minimal zero-cost RAII COM pointer helper calling `IUnknown::Release` on drop.
///
/// Shared across `d2d::canvas`, `d2d::wic`, and `win32_util::proc::create_shortcut`.
#[repr(transparent)]
pub struct ComPtr(pub *mut c_void);

// SAFETY: Managed strictly under `Win32Mutex` or single-threaded STA COM contexts.
unsafe impl Send for ComPtr {}

impl ComPtr {
    #[inline]
    pub const fn new(ptr: *mut c_void) -> Self {
        Self(ptr)
    }

    #[inline]
    pub const fn as_ptr(&self) -> *mut c_void {
        self.0
    }

    #[inline]
    pub fn is_null(&self) -> bool {
        self.0.is_null()
    }

    /// Reads COM vtable slot `index` (`0 = QueryInterface`, `1 = AddRef`, `2 = Release`, ...).
    ///
    /// # Safety
    /// `self.0` must point to a valid COM object whose vtable has at least `index + 1` entries.
    #[inline]
    pub unsafe fn vtable_entry(&self, index: usize) -> *const c_void {
        let vtbl = *(self.0 as *const *const *const c_void);
        *vtbl.add(index)
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(self.vtable_entry(2));
                release(self.0);
            }
            self.0 = null_mut();
        }
    }
}

// ============================================================================
// Safe Ergonomic Win32 Window Helpers
// ============================================================================

/// Safely sets a window's UTF-16 caption/text when `hwnd` is non-null.
#[inline]
pub fn set_window_text(hwnd: HWND, text: &str) -> bool {
    if hwnd.is_null() {
        return false;
    }
    let w = to_wide(text);
    unsafe { SetWindowTextW(hwnd, w.as_ptr()) != 0 }
}

/// Returns child control `HWND` by dialog ID (or null if `hwnd_dlg` is null / ID not found).
#[inline]
pub fn get_dlg_item(hwnd_dlg: HWND, id: i32) -> HWND {
    if hwnd_dlg.is_null() {
        return null_mut();
    }
    unsafe { GetDlgItem(hwnd_dlg, id) }
}

/// Safely enables or disables a window when `hwnd` is non-null.
#[inline]
pub fn enable_window(hwnd: HWND, enabled: bool) {
    if !hwnd.is_null() {
        unsafe {
            EnableWindow(hwnd, i32::from(enabled));
        }
    }
}

/// Safely changes a window's `ShowWindow` state when `hwnd` is non-null.
#[inline]
pub fn show_window(hwnd: HWND, cmd: i32) {
    if !hwnd.is_null() {
        unsafe {
            ShowWindow(hwnd, cmd);
        }
    }
}

/// Safely invalidates a window's entire client area when `hwnd` is non-null.
#[inline]
pub fn invalidate_rect(hwnd: HWND, erase: bool) {
    if !hwnd.is_null() {
        unsafe {
            InvalidateRect(hwnd, null(), i32::from(erase));
        }
    }
}

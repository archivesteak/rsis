//! `RSISPAK` v1 container loader, Win32 CNG SHA-256 verifier, and streaming solid/non-solid
//! asset extractor.
//!
//! Matches `rsis_core::pak::overlay` and `rsis_core::compress::framing` 100%:
//! - O(1) PE section-table overlay probe with 512-byte aligned fallback scan
//! - Unconditional `header_sha256` verification and policy-controlled `body_sha256` verification
//!   via Win32 CNG (`bcrypt.dll`: `BCryptCreateHash`/`BCryptHashData`/`BCryptFinishHash`)
//! - Enforces `FLAG_FORCE_INTEGRITY`, `FLAG_NO_INTEGRITY`, `/NCRC`, and `IDD_VERIFY` progress UI
//! - Supports BOTH solid and non-solid containers in the same stub using `BoundedSource` as the
//!   sole `Read` type passed to `StreamDecoder` (single monomorphization of `mzstd` / `lzma-rust2`)
//! - Enforces 64-bit bounds, exact uncompressed length checks, and 256 MiB window/dict cap

use std::ffi::c_void;
use std::io::{self, Read, Seek, SeekFrom};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use rsis_core::compress::{ChunkHeader, CompressionMethod, StreamDecoder, CHUNK_HEADER_SIZE, MAX_CHUNK_LEN};
use rsis_core::identity::RsisAppIdentity;
use rsis_core::pak::{
    decode_asset_table, find_overlay, verify_overlay_body, AssetLocation, OverlayLocation,
    RsisPakHeader, Sha256Sink, ASSET_LOCATION_SIZE, FLAG_NO_INTEGRITY,
};
use rsis_core::vm::RsisManifest;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HMODULE, HWND, INVALID_HANDLE_VALUE, LPARAM, WPARAM,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileSizeEx, ReadFile, SetFilePointerEx, FILE_ATTRIBUTE_TEMPORARY, FILE_BEGIN,
    FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_READ, OPEN_EXISTING,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::System::Threading::Sleep;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateDialogParamW, DestroyWindow, KillTimer, SetDlgItemTextW, SetTimer, SetWindowTextW,
    ShowWindow, SW_SHOW, WM_INITDIALOG, WM_TIMER,
};

use crate::resource_ids::{
    IDC_STR, IDD_VERIFY, MSG_CANT_OPEN_SELF, MSG_ERROR_WRITING_TEMP, MSG_INVALID_INTEGRITY,
    MSG_UNPACKING_FMT, MSG_VERIFYING_FMT,
};
use crate::tchar::{push_u32_dec, to_wide};
use crate::win32_util::{
    create_unique_temp_file, get_system_proc, message_loop, my_write_file, Win32Mutex,
};

/// Standard 64 KiB I/O chunk size.
const IO_BUF_SIZE: usize = 65536;

/// Defense-in-depth cap on stub PE prefix length when reading for `WriteUninstaller` (64 MiB).
const MAX_STUB_PE_PREFIX_LEN: u64 = 64 * 1024 * 1024;

/// Maximum CNG hash object length accepted from `BCryptGetProperty("ObjectLength")`.
const MAX_CNG_HASH_OBJ_LEN: u32 = 64 * 1024;

/// Hard safety cap for in-memory solid stream cache (256 MiB).
const MAX_SOLID_MEMORY_CACHE_BYTES: u64 = 256 * 1024 * 1024;

// ============================================================================
// Win32 CNG SHA-256 (`BcryptSha256`) — < 1 KB code size overhead
// ============================================================================

type BCryptOpenAlgorithmProviderFn =
    unsafe extern "system" fn(*mut *mut c_void, *const u16, *const u16, u32) -> i32;
type BCryptCloseAlgorithmProviderFn = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type BCryptGetPropertyFn =
    unsafe extern "system" fn(*mut c_void, *const u16, *mut u8, u32, *mut u32, u32) -> i32;
type BCryptCreateHashFn = unsafe extern "system" fn(
    *mut c_void,
    *mut *mut c_void,
    *mut u8,
    u32,
    *mut u8,
    u32,
    u32,
) -> i32;
type BCryptHashDataFn = unsafe extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32;
type BCryptFinishHashFn = unsafe extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32;
type BCryptDestroyHashFn = unsafe extern "system" fn(*mut c_void) -> i32;

struct BcryptFns {
    open_alg: BCryptOpenAlgorithmProviderFn,
    close_alg: BCryptCloseAlgorithmProviderFn,
    get_prop: BCryptGetPropertyFn,
    create_hash: BCryptCreateHashFn,
    hash_data: BCryptHashDataFn,
    finish_hash: BCryptFinishHashFn,
    destroy_hash: BCryptDestroyHashFn,
}

fn resolve_bcrypt_fns() -> Option<BcryptFns> {
    let open_alg = get_system_proc("BCRYPT", "BCryptOpenAlgorithmProvider")?;
    let close_alg = get_system_proc("BCRYPT", "BCryptCloseAlgorithmProvider")?;
    let get_prop = get_system_proc("BCRYPT", "BCryptGetProperty")?;
    let create_hash = get_system_proc("BCRYPT", "BCryptCreateHash")?;
    let hash_data = get_system_proc("BCRYPT", "BCryptHashData")?;
    let finish_hash = get_system_proc("BCRYPT", "BCryptFinishHash")?;
    let destroy_hash = get_system_proc("BCRYPT", "BCryptDestroyHash")?;
    unsafe {
        Some(BcryptFns {
            open_alg: std::mem::transmute::<*const c_void, BCryptOpenAlgorithmProviderFn>(open_alg),
            close_alg: std::mem::transmute::<*const c_void, BCryptCloseAlgorithmProviderFn>(
                close_alg,
            ),
            get_prop: std::mem::transmute::<*const c_void, BCryptGetPropertyFn>(get_prop),
            create_hash: std::mem::transmute::<*const c_void, BCryptCreateHashFn>(create_hash),
            hash_data: std::mem::transmute::<*const c_void, BCryptHashDataFn>(hash_data),
            finish_hash: std::mem::transmute::<*const c_void, BCryptFinishHashFn>(finish_hash),
            destroy_hash: std::mem::transmute::<*const c_void, BCryptDestroyHashFn>(destroy_hash),
        })
    }
}

static BCRYPT_SHA256_ALG: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static BCRYPT_SHA256_OBJ_LEN: AtomicU32 = AtomicU32::new(0);

// UTF-16LE literals without runtime allocation.
const SHA256_ALG_W: [u16; 7] = [
    b'S' as u16,
    b'H' as u16,
    b'A' as u16,
    b'2' as u16,
    b'5' as u16,
    b'6' as u16,
    0,
];
const OBJECT_LENGTH_W: [u16; 13] = [
    b'O' as u16,
    b'b' as u16,
    b'j' as u16,
    b'e' as u16,
    b'c' as u16,
    b't' as u16,
    b'L' as u16,
    b'e' as u16,
    b'n' as u16,
    b'g' as u16,
    b't' as u16,
    b'h' as u16,
    0,
];

fn get_or_init_sha256_provider() -> Option<(BcryptFns, *mut c_void, u32)> {
    let fns = resolve_bcrypt_fns()?;
    let alg = BCRYPT_SHA256_ALG.load(Ordering::Acquire);
    let obj_len = BCRYPT_SHA256_OBJ_LEN.load(Ordering::Acquire);
    if !alg.is_null() && obj_len != 0 {
        return Some((fns, alg, obj_len));
    }

    let mut new_alg: *mut c_void = null_mut();
    let status = unsafe { (fns.open_alg)(&mut new_alg, SHA256_ALG_W.as_ptr(), null(), 0) };
    if status != 0 || new_alg.is_null() {
        return None;
    }

    let mut prop_len: u32 = 0;
    let mut cb_res: u32 = 0;
    let st2 = unsafe {
        (fns.get_prop)(
            new_alg,
            OBJECT_LENGTH_W.as_ptr(),
            &mut prop_len as *mut u32 as *mut u8,
            4,
            &mut cb_res,
            0,
        )
    };
    if st2 != 0 || cb_res != 4 || prop_len == 0 || prop_len > MAX_CNG_HASH_OBJ_LEN {
        unsafe {
            (fns.close_alg)(new_alg, 0);
        }
        return None;
    }

    BCRYPT_SHA256_OBJ_LEN.store(prop_len, Ordering::Release);
    match BCRYPT_SHA256_ALG.compare_exchange(
        null_mut(),
        new_alg,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => Some((fns, new_alg, prop_len)),
        Err(existing) => {
            unsafe {
                (fns.close_alg)(new_alg, 0);
            }
            let len = BCRYPT_SHA256_OBJ_LEN.load(Ordering::Acquire);
            if !existing.is_null() && len != 0 {
                Some((fns, existing, len))
            } else {
                None
            }
        }
    }
}

/// Streaming SHA-256 hasher backed by Win32 CNG (`bcrypt.dll`).
///
/// Fails closed: if any CNG call fails, `failed` is set and [`Self::finalize_checked`] returns
/// `Err(())` so callers never accept an unverified digest.
pub struct BcryptSha256 {
    h_hash: *mut c_void,
    destroy_fn: Option<BCryptDestroyHashFn>,
    hash_data_fn: Option<BCryptHashDataFn>,
    finish_hash_fn: Option<BCryptFinishHashFn>,
    _hash_obj: Vec<u8>,
    failed: bool,
}

impl BcryptSha256 {
    /// Attempt to initialize a fresh CNG SHA-256 hash handle.
    pub fn try_new() -> Option<Self> {
        let (fns, alg, obj_len) = get_or_init_sha256_provider()?;
        let mut hash_obj = vec![0u8; obj_len as usize];
        let mut h_hash: *mut c_void = null_mut();
        let status = unsafe {
            (fns.create_hash)(
                alg,
                &mut h_hash,
                hash_obj.as_mut_ptr(),
                obj_len,
                null_mut(),
                0,
                0,
            )
        };
        if status != 0 || h_hash.is_null() {
            return None;
        }
        Some(Self {
            h_hash,
            destroy_fn: Some(fns.destroy_hash),
            hash_data_fn: Some(fns.hash_data),
            finish_hash_fn: Some(fns.finish_hash),
            _hash_obj: hash_obj,
            failed: false,
        })
    }

    /// Create a CNG SHA-256 hasher, marking `failed = true` if CNG initialization failed.
    pub fn new() -> Self {
        Self::try_new().unwrap_or(Self {
            h_hash: null_mut(),
            destroy_fn: None,
            hash_data_fn: None,
            finish_hash_fn: None,
            _hash_obj: Vec::new(),
            failed: true,
        })
    }

    /// Finalize the digest, returning `Err(())` if any CNG step failed.
    pub fn finalize_checked(mut self) -> Result<[u8; 32], ()> {
        if self.failed || self.h_hash.is_null() {
            return Err(());
        }
        let Some(finish_fn) = self.finish_hash_fn else {
            return Err(());
        };
        let mut out = [0u8; 32];
        let status = unsafe { finish_fn(self.h_hash, out.as_mut_ptr(), 32, 0) };
        if status != 0 {
            self.failed = true;
            return Err(());
        }
        Ok(out)
    }
}

impl Sha256Sink for BcryptSha256 {
    fn update(&mut self, data: &[u8]) {
        if self.failed || data.is_empty() {
            return;
        }
        let Some(hash_fn) = self.hash_data_fn else {
            self.failed = true;
            return;
        };
        for chunk in data.chunks(0x7FFF_FFFF) {
            let status =
                unsafe { hash_fn(self.h_hash, chunk.as_ptr() as *mut u8, chunk.len() as u32, 0) };
            if status != 0 {
                self.failed = true;
                return;
            }
        }
    }

    fn finalize(self) -> [u8; 32] {
        self.finalize_checked().unwrap_or([0xFFu8; 32])
    }
}

impl Drop for BcryptSha256 {
    fn drop(&mut self) {
        if !self.h_hash.is_null() {
            if let Some(destroy_fn) = self.destroy_fn {
                unsafe {
                    destroy_fn(self.h_hash);
                }
            }
            self.h_hash = null_mut();
        }
    }
}

/// Wrapper around [`BcryptSha256`] that propagates any CNG error to an [`AtomicBool`] so
/// `find_overlay` and `verify_overlay_body` always fail closed.
struct TrackedBcryptSha256<'a> {
    inner: BcryptSha256,
    cng_failed: &'a AtomicBool,
}

impl<'a> TrackedBcryptSha256<'a> {
    fn new(cng_failed: &'a AtomicBool) -> Self {
        let inner = BcryptSha256::new();
        if inner.failed {
            cng_failed.store(true, Ordering::Release);
        }
        Self { inner, cng_failed }
    }
}

impl Sha256Sink for TrackedBcryptSha256<'_> {
    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
        if self.inner.failed {
            self.cng_failed.store(true, Ordering::Release);
        }
    }

    fn finalize(self) -> [u8; 32] {
        match self.inner.finalize_checked() {
            Ok(d) => d,
            Err(()) => {
                self.cng_failed.store(true, Ordering::Release);
                [0xFFu8; 32]
            }
        }
    }
}

// ============================================================================
// PE Checksum, Authenticode Stripping, Icon Patching, and PE End Hint
// ============================================================================

/// Streaming Windows PE CheckSum accumulator (`CheckSumMappedFile` / `MapFileAndCheckSum`).
///
/// Feed the PE header buffer with its 4-byte `OptionalHeader.CheckSum` already zeroed, followed by
/// the rest of the file bytes, then call [`Self::finalize`].
pub struct PeChecksum {
    sum: u32,
    len: u32,
    odd: Option<u8>,
}

impl PeChecksum {
    pub const fn new() -> Self {
        Self {
            sum: 0,
            len: 0,
            odd: None,
        }
    }

    #[inline]
    fn add_word(&mut self, w: u16) {
        self.sum += w as u32;
        self.sum = (self.sum & 0xFFFF) + (self.sum >> 16);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u32);
        if let Some(prev) = self.odd.take() {
            if let Some((&first, rest)) = data.split_first() {
                self.add_word(u16::from_le_bytes([prev, first]));
                data = rest;
            } else {
                self.odd = Some(prev);
                return;
            }
        }
        let (pairs, rem) = data.as_chunks::<2>();
        for &[lo, hi] in pairs {
            self.add_word(u16::from_le_bytes([lo, hi]));
        }
        if let Some(&last) = rem.first() {
            self.odd = Some(last);
        }
    }

    pub fn finalize(mut self) -> u32 {
        if let Some(last) = self.odd.take() {
            self.add_word(u16::from_le_bytes([last, 0]));
        }
        let folded = (self.sum & 0xFFFF) + (self.sum >> 16);
        folded.wrapping_add(self.len)
    }
}

/// Safely parses a PE32 (`0x010B`) or PE32+ (`0x020B`) stub prefix with full bounds checks,
/// zeroes the 8-byte `DataDirectory[4]` (Authenticode Certificate Table) and the 4-byte
/// `OptionalHeader.CheckSum`, and returns `Some(checksum_offset)` if the PE header is valid.
pub fn strip_pe_authenticode_header(filebuf: &mut [u8]) -> Option<usize> {
    if filebuf.len() < 64 || &filebuf[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([filebuf[60], filebuf[61], filebuf[62], filebuf[63]]) as usize;
    let opt_off = e_lfanew.checked_add(24)?;
    if opt_off > filebuf.len() || &filebuf[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }
    let size_of_opt = u16::from_le_bytes([filebuf[e_lfanew + 20], filebuf[e_lfanew + 21]]) as usize;
    let opt_end = opt_off.checked_add(size_of_opt)?;
    if opt_end > filebuf.len() || size_of_opt < 68 {
        return None;
    }

    let magic = u16::from_le_bytes([filebuf[opt_off], filebuf[opt_off + 1]]);
    let (num_rva_rel, dd_base_rel) = match magic {
        0x010B => (92usize, 96usize),   // PE32
        0x020B => (108usize, 112usize), // PE32+
        _ => return None,
    };

    // Zero 4-byte OptionalHeader.CheckSum (`opt_off + 64..opt_off + 68`).
    let csum_off = opt_off + 64;
    filebuf[csum_off..csum_off + 4].fill(0);

    // Zero 8-byte DataDirectory[4] (IMAGE_DIRECTORY_ENTRY_SECURITY) if present.
    if size_of_opt >= num_rva_rel + 4 {
        let num_rva_off = opt_off + num_rva_rel;
        let num_rva = u32::from_le_bytes([
            filebuf[num_rva_off],
            filebuf[num_rva_off + 1],
            filebuf[num_rva_off + 2],
            filebuf[num_rva_off + 3],
        ]);
        if num_rva > 4 && size_of_opt >= dd_base_rel + 5 * 8 {
            let dd4_off = opt_off + dd_base_rel + 4 * 8;
            filebuf[dd4_off..dd4_off + 8].fill(0);
        }
    }

    Some(csum_off)
}

/// Applies uninstaller icon patch stream (`[dwSize: u32, dwOffset: u32, bytes...]* [0u32]`)
/// onto `filebuf`, using checked arithmetic to prevent integer overflow.
pub fn apply_uninstaller_icon_patches(filebuf: &mut [u8], unicon_data: &[u8]) {
    let mut pos = 0usize;
    while pos + 4 <= unicon_data.len() {
        let size = u32::from_le_bytes([
            unicon_data[pos],
            unicon_data[pos + 1],
            unicon_data[pos + 2],
            unicon_data[pos + 3],
        ]) as usize;
        if size == 0 {
            break;
        }
        let Some(hdr_end) = pos.checked_add(8) else {
            break;
        };
        let Some(src_end) = hdr_end.checked_add(size) else {
            break;
        };
        if src_end > unicon_data.len() {
            break;
        }
        let offset = u32::from_le_bytes([
            unicon_data[pos + 4],
            unicon_data[pos + 5],
            unicon_data[pos + 6],
            unicon_data[pos + 7],
        ]) as usize;
        if let Some(dst_end) = offset.checked_add(size) {
            if dst_end <= filebuf.len() {
                filebuf[offset..dst_end].copy_from_slice(&unicon_data[hdr_end..src_end]);
            }
        }
        pos = src_end;
    }
}

/// Parses the PE section table of `source` to compute the O(1) overlay start hint (the highest
/// `PointerToRawData + SizeOfRawData` across all sections). Returns `None` on non-PE or malformed
/// headers so `find_overlay` falls back cleanly to 512-byte scanning.
pub fn pe_end_hint_from_source(source: &ImageSource, file_len: u64) -> Option<u64> {
    if file_len < 64 {
        return None;
    }
    let mut dos = [0u8; 64];
    source.read_exact_at(0, &mut dos).ok()?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    let pe_hdr_end = e_lfanew.checked_add(24)?;
    if pe_hdr_end > file_len {
        return None;
    }
    let mut pe_hdr = [0u8; 24];
    source.read_exact_at(e_lfanew, &mut pe_hdr).ok()?;
    if &pe_hdr[0..4] != b"PE\0\0" {
        return None;
    }
    let num_sections = u16::from_le_bytes([pe_hdr[6], pe_hdr[7]]) as usize;
    let size_of_opt = u16::from_le_bytes([pe_hdr[20], pe_hdr[21]]) as u64;
    if num_sections == 0 || num_sections > 96 {
        return None;
    }
    let sec_table_off = pe_hdr_end.checked_add(size_of_opt)?;
    let sec_table_len = (num_sections as u64).checked_mul(40)?;
    let sec_table_end = sec_table_off.checked_add(sec_table_len)?;
    if sec_table_end > file_len {
        return None;
    }

    let sec_bytes = source.read_vec_at(sec_table_off, sec_table_len as usize).ok()?;
    let mut max_end = sec_table_end;
    for chunk in sec_bytes.as_chunks::<40>().0 {
        let size_of_raw = u32::from_le_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]) as u64;
        let ptr_to_raw = u32::from_le_bytes([chunk[20], chunk[21], chunk[22], chunk[23]]) as u64;
        if size_of_raw > 0 {
            if let Some(end) = ptr_to_raw.checked_add(size_of_raw) {
                if end > max_end && end <= file_len {
                    max_end = end;
                }
            }
        }
    }
    Some(max_end)
}

// ============================================================================
// Errors & `IDD_VERIFY` Progress Dialog
// ============================================================================

/// Errors produced when loading or verifying an `RSISPAK` v1 container.
#[cfg_attr(test, derive(Debug))]
pub enum ContainerStubError {
    CannotOpenSelf,
    InvalidIntegrity,
    ErrorWritingTemp,
    Format,
    Io,
}

#[cfg(test)]
impl std::fmt::Display for ContainerStubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::CannotOpenSelf => "failed to open installer executable",
            Self::InvalidIntegrity => "installer integrity check failed",
            Self::ErrorWritingTemp => "error writing temporary file",
            Self::Format => "container format error",
            Self::Io => "I/O error",
        })
    }
}

impl From<io::Error> for ContainerStubError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

impl ContainerStubError {
    /// Maps a startup container error to the clean RSIS user-facing message.
    pub fn user_message(&self) -> &'static str {
        match self {
            Self::CannotOpenSelf => MSG_CANT_OPEN_SELF,
            Self::ErrorWritingTemp => MSG_ERROR_WRITING_TEMP,
            _ => MSG_INVALID_INTEGRITY,
        }
    }
}

// Progress state for the modeless `IDD_VERIFY` dialog.
static VER_PERCENT: AtomicU32 = AtomicU32::new(0);
static VER_UNPACKING: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn ver_proc(
    hwnd_dlg: HWND,
    mut u_msg: u32,
    _w_param: WPARAM,
    _l_param: LPARAM,
) -> isize {
    if u_msg == WM_INITDIALOG {
        SetTimer(hwnd_dlg, 1, 250, None);
        u_msg = WM_TIMER;
    }
    if u_msg == WM_TIMER {
        let pct = VER_PERCENT.load(Ordering::Relaxed).min(100);
        let prefix = if VER_UNPACKING.load(Ordering::Relaxed) {
            MSG_UNPACKING_FMT
        } else {
            MSG_VERIFYING_FMT
        };
        let mut text = String::with_capacity(prefix.len() + 4);
        text.push_str(prefix);
        push_u32_dec(&mut text, pct);
        text.push('%');
        let wide = to_wide(&text);
        SetWindowTextW(hwnd_dlg, wide.as_ptr());
        SetDlgItemTextW(hwnd_dlg, IDC_STR, wide.as_ptr());
    }
    0
}

/// Manages the optional `IDD_VERIFY` progress dialog during integrity check and solid unpacking.
pub struct VerifyDialog {
    hwnd: HWND,
    hinstance: HMODULE,
    show_after_tick: u32,
    enabled: bool,
}

impl VerifyDialog {
    pub fn new(hinstance: HMODULE, delay_ms: u32, enabled: bool, unpacking: bool) -> Self {
        VER_PERCENT.store(0, Ordering::Relaxed);
        VER_UNPACKING.store(unpacking, Ordering::Relaxed);
        let now = unsafe { GetTickCount() };
        Self {
            hwnd: null_mut(),
            hinstance,
            show_after_tick: now.wrapping_add(delay_ms),
            enabled,
        }
    }

    pub fn update(&mut self, pos: u64, total: u64) {
        if !self.enabled || total == 0 {
            return;
        }
        let pct = ((pos.min(total) as u128 * 100) / total as u128) as u32;
        VER_PERCENT.store(pct, Ordering::Relaxed);

        if !self.hwnd.is_null() {
            message_loop(0);
        } else {
            let now = unsafe { GetTickCount() };
            if now.wrapping_sub(self.show_after_tick) < 0x8000_0000 && !self.hinstance.is_null() {
                unsafe {
                    self.hwnd = CreateDialogParamW(
                        self.hinstance,
                        IDD_VERIFY as usize as *const u16,
                        null_mut(),
                        Some(ver_proc),
                        0,
                    );
                    if !self.hwnd.is_null() {
                        ShowWindow(self.hwnd, SW_SHOW);
                    }
                }
            }
        }
    }

    pub fn close(&mut self) {
        if !self.hwnd.is_null() {
            unsafe {
                KillTimer(self.hwnd, 1);
                DestroyWindow(self.hwnd);
            }
            self.hwnd = null_mut();
        }
    }
}

impl Drop for VerifyDialog {
    fn drop(&mut self) {
        self.close();
    }
}

/// Context passed into asset extractions so solid seeking can display `IDD_VERIFY` ("unpacking data")
/// when `!silent && !hwnd_parent_visible`.
#[derive(Clone, Copy)]
pub struct SolidVerifyCtx {
    pub hinstance: HMODULE,
    pub show_verify_dlg: bool,
}

impl Default for SolidVerifyCtx {
    fn default() -> Self {
        Self {
            hinstance: null_mut(),
            show_verify_dlg: false,
        }
    }
}

// ============================================================================
// Random-Access `ImageSource`, `ImageCursor`, `BoundedSource`, & `SolidCache`
// ============================================================================

/// Minimal RAII Win32 file handle wrapper tracking `cur_pos` to elide redundant sequential seeks.
struct Win32File {
    handle: HANDLE,
    cur_pos: u64,
}

// SAFETY: Win32 file handles are process-wide kernel handles safe to transfer across threads.
unsafe impl Send for Win32File {}

impl Win32File {
    fn from_raw(handle: HANDLE) -> Self {
        Self { handle, cur_pos: 0 }
    }

    fn len(&self) -> io::Result<u64> {
        let mut size: i64 = 0;
        if unsafe { GetFileSizeEx(self.handle, &mut size) } == 0 || size < 0 {
            return Err(io::Error::from(io::ErrorKind::Other));
        }
        Ok(size as u64)
    }

    fn seek_to_abs(&mut self, offset: u64) -> io::Result<()> {
        if self.cur_pos == offset {
            return Ok(());
        }
        let dist = i64::try_from(offset).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        if unsafe { SetFilePointerEx(self.handle, dist, null_mut(), FILE_BEGIN) } == 0 {
            self.cur_pos = u64::MAX;
            return Err(io::Error::from(io::ErrorKind::Other));
        }
        self.cur_pos = offset;
        Ok(())
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.seek_to_abs(offset)?;
        let to_read = buf.len().min(u32::MAX as usize) as u32;
        let mut read = 0u32;
        if unsafe { ReadFile(self.handle, buf.as_mut_ptr(), to_read, &mut read, null_mut()) } == 0 {
            self.cur_pos = u64::MAX;
            return Err(io::Error::from(io::ErrorKind::Other));
        }
        self.cur_pos = self.cur_pos.wrapping_add(read as u64);
        Ok(read as usize)
    }

    fn append_at(&mut self, offset: u64, mut data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.seek_to_abs(offset)?;
        while !data.is_empty() {
            let chunk = data.len().min(IO_BUF_SIZE);
            if !my_write_file(self.handle, &data[..chunk]) {
                self.cur_pos = u64::MAX;
                return Err(io::Error::from(io::ErrorKind::Other));
            }
            self.cur_pos = self.cur_pos.wrapping_add(chunk as u64);
            data = &data[chunk..];
        }
        Ok(())
    }
}

impl Drop for Win32File {
    fn drop(&mut self) {
        if self.handle != INVALID_HANDLE_VALUE && !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = INVALID_HANDLE_VALUE;
        }
    }
}

enum ImageBacking {
    File(Win32Mutex<Win32File>),
    #[cfg(test)]
    Memory(Vec<u8>),
}

/// Cloneable random-access backing source for an installer executable (shared Win32 `HANDLE`
/// or in-memory buffer for tests).
#[derive(Clone)]
pub struct ImageSource(Arc<ImageBacking>);

impl ImageSource {
    pub(crate) fn from_handle(handle: HANDLE) -> Self {
        Self(Arc::new(ImageBacking::File(Win32Mutex::new(
            Win32File::from_raw(handle),
        ))))
    }

    /// Invokes `f` with the raw Win32 `HANDLE` (invalidating the tracked seek cursor so callers
    /// like `WinVerifyTrust` may safely seek/read the shared handle).
    pub(crate) fn with_raw_handle<R>(&self, f: impl FnOnce(HANDLE) -> R) -> Option<R> {
        match &*self.0 {
            ImageBacking::File(file) => {
                let mut guard = file.lock();
                guard.cur_pos = u64::MAX;
                let h = guard.handle;
                let _ = unsafe { SetFilePointerEx(h, 0, null_mut(), FILE_BEGIN) };
                Some(f(h))
            }
            #[cfg(test)]
            ImageBacking::Memory(_) => None,
        }
    }

    #[cfg(test)]
    pub fn from_memory(bytes: Vec<u8>) -> Self {
        Self(Arc::new(ImageBacking::Memory(bytes)))
    }

    #[cfg(test)]
    fn is_memory(&self) -> bool {
        matches!(&*self.0, ImageBacking::Memory(_))
    }

    pub fn len(&self) -> io::Result<u64> {
        match &*self.0 {
            ImageBacking::File(f) => f.lock().len(),
            #[cfg(test)]
            ImageBacking::Memory(v) => Ok(v.len() as u64),
        }
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        match &*self.0 {
            ImageBacking::File(f) => f.lock().read_at(offset, buf),
            #[cfg(test)]
            ImageBacking::Memory(v) => {
                let Ok(off) = usize::try_from(offset) else {
                    return Ok(0);
                };
                if off >= v.len() {
                    return Ok(0);
                }
                let n = (v.len() - off).min(buf.len());
                buf[..n].copy_from_slice(&v[off..off + n]);
                Ok(n)
            }
        }
    }

    pub fn read_exact_at(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.read_at(offset, buf)?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            offset = offset
                .checked_add(n as u64)
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    pub fn read_vec_at(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        self.read_exact_at(offset, &mut buf)?;
        Ok(buf)
    }
}

/// `Read + Seek` adapter over [`ImageSource`] for `rsis_core::pak::find_overlay` and
/// `rsis_core::pak::verify_overlay_body`.
struct ImageCursor {
    source: ImageSource,
    pos: u64,
    len: u64,
}

impl ImageCursor {
    fn new(source: ImageSource, len: u64) -> Self {
        Self {
            source,
            pos: 0,
            len,
        }
    }
}

impl Read for ImageCursor {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let max_len = (self.len - self.pos).min(buf.len() as u64) as usize;
        let n = self.source.read_at(self.pos, &mut buf[..max_len])?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for ImageCursor {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next = match style {
            SeekFrom::Start(off) => Some(off),
            SeekFrom::End(delta) => self.len.checked_add_signed(delta),
            SeekFrom::Current(delta) => self.pos.checked_add_signed(delta),
        };
        let Some(pos) = next else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        self.pos = pos;
        Ok(pos)
    }
}

/// Bounded `Read` wrapper over `[start..end)` of a shared [`ImageSource`].
///
/// This is the **sole** concrete `Read` type passed to `rsis_core::compress::StreamDecoder` across
/// the entire `stub` crate so `mzstd` and `lzma-rust2` are each monomorphized exactly once.
pub struct BoundedSource {
    source: ImageSource,
    pos: u64,
    end: u64,
    buf: Vec<u8>,
    buf_pos: usize,
    buf_len: usize,
    read_counter: Option<Arc<AtomicU64>>,
}

impl BoundedSource {
    fn new(
        source: ImageSource,
        start: u64,
        end: u64,
        read_counter: Option<Arc<AtomicU64>>,
    ) -> Self {
        Self {
            source,
            pos: start,
            end,
            buf: Vec::new(),
            buf_pos: 0,
            buf_len: 0,
            read_counter,
        }
    }
}

impl Read for BoundedSource {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }

        if self.buf_pos < self.buf_len {
            let avail = self.buf_len - self.buf_pos;
            let to_copy = avail.min(out.len());
            out[..to_copy].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + to_copy]);
            self.buf_pos += to_copy;
            if let Some(ref counter) = self.read_counter {
                counter.fetch_add(to_copy as u64, Ordering::Relaxed);
            }
            return Ok(to_copy);
        }

        if self.pos >= self.end {
            return Ok(0);
        }
        let rem = self.end - self.pos;

        // Direct pass-through for >= 4 KiB decoder buffers (no extra heap alloc or double copy).
        if out.len() >= 4096 {
            let max_len = rem.min(out.len() as u64) as usize;
            let n = self.source.read_at(self.pos, &mut out[..max_len])?;
            self.pos += n as u64;
            if let Some(ref counter) = self.read_counter {
                counter.fetch_add(n as u64, Ordering::Relaxed);
            }
            return Ok(n);
        }

        // Small-read path (e.g. LZMA range decoder): lazily allocate up to 64 KiB read-ahead.
        if self.buf.is_empty() {
            let cap = rem.min(IO_BUF_SIZE as u64) as usize;
            self.buf = vec![0u8; cap];
        }
        let max_len = rem.min(self.buf.len() as u64) as usize;
        let n = self.source.read_at(self.pos, &mut self.buf[..max_len])?;
        if n == 0 {
            return Ok(0);
        }
        self.pos += n as u64;
        self.buf_pos = 0;
        self.buf_len = n;

        let to_copy = n.min(out.len());
        out[..to_copy].copy_from_slice(&self.buf[..to_copy]);
        self.buf_pos = to_copy;
        if let Some(ref counter) = self.read_counter {
            counter.fetch_add(to_copy as u64, Ordering::Relaxed);
        }
        Ok(to_copy)
    }
}

/// Backing cache for incrementally decompressed post-manifest solid stream bytes.
enum SolidCache {
    File(Win32File),
    Memory(Vec<u8>),
}

impl SolidCache {
    fn new_temp_file(temp_dir: &str) -> Result<Self, ContainerStubError> {
        let (_path, h) = create_unique_temp_file(
            temp_dir,
            GENERIC_READ | GENERIC_WRITE,
            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
        )
        .ok_or(ContainerStubError::ErrorWritingTemp)?;
        Ok(Self::File(Win32File::from_raw(h)))
    }

    fn append_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        match self {
            Self::File(f) => f.append_at(offset, data),
            Self::Memory(v) => {
                let expected = usize::try_from(offset)
                    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
                let next_len = expected
                    .checked_add(data.len())
                    .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
                if (next_len as u64) > MAX_SOLID_MEMORY_CACHE_BYTES {
                    return Err(io::Error::from(io::ErrorKind::InvalidInput));
                }
                if expected == v.len() {
                    v.extend_from_slice(data);
                    Ok(())
                } else {
                    Err(io::Error::from(io::ErrorKind::InvalidInput))
                }
            }
        }
    }

    fn read_exact_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::File(f) => {
                while !buf.is_empty() {
                    let n = f.read_at(offset, buf)?;
                    if n == 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                    }
                    offset = offset
                        .checked_add(n as u64)
                        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
                    buf = &mut buf[n..];
                }
                Ok(())
            }
            Self::Memory(v) => {
                let start = usize::try_from(offset)
                    .map_err(|_| io::Error::from(io::ErrorKind::UnexpectedEof))?;
                let end = start
                    .checked_add(buf.len())
                    .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
                if end > v.len() {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                buf.copy_from_slice(&v[start..end]);
                Ok(())
            }
        }
    }
}

// ============================================================================
// Unified Extraction Sink & `ContainerReader`
// ============================================================================

enum ExtractSink<'a> {
    Vec {
        buf: Vec<u8>,
        max_len: usize,
    },
    #[cfg(test)]
    Slice {
        buf: &'a mut [u8],
        written: usize,
    },
    Handle {
        handle: HANDLE,
        checksum: Option<&'a mut PeChecksum>,
    },
}

impl ExtractSink<'_> {
    fn write_chunk(&mut self, data: &[u8]) -> Result<(), i32> {
        match self {
            Self::Vec { buf, max_len } => {
                if buf.len().checked_add(data.len()).is_none_or(|n| n > *max_len) {
                    return Err(-4);
                }
                buf.extend_from_slice(data);
                Ok(())
            }
            #[cfg(test)]
            Self::Slice { buf, written } => {
                let avail = buf.len().saturating_sub(*written);
                let n = avail.min(data.len());
                buf[*written..*written + n].copy_from_slice(&data[..n]);
                *written += n;
                Ok(())
            }
            Self::Handle { handle, checksum } => {
                if let Some(cs) = checksum {
                    cs.update(data);
                }
                for part in data.chunks(IO_BUF_SIZE) {
                    if !my_write_file(*handle, part) {
                        return Err(-2);
                    }
                }
                Ok(())
            }
        }
    }
}

enum ContainerMode {
    NonSolid {
        datablock_start: u64,
        datablock_end: u64,
        codec: CompressionMethod,
        progress_bytes: Arc<AtomicU64>,
    },
    Solid {
        decoder: StreamDecoder<BoundedSource>,
        cache: SolidCache,
        /// Logical byte offset of the first post-manifest byte (`8 + manifest_uncompressed_len`).
        cache_base: u64,
        /// Current uncompressed stream frontier (`>= cache_base`).
        frontier: u64,
    },
}

/// Active `RSISPAK` v1 container reader supporting both solid and non-solid assets, plus
/// reading the stub PE prefix (`0..overlay_offset`) for compact `WriteUninstaller`.
pub struct ContainerReader {
    /// 512-byte aligned offset of `RsisPakHeader` within the executable image.
    pub overlay_offset: u64,
    /// Validated `RsisPakHeader`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub header: RsisPakHeader,
    /// Decoded asset table (`header.asset_count` entries).
    assets: Vec<AssetLocation>,
    /// Shared self-exe handle (kept alive in both non-solid and solid modes).
    source: ImageSource,
    /// Active extraction mode (solid vs non-solid).
    mode: ContainerMode,
    /// Reusable 64 KiB heap scratch buffer.
    io_buf: Vec<u8>,
}

impl ContainerReader {
    /// Number of assets in the container's asset table.
    #[cfg(test)]
    #[inline]
    pub fn asset_count(&self) -> usize {
        self.assets.len()
    }

    /// Returns `true` if this container uses solid compression (`FLAG_SOLID`).
    #[cfg(test)]
    #[inline]
    pub const fn is_solid(&self) -> bool {
        self.header.is_solid()
    }

    /// Returns the container's compression method.
    #[cfg(test)]
    #[inline]
    pub const fn codec(&self) -> CompressionMethod {
        self.header.codec
    }

    /// Reads the stub PE prefix (`0..overlay_offset`) directly from the shared self-file handle.
    pub fn read_stub_pe_prefix(&self) -> io::Result<Vec<u8>> {
        if self.overlay_offset > MAX_STUB_PE_PREFIX_LEN {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let len = usize::try_from(self.overlay_offset)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        self.source.read_vec_at(0, len)
    }

    /// Extracts asset `asset_id` into a newly allocated `Vec<u8>`, failing if its uncompressed
    /// size exceeds `max_bytes`.
    pub fn extract_asset_to_vec(
        &mut self,
        asset_id: u32,
        max_bytes: usize,
        verify: SolidVerifyCtx,
    ) -> Result<Vec<u8>, i32> {
        let loc = *self.assets.get(asset_id as usize).ok_or(-3)?;
        let declared = usize::try_from(loc.uncompressed_len).map_err(|_| -4)?;
        if declared > max_bytes {
            return Err(-4);
        }
        let mut sink = ExtractSink::Vec {
            buf: Vec::with_capacity(declared.min(1024 * 1024)),
            max_len: max_bytes,
        };
        self.extract_asset_into(asset_id, &mut sink, verify, None)?;
        match sink {
            ExtractSink::Vec { buf, .. } => Ok(buf),
            _ => unreachable!(),
        }
    }

    /// Extracts up to `out_buf.len()` bytes of asset `asset_id` directly into `out_buf`.
    #[cfg(test)]
    pub fn extract_asset_to_slice(
        &mut self,
        asset_id: u32,
        out_buf: &mut [u8],
        verify: SolidVerifyCtx,
    ) -> Result<usize, i32> {
        let mut sink = ExtractSink::Slice {
            buf: out_buf,
            written: 0,
        };
        self.extract_asset_into(asset_id, &mut sink, verify, None)?;
        match sink {
            ExtractSink::Slice { written, .. } => Ok(written),
            _ => unreachable!(),
        }
    }

    /// Streams asset `asset_id` directly to a Win32 file handle, reporting progress (`0..=100`).
    pub fn extract_asset_to_handle(
        &mut self,
        asset_id: u32,
        h_file_out: HANDLE,
        verify: SolidVerifyCtx,
        on_progress: Option<&mut dyn FnMut(u32)>,
    ) -> Result<u64, i32> {
        self.extract_asset_to_handle_with_checksum(asset_id, h_file_out, verify, on_progress, None)
    }

    /// Streams asset `asset_id` directly to a Win32 file handle, optionally feeding all extracted
    /// bytes into a [`PeChecksum`] accumulator (used by `WriteUninstaller`).
    pub fn extract_asset_to_handle_with_checksum(
        &mut self,
        asset_id: u32,
        h_file_out: HANDLE,
        verify: SolidVerifyCtx,
        on_progress: Option<&mut dyn FnMut(u32)>,
        checksum: Option<&mut PeChecksum>,
    ) -> Result<u64, i32> {
        let mut sink = ExtractSink::Handle {
            handle: h_file_out,
            checksum,
        };
        self.extract_asset_into(asset_id, &mut sink, verify, on_progress)
    }

    fn extract_asset_into(
        &mut self,
        asset_id: u32,
        sink: &mut ExtractSink<'_>,
        verify: SolidVerifyCtx,
        mut on_progress: Option<&mut dyn FnMut(u32)>,
    ) -> Result<u64, i32> {
        let loc = *self.assets.get(asset_id as usize).ok_or(-3)?;
        if loc.uncompressed_len > MAX_CHUNK_LEN {
            return Err(-4);
        }
        if self.io_buf.len() < IO_BUF_SIZE {
            self.io_buf.resize(IO_BUF_SIZE, 0);
        }
        let io_buf = &mut self.io_buf;

        match &mut self.mode {
            ContainerMode::NonSolid {
                datablock_start,
                datablock_end,
                codec,
                progress_bytes,
            } => {
                let abs_off = datablock_start.checked_add(loc.offset).ok_or(-3)?;
                let data_start = abs_off.checked_add(CHUNK_HEADER_SIZE as u64).ok_or(-3)?;
                if data_start > *datablock_end {
                    return Err(-3);
                }

                let mut raw_hdr = [0u8; CHUNK_HEADER_SIZE];
                self.source
                    .read_exact_at(abs_off, &mut raw_hdr)
                    .map_err(|_| -3)?;
                let ch = ChunkHeader::from_le_bytes(raw_hdr).map_err(|_| -4)?;
                if ch.uncompressed_len != loc.uncompressed_len {
                    return Err(-4);
                }
                let data_end = data_start.checked_add(ch.stored_len).ok_or(-3)?;
                if data_end > *datablock_end {
                    return Err(-3);
                }

                if !ch.compressed {
                    let mut left = ch.uncompressed_len;
                    let total_in = left.max(1);
                    let mut cur_off = data_start;
                    let mut written = 0u64;
                    let mut last_tick = unsafe { GetTickCount() };
                    while left > 0 {
                        let to_read = (left as usize).min(io_buf.len());
                        self.source
                            .read_exact_at(cur_off, &mut io_buf[..to_read])
                            .map_err(|_| -3)?;
                        sink.write_chunk(&io_buf[..to_read])?;
                        cur_off += to_read as u64;
                        written += to_read as u64;
                        left -= to_read as u64;
                        if let Some(ref mut cb) = on_progress {
                            let now = unsafe { GetTickCount() };
                            if now.wrapping_sub(last_tick) > 200 || left == 0 {
                                let pct = ((written.min(total_in) as u128 * 100) / total_in as u128) as u32;
                                cb(pct);
                                last_tick = now;
                            }
                        }
                    }
                    return Ok(written);
                }

                if *codec == CompressionMethod::None {
                    return Err(-4);
                }

                progress_bytes.store(0, Ordering::Relaxed);
                let counter = on_progress.as_ref().map(|_| progress_bytes.clone());
                let bounded = BoundedSource::new(self.source.clone(), data_start, data_end, counter);
                let mut dec = StreamDecoder::new(bounded, *codec).map_err(|_| -4)?;
                let total_in = ch.stored_len.max(1);
                let mut total_written = 0u64;
                let mut last_tick = unsafe { GetTickCount() };

                loop {
                    let n = dec.read(&mut io_buf[..]).map_err(|_| -4)?;
                    if let Some(ref mut cb) = on_progress {
                        let now = unsafe { GetTickCount() };
                        if now.wrapping_sub(last_tick) > 200 || n == 0 {
                            let cur_in = progress_bytes.load(Ordering::Relaxed);
                            let pct = ((cur_in.min(total_in) as u128 * 100) / total_in as u128) as u32;
                            cb(pct);
                            last_tick = now;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                    total_written = total_written.checked_add(n as u64).ok_or(-4)?;
                    if total_written > ch.uncompressed_len {
                        return Err(-4);
                    }
                    sink.write_chunk(&io_buf[..n])?;
                }

                if total_written != ch.uncompressed_len {
                    return Err(-4);
                }

                Ok(total_written)
            }
            ContainerMode::Solid {
                decoder,
                cache,
                cache_base,
                frontier,
            } => {
                // Bound solid stream advancement strictly to header-authenticated uncompressed size
                // plus 8-byte entry-length framing headers (`asset_count + 1` including manifest).
                let max_frontier = self.header.uncompressed_total_size.saturating_add(
                    (self.header.asset_count as u64)
                        .saturating_add(1)
                        .saturating_mul(8),
                );
                let mem_cap = if matches!(cache, SolidCache::Memory(_)) {
                    cache_base.saturating_add(MAX_SOLID_MEMORY_CACHE_BYTES)
                } else {
                    u64::MAX
                };
                let effective_max_frontier = max_frontier.min(mem_cap);

                if loc.offset < *cache_base || loc.offset > effective_max_frontier {
                    return Err(-4);
                }
                let mut cur_pos = loc.offset;

                // Advance frontier up to `cur_pos` if seeking forward past cached region.
                if cur_pos > *frontier {
                    ensure_solid_frontier(
                        decoder,
                        cache,
                        *cache_base,
                        frontier,
                        cur_pos,
                        effective_max_frontier,
                        verify,
                        None,
                        io_buf,
                    )?;
                }

                // Read 8-byte LE entry length header (teeing at frontier or reading from cache).
                let mut len_bytes = [0u8; 8];
                if cur_pos == *frontier {
                    if frontier.checked_add(8).is_none_or(|e| e > effective_max_frontier) {
                        return Err(-4);
                    }
                    read_exact_solid(decoder, &mut len_bytes)?;
                    cache
                        .append_at(*frontier - *cache_base, &len_bytes)
                        .map_err(|_| -2)?;
                    *frontier = frontier.checked_add(8).ok_or(-4)?;
                    cur_pos = *frontier;
                } else {
                    let len_end = cur_pos.checked_add(8).ok_or(-4)?;
                    if len_end > effective_max_frontier {
                        return Err(-4);
                    }
                    ensure_solid_frontier(
                        decoder,
                        cache,
                        *cache_base,
                        frontier,
                        len_end,
                        effective_max_frontier,
                        verify,
                        None,
                        io_buf,
                    )?;
                    cache
                        .read_exact_at(cur_pos - *cache_base, &mut len_bytes)
                        .map_err(|_| -3)?;
                    cur_pos = len_end;
                }

                let entry_len = u64::from_le_bytes(len_bytes);
                if entry_len != loc.uncompressed_len || entry_len > MAX_CHUNK_LEN {
                    return Err(-4);
                }
                if cur_pos.checked_add(entry_len).is_none_or(|e| e > effective_max_frontier) {
                    return Err(-4);
                }

                let mut left = entry_len;
                let _end_pos = cur_pos.checked_add(left).ok_or(-4)?;
                let mut total_written = 0u64;

                // Part A: serve any already-cached prefix from `SolidCache`.
                if cur_pos < *frontier && left > 0 {
                    let mut cached_rem = (*frontier - cur_pos).min(left);
                    while cached_rem > 0 {
                        let chunk = (cached_rem as usize).min(io_buf.len());
                        cache
                            .read_exact_at(cur_pos - *cache_base, &mut io_buf[..chunk])
                            .map_err(|_| -3)?;
                        sink.write_chunk(&io_buf[..chunk])?;
                        cur_pos += chunk as u64;
                        total_written += chunk as u64;
                        left -= chunk as u64;
                        cached_rem -= chunk as u64;
                    }
                }

                // Part B: at the frontier (`cur_pos == *frontier`), tee decompressed bytes directly
                // into BOTH `SolidCache` and `sink` with zero temp-file readback!
                if left > 0 {
                    let mut ver_dlg =
                        VerifyDialog::new(verify.hinstance, 500, verify.show_verify_dlg, true);
                    let needed = left.max(1);
                    let mut produced = 0u64;
                    let mut last_tick = unsafe { GetTickCount() };
                    while left > 0 {
                        let to_read = (left as usize).min(io_buf.len());
                        let n = decoder.read(&mut io_buf[..to_read]).map_err(|_| -3)?;
                        if n == 0 {
                            return Err(-3);
                        }
                        cache
                            .append_at(*frontier - *cache_base, &io_buf[..n])
                            .map_err(|_| -2)?;
                        sink.write_chunk(&io_buf[..n])?;
                        *frontier = frontier.checked_add(n as u64).ok_or(-4)?;
                        left -= n as u64;
                        total_written += n as u64;
                        produced += n as u64;

                        if verify.show_verify_dlg {
                            ver_dlg.update(produced, needed);
                        } else if let Some(ref mut cb) = on_progress {
                            let now = unsafe { GetTickCount() };
                            if now.wrapping_sub(last_tick) > 200 || left == 0 {
                                let pct = ((produced.min(needed) as u128 * 100) / needed as u128) as u32;
                                cb(pct);
                                last_tick = now;
                            }
                        }
                    }
                }

                Ok(total_written)
            }
        }
    }
}

fn read_exact_solid(
    decoder: &mut StreamDecoder<BoundedSource>,
    mut out: &mut [u8],
) -> Result<(), i32> {
    while !out.is_empty() {
        let n = decoder.read(out).map_err(|_| -3)?;
        if n == 0 {
            return Err(-3);
        }
        out = &mut out[n..];
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn ensure_solid_frontier(
    decoder: &mut StreamDecoder<BoundedSource>,
    cache: &mut SolidCache,
    cache_base: u64,
    frontier: &mut u64,
    target_frontier: u64,
    max_frontier: u64,
    verify: SolidVerifyCtx,
    mut on_progress: Option<&mut dyn FnMut(u32)>,
    io_buf: &mut [u8],
) -> Result<(), i32> {
    if target_frontier > max_frontier {
        return Err(-4);
    }
    if *frontier >= target_frontier {
        return Ok(());
    }
    let mut ver_dlg = VerifyDialog::new(verify.hinstance, 500, verify.show_verify_dlg, true);
    let needed = target_frontier.saturating_sub(*frontier).max(1);
    let mut produced = 0u64;
    let mut last_tick = unsafe { GetTickCount() };
    while *frontier < target_frontier {
        let want = (target_frontier - *frontier).min(io_buf.len() as u64) as usize;
        let n = decoder.read(&mut io_buf[..want]).map_err(|_| -3)?;
        if n == 0 {
            return Err(-3);
        }
        cache
            .append_at(*frontier - cache_base, &io_buf[..n])
            .map_err(|_| -2)?;
        *frontier = frontier.checked_add(n as u64).ok_or(-4)?;
        produced += n as u64;

        if verify.show_verify_dlg {
            ver_dlg.update(produced, needed);
        } else if let Some(ref mut cb) = on_progress {
            let now = unsafe { GetTickCount() };
            if now.wrapping_sub(last_tick) > 200 || *frontier >= target_frontier {
                let pct = ((produced.min(needed) as u128 * 100) / needed as u128) as u32;
                cb(pct);
                last_tick = now;
            }
        }
    }
    Ok(())
}

// ============================================================================
// Startup Container Loader (`load_container_from_exe` / `load_container_from_source`)
// ============================================================================

/// Result of [`load_container_from_exe`] / [`load_container_from_source`].
pub struct LoadedContainer {
    pub overlay: OverlayLocation,
    pub manifest: RsisManifest,
    pub reader: ContainerReader,
    pub effective_flags: u32,
}

/// Opens the running executable with `FILE_FLAG_SEQUENTIAL_SCAN` and a 6-retry loop on
/// `ERROR_SHARING_VIOLATION` (AV lock resilience), then loads, authenticates, and decodes the
/// `RSISPAK` v1 container.
pub fn load_container_from_exe(
    exe_path: &str,
    cl_flags: u32,
    hinstance: HMODULE,
    temp_dir: &str,
    silent_cmdline: bool,
) -> Result<LoadedContainer, ContainerStubError> {
    const MAX_RETRIES: u32 = 6;
    const RETRY_WAIT_MS: u32 = 250;

    let exe_w = to_wide(exe_path);
    let mut h_file = INVALID_HANDLE_VALUE;
    for attempt in 0..=MAX_RETRIES {
        h_file = unsafe {
            CreateFileW(
                exe_w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_SEQUENTIAL_SCAN,
                null_mut(),
            )
        };
        if h_file != INVALID_HANDLE_VALUE {
            break;
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_SHARING_VIOLATION && attempt < MAX_RETRIES {
            unsafe {
                Sleep(RETRY_WAIT_MS);
            }
            continue;
        }
        return Err(ContainerStubError::CannotOpenSelf);
    }

    if h_file == INVALID_HANDLE_VALUE {
        return Err(ContainerStubError::CannotOpenSelf);
    }

    load_container_from_source(
        ImageSource::from_handle(h_file),
        cl_flags,
        hinstance,
        Some(temp_dir),
        silent_cmdline,
    )
}

/// Locates, verifies (header SHA-256 unconditionally + body SHA-256 per integrity policy), and
/// opens an `RSISPAK` v1 container from `source`.
pub fn load_container_from_source(
    source: ImageSource,
    cl_flags: u32,
    hinstance: HMODULE,
    temp_dir: Option<&str>,
    silent_cmdline: bool,
) -> Result<LoadedContainer, ContainerStubError> {
    // Fail closed immediately if CNG SHA-256 cannot be initialized.
    if get_or_init_sha256_provider().is_none() {
        return Err(ContainerStubError::InvalidIntegrity);
    }

    let file_len = source.len()?;
    let pe_hint = pe_end_hint_from_source(&source, file_len);
    let mut cursor = ImageCursor::new(source.clone(), file_len);

    let cng_failed = AtomicBool::new(false);
    let overlay = find_overlay(&mut cursor, file_len, pe_hint, || {
        TrackedBcryptSha256::new(&cng_failed)
    })
    .map_err(|_| ContainerStubError::InvalidIntegrity)?;
    if cng_failed.load(Ordering::Acquire) {
        return Err(ContainerStubError::InvalidIntegrity);
    }

    // Enforce integrity policy: FLAG_FORCE_INTEGRITY always overrides /NCRC.
    let skip_requested = (cl_flags & FLAG_NO_INTEGRITY) != 0;
    if overlay.header.should_verify_body(skip_requested) {
        let show_dlg = !silent_cmdline && !overlay.header.is_silent();
        let mut ver_dlg = VerifyDialog::new(hinstance, 1000, show_dlg, false);
        let verify_res = verify_overlay_body(
            &mut cursor,
            &overlay,
            TrackedBcryptSha256::new(&cng_failed),
            |hashed, total| {
                ver_dlg.update(hashed, total);
            },
        );
        ver_dlg.close();
        if verify_res.is_err() || cng_failed.load(Ordering::Acquire) {
            return Err(ContainerStubError::InvalidIntegrity);
        }
    }

    // Load & decode the asset table at `overlay_offset + asset_table_offset`.
    let table_len = (overlay.header.asset_count as usize)
        .checked_mul(ASSET_LOCATION_SIZE)
        .ok_or(ContainerStubError::Format)?;
    let table_bytes = source
        .read_vec_at(overlay.asset_table_file_offset(), table_len)
        .map_err(|_| ContainerStubError::InvalidIntegrity)?;
    let assets = decode_asset_table(&table_bytes, overlay.header.asset_count)
        .map_err(|_| ContainerStubError::Format)?;

    let body_offset = overlay.body_offset();
    let asset_table_offset = overlay.asset_table_file_offset();
    let manifest_len = overlay.header.manifest_uncompressed_len as usize;

    let (manifest, mode) = if overlay.header.is_solid() {
        let bounded = BoundedSource::new(source.clone(), body_offset, asset_table_offset, None);
        let mut decoder = StreamDecoder::new(bounded, overlay.header.codec)
            .map_err(|_| ContainerStubError::Format)?;

        // Solid entry 0 is `[entry_len: u64_le][manifest_bytes]`.
        let mut len_buf = [0u8; 8];
        read_exact_solid(&mut decoder, &mut len_buf).map_err(|_| ContainerStubError::Format)?;
        let entry0_len = u64::from_le_bytes(len_buf);
        if entry0_len != overlay.header.manifest_uncompressed_len as u64 {
            return Err(ContainerStubError::Format);
        }

        let mut manifest_bytes = vec![0u8; manifest_len];
        read_exact_solid(&mut decoder, &mut manifest_bytes)
            .map_err(|_| ContainerStubError::Format)?;
        let manifest =
            RsisManifest::decode(&manifest_bytes).map_err(|_| ContainerStubError::Format)?;

        let cache_base = 8u64
            .checked_add(overlay.header.manifest_uncompressed_len as u64)
            .ok_or(ContainerStubError::Format)?;

        #[cfg(test)]
        let is_mem = source.is_memory();
        #[cfg(not(test))]
        let is_mem = false;

        let cache = match temp_dir {
            Some(dir) if !is_mem => SolidCache::new_temp_file(dir)?,
            _ => SolidCache::Memory(Vec::new()),
        };

        (
            manifest,
            ContainerMode::Solid {
                decoder,
                cache,
                cache_base,
                frontier: cache_base,
            },
        )
    } else {
        let manifest_end = body_offset
            .checked_add(overlay.header.manifest_stored_len)
            .ok_or(ContainerStubError::Format)?;
        if manifest_end > asset_table_offset {
            return Err(ContainerStubError::Format);
        }

        let manifest_bytes = if overlay.header.is_manifest_compressed() {
            let bounded = BoundedSource::new(source.clone(), body_offset, manifest_end, None);
            let mut dec = StreamDecoder::new(bounded, overlay.header.codec)
                .map_err(|_| ContainerStubError::Format)?;
            let mut buf = vec![0u8; manifest_len];
            dec.read_exact(&mut buf)
                .map_err(|_| ContainerStubError::Format)?;
            // Reject any trailing decompressed bytes beyond declared manifest length.
            let mut extra = [0u8; 1];
            if dec.read(&mut extra).unwrap_or(1) != 0 {
                return Err(ContainerStubError::Format);
            }
            buf
        } else {
            if overlay.header.manifest_stored_len != overlay.header.manifest_uncompressed_len as u64 {
                return Err(ContainerStubError::Format);
            }
            source
                .read_vec_at(body_offset, manifest_len)
                .map_err(|_| ContainerStubError::Format)?
        };

        let manifest =
            RsisManifest::decode(&manifest_bytes).map_err(|_| ContainerStubError::Format)?;

        (
            manifest,
            ContainerMode::NonSolid {
                datablock_start: overlay.datablock_offset(),
                datablock_end: asset_table_offset,
                codec: overlay.header.codec,
                progress_bytes: Arc::new(AtomicU64::new(0)),
            },
        )
    };

    let effective_flags = overlay.header.flags | (cl_flags & FLAG_NO_INTEGRITY);
    let reader = ContainerReader {
        overlay_offset: overlay.offset,
        header: overlay.header,
        assets,
        source,
        mode,
        io_buf: vec![0u8; IO_BUF_SIZE],
    };

    Ok(LoadedContainer {
        overlay,
        manifest,
        reader,
        effective_flags,
    })
}

/// Result of read-only `RSISPAK` v1 container & build-time identity inspection on an executable.
pub enum RsisContainerProbe {
    /// Executable does not carry an `RSISPAK` v1 overlay (e.g. legacy NSIS, Inno Setup, MSI).
    NonRsis,
    /// Executable carries an `RSISPAK` v1 overlay whose SHA-256 integrity check failed.
    Tampered,
    /// Valid `RSISPAK` v1 container with optional build-time [`RsisAppIdentity`] from its manifest.
    Rsis(Option<RsisAppIdentity>),
}

/// Inspects an already-open [`ImageSource`] (read-only, zero execution, zero UI, single hash pass)
/// to verify its `RSISPAK` v1 SHA-256 integrity and extract its build-time [`RsisAppIdentity`].
///
/// Only returns `RsisContainerProbe::Rsis(None)` when the container codec is unsupported in this
/// stub build; corrupt or malformed manifests return `RsisContainerProbe::Tampered`.
#[inline(never)]
pub fn probe_rsis_container_from_source(source: &ImageSource) -> RsisContainerProbe {
    if get_or_init_sha256_provider().is_none() {
        return RsisContainerProbe::Tampered;
    }
    let Ok(file_len) = source.len() else {
        return RsisContainerProbe::NonRsis;
    };
    let pe_hint = pe_end_hint_from_source(source, file_len);
    let mut cursor = ImageCursor::new(source.clone(), file_len);

    let cng_failed = AtomicBool::new(false);
    let Ok(overlay) = find_overlay(&mut cursor, file_len, pe_hint, || {
        TrackedBcryptSha256::new(&cng_failed)
    }) else {
        return RsisContainerProbe::NonRsis;
    };
    if cng_failed.load(Ordering::Acquire) {
        return RsisContainerProbe::Tampered;
    }

    // Always verify `body_sha256` unconditionally when inspecting another binary for identity.
    if verify_overlay_body(
        &mut cursor,
        &overlay,
        TrackedBcryptSha256::new(&cng_failed),
        |_, _| {},
    )
    .is_err()
        || cng_failed.load(Ordering::Acquire)
    {
        return RsisContainerProbe::Tampered;
    }

    // Decode manifest directly from the already-verified overlay (no redundant second hash pass).
    let body_offset = overlay.body_offset();
    let asset_table_offset = overlay.asset_table_file_offset();
    let manifest_len = overlay.header.manifest_uncompressed_len as usize;

    let manifest_bytes_res: Result<Vec<u8>, bool> = if overlay.header.is_solid() {
        let bounded = BoundedSource::new(source.clone(), body_offset, asset_table_offset, None);
        match StreamDecoder::new(bounded, overlay.header.codec) {
            Ok(mut decoder) => {
                let mut len_buf = [0u8; 8];
                if read_exact_solid(&mut decoder, &mut len_buf).is_err()
                    || u64::from_le_bytes(len_buf) != overlay.header.manifest_uncompressed_len as u64
                {
                    Err(false)
                } else {
                    let mut buf = vec![0u8; manifest_len];
                    if read_exact_solid(&mut decoder, &mut buf).is_ok() {
                        Ok(buf)
                    } else {
                        Err(false)
                    }
                }
            }
            Err(rsis_core::compress::CompressError::UnsupportedMethod(_)) => Err(true),
            Err(_) => Err(false),
        }
    } else {
        let Some(manifest_end) = body_offset.checked_add(overlay.header.manifest_stored_len) else {
            return RsisContainerProbe::Tampered;
        };
        if manifest_end > asset_table_offset {
            return RsisContainerProbe::Tampered;
        }
        if overlay.header.is_manifest_compressed() {
            let bounded = BoundedSource::new(source.clone(), body_offset, manifest_end, None);
            match StreamDecoder::new(bounded, overlay.header.codec) {
                Ok(mut dec) => {
                    let mut buf = vec![0u8; manifest_len];
                    let mut extra = [0u8; 1];
                    if dec.read_exact(&mut buf).is_ok() && dec.read(&mut extra).unwrap_or(1) == 0 {
                        Ok(buf)
                    } else {
                        Err(false)
                    }
                }
                Err(rsis_core::compress::CompressError::UnsupportedMethod(_)) => Err(true),
                Err(_) => Err(false),
            }
        } else if overlay.header.manifest_stored_len != overlay.header.manifest_uncompressed_len as u64 {
            Err(false)
        } else {
            source.read_vec_at(body_offset, manifest_len).map_err(|_| false)
        }
    };

    match manifest_bytes_res {
        Ok(bytes) => match RsisManifest::decode(&bytes) {
            Ok(manifest) => RsisContainerProbe::Rsis(manifest.identity),
            Err(_) => RsisContainerProbe::Tampered,
        },
        Err(true) => RsisContainerProbe::Rsis(None),
        Err(false) => RsisContainerProbe::Tampered,
    }
}

/// Inspects an external executable on disk (read-only, zero execution, zero UI) to verify its
/// `RSISPAK` v1 SHA-256 integrity and extract its build-time [`RsisAppIdentity`].
#[inline(never)]
pub fn probe_rsis_container_from_exe(exe_path: &str) -> RsisContainerProbe {
    if exe_path.trim().is_empty() {
        return RsisContainerProbe::NonRsis;
    }
    let exe_w = to_wide(exe_path);
    let h_file = unsafe {
        CreateFileW(
            exe_w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            null_mut(),
        )
    };
    if h_file == INVALID_HANDLE_VALUE {
        return RsisContainerProbe::NonRsis;
    }
    let source = ImageSource::from_handle(h_file);
    probe_rsis_container_from_source(&source)
}

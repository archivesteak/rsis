//! NSIS overlay loader, CRC32 verifier, header block parser, and solid/non-solid datablock reader.
//!
//! Faithful Rust port of `ref/nsis/Source/exehead/fileform.c` supporting:
//! - 64 KiB chunked scan for 512-byte aligned `FirstHeader` with sequential-seek elision
//! - Streaming CRC32 verification preferring `ntdll!RtlComputeCrc32` (fallback `nsis_crc32`)
//!   with `IDD_VERIFY` progress dialog (when UI active & not silent)
//! - Single-codec feature builds (`zlib`, `bzip2`, `lzma`, `solid`) AND `all-codecs` auto-detection
//! - Reusable non-solid `ZlibReader`/`Bzip2Reader` decoders via `.reset(...)` and frontier teeing
//!   in solid mode (streaming directly to sink + `SolidCache` when `*dbd_pos == *dbd_size`)
//! - Shared checked `rsis::format::ParsedHeaderBlocks` parser for 32-bit and 64-bit targets

use std::io::{self, Read};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

#[cfg(any(not(feature = "solid"), feature = "all-codecs"))]
use rsis::compress::{parse_chunk_header, ChunkHeader, CHUNK_SIZE_MASK};
#[cfg(any(feature = "solid", feature = "all-codecs"))]
use rsis::compress::COMPRESSED_FLAG;
use rsis::compress::{CompressionMethod, NsisDecoder};
pub use rsis::format::ParsedHeaderBlocks;
use rsis::format::{
    nsis_crc32, FirstHeader, CRC32_TRAILER_SIZE, CRC_SKIP_PREFIX_BYTES, FH_FLAGS_FORCE_CRC,
    FH_FLAGS_NO_CRC, FH_FLAGS_SILENT, FIRST_HEADER_SIZE, OVERLAY_ALIGNMENT,
};
#[cfg(any(feature = "solid", feature = "all-codecs"))]
use windows_sys::Win32::Foundation::GENERIC_WRITE;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_SHARING_VIOLATION, GENERIC_READ, HANDLE, HMODULE, HWND,
    INVALID_HANDLE_VALUE, LPARAM, WPARAM,
};
#[cfg(any(feature = "solid", feature = "all-codecs"))]
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileSizeEx, ReadFile, SetFilePointerEx, FILE_BEGIN, FILE_FLAG_SEQUENTIAL_SCAN,
    FILE_SHARE_READ, OPEN_EXISTING,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::System::Threading::Sleep;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateDialogParamW, DestroyWindow, KillTimer, SetDlgItemTextW, SetTimer, SetWindowTextW,
    ShowWindow, SW_SHOW, WM_INITDIALOG, WM_TIMER,
};

#[cfg(any(feature = "solid", feature = "all-codecs"))]
use crate::resource_ids::MSG_ERROR_WRITING_TEMP;
use crate::resource_ids::{
    IDC_STR, IDD_VERIFY, MSG_CANT_OPEN_SELF, MSG_INVALID_CRC, MSG_UNPACKING_FMT, MSG_VERIFYING_FMT,
};
use crate::tchar::{push_u32_dec, to_wide, IS_UNICODE};
#[cfg(any(feature = "solid", feature = "all-codecs"))]
use crate::win32_util::create_unique_temp_file;
use crate::win32_util::{get_system_proc, message_loop, my_write_file, Win32Mutex};

/// Standard 64 KiB I/O chunk size (exact multiple of `OVERLAY_ALIGNMENT = 512`).
const IO_BUF_SIZE: usize = 65536;

/// Defense-in-depth cap on uncompressed NSIS header size (64 MiB).
const MAX_HEADER_LEN: u32 = 64 * 1024 * 1024;

/// Maximum uncompressed size of a non-solid NSIS datablock entry (`0x7FFF_FFFF`).
#[cfg(any(not(feature = "solid"), feature = "all-codecs"))]
const MAX_NON_SOLID_ENTRY_LEN: usize = CHUNK_SIZE_MASK as usize;

/// Signature of `ntdll!RtlComputeCrc32`.
pub(crate) type RtlComputeCrc32Fn = unsafe extern "system" fn(u32, *const u8, u32) -> u32;

/// Dynamically resolves `ntdll!RtlComputeCrc32` (always already mapped in `ntdll.dll`).
pub(crate) fn resolve_rtl_compute_crc32() -> Option<RtlComputeCrc32Fn> {
    let fp = get_system_proc("NTDLL", "RtlComputeCrc32")?;
    Some(unsafe { std::mem::transmute::<*const std::ffi::c_void, RtlComputeCrc32Fn>(fp) })
}

/// Computes IEEE 802.3 CRC32 using dynamically resolved `ntdll!RtlComputeCrc32` when available,
/// falling back cleanly to `rsis::format::nsis_crc32`.
#[inline]
pub(crate) fn compute_crc32_with(
    rtl_fn: Option<RtlComputeCrc32Fn>,
    mut seed: u32,
    data: &[u8],
) -> u32 {
    if let Some(func) = rtl_fn {
        for chunk in data.chunks(0x7FFF_FFFF) {
            seed = unsafe { func(seed, chunk.as_ptr(), chunk.len() as u32) };
        }
        seed
    } else {
        nsis_crc32(seed, data)
    }
}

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

/// Errors produced when loading or extracting an NSIS installer payload.
#[cfg_attr(test, derive(Debug))]
pub enum StubFormatError {
    CannotOpenSelf,
    InvalidCrc,
    #[cfg(any(feature = "solid", feature = "all-codecs"))]
    ErrorWritingTemp,
    Format,
    Io,
}

#[cfg(test)]
impl std::fmt::Display for StubFormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::CannotOpenSelf => "failed to open installer executable",
            Self::InvalidCrc => "installer integrity check failed",
            #[cfg(any(feature = "solid", feature = "all-codecs"))]
            Self::ErrorWritingTemp => "error writing temporary file",
            Self::Format => "header format error",
            Self::Io => "I/O error",
        })
    }
}

impl From<rsis::format::FormatError> for StubFormatError {
    fn from(_: rsis::format::FormatError) -> Self {
        Self::Format
    }
}

impl From<io::Error> for StubFormatError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

impl StubFormatError {
    /// Maps an error to the canonical NSIS startup error message string.
    pub fn nsis_message(&self) -> &'static str {
        match self {
            Self::CannotOpenSelf => MSG_CANT_OPEN_SELF,
            #[cfg(any(feature = "solid", feature = "all-codecs"))]
            Self::ErrorWritingTemp => MSG_ERROR_WRITING_TEMP,
            _ => MSG_INVALID_CRC,
        }
    }
}

/// Returns the list of compression codecs compiled into this `stub` binary.
pub fn enabled_codecs() -> Vec<CompressionMethod> {
    let mut codecs = Vec::new();
    #[cfg(feature = "zlib")]
    codecs.push(CompressionMethod::Zlib);
    #[cfg(feature = "bzip2")]
    codecs.push(CompressionMethod::Bzip2);
    #[cfg(feature = "lzma")]
    codecs.push(CompressionMethod::Lzma);
    if codecs.is_empty() {
        codecs.push(CompressionMethod::None);
    }
    codecs
}

// Progress state for the modeless `IDD_VERIFY` dialog (`verProc` in `fileform.c`).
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

/// Manages the optional `IDD_VERIFY` progress dialog during CRC check and solid unpacking.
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
        let pct = ((pos.min(total) * 100) / total) as u32;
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

/// Context passed into datablock reads so solid seeking can show `IDD_VERIFY` ("unpacking data")
/// when `!silent && !hwnd_parent_visible` (`fileform.c:503-539`).
#[derive(Clone, Copy)]
#[cfg_attr(not(any(feature = "solid", feature = "all-codecs")), allow(dead_code))]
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

    #[cfg(any(feature = "solid", feature = "all-codecs"))]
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

/// Cloneable random-access backing source for an installer image (shared self-exe `HANDLE`
/// or in-memory buffer for tests).
#[derive(Clone)]
pub struct ImageSource(Arc<ImageBacking>);

impl ImageSource {
    fn from_handle(handle: HANDLE) -> Self {
        Self(Arc::new(ImageBacking::File(Win32Mutex::new(
            Win32File::from_raw(handle),
        ))))
    }

    #[cfg(test)]
    pub fn from_memory(bytes: Vec<u8>) -> Self {
        Self(Arc::new(ImageBacking::Memory(bytes)))
    }

    #[cfg(all(test, any(feature = "solid", feature = "all-codecs")))]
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

/// Bounded `Read` wrapper reading a fixed slice `[start..end)` of a shared `ImageSource`.
///
/// This is the **sole** concrete `Read` type passed to `NsisDecoder` across the entire `stub`
/// crate so each enabled codec (`ZlibReader`, `Bzip2Reader`, `LzmaStreamReader`) is monomorphized
/// exactly once.
///
/// Eliminates double-buffering for codecs that already read in >= 4 KiB chunks (`ZlibReader`,
/// `Bzip2Reader`) by reading directly into the caller's buffer, while lazily allocating a 64 KiB
/// read-ahead buffer for byte-granularity callers (`LzmaStreamReader`).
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

/// Backing cache for incrementally decompressed solid datablock bytes (`dbd_hFile` in `fileform.c`).
#[cfg(any(feature = "solid", feature = "all-codecs"))]
enum SolidCache {
    File(Win32File),
    Memory(Vec<u8>),
}

#[cfg(any(feature = "solid", feature = "all-codecs"))]
impl SolidCache {
    fn new_temp_file(temp_dir: &str) -> Result<Self, StubFormatError> {
        let (_path, h) = create_unique_temp_file(
            temp_dir,
            GENERIC_READ | GENERIC_WRITE,
            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
        )
        .ok_or(StubFormatError::ErrorWritingTemp)?;
        Ok(Self::File(Win32File::from_raw(h)))
    }

    fn append_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        match self {
            Self::File(f) => f.append_at(offset, data),
            Self::Memory(v) => {
                v.extend_from_slice(data);
                Ok(())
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

/// Unified extraction destination so `extract_to_memory`, `extract_to_handle`, and tests share one path.
enum ExtractSink<'a> {
    #[cfg(test)]
    Vec(Vec<u8>),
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
            #[cfg(test)]
            Self::Vec(v) => {
                v.extend_from_slice(data);
                Ok(())
            }
            Self::Slice { buf, written } => {
                let rem = buf.len().saturating_sub(*written);
                let n = rem.min(data.len());
                if n > 0 {
                    buf[*written..*written + n].copy_from_slice(&data[..n]);
                    *written += n;
                }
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

    #[inline]
    fn is_slice_full(&self) -> bool {
        matches!(self, Self::Slice { buf, written } if *written >= buf.len())
    }

    #[cfg(any(not(feature = "solid"), feature = "all-codecs"))]
    #[inline]
    fn slice_cap(&self) -> Option<usize> {
        match self {
            Self::Slice { buf, .. } => Some(buf.len()),
            _ => None,
        }
    }
}

/// Reuses a cached `ZlibReader`/`Bzip2Reader` across non-solid chunks via `.reset(...)`.
#[cfg(any(not(feature = "solid"), feature = "all-codecs"))]
fn prepare_non_solid_decoder(
    cached: &mut Option<NsisDecoder<BoundedSource>>,
    bounded: BoundedSource,
    method: CompressionMethod,
) -> Result<&mut NsisDecoder<BoundedSource>, i32> {
    match (cached.as_mut(), method) {
        (Some(NsisDecoder::None(r)), CompressionMethod::None) => {
            *r = bounded;
            return Ok(cached.as_mut().unwrap());
        }
        #[cfg(feature = "zlib")]
        (Some(NsisDecoder::Zlib(zr)), CompressionMethod::Zlib) => {
            zr.reset(bounded);
            return Ok(cached.as_mut().unwrap());
        }
        #[cfg(feature = "bzip2")]
        (Some(NsisDecoder::Bzip2(bz)), CompressionMethod::Bzip2) => {
            bz.reset(bounded);
            return Ok(cached.as_mut().unwrap());
        }
        _ => {}
    }
    *cached = Some(NsisDecoder::new(bounded, method).map_err(|_| -4)?);
    Ok(cached.as_mut().unwrap())
}

/// Active datablock decompression mode (non-solid random-access vs solid incremental stream).
enum DataBlockMode {
    #[cfg(any(not(feature = "solid"), feature = "all-codecs"))]
    NonSolid {
        datablock_start: u64,
        payload_end: u64,
        cursor: u64,
        method: Option<CompressionMethod>,
        decoder: Option<NsisDecoder<BoundedSource>>,
        progress_bytes: Arc<AtomicU64>,
    },
    #[cfg(any(feature = "solid", feature = "all-codecs"))]
    Solid {
        decoder: NsisDecoder<BoundedSource>,
        cache: SolidCache,
        dbd_size: u64,
        dbd_pos: u64,
        #[cfg(test)]
        method: CompressionMethod,
    },
}

/// Handles reading installer prefix (for `WriteUninstaller`) and extracting datablock entries.
pub struct DataBlockReader {
    /// Byte offset of `FirstHeader` in the exe (`g_filehdrsize`).
    pub file_hdr_size: u32,
    /// Shared self-exe handle (kept alive in both non-solid and solid modes for `WriteUninstaller`).
    source: ImageSource,
    mode: DataBlockMode,
    /// Reusable 64 KiB heap scratch buffer to avoid stack bloat and per-file allocations.
    io_buf: Vec<u8>,
}

impl DataBlockReader {
    /// Returns the detected/active compression method (if known).
    #[cfg(test)]
    pub fn compression_method(&self) -> Option<CompressionMethod> {
        match &self.mode {
            #[cfg(any(not(feature = "solid"), feature = "all-codecs"))]
            DataBlockMode::NonSolid { method, .. } => *method,
            #[cfg(any(feature = "solid", feature = "all-codecs"))]
            DataBlockMode::Solid { method, .. } => Some(*method),
        }
    }

    /// Returns `true` if the installer uses solid (`NSIS_COMPRESS_WHOLE`) compression.
    #[cfg(test)]
    pub fn is_solid(&self) -> bool {
        #[cfg(any(feature = "solid", feature = "all-codecs"))]
        {
            matches!(self.mode, DataBlockMode::Solid { .. })
        }
        #[cfg(not(any(feature = "solid", feature = "all-codecs")))]
        {
            false
        }
    }

    /// Reads the stub PE prefix (`0..file_hdr_size`) directly from the shared self-file handle
    /// (works identically in non-solid, solid, and in-memory test modes without re-opening).
    pub fn read_stub_pe_prefix(&self) -> io::Result<Vec<u8>> {
        self.source.read_vec_at(0, self.file_hdr_size as usize)
    }

    /// Decompresses a datablock entry directly into `out_buf` capped at `out_buf.len()`
    /// (`GetCompressedDataFromDataBlockToMemory`), with zero unbounded intermediate allocation.
    ///
    /// - `offset >= 0`: seeks to datablock-relative `offset`.
    /// - `offset < 0`: reads from current datablock cursor (used after `unicon_data` in `WriteUninstaller`).
    /// - Returns `Ok(bytes_written)` (`<= out_buf.len()`) or negative NSIS error code.
    pub fn extract_to_memory(
        &mut self,
        offset: i32,
        out_buf: &mut [u8],
        verify: SolidVerifyCtx,
    ) -> Result<usize, i32> {
        let mut sink = ExtractSink::Slice {
            buf: out_buf,
            written: 0,
        };
        self.extract_entry(offset, &mut sink, verify, None)?;
        match sink {
            ExtractSink::Slice { written, .. } => Ok(written),
            _ => unreachable!(),
        }
    }

    /// Decompresses a datablock entry into a `Vec<u8>`.
    #[cfg(test)]
    pub fn read_entry_vec(
        &mut self,
        offset: i32,
        verify: SolidVerifyCtx,
    ) -> Result<Vec<u8>, i32> {
        let mut sink = ExtractSink::Vec(Vec::new());
        self.extract_entry(offset, &mut sink, verify, None)?;
        match sink {
            ExtractSink::Vec(v) => Ok(v),
            _ => unreachable!(),
        }
    }

    /// Decompresses a datablock entry directly to a Win32 file handle (`GetCompressedDataFromDataBlock`),
    /// optionally calling `on_progress(percent)` during large extractions.
    ///
    /// Returns `Ok(bytes_written)` or negative NSIS error code (`-2` write error, `-3` read/EOF, `-4` decompress).
    pub fn extract_to_handle(
        &mut self,
        offset: i32,
        h_file_out: HANDLE,
        verify: SolidVerifyCtx,
        on_progress: Option<&mut dyn FnMut(u32)>,
    ) -> Result<usize, i32> {
        self.extract_to_handle_with_checksum(offset, h_file_out, verify, on_progress, None)
    }

    /// Same as [`Self::extract_to_handle`], optionally feeding all extracted bytes into a
    /// streaming [`PeChecksum`] accumulator (used by `WriteUninstaller`).
    pub fn extract_to_handle_with_checksum(
        &mut self,
        offset: i32,
        h_file_out: HANDLE,
        verify: SolidVerifyCtx,
        on_progress: Option<&mut dyn FnMut(u32)>,
        checksum: Option<&mut PeChecksum>,
    ) -> Result<usize, i32> {
        let mut sink = ExtractSink::Handle {
            handle: h_file_out,
            checksum,
        };
        self.extract_entry(offset, &mut sink, verify, on_progress)
    }

    fn extract_entry(
        &mut self,
        offset: i32,
        sink: &mut ExtractSink<'_>,
        verify: SolidVerifyCtx,
        #[allow(unused_mut)] mut on_progress: Option<&mut dyn FnMut(u32)>,
    ) -> Result<usize, i32> {
        #[cfg(not(any(feature = "solid", feature = "all-codecs")))]
        let _ = verify;
        if self.io_buf.len() < IO_BUF_SIZE {
            self.io_buf.resize(IO_BUF_SIZE, 0);
        }
        let io_buf = &mut self.io_buf;

        match &mut self.mode {
            #[cfg(any(not(feature = "solid"), feature = "all-codecs"))]
            DataBlockMode::NonSolid {
                datablock_start,
                payload_end,
                cursor,
                method,
                decoder,
                progress_bytes,
            } => {
                let abs_off = if offset >= 0 {
                    datablock_start.checked_add(offset as u64).ok_or(-3)?
                } else {
                    *cursor
                };
                let data_start = abs_off.checked_add(4).ok_or(-3)?;
                if data_start > *payload_end {
                    return Err(-3);
                }
                let mut prefix_bytes = [0u8; 4];
                self.source
                    .read_exact_at(abs_off, &mut prefix_bytes)
                    .map_err(|_| -3)?;
                let ch = ChunkHeader::from_u32(u32::from_le_bytes(prefix_bytes));
                let data_end = data_start.checked_add(ch.len as u64).ok_or(-3)?;
                if data_end > *payload_end {
                    return Err(-3);
                }
                *cursor = data_end;

                if !ch.compressed {
                    let mut left = match sink.slice_cap() {
                        Some(cap) => (ch.len as usize).min(cap),
                        None => ch.len as usize,
                    };
                    let mut cur_off = data_start;
                    let mut total = 0usize;
                    while left > 0 {
                        let to_read = left.min(io_buf.len());
                        self.source
                            .read_exact_at(cur_off, &mut io_buf[..to_read])
                            .map_err(|_| -3)?;
                        sink.write_chunk(&io_buf[..to_read])?;
                        cur_off += to_read as u64;
                        total += to_read;
                        left -= to_read;
                    }
                    return Ok(total);
                }

                let chosen_method = if let Some(m) = *method {
                    m
                } else {
                    // Auto-detect codec on first compressed datablock chunk (when header was uncompressed).
                    let max_decode = sink.slice_cap().unwrap_or(MAX_NON_SOLID_ENTRY_LEN);
                    let mut found = None;
                    for cand in enabled_codecs() {
                        if cand == CompressionMethod::None {
                            continue;
                        }
                        let bounded =
                            BoundedSource::new(self.source.clone(), data_start, data_end, None);
                        let Ok(mut dec) = NsisDecoder::new(bounded, cand) else {
                            continue;
                        };
                        let mut decoded = Vec::new();
                        let mut ok = true;
                        loop {
                            let rem = max_decode.saturating_sub(decoded.len());
                            if rem == 0 {
                                // For Slice sink we already filled capacity; otherwise enforce cap.
                                if sink.slice_cap().is_some() {
                                    break;
                                }
                                let mut probe = [0u8; 1];
                                match dec.read(&mut probe) {
                                    Ok(0) => break,
                                    _ => {
                                        ok = false;
                                        break;
                                    }
                                }
                            }
                            let want = rem.min(io_buf.len());
                            match dec.read(&mut io_buf[..want]) {
                                Ok(0) => break,
                                Ok(n) => decoded.extend_from_slice(&io_buf[..n]),
                                Err(_) => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok {
                            *method = Some(cand);
                            *decoder = Some(dec);
                            sink.write_chunk(&decoded)?;
                            if let Some(ref mut cb) = on_progress {
                                cb(100);
                            }
                            found = Some(decoded.len());
                            break;
                        }
                    }
                    return found.ok_or(-4);
                };

                progress_bytes.store(0, Ordering::Relaxed);
                let counter = on_progress.as_ref().map(|_| progress_bytes.clone());
                let bounded = BoundedSource::new(self.source.clone(), data_start, data_end, counter);
                let dec = prepare_non_solid_decoder(decoder, bounded, chosen_method)?;
                let total_in = (ch.len as u64).max(1);
                let mut total_written = 0usize;
                let mut last_tick = unsafe { GetTickCount() };
                let max_out = sink.slice_cap().unwrap_or(MAX_NON_SOLID_ENTRY_LEN);
                loop {
                    if sink.is_slice_full() {
                        break;
                    }
                    let n = dec.read(&mut io_buf[..]).map_err(|_| -4)?;
                    if let Some(ref mut cb) = on_progress {
                        let now = unsafe { GetTickCount() };
                        if now.wrapping_sub(last_tick) > 200 || n == 0 {
                            let cur_in = progress_bytes.load(Ordering::Relaxed);
                            let pct = ((cur_in.min(total_in) * 100) / total_in) as u32;
                            cb(pct);
                            last_tick = now;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                    total_written = total_written.checked_add(n).ok_or(-4)?;
                    if sink.slice_cap().is_none() && total_written > max_out {
                        return Err(-4);
                    }
                    sink.write_chunk(&io_buf[..n])?;
                }
                Ok(if let ExtractSink::Slice { written, .. } = sink {
                    *written
                } else {
                    total_written
                })
            }
            #[cfg(any(feature = "solid", feature = "all-codecs"))]
            DataBlockMode::Solid {
                decoder,
                cache,
                dbd_size,
                dbd_pos,
                ..
            } => {
                if offset >= 0 {
                    *dbd_pos = offset as u64;
                }

                // If jumping forward past the solid frontier, advance exactly to `*dbd_pos`.
                if *dbd_pos > *dbd_size {
                    ensure_solid_data(decoder, cache, dbd_size, *dbd_pos, verify, None, io_buf)?;
                }

                // Read 4-byte entry length (teeing directly at frontier when `*dbd_pos == *dbd_size`).
                let mut len_bytes = [0u8; 4];
                if *dbd_pos == *dbd_size {
                    read_exact_solid(decoder, &mut len_bytes)?;
                    cache.append_at(*dbd_size, &len_bytes).map_err(|_| -2)?;
                    *dbd_size += 4;
                    *dbd_pos += 4;
                } else {
                    let len_end = dbd_pos.checked_add(4).ok_or(-3)?;
                    ensure_solid_data(decoder, cache, dbd_size, len_end, verify, None, io_buf)?;
                    cache
                        .read_exact_at(*dbd_pos, &mut len_bytes)
                        .map_err(|_| -3)?;
                    *dbd_pos = len_end;
                }

                let raw_len = u32::from_le_bytes(len_bytes);
                if (raw_len & COMPRESSED_FLAG) != 0 {
                    return Err(-4);
                }
                let mut left = raw_len as usize;
                let _target = dbd_pos.checked_add(left as u64).ok_or(-3)?;
                let mut total = 0usize;

                // Part A: serve any already-cached prefix from `SolidCache`.
                if *dbd_pos < *dbd_size && left > 0 {
                    let mut cached_rem = (*dbd_size - *dbd_pos).min(left as u64) as usize;
                    while cached_rem > 0 {
                        if sink.is_slice_full() {
                            *dbd_pos += cached_rem as u64;
                            left -= cached_rem;
                            break;
                        }
                        let chunk = cached_rem.min(io_buf.len());
                        cache
                            .read_exact_at(*dbd_pos, &mut io_buf[..chunk])
                            .map_err(|_| -3)?;
                        sink.write_chunk(&io_buf[..chunk])?;
                        *dbd_pos += chunk as u64;
                        total += chunk;
                        left -= chunk;
                        cached_rem -= chunk;
                    }
                }

                // Part B: at the frontier (`*dbd_pos == *dbd_size`), tee decompressed bytes
                // directly to BOTH `SolidCache` and `sink` with zero temp-file readback!
                if left > 0 {
                    let mut ver_dlg =
                        VerifyDialog::new(verify.hinstance, 500, verify.show_verify_dlg, true);
                    let needed = (left as u64).max(1);
                    let mut produced = 0u64;
                    let mut last_tick = unsafe { GetTickCount() };
                    while left > 0 {
                        let to_read = left.min(io_buf.len());
                        let n = decoder.read(&mut io_buf[..to_read]).map_err(|_| -3)?;
                        if n == 0 {
                            return Err(-3);
                        }
                        cache.append_at(*dbd_size, &io_buf[..n]).map_err(|_| -2)?;
                        if !sink.is_slice_full() {
                            sink.write_chunk(&io_buf[..n])?;
                        }
                        *dbd_size += n as u64;
                        *dbd_pos += n as u64;
                        left -= n;
                        total += n;
                        produced += n as u64;

                        if verify.show_verify_dlg {
                            ver_dlg.update(produced, needed);
                        } else if let Some(ref mut cb) = on_progress {
                            let now = unsafe { GetTickCount() };
                            if now.wrapping_sub(last_tick) > 200 || left == 0 {
                                let pct = ((produced.min(needed) * 100) / needed) as u32;
                                cb(pct);
                                last_tick = now;
                            }
                        }
                    }
                }

                Ok(if let ExtractSink::Slice { written, .. } = sink {
                    *written
                } else {
                    total
                })
            }
        }
    }
}

#[cfg(any(feature = "solid", feature = "all-codecs"))]
fn read_exact_solid(
    decoder: &mut NsisDecoder<BoundedSource>,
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

/// Ensures at least `target_size` uncompressed solid datablock bytes are cached (`__ensuredata`),
/// stopping at exact `target_size` so subsequent sequential reads stay on the zero-readback frontier.
#[cfg(any(feature = "solid", feature = "all-codecs"))]
fn ensure_solid_data(
    decoder: &mut NsisDecoder<BoundedSource>,
    cache: &mut SolidCache,
    dbd_size: &mut u64,
    target_size: u64,
    verify: SolidVerifyCtx,
    mut on_progress: Option<&mut dyn FnMut(u32)>,
    io_buf: &mut [u8],
) -> Result<(), i32> {
    if *dbd_size >= target_size {
        return Ok(());
    }
    let mut ver_dlg = VerifyDialog::new(verify.hinstance, 500, verify.show_verify_dlg, true);
    let needed = target_size.saturating_sub(*dbd_size).max(1);
    let mut produced = 0u64;
    let mut last_tick = unsafe { GetTickCount() };
    while *dbd_size < target_size {
        let want = (target_size - *dbd_size).min(io_buf.len() as u64) as usize;
        let n = decoder.read(&mut io_buf[..want]).map_err(|_| -3)?;
        if n == 0 {
            return Err(-3);
        }
        cache.append_at(*dbd_size, &io_buf[..n]).map_err(|_| -2)?;
        *dbd_size += n as u64;
        produced += n as u64;
        if verify.show_verify_dlg {
            ver_dlg.update(produced, needed);
        } else if let Some(ref mut cb) = on_progress {
            let now = unsafe { GetTickCount() };
            if now.wrapping_sub(last_tick) > 200 || *dbd_size >= target_size {
                let pct = ((produced.min(needed) * 100) / needed) as u32;
                cb(pct);
                last_tick = now;
            }
        }
    }
    Ok(())
}

/// Result of `load_headers_from_source` / `load_headers_from_exe`.
pub struct LoadedInstaller {
    pub first_header: FirstHeader,
    pub blocks: ParsedHeaderBlocks,
    pub datablock: DataBlockReader,
    pub effective_flags: u32,
}

/// Opens the currently running executable with `FILE_FLAG_SEQUENTIAL_SCAN` and NSIS's retry loop
/// on `ERROR_SHARING_VIOLATION`, then loads, verifies, and parses the installer overlay.
pub fn load_headers_from_exe(
    exe_path: &str,
    cl_flags: u32,
    hinstance: HMODULE,
    temp_dir: &str,
    silent_cmdline: bool,
) -> Result<LoadedInstaller, StubFormatError> {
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
        return Err(StubFormatError::CannotOpenSelf);
    }

    if h_file == INVALID_HANDLE_VALUE {
        return Err(StubFormatError::CannotOpenSelf);
    }

    load_headers_from_source(
        ImageSource::from_handle(h_file),
        cl_flags,
        hinstance,
        Some(temp_dir),
        silent_cmdline,
    )
}

/// Scans `source` in 64 KiB chunks for a 512-byte aligned `FirstHeader`, verifies CRC32 via
/// `ntdll!RtlComputeCrc32` (unless disabled or `/NCRC`), decompresses the header block, parses
/// all 7 header blocks, and prepares `DataBlockReader`.
pub fn load_headers_from_source(
    source: ImageSource,
    mut cl_flags: u32,
    hinstance: HMODULE,
    temp_dir: Option<&str>,
    silent_cmdline: bool,
) -> Result<LoadedInstaller, StubFormatError> {
    let total_len = source.len()?;
    if total_len < (OVERLAY_ALIGNMENT + FIRST_HEADER_SIZE) as u64 {
        return Err(StubFormatError::InvalidCrc);
    }

    let rtl_crc = resolve_rtl_compute_crc32();
    let mut ver_dlg = VerifyDialog::new(hinstance, 1000, !silent_cmdline, false);
    let mut crc: u32 = 0;
    let mut do_crc = false;
    let mut file_hdr_size: u64 = 0;
    let mut first_header: Option<FirstHeader> = None;
    let mut crc_end: u64 = 0;

    let mut pos: u64 = 0;
    let mut buf = vec![0u8; IO_BUF_SIZE];

    // Phase 1: Scan in 64 KiB chunks (aligned to 512 B) for `FirstHeader`, accumulating CRC32
    // for all bytes >= 512 along the way.
    while pos < total_len {
        let to_read = (total_len - pos).min(IO_BUF_SIZE as u64) as usize;
        if source.read_exact_at(pos, &mut buf[..to_read]).is_err() {
            ver_dlg.close();
            return Err(StubFormatError::InvalidCrc);
        }

        let mut found_here = false;
        let mut off = 0usize;
        while off + FIRST_HEADER_SIZE <= to_read {
            let abs_off = pos + off as u64;
            // Offset 0 is never a valid overlay start in NSIS.
            if abs_off >= OVERLAY_ALIGNMENT as u64 {
                if let Ok(fh) = FirstHeader::from_le_bytes(&buf[off..off + FIRST_HEADER_SIZE]) {
                    if fh.is_valid() {
                        let rem_from_fh = total_len - abs_off;
                        if (fh.length_of_all_following_data as u64) > rem_from_fh {
                            ver_dlg.close();
                            return Err(StubFormatError::InvalidCrc);
                        }

                        file_hdr_size = abs_off;
                        cl_flags |= fh.flags;
                        first_header = Some(fh);
                        found_here = true;

                        let force_crc = (cl_flags & FH_FLAGS_FORCE_CRC) != 0;
                        let no_crc = (cl_flags & FH_FLAGS_NO_CRC) != 0;
                        if !force_crc && no_crc {
                            break;
                        }

                        do_crc = true;
                        if fh.length_of_all_following_data
                            < (FIRST_HEADER_SIZE + CRC32_TRAILER_SIZE) as u32
                        {
                            ver_dlg.close();
                            return Err(StubFormatError::InvalidCrc);
                        }
                        crc_end = file_hdr_size
                            + (fh.length_of_all_following_data as u64)
                            - (CRC32_TRAILER_SIZE as u64);

                        let chunk_end = pos + to_read as u64;
                        let hash_lo = pos.max(CRC_SKIP_PREFIX_BYTES as u64);
                        let hash_hi = chunk_end.min(crc_end);
                        if hash_lo < hash_hi {
                            let s = (hash_lo - pos) as usize;
                            let e = (hash_hi - pos) as usize;
                            crc = compute_crc32_with(rtl_crc, crc, &buf[s..e]);
                        }
                        pos = chunk_end.min(crc_end);
                        break;
                    }
                }
            }
            off += OVERLAY_ALIGNMENT;
        }

        if found_here {
            break;
        }

        let skip = (CRC_SKIP_PREFIX_BYTES as u64).saturating_sub(pos) as usize;
        if skip < to_read {
            crc = compute_crc32_with(rtl_crc, crc, &buf[skip..to_read]);
        }
        pos += to_read as u64;
    }

    // Phase 2: Finish streaming CRC32 over remaining payload bytes up to `crc_end`.
    if do_crc {
        while pos < crc_end {
            let to_read = (crc_end - pos).min(IO_BUF_SIZE as u64) as usize;
            if source.read_exact_at(pos, &mut buf[..to_read]).is_err() {
                ver_dlg.close();
                return Err(StubFormatError::InvalidCrc);
            }
            if (cl_flags & FH_FLAGS_SILENT) == 0 && !silent_cmdline {
                ver_dlg.update(pos, total_len);
            }
            crc = compute_crc32_with(rtl_crc, crc, &buf[..to_read]);
            pos += to_read as u64;
        }
    }

    ver_dlg.close();

    let fh = first_header.ok_or(StubFormatError::InvalidCrc)?;

    if do_crc {
        let mut fcrc_bytes = [0u8; 4];
        source
            .read_exact_at(crc_end, &mut fcrc_bytes)
            .map_err(|_| StubFormatError::InvalidCrc)?;
        let fcrc = u32::from_le_bytes(fcrc_bytes);
        if crc != fcrc {
            return Err(StubFormatError::InvalidCrc);
        }
    }

    // Defense-in-depth bounds checks on header size and stub PE prefix length.
    if fh.length_of_header == 0 || fh.length_of_header > MAX_HEADER_LEN {
        return Err(StubFormatError::InvalidCrc);
    }
    let file_hdr_size_u32 = u32::try_from(file_hdr_size).map_err(|_| StubFormatError::InvalidCrc)?;

    let payload_start = file_hdr_size
        .checked_add(FIRST_HEADER_SIZE as u64)
        .ok_or(StubFormatError::InvalidCrc)?;
    let crc_tail = if fh.has_crc() {
        CRC32_TRAILER_SIZE as u64
    } else {
        0
    };
    let payload_end = file_hdr_size
        .checked_add(fh.length_of_all_following_data as u64)
        .and_then(|end| end.checked_sub(crc_tail))
        .ok_or(StubFormatError::InvalidCrc)?;
    if payload_end < payload_start {
        return Err(StubFormatError::InvalidCrc);
    }

    let (blocks, datablock) = probe_and_open_payload(
        source,
        file_hdr_size_u32,
        payload_start,
        payload_end,
        &fh,
        temp_dir,
        buf,
    )?;

    Ok(LoadedInstaller {
        first_header: fh,
        blocks,
        datablock,
        effective_flags: cl_flags,
    })
}

/// Attempts to open a non-solid payload (`[u32 chunk_hdr][header_bytes][datablock...]`).
#[cfg(any(not(feature = "solid"), feature = "all-codecs"))]
fn try_open_non_solid(
    source: &ImageSource,
    file_hdr_size: u32,
    payload_start: u64,
    payload_end: u64,
    expected_hdr_len: usize,
    codecs: &[CompressionMethod],
    io_buf: &mut Option<Vec<u8>>,
) -> Option<(ParsedHeaderBlocks, DataBlockReader)> {
    let data_start = payload_start.checked_add(4)?;
    if data_start > payload_end {
        return None;
    }
    let mut prefix_bytes = [0u8; 4];
    source.read_exact_at(payload_start, &mut prefix_bytes).ok()?;
    let ch = parse_chunk_header(&prefix_bytes).ok()?;
    let data_end = data_start.checked_add(ch.len as u64)?;
    if data_end > payload_end {
        return None;
    }

    let (blocks, method, cached_dec) = if !ch.compressed {
        if ch.len as usize != expected_hdr_len {
            return None;
        }
        let hdr = source.read_vec_at(data_start, expected_hdr_len).ok()?;
        let blocks = parse_header_blocks(&hdr).ok()?;
        let single_codec = if codecs.len() == 1 {
            Some(codecs[0])
        } else {
            None
        };
        (blocks, single_codec, None)
    } else {
        let mut decoded_hdr = None;
        let mut hdr = vec![0u8; expected_hdr_len];
        for &m in codecs {
            if m == CompressionMethod::None {
                continue;
            }
            let bounded = BoundedSource::new(source.clone(), data_start, data_end, None);
            let Ok(mut dec) = NsisDecoder::new(bounded, m) else {
                continue;
            };
            if dec.read_exact(&mut hdr).is_err() {
                continue;
            }
            // Verify stream reached clean EOF with no trailing uncompressed bytes.
            let mut extra = [0u8; 1];
            if dec.read(&mut extra).unwrap_or(1) != 0 {
                continue;
            }
            if let Ok(blocks) = parse_header_blocks(&hdr) {
                // Keep reusable decoder (Zlib/Bzip2) for the first datablock chunk.
                let reusable = matches!(m, CompressionMethod::Zlib | CompressionMethod::Bzip2)
                    .then_some(dec);
                decoded_hdr = Some((blocks, Some(m), reusable));
                break;
            }
        }
        decoded_hdr?
    };

    let reader = DataBlockReader {
        file_hdr_size,
        source: source.clone(),
        mode: DataBlockMode::NonSolid {
            datablock_start: data_end,
            payload_end,
            cursor: data_end,
            method,
            decoder: cached_dec,
            progress_bytes: Arc::new(AtomicU64::new(0)),
        },
        io_buf: io_buf.take().unwrap_or_else(|| vec![0u8; IO_BUF_SIZE]),
    };
    Some((blocks, reader))
}

/// Attempts to open a solid (`NSIS_COMPRESS_WHOLE`) payload directly from `BoundedSource`
/// with zero `probe_len` truncation and zero double-decoding: the winning decoder and
/// parsed header blocks are retained directly.
#[cfg(any(feature = "solid", feature = "all-codecs"))]
#[allow(clippy::too_many_arguments)]
fn try_open_solid(
    source: &ImageSource,
    file_hdr_size: u32,
    payload_start: u64,
    payload_end: u64,
    fh: &FirstHeader,
    codecs: &[CompressionMethod],
    temp_dir: Option<&str>,
    io_buf: &mut Option<Vec<u8>>,
) -> Result<Option<(ParsedHeaderBlocks, DataBlockReader)>, StubFormatError> {
    let expected_hdr_len = fh.length_of_header as usize;

    // Single-codec stubs stream directly with their compiled codec; `all-codecs` probes
    // each compiled codec (plus `None`) by rewinding a fresh `BoundedSource` on failure.
    let mut candidates = codecs.to_vec();
    if cfg!(feature = "all-codecs") && !candidates.contains(&CompressionMethod::None) {
        candidates.push(CompressionMethod::None);
    }

    let mut hdr = vec![0u8; expected_hdr_len];
    for m in candidates {
        let bounded = BoundedSource::new(source.clone(), payload_start, payload_end, None);
        let Ok(mut decoder) = NsisDecoder::new(bounded, m) else {
            continue;
        };
        let mut len_buf = [0u8; 4];
        if decoder.read_exact(&mut len_buf).is_err() {
            continue;
        }
        if u32::from_le_bytes(len_buf) != fh.length_of_header {
            continue;
        }
        if decoder.read_exact(&mut hdr).is_err() {
            continue;
        }
        let Ok(blocks) = parse_header_blocks(&hdr) else {
            continue;
        };

        #[cfg(test)]
        let is_mem = source.is_memory();
        #[cfg(not(test))]
        let is_mem = false;
        let cache = match temp_dir {
            Some(dir) if !is_mem => SolidCache::new_temp_file(dir)?,
            _ => SolidCache::Memory(Vec::new()),
        };

        let reader = DataBlockReader {
            file_hdr_size,
            source: source.clone(),
            mode: DataBlockMode::Solid {
                decoder,
                cache,
                dbd_size: 0,
                dbd_pos: 0,
                #[cfg(test)]
                method: m,
            },
            io_buf: io_buf.take().unwrap_or_else(|| vec![0u8; IO_BUF_SIZE]),
        };
        return Ok(Some((blocks, reader)));
    }

    Ok(None)
}

/// Probes non-solid vs solid framing and compiled-in compression codecs to decompress the NSIS
/// header block and construct a ready `DataBlockReader`.
fn probe_and_open_payload(
    source: ImageSource,
    file_hdr_size: u32,
    payload_start: u64,
    payload_end: u64,
    fh: &FirstHeader,
    temp_dir: Option<&str>,
    io_buf: Vec<u8>,
) -> Result<(ParsedHeaderBlocks, DataBlockReader), StubFormatError> {
    #[cfg(not(any(feature = "solid", feature = "all-codecs")))]
    let _ = temp_dir;
    #[cfg(any(not(feature = "solid"), feature = "all-codecs"))]
    let expected_hdr_len = fh.length_of_header as usize;
    let codecs = enabled_codecs();
    let mut io_buf = Some(io_buf);

    #[cfg(not(feature = "solid"))]
    if let Some(res) = try_open_non_solid(
        &source,
        file_hdr_size,
        payload_start,
        payload_end,
        expected_hdr_len,
        &codecs,
        &mut io_buf,
    ) {
        return Ok(res);
    }

    #[cfg(any(feature = "solid", feature = "all-codecs"))]
    if let Some(res) = try_open_solid(
        &source,
        file_hdr_size,
        payload_start,
        payload_end,
        fh,
        &codecs,
        temp_dir,
        &mut io_buf,
    )? {
        return Ok(res);
    }

    #[cfg(all(feature = "solid", feature = "all-codecs"))]
    if let Some(res) = try_open_non_solid(
        &source,
        file_hdr_size,
        payload_start,
        payload_end,
        expected_hdr_len,
        &codecs,
        &mut io_buf,
    ) {
        return Ok(res);
    }

    Err(StubFormatError::InvalidCrc)
}

/// Parses an uncompressed NSIS header buffer (`CommonHeader` + all blocks) for the target
/// architecture pointer width (`32`-bit vs `64`-bit) and character mode (Unicode vs ANSI)
/// using the shared checked `rsis::format::ParsedHeaderBlocks::parse`.
pub fn parse_header_blocks(bytes: &[u8]) -> Result<ParsedHeaderBlocks, StubFormatError> {
    Ok(ParsedHeaderBlocks::parse(
        bytes,
        cfg!(target_pointer_width = "64"),
        IS_UNICODE,
    )?)
}

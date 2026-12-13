//! NSIS overlay loader, CRC32 verifier, header block parser, and solid/non-solid datablock reader.
//!
//! Faithful Rust port of `ref/nsis/Source/exehead/fileform.c` supporting:
//! - 512-byte aligned `FirstHeader` discovery
//! - Streaming CRC32 verification with `IDD_VERIFY` progress dialog (when UI active & not silent)
//! - Single-codec feature builds (`zlib`, `bzip2`, `lzma`, `solid`) AND `all-codecs` auto-detection
//! - Both non-solid (`_dodecomp` random-access chunk extraction) and solid (`__ensuredata` incremental
//!   temp-file or memory streaming) datablock extraction
//! - Exact 32-bit (`COMMON_HEADER_SIZE`, `CTLCOLORS_SIZE_32`) and 64-bit (`COMMON_HEADER_SIZE_64`,
//!   `CTLCOLORS_SIZE_64`) block parsing

use std::fmt;
use std::fs::File;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use rsis::compress::{
    decompress_raw, parse_chunk_header, ChunkHeader, CompressionMethod, NsisDecoder,
    COMPRESSED_FLAG,
};
use rsis::format::{
    nsis_crc32, BgFont, BlockKind, CommonHeader, CtlColors, Entry, FirstHeader, LangTable, Page,
    Section, COMMON_HEADER_SIZE, COMMON_HEADER_SIZE_64, CRC32_TRAILER_SIZE, CRC_SKIP_PREFIX_BYTES,
    CTLCOLORS_SIZE_32, CTLCOLORS_SIZE_64, ENTRY_SIZE, FH_FLAGS_FORCE_CRC, FH_FLAGS_NO_CRC,
    FH_FLAGS_SILENT, FIRST_HEADER_SIZE, LANG_TABLE_HEADER_SIZE, OVERLAY_ALIGNMENT, PAGE_SIZE,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HMODULE, HWND, INVALID_HANDLE_VALUE, LPARAM, WPARAM,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE, OPEN_EXISTING,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::System::Threading::Sleep;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateDialogParamW, DestroyWindow, KillTimer, SetDlgItemTextW, SetTimer, SetWindowTextW,
    ShowWindow, SW_SHOW, WM_INITDIALOG, WM_TIMER,
};

use crate::resource_ids::{
    IDC_STR, IDD_VERIFY, MSG_CANT_OPEN_SELF, MSG_ERROR_WRITING_TEMP, MSG_INVALID_CRC,
    MSG_UNPACKING_FMT, MSG_VERIFYING_FMT,
};
use crate::tchar::{to_wide, IS_UNICODE};
use crate::win32_util::{message_loop, my_get_temp_file_name, my_open_file, my_write_file};

/// Errors produced when loading or extracting an NSIS installer payload.
#[derive(Debug)]
pub enum StubFormatError {
    CannotOpenSelf,
    InvalidCrc,
    ErrorWritingTemp,
    Decompress(String),
    Format(rsis::format::FormatError),
    Io(io::Error),
}

impl fmt::Display for StubFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CannotOpenSelf => f.write_str("failed to open installer executable"),
            Self::InvalidCrc => f.write_str("installer integrity check failed"),
            Self::ErrorWritingTemp => f.write_str("error writing temporary file"),
            Self::Decompress(msg) => write!(f, "decompression error: {msg}"),
            Self::Format(e) => write!(f, "header format error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for StubFormatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Format(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<rsis::format::FormatError> for StubFormatError {
    fn from(err: rsis::format::FormatError) -> Self {
        Self::Format(err)
    }
}

impl From<io::Error> for StubFormatError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl StubFormatError {
    /// Maps an error to the canonical NSIS startup error message string.
    pub fn nsis_message(&self) -> &'static str {
        match self {
            Self::CannotOpenSelf => MSG_CANT_OPEN_SELF,
            Self::ErrorWritingTemp => MSG_ERROR_WRITING_TEMP,
            _ => MSG_INVALID_CRC,
        }
    }
}

/// All parsed structures from an uncompressed NSIS header buffer.
#[derive(Debug, Clone)]
pub struct ParsedHeaderBlocks {
    pub header: CommonHeader,
    pub pages: Vec<Page>,
    pub sections: Vec<Section>,
    pub entries: Vec<Entry>,
    pub strings_raw: Vec<u8>,
    pub lang_tables: Vec<LangTable>,
    pub ctl_colors: Vec<CtlColors>,
    pub bg_font: Option<BgFont>,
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

// Progress state for the modal-less `IDD_VERIFY` dialog (`verProc` in `fileform.c`).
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
        let text = format!("{prefix}{pct}%");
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
            hwnd: std::ptr::null_mut(),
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
                        std::ptr::null_mut(),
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
            self.hwnd = std::ptr::null_mut();
        }
    }
}

impl Drop for VerifyDialog {
    fn drop(&mut self) {
        self.close();
    }
}

/// Backing read+seek source for an installer image (file on disk or in-memory buffer for tests).
pub enum ImageSource {
    File(File),
    #[cfg(test)]
    Memory(Cursor<Vec<u8>>),
}

impl ImageSource {
    pub fn len(&mut self) -> io::Result<u64> {
        match self {
            Self::File(f) => f.metadata().map(|m| m.len()),
            #[cfg(test)]
            Self::Memory(c) => Ok(c.get_ref().len() as u64),
        }
    }

    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.seek(SeekFrom::Start(offset))?;
        self.read_exact(buf)
    }

    pub fn read_vec_at(&mut self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        self.read_at(offset, &mut buf)?;
        Ok(buf)
    }

    /// Reads bytes `0..len` from the start of the installer image (stub PE for `WriteUninstaller`).
    pub fn read_prefix(&mut self, len: usize) -> io::Result<Vec<u8>> {
        self.read_vec_at(0, len)
    }
}

impl Read for ImageSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::File(f) => f.read(buf),
            #[cfg(test)]
            Self::Memory(c) => c.read(buf),
        }
    }
}

impl Seek for ImageSource {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Self::File(f) => f.seek(pos),
            #[cfg(test)]
            Self::Memory(c) => c.seek(pos),
        }
    }
}

/// Bounded `Read` wrapper reading a fixed slice of an `ImageSource` (used by solid decoder).
pub struct BoundedSource {
    source: ImageSource,
    pos: u64,
    end: u64,
}

impl BoundedSource {
    fn new(mut source: ImageSource, start: u64, end: u64) -> io::Result<Self> {
        source.seek(SeekFrom::Start(start))?;
        Ok(Self {
            source,
            pos: start,
            end,
        })
    }
}

impl Read for BoundedSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.end {
            return Ok(0);
        }
        let max_len = ((self.end - self.pos) as usize).min(buf.len());
        let n = self.source.read(&mut buf[..max_len])?;
        self.pos += n as u64;
        Ok(n)
    }
}

/// Backing cache for incrementally decompressed solid datablock bytes (`dbd_hFile` in `fileform.c`).
enum SolidCache {
    File(File),
    Memory(Vec<u8>),
}

impl SolidCache {
    fn new_temp_file(temp_dir: &str) -> Result<Self, StubFormatError> {
        let path = my_get_temp_file_name(temp_dir).ok_or(StubFormatError::ErrorWritingTemp)?;
        let wide = to_wide(&path);
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(StubFormatError::ErrorWritingTemp);
        }
        let file = unsafe { File::from_raw_handle(h as _) };
        Ok(Self::File(file))
    }

    fn append(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::File(f) => {
                f.seek(SeekFrom::End(0))?;
                f.write_all(data)
            }
            Self::Memory(v) => {
                v.extend_from_slice(data);
                Ok(())
            }
        }
    }

    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::File(f) => {
                f.seek(SeekFrom::Start(offset))?;
                f.read_exact(buf)
            }
            Self::Memory(v) => {
                let start = offset as usize;
                let end = start + buf.len();
                if end > v.len() {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "solid cache EOF"));
                }
                buf.copy_from_slice(&v[start..end]);
                Ok(())
            }
        }
    }
}

/// Active datablock decompression mode (non-solid random-access vs solid incremental stream).
enum DataBlockMode {
    NonSolid {
        source: ImageSource,
        datablock_start: u64,
        payload_end: u64,
        cursor: u64,
        method: Option<CompressionMethod>,
    },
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
    mode: DataBlockMode,
}

impl DataBlockReader {
    /// Returns the detected/active compression method (if known).
    #[cfg(test)]
    pub fn compression_method(&self) -> Option<CompressionMethod> {
        match &self.mode {
            DataBlockMode::NonSolid { method, .. } => *method,
            DataBlockMode::Solid { method, .. } => Some(*method),
        }
    }

    /// Returns `true` if the installer uses solid (`NSIS_COMPRESS_WHOLE`) compression.
    #[cfg(test)]
    pub fn is_solid(&self) -> bool {
        matches!(self.mode, DataBlockMode::Solid { .. })
    }

    /// Reads stub PE prefix, falling back to `exe_path` for solid mode when needed.
    pub fn read_stub_pe_prefix_with_path(&mut self, exe_path: &str) -> io::Result<Vec<u8>> {
        let len = self.file_hdr_size as usize;
        match &mut self.mode {
            DataBlockMode::NonSolid { source, .. } => {
                let saved = source.stream_position().unwrap_or(0);
                let bytes = source.read_prefix(len)?;
                let _ = source.seek(SeekFrom::Start(saved));
                Ok(bytes)
            }
            DataBlockMode::Solid { .. } => {
                let mut f = File::open(exe_path)?;
                let mut buf = vec![0u8; len];
                f.read_exact(&mut buf)?;
                Ok(buf)
            }
        }
    }

    /// Decompresses a datablock entry into memory (`GetCompressedDataFromDataBlockToMemory`).
    ///
    /// - `offset >= 0`: seeks to datablock-relative `offset`.
    /// - `offset < 0`: reads from current datablock cursor (used after `unicon_data` in `WriteUninstaller`).
    /// - Returns `Ok(bytes_written)` (capped at `out_buf.len()`) or negative NSIS error code (`-3` EOF/read, `-4` decompression).
    pub fn extract_to_memory(&mut self, offset: i32, out_buf: &mut [u8]) -> Result<usize, i32> {
        let data = self.read_entry_vec(offset)?;
        let copy_len = data.len().min(out_buf.len());
        out_buf[..copy_len].copy_from_slice(&data[..copy_len]);
        Ok(copy_len)
    }

    /// Decompresses a datablock entry into a `Vec<u8>`.
    pub fn read_entry_vec(&mut self, offset: i32) -> Result<Vec<u8>, i32> {
        match &mut self.mode {
            DataBlockMode::NonSolid {
                source,
                datablock_start,
                payload_end,
                cursor,
                method,
            } => {
                let abs_off = if offset >= 0 {
                    *datablock_start + (offset as u64)
                } else {
                    *cursor
                };
                if abs_off + 4 > *payload_end {
                    return Err(-3);
                }
                let mut prefix_bytes = [0u8; 4];
                source.read_at(abs_off, &mut prefix_bytes).map_err(|_| -3)?;
                let ch = ChunkHeader::from_u32(u32::from_le_bytes(prefix_bytes));
                let data_start = abs_off + 4;
                let data_end = data_start.saturating_add(ch.len as u64);
                if data_end > *payload_end {
                    return Err(-3);
                }
                let raw = source
                    .read_vec_at(data_start, ch.len as usize)
                    .map_err(|_| -3)?;
                *cursor = data_end;

                if !ch.compressed {
                    return Ok(raw);
                }

                if let Some(m) = *method {
                    return decompress_raw(&raw, m).map_err(|_| -4);
                }

                // Auto-detect codec on first compressed datablock chunk (when header was uncompressed).
                for cand in enabled_codecs() {
                    if cand == CompressionMethod::None {
                        continue;
                    }
                    if let Ok(decoded) = decompress_raw(&raw, cand) {
                        *method = Some(cand);
                        return Ok(decoded);
                    }
                }
                Err(-4)
            }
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
                ensure_solid_data(decoder, cache, dbd_size, *dbd_pos + 4)?;
                let mut len_bytes = [0u8; 4];
                cache
                    .read_exact_at(*dbd_pos, &mut len_bytes)
                    .map_err(|_| -3)?;
                *dbd_pos += 4;
                let raw_len = u32::from_le_bytes(len_bytes);
                if (raw_len & COMPRESSED_FLAG) != 0 {
                    return Err(-4);
                }
                let entry_len = raw_len as u64;
                ensure_solid_data(decoder, cache, dbd_size, *dbd_pos + entry_len)?;
                let mut out = vec![0u8; entry_len as usize];
                cache.read_exact_at(*dbd_pos, &mut out).map_err(|_| -3)?;
                *dbd_pos += entry_len;
                Ok(out)
            }
        }
    }

    /// Decompresses a datablock entry directly to a Win32 file handle (`GetCompressedDataFromDataBlock`),
    /// optionally calling `on_progress(percent)` during large extractions.
    ///
    /// Returns `Ok(bytes_written)` or negative NSIS error code (`-2` write error, `-3` read/EOF, `-4` decompress).
    pub fn extract_to_handle<F>(
        &mut self,
        offset: i32,
        h_file_out: HANDLE,
        mut on_progress: F,
    ) -> Result<usize, i32>
    where
        F: FnMut(u32),
    {
        match &mut self.mode {
            DataBlockMode::NonSolid {
                source,
                datablock_start,
                payload_end,
                cursor,
                method,
            } => {
                let abs_off = if offset >= 0 {
                    *datablock_start + (offset as u64)
                } else {
                    *cursor
                };
                if abs_off + 4 > *payload_end {
                    return Err(-3);
                }
                let mut prefix_bytes = [0u8; 4];
                source.read_at(abs_off, &mut prefix_bytes).map_err(|_| -3)?;
                let ch = ChunkHeader::from_u32(u32::from_le_bytes(prefix_bytes));
                let data_start = abs_off + 4;
                let data_end = data_start.saturating_add(ch.len as u64);
                if data_end > *payload_end {
                    return Err(-3);
                }
                *cursor = data_end;

                if !ch.compressed {
                    let mut left = ch.len as usize;
                    let mut total = 0usize;
                    let mut buf = [0u8; 32768];
                    source.seek(SeekFrom::Start(data_start)).map_err(|_| -3)?;
                    while left > 0 {
                        let to_read = left.min(buf.len());
                        source.read_exact(&mut buf[..to_read]).map_err(|_| -3)?;
                        if !my_write_file(h_file_out, &buf[..to_read]) {
                            return Err(-2);
                        }
                        total += to_read;
                        left -= to_read;
                    }
                    return Ok(total);
                }

                // Determine codec (streaming if known, or probe if unknown).
                let chosen_method = if let Some(m) = *method {
                    m
                } else {
                    let raw = source
                        .read_vec_at(data_start, ch.len as usize)
                        .map_err(|_| -3)?;
                    let mut found = None;
                    for cand in enabled_codecs() {
                        if cand == CompressionMethod::None {
                            continue;
                        }
                        if let Ok(decoded) = decompress_raw(&raw, cand) {
                            *method = Some(cand);
                            if !write_all_handle(h_file_out, &decoded) {
                                return Err(-2);
                            }
                            on_progress(100);
                            found = Some(decoded.len());
                            break;
                        }
                    }
                    return found.ok_or(-4);
                };

                // Stream-decompress chunk from `source` to `h_file_out` with periodic progress updates.
                source.seek(SeekFrom::Start(data_start)).map_err(|_| -3)?;
                let progress_read = std::cell::Cell::new(0u64);
                struct TrackedBounded<'a> {
                    src: &'a mut ImageSource,
                    remaining: u64,
                    read_cell: &'a std::cell::Cell<u64>,
                }
                impl Read for TrackedBounded<'_> {
                    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                        if self.remaining == 0 {
                            return Ok(0);
                        }
                        let max_n = (self.remaining as usize).min(buf.len());
                        let n = self.src.read(&mut buf[..max_n])?;
                        self.remaining -= n as u64;
                        self.read_cell.set(self.read_cell.get() + n as u64);
                        Ok(n)
                    }
                }
                let tracked = TrackedBounded {
                    src: source,
                    remaining: ch.len as u64,
                    read_cell: &progress_read,
                };
                let mut dec = NsisDecoder::new(tracked, chosen_method).map_err(|_| -4)?;
                let mut out_buf = [0u8; 32768];
                let total_in = (ch.len as u64).max(1);
                let mut total_written = 0usize;
                let mut last_tick = unsafe { GetTickCount() };
                loop {
                    let n = dec.read(&mut out_buf).map_err(|_| -4)?;
                    let now = unsafe { GetTickCount() };
                    let cur_in = progress_read.get();
                    if now.wrapping_sub(last_tick) > 200 || n == 0 {
                        let pct = ((cur_in.min(total_in) * 100) / total_in) as u32;
                        on_progress(pct);
                        last_tick = now;
                    }
                    if n == 0 {
                        break;
                    }
                    if !my_write_file(h_file_out, &out_buf[..n]) {
                        return Err(-2);
                    }
                    total_written += n;
                }
                Ok(total_written)
            }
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
                ensure_solid_data(decoder, cache, dbd_size, *dbd_pos + 4)?;
                let mut len_bytes = [0u8; 4];
                cache
                    .read_exact_at(*dbd_pos, &mut len_bytes)
                    .map_err(|_| -3)?;
                *dbd_pos += 4;
                let raw_len = u32::from_le_bytes(len_bytes);
                if (raw_len & COMPRESSED_FLAG) != 0 {
                    return Err(-4);
                }
                let mut left = raw_len as usize;
                let target = *dbd_pos + (left as u64);
                ensure_solid_data_with_progress(
                    decoder,
                    cache,
                    dbd_size,
                    *dbd_pos,
                    target,
                    &mut on_progress,
                )?;

                let mut buf = [0u8; 16384];
                let mut total = 0usize;
                while left > 0 {
                    let chunk = left.min(buf.len());
                    cache
                        .read_exact_at(*dbd_pos, &mut buf[..chunk])
                        .map_err(|_| -3)?;
                    if !my_write_file(h_file_out, &buf[..chunk]) {
                        return Err(-2);
                    }
                    *dbd_pos += chunk as u64;
                    total += chunk;
                    left -= chunk;
                }
                Ok(total)
            }
        }
    }
}

fn write_all_handle(h_file: HANDLE, data: &[u8]) -> bool {
    const CHUNK: usize = 32768;
    for part in data.chunks(CHUNK) {
        if !my_write_file(h_file, part) {
            return false;
        }
    }
    true
}

fn ensure_solid_data(
    decoder: &mut NsisDecoder<BoundedSource>,
    cache: &mut SolidCache,
    dbd_size: &mut u64,
    target_size: u64,
) -> Result<(), i32> {
    if *dbd_size >= target_size {
        return Ok(());
    }
    let mut buf = [0u8; 32768];
    while *dbd_size < target_size {
        let n = decoder.read(&mut buf).map_err(|_| -3)?;
        if n == 0 {
            return Err(-3);
        }
        cache.append(&buf[..n]).map_err(|_| -2)?;
        *dbd_size += n as u64;
    }
    Ok(())
}

fn ensure_solid_data_with_progress<F: FnMut(u32)>(
    decoder: &mut NsisDecoder<BoundedSource>,
    cache: &mut SolidCache,
    dbd_size: &mut u64,
    dbd_pos: u64,
    target_size: u64,
    on_progress: &mut F,
) -> Result<(), i32> {
    if *dbd_size >= target_size {
        return Ok(());
    }
    let needed = target_size.saturating_sub(*dbd_size).max(1);
    let mut produced = 0u64;
    let mut last_tick = unsafe { GetTickCount() };
    let mut buf = [0u8; 32768];
    while *dbd_size < target_size {
        let n = decoder.read(&mut buf).map_err(|_| -3)?;
        if n == 0 {
            return Err(-3);
        }
        cache.append(&buf[..n]).map_err(|_| -2)?;
        *dbd_size += n as u64;
        produced += n as u64;
        let now = unsafe { GetTickCount() };
        if now.wrapping_sub(last_tick) > 200 || *dbd_size >= target_size {
            let pct = ((produced.min(needed) * 100) / needed) as u32;
            on_progress(pct);
            last_tick = now;
        }
    }
    let _ = dbd_pos;
    Ok(())
}

/// Result of `load_headers_from_source` / `load_headers_from_exe`.
pub struct LoadedInstaller {
    pub first_header: FirstHeader,
    pub blocks: ParsedHeaderBlocks,
    pub datablock: DataBlockReader,
    pub effective_flags: u32,
}

/// Opens the currently running executable with NSIS's retry loop on `ERROR_SHARING_VIOLATION`
/// and loads, verifies, and parses the installer overlay.
pub fn load_headers_from_exe(
    exe_path: &str,
    cl_flags: u32,
    hinstance: HMODULE,
    temp_dir: &str,
    silent_cmdline: bool,
) -> Result<LoadedInstaller, StubFormatError> {
    const MAX_RETRIES: u32 = 6;
    const RETRY_WAIT_MS: u32 = 250;

    let mut h_file = INVALID_HANDLE_VALUE;
    for attempt in 0..=MAX_RETRIES {
        h_file = my_open_file(exe_path, GENERIC_READ, OPEN_EXISTING);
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

    let file = unsafe { File::from_raw_handle(h_file as _) };
    let res = load_headers_from_source(
        ImageSource::File(file),
        cl_flags,
        hinstance,
        Some(temp_dir),
        silent_cmdline,
    );
    if res.is_err() {
        // File drops and closes handle automatically
        let _ = CloseHandle;
    }
    res
}

/// Scans `source` for a 512-byte aligned `FirstHeader`, verifies CRC32 (unless disabled or `/NCRC`),
/// decompresses the header block, parses all 7 header blocks, and prepares `DataBlockReader`.
pub fn load_headers_from_source(
    mut source: ImageSource,
    mut cl_flags: u32,
    hinstance: HMODULE,
    temp_dir: Option<&str>,
    silent_cmdline: bool,
) -> Result<LoadedInstaller, StubFormatError> {
    let total_len = source.len()?;
    if total_len < (OVERLAY_ALIGNMENT + FIRST_HEADER_SIZE) as u64 {
        return Err(StubFormatError::InvalidCrc);
    }

    source.seek(SeekFrom::Start(0))?;

    let mut ver_dlg = VerifyDialog::new(hinstance, 1000, !silent_cmdline, false);
    let mut crc: u32 = 0;
    let mut do_crc = false;
    let mut file_hdr_size: u64 = 0;
    let mut first_header: Option<FirstHeader> = None;

    let mut pos: u64 = 0;
    let mut left: u64 = total_len;
    let mut buf = vec![0u8; 32768];

    while left > 0 {
        let chunk_max = if file_hdr_size != 0 {
            32768u64
        } else {
            OVERLAY_ALIGNMENT as u64
        };
        let mut to_read = left.min(chunk_max) as usize;
        if source.read_exact(&mut buf[..to_read]).is_err() {
            ver_dlg.close();
            return Err(StubFormatError::InvalidCrc);
        }

        if file_hdr_size == 0 {
            // Check 512-byte boundary (note: offset 0 is never valid in NSIS because
            // `if (!g_filehdrsize)` sets `g_filehdrsize = m_pos`, so m_pos == 0 would stay 0!)
            if pos >= OVERLAY_ALIGNMENT as u64 && to_read >= FIRST_HEADER_SIZE {
                if let Ok(fh) = FirstHeader::from_le_bytes(&buf[..FIRST_HEADER_SIZE]) {
                    if fh.is_valid() {
                        file_hdr_size = pos;
                        cl_flags |= fh.flags;

                        if (fh.length_of_all_following_data as u64) > left {
                            ver_dlg.close();
                            return Err(StubFormatError::InvalidCrc);
                        }

                        first_header = Some(fh);

                        let force_crc = (cl_flags & FH_FLAGS_FORCE_CRC) != 0;
                        let no_crc = (cl_flags & FH_FLAGS_NO_CRC) != 0;
                        if !force_crc && no_crc {
                            break;
                        }

                        do_crc = true;
                        if fh.length_of_all_following_data < (FIRST_HEADER_SIZE + CRC32_TRAILER_SIZE) as u32
                        {
                            ver_dlg.close();
                            return Err(StubFormatError::InvalidCrc);
                        }
                        left = (fh.length_of_all_following_data as u64) - (CRC32_TRAILER_SIZE as u64);
                        if (to_read as u64) > left {
                            to_read = left as usize;
                        }
                    }
                }
            }
        } else if (cl_flags & FH_FLAGS_SILENT) == 0 && !silent_cmdline {
            ver_dlg.update(pos, total_len);
        }

        // Skip the first 512 bytes from CRC32 (`left < m_length` in `fileform.c`).
        if pos >= CRC_SKIP_PREFIX_BYTES as u64 {
            crc = nsis_crc32(crc, &buf[..to_read]);
        }

        pos += to_read as u64;
        left -= to_read as u64;
    }

    ver_dlg.close();

    let fh = first_header.ok_or(StubFormatError::InvalidCrc)?;

    if do_crc {
        let mut fcrc_bytes = [0u8; 4];
        source
            .read_at(pos, &mut fcrc_bytes)
            .map_err(|_| StubFormatError::InvalidCrc)?;
        let fcrc = u32::from_le_bytes(fcrc_bytes);
        if crc != fcrc {
            return Err(StubFormatError::InvalidCrc);
        }
    }

    let payload_start = file_hdr_size + FIRST_HEADER_SIZE as u64;
    let crc_tail = if fh.has_crc() {
        CRC32_TRAILER_SIZE as u64
    } else {
        0
    };
    let payload_end = file_hdr_size + (fh.length_of_all_following_data as u64) - crc_tail;
    if payload_end < payload_start {
        return Err(StubFormatError::InvalidCrc);
    }

    let (header_bytes, datablock) = probe_and_open_payload(
        source,
        file_hdr_size as u32,
        payload_start,
        payload_end,
        &fh,
        temp_dir,
    )?;

    let blocks = parse_header_blocks(&header_bytes)?;

    Ok(LoadedInstaller {
        first_header: fh,
        blocks,
        datablock,
        effective_flags: cl_flags,
    })
}

/// Probes non-solid vs solid framing and compiled-in compression codecs to decompress the NSIS
/// header block and construct a ready `DataBlockReader`.
fn probe_and_open_payload(
    mut source: ImageSource,
    file_hdr_size: u32,
    payload_start: u64,
    payload_end: u64,
    fh: &FirstHeader,
    temp_dir: Option<&str>,
) -> Result<(Vec<u8>, DataBlockReader), StubFormatError> {
    let expected_hdr_len = fh.length_of_header as usize;
    let payload_len = payload_end - payload_start;
    let codecs = enabled_codecs();
    let prefer_solid = cfg!(feature = "solid");
    let allow_solid = cfg!(any(feature = "solid", feature = "all-codecs"));
    let allow_non_solid = !prefer_solid || cfg!(feature = "all-codecs");

    // Helper closure: try non-solid framing
    let try_non_solid = |source: &mut ImageSource| -> Option<(Vec<u8>, u64, Option<CompressionMethod>)> {
        if payload_len < 4 {
            return None;
        }
        let mut prefix_bytes = [0u8; 4];
        source.read_at(payload_start, &mut prefix_bytes).ok()?;
        let ch = parse_chunk_header(&prefix_bytes).ok()?;
        let data_start = payload_start + 4;
        let data_end = data_start.checked_add(ch.len as u64)?;
        if data_end > payload_end {
            return None;
        }

        if !ch.compressed {
            if ch.len as usize != expected_hdr_len {
                return None;
            }
            let hdr = source.read_vec_at(data_start, expected_hdr_len).ok()?;
            if validate_header_bytes(&hdr) {
                let single_codec = if codecs.len() == 1 {
                    Some(codecs[0])
                } else {
                    None
                };
                return Some((hdr, data_end, single_codec));
            }
            return None;
        }

        let comp = source.read_vec_at(data_start, ch.len as usize).ok()?;
        for &m in &codecs {
            if m == CompressionMethod::None {
                continue;
            }
            if let Ok(hdr) = decompress_raw(&comp, m) {
                if hdr.len() == expected_hdr_len && validate_header_bytes(&hdr) {
                    return Some((hdr, data_end, Some(m)));
                }
            }
        }
        None
    };

    // Helper: try solid framing with a specific codec by reading only the header prefix.
    let probe_solid_method = |source: &mut ImageSource| -> Option<(Vec<u8>, CompressionMethod)> {
        // Test candidate methods (compiled codecs + None) on a bounded slice from payload_start.
        // We read up to min(payload_len, expected_hdr_len * 2 + 65536) bytes for probing, or full payload if smaller.
        let probe_len = payload_len.min((expected_hdr_len as u64).saturating_mul(2).saturating_add(65536)) as usize;
        let sample = source.read_vec_at(payload_start, probe_len).ok()?;

        let mut candidates = codecs.clone();
        if !candidates.contains(&CompressionMethod::None) {
            candidates.push(CompressionMethod::None);
        }

        for m in candidates {
            let cur = Cursor::new(sample.as_slice());
            let Ok(mut dec) = NsisDecoder::new(cur, m) else {
                continue;
            };
            let mut len_buf = [0u8; 4];
            if dec.read_exact(&mut len_buf).is_err() {
                continue;
            }
            let raw_len = u32::from_le_bytes(len_buf);
            if raw_len != fh.length_of_header {
                continue;
            }
            let mut hdr = vec![0u8; expected_hdr_len];
            if dec.read_exact(&mut hdr).is_err() {
                continue;
            }
            if validate_header_bytes(&hdr) {
                return Some((hdr, m));
            }
        }
        None
    };

    // Order of attempts depends on `solid` feature flag.
    if !prefer_solid && allow_non_solid {
        if let Some((hdr, db_start, method)) = try_non_solid(&mut source) {
            let reader = DataBlockReader {
                file_hdr_size,
                mode: DataBlockMode::NonSolid {
                    source,
                    datablock_start: db_start,
                    payload_end,
                    cursor: db_start,
                    method,
                },
            };
            return Ok((hdr, reader));
        }
    }

    if allow_solid {
        if let Some((_probed_hdr, method)) = probe_solid_method(&mut source) {
            #[cfg(test)]
            let is_mem = matches!(source, ImageSource::Memory(_));
            #[cfg(not(test))]
            let is_mem = false;
            let use_memory_cache = is_mem || temp_dir.is_none();
            let cache = if use_memory_cache {
                SolidCache::Memory(Vec::new())
            } else {
                SolidCache::new_temp_file(temp_dir.unwrap())?
            };
            let bounded = BoundedSource::new(source, payload_start, payload_end)?;
            let mut decoder = NsisDecoder::new(bounded, method)
                .map_err(|e| StubFormatError::Decompress(e.to_string()))?;

            let mut len_buf = [0u8; 4];
            decoder
                .read_exact(&mut len_buf)
                .map_err(|_| StubFormatError::InvalidCrc)?;
            let raw_len = u32::from_le_bytes(len_buf);
            if raw_len != fh.length_of_header {
                return Err(StubFormatError::InvalidCrc);
            }
            let mut hdr = vec![0u8; expected_hdr_len];
            decoder
                .read_exact(&mut hdr)
                .map_err(|_| StubFormatError::InvalidCrc)?;

            let reader = DataBlockReader {
                file_hdr_size,
                mode: DataBlockMode::Solid {
                    decoder,
                    cache,
                    dbd_size: 0,
                    dbd_pos: 0,
                    #[cfg(test)]
                    method,
                },
            };
            return Ok((hdr, reader));
        }
    }

    if prefer_solid && allow_non_solid {
        if let Some((hdr, db_start, method)) = try_non_solid(&mut source) {
            let reader = DataBlockReader {
                file_hdr_size,
                mode: DataBlockMode::NonSolid {
                    source,
                    datablock_start: db_start,
                    payload_end,
                    cursor: db_start,
                    method,
                },
            };
            return Ok((hdr, reader));
        }
    }

    Err(StubFormatError::InvalidCrc)
}

/// Quickly checks whether `bytes` is a structurally valid decompressed NSIS header buffer.
pub fn validate_header_bytes(bytes: &[u8]) -> bool {
    parse_header_blocks(bytes).is_ok()
}

/// Parses an uncompressed NSIS header buffer (`CommonHeader` + all blocks) for the target
/// architecture pointer width (`32`-bit vs `64`-bit) and character mode (Unicode vs ANSI).
pub fn parse_header_blocks(bytes: &[u8]) -> Result<ParsedHeaderBlocks, StubFormatError> {
    let header = if cfg!(target_pointer_width = "64") {
        if bytes.len() < COMMON_HEADER_SIZE_64 {
            return Err(StubFormatError::InvalidCrc);
        }
        CommonHeader::from_le_bytes_64(bytes)?
    } else {
        if bytes.len() < COMMON_HEADER_SIZE {
            return Err(StubFormatError::InvalidCrc);
        }
        CommonHeader::from_le_bytes(bytes)?
    };

    let total = bytes.len();
    for kind in BlockKind::ALL {
        if kind == BlockKind::Data {
            continue;
        }
        if (header.block(kind).offset as usize) > total {
            return Err(StubFormatError::InvalidCrc);
        }
    }

    // 1. Pages
    let pages_blk = header.block(BlockKind::Pages);
    let pages_count = pages_blk.num as usize;
    let pages_off = pages_blk.offset as usize;
    let pages_end = pages_off
        .checked_add(pages_count.checked_mul(PAGE_SIZE).ok_or(StubFormatError::InvalidCrc)?)
        .ok_or(StubFormatError::InvalidCrc)?;
    if pages_end > total {
        return Err(StubFormatError::InvalidCrc);
    }
    let mut pages = Vec::with_capacity(pages_count);
    for i in 0..pages_count {
        let start = pages_off + i * PAGE_SIZE;
        pages.push(Page::from_le_bytes(&bytes[start..start + PAGE_SIZE])?);
    }

    // 2. Sections
    let sec_blk = header.block(BlockKind::Sections);
    let sec_count = sec_blk.num as usize;
    let sec_off = sec_blk.offset as usize;
    let sec_sz = Section::serialized_size(IS_UNICODE);
    let sec_end = sec_off
        .checked_add(sec_count.checked_mul(sec_sz).ok_or(StubFormatError::InvalidCrc)?)
        .ok_or(StubFormatError::InvalidCrc)?;
    if sec_end > total {
        return Err(StubFormatError::InvalidCrc);
    }
    let mut sections = Vec::with_capacity(sec_count);
    for i in 0..sec_count {
        let start = sec_off + i * sec_sz;
        sections.push(Section::from_le_bytes(&bytes[start..start + sec_sz], IS_UNICODE)?);
    }

    // 3. Entries
    let ent_blk = header.block(BlockKind::Entries);
    let ent_count = ent_blk.num as usize;
    let ent_off = ent_blk.offset as usize;
    let ent_end = ent_off
        .checked_add(ent_count.checked_mul(ENTRY_SIZE).ok_or(StubFormatError::InvalidCrc)?)
        .ok_or(StubFormatError::InvalidCrc)?;
    if ent_end > total {
        return Err(StubFormatError::InvalidCrc);
    }
    let mut entries = Vec::with_capacity(ent_count);
    for i in 0..ent_count {
        let start = ent_off + i * ENTRY_SIZE;
        entries.push(Entry::from_le_bytes(&bytes[start..start + ENTRY_SIZE])?);
    }

    // 4. Strings (raw byte block from NB_STRINGS.offset to the next block's offset or end of header)
    let str_off = header.block(BlockKind::Strings).offset as usize;
    let str_end = next_block_offset(&header, str_off, total);
    let strings_raw = if str_off <= str_end && str_end <= total {
        bytes[str_off..str_end].to_vec()
    } else if IS_UNICODE {
        vec![0, 0]
    } else {
        vec![0]
    };

    // 5. LangTables
    let lt_blk = header.block(BlockKind::LangTables);
    let lt_count = lt_blk.num as usize;
    let lt_off = lt_blk.offset as usize;
    let lt_sz = header.langtable_size as usize;
    let mut lang_tables = Vec::with_capacity(lt_count);
    if lt_count > 0 {
        if lt_sz < LANG_TABLE_HEADER_SIZE || !(lt_sz - LANG_TABLE_HEADER_SIZE).is_multiple_of(4) {
            return Err(StubFormatError::InvalidCrc);
        }
        let lt_end = lt_off
            .checked_add(lt_count.checked_mul(lt_sz).ok_or(StubFormatError::InvalidCrc)?)
            .ok_or(StubFormatError::InvalidCrc)?;
        if lt_end > total {
            return Err(StubFormatError::InvalidCrc);
        }
        for i in 0..lt_count {
            let start = lt_off + i * lt_sz;
            lang_tables.push(LangTable::from_le_bytes(&bytes[start..start + lt_sz], lt_sz)?);
        }
    }

    // 6. CtlColors
    let cc_blk = header.block(BlockKind::CtlColors);
    let cc_off = cc_blk.offset as usize;
    let cc_end = next_block_offset(&header, cc_off, total);
    let cc_sz = if cfg!(target_pointer_width = "64") {
        CTLCOLORS_SIZE_64
    } else {
        CTLCOLORS_SIZE_32
    };
    let cc_count = if cc_blk.num > 0 {
        cc_blk.num as usize
    } else if cc_end > cc_off {
        (cc_end - cc_off) / cc_sz
    } else {
        0
    };
    let mut ctl_colors = Vec::with_capacity(cc_count);
    for i in 0..cc_count {
        let start = cc_off + i * cc_sz;
        if start + cc_sz > total {
            return Err(StubFormatError::InvalidCrc);
        }
        let c = if cfg!(target_pointer_width = "64") {
            CtlColors::from_le_bytes_64(&bytes[start..start + cc_sz])?
        } else {
            CtlColors::from_le_bytes(&bytes[start..start + cc_sz])?
        };
        ctl_colors.push(c);
    }

    // 7. BgFont
    let bg_off = header.block(BlockKind::BgFont).offset as usize;
    let bg_sz = BgFont::serialized_size(IS_UNICODE);
    let bg_font = if header.has_bg_gradient() && bg_off + bg_sz <= total {
        Some(BgFont::from_le_bytes(&bytes[bg_off..bg_off + bg_sz], IS_UNICODE)?)
    } else {
        None
    };

    Ok(ParsedHeaderBlocks {
        header,
        pages,
        sections,
        entries,
        strings_raw,
        lang_tables,
        ctl_colors,
        bg_font,
    })
}

fn next_block_offset(header: &CommonHeader, cur_off: usize, total: usize) -> usize {
    let mut best = total;
    for kind in BlockKind::ALL {
        if kind == BlockKind::Data {
            continue;
        }
        let off = header.block(kind).offset as usize;
        if off > cur_off && off < best {
            best = off;
        }
    }
    best
}

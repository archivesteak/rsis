//! Zstandard codec: pure-Rust encoding & decoding (`mzstd`).
//!
//! Security hardening: enforces [`MAX_ZSTD_WINDOW_LOG`] (`28`, i.e. 256 MiB) both by validating
//! the RFC 8878 Zstandard frame header BEFORE initializing the decoder AND via `mzstd`
//! [`DecodeLimits`], rejecting zip-bomb window allocations in both `stub` and host builds.

#[cfg(feature = "encode")]
use std::io::Write;
use std::io::{self, Cursor, Read};

#[cfg(feature = "encode")]
use mzstd::{Compressor, EncoderConfig, EncoderSessionOwned, EncoderStatus, Level, Operation, StreamConfig};
use mzstd::{
    DecodeError, DecodeLimits, DecodeOperation, DecoderConfig, DecoderSessionOwned, DecoderStatus,
    Decompressor,
};

use super::error::{map_read_error, CompressError, Result};

/// Default Zstandard compression level (`3`).
pub const DEFAULT_ZSTD_LEVEL: u32 = 3;

/// Minimum supported Zstandard compression level (`1`).
pub const MIN_ZSTD_LEVEL: u32 = 1;

/// Maximum supported Zstandard compression level (`22`).
pub const MAX_ZSTD_LEVEL: u32 = 22;

/// Maximum allowed Zstandard window log (`28` => `256 MiB` window cap).
pub const MAX_ZSTD_WINDOW_LOG: u8 = 28;

/// Maximum allowed Zstandard window size in bytes (`1 << MAX_ZSTD_WINDOW_LOG` = `256 MiB`).
pub const MAX_ZSTD_WINDOW_SIZE: u64 = 1u64 << MAX_ZSTD_WINDOW_LOG;

/// Standard Zstandard frame magic number (`0xFD2FB528`, little-endian).
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Maximum possible RFC 8878 Zstandard frame header length in bytes
/// (`4 magic + 1 descriptor + 1 window + 4 dict_id + 8 fcs = 18`).
const MAX_ZSTD_FRAME_HEADER_LEN: usize = 18;

/// Input staging buffer size for [`ZstdReader`] (`8 KiB`).
const DECODE_IN_BUF_SIZE: usize = 8 * 1024;

/// Output pull buffer size for [`ZstdWriter`] (`ZSTD_CStreamOutSize` for a full 128 KiB block).
#[cfg(feature = "encode")]
const ENCODE_OUT_BUF_SIZE: usize = (128 * 1024) + ((128 * 1024) >> 8) + 3 + 4;

/// Shared `mzstd` decoder configuration enforcing [`MAX_ZSTD_WINDOW_LOG`] (`256 MiB`).
const ZSTD_DECODE_CONFIG: DecoderConfig = {
    match DecodeLimits::DEFAULT.with_max_window_log(MAX_ZSTD_WINDOW_LOG) {
        Ok(limits) => DecoderConfig::DEFAULT.with_limits(limits),
        Err(_) => panic!("MAX_ZSTD_WINDOW_LOG out of range"),
    }
};

/// Validate an RFC 8878 Zstandard frame header prefix and enforce [`MAX_ZSTD_WINDOW_SIZE`].
///
/// Returns the declared window size in bytes on success.
pub fn validate_zstd_frame_header(header: &[u8]) -> Result<u64> {
    if header.len() < 5 {
        return Err(CompressError::UnexpectedEof);
    }
    if header[0..4] != ZSTD_MAGIC {
        return Err(CompressError::invalid_header("invalid zstd frame magic"));
    }

    let fhd = header[4];
    let single_segment = (fhd & 0x20) != 0;
    let reserved_bit = (fhd & 0x08) != 0;
    if reserved_bit {
        return Err(CompressError::invalid_header(
            "invalid zstd frame header reserved bit",
        ));
    }

    let did_size: usize = match fhd & 0x03 {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    let fcs_flag = fhd >> 6;
    let fcs_size: usize = match fcs_flag {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };

    let mut pos = 5usize;
    let window_size = if !single_segment {
        if header.len() < pos + 1 {
            return Err(CompressError::UnexpectedEof);
        }
        let wd = header[pos];
        pos += 1;
        let exponent = (wd >> 3) as u32;
        let mantissa = (wd & 0x07) as u64;
        let window_log = 10u32 + exponent;
        if window_log > MAX_ZSTD_WINDOW_LOG as u32 {
            return Err(CompressError::size_overflow(
                "zstd window size exceeds 256 MiB cap",
            ));
        }
        let base = 1u64 << window_log;
        let add = (base >> 3) * mantissa;
        base.saturating_add(add)
    } else {
        let fcs_offset = pos + did_size;
        if header.len() < fcs_offset + fcs_size {
            return Err(CompressError::UnexpectedEof);
        }
        let s = &header[fcs_offset..fcs_offset + fcs_size];
        match fcs_size {
            1 => s[0] as u64,
            2 => u16::from_le_bytes([s[0], s[1]]) as u64 + 256,
            4 => u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64,
            8 => u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
            _ => 0,
        }
    };

    if window_size > MAX_ZSTD_WINDOW_SIZE {
        return Err(CompressError::size_overflow(
            "zstd window size exceeds 256 MiB cap",
        ));
    }

    // Ensure full frame header bytes are present.
    let needed = pos + did_size + fcs_size;
    if header.len() < needed {
        return Err(CompressError::UnexpectedEof);
    }

    Ok(window_size)
}

/// Read enough bytes from `reader` into `buf` to parse the complete Zstd frame header.
fn peek_zstd_header<R: Read>(
    reader: &mut R,
    buf: &mut [u8; MAX_ZSTD_FRAME_HEADER_LEN],
) -> Result<usize> {
    let mut filled = 0usize;
    while filled < 5 {
        let n = match reader.read(&mut buf[filled..5]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_read_error(e)),
        };
        if n == 0 {
            return Err(CompressError::UnexpectedEof);
        }
        filled += n;
    }
    if buf[0..4] != ZSTD_MAGIC {
        return Err(CompressError::invalid_header("invalid zstd frame magic"));
    }
    let fhd = buf[4];
    let single_segment = (fhd & 0x20) != 0;
    let did_size: usize = match fhd & 0x03 {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    let fcs_size: usize = match fhd >> 6 {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let header_len = 5 + usize::from(!single_segment) + did_size + fcs_size;
    while filled < header_len {
        let n = match reader.read(&mut buf[filled..header_len]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_read_error(e)),
        };
        if n == 0 {
            return Err(CompressError::UnexpectedEof);
        }
        filled += n;
    }
    validate_zstd_frame_header(&buf[..filled])?;
    Ok(filled)
}

/// Map an `mzstd` [`DecodeError`] into [`io::Error`], avoiding `Box<dyn Error>` / `core::fmt`
/// formatting vtables in lean `stub` builds (without `encode`).
#[inline]
fn map_decode_error(err: DecodeError) -> io::Error {
    let kind = match err {
        DecodeError::InvalidData { .. }
        | DecodeError::TrailingData { .. }
        | DecodeError::ChecksumMismatch { .. }
        | DecodeError::ContentSizeMismatch { .. }
        | DecodeError::DictionaryUnsupported { .. }
        | DecodeError::DictionaryMismatch { .. } => io::ErrorKind::InvalidData,
        DecodeError::UnexpectedEndOfInput => io::ErrorKind::UnexpectedEof,
        DecodeError::OutputTooSmall { .. } | DecodeError::InvalidState => {
            io::ErrorKind::InvalidInput
        }
        DecodeError::AllocationFailed => io::ErrorKind::OutOfMemory,
        _ => io::ErrorKind::Other,
    };
    #[cfg(feature = "encode")]
    {
        io::Error::new(kind, err)
    }
    #[cfg(not(feature = "encode"))]
    {
        io::Error::from(kind)
    }
}

/// Compress `data` into a Zstandard frame using `level` (clamped to `1..=22`).
#[cfg(feature = "encode")]
pub fn compress(data: &[u8], level: u32) -> Result<Vec<u8>> {
    let mut writer = ZstdWriter::new(Vec::new(), level)?;
    writer.write_all(data)?;
    writer.finish()
}

/// Decompress a Zstandard frame using pure-Rust `mzstd`, enforcing [`MAX_ZSTD_WINDOW_SIZE`]
/// and [`super::framing::MAX_CHUNK_LEN`] as an output safety cap.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    decompress_with_limit(data, super::framing::MAX_CHUNK_LEN)
}

/// Decompress a Zstandard frame using pure-Rust `mzstd`, rejecting outputs larger than
/// `max_output_len` bytes.
pub fn decompress_with_limit(data: &[u8], max_output_len: u64) -> Result<Vec<u8>> {
    validate_zstd_frame_header(data)?;
    let reader = ZstdReader::new(data)?;
    let cap = max_output_len.saturating_add(1);
    let mut out = Vec::new();
    reader.take(cap).read_to_end(&mut out).map_err(map_read_error)?;
    if (out.len() as u64) > max_output_len {
        return Err(CompressError::size_overflow(
            "zstd decompressed output exceeds max_output_len",
        ));
    }
    Ok(out)
}

/// Streaming pure-Rust Zstandard encoder backed by `mzstd::EncoderSessionOwned`
/// (host builds only; never linked into `stub`).
#[cfg(feature = "encode")]
pub struct ZstdWriter<W: Write> {
    session: EncoderSessionOwned,
    sink: W,
    buf: Vec<u8>,
    pending: core::ops::Range<usize>,
}

#[cfg(feature = "encode")]
impl<W: Write> ZstdWriter<W> {
    /// Create a new Zstandard encoder at `level` (clamped to `1..=22`).
    pub fn new(writer: W, level: u32) -> Result<Self> {
        let clamped = level.clamp(MIN_ZSTD_LEVEL, MAX_ZSTD_LEVEL) as i32;
        let lvl = Level::try_from(clamped)
            .map_err(|e| CompressError::InvalidParameter(e.to_string()))?;
        let config = EncoderConfig::default().with_level(lvl);
        let compressor = Compressor::new(config)
            .map_err(|e| CompressError::InvalidParameter(e.to_string()))?;
        let session = compressor.into_session(StreamConfig::default());
        Ok(Self {
            session,
            sink: writer,
            buf: vec![0u8; ENCODE_OUT_BUF_SIZE],
            pending: 0..0,
        })
    }

    fn drain(&mut self) -> io::Result<()> {
        while !self.pending.is_empty() {
            match self.sink.write(&self.buf[self.pending.clone()]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write compressed bytes",
                    ));
                }
                Ok(n) => self.pending.start += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn drain_accepted(&mut self, consumed: usize) -> std::result::Result<(), io::Result<usize>> {
        match self.drain() {
            Ok(()) => Ok(()),
            Err(_) if consumed > 0 => Err(Ok(consumed)),
            Err(e) => Err(Err(e)),
        }
    }

    fn run(&mut self, mut input: &[u8], operation: Operation) -> io::Result<usize> {
        let mut consumed = 0usize;
        loop {
            if let Err(res) = self.drain_accepted(consumed) {
                return res;
            }
            let progress = self
                .session
                .process(input, &mut self.buf, operation)
                .map_err(io::Error::other)?;
            consumed += progress.consumed;
            input = &input[progress.consumed..];
            self.pending = 0..progress.produced;
            if let Err(res) = self.drain_accepted(consumed) {
                return res;
            }
            match progress.status {
                EncoderStatus::NeedsOutput => {}
                EncoderStatus::Finished => return Ok(consumed),
                EncoderStatus::NeedsInput => {
                    if operation != Operation::Continue || input.is_empty() {
                        return Ok(consumed);
                    }
                }
            }
        }
    }

    /// Finish the Zstandard frame and return the underlying writer.
    pub fn finish(mut self) -> Result<W> {
        if !self.session.is_finished() {
            self.run(&[], Operation::End)?;
        }
        self.drain()?;
        self.sink.flush()?;
        Ok(self.sink)
    }
}

#[cfg(feature = "encode")]
impl<W: Write> Write for ZstdWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.session.is_finished() {
            return Err(io::Error::other("zstd frame has already been finished"));
        }
        self.drain()?;
        self.run(buf, Operation::Continue)
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.session.is_finished() {
            self.run(&[], Operation::Flush)?;
        }
        self.drain()?;
        self.sink.flush()
    }
}

/// Streaming pure-Rust Zstandard reader backed by `mzstd::DecoderSessionOwned`.
pub struct ZstdReader<R: Read> {
    session: DecoderSessionOwned,
    source: R,
    buf: Box<[u8]>,
    cursor: usize,
    filled: usize,
    eof: bool,
    pending_error: Option<io::Error>,
    failed: bool,
}

impl<R: Read> ZstdReader<R> {
    /// Validate the Zstandard frame header (enforcing [`MAX_ZSTD_WINDOW_LOG`]) and initialize
    /// the streaming pure-Rust `mzstd` decoder.
    pub fn new(mut reader: R) -> Result<Self> {
        let mut hdr = [0u8; MAX_ZSTD_FRAME_HEADER_LEN];
        let len = peek_zstd_header(&mut reader, &mut hdr)?;
        let mut buf = vec![0u8; DECODE_IN_BUF_SIZE].into_boxed_slice();
        buf[..len].copy_from_slice(&hdr[..len]);
        let session = Decompressor::new(ZSTD_DECODE_CONFIG).into_session();
        Ok(Self {
            session,
            source: reader,
            buf,
            cursor: 0,
            filled: len,
            eof: false,
            pending_error: None,
            failed: false,
        })
    }

    /// Returns `true` if unconsumed input bytes remain in the internal read-ahead buffer.
    #[inline]
    pub fn has_buffered_trailing_input(&self) -> bool {
        self.cursor < self.filled
    }

    /// Unwrap and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.source
    }
}

impl<R: Read> Read for ZstdReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(error) = self.pending_error.take() {
            return Err(error);
        }
        if self.failed {
            return Err(map_decode_error(DecodeError::InvalidState));
        }
        loop {
            let operation = if self.eof {
                DecodeOperation::Finish
            } else {
                DecodeOperation::Process
            };
            let consumed = match self
                .session
                .process(&self.buf[self.cursor..self.filled], output, operation)
            {
                Ok(progress) => {
                    self.cursor += progress.consumed;
                    if progress.produced != 0 || progress.status == DecoderStatus::Finished {
                        return Ok(progress.produced);
                    }
                    progress.consumed
                }
                Err(failure) => {
                    self.cursor += failure.consumed;
                    self.failed = true;
                    let error = map_decode_error(failure.error);
                    if failure.produced == 0 {
                        return Err(error);
                    }
                    self.pending_error = Some(error);
                    return Ok(failure.produced);
                }
            };
            if self.cursor < self.filled {
                let rem = self.filled - self.cursor;
                self.buf.copy_within(self.cursor..self.filled, 0);
                self.cursor = 0;
                self.filled = rem;
            } else {
                self.cursor = 0;
                self.filled = 0;
            }
            if self.eof {
                if consumed == 0 {
                    self.failed = true;
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                continue;
            }
            if self.filled == self.buf.len() {
                self.failed = true;
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            loop {
                match self.source.read(&mut self.buf[self.filled..]) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                    Ok(0) => {
                        self.eof = true;
                        break;
                    }
                    Ok(n) => {
                        self.filled += n;
                        break;
                    }
                }
            }
        }
    }
}

/// Convenience helper for decompressing from a `&[u8]` slice directly via `Cursor`.
#[allow(dead_code)]
pub(crate) fn decompress_slice_exact(data: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    validate_zstd_frame_header(data)?;
    let mut reader = ZstdReader::new(Cursor::new(data))?;
    let mut out = Vec::with_capacity(expected_len.min(16 * 1024 * 1024));
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).map_err(map_read_error)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > expected_len {
            return Err(CompressError::invalid_data(
                "zstd decoded length exceeds declared uncompressed size",
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    if out.len() != expected_len {
        return Err(CompressError::invalid_data(
            "zstd decoded length does not match declared uncompressed size",
        ));
    }
    Ok(out)
}

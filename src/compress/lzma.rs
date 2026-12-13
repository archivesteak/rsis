//! Exact NSIS LZMA1 codec.
//!
//! Mirrors `Source/clzma.cpp`, `Source/7zip/7zip/Compress/LZMA/LZMAEncoder.cpp`,
//! and `Source/7zip/LZMADecode.c`.
//!
//! Wire format:
//! - Byte 0: properties byte `(pb * 5 + lp) * 9 + lc` (NSIS default: `0x5D`, i.e., `lc=3, lp=0, pb=2`)
//! - Bytes 1..5: `dict_size` as little-endian `u32` (NSIS default: `1 << 23` = 8 MiB)
//! - Bytes 5..: raw LZMA1 stream with end-of-stream marker (NO 8-byte uncompressed size field)

use std::io::{self, Read};
#[cfg(feature = "encode")]
use std::io::Write;

#[cfg(feature = "encode")]
use lzma_rust2::{LzmaOptions, LzmaWriter, DICT_SIZE_MIN};
use lzma_rust2::{LzmaReader, DICT_SIZE_MAX};

use super::error::{CompressError, Result};

/// Size of the NSIS LZMA properties header (`1 byte props + 4 bytes LE dict_size`).
pub const NSIS_LZMA_HEADER_LEN: usize = 5;

/// Maximum valid LZMA properties byte (`pb=4, lp=4, lc=8` -> `(4 * 5 + 4) * 9 + 8 = 224`).
pub const MAX_LZMA_PROPS: u8 = 224;

/// Maximum dictionary size allowed for encoding so 32-bit targets cannot overflow `i32` / address space.
#[cfg(feature = "encode")]
const MAX_ENCODE_DICT_SIZE: u32 = 1 << 27; // 128 MiB

/// Compress `data` using NSIS LZMA1 wire framing (5-byte header + raw LZMA1 with end marker).
#[cfg(feature = "encode")]
pub fn compress(data: &[u8], level: u32, dict_size: u32) -> Result<Vec<u8>> {
    let mut writer = LzmaStreamWriter::new(Vec::new(), level, dict_size)?;
    writer.write_all(data)?;
    writer.finish()
}

/// Decompress NSIS LZMA1 bytes (5-byte header + raw LZMA1 with end marker).
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut reader = LzmaStreamReader::new(data)?;
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .map_err(map_lzma_read_error)?;
    Ok(out)
}

/// Decode and validate the 5-byte NSIS LZMA header (`[props, dict_size_le32]`).
pub fn parse_nsis_lzma_header(header: [u8; NSIS_LZMA_HEADER_LEN]) -> Result<(u8, u32)> {
    let props = header[0];
    let dict_size = u32::from_le_bytes([header[1], header[2], header[3], header[4]]);
    if props > MAX_LZMA_PROPS {
        return Err(CompressError::InvalidHeader(format!(
            "invalid LZMA properties byte: {props} (max {MAX_LZMA_PROPS})"
        )));
    }
    if dict_size == 0 || dict_size > DICT_SIZE_MAX {
        return Err(CompressError::InvalidHeader(format!(
            "invalid LZMA dictionary size: {dict_size}"
        )));
    }
    Ok((props, dict_size))
}

/// Streaming NSIS LZMA1 writer matching `CLZMA` (`WriteCoderProperties` + raw stream with end marker).
#[cfg(feature = "encode")]
pub struct LzmaStreamWriter<W: Write> {
    inner: LzmaWriter<W>,
}

#[cfg(feature = "encode")]
impl<W: Write> LzmaStreamWriter<W> {
    /// Create a new NSIS LZMA1 writer and emit the 5-byte `[props, dict_size_le32]` header.
    pub fn new(mut writer: W, level: u32, dict_size: u32) -> Result<Self> {
        if dict_size == 0 {
            return Err(CompressError::InvalidParameter(
                "LZMA dictionary size must be non-zero".to_string(),
            ));
        }
        if dict_size > MAX_ENCODE_DICT_SIZE {
            return Err(CompressError::InvalidParameter(format!(
                "LZMA dictionary size {dict_size} exceeds encoder maximum {MAX_ENCODE_DICT_SIZE}"
            )));
        }

        let effective_dict = dict_size.max(DICT_SIZE_MIN);

        let mut opts = LzmaOptions::with_preset(level.min(9));
        // Always keep NSIS's canonical lc=3, lp=0, pb=2 (props = 0x5D) for full exehead compatibility.
        opts.lc = LzmaOptions::LC_DEFAULT;
        opts.lp = LzmaOptions::LP_DEFAULT;
        opts.pb = LzmaOptions::PB_DEFAULT;
        opts.dict_size = effective_dict;

        // Write exact 5-byte NSIS LZMA header: [props, dict_size_le32].
        let mut header = [0u8; NSIS_LZMA_HEADER_LEN];
        header[0] = opts.get_props();
        header[1..5].copy_from_slice(&effective_dict.to_le_bytes());
        writer.write_all(&header)?;

        let inner = LzmaWriter::new_no_header(writer, &opts, true)
            .map_err(|e| CompressError::InvalidParameter(e.to_string()))?;

        Ok(Self { inner })
    }

    /// Finish the LZMA1 stream (writing the end-of-stream marker) and return the underlying writer.
    pub fn finish(self) -> Result<W> {
        self.inner.finish().map_err(CompressError::Io)
    }
}

#[cfg(feature = "encode")]
impl<W: Write> Write for LzmaStreamWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Streaming NSIS LZMA1 reader matching `LZMADecode.c`.
pub struct LzmaStreamReader<R: Read> {
    inner: LzmaReader<R>,
    props: u8,
    dict_size: u32,
}

impl<R: Read> LzmaStreamReader<R> {
    /// Read the 5-byte NSIS LZMA header from `reader` and initialize the raw LZMA1 decoder.
    pub fn new(mut reader: R) -> Result<Self> {
        let mut header = [0u8; NSIS_LZMA_HEADER_LEN];
        match reader.read_exact(&mut header) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(CompressError::UnexpectedEof);
            }
            Err(e) => return Err(CompressError::Io(e)),
        }

        let (props, dict_size) = parse_nsis_lzma_header(header)?;
        // `u64::MAX` signals unknown uncompressed length terminated by the LZMA end-of-stream marker.
        let inner = LzmaReader::new_with_props(reader, u64::MAX, props, dict_size, None)
            .map_err(map_lzma_read_error)?;

        Ok(Self {
            inner,
            props,
            dict_size,
        })
    }

    /// LZMA properties byte read from the 5-byte NSIS header.
    pub fn props(&self) -> u8 {
        self.props
    }

    /// LZMA dictionary size read from the 5-byte NSIS header.
    pub fn dict_size(&self) -> u32 {
        self.dict_size
    }

    /// Unwrap and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.inner.into_inner()
    }
}

impl<R: Read> Read for LzmaStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

pub(crate) fn map_lzma_read_error(err: io::Error) -> CompressError {
    match err.kind() {
        io::ErrorKind::UnexpectedEof => CompressError::UnexpectedEof,
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
            CompressError::InvalidData(err.to_string())
        }
        _ => CompressError::Io(err),
    }
}

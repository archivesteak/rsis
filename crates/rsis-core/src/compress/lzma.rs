//! Raw LZMA1 codec (`lzma-rust2`).
//!
//! Wire format:
//! - Byte 0: properties byte `(pb * 5 + lp) * 9 + lc` (default `0x5D`: `lc=3, lp=0, pb=2`)
//! - Bytes 1..5: `dict_size` as little-endian `u32` (default `1 << 23` = 8 MiB)
//! - Bytes 5..: raw LZMA1 stream terminated by an end-of-stream marker

use std::io::{self, Read};
#[cfg(feature = "encode")]
use std::io::Write;

use lzma_rust2::LzmaReader;
#[cfg(feature = "encode")]
use lzma_rust2::{LzmaOptions, LzmaWriter, DICT_SIZE_MIN};

use super::error::{map_read_error, CompressError, Result};
#[cfg(feature = "encode")]
use super::CompressOptions;

/// Size of the LZMA properties header (`1 byte props + 4 bytes LE dict_size`).
pub const LZMA_PROPS_LEN: usize = 5;

/// Maximum valid LZMA properties byte (`pb=4, lp=4, lc=8` -> `(4 * 5 + 4) * 9 + 8 = 224`).
pub const MAX_LZMA_PROPS: u8 = 224;

/// Maximum dictionary size allowed for encoding and decoding (256 MiB).
pub const MAX_ENCODE_DICT_SIZE: u32 = 256 * 1024 * 1024;

/// Compress `data` using raw LZMA1 wire framing (5-byte header + raw LZMA1 with end marker).
///
/// Clamps the effective dictionary size to `(data.len() as u32).next_power_of_two()` within
/// `[DICT_SIZE_MIN, dict_size.min(MAX_ENCODE_DICT_SIZE)]` so small/medium non-solid chunks avoid
/// allocating oversized Bt4 match-finder tables while preserving power-of-two header sizes.
#[cfg(feature = "encode")]
pub fn compress(data: &[u8], level: u32, dict_size: u32) -> Result<Vec<u8>> {
    let mut writer =
        LzmaStreamWriter::new_inner(Vec::new(), level, dict_size, Some(data.len() as u64))?;
    writer.write_all(data)?;
    writer.finish()
}

/// Decompress raw LZMA1 bytes (5-byte header + raw LZMA1 with end marker), enforcing
/// [`super::framing::MAX_CHUNK_LEN`] as an output safety cap.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    decompress_with_limit(data, super::framing::MAX_CHUNK_LEN)
}

/// Decompress raw LZMA1 bytes, rejecting outputs larger than `max_output_len` bytes.
pub fn decompress_with_limit(data: &[u8], max_output_len: u64) -> Result<Vec<u8>> {
    let reader = LzmaStreamReader::new(data)?;
    let cap = max_output_len.saturating_add(1);
    let mut out = Vec::new();
    reader.take(cap).read_to_end(&mut out).map_err(map_read_error)?;
    if (out.len() as u64) > max_output_len {
        return Err(CompressError::size_overflow(
            "LZMA decompressed output exceeds max_output_len",
        ));
    }
    Ok(out)
}

/// Decode and validate the 5-byte LZMA header (`[props, dict_size_le32]`).
///
/// Rejects invalid properties bytes (`> 224`) and dictionary sizes outside
/// `1..=MAX_ENCODE_DICT_SIZE` (`256 MiB`) to defend against OOM/zip-bomb headers.
pub fn parse_lzma_header(header: [u8; LZMA_PROPS_LEN]) -> Result<(u8, u32)> {
    let props = header[0];
    let dict_size = u32::from_le_bytes([header[1], header[2], header[3], header[4]]);
    if props > MAX_LZMA_PROPS {
        #[cfg(feature = "encode")]
        return Err(CompressError::InvalidHeader(format!(
            "invalid LZMA properties byte: {props} (max {MAX_LZMA_PROPS})"
        )));
        #[cfg(not(feature = "encode"))]
        return Err(CompressError::InvalidHeader("invalid LZMA properties byte"));
    }
    if dict_size == 0 || dict_size > MAX_ENCODE_DICT_SIZE {
        #[cfg(feature = "encode")]
        return Err(CompressError::InvalidHeader(format!(
            "invalid LZMA dictionary size: {dict_size} (max {MAX_ENCODE_DICT_SIZE})"
        )));
        #[cfg(not(feature = "encode"))]
        return Err(CompressError::InvalidHeader("invalid LZMA dictionary size"));
    }
    Ok((props, dict_size))
}

#[cfg(feature = "encode")]
fn compute_effective_dict(dict_size: u32, expected_len: Option<u64>) -> Result<u32> {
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

    let max_dict = dict_size.clamp(DICT_SIZE_MIN, MAX_ENCODE_DICT_SIZE);
    let effective_dict = match expected_len {
        Some(len) if len < max_dict as u64 => {
            (len as u32).next_power_of_two().clamp(DICT_SIZE_MIN, max_dict)
        }
        _ => max_dict,
    };
    Ok(effective_dict)
}

/// Streaming LZMA1 writer emitting the 5-byte `[props, dict_size_le32]` header + end marker.
#[cfg(feature = "encode")]
pub struct LzmaStreamWriter<W: Write> {
    inner: LzmaWriter<W>,
}

#[cfg(feature = "encode")]
impl<W: Write> LzmaStreamWriter<W> {
    /// Create a new LZMA1 writer and emit the 5-byte `[props, dict_size_le32]` header.
    pub fn new(writer: W, level: u32, dict_size: u32) -> Result<Self> {
        Self::new_inner(writer, level, dict_size, None)
    }

    /// Create a new LZMA1 writer with an optional expected uncompressed length hint so solid
    /// streams can clamp the dictionary to a power-of-two size covering `expected_len`.
    pub fn with_size_hint(
        writer: W,
        options: &CompressOptions,
        expected_len: Option<u64>,
    ) -> Result<Self> {
        Self::new_inner(writer, options.level, options.dict_size, expected_len)
    }

    fn new_inner(
        mut writer: W,
        level: u32,
        dict_size: u32,
        expected_len: Option<u64>,
    ) -> Result<Self> {
        let effective_dict = compute_effective_dict(dict_size, expected_len)?;

        let clamped_level = level.min(9);
        let mut opts = LzmaOptions::with_preset(clamped_level);
        opts.lc = LzmaOptions::LC_DEFAULT;
        opts.lp = LzmaOptions::LP_DEFAULT;
        opts.pb = LzmaOptions::PB_DEFAULT;
        opts.dict_size = effective_dict;
        if clamped_level >= 9 {
            opts.nice_len = LzmaOptions::NICE_LEN_MAX;
        } else if clamped_level == 8 {
            opts.nice_len = 128;
        }

        let mut header = [0u8; LZMA_PROPS_LEN];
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

/// Streaming LZMA1 reader.
pub struct LzmaStreamReader<R: Read> {
    inner: LzmaReader<R>,
    props: u8,
    dict_size: u32,
}

impl<R: Read> LzmaStreamReader<R> {
    /// Read the 5-byte LZMA header from `reader` and initialize the raw LZMA1 decoder.
    pub fn new(mut reader: R) -> Result<Self> {
        let mut header = [0u8; LZMA_PROPS_LEN];
        let mut filled = 0usize;
        while filled < LZMA_PROPS_LEN {
            match reader.read(&mut header[filled..]) {
                Ok(0) => return Err(CompressError::UnexpectedEof),
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_read_error(e)),
            }
        }

        let (props, dict_size) = parse_lzma_header(header)?;
        let inner = LzmaReader::new_with_props(reader, u64::MAX, props, dict_size, None)
            .map_err(map_read_error)?;

        Ok(Self {
            inner,
            props,
            dict_size,
        })
    }

    /// LZMA properties byte read from the 5-byte header.
    pub fn props(&self) -> u8 {
        self.props
    }

    /// LZMA dictionary size read from the 5-byte header.
    pub fn dict_size(&self) -> u32 {
        self.dict_size
    }

    /// Unwrap and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.inner.into_inner()
    }

    /// Unwrap and return `(inner_reader, unconsumed_buffered_bytes)` so chunk framers can
    /// detect trailing garbage bytes buffered ahead by `lzma-rust2`'s range decoder (`CORE-002`).
    pub fn into_parts(self) -> (R, Vec<u8>) {
        self.inner.into_parts()
    }
}

impl<R: Read> Read for LzmaStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

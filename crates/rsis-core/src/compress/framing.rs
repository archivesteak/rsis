//! 64-bit RSIS non-solid and solid stream framing.
//!
//! ## Non-solid chunk wire format (16-byte LE header)
//! ```text
//! [0x00..0x08]: uncompressed_len: u64_le
//! [0x08..0x10]: stored_len_and_flag: u64_le
//!               bit 63 = COMPRESSED_FLAG_64 (1 = compressed with container codec, 0 = raw)
//!               bits 0..63 = stored_len (payload byte length following the 16-byte header)
//! [0x10..]:     payload bytes (stored_len bytes)
//! ```
//!
//! ## Solid stream wire format
//! Inside a single continuous compressed stream:
//! ```text
//! [entry_uncompressed_len: u64_le][raw_bytes: entry_uncompressed_len] ...
//! ```

use std::io::{self, Read, Seek, SeekFrom, Write};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::error::{map_read_error, CompressError, Result};
#[cfg(feature = "codec-lzma")]
use super::lzma::LzmaStreamReader;
#[cfg(all(feature = "encode", feature = "codec-lzma"))]
use super::lzma::LzmaStreamWriter;
#[cfg(feature = "codec-zstd")]
use super::zstd::ZstdReader;
#[cfg(all(feature = "encode", feature = "codec-zstd"))]
use super::zstd::ZstdWriter;
#[cfg(feature = "encode")]
use super::CompressOptions;
use super::CompressionMethod;

/// Bit 63 of `stored_len_and_flag` indicates the chunk payload is compressed.
pub const COMPRESSED_FLAG_64: u64 = 1u64 << 63;

/// Mask for the 63-bit stored byte length in `stored_len_and_flag`.
pub const CHUNK_LEN_MASK_64: u64 = !COMPRESSED_FLAG_64;

/// Exact byte size of a non-solid 64-bit chunk header (`16` bytes).
pub const CHUNK_HEADER_SIZE: usize = 16;

/// Hard safety cap on an in-memory (`Vec<u8>`) chunk's uncompressed or stored length (`2 GiB`).
pub const MAX_CHUNK_LEN: u64 = 2 * 1024 * 1024 * 1024;

/// Wire-format maximum length for streaming 64-bit chunks and solid entries (full 63-bit cap).
pub const MAX_STREAM_CHUNK_LEN: u64 = CHUNK_LEN_MASK_64;

/// Policy controlling whether non-solid chunks are stored compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ChunkCompressPolicy {
    /// Store chunks uncompressed.
    Off,
    /// Compress and store compressed only if strictly smaller than the raw data (default).
    #[default]
    Auto,
    /// Always store chunks compressed when `method != CompressionMethod::None`.
    Force,
}

/// Decoded 16-byte little-endian header of a non-solid RSIS chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkHeader {
    /// Uncompressed payload length in bytes.
    pub uncompressed_len: u64,
    /// Stored (on-disk) payload length in bytes following the 16-byte header.
    pub stored_len: u64,
    /// `true` if bit 63 (`COMPRESSED_FLAG_64`) is set.
    pub compressed: bool,
}

impl ChunkHeader {
    /// Decode and validate a 16-byte little-endian chunk header.
    pub fn from_le_bytes(bytes: [u8; CHUNK_HEADER_SIZE]) -> Result<Self> {
        let uncompressed_len = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let stored_and_flag = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let compressed = (stored_and_flag & COMPRESSED_FLAG_64) != 0;
        let stored_len = stored_and_flag & CHUNK_LEN_MASK_64;

        if uncompressed_len > MAX_STREAM_CHUNK_LEN || stored_len > MAX_STREAM_CHUNK_LEN {
            return Err(CompressError::size_overflow(
                "chunk length exceeds 63-bit wire cap (MAX_STREAM_CHUNK_LEN)",
            ));
        }
        if !compressed && stored_len != uncompressed_len {
            return Err(CompressError::invalid_header(
                "uncompressed chunk stored_len does not match uncompressed_len",
            ));
        }

        Ok(Self {
            uncompressed_len,
            stored_len,
            compressed,
        })
    }

    /// Encode this chunk header into 16 little-endian bytes.
    pub fn to_le_bytes(self) -> Result<[u8; CHUNK_HEADER_SIZE]> {
        if self.uncompressed_len > MAX_STREAM_CHUNK_LEN || self.stored_len > MAX_STREAM_CHUNK_LEN {
            return Err(CompressError::size_overflow(
                "chunk length exceeds 63-bit wire cap (MAX_STREAM_CHUNK_LEN)",
            ));
        }
        if !self.compressed && self.stored_len != self.uncompressed_len {
            return Err(CompressError::invalid_header(
                "uncompressed chunk stored_len does not match uncompressed_len",
            ));
        }
        let stored_and_flag = if self.compressed {
            (self.stored_len & CHUNK_LEN_MASK_64) | COMPRESSED_FLAG_64
        } else {
            self.stored_len & CHUNK_LEN_MASK_64
        };
        let mut out = [0u8; CHUNK_HEADER_SIZE];
        out[0..8].copy_from_slice(&self.uncompressed_len.to_le_bytes());
        out[8..16].copy_from_slice(&stored_and_flag.to_le_bytes());
        Ok(out)
    }

    /// Total encoded byte size of this chunk including the 16-byte header.
    #[inline]
    pub fn total_len(self) -> Option<u64> {
        (CHUNK_HEADER_SIZE as u64).checked_add(self.stored_len)
    }
}

/// Parse a 16-byte little-endian non-solid chunk header from the start of `data`.
pub fn parse_chunk_header(data: &[u8]) -> Result<ChunkHeader> {
    if data.len() < CHUNK_HEADER_SIZE {
        return Err(CompressError::UnexpectedEof);
    }
    let mut raw = [0u8; CHUNK_HEADER_SIZE];
    raw.copy_from_slice(&data[..CHUNK_HEADER_SIZE]);
    ChunkHeader::from_le_bytes(raw)
}

/// Streaming encoder dispatching across all enabled RSIS compression methods (`None`, `Zstd`, `Lzma`).
#[cfg(feature = "encode")]
pub enum StreamEncoder<W: Write> {
    /// Uncompressed pass-through writer.
    None(W),
    /// Zstandard writer.
    #[cfg(feature = "codec-zstd")]
    Zstd(Box<ZstdWriter<W>>),
    /// Raw LZMA1 writer.
    #[cfg(feature = "codec-lzma")]
    Lzma(Box<LzmaStreamWriter<W>>),
}

#[cfg(feature = "encode")]
impl<W: Write> StreamEncoder<W> {
    /// Create a new streaming encoder for `options`.
    pub fn new(writer: W, options: &CompressOptions) -> Result<Self> {
        Self::with_size_hint(writer, options, None)
    }

    /// Create a new streaming encoder for `options` with an optional uncompressed size hint.
    pub fn with_size_hint(
        writer: W,
        options: &CompressOptions,
        expected_len: Option<u64>,
    ) -> Result<Self> {
        let _ = expected_len;
        match options.method {
            CompressionMethod::None => Ok(Self::None(writer)),
            #[cfg(feature = "codec-zstd")]
            CompressionMethod::Zstd => Ok(Self::Zstd(Box::new(ZstdWriter::new(
                writer,
                options.level,
            )?))),
            #[cfg(not(feature = "codec-zstd"))]
            CompressionMethod::Zstd => Err(CompressError::UnsupportedMethod(options.method)),
            #[cfg(feature = "codec-lzma")]
            CompressionMethod::Lzma => Ok(Self::Lzma(Box::new(LzmaStreamWriter::with_size_hint(
                writer,
                options,
                expected_len,
            )?))),
            #[cfg(not(feature = "codec-lzma"))]
            CompressionMethod::Lzma => Err(CompressError::UnsupportedMethod(options.method)),
        }
    }

    /// Finish the compressed stream (emitting end-of-frame/marker) and return the inner writer.
    pub fn finish(self) -> Result<W> {
        match self {
            Self::None(mut w) => {
                w.flush()?;
                Ok(w)
            }
            #[cfg(feature = "codec-zstd")]
            Self::Zstd(w) => w.finish(),
            #[cfg(feature = "codec-lzma")]
            Self::Lzma(w) => w.finish(),
        }
    }
}

#[cfg(feature = "encode")]
impl<W: Write> Write for StreamEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::None(w) => w.write(buf),
            #[cfg(feature = "codec-zstd")]
            Self::Zstd(w) => w.write(buf),
            #[cfg(feature = "codec-lzma")]
            Self::Lzma(w) => w.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::None(w) => w.flush(),
            #[cfg(feature = "codec-zstd")]
            Self::Zstd(w) => w.flush(),
            #[cfg(feature = "codec-lzma")]
            Self::Lzma(w) => w.flush(),
        }
    }
}

/// Streaming decoder dispatching across all enabled RSIS compression methods (`None`, `Zstd`, `Lzma`).
pub enum StreamDecoder<R: Read> {
    /// Uncompressed pass-through reader.
    None(R),
    /// Pure-Rust Zstandard reader (`mzstd`).
    #[cfg(feature = "codec-zstd")]
    Zstd(Box<ZstdReader<R>>),
    /// Raw LZMA1 reader (`lzma-rust2`).
    #[cfg(feature = "codec-lzma")]
    Lzma(Box<LzmaStreamReader<R>>),
}

impl<R: Read> StreamDecoder<R> {
    /// Create a new streaming decoder for `method`.
    pub fn new(reader: R, method: CompressionMethod) -> Result<Self> {
        match method {
            CompressionMethod::None => Ok(Self::None(reader)),
            #[cfg(feature = "codec-zstd")]
            CompressionMethod::Zstd => Ok(Self::Zstd(Box::new(ZstdReader::new(reader)?))),
            #[cfg(not(feature = "codec-zstd"))]
            CompressionMethod::Zstd => Err(CompressError::UnsupportedMethod(method)),
            #[cfg(feature = "codec-lzma")]
            CompressionMethod::Lzma => Ok(Self::Lzma(Box::new(LzmaStreamReader::new(reader)?))),
            #[cfg(not(feature = "codec-lzma"))]
            CompressionMethod::Lzma => Err(CompressError::UnsupportedMethod(method)),
        }
    }

    /// Returns `true` if unconsumed input bytes remain in a codec's internal read-ahead buffer.
    #[inline]
    pub fn has_buffered_trailing_input(&self) -> bool {
        match self {
            Self::None(_) => false,
            #[cfg(feature = "codec-zstd")]
            Self::Zstd(r) => r.has_buffered_trailing_input(),
            #[cfg(feature = "codec-lzma")]
            Self::Lzma(_) => false,
        }
    }

    /// Unwrap and return `(inner_reader, has_buffered_trailing_input)` so chunk framers can
    /// reject trailing unconsumed bytes in both Zstd and LZMA read-ahead buffers (`CORE-002`).
    pub fn into_inner_and_has_trailing(self) -> (R, bool) {
        match self {
            Self::None(r) => (r, false),
            #[cfg(feature = "codec-zstd")]
            Self::Zstd(r) => {
                let has_trailing = r.has_buffered_trailing_input();
                (r.into_inner(), has_trailing)
            }
            #[cfg(feature = "codec-lzma")]
            Self::Lzma(r) => {
                let (inner, rem) = r.into_parts();
                (inner, !rem.is_empty())
            }
        }
    }

    /// Unwrap and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.into_inner_and_has_trailing().0
    }
}

impl<R: Read> Read for StreamDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::None(r) => r.read(buf),
            #[cfg(feature = "codec-zstd")]
            Self::Zstd(r) => r.read(buf),
            #[cfg(feature = "codec-lzma")]
            Self::Lzma(r) => r.read(buf),
        }
    }
}

/// Compress `data` into a raw codec stream (without any 16-byte chunk header).
#[cfg(feature = "encode")]
pub fn compress_raw(data: &[u8], options: &CompressOptions) -> Result<Vec<u8>> {
    match options.method {
        CompressionMethod::None => Ok(data.to_vec()),
        #[cfg(feature = "codec-zstd")]
        CompressionMethod::Zstd => super::zstd::compress(data, options.level),
        #[cfg(not(feature = "codec-zstd"))]
        CompressionMethod::Zstd => Err(CompressError::UnsupportedMethod(options.method)),
        #[cfg(feature = "codec-lzma")]
        CompressionMethod::Lzma => super::lzma::compress(data, options.level, options.dict_size),
        #[cfg(not(feature = "codec-lzma"))]
        CompressionMethod::Lzma => Err(CompressError::UnsupportedMethod(options.method)),
    }
}

/// Decompress a raw codec stream (without any 16-byte chunk header).
pub fn decompress_raw(data: &[u8], method: CompressionMethod) -> Result<Vec<u8>> {
    match method {
        CompressionMethod::None => Ok(data.to_vec()),
        #[cfg(feature = "codec-zstd")]
        CompressionMethod::Zstd => super::zstd::decompress(data),
        #[cfg(not(feature = "codec-zstd"))]
        CompressionMethod::Zstd => Err(CompressError::UnsupportedMethod(method)),
        #[cfg(feature = "codec-lzma")]
        CompressionMethod::Lzma => super::lzma::decompress(data),
        #[cfg(not(feature = "codec-lzma"))]
        CompressionMethod::Lzma => Err(CompressError::UnsupportedMethod(method)),
    }
}

/// Compress a single non-solid chunk (`[u64 uncompressed_len][u64 stored_len_and_flag][payload]`)
/// using [`ChunkCompressPolicy::Auto`].
#[cfg(feature = "encode")]
pub fn compress_chunk(data: &[u8], options: &CompressOptions) -> Result<Vec<u8>> {
    compress_chunk_with_policy(data, options, ChunkCompressPolicy::Auto)
}

/// Compress a single non-solid chunk with an explicit [`ChunkCompressPolicy`].
#[cfg(feature = "encode")]
pub fn compress_chunk_with_policy(
    data: &[u8],
    options: &CompressOptions,
    policy: ChunkCompressPolicy,
) -> Result<Vec<u8>> {
    let raw_len = data.len() as u64;
    if raw_len > MAX_CHUNK_LEN {
        return Err(CompressError::size_overflow(
            "chunk uncompressed length exceeds MAX_CHUNK_LEN",
        ));
    }

    let should_try_compress = match (options.method, policy) {
        (CompressionMethod::None, _) | (_, ChunkCompressPolicy::Off) => false,
        (_, ChunkCompressPolicy::Auto) => !data.is_empty(),
        (_, ChunkCompressPolicy::Force) => true,
    };

    if should_try_compress {
        let compressed = compress_raw(data, options)?;
        let use_compressed = match policy {
            ChunkCompressPolicy::Force => true,
            ChunkCompressPolicy::Auto => compressed.len() < data.len(),
            ChunkCompressPolicy::Off => false,
        };
        if use_compressed {
            let hdr = ChunkHeader {
                uncompressed_len: raw_len,
                stored_len: compressed.len() as u64,
                compressed: true,
            }
            .to_le_bytes()?;
            let mut out = Vec::with_capacity(CHUNK_HEADER_SIZE + compressed.len());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&compressed);
            return Ok(out);
        }
    }

    let hdr = ChunkHeader {
        uncompressed_len: raw_len,
        stored_len: raw_len,
        compressed: false,
    }
    .to_le_bytes()?;
    let mut out = Vec::with_capacity(CHUNK_HEADER_SIZE + data.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    Ok(out)
}

/// Stream-decode a payload slice matching `header` directly into `writer`, enforcing exact
/// `written == header.uncompressed_len` and never allowing output beyond `header.uncompressed_len`.
pub fn decompress_chunk_to_writer<R: Read, W: Write>(
    reader: R,
    header: ChunkHeader,
    method: CompressionMethod,
    writer: &mut W,
) -> Result<u64> {
    let limited = reader.take(header.stored_len);
    if !header.compressed {
        let mut src = limited;
        let mut buf = [0u8; 16 * 1024];
        let mut written = 0u64;
        loop {
            let n = match src.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_read_error(e)),
            };
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            written += n as u64;
        }
        if written != header.uncompressed_len {
            return Err(CompressError::UnexpectedEof);
        }
        return Ok(written);
    }

    if method == CompressionMethod::None {
        return Err(CompressError::invalid_data(
            "encountered compressed chunk while CompressionMethod::None was specified",
        ));
    }

    let mut decoder = StreamDecoder::new(limited, method)?;
    let mut buf = [0u8; 16 * 1024];
    let mut written = 0u64;
    loop {
        let n = match decoder.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_read_error(e)),
        };
        if n == 0 {
            break;
        }
        let next_written = written
            .checked_add(n as u64)
            .ok_or_else(|| CompressError::size_overflow("decompressed byte count overflow"))?;
        if next_written > header.uncompressed_len {
            return Err(CompressError::invalid_data(
                "decompressed chunk exceeds declared uncompressed_len",
            ));
        }
        writer.write_all(&buf[..n])?;
        written = next_written;
    }

    if written != header.uncompressed_len {
        return Err(CompressError::invalid_data(
            "decompressed chunk shorter than declared uncompressed_len",
        ));
    }
    let (mut limited, has_buffered) = decoder.into_inner_and_has_trailing();
    if has_buffered {
        return Err(CompressError::invalid_data(
            "trailing bytes after compressed chunk payload",
        ));
    }
    if limited.limit() != 0 {
        // Distinguish truncated input from extra trailing bytes after codec EOF while ensuring
        // sequential callers (`NonSolidReader::read_chunk`) never desynchronize.
        let mut probe = [0u8; 1];
        let n = match limited.read(&mut probe) {
            Ok(n) => n,
            Err(e) => return Err(map_read_error(e)),
        };
        if n > 0 {
            return Err(CompressError::invalid_data(
                "trailing bytes after compressed chunk payload",
            ));
        }
        return Err(CompressError::UnexpectedEof);
    }
    Ok(written)
}

/// Decompress a single non-solid chunk from `chunk`.
pub fn decompress_chunk(chunk: &[u8], method: CompressionMethod) -> Result<Vec<u8>> {
    let (data, _consumed) = decompress_chunk_with_consumed(chunk, method)?;
    Ok(data)
}

/// Decompress a single non-solid chunk and return `(decoded_bytes, total_consumed_bytes)`.
pub fn decompress_chunk_with_consumed(
    chunk: &[u8],
    method: CompressionMethod,
) -> Result<(Vec<u8>, usize)> {
    let header = parse_chunk_header(chunk)?;
    if header.uncompressed_len > MAX_CHUNK_LEN || header.stored_len > MAX_CHUNK_LEN {
        return Err(CompressError::size_overflow(
            "chunk length exceeds in-memory MAX_CHUNK_LEN (2 GiB)",
        ));
    }
    let total_u64 = header
        .total_len()
        .ok_or_else(|| CompressError::size_overflow("chunk total length overflow"))?;
    let total = usize::try_from(total_u64)
        .map_err(|_| CompressError::size_overflow("chunk total length exceeds usize"))?;
    if chunk.len() < total {
        return Err(CompressError::UnexpectedEof);
    }

    let payload = &chunk[CHUNK_HEADER_SIZE..total];
    let cap = usize::try_from(header.uncompressed_len)
        .unwrap_or(0)
        .min(16 * 1024 * 1024);
    let mut out = Vec::with_capacity(cap);
    decompress_chunk_to_writer(payload, header, method, &mut out)?;
    Ok((out, total))
}

/// Writer for 64-bit non-solid streams (independently framed chunks).
#[cfg(feature = "encode")]
pub struct NonSolidWriter<W: Write> {
    inner: W,
    options: CompressOptions,
    policy: ChunkCompressPolicy,
    bytes_written: u64,
}

#[cfg(feature = "encode")]
impl<W: Write> NonSolidWriter<W> {
    /// Create a new non-solid writer using [`ChunkCompressPolicy::Auto`].
    pub fn new(writer: W, options: CompressOptions) -> Self {
        Self::with_policy(writer, options, ChunkCompressPolicy::Auto)
    }

    /// Create a new non-solid writer with an explicit [`ChunkCompressPolicy`].
    pub fn with_policy(writer: W, options: CompressOptions, policy: ChunkCompressPolicy) -> Self {
        Self {
            inner: writer,
            options,
            policy,
            bytes_written: 0,
        }
    }

    /// Write a single framed chunk and return its 64-bit byte offset from the start of the stream.
    pub fn write_chunk(&mut self, data: &[u8]) -> Result<u64> {
        self.write_chunk_with_policy(data, self.policy)
    }

    /// Write a single framed chunk using an explicit per-chunk [`ChunkCompressPolicy`].
    pub fn write_chunk_with_policy(
        &mut self,
        data: &[u8],
        policy: ChunkCompressPolicy,
    ) -> Result<u64> {
        let offset = self.bytes_written;
        let encoded = compress_chunk_with_policy(data, &self.options, policy)?;
        let new_written = self
            .bytes_written
            .checked_add(encoded.len() as u64)
            .ok_or_else(|| CompressError::size_overflow("non-solid stream length overflow"))?;
        self.inner.write_all(&encoded)?;
        self.bytes_written = new_written;
        Ok(offset)
    }

    /// Total encoded bytes written to the underlying writer so far.
    #[inline]
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Flush the underlying writer and return it.
    pub fn finish(mut self) -> Result<W> {
        self.inner.flush()?;
        Ok(self.inner)
    }

    /// Return the underlying writer without flushing.
    pub fn into_inner(self) -> W {
        self.inner
    }
}

/// Reader for 64-bit non-solid streams.
pub struct NonSolidReader<R: Read> {
    inner: R,
    method: CompressionMethod,
    bytes_read: u64,
}

impl<R: Read> NonSolidReader<R> {
    /// Create a new non-solid chunk reader for `method`.
    pub fn new(reader: R, method: CompressionMethod) -> Self {
        Self {
            inner: reader,
            method,
            bytes_read: 0,
        }
    }

    /// Read and decompress the next framed chunk, returning `Ok(None)` on clean EOF.
    pub fn read_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(header) = read_chunk_header_opt(&mut self.inner)? else {
            return Ok(None);
        };
        if header.uncompressed_len > MAX_CHUNK_LEN || header.stored_len > MAX_CHUNK_LEN {
            return Err(CompressError::size_overflow(
                "chunk length exceeds in-memory MAX_CHUNK_LEN (2 GiB)",
            ));
        }
        let chunk_total = header
            .total_len()
            .ok_or_else(|| CompressError::size_overflow("chunk total length overflow"))?;
        let next_pos = self
            .bytes_read
            .checked_add(chunk_total)
            .ok_or_else(|| CompressError::size_overflow("non-solid stream offset overflow"))?;

        let cap = usize::try_from(header.uncompressed_len)
            .unwrap_or(0)
            .min(16 * 1024 * 1024);
        let mut out = Vec::with_capacity(cap);
        decompress_chunk_to_writer(&mut self.inner, header, self.method, &mut out)?;
        self.bytes_read = next_pos;
        Ok(Some(out))
    }

    /// Read and decompress the next framed chunk, returning [`CompressError::UnexpectedEof`] at EOF.
    pub fn read_chunk_required(&mut self) -> Result<Vec<u8>> {
        self.read_chunk()?.ok_or(CompressError::UnexpectedEof)
    }

    /// Total encoded bytes read sequentially so far.
    #[inline]
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Unwrap and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read + Seek> NonSolidReader<R> {
    /// Seek to `offset` and decompress the chunk located there into a `Vec<u8>`.
    pub fn read_chunk_at(&mut self, offset: u64) -> Result<Vec<u8>> {
        self.inner.seek(SeekFrom::Start(offset))?;
        let header = read_chunk_header_opt(&mut self.inner)?.ok_or(CompressError::UnexpectedEof)?;
        if header.uncompressed_len > MAX_CHUNK_LEN || header.stored_len > MAX_CHUNK_LEN {
            return Err(CompressError::size_overflow(
                "chunk length exceeds in-memory MAX_CHUNK_LEN (2 GiB)",
            ));
        }
        let cap = usize::try_from(header.uncompressed_len)
            .unwrap_or(0)
            .min(16 * 1024 * 1024);
        let mut out = Vec::with_capacity(cap);
        decompress_chunk_to_writer(&mut self.inner, header, self.method, &mut out)?;
        Ok(out)
    }

    /// Seek to `offset` and stream-decompress the chunk located there directly into `writer`.
    pub fn read_chunk_at_to_writer<W: Write>(&mut self, offset: u64, writer: &mut W) -> Result<u64> {
        self.inner.seek(SeekFrom::Start(offset))?;
        let header = read_chunk_header_opt(&mut self.inner)?.ok_or(CompressError::UnexpectedEof)?;
        decompress_chunk_to_writer(&mut self.inner, header, self.method, writer)
    }
}

/// Writer for 64-bit solid streams (`[entry_uncompressed_len: u64_le][raw_bytes]`).
#[cfg(feature = "encode")]
pub struct SolidStreamWriter<W: Write> {
    encoder: StreamEncoder<W>,
    uncompressed_written: u64,
}

#[cfg(feature = "encode")]
impl<W: Write> SolidStreamWriter<W> {
    /// Create a new solid stream writer using `options`.
    pub fn new(writer: W, options: CompressOptions) -> Result<Self> {
        Self::with_size_hint(writer, options, None)
    }

    /// Create a new solid stream writer with an optional expected uncompressed length hint.
    pub fn with_size_hint(
        writer: W,
        options: CompressOptions,
        expected_len: Option<u64>,
    ) -> Result<Self> {
        let encoder = StreamEncoder::with_size_hint(writer, &options, expected_len)?;
        Ok(Self {
            encoder,
            uncompressed_written: 0,
        })
    }

    /// Write a 64-bit length-prefixed entry (`[len: u64_le][raw_bytes]`) and return its
    /// uncompressed byte offset from the start of the solid stream.
    pub fn write_entry(&mut self, data: &[u8]) -> Result<u64> {
        let offset = self.uncompressed_written;
        let len = data.len() as u64;
        if len > MAX_CHUNK_LEN {
            return Err(CompressError::size_overflow(
                "solid entry length exceeds MAX_CHUNK_LEN",
            ));
        }
        let entry_total = 8u64
            .checked_add(len)
            .ok_or_else(|| CompressError::size_overflow("solid entry length overflow"))?;
        let next_pos = self
            .uncompressed_written
            .checked_add(entry_total)
            .ok_or_else(|| CompressError::size_overflow("solid stream length overflow"))?;
        self.encoder.write_all(&len.to_le_bytes())?;
        self.encoder.write_all(data)?;
        self.uncompressed_written = next_pos;
        Ok(offset)
    }

    /// Stream an entry of known `len` bytes from `reader` into the solid stream and return its
    /// uncompressed offset.
    pub fn write_entry_from_reader<R: Read>(&mut self, mut reader: R, len: u64) -> Result<u64> {
        if len > MAX_STREAM_CHUNK_LEN {
            return Err(CompressError::size_overflow(
                "solid entry length exceeds MAX_STREAM_CHUNK_LEN",
            ));
        }
        let offset = self.uncompressed_written;
        let entry_total = 8u64
            .checked_add(len)
            .ok_or_else(|| CompressError::size_overflow("solid entry length overflow"))?;
        let next_pos = self
            .uncompressed_written
            .checked_add(entry_total)
            .ok_or_else(|| CompressError::size_overflow("solid stream length overflow"))?;

        self.encoder.write_all(&len.to_le_bytes())?;
        let mut remaining = len;
        let mut buf = [0u8; 16 * 1024];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = match reader.read(&mut buf[..want]) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(CompressError::Io(e)),
            };
            if n == 0 {
                return Err(CompressError::UnexpectedEof);
            }
            self.encoder.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
        self.uncompressed_written = next_pos;
        Ok(offset)
    }

    /// Total uncompressed bytes written into the solid stream so far.
    #[inline]
    pub fn uncompressed_bytes_written(&self) -> u64 {
        self.uncompressed_written
    }

    /// Finish compressing the solid stream and return the underlying writer.
    pub fn finish(self) -> Result<W> {
        self.encoder.finish()
    }
}

/// Reader for 64-bit solid streams (`[entry_uncompressed_len: u64_le][raw_bytes]`).
pub struct SolidStreamReader<R: Read> {
    decoder: StreamDecoder<R>,
    uncompressed_read: u64,
}

impl<R: Read> SolidStreamReader<R> {
    /// Create a new solid stream reader for `method`.
    pub fn new(reader: R, method: CompressionMethod) -> Result<Self> {
        let decoder = StreamDecoder::new(reader, method)?;
        Ok(Self {
            decoder,
            uncompressed_read: 0,
        })
    }

    /// Read the next 64-bit length-prefixed entry into memory, returning `Ok(None)` at clean EOF.
    ///
    /// Reads in bounded chunks rather than eagerly allocating `len` bytes so a truncated stream
    /// declaring a huge entry length cannot OOM the process.
    pub fn read_entry(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(len_u64) = read_u64_le_opt(&mut self.decoder)? else {
            return Ok(None);
        };
        if len_u64 > MAX_CHUNK_LEN {
            return Err(CompressError::size_overflow(
                "solid entry length exceeds MAX_CHUNK_LEN",
            ));
        }
        let len = usize::try_from(len_u64)
            .map_err(|_| CompressError::size_overflow("solid entry length exceeds usize"))?;
        let entry_total = 8u64
            .checked_add(len_u64)
            .ok_or_else(|| CompressError::size_overflow("solid entry length overflow"))?;
        let next_pos = self
            .uncompressed_read
            .checked_add(entry_total)
            .ok_or_else(|| CompressError::size_overflow("solid stream offset overflow"))?;

        let mut out = Vec::with_capacity(len.min(64 * 1024));
        let mut remaining = len;
        let mut chunk = [0u8; 16 * 1024];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            let n = match self.decoder.read(&mut chunk[..want]) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_read_error(e)),
            };
            if n == 0 {
                return Err(CompressError::UnexpectedEof);
            }
            out.extend_from_slice(&chunk[..n]);
            remaining -= n;
        }
        self.uncompressed_read = next_pos;
        Ok(Some(out))
    }

    /// Read the next length-prefixed entry, returning [`CompressError::UnexpectedEof`] at EOF.
    pub fn read_entry_required(&mut self) -> Result<Vec<u8>> {
        self.read_entry()?.ok_or(CompressError::UnexpectedEof)
    }

    /// Stream the next length-prefixed entry directly into `writer`, returning `Ok(None)` at EOF
    /// or `Ok(Some(bytes_written))`.
    pub fn read_entry_to_writer<W: Write>(&mut self, writer: &mut W) -> Result<Option<u64>> {
        let Some(len_u64) = read_u64_le_opt(&mut self.decoder)? else {
            return Ok(None);
        };
        if len_u64 > MAX_STREAM_CHUNK_LEN {
            return Err(CompressError::size_overflow(
                "solid entry length exceeds MAX_STREAM_CHUNK_LEN",
            ));
        }
        let entry_total = 8u64
            .checked_add(len_u64)
            .ok_or_else(|| CompressError::size_overflow("solid entry length overflow"))?;
        let next_pos = self
            .uncompressed_read
            .checked_add(entry_total)
            .ok_or_else(|| CompressError::size_overflow("solid stream offset overflow"))?;

        let mut remaining = len_u64;
        let mut buf = [0u8; 16 * 1024];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = match self.decoder.read(&mut buf[..want]) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_read_error(e)),
            };
            if n == 0 {
                return Err(CompressError::UnexpectedEof);
            }
            writer.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
        self.uncompressed_read = next_pos;
        Ok(Some(len_u64))
    }

    /// Skip `count` uncompressed bytes forward in the solid stream.
    pub fn skip_bytes(&mut self, mut count: u64) -> Result<()> {
        let mut buf = [0u8; 16 * 1024];
        while count > 0 {
            let want = count.min(buf.len() as u64) as usize;
            let n = match self.decoder.read(&mut buf[..want]) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_read_error(e)),
            };
            if n == 0 {
                return Err(CompressError::UnexpectedEof);
            }
            self.uncompressed_read = self
                .uncompressed_read
                .checked_add(n as u64)
                .ok_or_else(|| CompressError::size_overflow("solid stream offset overflow"))?;
            count -= n as u64;
        }
        Ok(())
    }

    /// Total uncompressed bytes read from the solid stream so far.
    #[inline]
    pub fn uncompressed_bytes_read(&self) -> u64 {
        self.uncompressed_read
    }

    /// Unwrap and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.decoder.into_inner()
    }
}

impl<R: Read> Read for SolidStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.decoder.read(buf)?;
        self.uncompressed_read += n as u64;
        Ok(n)
    }
}

fn read_chunk_header_opt<R: Read>(reader: &mut R) -> Result<Option<ChunkHeader>> {
    let mut raw = [0u8; CHUNK_HEADER_SIZE];
    let mut filled = 0usize;
    while filled < CHUNK_HEADER_SIZE {
        match reader.read(&mut raw[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(CompressError::UnexpectedEof);
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_read_error(e)),
        }
    }
    Ok(Some(ChunkHeader::from_le_bytes(raw)?))
}

fn read_u64_le_opt<R: Read>(reader: &mut R) -> Result<Option<u64>> {
    let mut raw = [0u8; 8];
    let mut filled = 0usize;
    while filled < 8 {
        match reader.read(&mut raw[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(CompressError::UnexpectedEof);
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_read_error(e)),
        }
    }
    Ok(Some(u64::from_le_bytes(raw)))
}


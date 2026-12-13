//! NSIS datablock and header stream framing (solid and non-solid).
//!
//! Mirrors `Source/build.cpp` (`add_db_data`, `add_data`, `write_output`, `deflateToFile`)
//! and `Source/exehead/fileform.c` (`loadHeaders`, `_dodecomp`, `__ensuredata`).

#[cfg(feature = "encode")]
use std::io::Write;
use std::io::{self, Read, Seek, SeekFrom};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

#[cfg(feature = "codec-bzip2")]
use super::bzip2::Bzip2Reader;
#[cfg(all(feature = "encode", feature = "codec-bzip2"))]
use super::bzip2::Bzip2Writer;
use super::error::{map_read_error, CompressError, Result};
#[cfg(feature = "codec-lzma")]
use super::lzma::LzmaStreamReader;
#[cfg(all(feature = "encode", feature = "codec-lzma"))]
use super::lzma::LzmaStreamWriter;
#[cfg(feature = "codec-zlib")]
use super::zlib::ZlibReader;
#[cfg(all(feature = "encode", feature = "codec-zlib"))]
use super::zlib::ZlibWriter;
#[cfg(feature = "encode")]
use super::CompressOptions;
use super::CompressionMethod;

/// Bit 31 of a non-solid NSIS chunk size prefix indicates the chunk payload is compressed.
pub const COMPRESSED_FLAG: u32 = 0x8000_0000;

/// Mask for the 31-bit byte length in an NSIS chunk size prefix (`0x7FFF_FFFF`).
pub const CHUNK_SIZE_MASK: u32 = 0x7FFF_FFFF;

/// Policy controlling whether non-solid chunks are stored compressed (`SetCompress off|auto|force`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ChunkCompressPolicy {
    /// Store chunks uncompressed (`SetCompress off`).
    Off,
    /// Compress and store compressed only if strictly smaller than the raw data (`SetCompress auto`, default).
    #[default]
    Auto,
    /// Always store chunks compressed when `method != CompressionMethod::None` (`SetCompress force`).
    Force,
}

/// Decoded 4-byte little-endian prefix of a non-solid NSIS chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkHeader {
    /// True if bit 31 (`0x8000_0000`) is set (payload is compressed).
    pub compressed: bool,
    /// Byte length of the chunk payload following the 4-byte prefix (`0..=0x7FFF_FFFF`).
    pub len: u32,
}

impl ChunkHeader {
    /// Decode a chunk header from its 32-bit little-endian wire value.
    #[inline]
    pub const fn from_u32(raw: u32) -> Self {
        Self {
            compressed: (raw & COMPRESSED_FLAG) != 0,
            len: raw & CHUNK_SIZE_MASK,
        }
    }

    /// Encode this chunk header as its 32-bit little-endian wire value.
    #[inline]
    pub const fn to_u32(self) -> u32 {
        let len = self.len & CHUNK_SIZE_MASK;
        if self.compressed {
            len | COMPRESSED_FLAG
        } else {
            len
        }
    }

    /// Total encoded byte size of this chunk including the 4-byte size prefix.
    #[inline]
    pub const fn total_len(self) -> usize {
        4 + self.len as usize
    }
}

/// Parse a 4-byte little-endian non-solid chunk header from the start of `data`.
pub fn parse_chunk_header(data: &[u8]) -> Result<ChunkHeader> {
    if data.len() < 4 {
        return Err(CompressError::UnexpectedEof);
    }
    let raw = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    Ok(ChunkHeader::from_u32(raw))
}

/// Streaming encoder dispatching across all enabled NSIS compression methods (`None`, `Zlib`, `Bzip2`, `Lzma`).
#[cfg(feature = "encode")]
pub enum NsisEncoder<W: Write> {
    /// Uncompressed pass-through writer.
    None(W),
    /// Raw DEFLATE (`-MAX_WBITS`) writer.
    #[cfg(feature = "codec-zlib")]
    Zlib(ZlibWriter<W>),
    /// NSIS custom BZip2 writer.
    #[cfg(feature = "codec-bzip2")]
    Bzip2(Box<Bzip2Writer<W>>),
    /// NSIS raw LZMA1 (5-byte props header + end marker) writer.
    #[cfg(feature = "codec-lzma")]
    Lzma(Box<LzmaStreamWriter<W>>),
}

#[cfg(feature = "encode")]
impl<W: Write> NsisEncoder<W> {
    /// Create a new streaming NSIS encoder for `options`.
    pub fn new(writer: W, options: &CompressOptions) -> Result<Self> {
        Self::with_size_hint(writer, options, None)
    }

    /// Create a new streaming NSIS encoder for `options` with an optional expected uncompressed
    /// length hint (used by LZMA to clamp dictionary allocation in solid mode).
    pub fn with_size_hint(
        writer: W,
        options: &CompressOptions,
        expected_len: Option<u64>,
    ) -> Result<Self> {
        match options.method {
            CompressionMethod::None => Ok(Self::None(writer)),
            #[cfg(feature = "codec-zlib")]
            CompressionMethod::Zlib => Ok(Self::Zlib(ZlibWriter::new(writer, options.level))),
            #[cfg(not(feature = "codec-zlib"))]
            CompressionMethod::Zlib => Err(CompressError::UnsupportedMethod(options.method)),
            #[cfg(feature = "codec-bzip2")]
            CompressionMethod::Bzip2 => Ok(Self::Bzip2(Box::new(Bzip2Writer::new(
                writer,
                options.level,
            )))),
            #[cfg(not(feature = "codec-bzip2"))]
            CompressionMethod::Bzip2 => Err(CompressError::UnsupportedMethod(options.method)),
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

    /// Finish the compressed stream (emitting any end marker / trailer) and return the inner writer.
    pub fn finish(self) -> Result<W> {
        match self {
            Self::None(mut w) => {
                w.flush()?;
                Ok(w)
            }
            #[cfg(feature = "codec-zlib")]
            Self::Zlib(w) => w.finish(),
            #[cfg(feature = "codec-bzip2")]
            Self::Bzip2(w) => w.finish(),
            #[cfg(feature = "codec-lzma")]
            Self::Lzma(w) => w.finish(),
        }
    }
}

#[cfg(feature = "encode")]
impl<W: Write> Write for NsisEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::None(w) => w.write(buf),
            #[cfg(feature = "codec-zlib")]
            Self::Zlib(w) => w.write(buf),
            #[cfg(feature = "codec-bzip2")]
            Self::Bzip2(w) => w.write(buf),
            #[cfg(feature = "codec-lzma")]
            Self::Lzma(w) => w.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::None(w) => w.flush(),
            #[cfg(feature = "codec-zlib")]
            Self::Zlib(w) => w.flush(),
            #[cfg(feature = "codec-bzip2")]
            Self::Bzip2(w) => w.flush(),
            #[cfg(feature = "codec-lzma")]
            Self::Lzma(w) => w.flush(),
        }
    }
}

/// Streaming decoder dispatching across all enabled NSIS compression methods (`None`, `Zlib`, `Bzip2`, `Lzma`).
pub enum NsisDecoder<R: Read> {
    /// Uncompressed pass-through reader.
    None(R),
    /// Raw DEFLATE (`-MAX_WBITS`) reader.
    #[cfg(feature = "codec-zlib")]
    Zlib(ZlibReader<R>),
    /// NSIS custom BZip2 reader.
    #[cfg(feature = "codec-bzip2")]
    Bzip2(Box<Bzip2Reader<R>>),
    /// NSIS raw LZMA1 (5-byte props header + end marker) reader.
    #[cfg(feature = "codec-lzma")]
    Lzma(Box<LzmaStreamReader<R>>),
}

impl<R: Read> NsisDecoder<R> {
    /// Create a new streaming NSIS decoder for `method`.
    pub fn new(reader: R, method: CompressionMethod) -> Result<Self> {
        match method {
            CompressionMethod::None => Ok(Self::None(reader)),
            #[cfg(feature = "codec-zlib")]
            CompressionMethod::Zlib => Ok(Self::Zlib(ZlibReader::new(reader))),
            #[cfg(not(feature = "codec-zlib"))]
            CompressionMethod::Zlib => Err(CompressError::UnsupportedMethod(method)),
            #[cfg(feature = "codec-bzip2")]
            CompressionMethod::Bzip2 => Ok(Self::Bzip2(Box::new(Bzip2Reader::new(reader)))),
            #[cfg(not(feature = "codec-bzip2"))]
            CompressionMethod::Bzip2 => Err(CompressError::UnsupportedMethod(method)),
            #[cfg(feature = "codec-lzma")]
            CompressionMethod::Lzma => Ok(Self::Lzma(Box::new(LzmaStreamReader::new(reader)?))),
            #[cfg(not(feature = "codec-lzma"))]
            CompressionMethod::Lzma => Err(CompressError::UnsupportedMethod(method)),
        }
    }

    /// Unwrap and return the underlying reader.
    pub fn into_inner(self) -> R {
        match self {
            Self::None(r) => r,
            #[cfg(feature = "codec-zlib")]
            Self::Zlib(r) => r.into_inner(),
            #[cfg(feature = "codec-bzip2")]
            Self::Bzip2(r) => r.into_inner(),
            #[cfg(feature = "codec-lzma")]
            Self::Lzma(r) => r.into_inner(),
        }
    }
}

impl<R: Read> Read for NsisDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::None(r) => r.read(buf),
            #[cfg(feature = "codec-zlib")]
            Self::Zlib(r) => r.read(buf),
            #[cfg(feature = "codec-bzip2")]
            Self::Bzip2(r) => r.read(buf),
            #[cfg(feature = "codec-lzma")]
            Self::Lzma(r) => r.read(buf),
        }
    }
}

/// Compress `data` into a raw NSIS codec stream (without any 4-byte chunk size prefix).
#[cfg(feature = "encode")]
pub fn compress_raw(data: &[u8], options: &CompressOptions) -> Result<Vec<u8>> {
    match options.method {
        CompressionMethod::None => Ok(data.to_vec()),
        #[cfg(feature = "codec-zlib")]
        CompressionMethod::Zlib => super::zlib::compress(data, options.level),
        #[cfg(not(feature = "codec-zlib"))]
        CompressionMethod::Zlib => Err(CompressError::UnsupportedMethod(options.method)),
        #[cfg(feature = "codec-bzip2")]
        CompressionMethod::Bzip2 => super::bzip2::compress(data, options.level),
        #[cfg(not(feature = "codec-bzip2"))]
        CompressionMethod::Bzip2 => Err(CompressError::UnsupportedMethod(options.method)),
        #[cfg(feature = "codec-lzma")]
        CompressionMethod::Lzma => super::lzma::compress(data, options.level, options.dict_size),
        #[cfg(not(feature = "codec-lzma"))]
        CompressionMethod::Lzma => Err(CompressError::UnsupportedMethod(options.method)),
    }
}

/// Decompress a raw NSIS codec stream (without any 4-byte chunk size prefix).
pub fn decompress_raw(data: &[u8], method: CompressionMethod) -> Result<Vec<u8>> {
    match method {
        CompressionMethod::None => Ok(data.to_vec()),
        #[cfg(feature = "codec-zlib")]
        CompressionMethod::Zlib => super::zlib::decompress(data),
        #[cfg(not(feature = "codec-zlib"))]
        CompressionMethod::Zlib => Err(CompressError::UnsupportedMethod(method)),
        #[cfg(feature = "codec-bzip2")]
        CompressionMethod::Bzip2 => super::bzip2::decompress(data),
        #[cfg(not(feature = "codec-bzip2"))]
        CompressionMethod::Bzip2 => Err(CompressError::UnsupportedMethod(method)),
        #[cfg(feature = "codec-lzma")]
        CompressionMethod::Lzma => super::lzma::decompress(data),
        #[cfg(not(feature = "codec-lzma"))]
        CompressionMethod::Lzma => Err(CompressError::UnsupportedMethod(method)),
    }
}

/// Compress a single non-solid NSIS chunk (`[u32 LE size_prefix][payload]`) using `Auto` policy.
///
/// Mirrors `CEXEBuild::add_db_data` / `CEXEBuild::add_data` with `SetCompress auto`:
/// - If `options.method == CompressionMethod::None`, `data.is_empty()`, or compressed bytes are
///   not strictly smaller than `data.len()`, writes `[data.len() as u32 LE][data]`.
/// - Otherwise writes `[(compressed.len() as u32 | 0x8000_0000) LE][compressed]`.
#[cfg(feature = "encode")]
pub fn compress_chunk(data: &[u8], options: &CompressOptions) -> Result<Vec<u8>> {
    compress_chunk_with_policy(data, options, ChunkCompressPolicy::Auto)
}

/// Compress a single non-solid NSIS chunk (`[u32 LE size_prefix][payload]`) with an explicit policy.
#[cfg(feature = "encode")]
pub fn compress_chunk_with_policy(
    data: &[u8],
    options: &CompressOptions,
    policy: ChunkCompressPolicy,
) -> Result<Vec<u8>> {
    let raw_len = check_nsis_u31_len(data.len(), "chunk uncompressed size")?;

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
            let comp_len = check_nsis_u31_len(compressed.len(), "chunk compressed size")?;
            check_nsis_u31_offset(4u64 + comp_len as u64, "framed chunk total length")?;
            let prefix = ChunkHeader {
                compressed: true,
                len: comp_len,
            }
            .to_u32();
            let mut out = Vec::with_capacity(4 + compressed.len());
            out.extend_from_slice(&prefix.to_le_bytes());
            out.extend_from_slice(&compressed);
            return Ok(out);
        }
    }

    check_nsis_u31_offset(4u64 + raw_len as u64, "framed chunk total length")?;
    let prefix = ChunkHeader {
        compressed: false,
        len: raw_len,
    }
    .to_u32();
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&prefix.to_le_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

/// Decompress a single non-solid NSIS chunk (`[u32 LE size_prefix][payload]`).
///
/// `chunk` may be either an exact chunk slice or a slice starting at a chunk offset within a
/// larger datablock; only the bytes declared by the 4-byte prefix are consumed.
pub fn decompress_chunk(chunk: &[u8], method: CompressionMethod) -> Result<Vec<u8>> {
    let (data, _consumed) = decompress_chunk_with_consumed(chunk, method)?;
    Ok(data)
}

/// Decompress a single non-solid NSIS chunk and also return total bytes consumed (`4 + payload_len`).
pub fn decompress_chunk_with_consumed(
    chunk: &[u8],
    method: CompressionMethod,
) -> Result<(Vec<u8>, usize)> {
    let header = parse_chunk_header(chunk)?;
    let total_u64 = 4u64
        .checked_add(header.len as u64)
        .ok_or_else(|| CompressError::size_overflow("chunk length overflow"))?;
    let total = check_nsis_u31_offset(total_u64, "framed chunk total length")? as usize;
    if chunk.len() < total {
        return Err(CompressError::UnexpectedEof);
    }

    let payload = &chunk[4..total];
    let decoded = if header.compressed {
        if method == CompressionMethod::None {
            return Err(CompressError::invalid_data(
                "encountered compressed NSIS chunk while CompressionMethod::None was specified",
            ));
        }
        let decoded = decompress_raw(payload, method)?;
        check_nsis_u31_len(decoded.len(), "decompressed chunk size")?;
        decoded
    } else {
        payload.to_vec()
    };

    Ok((decoded, total))
}

/// Writer for NSIS non-solid streams (header chunk + independently compressed datablock chunks).
#[cfg(feature = "encode")]
pub struct NonSolidWriter<W: Write> {
    inner: W,
    options: CompressOptions,
    policy: ChunkCompressPolicy,
    bytes_written: u64,
    datablock_start: u64,
}

#[cfg(feature = "encode")]
impl<W: Write> NonSolidWriter<W> {
    /// Create a new non-solid writer using NSIS's default `Auto` compression policy.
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
            datablock_start: 0,
        }
    }

    /// Write the NSIS header chunk (mirrors `add_data(hdrcomp, ...)` right after `FirstHeader`).
    ///
    /// Records the end of the header chunk as the start of the datablock so subsequent
    /// [`Self::write_entry`] calls return datablock-relative offsets matching `EW_EXTRACTFILE`.
    /// Returns the total encoded byte length written (`4 + payload_len`).
    pub fn write_header(&mut self, header: &[u8]) -> Result<usize> {
        let encoded = compress_chunk_with_policy(header, &self.options, self.policy)?;
        let new_written = self
            .bytes_written
            .checked_add(encoded.len() as u64)
            .ok_or_else(|| CompressError::SizeOverflow("non-solid payload length overflow".into()))?;
        check_nsis_u31_offset(new_written, "non-solid payload length")?;
        self.inner.write_all(&encoded)?;
        self.bytes_written = new_written;
        self.datablock_start = self.bytes_written;
        Ok(encoded.len())
    }

    /// Write a single datablock entry chunk and return its byte offset relative to the start of
    /// the datablock (matches `CEXEBuild::add_db_data` return value).
    pub fn write_entry(&mut self, data: &[u8]) -> Result<u64> {
        let offset = self.bytes_written - self.datablock_start;
        check_nsis_u31_offset(offset, "non-solid datablock chunk offset")?;
        let encoded = compress_chunk_with_policy(data, &self.options, self.policy)?;
        let new_written = self
            .bytes_written
            .checked_add(encoded.len() as u64)
            .ok_or_else(|| CompressError::SizeOverflow("non-solid payload length overflow".into()))?;
        check_nsis_u31_offset(new_written, "non-solid payload length")?;
        self.inner.write_all(&encoded)?;
        self.bytes_written = new_written;
        Ok(offset)
    }

    /// Write a single framed chunk and return its byte offset from the start of the stream.
    pub fn write_chunk(&mut self, data: &[u8]) -> Result<u64> {
        let offset = self.bytes_written;
        check_nsis_u31_offset(offset, "non-solid chunk offset")?;
        let encoded = compress_chunk_with_policy(data, &self.options, self.policy)?;
        let new_written = self
            .bytes_written
            .checked_add(encoded.len() as u64)
            .ok_or_else(|| CompressError::SizeOverflow("non-solid payload length overflow".into()))?;
        check_nsis_u31_offset(new_written, "non-solid payload length")?;
        self.inner.write_all(&encoded)?;
        self.bytes_written = new_written;
        Ok(offset)
    }

    /// Total encoded bytes written to the underlying writer so far.
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Byte offset where the datablock begins (`0` if `write_header` was not called).
    pub fn datablock_offset(&self) -> u64 {
        self.datablock_start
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

/// Reader for NSIS non-solid streams (header chunk + independently compressed datablock chunks).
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

    /// Read and decompress the next framed chunk, returning `Ok(None)` at clean EOF.
    pub fn read_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        self.read_chunk_inner(None)
    }

    fn read_chunk_inner(&mut self, explicit_offset: Option<u64>) -> Result<Option<Vec<u8>>> {
        let raw_prefix = match read_u32_le_opt(&mut self.inner)? {
            Some(v) => v,
            None => return Ok(None),
        };
        let header = ChunkHeader::from_u32(raw_prefix);
        let payload_len = header.len as usize;
        let chunk_total = 4u64
            .checked_add(header.len as u64)
            .ok_or_else(|| CompressError::size_overflow("chunk length overflow"))?;
        let base = explicit_offset.unwrap_or(self.bytes_read);
        let end_pos = base
            .checked_add(chunk_total)
            .ok_or_else(|| CompressError::size_overflow("non-solid payload offset overflow"))?;
        check_nsis_u31_offset(end_pos, "non-solid payload length")?;

        let mut payload = vec![0u8; payload_len];
        read_exact_mapped(&mut self.inner, &mut payload)?;
        if explicit_offset.is_none() {
            self.bytes_read = end_pos;
        }

        let decoded = if header.compressed {
            if self.method == CompressionMethod::None {
                return Err(CompressError::invalid_data(
                    "encountered compressed NSIS chunk while CompressionMethod::None was specified",
                ));
            }
            let decoded = decompress_raw(&payload, self.method)?;
            check_nsis_u31_len(decoded.len(), "decompressed chunk size")?;
            decoded
        } else {
            payload
        };

        Ok(Some(decoded))
    }

    /// Read and decompress the next framed chunk, returning [`CompressError::UnexpectedEof`] at EOF.
    pub fn read_chunk_required(&mut self) -> Result<Vec<u8>> {
        self.read_chunk()?.ok_or(CompressError::UnexpectedEof)
    }

    /// Total encoded bytes read sequentially so far.
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Unwrap and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read + Seek> NonSolidReader<R> {
    /// Seek to `offset` and decompress the chunk located there (mirrors `_dodecomp(offset, ...)`).
    pub fn read_chunk_at(&mut self, offset: u64) -> Result<Vec<u8>> {
        check_nsis_u31_offset(offset, "datablock chunk offset")?;
        self.inner.seek(SeekFrom::Start(offset))?;
        self.read_chunk_inner(Some(offset))?
            .ok_or(CompressError::UnexpectedEof)
    }
}

/// Writer for NSIS solid streams (`NSIS_COMPRESS_WHOLE`).
///
/// The entire payload (`[header_len_u32_le][header_bytes][entry0_len_u32_le][entry0_bytes]...`)
/// is written into one continuous compressed stream.
#[cfg(feature = "encode")]
pub struct SolidStreamWriter<W: Write> {
    encoder: NsisEncoder<W>,
    uncompressed_written: u64,
    datablock_start: u64,
}

#[cfg(feature = "encode")]
impl<W: Write> SolidStreamWriter<W> {
    /// Create a new solid stream writer using `options`.
    pub fn new(writer: W, options: CompressOptions) -> Result<Self> {
        Self::with_size_hint(writer, options, None)
    }

    /// Create a new solid stream writer using `options` and an optional expected uncompressed
    /// stream length hint (used by LZMA to clamp dictionary allocation).
    pub fn with_size_hint(
        writer: W,
        options: CompressOptions,
        expected_len: Option<u64>,
    ) -> Result<Self> {
        let encoder = NsisEncoder::with_size_hint(writer, &options, expected_len)?;
        Ok(Self {
            encoder,
            uncompressed_written: 0,
            datablock_start: 0,
        })
    }

    /// Write the length-prefixed NSIS header block (`[header_len_u32_le][header_bytes]`).
    ///
    /// Sets the datablock start offset immediately after the header so subsequent
    /// [`Self::write_entry`] calls return datablock-relative offsets matching `EW_EXTRACTFILE`.
    pub fn write_header(&mut self, header: &[u8]) -> Result<()> {
        let len = check_nsis_u31_len(header.len(), "solid header size")?;
        let chunk_total = 4u64 + len as u64;
        let new_written = self
            .uncompressed_written
            .checked_add(chunk_total)
            .ok_or_else(|| {
                CompressError::SizeOverflow("solid stream uncompressed length overflow".into())
            })?;
        check_nsis_u31_offset(new_written, "solid stream uncompressed length")?;
        self.encoder.write_all(&len.to_le_bytes())?;
        self.encoder.write_all(header)?;
        self.uncompressed_written = new_written;
        self.datablock_start = self.uncompressed_written;
        Ok(())
    }

    /// Write a length-prefixed datablock entry (`[entry_len_u32_le][entry_bytes]`) and return its
    /// uncompressed offset relative to the start of the datablock.
    pub fn write_entry(&mut self, data: &[u8]) -> Result<u64> {
        let offset = self.uncompressed_written - self.datablock_start;
        check_nsis_u31_offset(offset, "solid datablock entry offset")?;
        let len = check_nsis_u31_len(data.len(), "solid entry size")?;
        let chunk_total = 4u64 + len as u64;
        let new_written = self
            .uncompressed_written
            .checked_add(chunk_total)
            .ok_or_else(|| {
                CompressError::SizeOverflow("solid stream uncompressed length overflow".into())
            })?;
        check_nsis_u31_offset(new_written, "solid stream uncompressed length")?;
        self.encoder.write_all(&len.to_le_bytes())?;
        self.encoder.write_all(data)?;
        self.uncompressed_written = new_written;
        Ok(offset)
    }

    /// Total uncompressed bytes written into the solid stream so far.
    pub fn uncompressed_bytes_written(&self) -> u64 {
        self.uncompressed_written
    }

    /// Uncompressed byte offset where the datablock begins (`4 + header.len()` after `write_header`).
    pub fn datablock_offset(&self) -> u64 {
        self.datablock_start
    }

    /// Finish compressing the solid stream (flushing codec end marker / trailer) and return `W`.
    pub fn finish(self) -> Result<W> {
        self.encoder.finish()
    }
}

#[cfg(feature = "encode")]
impl<W: Write> Write for SolidStreamWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining = (CHUNK_SIZE_MASK as u64).saturating_sub(self.uncompressed_written);
        if remaining == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "solid stream uncompressed length exceeds 31-bit signed NSIS maximum",
            ));
        }
        let allowed = (buf.len() as u64).min(remaining) as usize;
        let n = self.encoder.write(&buf[..allowed])?;
        self.uncompressed_written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.encoder.flush()
    }
}

/// Reader for NSIS solid streams (`NSIS_COMPRESS_WHOLE`).
pub struct SolidStreamReader<R: Read> {
    decoder: NsisDecoder<R>,
    uncompressed_read: u64,
}

impl<R: Read> SolidStreamReader<R> {
    /// Create a new solid stream reader for `method`.
    pub fn new(reader: R, method: CompressionMethod) -> Result<Self> {
        let decoder = NsisDecoder::new(reader, method)?;
        Ok(Self {
            decoder,
            uncompressed_read: 0,
        })
    }

    /// Read the initial length-prefixed NSIS header block (`[header_len_u32_le][header_bytes]`).
    pub fn read_header(&mut self) -> Result<Vec<u8>> {
        self.read_entry()?.ok_or(CompressError::UnexpectedEof)
    }

    /// Read the next length-prefixed entry (`[entry_len_u32_le][entry_bytes]`), returning `Ok(None)`
    /// on clean EOF of the solid stream.
    pub fn read_entry(&mut self) -> Result<Option<Vec<u8>>> {
        let raw_len = match read_u32_le_opt(&mut self.decoder)? {
            Some(v) => v,
            None => return Ok(None),
        };
        if (raw_len & COMPRESSED_FLAG) != 0 {
            #[cfg(feature = "encode")]
            return Err(CompressError::InvalidData(format!(
                "invalid length prefix 0x{raw_len:08X} inside solid stream (bit 31 must be clear)"
            )));
            #[cfg(not(feature = "encode"))]
            return Err(CompressError::InvalidData(
                "invalid length prefix inside solid stream",
            ));
        }
        let entry_total = 4u64
            .checked_add(raw_len as u64)
            .ok_or_else(|| CompressError::size_overflow("solid entry size overflow"))?;
        let next_pos = self
            .uncompressed_read
            .checked_add(entry_total)
            .ok_or_else(|| CompressError::size_overflow("solid stream offset overflow"))?;
        check_nsis_u31_offset(next_pos, "solid stream uncompressed length")?;

        let len = raw_len as usize;
        let mut buf = vec![0u8; len];
        read_exact_mapped(&mut self.decoder, &mut buf)?;
        self.uncompressed_read = next_pos;
        Ok(Some(buf))
    }

    /// Read all remaining uncompressed bytes from the solid stream.
    pub fn read_all_remaining(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let n = self
            .decoder
            .read_to_end(&mut out)
            .map_err(map_read_error)?;
        let next_pos = self
            .uncompressed_read
            .checked_add(n as u64)
            .ok_or_else(|| CompressError::size_overflow("solid stream offset overflow"))?;
        check_nsis_u31_offset(next_pos, "solid stream uncompressed length")?;
        self.uncompressed_read = next_pos;
        Ok(out)
    }

    /// Total uncompressed bytes read from the solid stream so far.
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

/// A single decompressed entry from an NSIS datablock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatablockEntry {
    /// Byte offset of this entry from the start of the datablock (matches `EW_EXTRACTFILE` offset).
    ///
    /// - In non-solid mode, this is the byte offset in the on-disk (encoded) datablock.
    /// - In solid mode, this is the byte offset in the decompressed datablock stream.
    pub offset: u32,
    /// Uncompressed entry contents.
    pub data: Vec<u8>,
}

/// Decompressed NSIS installer payload (header block + all datablock entries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsisPayload {
    /// Uncompressed NSIS header block (`header` struct + pages, sections, entries, strings, etc.).
    pub header: Vec<u8>,
    /// All decompressed datablock entries in order, tagged with their NSIS datablock offsets.
    pub entries: Vec<DatablockEntry>,
}

impl NsisPayload {
    /// Look up a datablock entry by its exact NSIS datablock offset.
    pub fn entry_at(&self, offset: u32) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|entry| entry.offset == offset)
            .map(|entry| entry.data.as_slice())
    }
}

/// Decompress a complete NSIS payload (the bytes immediately following the 28-byte `FirstHeader`
/// up to, but excluding, any trailing 4-byte CRC32).
///
/// Works for both non-solid (`solid == false`) and solid (`solid == true`) installers across all
/// NSIS compression methods (`None`, `Zlib`, `Bzip2`, `Lzma`).
pub fn decompress_nsis_payload(
    payload: &[u8],
    method: CompressionMethod,
    solid: bool,
) -> Result<NsisPayload> {
    check_nsis_u31_len(payload.len(), "NSIS payload length")?;

    if solid {
        let mut reader = SolidStreamReader::new(payload, method)?;
        let header = reader.read_header()?;
        let datablock_start = reader.uncompressed_bytes_read();
        let mut entries = Vec::new();

        loop {
            let offset = reader.uncompressed_bytes_read() - datablock_start;
            match reader.read_entry()? {
                Some(data) => {
                    let offset_u32 = check_nsis_u31_offset(offset, "solid datablock entry offset")?;
                    entries.push(DatablockEntry {
                        offset: offset_u32,
                        data,
                    });
                }
                None => break,
            }
        }

        Ok(NsisPayload { header, entries })
    } else {
        let (header, hdr_consumed) = decompress_chunk_with_consumed(payload, method)?;
        let datablock = &payload[hdr_consumed..];
        let mut cursor = 0usize;
        let mut entries = Vec::new();

        while cursor < datablock.len() {
            let offset_u32 =
                check_nsis_u31_offset(cursor as u64, "non-solid datablock entry offset")?;
            let (data, consumed) = decompress_chunk_with_consumed(&datablock[cursor..], method)?;
            entries.push(DatablockEntry {
                offset: offset_u32,
                data,
            });
            cursor += consumed;
        }

        Ok(NsisPayload { header, entries })
    }
}

/// Compress an NSIS header and list of datablock entries into a post-`FirstHeader` payload
/// (excluding `FirstHeader` and CRC32), returning `(encoded_payload, entry_offsets)`.
#[cfg(feature = "encode")]
pub fn compress_nsis_payload(
    header: &[u8],
    entries: &[&[u8]],
    options: &CompressOptions,
    solid: bool,
) -> Result<(Vec<u8>, Vec<u32>)> {
    let mut offsets = Vec::with_capacity(entries.len());

    if solid {
        let mut writer = SolidStreamWriter::new(Vec::new(), *options)?;
        writer.write_header(header)?;
        for entry in entries {
            let offset = writer.write_entry(entry)?;
            let offset_u32 = check_nsis_u31_offset(offset, "solid datablock entry offset")?;
            offsets.push(offset_u32);
        }
        let encoded = writer.finish()?;
        check_nsis_u31_len(encoded.len(), "compressed solid payload length")?;
        Ok((encoded, offsets))
    } else {
        let mut writer = NonSolidWriter::new(Vec::new(), *options);
        writer.write_header(header)?;
        for entry in entries {
            let offset = writer.write_entry(entry)?;
            let offset_u32 = check_nsis_u31_offset(offset, "non-solid datablock entry offset")?;
            offsets.push(offset_u32);
        }
        let encoded = writer.finish()?;
        check_nsis_u31_len(encoded.len(), "non-solid payload length")?;
        Ok((encoded, offsets))
    }
}

#[inline]
fn check_nsis_u31_len(len: usize, _label: &str) -> Result<u32> {
    if len > CHUNK_SIZE_MASK as usize {
        #[cfg(feature = "encode")]
        return Err(CompressError::SizeOverflow(format!(
            "{_label} ({len} bytes) exceeds 31-bit signed NSIS maximum ({CHUNK_SIZE_MASK})"
        )));
        #[cfg(not(feature = "encode"))]
        return Err(CompressError::SizeOverflow(
            "NSIS 31-bit length limit exceeded",
        ));
    }
    Ok(len as u32)
}

#[inline]
fn check_nsis_u31_offset(offset: u64, _label: &str) -> Result<u32> {
    if offset > CHUNK_SIZE_MASK as u64 {
        #[cfg(feature = "encode")]
        return Err(CompressError::SizeOverflow(format!(
            "{_label} ({offset} bytes) exceeds 31-bit signed NSIS maximum ({CHUNK_SIZE_MASK})"
        )));
        #[cfg(not(feature = "encode"))]
        return Err(CompressError::SizeOverflow(
            "NSIS 31-bit offset limit exceeded",
        ));
    }
    Ok(offset as u32)
}

fn read_u32_le_opt<R: Read>(reader: &mut R) -> Result<Option<u32>> {
    let mut buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        match reader.read(&mut buf[filled..]) {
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
    Ok(Some(u32::from_le_bytes(buf)))
}

fn read_exact_mapped<R: Read>(reader: &mut R, mut buf: &mut [u8]) -> Result<()> {
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => return Err(CompressError::UnexpectedEof),
            Ok(n) => {
                let tmp = buf;
                buf = &mut tmp[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_read_error(e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn decode_via_dyn_read(data: &[u8], method: CompressionMethod) -> Result<Vec<u8>> {
        let mut cursor = Cursor::new(data);
        let reader: &mut dyn Read = &mut cursor;
        let mut dec: NsisDecoder<&mut dyn Read> = NsisDecoder::new(reader, method)?;
        let mut out = Vec::new();
        dec.read_to_end(&mut out).map_err(map_read_error)?;
        Ok(out)
    }

    #[test]
    fn nsis_decoder_dyn_read_none() {
        assert_eq!(
            decode_via_dyn_read(b"hello dyn", CompressionMethod::None).unwrap(),
            b"hello dyn"
        );
    }

    #[cfg(feature = "codec-zlib")]
    #[test]
    fn nsis_decoder_dyn_read_zlib() {
        // Raw DEFLATE stream for "hello"
        let raw_deflate = [0xCB, 0x48, 0xCD, 0xC9, 0xC9, 0x07, 0x00];
        assert_eq!(
            decode_via_dyn_read(&raw_deflate, CompressionMethod::Zlib).unwrap(),
            b"hello"
        );
    }

    #[cfg(feature = "codec-bzip2")]
    #[test]
    fn nsis_decoder_dyn_read_bzip2() {
        // Empty NSIS BZip2 stream (single EOS marker 0x17)
        let empty_bz = [super::super::bzip2::EOS_MARKER];
        assert_eq!(
            decode_via_dyn_read(&empty_bz, CompressionMethod::Bzip2).unwrap(),
            b""
        );
    }

    #[cfg(feature = "codec-lzma")]
    #[test]
    fn nsis_decoder_dyn_read_lzma() {
        // Compile-time + runtime check that `NsisDecoder<&mut dyn Read>` works with `LzmaStreamReader`.
        // Valid 5-byte NSIS LZMA header + truncated payload must cleanly return UnexpectedEof.
        let truncated_lzma = [0x5D, 0x00, 0x10, 0x00, 0x00];
        assert!(matches!(
            decode_via_dyn_read(&truncated_lzma, CompressionMethod::Lzma),
            Err(CompressError::UnexpectedEof)
        ));
    }

    #[cfg(feature = "encode")]
    #[test]
    fn writers_reject_31bit_offset_and_length_overflow() {
        // NonSolidWriter at exact i32::MAX boundary
        let mut nsw = NonSolidWriter::new(io::sink(), CompressOptions::none());
        nsw.bytes_written = CHUNK_SIZE_MASK as u64 - 4;
        nsw.datablock_start = 0;
        // Writing 1 byte needs 5 bytes (4 prefix + 1 payload) -> exceeds 0x7FFF_FFFF.
        assert!(matches!(
            nsw.write_entry(b"a"),
            Err(CompressError::SizeOverflow(_))
        ));
        assert!(matches!(
            nsw.write_chunk(b"a"),
            Err(CompressError::SizeOverflow(_))
        ));
        // Writing 0 bytes needs 4 bytes -> lands exactly at 0x7FFF_FFFF (succeeds),
        // then next offset is 0x7FFF_FFFF and writing 0 bytes exceeds 0x7FFF_FFFF.
        assert_eq!(nsw.write_entry(b"").unwrap(), CHUNK_SIZE_MASK as u64 - 4);
        assert!(matches!(
            nsw.write_entry(b""),
            Err(CompressError::SizeOverflow(_))
        ));

        // NonSolidWriter offset already past 0x7FFF_FFFF
        nsw.bytes_written = CHUNK_SIZE_MASK as u64 + 1;
        assert!(matches!(
            nsw.write_entry(b""),
            Err(CompressError::SizeOverflow(_))
        ));

        // SolidStreamWriter at exact i32::MAX boundary
        let mut sw = SolidStreamWriter::new(io::sink(), CompressOptions::none()).unwrap();
        sw.uncompressed_written = CHUNK_SIZE_MASK as u64 - 4;
        sw.datablock_start = 0;
        assert!(matches!(
            sw.write_entry(b"a"),
            Err(CompressError::SizeOverflow(_))
        ));
        assert_eq!(sw.write_entry(b"").unwrap(), CHUNK_SIZE_MASK as u64 - 4);
        assert!(matches!(
            sw.write_entry(b""),
            Err(CompressError::SizeOverflow(_))
        ));
        // Raw Write past 0x7FFF_FFFF fails with InvalidInput.
        let io_err = sw.write(b"x").unwrap_err();
        assert_eq!(io_err.kind(), io::ErrorKind::InvalidInput);
    }
}

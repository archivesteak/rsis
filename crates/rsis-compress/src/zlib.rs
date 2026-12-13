//! Exact NSIS raw DEFLATE codec (`-MAX_WBITS`, no zlib header, no Adler32 trailer).
//!
//! Mirrors `Source/czlib.h` (`deflateInit2(..., -MAX_WBITS, ...)`) and `Source/zlib/INFBLOCK.C`.

use std::io::{self, Read, Write};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;

use crate::error::{CompressError, Result};

/// Compress `data` using raw DEFLATE (exact NSIS `zlib` wire framing).
pub fn compress(data: &[u8], level: u32) -> Result<Vec<u8>> {
    let mut writer = ZlibWriter::new(Vec::new(), level);
    writer.write_all(data)?;
    writer.finish()
}

/// Decompress raw DEFLATE bytes (exact NSIS `zlib` wire framing).
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut reader = ZlibReader::new(data);
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .map_err(map_deflate_read_error)?;
    Ok(out)
}

/// Streaming raw DEFLATE writer matching NSIS `CZlib`.
pub struct ZlibWriter<W: Write> {
    inner: DeflateEncoder<W>,
}

impl<W: Write> ZlibWriter<W> {
    /// Create a new NSIS raw DEFLATE writer with compression level `0..=9`.
    pub fn new(writer: W, level: u32) -> Self {
        let compression = Compression::new(level.min(9));
        Self {
            inner: DeflateEncoder::new(writer, compression),
        }
    }

    /// Finish the raw DEFLATE stream and return the underlying writer.
    pub fn finish(self) -> Result<W> {
        Ok(self.inner.finish()?)
    }
}

impl<W: Write> Write for ZlibWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Streaming raw DEFLATE reader matching NSIS `exehead` inflate.
pub struct ZlibReader<R: Read> {
    inner: DeflateDecoder<R>,
}

impl<R: Read> ZlibReader<R> {
    /// Create a new NSIS raw DEFLATE reader.
    pub fn new(reader: R) -> Self {
        Self {
            inner: DeflateDecoder::new(reader),
        }
    }

    /// Unwrap and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.inner.into_inner()
    }
}

impl<R: Read> Read for ZlibReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

pub(crate) fn map_deflate_read_error(err: io::Error) -> CompressError {
    match err.kind() {
        io::ErrorKind::UnexpectedEof => CompressError::UnexpectedEof,
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => {
            CompressError::InvalidData(err.to_string())
        }
        _ => CompressError::Io(err),
    }
}

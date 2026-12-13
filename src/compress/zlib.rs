//! Exact NSIS raw DEFLATE codec (`-MAX_WBITS`, no zlib header, no Adler32 trailer).
//!
//! Mirrors `Source/czlib.h` (`deflateInit2(..., -MAX_WBITS, ...)`) and `Source/zlib/INFBLOCK.C`.

use std::io::{self, Read};
#[cfg(feature = "encode")]
use std::io::Write;

#[cfg(feature = "encode")]
use flate2::write::DeflateEncoder;
#[cfg(feature = "encode")]
use flate2::Compression;
use miniz_oxide::inflate::stream::{inflate, InflateState};
use miniz_oxide::inflate::{decompress_to_vec, TINFLStatus};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

use super::error::{CompressError, Result};

/// Compress `data` using raw DEFLATE (exact NSIS `zlib` wire framing).
#[cfg(feature = "encode")]
pub fn compress(data: &[u8], level: u32) -> Result<Vec<u8>> {
    let mut writer = ZlibWriter::new(Vec::new(), level);
    writer.write_all(data)?;
    writer.finish()
}

/// Decompress raw DEFLATE bytes (exact NSIS `zlib` wire framing).
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    decompress_to_vec(data).map_err(|err| match err.status {
        TINFLStatus::FailedCannotMakeProgress | TINFLStatus::NeedsMoreInput => {
            CompressError::UnexpectedEof
        }
        _ => CompressError::InvalidData(err.to_string()),
    })
}

/// Streaming raw DEFLATE writer matching NSIS `CZlib`.
#[cfg(feature = "encode")]
pub struct ZlibWriter<W: Write> {
    inner: DeflateEncoder<W>,
}

#[cfg(feature = "encode")]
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

#[cfg(feature = "encode")]
impl<W: Write> Write for ZlibWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Streaming raw DEFLATE reader matching NSIS `exehead` inflate (backed by `miniz_oxide`).
pub struct ZlibReader<R: Read> {
    inner: R,
    state: Box<InflateState>,
    in_buf: Box<[u8; 4096]>,
    in_pos: usize,
    in_len: usize,
    eof: bool,
    done: bool,
}

impl<R: Read> ZlibReader<R> {
    /// Create a new NSIS raw DEFLATE reader.
    pub fn new(reader: R) -> Self {
        Self {
            inner: reader,
            state: InflateState::new_boxed(DataFormat::Raw),
            in_buf: Box::new([0u8; 4096]),
            in_pos: 0,
            in_len: 0,
            eof: false,
            done: false,
        }
    }

    /// Unwrap and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for ZlibReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }

        loop {
            if self.in_pos == self.in_len && !self.eof {
                loop {
                    match self.inner.read(&mut self.in_buf[..]) {
                        Ok(0) => {
                            self.eof = true;
                            break;
                        }
                        Ok(n) => {
                            self.in_pos = 0;
                            self.in_len = n;
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
            }

            let res = inflate(
                &mut self.state,
                &self.in_buf[self.in_pos..self.in_len],
                buf,
                MZFlush::None,
            );
            self.in_pos += res.bytes_consumed;

            match res.status {
                Ok(MZStatus::StreamEnd) => {
                    self.done = true;
                    return Ok(res.bytes_written);
                }
                Ok(_) => {
                    if res.bytes_written > 0 {
                        return Ok(res.bytes_written);
                    }
                    if res.bytes_consumed == 0 && self.eof && self.in_pos == self.in_len {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated raw DEFLATE stream",
                        ));
                    }
                }
                Err(MZError::Buf) => {
                    if res.bytes_written > 0 {
                        return Ok(res.bytes_written);
                    }
                    if self.eof && self.in_pos == self.in_len {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated raw DEFLATE stream",
                        ));
                    }
                }
                Err(MZError::Data) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid raw DEFLATE data",
                    ));
                }
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "DEFLATE stream error",
                    ));
                }
            }
        }
    }
}

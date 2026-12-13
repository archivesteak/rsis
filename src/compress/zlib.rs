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
use miniz_oxide::inflate::core::{
    decompress as tinfl_decompress, inflate_flags, DecompressorOxide, TINFL_LZ_DICT_SIZE,
};
use miniz_oxide::inflate::{decompress_to_vec, TINFLStatus};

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
        _ => {
            #[cfg(feature = "encode")]
            {
                CompressError::InvalidData(err.to_string())
            }
            #[cfg(not(feature = "encode"))]
            {
                CompressError::InvalidData("invalid raw DEFLATE data")
            }
        }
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

/// Heap-allocated raw DEFLATE inflate state, 32 KiB ring dictionary, and input read buffer.
struct RawInflateState {
    decomp: DecompressorOxide,
    dict: [u8; TINFL_LZ_DICT_SIZE],
    in_buf: [u8; 4096],
}

/// Streaming raw DEFLATE reader matching NSIS `exehead` inflate (backed by `miniz_oxide`).
///
/// Calls `miniz_oxide::inflate::core::decompress` directly with raw-DEFLATE flags (`0` /
/// `TINFL_FLAG_HAS_MORE_INPUT`) so LLVM dead-strips zlib header and Adler32 code in `stub`.
pub struct ZlibReader<R: Read> {
    inner: R,
    state: Box<RawInflateState>,
    dict_ofs: usize,
    dict_avail: usize,
    in_pos: usize,
    in_len: usize,
    eof: bool,
    done: bool,
    failed: bool,
}

impl<R: Read> ZlibReader<R> {
    /// Create a new NSIS raw DEFLATE reader.
    pub fn new(reader: R) -> Self {
        Self {
            inner: reader,
            state: Box::new(RawInflateState {
                decomp: DecompressorOxide::new(),
                dict: [0u8; TINFL_LZ_DICT_SIZE],
                in_buf: [0u8; 4096],
            }),
            dict_ofs: 0,
            dict_avail: 0,
            in_pos: 0,
            in_len: 0,
            eof: false,
            done: false,
            failed: false,
        }
    }

    /// Reset this reader for a new raw DEFLATE stream from `inner`, reusing the heap-allocated
    /// inflate state, 32 KiB sliding-window dictionary, and input buffer across non-solid chunks.
    pub fn reset(&mut self, inner: R) {
        self.inner = inner;
        self.state.decomp.init();
        self.state.dict.fill(0);
        self.dict_ofs = 0;
        self.dict_avail = 0;
        self.in_pos = 0;
        self.in_len = 0;
        self.eof = false;
        self.done = false;
        self.failed = false;
    }

    /// Unwrap and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.inner
    }

    #[inline]
    fn drain_dict(&mut self, buf: &mut [u8]) -> usize {
        let n = self.dict_avail.min(buf.len());
        buf[..n].copy_from_slice(&self.state.dict[self.dict_ofs..self.dict_ofs + n]);
        self.dict_avail -= n;
        self.dict_ofs = (self.dict_ofs + n) & (TINFL_LZ_DICT_SIZE - 1);
        n
    }
}

impl<R: Read> Read for ZlibReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.dict_avail > 0 {
            return Ok(self.drain_dict(buf));
        }
        if self.done {
            return Ok(0);
        }
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid raw DEFLATE data",
            ));
        }

        loop {
            if self.in_pos == self.in_len && !self.eof {
                loop {
                    match self.inner.read(&mut self.state.in_buf[..]) {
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

            let flags = if self.eof {
                0
            } else {
                inflate_flags::TINFL_FLAG_HAS_MORE_INPUT
            };
            let (status, in_consumed, out_written) = tinfl_decompress(
                &mut self.state.decomp,
                &self.state.in_buf[self.in_pos..self.in_len],
                &mut self.state.dict,
                self.dict_ofs,
                flags,
            );
            self.in_pos += in_consumed;

            match status {
                TINFLStatus::Done => {
                    self.done = true;
                    if out_written > 0 {
                        self.dict_avail = out_written;
                        return Ok(self.drain_dict(buf));
                    }
                    return Ok(0);
                }
                TINFLStatus::HasMoreOutput => {
                    if out_written > 0 {
                        self.dict_avail = out_written;
                        return Ok(self.drain_dict(buf));
                    }
                }
                TINFLStatus::NeedsMoreInput => {
                    if out_written > 0 {
                        self.dict_avail = out_written;
                        return Ok(self.drain_dict(buf));
                    }
                    if self.eof || (in_consumed == 0 && self.in_pos < self.in_len) {
                        self.failed = true;
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated raw DEFLATE stream",
                        ));
                    }
                }
                TINFLStatus::FailedCannotMakeProgress => {
                    self.failed = true;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated raw DEFLATE stream",
                    ));
                }
                _ => {
                    self.failed = true;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid raw DEFLATE data",
                    ));
                }
            }
        }
    }
}

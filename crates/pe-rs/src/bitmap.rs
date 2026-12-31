#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::binary::BinaryReader;
use crate::error::{PeError, Result};
use crate::resource::{ResourceEditor, DEFAULT_LANG_ID, IDB_BITMAP1, RT_BITMAP};

/// Size of Win32 `BITMAPFILEHEADER` stripped when embedding a `.bmp` as `RT_BITMAP`.
pub const BITMAP_FILE_HEADER_SIZE: usize = 14;
/// Size of `BITMAPCOREHEADER`.
pub const BITMAP_CORE_HEADER_SIZE: u32 = 12;
/// Size of `BITMAPINFOHEADER`.
pub const BITMAP_INFO_HEADER_SIZE: u32 = 40;

/// Parsed BMP DIB header dimensions and bit-depth metadata (matching `BinInterop.cpp::GENERICIMAGEINFO`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct BmpInfo {
    pub header_size: u32,
    pub width: u32,
    pub height: u32,
    pub raw_height: i32,
    pub planes: u16,
    pub bpp: u16,
}

impl BmpInfo {
    /// Returns `true` if this bitmap is a top-down DIB (`biHeight < 0`).
    #[inline]
    pub fn is_top_down(&self) -> bool {
        self.raw_height < 0
    }

    /// Matches NSIS `LoadImageCanLoadFileFromResource` (`BinInterop.cpp` lines 522-526):
    /// only bottom-up `BITMAPCOREHEADER` (12) and `BITMAPINFOHEADER` (40) are supported.
    #[inline]
    pub fn load_image_compatible(&self) -> bool {
        (self.header_size == BITMAP_CORE_HEADER_SIZE
            || self.header_size == BITMAP_INFO_HEADER_SIZE)
            && !self.is_top_down()
    }
}

/// Safe Rust BMP-to-`RT_BITMAP` converter and NSIS `CheckBitmap` helper.
pub struct BitmapEditor;

impl BitmapEditor {
    /// Parses DIB header metadata from raw `RT_BITMAP` resource bytes (without `BITMAPFILEHEADER`).
    pub fn parse_dib_info(dib_bytes: &[u8]) -> Result<BmpInfo> {
        if dib_bytes.len() < 12 {
            return Err(PeError::InvalidBitmap(format!(
                "DIB header too small ({} bytes)",
                dib_bytes.len()
            )));
        }
        let mut reader = BinaryReader::new(dib_bytes);
        let header_size = reader.read_u32("DIB.biSize")?;

        if header_size == BITMAP_CORE_HEADER_SIZE {
            let width = reader.read_u16("BITMAPCOREHEADER.bcWidth")? as u32;
            // BITMAPCOREHEADER.bcHeight is unsigned WORD per Win32 spec (always bottom-up).
            let raw_height = reader.read_u16("BITMAPCOREHEADER.bcHeight")? as i32;
            let planes = reader.read_u16("BITMAPCOREHEADER.bcPlanes")?;
            let bpp = reader.read_u16("BITMAPCOREHEADER.bcBitCount")?;
            if width == 0 || raw_height == 0 || planes != 1 {
                return Err(PeError::InvalidBitmap(format!(
                    "invalid BITMAPCOREHEADER dimensions/planes ({width}x{raw_height}, planes={planes})"
                )));
            }
            Ok(BmpInfo {
                header_size,
                width,
                height: raw_height as u32,
                raw_height,
                planes,
                bpp,
            })
        } else if header_size >= BITMAP_INFO_HEADER_SIZE {
            if dib_bytes.len() < header_size as usize {
                return Err(PeError::InvalidBitmap(format!(
                    "truncated BITMAPINFOHEADER ({} < {header_size} bytes)",
                    dib_bytes.len()
                )));
            }
            let signed_width = reader.read_i32("BITMAPINFOHEADER.biWidth")?;
            let raw_height = reader.read_i32("BITMAPINFOHEADER.biHeight")?;
            let planes = reader.read_u16("BITMAPINFOHEADER.biPlanes")?;
            let bpp = reader.read_u16("BITMAPINFOHEADER.biBitCount")?;
            if signed_width <= 0 || raw_height == 0 || raw_height == i32::MIN || planes != 1 {
                return Err(PeError::InvalidBitmap(format!(
                    "invalid BITMAPINFOHEADER dimensions/planes ({signed_width}x{raw_height}, planes={planes})"
                )));
            }
            Ok(BmpInfo {
                header_size,
                width: signed_width as u32,
                height: raw_height.unsigned_abs(),
                raw_height,
                planes,
                bpp,
            })
        } else {
            Err(PeError::InvalidBitmap(format!(
                "unsupported DIB header size: {header_size}"
            )))
        }
    }

    /// Validates a `.bmp` file buffer (including 14-byte `BITMAPFILEHEADER`) and returns its [`BmpInfo`].
    pub fn parse_bmp_info(bmp_bytes: &[u8]) -> Result<BmpInfo> {
        if bmp_bytes.len() < BITMAP_FILE_HEADER_SIZE + 12 {
            return Err(PeError::InvalidBitmap(format!(
                "BMP file too small ({} bytes)",
                bmp_bytes.len()
            )));
        }
        if &bmp_bytes[0..2] != b"BM" {
            return Err(PeError::InvalidBitmap(
                "missing 'BM' BITMAPFILEHEADER signature".into(),
            ));
        }

        let mut reader = BinaryReader::with_offset(bmp_bytes, 2)?;
        let file_size = reader.read_u32("BITMAPFILEHEADER.bfSize")?;
        let _reserved1 = reader.read_u16("BITMAPFILEHEADER.bfReserved1")?;
        let _reserved2 = reader.read_u16("BITMAPFILEHEADER.bfReserved2")?;
        let bits_offset = reader.read_u32("BITMAPFILEHEADER.bfOffBits")?;

        if file_size != 0
            && (file_size <= (BITMAP_FILE_HEADER_SIZE + 12) as u32
                || (file_size as usize) > bmp_bytes.len())
        {
            return Err(PeError::InvalidBitmap(format!(
                "invalid BITMAPFILEHEADER.bfSize ({file_size}, buffer={})",
                bmp_bytes.len()
            )));
        }
        if bits_offset != 0
            && (bits_offset < (BITMAP_FILE_HEADER_SIZE + 12) as u32
                || (bits_offset as usize) > bmp_bytes.len())
        {
            return Err(PeError::InvalidBitmap(format!(
                "invalid BITMAPFILEHEADER.bfOffBits ({bits_offset}, buffer={})",
                bmp_bytes.len()
            )));
        }

        Self::parse_dib_info(&bmp_bytes[BITMAP_FILE_HEADER_SIZE..])
    }

    /// Converts `.bmp` file bytes into `RT_BITMAP` resource bytes by validating the header
    /// and stripping the 14-byte `BITMAPFILEHEADER`.
    pub fn bmp_to_resource(bmp_bytes: &[u8]) -> Result<Vec<u8>> {
        let _info = Self::parse_bmp_info(bmp_bytes)?;
        Ok(bmp_bytes[BITMAP_FILE_HEADER_SIZE..].to_vec())
    }

    /// Validates a `.bmp` against optional width, height, and max bit-depth constraints
    /// and updates `(RT_BITMAP, res_id, lang_id)` in `editor` (port of `util.cpp::update_bitmap`).
    pub fn update_bitmap(
        editor: &mut ResourceEditor,
        res_id: u16,
        lang_id: u16,
        bmp_bytes: &[u8],
        expected_width: Option<u32>,
        expected_height: Option<u32>,
        max_bpp: Option<u16>,
    ) -> Result<BmpInfo> {
        let info = Self::parse_bmp_info(bmp_bytes)?;
        if !info.load_image_compatible() {
            return Err(PeError::InvalidBitmap(format!(
                "bitmap header (size={}, top_down={}) is incompatible with Win32 LoadImage from resource",
                info.header_size,
                info.is_top_down()
            )));
        }
        if let Some(w) = expected_width {
            if info.width != w {
                return Err(PeError::InvalidBitmap(format!(
                    "bitmap width mismatch: expected {w}, got {}",
                    info.width
                )));
            }
        }
        if let Some(h) = expected_height {
            if info.height != h {
                return Err(PeError::InvalidBitmap(format!(
                    "bitmap height mismatch: expected {h}, got {}",
                    info.height
                )));
            }
        }
        if let Some(max) = max_bpp {
            if info.bpp > max {
                return Err(PeError::InvalidBitmap(format!(
                    "bitmap has {} bpp (maximum allowed is {max})",
                    info.bpp
                )));
            }
        }

        let rsrc_bytes = bmp_bytes[BITMAP_FILE_HEADER_SIZE..].to_vec();
        editor.update_resource(RT_BITMAP, res_id, lang_id, rsrc_bytes)?;
        Ok(info)
    }

    /// Replaces the `CheckBitmap` resource (`RT_BITMAP`, `IDB_BITMAP1 = 110`, `DEFAULT_LANG_ID`),
    /// enforcing the classic Win32 tree-checkbox constraints: `96x16` pixels and `<= 8` bpp.
    pub fn update_check_bitmap(
        editor: &mut ResourceEditor,
        bmp_bytes: &[u8],
    ) -> Result<BmpInfo> {
        Self::update_bitmap(
            editor,
            IDB_BITMAP1,
            DEFAULT_LANG_ID,
            bmp_bytes,
            Some(96),
            Some(16),
            Some(8),
        )
    }
}

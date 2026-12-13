//! NSIS UI binary structures: `CtlColors` (`struct ctlcolors`) and `BgFont` (Win32 `LOGFONT`).

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::error::FormatError;

/// Windows-1252 code points for byte range `0x80..=0x9F` (used when `encoding` feature is disabled).
#[cfg(not(feature = "encoding"))]
pub(super) const CP1252_80_9F: [u16; 32] = [
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, // 80..87
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F, // 88..8F
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, // 90..97
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178, // 98..9F
];

#[cfg(not(feature = "encoding"))]
pub(super) fn cp1252_decode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let ch = if (0x80..=0x9F).contains(&b) {
            char::from_u32(CP1252_80_9F[(b - 0x80) as usize] as u32).unwrap_or('\u{FFFD}')
        } else {
            b as char
        };
        out.push(ch);
    }
    out
}

#[cfg(not(feature = "encoding"))]
pub(super) fn cp1252_encode_char(ch: char) -> Option<u8> {
    let cp = ch as u32;
    if cp <= 0x7F || (0xA0..=0xFF).contains(&cp) {
        return Some(cp as u8);
    }
    if cp <= 0xFFFF {
        let target = cp as u16;
        if let Some(idx) = CP1252_80_9F.iter().position(|&c| c == target) {
            return Some((0x80 + idx) as u8);
        }
    }
    None
}

// `CtlColors` flags (`CC_*` in `Source/exehead/fileform.h`).
pub const CC_TEXT: u32 = 1;
pub const CC_TEXT_SYS: u32 = 2;
pub const CC_BK: u32 = 4;
pub const CC_BK_SYS: u32 = 8;
pub const CC_BKB: u32 = 16;
pub const CC_FLAGSMASK: u32 = 0x1F;
pub const CC_FLAGSSHIFTFORZERO: u32 = 5;

/// Serialized byte size of `ctlcolors32` (6 32-bit fields = 24 bytes).
pub const CTLCOLORS_SIZE_32: usize = 24;

/// Serialized byte size of `ctlcolors64` (28 bytes; `bkb` is 64-bit and precedes `lb_style`).
pub const CTLCOLORS_SIZE_64: usize = 28;

// Common Win32 GDI constants referenced by `CtlColors` and `BgFont` (`Source/Platform.h`).
pub const BS_SOLID: u32 = 0;
pub const BS_NULL: u32 = 1;
pub const TRANSPARENT: i32 = 1;
pub const OPAQUE: i32 = 2;
pub const COLOR_WINDOW: i32 = 5;
pub const COLOR_BTNFACE: i32 = 15;
pub const COLOR_HOTLIGHT: i32 = 26;

/// Exact binary match to `ctlcolors32` / `ctlcolors64` in `Source/exehead/fileform.h`.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct CtlColors {
    /// Foreground text `COLORREF` (`0x00BBGGRR`) or system color index when `CC_TEXT_SYS` is set.
    pub text: u32,
    /// Background `COLORREF` (`0x00BBGGRR`) or system color index when `CC_BK_SYS` is set.
    pub bkc: u32,
    /// Brush style (`BS_SOLID`, `BS_NULL`).
    pub lb_style: u32,
    /// Runtime `HBRUSH` handle slot (always `0` on disk when emitted by `makensis`).
    pub bkb: i32,
    /// Background mix mode (`TRANSPARENT = 1` or `OPAQUE = 2`).
    pub bkmode: i32,
    /// `CC_*` bitmask.
    pub flags: u32,
}

impl CtlColors {
    /// Serializes `CtlColors` in 32-bit layout (24 bytes: `text, bkc, lb_style, bkb, bkmode, flags`).
    pub fn to_le_bytes(&self) -> [u8; CTLCOLORS_SIZE_32] {
        let mut out = [0u8; CTLCOLORS_SIZE_32];
        out[0..4].copy_from_slice(&self.text.to_le_bytes());
        out[4..8].copy_from_slice(&self.bkc.to_le_bytes());
        out[8..12].copy_from_slice(&self.lb_style.to_le_bytes());
        out[12..16].copy_from_slice(&self.bkb.to_le_bytes());
        out[16..20].copy_from_slice(&self.bkmode.to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    /// Deserializes `CtlColors` from at least 24 little-endian bytes (32-bit layout).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < CTLCOLORS_SIZE_32 {
            return Err(FormatError::BufferTooShort {
                expected: CTLCOLORS_SIZE_32,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            text: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            bkc: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            lb_style: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            bkb: i32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            bkmode: i32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            flags: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        })
    }

    /// Serializes `CtlColors` in 64-bit layout (28 bytes: `text, bkc, bkb(i64), lb_style, bkmode, flags`),
    /// matching `ctlcolors_writer::write` in `Source/fileform.cpp`.
    pub fn to_le_bytes_64(&self) -> [u8; CTLCOLORS_SIZE_64] {
        let mut out = [0u8; CTLCOLORS_SIZE_64];
        out[0..4].copy_from_slice(&self.text.to_le_bytes());
        out[4..8].copy_from_slice(&self.bkc.to_le_bytes());
        out[8..16].copy_from_slice(&(self.bkb as i64).to_le_bytes());
        out[16..20].copy_from_slice(&self.lb_style.to_le_bytes());
        out[20..24].copy_from_slice(&self.bkmode.to_le_bytes());
        out[24..28].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    /// Deserializes `CtlColors` from at least 28 little-endian bytes (64-bit layout).
    pub fn from_le_bytes_64(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < CTLCOLORS_SIZE_64 {
            return Err(FormatError::BufferTooShort {
                expected: CTLCOLORS_SIZE_64,
                actual: bytes.len(),
            });
        }
        let bkb64 = i64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let bkb = i32::try_from(bkb64).map_err(|_| FormatError::BrushValueOverflow(bkb64))?;
        Ok(Self {
            text: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            bkc: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            lb_style: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            bkb,
            bkmode: i32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
            flags: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
        })
    }
}

/// Win32 `LF_FACESIZE` (maximum characters in `LOGFONT::lfFaceName`, including NUL).
pub const LF_FACESIZE: usize = 32;

/// Fixed prefix byte size of Win32 `LOGFONT` before `lfFaceName` (`5 * 4 + 8 = 28` bytes).
pub const BGFONT_HEADER_SIZE: usize = 28;

/// Exact byte size of `LOGFONTW` (`NB_BGFONT` in Unicode installers: `28 + 32 * 2 = 92` bytes).
pub const BGFONT_SIZE_UNICODE: usize = BGFONT_HEADER_SIZE + LF_FACESIZE * 2;

/// Exact byte size of `LOGFONTA` (`NB_BGFONT` in ANSI installers: `28 + 32 * 1 = 60` bytes).
pub const BGFONT_SIZE_ANSI: usize = BGFONT_HEADER_SIZE + LF_FACESIZE;

// Standard Win32 `LOGFONT` constants (`Source/Platform.h`).
pub const FW_NORMAL: i32 = 400;
pub const FW_BOLD: i32 = 700;
pub const DEFAULT_CHARSET: u8 = 1;
pub const SHIFTJIS_CHARSET: u8 = 128;
pub const OUT_DEFAULT_PRECIS: u8 = 0;
pub const CLIP_DEFAULT_PRECIS: u8 = 0;
pub const DEFAULT_QUALITY: u8 = 0;
pub const DEFAULT_PITCH: u8 = 0;

/// Exact binary match to Win32 `LOGFONTW` / `LOGFONTA` stored in the `NB_BGFONT` block
/// (`LOGFONT_writer::write` in `Source/fileform.cpp`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct BgFont {
    pub height: i32,
    pub width: i32,
    pub escapement: i32,
    pub orientation: i32,
    pub weight: i32,
    pub italic: u8,
    pub underline: u8,
    pub strike_out: u8,
    pub char_set: u8,
    pub out_precision: u8,
    pub clip_precision: u8,
    pub quality: u8,
    pub pitch_and_family: u8,
    /// Font face name (truncated on serialization to at most `LF_FACESIZE - 1` = 31 code units/bytes).
    pub face_name: String,
}

impl Default for BgFont {
    /// Returns NSIS's default background gradient font (`bg_default_font` in `Source/build.cpp`):
    /// 40px bold italic "Times New Roman".
    fn default() -> Self {
        Self {
            height: 40,
            width: 0,
            escapement: 0,
            orientation: 0,
            weight: FW_BOLD,
            italic: 1,
            underline: 0,
            strike_out: 0,
            char_set: DEFAULT_CHARSET,
            out_precision: OUT_DEFAULT_PRECIS,
            clip_precision: CLIP_DEFAULT_PRECIS,
            quality: DEFAULT_QUALITY,
            pitch_and_family: DEFAULT_PITCH,
            face_name: "Times New Roman".to_string(),
        }
    }
}

impl BgFont {
    /// Returns the on-disk serialized size (`92` for Unicode, `60` for ANSI).
    pub const fn serialized_size(unicode: bool) -> usize {
        if unicode {
            BGFONT_SIZE_UNICODE
        } else {
            BGFONT_SIZE_ANSI
        }
    }

    fn write_prefix(&self, out: &mut [u8]) {
        out[0..4].copy_from_slice(&self.height.to_le_bytes());
        out[4..8].copy_from_slice(&self.width.to_le_bytes());
        out[8..12].copy_from_slice(&self.escapement.to_le_bytes());
        out[12..16].copy_from_slice(&self.orientation.to_le_bytes());
        out[16..20].copy_from_slice(&self.weight.to_le_bytes());
        out[20] = self.italic;
        out[21] = self.underline;
        out[22] = self.strike_out;
        out[23] = self.char_set;
        out[24] = self.out_precision;
        out[25] = self.clip_precision;
        out[26] = self.quality;
        out[27] = self.pitch_and_family;
    }

    fn read_prefix(bytes: &[u8]) -> (i32, i32, i32, i32, i32, [u8; 8]) {
        (
            i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            i32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            i32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            i32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            [
                bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26],
                bytes[27],
            ],
        )
    }

    /// Serializes `BgFont` as Win32 `LOGFONTW` (92 bytes).
    pub fn to_le_bytes_unicode(&self) -> [u8; BGFONT_SIZE_UNICODE] {
        let mut out = [0u8; BGFONT_SIZE_UNICODE];
        self.write_prefix(&mut out);
        for (i, cu) in self
            .face_name
            .encode_utf16()
            .take(LF_FACESIZE - 1)
            .enumerate()
        {
            let off = BGFONT_HEADER_SIZE + i * 2;
            out[off..off + 2].copy_from_slice(&cu.to_le_bytes());
        }
        out
    }

    /// Deserializes `BgFont` from at least 92 bytes (`LOGFONTW`).
    pub fn from_le_bytes_unicode(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < BGFONT_SIZE_UNICODE {
            return Err(FormatError::BufferTooShort {
                expected: BGFONT_SIZE_UNICODE,
                actual: bytes.len(),
            });
        }
        let (height, width, escapement, orientation, weight, flags) = Self::read_prefix(bytes);
        let mut units = Vec::with_capacity(LF_FACESIZE);
        for i in 0..LF_FACESIZE {
            let off = BGFONT_HEADER_SIZE + i * 2;
            let cu = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
            if cu == 0 {
                break;
            }
            units.push(cu);
        }
        let face_name = String::from_utf16(&units).map_err(|_| FormatError::InvalidUtf16)?;
        Ok(Self {
            height,
            width,
            escapement,
            orientation,
            weight,
            italic: flags[0],
            underline: flags[1],
            strike_out: flags[2],
            char_set: flags[3],
            out_precision: flags[4],
            clip_precision: flags[5],
            quality: flags[6],
            pitch_and_family: flags[7],
            face_name,
        })
    }

    /// Serializes `BgFont` as Win32 `LOGFONTA` (60 bytes, Windows-1252 face name).
    pub fn to_le_bytes_ansi(&self) -> [u8; BGFONT_SIZE_ANSI] {
        let mut out = [0u8; BGFONT_SIZE_ANSI];
        self.write_prefix(&mut out);
        #[cfg(feature = "encoding")]
        {
            let (encoded, _, _) = encoding_rs::WINDOWS_1252.encode(&self.face_name);
            let copy_len = encoded.len().min(LF_FACESIZE - 1);
            out[BGFONT_HEADER_SIZE..BGFONT_HEADER_SIZE + copy_len]
                .copy_from_slice(&encoded[..copy_len]);
        }
        #[cfg(not(feature = "encoding"))]
        {
            for (i, ch) in self.face_name.chars().take(LF_FACESIZE - 1).enumerate() {
                out[BGFONT_HEADER_SIZE + i] = cp1252_encode_char(ch).unwrap_or(b'?');
            }
        }
        out
    }

    /// Deserializes `BgFont` from at least 60 bytes (`LOGFONTA`, Windows-1252 face name).
    pub fn from_le_bytes_ansi(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < BGFONT_SIZE_ANSI {
            return Err(FormatError::BufferTooShort {
                expected: BGFONT_SIZE_ANSI,
                actual: bytes.len(),
            });
        }
        let (height, width, escapement, orientation, weight, flags) = Self::read_prefix(bytes);
        let face_slice = &bytes[BGFONT_HEADER_SIZE..BGFONT_SIZE_ANSI];
        let end = face_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(LF_FACESIZE);
        #[cfg(feature = "encoding")]
        let face_name = encoding_rs::WINDOWS_1252
            .decode_without_bom_handling(&face_slice[..end])
            .0
            .into_owned();
        #[cfg(not(feature = "encoding"))]
        let face_name = cp1252_decode(&face_slice[..end]);
        Ok(Self {
            height,
            width,
            escapement,
            orientation,
            weight,
            italic: flags[0],
            underline: flags[1],
            strike_out: flags[2],
            char_set: flags[3],
            out_precision: flags[4],
            clip_precision: flags[5],
            quality: flags[6],
            pitch_and_family: flags[7],
            face_name,
        })
    }

    /// Serializes `BgFont` to a `Vec<u8>` using either Unicode (92 B) or ANSI (60 B) layout.
    pub fn to_le_bytes(&self, unicode: bool) -> Vec<u8> {
        if unicode {
            self.to_le_bytes_unicode().to_vec()
        } else {
            self.to_le_bytes_ansi().to_vec()
        }
    }

    /// Deserializes `BgFont` using either Unicode (92 B) or ANSI (60 B) layout.
    pub fn from_le_bytes(bytes: &[u8], unicode: bool) -> Result<Self, FormatError> {
        if unicode {
            Self::from_le_bytes_unicode(bytes)
        } else {
            Self::from_le_bytes_ansi(bytes)
        }
    }
}

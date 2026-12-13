//! NSIS UI binary structures: `CtlColors` (`struct ctlcolors`) and `BgFont` (Win32 `LOGFONT`).

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::cursor::{CursorReader, CursorWriter};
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
        let mut w = CursorWriter::new(&mut out);
        w.write_u32(self.text);
        w.write_u32(self.bkc);
        w.write_u32(self.lb_style);
        w.write_i32(self.bkb);
        w.write_i32(self.bkmode);
        w.write_u32(self.flags);
        debug_assert_eq!(w.position(), CTLCOLORS_SIZE_32);
        out
    }

    /// Deserializes `CtlColors` from at least 24 little-endian bytes (32-bit layout).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = CursorReader::new(bytes, CTLCOLORS_SIZE_32)?;
        Ok(Self {
            text: r.read_u32(),
            bkc: r.read_u32(),
            lb_style: r.read_u32(),
            bkb: r.read_i32(),
            bkmode: r.read_i32(),
            flags: r.read_u32(),
        })
    }

    /// Serializes `CtlColors` in 64-bit layout (28 bytes: `text, bkc, bkb(i64), lb_style, bkmode, flags`),
    /// matching `ctlcolors_writer::write` in `Source/fileform.cpp`.
    pub fn to_le_bytes_64(&self) -> [u8; CTLCOLORS_SIZE_64] {
        let mut out = [0u8; CTLCOLORS_SIZE_64];
        let mut w = CursorWriter::new(&mut out);
        w.write_u32(self.text);
        w.write_u32(self.bkc);
        w.write_i64(self.bkb as i64);
        w.write_u32(self.lb_style);
        w.write_i32(self.bkmode);
        w.write_u32(self.flags);
        debug_assert_eq!(w.position(), CTLCOLORS_SIZE_64);
        out
    }

    /// Deserializes `CtlColors` from at least 28 little-endian bytes (64-bit layout).
    pub fn from_le_bytes_64(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = CursorReader::new(bytes, CTLCOLORS_SIZE_64)?;
        let text = r.read_u32();
        let bkc = r.read_u32();
        let bkb64 = r.read_i64();
        let bkb = i32::try_from(bkb64).map_err(|_| FormatError::BrushValueOverflow(bkb64))?;
        let lb_style = r.read_u32();
        let bkmode = r.read_i32();
        let flags = r.read_u32();
        Ok(Self {
            text,
            bkc,
            lb_style,
            bkb,
            bkmode,
            flags,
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

    fn write_prefix(&self, w: &mut CursorWriter<'_>) {
        w.write_i32(self.height);
        w.write_i32(self.width);
        w.write_i32(self.escapement);
        w.write_i32(self.orientation);
        w.write_i32(self.weight);
        w.write_u8(self.italic);
        w.write_u8(self.underline);
        w.write_u8(self.strike_out);
        w.write_u8(self.char_set);
        w.write_u8(self.out_precision);
        w.write_u8(self.clip_precision);
        w.write_u8(self.quality);
        w.write_u8(self.pitch_and_family);
        debug_assert_eq!(w.position(), BGFONT_HEADER_SIZE);
    }

    fn read_prefix(r: &mut CursorReader<'_>) -> (i32, i32, i32, i32, i32, [u8; 8]) {
        (
            r.read_i32(),
            r.read_i32(),
            r.read_i32(),
            r.read_i32(),
            r.read_i32(),
            r.read_array::<8>(),
        )
    }

    /// Serializes `BgFont` as Win32 `LOGFONTW` (92 bytes).
    pub fn to_le_bytes_unicode(&self) -> [u8; BGFONT_SIZE_UNICODE] {
        let mut out = [0u8; BGFONT_SIZE_UNICODE];
        let mut w = CursorWriter::new(&mut out);
        self.write_prefix(&mut w);
        for cu in self.face_name.encode_utf16().take(LF_FACESIZE - 1) {
            w.write_u16(cu);
        }
        out
    }

    /// Deserializes `BgFont` from at least 92 bytes (`LOGFONTW`).
    pub fn from_le_bytes_unicode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = CursorReader::new(bytes, BGFONT_SIZE_UNICODE)?;
        let (height, width, escapement, orientation, weight, flags) = Self::read_prefix(&mut r);
        let mut units = Vec::with_capacity(LF_FACESIZE);
        for _ in 0..LF_FACESIZE {
            let cu = r.read_u16();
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
        let mut w = CursorWriter::new(&mut out);
        self.write_prefix(&mut w);
        #[cfg(feature = "encoding")]
        {
            let (encoded, _, _) = encoding_rs::WINDOWS_1252.encode(&self.face_name);
            let copy_len = encoded.len().min(LF_FACESIZE - 1);
            w.write_bytes(&encoded[..copy_len]);
        }
        #[cfg(not(feature = "encoding"))]
        {
            for ch in self.face_name.chars().take(LF_FACESIZE - 1) {
                w.write_u8(cp1252_encode_char(ch).unwrap_or(b'?'));
            }
        }
        out
    }

    /// Deserializes `BgFont` from at least 60 bytes (`LOGFONTA`, Windows-1252 face name).
    pub fn from_le_bytes_ansi(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = CursorReader::new(bytes, BGFONT_SIZE_ANSI)?;
        let (height, width, escapement, orientation, weight, flags) = Self::read_prefix(&mut r);
        let face_slice = r.read_slice(LF_FACESIZE);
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

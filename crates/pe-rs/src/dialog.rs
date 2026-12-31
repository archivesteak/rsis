#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::binary::{BinaryReader, BinaryWriter};
use crate::error::{PeError, Result};
use crate::resource::{
    ResourceEditor, ANY_LANG_ID, DEFAULT_LANG_ID, IDD_DIR, IDD_INST, IDD_INSTFILES, IDD_LICENSE,
    IDD_LICENSE_FSCB, IDD_LICENSE_FSRB, IDD_SELCOM, IDD_UNINST, IDD_VERIFY, RT_DIALOG,
};

/// Extended dialog template signature (`dlgVer = 0x0001`, `signature = 0xFFFF`).
pub const EXTENDED_DIALOG_SIGNATURE: u32 = 0xFFFF_0001;

// Predefined Win32 dialog control class atoms
pub const ATOM_CLASS_BUTTON: u16 = 0x0080;
pub const ATOM_CLASS_EDIT: u16 = 0x0081;
pub const ATOM_CLASS_STATIC: u16 = 0x0082;
pub const ATOM_CLASS_LISTBOX: u16 = 0x0083;
pub const ATOM_CLASS_SCROLLBAR: u16 = 0x0084;
pub const ATOM_CLASS_COMBOBOX: u16 = 0x0085;

// Win32 Dialog / Window / Control styles (matching Platform.h & Windows headers)
pub const WS_CHILD: u32 = 0x4000_0000;
pub const WS_VISIBLE: u32 = 0x1000_0000;

pub const DS_FIXEDSYS: u32 = 0x0008;
pub const DS_SETFONT: u32 = 0x0040;
pub const DS_SHELLFONT: u32 = DS_SETFONT | DS_FIXEDSYS;

pub const BS_CHECKBOX: u32 = 0x0002;
pub const BS_RADIOBUTTON: u32 = 0x0004;
pub const BS_USERBUTTON: u32 = 0x0008;
pub const BS_LEFTTEXT: u32 = 0x0020;
pub const BS_LEFT: u32 = 0x0100;
pub const BS_RIGHT: u32 = 0x0200;

pub const ES_LEFT: u32 = 0x0000;
pub const ES_CENTER: u32 = 0x0001;
pub const ES_RIGHT: u32 = 0x0002;

pub const SS_LEFT: u32 = 0x0000;
pub const SS_CENTER: u32 = 0x0001;
pub const SS_RIGHT: u32 = 0x0002;
pub const SS_ICON: u32 = 0x0003;
pub const SS_LEFTNOWORDWRAP: u32 = 0x000C;
pub const SS_BITMAP: u32 = 0x000E;
pub const SS_TYPEMASK: u32 = 0x001F;
pub const SS_CENTERIMAGE: u32 = 0x0200;

pub const WS_EX_RIGHT: u32 = 0x0000_1000;
pub const WS_EX_RTLREADING: u32 = 0x0000_2000;
pub const WS_EX_LEFTSCROLLBAR: u32 = 0x0000_4000;
pub const WS_EX_LAYOUTRTL: u32 = 0x0040_0000;

pub const DEFAULT_CHARSET: u8 = 1;

// NSIS dialog control IDs (from exehead/resource.h)
pub const IDOK: u16 = 1;
pub const IDCANCEL: u16 = 2;
pub const IDC_BACK: u16 = 3;
pub const IDC_EDIT1: u16 = 1000;
pub const IDC_BROWSE: u16 = 1001;
pub const IDC_PROGRESS: u16 = 1004;
pub const IDC_INTROTEXT: u16 = 1006;
pub const IDC_CHECK1: u16 = 1008;
pub const IDC_LIST1: u16 = 1016;
pub const IDC_COMBO1: u16 = 1017;
pub const IDC_CHILDRECT: u16 = 1018;
pub const IDC_DIR: u16 = 1019;
pub const IDC_SELDIRTEXT: u16 = 1020;
pub const IDC_TEXT1: u16 = 1021;
pub const IDC_TEXT2: u16 = 1022;
pub const IDC_SPACEREQUIRED: u16 = 1023;
pub const IDC_SPACEAVAILABLE: u16 = 1024;
pub const IDC_SHOWDETAILS: u16 = 1027;
pub const IDC_VERSTR: u16 = 1028;
pub const IDC_UNINSTFROM: u16 = 1029;
pub const IDC_STR: u16 = 1030;
pub const IDC_ULICON: u16 = 1031;
pub const IDC_TREE1: u16 = 1032;
pub const IDC_BRANDIMAGE: u16 = 1033;
pub const IDC_LICENSEAGREE: u16 = 1034;
pub const IDC_LICENSEDISAGREE: u16 = 1035;

/// Standard NSIS `ChangeUI all` dialog ID mappings `(src_id, dst_id)`.
pub const ALL_UI_DIALOG_MAPPINGS: &[(u16, u16)] = &[
    (IDD_LICENSE, IDD_LICENSE),
    (IDD_DIR, IDD_DIR),
    (IDD_SELCOM, IDD_SELCOM),
    (IDD_INST, IDD_INST),
    (IDD_INSTFILES, IDD_INSTFILES),
    (IDD_UNINST, IDD_UNINST),
    (IDD_VERIFY, IDD_VERIFY),
    (IDD_LICENSE_FSRB, IDD_LICENSE_FSRB),
    (IDD_LICENSE_FSCB, IDD_LICENSE_FSCB),
];

/// Variable-length `sz_Or_Ord` field in a Win32 dialog template: empty (`0x0000`),
/// ordinal (`0xFFFF, id`), or NUL-terminated UTF-16LE string.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum DialogStringOrId {
    #[default]
    None,
    Id(u16),
    Text(String),
}

impl DialogStringOrId {
    pub fn as_id(&self) -> Option<u16> {
        match self {
            DialogStringOrId::Id(id) => Some(*id),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            DialogStringOrId::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn is_none(&self) -> bool {
        matches!(self, DialogStringOrId::None)
    }

    fn read(reader: &mut BinaryReader<'_>, context: &'static str) -> Result<Self> {
        let first = reader.read_u16(context)?;
        match first {
            0x0000 => Ok(DialogStringOrId::None),
            0xFFFF => {
                let ord = reader.read_u16(context)?;
                Ok(DialogStringOrId::Id(ord))
            }
            unit => {
                let mut units = vec![unit];
                loop {
                    let next = reader.read_u16(context)?;
                    if next == 0 {
                        break;
                    }
                    units.push(next);
                }
                Ok(DialogStringOrId::Text(String::from_utf16_lossy(&units)))
            }
        }
    }

    fn write(&self, writer: &mut BinaryWriter) {
        match self {
            DialogStringOrId::None => writer.write_u16(0x0000),
            DialogStringOrId::Id(ord) => {
                writer.write_u16(0xFFFF);
                writer.write_u16(*ord);
            }
            DialogStringOrId::Text(s) => {
                if s.is_empty() {
                    writer.write_u16(0x0000);
                } else {
                    writer.write_utf16le_nul(s);
                }
            }
        }
    }
}

/// Control item inside a [`DialogTemplate`] (`DLGITEMTEMPLATE` / `DLGITEMTEMPLATEEX`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct DialogItemTemplate {
    /// Help ID (extended dialog templates only).
    pub help_id: u32,
    pub style: u32,
    pub ex_style: u32,
    pub x: i16,
    pub y: i16,
    pub width: i16,
    pub height: i16,
    pub id: u16,
    /// Upper 16 bits of `DLGITEMTEMPLATEEX.id` preserved for lossless round-trip.
    pub id_high: u16,
    pub class: DialogStringOrId,
    pub title: DialogStringOrId,
    pub creation_data: Vec<u8>,
}

/// Position for `AddBrandingImage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum BrandingPosition {
    Top,
    Left,
    Bottom,
    Right,
}

/// Safe Rust port of NSIS `CDialogTemplate` (`DialogTemplate.cpp`).
///
/// Parses and serializes both standard `DLGTEMPLATE` and extended `DLGTEMPLATEEX`
/// (`dlgVer == 1`, `signature == 0xFFFF`) Win32 dialog resources.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct DialogTemplate {
    pub extended: bool,
    /// Help ID (`DLGTEMPLATEEX` only).
    pub help_id: u32,
    pub style: u32,
    pub ex_style: u32,
    pub x: i16,
    pub y: i16,
    pub width: i16,
    pub height: i16,
    pub menu: DialogStringOrId,
    pub class: DialogStringOrId,
    pub title: DialogStringOrId,
    /// Font point size (serialized only when `style & DS_SETFONT != 0`).
    pub font_size: i16,
    /// Font weight (`DLGTEMPLATEEX` only).
    pub font_weight: i16,
    /// Font italic flag (`DLGTEMPLATEEX` only).
    pub font_italic: u8,
    /// Font charset (`DLGTEMPLATEEX` only).
    pub font_charset: u8,
    /// Font face name (serialized only when `style & DS_SETFONT != 0`).
    pub font_name: DialogStringOrId,
    pub items: Vec<DialogItemTemplate>,
}

impl DialogTemplate {
    /// Parses a binary `RT_DIALOG` resource (`DLGTEMPLATE` or `DLGTEMPLATEEX`).
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 18 {
            return Err(PeError::InvalidDialogTemplate(format!(
                "dialog template too small ({} bytes)",
                data.len()
            )));
        }

        let mut reader = BinaryReader::new(data);
        let first_dword = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let extended = first_dword == EXTENDED_DIALOG_SIGNATURE;

        let (help_id, style, ex_style, item_count, x, y, width, height) = if extended {
            let _dlg_ver = reader.read_u16("DLGTEMPLATEEX.dlgVer")?;
            let _sig = reader.read_u16("DLGTEMPLATEEX.signature")?;
            let help_id = reader.read_u32("DLGTEMPLATEEX.helpID")?;
            let ex_style = reader.read_u32("DLGTEMPLATEEX.exStyle")?;
            let style = reader.read_u32("DLGTEMPLATEEX.style")?;
            let c_items = reader.read_u16("DLGTEMPLATEEX.cDlgItems")?;
            let x = reader.read_i16("DLGTEMPLATEEX.x")?;
            let y = reader.read_i16("DLGTEMPLATEEX.y")?;
            let cx = reader.read_i16("DLGTEMPLATEEX.cx")?;
            let cy = reader.read_i16("DLGTEMPLATEEX.cy")?;
            (help_id, style, ex_style, c_items, x, y, cx, cy)
        } else {
            let style = reader.read_u32("DLGTEMPLATE.style")?;
            let ex_style = reader.read_u32("DLGTEMPLATE.dwExtendedStyle")?;
            let c_items = reader.read_u16("DLGTEMPLATE.cdit")?;
            let x = reader.read_i16("DLGTEMPLATE.x")?;
            let y = reader.read_i16("DLGTEMPLATE.y")?;
            let cx = reader.read_i16("DLGTEMPLATE.cx")?;
            let cy = reader.read_i16("DLGTEMPLATE.cy")?;
            (0, style, ex_style, c_items, x, y, cx, cy)
        };

        let menu = DialogStringOrId::read(&mut reader, "dialog menu")?;
        let class = DialogStringOrId::read(&mut reader, "dialog class")?;
        let title = DialogStringOrId::read(&mut reader, "dialog title")?;

        let (font_size, font_weight, font_italic, font_charset, font_name) =
            if (style & DS_SETFONT) != 0 {
                let sz = reader.read_i16("dialog font size")?;
                let (wt, it, cs) = if extended {
                    (
                        reader.read_i16("DLGTEMPLATEEX.weight")?,
                        reader.read_u8("DLGTEMPLATEEX.italic")?,
                        reader.read_u8("DLGTEMPLATEEX.charset")?,
                    )
                } else {
                    (0, 0, 0)
                };
                let name = DialogStringOrId::read(&mut reader, "dialog font face")?;
                (sz, wt, it, cs, name)
            } else {
                (0, 0, 0, 0, DialogStringOrId::None)
            };

        let min_item_size = if extended { 30usize } else { 24usize };
        let max_items_in_buf = reader.remaining() / min_item_size;
        let mut items = Vec::with_capacity((item_count as usize).min(max_items_in_buf));
        for _ in 0..item_count {
            reader.align(4, "DLGITEMTEMPLATE alignment")?;

            let (item_help_id, item_style, item_ex_style, ix, iy, icx, icy, id, id_high) =
                if extended {
                    let h = reader.read_u32("DLGITEMTEMPLATEEX.helpID")?;
                    let ex = reader.read_u32("DLGITEMTEMPLATEEX.exStyle")?;
                    let st = reader.read_u32("DLGITEMTEMPLATEEX.style")?;
                    let ix = reader.read_i16("DLGITEMTEMPLATEEX.x")?;
                    let iy = reader.read_i16("DLGITEMTEMPLATEEX.y")?;
                    let icx = reader.read_i16("DLGITEMTEMPLATEEX.cx")?;
                    let icy = reader.read_i16("DLGITEMTEMPLATEEX.cy")?;
                    let id_lo = reader.read_u16("DLGITEMTEMPLATEEX.id")?;
                    let id_hi = reader.read_u16("DLGITEMTEMPLATEEX.id_hi")?;
                    (h, st, ex, ix, iy, icx, icy, id_lo, id_hi)
                } else {
                    let st = reader.read_u32("DLGITEMTEMPLATE.style")?;
                    let ex = reader.read_u32("DLGITEMTEMPLATE.dwExtendedStyle")?;
                    let ix = reader.read_i16("DLGITEMTEMPLATE.x")?;
                    let iy = reader.read_i16("DLGITEMTEMPLATE.y")?;
                    let icx = reader.read_i16("DLGITEMTEMPLATE.cx")?;
                    let icy = reader.read_i16("DLGITEMTEMPLATE.cy")?;
                    let id_lo = reader.read_u16("DLGITEMTEMPLATE.id")?;
                    (0, st, ex, ix, iy, icx, icy, id_lo, 0)
                };

            let item_class = DialogStringOrId::read(&mut reader, "dialog item class")?;
            let item_title = DialogStringOrId::read(&mut reader, "dialog item title")?;

            let extra_count = reader.read_u16("dialog item extraCount")?;
            let creation_data = if extra_count == 0 {
                Vec::new()
            } else if extra_count >= 2 {
                // Matches DialogTemplate.cpp line 212: size field includes itself.
                let payload_len = (extra_count - 2) as usize;
                reader
                    .read_bytes(payload_len, "dialog item creationData")?
                    .to_vec()
            } else {
                return Err(PeError::InvalidDialogTemplate(format!(
                    "invalid item extraCount {extra_count}"
                )));
            };

            items.push(DialogItemTemplate {
                help_id: item_help_id,
                style: item_style,
                ex_style: item_ex_style,
                x: ix,
                y: iy,
                width: icx,
                height: icy,
                id,
                id_high,
                class: item_class,
                title: item_title,
                creation_data,
            });
        }

        Ok(Self {
            extended,
            help_id,
            style,
            ex_style,
            x,
            y,
            width,
            height,
            menu,
            class,
            title,
            font_size,
            font_weight,
            font_italic,
            font_charset,
            font_name,
            items,
        })
    }

    /// Fallible serializer checking `u16` item-count and `creation_data` length limits.
    pub fn try_to_bytes(&self) -> Result<Vec<u8>> {
        let mut writer = BinaryWriter::new();
        let item_count = u16::try_from(self.items.len()).map_err(|_| {
            PeError::InvalidDialogTemplate(format!(
                "dialog item count ({}) exceeds u16::MAX",
                self.items.len()
            ))
        })?;

        if self.extended {
            writer.write_u16(0x0001);
            writer.write_u16(0xFFFF);
            writer.write_u32(self.help_id);
            writer.write_u32(self.ex_style);
            writer.write_u32(self.style);
            writer.write_u16(item_count);
            writer.write_i16(self.x);
            writer.write_i16(self.y);
            writer.write_i16(self.width);
            writer.write_i16(self.height);
        } else {
            writer.write_u32(self.style);
            writer.write_u32(self.ex_style);
            writer.write_u16(item_count);
            writer.write_i16(self.x);
            writer.write_i16(self.y);
            writer.write_i16(self.width);
            writer.write_i16(self.height);
        }

        self.menu.write(&mut writer);
        self.class.write(&mut writer);
        self.title.write(&mut writer);

        if (self.style & DS_SETFONT) != 0 {
            writer.write_i16(self.font_size);
            if self.extended {
                writer.write_i16(self.font_weight);
                writer.write_u8(self.font_italic);
                writer.write_u8(self.font_charset);
            }
            self.font_name.write(&mut writer);
        }

        for item in &self.items {
            writer.align_to(4);

            if self.extended {
                writer.write_u32(item.help_id);
                writer.write_u32(item.ex_style);
                writer.write_u32(item.style);
                writer.write_i16(item.x);
                writer.write_i16(item.y);
                writer.write_i16(item.width);
                writer.write_i16(item.height);
                writer.write_u16(item.id);
                writer.write_u16(item.id_high);
            } else {
                writer.write_u32(item.style);
                writer.write_u32(item.ex_style);
                writer.write_i16(item.x);
                writer.write_i16(item.y);
                writer.write_i16(item.width);
                writer.write_i16(item.height);
                writer.write_u16(item.id);
            }

            // RSIS always emits Unicode dialogs: upgrade any RichEdit20A control to RichEdit20W.
            match &item.class {
                DialogStringOrId::Text(cls) if cls.eq_ignore_ascii_case("RichEdit20A") => {
                    DialogStringOrId::Text("RichEdit20W".to_string()).write(&mut writer);
                }
                _ => item.class.write(&mut writer),
            }

            item.title.write(&mut writer);

            if item.creation_data.is_empty() {
                writer.write_u16(0);
            } else {
                let total_len = item
                    .creation_data
                    .len()
                    .checked_add(2)
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| {
                        PeError::InvalidDialogTemplate(format!(
                            "dialog item creation_data ({} bytes) exceeds u16::MAX",
                            item.creation_data.len()
                        ))
                    })?;
                writer.write_u16(total_len);
                writer.write_bytes(&item.creation_data);
            }
        }

        Ok(writer.into_vec())
    }

    /// Serializes the dialog template back to raw Win32 `DLGTEMPLATE` / `DLGTEMPLATEEX` bytes,
    /// upgrading any legacy `RichEdit20A` control class to Unicode `RichEdit20W`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.try_to_bytes()
    }

    #[inline]
    pub fn width(&self) -> i16 {
        self.width
    }

    #[inline]
    pub fn height(&self) -> i16 {
        self.height
    }

    /// Returns the current font face name and point size if `DS_SETFONT` is set.
    pub fn font(&self) -> Option<(&str, i16)> {
        if (self.style & DS_SETFONT) == 0 {
            return None;
        }
        let face = self.font_name.as_text().unwrap_or("");
        Some((face, self.font_size))
    }

    /// Sets the dialog font face name and size, matching `CDialogTemplate::SetFont`.
    pub fn set_font(&mut self, face_name: &str, font_size: u16) {
        self.style &= !DS_SHELLFONT;
        if face_name == "MS Shell Dlg" {
            self.style |= DS_SHELLFONT;
        }
        self.style |= DS_SETFONT;
        self.font_charset = DEFAULT_CHARSET;
        self.font_name = if face_name.is_empty() {
            DialogStringOrId::None
        } else {
            DialogStringOrId::Text(face_name.to_string())
        };
        self.font_size = font_size as i16;
    }

    /// Finds the first control with control ID `id`.
    pub fn get_item(&self, id: u16) -> Option<&DialogItemTemplate> {
        self.items.iter().find(|item| item.id == id)
    }

    /// Mutably finds the first control with control ID `id`.
    pub fn get_item_mut(&mut self, id: u16) -> Option<&mut DialogItemTemplate> {
        self.items.iter_mut().find(|item| item.id == id)
    }

    /// Returns control at index `idx`.
    pub fn get_item_by_idx(&self, idx: usize) -> Option<&DialogItemTemplate> {
        self.items.get(idx)
    }

    /// Appends a control item to the dialog.
    pub fn add_item(&mut self, item: DialogItemTemplate) {
        self.items.push(item);
    }

    /// Removes the first control with control ID `id`. Returns `true` if removed.
    pub fn remove_item(&mut self, id: u16) -> bool {
        if let Some(pos) = self.items.iter().position(|item| item.id == id) {
            self.items.remove(pos);
            true
        } else {
            false
        }
    }

    /// Shifts every control's `(x, y)` coordinates by `(dx, dy)`.
    pub fn move_all(&mut self, dx: i16, dy: i16) {
        for item in &mut self.items {
            item.x = item.x.saturating_add(dx);
            item.y = item.y.saturating_add(dy);
        }
    }

    /// Adjusts dialog `(width, height)` by `(dw, dh)`.
    pub fn resize(&mut self, dw: i16, dh: i16) {
        self.width = self.width.saturating_add(dw);
        self.height = self.height.saturating_add(dh);
    }

    /// Mirrors every control horizontally and applies RTL window/control styles,
    /// faithfully porting `CDialogTemplate::ConvertToRTL` (`DialogTemplate.cpp` lines 439-505).
    pub fn convert_to_rtl(&mut self) {
        for item in &mut self.items {
            let mut add_ex_style = false;
            let mut add_ex_left_scrollbar = true;

            match &item.class {
                DialogStringOrId::Id(ATOM_CLASS_BUTTON) => {
                    item.style ^= BS_LEFTTEXT;
                    item.style ^= BS_RIGHT;
                    item.style ^= BS_LEFT;

                    if (item.style & (BS_LEFT | BS_RIGHT)) == (BS_LEFT | BS_RIGHT) {
                        item.style ^= BS_LEFT;
                        item.style ^= BS_RIGHT;
                        if (item.style & (BS_RADIOBUTTON | BS_CHECKBOX | BS_USERBUTTON)) != 0 {
                            item.style |= BS_RIGHT;
                        }
                    }
                }
                DialogStringOrId::Id(ATOM_CLASS_EDIT) => {
                    if (item.style & ES_CENTER) == 0 {
                        item.style ^= ES_RIGHT;
                    }
                }
                DialogStringOrId::Id(ATOM_CLASS_STATIC) => {
                    let stype = item.style & SS_TYPEMASK;
                    if stype == SS_LEFT || stype == SS_LEFTNOWORDWRAP {
                        item.style &= !SS_TYPEMASK;
                        item.style |= SS_RIGHT;
                    } else if stype == SS_ICON {
                        item.style |= SS_CENTERIMAGE;
                    }
                }
                DialogStringOrId::Text(cls)
                    if cls
                        .as_bytes()
                        .get(..10)
                        .is_some_and(|b| b.eq_ignore_ascii_case(b"RichEdit20")) =>
                {
                    if (item.style & ES_CENTER) == 0 {
                        item.style ^= ES_RIGHT;
                    }
                }
                DialogStringOrId::Text(cls) if cls.eq_ignore_ascii_case("SysTreeView32") => {
                    item.ex_style |= WS_EX_LAYOUTRTL;
                    add_ex_style = true;
                    add_ex_left_scrollbar = false;
                }
                DialogStringOrId::Text(cls) if cls.eq_ignore_ascii_case("SysListView32") => {
                    item.ex_style |= WS_EX_LAYOUTRTL;
                    add_ex_left_scrollbar = false;
                }
                _ => {
                    add_ex_style = true;
                }
            }

            if add_ex_style {
                item.ex_style |= WS_EX_RIGHT;
            }
            if add_ex_left_scrollbar {
                item.ex_style |= WS_EX_LEFTSCROLLBAR;
            }
            item.ex_style |= WS_EX_RTLREADING;

            item.x = self.width.saturating_sub(item.width).saturating_sub(item.x);
        }

        self.ex_style |= WS_EX_RIGHT | WS_EX_RTLREADING | WS_EX_LEFTSCROLLBAR;
    }

    /// Finds the first Static control with `SS_BITMAP` style (NSIS `ChangeUI` branding image holder).
    pub fn find_branding_image_id(&self) -> Option<u16> {
        for item in &self.items {
            let is_static = match &item.class {
                DialogStringOrId::Id(ATOM_CLASS_STATIC) => true,
                DialogStringOrId::Text(cls) => cls.eq_ignore_ascii_case("Static"),
                _ => false,
            };
            if is_static && (item.style & SS_BITMAP) == SS_BITMAP {
                return Some(item.id);
            }
        }
        None
    }

    /// Converts pixel dimensions `(px_x, px_y)` to Win32 dialog units (DLUs) for this
    /// dialog's font, matching MS Shell Dlg 8pt (`baseunit_x = 6`, `baseunit_y = 13`) scaled
    /// proportionally by the dialog's `font_size` (defaulting to 8pt when unset).
    ///
    /// Uses the Win32 DLU formulas `dlu_x = round(px_x * 4 / baseunit_x)` and
    /// `dlu_y = round(px_y * 8 / baseunit_y)`.
    pub fn pixels_to_dlg_units(&self, px_x: i16, px_y: i16) -> (i16, i16) {
        let font_pt = if self.font_size > 0 {
            self.font_size as f64
        } else {
            8.0
        };
        let scale = font_pt / 8.0;
        let baseunit_x = 6.0 * scale;
        let baseunit_y = 13.0 * scale;
        let dlu_x = ((px_x as f64) * 4.0 / baseunit_x)
            .round()
            .clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        let dlu_y = ((px_y as f64) * 8.0 / baseunit_y)
            .round()
            .clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        (dlu_x, dlu_y)
    }

    /// Adds a branding image static control to `IDD_INST` using dialog units,
    /// matching NSIS `TOK_ADDBRANDINGIMAGE` (`script.cpp` lines 2114-2140).
    pub fn add_branding_image(
        &mut self,
        position: BrandingPosition,
        size_dlu: i16,
        padding_dlu: i16,
    ) -> DialogItemTemplate {
        let mut ctl = DialogItemTemplate {
            help_id: 0,
            style: SS_BITMAP | WS_CHILD | WS_VISIBLE,
            ex_style: 0,
            x: padding_dlu,
            y: padding_dlu,
            width: size_dlu,
            height: size_dlu,
            id: IDC_BRANDIMAGE,
            id_high: 0,
            class: DialogStringOrId::Id(ATOM_CLASS_STATIC),
            title: DialogStringOrId::None,
            creation_data: Vec::new(),
        };

        let pad2 = padding_dlu.saturating_mul(2);
        match position {
            BrandingPosition::Left => {
                self.move_all(ctl.width.saturating_add(pad2), 0);
                self.resize(ctl.width.saturating_add(pad2), 0);
                ctl.height = self.height.saturating_sub(pad2);
            }
            BrandingPosition::Right => {
                ctl.x = ctl.x.saturating_add(self.width);
                self.resize(ctl.width.saturating_add(pad2), 0);
                ctl.height = self.height.saturating_sub(pad2);
            }
            BrandingPosition::Top => {
                self.move_all(0, ctl.height.saturating_add(pad2));
                self.resize(0, ctl.height.saturating_add(pad2));
                ctl.width = self.width.saturating_sub(pad2);
            }
            BrandingPosition::Bottom => {
                ctl.y = ctl.y.saturating_add(self.height);
                self.resize(0, ctl.height.saturating_add(pad2));
                ctl.width = self.width.saturating_sub(pad2);
            }
        }

        self.add_item(ctl.clone());
        ctl
    }

    /// Removes `IDC_ULICON` and expands `IDC_INTROTEXT` / `IDC_PROGRESS` leftwards,
    /// matching NSIS `REMOVE_ICON` (`build.cpp` lines 2208-2231).
    pub fn remove_window_icon(&mut self) -> bool {
        if !self.remove_item(IDC_ULICON) {
            return false;
        }
        if let Some(text) = self.get_item_mut(IDC_INTROTEXT) {
            text.width = text.width.saturating_add(text.x);
            text.x = 0;
        }
        if let Some(prog) = self.get_item_mut(IDC_PROGRESS) {
            prog.width = prog.width.saturating_add(prog.x);
            prog.x = 0;
        }
        true
    }
}

/// Summary returned by [`copy_ui_dialogs`] and [`copy_ui_dialogs_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiCopyResult {
    /// Number of dialogs copied into `target_pe`.
    pub copied_count: usize,
    /// If `IDD_INST` was copied and contained a Static `SS_BITMAP` control, its control ID.
    pub branding_image_id: Option<u16>,
}

/// Required control IDs for standard NSIS dialogs (matching `script.cpp` `TOK_CHANGEUI`).
fn required_controls_for_dialog(dialog_id: u16) -> &'static [u16] {
    match dialog_id {
        IDD_LICENSE => &[IDC_EDIT1],
        IDD_DIR => &[IDC_DIR, IDC_BROWSE],
        IDD_SELCOM => &[IDC_TREE1, IDC_COMBO1],
        IDD_INST => &[IDC_BACK, IDC_CHILDRECT, IDC_VERSTR, IDOK, IDCANCEL],
        IDD_INSTFILES => &[IDC_LIST1, IDC_PROGRESS, IDC_SHOWDETAILS],
        IDD_UNINST => &[IDC_EDIT1],
        IDD_VERIFY => &[IDC_STR],
        IDD_LICENSE_FSRB => &[IDC_EDIT1, IDC_LICENSEAGREE, IDC_LICENSEDISAGREE],
        IDD_LICENSE_FSCB => &[IDC_EDIT1, IDC_LICENSEAGREE],
        _ => &[],
    }
}

/// Exact `ChangeUI` dialog replacement: parses `ui_pe_bytes` (e.g. `default.exe`,
/// `modern.exe`, `sdbarker_tiny.exe`), validates required controls, re-serializes each
/// mapped `RT_DIALOG` as Unicode (`RichEdit20W`), and updates `target_pe` under
/// `DEFAULT_LANG_ID` (`1033`).
pub fn copy_ui_dialogs(
    target_pe: &mut ResourceEditor,
    ui_pe_bytes: &[u8],
    mappings: &[(u16, u16)],
) -> Result<UiCopyResult> {
    copy_ui_dialogs_with_options(target_pe, ui_pe_bytes, mappings, true, DEFAULT_LANG_ID)
}

/// Configurable version of [`copy_ui_dialogs`] allowing control over required-control
/// validation and destination `LANGID`.
pub fn copy_ui_dialogs_with_options(
    target_pe: &mut ResourceEditor,
    ui_pe_bytes: &[u8],
    mappings: &[(u16, u16)],
    validate_controls: bool,
    target_lang: u16,
) -> Result<UiCopyResult> {
    let ui_re = ResourceEditor::from_pe_bytes(ui_pe_bytes)?;
    let mut branding_image_id = None;
    let mut copied_count = 0usize;

    for &(src_id, dst_id) in mappings {
        let raw_dlg = ui_re
            .get_resource(RT_DIALOG, src_id, ANY_LANG_ID)
            .ok_or_else(|| PeError::ResourceNotFound {
                res_type: format!("#{RT_DIALOG}"),
                name: format!("#{src_id}"),
                lang: ANY_LANG_ID,
            })?;

        let dlg = DialogTemplate::parse(raw_dlg)?;

        if validate_controls {
            for &ctrl_id in required_controls_for_dialog(src_id) {
                if dlg.get_item(ctrl_id).is_none() {
                    return Err(PeError::MissingDialogItem {
                        dialog_id: src_id,
                        item_id: ctrl_id,
                    });
                }
            }
        }

        if src_id == IDD_INST || dst_id == IDD_INST {
            branding_image_id = dlg.find_branding_image_id();
        }

        let serialized = dlg.to_bytes()?;
        target_pe.update_resource(RT_DIALOG, dst_id, target_lang, serialized)?;
        copied_count += 1;
    }

    Ok(UiCopyResult {
        copied_count,
        branding_image_id,
    })
}

/// Convenience helper mirroring `SetFont`: updates the font on all existing standard
/// dialogs (or the provided list of dialog IDs) in `target_pe`.
pub fn apply_font_to_dialogs(
    target_pe: &mut ResourceEditor,
    dialog_ids: &[u16],
    face_name: &str,
    font_size: u16,
    lang_id: u16,
) -> Result<usize> {
    let mut updated = 0usize;
    for &dlg_id in dialog_ids {
        let Some(raw) = target_pe.get_resource(RT_DIALOG, dlg_id, lang_id) else {
            continue;
        };
        let mut dlg = DialogTemplate::parse(raw)?;
        dlg.set_font(face_name, font_size);
        let bytes = dlg.to_bytes()?;
        target_pe.update_resource(RT_DIALOG, dlg_id, lang_id, bytes)?;
        updated += 1;
    }
    Ok(updated)
}

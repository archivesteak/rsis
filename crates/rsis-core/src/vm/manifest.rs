//! Binary [`RsisManifest`] schema: pages, sections, localized templates, UI colors, uninstaller,
//! upgrade plans, and compiled [`VmModule`].
//!
//! Zero `serde` / `thiserror` dependency with `default-features = false`; serializes cleanly via
//! [`CursorWriter`] / [`CursorReader`] with TLV-framed trailing extensions and hard safety caps.

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::common::{
    BgFont, CallbackKind, ContainerError, CtlColorsSpec, CursorReader, CursorWriter,
    CustomControlKind, LayoutNode, PageKind, RegRoot, COLOR_BTNFACE, TLV_FLAG_CRITICAL,
};

use super::isa::{KnownFolderId, LegacyMigrationPolicy, UpgradeMode, VmInstr, VmModule};
use super::ui_strings::UI_STRING_COUNT;
use crate::identity::{
    RsisAppIdentity, MANIFEST_IDENTITY_MAGIC, MAX_AUTHORIZED_SPKI_KEYS, MAX_IDENTITY_STR_LEN,
};

/// Legacy binary magic header for an unframed v1 [`RsisManifest`] (`"RSISMAN\x01"`).
const MANIFEST_MAGIC_V1: [u8; 8] = *b"RSISMAN\x01";

/// Current binary magic header for a TLV-framed v2 [`RsisManifest`] (`"RSISMAN\x02"`).
const MANIFEST_MAGIC_V2: [u8; 8] = *b"RSISMAN\x02";

/// Legacy v1 trailing extension magic for native MUI2 UI metadata (`"RSISUI\x01\0"`).
const MANIFEST_UI_V1_MAGIC: [u8; 8] = *b"RSISUI\x01\0";

/// Legacy v2 trailing extension magic for MUI2 metadata (`"RSISUI\x02\0"`).
const MANIFEST_UI_V2_MAGIC: [u8; 8] = *b"RSISUI\x02\0";

/// TLV extension tag carrying build-time [`RsisAppIdentity`] inside `RSISMAN\x02`.
pub const MANIFEST_TLV_TAG_IDENTITY: [u8; 4] = *b"RSID";

/// TLV extension tag carrying [`ManifestMui2Meta`] v2 payload inside `RSISMAN\x02`.
pub const MANIFEST_TLV_TAG_UI_V2: [u8; 4] = *b"UI02";

/// TLV extension tag carrying structured [`ManifestUpgradePlan`] table inside `RSISMAN\x02`.
pub const MANIFEST_TLV_TAG_UPGRADE_PLANS: [u8; 4] = *b"UPGD";

const MAX_TLV_EXT_BYTES: usize = 32 * 1024 * 1024;
const MAX_UPGRADE_PLANS: usize = 256;
const MAX_UPGRADE_CLOSE_PROCS: usize = 256;

const MAX_TEMPLATE_PARTS: usize = 65_536;
const MAX_STRING_LEN: usize = 16 * 1024 * 1024;
const MAX_LICENSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_PAGES: usize = 4_096;
const MAX_CONTROLS_PER_PAGE: usize = 4_096;
const MAX_SECTIONS: usize = 65_536;
const MAX_INST_TYPES: usize = 256;
const MAX_CTL_COLORS: usize = 65_536;
const MAX_LANGUAGES: usize = 1_024;
const MAX_LANG_STRINGS: usize = 1_000_000;

/// Single segment of a runtime-interpolated [`StringTemplate`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum TemplatePart {
    Literal(String),
    Global(u16),
    KnownFolder(KnownFolderId),
    LangStr(u32),
}

/// Structured string template evaluated at runtime without legacy byte escape codes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct StringTemplate(pub Vec<TemplatePart>);

impl StringTemplate {
    /// Empty template.
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    /// Template containing a single literal string (or empty if `s` is empty).
    pub fn literal(s: impl Into<String>) -> Self {
        let s = s.into();
        if s.is_empty() {
            Self(Vec::new())
        } else {
            Self(vec![TemplatePart::Literal(s)])
        }
    }

    /// Returns `true` if the template has no parts.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn write_to(&self, w: &mut CursorWriter) -> Result<(), ContainerError> {
        w.try_write_count(self.0.len(), "StringTemplate")?;
        for part in &self.0 {
            match part {
                TemplatePart::Literal(s) => {
                    w.write_u8(0);
                    w.try_write_str(s)?;
                }
                TemplatePart::Global(slot) => {
                    w.write_u8(1);
                    w.write_u16(*slot);
                }
                TemplatePart::KnownFolder(id) => {
                    w.write_u8(2);
                    w.write_u8(id.to_u8());
                }
                TemplatePart::LangStr(slot) => {
                    w.write_u8(3);
                    w.write_u32(*slot);
                }
            }
        }
        Ok(())
    }

    pub fn read_from(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
        let count = r.read_count(MAX_TEMPLATE_PARTS, "StringTemplate")?;
        let mut parts = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            match r.read_u8()? {
                0 => parts.push(TemplatePart::Literal(r.read_str(MAX_STRING_LEN)?)),
                1 => parts.push(TemplatePart::Global(r.read_u16()?)),
                2 => {
                    let raw = r.read_u8()?;
                    let id = KnownFolderId::from_u8(raw).ok_or(ContainerError::InvalidEnum {
                        kind: "KnownFolderId",
                        value: raw as u32,
                    })?;
                    parts.push(TemplatePart::KnownFolder(id));
                }
                3 => parts.push(TemplatePart::LangStr(r.read_u32()?)),
                other => {
                    return Err(ContainerError::InvalidEnum {
                        kind: "TemplatePart",
                        value: other as u32,
                    });
                }
            }
        }
        Ok(Self(parts))
    }
}

fn write_opt_template(
    w: &mut CursorWriter,
    opt: Option<&StringTemplate>,
) -> Result<(), ContainerError> {
    match opt {
        Some(t) => {
            w.write_bool(true);
            t.write_to(w)?;
        }
        None => w.write_bool(false),
    }
    Ok(())
}

fn read_opt_template(r: &mut CursorReader<'_>) -> Result<Option<StringTemplate>, ContainerError> {
    if r.read_bool()? {
        Ok(Some(StringTemplate::read_from(r)?))
    } else {
        Ok(None)
    }
}

fn write_opt_u32(w: &mut CursorWriter, opt: Option<u32>) {
    match opt {
        Some(v) => {
            w.write_bool(true);
            w.write_u32(v);
        }
        None => w.write_bool(false),
    }
}

fn read_opt_u32(r: &mut CursorReader<'_>) -> Result<Option<u32>, ContainerError> {
    if r.read_bool()? {
        Ok(Some(r.read_u32()?))
    } else {
        Ok(None)
    }
}

/// Uninstaller payload strategy embedded inside an installer container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum UninstallerPayload {
    /// Reuses the installer stub PE image, optionally patching its icon and appending an uninstaller overlay asset.
    Compact {
        icon_patch_asset: Option<u32>,
        overlay_asset: u32,
    },
    /// Complete pre-built standalone uninstaller executable stored as a single asset.
    Standalone { exe_asset: u32 },
}

/// License agreement body stored on a `License` wizard page.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum LicenseBody {
    Text(String),
    Rtf(Vec<u8>),
}

/// Declarative control layout item for native custom wizard pages (`PageKind::NativeCustom`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct CustomControlLayout {
    pub id: String,
    pub kind: CustomControlKind,
    pub x: i16,
    pub y: i16,
    pub width: i16,
    pub height: i16,
    pub text: StringTemplate,
    pub bind_global: Option<u16>,
    pub options: Vec<StringTemplate>,
    pub flags: u32,
    pub on_change_func: Option<u32>,
    pub on_click_func: Option<u32>,
}

/// Wizard page entry in [`RsisManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ManifestPage {
    pub kind: PageKind,
    pub dlg_id: i32,
    pub flags: u32,
    pub pre_func: Option<u32>,
    pub show_func: Option<u32>,
    pub leave_func: Option<u32>,
    pub caption: Option<StringTemplate>,
    pub back_text: Option<StringTemplate>,
    pub next_text: Option<StringTemplate>,
    pub click_next_text: Option<StringTemplate>,
    pub cancel_text: Option<StringTemplate>,
    pub parms: [Option<StringTemplate>; 5],
    pub license_body: Option<LicenseBody>,
    /// Global variable slot backing directory selection (`Directory` / `UninstConfirm` pages).
    pub dir_var_global: u16,
    /// Declarative controls for `PageKind::NativeCustom`, `Welcome`, or `Finish`.
    pub controls: Vec<CustomControlLayout>,
}

/// Installer or uninstaller section entry in [`RsisManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ManifestSection {
    pub name: StringTemplate,
    pub flags: u32,
    pub inst_types_mask: u32,
    pub size_kb: i64,
    /// Function ID in `RsisManifest::vm`, or `None` for section group markers.
    pub func_id: Option<u32>,
}

#[cfg(feature = "serde")]
mod serde_builtin_slots {
    use super::UI_STRING_COUNT;
    use serde::de::{self, SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(
        arr: &[Option<u32>; UI_STRING_COUNT],
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut tup = serializer.serialize_tuple(UI_STRING_COUNT)?;
        for elem in arr {
            tup.serialize_element(elem)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<[Option<u32>; UI_STRING_COUNT], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ArrayVisitor;

        impl<'de> Visitor<'de> for ArrayVisitor {
            type Value = [Option<u32>; UI_STRING_COUNT];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "an array of {UI_STRING_COUNT} Option<u32> values")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut arr = [None; UI_STRING_COUNT];
                for (i, slot) in arr.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                Ok(arr)
            }
        }

        deserializer.deserialize_tuple(UI_STRING_COUNT, ArrayVisitor)
    }
}

/// Resolved per-language string table and UI metadata in [`RsisManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ManifestLanguage {
    pub lang_id: u16,
    pub font_name: Option<String>,
    pub font_size: Option<u16>,
    pub rtl: bool,
    pub dlg_offset: i32,
    pub strings: Vec<StringTemplate>,
    #[cfg_attr(feature = "serde", serde(with = "serde_builtin_slots"))]
    pub builtin_slots: [Option<u32>; UI_STRING_COUNT],
}

/// Registry lookup specification for pre-populating `$INSTDIR`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ManifestInstallDirReg {
    pub root: RegRoot,
    pub subkey: String,
    pub value_name: String,
}

/// Background gradient window color configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ManifestBgGradient {
    pub top_color: u32,
    pub bottom_color: u32,
    pub text_color: Option<u32>,
}

/// Installation log listbox color configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ManifestInstallColors {
    Windows,
    Custom { foreground: u32, background: u32 },
}

/// Opt-in color scheme for RSIS windows (`Light` preserves exact NSIS MUI2 default).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum UiColorScheme {
    #[default]
    Light = 0,
    Dark = 1,
    System = 2,
}

impl UiColorScheme {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Light),
            1 => Some(Self::Dark),
            2 => Some(Self::System),
            _ => None,
        }
    }
}

/// Windows 11 DWM backdrop material (`DWMWA_SYSTEMBACKDROP_TYPE`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum UiBackdrop {
    #[default]
    None = 0,
    Mica = 1,
    MicaAlt = 2,
    Acrylic = 3,
}

impl UiBackdrop {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Mica),
            2 => Some(Self::MicaAlt),
            3 => Some(Self::Acrylic),
            _ => None,
        }
    }
}

/// Windows 11 DWM corner preference (`DWMWA_WINDOW_CORNER_PREFERENCE`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum UiCornerPreference {
    #[default]
    Default = 0,
    Round = 1,
    RoundSmall = 2,
    Square = 3,
}

impl UiCornerPreference {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Default),
            1 => Some(Self::Round),
            2 => Some(Self::RoundSmall),
            3 => Some(Self::Square),
            _ => None,
        }
    }
}

/// Image scaling mode for WIC/Direct2D `Image` controls.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ImageFit {
    #[default]
    Contain = 0,
    Cover = 1,
    Stretch = 2,
}

impl ImageFit {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Contain),
            1 => Some(Self::Cover),
            2 => Some(Self::Stretch),
            _ => None,
        }
    }
}

/// Rich declarative per-control styling metadata (parallel to `ManifestPage::controls`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ControlStyleMeta {
    pub font_name: Option<String>,
    pub font_size: u16,
    pub bold: bool,
    /// Foreground RGB (`0xRRGGBB`), if explicitly set.
    pub color: Option<u32>,
    /// Background RGB (`0xRRGGBB`), if explicitly set.
    pub bg_color: Option<u32>,
    pub bg_transparent: bool,
    pub placeholder: Option<StringTemplate>,
    pub tooltip: Option<StringTemplate>,
    /// Corner radius in logical pixels/DLUs for Direct2D cards, buttons, progress bars, images.
    pub border_radius: u16,
    /// Optional border RGB (`0xRRGGBB`).
    pub border_color: Option<u32>,
    /// Optional linear gradient end RGB (`0xRRGGBB`) for `Card` / `AccentButton`.
    pub gradient_to: Option<u32>,
    /// Linear gradient angle in degrees (`0` = left-to-right, `90` = top-to-bottom).
    pub gradient_angle: u16,
    /// Bundled RSISPAK datablock asset index for PNG/JPEG/BMP image controls.
    pub image_asset: Option<u32>,
    pub image_fit: ImageFit,
    /// Initial numeric value (for `ProgressBar` / `ModernProgress` / `Slider`).
    pub value: i32,
    pub min_val: i32,
    pub max_val: i32,
    pub marquee: bool,
    pub initially_disabled: bool,
    pub initially_hidden: bool,
}

impl ControlStyleMeta {
    fn write_to(&self, w: &mut CursorWriter) -> Result<(), ContainerError> {
        w.try_write_opt_str(self.font_name.as_deref())?;
        w.write_u16(self.font_size);
        w.write_bool(self.bold);
        write_opt_u32(w, self.color);
        write_opt_u32(w, self.bg_color);
        w.write_bool(self.bg_transparent);
        write_opt_template(w, self.placeholder.as_ref())?;
        write_opt_template(w, self.tooltip.as_ref())?;
        w.write_u16(self.border_radius);
        write_opt_u32(w, self.border_color);
        write_opt_u32(w, self.gradient_to);
        w.write_u16(self.gradient_angle);
        write_opt_u32(w, self.image_asset);
        w.write_u8(self.image_fit.to_u8());
        w.write_i32(self.value);
        w.write_i32(self.min_val);
        w.write_i32(self.max_val);
        w.write_bool(self.marquee);
        w.write_bool(self.initially_disabled);
        w.write_bool(self.initially_hidden);
        Ok(())
    }

    fn read_from(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
        let font_name = r.read_opt_str(256)?;
        let font_size = r.read_u16()?;
        let bold = r.read_bool()?;
        let color = read_opt_u32(r)?;
        let bg_color = read_opt_u32(r)?;
        let bg_transparent = r.read_bool()?;
        let placeholder = read_opt_template(r)?;
        let tooltip = read_opt_template(r)?;
        let border_radius = r.read_u16()?;
        let border_color = read_opt_u32(r)?;
        let gradient_to = read_opt_u32(r)?;
        let gradient_angle = r.read_u16()?;
        let image_asset = read_opt_u32(r)?;
        let fit_raw = r.read_u8()?;
        let image_fit = ImageFit::from_u8(fit_raw).ok_or(ContainerError::InvalidEnum {
            kind: "ImageFit",
            value: fit_raw as u32,
        })?;
        let value = r.read_i32()?;
        let min_val = r.read_i32()?;
        let max_val = r.read_i32()?;
        let marquee = r.read_bool()?;
        let initially_disabled = r.read_bool()?;
        let initially_hidden = r.read_bool()?;
        Ok(Self {
            font_name,
            font_size,
            bold,
            color,
            bg_color,
            bg_transparent,
            placeholder,
            tooltip,
            border_radius,
            border_color,
            gradient_to,
            gradient_angle,
            image_asset,
            image_fit,
            value,
            min_val,
            max_val,
            marquee,
            initially_disabled,
            initially_hidden,
        })
    }
}

/// Per-page native MUI2 metadata (header title/subtitle, full-window mode, Finish options,
/// optional Flex/Grid layout tree, and per-control rich styling).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ManifestMui2PageMeta {
    pub header_title: Option<StringTemplate>,
    pub header_subtitle: Option<StringTemplate>,
    pub full_window: bool,
    pub finish_run_checked: bool,
    pub finish_readme_checked: bool,
    pub finish_link_url: Option<StringTemplate>,
    /// Optional responsive Flex/Stack/Grid layout tree solved on `WM_INITDIALOG` and `WM_SIZE`.
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub layout: Option<LayoutNode>,
    /// Optional rich styling metadata parallel to `ManifestPage::controls`.
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub control_styles: Vec<ControlStyleMeta>,
}

/// Optional native MUI2 styling, modern DWM/Direct2D chrome, per-page layout/metadata, and section descriptions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ManifestMui2Meta {
    /// Background `COLORREF` (`0x00BBGGRR`) for MUI2 white areas (header banner, Welcome/Finish).
    pub bg_color: u32,
    /// Foreground text `COLORREF` (`0x00BBGGRR`) for MUI2 white areas.
    pub text_color: u32,
    /// When `true`, paints header title/subtitle with a transparent background (over custom header art).
    pub header_transparent: bool,
    /// Parallel to `RsisManifest::pages`.
    pub pages: Vec<ManifestMui2PageMeta>,
    /// Parallel to `RsisManifest::sections` (shown in Components page Description box `1043`).
    pub section_descriptions: Vec<Option<StringTemplate>>,
    /// Optional custom wizard dialog size `(width, height)` in DLUs (default `None` = `331x222`).
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub window_size: Option<(u16, u16)>,
    /// When `true`, enables `WS_THICKFRAME` + `WS_MAXIMIZEBOX` live wizard & layout resizing.
    #[cfg_attr(feature = "serde", serde(default))]
    pub resizable: bool,
    /// Opt-in light/dark/system color scheme (default `Light` for exact NSIS MUI2 parity).
    #[cfg_attr(feature = "serde", serde(default))]
    pub color_scheme: UiColorScheme,
    /// Opt-in Windows 11 DWM backdrop (`None`, `Mica`, `MicaAlt`, `Acrylic`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub backdrop: UiBackdrop,
    /// Opt-in Windows 11 DWM corner preference (`Default`, `Round`, `RoundSmall`, `Square`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub corner_preference: UiCornerPreference,
    /// Optional accent RGB (`0xRRGGBB`) for Fluent accent buttons, progress bars, and highlights.
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub accent_color: Option<u32>,
    /// Optional RSISPAK datablock asset index for a PNG/JPEG/BMP Welcome/Finish banner decoded via WIC.
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub welcome_image_asset: Option<u32>,
    /// Optional RSISPAK datablock asset index for a PNG/JPEG/BMP header image decoded via WIC.
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub header_image_asset: Option<u32>,
}

impl Default for ManifestMui2Meta {
    fn default() -> Self {
        Self {
            bg_color: 0x00FF_FFFF,
            text_color: 0x0000_0000,
            header_transparent: false,
            pages: Vec::new(),
            section_descriptions: Vec::new(),
            window_size: None,
            resizable: false,
            color_scheme: UiColorScheme::Light,
            backdrop: UiBackdrop::None,
            corner_preference: UiCornerPreference::Default,
            accent_color: None,
            welcome_image_asset: None,
            header_image_asset: None,
        }
    }
}

impl ManifestMui2Meta {
    fn write_to_v2(&self, w: &mut CursorWriter) -> Result<(), ContainerError> {
        w.write_u32(self.bg_color);
        w.write_u32(self.text_color);
        w.write_bool(self.header_transparent);
        match self.window_size {
            Some((cw, ch)) => {
                w.write_bool(true);
                w.write_u16(cw);
                w.write_u16(ch);
            }
            None => w.write_bool(false),
        }
        w.write_bool(self.resizable);
        w.write_u8(self.color_scheme.to_u8());
        w.write_u8(self.backdrop.to_u8());
        w.write_u8(self.corner_preference.to_u8());
        write_opt_u32(w, self.accent_color);
        write_opt_u32(w, self.welcome_image_asset);
        write_opt_u32(w, self.header_image_asset);
        w.try_write_count(self.pages.len(), "manifest.mui2.pages")?;
        for p in &self.pages {
            write_opt_template(w, p.header_title.as_ref())?;
            write_opt_template(w, p.header_subtitle.as_ref())?;
            w.write_bool(p.full_window);
            w.write_bool(p.finish_run_checked);
            w.write_bool(p.finish_readme_checked);
            write_opt_template(w, p.finish_link_url.as_ref())?;
            match &p.layout {
                Some(l) => {
                    w.write_bool(true);
                    l.write_to(w)?;
                }
                None => w.write_bool(false),
            }
            w.try_write_count(p.control_styles.len(), "manifest.mui2.control_styles")?;
            for cs in &p.control_styles {
                cs.write_to(w)?;
            }
        }
        w.try_write_count(self.section_descriptions.len(), "manifest.mui2.sections")?;
        for desc in &self.section_descriptions {
            write_opt_template(w, desc.as_ref())?;
        }
        Ok(())
    }

    fn read_from_v1(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
        let bg_color = r.read_u32()?;
        let text_color = r.read_u32()?;
        let header_transparent = r.read_bool()?;
        let page_count = r.read_count(MAX_PAGES, "manifest.mui2.pages")?;
        let mut pages = Vec::with_capacity(page_count.min(256));
        for _ in 0..page_count {
            pages.push(ManifestMui2PageMeta {
                header_title: read_opt_template(r)?,
                header_subtitle: read_opt_template(r)?,
                full_window: r.read_bool()?,
                finish_run_checked: r.read_bool()?,
                finish_readme_checked: r.read_bool()?,
                finish_link_url: read_opt_template(r)?,
                layout: None,
                control_styles: Vec::new(),
            });
        }
        let sec_count = r.read_count(MAX_SECTIONS, "manifest.mui2.sections")?;
        let mut section_descriptions = Vec::with_capacity(sec_count.min(1024));
        for _ in 0..sec_count {
            section_descriptions.push(read_opt_template(r)?);
        }
        Ok(Self {
            bg_color,
            text_color,
            header_transparent,
            pages,
            section_descriptions,
            ..Self::default()
        })
    }

    fn read_from_v2(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
        let bg_color = r.read_u32()?;
        let text_color = r.read_u32()?;
        let header_transparent = r.read_bool()?;
        let window_size = if r.read_bool()? {
            Some((r.read_u16()?, r.read_u16()?))
        } else {
            None
        };
        let resizable = r.read_bool()?;
        let cs_raw = r.read_u8()?;
        let color_scheme = UiColorScheme::from_u8(cs_raw).ok_or(ContainerError::InvalidEnum {
            kind: "UiColorScheme",
            value: cs_raw as u32,
        })?;
        let bd_raw = r.read_u8()?;
        let backdrop = UiBackdrop::from_u8(bd_raw).ok_or(ContainerError::InvalidEnum {
            kind: "UiBackdrop",
            value: bd_raw as u32,
        })?;
        let cp_raw = r.read_u8()?;
        let corner_preference =
            UiCornerPreference::from_u8(cp_raw).ok_or(ContainerError::InvalidEnum {
                kind: "UiCornerPreference",
                value: cp_raw as u32,
            })?;
        let accent_color = read_opt_u32(r)?;
        let welcome_image_asset = read_opt_u32(r)?;
        let header_image_asset = read_opt_u32(r)?;

        let page_count = r.read_count(MAX_PAGES, "manifest.mui2.pages")?;
        let mut pages = Vec::with_capacity(page_count.min(256));
        for _ in 0..page_count {
            let header_title = read_opt_template(r)?;
            let header_subtitle = read_opt_template(r)?;
            let full_window = r.read_bool()?;
            let finish_run_checked = r.read_bool()?;
            let finish_readme_checked = r.read_bool()?;
            let finish_link_url = read_opt_template(r)?;
            let layout = if r.read_bool()? {
                Some(LayoutNode::read_from(r)?)
            } else {
                None
            };
            let style_count = r.read_count(MAX_CONTROLS_PER_PAGE, "manifest.mui2.control_styles")?;
            let mut control_styles = Vec::with_capacity(style_count.min(64));
            for _ in 0..style_count {
                control_styles.push(ControlStyleMeta::read_from(r)?);
            }
            pages.push(ManifestMui2PageMeta {
                header_title,
                header_subtitle,
                full_window,
                finish_run_checked,
                finish_readme_checked,
                finish_link_url,
                layout,
                control_styles,
            });
        }
        let sec_count = r.read_count(MAX_SECTIONS, "manifest.mui2.sections")?;
        let mut section_descriptions = Vec::with_capacity(sec_count.min(1024));
        for _ in 0..sec_count {
            section_descriptions.push(read_opt_template(r)?);
        }
        Ok(Self {
            bg_color,
            text_color,
            header_transparent,
            pages,
            section_descriptions,
            window_size,
            resizable,
            color_scheme,
            backdrop,
            corner_preference,
            accent_color,
            welcome_image_asset,
            header_image_asset,
        })
    }
}

/// Structured upgrade plan stored in [`RsisManifest::upgrade_plans`] and invoked via
/// `HostOp::UpgradePrevious(plan_idx)` (eliminating the legacy 11-argument positional stack ABI).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ManifestUpgradePlan {
    pub mode: UpgradeMode,
    pub registry_root: RegRoot,
    pub registry_subkey: StringTemplate,
    pub close_processes: Vec<StringTemplate>,
    pub process_close_timeout_ms: u32,
    pub uninstaller_rel_path: String,
    pub verify_publisher: bool,
    pub legacy_migration: LegacyMigrationPolicy,
    pub allow_downgrade: bool,
    pub authorized_spki_sha256: Vec<String>,
    pub verify_target: String,
}

impl ManifestUpgradePlan {
    fn write_to(&self, w: &mut CursorWriter) -> Result<(), ContainerError> {
        w.write_u8(self.mode.to_u8());
        w.write_u8(self.registry_root.to_u8());
        self.registry_subkey.write_to(w)?;
        w.try_write_count(self.close_processes.len(), "upgrade_plan.close_processes")?;
        for p in &self.close_processes {
            p.write_to(w)?;
        }
        w.write_u32(self.process_close_timeout_ms);
        w.try_write_str(&self.uninstaller_rel_path)?;
        w.write_bool(self.verify_publisher);
        w.write_u8(self.legacy_migration.to_u8());
        w.write_bool(self.allow_downgrade);
        w.try_write_count(
            self.authorized_spki_sha256.len(),
            "upgrade_plan.authorized_spki",
        )?;
        for key in &self.authorized_spki_sha256 {
            w.try_write_str(key)?;
        }
        w.try_write_str(&self.verify_target)?;
        Ok(())
    }

    fn read_from(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
        let mode_raw = r.read_u8()?;
        let mode = UpgradeMode::from_u8(mode_raw).ok_or(ContainerError::InvalidEnum {
            kind: "UpgradeMode",
            value: mode_raw as u32,
        })?;
        let root_raw = r.read_u8()?;
        let registry_root = RegRoot::from_u8(root_raw).ok_or(ContainerError::InvalidEnum {
            kind: "RegRoot",
            value: root_raw as u32,
        })?;
        let registry_subkey = StringTemplate::read_from(r)?;
        let proc_count = r.read_count(MAX_UPGRADE_CLOSE_PROCS, "upgrade_plan.close_processes")?;
        let mut close_processes = Vec::with_capacity(proc_count.min(32));
        for _ in 0..proc_count {
            close_processes.push(StringTemplate::read_from(r)?);
        }
        let process_close_timeout_ms = r.read_u32()?;
        let uninstaller_rel_path = r.read_str(4096)?;
        let verify_publisher = r.read_bool()?;
        let leg_raw = r.read_u8()?;
        let legacy_migration =
            LegacyMigrationPolicy::from_u8(leg_raw).ok_or(ContainerError::InvalidEnum {
                kind: "LegacyMigrationPolicy",
                value: leg_raw as u32,
            })?;
        let allow_downgrade = r.read_bool()?;
        let key_count = r.read_count(MAX_AUTHORIZED_SPKI_KEYS, "upgrade_plan.authorized_spki")?;
        let mut authorized_spki_sha256 = Vec::with_capacity(key_count.min(16));
        for _ in 0..key_count {
            authorized_spki_sha256.push(r.read_str(128)?);
        }
        let verify_target = r.read_str(MAX_IDENTITY_STR_LEN)?;
        Ok(Self {
            mode,
            registry_root,
            registry_subkey,
            close_processes,
            process_close_timeout_ms,
            uninstaller_rel_path,
            verify_publisher,
            legacy_migration,
            allow_downgrade,
            authorized_spki_sha256,
            verify_target,
        })
    }
}

/// Complete binary manifest stored at the start of an `RSISPAK` v1 container.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct RsisManifest {
    pub ui_flags: u32,
    pub install_dir_default: Option<StringTemplate>,
    pub install_dir_auto_append: Option<String>,
    pub install_dir_reg: Option<ManifestInstallDirReg>,
    pub bg_gradient: Option<ManifestBgGradient>,
    pub bg_font: Option<BgFont>,
    pub install_colors: Option<ManifestInstallColors>,
    pub license_bg: i32,
    pub ctl_colors: Vec<CtlColorsSpec>,
    pub callbacks: [Option<u32>; CallbackKind::COUNT],
    pub pages: Vec<ManifestPage>,
    pub sections: Vec<ManifestSection>,
    pub inst_types: Vec<StringTemplate>,
    pub custom_inst_type_text: Option<StringTemplate>,
    pub languages: Vec<ManifestLanguage>,
    pub num_globals: u16,
    pub uninstaller: Option<UninstallerPayload>,
    pub vm: VmModule,
    /// Optional build-time signed cryptographic application identity (app ID, version,
    /// authorized publisher SPKI keys, downgrade policy). Also replicated in the uncompressed
    /// pre-manifest `RSISPAK` TLV metadata block for O(1) codec-agnostic inspection.
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub identity: Option<RsisAppIdentity>,
    /// Optional native MUI2 page/header/description metadata (TLV `UI02` extension).
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub mui2_meta: Option<ManifestMui2Meta>,
    /// Structured upgrade plans referenced by `HostOp::UpgradePrevious(plan_idx)` (TLV `UPGD`).
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub upgrade_plans: Vec<ManifestUpgradePlan>,
}

impl Default for RsisManifest {
    fn default() -> Self {
        Self {
            ui_flags: 0,
            install_dir_default: None,
            install_dir_auto_append: None,
            install_dir_reg: None,
            bg_gradient: None,
            bg_font: None,
            install_colors: None,
            license_bg: -COLOR_BTNFACE,
            ctl_colors: Vec::new(),
            callbacks: [None; CallbackKind::COUNT],
            pages: Vec::new(),
            sections: Vec::new(),
            inst_types: Vec::new(),
            custom_inst_type_text: None,
            languages: Vec::new(),
            num_globals: 0,
            uninstaller: None,
            vm: VmModule::new(),
            identity: None,
            mui2_meta: None,
            upgrade_plans: Vec::new(),
        }
    }
}

impl RsisManifest {
    /// Validate and encode this manifest into deterministic TLV-framed `RSISMAN\x02` binary bytes.
    pub fn encode(&self) -> Result<Vec<u8>, ContainerError> {
        self.validate()?;
        self.encode_unchecked()
    }

    /// Encode this manifest into `RSISMAN\x02` binary bytes without running `self.validate()`
    /// (intended for negative decode/validation tests).
    pub fn encode_unchecked(&self) -> Result<Vec<u8>, ContainerError> {
        let mut w = CursorWriter::with_capacity(4096);
        w.write_bytes(&MANIFEST_MAGIC_V2);

        w.write_u32(self.ui_flags);
        write_opt_template(&mut w, self.install_dir_default.as_ref())?;
        w.try_write_opt_str(self.install_dir_auto_append.as_deref())?;

        match &self.install_dir_reg {
            Some(reg) => {
                w.write_bool(true);
                w.write_u8(reg.root.to_u8());
                w.try_write_str(&reg.subkey)?;
                w.try_write_str(&reg.value_name)?;
            }
            None => w.write_bool(false),
        }

        match &self.bg_gradient {
            Some(bg) => {
                w.write_bool(true);
                w.write_u32(bg.top_color);
                w.write_u32(bg.bottom_color);
                write_opt_u32(&mut w, bg.text_color);
            }
            None => w.write_bool(false),
        }

        match &self.bg_font {
            Some(font) => {
                w.write_bool(true);
                font.write_to(&mut w)?;
            }
            None => w.write_bool(false),
        }

        match &self.install_colors {
            None => w.write_u8(0),
            Some(ManifestInstallColors::Windows) => w.write_u8(1),
            Some(ManifestInstallColors::Custom {
                foreground,
                background,
            }) => {
                w.write_u8(2);
                w.write_u32(*foreground);
                w.write_u32(*background);
            }
        }

        w.write_i32(self.license_bg);

        w.try_write_count(self.ctl_colors.len(), "manifest.ctl_colors")?;
        for cc in &self.ctl_colors {
            cc.write_to(&mut w);
        }

        for cb in self.callbacks {
            write_opt_u32(&mut w, cb);
        }

        w.try_write_count(self.pages.len(), "manifest.pages")?;
        for page in &self.pages {
            w.write_u8(page.kind.to_u8());
            w.write_i32(page.dlg_id);
            w.write_u32(page.flags);
            write_opt_u32(&mut w, page.pre_func);
            write_opt_u32(&mut w, page.show_func);
            write_opt_u32(&mut w, page.leave_func);
            write_opt_template(&mut w, page.caption.as_ref())?;
            write_opt_template(&mut w, page.back_text.as_ref())?;
            write_opt_template(&mut w, page.next_text.as_ref())?;
            write_opt_template(&mut w, page.click_next_text.as_ref())?;
            write_opt_template(&mut w, page.cancel_text.as_ref())?;
            for parm in &page.parms {
                write_opt_template(&mut w, parm.as_ref())?;
            }
            match &page.license_body {
                None => w.write_u8(0),
                Some(LicenseBody::Text(t)) => {
                    w.write_u8(1);
                    w.try_write_str(t)?;
                }
                Some(LicenseBody::Rtf(b)) => {
                    w.write_u8(2);
                    w.try_write_len_bytes(b)?;
                }
            }
            w.write_u16(page.dir_var_global);
            w.try_write_count(page.controls.len(), "manifest.page.controls")?;
            for ctrl in &page.controls {
                w.try_write_str(&ctrl.id)?;
                w.write_u8(ctrl.kind.to_u8());
                w.write_i16(ctrl.x);
                w.write_i16(ctrl.y);
                w.write_i16(ctrl.width);
                w.write_i16(ctrl.height);
                ctrl.text.write_to(&mut w)?;
                match ctrl.bind_global {
                    Some(g) => {
                        w.write_bool(true);
                        w.write_u16(g);
                    }
                    None => w.write_bool(false),
                }
                w.try_write_count(ctrl.options.len(), "manifest.control.options")?;
                for opt in &ctrl.options {
                    opt.write_to(&mut w)?;
                }
                w.write_u32(ctrl.flags);
                write_opt_u32(&mut w, ctrl.on_change_func);
                write_opt_u32(&mut w, ctrl.on_click_func);
            }
        }

        w.try_write_count(self.sections.len(), "manifest.sections")?;
        for sec in &self.sections {
            sec.name.write_to(&mut w)?;
            w.write_u32(sec.flags);
            w.write_u32(sec.inst_types_mask);
            w.write_i64(sec.size_kb);
            write_opt_u32(&mut w, sec.func_id);
        }

        w.try_write_count(self.inst_types.len(), "manifest.inst_types")?;
        for it in &self.inst_types {
            it.write_to(&mut w)?;
        }
        write_opt_template(&mut w, self.custom_inst_type_text.as_ref())?;

        w.try_write_count(self.languages.len(), "manifest.languages")?;
        for lang in &self.languages {
            w.write_u16(lang.lang_id);
            w.try_write_opt_str(lang.font_name.as_deref())?;
            match lang.font_size {
                Some(sz) => {
                    w.write_bool(true);
                    w.write_u16(sz);
                }
                None => w.write_bool(false),
            }
            w.write_bool(lang.rtl);
            w.write_i32(lang.dlg_offset);
            w.try_write_count(lang.strings.len(), "manifest.language.strings")?;
            for st in &lang.strings {
                st.write_to(&mut w)?;
            }
            for slot in lang.builtin_slots {
                write_opt_u32(&mut w, slot);
            }
        }

        w.write_u16(self.num_globals);

        match &self.uninstaller {
            None => w.write_u8(0),
            Some(UninstallerPayload::Compact {
                icon_patch_asset,
                overlay_asset,
            }) => {
                w.write_u8(1);
                write_opt_u32(&mut w, *icon_patch_asset);
                w.write_u32(*overlay_asset);
            }
            Some(UninstallerPayload::Standalone { exe_asset }) => {
                w.write_u8(2);
                w.write_u32(*exe_asset);
            }
        }

        self.vm.write_body(&mut w)?;

        // TLV-framed trailing extensions (unknown non-critical extensions can be skipped cleanly).
        if let Some(ref id) = self.identity {
            let mut ext = CursorWriter::with_capacity(128);
            id.write_to(&mut ext)?;
            w.try_write_tlv(MANIFEST_TLV_TAG_IDENTITY, 0, ext.as_slice())?;
        }
        if let Some(ref ui) = self.mui2_meta {
            let mut ext = CursorWriter::with_capacity(256);
            ui.write_to_v2(&mut ext)?;
            w.try_write_tlv(MANIFEST_TLV_TAG_UI_V2, 0, ext.as_slice())?;
        }
        if !self.upgrade_plans.is_empty() {
            let mut ext = CursorWriter::with_capacity(128);
            ext.try_write_count(self.upgrade_plans.len(), "manifest.upgrade_plans")?;
            for plan in &self.upgrade_plans {
                plan.write_to(&mut ext)?;
            }
            w.try_write_tlv(MANIFEST_TLV_TAG_UPGRADE_PLANS, 0, ext.as_slice())?;
        }
        Ok(w.into_vec())
    }

    /// Decode a binary `RsisManifest` (`RSISMAN\x02` TLV-framed or legacy `RSISMAN\x01`).
    pub fn decode(bytes: &[u8]) -> Result<Self, ContainerError> {
        let mut r = CursorReader::new(bytes);
        let magic = r.read_array::<8>()?;
        let is_v2 = if magic == MANIFEST_MAGIC_V2 {
            true
        } else if magic == MANIFEST_MAGIC_V1 {
            false
        } else {
            return Err(ContainerError::InvalidMagic);
        };

        let ui_flags = r.read_u32()?;
        let install_dir_default = read_opt_template(&mut r)?;
        let install_dir_auto_append = r.read_opt_str(4096)?;

        let install_dir_reg = if r.read_bool()? {
            let root_raw = r.read_u8()?;
            let root = RegRoot::from_u8(root_raw).ok_or(ContainerError::InvalidEnum {
                kind: "RegRoot",
                value: root_raw as u32,
            })?;
            let subkey = r.read_str(4096)?;
            let value_name = r.read_str(4096)?;
            Some(ManifestInstallDirReg {
                root,
                subkey,
                value_name,
            })
        } else {
            None
        };

        let bg_gradient = if r.read_bool()? {
            Some(ManifestBgGradient {
                top_color: r.read_u32()?,
                bottom_color: r.read_u32()?,
                text_color: read_opt_u32(&mut r)?,
            })
        } else {
            None
        };

        let bg_font = if r.read_bool()? {
            Some(BgFont::read_from(&mut r)?)
        } else {
            None
        };

        let install_colors = match r.read_u8()? {
            0 => None,
            1 => Some(ManifestInstallColors::Windows),
            2 => Some(ManifestInstallColors::Custom {
                foreground: r.read_u32()?,
                background: r.read_u32()?,
            }),
            other => {
                return Err(ContainerError::InvalidEnum {
                    kind: "ManifestInstallColors",
                    value: other as u32,
                });
            }
        };

        let license_bg = r.read_i32()?;

        let cc_count = r.read_count(MAX_CTL_COLORS, "manifest.ctl_colors")?;
        let mut ctl_colors = Vec::with_capacity(cc_count.min(1024));
        for _ in 0..cc_count {
            ctl_colors.push(CtlColorsSpec::read_from(&mut r)?);
        }

        let mut callbacks = [None; CallbackKind::COUNT];
        for slot in &mut callbacks {
            *slot = read_opt_u32(&mut r)?;
        }

        let page_count = r.read_count(MAX_PAGES, "manifest.pages")?;
        let mut pages = Vec::with_capacity(page_count.min(256));
        for _ in 0..page_count {
            let kind_raw = r.read_u8()?;
            let kind = PageKind::from_u8(kind_raw).ok_or(ContainerError::InvalidEnum {
                kind: "PageKind",
                value: kind_raw as u32,
            })?;
            let dlg_id = r.read_i32()?;
            let flags = r.read_u32()?;
            let pre_func = read_opt_u32(&mut r)?;
            let show_func = read_opt_u32(&mut r)?;
            let leave_func = read_opt_u32(&mut r)?;
            let caption = read_opt_template(&mut r)?;
            let back_text = read_opt_template(&mut r)?;
            let next_text = read_opt_template(&mut r)?;
            let click_next_text = read_opt_template(&mut r)?;
            let cancel_text = read_opt_template(&mut r)?;
            let parms = [
                read_opt_template(&mut r)?,
                read_opt_template(&mut r)?,
                read_opt_template(&mut r)?,
                read_opt_template(&mut r)?,
                read_opt_template(&mut r)?,
            ];
            let license_body = match r.read_u8()? {
                0 => None,
                1 => Some(LicenseBody::Text(r.read_str(MAX_LICENSE_BYTES)?)),
                2 => Some(LicenseBody::Rtf(r.read_len_bytes(MAX_LICENSE_BYTES)?.to_vec())),
                other => {
                    return Err(ContainerError::InvalidEnum {
                        kind: "LicenseBody",
                        value: other as u32,
                    });
                }
            };
            let dir_var_global = r.read_u16()?;
            let ctrl_count = r.read_count(MAX_CONTROLS_PER_PAGE, "manifest.page.controls")?;
            let mut controls = Vec::with_capacity(ctrl_count.min(256));
            for _ in 0..ctrl_count {
                let id = r.read_str(256)?;
                let ckind_raw = r.read_u8()?;
                let ckind =
                    CustomControlKind::from_u8(ckind_raw).ok_or(ContainerError::InvalidEnum {
                        kind: "CustomControlKind",
                        value: ckind_raw as u32,
                    })?;
                let x = r.read_i16()?;
                let y = r.read_i16()?;
                let width = r.read_i16()?;
                let height = r.read_i16()?;
                let text = StringTemplate::read_from(&mut r)?;
                let bind_global = if r.read_bool()? {
                    Some(r.read_u16()?)
                } else {
                    None
                };
                let opt_count = r.read_count(4096, "manifest.control.options")?;
                let mut options = Vec::with_capacity(opt_count.min(128));
                for _ in 0..opt_count {
                    options.push(StringTemplate::read_from(&mut r)?);
                }
                let cflags = r.read_u32()?;
                let on_change_func = read_opt_u32(&mut r)?;
                let on_click_func = read_opt_u32(&mut r)?;
                controls.push(CustomControlLayout {
                    id,
                    kind: ckind,
                    x,
                    y,
                    width,
                    height,
                    text,
                    bind_global,
                    options,
                    flags: cflags,
                    on_change_func,
                    on_click_func,
                });
            }
            pages.push(ManifestPage {
                kind,
                dlg_id,
                flags,
                pre_func,
                show_func,
                leave_func,
                caption,
                back_text,
                next_text,
                click_next_text,
                cancel_text,
                parms,
                license_body,
                dir_var_global,
                controls,
            });
        }

        let sec_count = r.read_count(MAX_SECTIONS, "manifest.sections")?;
        let mut sections = Vec::with_capacity(sec_count.min(1024));
        for _ in 0..sec_count {
            let name = StringTemplate::read_from(&mut r)?;
            let flags = r.read_u32()?;
            let inst_types_mask = r.read_u32()?;
            let size_kb = r.read_i64()?;
            let func_id = read_opt_u32(&mut r)?;
            sections.push(ManifestSection {
                name,
                flags,
                inst_types_mask,
                size_kb,
                func_id,
            });
        }

        let it_count = r.read_count(MAX_INST_TYPES, "manifest.inst_types")?;
        let mut inst_types = Vec::with_capacity(it_count);
        for _ in 0..it_count {
            inst_types.push(StringTemplate::read_from(&mut r)?);
        }
        let custom_inst_type_text = read_opt_template(&mut r)?;

        let lang_count = r.read_count(MAX_LANGUAGES, "manifest.languages")?;
        let mut languages = Vec::with_capacity(lang_count.min(128));
        for _ in 0..lang_count {
            let lang_id = r.read_u16()?;
            let font_name = r.read_opt_str(256)?;
            let font_size = if r.read_bool()? {
                Some(r.read_u16()?)
            } else {
                None
            };
            let rtl = r.read_bool()?;
            let dlg_offset = r.read_i32()?;
            let str_count = r.read_count(MAX_LANG_STRINGS, "manifest.language.strings")?;
            let mut strings = Vec::with_capacity(str_count.min(1024));
            for _ in 0..str_count {
                strings.push(StringTemplate::read_from(&mut r)?);
            }
            let mut builtin_slots = [None; UI_STRING_COUNT];
            for slot in &mut builtin_slots {
                *slot = read_opt_u32(&mut r)?;
            }
            languages.push(ManifestLanguage {
                lang_id,
                font_name,
                font_size,
                rtl,
                dlg_offset,
                strings,
                builtin_slots,
            });
        }

        let num_globals = r.read_u16()?;

        let uninstaller = match r.read_u8()? {
            0 => None,
            1 => {
                let icon_patch_asset = read_opt_u32(&mut r)?;
                let overlay_asset = r.read_u32()?;
                Some(UninstallerPayload::Compact {
                    icon_patch_asset,
                    overlay_asset,
                })
            }
            2 => {
                let exe_asset = r.read_u32()?;
                Some(UninstallerPayload::Standalone { exe_asset })
            }
            other => {
                return Err(ContainerError::InvalidEnum {
                    kind: "UninstallerPayload",
                    value: other as u32,
                });
            }
        };

        let vm = VmModule::read_body(&mut r)?;
        let mut identity = None;
        let mut mui2_meta = None;
        let mut upgrade_plans: Vec<ManifestUpgradePlan> = Vec::new();
        let mut saw_upgrade_plans = false;

        if is_v2 {
            while r.remaining() > 0 {
                let (tag, flags, payload) = r.read_tlv(MAX_TLV_EXT_BYTES)?;
                if tag == MANIFEST_TLV_TAG_IDENTITY {
                    if identity.is_some() {
                        return Err(ContainerError::InvalidLayout(
                            "duplicate manifest identity extension block",
                        ));
                    }
                    let mut pr = CursorReader::new(payload);
                    let id = RsisAppIdentity::read_from(&mut pr)?;
                    if pr.remaining() != 0 {
                        return Err(ContainerError::InvalidLayout(
                            "trailing bytes inside manifest RSID TLV",
                        ));
                    }
                    identity = Some(id);
                } else if tag == MANIFEST_TLV_TAG_UI_V2 {
                    if mui2_meta.is_some() {
                        return Err(ContainerError::InvalidLayout(
                            "duplicate manifest UI metadata extension block",
                        ));
                    }
                    let mut pr = CursorReader::new(payload);
                    let ui = ManifestMui2Meta::read_from_v2(&mut pr)?;
                    if pr.remaining() != 0 {
                        return Err(ContainerError::InvalidLayout(
                            "trailing bytes inside manifest UI02 TLV",
                        ));
                    }
                    mui2_meta = Some(ui);
                } else if tag == MANIFEST_TLV_TAG_UPGRADE_PLANS {
                    if saw_upgrade_plans {
                        return Err(ContainerError::InvalidLayout(
                            "duplicate manifest upgrade plans extension block",
                        ));
                    }
                    saw_upgrade_plans = true;
                    let mut pr = CursorReader::new(payload);
                    let count = pr.read_count(MAX_UPGRADE_PLANS, "manifest.upgrade_plans")?;
                    upgrade_plans = Vec::with_capacity(count.min(16));
                    for _ in 0..count {
                        upgrade_plans.push(ManifestUpgradePlan::read_from(&mut pr)?);
                    }
                    if pr.remaining() != 0 {
                        return Err(ContainerError::InvalidLayout(
                            "trailing bytes inside manifest UPGD TLV",
                        ));
                    }
                } else if (flags & TLV_FLAG_CRITICAL) != 0 {
                    return Err(ContainerError::InvalidLayout(
                        "unknown critical manifest TLV extension",
                    ));
                }
            }
        } else {
            while r.remaining() > 0 {
                let tag = r.read_array::<8>()?;
                if tag == MANIFEST_IDENTITY_MAGIC {
                    if identity.is_some() {
                        return Err(ContainerError::InvalidLayout(
                            "duplicate manifest identity extension block",
                        ));
                    }
                    identity = Some(RsisAppIdentity::read_from(&mut r)?);
                } else if tag == MANIFEST_UI_V1_MAGIC {
                    if mui2_meta.is_some() {
                        return Err(ContainerError::InvalidLayout(
                            "duplicate manifest UI metadata extension block",
                        ));
                    }
                    mui2_meta = Some(ManifestMui2Meta::read_from_v1(&mut r)?);
                } else if tag == MANIFEST_UI_V2_MAGIC {
                    if mui2_meta.is_some() {
                        return Err(ContainerError::InvalidLayout(
                            "duplicate manifest UI metadata extension block",
                        ));
                    }
                    mui2_meta = Some(ManifestMui2Meta::read_from_v2(&mut r)?);
                } else {
                    return Err(ContainerError::InvalidMagic);
                }
            }
        }

        let manifest = Self {
            ui_flags,
            install_dir_default,
            install_dir_auto_append,
            install_dir_reg,
            bg_gradient,
            bg_font,
            install_colors,
            license_bg,
            ctl_colors,
            callbacks,
            pages,
            sections,
            inst_types,
            custom_inst_type_text,
            languages,
            num_globals,
            uninstaller,
            vm,
            identity,
            mui2_meta,
            upgrade_plans,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate all structural cross-references in this manifest (embedded [`VmModule`], callback /
    /// page / control / section function IDs, global slot indices, language string slots,
    /// `mui2_meta` parallel-array lengths, and layout control indices).
    pub fn validate(&self) -> Result<(), ContainerError> {
        self.vm.validate()?;
        let func_len = self.vm.functions.len();
        let num_globals = self.num_globals;
        let min_lang_strings = self.languages.iter().map(|l| l.strings.len()).min();

        let check_fn = |opt: Option<u32>, err: &'static str| -> Result<(), ContainerError> {
            if let Some(fid) = opt {
                if (fid as usize) >= func_len {
                    return Err(ContainerError::InvalidLayout(err));
                }
            }
            Ok(())
        };

        let check_global = |slot: u16, err: &'static str| -> Result<(), ContainerError> {
            if slot >= num_globals {
                return Err(ContainerError::InvalidLayout(err));
            }
            Ok(())
        };

        let check_template = |tpl: &StringTemplate| -> Result<(), ContainerError> {
            for part in &tpl.0 {
                match *part {
                    TemplatePart::Global(slot) => {
                        check_global(slot, "TemplatePart::Global exceeds manifest num_globals")?;
                    }
                    TemplatePart::LangStr(slot) => {
                        if let Some(lang_len) = min_lang_strings {
                            if (slot as usize) >= lang_len {
                                return Err(ContainerError::InvalidLayout(
                                    "TemplatePart::LangStr exceeds manifest language string table",
                                ));
                            }
                        }
                    }
                    TemplatePart::Literal(_) | TemplatePart::KnownFolder(_) => {}
                }
            }
            Ok(())
        };

        let check_opt_template = |opt: Option<&StringTemplate>| -> Result<(), ContainerError> {
            if let Some(tpl) = opt {
                check_template(tpl)?;
            }
            Ok(())
        };

        // Check global slots referenced inside VM instructions.
        for func in &self.vm.functions {
            for instr in &func.code {
                match *instr {
                    VmInstr::LoadGlobal(slot) | VmInstr::StoreGlobal(slot) => {
                        check_global(
                            slot,
                            "VM LoadGlobal/StoreGlobal exceeds manifest num_globals",
                        )?;
                    }
                    _ => {}
                }
            }
        }

        check_opt_template(self.install_dir_default.as_ref())?;
        check_opt_template(self.custom_inst_type_text.as_ref())?;

        for cb in self.callbacks {
            check_fn(cb, "manifest callback references out-of-range function ID")?;
        }
        for page in &self.pages {
            check_fn(
                page.pre_func,
                "manifest page pre_func references out-of-range function ID",
            )?;
            check_fn(
                page.show_func,
                "manifest page show_func references out-of-range function ID",
            )?;
            check_fn(
                page.leave_func,
                "manifest page leave_func references out-of-range function ID",
            )?;
            check_opt_template(page.caption.as_ref())?;
            check_opt_template(page.back_text.as_ref())?;
            check_opt_template(page.next_text.as_ref())?;
            check_opt_template(page.click_next_text.as_ref())?;
            check_opt_template(page.cancel_text.as_ref())?;
            for parm in &page.parms {
                check_opt_template(parm.as_ref())?;
            }
            if num_globals > 0 && page.dir_var_global >= num_globals {
                return Err(ContainerError::InvalidLayout(
                    "manifest page dir_var_global exceeds manifest num_globals",
                ));
            }
            for ctrl in &page.controls {
                check_template(&ctrl.text)?;
                if let Some(g) = ctrl.bind_global {
                    check_global(
                        g,
                        "manifest control bind_global exceeds manifest num_globals",
                    )?;
                }
                for opt in &ctrl.options {
                    check_template(opt)?;
                }
                check_fn(
                    ctrl.on_change_func,
                    "manifest control on_change_func references out-of-range function ID",
                )?;
                check_fn(
                    ctrl.on_click_func,
                    "manifest control on_click_func references out-of-range function ID",
                )?;
            }
        }
        for sec in &self.sections {
            check_template(&sec.name)?;
            check_fn(
                sec.func_id,
                "manifest section func_id references out-of-range function ID",
            )?;
        }
        for it in &self.inst_types {
            check_template(it)?;
        }
        for lang in &self.languages {
            let str_len = lang.strings.len();
            for st in &lang.strings {
                check_template(st)?;
            }
            for slot in lang.builtin_slots {
                if let Some(idx) = slot {
                    if (idx as usize) >= str_len {
                        return Err(ContainerError::InvalidLayout(
                            "manifest language builtin_slot exceeds language strings length",
                        ));
                    }
                }
            }
        }
        for plan in &self.upgrade_plans {
            check_template(&plan.registry_subkey)?;
            for proc_tpl in &plan.close_processes {
                check_template(proc_tpl)?;
            }
        }
        if let Some(ref mui2) = self.mui2_meta {
            if !mui2.pages.is_empty() && mui2.pages.len() != self.pages.len() {
                return Err(ContainerError::InvalidLayout(
                    "manifest mui2_meta.pages length does not match manifest.pages length",
                ));
            }
            if !mui2.section_descriptions.is_empty()
                && mui2.section_descriptions.len() != self.sections.len()
            {
                return Err(ContainerError::InvalidLayout(
                    "manifest mui2_meta.section_descriptions length does not match manifest.sections length",
                ));
            }
            for (page, pmeta) in self.pages.iter().zip(mui2.pages.iter()) {
                check_opt_template(pmeta.header_title.as_ref())?;
                check_opt_template(pmeta.header_subtitle.as_ref())?;
                check_opt_template(pmeta.finish_link_url.as_ref())?;
                if pmeta.control_styles.len() > page.controls.len() {
                    return Err(ContainerError::InvalidLayout(
                        "manifest mui2_meta control_styles exceeds page.controls length",
                    ));
                }
                for cs in &pmeta.control_styles {
                    check_opt_template(cs.placeholder.as_ref())?;
                    check_opt_template(cs.tooltip.as_ref())?;
                }
                if let Some(ref layout) = pmeta.layout {
                    layout.validate()?;
                    layout.validate_control_indices(page.controls.len())?;
                }
            }
            for desc in &mui2.section_descriptions {
                check_opt_template(desc.as_ref())?;
            }
        }
        Ok(())
    }
}

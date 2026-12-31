//! Versioned declarative installer specification ([`InstallerSpec`]) for TOML,
//! Pure Rust, TypeScript, and CPack frontends.
//!
//! Derives `serde::Serialize`, `serde::Deserialize`, and (under `feature = "schema"`)
//! `schemars::JsonSchema` for Draft 2020-12 JSON Schema generation.

use std::path::PathBuf;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use rsis_core::common::{
    BgFont, CustomControlKind, LayoutAlign, LayoutJustify, LayoutKind, OverwriteMode, PageKind,
    RegRoot, RegValueKind, ShowWindowCmd,
};
use rsis_core::compress::CompressionMethod;
use nsi_rs::ir::{
    BrandingTrimMode, CompressMode, CrcCheckMode, ShowDetailsMode, SilentInstallMode,
    SilentUninstallMode, TargetArch,
};
use pe_rs::{BrandingPosition, DpiAware, ExecutionLevel, LongPathAware};
use crate::spec::ast::Stmt;
use crate::spec::build_unit::UninstallerPayloadMode;
use rsis_core::vm::{
    ImageFit, KnownFolderId, NsDialogOp, StartMenuOp, UiBackdrop, UiColorScheme,
    UiCornerPreference, UserInfoOp,
};

/// Current [`InstallerSpec`] schema version (`1`).
pub const SPEC_SCHEMA_VERSION: u32 = 1;

/// Maximum permitted LZMA dictionary size in MiB (`256 MiB`).
pub const MAX_DICT_SIZE_MB: u32 = 256;

/// Native RSIS Welcome dialog resource ID (`112`).
pub const IDD_NATIVE_WELCOME: i32 = 112;
/// Native RSIS Finish dialog resource ID (`113`).
pub const IDD_NATIVE_FINISH: i32 = 113;
/// Native RSIS Declarative Custom dialog resource ID (`114`).
pub const IDD_NATIVE_CUSTOM: i32 = 114;

fn default_schema_version() -> u32 {
    SPEC_SCHEMA_VERSION
}

fn default_true() -> bool {
    true
}

/// Helper schema type advertising either `0xRRGGBB` integers (`0..=0xFFFFFF`) or `"#RRGGBB"` hex strings.
#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum ColorValueSchema {
    /// 24-bit RGB integer (`0x000000..=0xFFFFFF`).
    RgbInt(u32),
    /// Hex color string (`"#RRGGBB"` or `"0xRRGGBB"`).
    HexString(String),
}

/// Parse an RGB color from either `"#RRGGBB"`, `"0xRRGGBB"`, or `"RRGGBB"` hex string.
pub fn parse_rgb_hex_str(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix('#')
        .or_else(|| trimmed.strip_prefix("0x"))
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid RGB color '{raw}': expected '#RRGGBB' hex string or integer 0..=0xFFFFFF"
        ));
    }
    u32::from_str_radix(hex, 16).map_err(|_| format!("invalid RGB color '{raw}'"))
}

/// Serde deserializer accepting either `u32` (`<= 0x00FF_FFFF`) or `"#RRGGBB"` / `"0xRRGGBB"` strings.
mod serde_color {
    use super::parse_rgb_hex_str;
    use serde::de::{self, Deserializer, Visitor};
    use std::fmt;

    struct ColorVisitor;

    impl<'de> Visitor<'de> for ColorVisitor {
        type Value = u32;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an RGB color integer (0..=0xFFFFFF) or '#RRGGBB' hex string")
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<u32, E> {
            if v > 0x00FF_FFFF {
                return Err(E::custom(format!(
                    "RGB color 0x{v:X} exceeds 24-bit maximum 0xFFFFFF (alpha channel is not supported)"
                )));
            }
            Ok(v as u32)
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<u32, E> {
            if !(0..=0x00FF_FFFF).contains(&v) {
                return Err(E::custom(format!(
                    "RGB color {v} out of range 0..=0xFFFFFF"
                )));
            }
            Ok(v as u32)
        }

        fn visit_str<E: de::Error>(self, s: &str) -> Result<u32, E> {
            parse_rgb_hex_str(s).map_err(E::custom)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
        deserializer.deserialize_any(ColorVisitor)
    }

    pub fn deserialize_opt<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u32>, D::Error> {
        struct OptColorVisitor;

        impl<'de> Visitor<'de> for OptColorVisitor {
            type Value = Option<u32>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("null, an RGB integer (0..=0xFFFFFF), or a '#RRGGBB' hex string")
            }

            fn visit_none<E: de::Error>(self) -> Result<Option<u32>, E> {
                Ok(None)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Option<u32>, E> {
                Ok(None)
            }

            fn visit_some<D2: Deserializer<'de>>(
                self,
                deserializer: D2,
            ) -> Result<Option<u32>, D2::Error> {
                deserializer.deserialize_any(ColorVisitor).map(Some)
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Option<u32>, E> {
                ColorVisitor.visit_u64(v).map(Some)
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Option<u32>, E> {
                ColorVisitor.visit_i64(v).map(Some)
            }

            fn visit_str<E: de::Error>(self, s: &str) -> Result<Option<u32>, E> {
                ColorVisitor.visit_str(s).map(Some)
            }
        }

        deserializer.deserialize_option(OptColorVisitor)
    }
}

/// Serde wrapper value for a single RGB color field inside custom `MapAccess` visitors.
struct ColorField(u32);

impl<'de> Deserialize<'de> for ColorField {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        serde_color::deserialize(deserializer).map(Self)
    }
}

/// Custom serde module for `IndexMap<String, IndexMap<u16, String>>` that encodes inner Win32
/// `LANGID` keys as decimal strings (e.g. `"1033"`), required by TOML tables while preserving
/// exact `u16` keys in Rust and Draft 2020-12 JSON Schema.
mod serde_lang_string_map {
    use indexmap::IndexMap;
    use serde::ser::SerializeMap;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    struct InnerLangMap<'a>(&'a IndexMap<u16, String>);

    impl Serialize for InnerLangMap<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut map = serializer.serialize_map(Some(self.0.len()))?;
            for (lang_id, val) in self.0 {
                map.serialize_entry(&lang_id.to_string(), val)?;
            }
            map.end()
        }
    }

    pub fn serialize<S: Serializer>(
        outer: &IndexMap<String, IndexMap<u16, String>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(outer.len()))?;
        for (name, inner) in outer {
            map.serialize_entry(name, &InnerLangMap(inner))?;
        }
        map.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<IndexMap<String, IndexMap<u16, String>>, D::Error> {
        let raw = IndexMap::<String, IndexMap<String, String>>::deserialize(deserializer)?;
        let mut out = IndexMap::with_capacity(raw.len());
        for (name, inner_raw) in raw {
            let mut inner = IndexMap::with_capacity(inner_raw.len());
            for (k, v) in inner_raw {
                let lang_id = k.trim().parse::<u16>().map_err(|_| {
                    serde::de::Error::custom(format!(
                        "invalid LANGID key '{k}' in language string map '{name}': expected u16 decimal"
                    ))
                })?;
                inner.insert(lang_id, v);
            }
            out.insert(name, inner);
        }
        Ok(out)
    }
}

fn default_out_file() -> PathBuf {
    PathBuf::from("setup.exe")
}

fn default_dict_size_mb() -> u32 {
    8
}

fn default_uninstall_filename() -> String {
    "uninstall.exe".to_string()
}

// ============================================================================
// Strongly-typed Schema-friendly Enums
// ============================================================================

/// Target CPU architecture for the generated Windows PE installer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum TargetArchSpec {
    #[serde(alias = "i686", alias = "x86-unicode")]
    X86,
    #[default]
    #[serde(alias = "amd64", alias = "x86_64", alias = "amd64-unicode")]
    X64,
    #[serde(alias = "aarch64", alias = "arm64-unicode")]
    Arm64,
}

impl From<TargetArchSpec> for TargetArch {
    fn from(v: TargetArchSpec) -> Self {
        match v {
            TargetArchSpec::X86 => Self::X86,
            TargetArchSpec::X64 => Self::X64,
            TargetArchSpec::Arm64 => Self::Arm64,
        }
    }
}

impl From<TargetArch> for TargetArchSpec {
    fn from(v: TargetArch) -> Self {
        match v {
            TargetArch::X86 => Self::X86,
            TargetArch::X64 => Self::X64,
            TargetArch::Arm64 => Self::Arm64,
        }
    }
}

/// Compression codec selection (`zstd` default, `lzma`, or `none`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum CompressionCodecSpec {
    None,
    #[default]
    Zstd,
    Lzma,
}

impl From<CompressionCodecSpec> for CompressionMethod {
    fn from(v: CompressionCodecSpec) -> Self {
        match v {
            CompressionCodecSpec::None => Self::None,
            CompressionCodecSpec::Zstd => Self::Zstd,
            CompressionCodecSpec::Lzma => Self::Lzma,
        }
    }
}

/// File compression policy (`auto`, `force`, `off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum CompressModeSpec {
    #[default]
    Auto,
    Force,
    Off,
}

impl From<CompressModeSpec> for CompressMode {
    fn from(v: CompressModeSpec) -> Self {
        match v {
            CompressModeSpec::Auto => Self::Auto,
            CompressModeSpec::Force => Self::Force,
            CompressModeSpec::Off => Self::Off,
        }
    }
}

/// Container integrity check policy (`on`, `off`, `force`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum CrcCheckSpec {
    #[default]
    On,
    Off,
    Force,
}

impl From<CrcCheckSpec> for CrcCheckMode {
    fn from(v: CrcCheckSpec) -> Self {
        match v {
            CrcCheckSpec::On => Self::On,
            CrcCheckSpec::Off => Self::Off,
            CrcCheckSpec::Force => Self::Force,
        }
    }
}

/// Silent installer mode (`normal`, `silent`, `silentLog`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum SilentInstallSpec {
    #[default]
    Normal,
    Silent,
    #[serde(alias = "silentlog", alias = "silent_log")]
    SilentLog,
}

impl From<SilentInstallSpec> for SilentInstallMode {
    fn from(v: SilentInstallSpec) -> Self {
        match v {
            SilentInstallSpec::Normal => Self::Normal,
            SilentInstallSpec::Silent => Self::Silent,
            SilentInstallSpec::SilentLog => Self::SilentLog,
        }
    }
}

/// Silent uninstaller mode (`normal`, `silent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum SilentUninstallSpec {
    #[default]
    Normal,
    Silent,
}

impl From<SilentUninstallSpec> for SilentUninstallMode {
    fn from(v: SilentUninstallSpec) -> Self {
        match v {
            SilentUninstallSpec::Normal => Self::Normal,
            SilentUninstallSpec::Silent => Self::Silent,
        }
    }
}

/// Default visibility of the install/uninstall details list (`hide`, `show`, `neverShow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum ShowDetailsSpec {
    #[default]
    Hide,
    Show,
    #[serde(alias = "nevershow", alias = "never_show")]
    NeverShow,
}

impl From<ShowDetailsSpec> for ShowDetailsMode {
    fn from(v: ShowDetailsSpec) -> Self {
        match v {
            ShowDetailsSpec::Hide => Self::Hide,
            ShowDetailsSpec::Show => Self::Show,
            ShowDetailsSpec::NeverShow => Self::NeverShow,
        }
    }
}

/// UAC execution level (`none`, `user`, `highest`, `admin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ExecutionLevelSpec {
    None,
    User,
    Highest,
    #[default]
    Admin,
}

impl From<ExecutionLevelSpec> for ExecutionLevel {
    fn from(v: ExecutionLevelSpec) -> Self {
        match v {
            ExecutionLevelSpec::None => Self::None,
            ExecutionLevelSpec::User => Self::User,
            ExecutionLevelSpec::Highest => Self::Highest,
            ExecutionLevelSpec::Admin => Self::Admin,
        }
    }
}

/// Legacy DPI awareness setting (`notSet`, `false`, `true`, `perMonitor`, `explorer`).
///
/// Accepts both string variants and TOML/JSON booleans (`true` / `false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum DpiAwareSpec {
    #[default]
    NotSet,
    False,
    True,
    PerMonitor,
    Explorer,
}

impl<'de> Deserialize<'de> for DpiAwareSpec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = DpiAwareSpec;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a boolean or one of 'notSet', 'false', 'true', 'perMonitor', 'explorer'")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(if v { DpiAwareSpec::True } else { DpiAwareSpec::False })
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                match s {
                    "notSet" | "not_set" | "none" => Ok(DpiAwareSpec::NotSet),
                    "false" => Ok(DpiAwareSpec::False),
                    "true" => Ok(DpiAwareSpec::True),
                    "perMonitor" | "per_monitor" => Ok(DpiAwareSpec::PerMonitor),
                    "explorer" => Ok(DpiAwareSpec::Explorer),
                    other => Err(E::unknown_variant(
                        other,
                        &["notSet", "false", "true", "perMonitor", "explorer"],
                    )),
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

impl From<DpiAwareSpec> for DpiAware {
    fn from(v: DpiAwareSpec) -> Self {
        match v {
            DpiAwareSpec::NotSet => Self::NotSet,
            DpiAwareSpec::False => Self::False,
            DpiAwareSpec::True => Self::True,
            DpiAwareSpec::PerMonitor => Self::PerMonitor,
            DpiAwareSpec::Explorer => Self::Explorer,
        }
    }
}

/// Long path awareness setting (`notSet`, `false`, `true`).
///
/// Accepts both string variants and TOML/JSON booleans (`true` / `false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum LongPathAwareSpec {
    #[default]
    NotSet,
    False,
    True,
}

impl<'de> Deserialize<'de> for LongPathAwareSpec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = LongPathAwareSpec;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a boolean or one of 'notSet', 'false', 'true'")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(if v { LongPathAwareSpec::True } else { LongPathAwareSpec::False })
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                match s {
                    "notSet" | "not_set" | "none" => Ok(LongPathAwareSpec::NotSet),
                    "false" => Ok(LongPathAwareSpec::False),
                    "true" => Ok(LongPathAwareSpec::True),
                    other => Err(E::unknown_variant(other, &["notSet", "false", "true"])),
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

impl From<LongPathAwareSpec> for LongPathAware {
    fn from(v: LongPathAwareSpec) -> Self {
        match v {
            LongPathAwareSpec::NotSet => Self::NotSet,
            LongPathAwareSpec::False => Self::False,
            LongPathAwareSpec::True => Self::True,
        }
    }
}

/// Branding text trim mode (`none`, `left`, `right`, `center`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum BrandingTrimSpec {
    #[default]
    None,
    Left,
    Right,
    Center,
}

impl From<BrandingTrimSpec> for BrandingTrimMode {
    fn from(v: BrandingTrimSpec) -> Self {
        match v {
            BrandingTrimSpec::None => Self::None,
            BrandingTrimSpec::Left => Self::Left,
            BrandingTrimSpec::Right => Self::Right,
            BrandingTrimSpec::Center => Self::Center,
        }
    }
}

/// Branding image placement (`top`, `left`, `bottom`, `right`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum BrandingPositionSpec {
    Top,
    Left,
    Bottom,
    Right,
}

impl From<BrandingPositionSpec> for BrandingPosition {
    fn from(v: BrandingPositionSpec) -> Self {
        match v {
            BrandingPositionSpec::Top => Self::Top,
            BrandingPositionSpec::Left => Self::Left,
            BrandingPositionSpec::Bottom => Self::Bottom,
            BrandingPositionSpec::Right => Self::Right,
        }
    }
}

/// File overwrite policy for extracted assets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum OverwriteModeSpec {
    #[default]
    On,
    Off,
    Try,
    #[serde(alias = "if_newer", alias = "ifnewer")]
    IfNewer,
    #[serde(alias = "if_diff", alias = "ifdiff")]
    IfDiff,
}

impl From<OverwriteModeSpec> for OverwriteMode {
    fn from(v: OverwriteModeSpec) -> Self {
        match v {
            OverwriteModeSpec::On => Self::On,
            OverwriteModeSpec::Off => Self::Off,
            OverwriteModeSpec::Try => Self::Try,
            OverwriteModeSpec::IfNewer => Self::IfNewer,
            OverwriteModeSpec::IfDiff => Self::IfDiff,
        }
    }
}

/// Windows registry root hive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "UPPERCASE")]
pub enum RegRootSpec {
    #[serde(alias = "HKEY_CLASSES_ROOT", alias = "hkcr")]
    Hkcr,
    #[serde(alias = "HKEY_CURRENT_USER", alias = "hkcu")]
    Hkcu,
    #[serde(alias = "HKEY_LOCAL_MACHINE", alias = "hklm")]
    Hklm,
    #[serde(alias = "HKEY_USERS", alias = "hku")]
    Hku,
    #[serde(alias = "HKEY_PERFORMANCE_DATA", alias = "hkpd")]
    Hkpd,
    #[serde(alias = "HKEY_CURRENT_CONFIG", alias = "hkcc")]
    Hkcc,
    #[serde(alias = "HKEY_DYN_DATA", alias = "hkdd")]
    Hkdd,
    #[serde(alias = "SHELL_CONTEXT", alias = "shctx")]
    ShCtx,
    #[serde(alias = "hkcr32")]
    Hkcr32,
    #[serde(alias = "hkcr64")]
    Hkcr64,
    #[serde(alias = "hkcrAny")]
    HkcrAny,
    #[serde(alias = "hkcu32")]
    Hkcu32,
    #[serde(alias = "hkcu64")]
    Hkcu64,
    #[serde(alias = "hkcuAny")]
    HkcuAny,
    #[serde(alias = "hklm32")]
    Hklm32,
    #[serde(alias = "hklm64")]
    Hklm64,
    #[serde(alias = "hklmAny")]
    HklmAny,
    #[serde(alias = "shctx32")]
    ShCtx32,
    #[serde(alias = "shctx64")]
    ShCtx64,
    #[serde(alias = "shctxAny")]
    ShCtxAny,
}

impl From<RegRootSpec> for RegRoot {
    fn from(v: RegRootSpec) -> Self {
        match v {
            RegRootSpec::Hkcr => Self::Hkcr,
            RegRootSpec::Hkcu => Self::Hkcu,
            RegRootSpec::Hklm => Self::Hklm,
            RegRootSpec::Hku => Self::Hku,
            RegRootSpec::Hkpd => Self::Hkpd,
            RegRootSpec::Hkcc => Self::Hkcc,
            RegRootSpec::Hkdd => Self::Hkdd,
            RegRootSpec::ShCtx => Self::ShCtx,
            RegRootSpec::Hkcr32 => Self::Hkcr32,
            RegRootSpec::Hkcr64 => Self::Hkcr64,
            RegRootSpec::HkcrAny => Self::HkcrAny,
            RegRootSpec::Hkcu32 => Self::Hkcu32,
            RegRootSpec::Hkcu64 => Self::Hkcu64,
            RegRootSpec::HkcuAny => Self::HkcuAny,
            RegRootSpec::Hklm32 => Self::Hklm32,
            RegRootSpec::Hklm64 => Self::Hklm64,
            RegRootSpec::HklmAny => Self::HklmAny,
            RegRootSpec::ShCtx32 => Self::ShCtx32,
            RegRootSpec::ShCtx64 => Self::ShCtx64,
            RegRootSpec::ShCtxAny => Self::ShCtxAny,
        }
    }
}

/// Windows registry value kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum RegValueKindSpec {
    #[default]
    #[serde(alias = "REG_SZ", alias = "string")]
    Sz,
    #[serde(alias = "REG_EXPAND_SZ", alias = "expand_sz")]
    ExpandSz,
    #[serde(alias = "REG_DWORD")]
    Dword,
    #[serde(alias = "REG_QWORD")]
    Qword,
    #[serde(alias = "REG_BINARY")]
    Binary,
    #[serde(alias = "REG_MULTI_SZ", alias = "multi_sz")]
    MultiSz,
    #[serde(alias = "REG_NONE")]
    None,
}

impl From<RegValueKindSpec> for RegValueKind {
    fn from(v: RegValueKindSpec) -> Self {
        match v {
            RegValueKindSpec::Sz => Self::Sz,
            RegValueKindSpec::ExpandSz => Self::ExpandSz,
            RegValueKindSpec::Dword => Self::Dword,
            RegValueKindSpec::Qword => Self::Qword,
            RegValueKindSpec::Binary => Self::Binary,
            RegValueKindSpec::MultiSz => Self::MultiSz,
            RegValueKindSpec::None => Self::None,
        }
    }
}

/// Environment variable target scope (`user` or `machine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum EnvScopeSpec {
    #[default]
    User,
    #[serde(alias = "system", alias = "allUsers")]
    Machine,
}

impl EnvScopeSpec {
    pub const fn to_id(self) -> i64 {
        match self {
            Self::User => 0,
            Self::Machine => 1,
        }
    }
}

/// Win32 `ShowWindow` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum ShowWindowCmdSpec {
    Hide,
    #[default]
    ShowNormal,
    ShowMinimized,
    ShowMaximized,
    ShowNoActivate,
    Show,
    Minimize,
    ShowMinNoActive,
    ShowNa,
    Restore,
    ShowDefault,
    ForceMinimize,
}

impl From<ShowWindowCmdSpec> for ShowWindowCmd {
    fn from(v: ShowWindowCmdSpec) -> Self {
        match v {
            ShowWindowCmdSpec::Hide => Self::Hide,
            ShowWindowCmdSpec::ShowNormal => Self::ShowNormal,
            ShowWindowCmdSpec::ShowMinimized => Self::ShowMinimized,
            ShowWindowCmdSpec::ShowMaximized => Self::ShowMaximized,
            ShowWindowCmdSpec::ShowNoActivate => Self::ShowNoActivate,
            ShowWindowCmdSpec::Show => Self::Show,
            ShowWindowCmdSpec::Minimize => Self::Minimize,
            ShowWindowCmdSpec::ShowMinNoActive => Self::ShowMinNoActive,
            ShowWindowCmdSpec::ShowNa => Self::ShowNa,
            ShowWindowCmdSpec::Restore => Self::Restore,
            ShowWindowCmdSpec::ShowDefault => Self::ShowDefault,
            ShowWindowCmdSpec::ForceMinimize => Self::ForceMinimize,
        }
    }
}

/// Standard Windows shell / known folder identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum KnownFolderSpec {
    WinDir,
    SysDir,
    SmPrograms,
    SmStartup,
    Desktop,
    StartMenu,
    QuickLaunch,
    Documents,
    SendTo,
    Recent,
    Favorites,
    Music,
    Pictures,
    Videos,
    NetHood,
    Fonts,
    Templates,
    AppData,
    LocalAppData,
    PrintHood,
    InternetCache,
    Cookies,
    History,
    Profile,
    AdminTools,
    Resources,
    ResourcesLocalized,
    CdBurnArea,
    UserAppData,
    UserLocalAppData,
    UserTemplates,
    UserStartMenu,
    UserSmPrograms,
    UserDesktop,
    CommonLocalAppData,
    CommonProgramData,
    CommonTemplates,
    CommonStartMenu,
    CommonSmPrograms,
    CommonDesktop,
    ProgramFiles,
    ProgramFiles32,
    ProgramFiles64,
    CommonFiles,
    CommonFiles32,
    CommonFiles64,
    Downloads,
}

impl From<KnownFolderSpec> for KnownFolderId {
    fn from(v: KnownFolderSpec) -> Self {
        match v {
            KnownFolderSpec::WinDir => Self::WinDir,
            KnownFolderSpec::SysDir => Self::SysDir,
            KnownFolderSpec::SmPrograms => Self::SmPrograms,
            KnownFolderSpec::SmStartup => Self::SmStartup,
            KnownFolderSpec::Desktop => Self::Desktop,
            KnownFolderSpec::StartMenu => Self::StartMenu,
            KnownFolderSpec::QuickLaunch => Self::QuickLaunch,
            KnownFolderSpec::Documents => Self::Documents,
            KnownFolderSpec::SendTo => Self::SendTo,
            KnownFolderSpec::Recent => Self::Recent,
            KnownFolderSpec::Favorites => Self::Favorites,
            KnownFolderSpec::Music => Self::Music,
            KnownFolderSpec::Pictures => Self::Pictures,
            KnownFolderSpec::Videos => Self::Videos,
            KnownFolderSpec::NetHood => Self::NetHood,
            KnownFolderSpec::Fonts => Self::Fonts,
            KnownFolderSpec::Templates => Self::Templates,
            KnownFolderSpec::AppData => Self::AppData,
            KnownFolderSpec::LocalAppData => Self::LocalAppData,
            KnownFolderSpec::PrintHood => Self::PrintHood,
            KnownFolderSpec::InternetCache => Self::InternetCache,
            KnownFolderSpec::Cookies => Self::Cookies,
            KnownFolderSpec::History => Self::History,
            KnownFolderSpec::Profile => Self::Profile,
            KnownFolderSpec::AdminTools => Self::AdminTools,
            KnownFolderSpec::Resources => Self::Resources,
            KnownFolderSpec::ResourcesLocalized => Self::ResourcesLocalized,
            KnownFolderSpec::CdBurnArea => Self::CdBurnArea,
            KnownFolderSpec::UserAppData => Self::UserAppData,
            KnownFolderSpec::UserLocalAppData => Self::UserLocalAppData,
            KnownFolderSpec::UserTemplates => Self::UserTemplates,
            KnownFolderSpec::UserStartMenu => Self::UserStartMenu,
            KnownFolderSpec::UserSmPrograms => Self::UserSmPrograms,
            KnownFolderSpec::UserDesktop => Self::UserDesktop,
            KnownFolderSpec::CommonLocalAppData => Self::CommonLocalAppData,
            KnownFolderSpec::CommonProgramData => Self::CommonProgramData,
            KnownFolderSpec::CommonTemplates => Self::CommonTemplates,
            KnownFolderSpec::CommonStartMenu => Self::CommonStartMenu,
            KnownFolderSpec::CommonSmPrograms => Self::CommonSmPrograms,
            KnownFolderSpec::CommonDesktop => Self::CommonDesktop,
            KnownFolderSpec::ProgramFiles => Self::ProgramFiles,
            KnownFolderSpec::ProgramFiles32 => Self::ProgramFiles32,
            KnownFolderSpec::ProgramFiles64 => Self::ProgramFiles64,
            KnownFolderSpec::CommonFiles => Self::CommonFiles,
            KnownFolderSpec::CommonFiles32 => Self::CommonFiles32,
            KnownFolderSpec::CommonFiles64 => Self::CommonFiles64,
            KnownFolderSpec::Downloads => Self::Downloads,
        }
    }
}

/// Wizard page kind covering Classic (`102..=111`) and Native (`112..=114`) pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum PageKindSpec {
    License,
    Components,
    Directory,
    InstFiles,
    UninstConfirm,
    Completed,
    Custom,
    Welcome,
    Finish,
    NativeCustom,
}

impl From<PageKindSpec> for PageKind {
    fn from(v: PageKindSpec) -> Self {
        match v {
            PageKindSpec::License => Self::License,
            PageKindSpec::Components => Self::Components,
            PageKindSpec::Directory => Self::Directory,
            PageKindSpec::InstFiles => Self::InstFiles,
            PageKindSpec::UninstConfirm => Self::UninstConfirm,
            PageKindSpec::Completed => Self::Completed,
            PageKindSpec::Custom => Self::Custom,
            PageKindSpec::Welcome => Self::Welcome,
            PageKindSpec::Finish => Self::Finish,
            PageKindSpec::NativeCustom => Self::NativeCustom,
        }
    }
}

/// Control kind on a declarative native custom wizard page (`PageKindSpec::NativeCustom`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum CustomControlKindSpec {
    Label,
    TextInput,
    PasswordInput,
    Checkbox,
    RadioButton,
    ComboBox,
    DirPicker,
    FilePicker,
    GroupBox,
    Button,
    Link,
    ProgressBar,
    HLine,
    VLine,
    Bitmap,
    Icon,
    ListBox,
    RichText,
    Card,
    AccentButton,
    ModernProgress,
    Image,
    Canvas,
    Slider,
}

impl From<CustomControlKindSpec> for CustomControlKind {
    fn from(v: CustomControlKindSpec) -> Self {
        match v {
            CustomControlKindSpec::Label => Self::Label,
            CustomControlKindSpec::TextInput => Self::TextInput,
            CustomControlKindSpec::PasswordInput => Self::PasswordInput,
            CustomControlKindSpec::Checkbox => Self::Checkbox,
            CustomControlKindSpec::RadioButton => Self::RadioButton,
            CustomControlKindSpec::ComboBox => Self::ComboBox,
            CustomControlKindSpec::DirPicker => Self::DirPicker,
            CustomControlKindSpec::FilePicker => Self::FilePicker,
            CustomControlKindSpec::GroupBox => Self::GroupBox,
            CustomControlKindSpec::Button => Self::Button,
            CustomControlKindSpec::Link => Self::Link,
            CustomControlKindSpec::ProgressBar => Self::ProgressBar,
            CustomControlKindSpec::HLine => Self::HLine,
            CustomControlKindSpec::VLine => Self::VLine,
            CustomControlKindSpec::Bitmap => Self::Bitmap,
            CustomControlKindSpec::Icon => Self::Icon,
            CustomControlKindSpec::ListBox => Self::ListBox,
            CustomControlKindSpec::RichText => Self::RichText,
            CustomControlKindSpec::Card => Self::Card,
            CustomControlKindSpec::AccentButton => Self::AccentButton,
            CustomControlKindSpec::ModernProgress => Self::ModernProgress,
            CustomControlKindSpec::Image => Self::Image,
            CustomControlKindSpec::Canvas => Self::Canvas,
            CustomControlKindSpec::Slider => Self::Slider,
        }
    }
}

/// Opt-in color scheme (`light` default preserves classic NSIS MUI2 look, `dark`, or `system`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum UiColorSchemeSpec {
    #[default]
    Light,
    Dark,
    System,
}

impl From<UiColorSchemeSpec> for UiColorScheme {
    fn from(v: UiColorSchemeSpec) -> Self {
        match v {
            UiColorSchemeSpec::Light => Self::Light,
            UiColorSchemeSpec::Dark => Self::Dark,
            UiColorSchemeSpec::System => Self::System,
        }
    }
}

/// Windows 11 DWM backdrop material (`none` default, `mica`, `micaAlt`, `acrylic`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum UiBackdropSpec {
    #[default]
    None,
    Mica,
    MicaAlt,
    Acrylic,
}

impl From<UiBackdropSpec> for UiBackdrop {
    fn from(v: UiBackdropSpec) -> Self {
        match v {
            UiBackdropSpec::None => Self::None,
            UiBackdropSpec::Mica => Self::Mica,
            UiBackdropSpec::MicaAlt => Self::MicaAlt,
            UiBackdropSpec::Acrylic => Self::Acrylic,
        }
    }
}

/// Windows 11 DWM corner preference (`default`, `round`, `roundSmall`, `square`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum UiCornerPreferenceSpec {
    #[default]
    Default,
    Round,
    RoundSmall,
    Square,
}

impl From<UiCornerPreferenceSpec> for UiCornerPreference {
    fn from(v: UiCornerPreferenceSpec) -> Self {
        match v {
            UiCornerPreferenceSpec::Default => Self::Default,
            UiCornerPreferenceSpec::Round => Self::Round,
            UiCornerPreferenceSpec::RoundSmall => Self::RoundSmall,
            UiCornerPreferenceSpec::Square => Self::Square,
        }
    }
}

/// Image fit mode for WIC/Direct2D `Image` controls (`contain` default, `cover`, `stretch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum ImageFitSpec {
    #[default]
    Contain,
    Cover,
    Stretch,
}

impl From<ImageFitSpec> for ImageFit {
    fn from(v: ImageFitSpec) -> Self {
        match v {
            ImageFitSpec::Contain => Self::Contain,
            ImageFitSpec::Cover => Self::Cover,
            ImageFitSpec::Stretch => Self::Stretch,
        }
    }
}

/// Cross-axis alignment for Flex/Grid/Stack layout containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum LayoutAlignSpec {
    Start,
    Center,
    End,
    #[default]
    Stretch,
}

impl From<LayoutAlignSpec> for LayoutAlign {
    fn from(v: LayoutAlignSpec) -> Self {
        match v {
            LayoutAlignSpec::Start => Self::Start,
            LayoutAlignSpec::Center => Self::Center,
            LayoutAlignSpec::End => Self::End,
            LayoutAlignSpec::Stretch => Self::Stretch,
        }
    }
}

/// Main-axis justification for Flex layout containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum LayoutJustifySpec {
    #[default]
    Start,
    Center,
    End,
    SpaceBetween,
    SpaceAround,
}

impl From<LayoutJustifySpec> for LayoutJustify {
    fn from(v: LayoutJustifySpec) -> Self {
        match v {
            LayoutJustifySpec::Start => Self::Start,
            LayoutJustifySpec::Center => Self::Center,
            LayoutJustifySpec::End => Self::End,
            LayoutJustifySpec::SpaceBetween => Self::SpaceBetween,
            LayoutJustifySpec::SpaceAround => Self::SpaceAround,
        }
    }
}

/// Flex/Grid/Stack/Card/Spacer layout container node kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum LayoutNodeKindSpec {
    Column,
    Row,
    Grid,
    Stack,
    Spacer,
    Card,
}

impl From<LayoutNodeKindSpec> for LayoutKind {
    fn from(v: LayoutNodeKindSpec) -> Self {
        match v {
            LayoutNodeKindSpec::Column => Self::Column,
            LayoutNodeKindSpec::Row => Self::Row,
            LayoutNodeKindSpec::Grid => Self::Grid,
            LayoutNodeKindSpec::Stack => Self::Stack,
            LayoutNodeKindSpec::Spacer => Self::Spacer,
            LayoutNodeKindSpec::Card => Self::Card,
        }
    }
}

/// Edge insets (padding / margin) accepting a uniform scalar, `[vertical, horizontal]`,
/// or `[top, right, bottom, left]` in DLUs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum SpecEdges {
    All(i16),
    Pair([i16; 2]),
    Quad([i16; 4]),
}

impl SpecEdges {
    pub const fn to_quad(self) -> [i16; 4] {
        match self {
            Self::All(v) => [v, v, v, v],
            Self::Pair([v, h]) => [v, h, v, h],
            Self::Quad(q) => q,
        }
    }
}

/// Custom outer dialog size in Win32 dialog units (default MUI2 is `331x222`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UiWindowSizeSpec {
    pub width: i16,
    pub height: i16,
}

/// Built-in native `nsDialogs::*` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum NsDialogOpSpec {
    Create,
    CreateControl,
    SetRtl,
    Show,
    OnClick,
    OnChange,
    OnNotify,
    OnBack,
    SetUserData,
    GetUserData,
    CreateTimer,
    KillTimer,
    SelectFileDialog,
    SelectFolderDialog,
}

impl From<NsDialogOpSpec> for NsDialogOp {
    fn from(v: NsDialogOpSpec) -> Self {
        match v {
            NsDialogOpSpec::Create => Self::Create,
            NsDialogOpSpec::CreateControl => Self::CreateControl,
            NsDialogOpSpec::SetRtl => Self::SetRtl,
            NsDialogOpSpec::Show => Self::Show,
            NsDialogOpSpec::OnClick => Self::OnClick,
            NsDialogOpSpec::OnChange => Self::OnChange,
            NsDialogOpSpec::OnNotify => Self::OnNotify,
            NsDialogOpSpec::OnBack => Self::OnBack,
            NsDialogOpSpec::SetUserData => Self::SetUserData,
            NsDialogOpSpec::GetUserData => Self::GetUserData,
            NsDialogOpSpec::CreateTimer => Self::CreateTimer,
            NsDialogOpSpec::KillTimer => Self::KillTimer,
            NsDialogOpSpec::SelectFileDialog => Self::SelectFileDialog,
            NsDialogOpSpec::SelectFolderDialog => Self::SelectFolderDialog,
        }
    }
}

/// Built-in native `StartMenu::*` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum StartMenuOpSpec {
    Init,
    Show,
}

impl From<StartMenuOpSpec> for StartMenuOp {
    fn from(v: StartMenuOpSpec) -> Self {
        match v {
            StartMenuOpSpec::Init => Self::Init,
            StartMenuOpSpec::Show => Self::Show,
        }
    }
}

/// Built-in native `UserInfo::*` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum UserInfoOpSpec {
    GetAccountType,
    GetOriginalAccountType,
    GetName,
}

impl From<UserInfoOpSpec> for UserInfoOp {
    fn from(v: UserInfoOpSpec) -> Self {
        match v {
            UserInfoOpSpec::GetAccountType => Self::GetAccountType,
            UserInfoOpSpec::GetOriginalAccountType => Self::GetOriginalAccountType,
            UserInfoOpSpec::GetName => Self::GetName,
        }
    }
}

// ============================================================================
// Compression, PE, UI, Language, File, Registry, ARP, Uninstall Config Structs
// ============================================================================

/// Compression configuration (`Zstd` default, `Lzma`, or `None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CompressionSpec {
    /// Codec (`zstd` default, `lzma`, or `none`).
    #[serde(default)]
    pub codec: CompressionCodecSpec,
    /// Pack manifest + all assets into a single solid stream.
    #[serde(default)]
    pub solid: bool,
    /// Per-chunk compression policy (`auto`, `force`, `off`).
    #[serde(default)]
    pub mode: CompressModeSpec,
    /// Compression level (`1..=22` for Zstd, `0..=9` for LZMA; defaults to codec default when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<u32>,
    /// LZMA dictionary size in MiB (`1..=256`, capped at `128` on x86; default `8`).
    #[serde(default = "default_dict_size_mb", alias = "dict_size_mb")]
    pub dict_size_mb: u32,
    /// Deduplicate identical datablock payloads by SHA-256 (default `true`).
    #[serde(default = "default_true", alias = "datablock_optimize")]
    pub datablock_optimize: bool,
}

impl Default for CompressionSpec {
    fn default() -> Self {
        Self {
            codec: CompressionCodecSpec::Zstd,
            solid: false,
            mode: CompressModeSpec::Auto,
            level: None,
            dict_size_mb: default_dict_size_mb(),
            datablock_optimize: true,
        }
    }
}

impl CompressionSpec {
    /// Effective numeric compression level for the selected codec.
    pub fn effective_level(&self) -> u32 {
        self.level.unwrap_or(match self.codec {
            CompressionCodecSpec::None => 0,
            CompressionCodecSpec::Zstd => rsis_core::compress::DEFAULT_ZSTD_LEVEL,
            CompressionCodecSpec::Lzma => rsis_core::compress::DEFAULT_LZMA_LEVEL,
        })
    }
}

/// Supported OS compatibility list in the PE application manifest.
///
/// Accepts preset strings (`"default"`, `"none"`, `"all"`), a direct OS token list
/// (`["Win10", "Win11"]`), or the legacy `{ "explicit": ["Win10", "Win11"] }` form.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "SupportedOsListSchema"))]
#[serde(rename_all = "camelCase")]
pub enum SupportedOsListSpec {
    #[default]
    Default,
    None,
    All,
    Explicit(Vec<String>),
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum SupportedOsListSchema {
    Preset(SupportedOsPresetSchema),
    List(Vec<String>),
    LegacyExplicit { explicit: Vec<String> },
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
enum SupportedOsPresetSchema {
    Default,
    None,
    All,
}

impl<'de> Deserialize<'de> for SupportedOsListSpec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = SupportedOsListSpec;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("'default', 'none', 'all', a list of OS tokens, or { explicit: [...] }")
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                match s {
                    "default" => Ok(SupportedOsListSpec::Default),
                    "none" => Ok(SupportedOsListSpec::None),
                    "all" => Ok(SupportedOsListSpec::All),
                    other => Err(E::unknown_variant(other, &["default", "none", "all"])),
                }
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut list = Vec::new();
                while let Some(item) = seq.next_element::<String>()? {
                    list.push(item);
                }
                Ok(SupportedOsListSpec::Explicit(list))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut explicit: Option<Vec<String>> = None;
                while let Some(k) = map.next_key::<String>()? {
                    if k == "explicit" {
                        explicit = Some(map.next_value()?);
                    } else {
                        return Err(serde::de::Error::custom(
                            crate::spec::unknown_fields::format_unknown_field_with_candidates(
                                &k,
                                &["explicit"],
                            ),
                        ));
                    }
                }
                match explicit {
                    Some(list) => Ok(SupportedOsListSpec::Explicit(list)),
                    None => Err(serde::de::Error::missing_field("explicit")),
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Custom XML append entry for the Win32 application manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecManifestAppend {
    pub xpath: String,
    pub xml: String,
}

/// Win32 `VS_VERSIONINFO` resource specification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecVersionInfo {
    /// Dotted quad `"major.minor.build.revision"`.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "product_version")]
    pub product_version: Option<String>,
    /// Dotted quad `"major.minor.build.revision"` (defaults to `product_version`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "file_version")]
    pub file_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "file_description")]
    pub file_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "company_name")]
    pub company_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "legal_copyright")]
    pub legal_copyright: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "original_filename")]
    pub original_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "product_name")]
    pub product_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comments: Option<String>,
    /// Additional string-table entries (`key -> value`) under default English (1033/1200).
    #[serde(default, skip_serializing_if = "IndexMap::is_empty", alias = "extra_keys")]
    pub extra_keys: IndexMap<String, String>,
}

/// Additional PE icon resource embedded into the installer executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecExtraIcon {
    #[serde(alias = "resource_id")]
    pub resource_id: u16,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "lang_id")]
    pub lang_id: Option<u16>,
}

/// Branding image slot added to the outer installer dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecBrandingImage {
    pub position: BrandingPositionSpec,
    pub size: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding: Option<u16>,
    #[serde(default, alias = "dialog_units")]
    pub dialog_units: bool,
}

/// Installer branding text & optional outer-dialog image slots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecBranding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default)]
    pub trim: BrandingTrimSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<SpecBrandingImage>,
}

/// PE manifest, version info, icons, branding, integrity, and header metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PeSpec {
    #[serde(default, alias = "request_execution_level")]
    pub request_execution_level: ExecutionLevelSpec,
    #[serde(default = "default_true", alias = "xp_style")]
    pub xp_style: bool,
    #[serde(default, alias = "dpi_aware")]
    pub dpi_aware: DpiAwareSpec,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "dpi_awareness")]
    pub dpi_awareness: Option<String>,
    #[serde(default, alias = "long_path_aware")]
    pub long_path_aware: LongPathAwareSpec,
    #[serde(default, alias = "supported_os")]
    pub supported_os: SupportedOsListSpec,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "max_version_tested")]
    pub max_version_tested: Option<String>,
    #[serde(default, alias = "gdi_scaling")]
    pub gdi_scaling: bool,
    #[serde(default, alias = "disable_window_filtering")]
    pub disable_window_filtering: bool,
    #[serde(default, alias = "segment_heap")]
    pub segment_heap: bool,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "active_code_page")]
    pub active_code_page: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "custom_manifest_appends")]
    pub custom_manifest_appends: Vec<SpecManifestAppend>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "version_info")]
    pub version_info: Option<SpecVersionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "uninstall_icon")]
    pub uninstall_icon: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "extra_icons")]
    pub extra_icons: Vec<SpecExtraIcon>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branding: Option<SpecBranding>,
    #[serde(default, alias = "crc_check")]
    pub crc_check: CrcCheckSpec,
    #[serde(default = "default_true", alias = "allow_skip_files")]
    pub allow_skip_files: bool,
    #[serde(default, alias = "dll_characteristics_add")]
    pub dll_characteristics_add: u16,
    #[serde(default, alias = "dll_characteristics_remove")]
    pub dll_characteristics_remove: u16,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "subsystem_version")]
    pub subsystem_version: Option<(u16, u16)>,
}

impl Default for PeSpec {
    fn default() -> Self {
        Self {
            request_execution_level: ExecutionLevelSpec::Admin,
            xp_style: true,
            dpi_aware: DpiAwareSpec::NotSet,
            dpi_awareness: None,
            long_path_aware: LongPathAwareSpec::NotSet,
            supported_os: SupportedOsListSpec::Default,
            max_version_tested: None,
            gdi_scaling: false,
            disable_window_filtering: false,
            segment_heap: false,
            active_code_page: None,
            custom_manifest_appends: Vec::new(),
            version_info: None,
            icon: None,
            uninstall_icon: None,
            extra_icons: Vec::new(),
            branding: None,
            crc_check: CrcCheckSpec::On,
            allow_skip_files: true,
            dll_characteristics_add: 0,
            dll_characteristics_remove: 0,
            subsystem_version: None,
        }
    }
}

/// UI preset theme (`classic`, `mui2`, or `silent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum UiTheme {
    Classic,
    #[default]
    Mui2,
    Silent,
}

/// Dialog font override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecFont {
    #[serde(alias = "face_name")]
    pub face_name: String,
    pub size: u32,
}

/// Background gradient window colors (RGB `0xRRGGBB` or `"#RRGGBB"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecBgGradient {
    #[serde(alias = "top_rgb", alias = "top", deserialize_with = "serde_color::deserialize")]
    #[cfg_attr(feature = "schema", schemars(with = "ColorValueSchema"))]
    pub top_rgb: u32,
    #[serde(alias = "bottom_rgb", alias = "bottom", deserialize_with = "serde_color::deserialize")]
    #[cfg_attr(feature = "schema", schemars(with = "ColorValueSchema"))]
    pub bottom_rgb: u32,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "text_rgb",
        alias = "text",
        deserialize_with = "serde_color::deserialize_opt"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ColorValueSchema>"))]
    pub text_rgb: Option<u32>,
}

/// Background gradient font specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecBgFont {
    #[serde(alias = "face_name")]
    pub face_name: String,
    #[serde(default = "default_bg_font_height")]
    pub height: i32,
    #[serde(default = "default_bg_font_weight")]
    pub weight: i32,
    #[serde(default)]
    pub italic: bool,
    #[serde(default)]
    pub underline: bool,
    #[serde(default, alias = "strike_out")]
    pub strike_out: bool,
}

fn default_bg_font_height() -> i32 {
    40
}

fn default_bg_font_weight() -> i32 {
    rsis_core::common::FW_BOLD
}

impl From<&SpecBgFont> for BgFont {
    fn from(v: &SpecBgFont) -> Self {
        Self {
            height: v.height,
            weight: v.weight,
            italic: u8::from(v.italic),
            underline: u8::from(v.underline),
            strike_out: u8::from(v.strike_out),
            face_name: v.face_name.clone(),
            ..BgFont::default()
        }
    }
}

/// Installation log listbox colors.
///
/// Accepts `"windows"`, flat `{ foreground, background }` (also `foregroundRgb`/`backgroundRgb`,
/// with `#RRGGBB` or `0xRRGGBB`), or legacy `{ custom: { foregroundRgb, backgroundRgb } }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "SpecInstallColorsSchema"))]
#[serde(rename_all = "camelCase")]
pub enum SpecInstallColors {
    Windows,
    Custom {
        foreground_rgb: u32,
        background_rgb: u32,
    },
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum SpecInstallColorsSchema {
    Preset(String),
    Flat {
        foreground: ColorValueSchema,
        background: ColorValueSchema,
    },
    Legacy {
        custom: SpecInstallColorsLegacyCustom,
    },
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct SpecInstallColorsLegacyCustom {
    foreground_rgb: ColorValueSchema,
    background_rgb: ColorValueSchema,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallColorsPairRaw {
    #[serde(alias = "foregroundRgb", alias = "foreground_rgb", alias = "foreground")]
    fg: ColorField,
    #[serde(alias = "backgroundRgb", alias = "background_rgb", alias = "background")]
    bg: ColorField,
}

impl<'de> Deserialize<'de> for SpecInstallColors {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = SpecInstallColors;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("'windows', { foreground, background }, or { custom: { foregroundRgb, backgroundRgb } }")
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                if s == "windows" {
                    Ok(SpecInstallColors::Windows)
                } else {
                    Err(E::unknown_variant(s, &["windows"]))
                }
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut custom: Option<InstallColorsPairRaw> = None;
                let mut fg: Option<u32> = None;
                let mut bg: Option<u32> = None;
                while let Some(k) = map.next_key::<String>()? {
                    match k.as_str() {
                        "custom" => custom = Some(map.next_value()?),
                        "foreground" | "foregroundRgb" | "foreground_rgb" => {
                            fg = Some(map.next_value::<ColorField>()?.0);
                        }
                        "background" | "backgroundRgb" | "background_rgb" => {
                            bg = Some(map.next_value::<ColorField>()?.0);
                        }
                        other => {
                            return Err(serde::de::Error::custom(
                                crate::spec::unknown_fields::format_unknown_field_with_candidates(
                                    other,
                                    &["foreground", "background", "foregroundRgb", "backgroundRgb", "custom"],
                                ),
                            ));
                        }
                    }
                }
                if let Some(c) = custom {
                    return Ok(SpecInstallColors::Custom {
                        foreground_rgb: c.fg.0,
                        background_rgb: c.bg.0,
                    });
                }
                let foreground_rgb = fg.ok_or_else(|| serde::de::Error::missing_field("foreground"))?;
                let background_rgb = bg.ok_or_else(|| serde::de::Error::missing_field("background"))?;
                Ok(SpecInstallColors::Custom {
                    foreground_rgb,
                    background_rgb,
                })
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// License RichEdit background color.
///
/// Accepts `"gray"`, `"windows"`, `"#RRGGBB"`, `0xRRGGBB`, or legacy `{ rgb: 0xRRGGBB }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "SpecLicenseBgSchema"))]
#[serde(rename_all = "camelCase")]
pub enum SpecLicenseBg {
    Gray,
    Windows,
    Rgb(u32),
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum SpecLicenseBgSchema {
    PresetOrHex(String),
    RgbInt(u32),
    Legacy { rgb: ColorValueSchema },
}

impl<'de> Deserialize<'de> for SpecLicenseBg {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = SpecLicenseBg;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("'gray', 'windows', '#RRGGBB', 0xRRGGBB integer, or { rgb: ... }")
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                match s {
                    "gray" => Ok(SpecLicenseBg::Gray),
                    "windows" => Ok(SpecLicenseBg::Windows),
                    other => parse_rgb_hex_str(other)
                        .map(SpecLicenseBg::Rgb)
                        .map_err(|_| E::custom(format!(
                            "invalid licenseBg '{other}': expected 'gray', 'windows', or '#RRGGBB'"
                        ))),
                }
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                if v > 0x00FF_FFFF {
                    return Err(E::custom(format!("RGB color 0x{v:X} exceeds 0xFFFFFF")));
                }
                Ok(SpecLicenseBg::Rgb(v as u32))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                if !(0..=0x00FF_FFFF).contains(&v) {
                    return Err(E::custom(format!("RGB color {v} out of range 0..=0xFFFFFF")));
                }
                Ok(SpecLicenseBg::Rgb(v as u32))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut rgb: Option<u32> = None;
                while let Some(k) = map.next_key::<String>()? {
                    if k == "rgb" {
                        rgb = Some(map.next_value::<ColorField>()?.0);
                    } else {
                        return Err(serde::de::Error::custom(
                            crate::spec::unknown_fields::format_unknown_field_with_candidates(
                                &k,
                                &["rgb"],
                            ),
                        ));
                    }
                }
                match rgb {
                    Some(v) => Ok(SpecLicenseBg::Rgb(v)),
                    None => Err(serde::de::Error::missing_field("rgb")),
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Global wizard button text overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecButtonTexts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub back: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// Disk space text overrides.
///
/// Accepts `"disabled"`, `false`, flat `{ required, available }`, or legacy `{ custom: { required, available } }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "SpecSpaceTextsSchema"))]
#[serde(rename_all = "camelCase")]
pub enum SpecSpaceTexts {
    Disabled,
    Custom {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        available: Option<String>,
    },
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum SpecSpaceTextsSchema {
    DisabledStr(String),
    DisabledBool(bool),
    Flat {
        required: Option<String>,
        available: Option<String>,
    },
    Legacy {
        custom: SpecSpaceTextsInnerRaw,
    },
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct SpecSpaceTextsInnerRaw {
    #[serde(default)]
    required: Option<String>,
    #[serde(default)]
    available: Option<String>,
}

impl<'de> Deserialize<'de> for SpecSpaceTexts {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = SpecSpaceTexts;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("'disabled', false, { required?, available? }, or { custom: { required?, available? } }")
            }

            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                if !v {
                    Ok(SpecSpaceTexts::Disabled)
                } else {
                    Err(E::custom("spaceTexts boolean only accepts `false` (use a table with `required`/`available` to customize)"))
                }
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                if s == "disabled" || s == "none" {
                    Ok(SpecSpaceTexts::Disabled)
                } else {
                    Err(E::unknown_variant(s, &["disabled"]))
                }
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut custom: Option<SpecSpaceTextsInnerRaw> = None;
                let mut required: Option<String> = None;
                let mut available: Option<String> = None;
                while let Some(k) = map.next_key::<String>()? {
                    match k.as_str() {
                        "custom" => custom = Some(map.next_value()?),
                        "required" => required = map.next_value()?,
                        "available" => available = map.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(
                                crate::spec::unknown_fields::format_unknown_field_with_candidates(
                                    other,
                                    &["required", "available", "custom"],
                                ),
                            ));
                        }
                    }
                }
                if let Some(c) = custom {
                    return Ok(SpecSpaceTexts::Custom {
                        required: c.required,
                        available: c.available,
                    });
                }
                Ok(SpecSpaceTexts::Custom {
                    required,
                    available,
                })
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// File write error dialog text overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecFileErrorText {
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "with_ignore")]
    pub with_ignore: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "without_ignore")]
    pub without_ignore: Option<String>,
}

/// License acceptance requirement mode.
///
/// Accepts `"off"` / `false`, `"checkbox"`, `"radioButtons"`, flat
/// `{ mode: "checkbox" | "radioButtons" | "off", acceptText?, declineText? }`, or legacy
/// `{ checkbox: { acceptText? } }` / `{ radioButtons: { acceptText?, declineText? } }`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "LicenseForceSelectionSchema"))]
#[serde(rename_all = "camelCase")]
pub enum LicenseForceSelectionSpec {
    #[default]
    Off,
    Checkbox {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        accept_text: Option<String>,
    },
    RadioButtons {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        accept_text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decline_text: Option<String>,
    },
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum LicenseForceSelectionSchema {
    Shorthand(String),
    Disabled(bool),
    Flat {
        mode: String,
        #[serde(rename = "acceptText")]
        accept_text: Option<String>,
        #[serde(rename = "declineText")]
        decline_text: Option<String>,
    },
    LegacyCheckbox {
        checkbox: ForceSelCheckboxRaw,
    },
    LegacyRadio {
        #[serde(rename = "radioButtons")]
        radio_buttons: ForceSelRadioRaw,
    },
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ForceSelCheckboxRaw {
    #[serde(default, alias = "accept_text")]
    accept_text: Option<String>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ForceSelRadioRaw {
    #[serde(default, alias = "accept_text")]
    accept_text: Option<String>,
    #[serde(default, alias = "decline_text")]
    decline_text: Option<String>,
}

impl<'de> Deserialize<'de> for LicenseForceSelectionSpec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = LicenseForceSelectionSpec;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("'off', false, 'checkbox', 'radioButtons', { mode, acceptText?, declineText? }, or { checkbox/radioButtons: {...} }")
            }

            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                if !v {
                    Ok(LicenseForceSelectionSpec::Off)
                } else {
                    Ok(LicenseForceSelectionSpec::Checkbox { accept_text: None })
                }
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                match s {
                    "off" => Ok(LicenseForceSelectionSpec::Off),
                    "checkbox" => Ok(LicenseForceSelectionSpec::Checkbox { accept_text: None }),
                    "radioButtons" | "radio_buttons" => Ok(LicenseForceSelectionSpec::RadioButtons {
                        accept_text: None,
                        decline_text: None,
                    }),
                    other => Err(E::unknown_variant(other, &["off", "checkbox", "radioButtons"])),
                }
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut mode: Option<String> = None;
                let mut accept_text: Option<String> = None;
                let mut decline_text: Option<String> = None;
                let mut legacy_cb: Option<ForceSelCheckboxRaw> = None;
                let mut legacy_rb: Option<ForceSelRadioRaw> = None;

                while let Some(k) = map.next_key::<String>()? {
                    match k.as_str() {
                        "mode" => mode = Some(map.next_value()?),
                        "acceptText" | "accept_text" => accept_text = map.next_value()?,
                        "declineText" | "decline_text" => decline_text = map.next_value()?,
                        "checkbox" => legacy_cb = Some(map.next_value()?),
                        "radioButtons" | "radio_buttons" => legacy_rb = Some(map.next_value()?),
                        other => {
                            return Err(serde::de::Error::custom(
                                crate::spec::unknown_fields::format_unknown_field_with_candidates(
                                    other,
                                    &["mode", "acceptText", "declineText", "checkbox", "radioButtons"],
                                ),
                            ));
                        }
                    }
                }

                if let Some(cb) = legacy_cb {
                    return Ok(LicenseForceSelectionSpec::Checkbox {
                        accept_text: cb.accept_text,
                    });
                }
                if let Some(rb) = legacy_rb {
                    return Ok(LicenseForceSelectionSpec::RadioButtons {
                        accept_text: rb.accept_text,
                        decline_text: rb.decline_text,
                    });
                }
                match mode.as_deref() {
                    Some("off") => Ok(LicenseForceSelectionSpec::Off),
                    Some("checkbox") => Ok(LicenseForceSelectionSpec::Checkbox { accept_text }),
                    Some("radioButtons") | Some("radio_buttons") => {
                        Ok(LicenseForceSelectionSpec::RadioButtons {
                            accept_text,
                            decline_text,
                        })
                    }
                    Some(other) => Err(serde::de::Error::unknown_variant(
                        other,
                        &["off", "checkbox", "radioButtons"],
                    )),
                    None => Err(serde::de::Error::missing_field("mode")),
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Welcome page configuration (`IDD_NATIVE_WELCOME = 112` / MUI2 welcome).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct WelcomePageSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "next_button_text")]
    pub next_button_text: Option<String>,
}

/// License page configuration (`IDD_LICENSE = 102`, `108`, `109`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LicensePageSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "lang_string")]
    pub lang_string: Option<String>,
    #[serde(default, alias = "force_selection")]
    pub force_selection: LicenseForceSelectionSpec,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "header_text")]
    pub header_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "button_text")]
    pub button_text: Option<String>,
}

/// Start Menu folder selection configuration (native `StartMenu` page support).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct StartMenuSpec {
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "default_folder")]
    pub default_folder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "registry_root")]
    pub registry_root: Option<RegRootSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "registry_key")]
    pub registry_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "registry_value")]
    pub registry_value: Option<String>,
    #[serde(default, alias = "disable_checkbox")]
    pub disable_checkbox: bool,
    /// Global variable receiving the selected Start Menu folder (defaults to `"STARTMENU_FOLDER"`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "var_name")]
    pub var_name: Option<String>,
}

/// Finish page configuration (`IDD_NATIVE_FINISH = 113` / MUI2 finish).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct FinishPageSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Executable path to offer launching when finishing (e.g. `"$INSTDIR\\app.exe"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "run_parameters")]
    pub run_parameters: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "run_text")]
    pub run_text: Option<String>,
    #[serde(default = "default_true", alias = "run_checked")]
    pub run_checked: bool,
    /// Readme file path to offer opening when finishing.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "show_readme")]
    pub show_readme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "show_readme_text")]
    pub show_readme_text: Option<String>,
    #[serde(default, alias = "show_readme_checked")]
    pub show_readme_checked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "link_text")]
    pub link_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "link_location")]
    pub link_location: Option<String>,
    #[serde(default, alias = "reboot_support")]
    pub reboot_support: bool,
}

/// Declarative control layout item on a native custom page (`IDD_NATIVE_CUSTOM = 114`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecCustomControl {
    pub id: String,
    pub kind: CustomControlKindSpec,
    #[serde(default)]
    pub x: i16,
    #[serde(default)]
    pub y: i16,
    #[serde(default)]
    pub width: i16,
    #[serde(default)]
    pub height: i16,
    #[serde(default)]
    pub text: String,
    /// Optional variable name bound to this control's value.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "bind_var")]
    pub bind_var: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    /// Initial checked state for `Checkbox` / `RadioButton` controls.
    #[serde(default)]
    pub checked: bool,
    #[serde(default)]
    pub flags: u32,
    /// Optional function name invoked when the control changes.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_change")]
    pub on_change: Option<String>,
    /// Optional function name invoked when the control is clicked.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_click")]
    pub on_click: Option<String>,
    // Rich per-control declarative styling & media
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "font_name")]
    pub font_name: Option<String>,
    #[serde(default, alias = "font_size")]
    pub font_size: u16,
    #[serde(default)]
    pub bold: bool,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "serde_color::deserialize_opt")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ColorValueSchema>"))]
    pub color: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "bg_color", deserialize_with = "serde_color::deserialize_opt")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ColorValueSchema>"))]
    pub bg_color: Option<u32>,
    #[serde(default, alias = "bg_transparent")]
    pub bg_transparent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tooltip: Option<String>,
    #[serde(default, alias = "border_radius")]
    pub border_radius: u16,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "border_color", deserialize_with = "serde_color::deserialize_opt")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ColorValueSchema>"))]
    pub border_color: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "gradient_to", deserialize_with = "serde_color::deserialize_opt")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ColorValueSchema>"))]
    pub gradient_to: Option<u32>,
    #[serde(default, alias = "gradient_angle")]
    pub gradient_angle: u16,
    /// Host image file path (`.png`, `.jpg`, `.bmp`) bundled automatically for `image`/`bitmap` controls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<PathBuf>,
    #[serde(default)]
    pub fit: ImageFitSpec,
    #[serde(default)]
    pub value: i32,
    #[serde(default)]
    pub min: i32,
    #[serde(default)]
    pub max: i32,
    #[serde(default)]
    pub marquee: bool,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub hidden: bool,
    // Flex / Grid item sizing hints when placed inside `page.layout`
    #[serde(default)]
    pub flex: u16,
    #[serde(default, alias = "min_width")]
    pub min_width: i16,
    #[serde(default, alias = "min_height")]
    pub min_height: i16,
    #[serde(default, alias = "max_width")]
    pub max_width: i16,
    #[serde(default, alias = "max_height")]
    pub max_height: i16,
    #[serde(default, alias = "col_span")]
    pub col_span: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub margin: Option<SpecEdges>,
}

impl Default for SpecCustomControl {
    fn default() -> Self {
        Self {
            id: String::new(),
            kind: CustomControlKindSpec::Label,
            x: 0,
            y: 0,
            width: 0,
            height: 0,
            text: String::new(),
            bind_var: None,
            options: Vec::new(),
            checked: false,
            flags: 0,
            on_change: None,
            on_click: None,
            font_name: None,
            font_size: 0,
            bold: false,
            color: None,
            bg_color: None,
            bg_transparent: false,
            placeholder: None,
            tooltip: None,
            border_radius: 0,
            border_color: None,
            gradient_to: None,
            gradient_angle: 0,
            src: None,
            fit: ImageFitSpec::Contain,
            value: 0,
            min: 0,
            max: 0,
            marquee: false,
            disabled: false,
            hidden: false,
            flex: 0,
            min_width: 0,
            min_height: 0,
            max_width: 0,
            max_height: 0,
            col_span: 0,
            margin: None,
        }
    }
}

/// Flex / Grid / Stack / Card / Spacer layout container node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecLayoutContainer {
    #[serde(rename = "type")]
    pub node_type: LayoutNodeKindSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default)]
    pub gap: i16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding: Option<SpecEdges>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub margin: Option<SpecEdges>,
    #[serde(default)]
    pub align: LayoutAlignSpec,
    #[serde(default)]
    pub justify: LayoutJustifySpec,
    #[serde(default)]
    pub columns: u8,
    #[serde(default)]
    pub flex: u16,
    #[serde(default)]
    pub width: i16,
    #[serde(default)]
    pub height: i16,
    #[serde(default, alias = "min_width")]
    pub min_width: i16,
    #[serde(default, alias = "min_height")]
    pub min_height: i16,
    #[serde(default, alias = "max_width")]
    pub max_width: i16,
    #[serde(default, alias = "max_height")]
    pub max_height: i16,
    #[serde(default, alias = "col_span")]
    pub col_span: u8,
    // Card styling options (used when `type == "card"`)
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "bg_color", deserialize_with = "serde_color::deserialize_opt")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ColorValueSchema>"))]
    pub bg_color: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "border_color", deserialize_with = "serde_color::deserialize_opt")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ColorValueSchema>"))]
    pub border_color: Option<u32>,
    #[serde(default, alias = "border_radius")]
    pub border_radius: u16,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "gradient_to", deserialize_with = "serde_color::deserialize_opt")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ColorValueSchema>"))]
    pub gradient_to: Option<u32>,
    #[serde(default, alias = "gradient_angle")]
    pub gradient_angle: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<SpecLayoutNode>,
}

/// Declarative auto-layout tree node (`column` / `row` / `grid` / `stack` / `card` / `spacer` or leaf control).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum SpecLayoutNode {
    Container(SpecLayoutContainer),
    Control(Box<SpecCustomControl>),
}

/// Single wizard page definition (supports Classic `102..=111`, `nsDialogs` `Custom`, and Native `112..=114`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecPage {
    pub kind: PageKindSpec,
    /// Optional explicit Win32 dialog ID override (`102..=114`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "dlg_id")]
    pub dlg_id: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "pre_func")]
    pub pre_func: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "show_func")]
    pub show_func: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "leave_func")]
    pub leave_func: Option<String>,
    /// Inline statements executed as pre/creator callback (e.g. `nsDialogs` page creation).
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "on_create")]
    pub on_create: Vec<Stmt>,
    /// Inline statements executed when this page is shown (after controls are created).
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "on_show")]
    pub on_show: Vec<Stmt>,
    /// Inline statements executed when leaving this page.
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "on_leave")]
    pub on_leave: Vec<Stmt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    /// MUI2 top header banner bold title (standard inner pages & custom pages).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "header_title")]
    pub header_title: Option<String>,
    /// MUI2 top header banner subtitle (standard inner pages & custom pages).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "header_subtitle")]
    pub header_subtitle: Option<String>,
    /// Host this page in MUI2's full-window `331x193` white container (hiding the header bar).
    #[serde(default, alias = "full_window")]
    pub full_window: bool,
    /// Optional initial checked state for the Finish page Run checkbox.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "finish_run_checked")]
    pub finish_run_checked: Option<bool>,
    /// Optional initial checked state for the Finish page Readme checkbox.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "finish_readme_checked")]
    pub finish_readme_checked: Option<bool>,
    /// Optional click target URL for the Finish page link (separate from display label).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "finish_link_url")]
    pub finish_link_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "back_text")]
    pub back_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "next_text")]
    pub next_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "click_next_text")]
    pub click_next_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "cancel_text")]
    pub cancel_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "dir_var")]
    pub dir_var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<LicensePageSpec>,
    #[serde(default)]
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parms: Vec<String>,
    /// Declarative controls for `NativeCustom`, `Welcome`, or `Finish` pages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controls: Vec<SpecCustomControl>,
    /// Declarative Flex/Row/Column/Grid/Stack/Card auto-layout tree (solved on init and live resize).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<SpecLayoutNode>,
}

impl SpecPage {
    /// Create a default page of `kind`.
    pub fn new(kind: PageKindSpec) -> Self {
        Self {
            kind,
            dlg_id: None,
            pre_func: None,
            show_func: None,
            leave_func: None,
            on_create: Vec::new(),
            on_show: Vec::new(),
            on_leave: Vec::new(),
            caption: None,
            header_title: None,
            header_subtitle: None,
            full_window: false,
            finish_run_checked: None,
            finish_readme_checked: None,
            finish_link_url: None,
            back_text: None,
            next_text: None,
            click_next_text: None,
            cancel_text: None,
            dir_var: None,
            license: None,
            flags: 0,
            parms: Vec::new(),
            controls: Vec::new(),
            layout: None,
        }
    }
}

/// Complete Classic & MUI2 UI configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UiSpec {
    #[serde(default)]
    pub theme: UiTheme,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "ui_file")]
    pub ui_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "check_bitmap")]
    pub check_bitmap: Option<PathBuf>,
    #[serde(default = "default_true", alias = "window_icon")]
    pub window_icon: bool,
    /// MUI2 header bitmap (`.bmp`, typically 150x57).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "header_bitmap")]
    pub header_bitmap: Option<PathBuf>,
    #[serde(default, alias = "header_bitmap_right")]
    pub header_bitmap_right: bool,
    /// MUI2 welcome/finish side banner bitmap (`.bmp`, typically 164x314).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "welcome_bitmap")]
    pub welcome_bitmap: Option<PathBuf>,
    /// Optional uninstaller welcome/finish side banner bitmap (`.bmp`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "unwelcome_bitmap")]
    pub unwelcome_bitmap: Option<PathBuf>,
    /// MUI2 background color RGB (`0xRRGGBB` or `"#RRGGBB"`, defaults to pure white `0xFFFFFF`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "bg_color", deserialize_with = "serde_color::deserialize_opt")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ColorValueSchema>"))]
    pub bg_color: Option<u32>,
    /// MUI2 foreground text color RGB (`0xRRGGBB` or `"#RRGGBB"`, defaults to black `0x000000`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "text_color", deserialize_with = "serde_color::deserialize_opt")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ColorValueSchema>"))]
    pub text_color: Option<u32>,
    /// Paint MUI2 header title/subtitle with a transparent background (for full-bleed header art).
    #[serde(default, alias = "header_transparent_text")]
    pub header_transparent_text: bool,
    /// Optional custom outer wizard window size in dialog units (defaults to classic NSIS `331x222`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "window_size")]
    pub window_size: Option<UiWindowSizeSpec>,
    /// Enable live user window resizing (`WS_THICKFRAME | WS_MAXIMIZEBOX`) with auto-layout reflow.
    #[serde(default)]
    pub resizable: bool,
    /// Opt-in color scheme (`light` default preserves classic NSIS MUI2 look, `dark`, or `system`).
    #[serde(default, alias = "color_scheme")]
    pub color_scheme: UiColorSchemeSpec,
    /// Opt-in Windows 11 DWM backdrop material (`none`, `mica`, `micaAlt`, `acrylic`).
    #[serde(default)]
    pub backdrop: UiBackdropSpec,
    /// Opt-in Windows 11 DWM window corner preference (`default`, `round`, `roundSmall`, `square`).
    #[serde(default, alias = "corner_preference")]
    pub corner_preference: UiCornerPreferenceSpec,
    /// Optional accent color RGB (`0xRRGGBB` or `"#RRGGBB"`, defaults to Windows system accent color).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "accent_color", deserialize_with = "serde_color::deserialize_opt")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ColorValueSchema>"))]
    pub accent_color: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font: Option<SpecFont>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "bg_gradient")]
    pub bg_gradient: Option<SpecBgGradient>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "bg_font")]
    pub bg_font: Option<SpecBgFont>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "install_colors")]
    pub install_colors: Option<SpecInstallColors>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "license_bg")]
    pub license_bg: Option<SpecLicenseBg>,
    #[serde(default, alias = "progress_smooth")]
    pub progress_smooth: bool,
    #[serde(default, alias = "progress_colored")]
    pub progress_colored: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "uninstall_caption")]
    pub uninstall_caption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "completed_text")]
    pub completed_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "button_texts")]
    pub button_texts: Option<SpecButtonTexts>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "space_texts")]
    pub space_texts: Option<SpecSpaceTexts>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "file_error_text")]
    pub file_error_text: Option<SpecFileErrorText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome: Option<WelcomePageSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<LicensePageSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "start_menu")]
    pub start_menu: Option<StartMenuSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finish: Option<FinishPageSpec>,
    /// Explicit wizard page list (when empty, synthesized automatically from `welcome`, `license`,
    /// `sections`, `install_dir`, `start_menu`, `finish`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pages: Vec<SpecPage>,
    #[serde(default, alias = "enable_last_page_cancel")]
    pub enable_last_page_cancel: bool,
    #[serde(default, alias = "uninst_enable_last_page_cancel")]
    pub uninst_enable_last_page_cancel: bool,
}

impl Default for UiSpec {
    fn default() -> Self {
        Self {
            theme: UiTheme::Mui2,
            ui_file: None,
            check_bitmap: None,
            window_icon: true,
            header_bitmap: None,
            header_bitmap_right: false,
            welcome_bitmap: None,
            unwelcome_bitmap: None,
            bg_color: None,
            text_color: None,
            header_transparent_text: false,
            window_size: None,
            resizable: false,
            color_scheme: UiColorSchemeSpec::Light,
            backdrop: UiBackdropSpec::None,
            corner_preference: UiCornerPreferenceSpec::Default,
            accent_color: None,
            font: None,
            bg_gradient: None,
            bg_font: None,
            install_colors: None,
            license_bg: None,
            progress_smooth: false,
            progress_colored: false,
            caption: None,
            uninstall_caption: None,
            completed_text: None,
            button_texts: None,
            space_texts: None,
            file_error_text: None,
            welcome: None,
            license: None,
            start_menu: None,
            finish: None,
            pages: Vec::new(),
            enable_last_page_cancel: false,
            uninst_enable_last_page_cancel: false,
        }
    }
}

/// Language definition inside [`InstallerSpec::languages`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecLanguage {
    /// Win32 LANGID (e.g., `1033` for English US, `1031` for German).
    #[serde(alias = "lang_id")]
    pub lang_id: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "font_name")]
    pub font_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "font_size")]
    pub font_size: Option<u32>,
    #[serde(default)]
    pub rtl: bool,
    /// Optional external `.json` or `.nlf` language file path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
    /// Inline overrides keyed by `BuiltinStringId` name or `^Internal` name.
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub strings: IndexMap<String, String>,
}

/// Single file entry to package into the installer datablock.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct FileEntrySpec {
    /// Host path to file on disk (resolved relative to spec `base_dir` if relative).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<PathBuf>,
    /// Optional inline raw byte payload (alternative to `source` and `inlineText`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "inline_bytes")]
    pub inline_bytes: Option<Vec<u8>>,
    /// Optional inline UTF-8 text payload (alternative to `source` and `inlineBytes`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "inline_text")]
    pub inline_text: Option<String>,
    /// Destination path on target machine (e.g. `"$INSTDIR\\app.exe"` or relative `"bin\\app.exe"` under `$INSTDIR`).
    pub dest: String,
    #[serde(default)]
    pub overwrite: OverwriteModeSpec,
    #[serde(default)]
    pub reserve: bool,
    #[serde(default, alias = "no_compress")]
    pub no_compress: bool,
    /// Optional per-asset compression level override.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "compress_level")]
    pub compress_level: Option<u32>,
    /// Optional Win32 file attributes bitmask applied after extraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<u32>,
}

impl FileEntrySpec {
    /// Return the inline payload bytes from either `inline_bytes` or `inline_text` (as UTF-8).
    pub fn effective_inline_bytes(&self) -> Option<&[u8]> {
        self.inline_bytes
            .as_deref()
            .or_else(|| self.inline_text.as_deref().map(str::as_bytes))
    }
}

/// Deterministic recursive file glob rule expanded via `globset` + `walkdir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct FileGlobSpec {
    /// Base host directory to scan (resolved relative to spec `base_dir` if relative).
    #[serde(alias = "base_dir")]
    pub base_dir: PathBuf,
    /// Include glob patterns (e.g. `["**/*.dll", "**/*.exe"]`; defaults to `["**/*"]` when empty).
    #[serde(default)]
    pub include: Vec<String>,
    /// Exclude glob patterns (e.g. `["**/*.pdb", "**/*.tmp"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Destination directory on target machine (defaults to `"$INSTDIR"`).
    #[serde(default = "default_instdir", alias = "dest_dir")]
    pub dest_dir: String,
    /// Preserve relative subdirectory layout under `dest_dir` (default `true`).
    #[serde(default = "default_true", alias = "preserve_structure")]
    pub preserve_structure: bool,
    /// Fail build if glob matches zero files (default `true`).
    #[serde(default = "default_true", alias = "fail_if_empty")]
    pub fail_if_empty: bool,
    #[serde(default)]
    pub overwrite: OverwriteModeSpec,
    #[serde(default)]
    pub reserve: bool,
    #[serde(default, alias = "no_compress")]
    pub no_compress: bool,
}

fn default_instdir() -> String {
    "$INSTDIR".to_string()
}

/// Declarative Windows registry entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RegEntrySpec {
    pub root: RegRootSpec,
    pub subkey: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub kind: RegValueKindSpec,
    /// Value string (or hex bytes for `Binary` / `MultiSz`).
    #[serde(default)]
    pub value: String,
    /// Whether `autoUninstall` should remove this value/key (default `true`).
    #[serde(default = "default_true", alias = "remove_on_uninstall")]
    pub remove_on_uninstall: bool,
}

/// Declarative INI file key-value entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct IniEntrySpec {
    pub file: String,
    pub section: String,
    pub key: String,
    pub value: String,
    #[serde(default = "default_true", alias = "remove_on_uninstall")]
    pub remove_on_uninstall: bool,
}

/// Declarative Windows `.lnk` shell shortcut.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ShortcutSpec {
    /// Shortcut `.lnk` path (e.g. `"$SMPROGRAMS\\MyApp\\MyApp.lnk"` or `"$DESKTOP\\MyApp.lnk"`).
    pub link: String,
    /// Target executable or file path (e.g. `"$INSTDIR\\myapp.exe"`).
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "icon_file")]
    pub icon_file: Option<String>,
    #[serde(default, alias = "icon_index")]
    pub icon_index: u16,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "show_cmd")]
    pub show_cmd: Option<ShowWindowCmdSpec>,
    #[serde(default)]
    pub hotkey: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, alias = "no_working_dir")]
    pub no_working_dir: bool,
    #[serde(default = "default_true", alias = "remove_on_uninstall")]
    pub remove_on_uninstall: bool,
}

/// Declarative environment variable or `PATH` modification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EnvVarSpec {
    #[serde(default)]
    pub scope: EnvScopeSpec,
    /// Variable name (e.g. `"PATH"`, `"MYAPP_HOME"`).
    pub name: String,
    /// Value to set or directory entry to append/prepend to `PATH`.
    pub value: String,
    /// When `true` (or when `name` is `"PATH"` with `path_mode`), appends/prepends rather than overwriting.
    #[serde(default, alias = "append_path")]
    pub append_path: bool,
    #[serde(default, alias = "prepend_path")]
    pub prepend_path: bool,
    #[serde(default = "default_true", alias = "remove_on_uninstall")]
    pub remove_on_uninstall: bool,
}

/// Registry lookup used to pre-populate `$INSTDIR`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecInstallDirRegKey {
    pub root: RegRootSpec,
    pub subkey: String,
    #[serde(alias = "value_name")]
    pub value_name: String,
    /// Automatically persist `$INSTDIR` to this registry value during install and remove it
    /// (plus the parent key if empty) during `autoUninstall` (default `true`).
    #[serde(default = "default_true", alias = "auto_write")]
    pub auto_write: bool,
}

/// Installable component section (or nested `SectionGroup` when `children` is non-empty or `group == true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecSection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_true")]
    pub selected: bool,
    #[serde(default, alias = "read_only")]
    pub read_only: bool,
    #[serde(default)]
    pub bold: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub expanded: bool,
    /// Explicit section group marker (also implied when `children` is non-empty).
    #[serde(default)]
    pub group: bool,
    /// Child sections nested inside this section group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<SpecSection>,
    /// 1-based install type indices (`1..=32`) that include this section.
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "install_types")]
    pub install_types: Vec<usize>,
    /// Additional size in KiB added to the section size calculation.
    #[serde(default, alias = "extra_size_kb")]
    pub extra_size_kb: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileEntrySpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "files_glob")]
    pub files_glob: Vec<FileGlobSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry: Vec<RegEntrySpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ini: Vec<IniEntrySpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortcuts: Vec<ShortcutSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "env_vars")]
    pub env_vars: Vec<EnvVarSpec>,
    /// Declarative VM statements executed as part of this section.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<Stmt>,
}

impl SpecSection {
    pub(crate) fn is_group(&self) -> bool {
        self.group || !self.children.is_empty()
    }

    /// Create a default selected section with `name`.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            id: None,
            name: name.into(),
            description: None,
            selected: true,
            read_only: false,
            bold: false,
            hidden: false,
            expanded: false,
            group: false,
            children: Vec::new(),
            install_types: Vec::new(),
            extra_size_kb: 0,
            files: Vec::new(),
            files_glob: Vec::new(),
            dirs: Vec::new(),
            registry: Vec::new(),
            ini: Vec::new(),
            shortcuts: Vec::new(),
            env_vars: Vec::new(),
            steps: Vec::new(),
        }
    }
}

/// Windows Add/Remove Programs (ARP) registry metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ArpSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Registry root (`HKLM` or `HKCU` or `SHCTX`; defaults to `SHCTX`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "registry_root")]
    pub registry_root: Option<RegRootSpec>,
    /// Subkey under `Software\Microsoft\Windows\CurrentVersion\Uninstall\<key>` (or full subkey path).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "registry_key")]
    pub registry_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "display_name")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "display_version")]
    pub display_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "display_icon")]
    pub display_icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "install_location")]
    pub install_location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "uninstall_string")]
    pub uninstall_string: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "quiet_uninstall_string")]
    pub quiet_uninstall_string: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "url_info_about")]
    pub url_info_about: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "help_link")]
    pub help_link: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "url_update_info")]
    pub url_update_info: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comments: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "estimated_size_kb")]
    pub estimated_size_kb: Option<u64>,
    #[serde(default = "default_true", alias = "no_modify")]
    pub no_modify: bool,
    #[serde(default = "default_true", alias = "no_repair")]
    pub no_repair: bool,
}

impl Default for ArpSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            registry_root: None,
            registry_key: None,
            display_name: None,
            display_version: None,
            publisher: None,
            display_icon: None,
            install_location: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            url_info_about: None,
            help_link: None,
            url_update_info: None,
            contact: None,
            comments: None,
            estimated_size_kb: None,
            no_modify: true,
            no_repair: true,
        }
    }
}

/// Previous-installation upgrade / reinstall strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum UpgradeModeSpec {
    /// No automatic previous-install cleanup (default).
    #[default]
    None,
    /// Cleanly remove previous tracked install artifacts before installing the new version.
    ///
    /// Fast path (RSIS -> RSIS): removes tracked files, shortcuts, INI keys, registry values,
    /// env vars, old uninstaller, and empty directories **in-process** using the stored
    /// `RsisReceipt` without spawning `uninstall.exe` or `_?=`.
    ///
    /// Fallback path: invokes ARP `QuietUninstallString` (or `UninstallString`) synchronously
    /// when upgrading over a non-RSIS installer (e.g. legacy NSIS/Inno/MSI) or an RSIS install
    /// that declared custom imperative uninstall hooks.
    Reinstall,
    /// Overwrite updated files in place and prune only artifacts from the previous RSIS receipt
    /// that are obsolete in the new installation. Automatically falls back to `reinstall` if the
    /// install directory changed or if the previous installation has no RSIS receipt.
    #[serde(alias = "in_place")]
    InPlace,
}

/// Action taken when previous-installation cleanup fails during an upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum UpgradeFailurePolicySpec {
    /// Interactive: ask the user via a Yes/No dialog whether to continue anyway.
    /// Silent (`/S`): continue automatically (`silentDefault: IDYES`).
    #[default]
    Prompt,
    /// Abort installation immediately before extracting new files.
    Abort,
    /// Log a warning and continue installing.
    Ignore,
}

/// Policy controlling migration from legacy non-RSIS (e.g. NSIS/Inno/MSI) or unsigned
/// installations when upgrading with a cryptographically signed RSIS installer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum LegacyMigrationPolicySpec {
    /// Block migrating legacy/unsigned installations when the incoming installer is signed
    /// (requiring explicit opt-in), while allowing normal unsigned-to-unsigned upgrades (default).
    #[default]
    Auto,
    /// Always block upgrading over legacy non-RSIS or unsigned installations.
    Block,
    /// Prompt interactively before migrating a legacy/unsigned installation (blocked when silent).
    Prompt,
    /// Explicitly authorize migrating over a legacy NSIS/Inno/MSI or unsigned installation.
    Allow,
}

/// First-class declarative upgrade, reinstall, cryptographic identity verification, and
/// process-shutdown configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UpgradeSpec {
    /// Upgrade cleanup strategy (`none` default, `reinstall`, or `inPlace`).
    #[serde(default)]
    pub mode: UpgradeModeSpec,
    /// Action when non-authentication cleanup fails (`prompt` default, `abort`, or `ignore`).
    ///
    /// Note: cryptographic authentication, publisher, app-ID, and downgrade failures are NEVER
    /// bypassed by `onFailure: "ignore"`.
    #[serde(default, alias = "on_failure")]
    pub on_failure: UpgradeFailurePolicySpec,
    /// Automatically verify Windows Authenticode signatures, publisher SPKI public keys,
    /// application identity, and rollback rules when upgrading signed installations (default `true`).
    #[serde(default = "default_true", alias = "verify_publisher")]
    pub verify_publisher: bool,
    /// Explicitly authorized publisher public key SHA-256 SPKI fingerprints (64-char hex) for
    /// signing-key rotation without losing application identity.
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "authorized_keys")]
    pub authorized_keys: Vec<String>,
    /// Allow installing an older release over a newer existing version (default `false` — blocks downgrades).
    #[serde(default, alias = "allow_downgrade")]
    pub allow_downgrade: bool,
    /// Optional minimum target version accepted when upgrading from this installation.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "min_upgrade_version")]
    pub min_upgrade_version: Option<String>,
    /// Migration policy when a signed RSIS installer encounters a legacy NSIS/non-RSIS or
    /// unsigned installation (`auto` default, `block`, `prompt`, or `allow`).
    #[serde(default, alias = "legacy_migration")]
    pub legacy_migration: LegacyMigrationPolicySpec,
    /// Optional relative path beneath the previous install directory (e.g. `"MyApp.exe"`) whose
    /// Authenticode signature is verified instead of `uninstall.exe` (useful when shipping signed
    /// app binaries with compact uninstallers).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "verify_target")]
    pub verify_target: Option<String>,
    /// Process executable names (e.g. `["myapp.exe"]`) to terminate automatically before
    /// upgrading/installing and before uninstalling.
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "close_processes")]
    pub close_processes: Vec<String>,
    /// Optional explicit registry root for locating the previous installation's ARP key.
    /// Defaults to `arp.registryRoot` (or `SHCTX`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "registry_root")]
    pub registry_root: Option<RegRootSpec>,
    /// Optional explicit ARP uninstall subkey (defaults to `arp.registryKey` / `Uninstall\<name>`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "registry_key")]
    pub registry_key: Option<String>,
    /// Custom prompt text shown when `onFailure == "prompt"` (supports string templates).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "failure_prompt")]
    pub failure_prompt: Option<String>,
    /// Timeout in milliseconds when stopping processes in `closeProcesses` (default `5000`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "process_close_timeout_ms"
    )]
    pub process_close_timeout_ms: Option<u32>,
}

impl Default for UpgradeSpec {
    fn default() -> Self {
        Self {
            mode: UpgradeModeSpec::None,
            on_failure: UpgradeFailurePolicySpec::Prompt,
            verify_publisher: true,
            authorized_keys: Vec::new(),
            allow_downgrade: false,
            min_upgrade_version: None,
            legacy_migration: LegacyMigrationPolicySpec::Auto,
            verify_target: None,
            close_processes: Vec::new(),
            registry_root: None,
            registry_key: None,
            failure_prompt: None,
            process_close_timeout_ms: None,
        }
    }
}

/// Embedded uninstaller configuration and automatic cleanup synthesis (`autoUninstall`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UninstallSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Automatically synthesize removal of every installed file, directory, shortcut, registry
    /// entry, INI entry, PATH/env var, ARP entry, and uninstaller executable (default `true`).
    #[serde(default = "default_true", alias = "auto_uninstall", alias = "autoCleanup", alias = "auto_cleanup")]
    pub auto_uninstall: bool,
    /// Uninstaller filename written inside `$INSTDIR` (or full template path; default `"uninstall.exe"`).
    #[serde(default = "default_uninstall_filename")]
    pub filename: String,
    /// Embedding strategy (`compact` default or `standalone`).
    #[serde(default)]
    pub payload: UninstallerPayloadMode,
    /// Remove `$INSTDIR` itself if empty after auto-uninstall cleanup (default `true`).
    #[serde(default = "default_true", alias = "delete_install_dir")]
    pub delete_install_dir: bool,
    /// Additional custom uninstall statements executed before auto-cleanup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<Stmt>,
    /// Explicit uninstaller sections (if empty, synthesized automatically).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sections: Vec<SpecSection>,
    /// Explicit uninstaller wizard pages (if empty, defaults to `UninstConfirm` + `InstFiles` + `Completed`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pages: Vec<SpecPage>,
}

impl Default for UninstallSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_uninstall: true,
            filename: default_uninstall_filename(),
            payload: UninstallerPayloadMode::Compact,
            delete_install_dir: true,
            steps: Vec::new(),
            sections: Vec::new(),
            pages: Vec::new(),
        }
    }
}

/// User-defined VM function inside [`InstallerSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecFunction {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<String>,
    #[serde(default)]
    pub body: Vec<Stmt>,
}

/// Lifecycle callback hooks (either referencing a named function or supplying inline statements).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SpecCallbacks {
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_init")]
    pub on_init: Option<CallbackAction>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_inst_success")]
    pub on_inst_success: Option<CallbackAction>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_inst_failed")]
    pub on_inst_failed: Option<CallbackAction>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_user_abort")]
    pub on_user_abort: Option<CallbackAction>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_gui_init")]
    pub on_gui_init: Option<CallbackAction>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_gui_end")]
    pub on_gui_end: Option<CallbackAction>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_mouse_over_section")]
    pub on_mouse_over_section: Option<CallbackAction>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_verify_inst_dir")]
    pub on_verify_inst_dir: Option<CallbackAction>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_sel_change")]
    pub on_sel_change: Option<CallbackAction>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_reboot_failed")]
    pub on_reboot_failed: Option<CallbackAction>,
}

/// Callback handler specification: either a function name or inline statement block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum CallbackAction {
    /// Name of a function declared in `functions` / `uninstall_functions`.
    FunctionName(String),
    /// Inline declarative statements compiled directly into the callback slot.
    Statements(Vec<Stmt>),
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum UninstallShorthandSchema {
    Enabled(bool),
    Config(UninstallSpec),
}

fn deserialize_uninstall_opt<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<UninstallSpec>, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Option<UninstallSpec>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("null, a boolean, or an [uninstall] configuration object")
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> Result<Self::Value, D2::Error> {
            deserializer.deserialize_any(V)
        }

        fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Some(UninstallSpec {
                enabled: v,
                auto_uninstall: v,
                ..UninstallSpec::default()
            }))
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            map: A,
        ) -> Result<Self::Value, A::Error> {
            let de = serde::de::value::MapAccessDeserializer::new(map);
            UninstallSpec::deserialize(de).map(Some)
        }
    }
    deserializer.deserialize_option(V)
}

// ============================================================================
// Top-Level InstallerSpec
// ============================================================================

/// Complete, versioned declarative RSIS installer specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct InstallerSpec {
    /// Spec schema version (currently `1`).
    #[serde(default = "default_schema_version", alias = "schema_version")]
    pub schema_version: u32,
    /// Permanent canonical application identifier (e.g. `"org.prismlauncher.PrismLauncher"`),
    /// independent of the display `name`, cryptographically bound inside `RsisManifest`.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "appId", alias = "app_id")]
    pub id: Option<String>,
    /// Application display name.
    pub name: String,
    /// Optional explicit doubled-ampersand display name (`NameDA`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "name_da")]
    pub name_da: Option<String>,
    /// Application version string (e.g. `"1.2.3"` or `"1.2.3.0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Publisher / vendor name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Short summary/description of the application.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Output installer executable path (default `"setup.exe"`).
    #[serde(default = "default_out_file", alias = "out_file")]
    pub out_file: PathBuf,
    /// Target Windows CPU architecture (`x64` default, `x86`, `arm64`).
    #[serde(default)]
    pub arch: TargetArchSpec,
    /// Default installation directory (e.g. `"$PROGRAMFILES64\\MyApp"`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "install_dir")]
    pub install_dir: Option<String>,
    /// Optional auto-append subdirectory name for directory browsing.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "install_dir_auto_append")]
    pub install_dir_auto_append: Option<String>,
    /// Optional registry key lookup to pre-populate `$INSTDIR`.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "install_dir_reg_key")]
    pub install_dir_reg_key: Option<SpecInstallDirRegKey>,
    /// Reproducible build timestamp override (`SOURCE_DATE_EPOCH`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "source_date_epoch")]
    pub source_date_epoch: Option<i64>,
    /// Optional base directory for resolving relative host file paths (excluded from schema JSON if skipped or optional).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "base_dir")]
    pub base_dir: Option<PathBuf>,
    /// Optional host read-confinement root allowlist (runtime policy only; never serialized or
    /// deserialized from untrusted spec files). When non-empty, all host asset/resource/glob reads
    /// during lowering must resolve canonically inside one of these roots.
    #[serde(skip)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub allowed_read_roots: Vec<PathBuf>,
    /// Silent installer behavior.
    #[serde(default, alias = "silent_install")]
    pub silent_install: SilentInstallSpec,
    /// Silent uninstaller behavior.
    #[serde(default, alias = "silent_uninstall")]
    pub silent_uninstall: SilentUninstallSpec,
    /// Automatically close wizard when installation succeeds.
    #[serde(default, alias = "auto_close")]
    pub auto_close: bool,
    /// Default visibility of the installer details log.
    #[serde(default, alias = "show_inst_details")]
    pub show_inst_details: ShowDetailsSpec,
    /// Default visibility of the uninstaller details log.
    #[serde(default, alias = "show_uninst_details")]
    pub show_uninst_details: ShowDetailsSpec,
    /// Allow installing into a drive root directory (`C:\`).
    #[serde(default, alias = "allow_root_dir")]
    pub allow_root_dir: bool,
    /// Optional file I/O buffer size in MiB during compilation.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "file_buf_size_mb")]
    pub file_buf_size_mb: Option<u32>,

    /// Compression settings (`Zstd` default, `Lzma`, `None`).
    #[serde(default)]
    pub compression: CompressionSpec,
    /// PE manifest, version info, icons, branding, integrity, and hardening settings.
    #[serde(default)]
    pub pe: PeSpec,
    /// Classic & MUI2 UI configuration and wizard pages.
    #[serde(default)]
    pub ui: UiSpec,

    /// Registered installer languages (defaults to English `1033` when empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<SpecLanguage>,
    /// User-defined localized strings: `langStrings[name][langId] = text`.
    #[serde(
        default,
        skip_serializing_if = "IndexMap::is_empty",
        alias = "lang_strings",
        serialize_with = "serde_lang_string_map::serialize",
        deserialize_with = "serde_lang_string_map::deserialize"
    )]
    pub lang_strings: IndexMap<String, IndexMap<u16, String>>,
    /// User-defined localized license texts: `licenseLangStrings[name][langId] = text_or_rtf`.
    #[serde(
        default,
        skip_serializing_if = "IndexMap::is_empty",
        alias = "license_lang_strings",
        serialize_with = "serde_lang_string_map::serialize",
        deserialize_with = "serde_lang_string_map::deserialize"
    )]
    pub license_lang_strings: IndexMap<String, IndexMap<u16, String>>,

    /// Install types (e.g. `["Full", "Minimal"]`, max 32).
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "install_types")]
    pub install_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "custom_install_type_text")]
    pub custom_install_type_text: Option<String>,
    #[serde(default, alias = "no_custom_install_type")]
    pub no_custom_install_type: bool,
    #[serde(default, alias = "components_only_on_custom")]
    pub components_only_on_custom: bool,

    /// Installable component sections (and nested section groups).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sections: Vec<SpecSection>,

    /// Top-level files (placed into a default main section).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileEntrySpec>,
    /// Top-level file globs (placed into a default main section).
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "files_glob")]
    pub files_glob: Vec<FileGlobSpec>,
    /// Top-level directories to create.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirs: Vec<String>,
    /// Top-level registry entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry: Vec<RegEntrySpec>,
    /// Top-level INI entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ini: Vec<IniEntrySpec>,
    /// Top-level shortcuts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortcuts: Vec<ShortcutSpec>,
    /// Top-level environment variable / PATH entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "env_vars")]
    pub env_vars: Vec<EnvVarSpec>,
    /// Top-level declarative install statements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<Stmt>,

    /// Windows Add/Remove Programs (ARP) metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arp: Option<ArpSpec>,
    /// First-class declarative upgrade, reinstall, and process-shutdown configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<UpgradeSpec>,
    /// Embedded uninstaller & automatic cleanup synthesis (`autoUninstall`).
    ///
    /// Accepts either a boolean shorthand (`uninstall = true | false`) or a full `[uninstall]` table.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_uninstall_opt"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<UninstallShorthandSchema>"))]
    pub uninstall: Option<UninstallSpec>,
    /// Convenience top-level `autoUninstall` toggle (synthesizes `UninstallSpec` + default ARP when `uninstall` is `None`).
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "auto_uninstall")]
    pub auto_uninstall: Option<bool>,

    /// Declared global variables with initial string values (`name -> defaultValue`).
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub variables: IndexMap<String, String>,
    /// User-defined installer VM functions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<SpecFunction>,
    /// User-defined uninstaller VM functions.
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "uninstall_functions")]
    pub uninstall_functions: Vec<SpecFunction>,
    /// Installer lifecycle callbacks.
    #[serde(default)]
    pub callbacks: SpecCallbacks,
    /// Uninstaller lifecycle callbacks.
    #[serde(default, alias = "uninstall_callbacks")]
    pub uninstall_callbacks: SpecCallbacks,
}

impl Default for InstallerSpec {
    fn default() -> Self {
        Self {
            schema_version: SPEC_SCHEMA_VERSION,
            id: None,
            name: String::new(),
            name_da: None,
            version: None,
            publisher: None,
            description: None,
            out_file: default_out_file(),
            arch: TargetArchSpec::default(),
            install_dir: None,
            install_dir_auto_append: None,
            install_dir_reg_key: None,
            source_date_epoch: None,
            base_dir: None,
            allowed_read_roots: Vec::new(),
            silent_install: SilentInstallSpec::Normal,
            silent_uninstall: SilentUninstallSpec::Normal,
            auto_close: false,
            show_inst_details: ShowDetailsSpec::Hide,
            show_uninst_details: ShowDetailsSpec::Hide,
            allow_root_dir: false,
            file_buf_size_mb: None,
            compression: CompressionSpec::default(),
            pe: PeSpec::default(),
            ui: UiSpec::default(),
            languages: Vec::new(),
            lang_strings: IndexMap::new(),
            license_lang_strings: IndexMap::new(),
            install_types: Vec::new(),
            custom_install_type_text: None,
            no_custom_install_type: false,
            components_only_on_custom: false,
            sections: Vec::new(),
            files: Vec::new(),
            files_glob: Vec::new(),
            dirs: Vec::new(),
            registry: Vec::new(),
            ini: Vec::new(),
            shortcuts: Vec::new(),
            env_vars: Vec::new(),
            steps: Vec::new(),
            arp: None,
            upgrade: None,
            uninstall: None,
            auto_uninstall: None,
            variables: IndexMap::new(),
            functions: Vec::new(),
            uninstall_functions: Vec::new(),
            callbacks: SpecCallbacks::default(),
            uninstall_callbacks: SpecCallbacks::default(),
        }
    }
}

impl InstallerSpec {
    /// Construct a minimal `InstallerSpec` with `name` and sensible modern defaults.
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        let default_install_dir = if name.is_empty() {
            None
        } else {
            Some(format!("$PROGRAMFILES64\\{name}"))
        };
        Self {
            name,
            install_dir: default_install_dir,
            ..Self::default()
        }
    }

    /// Restrict all compile-time host file reads during lowering to canonical paths inside `roots`.
    pub fn with_allowed_read_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.allowed_read_roots = roots;
        self
    }

    /// Resolve effective uninstaller configuration (honoring top-level `auto_uninstall` shorthand).
    pub fn effective_uninstall(&self) -> Option<UninstallSpec> {
        if let Some(ref u) = self.uninstall {
            if u.enabled {
                let mut u = u.clone();
                if let Some(auto) = self.auto_uninstall {
                    u.auto_uninstall = auto;
                }
                Some(u)
            } else {
                None
            }
        } else if self.auto_uninstall == Some(true) {
            Some(UninstallSpec::default())
        } else {
            None
        }
    }

    /// Resolve effective ARP configuration (auto-synthesized when `arp` is enabled or `auto_uninstall` is active).
    pub fn effective_arp(&self) -> Option<ArpSpec> {
        if let Some(ref arp) = self.arp {
            if arp.enabled {
                Some(arp.clone())
            } else {
                None
            }
        } else if self.effective_uninstall().is_some_and(|u| u.auto_uninstall) {
            Some(ArpSpec::default())
        } else {
            None
        }
    }
}

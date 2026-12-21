//! Built-in localization string identifiers (`BuiltinStringId`, aliased as `NlfStringId`)
//! in exact `.nlf` line index order (`0..95`).
//!
//! Preserves `.nlf` v2..=v6 file compatibility and internal `^Name` identifiers while
//! using clean RSIS defaults (`"RSIS Installer %s"`).

use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::lang::{NLF_STRINGS_NO_SPECIAL, NLF_STRING_COUNT};
use rsis_core::vm::UiStringId;

/// Installer vs. uninstaller language table mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TableMode {
    /// Installer language tables.
    Install,
    /// Uninstaller language tables.
    Uninstall,
}

/// Metadata entry for a built-in localization string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinStringMeta {
    pub id: BuiltinStringId,
    /// Internal LangString name (e.g., `"^Branding"`, `"^NextBtn"`).
    pub lang_string_name: &'static str,
    /// Default English text, or `None` for virtual strings (`^NameDA`, `^LicenseData`).
    pub default_english: Option<&'static str>,
}

/// Compatibility alias for [`BuiltinStringMeta`].
pub type NlfStringMeta = BuiltinStringMeta;

macro_rules! define_builtin_strings {
    (
        $(
            $(#[$meta:meta])*
            $variant:ident = $idx:expr => ($name:literal, $default:expr)
        ),* $(,)?
    ) => {
        /// Every built-in string identifier in exact `.nlf` index order (`0..95`).
        ///
        /// Serializes as the PascalCase variant name (e.g., `"BtnNext"`) for clean NLF-agnostic
        /// JSON, and also accepts internal `^Name` identifiers (e.g., `"^NextBtn"`) as serde
        /// aliases on deserialization.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[repr(usize)]
        pub enum BuiltinStringId {
            $(
                $(#[$meta])*
                #[serde(alias = $name)]
                $variant = $idx,
            )*
        }

        /// Complete metadata table for all 95 built-in string IDs.
        pub const BUILTIN_STRING_TABLE: [BuiltinStringMeta; NLF_STRING_COUNT] = [
            $(
                BuiltinStringMeta {
                    id: BuiltinStringId::$variant,
                    lang_string_name: $name,
                    default_english: $default,
                },
            )*
        ];
    };
}

define_builtin_strings! {
    Branding = 0 => ("^Branding", Some("RSIS Installer %s")),
    Caption = 1 => ("^SetupCaption", Some("$(^Name) Setup")),
    UninstallCaption = 2 => ("^UninstallCaption", Some("$(^Name) Uninstall")),
    SubCaptionLicense = 3 => ("^LicenseSubCaption", Some(": License Agreement")),
    SubCaptionOptions = 4 => ("^ComponentsSubCaption", Some(": Installation Options")),
    SubCaptionDir = 5 => ("^DirSubCaption", Some(": Installation Folder")),
    SubCaptionInstFiles = 6 => ("^InstallingSubCaption", Some(": Installing")),
    SubCaptionCompleted = 7 => ("^CompletedSubCaption", Some(": Completed")),
    UnSubCaptionOptions = 8 => ("^UnComponentsSubCaption", Some(": Uninstallation Options")),
    UnSubCaptionDir = 9 => ("^UnDirSubCaption", Some(": Uninstallation Folder")),
    UnSubCaptionConfirm = 10 => ("^ConfirmSubCaption", Some(": Confirmation")),
    UnSubCaptionInstFiles = 11 => ("^UninstallingSubCaption", Some(": Uninstalling")),
    UnSubCaptionCompleted = 12 => ("^UnCompletedSubCaption", Some(": Completed")),
    BtnBack = 13 => ("^BackBtn", Some("< &Back")),
    BtnNext = 14 => ("^NextBtn", Some("&Next >")),
    BtnLicense = 15 => ("^AgreeBtn", Some("I &Agree")),
    BtnLicenseAgree = 16 => ("^AcceptBtn", Some("I &accept the terms of the License Agreement")),
    BtnLicenseDisagree = 17 => ("^DontAcceptBtn", Some("I &do not accept the terms of the License Agreement")),
    BtnInstall = 18 => ("^InstallBtn", Some("&Install")),
    BtnUninstall = 19 => ("^UninstallBtn", Some("&Uninstall")),
    BtnCancel = 20 => ("^CancelBtn", Some("Cancel")),
    BtnClose = 21 => ("^CloseBtn", Some("&Close")),
    BtnBrowse = 22 => ("^BrowseBtn", Some("B&rowse...")),
    BtnDetails = 23 => ("^ShowDetailsBtn", Some("Show &details")),
    ClickNext = 24 => ("^ClickNext", Some("Click Next to continue.")),
    ClickInstall = 25 => ("^ClickInstall", Some("Click Install to start the installation.")),
    ClickUninstall = 26 => ("^ClickUninstall", Some("Click Uninstall to start the uninstallation.")),
    Name = 27 => ("^Name", Some("Name")),
    /// Virtual string: name with doubled ampersands (`^NameDA`). Not stored in `.nlf` files.
    NameDA = 28 => ("^NameDA", Option::None),
    Completed = 29 => ("^Completed", Some("Completed")),
    LicenseText = 30 => ("^LicenseText", Some("Please review the license agreement before installing $(^NameDA). If you accept all terms of the agreement, click I Agree.")),
    LicenseTextFsCb = 31 => ("^LicenseTextCB", Some("Please review the license agreement before installing $(^NameDA). If you accept all terms of the agreement, click the check box below. $_CLICK")),
    LicenseTextFsRb = 32 => ("^LicenseTextRB", Some("Please review the license agreement before installing $(^NameDA). If you accept all terms of the agreement, select the first option below. $_CLICK")),
    UnLicenseText = 33 => ("^UnLicenseText", Some("Please review the license agreement before uninstalling $(^NameDA). If you accept all terms of the agreement, click I Agree.")),
    UnLicenseTextFsCb = 34 => ("^UnLicenseTextCB", Some("Please review the license agreement before uninstalling $(^NameDA). If you accept all terms of the agreement, click the check box below. $_CLICK")),
    UnLicenseTextFsRb = 35 => ("^UnLicenseTextRB", Some("Please review the license agreement before uninstalling $(^NameDA). If you accept all terms of the agreement, select the first option below. $_CLICK")),
    /// Virtual string: raw license text/RTF (`^LicenseData`, unprocessed). Not stored in `.nlf` files.
    LicenseData = 36 => ("^LicenseData", Option::None),
    CompCustom = 37 => ("^Custom", Some("Custom")),
    CompText = 38 => ("^ComponentsText", Some("Check the components you want to install and uncheck the components you don't want to install. $_CLICK")),
    CompSubText1 = 39 => ("^ComponentsSubText1", Some("Select the type of install:")),
    CompSubText1NoInstTypes = 40 => ("^ComponentsSubText2_NoInstTypes", Some("Select components to install:")),
    CompSubText2 = 41 => ("^ComponentsSubText2", Some("Or, select the optional components you wish to install:")),
    UnCompText = 42 => ("^UnComponentsText", Some("Check the components you want to uninstall and uncheck the components you don't want to uninstall. $_CLICK")),
    UnCompSubText1 = 43 => ("^UnComponentsSubText1", Some("Select the type of uninstall:")),
    UnCompSubText1NoInstTypes = 44 => ("^UnComponentsSubText2_NoInstTypes", Some("Select components to uninstall:")),
    UnCompSubText2 = 45 => ("^UnComponentsSubText2", Some("Or, select the optional components you wish to uninstall:")),
    DirText = 46 => ("^DirText", Some("Setup will install $(^NameDA) in the following folder. To install in a different folder, click Browse and select another folder. $_CLICK")),
    DirSubText = 47 => ("^DirSubText", Some("Destination Folder")),
    DirBrowseText = 48 => ("^DirBrowseText", Some("Select the folder to install $(^NameDA) in:")),
    UnDirText = 49 => ("^UnDirText", Some("Setup will uninstall $(^NameDA) from the following folder. To uninstall from a different folder, click Browse and select another folder. $_CLICK")),
    UnDirSubText = 50 => ("^UnDirSubText", Some("")),
    UnDirBrowseText = 51 => ("^UnDirBrowseText", Some("Select the folder to uninstall $(^NameDA) from:")),
    SpaceAvail = 52 => ("^SpaceAvailable", Some("Space available: ")),
    SpaceReq = 53 => ("^SpaceRequired", Some("Space required: ")),
    UninstText = 54 => ("^UninstallingText", Some("This wizard will uninstall $(^NameDA) from your computer. $_CLICK")),
    UninstSubText = 55 => ("^UninstallingSubText", Some("Uninstalling from:")),
    FileError = 56 => ("^FileError", Some("Error opening file for writing: \r\n\r\n$0\r\n\r\nClick Abort to stop the installation,\r\nRetry to try again, or\r\nIgnore to skip this file.")),
    FileErrorNoIgnore = 57 => ("^FileError_NoIgnore", Some("Error opening file for writing: \r\n\r\n$0\r\n\r\nClick Retry to try again, or\r\nCancel to stop the installation.")),
    CantWrite = 58 => ("^CantWrite", Some("Can't write: ")),
    CopyFailed = 59 => ("^CopyFailed", Some("Copy failed")),
    CopyTo = 60 => ("^CopyTo", Some("Copy to ")),
    Registering = 61 => ("^Registering", Some("Registering: ")),
    Unregistering = 62 => ("^Unregistering", Some("Unregistering: ")),
    SymbolNotFound = 63 => ("^SymbolNotFound", Some("Could not find symbol: ")),
    CouldNotLoad = 64 => ("^CouldNotLoad", Some("Could not load: ")),
    CreateDir = 65 => ("^CreateFolder", Some("Create folder: ")),
    CreateShortcut = 66 => ("^CreateShortcut", Some("Create shortcut: ")),
    CreatedUninst = 67 => ("^CreatedUninstaller", Some("Created uninstaller: ")),
    DelFile = 68 => ("^Delete", Some("Delete file: ")),
    DelOnReboot = 69 => ("^DeleteOnReboot", Some("Delete on reboot: ")),
    ErrCreatingShortcut = 70 => ("^ErrorCreatingShortcut", Some("Error creating shortcut: ")),
    ErrCreating = 71 => ("^ErrorCreating", Some("Error creating: ")),
    ErrDecompressing = 72 => ("^ErrorDecompressing", Some("Error decompressing data! Corrupted installer?")),
    ErrRegDll = 73 => ("^ErrorRegistering", Some("Error registering DLL")),
    ExecShell = 74 => ("^ExecShell", Some("ExecShell: ")),
    Exec = 75 => ("^Exec", Some("Execute: ")),
    Extract = 76 => ("^Extract", Some("Extract: ")),
    ErrWriting = 77 => ("^ErrorWriting", Some("Extract: error writing to file ")),
    InstCorrupted = 78 => ("^InvalidOpcode", Some("Installer corrupted: invalid bytecode")),
    NoOle = 79 => ("^NoOLE", Some("No OLE for: ")),
    OutputDir = 80 => ("^OutputFolder", Some("Output folder: ")),
    RemoveDir = 81 => ("^RemoveFolder", Some("Remove folder: ")),
    RenameOnReboot = 82 => ("^RenameOnReboot", Some("Rename on reboot: ")),
    Rename = 83 => ("^Rename", Some("Rename: ")),
    Skipped = 84 => ("^Skipped", Some("Skipped: ")),
    CopyDetails = 85 => ("^CopyDetails", Some("Copy Details To Clipboard")),
    LogInstallProcess = 86 => ("^LogInstall", Some("Log install process")),
    Byte = 87 => ("^Byte", Some("B")),
    Kilo = 88 => ("^Kilo", Some(" K")),
    Mega = 89 => ("^Mega", Some(" M")),
    Giga = 90 => ("^Giga", Some(" G")),
    // Special metadata entries (index >= NLF_STRINGS_NO_SPECIAL = 91)
    Font = 91 => ("^Font", Some("MS Shell Dlg")),
    FontSize = 92 => ("^FontSize", Some("8")),
    Rtl = 93 => ("^RTL", Some("0")),
    Language = 94 => ("^Language", Some("English")),
}

/// Compatibility alias for [`BuiltinStringId`].
pub type NlfStringId = BuiltinStringId;

/// Compatibility alias for [`BUILTIN_STRING_TABLE`].
pub const NLF_STRING_TABLE: [BuiltinStringMeta; NLF_STRING_COUNT] = BUILTIN_STRING_TABLE;

impl BuiltinStringId {
    /// Total number of `BuiltinStringId` variants (`NLF_STRINGS = 95`).
    pub const COUNT: usize = NLF_STRING_COUNT;

    /// Number of non-special `BuiltinStringId` variants (`NLF_STRINGS_NO_SPECIAL = 91`).
    pub const NO_SPECIAL_COUNT: usize = NLF_STRINGS_NO_SPECIAL;

    /// Number of string lines stored in an `.nlf` v6 file (`91 - 2 virtual = 89`).
    pub const FILE_ENTRY_COUNT: usize = NLF_STRINGS_NO_SPECIAL - 2;

    /// Zero-based index in `.nlf` order (`0..95`).
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Convert a zero-based `.nlf` index back into `BuiltinStringId`.
    #[inline]
    pub const fn from_index(index: usize) -> Option<Self> {
        if index < BUILTIN_STRING_TABLE.len() {
            Some(BUILTIN_STRING_TABLE[index].id)
        } else {
            None
        }
    }

    /// Map this built-in ID to its corresponding runtime [`UiStringId`] (`0..93`),
    /// returning `None` for the 2 virtual entries (`NameDA`, `LicenseData`).
    #[inline]
    pub const fn to_ui_string_id(self) -> Option<UiStringId> {
        let idx = self as usize;
        if idx < 28 {
            UiStringId::from_u8(idx as u8)
        } else if idx == 28 || idx == 36 {
            None
        } else if idx < 36 {
            UiStringId::from_u8((idx - 1) as u8)
        } else {
            UiStringId::from_u8((idx - 2) as u8)
        }
    }

    /// Convert a runtime [`UiStringId`] (`0..93`) back into its [`BuiltinStringId`].
    #[inline]
    pub const fn from_ui_string_id(ui_id: UiStringId) -> Self {
        let idx = ui_id as usize;
        let nlf_idx = if idx < 28 {
            idx
        } else if idx < 35 {
            idx + 1
        } else {
            idx + 2
        };
        BUILTIN_STRING_TABLE[nlf_idx].id
    }

    /// Returns the full metadata record for this ID.
    #[inline]
    pub const fn meta(self) -> &'static BuiltinStringMeta {
        &BUILTIN_STRING_TABLE[self as usize]
    }

    /// Returns the internal LangString name (e.g., `"^Branding"`, `"^NextBtn"`).
    #[inline]
    pub const fn lang_string_name(self) -> &'static str {
        self.meta().lang_string_name
    }

    /// Returns the default English string, or `None` for virtual entries (`^NameDA`, `^LicenseData`).
    #[inline]
    pub const fn default_english(self) -> Option<&'static str> {
        self.meta().default_english
    }

    /// Returns `true` for virtual built-ins (`^NameDA`, `^LicenseData`) that do not appear as lines in `.nlf` files.
    #[inline]
    pub const fn is_virtual(self) -> bool {
        self.default_english().is_none()
    }

    /// Returns `true` for the 4 special trailing entries (`Font`, `FontSize`, `Rtl`, `Language`).
    #[inline]
    pub const fn is_special(self) -> bool {
        self.index() >= Self::NO_SPECIAL_COUNT
    }

    /// Returns `true` if this string appears as a line in an `.nlf` v6 file body (89 entries total).
    #[inline]
    pub const fn is_file_entry(self) -> bool {
        !self.is_special() && !self.is_virtual()
    }

    /// Returns `true` if variable/LangString preprocessing runs on this built-in string.
    #[inline]
    pub const fn is_processed(self) -> bool {
        !matches!(self, BuiltinStringId::LicenseData)
    }

    /// O(1) case-insensitive lookup of a `BuiltinStringId` by its internal LangString name
    /// (e.g. `"^NextBtn"`).
    pub fn from_lang_string_name(name: &str) -> Option<Self> {
        static BY_LOWER_NAME: OnceLock<HashMap<String, BuiltinStringId>> = OnceLock::new();
        if !name.starts_with('^') || name.len() > 48 {
            return None;
        }
        let map = BY_LOWER_NAME.get_or_init(|| {
            BUILTIN_STRING_TABLE
                .iter()
                .map(|m| (m.lang_string_name.to_ascii_lowercase(), m.id))
                .collect()
        });
        let mut buf = [0u8; 48];
        for (dst, &src) in buf.iter_mut().zip(name.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        let key = std::str::from_utf8(&buf[..name.len()]).ok()?;
        map.get(key).copied()
    }

    /// Iterator over all 95 `BuiltinStringId` variants in exact `.nlf` index order.
    pub fn all() -> impl ExactSizeIterator<Item = BuiltinStringId> {
        BUILTIN_STRING_TABLE.iter().map(|m| m.id)
    }

    /// Iterator over the 89 non-virtual, non-special entries stored in `.nlf` v6 files in exact line order.
    pub fn file_entries() -> impl Iterator<Item = BuiltinStringId> {
        BUILTIN_STRING_TABLE
            .iter()
            .filter(|m| m.id.is_file_entry())
            .map(|m| m.id)
    }
}

impl fmt::Display for BuiltinStringId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.lang_string_name())
    }
}

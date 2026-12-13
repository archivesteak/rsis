//! Built-in NSIS string identifiers (`BuiltinStringId`, aliased as `NlfStringId`) in exact
//! `NLFStrings[]` index order.
//!
//! Order, internal `^Name` identifiers, English defaults, and static slot flags match
//! `ref/nsis/Source/lang.h`, `ref/nsis/Source/lang.cpp`, and `ref/nsis/Source/exehead/lang.h`
//! from NSIS v3.12.

use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::lang::{NLF_STRINGS_NO_SPECIAL, NLF_STRING_COUNT, STATIC_LANG_STRING_COUNT};

/// Installer vs. uninstaller language table mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TableMode {
    /// Installer language tables (`build_langtables`).
    Install,
    /// Uninstaller language tables (`ubuild_langtables`).
    Uninstall,
}

/// Static slot pre-allocation scope matching `STATICID` in NSIS `lang.cpp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StaticSlotScope {
    /// Dynamically allocated only when referenced (`NONE_STATIC`).
    None,
    /// Pre-allocated in installer language table (`INSTALL_STATIC`).
    Install,
    /// Pre-allocated in uninstaller language table (`UNINSTALL_STATIC`).
    Uninstall,
    /// Pre-allocated in both installer and uninstaller language tables (`BOTH_STATIC`).
    Both,
}

impl StaticSlotScope {
    /// Returns `true` if this string is statically pre-allocated in the given table mode.
    #[inline]
    pub const fn is_static_in(self, mode: TableMode) -> bool {
        matches!(
            (self, mode),
            (StaticSlotScope::Both, _)
                | (StaticSlotScope::Install, TableMode::Install)
                | (StaticSlotScope::Uninstall, TableMode::Uninstall)
        )
    }
}

/// Metadata entry corresponding to `struct NLFString` in NSIS `lang.cpp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinStringMeta {
    pub id: BuiltinStringId,
    /// NSIS internal LangString name (e.g., `"^Branding"`, `"^NextBtn"`).
    pub lang_string_name: &'static str,
    /// Default English text from `NLFStrings[]`, or `None` for virtual strings (`^NameDA`, `^LicenseData`).
    pub default_english: Option<&'static str>,
    /// Whether this string is statically allocated in exehead's language table.
    pub static_scope: StaticSlotScope,
}

/// Compatibility alias for [`BuiltinStringMeta`].
pub type NlfStringMeta = BuiltinStringMeta;

macro_rules! define_builtin_strings {
    (
        $(
            $(#[$meta:meta])*
            $variant:ident = $idx:expr => ($name:literal, $default:expr, $scope:ident)
        ),* $(,)?
    ) => {
        /// Every built-in NSIS string identifier in exact `NLFStrings[]` index order (`0..95`).
        ///
        /// Serializes as the PascalCase variant name (e.g., `"BtnNext"`) for clean NLF-agnostic
        /// JSON, and also accepts NSIS internal names (e.g., `"^NextBtn"`) as serde aliases on
        /// deserialization.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[repr(usize)]
        pub enum BuiltinStringId {
            $(
                $(#[$meta])*
                #[serde(alias = $name)]
                $variant = $idx,
            )*
        }

        /// Complete metadata table matching `NLFStrings[NLF_STRINGS]` in `ref/nsis/Source/lang.cpp`.
        pub const BUILTIN_STRING_TABLE: [BuiltinStringMeta; NLF_STRING_COUNT] = [
            $(
                BuiltinStringMeta {
                    id: BuiltinStringId::$variant,
                    lang_string_name: $name,
                    default_english: $default,
                    static_scope: StaticSlotScope::$scope,
                },
            )*
        ];
    };
}

define_builtin_strings! {
    Branding = 0 => ("^Branding", Some("Nullsoft Install System %s"), Both),
    Caption = 1 => ("^SetupCaption", Some("$(^Name) Setup"), Install),
    UninstallCaption = 2 => ("^UninstallCaption", Some("$(^Name) Uninstall"), Uninstall),
    SubCaptionLicense = 3 => ("^LicenseSubCaption", Some(": License Agreement"), None),
    SubCaptionOptions = 4 => ("^ComponentsSubCaption", Some(": Installation Options"), None),
    SubCaptionDir = 5 => ("^DirSubCaption", Some(": Installation Folder"), None),
    SubCaptionInstFiles = 6 => ("^InstallingSubCaption", Some(": Installing"), None),
    SubCaptionCompleted = 7 => ("^CompletedSubCaption", Some(": Completed"), None),
    UnSubCaptionOptions = 8 => ("^UnComponentsSubCaption", Some(": Uninstallation Options"), None),
    UnSubCaptionDir = 9 => ("^UnDirSubCaption", Some(": Uninstallation Folder"), None),
    UnSubCaptionConfirm = 10 => ("^ConfirmSubCaption", Some(": Confirmation"), None),
    UnSubCaptionInstFiles = 11 => ("^UninstallingSubCaption", Some(": Uninstalling"), None),
    UnSubCaptionCompleted = 12 => ("^UnCompletedSubCaption", Some(": Completed"), None),
    BtnBack = 13 => ("^BackBtn", Some("< &Back"), None),
    BtnNext = 14 => ("^NextBtn", Some("&Next >"), None),
    BtnLicense = 15 => ("^AgreeBtn", Some("I &Agree"), None),
    BtnLicenseAgree = 16 => ("^AcceptBtn", Some("I &accept the terms of the License Agreement"), None),
    BtnLicenseDisagree = 17 => ("^DontAcceptBtn", Some("I &do not accept the terms of the License Agreement"), None),
    BtnInstall = 18 => ("^InstallBtn", Some("&Install"), None),
    BtnUninstall = 19 => ("^UninstallBtn", Some("&Uninstall"), None),
    BtnCancel = 20 => ("^CancelBtn", Some("Cancel"), None),
    BtnClose = 21 => ("^CloseBtn", Some("&Close"), None),
    BtnBrowse = 22 => ("^BrowseBtn", Some("B&rowse..."), None),
    BtnDetails = 23 => ("^ShowDetailsBtn", Some("Show &details"), None),
    ClickNext = 24 => ("^ClickNext", Some("Click Next to continue."), None),
    ClickInstall = 25 => ("^ClickInstall", Some("Click Install to start the installation."), None),
    ClickUninstall = 26 => ("^ClickUninstall", Some("Click Uninstall to start the uninstallation."), None),
    Name = 27 => ("^Name", Some("Name"), Both),
    /// Virtual string: name with doubled ampersands (`^NameDA`). Not stored in `.nlf` files.
    NameDA = 28 => ("^NameDA", Option::None, None),
    Completed = 29 => ("^Completed", Some("Completed"), None),
    LicenseText = 30 => ("^LicenseText", Some("Please review the license agreement before installing $(^NameDA). If you accept all terms of the agreement, click I Agree."), None),
    LicenseTextFsCb = 31 => ("^LicenseTextCB", Some("Please review the license agreement before installing $(^NameDA). If you accept all terms of the agreement, click the check box below. $_CLICK"), None),
    LicenseTextFsRb = 32 => ("^LicenseTextRB", Some("Please review the license agreement before installing $(^NameDA). If you accept all terms of the agreement, select the first option below. $_CLICK"), None),
    UnLicenseText = 33 => ("^UnLicenseText", Some("Please review the license agreement before uninstalling $(^NameDA). If you accept all terms of the agreement, click I Agree."), None),
    UnLicenseTextFsCb = 34 => ("^UnLicenseTextCB", Some("Please review the license agreement before uninstalling $(^NameDA). If you accept all terms of the agreement, click the check box below. $_CLICK"), None),
    UnLicenseTextFsRb = 35 => ("^UnLicenseTextRB", Some("Please review the license agreement before uninstalling $(^NameDA). If you accept all terms of the agreement, select the first option below. $_CLICK"), None),
    /// Virtual string: raw license text/RTF (`^LicenseData`, unprocessed). Not stored in `.nlf` files.
    LicenseData = 36 => ("^LicenseData", Option::None, None),
    CompCustom = 37 => ("^Custom", Some("Custom"), None),
    CompText = 38 => ("^ComponentsText", Some("Check the components you want to install and uncheck the components you don't want to install. $_CLICK"), None),
    CompSubText1 = 39 => ("^ComponentsSubText1", Some("Select the type of install:"), None),
    CompSubText1NoInstTypes = 40 => ("^ComponentsSubText2_NoInstTypes", Some("Select components to install:"), None),
    CompSubText2 = 41 => ("^ComponentsSubText2", Some("Or, select the optional components you wish to install:"), None),
    UnCompText = 42 => ("^UnComponentsText", Some("Check the components you want to uninstall and uncheck the components you don't want to uninstall. $_CLICK"), None),
    UnCompSubText1 = 43 => ("^UnComponentsSubText1", Some("Select the type of uninstall:"), None),
    UnCompSubText1NoInstTypes = 44 => ("^UnComponentsSubText2_NoInstTypes", Some("Select components to uninstall:"), None),
    UnCompSubText2 = 45 => ("^UnComponentsSubText2", Some("Or, select the optional components you wish to uninstall:"), None),
    DirText = 46 => ("^DirText", Some("Setup will install $(^NameDA) in the following folder. To install in a different folder, click Browse and select another folder. $_CLICK"), None),
    DirSubText = 47 => ("^DirSubText", Some("Destination Folder"), None),
    DirBrowseText = 48 => ("^DirBrowseText", Some("Select the folder to install $(^NameDA) in:"), None),
    UnDirText = 49 => ("^UnDirText", Some("Setup will uninstall $(^NameDA) from the following folder. To uninstall from a different folder, click Browse and select another folder. $_CLICK"), None),
    UnDirSubText = 50 => ("^UnDirSubText", Some(""), None),
    UnDirBrowseText = 51 => ("^UnDirBrowseText", Some("Select the folder to uninstall $(^NameDA) from:"), None),
    SpaceAvail = 52 => ("^SpaceAvailable", Some("Space available: "), Both),
    SpaceReq = 53 => ("^SpaceRequired", Some("Space required: "), Both),
    UninstText = 54 => ("^UninstallingText", Some("This wizard will uninstall $(^NameDA) from your computer. $_CLICK"), None),
    UninstSubText = 55 => ("^UninstallingSubText", Some("Uninstalling from:"), None),
    FileError = 56 => ("^FileError", Some("Error opening file for writing: \r\n\r\n$0\r\n\r\nClick Abort to stop the installation,\r\nRetry to try again, or\r\nIgnore to skip this file."), None),
    FileErrorNoIgnore = 57 => ("^FileError_NoIgnore", Some("Error opening file for writing: \r\n\r\n$0\r\n\r\nClick Retry to try again, or\r\nCancel to stop the installation."), None),
    CantWrite = 58 => ("^CantWrite", Some("Can't write: "), Both),
    CopyFailed = 59 => ("^CopyFailed", Some("Copy failed"), Both),
    CopyTo = 60 => ("^CopyTo", Some("Copy to "), Both),
    Registering = 61 => ("^Registering", Some("Registering: "), None),
    Unregistering = 62 => ("^Unregistering", Some("Unregistering: "), None),
    SymbolNotFound = 63 => ("^SymbolNotFound", Some("Could not find symbol: "), Both),
    CouldNotLoad = 64 => ("^CouldNotLoad", Some("Could not load: "), Both),
    CreateDir = 65 => ("^CreateFolder", Some("Create folder: "), Both),
    CreateShortcut = 66 => ("^CreateShortcut", Some("Create shortcut: "), Both),
    CreatedUninst = 67 => ("^CreatedUninstaller", Some("Created uninstaller: "), Both),
    DelFile = 68 => ("^Delete", Some("Delete file: "), Both),
    DelOnReboot = 69 => ("^DeleteOnReboot", Some("Delete on reboot: "), Both),
    ErrCreatingShortcut = 70 => ("^ErrorCreatingShortcut", Some("Error creating shortcut: "), Both),
    ErrCreating = 71 => ("^ErrorCreating", Some("Error creating: "), Both),
    ErrDecompressing = 72 => ("^ErrorDecompressing", Some("Error decompressing data! Corrupted installer?"), Both),
    ErrRegDll = 73 => ("^ErrorRegistering", Some("Error registering DLL"), Both),
    ExecShell = 74 => ("^ExecShell", Some("ExecShell: "), Both),
    Exec = 75 => ("^Exec", Some("Execute: "), Both),
    Extract = 76 => ("^Extract", Some("Extract: "), Both),
    ErrWriting = 77 => ("^ErrorWriting", Some("Extract: error writing to file "), Both),
    InstCorrupted = 78 => ("^InvalidOpcode", Some("Installer corrupted: invalid opcode"), Both),
    NoOle = 79 => ("^NoOLE", Some("No OLE for: "), Both),
    OutputDir = 80 => ("^OutputFolder", Some("Output folder: "), Both),
    RemoveDir = 81 => ("^RemoveFolder", Some("Remove folder: "), Both),
    RenameOnReboot = 82 => ("^RenameOnReboot", Some("Rename on reboot: "), Both),
    Rename = 83 => ("^Rename", Some("Rename: "), Both),
    Skipped = 84 => ("^Skipped", Some("Skipped: "), Both),
    CopyDetails = 85 => ("^CopyDetails", Some("Copy Details To Clipboard"), Both),
    LogInstallProcess = 86 => ("^LogInstall", Some("Log install process"), Both),
    Byte = 87 => ("^Byte", Some("B"), Both),
    Kilo = 88 => ("^Kilo", Some(" K"), Both),
    Mega = 89 => ("^Mega", Some(" M"), Both),
    Giga = 90 => ("^Giga", Some(" G"), Both),
    // Special entries (index >= NLF_STRINGS_NO_SPECIAL = 91)
    Font = 91 => ("^Font", Some("MS Shell Dlg"), None),
    FontSize = 92 => ("^FontSize", Some("8"), None),
    Rtl = 93 => ("^RTL", Some("0"), None),
    Language = 94 => ("^Language", Some("English"), None),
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

    /// Number of statically allocated language-table slots per mode (`36`).
    pub const STATIC_SLOT_COUNT: usize = STATIC_LANG_STRING_COUNT;

    /// Zero-based index in NSIS `NLFStrings[]`.
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Convert a zero-based `NLFStrings[]` index back into `BuiltinStringId`.
    #[inline]
    pub const fn from_index(index: usize) -> Option<Self> {
        if index < BUILTIN_STRING_TABLE.len() {
            Some(BUILTIN_STRING_TABLE[index].id)
        } else {
            None
        }
    }

    /// Returns the full metadata record for this ID.
    #[inline]
    pub const fn meta(self) -> &'static BuiltinStringMeta {
        &BUILTIN_STRING_TABLE[self as usize]
    }

    /// Returns the NSIS internal LangString name (e.g., `"^Branding"`, `"^NextBtn"`).
    #[inline]
    pub const fn lang_string_name(self) -> &'static str {
        self.meta().lang_string_name
    }

    /// Returns the default English string from NSIS `NLFStrings[]`, or `None` for virtual entries.
    #[inline]
    pub const fn default_english(self) -> Option<&'static str> {
        self.meta().default_english
    }

    /// Returns the static slot allocation scope matching NSIS `eStaticID`.
    #[inline]
    pub const fn static_scope(self) -> StaticSlotScope {
        self.meta().static_scope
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
    /// Matches NSIS `lang.cpp`: `^LicenseData` is virtual and not processed.
    #[inline]
    pub const fn is_processed(self) -> bool {
        !matches!(self, BuiltinStringId::LicenseData)
    }

    /// O(1) case-insensitive lookup of a `BuiltinStringId` by its NSIS internal LangString name
    /// (e.g. `"^NextBtn"`).
    pub fn from_lang_string_name(name: &str) -> Option<Self> {
        static BY_LOWER_NAME: OnceLock<HashMap<String, BuiltinStringId>> = OnceLock::new();
        // All built-in internal names start with '^' and are <= 33 ASCII bytes.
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

    /// Iterator over all 95 `BuiltinStringId` variants in exact `NLFStrings[]` index order.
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

    /// Iterator over the 36 static `BuiltinStringId`s pre-allocated in `mode` in exact slot order (`0..36`).
    pub fn static_ids(mode: TableMode) -> impl Iterator<Item = BuiltinStringId> {
        BUILTIN_STRING_TABLE
            .iter()
            .filter(move |m| m.static_scope.is_static_in(mode))
            .map(|m| m.id)
    }

    /// Returns the static slot index (`0..36`) of this ID in `mode`, if it is statically allocated.
    pub fn static_slot(self, mode: TableMode) -> Option<usize> {
        Self::static_ids(mode).position(|id| id == self)
    }

    /// Returns the negative NSIS exehead reference (`-1..-36`) of this ID in `mode`, if static.
    pub fn static_nsis_ref(self, mode: TableMode) -> Option<i32> {
        self.static_slot(mode).map(|slot| -(slot as i32) - 1)
    }
}

impl fmt::Display for BuiltinStringId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.lang_string_name())
    }
}

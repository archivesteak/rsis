//! Built-in NSIS NLF string identifiers (`NlfStringId`) in exact `NLFStrings[]` index order.
//!
//! Order, internal `^Name` identifiers, English defaults, and static slot flags match
//! `ref/nsis/Source/lang.h`, `ref/nsis/Source/lang.cpp`, and `ref/nsis/Source/exehead/lang.h`
//! from NSIS v3.12.

use std::fmt;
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
pub struct NlfStringMeta {
    pub id: NlfStringId,
    /// NSIS internal LangString name (e.g., `"^Branding"`, `"^NextBtn"`).
    pub lang_string_name: &'static str,
    /// Default English text from `NLFStrings[]`, or `None` for virtual strings (`^NameDA`, `^LicenseData`).
    pub default_english: Option<&'static str>,
    /// Whether this string is statically allocated in exehead's language table.
    pub static_scope: StaticSlotScope,
}

/// Every built-in NSIS NLF string identifier in exact `enum` / `NLFStrings[]` index order (`0..95`).
///
/// Serializes as the PascalCase variant name (e.g., `"BtnNext"`) for clean NLF-agnostic JSON,
/// and also accepts NSIS internal names (e.g., `"^NextBtn"`) as serde aliases on deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(usize)]
pub enum NlfStringId {
    #[serde(alias = "^Branding")]
    Branding = 0,
    #[serde(alias = "^SetupCaption")]
    Caption = 1,
    #[serde(alias = "^UninstallCaption")]
    UninstallCaption = 2,
    #[serde(alias = "^LicenseSubCaption")]
    SubCaptionLicense = 3,
    #[serde(alias = "^ComponentsSubCaption")]
    SubCaptionOptions = 4,
    #[serde(alias = "^DirSubCaption")]
    SubCaptionDir = 5,
    #[serde(alias = "^InstallingSubCaption")]
    SubCaptionInstFiles = 6,
    #[serde(alias = "^CompletedSubCaption")]
    SubCaptionCompleted = 7,
    #[serde(alias = "^UnComponentsSubCaption")]
    UnSubCaptionOptions = 8,
    #[serde(alias = "^UnDirSubCaption")]
    UnSubCaptionDir = 9,
    #[serde(alias = "^ConfirmSubCaption")]
    UnSubCaptionConfirm = 10,
    #[serde(alias = "^UninstallingSubCaption")]
    UnSubCaptionInstFiles = 11,
    #[serde(alias = "^UnCompletedSubCaption")]
    UnSubCaptionCompleted = 12,
    #[serde(alias = "^BackBtn")]
    BtnBack = 13,
    #[serde(alias = "^NextBtn")]
    BtnNext = 14,
    #[serde(alias = "^AgreeBtn")]
    BtnLicense = 15,
    #[serde(alias = "^AcceptBtn")]
    BtnLicenseAgree = 16,
    #[serde(alias = "^DontAcceptBtn")]
    BtnLicenseDisagree = 17,
    #[serde(alias = "^InstallBtn")]
    BtnInstall = 18,
    #[serde(alias = "^UninstallBtn")]
    BtnUninstall = 19,
    #[serde(alias = "^CancelBtn")]
    BtnCancel = 20,
    #[serde(alias = "^CloseBtn")]
    BtnClose = 21,
    #[serde(alias = "^BrowseBtn")]
    BtnBrowse = 22,
    #[serde(alias = "^ShowDetailsBtn")]
    BtnDetails = 23,
    #[serde(alias = "^ClickNext")]
    ClickNext = 24,
    #[serde(alias = "^ClickInstall")]
    ClickInstall = 25,
    #[serde(alias = "^ClickUninstall")]
    ClickUninstall = 26,
    #[serde(alias = "^Name")]
    Name = 27,
    /// Virtual string: name with doubled ampersands (`^NameDA`). Not stored in `.nlf` files.
    #[serde(alias = "^NameDA")]
    NameDA = 28,
    #[serde(alias = "^Completed")]
    Completed = 29,
    #[serde(alias = "^LicenseText")]
    LicenseText = 30,
    #[serde(alias = "^LicenseTextCB")]
    LicenseTextFsCb = 31,
    #[serde(alias = "^LicenseTextRB")]
    LicenseTextFsRb = 32,
    #[serde(alias = "^UnLicenseText")]
    UnLicenseText = 33,
    #[serde(alias = "^UnLicenseTextCB")]
    UnLicenseTextFsCb = 34,
    #[serde(alias = "^UnLicenseTextRB")]
    UnLicenseTextFsRb = 35,
    /// Virtual string: raw license text/RTF (`^LicenseData`, unprocessed). Not stored in `.nlf` files.
    #[serde(alias = "^LicenseData")]
    LicenseData = 36,
    #[serde(alias = "^Custom")]
    CompCustom = 37,
    #[serde(alias = "^ComponentsText")]
    CompText = 38,
    #[serde(alias = "^ComponentsSubText1")]
    CompSubText1 = 39,
    #[serde(alias = "^ComponentsSubText2_NoInstTypes")]
    CompSubText1NoInstTypes = 40,
    #[serde(alias = "^ComponentsSubText2")]
    CompSubText2 = 41,
    #[serde(alias = "^UnComponentsText")]
    UnCompText = 42,
    #[serde(alias = "^UnComponentsSubText1")]
    UnCompSubText1 = 43,
    #[serde(alias = "^UnComponentsSubText2_NoInstTypes")]
    UnCompSubText1NoInstTypes = 44,
    #[serde(alias = "^UnComponentsSubText2")]
    UnCompSubText2 = 45,
    #[serde(alias = "^DirText")]
    DirText = 46,
    #[serde(alias = "^DirSubText")]
    DirSubText = 47,
    #[serde(alias = "^DirBrowseText")]
    DirBrowseText = 48,
    #[serde(alias = "^UnDirText")]
    UnDirText = 49,
    #[serde(alias = "^UnDirSubText")]
    UnDirSubText = 50,
    #[serde(alias = "^UnDirBrowseText")]
    UnDirBrowseText = 51,
    #[serde(alias = "^SpaceAvailable")]
    SpaceAvail = 52,
    #[serde(alias = "^SpaceRequired")]
    SpaceReq = 53,
    #[serde(alias = "^UninstallingText")]
    UninstText = 54,
    #[serde(alias = "^UninstallingSubText")]
    UninstSubText = 55,
    #[serde(alias = "^FileError")]
    FileError = 56,
    #[serde(alias = "^FileError_NoIgnore")]
    FileErrorNoIgnore = 57,
    #[serde(alias = "^CantWrite")]
    CantWrite = 58,
    #[serde(alias = "^CopyFailed")]
    CopyFailed = 59,
    #[serde(alias = "^CopyTo")]
    CopyTo = 60,
    #[serde(alias = "^Registering")]
    Registering = 61,
    #[serde(alias = "^Unregistering")]
    Unregistering = 62,
    #[serde(alias = "^SymbolNotFound")]
    SymbolNotFound = 63,
    #[serde(alias = "^CouldNotLoad")]
    CouldNotLoad = 64,
    #[serde(alias = "^CreateFolder")]
    CreateDir = 65,
    #[serde(alias = "^CreateShortcut")]
    CreateShortcut = 66,
    #[serde(alias = "^CreatedUninstaller")]
    CreatedUninst = 67,
    #[serde(alias = "^Delete")]
    DelFile = 68,
    #[serde(alias = "^DeleteOnReboot")]
    DelOnReboot = 69,
    #[serde(alias = "^ErrorCreatingShortcut")]
    ErrCreatingShortcut = 70,
    #[serde(alias = "^ErrorCreating")]
    ErrCreating = 71,
    #[serde(alias = "^ErrorDecompressing")]
    ErrDecompressing = 72,
    #[serde(alias = "^ErrorRegistering")]
    ErrRegDll = 73,
    #[serde(alias = "^ExecShell")]
    ExecShell = 74,
    #[serde(alias = "^Exec")]
    Exec = 75,
    #[serde(alias = "^Extract")]
    Extract = 76,
    #[serde(alias = "^ErrorWriting")]
    ErrWriting = 77,
    #[serde(alias = "^InvalidOpcode")]
    InstCorrupted = 78,
    #[serde(alias = "^NoOLE")]
    NoOle = 79,
    #[serde(alias = "^OutputFolder")]
    OutputDir = 80,
    #[serde(alias = "^RemoveFolder")]
    RemoveDir = 81,
    #[serde(alias = "^RenameOnReboot")]
    RenameOnReboot = 82,
    #[serde(alias = "^Rename")]
    Rename = 83,
    #[serde(alias = "^Skipped")]
    Skipped = 84,
    #[serde(alias = "^CopyDetails")]
    CopyDetails = 85,
    #[serde(alias = "^LogInstall")]
    LogInstallProcess = 86,
    #[serde(alias = "^Byte")]
    Byte = 87,
    #[serde(alias = "^Kilo")]
    Kilo = 88,
    #[serde(alias = "^Mega")]
    Mega = 89,
    #[serde(alias = "^Giga")]
    Giga = 90,
    // Special entries (index >= NLF_STRINGS_NO_SPECIAL = 91)
    #[serde(alias = "^Font")]
    Font = 91,
    #[serde(alias = "^FontSize")]
    FontSize = 92,
    #[serde(alias = "^RTL")]
    Rtl = 93,
    #[serde(alias = "^Language")]
    Language = 94,
}

/// Complete metadata table matching `NLFStrings[NLF_STRINGS]` in `ref/nsis/Source/lang.cpp`.
pub const NLF_STRING_TABLE: [NlfStringMeta; NLF_STRING_COUNT] = [
    NlfStringMeta {
        id: NlfStringId::Branding,
        lang_string_name: "^Branding",
        default_english: Some("Nullsoft Install System %s"),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::Caption,
        lang_string_name: "^SetupCaption",
        default_english: Some("$(^Name) Setup"),
        static_scope: StaticSlotScope::Install,
    },
    NlfStringMeta {
        id: NlfStringId::UninstallCaption,
        lang_string_name: "^UninstallCaption",
        default_english: Some("$(^Name) Uninstall"),
        static_scope: StaticSlotScope::Uninstall,
    },
    NlfStringMeta {
        id: NlfStringId::SubCaptionLicense,
        lang_string_name: "^LicenseSubCaption",
        default_english: Some(": License Agreement"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::SubCaptionOptions,
        lang_string_name: "^ComponentsSubCaption",
        default_english: Some(": Installation Options"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::SubCaptionDir,
        lang_string_name: "^DirSubCaption",
        default_english: Some(": Installation Folder"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::SubCaptionInstFiles,
        lang_string_name: "^InstallingSubCaption",
        default_english: Some(": Installing"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::SubCaptionCompleted,
        lang_string_name: "^CompletedSubCaption",
        default_english: Some(": Completed"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnSubCaptionOptions,
        lang_string_name: "^UnComponentsSubCaption",
        default_english: Some(": Uninstallation Options"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnSubCaptionDir,
        lang_string_name: "^UnDirSubCaption",
        default_english: Some(": Uninstallation Folder"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnSubCaptionConfirm,
        lang_string_name: "^ConfirmSubCaption",
        default_english: Some(": Confirmation"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnSubCaptionInstFiles,
        lang_string_name: "^UninstallingSubCaption",
        default_english: Some(": Uninstalling"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnSubCaptionCompleted,
        lang_string_name: "^UnCompletedSubCaption",
        default_english: Some(": Completed"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::BtnBack,
        lang_string_name: "^BackBtn",
        default_english: Some("< &Back"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::BtnNext,
        lang_string_name: "^NextBtn",
        default_english: Some("&Next >"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::BtnLicense,
        lang_string_name: "^AgreeBtn",
        default_english: Some("I &Agree"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::BtnLicenseAgree,
        lang_string_name: "^AcceptBtn",
        default_english: Some("I &accept the terms of the License Agreement"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::BtnLicenseDisagree,
        lang_string_name: "^DontAcceptBtn",
        default_english: Some("I &do not accept the terms of the License Agreement"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::BtnInstall,
        lang_string_name: "^InstallBtn",
        default_english: Some("&Install"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::BtnUninstall,
        lang_string_name: "^UninstallBtn",
        default_english: Some("&Uninstall"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::BtnCancel,
        lang_string_name: "^CancelBtn",
        default_english: Some("Cancel"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::BtnClose,
        lang_string_name: "^CloseBtn",
        default_english: Some("&Close"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::BtnBrowse,
        lang_string_name: "^BrowseBtn",
        default_english: Some("B&rowse..."),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::BtnDetails,
        lang_string_name: "^ShowDetailsBtn",
        default_english: Some("Show &details"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::ClickNext,
        lang_string_name: "^ClickNext",
        default_english: Some("Click Next to continue."),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::ClickInstall,
        lang_string_name: "^ClickInstall",
        default_english: Some("Click Install to start the installation."),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::ClickUninstall,
        lang_string_name: "^ClickUninstall",
        default_english: Some("Click Uninstall to start the uninstallation."),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::Name,
        lang_string_name: "^Name",
        default_english: Some("Name"),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::NameDA,
        lang_string_name: "^NameDA",
        default_english: None,
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::Completed,
        lang_string_name: "^Completed",
        default_english: Some("Completed"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::LicenseText,
        lang_string_name: "^LicenseText",
        default_english: Some(
            "Please review the license agreement before installing $(^NameDA). If you accept all terms of the agreement, click I Agree.",
        ),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::LicenseTextFsCb,
        lang_string_name: "^LicenseTextCB",
        default_english: Some(
            "Please review the license agreement before installing $(^NameDA). If you accept all terms of the agreement, click the check box below. $_CLICK",
        ),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::LicenseTextFsRb,
        lang_string_name: "^LicenseTextRB",
        default_english: Some(
            "Please review the license agreement before installing $(^NameDA). If you accept all terms of the agreement, select the first option below. $_CLICK",
        ),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnLicenseText,
        lang_string_name: "^UnLicenseText",
        default_english: Some(
            "Please review the license agreement before uninstalling $(^NameDA). If you accept all terms of the agreement, click I Agree.",
        ),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnLicenseTextFsCb,
        lang_string_name: "^UnLicenseTextCB",
        default_english: Some(
            "Please review the license agreement before uninstalling $(^NameDA). If you accept all terms of the agreement, click the check box below. $_CLICK",
        ),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnLicenseTextFsRb,
        lang_string_name: "^UnLicenseTextRB",
        default_english: Some(
            "Please review the license agreement before uninstalling $(^NameDA). If you accept all terms of the agreement, select the first option below. $_CLICK",
        ),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::LicenseData,
        lang_string_name: "^LicenseData",
        default_english: None,
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::CompCustom,
        lang_string_name: "^Custom",
        default_english: Some("Custom"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::CompText,
        lang_string_name: "^ComponentsText",
        default_english: Some(
            "Check the components you want to install and uncheck the components you don't want to install. $_CLICK",
        ),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::CompSubText1,
        lang_string_name: "^ComponentsSubText1",
        default_english: Some("Select the type of install:"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::CompSubText1NoInstTypes,
        lang_string_name: "^ComponentsSubText2_NoInstTypes",
        default_english: Some("Select components to install:"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::CompSubText2,
        lang_string_name: "^ComponentsSubText2",
        default_english: Some("Or, select the optional components you wish to install:"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnCompText,
        lang_string_name: "^UnComponentsText",
        default_english: Some(
            "Check the components you want to uninstall and uncheck the components you don't want to uninstall. $_CLICK",
        ),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnCompSubText1,
        lang_string_name: "^UnComponentsSubText1",
        default_english: Some("Select the type of uninstall:"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnCompSubText1NoInstTypes,
        lang_string_name: "^UnComponentsSubText2_NoInstTypes",
        default_english: Some("Select components to uninstall:"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnCompSubText2,
        lang_string_name: "^UnComponentsSubText2",
        default_english: Some("Or, select the optional components you wish to uninstall:"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::DirText,
        lang_string_name: "^DirText",
        default_english: Some(
            "Setup will install $(^NameDA) in the following folder. To install in a different folder, click Browse and select another folder. $_CLICK",
        ),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::DirSubText,
        lang_string_name: "^DirSubText",
        default_english: Some("Destination Folder"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::DirBrowseText,
        lang_string_name: "^DirBrowseText",
        default_english: Some("Select the folder to install $(^NameDA) in:"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnDirText,
        lang_string_name: "^UnDirText",
        default_english: Some(
            "Setup will uninstall $(^NameDA) from the following folder. To uninstall from a different folder, click Browse and select another folder. $_CLICK",
        ),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnDirSubText,
        lang_string_name: "^UnDirSubText",
        default_english: Some(""),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UnDirBrowseText,
        lang_string_name: "^UnDirBrowseText",
        default_english: Some("Select the folder to uninstall $(^NameDA) from:"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::SpaceAvail,
        lang_string_name: "^SpaceAvailable",
        default_english: Some("Space available: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::SpaceReq,
        lang_string_name: "^SpaceRequired",
        default_english: Some("Space required: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::UninstText,
        lang_string_name: "^UninstallingText",
        default_english: Some("This wizard will uninstall $(^NameDA) from your computer. $_CLICK"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::UninstSubText,
        lang_string_name: "^UninstallingSubText",
        default_english: Some("Uninstalling from:"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::FileError,
        lang_string_name: "^FileError",
        default_english: Some(
            "Error opening file for writing: \r\n\r\n$0\r\n\r\nClick Abort to stop the installation,\r\nRetry to try again, or\r\nIgnore to skip this file.",
        ),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::FileErrorNoIgnore,
        lang_string_name: "^FileError_NoIgnore",
        default_english: Some(
            "Error opening file for writing: \r\n\r\n$0\r\n\r\nClick Retry to try again, or\r\nCancel to stop the installation.",
        ),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::CantWrite,
        lang_string_name: "^CantWrite",
        default_english: Some("Can't write: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::CopyFailed,
        lang_string_name: "^CopyFailed",
        default_english: Some("Copy failed"),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::CopyTo,
        lang_string_name: "^CopyTo",
        default_english: Some("Copy to "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::Registering,
        lang_string_name: "^Registering",
        default_english: Some("Registering: "),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::Unregistering,
        lang_string_name: "^Unregistering",
        default_english: Some("Unregistering: "),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::SymbolNotFound,
        lang_string_name: "^SymbolNotFound",
        default_english: Some("Could not find symbol: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::CouldNotLoad,
        lang_string_name: "^CouldNotLoad",
        default_english: Some("Could not load: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::CreateDir,
        lang_string_name: "^CreateFolder",
        default_english: Some("Create folder: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::CreateShortcut,
        lang_string_name: "^CreateShortcut",
        default_english: Some("Create shortcut: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::CreatedUninst,
        lang_string_name: "^CreatedUninstaller",
        default_english: Some("Created uninstaller: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::DelFile,
        lang_string_name: "^Delete",
        default_english: Some("Delete file: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::DelOnReboot,
        lang_string_name: "^DeleteOnReboot",
        default_english: Some("Delete on reboot: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::ErrCreatingShortcut,
        lang_string_name: "^ErrorCreatingShortcut",
        default_english: Some("Error creating shortcut: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::ErrCreating,
        lang_string_name: "^ErrorCreating",
        default_english: Some("Error creating: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::ErrDecompressing,
        lang_string_name: "^ErrorDecompressing",
        default_english: Some("Error decompressing data! Corrupted installer?"),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::ErrRegDll,
        lang_string_name: "^ErrorRegistering",
        default_english: Some("Error registering DLL"),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::ExecShell,
        lang_string_name: "^ExecShell",
        default_english: Some("ExecShell: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::Exec,
        lang_string_name: "^Exec",
        default_english: Some("Execute: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::Extract,
        lang_string_name: "^Extract",
        default_english: Some("Extract: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::ErrWriting,
        lang_string_name: "^ErrorWriting",
        default_english: Some("Extract: error writing to file "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::InstCorrupted,
        lang_string_name: "^InvalidOpcode",
        default_english: Some("Installer corrupted: invalid opcode"),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::NoOle,
        lang_string_name: "^NoOLE",
        default_english: Some("No OLE for: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::OutputDir,
        lang_string_name: "^OutputFolder",
        default_english: Some("Output folder: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::RemoveDir,
        lang_string_name: "^RemoveFolder",
        default_english: Some("Remove folder: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::RenameOnReboot,
        lang_string_name: "^RenameOnReboot",
        default_english: Some("Rename on reboot: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::Rename,
        lang_string_name: "^Rename",
        default_english: Some("Rename: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::Skipped,
        lang_string_name: "^Skipped",
        default_english: Some("Skipped: "),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::CopyDetails,
        lang_string_name: "^CopyDetails",
        default_english: Some("Copy Details To Clipboard"),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::LogInstallProcess,
        lang_string_name: "^LogInstall",
        default_english: Some("Log install process"),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::Byte,
        lang_string_name: "^Byte",
        default_english: Some("B"),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::Kilo,
        lang_string_name: "^Kilo",
        default_english: Some(" K"),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::Mega,
        lang_string_name: "^Mega",
        default_english: Some(" M"),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::Giga,
        lang_string_name: "^Giga",
        default_english: Some(" G"),
        static_scope: StaticSlotScope::Both,
    },
    NlfStringMeta {
        id: NlfStringId::Font,
        lang_string_name: "^Font",
        default_english: Some("MS Shell Dlg"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::FontSize,
        lang_string_name: "^FontSize",
        default_english: Some("8"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::Rtl,
        lang_string_name: "^RTL",
        default_english: Some("0"),
        static_scope: StaticSlotScope::None,
    },
    NlfStringMeta {
        id: NlfStringId::Language,
        lang_string_name: "^Language",
        default_english: Some("English"),
        static_scope: StaticSlotScope::None,
    },
];

impl NlfStringId {
    /// Total number of `NlfStringId` variants (`NLF_STRINGS = 95`).
    pub const COUNT: usize = NLF_STRING_COUNT;

    /// Number of non-special `NlfStringId` variants (`NLF_STRINGS_NO_SPECIAL = 91`).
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

    /// Convert a zero-based `NLFStrings[]` index back into `NlfStringId`.
    #[inline]
    pub const fn from_index(index: usize) -> Option<Self> {
        if index < NLF_STRING_TABLE.len() {
            Some(NLF_STRING_TABLE[index].id)
        } else {
            None
        }
    }

    /// Returns the full metadata record for this ID.
    #[inline]
    pub const fn meta(self) -> &'static NlfStringMeta {
        &NLF_STRING_TABLE[self as usize]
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
        !matches!(self, NlfStringId::LicenseData)
    }

    /// Look up an `NlfStringId` by its NSIS internal LangString name (case-insensitive, e.g. `"^NextBtn"`).
    pub fn from_lang_string_name(name: &str) -> Option<Self> {
        NLF_STRING_TABLE
            .iter()
            .find(|m| m.lang_string_name.eq_ignore_ascii_case(name))
            .map(|m| m.id)
    }

    /// Iterator over all 95 `NlfStringId` variants in exact `NLFStrings[]` index order.
    pub fn all() -> impl ExactSizeIterator<Item = NlfStringId> {
        NLF_STRING_TABLE.iter().map(|m| m.id)
    }

    /// Iterator over the 89 non-virtual, non-special entries stored in `.nlf` v6 files in exact line order.
    pub fn file_entries() -> impl Iterator<Item = NlfStringId> {
        NLF_STRING_TABLE
            .iter()
            .filter(|m| m.id.is_file_entry())
            .map(|m| m.id)
    }

    /// Iterator over the 36 static `NlfStringId`s pre-allocated in `mode` in exact slot order (`0..36`).
    pub fn static_ids(mode: TableMode) -> impl Iterator<Item = NlfStringId> {
        NLF_STRING_TABLE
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

impl fmt::Display for NlfStringId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.lang_string_name())
    }
}

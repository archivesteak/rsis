//! Built-in runtime UI and status string identifiers ([`UiStringId`], 93 variants).
//!
//! Zero `serde` / `thiserror` dependency under `stub-core`. Contains the 89 Win32 UI/status
//! messages plus the 4 language metadata entries (`Font`, `FontSize`, `Rtl`, `Language`),
//! with clean RSIS branding (`"RSIS Installer %s"`).

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// Total number of [`UiStringId`] variants (`89` UI/status messages + `4` metadata entries = `93`).
pub const UI_STRING_COUNT: usize = 93;

/// Default branding version substituted into `%s` of `UiStringId::Branding`.
pub const DEFAULT_BRANDING_VERSION: &str = "0.2.0";

macro_rules! define_ui_strings {
    (
        $(
            $variant:ident = $idx:expr => ($name:literal, $default:literal)
        ),* $(,)?
    ) => {
        /// Built-in runtime UI and status string identifier (`0..93`).
        #[repr(u8)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
        pub enum UiStringId {
            $(
                $variant = $idx,
            )*
        }

        impl UiStringId {
            /// All 93 [`UiStringId`] variants in discriminant order.
            pub const ALL: [UiStringId; UI_STRING_COUNT] = [
                $(
                    UiStringId::$variant,
                )*
            ];

            /// Convert a `u8` discriminant (`0..93`) to [`UiStringId`].
            pub const fn from_u8(v: u8) -> Option<Self> {
                match v {
                    $(
                        $idx => Some(Self::$variant),
                    )*
                    _ => None,
                }
            }

            /// Numeric discriminant (`0..93`).
            #[inline]
            pub const fn to_u8(self) -> u8 {
                self as u8
            }

            /// Zero-based array index (`0..93`).
            #[inline]
            pub const fn as_index(self) -> usize {
                self as usize
            }

            /// Canonical `^Internal` name for script/catalog lookup.
            pub const fn lang_string_name(self) -> &'static str {
                match self {
                    $(
                        Self::$variant => $name,
                    )*
                }
            }

            /// Built-in English fallback text.
            pub const fn default_english(self) -> &'static str {
                match self {
                    $(
                        Self::$variant => $default,
                    )*
                }
            }
        }
    };
}

define_ui_strings! {
    Branding = 0 => ("^Branding", "RSIS Installer %s"),
    Caption = 1 => ("^SetupCaption", "$(^Name) Setup"),
    UninstallCaption = 2 => ("^UninstallCaption", "$(^Name) Uninstall"),
    SubCaptionLicense = 3 => ("^LicenseSubCaption", ": License Agreement"),
    SubCaptionOptions = 4 => ("^ComponentsSubCaption", ": Installation Options"),
    SubCaptionDir = 5 => ("^DirSubCaption", ": Installation Folder"),
    SubCaptionInstFiles = 6 => ("^InstallingSubCaption", ": Installing"),
    SubCaptionCompleted = 7 => ("^CompletedSubCaption", ": Completed"),
    UnSubCaptionOptions = 8 => ("^UnComponentsSubCaption", ": Uninstallation Options"),
    UnSubCaptionDir = 9 => ("^UnDirSubCaption", ": Uninstallation Folder"),
    UnSubCaptionConfirm = 10 => ("^ConfirmSubCaption", ": Confirmation"),
    UnSubCaptionInstFiles = 11 => ("^UninstallingSubCaption", ": Uninstalling"),
    UnSubCaptionCompleted = 12 => ("^UnCompletedSubCaption", ": Completed"),
    BtnBack = 13 => ("^BackBtn", "< &Back"),
    BtnNext = 14 => ("^NextBtn", "&Next >"),
    BtnLicense = 15 => ("^AgreeBtn", "I &Agree"),
    BtnLicenseAgree = 16 => ("^AcceptBtn", "I &accept the terms of the License Agreement"),
    BtnLicenseDisagree = 17 => ("^DontAcceptBtn", "I &do not accept the terms of the License Agreement"),
    BtnInstall = 18 => ("^InstallBtn", "&Install"),
    BtnUninstall = 19 => ("^UninstallBtn", "&Uninstall"),
    BtnCancel = 20 => ("^CancelBtn", "Cancel"),
    BtnClose = 21 => ("^CloseBtn", "&Close"),
    BtnBrowse = 22 => ("^BrowseBtn", "B&rowse..."),
    BtnDetails = 23 => ("^ShowDetailsBtn", "Show &details"),
    ClickNext = 24 => ("^ClickNext", "Click Next to continue."),
    ClickInstall = 25 => ("^ClickInstall", "Click Install to start the installation."),
    ClickUninstall = 26 => ("^ClickUninstall", "Click Uninstall to start the uninstallation."),
    Name = 27 => ("^Name", "Name"),
    Completed = 28 => ("^Completed", "Completed"),
    LicenseText = 29 => ("^LicenseText", "Please review the license agreement before installing $(^NameDA). If you accept all terms of the agreement, click I Agree."),
    LicenseTextFsCb = 30 => ("^LicenseTextCB", "Please review the license agreement before installing $(^NameDA). If you accept all terms of the agreement, click the check box below. $_CLICK"),
    LicenseTextFsRb = 31 => ("^LicenseTextRB", "Please review the license agreement before installing $(^NameDA). If you accept all terms of the agreement, select the first option below. $_CLICK"),
    UnLicenseText = 32 => ("^UnLicenseText", "Please review the license agreement before uninstalling $(^NameDA). If you accept all terms of the agreement, click I Agree."),
    UnLicenseTextFsCb = 33 => ("^UnLicenseTextCB", "Please review the license agreement before uninstalling $(^NameDA). If you accept all terms of the agreement, click the check box below. $_CLICK"),
    UnLicenseTextFsRb = 34 => ("^UnLicenseTextRB", "Please review the license agreement before uninstalling $(^NameDA). If you accept all terms of the agreement, select the first option below. $_CLICK"),
    CompCustom = 35 => ("^Custom", "Custom"),
    CompText = 36 => ("^ComponentsText", "Check the components you want to install and uncheck the components you don't want to install. $_CLICK"),
    CompSubText1 = 37 => ("^ComponentsSubText1", "Select the type of install:"),
    CompSubText1NoInstTypes = 38 => ("^ComponentsSubText2_NoInstTypes", "Select components to install:"),
    CompSubText2 = 39 => ("^ComponentsSubText2", "Or, select the optional components you wish to install:"),
    UnCompText = 40 => ("^UnComponentsText", "Check the components you want to uninstall and uncheck the components you don't want to uninstall. $_CLICK"),
    UnCompSubText1 = 41 => ("^UnComponentsSubText1", "Select the type of uninstall:"),
    UnCompSubText1NoInstTypes = 42 => ("^UnComponentsSubText2_NoInstTypes", "Select components to uninstall:"),
    UnCompSubText2 = 43 => ("^UnComponentsSubText2", "Or, select the optional components you wish to uninstall:"),
    DirText = 44 => ("^DirText", "Setup will install $(^NameDA) in the following folder. To install in a different folder, click Browse and select another folder. $_CLICK"),
    DirSubText = 45 => ("^DirSubText", "Destination Folder"),
    DirBrowseText = 46 => ("^DirBrowseText", "Select the folder to install $(^NameDA) in:"),
    UnDirText = 47 => ("^UnDirText", "Setup will uninstall $(^NameDA) from the following folder. To uninstall from a different folder, click Browse and select another folder. $_CLICK"),
    UnDirSubText = 48 => ("^UnDirSubText", ""),
    UnDirBrowseText = 49 => ("^UnDirBrowseText", "Select the folder to uninstall $(^NameDA) from:"),
    SpaceAvail = 50 => ("^SpaceAvailable", "Space available: "),
    SpaceReq = 51 => ("^SpaceRequired", "Space required: "),
    UninstText = 52 => ("^UninstallingText", "This wizard will uninstall $(^NameDA) from your computer. $_CLICK"),
    UninstSubText = 53 => ("^UninstallingSubText", "Uninstalling from:"),
    FileError = 54 => ("^FileError", "Error opening file for writing: \r\n\r\n$0\r\n\r\nClick Abort to stop the installation,\r\nRetry to try again, or\r\nIgnore to skip this file."),
    FileErrorNoIgnore = 55 => ("^FileError_NoIgnore", "Error opening file for writing: \r\n\r\n$0\r\n\r\nClick Retry to try again, or\r\nCancel to stop the installation."),
    CantWrite = 56 => ("^CantWrite", "Can't write: "),
    CopyFailed = 57 => ("^CopyFailed", "Copy failed"),
    CopyTo = 58 => ("^CopyTo", "Copy to "),
    Registering = 59 => ("^Registering", "Registering: "),
    Unregistering = 60 => ("^Unregistering", "Unregistering: "),
    SymbolNotFound = 61 => ("^SymbolNotFound", "Could not find symbol: "),
    CouldNotLoad = 62 => ("^CouldNotLoad", "Could not load: "),
    CreateDir = 63 => ("^CreateFolder", "Create folder: "),
    CreateShortcut = 64 => ("^CreateShortcut", "Create shortcut: "),
    CreatedUninst = 65 => ("^CreatedUninstaller", "Created uninstaller: "),
    DelFile = 66 => ("^Delete", "Delete file: "),
    DelOnReboot = 67 => ("^DeleteOnReboot", "Delete on reboot: "),
    ErrCreatingShortcut = 68 => ("^ErrorCreatingShortcut", "Error creating shortcut: "),
    ErrCreating = 69 => ("^ErrorCreating", "Error creating: "),
    ErrDecompressing = 70 => ("^ErrorDecompressing", "Error decompressing data! Corrupted installer?"),
    ErrRegDll = 71 => ("^ErrorRegistering", "Error registering DLL"),
    ExecShell = 72 => ("^ExecShell", "ExecShell: "),
    Exec = 73 => ("^Exec", "Execute: "),
    Extract = 74 => ("^Extract", "Extract: "),
    ErrWriting = 75 => ("^ErrorWriting", "Extract: error writing to file "),
    InstCorrupted = 76 => ("^InvalidOpcode", "Installer corrupted: invalid bytecode"),
    NoOle = 77 => ("^NoOLE", "No OLE for: "),
    OutputDir = 78 => ("^OutputFolder", "Output folder: "),
    RemoveDir = 79 => ("^RemoveFolder", "Remove folder: "),
    RenameOnReboot = 80 => ("^RenameOnReboot", "Rename on reboot: "),
    Rename = 81 => ("^Rename", "Rename: "),
    Skipped = 82 => ("^Skipped", "Skipped: "),
    CopyDetails = 83 => ("^CopyDetails", "Copy Details To Clipboard"),
    LogInstallProcess = 84 => ("^LogInstall", "Log install process"),
    Byte = 85 => ("^Byte", "B"),
    Kilo = 86 => ("^Kilo", " K"),
    Mega = 87 => ("^Mega", " M"),
    Giga = 88 => ("^Giga", " G"),
    // 4 language metadata entries (89..93)
    Font = 89 => ("^Font", "MS Shell Dlg"),
    FontSize = 90 => ("^FontSize", "8"),
    Rtl = 91 => ("^RTL", "0"),
    Language = 92 => ("^Language", "English"),
}

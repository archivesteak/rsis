//! Win32 resource IDs, custom wizard window messages, and clean RSIS startup strings.

#![allow(dead_code)]

use windows_sys::Win32::UI::WindowsAndMessaging::WM_USER;

// Classic & Native Dialog / Resource IDs (`crates/rsis-stub/resources/resource.h`)
pub const IDC_BACK: i32 = 3;
pub const IDD_LICENSE: u16 = 102;
pub const IDI_ICON2: u16 = 103;
pub const IDD_DIR: u16 = 103;
pub const IDD_SELCOM: u16 = 104;
pub const IDD_INST: u16 = 105;
pub const IDD_INSTFILES: u16 = 106;
pub const IDD_UNINST: u16 = 107;
pub const IDD_LICENSE_FSRB: u16 = 108;
pub const IDD_LICENSE_FSCB: u16 = 109;
pub const IDB_BITMAP1: u16 = 110;
pub const IDD_VERIFY: u16 = 111;
pub const IDD_WELCOME: u16 = 112;
pub const IDD_FINISH: u16 = 113;
pub const IDD_CUSTOM_HOST: u16 = 114;

// Control IDs (`crates/rsis-stub/resources/resource.h`)
pub const IDC_EDIT1: i32 = 1000;
pub const IDC_BROWSE: i32 = 1001;
pub const IDC_PROGRESS: i32 = 1004;
pub const IDC_INTROTEXT: i32 = 1006;
pub const IDC_CHECK1: i32 = 1008;
pub const IDC_LIST1: i32 = 1016;
pub const IDC_COMBO1: i32 = 1017;
pub const IDC_CHILDRECT: i32 = 1018;
pub const IDC_DIR: i32 = 1019;
pub const IDC_SELDIRTEXT: i32 = 1020;
pub const IDC_TEXT1: i32 = 1021;
pub const IDC_TEXT2: i32 = 1022;
pub const IDC_SPACEREQUIRED: i32 = 1023;
pub const IDC_SPACEAVAILABLE: i32 = 1024;
pub const IDC_SHOWDETAILS: i32 = 1027;
pub const IDC_VERSTR: i32 = 1028;
pub const IDC_UNINSTFROM: i32 = 1029;
pub const IDC_STR: i32 = 1030;
pub const IDC_ULICON: i32 = 1031;
pub const IDC_TREE1: i32 = 1032;
pub const IDC_BRANDIMAGE: i32 = 1033;
pub const IDC_LICENSEAGREE: i32 = 1034;
pub const IDC_LICENSEDISAGREE: i32 = 1035;
pub const IDC_WELCOME_TITLE: i32 = 1036;
pub const IDC_WELCOME_IMAGE: i32 = 1037;
pub const IDC_FINISH_TITLE: i32 = 1038;
pub const IDC_FINISH_RUN: i32 = 1039;
pub const IDC_FINISH_README: i32 = 1040;
pub const IDC_FINISH_LINK: i32 = 1041;

// MUI2 outer dialog (`IDD_INST`) & inner dialog (`IDD_LICENSE`, `IDD_SELCOM`, `IDD_FINISH`)
// control IDs.
//
// Note: Numeric IDs intentionally overlap across distinct dialog/resource scopes (matching NSIS):
// - `IDC_MUI_*` (`1034..=1040`) live on the outer `IDD_INST` / inner MUI2 templates synthesized by
//   `crates/pe-rs/src/mui2.rs` (which also adds `IDC_WELCOME_IMAGE` to `IDD_FINISH`).
// - `IDC_LICENSE*` / `IDC_WELCOME_*` / `IDC_FINISH_*` live inside inner child dialogs.
// - `IDI_ICON2` (`RT_ICON`) shares `103` with `IDD_DIR` (`RT_DIALOG`).
pub const IDC_MUI_HEADER_BG: i32 = 1034;
pub const IDC_MUI_LINE_STD: i32 = 1035;
pub const IDC_MUI_LINE_HDR: i32 = 1036;
pub const IDC_MUI_HEADER_TEXT: i32 = 1037;
pub const IDC_MUI_HEADER_SUBTEXT: i32 = 1038;
pub const IDC_MUI_HEADER_ICON: i32 = 1039;
pub const IDC_MUI_LICENSE_TOP: i32 = 1040;
pub const IDC_MUI_DESC_FRAME: i32 = 1042;
pub const IDC_MUI_DESC_TEXT: i32 = 1043;
pub const IDC_MUI_FULLRECT: i32 = 1044;
pub const IDC_MUI_LINE_FULL: i32 = 1045;
pub const IDC_MUI_HEADER_BMP: i32 = 1046;
pub const IDC_MUI_BRANDING_BG: i32 = 1256;

// Native StartMenu child control IDs (matching classic StartMenu layout)
pub const IDC_SM_TEXT: i32 = 1001;
pub const IDC_SM_LOCATION: i32 = 1002;
pub const IDC_SM_IMAGE: i32 = 1003;
pub const IDC_SM_DIRLIST: i32 = 1004;
pub const IDC_SM_CHECK: i32 = 1005;

// Custom wizard window messages
pub const WM_NOTIFY_INSTPROC_DONE: u32 = WM_USER + 0x4;
pub const WM_NOTIFY_START: u32 = WM_USER + 0x5;
pub const WM_NOTIFY_OUTER_NEXT: u32 = WM_USER + 0x8;
pub const WM_NOTIFY_INIGO_MONTOYA: u32 = WM_USER + 0xb;
pub const WM_NOTIFY_CUSTOM_READY: u32 = WM_USER + 0xd;
pub const WM_IN_UPDATEMSG: u32 = WM_USER + 0xf;
pub const WM_TREEVIEW_KEYHACK: u32 = WM_USER + 0x13;
pub const WM_NOTIFY_SELCHANGE: u32 = WM_USER + 0x19;
pub const WM_NOTIFY_INSTTYPE_CHANGED: u32 = WM_USER + 0x20;
pub const WM_RSIS_ASYNC_DONE: u32 = WM_USER + 0x22;
pub const WM_RSIS_STATUS_UPDATE: u32 = WM_USER + 0x23;

/// Sent as `wParam` with `WM_NOTIFY_OUTER_NEXT` when user cancels (`NOTIFY_BYE_BYE`).
pub const NOTIFY_BYE_BYE: isize = b'x' as isize;

/// Sentinel return code indicating Abort/Quit.
pub const EXEC_ERROR: i32 = 0x7FFF_FFFF;

// RichEdit constants (`richedit.h`)
pub const EM_EXLIMITTEXT: u32 = WM_USER + 53;
pub const EM_SETBKGNDCOLOR: u32 = WM_USER + 67;
pub const EM_SETEVENTMASK: u32 = WM_USER + 69;
pub const EM_STREAMIN: u32 = WM_USER + 73;
pub const EM_GETTEXTRANGE: u32 = WM_USER + 75;
pub const EM_AUTOURLDETECT: u32 = WM_USER + 91;

pub const SF_TEXT: usize = 0x0001;
pub const SF_RTF: usize = 0x0002;
pub const SF_UNICODE: usize = 0x0010;

pub const ENM_KEYEVENTS: isize = 0x0001_0000;
pub const ENM_LINK: isize = 0x0400_0000;
pub const EN_MSGFILTER: u32 = 0x0700;
pub const EN_LINK: u32 = 0x070b;

// Clean RSIS startup strings (zero legacy branding)
pub const MSG_INVALID_INTEGRITY: &str = "Installer integrity check has failed. Common causes include\n\
incomplete download and damaged media. Contact the\n\
installer's author to obtain a new copy.";

pub const MSG_ERROR_WRITING_TEMP: &str =
    "Error writing temporary file. Make sure your temp folder is valid.";

pub const MSG_UNINST_INIT_ERROR: &str = "Error launching installer";
pub const MSG_CANT_OPEN_SELF: &str = "Error launching installer";
pub const MSG_GENERIC_ERROR: &str = "RSIS Error";
pub const MSG_VERIFYING_FMT: &str = "verifying installer: ";
pub const MSG_UNPACKING_FMT: &str = "unpacking data: ";

//! Win32 resource IDs (re-exported from single-source `rsis_core::common`), custom wizard
//! window messages, and clean RSIS startup strings.

#![allow(dead_code, unused_imports)]

use windows_sys::Win32::UI::WindowsAndMessaging::WM_USER;

// Canonical Classic, Native, and MUI2 Dialog / Resource / Control IDs (`rsis_core::common`)
pub use rsis_core::common::{
    IDB_BITMAP1, IDC_BACK, IDC_BRANDIMAGE, IDC_BROWSE, IDC_CHECK1, IDC_CHILDRECT, IDC_COMBO1,
    IDC_DIR, IDC_EDIT1, IDC_FINISH_LINK, IDC_FINISH_README, IDC_FINISH_RUN, IDC_FINISH_TITLE,
    IDC_INTROTEXT, IDC_LICENSEAGREE, IDC_LICENSEDISAGREE, IDC_LIST1, IDC_MUI_BRANDING_BG,
    IDC_MUI_DESC_FRAME, IDC_MUI_DESC_TEXT, IDC_MUI_FULLRECT, IDC_MUI_HEADER_BG, IDC_MUI_HEADER_BMP,
    IDC_MUI_HEADER_ICON, IDC_MUI_HEADER_SUBTEXT, IDC_MUI_HEADER_TEXT, IDC_MUI_LICENSE_TOP,
    IDC_MUI_LINE_FULL, IDC_MUI_LINE_HDR, IDC_MUI_LINE_STD, IDC_PROGRESS, IDC_SELDIRTEXT,
    IDC_SHOWDETAILS, IDC_SPACEAVAILABLE, IDC_SPACEREQUIRED, IDC_STR, IDC_TEXT1, IDC_TEXT2,
    IDC_TREE1, IDC_ULICON, IDC_UNINSTFROM, IDC_VERSTR, IDC_WELCOME_IMAGE, IDC_WELCOME_TITLE,
    IDD_CUSTOM_HOST, IDD_DIR, IDD_FINISH, IDD_INST, IDD_INSTFILES, IDD_LICENSE, IDD_LICENSE_FSCB,
    IDD_LICENSE_FSRB, IDD_SELCOM, IDD_UNINST, IDD_VERIFY, IDD_WELCOME, IDI_ICON2,
};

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

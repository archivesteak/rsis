//! Exact NSIS Win32 resource IDs, custom window messages, and hardcoded startup strings.
//!
//! Matches `ref/nsis/Source/exehead/resource.h`, `ui.h`, `api.h`, and `lang.h`.

#![allow(dead_code)]

use windows_sys::Win32::UI::WindowsAndMessaging::WM_USER;

// Dialog & Resource IDs (`resource.h`)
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

// Control IDs (`resource.h`)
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

// Custom NSIS window messages (`ui.h` & `api.h`)
pub const WM_NOTIFY_INSTPROC_DONE: u32 = WM_USER + 0x4;
pub const WM_NOTIFY_START: u32 = WM_USER + 0x5;
pub const WM_NOTIFY_OUTER_NEXT: u32 = WM_USER + 0x8;
pub const WM_NOTIFY_INIGO_MONTOYA: u32 = WM_USER + 0xb;
pub const WM_NOTIFY_CUSTOM_READY: u32 = WM_USER + 0xd;
pub const WM_IN_UPDATEMSG: u32 = WM_USER + 0xf;
pub const WM_TREEVIEW_KEYHACK: u32 = WM_USER + 0x13;
pub const WM_NOTIFY_SELCHANGE: u32 = WM_USER + 0x19;
pub const WM_NOTIFY_INSTTYPE_CHANGED: u32 = WM_USER + 0x20;

/// Sent as `wParam` with `WM_NOTIFY_OUTER_NEXT` when user cancels (`NOTIFY_BYE_BYE`).
pub const NOTIFY_BYE_BYE: isize = b'x' as isize;

/// Sentinel return code from `ExecuteEntry` / `ExecuteCodeSegment` indicating Abort/Quit.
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

// Hardcoded startup strings (`lang.h`)
pub const MSG_INVALID_CRC: &str = "Installer integrity check has failed. Common causes include\n\
incomplete download and damaged media. Contact the\n\
installer's author to obtain a new copy.\n\n\
More information at:\n\
http://nsis.sf.net/NSIS_Error";

pub const MSG_ERROR_WRITING_TEMP: &str =
    "Error writing temporary file. Make sure your temp folder is valid.";

pub const MSG_UNINST_INIT_ERROR: &str = "Error launching installer";
pub const MSG_CANT_OPEN_SELF: &str = "Error launching installer";
pub const MSG_GENERIC_ERROR: &str = "NSIS Error";
pub const MSG_VERIFYING_FMT: &str = "verifying installer: ";
pub const MSG_UNPACKING_FMT: &str = "unpacking data: ";

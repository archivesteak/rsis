//! Built-in native NSIS Modern UI 2 (`MUI2`) Win32 `DLGTEMPLATEEX` builders.
//!
//! Pixel-exact Rust equivalent of `Contrib/UIs/modern.rc`, `modern_headerbmp.rc`, and
//! `modern_headerbmpr.rc` (`331x222` outer wizard, `300x140` inner pages, `331x193` full-window
//! Welcome/Finish pages, right-aligned `< Back` / `Next >` / `Cancel`, white top header banner,
//! and Components page Description box).

use crate::dialog::{
    DialogItemTemplate, DialogStringOrId, DialogTemplate, ATOM_CLASS_BUTTON, ATOM_CLASS_COMBOBOX,
    ATOM_CLASS_EDIT, ATOM_CLASS_STATIC, DEFAULT_CHARSET, DS_FIXEDSYS, DS_SETFONT,
    IDCANCEL, IDC_BACK, IDC_BROWSE, IDC_CHECK1, IDC_CHILDRECT, IDC_COMBO1, IDC_DIR, IDC_EDIT1,
    IDC_INTROTEXT, IDC_LICENSEAGREE, IDC_LICENSEDISAGREE, IDC_LIST1, IDC_PROGRESS, IDC_SELDIRTEXT,
    IDC_SHOWDETAILS, IDC_SPACEAVAILABLE, IDC_SPACEREQUIRED, IDC_STR, IDC_TEXT1, IDC_TEXT2,
    IDC_TREE1, IDC_UNINSTFROM, IDC_VERSTR, IDOK, SS_BITMAP, SS_CENTER, SS_ICON, SS_LEFT,
    SS_LEFTNOWORDWRAP, WS_CHILD, WS_VISIBLE,
};
use crate::resource::{
    IDD_DIR, IDD_INST, IDD_INSTFILES, IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB, IDD_SELCOM,
    IDD_UNINST, IDD_VERIFY, IDI_ICON2,
};

// Native RSIS dialog IDs (`112..=114`)
pub const IDD_MUI2_WELCOME: u16 = 112;
pub const IDD_MUI2_FINISH: u16 = 113;
pub const IDD_MUI2_CUSTOM_HOST: u16 = 114;

// MUI2 outer dialog (`IDD_INST`) control IDs matching `modern.rc`
pub const IDC_MUI_HEADER_BG: u16 = 1034;
pub const IDC_MUI_LINE_STD: u16 = 1035;
pub const IDC_MUI_LINE_HDR: u16 = 1036;
pub const IDC_MUI_HEADER_TEXT: u16 = 1037;
pub const IDC_MUI_HEADER_SUBTEXT: u16 = 1038;
pub const IDC_MUI_HEADER_ICON: u16 = 1039;
pub const IDC_MUI_FULLRECT: u16 = 1044;
pub const IDC_MUI_LINE_FULL: u16 = 1045;
pub const IDC_MUI_HEADER_BMP: u16 = 1046;
pub const IDC_MUI_BRANDING_BG: u16 = 1256;

// MUI2 inner dialog extra control IDs
pub const IDC_MUI_LICENSE_TOP: u16 = 1040;
pub const IDC_MUI_DESC_FRAME: u16 = 1042;
pub const IDC_MUI_DESC_TEXT: u16 = 1043;

// Native Welcome/Finish child control IDs (`IDD_WELCOME` / `IDD_FINISH`)
pub const IDC_WELCOME_TITLE: u16 = 1036;
pub const IDC_WELCOME_IMAGE: u16 = 1037;
pub const IDC_FINISH_TITLE: u16 = 1038;
pub const IDC_FINISH_RUN: u16 = 1039;
pub const IDC_FINISH_README: u16 = 1040;
pub const IDC_FINISH_LINK: u16 = 1041;

// Win32 dialog & control styles
const WS_POPUP: u32 = 0x8000_0000;
const WS_DISABLED: u32 = 0x0800_0000;
const WS_CAPTION: u32 = 0x00C0_0000;
const WS_BORDER: u32 = 0x0080_0000;
const WS_VSCROLL: u32 = 0x0020_0000;
const WS_SYSMENU: u32 = 0x0008_0000;
const WS_GROUP: u32 = 0x0002_0000;
const WS_THICKFRAME: u32 = 0x0004_0000;
const WS_MAXIMIZEBOX: u32 = 0x0001_0000;
const WS_MINIMIZEBOX: u32 = 0x0002_0000;
const WS_TABSTOP: u32 = 0x0001_0000;

const DS_MODALFRAME: u32 = 0x0080;
const DS_CONTROL: u32 = 0x0400;
const DS_CENTER: u32 = 0x0800;

const BS_PUSHBUTTON: u32 = 0x0000;
const BS_AUTOCHECKBOX: u32 = 0x0003;
const BS_GROUPBOX: u32 = 0x0007;
const BS_AUTORADIOBUTTON: u32 = 0x0009;

const ES_MULTILINE: u32 = 0x0004;
const ES_AUTOHSCROLL: u32 = 0x0080;
const ES_READONLY: u32 = 0x0800;

const SS_BLACKRECT: u32 = 0x0004;
const SS_ETCHEDHORZ: u32 = 0x0010;
const SS_NOPREFIX: u32 = 0x0080;
const SS_NOTIFY: u32 = 0x0100;

const CBS_DROPDOWNLIST: u32 = 0x0003;

const TVS_HASBUTTONS: u32 = 0x0001;
const TVS_HASLINES: u32 = 0x0002;
const TVS_LINESATROOT: u32 = 0x0004;
const TVS_DISABLEDRAGDROP: u32 = 0x0010;

const LVS_REPORT: u32 = 0x0001;
const LVS_SINGLESEL: u32 = 0x0004;
const LVS_NOCOLUMNHEADER: u32 = 0x4000;

/// Header banner layout mode for MUI2's outer `IDD_INST` (`331x222`) dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mui2HeaderMode {
    /// Standard `modern.rc`: app icon (`1039`) on the top-right of the white header bar.
    #[default]
    Icon,
    /// `modern_headerbmp.rc`: 150x57 (`100x35` DLU) bitmap (`1046`) on the top-left.
    BitmapLeft,
    /// `modern_headerbmpr.rc`: 150x57 (`100x35` DLU) bitmap (`1046`) on the top-right.
    BitmapRight,
}

fn base_dialog(style: u32, width: i16, height: i16, items: Vec<DialogItemTemplate>) -> DialogTemplate {
    DialogTemplate {
        extended: true,
        help_id: 0,
        style: style | DS_SETFONT | DS_FIXEDSYS,
        ex_style: 0,
        x: 0,
        y: 0,
        width,
        height,
        menu: DialogStringOrId::None,
        class: DialogStringOrId::None,
        title: DialogStringOrId::None,
        font_size: 8,
        font_weight: 0,
        font_italic: 0,
        font_charset: DEFAULT_CHARSET,
        font_name: DialogStringOrId::Text("MS Shell Dlg".to_string()),
        items,
    }
}

#[allow(clippy::too_many_arguments)]
fn item_atom(
    class_atom: u16,
    id: u16,
    style: u32,
    x: i16,
    y: i16,
    width: i16,
    height: i16,
    title: DialogStringOrId,
) -> DialogItemTemplate {
    DialogItemTemplate {
        help_id: 0,
        style: style | WS_CHILD,
        ex_style: 0,
        x,
        y,
        width,
        height,
        id,
        id_high: 0,
        class: DialogStringOrId::Id(class_atom),
        title,
        creation_data: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn item_class(
    class_name: &str,
    id: u16,
    style: u32,
    x: i16,
    y: i16,
    width: i16,
    height: i16,
    title: DialogStringOrId,
) -> DialogItemTemplate {
    DialogItemTemplate {
        help_id: 0,
        style: style | WS_CHILD,
        ex_style: 0,
        x,
        y,
        width,
        height,
        id,
        id_high: 0,
        class: DialogStringOrId::Text(class_name.to_string()),
        title,
        creation_data: Vec::new(),
    }
}

fn ltext(id: u16, x: i16, y: i16, w: i16, h: i16, extra_style: u32) -> DialogItemTemplate {
    item_atom(
        ATOM_CLASS_STATIC,
        id,
        WS_VISIBLE | SS_LEFT | extra_style,
        x,
        y,
        w,
        h,
        DialogStringOrId::None,
    )
}

fn pushbutton(id: u16, x: i16, y: i16, w: i16, h: i16, extra_style: u32) -> DialogItemTemplate {
    item_atom(
        ATOM_CLASS_BUTTON,
        id,
        WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON | extra_style,
        x,
        y,
        w,
        h,
        DialogStringOrId::None,
    )
}

/// Builds the complete set of pixel-exact MUI2 Win32 dialog templates (`102..=114`) at standard
/// `331x222` DLUs (byte-for-byte faithful to original NSIS `modern.rc`).
pub fn build_mui2_dialogs(header_mode: Mui2HeaderMode) -> Vec<(u16, DialogTemplate)> {
    build_mui2_dialogs_with_options(header_mode, None, false)
}

/// Builds MUI2 Win32 dialog templates with optional custom window size `(width, height)` in DLUs
/// (minimum `331x222`) and optional live resizability (`WS_THICKFRAME | WS_MAXIMIZEBOX`).
pub fn build_mui2_dialogs_with_options(
    header_mode: Mui2HeaderMode,
    custom_size: Option<(i16, i16)>,
    resizable: bool,
) -> Vec<(u16, DialogTemplate)> {
    let (w, h) = match custom_size {
        // Upper bound keeps `340 + dx <= i16::MAX` (340 + (32758 - 331) == 32767) and avoids i16 overflow.
        Some((cw, ch)) => (cw.clamp(331, 32_758), ch.clamp(222, i16::MAX)),
        None => (331, 222),
    };
    let dx = w - 331;
    let dy = h - 222;
    vec![
        (IDD_INST, build_idd_inst(header_mode, dx, dy, resizable)),
        (IDD_LICENSE, build_idd_license(dx, dy)),
        (IDD_LICENSE_FSRB, build_idd_license_fsrb(dx, dy)),
        (IDD_LICENSE_FSCB, build_idd_license_fscb(dx, dy)),
        (IDD_DIR, build_idd_dir(dx, dy)),
        (IDD_SELCOM, build_idd_selcom(dx, dy)),
        (IDD_INSTFILES, build_idd_instfiles(dx, dy)),
        (IDD_UNINST, build_idd_uninst(dx, dy)),
        (IDD_VERIFY, build_idd_verify()),
        (IDD_MUI2_WELCOME, build_idd_welcome(dx, dy)),
        (IDD_MUI2_FINISH, build_idd_finish(dx, dy)),
        (IDD_MUI2_CUSTOM_HOST, build_idd_custom_host(dx, dy)),
    ]
}

fn build_idd_inst(header_mode: Mui2HeaderMode, dx: i16, dy: i16, resizable: bool) -> DialogTemplate {
    let mut items = vec![
        // Right-aligned modern button bar: < Back | Next > | Cancel
        pushbutton(IDC_BACK, 166 + dx, 201 + dy, 50, 14, WS_GROUP),
        pushbutton(IDOK, 216 + dx, 201 + dy, 50, 14, 0),
        pushbutton(IDCANCEL, 273 + dx, 201 + dy, 50, 14, 0),
        // Standard inner-page host rectangle (300+dx x 140+dy)
        item_atom(
            ATOM_CLASS_STATIC,
            IDC_CHILDRECT,
            SS_BLACKRECT | WS_GROUP,
            15,
            45,
            300 + dx,
            140 + dy,
            DialogStringOrId::None,
        ),
        // Full-window host rectangle for Welcome/Finish/fullWindow screens (331+dx x 193+dy)
        item_atom(
            ATOM_CLASS_STATIC,
            IDC_MUI_FULLRECT,
            SS_BLACKRECT | WS_GROUP,
            0,
            0,
            331 + dx,
            193 + dy,
            DialogStringOrId::None,
        ),
        // Bottom etched divider (standard pages)
        item_atom(
            ATOM_CLASS_STATIC,
            IDC_MUI_LINE_STD,
            WS_VISIBLE | SS_ETCHEDHORZ | WS_GROUP,
            5,
            193 + dy,
            321 + dx,
            1,
            DialogStringOrId::None,
        ),
        // Top header bottom etched divider (y = 35)
        item_atom(
            ATOM_CLASS_STATIC,
            IDC_MUI_LINE_HDR,
            WS_VISIBLE | SS_ETCHEDHORZ | WS_GROUP,
            0,
            35,
            340 + dx,
            1,
            DialogStringOrId::None,
        ),
        // Bottom full-width etched divider (shown on Welcome/Finish/fullWindow pages)
        item_atom(
            ATOM_CLASS_STATIC,
            IDC_MUI_LINE_FULL,
            SS_ETCHEDHORZ | WS_GROUP,
            0,
            193 + dy,
            340 + dx,
            1,
            DialogStringOrId::None,
        ),
        // Branding text strip + disabled branding label over bottom divider
        ltext(IDC_MUI_BRANDING_BG, 5, 188 + dy, 322 + dx, 8, WS_GROUP),
        ltext(IDC_VERSTR, 5, 188 + dy, 322 + dx, 8, WS_GROUP | WS_DISABLED),
        // White top header background box (0, 0, 332+dx, 35)
        ltext(IDC_MUI_HEADER_BG, 0, 0, 332 + dx, 35, WS_GROUP),
    ];

    match header_mode {
        Mui2HeaderMode::Icon => {
            items.push(ltext(IDC_MUI_HEADER_TEXT, 10, 5, 280 + dx, 10, WS_GROUP));
            items.push(ltext(IDC_MUI_HEADER_SUBTEXT, 15, 16, 275 + dx, 16, WS_GROUP));
            items.push(item_atom(
                ATOM_CLASS_STATIC,
                IDC_MUI_HEADER_ICON,
                WS_VISIBLE | SS_ICON | WS_GROUP,
                300 + dx,
                8,
                21,
                20,
                DialogStringOrId::Id(IDI_ICON2),
            ));
        }
        Mui2HeaderMode::BitmapLeft => {
            items.push(ltext(IDC_MUI_HEADER_TEXT, 105, 5, 215 + dx, 10, WS_GROUP));
            items.push(ltext(IDC_MUI_HEADER_SUBTEXT, 110, 16, 210 + dx, 16, WS_GROUP));
            items.push(item_atom(
                ATOM_CLASS_STATIC,
                IDC_MUI_HEADER_BMP,
                WS_VISIBLE | SS_BITMAP,
                0,
                0,
                100,
                35,
                DialogStringOrId::None,
            ));
        }
        Mui2HeaderMode::BitmapRight => {
            items.push(ltext(IDC_MUI_HEADER_TEXT, 10, 5, 215 + dx, 10, WS_GROUP));
            items.push(ltext(IDC_MUI_HEADER_SUBTEXT, 15, 16, 210 + dx, 16, WS_GROUP));
            items.push(item_atom(
                ATOM_CLASS_STATIC,
                IDC_MUI_HEADER_BMP,
                WS_VISIBLE | SS_BITMAP,
                231 + dx,
                0,
                100,
                35,
                DialogStringOrId::None,
            ));
        }
    }

    let mut style = DS_CENTER | WS_MINIMIZEBOX | WS_POPUP | WS_CAPTION | WS_SYSMENU;
    if resizable {
        style |= WS_THICKFRAME | WS_MAXIMIZEBOX;
    }

    base_dialog(style, 331 + dx, 222 + dy, items)
}

fn build_idd_license(dx: i16, dy: i16) -> DialogTemplate {
    base_dialog(
        DS_CONTROL | WS_CHILD | WS_CAPTION,
        300 + dx,
        140 + dy,
        vec![
            ltext(IDC_MUI_LICENSE_TOP, 0, 0, 300 + dx, 15, 0),
            item_class(
                "RichEdit20W",
                IDC_EDIT1,
                WS_VISIBLE | WS_BORDER | WS_VSCROLL | WS_TABSTOP | ES_READONLY | ES_MULTILINE,
                0,
                15,
                300 + dx,
                93 + dy,
                DialogStringOrId::None,
            ),
            ltext(IDC_INTROTEXT, 0, 113 + dy, 300 + dx, 26, 0),
        ],
    )
}

fn build_idd_license_fsrb(dx: i16, dy: i16) -> DialogTemplate {
    base_dialog(
        DS_CONTROL | WS_CHILD | WS_CAPTION,
        300 + dx,
        140 + dy,
        vec![
            ltext(IDC_MUI_LICENSE_TOP, 0, 0, 300 + dx, 15, 0),
            item_class(
                "RichEdit20W",
                IDC_EDIT1,
                WS_VISIBLE | WS_BORDER | WS_VSCROLL | WS_TABSTOP | ES_READONLY | ES_MULTILINE,
                0,
                15,
                300 + dx,
                73 + dy,
                DialogStringOrId::None,
            ),
            ltext(IDC_INTROTEXT, 0, 93 + dy, 300 + dx, 26, 0),
            item_atom(
                ATOM_CLASS_BUTTON,
                IDC_LICENSEAGREE,
                WS_VISIBLE | BS_AUTORADIOBUTTON | WS_TABSTOP,
                0,
                120 + dy,
                300 + dx,
                9,
                DialogStringOrId::None,
            ),
            item_atom(
                ATOM_CLASS_BUTTON,
                IDC_LICENSEDISAGREE,
                WS_VISIBLE | BS_AUTORADIOBUTTON | WS_TABSTOP,
                0,
                130 + dy,
                300 + dx,
                9,
                DialogStringOrId::None,
            ),
        ],
    )
}

fn build_idd_license_fscb(dx: i16, dy: i16) -> DialogTemplate {
    base_dialog(
        DS_CONTROL | WS_CHILD | WS_CAPTION,
        300 + dx,
        140 + dy,
        vec![
            ltext(IDC_MUI_LICENSE_TOP, 0, 0, 300 + dx, 15, 0),
            item_class(
                "RichEdit20W",
                IDC_EDIT1,
                WS_VISIBLE | WS_BORDER | WS_VSCROLL | WS_TABSTOP | ES_READONLY | ES_MULTILINE,
                0,
                15,
                300 + dx,
                83 + dy,
                DialogStringOrId::None,
            ),
            ltext(IDC_INTROTEXT, 0, 103 + dy, 300 + dx, 26, 0),
            item_atom(
                ATOM_CLASS_BUTTON,
                IDC_LICENSEAGREE,
                WS_VISIBLE | BS_AUTOCHECKBOX | WS_TABSTOP,
                0,
                130 + dy,
                300 + dx,
                9,
                DialogStringOrId::None,
            ),
        ],
    )
}

fn build_idd_dir(dx: i16, dy: i16) -> DialogTemplate {
    base_dialog(
        DS_CONTROL | WS_CHILD,
        300 + dx,
        140 + dy,
        vec![
            item_atom(
                ATOM_CLASS_EDIT,
                IDC_DIR,
                WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
                10,
                85 + dy,
                210 + dx,
                12,
                DialogStringOrId::None,
            ),
            pushbutton(IDC_BROWSE, 228 + dx, 83 + dy, 60, 15, 0),
            item_atom(
                ATOM_CLASS_STATIC,
                IDC_SPACEAVAILABLE,
                WS_VISIBLE | SS_LEFTNOWORDWRAP,
                0,
                125 + dy,
                150 + dx / 2,
                8,
                DialogStringOrId::None,
            ),
            item_atom(
                ATOM_CLASS_BUTTON,
                IDC_CHECK1,
                BS_AUTOCHECKBOX | WS_TABSTOP,
                180 + dx,
                110 + dy,
                118,
                10,
                DialogStringOrId::None,
            ),
            item_atom(
                ATOM_CLASS_STATIC,
                IDC_SPACEREQUIRED,
                WS_VISIBLE | SS_LEFTNOWORDWRAP,
                0,
                115 + dy,
                150 + dx / 2,
                8,
                DialogStringOrId::None,
            ),
            ltext(IDC_INTROTEXT, 0, 0, 300 + dx, 60 + dy, 0),
            item_atom(
                ATOM_CLASS_BUTTON,
                IDC_SELDIRTEXT,
                WS_VISIBLE | BS_GROUPBOX,
                0,
                70 + dy,
                300 + dx,
                35,
                DialogStringOrId::None,
            ),
        ],
    )
}

fn build_idd_selcom(dx: i16, dy: i16) -> DialogTemplate {
    let tree_dx = dx / 2;
    let desc_dx = dx - tree_dx;
    base_dialog(
        DS_CONTROL | WS_CHILD,
        300 + dx,
        140 + dy,
        vec![
            ltext(IDC_INTROTEXT, 0, 0, 300 + dx, 25, 0),
            item_atom(
                ATOM_CLASS_STATIC,
                IDC_TEXT1,
                WS_VISIBLE | SS_LEFTNOWORDWRAP,
                0,
                27,
                95,
                8,
                DialogStringOrId::None,
            ),
            item_atom(
                ATOM_CLASS_COMBOBOX,
                IDC_COMBO1,
                CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                102,
                25,
                98 + tree_dx,
                107 + dy,
                DialogStringOrId::None,
            ),
            ltext(IDC_TEXT2, 0, 40, 95, 65 + dy, 0),
            ltext(IDC_SPACEREQUIRED, 0, 115 + dy, 100, 18, 0),
            item_class(
                "SysTreeView32",
                IDC_TREE1,
                WS_VISIBLE
                    | TVS_HASBUTTONS
                    | TVS_HASLINES
                    | TVS_LINESATROOT
                    | TVS_DISABLEDRAGDROP
                    | WS_BORDER
                    | WS_TABSTOP,
                102,
                40,
                98 + tree_dx,
                95 + dy,
                DialogStringOrId::None,
            ),
            item_atom(
                ATOM_CLASS_BUTTON,
                IDC_MUI_DESC_FRAME,
                WS_VISIBLE | BS_GROUPBOX,
                210 + tree_dx,
                36,
                89 + desc_dx,
                99 + dy,
                DialogStringOrId::None,
            ),
            ltext(IDC_MUI_DESC_TEXT, 215 + tree_dx, 46, 78 + desc_dx, 84 + dy, 0),
        ],
    )
}

fn build_idd_instfiles(dx: i16, dy: i16) -> DialogTemplate {
    base_dialog(
        DS_CONTROL | WS_CHILD,
        300 + dx,
        140 + dy,
        vec![
            item_atom(
                ATOM_CLASS_BUTTON,
                IDC_SHOWDETAILS,
                WS_VISIBLE | BS_PUSHBUTTON,
                1,
                26,
                60,
                14,
                DialogStringOrId::None,
            ),
            item_class(
                "msctls_progress32",
                IDC_PROGRESS,
                WS_VISIBLE | WS_BORDER,
                0,
                10,
                300 + dx,
                11,
                DialogStringOrId::None,
            ),
            item_atom(
                ATOM_CLASS_STATIC,
                IDC_INTROTEXT,
                WS_VISIBLE | SS_LEFTNOWORDWRAP | SS_NOPREFIX,
                0,
                0,
                300 + dx,
                10,
                DialogStringOrId::None,
            ),
            item_class(
                "SysListView32",
                IDC_LIST1,
                LVS_REPORT | LVS_SINGLESEL | LVS_NOCOLUMNHEADER | WS_BORDER | WS_TABSTOP,
                0,
                25,
                300 + dx,
                110 + dy,
                DialogStringOrId::None,
            ),
        ],
    )
}

fn build_idd_uninst(dx: i16, dy: i16) -> DialogTemplate {
    base_dialog(
        DS_CONTROL | WS_CHILD,
        300 + dx,
        140 + dy,
        vec![
            ltext(IDC_UNINSTFROM, 0, 42, 60, 8, 0),
            item_atom(
                ATOM_CLASS_EDIT,
                IDC_EDIT1,
                WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL | ES_READONLY,
                65,
                40,
                234 + dx,
                12,
                DialogStringOrId::None,
            ),
            ltext(IDC_INTROTEXT, 0, 0, 300 + dx, 30, 0),
        ],
    )
}

fn build_idd_verify() -> DialogTemplate {
    base_dialog(
        DS_MODALFRAME | DS_CENTER | WS_POPUP,
        167,
        43,
        vec![
            item_atom(
                ATOM_CLASS_STATIC,
                IDC_STR,
                WS_VISIBLE | SS_CENTER,
                40,
                26,
                120,
                10,
                DialogStringOrId::None,
            ),
            item_atom(
                ATOM_CLASS_STATIC,
                0xFFFF,
                WS_VISIBLE | SS_ICON,
                10,
                11,
                21,
                20,
                DialogStringOrId::Id(IDI_ICON2),
            ),
            item_atom(
                ATOM_CLASS_STATIC,
                76,
                WS_VISIBLE | SS_CENTER,
                40,
                10,
                120,
                16,
                DialogStringOrId::Text("Please wait while Setup is loading...".to_string()),
            ),
        ],
    )
}

fn build_idd_welcome(dx: i16, dy: i16) -> DialogTemplate {
    // Full-window 331x193 MUI2 Welcome page (matches Welcome.nsh exact DLU coordinates!)
    base_dialog(
        DS_CONTROL | WS_CHILD,
        331 + dx,
        193 + dy,
        vec![
            item_atom(
                ATOM_CLASS_STATIC,
                IDC_WELCOME_IMAGE,
                WS_VISIBLE | SS_BITMAP,
                0,
                0,
                109,
                193 + dy,
                DialogStringOrId::None,
            ),
            ltext(IDC_WELCOME_TITLE, 120, 10, 195 + dx, 28, 0),
            ltext(IDC_INTROTEXT, 120, 45, 195 + dx, 130 + dy, 0),
        ],
    )
}

fn build_idd_finish(dx: i16, dy: i16) -> DialogTemplate {
    // Full-window 331x193 MUI2 Finish page (matches Finish.nsh exact DLU coordinates!)
    base_dialog(
        DS_CONTROL | WS_CHILD,
        331 + dx,
        193 + dy,
        vec![
            item_atom(
                ATOM_CLASS_STATIC,
                IDC_WELCOME_IMAGE,
                WS_VISIBLE | SS_BITMAP,
                0,
                0,
                109,
                193 + dy,
                DialogStringOrId::None,
            ),
            ltext(IDC_FINISH_TITLE, 120, 10, 195 + dx, 28, 0),
            ltext(IDC_INTROTEXT, 120, 45, 195 + dx, 40, 0),
            item_atom(
                ATOM_CLASS_BUTTON,
                IDC_FINISH_RUN,
                BS_AUTOCHECKBOX | WS_TABSTOP,
                120,
                90,
                195 + dx,
                10,
                DialogStringOrId::None,
            ),
            item_atom(
                ATOM_CLASS_BUTTON,
                IDC_FINISH_README,
                BS_AUTOCHECKBOX | WS_TABSTOP,
                120,
                110,
                195 + dx,
                10,
                DialogStringOrId::None,
            ),
            item_atom(
                ATOM_CLASS_STATIC,
                IDC_FINISH_LINK,
                SS_LEFT | SS_NOTIFY,
                120,
                175 + dy,
                195 + dx,
                10,
                DialogStringOrId::None,
            ),
        ],
    )
}

fn build_idd_custom_host(dx: i16, dy: i16) -> DialogTemplate {
    // Standard 300x140 MUI2 inner canvas (expanded when custom windowSize is set, and resized dynamically on WM_SIZE)
    base_dialog(DS_CONTROL | WS_CHILD, 300 + dx, 140 + dy, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mui2_dialogs_round_trip_cleanly_in_all_header_modes() {
        for mode in [
            Mui2HeaderMode::Icon,
            Mui2HeaderMode::BitmapLeft,
            Mui2HeaderMode::BitmapRight,
        ] {
            let dialogs = build_mui2_dialogs(mode);
            assert_eq!(dialogs.len(), 12);
            for (id, tpl) in dialogs {
                let bytes = tpl.to_bytes().expect("serialize MUI2 dialog");
                let parsed = DialogTemplate::parse(&bytes)
                    .unwrap_or_else(|e| panic!("failed to parse MUI2 dialog {id}: {e}"));
                assert_eq!(parsed, tpl, "dialog {id} round-trip mismatch");
            }
        }
    }

    #[test]
    fn mui2_idd_inst_has_exact_modern_dimensions_and_controls() {
        let inst = build_idd_inst(Mui2HeaderMode::Icon, 0, 0, false);
        assert_eq!((inst.width, inst.height), (331, 222));
        assert!(inst.get_item(IDC_BACK).is_some());
        assert!(inst.get_item(IDOK).is_some());
        assert!(inst.get_item(IDCANCEL).is_some());
        assert!(inst.get_item(IDC_MUI_FULLRECT).is_some());
        assert!(inst.get_item(IDC_MUI_HEADER_BG).is_some());
        assert!(inst.get_item(IDC_MUI_HEADER_TEXT).is_some());
        assert!(inst.get_item(IDC_MUI_HEADER_SUBTEXT).is_some());
        assert!(inst.get_item(IDC_MUI_HEADER_ICON).is_some());
        assert!(inst.get_item(IDC_MUI_BRANDING_BG).is_some());
        assert!(inst.get_item(IDC_VERSTR).is_some());

        let bmp = build_idd_inst(Mui2HeaderMode::BitmapLeft, 0, 0, false);
        assert!(bmp.get_item(IDC_MUI_HEADER_BMP).is_some());
        assert!(bmp.get_item(IDC_MUI_HEADER_ICON).is_none());

        let resized = build_idd_inst(Mui2HeaderMode::Icon, 80, 40, true);
        assert_eq!((resized.width, resized.height), (411, 262));
        assert_ne!(resized.style & WS_THICKFRAME, 0);
        assert_ne!(resized.style & WS_MAXIMIZEBOX, 0);
    }
}

//! Native pure-Rust Win32 `LangDLL` language selection modal dialog (zero external DLLs).
//!
//! Matches upstream `LangDLL::LangDialog`:
//! - Parses `Title`, `Text`, `Count` (`A` auto-count, `N` explicit count, `AF`/`NF` with font)
//!   and `(Name, LangID)` pairs from VM arguments or `nsis_stack`
//! - Auto-selects the best matching language in silent mode (zero modal UI)
//! - Maps Windows `LANGID` / codepage to the exact GDI `LOGFONTW.lfCharSet`
//! - Displays a crisp native Win32 modal `COMBOBOX` dialog returning the chosen `LANGID` or `"cancel"`

use std::mem::size_of;
use std::ptr::null_mut;

use rsis_core::vm::{UiBackdrop, UiCornerPreference};
use windows_sys::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, CreateSolidBrush, DeleteObject, GetDC, GetDeviceCaps, ReleaseDC, SetBkColor,
    SetBkMode, SetTextColor, HBRUSH, HDC, HFONT, LOGPIXELSY, TRANSPARENT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DialogBoxIndirectParamW, EndDialog, GetDlgItem, MapDialogRect, SendMessageW, SetWindowTextW,
    BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CBN_SELCHANGE, CBS_DROPDOWNLIST, CB_ADDSTRING, CB_ERR,
    CB_GETCURSEL, CB_SETCURSEL, DLGTEMPLATE, DS_CENTER, DS_MODALFRAME, GWLP_USERDATA, IDCANCEL,
    IDOK, STM_SETICON, WM_COMMAND, WM_CTLCOLORDLG, WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC,
    WM_DESTROY, WM_INITDIALOG, WM_SETFONT, WS_CAPTION, WS_CHILD, WS_POPUP, WS_SYSMENU, WS_TABSTOP,
    WS_VISIBLE, WS_VSCROLL,
};

const SS_ICON: u32 = 0x0000_0003;

use crate::d2d;
use crate::nsdialogs::parse_dec_i32;
use crate::state::{with_active_state, StubState};
use crate::tchar::{myitoa, to_wide};
use crate::vm::Value;

const IDC_LANG_COMBO: i32 = 1001;
const IDC_LANG_TEXT: i32 = 1002;
const IDC_LANG_ICON: i32 = 1003;

/// Single language choice entry for `LangDLL::LangDialog`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LangChoice {
    pub display_name: String,
    pub lang_id: u16,
    pub codepage: Option<u32>,
}

/// Parsed configuration for `LangDLL::LangDialog`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LangDialogConfig {
    pub title: String,
    pub prompt: String,
    pub font_name: Option<String>,
    pub font_size: Option<i32>,
    pub choices: Vec<LangChoice>,
}

/// Maps a Windows `LANGID` (primary language ID = `lang_id & 0x03FF`) to the matching Win32 GDI
/// font charset constant (`*_CHARSET`) for crisp multi-script rendering.
pub fn lang_id_to_charset(lang_id: u16) -> u8 {
    match lang_id {
        0x0804 | 0x1004 => 134, // GB2312_CHARSET (Simplified Chinese)
        0x0404 | 0x0C04 | 0x1404 => 136, // CHINESEBIG5_CHARSET (Traditional Chinese)
        _ => match lang_id & 0x03FF {
            0x01 => 178, // ARABIC_CHARSET
            0x08 => 161, // GREEK_CHARSET
            0x0D => 177, // HEBREW_CHARSET
            0x11 => 128, // SHIFTJIS_CHARSET (Japanese)
            0x12 => 129, // HANGEUL_CHARSET (Korean)
            0x1E => 222, // THAI_CHARSET
            0x1F => 162, // TURKISH_CHARSET
            0x2A => 163, // VIETNAMESE_CHARSET
            // Cyrillic (Russian, Ukrainian, Belarusian, Bulgarian, Serbian, Macedonian)
            0x19 | 0x22 | 0x23 | 0x02 | 0x2F => 204, // RUSSIAN_CHARSET
            // Central / Eastern European (Czech, Hungarian, Polish, Romanian, Slovak, Croatian, Slovenian)
            0x05 | 0x0E | 0x15 | 0x18 | 0x1B | 0x1A | 0x24 => 238, // EASTEUROPE_CHARSET
            // Baltic (Estonian, Latvian, Lithuanian)
            0x25..=0x27 => 186, // BALTIC_CHARSET
            _ => 1,                    // DEFAULT_CHARSET
        },
    }
}

/// Maps a Windows codepage number (e.g., `932`, `936`, `949`, `950`, `1250`..`1258`) to GDI charset.
pub fn codepage_to_charset(cp: u32) -> u8 {
    match cp {
        874 => 222,  // THAI_CHARSET
        932 => 128,  // SHIFTJIS_CHARSET
        936 => 134,  // GB2312_CHARSET
        949 => 129,  // HANGEUL_CHARSET
        950 => 136,  // CHINESEBIG5_CHARSET
        1250 => 238, // EASTEUROPE_CHARSET
        1251 => 204, // RUSSIAN_CHARSET
        1253 => 161, // GREEK_CHARSET
        1254 => 162, // TURKISH_CHARSET
        1255 => 177, // HEBREW_CHARSET
        1256 => 178, // ARABIC_CHARSET
        1257 => 186, // BALTIC_CHARSET
        1258 => 163, // VIETNAMESE_CHARSET
        _ => 1,      // DEFAULT_CHARSET
    }
}

/// Parses `LangDLL::LangDialog` arguments (`Title`, `Text`, `Count|A[C][F]|N[C][F]`, pairs...,
/// optional trailing `font_size font_face` when `F` flag is present).
pub fn parse_langdlg_args(raw: &[String]) -> LangDialogConfig {
    let title = raw
        .first()
        .cloned()
        .unwrap_or_else(|| String::from("Installer Language"));
    let prompt = raw
        .get(1)
        .cloned()
        .unwrap_or_else(|| String::from("Please select a language."));
    let count_tok = raw.get(2).map(String::as_str).unwrap_or("A");

    let upper = count_tok.to_ascii_uppercase();
    let has_font = upper.contains('F');
    let has_cp = upper.contains('C');
    let count_core: String = upper
        .chars()
        .filter(|&c| c != 'F' && c != 'C')
        .collect();
    let auto_count = count_core == "A" || count_core.is_empty();
    let explicit_count = if auto_count {
        usize::MAX
    } else {
        parse_dec_i32(&count_core).max(0) as usize
    };

    let mut idx = 3usize;
    let mut choices = Vec::new();
    let step = if has_cp { 3 } else { 2 };

    while idx + 1 < raw.len() && choices.len() < explicit_count {
        let name = &raw[idx];
        if auto_count && name.eq_ignore_ascii_case("A") {
            idx += 1;
            break;
        }
        if name.is_empty() {
            idx += 1;
            break;
        }
        let lid = parse_dec_i32(&raw[idx + 1]) as u16;
        let cp = if has_cp && idx + 2 < raw.len() {
            let v = parse_dec_i32(&raw[idx + 2]);
            (v > 0).then_some(v as u32)
        } else {
            None
        };
        choices.push(LangChoice {
            display_name: name.clone(),
            lang_id: lid,
            codepage: cp,
        });
        idx += step;
    }

    let (font_size, font_name) = if has_font && idx + 1 < raw.len() {
        let sz = parse_dec_i32(&raw[idx]);
        let face = raw[idx + 1].trim();
        (
            (sz > 0).then_some(sz),
            (!face.is_empty()).then(|| face.to_string()),
        )
    } else {
        (None, None)
    };

    LangDialogConfig {
        title,
        prompt,
        font_name,
        font_size,
        choices,
    }
}

/// Selects the best matching choice index for `current_lang_id` (exact -> primary -> index 0).
pub fn best_matching_lang_index(choices: &[LangChoice], current_lang_id: u16) -> Option<usize> {
    if choices.is_empty() {
        return None;
    }
    if let Some(i) = choices.iter().position(|c| c.lang_id == current_lang_id) {
        return Some(i);
    }
    let prim = current_lang_id & 0x03FF;
    if let Some(i) = choices.iter().position(|c| (c.lang_id & 0x03FF) == prim) {
        return Some(i);
    }
    Some(0)
}

struct LangModalCtx<'a> {
    cfg: &'a LangDialogConfig,
    default_idx: usize,
    chosen_idx: Option<usize>,
    hfont: HFONT,
    dpi: i32,
    dark_mode: bool,
    dark_bg_cr: u32,
    dark_fg_cr: u32,
    dark_bg_brush: HBRUSH,
}

unsafe fn create_lang_font(ctx: &LangModalCtx<'_>, choice_idx: usize) -> HFONT {
    let charset = ctx
        .cfg
        .choices
        .get(choice_idx)
        .map(|c| {
            c.codepage
                .map(codepage_to_charset)
                .unwrap_or_else(|| lang_id_to_charset(c.lang_id))
        })
        .unwrap_or(1);
    let pt = ctx.cfg.font_size.unwrap_or(9).clamp(6, 36);
    let height = -((pt * ctx.dpi + 36) / 72);
    let face_w = to_wide(ctx.cfg.font_name.as_deref().unwrap_or("MS Shell Dlg"));
    CreateFontW(
        height,
        0,
        0,
        0,
        400,
        0,
        0,
        0,
        charset as u32,
        0,
        0,
        0,
        0,
        face_w.as_ptr(),
    )
}

unsafe extern "system" fn lang_modal_proc(
    hwnd_dlg: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if u_msg == WM_INITDIALOG {
        let ctx_ptr = l_param as *mut LangModalCtx<'_>;
        if ctx_ptr.is_null() {
            return 1;
        }
        crate::ui::set_window_long_ptr(hwnd_dlg, GWLP_USERDATA, ctx_ptr as isize);
        let ctx = &mut *ctx_ptr;
        let title_w = to_wide(&ctx.cfg.title);
        SetWindowTextW(hwnd_dlg, title_w.as_ptr());

        let hinst = with_active_state(|s| s.hinstance).unwrap_or(null_mut());
        let hicon = with_active_state(|s| s.hicon()).unwrap_or(null_mut());

        // Compute DPI and DLU scale relative to the `196x76` dialog template.
        let hdc = GetDC(hwnd_dlg);
        ctx.dpi = if !hdc.is_null() {
            let d = GetDeviceCaps(hdc, LOGPIXELSY as i32);
            ReleaseDC(hwnd_dlg, hdc);
            d.max(96)
        } else {
            96
        };
        let mut dlu_unit = RECT {
            left: 0,
            top: 0,
            right: 100,
            bottom: 100,
        };
        MapDialogRect(hwnd_dlg, &mut dlu_unit);
        let sx = dlu_unit.right.max(100);
        let sy = dlu_unit.bottom.max(100);
        let dx = |dlu: i32| ((dlu as i64 * sx as i64 + 50) / 100) as i32;
        let dy = |dlu: i32| ((dlu as i64 * sy as i64 + 50) / 100) as i32;

        if ctx.dark_mode {
            let pal = d2d::UiThemePalette::for_mode(true, with_active_state(|s| s.lock_ui().accent_color).flatten());
            ctx.dark_bg_cr = d2d::rgb_to_colorref(pal.bg_rgb);
            ctx.dark_fg_cr = d2d::rgb_to_colorref(pal.text_rgb);
            ctx.dark_bg_brush = CreateSolidBrush(ctx.dark_bg_cr);
            d2d::allow_dark_mode_for_window(hwnd_dlg, true);
            d2d::apply_dwm_chrome(
                hwnd_dlg,
                true,
                UiBackdrop::None,
                UiCornerPreference::Default,
            );
        }

        let hfont = create_lang_font(ctx, ctx.default_idx);
        ctx.hfont = hfont;
        let hf = hfont as isize;
        let icon_sz = (32 * ctx.dpi + 48) / 96;

        let h_ico = crate::ui::create_child_ctrl(
            0,
            "STATIC",
            None,
            WS_CHILD | WS_VISIBLE | SS_ICON,
            dx(8),
            dy(8),
            icon_sz,
            icon_sz,
            hwnd_dlg,
            IDC_LANG_ICON,
            hinst,
            0,
        );
        if !h_ico.is_null() && !hicon.is_null() {
            SendMessageW(h_ico, STM_SETICON, hicon as usize, 0);
        }

        let _ = crate::ui::create_child_ctrl(
            0,
            "STATIC",
            Some(&ctx.cfg.prompt),
            WS_CHILD | WS_VISIBLE,
            dx(36),
            dy(8),
            dx(152),
            dy(18),
            hwnd_dlg,
            IDC_LANG_TEXT,
            hinst,
            hf,
        );

        let h_combo = crate::ui::create_child_ctrl(
            0,
            "COMBOBOX",
            None,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
            dx(36),
            dy(30),
            dx(152),
            dy(90),
            hwnd_dlg,
            IDC_LANG_COMBO,
            hinst,
            hf,
        );
        for choice in &ctx.cfg.choices {
            let nw = to_wide(&choice.display_name);
            SendMessageW(h_combo, CB_ADDSTRING, 0, nw.as_ptr() as LPARAM);
        }
        SendMessageW(h_combo, CB_SETCURSEL, ctx.default_idx, 0);

        let h_ok = crate::ui::create_child_ctrl(
            0,
            "BUTTON",
            Some("OK"),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            dx(82),
            dy(54),
            dx(50),
            dy(14),
            hwnd_dlg,
            IDOK,
            hinst,
            hf,
        );
        let h_cancel = crate::ui::create_child_ctrl(
            0,
            "BUTTON",
            Some("Cancel"),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
            dx(138),
            dy(54),
            dx(50),
            dy(14),
            hwnd_dlg,
            IDCANCEL,
            hinst,
            hf,
        );
        if ctx.dark_mode {
            d2d::apply_combobox_theme(h_combo, true);
            d2d::apply_control_theme(h_ok, true);
            d2d::apply_control_theme(h_cancel, true);
        }
        return 1;
    }

    if u_msg == WM_CTLCOLORDLG || u_msg == WM_CTLCOLORSTATIC || u_msg == WM_CTLCOLORLISTBOX {
        let ptr = crate::ui::get_window_long_ptr(hwnd_dlg, GWLP_USERDATA) as *mut LangModalCtx<'_>;
        if !ptr.is_null() && (*ptr).dark_mode && !(*ptr).dark_bg_brush.is_null() {
            let hdc = w_param as HDC;
            SetTextColor(hdc, (*ptr).dark_fg_cr);
            SetBkColor(hdc, (*ptr).dark_bg_cr);
            if u_msg == WM_CTLCOLORSTATIC {
                SetBkMode(hdc, TRANSPARENT as i32);
            }
            return (*ptr).dark_bg_brush as isize;
        }
    }

    if u_msg == WM_COMMAND {
        let id = (w_param & 0xFFFF) as i32;
        let code = ((w_param >> 16) & 0xFFFF) as u32;
        let ptr = crate::ui::get_window_long_ptr(hwnd_dlg, GWLP_USERDATA) as *mut LangModalCtx<'_>;
        if !ptr.is_null() && id == IDC_LANG_COMBO && code == CBN_SELCHANGE {
            let ctx = &mut *ptr;
            let h_combo = GetDlgItem(hwnd_dlg, IDC_LANG_COMBO);
            let sel = SendMessageW(h_combo, CB_GETCURSEL, 0, 0);
            if sel != CB_ERR as isize {
                let new_font = create_lang_font(ctx, sel as usize);
                if !new_font.is_null() {
                    let old = ctx.hfont;
                    ctx.hfont = new_font;
                    SendMessageW(h_combo, WM_SETFONT, new_font as usize, 1);
                    for ctl_id in [IDC_LANG_TEXT, IDOK, IDCANCEL] {
                        let h_ctl = GetDlgItem(hwnd_dlg, ctl_id);
                        if !h_ctl.is_null() {
                            SendMessageW(h_ctl, WM_SETFONT, new_font as usize, 1);
                        }
                    }
                    if !old.is_null() {
                        DeleteObject(old as _);
                    }
                }
            }
            return 1;
        }
        if id == IDOK || id == IDCANCEL {
            if !ptr.is_null() && id == IDOK {
                let h_combo = GetDlgItem(hwnd_dlg, IDC_LANG_COMBO);
                let sel = SendMessageW(h_combo, CB_GETCURSEL, 0, 0);
                if sel != CB_ERR as isize {
                    (*ptr).chosen_idx = Some(sel as usize);
                }
            }
            EndDialog(hwnd_dlg, id as isize);
            return 1;
        }
    }

    if u_msg == WM_DESTROY {
        let ptr = crate::ui::get_window_long_ptr(hwnd_dlg, GWLP_USERDATA) as *mut LangModalCtx<'_>;
        if !ptr.is_null() {
            if !(*ptr).hfont.is_null() {
                DeleteObject((*ptr).hfont as _);
                (*ptr).hfont = null_mut();
            }
            if !(*ptr).dark_bg_brush.is_null() {
                DeleteObject((*ptr).dark_bg_brush as _);
                (*ptr).dark_bg_brush = null_mut();
            }
        }
    }
    0
}

pub(crate) fn build_lang_modal_template() -> Vec<u32> {
    const DS_SETFONT: u32 = 0x0040;
    let face_w = to_wide("MS Shell Dlg");
    let tail_bytes = 6 + 2 + face_w.len() * 2;
    let total_bytes = size_of::<DLGTEMPLATE>() + tail_bytes;
    let words = total_bytes.div_ceil(size_of::<u32>());
    let mut buf = vec![0u32; words];
    let tpl = DLGTEMPLATE {
        style: WS_POPUP
            | WS_CAPTION
            | WS_SYSMENU
            | DS_MODALFRAME as u32
            | DS_CENTER as u32
            | DS_SETFONT,
        dwExtendedStyle: 0,
        cdit: 0,
        x: 0,
        y: 0,
        cx: 196,
        cy: 76,
    };
    unsafe {
        let base = buf.as_mut_ptr() as *mut u8;
        std::ptr::copy_nonoverlapping(
            &tpl as *const DLGTEMPLATE as *const u8,
            base,
            size_of::<DLGTEMPLATE>(),
        );
        // After DLGTEMPLATE: menu (u16=0), class (u16=0), title (u16=0), font_size (u16=8), face_w.
        let mut off = size_of::<DLGTEMPLATE>() + 6;
        let pt: u16 = 8;
        std::ptr::copy_nonoverlapping(pt.to_le_bytes().as_ptr(), base.add(off), 2);
        off += 2;
        std::ptr::copy_nonoverlapping(
            face_w.as_ptr() as *const u8,
            base.add(off),
            face_w.len() * 2,
        );
    }
    buf
}

/// Dispatches `LangDLL::LangDialog`.
pub fn dispatch_langdlg(state: &StubState, args: &[Value]) -> Value {
    let mut raw = Vec::new();
    if !args.is_empty() {
        for v in args {
            raw.push(v.to_string_val());
        }
    } else {
        // Pop Title, Text, Count, then pairs from `nsis_stack` matching LangDLL.dll.
        for _ in 0..3 {
            if let Some(s) = state.nsis_pop() {
                raw.push(s);
            }
        }
        if let Some(cnt_tok) = raw.get(2).cloned() {
            let upper = cnt_tok.to_ascii_uppercase();
            let has_font = upper.contains('F');
            let has_cp = upper.contains('C');
            let core: String = upper.chars().filter(|&c| c != 'F' && c != 'C').collect();
            let step = if has_cp { 3 } else { 2 };
            if core == "A" || core.is_empty() {
                while let Some(tok) = state.nsis_pop() {
                    if tok.eq_ignore_ascii_case("A") || tok.is_empty() {
                        raw.push(tok);
                        break;
                    }
                    raw.push(tok);
                    for _ in 1..step {
                        if let Some(p) = state.nsis_pop() {
                            raw.push(p);
                        }
                    }
                }
            } else {
                let n = parse_dec_i32(&core).max(0) as usize;
                for _ in 0..(n * step) {
                    if let Some(p) = state.nsis_pop() {
                        raw.push(p);
                    }
                }
            }
            if has_font {
                for _ in 0..2 {
                    if let Some(p) = state.nsis_pop() {
                        raw.push(p);
                    }
                }
            }
        }
    }

    let cfg = parse_langdlg_args(&raw);
    let cur_lang = parse_dec_i32(&state.language()) as u16;
    let Some(def_idx) = best_matching_lang_index(&cfg.choices, cur_lang) else {
        state.nsis_push(String::from("cancel"));
        return Value::Str(String::from("cancel"));
    };

    // Silent mode or single-choice fast path bypasses modal dialog cleanly.
    if state.exec_flags_snapshot().silent != 0 || cfg.choices.len() <= 1 || !state.is_gui_thread() {
        let picked = myitoa(cfg.choices[def_idx].lang_id as i32);
        state.nsis_push(picked.clone());
        return Value::Str(picked);
    }

    let tpl = build_lang_modal_template();
    let dark_mode = state.lock_ui().dark_mode;
    let mut ctx = LangModalCtx {
        cfg: &cfg,
        default_idx: def_idx,
        chosen_idx: None,
        hfont: null_mut(),
        dpi: 96,
        dark_mode,
        dark_bg_cr: 0,
        dark_fg_cr: 0,
        dark_bg_brush: null_mut(),
    };

    let ret = unsafe {
        DialogBoxIndirectParamW(
            state.hinstance,
            tpl.as_ptr() as *const DLGTEMPLATE,
            state.hwnd_parent(),
            Some(lang_modal_proc),
            &mut ctx as *mut LangModalCtx<'_> as LPARAM,
        )
    };

    let result_str = if ret == IDOK as isize {
        if let Some(idx) = ctx.chosen_idx.and_then(|i| cfg.choices.get(i)) {
            myitoa(idx.lang_id as i32)
        } else {
            String::from("cancel")
        }
    } else {
        String::from("cancel")
    };

    state.nsis_push(result_str.clone());
    Value::Str(result_str)
}

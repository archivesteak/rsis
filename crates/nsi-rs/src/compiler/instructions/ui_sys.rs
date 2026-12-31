//! UI, window/dialog, MessageBox, process execution, DLL call, shortcut, and OS info instructions.

use rsis_core::common::{
    BS_NULL, BS_SOLID, CC_BK, CC_BKB, CC_BK_SYS, CC_TEXT, CC_TEXT_SYS, COLOR_BTNFACE, CS_II_MAX,
    LASIM_IMAGE, LASIM_LR, OPAQUE, TRANSPARENT,
};
use crate::ir::{
    CtlColorsIr, DllCallMode, GetOsInfoOp, ImageControlTarget, ImageId, ImageType, IrInstruction,
    JumpTarget, MessageBoxFlags, MessageBoxReturn, SendMessageParam, ShowWindowCmd,
    ShowWindowState, StringExpr, WinVerField,
};
use crate::error::{NsiError, Result, SourceSpan};
use crate::lexer::{parse_int, LineParser};
use crate::tokens::TokenId;

use super::super::parse_helpers::{
    non_empty_opt, parse_ctl_color, parse_enum, parse_int_arg, parse_intx_arg,
    starts_with_ignore_ascii_case,
};
use super::super::NsiCompiler;

impl NsiCompiler {
    pub(super) fn execute_ui_sys_token(
        &mut self,
        id: TokenId,
        line: &mut LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        match id {
            TokenId::DetailPrint => {
                self.emit_inst(
                    IrInstruction::DetailPrint {
                        text: StringExpr::new(line.get_str(1)),
                        update_flag: None,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::BringToFront => {
                // C1: Emit a single `IrInstruction::BringToFront` (`compiler` expands to ShowWindow + BringToFront).
                self.emit_inst(IrInstruction::BringToFront, false);
                Ok(())
            }
            TokenId::HideWindow => {
                self.emit_inst(
                    IrInstruction::ShowWindow {
                        hwnd: StringExpr::new("$HWNDPARENT"),
                        state: ShowWindowState::Cmd(ShowWindowCmd::Hide),
                        is_hide_window: true,
                        enable_window: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ShowWindow => {
                let state_raw = line.get_str(2);
                let state = if let Some(cmd) = ShowWindowCmd::parse_nsis(state_raw) {
                    ShowWindowState::Cmd(cmd)
                } else if let Some(cmd) = parse_int(state_raw).and_then(ShowWindowCmd::from_i32) {
                    ShowWindowState::Cmd(cmd)
                } else {
                    ShowWindowState::Expr(StringExpr::new(state_raw))
                };
                self.emit_inst(
                    IrInstruction::ShowWindow {
                        hwnd: StringExpr::new(line.get_str(1)),
                        state,
                        is_hide_window: false,
                        enable_window: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::EnableWindow => {
                self.emit_inst(
                    IrInstruction::ShowWindow {
                        hwnd: StringExpr::new(line.get_str(1)),
                        state: ShowWindowState::Expr(StringExpr::new(line.get_str(2))),
                        is_hide_window: false,
                        enable_window: true,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetDetailsView => {
                let show = parse_enum(
                    line,
                    1,
                    &[("hide", false), ("show", true)],
                    span,
                    "SetDetailsView",
                )?;
                self.emit_inst(
                    IrInstruction::SetDetailsView {
                        list_action: if show {
                            ShowWindowCmd::ShowNa
                        } else {
                            ShowWindowCmd::Hide
                        },
                        button_action: if show {
                            ShowWindowCmd::Hide
                        } else {
                            ShowWindowCmd::ShowNa
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::MessageBox => self.handle_message_box(line, span),
            TokenId::FindWindow => {
                let output = self.parse_writable_var(line, 1, span, "FindWindow")?;
                self.emit_inst(
                    IrInstruction::FindWindow {
                        output,
                        class: StringExpr::new(line.get_str(2)),
                        title: non_empty_opt(line.get_str(3)).map(StringExpr::new),
                        parent: non_empty_opt(line.get_str(4)).map(StringExpr::new),
                        after: non_empty_opt(line.get_str(5)).map(StringExpr::new),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SendMessage => self.handle_send_message(line, span),
            TokenId::IsWindow => {
                let if_window = self.parse_jump_target(line, 2, span, "IsWindow")?;
                let if_not_window = if line.num_tokens() >= 4 {
                    self.parse_jump_target(line, 3, span, "IsWindow")?
                } else {
                    JumpTarget::Next
                };
                self.emit_inst(
                    IrInstruction::IsWindow {
                        hwnd: StringExpr::new(line.get_str(1)),
                        if_window,
                        if_not_window,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetDlgItem => {
                let output = self.parse_writable_var(line, 1, span, "GetDlgItem")?;
                self.emit_inst(
                    IrInstruction::GetDlgItem {
                        output,
                        dialog: StringExpr::new(line.get_str(2)),
                        item_id: StringExpr::new(line.get_str(3)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetCtlColors => self.handle_set_ctl_colors(line, span),
            TokenId::SetBrandingImage => self.handle_set_branding_image(line, span),
            TokenId::LoadAndSetImage => self.handle_load_and_set_image(line, span),
            TokenId::CreateFont => self.handle_create_font(line, span),
            TokenId::Exec => {
                self.emit_inst(
                    IrInstruction::Execute {
                        command_line: StringExpr::new(line.get_str(1)),
                        wait: false,
                        exit_code_output: None,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ExecWait => {
                let exit_code_output = if line.num_tokens() >= 3 && !line.get_str(2).is_empty() {
                    Some(self.parse_writable_var(line, 2, span, "ExecWait")?)
                } else {
                    None
                };
                self.emit_inst(
                    IrInstruction::Execute {
                        command_line: StringExpr::new(line.get_str(1)),
                        wait: true,
                        exit_code_output,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ExecShell | TokenId::ExecShellWait => {
                self.handle_exec_shell(id == TokenId::ExecShellWait, line, span)
            }
            TokenId::RegDll | TokenId::UnRegDll | TokenId::CallInstDll => {
                self.handle_dll_call(id, line, span)
            }
            TokenId::CreateShortcut => self.handle_create_shortcut(line, span),
            TokenId::GetFullPathName => {
                let mut idx = 1usize;
                let mut short_name = false;
                if line.get_str(1).eq_ignore_ascii_case("/SHORT") {
                    short_name = true;
                    idx = 2;
                }
                if idx + 2 != line.num_tokens() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "GetFullPathName",
                        "expected [/SHORT] output path",
                    ));
                }
                let output = self.parse_writable_var(line, idx, span, "GetFullPathName")?;
                self.emit_inst(
                    IrInstruction::GetFullPathName {
                        output,
                        input: StringExpr::new(line.get_str(idx + 1)),
                        short_name,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SearchPath => {
                let output = self.parse_writable_var(line, 1, span, "SearchPath")?;
                self.emit_inst(
                    IrInstruction::SearchPath {
                        output,
                        filename: StringExpr::new(line.get_str(2)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetTempFileName => {
                let output = self.parse_writable_var(line, 1, span, "GetTempFileName")?;
                let base_dir = if line.num_tokens() >= 3 && !line.get_str(2).is_empty() {
                    StringExpr::new(line.get_str(2))
                } else {
                    StringExpr::new("$TEMP")
                };
                self.emit_inst(IrInstruction::GetTempFileName { output, base_dir }, false);
                Ok(())
            }
            TokenId::GetKnownFolderPath => {
                let output = self.parse_writable_var(line, 1, span, "GetKnownFolderPath")?;
                self.emit_inst(
                    IrInstruction::GetOsInfo {
                        output,
                        op: GetOsInfoOp::KnownFolderPath {
                            folder_id: StringExpr::new(line.get_str(2)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetWinVer => {
                let output = self.parse_writable_var(line, 1, span, "GetWinVer")?;
                let field = parse_enum(
                    line,
                    2,
                    &[
                        ("major", WinVerField::Major),
                        ("minor", WinVerField::Minor),
                        ("build", WinVerField::Build),
                        ("servicepack", WinVerField::ServicePack),
                        ("product", WinVerField::Product),
                        ("ntddimajmin", WinVerField::NtddiMajMin),
                    ],
                    span,
                    "GetWinVer",
                )?;
                self.emit_inst(
                    IrInstruction::GetOsInfo {
                        output,
                        op: GetOsInfoOp::WinVer(field),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ReadMemory => {
                let output = self.parse_writable_var(line, 1, span, "ReadMemory")?;
                self.emit_inst(
                    IrInstruction::GetOsInfo {
                        output,
                        op: GetOsInfoOp::ReadMemory {
                            address: StringExpr::new(line.get_str(2)),
                            spec: StringExpr::new(line.get_str(3)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            _ => Err(NsiError::InvalidCommand {
                span: span.clone(),
                command: line.get_str(0).to_string(),
            }),
        }
    }

    fn handle_message_box(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut flags = MessageBoxFlags(0);
        for part in line.get_str(1).split('|') {
            let f = match part.trim().to_ascii_uppercase().as_str() {
                "MB_OK" => MessageBoxFlags::MB_OK,
                "MB_OKCANCEL" => MessageBoxFlags::MB_OKCANCEL,
                "MB_ABORTRETRYIGNORE" => MessageBoxFlags::MB_ABORTRETRYIGNORE,
                "MB_YESNOCANCEL" => MessageBoxFlags::MB_YESNOCANCEL,
                "MB_YESNO" => MessageBoxFlags::MB_YESNO,
                "MB_RETRYCANCEL" => MessageBoxFlags::MB_RETRYCANCEL,
                "MB_ICONSTOP" => MessageBoxFlags::MB_ICONSTOP,
                "MB_ICONQUESTION" => MessageBoxFlags::MB_ICONQUESTION,
                "MB_ICONEXCLAMATION" => MessageBoxFlags::MB_ICONEXCLAMATION,
                "MB_ICONINFORMATION" => MessageBoxFlags::MB_ICONINFORMATION,
                "MB_USERICON" => MessageBoxFlags::MB_USERICON,
                "MB_DEFBUTTON1" => MessageBoxFlags::MB_DEFBUTTON1,
                "MB_DEFBUTTON2" => MessageBoxFlags::MB_DEFBUTTON2,
                "MB_DEFBUTTON3" => MessageBoxFlags::MB_DEFBUTTON3,
                "MB_DEFBUTTON4" => MessageBoxFlags::MB_DEFBUTTON4,
                "MB_SETFOREGROUND" => MessageBoxFlags::MB_SETFOREGROUND,
                "MB_TOPMOST" => MessageBoxFlags::MB_TOPMOST,
                "MB_RIGHT" => MessageBoxFlags::MB_RIGHT,
                "MB_RTLREADING" => MessageBoxFlags::MB_RTLREADING,
                _ => {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "MessageBox",
                        format!("unknown flag '{part}'"),
                    ));
                }
            };
            flags |= f;
        }

        let text = StringExpr::new(line.get_str(2));
        let mut idx = 3usize;
        let mut silent_default = None;

        if idx < line.num_tokens() {
            if line.get_str(idx).eq_ignore_ascii_case("/SD") {
                if idx + 1 >= line.num_tokens() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "MessageBox",
                        "/SD requires a return identifier",
                    ));
                }
                let sd_str = line.get_str(idx + 1);
                // Reject `/SD 0` (`script.cpp:3233`)
                if sd_str == "0" {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "MessageBox",
                        "/SD cannot be 0",
                    ));
                }
                let sd = MessageBoxReturn::parse_nsis(sd_str).ok_or_else(|| {
                    NsiError::invalid_arg(
                        span.clone(),
                        "MessageBox",
                        format!("invalid /SD return value '{sd_str}'"),
                    )
                })?;
                silent_default = Some(sd);
                idx += 2;
            } else if line.num_tokens() > 7 {
                // `script.cpp:3237`: max 6 args (7 tokens) without `/SD`
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "MessageBox".into(),
                    expected: "2..=6".into(),
                    actual: line.num_tokens() - 1,
                });
            }
        }

        let mut on_return1 = None;
        let mut on_return2 = None;

        if idx < line.num_tokens() {
            if idx + 1 >= line.num_tokens() {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "MessageBox",
                    "return check requires a jump target label",
                ));
            }
            let ret1_str = line.get_str(idx);
            let jump1 = self.parse_jump_target(line, idx + 1, span, "MessageBox")?;
            if ret1_str != "0" {
                let ret1 = MessageBoxReturn::parse_nsis(ret1_str).ok_or_else(|| {
                    NsiError::invalid_arg(
                        span.clone(),
                        "MessageBox",
                        format!("invalid return id '{ret1_str}'"),
                    )
                })?;
                on_return1 = Some((ret1, jump1));
            }
            idx += 2;

            if idx < line.num_tokens() {
                if idx + 1 >= line.num_tokens() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "MessageBox",
                        "second return check requires a jump target label",
                    ));
                }
                let ret2_str = line.get_str(idx);
                let jump2 = self.parse_jump_target(line, idx + 1, span, "MessageBox")?;
                if ret2_str != "0" {
                    let ret2 = MessageBoxReturn::parse_nsis(ret2_str).ok_or_else(|| {
                        NsiError::invalid_arg(
                            span.clone(),
                            "MessageBox",
                            format!("invalid return id '{ret2_str}'"),
                        )
                    })?;
                    on_return2 = Some((ret2, jump2));
                }
            }
        }

        self.emit_inst(
            IrInstruction::MessageBox {
                flags,
                text,
                silent_default,
                on_return1,
                on_return2,
            },
            false,
        );
        Ok(())
    }

    fn handle_send_message(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        for i in 1..=4 {
            if line.get_str(i).starts_with('/') {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SendMessage",
                    format!("unexpected switch '{}'", line.get_str(i)),
                ));
            }
        }
        let mut idx = 5usize;
        let output = if idx < line.num_tokens() {
            if let Some(var) = self.try_parse_writable_var(line.get_str(idx)) {
                idx += 1;
                Some(var)
            } else {
                None
            }
        } else {
            None
        };
        let timeout_ms = if idx < line.num_tokens()
            && starts_with_ignore_ascii_case(line.get_str(idx), "/TIMEOUT=")
        {
            let val_str = &line.get_str(idx)[9..];
            idx += 1;
            let val = parse_int(val_str).ok_or_else(|| {
                NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "SendMessage".into(),
                    value: val_str.to_string(),
                }
            })?;
            if val < 0 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SendMessage",
                    format!("/TIMEOUT={val} cannot be negative"),
                ));
            }
            Some(val as u32)
        } else {
            None
        };
        if idx < line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SendMessage",
                format!("unexpected extra argument '{}'", line.get_str(idx)),
            ));
        }

        let parse_param = |raw: &str| {
            if let Some(rest) = raw.strip_prefix("STR:") {
                SendMessageParam::Str(StringExpr::new(rest))
            } else {
                SendMessageParam::Int(StringExpr::new(raw))
            }
        };

        self.emit_inst(
            IrInstruction::SendMessage {
                output,
                hwnd: StringExpr::new(line.get_str(1)),
                msg: StringExpr::new(line.get_str(2)),
                wparam: parse_param(line.get_str(3)),
                lparam: parse_param(line.get_str(4)),
                timeout_ms,
            },
            false,
        );
        Ok(())
    }

    fn handle_set_ctl_colors(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let hwnd = StringExpr::new(line.get_str(1));
        let mut a = 2usize;
        let ctok = line.num_tokens();
        let is_branding = line.get_str(2).eq_ignore_ascii_case("/BRANDING");
        let is_reset = line.get_str(2).eq_ignore_ascii_case("/RESET");
        if is_branding {
            a = 3;
        } else if is_reset {
            if ctok != 3 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "SetCtlColors".into(),
                    expected: "2".into(),
                    actual: ctok - 1,
                });
            }
            a = 4;
        } else if ctok == 5 {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: "SetCtlColors".into(),
                expected: "3".into(),
                actual: 4,
            });
        }

        let colors = if is_reset {
            CtlColorsIr::reset()
        } else {
            let mut c = CtlColorsIr {
                text: 0,
                background: 0,
                brush_style: BS_SOLID,
                bk_mode: OPAQUE,
                flags: 0,
            };
            let bg_str = line.get_str(a + 1);
            if bg_str.eq_ignore_ascii_case("transparent") {
                c.flags |= CC_BKB;
                c.brush_style = BS_NULL;
                c.bk_mode = TRANSPARENT;
            } else if !bg_str.is_empty() {
                c.flags |= CC_BK | CC_BKB;
                c.background = parse_ctl_color(bg_str, &mut c.flags, CC_BK_SYS, span)?;
            }
            let fg_str = line.get_str(a);
            if !fg_str.is_empty() {
                c.flags |= CC_TEXT;
                c.text = parse_ctl_color(fg_str, &mut c.flags, CC_TEXT_SYS, span)?;
            }
            if is_branding {
                c.flags |= CC_BK | CC_BKB | CC_TEXT;
                c.brush_style = BS_NULL;
                c.bk_mode = OPAQUE;
                if bg_str.is_empty() {
                    c.background = COLOR_BTNFACE as u32;
                    c.flags |= CC_BK_SYS;
                }
                if fg_str.is_empty() {
                    c.text = COLOR_BTNFACE as u32;
                    c.flags |= CC_TEXT_SYS;
                }
            }
            c
        };

        let colors_index = self.cur_program_mut().add_ctl_colors(colors);
        self.emit_inst(IrInstruction::SetCtlColors { hwnd, colors_index }, false);
        Ok(())
    }

    fn handle_set_branding_image(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut img_id: Option<u16> = None;
        let mut resize = false;
        let mut bmp: Option<String> = None;

        for i in 1..line.num_tokens() {
            let tok = line.get_str(i);
            if starts_with_ignore_ascii_case(tok, "/IMGID=") {
                let raw_id = &tok[7..];
                let parsed = parse_int(raw_id).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "SetBrandingImage".into(),
                    value: raw_id.to_string(),
                })?;
                let id_u16 = u16::try_from(parsed).map_err(|_| {
                    NsiError::invalid_arg(
                        span.clone(),
                        "SetBrandingImage",
                        format!("/IMGID={parsed} out of u16 range (0..=65535)"),
                    )
                })?;
                img_id = Some(id_u16);
            } else if tok.eq_ignore_ascii_case("/RESIZETOFIT") {
                resize = true;
            } else if bmp.is_none() {
                bmp = Some(tok.to_string());
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetBrandingImage",
                    format!("unexpected parameter '{tok}'"),
                ));
            }
        }

        let bmp = bmp.ok_or_else(|| {
            NsiError::invalid_arg(span.clone(), "SetBrandingImage", "missing bitmap path")
        })?;

        let control = match img_id {
            Some(id) if id != 0 => ImageControlTarget::DlgItemId(id),
            _ => {
                if !self.branding_image_found {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "SetBrandingImage",
                        "no branding image found in chosen UI (specify /IMGID= or AddBrandingImage)",
                    ));
                }
                ImageControlTarget::DefaultBrandingImage
            }
        };

        self.emit_inst(
            IrInstruction::LoadAndSetImage {
                control,
                image_type: ImageType::Bitmap,
                lr_flags: 0x0010, // LR_LOADFROMFILE
                image_id: ImageId::String(StringExpr::new(bmp)),
                exe_resource: false,
                fit_width: resize,
                fit_height: resize,
                output: None,
            },
            false,
        );
        Ok(())
    }

    fn handle_load_and_set_image(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut tidx = 1usize;
        let mut is_hwnd = true;
        let mut exe_resource = false;
        let mut is_string_id = false;
        let mut fit_width = false;
        let mut fit_height = false;

        while tidx < line.num_tokens() {
            let tok = line.get_str(tidx);
            if tok.eq_ignore_ascii_case("/EXERESOURCE") {
                exe_resource = true;
            } else if tok.eq_ignore_ascii_case("/STRINGID") {
                is_string_id = true;
            } else if tok.eq_ignore_ascii_case("/RESIZETOFIT") {
                fit_width = true;
                fit_height = true;
            } else if tok.eq_ignore_ascii_case("/RESIZETOFITWIDTH") {
                fit_width = true;
            } else if tok.eq_ignore_ascii_case("/RESIZETOFITHEIGHT") {
                fit_height = true;
            } else if tok.eq_ignore_ascii_case("/GETDLGITEM") {
                is_hwnd = false;
            } else if tok.starts_with('/') {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "LoadAndSetImage",
                    format!("unknown switch '{tok}'"),
                ));
            } else {
                break;
            }
            tidx += 1;
        }

        if tidx + 4 > line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "LoadAndSetImage",
                "expected ctrl imagetype lrflags imageid [output]",
            ));
        }

        let control = if is_hwnd {
            ImageControlTarget::Hwnd(StringExpr::new(line.get_str(tidx)))
        } else {
            let raw_ctrl = parse_int_arg(line, tidx, span, "LoadAndSetImage")?;
            let ctrl_id = u16::try_from(raw_ctrl).map_err(|_| {
                NsiError::invalid_arg(
                    span.clone(),
                    "LoadAndSetImage",
                    format!("control ID {raw_ctrl} out of u16 range (0..=65535)"),
                )
            })?;
            ImageControlTarget::DlgItemId(ctrl_id)
        };

        let img_type_raw =
            parse_int_arg(line, tidx + 1, span, "LoadAndSetImage")? as u32 & LASIM_IMAGE;
        let image_type = match img_type_raw {
            1 => ImageType::Icon,
            2 => ImageType::Cursor,
            _ => ImageType::Bitmap,
        };

        let lr_flags = parse_intx_arg(line, tidx + 2, span, "LoadAndSetImage")? as u32 & LASIM_LR;

        let image_id = if is_string_id {
            ImageId::String(StringExpr::new(line.get_str(tidx + 3)))
        } else {
            let raw_img = parse_int_arg(line, tidx + 3, span, "LoadAndSetImage")?;
            let img_u16 = u16::try_from(raw_img).map_err(|_| {
                NsiError::invalid_arg(
                    span.clone(),
                    "LoadAndSetImage",
                    format!("image ID {raw_img} out of u16 range (0..=65535)"),
                )
            })?;
            ImageId::ResourceId(img_u16)
        };

        let output = if tidx + 4 < line.num_tokens() && !line.get_str(tidx + 4).is_empty() {
            Some(self.parse_writable_var(line, tidx + 4, span, "LoadAndSetImage")?)
        } else {
            None
        };

        self.emit_inst(
            IrInstruction::LoadAndSetImage {
                control,
                image_type,
                lr_flags,
                image_id,
                exe_resource,
                fit_width,
                fit_height,
                output,
            },
            false,
        );
        Ok(())
    }

    fn handle_create_font(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let output = self.parse_writable_var(line, 1, span, "CreateFont")?;
        let face_name = StringExpr::new(line.get_str(2));
        let mut height = None;
        let mut weight = None;
        let mut italic = false;
        let mut underline = false;
        let mut strike_out = false;

        for i in 3..line.num_tokens() {
            let tok = line.get_str(i);
            if tok.starts_with('/') {
                if tok.eq_ignore_ascii_case("/ITALIC") {
                    italic = true;
                } else if tok.eq_ignore_ascii_case("/UNDERLINE") {
                    underline = true;
                } else if tok.eq_ignore_ascii_case("/STRIKE") {
                    strike_out = true;
                } else {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "CreateFont",
                        format!("unknown switch '{tok}'"),
                    ));
                }
            } else if height.is_none() {
                height = Some(StringExpr::new(tok));
            } else if weight.is_none() {
                weight = Some(StringExpr::new(tok));
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "CreateFont",
                    format!("unexpected extra parameter '{tok}'"),
                ));
            }
        }

        self.emit_inst(
            IrInstruction::CreateFont {
                output,
                face_name,
                height,
                weight,
                italic,
                underline,
                strike_out,
            },
            false,
        );
        Ok(())
    }

    fn handle_exec_shell(
        &mut self,
        wait: bool,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let cmd = if wait { "ExecShellWait" } else { "ExecShell" };
        let mut to = 0usize;
        let mut see_mask_flags = 0u32;
        let mut allow_error_ui = false;

        loop {
            let tok = line.get_str(to + 1);
            if tok.eq_ignore_ascii_case("/ALLOWERRORUI") {
                // C10: Dedicated `allow_error_ui` flag (NOT `0x0100` in `see_mask_flags`).
                allow_error_ui = true;
                to += 1;
                continue;
            }
            let flag_bit = match tok.to_ascii_uppercase().as_str() {
                "/INVOKEIDLIST" => Some(0x0000_000Cu32),
                "/CONNECTNETDRV" => Some(0x0000_0080),
                "/DOENVSUBST" => Some(0x0000_0200),
                "/NOIDLIST" => Some(0x0000_1000),
                "/NOCONSOLE" => Some(0x0000_8000),
                "/NOZONECHECKS" => Some(0x0080_0000),
                "/WAITFORINPUTIDLE" => Some(0x0200_0000),
                "/LOGUSAGE" => Some(0x0400_0000),
                "/ASYNCOK" => Some(0x0010_0000),
                _ => None,
            };
            if let Some(bit) = flag_bit {
                see_mask_flags |= bit;
                to += 1;
            } else if tok.starts_with('/') {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    cmd,
                    format!("unknown switch '{tok}'"),
                ));
            } else {
                break;
            }
        }

        if line.num_tokens() < to + 3 {
            return Err(NsiError::invalid_arg(
                span.clone(),
                cmd,
                "expected verb and file",
            ));
        }
        if line.num_tokens() > to + 5 {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: cmd.into(),
                expected: "2..=4".into(),
                actual: line.num_tokens().saturating_sub(to + 1),
            });
        }

        let verb = StringExpr::new(line.get_str(to + 1));
        let file = StringExpr::new(line.get_str(to + 2));
        let parameters = non_empty_opt(line.get_str(to + 3)).map(StringExpr::new);
        let show_cmd = if line.num_tokens() > to + 4 && !line.get_str(to + 4).is_empty() {
            let sc_str = line.get_str(to + 4);
            ShowWindowCmd::parse_nsis(sc_str).ok_or_else(|| {
                NsiError::invalid_arg(
                    span.clone(),
                    cmd,
                    format!("unknown show mode '{sc_str}'"),
                )
            })?
        } else {
            ShowWindowCmd::ShowNormal
        };

        self.emit_inst(
            IrInstruction::ShellExec {
                verb,
                file,
                parameters,
                show_cmd,
                wait,
                see_mask_flags,
                allow_error_ui,
            },
            false,
        );
        Ok(())
    }

    fn handle_dll_call(
        &mut self,
        id: TokenId,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let dll_path = StringExpr::new(line.get_str(1));
        match id {
            TokenId::UnRegDll => {
                self.emit_inst(
                    IrInstruction::RegisterDll {
                        dll_path,
                        function: StringExpr::new("DllUnregisterServer"),
                        mode: DllCallMode::Unregister,
                        no_unload: false,
                        use_loaded_module: false,
                    },
                    false,
                );
            }
            TokenId::RegDll => {
                let func = if line.num_tokens() >= 3 && !line.get_str(2).is_empty() {
                    line.get_str(2)
                } else {
                    "DllRegisterServer"
                };
                self.emit_inst(
                    IrInstruction::RegisterDll {
                        dll_path,
                        function: StringExpr::new(func),
                        mode: DllCallMode::Register,
                        no_unload: false,
                        use_loaded_module: false,
                    },
                    false,
                );
            }
            TokenId::CallInstDll => {
                return Err(NsiError::Plugin {
                    span: span.clone(),
                    message: format!(
                        "CallInstDLL '{}' is not supported in RSIS; external NSIS plugin DLLs have been removed in favor of built-in zero-DLL native plugins (nsDialogs, StartMenu, LangDLL, UserInfo, and allowlisted System::Call intrinsics)",
                        dll_path.as_str()
                    ),
                });
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn handle_create_shortcut(&mut self, line: &mut LineParser, span: &SourceSpan) -> Result<()> {
        let mut no_working_dir = false;
        if line.get_str(1).eq_ignore_ascii_case("/NoWorkingDir") {
            no_working_dir = true;
            line.eat_token();
        }
        if line.num_tokens() < 3 || line.num_tokens() > 9 {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: "CreateShortcut".into(),
                expected: "2..=8".into(),
                actual: line.num_tokens().saturating_sub(1),
            });
        }

        let link_path = StringExpr::new(line.get_str(1));
        let target_path = StringExpr::new(line.get_str(2));
        let parameters = non_empty_opt(line.get_str(3)).map(StringExpr::new);
        let icon_file = non_empty_opt(line.get_str(4)).map(StringExpr::new);

        let icon_index: u16 = if line.num_tokens() > 5 && !line.get_str(5).is_empty() {
            let idx = parse_int_arg(line, 5, span, "CreateShortcut")?;
            if idx < 0 || (idx as u32) > CS_II_MAX {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "CreateShortcut",
                    format!("icon index {idx} out of range 0..={CS_II_MAX}"),
                ));
            }
            idx as u16
        } else {
            0
        };

        let show_cmd = if line.num_tokens() > 6 && !line.get_str(6).is_empty() {
            Some(parse_enum(
                line,
                6,
                &[
                    ("SW_SHOWNORMAL", ShowWindowCmd::ShowNormal),
                    ("SW_SHOWMAXIMIZED", ShowWindowCmd::ShowMaximized),
                    ("SW_SHOWMINIMIZED", ShowWindowCmd::ShowMinNoActive),
                ],
                span,
                "CreateShortcut",
            )?)
        } else {
            None
        };

        let mut hotkey: u16 = 0;
        if line.num_tokens() > 7 && !line.get_str(7).is_empty() {
            let hk = line.get_str(7).to_ascii_uppercase();
            if hk.contains("ALT|") {
                hotkey |= 0x04 << 8; // HOTKEYF_ALT
            }
            if hk.contains("CONTROL|") {
                hotkey |= 0x02 << 8; // HOTKEYF_CONTROL
            }
            if hk.contains("EXT|") {
                hotkey |= 0x08 << 8; // HOTKEYF_EXT
            }
            if hk.contains("SHIFT|") {
                hotkey |= 0x01 << 8; // HOTKEYF_SHIFT
            }
            let key_part = hk.rsplit('|').next().unwrap_or("");
            if let Some(fnum) = key_part.strip_prefix('F').filter(|s| !s.is_empty()) {
                if let Ok(n) = fnum.parse::<u16>() {
                    if (1..=24).contains(&n) {
                        hotkey |= 0x70 - 1 + n; // VK_F1 = 0x70
                    } else {
                        self.pp.emit_warning(
                            Some(6018),
                            format!("CreateShortcut: F-key \"{key_part}\" out of range"),
                            Some(span.clone()),
                        )?;
                    }
                } else {
                    self.pp.emit_warning(
                        Some(6018),
                        format!("CreateShortcut: unrecognized hotkey \"{key_part}\""),
                        Some(span.clone()),
                    )?;
                }
            } else if key_part.len() == 1
                && (key_part.as_bytes()[0].is_ascii_uppercase()
                    || key_part.as_bytes()[0].is_ascii_digit())
            {
                hotkey |= key_part.as_bytes()[0] as u16;
            } else if !key_part.is_empty() {
                if key_part.is_ascii() {
                    hotkey |= key_part.as_bytes()[0] as u16;
                }
                self.pp.emit_warning(
                    Some(6018),
                    format!("CreateShortcut: unrecognized hotkey \"{key_part}\""),
                    Some(span.clone()),
                )?;
            }
        }

        let description = non_empty_opt(line.get_str(8)).map(StringExpr::new);

        self.emit_inst(
            IrInstruction::CreateShortcut {
                link_path,
                target_path,
                parameters,
                icon_file,
                icon_index,
                show_cmd,
                hotkey,
                description,
                no_working_dir,
            },
            false,
        );
        Ok(())
    }
}

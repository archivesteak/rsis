//! UI, branding, dialog, license, font, button-text, and `InstType` attribute handlers.

use std::path::{Path, PathBuf};

use pe_rs::{
    BrandingPosition, DialogTemplate, ResourceEditor, ANY_LANG_ID, IDD_DIR, IDD_INST,
    IDD_INSTFILES, IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB, IDD_SELCOM, IDD_UNINST,
    IDD_VERIFY, RT_DIALOG,
};
use rsis_core::common::{
    BgFont, FW_NORMAL, NSIS_MAX_INST_TYPES, PF_LICENSE_FORCE_SELECTION,
    PF_LICENSE_NO_FORCE_SELECTION,
};

use crate::compiler::parse_helpers::{
    non_empty_opt, parse_enum, parse_int_arg, parse_lang_id, parse_layout_unit,
    starts_with_ignore_ascii_case,
};
use crate::compiler::NsiCompiler;
use crate::error::{NsiError, Result, SourceSpan};
use crate::ir::{
    colorref_rgb, BgGradientSpec, BrandingImageSpec, BrandingTrimMode, ComponentTextSpec,
    DirTextSpec, FontSpec, InstallColorsSpec, LicenseBgColor, LicenseData, LicenseForceSelection,
    LicenseTextSpec, PageKind, UiDialogOverride, UiDialogTarget,
};
use crate::lang::NlfStringId;
use crate::lexer::{parse_nsis_color, LineParser};
use crate::preproc::{normalize_slashes, resolve_path_ci_fallback, CheckedReadError};

impl NsiCompiler {
    fn resolve_change_ui_path(&self, raw: &str, span: &SourceSpan) -> Result<Option<PathBuf>> {
        let mut policy_err: Option<NsiError> = None;
        let mut try_candidate = |cand: PathBuf| -> Option<PathBuf> {
            if self.pp.is_read_restricted() {
                if let Err(err) = self.pp.check_read_path_allowed(&cand, span, "ChangeUI") {
                    if policy_err.is_none() {
                        policy_err = Some(err);
                    }
                    return None;
                }
            }
            if cand.is_file() {
                Some(cand)
            } else {
                None
            }
        };

        let direct = resolve_path_ci_fallback(&self.pp.resolve_path(raw));
        if let Some(found) = try_candidate(direct) {
            return Ok(Some(found));
        }
        let normalized = normalize_slashes(raw);
        let rel = Path::new(&normalized);
        if rel.is_relative() {
            if let Some(ref nsis_dir) = self.pp.nsis_dir {
                let under_uis =
                    resolve_path_ci_fallback(&nsis_dir.join("Contrib").join("UIs").join(rel));
                if let Some(found) = try_candidate(under_uis) {
                    return Ok(Some(found));
                }
                let under_root = resolve_path_ci_fallback(&nsis_dir.join(rel));
                if let Some(found) = try_candidate(under_root) {
                    return Ok(Some(found));
                }
            }
        }
        if let Some(err) = policy_err {
            return Err(err);
        }
        Ok(None)
    }

    pub(super) fn handle_change_ui(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let ui_target = parse_enum(
            line,
            1,
            &[
                ("all", UiDialogTarget::All),
                ("IDD_LICENSE", UiDialogTarget::DialogId(IDD_LICENSE)),
                ("IDD_DIR", UiDialogTarget::DialogId(IDD_DIR)),
                ("IDD_SELCOM", UiDialogTarget::DialogId(IDD_SELCOM)),
                ("IDD_INST", UiDialogTarget::DialogId(IDD_INST)),
                ("IDD_INSTFILES", UiDialogTarget::DialogId(IDD_INSTFILES)),
                ("IDD_UNINST", UiDialogTarget::DialogId(IDD_UNINST)),
                ("IDD_VERIFY", UiDialogTarget::DialogId(IDD_VERIFY)),
                (
                    "IDD_LICENSE_FSRB",
                    UiDialogTarget::DialogId(IDD_LICENSE_FSRB),
                ),
                (
                    "IDD_LICENSE_FSCB",
                    UiDialogTarget::DialogId(IDD_LICENSE_FSCB),
                ),
            ],
            span,
            "ChangeUI",
        )?;

        let raw_ui = line.get_str(2);
        let ui_path = self
            .resolve_change_ui_path(raw_ui, span)?
            .ok_or_else(|| NsiError::FileNotFound {
                span: span.clone(),
                path: raw_ui.to_string(),
            })?;
        let ui_bytes = match self.pp.read_file_checked(&ui_path, span, "ChangeUI") {
            Ok(b) => b,
            Err(CheckedReadError::Policy(err)) => return Err(err),
            Err(_) => {
                return Err(NsiError::FileNotFound {
                    span: span.clone(),
                    path: raw_ui.to_string(),
                });
            }
        };

        let re = ResourceEditor::from_pe_bytes(&ui_bytes).map_err(|source| NsiError::Pe {
            span: span.clone(),
            source,
        })?;

        match ui_target {
            UiDialogTarget::All => {
                let raw_dlg = re
                    .get_resource(RT_DIALOG, IDD_INST, ANY_LANG_ID)
                    .ok_or_else(|| {
                        NsiError::invalid_arg(
                            span.clone(),
                            "ChangeUI",
                            format!(
                                "UI executable '{}' does not contain IDD_INST ({IDD_INST})",
                                line.get_str(2)
                            ),
                        )
                    })?;
                let dlg = DialogTemplate::parse(raw_dlg).map_err(|source| NsiError::Pe {
                    span: span.clone(),
                    source,
                })?;
                self.branding_image_found = dlg.find_branding_image_id().is_some();
            }
            UiDialogTarget::DialogId(dlg_id) => {
                let raw_dlg = re
                    .get_resource(RT_DIALOG, dlg_id, ANY_LANG_ID)
                    .ok_or_else(|| {
                        NsiError::invalid_arg(
                            span.clone(),
                            "ChangeUI",
                            format!(
                                "UI executable '{}' does not contain dialog {dlg_id}",
                                line.get_str(2)
                            ),
                        )
                    })?;
                let dlg = DialogTemplate::parse(raw_dlg).map_err(|source| NsiError::Pe {
                    span: span.clone(),
                    source,
                })?;
                if dlg_id == IDD_INST {
                    self.branding_image_found = dlg.find_branding_image_id().is_some();
                }
            }
        }

        self.compressor_set = true;
        self.target_locked = true;

        if ui_target == UiDialogTarget::All {
            self.ir.resources.ui_file = Some(ui_path);
        } else {
            self.ir.resources.ui_dialog_overrides.push(UiDialogOverride {
                target: ui_target,
                ui_file: ui_path,
            });
        }
        Ok(())
    }

    pub(super) fn handle_add_branding_image(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let pos = parse_enum(
            line,
            1,
            &[
                ("top", BrandingPosition::Top),
                ("left", BrandingPosition::Left),
                ("bottom", BrandingPosition::Bottom),
                ("right", BrandingPosition::Right),
            ],
            span,
            "AddBrandingImage",
        )?;
        let (size, unit) = parse_layout_unit(line.get_str(2)).ok_or_else(|| {
            NsiError::InvalidNumber {
                span: span.clone(),
                command: "AddBrandingImage".into(),
                value: line.get_str(2).to_string(),
            }
        })?;
        let padding = if line.num_tokens() >= 4 {
            let (pad, pad_unit) = parse_layout_unit(line.get_str(3)).ok_or_else(|| {
                NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "AddBrandingImage".into(),
                    value: line.get_str(3).to_string(),
                }
            })?;
            if pad_unit != unit {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "AddBrandingImage",
                    "cannot mix pixels and dialog units ('u') between size and padding",
                ));
            }
            Some(pad)
        } else {
            None
        };
        self.branding_image_found = true;
        self.compressor_set = true;
        self.target_locked = true;
        self.ir.resources.branding_images.push(BrandingImageSpec {
            position: pos,
            size,
            padding,
            unit,
        });
        Ok(())
    }

    pub(super) fn handle_branding_text(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let mut idx = 1usize;
        let mut trim = BrandingTrimMode::None;
        while idx < line.num_tokens() && starts_with_ignore_ascii_case(line.get_str(idx), "/TRIM") {
            let suffix = &line.get_str(idx)[5..];
            if suffix.eq_ignore_ascii_case("LEFT") {
                trim = BrandingTrimMode::Left;
            } else if suffix.eq_ignore_ascii_case("RIGHT") {
                trim = BrandingTrimMode::Right;
            } else if suffix.eq_ignore_ascii_case("CENTER") {
                trim = BrandingTrimMode::Center;
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "BrandingText",
                    format!("unknown switch '{}'", line.get_str(idx)),
                ));
            }
            idx += 1;
        }
        if line.num_tokens() != idx + 1 && trim == BrandingTrimMode::None {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: "BrandingText".into(),
                expected: "1".into(),
                actual: line.num_tokens() - 1,
            });
        }
        self.ir.config.branding_text_trim = trim;
        if line.num_tokens() == idx + 1 {
            self.ir.config.branding_text = Some(line.get_str(idx).to_string());
        }
        Ok(())
    }

    pub(super) fn handle_bg_gradient(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        if line.num_tokens() == 1 {
            self.ir.config.bg_gradient = Some(BgGradientSpec {
                top_color: colorref_rgb(0, 0, 0),
                bottom_color: colorref_rgb(0, 0, 255),
                text_color: None,
            });
            return Ok(());
        }
        if line.get_str(1).eq_ignore_ascii_case("off") {
            if line.num_tokens() > 2 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "BGGradient".into(),
                    expected: "1".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            self.ir.config.bg_gradient = None;
            return Ok(());
        }
        let top = parse_nsis_color(line.get_str(1)).ok_or_else(|| NsiError::InvalidNumber {
            span: span.clone(),
            command: "BGGradient".into(),
            value: line.get_str(1).to_string(),
        })?;
        let bottom = if line.num_tokens() >= 3 {
            parse_nsis_color(line.get_str(2)).ok_or_else(|| NsiError::InvalidNumber {
                span: span.clone(),
                command: "BGGradient".into(),
                value: line.get_str(2).to_string(),
            })?
        } else {
            colorref_rgb(0, 0, 255)
        };
        let text_color = if line.num_tokens() >= 4 && !line.get_str(3).is_empty() {
            let tc = line.get_str(3);
            if tc.eq_ignore_ascii_case("notext") {
                None
            } else {
                Some(parse_nsis_color(tc).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "BGGradient".into(),
                    value: tc.to_string(),
                })?)
            }
        } else {
            None
        };
        self.ir.config.bg_gradient = Some(BgGradientSpec {
            top_color: top,
            bottom_color: bottom,
            text_color,
        });
        Ok(())
    }

    pub(super) fn handle_bg_font(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        if line.num_tokens() == 1 {
            self.ir.config.bg_font = Some(BgFont::default());
            return Ok(());
        }
        let mut font = BgFont {
            face_name: line.get_str(1).to_string(),
            height: 40,
            weight: FW_NORMAL,
            italic: 0,
            underline: 0,
            strike_out: 0,
            ..BgFont::default()
        };
        let mut height_set = false;
        let mut weight_set = false;
        for i in 2..line.num_tokens() {
            let tok = line.get_str(i);
            if tok.starts_with('/') {
                if tok.eq_ignore_ascii_case("/ITALIC") {
                    font.italic = 1;
                } else if tok.eq_ignore_ascii_case("/UNDERLINE") {
                    font.underline = 1;
                } else if tok.eq_ignore_ascii_case("/STRIKE") {
                    font.strike_out = 1;
                } else {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "BGFont",
                        format!("unknown switch '{tok}'"),
                    ));
                }
            } else if !height_set {
                font.height = line.get_int(i).unwrap_or(40);
                height_set = true;
            } else if !weight_set {
                font.weight = line.get_int(i).unwrap_or(FW_NORMAL);
                weight_set = true;
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "BGFont",
                    format!("unexpected extra parameter '{tok}'"),
                ));
            }
        }
        self.ir.config.bg_font = Some(font);
        Ok(())
    }

    pub(super) fn handle_install_colors(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        if line.get_str(1).eq_ignore_ascii_case("/windows") {
            self.ir.config.install_colors = Some(InstallColorsSpec::Windows);
            return Ok(());
        }
        if line.num_tokens() != 3 {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "InstallColors",
                "expected '/windows' or '<fg_hex> <bg_hex>'",
            ));
        }
        let fg = parse_nsis_color(line.get_str(1)).ok_or_else(|| NsiError::InvalidNumber {
            span: span.clone(),
            command: "InstallColors".into(),
            value: line.get_str(1).to_string(),
        })?;
        let bg = parse_nsis_color(line.get_str(2)).ok_or_else(|| NsiError::InvalidNumber {
            span: span.clone(),
            command: "InstallColors".into(),
            value: line.get_str(2).to_string(),
        })?;
        self.ir.config.install_colors = Some(InstallColorsSpec::Custom {
            foreground: fg,
            background: bg,
        });
        Ok(())
    }

    pub(super) fn handle_license_bk_color(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let p = line.get_str(1);
        let bg = if p.eq_ignore_ascii_case("/windows") || p.eq_ignore_ascii_case("/window") {
            LicenseBgColor::windows()
        } else if p.eq_ignore_ascii_case("/gray") || p.eq_ignore_ascii_case("/grey") {
            LicenseBgColor::gray()
        } else {
            let color = parse_nsis_color(p).ok_or_else(|| NsiError::InvalidNumber {
                span: span.clone(),
                command: "LicenseBkColor".into(),
                value: p.to_string(),
            })?;
            LicenseBgColor::Rgb(color)
        };
        self.ir.config.license_bg = Some(bg);
        Ok(())
    }

    pub(super) fn handle_license_text(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let text = line.get_str(1).to_string();
        let button_text = non_empty_opt(line.get_str(2));
        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::License {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "LicenseText can only be used inside PageEx license".into(),
                });
            }
            ap.page.parms[0] = Some(text);
            ap.page.next = button_text;
        } else {
            if self.uninstall_mode {
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::UnLicenseText, text.clone());
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::UnLicenseTextFsCb, text.clone());
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::UnLicenseTextFsRb, text.clone());
            } else {
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::LicenseTextFsCb, text.clone());
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::LicenseTextFsRb, text.clone());
            }
            self.ir.config.license_text = Some(LicenseTextSpec { text, button_text });
        }
        Ok(())
    }

    pub(super) fn handle_license_data(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let arg = line.get_str(1);
        let data = if let Some(lang_name) = crate::lang::parse_direct_lang_ref(arg) {
            LicenseData::LangString(lang_name.to_string())
        } else {
            let path = self.resolve_required_file(arg, span)?;
            LicenseData::File(path)
        };

        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::License {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "LicenseData can only be used inside PageEx license".into(),
                });
            }
            ap.page.license_data = Some(data);
        } else {
            self.ir.resources.license_data = Some(data);
            self.ir.spans.license_data = Some(span.clone());
        }
        Ok(())
    }

    pub(super) fn handle_license_force_selection(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let kind = parse_enum(
            line,
            1,
            &[("off", 0u8), ("checkbox", 1), ("radiobuttons", 2)],
            span,
            "LicenseForceSelection",
        )?;
        let lfs = match kind {
            0 => {
                if line.num_tokens() > 2 {
                    return Err(NsiError::WrongArgCount {
                        span: span.clone(),
                        command: "LicenseForceSelection".into(),
                        expected: "1".into(),
                        actual: line.num_tokens() - 1,
                    });
                }
                LicenseForceSelection::Off
            }
            1 => {
                if line.num_tokens() > 3 {
                    return Err(NsiError::WrongArgCount {
                        span: span.clone(),
                        command: "LicenseForceSelection".into(),
                        expected: "1..=2".into(),
                        actual: line.num_tokens() - 1,
                    });
                }
                LicenseForceSelection::Checkbox {
                    accept_text: non_empty_opt(line.get_str(2)),
                }
            }
            2 => LicenseForceSelection::RadioButtons {
                accept_text: non_empty_opt(line.get_str(2)),
                decline_text: non_empty_opt(line.get_str(3)),
            },
            _ => unreachable!(),
        };

        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::License {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "LicenseForceSelection can only be used inside PageEx license".into(),
                });
            }
            ap.page.flags &= !(PF_LICENSE_FORCE_SELECTION | PF_LICENSE_NO_FORCE_SELECTION);
            match &lfs {
                LicenseForceSelection::Off => {
                    ap.page.dlg_id = Some(IDD_LICENSE as i32);
                    ap.page.flags |= PF_LICENSE_NO_FORCE_SELECTION;
                }
                LicenseForceSelection::Checkbox { accept_text } => {
                    ap.page.dlg_id = Some(IDD_LICENSE_FSCB as i32);
                    ap.page.flags |= PF_LICENSE_FORCE_SELECTION;
                    ap.page.parms[2] = accept_text.clone();
                }
                LicenseForceSelection::RadioButtons {
                    accept_text,
                    decline_text,
                } => {
                    ap.page.dlg_id = Some(IDD_LICENSE_FSRB as i32);
                    ap.page.flags |= PF_LICENSE_FORCE_SELECTION;
                    ap.page.parms[2] = accept_text.clone();
                    ap.page.parms[3] = decline_text.clone();
                }
            }
            ap.page.license_force_selection = Some(lfs);
        } else {
            self.ir.config.license_force_selection = Some(lfs);
        }
        Ok(())
    }

    pub(super) fn handle_comp_text(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let t0 = non_empty_opt(line.get_str(1));
        let t1 = non_empty_opt(line.get_str(2));
        let t2 = non_empty_opt(line.get_str(3));
        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::Components {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "ComponentText can only be used inside PageEx components".into(),
                });
            }
            ap.page.parms[0] = t0;
            ap.page.parms[1] = t1.clone();
            ap.page.parms[2] = t2.clone();
            ap.page.parms[3] = t1;
            ap.page.parms[4] = t2;
        } else {
            self.ir.config.component_text = Some(ComponentTextSpec {
                text: t0,
                subtext1: t1,
                subtext2: t2,
            });
        }
        Ok(())
    }

    pub(super) fn handle_dir_text(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let t0 = non_empty_opt(line.get_str(1));
        let t1 = non_empty_opt(line.get_str(2));
        let t2 = non_empty_opt(line.get_str(3));
        let t3 = non_empty_opt(line.get_str(4));
        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::Directory {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "DirText can only be used inside PageEx directory".into(),
                });
            }
            ap.page.parms[0] = t0;
            ap.page.parms[1] = t1;
            ap.page.parms[2] = t2;
            ap.page.parms[3] = t3;
        } else {
            self.ir.config.dir_text = Some(DirTextSpec {
                text: t0,
                subtext: t1,
                browse_button: t2,
                browse_dialog: t3,
            });
        }
        Ok(())
    }

    pub(super) fn handle_set_font(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let tok1 = line.get_str(1);
        if starts_with_ignore_ascii_case(tok1, "/LANG=") {
            if line.num_tokens() != 4 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "SetFont".into(),
                    expected: "3".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            let lang_id = parse_lang_id(&tok1[6..]).ok_or_else(|| {
                NsiError::invalid_arg(
                    span.clone(),
                    "SetFont",
                    format!("invalid language id '{}'", &tok1[6..]),
                )
            })?;
            let face_name = line.get_str(2).to_string();
            let raw_size = parse_int_arg(line, 3, span, "SetFont")?;
            if raw_size < 0 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetFont",
                    format!("font size {raw_size} cannot be negative"),
                ));
            }
            self.ir.config.lang_fonts.insert(
                lang_id,
                FontSpec {
                    face_name,
                    size: raw_size as u32,
                },
            );
        } else {
            if line.num_tokens() != 3 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "SetFont".into(),
                    expected: "2".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            let face_name = tok1.to_string();
            let raw_size = parse_int_arg(line, 2, span, "SetFont")?;
            if raw_size < 0 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetFont",
                    format!("font size {raw_size} cannot be negative"),
                ));
            }
            self.ir.config.set_font = Some(FontSpec {
                face_name,
                size: raw_size as u32,
            });
        }
        Ok(())
    }

    pub(super) fn handle_inst_type(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let arg = line.get_str(1);
        if arg.eq_ignore_ascii_case("/NOCUSTOM") {
            self.ir.config.no_custom_inst_type = true;
            return Ok(());
        }
        if arg.eq_ignore_ascii_case("/UNINSTNOCUSTOM") {
            self.ir.config.uninst_no_custom_inst_type = true;
            return Ok(());
        }
        if arg.eq_ignore_ascii_case("/COMPONENTSONLYONCUSTOM") {
            self.ir.config.components_only_on_custom = true;
            return Ok(());
        }
        if arg.eq_ignore_ascii_case("/UNINSTCOMPONENTSONLYONCUSTOM") {
            self.ir.config.uninst_components_only_on_custom = true;
            return Ok(());
        }
        if starts_with_ignore_ascii_case(arg, "/CUSTOMSTRING=") {
            let custom = arg[14..].to_string();
            self.ir.install.custom_inst_type_text = Some(custom.clone());
            self.ir
                .languages
                .set_inner_string(NlfStringId::CompCustom, custom);
            return Ok(());
        }
        if arg.starts_with('/') {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "InstType",
                format!("unknown switch '{arg}'"),
            ));
        }

        let (is_uninst, name) = if starts_with_ignore_ascii_case(arg, "un.") {
            (true, &arg[3..])
        } else {
            (false, arg)
        };

        let prog = self.program_mut(is_uninst);
        if prog.inst_types.len() >= NSIS_MAX_INST_TYPES {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "InstType",
                format!("no more than {NSIS_MAX_INST_TYPES} install types allowed"),
            ));
        }
        let idx = prog.inst_types.len();
        prog.inst_types.push(name.to_string());

        let def_name = line.get_str(2);
        if !def_name.is_empty() {
            self.pp.defines.set(def_name, idx.to_string());
        }
        Ok(())
    }
}

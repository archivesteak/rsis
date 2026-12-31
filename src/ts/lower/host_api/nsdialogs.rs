//! Built-in native `nsDialogs` lowering: core operations, high-level widget presets,
//! and inline synthesized event callback lowering.

use oxc_ast::ast::{CallExpression, Expression};
use oxc_span::GetSpan;

use crate::spec::{Expr, NsDialogOpSpec, SpecFunction, Stmt};
use crate::ts::error::TsError;

use super::super::ast_utils::unwrap_ts_expr;
use super::super::{
    lower_arrow_body_with_synth_ids_scoped, lower_function_body_with_synth_ids_scoped, FnLowerer,
};

impl<'a, 'c> FnLowerer<'a, 'c> {
    pub(super) fn lower_nsdialogs_stmt(
        &mut self,
        op_name: &str,
        call: &'a CallExpression<'a>,
        result_var: Option<String>,
    ) -> Result<Option<Stmt>, TsError> {
        // Delegate control-state methods (`setText`, `setEnabled`, `setColors`, etc.) to `ui.rs`
        if let Some(stmt) = self.lower_ui_stmt("nsDialogs", op_name, call, result_var.clone())? {
            return Ok(Some(stmt));
        }

        if let Some((cls, style, ex_style, opt_text)) = nsdialog_widget_preset(op_name) {
            let h_default = (op_name == "createHLine").then(|| Expr::str("1u"));
            let t_default = opt_text.then(|| Expr::str(""));
            let mut lowered = self.lower_ordered_slice(
                call,
                0,
                "createWidget(x, y, w, h, text?)",
                &[None, None, None, h_default, t_default],
            )?;
            let text = lowered.pop().unwrap();
            let h = lowered.pop().unwrap();
            let w = lowered.pop().unwrap();
            let y = lowered.pop().unwrap();
            let x = lowered.pop().unwrap();
            return Ok(Some(Stmt::NsDialog {
                dialog_op: NsDialogOpSpec::CreateControl,
                args: vec![
                    Expr::str(cls),
                    Expr::int(style as i64),
                    Expr::int(ex_style as i64),
                    x,
                    y,
                    w,
                    h,
                    text,
                ],
                result_var,
            }));
        }

        let dialog_op = parse_nsdialog_op(op_name).ok_or_else(|| {
            self.err(call.span, format!("unknown nsDialogs operation `{op_name}`"))
        })?;

        let cb_arg_idx: Option<usize> = match dialog_op {
            NsDialogOpSpec::OnClick | NsDialogOpSpec::OnChange | NsDialogOpSpec::OnNotify => {
                Some(1)
            }
            NsDialogOpSpec::OnBack | NsDialogOpSpec::CreateTimer | NsDialogOpSpec::KillTimer => {
                Some(0)
            }
            _ => None,
        };

        let mut args = Vec::with_capacity(call.arguments.len());
        for (i, arg) in call.arguments.iter().enumerate() {
            let Some(e) = arg.as_expression() else {
                return Err(self.err(
                    arg.span(),
                    "spread arguments are not supported in nsDialogs calls",
                ));
            };
            if dialog_op == NsDialogOpSpec::Create && i == 0 {
                if let Expression::BooleanLiteral(b) = unwrap_ts_expr(e) {
                    args.push(Expr::int(if b.value { 1044 } else { 1018 }));
                    continue;
                }
            }
            if cb_arg_idx == Some(i) {
                if let Some(synth_name) = self.try_lower_inline_nsd_callback(e)? {
                    args.push(Expr::str(synth_name));
                    continue;
                }
            }
            let (val, val_pre) = self.lower_expr_with_prelude(e)?;
            self.snapshot_exprs_for_prelude(&mut args, val_pre);
            args.push(val);
        }
        if dialog_op == NsDialogOpSpec::Create && args.is_empty() {
            args.push(Expr::int(1018));
        }
        Ok(Some(Stmt::NsDialog {
            dialog_op,
            args,
            result_var,
        }))
    }

    pub(super) fn try_lower_inline_nsd_callback(
        &mut self,
        expr: &'a Expression<'a>,
    ) -> Result<Option<String>, TsError> {
        let inner = unwrap_ts_expr(expr);
        let enclosing = self.nested_enclosing_fn_scopes();
        let (span_start, params, body, nested) = match inner {
            Expression::ArrowFunctionExpression(arrow) => {
                let (p, b, s) = lower_arrow_body_with_synth_ids_scoped(
                    arrow,
                    self.ctx,
                    true,
                    self.module_id,
                    self.synth_fn_counter,
                    &enclosing,
                )?;
                (arrow.span.start, p, b, s)
            }
            Expression::FunctionExpression(func) => {
                let (p, b, s) = lower_function_body_with_synth_ids_scoped(
                    func,
                    self.ctx,
                    true,
                    self.module_id,
                    self.synth_fn_counter,
                    &enclosing,
                )?;
                (func.span.start, p, b, s)
            }
            _ => return Ok(None),
        };
        let name = self.next_synth_cb_name(span_start);
        self.synth_fns.extend(nested);
        self.synth_fns.push(SpecFunction {
            name: name.clone(),
            params,
            body,
        });
        Ok(Some(name))
    }
}

pub(super) fn is_nsdialog_method(name: &str) -> bool {
    parse_nsdialog_op(name).is_some()
        || nsdialog_widget_preset(name).is_some()
        || matches!(
            name,
            "getText"
                | "setText"
                | "getState"
                | "setState"
                | "setEnabled"
                | "setVisible"
                | "setColors"
                | "setFont"
                | "addItem"
                | "getSelection"
                | "setImage"
                | "setBounds"
                | "setPlaceholder"
                | "setProgress"
                | "setMarquee"
                | "setTooltip"
                | "sendMessage"
        )
}

/// Maps high-level `ctx.nsDialogs.create*` widget builders to `(className, style, exStyle, textOptional)`,
/// matching upstream `nsDialogs.nsh` Win32 control styles.
pub(super) fn nsdialog_widget_preset(name: &str) -> Option<(&'static str, u32, u32, bool)> {
    // WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS = 0x5400_0000
    match name {
        "createLabel" => Some(("STATIC", 0x5400_0000, 0x0000_0020, false)),
        "createButton" => Some(("BUTTON", 0x5401_0000, 0x0000_0100, false)),
        "createText" => Some(("EDIT", 0x5401_0080, 0x0000_0200, true)),
        "createPassword" => Some(("EDIT", 0x5401_00A0, 0x0000_0200, true)),
        "createNumber" => Some(("EDIT", 0x5401_2080, 0x0000_0200, true)),
        "createCheckbox" => Some(("BUTTON", 0x5401_0003, 0x0000_0020, false)),
        "createRadioButton" => Some(("BUTTON", 0x5401_0009, 0x0000_0020, false)),
        "createGroupBox" => Some(("BUTTON", 0x5400_0007, 0x0000_0020, false)),
        "createComboBox" => Some(("COMBOBOX", 0x5421_0003, 0x0000_0200, true)),
        "createListBox" => Some(("LISTBOX", 0x5421_0001, 0x0000_0200, true)),
        "createHLine" => Some(("STATIC", 0x5400_0010, 0x0000_0000, true)),
        "createVLine" => Some(("STATIC", 0x5400_0011, 0x0000_0000, true)),
        "createLink" => Some(("STATIC", 0x5400_0100, 0x0000_0020, false)),
        "createBitmap" => Some(("STATIC", 0x5400_000E, 0x0000_0000, true)),
        "createProgressBar" => Some(("msctls_progress32", 0x5400_0000, 0x0000_0000, true)),
        _ => None,
    }
}

pub(super) fn parse_nsdialog_op(name: &str) -> Option<NsDialogOpSpec> {
    match name {
        "create" | "Create" => Some(NsDialogOpSpec::Create),
        "createControl" | "CreateControl" | "createItem" => Some(NsDialogOpSpec::CreateControl),
        "setRtl" | "SetRTL" => Some(NsDialogOpSpec::SetRtl),
        "show" | "Show" => Some(NsDialogOpSpec::Show),
        "onClick" | "OnClick" => Some(NsDialogOpSpec::OnClick),
        "onChange" | "OnChange" => Some(NsDialogOpSpec::OnChange),
        "onNotify" | "OnNotify" => Some(NsDialogOpSpec::OnNotify),
        "onBack" | "OnBack" => Some(NsDialogOpSpec::OnBack),
        "setUserData" | "SetUserData" => Some(NsDialogOpSpec::SetUserData),
        "getUserData" | "GetUserData" => Some(NsDialogOpSpec::GetUserData),
        "createTimer" | "CreateTimer" => Some(NsDialogOpSpec::CreateTimer),
        "killTimer" | "KillTimer" => Some(NsDialogOpSpec::KillTimer),
        "selectFileDialog" | "SelectFileDialog" => Some(NsDialogOpSpec::SelectFileDialog),
        "selectFolderDialog" | "SelectFolderDialog" => Some(NsDialogOpSpec::SelectFolderDialog),
        _ => None,
    }
}

//! Pure-Rust expression constructors ([`expr`]), operator helpers on [`Expr`], and fluent
//! [`ScriptBuilder`] for constructing typed [`Stmt`] blocks with zero `.nsi` or JS strings.

#[cfg(feature = "ts")]
use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;
use rsis_core::vm::{
    UiCanvasAction, UiControlAction, UiWizardButtonAction, UiWizardButtonId,
};

use crate::spec::ast::{
    BinaryOp, BuiltinVarSpec, Expr, ListOpKind, Stmt, StrOpKind, UnaryOp, WinVerFieldSpec,
};
use crate::spec::model::{
    EnvScopeSpec, KnownFolderSpec, NsDialogOpSpec, OverwriteModeSpec, RegRootSpec,
    RegValueKindSpec, ShortcutSpec, ShowWindowCmdSpec, SpecFunction, StartMenuOpSpec,
    UserInfoOpSpec,
};

// ============================================================================
// Ergonomic `From` conversions for `Expr`
// ============================================================================

impl From<&str> for Expr {
    fn from(s: &str) -> Self {
        Self::str(s)
    }
}

impl From<String> for Expr {
    fn from(s: String) -> Self {
        Self::str(s)
    }
}

impl From<i64> for Expr {
    fn from(v: i64) -> Self {
        Self::int(v)
    }
}

impl From<i32> for Expr {
    fn from(v: i32) -> Self {
        Self::int(i64::from(v))
    }
}

impl From<u32> for Expr {
    fn from(v: u32) -> Self {
        Self::int(i64::from(v))
    }
}

impl From<u16> for Expr {
    fn from(v: u16) -> Self {
        Self::int(i64::from(v))
    }
}

impl From<u8> for Expr {
    fn from(v: u8) -> Self {
        Self::int(i64::from(v))
    }
}

impl From<usize> for Expr {
    fn from(v: usize) -> Self {
        Self::int(v as i64)
    }
}

impl From<&String> for Expr {
    fn from(s: &String) -> Self {
        Self::str(s.as_str())
    }
}

impl From<bool> for Expr {
    fn from(v: bool) -> Self {
        Self::bool(v)
    }
}

impl<R: Into<Expr>> std::ops::Add<R> for Expr {
    type Output = Expr;
    fn add(self, rhs: R) -> Expr {
        Expr::Binary {
            op: BinaryOp::Add,
            lhs: Box::new(self),
            rhs: Box::new(rhs.into()),
        }
    }
}

impl<R: Into<Expr>> std::ops::Sub<R> for Expr {
    type Output = Expr;
    fn sub(self, rhs: R) -> Expr {
        Expr::Binary {
            op: BinaryOp::Sub,
            lhs: Box::new(self),
            rhs: Box::new(rhs.into()),
        }
    }
}

impl<R: Into<Expr>> std::ops::Mul<R> for Expr {
    type Output = Expr;
    fn mul(self, rhs: R) -> Expr {
        Expr::Binary {
            op: BinaryOp::Mul,
            lhs: Box::new(self),
            rhs: Box::new(rhs.into()),
        }
    }
}

impl<R: Into<Expr>> std::ops::Div<R> for Expr {
    type Output = Expr;
    fn div(self, rhs: R) -> Expr {
        Expr::Binary {
            op: BinaryOp::Div,
            lhs: Box::new(self),
            rhs: Box::new(rhs.into()),
        }
    }
}

impl<R: Into<Expr>> std::ops::Rem<R> for Expr {
    type Output = Expr;
    fn rem(self, rhs: R) -> Expr {
        Expr::Binary {
            op: BinaryOp::Mod,
            lhs: Box::new(self),
            rhs: Box::new(rhs.into()),
        }
    }
}

impl std::ops::Not for Expr {
    type Output = Expr;
    fn not(self) -> Expr {
        Expr::Unary {
            op: UnaryOp::Not,
            expr: Box::new(self),
        }
    }
}

/// Conversion trait for path-like arguments that automatically promotes string values
/// containing `$` to [`Expr::Template`] while leaving explicit [`Expr`] values untouched
/// (so [`Expr::str`] remains literal).
pub trait IntoPathExpr {
    fn into_path_expr(self) -> Expr;
}

impl IntoPathExpr for Expr {
    fn into_path_expr(self) -> Expr {
        self
    }
}

impl IntoPathExpr for &str {
    fn into_path_expr(self) -> Expr {
        if self.contains('$') {
            Expr::template(self)
        } else {
            Expr::str(self)
        }
    }
}

impl IntoPathExpr for String {
    fn into_path_expr(self) -> Expr {
        if self.contains('$') {
            Expr::Template { value: self }
        } else {
            Expr::Str { value: self }
        }
    }
}

impl IntoPathExpr for &String {
    fn into_path_expr(self) -> Expr {
        self.as_str().into_path_expr()
    }
}

// ============================================================================
// Fluent operator / intrinsic methods on `Expr`
// ============================================================================

impl Expr {
    pub fn eq(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Eq, self, rhs.into())
    }

    pub fn ne(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Ne, self, rhs.into())
    }

    pub fn lt(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Lt, self, rhs.into())
    }

    pub fn le(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Le, self, rhs.into())
    }

    pub fn gt(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Gt, self, rhs.into())
    }

    pub fn ge(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Ge, self, rhs.into())
    }

    pub fn str_eq(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::StrEq, self, rhs.into())
    }

    pub fn str_eq_ci(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::StrEqCi, self, rhs.into())
    }

    pub fn str_ne(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::StrNe, self, rhs.into())
    }

    pub fn str_ne_ci(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::StrNeCi, self, rhs.into())
    }

    pub fn strict_eq(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::StrictEq, self, rhs.into())
    }

    pub fn strict_ne(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::StrictNe, self, rhs.into())
    }

    pub fn and(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::And, self, rhs.into())
    }

    pub fn or(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Or, self, rhs.into())
    }

    #[allow(clippy::should_implement_trait)]
    pub fn not(self) -> Self {
        Self::Unary {
            op: UnaryOp::Not,
            expr: Box::new(self),
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn add(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Add, self, rhs.into())
    }

    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Sub, self, rhs.into())
    }

    #[allow(clippy::should_implement_trait)]
    pub fn mul(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Mul, self, rhs.into())
    }

    #[allow(clippy::should_implement_trait)]
    pub fn div(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Div, self, rhs.into())
    }

    #[allow(clippy::should_implement_trait)]
    pub fn rem(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Mod, self, rhs.into())
    }

    pub fn concat(self, rhs: impl Into<Expr>) -> Self {
        Self::binary(BinaryOp::Concat, self, rhs.into())
    }

    pub fn len(self) -> Self {
        Self::StrOp {
            op: StrOpKind::Len,
            args: vec![self],
        }
    }

    pub fn lower(self) -> Self {
        Self::StrOp {
            op: StrOpKind::Lower,
            args: vec![self],
        }
    }

    pub fn upper(self) -> Self {
        Self::StrOp {
            op: StrOpKind::Upper,
            args: vec![self],
        }
    }

    pub fn trim(self) -> Self {
        Self::StrOp {
            op: StrOpKind::Trim,
            args: vec![self],
        }
    }

    pub fn slice(self, start: impl Into<Expr>, end: impl Into<Expr>) -> Self {
        Self::StrOp {
            op: StrOpKind::Slice,
            args: vec![self, start.into(), end.into()],
        }
    }

    pub fn contains(self, needle: impl Into<Expr>) -> Self {
        Self::StrOp {
            op: StrOpKind::Contains,
            args: vec![self, needle.into()],
        }
    }

    pub fn starts_with(self, prefix: impl Into<Expr>) -> Self {
        Self::StrOp {
            op: StrOpKind::StartsWith,
            args: vec![self, prefix.into()],
        }
    }

    pub fn ends_with(self, suffix: impl Into<Expr>) -> Self {
        Self::StrOp {
            op: StrOpKind::EndsWith,
            args: vec![self, suffix.into()],
        }
    }

    pub fn replace(self, from: impl Into<Expr>, to: impl Into<Expr>) -> Self {
        Self::StrOp {
            op: StrOpKind::Replace,
            args: vec![self, from.into(), to.into()],
        }
    }

    pub fn split(self, sep: impl Into<Expr>) -> Self {
        Self::StrOp {
            op: StrOpKind::Split,
            args: vec![self, sep.into()],
        }
    }

    pub fn index(self, idx: impl Into<Expr>) -> Self {
        Self::Index {
            target: Box::new(self),
            index: Box::new(idx.into()),
        }
    }

    pub fn join(self, sep: impl Into<Expr>) -> Self {
        Self::ListOp {
            op: ListOpKind::Join,
            args: vec![self, sep.into()],
        }
    }

    pub fn list_len(self) -> Self {
        Self::ListOp {
            op: ListOpKind::Len,
            args: vec![self],
        }
    }

    fn binary(op: BinaryOp, lhs: Expr, rhs: Expr) -> Self {
        Self::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        }
    }
}

// ============================================================================
// `expr` constructor module
// ============================================================================

/// Pure-Rust constructors for every typed [`Expr`] node.
pub mod expr {
    use super::*;

    pub fn null() -> Expr {
        Expr::Null
    }

    pub fn bool(value: bool) -> Expr {
        Expr::Bool { value }
    }

    pub fn int(value: i64) -> Expr {
        Expr::Int { value }
    }

    pub fn str(value: impl Into<String>) -> Expr {
        Expr::Str {
            value: value.into(),
        }
    }

    pub fn template(value: impl Into<String>) -> Expr {
        Expr::Template {
            value: value.into(),
        }
    }

    pub fn var(name: impl Into<String>) -> Expr {
        Expr::Var { name: name.into() }
    }

    pub fn builtin(id: BuiltinVarSpec) -> Expr {
        Expr::Builtin { id }
    }

    pub fn inst_dir() -> Expr {
        Expr::Builtin {
            id: BuiltinVarSpec::InstDir,
        }
    }

    pub fn out_dir() -> Expr {
        Expr::Builtin {
            id: BuiltinVarSpec::OutDir,
        }
    }

    pub fn temp_dir() -> Expr {
        Expr::Builtin {
            id: BuiltinVarSpec::TempDir,
        }
    }

    pub fn known_folder(id: KnownFolderSpec) -> Expr {
        Expr::KnownFolder { id }
    }

    pub fn lang_str(name: impl Into<String>) -> Expr {
        Expr::LangStr { name: name.into() }
    }

    pub fn list(items: impl IntoIterator<Item = Expr>) -> Expr {
        Expr::List {
            items: items.into_iter().collect(),
        }
    }

    pub fn map(entries: impl IntoIterator<Item = (impl Into<String>, Expr)>) -> Expr {
        let mut m = IndexMap::new();
        for (k, v) in entries {
            m.insert(k.into(), v);
        }
        Expr::Map { entries: m }
    }

    pub fn call(func: impl Into<String>, args: impl IntoIterator<Item = Expr>) -> Expr {
        Expr::Call {
            func: func.into(),
            args: args.into_iter().collect(),
        }
    }

    pub fn is_admin() -> Expr {
        Expr::IsAdmin
    }

    pub fn is_wow64() -> Expr {
        Expr::IsWow64
    }

    pub fn win_ver(field: WinVerFieldSpec) -> Expr {
        Expr::GetWinVer { field }
    }

    pub fn os_version() -> Expr {
        Expr::GetOsVersion
    }

    pub fn file_exists(path: impl IntoPathExpr) -> Expr {
        Expr::FileExists {
            path: Box::new(path.into_path_expr()),
        }
    }

    pub fn dir_exists(path: impl IntoPathExpr) -> Expr {
        Expr::DirExists {
            path: Box::new(path.into_path_expr()),
        }
    }

    pub fn file_size(path: impl IntoPathExpr) -> Expr {
        Expr::GetFileSize {
            path: Box::new(path.into_path_expr()),
        }
    }

    pub fn full_path(path: impl IntoPathExpr, short_name: bool) -> Expr {
        Expr::GetFullPath {
            path: Box::new(path.into_path_expr()),
            short_name,
        }
    }

    pub fn read_text_file(path: impl IntoPathExpr) -> Expr {
        Expr::ReadTextFile {
            path: Box::new(path.into_path_expr()),
        }
    }

    pub fn read_dir(path: impl IntoPathExpr) -> Expr {
        Expr::ReadDir {
            path: Box::new(path.into_path_expr()),
        }
    }

    pub fn get_env(name: impl Into<Expr>) -> Expr {
        Expr::GetEnv {
            name: Box::new(name.into()),
        }
    }

    pub fn expand_env(input: impl Into<Expr>) -> Expr {
        Expr::ExpandEnv {
            input: Box::new(input.into()),
        }
    }

    pub fn reg_read_str(
        root: RegRootSpec,
        subkey: impl Into<Expr>,
        name: impl Into<Expr>,
    ) -> Expr {
        Expr::RegRead {
            root,
            subkey: Box::new(subkey.into()),
            name: Box::new(name.into()),
            as_dword: false,
        }
    }

    pub fn reg_read_dword(
        root: RegRootSpec,
        subkey: impl Into<Expr>,
        name: impl Into<Expr>,
    ) -> Expr {
        Expr::RegRead {
            root,
            subkey: Box::new(subkey.into()),
            name: Box::new(name.into()),
            as_dword: true,
        }
    }

    pub fn ini_read(
        file: impl IntoPathExpr,
        section: impl Into<Expr>,
        key: impl Into<Expr>,
    ) -> Expr {
        Expr::IniRead {
            file: Box::new(file.into_path_expr()),
            section: Box::new(section.into()),
            key: Box::new(key.into()),
        }
    }

    pub fn process_running(name: impl Into<Expr>) -> Expr {
        Expr::ProcessRunning {
            name: Box::new(name.into()),
        }
    }

    pub fn ui_get_control(id: impl Into<Expr>) -> Expr {
        Expr::UiGetControl {
            id: Box::new(id.into()),
        }
    }

    pub fn ui_get_state(target: impl Into<Expr>) -> Expr {
        Expr::UiControlState {
            target: Box::new(target.into()),
            action: UiControlAction::GetState.to_u8(),
            args: Vec::new(),
        }
    }

    pub fn ui_get_selection(target: impl Into<Expr>) -> Expr {
        Expr::UiControlState {
            target: Box::new(target.into()),
            action: UiControlAction::GetSelection.to_u8(),
            args: Vec::new(),
        }
    }

    pub fn ui_get_text(target: impl Into<Expr>) -> Expr {
        Expr::UiControlState {
            target: Box::new(target.into()),
            action: UiControlAction::GetText.to_u8(),
            args: Vec::new(),
        }
    }

    pub fn ui_send_message(
        target: impl Into<Expr>,
        msg: impl Into<Expr>,
        w_param: impl Into<Expr>,
        l_param: impl Into<Expr>,
    ) -> Expr {
        Expr::UiSendMessage {
            target: Box::new(target.into()),
            msg: Box::new(msg.into()),
            w_param: Box::new(w_param.into()),
            l_param: Box::new(l_param.into()),
        }
    }

    pub fn verify_signature(
        path: impl IntoPathExpr,
        match_self: bool,
        spki_sha256: impl IntoIterator<Item = Expr>,
        thumbprints: impl IntoIterator<Item = Expr>,
        require_timestamp: bool,
    ) -> Expr {
        Expr::VerifySignature {
            path: Box::new(path.into_path_expr()),
            match_self,
            spki_sha256: spki_sha256.into_iter().collect(),
            thumbprints: thumbprints.into_iter().collect(),
            spki_sha256_list: None,
            thumbprints_list: None,
            require_timestamp,
        }
    }

    pub fn signer_spki(path: impl IntoPathExpr) -> Expr {
        Expr::GetSignerPublicKeyHash {
            path: Box::new(path.into_path_expr()),
        }
    }

    pub fn signer_thumbprint(path: impl IntoPathExpr) -> Expr {
        Expr::GetSignerThumbprint {
            path: Box::new(path.into_path_expr()),
        }
    }

    pub fn installer_identity(path: impl IntoPathExpr) -> Expr {
        Expr::GetInstallerIdentity {
            path: Box::new(path.into_path_expr()),
        }
    }
}

/// Numeric coordinate or dimension for Direct2D canvas calls (accepts `f64`, integers, or dynamic [`Expr`]).
pub trait CanvasNum {
    fn into_canvas_expr(self) -> Expr;
}

impl CanvasNum for f64 {
    fn into_canvas_expr(self) -> Expr {
        canvas_num(self)
    }
}

impl CanvasNum for f32 {
    fn into_canvas_expr(self) -> Expr {
        canvas_num(f64::from(self))
    }
}

impl CanvasNum for i64 {
    fn into_canvas_expr(self) -> Expr {
        Expr::int(self)
    }
}

impl CanvasNum for i32 {
    fn into_canvas_expr(self) -> Expr {
        Expr::int(i64::from(self))
    }
}

impl CanvasNum for u32 {
    fn into_canvas_expr(self) -> Expr {
        Expr::int(i64::from(self))
    }
}

impl CanvasNum for Expr {
    fn into_canvas_expr(self) -> Expr {
        self
    }
}

/// Rectangle geometry for Direct2D canvas drawing (`w <= 0` / `h <= 0` fills remaining canvas extent).
#[derive(Debug, Clone)]
pub struct Rect {
    pub x: Expr,
    pub y: Expr,
    pub w: Expr,
    pub h: Expr,
}

impl Rect {
    pub fn new(
        x: impl CanvasNum,
        y: impl CanvasNum,
        w: impl CanvasNum,
        h: impl CanvasNum,
    ) -> Self {
        Self {
            x: x.into_canvas_expr(),
            y: y.into_canvas_expr(),
            w: w.into_canvas_expr(),
            h: h.into_canvas_expr(),
        }
    }

    /// Full canvas bounds (`x=0, y=0, w=0, h=0` sentinel).
    pub fn full() -> Self {
        Self::new(0.0, 0.0, 0.0, 0.0)
    }
}

/// Ergonomic builder for DirectWrite canvas text calls (replaces 10-argument positional calls).
#[derive(Debug, Clone)]
pub struct CanvasText {
    pub text: Expr,
    pub rect: Rect,
    pub color: Expr,
    pub font_size: Expr,
    pub bold: bool,
    pub font_name: Expr,
    pub align: Expr,
}

impl CanvasText {
    pub fn new(text: impl Into<Expr>, rect: Rect, color: impl Into<Expr>) -> Self {
        Self {
            text: text.into(),
            rect,
            color: color.into(),
            font_size: canvas_num(12.0),
            bold: false,
            font_name: Expr::str("Segoe UI"),
            align: Expr::str("left"),
        }
    }

    pub fn font(mut self, name: impl Into<Expr>, size: impl CanvasNum) -> Self {
        self.font_name = name.into();
        self.font_size = size.into_canvas_expr();
        self
    }

    pub fn size(mut self, size: impl CanvasNum) -> Self {
        self.font_size = size.into_canvas_expr();
        self
    }

    pub fn bold(mut self) -> Self {
        self.bold = true;
        self
    }

    pub fn align(mut self, align: impl Into<Expr>) -> Self {
        self.align = align.into();
        self
    }
}

fn canvas_num(v: f64) -> Expr {
    if v.is_finite() && v.fract() == 0.0 && v >= (i64::MIN as f64) && v <= (i64::MAX as f64) {
        Expr::int(v as i64)
    } else {
        Expr::str(v.to_string())
    }
}

// ============================================================================
// Fluent `ScriptBuilder`
// ============================================================================

/// Closure-friendly Pure-Rust builder producing [`Vec<Stmt>`] plus any synthesized inline
/// callback [`SpecFunction`]s (`ui_run_background`, `ns_dialog_on_click`, etc.).
#[derive(Debug, Clone, Default)]
pub struct ScriptBuilder {
    stmts: Vec<Stmt>,
    synth_fns: Vec<SpecFunction>,
    next_synth_id: usize,
}

impl ScriptBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a `(stmts, synthesized_functions)` pair from a closure.
    pub fn build_with<F: FnOnce(&mut Self)>(f: F) -> (Vec<Stmt>, Vec<SpecFunction>) {
        let (stmts, fns, _) = Self::build_with_id(0, f);
        (stmts, fns)
    }

    pub(crate) fn build_with_id<F: FnOnce(&mut Self)>(
        start_id: usize,
        f: F,
    ) -> (Vec<Stmt>, Vec<SpecFunction>, usize) {
        let mut b = Self {
            stmts: Vec::new(),
            synth_fns: Vec::new(),
            next_synth_id: start_id,
        };
        f(&mut b);
        (b.stmts, b.synth_fns, b.next_synth_id)
    }

    /// Consume the builder into `(stmts, synthesized_functions)`.
    pub fn finish(self) -> (Vec<Stmt>, Vec<SpecFunction>) {
        (self.stmts, self.synth_fns)
    }

    /// Push a raw [`Stmt`].
    pub fn raw(&mut self, stmt: Stmt) -> &mut Self {
        self.stmts.push(stmt);
        self
    }

    /// Embed a portable shared `$script` snippet (requires `feature = "ts"`).
    #[cfg(feature = "ts")]
    pub fn script_code(&mut self, code: &str) -> Result<&mut Self, crate::sdk::SdkError> {
        let globals = HashSet::new();
        let bindings = HashMap::new();
        let (_, mut stmts, mut synth) =
            crate::sdk::compile_script_snippet(code, &[], &bindings, &globals, false)?;
        let mut used_names_lc: HashSet<String> = self
            .synth_fns
            .iter()
            .map(|f| f.name.to_ascii_lowercase())
            .collect();
        crate::sdk::script::uniquify_synth_fns(
            &mut stmts,
            &mut synth,
            &mut self.next_synth_id,
            &mut used_names_lc,
        );
        self.stmts.extend(stmts);
        self.synth_fns.extend(synth);
        Ok(self)
    }

    fn alloc_synth_fn(&mut self, prefix: &str, f: impl FnOnce(&mut Self)) -> String {
        let mut sub = Self {
            stmts: Vec::new(),
            synth_fns: Vec::new(),
            next_synth_id: self.next_synth_id + 1,
        };
        f(&mut sub);
        let name = format!("__rs_{prefix}_{}", self.next_synth_id);
        self.next_synth_id = sub.next_synth_id.max(self.next_synth_id + 1);
        self.synth_fns.extend(sub.synth_fns);
        self.synth_fns.push(SpecFunction {
            name: name.clone(),
            params: Vec::new(),
            body: sub.stmts,
        });
        name
    }

    // --- Control flow ---

    pub fn let_var(&mut self, name: impl Into<String>, value: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::Let {
            name: name.into(),
            value: value.into(),
        })
    }

    pub fn set_var(&mut self, name: impl Into<String>, value: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::Set {
            name: name.into(),
            value: value.into(),
        })
    }

    pub fn expr_stmt(&mut self, expr: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::Expr { expr: expr.into() })
    }

    pub fn if_(&mut self, cond: impl Into<Expr>, then_fn: impl FnOnce(&mut Self)) -> &mut Self {
        let mut then_b = Self {
            next_synth_id: self.next_synth_id,
            ..Self::default()
        };
        then_fn(&mut then_b);
        self.next_synth_id = then_b.next_synth_id;
        self.synth_fns.extend(then_b.synth_fns);
        self.raw(Stmt::If {
            cond: cond.into(),
            then_body: then_b.stmts,
            else_body: Vec::new(),
        })
    }

    pub fn if_else(
        &mut self,
        cond: impl Into<Expr>,
        then_fn: impl FnOnce(&mut Self),
        else_fn: impl FnOnce(&mut Self),
    ) -> &mut Self {
        let mut then_b = Self {
            next_synth_id: self.next_synth_id,
            ..Self::default()
        };
        then_fn(&mut then_b);
        let mut else_b = Self {
            next_synth_id: then_b.next_synth_id,
            ..Self::default()
        };
        else_fn(&mut else_b);
        self.next_synth_id = else_b.next_synth_id;
        self.synth_fns.extend(then_b.synth_fns);
        self.synth_fns.extend(else_b.synth_fns);
        self.raw(Stmt::If {
            cond: cond.into(),
            then_body: then_b.stmts,
            else_body: else_b.stmts,
        })
    }

    pub fn for_each(
        &mut self,
        item_var: impl Into<String>,
        iterable: impl Into<Expr>,
        body_fn: impl FnOnce(&mut Self),
    ) -> &mut Self {
        let mut body_b = Self {
            next_synth_id: self.next_synth_id,
            ..Self::default()
        };
        body_fn(&mut body_b);
        self.next_synth_id = body_b.next_synth_id;
        self.synth_fns.extend(body_b.synth_fns);
        self.raw(Stmt::ForEach {
            item_var: item_var.into(),
            iterable: iterable.into(),
            body: body_b.stmts,
        })
    }

    pub fn while_(&mut self, cond: impl Into<Expr>, body_fn: impl FnOnce(&mut Self)) -> &mut Self {
        let mut body_b = Self {
            next_synth_id: self.next_synth_id,
            ..Self::default()
        };
        body_fn(&mut body_b);
        self.next_synth_id = body_b.next_synth_id;
        self.synth_fns.extend(body_b.synth_fns);
        self.raw(Stmt::While {
            cond: cond.into(),
            body: body_b.stmts,
        })
    }

    pub fn try_catch(
        &mut self,
        try_fn: impl FnOnce(&mut Self),
        catch_var: Option<&str>,
        catch_fn: impl FnOnce(&mut Self),
    ) -> &mut Self {
        let mut try_b = Self {
            next_synth_id: self.next_synth_id,
            ..Self::default()
        };
        try_fn(&mut try_b);
        let mut catch_b = Self {
            next_synth_id: try_b.next_synth_id,
            ..Self::default()
        };
        catch_fn(&mut catch_b);
        self.next_synth_id = catch_b.next_synth_id;
        self.synth_fns.extend(try_b.synth_fns);
        self.synth_fns.extend(catch_b.synth_fns);
        self.raw(Stmt::Try {
            try_body: try_b.stmts,
            catch_var: catch_var.map(str::to_string),
            catch_body: catch_b.stmts,
        })
    }

    pub fn throw(&mut self, value: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::Throw {
            value: value.into(),
        })
    }

    pub fn ret(&mut self) -> &mut Self {
        self.raw(Stmt::Return { value: None })
    }

    pub fn ret_val(&mut self, value: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::Return {
            value: Some(value.into()),
        })
    }

    pub fn break_(&mut self) -> &mut Self {
        self.raw(Stmt::Break)
    }

    pub fn continue_(&mut self) -> &mut Self {
        self.raw(Stmt::Continue)
    }

    pub fn call(
        &mut self,
        func: impl Into<String>,
        args: impl IntoIterator<Item = Expr>,
    ) -> &mut Self {
        self.raw(Stmt::Expr {
            expr: Expr::Call {
                func: func.into(),
                args: args.into_iter().collect(),
            },
        })
    }

    pub fn assert(&mut self, cond: impl Into<Expr>, message: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::Assert {
            cond: cond.into(),
            message: message.into(),
        })
    }

    pub fn abort(&mut self, message: Option<Expr>) -> &mut Self {
        self.raw(Stmt::Abort { message })
    }

    pub fn abort_with(&mut self, message: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::Abort {
            message: Some(message.into()),
        })
    }

    pub fn quit(&mut self) -> &mut Self {
        self.raw(Stmt::Quit)
    }

    pub fn reboot(&mut self) -> &mut Self {
        self.raw(Stmt::Reboot)
    }

    pub fn sleep(&mut self, ms: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::Sleep { ms: ms.into() })
    }

    pub fn write_uninstaller(&mut self, path: impl IntoPathExpr) -> &mut Self {
        self.raw(Stmt::WriteUninstaller {
            path: path.into_path_expr(),
        })
    }

    // --- Filesystem ---

    pub fn set_out_dir(&mut self, path: impl IntoPathExpr) -> &mut Self {
        self.raw(Stmt::SetOutDir {
            path: path.into_path_expr(),
        })
    }

    pub fn create_dir(&mut self, path: impl IntoPathExpr) -> &mut Self {
        self.raw(Stmt::CreateDir {
            path: path.into_path_expr(),
        })
    }

    pub fn extract_file(
        &mut self,
        source: impl Into<String>,
        dest: impl IntoPathExpr,
        overwrite: OverwriteModeSpec,
    ) -> &mut Self {
        self.raw(Stmt::ExtractFile {
            source: source.into(),
            dest: dest.into_path_expr(),
            overwrite,
            reserve: false,
            no_compress: false,
        })
    }

    pub fn delete_file(&mut self, path: impl IntoPathExpr, reboot_ok: bool) -> &mut Self {
        self.raw(Stmt::DeleteFile {
            path: path.into_path_expr(),
            reboot_ok,
        })
    }

    pub fn rm_dir(
        &mut self,
        path: impl IntoPathExpr,
        recursive: bool,
        reboot_ok: bool,
    ) -> &mut Self {
        self.raw(Stmt::RmDir {
            path: path.into_path_expr(),
            recursive,
            reboot_ok,
        })
    }

    pub fn rename(
        &mut self,
        source: impl IntoPathExpr,
        dest: impl IntoPathExpr,
        reboot_ok: bool,
    ) -> &mut Self {
        self.raw(Stmt::Rename {
            source: source.into_path_expr(),
            dest: dest.into_path_expr(),
            reboot_ok,
        })
    }

    pub fn copy_files(
        &mut self,
        source: impl IntoPathExpr,
        dest: impl IntoPathExpr,
        silent: bool,
        files_only: bool,
    ) -> &mut Self {
        self.raw(Stmt::CopyFiles {
            source: source.into_path_expr(),
            dest: dest.into_path_expr(),
            silent,
            files_only,
        })
    }

    pub fn set_file_attributes(
        &mut self,
        path: impl IntoPathExpr,
        attributes: u32,
    ) -> &mut Self {
        self.raw(Stmt::SetFileAttributes {
            path: path.into_path_expr(),
            attributes,
        })
    }

    pub fn write_text_file(
        &mut self,
        path: impl IntoPathExpr,
        content: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::WriteTextFile {
            path: path.into_path_expr(),
            content: content.into(),
        })
    }

    // --- Registry / INI / Env / Shortcut ---

    pub fn reg_write(
        &mut self,
        root: RegRootSpec,
        subkey: impl Into<Expr>,
        name: impl Into<Expr>,
        kind: RegValueKindSpec,
        value: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::RegWrite {
            root,
            subkey: subkey.into(),
            name: name.into(),
            kind,
            value: value.into(),
        })
    }

    pub fn reg_write_str(
        &mut self,
        root: RegRootSpec,
        subkey: impl Into<Expr>,
        name: impl Into<Expr>,
        value: impl IntoPathExpr,
    ) -> &mut Self {
        self.reg_write(
            root,
            subkey,
            name,
            RegValueKindSpec::Sz,
            value.into_path_expr(),
        )
    }

    pub fn reg_write_dword(
        &mut self,
        root: RegRootSpec,
        subkey: impl Into<Expr>,
        name: impl Into<Expr>,
        value: impl Into<Expr>,
    ) -> &mut Self {
        self.reg_write(root, subkey, name, RegValueKindSpec::Dword, value)
    }

    pub fn reg_delete_value(
        &mut self,
        root: RegRootSpec,
        subkey: impl Into<Expr>,
        name: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::RegDeleteValue {
            root,
            subkey: subkey.into(),
            name: name.into(),
        })
    }

    pub fn reg_delete_key(
        &mut self,
        root: RegRootSpec,
        subkey: impl Into<Expr>,
        only_if_empty: bool,
    ) -> &mut Self {
        self.raw(Stmt::RegDeleteKey {
            root,
            subkey: subkey.into(),
            only_if_empty,
        })
    }

    pub fn ini_write(
        &mut self,
        file: impl IntoPathExpr,
        section: impl Into<Expr>,
        key: impl Into<Expr>,
        value: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::IniWrite {
            file: file.into_path_expr(),
            section: section.into(),
            key: key.into(),
            value: value.into(),
        })
    }

    pub fn ini_delete_key(
        &mut self,
        file: impl IntoPathExpr,
        section: impl Into<Expr>,
        key: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::IniDeleteKey {
            file: file.into_path_expr(),
            section: section.into(),
            key: key.into(),
        })
    }

    pub fn ini_delete_section(
        &mut self,
        file: impl IntoPathExpr,
        section: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::IniDeleteSection {
            file: file.into_path_expr(),
            section: section.into(),
        })
    }

    pub fn ini_flush(&mut self, file: impl IntoPathExpr) -> &mut Self {
        self.raw(Stmt::IniFlush {
            file: file.into_path_expr(),
        })
    }

    pub fn create_shortcut(&mut self, shortcut: ShortcutSpec) -> &mut Self {
        self.raw(Stmt::CreateShortcut {
            shortcut,
            link_expr: None,
            target_expr: None,
            parameters_expr: None,
            icon_file_expr: None,
            description_expr: None,
        })
    }

    /// Create a `.lnk` shortcut using dynamic runtime [`Expr`] values for `link` and `target`.
    pub fn create_shortcut_expr(
        &mut self,
        link: impl IntoPathExpr,
        target: impl IntoPathExpr,
    ) -> &mut Self {
        self.raw(Stmt::CreateShortcut {
            shortcut: ShortcutSpec::default(),
            link_expr: Some(link.into_path_expr()),
            target_expr: Some(target.into_path_expr()),
            parameters_expr: None,
            icon_file_expr: None,
            description_expr: None,
        })
    }

    pub fn env_set(
        &mut self,
        scope: EnvScopeSpec,
        name: impl Into<Expr>,
        value: impl IntoPathExpr,
    ) -> &mut Self {
        self.raw(Stmt::EnvSet {
            scope,
            name: name.into(),
            value: value.into_path_expr(),
        })
    }

    pub fn env_delete(&mut self, scope: EnvScopeSpec, name: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::EnvDelete {
            scope,
            name: name.into(),
        })
    }

    pub fn env_path_add(
        &mut self,
        scope: EnvScopeSpec,
        dir: impl IntoPathExpr,
        prepend: bool,
    ) -> &mut Self {
        self.raw(Stmt::EnvPathAdd {
            scope,
            dir: dir.into_path_expr(),
            prepend,
        })
    }

    pub fn env_path_remove(&mut self, scope: EnvScopeSpec, dir: impl IntoPathExpr) -> &mut Self {
        self.raw(Stmt::EnvPathRemove {
            scope,
            dir: dir.into_path_expr(),
        })
    }

    // --- Process & OS ---

    pub fn exec(
        &mut self,
        command: impl IntoPathExpr,
        wait: bool,
        exit_code_var: Option<&str>,
    ) -> &mut Self {
        self.raw(Stmt::Exec {
            command: command.into_path_expr(),
            wait,
            exit_code_var: exit_code_var.map(str::to_string),
        })
    }

    /// Execute `command` synchronously (shorthand for `exec(command, true, None)`).
    pub fn exec_wait(&mut self, command: impl IntoPathExpr) -> &mut Self {
        self.exec(command, true, None)
    }

    pub fn shell_exec(
        &mut self,
        verb: impl Into<Expr>,
        file: impl IntoPathExpr,
        params: Option<Expr>,
        show_cmd: ShowWindowCmdSpec,
        wait: bool,
    ) -> &mut Self {
        self.raw(Stmt::ShellExec {
            verb: verb.into(),
            file: file.into_path_expr(),
            params,
            show_cmd,
            wait,
        })
    }

    /// Open a URL or file via `ShellExecuteEx("open", target)`.
    pub fn open_url(&mut self, url: impl IntoPathExpr) -> &mut Self {
        self.shell_exec("open", url, None, ShowWindowCmdSpec::ShowNormal, false)
    }

    pub fn process_kill(&mut self, name: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::ProcessKill { name: name.into() })
    }

    pub fn reg_dll(&mut self, path: impl IntoPathExpr, unregister: bool) -> &mut Self {
        self.raw(Stmt::RegDll {
            path: path.into_path_expr(),
            unregister,
        })
    }

    // --- UI, Canvas, Theme & Async ---

    pub fn detail_print(&mut self, text: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::DetailPrint { text: text.into() })
    }

    pub fn message_box(
        &mut self,
        flags: u32,
        text: impl Into<Expr>,
        silent_default: Option<i32>,
        result_var: Option<&str>,
    ) -> &mut Self {
        self.raw(Stmt::MessageBox {
            flags,
            text: text.into(),
            silent_default,
            result_var: result_var.map(str::to_string),
        })
    }

    pub fn ui_set_control(&mut self, id: impl Into<Expr>, value: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::UiSetControl {
            id: id.into(),
            value: value.into(),
        })
    }

    pub fn ui_set_next_enabled(&mut self, enabled: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::UiSetNextEnabled {
            enabled: enabled.into(),
        })
    }

    pub fn ui_set_back_enabled(&mut self, enabled: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::UiWizardButton {
            which: UiWizardButtonId::Back.to_u8(),
            action: UiWizardButtonAction::SetEnabled.to_u8(),
            value: enabled.into(),
        })
    }

    pub fn ui_set_cancel_enabled(&mut self, enabled: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::UiWizardButton {
            which: UiWizardButtonId::Cancel.to_u8(),
            action: UiWizardButtonAction::SetEnabled.to_u8(),
            value: enabled.into(),
        })
    }

    pub fn ui_set_next_text(&mut self, text: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::UiWizardButton {
            which: UiWizardButtonId::Next.to_u8(),
            action: UiWizardButtonAction::SetText.to_u8(),
            value: text.into(),
        })
    }

    pub fn ui_set_back_text(&mut self, text: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::UiWizardButton {
            which: UiWizardButtonId::Back.to_u8(),
            action: UiWizardButtonAction::SetText.to_u8(),
            value: text.into(),
        })
    }

    pub fn ui_set_cancel_text(&mut self, text: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::UiWizardButton {
            which: UiWizardButtonId::Cancel.to_u8(),
            action: UiWizardButtonAction::SetText.to_u8(),
            value: text.into(),
        })
    }

    pub fn ui_set_header(&mut self, title: impl Into<Expr>, subtitle: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::UiSetHeader {
            title: title.into(),
            subtitle: subtitle.into(),
        })
    }

    pub fn ui_set_control_enabled(
        &mut self,
        target: impl Into<Expr>,
        enabled: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::SetEnabled.to_u8(),
            args: vec![enabled.into()],
            result_var: None,
        })
    }

    pub fn ui_set_control_visible(
        &mut self,
        target: impl Into<Expr>,
        visible: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::SetVisible.to_u8(),
            args: vec![visible.into()],
            result_var: None,
        })
    }

    pub fn ui_set_control_state(
        &mut self,
        target: impl Into<Expr>,
        checked: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::SetState.to_u8(),
            args: vec![checked.into()],
            result_var: None,
        })
    }

    pub fn ui_set_control_colors(
        &mut self,
        target: impl Into<Expr>,
        fg_rgb: impl Into<Expr>,
        bg_rgb: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::SetColors.to_u8(),
            args: vec![fg_rgb.into(), bg_rgb.into()],
            result_var: None,
        })
    }

    pub fn ui_set_control_font(
        &mut self,
        target: impl Into<Expr>,
        face: impl Into<Expr>,
        size_pt: impl Into<Expr>,
        weight: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::SetFont.to_u8(),
            args: vec![face.into(), size_pt.into(), weight.into()],
            result_var: None,
        })
    }

    pub fn ui_add_control_item(
        &mut self,
        target: impl Into<Expr>,
        text: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::AddItem.to_u8(),
            args: vec![text.into()],
            result_var: None,
        })
    }

    pub fn ui_set_control_image(
        &mut self,
        target: impl Into<Expr>,
        src: impl IntoPathExpr,
    ) -> &mut Self {
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::SetImage.to_u8(),
            args: vec![src.into_path_expr()],
            result_var: None,
        })
    }

    pub fn ui_set_control_text(
        &mut self,
        target: impl Into<Expr>,
        text: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::SetText.to_u8(),
            args: vec![text.into()],
            result_var: None,
        })
    }

    pub fn ui_set_control_bounds(
        &mut self,
        target: impl Into<Expr>,
        x: impl Into<Expr>,
        y: impl Into<Expr>,
        w: impl Into<Expr>,
        h: impl Into<Expr>,
        raw_px: bool,
    ) -> &mut Self {
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::SetBounds.to_u8(),
            args: vec![x.into(), y.into(), w.into(), h.into(), Expr::bool(raw_px)],
            result_var: None,
        })
    }

    pub fn ui_set_control_placeholder(
        &mut self,
        target: impl Into<Expr>,
        text: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::SetPlaceholder.to_u8(),
            args: vec![text.into()],
            result_var: None,
        })
    }

    pub fn ui_set_control_progress(
        &mut self,
        target: impl Into<Expr>,
        value: impl Into<Expr>,
        max: Option<Expr>,
    ) -> &mut Self {
        let mut args = vec![value.into()];
        if let Some(m) = max {
            args.push(m);
        }
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::SetProgress.to_u8(),
            args,
            result_var: None,
        })
    }

    pub fn ui_set_control_marquee(
        &mut self,
        target: impl Into<Expr>,
        enabled: impl Into<Expr>,
        speed_ms: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::SetMarquee.to_u8(),
            args: vec![enabled.into(), speed_ms.into()],
            result_var: None,
        })
    }

    pub fn ui_set_control_tooltip(
        &mut self,
        target: impl Into<Expr>,
        text: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::UiControlState {
            target: target.into(),
            action: UiControlAction::SetTooltip.to_u8(),
            args: vec![text.into()],
            result_var: None,
        })
    }

    pub fn ui_send_message(
        &mut self,
        target: impl Into<Expr>,
        msg: impl Into<Expr>,
        w_param: impl Into<Expr>,
        l_param: impl Into<Expr>,
        result_var: Option<&str>,
    ) -> &mut Self {
        self.raw(Stmt::UiSendMessage {
            target: target.into(),
            msg: msg.into(),
            w_param: w_param.into(),
            l_param: l_param.into(),
            result_var: result_var.map(str::to_string),
        })
    }

    pub fn ui_set_theme(
        &mut self,
        color_scheme: impl Into<Expr>,
        backdrop: impl Into<Expr>,
        corner: impl Into<Expr>,
        accent_color: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::UiSetTheme {
            color_scheme: color_scheme.into(),
            backdrop: backdrop.into(),
            corner: corner.into(),
            accent_color: accent_color.into(),
        })
    }

    pub fn ui_run_background<F, D>(&mut self, task: F, on_done: Option<D>) -> &mut Self
    where
        F: FnOnce(&mut Self),
        D: FnOnce(&mut Self),
    {
        let task_func = self.alloc_synth_fn("bg_task", task);
        let on_done_func = on_done.map(|d| self.alloc_synth_fn("bg_done", d));
        self.raw(Stmt::UiRunAsync {
            task_func,
            on_done_func,
        })
    }

    pub fn set_branding_text(&mut self, text: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::SetBrandingText { text: text.into() })
    }

    pub fn set_window_title(&mut self, title: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::SetWindowTitle {
            title: title.into(),
        })
    }

    // --- Direct2D / DirectWrite Canvas ---

    /// Execute multiple Direct2D / DirectWrite drawing commands against a single canvas target.
    pub fn canvas(
        &mut self,
        target: impl Into<Expr>,
        f: impl FnOnce(&mut CanvasBuilder<'_, '_>),
    ) -> &mut Self {
        let target = target.into();
        let mut cb = CanvasBuilder {
            builder: self,
            target: &target,
        };
        f(&mut cb);
        self
    }

    pub fn canvas_clear(
        &mut self,
        target: impl Into<Expr>,
        color: impl Into<Expr>,
        alpha: f64,
    ) -> &mut Self {
        self.raw(Stmt::UiCanvas {
            target: target.into(),
            op: UiCanvasAction::Clear.to_u8(),
            args: vec![color.into(), canvas_num(alpha)],
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn canvas_fill_rect(
        &mut self,
        target: impl Into<Expr>,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        color: impl Into<Expr>,
        radius: f64,
        alpha: f64,
    ) -> &mut Self {
        self.raw(Stmt::UiCanvas {
            target: target.into(),
            op: UiCanvasAction::FillRect.to_u8(),
            args: vec![
                canvas_num(x),
                canvas_num(y),
                canvas_num(w),
                canvas_num(h),
                color.into(),
                canvas_num(radius),
                canvas_num(alpha),
            ],
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn canvas_stroke_rect(
        &mut self,
        target: impl Into<Expr>,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        color: impl Into<Expr>,
        stroke_width: f64,
        radius: f64,
        alpha: f64,
    ) -> &mut Self {
        self.raw(Stmt::UiCanvas {
            target: target.into(),
            op: UiCanvasAction::StrokeRect.to_u8(),
            args: vec![
                canvas_num(x),
                canvas_num(y),
                canvas_num(w),
                canvas_num(h),
                color.into(),
                canvas_num(stroke_width),
                canvas_num(radius),
                canvas_num(alpha),
            ],
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn canvas_fill_gradient(
        &mut self,
        target: impl Into<Expr>,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        from_color: impl Into<Expr>,
        to_color: impl Into<Expr>,
        angle_deg: f64,
        radius: f64,
    ) -> &mut Self {
        self.raw(Stmt::UiCanvas {
            target: target.into(),
            op: UiCanvasAction::FillGradient.to_u8(),
            args: vec![
                canvas_num(x),
                canvas_num(y),
                canvas_num(w),
                canvas_num(h),
                from_color.into(),
                to_color.into(),
                canvas_num(angle_deg),
                canvas_num(radius),
            ],
        })
    }

    pub fn canvas_fill_circle(
        &mut self,
        target: impl Into<Expr>,
        cx: f64,
        cy: f64,
        r: f64,
        color: impl Into<Expr>,
        alpha: f64,
    ) -> &mut Self {
        self.raw(Stmt::UiCanvas {
            target: target.into(),
            op: UiCanvasAction::FillCircle.to_u8(),
            args: vec![
                canvas_num(cx),
                canvas_num(cy),
                canvas_num(r),
                color.into(),
                canvas_num(alpha),
            ],
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn canvas_stroke_circle(
        &mut self,
        target: impl Into<Expr>,
        cx: f64,
        cy: f64,
        r: f64,
        color: impl Into<Expr>,
        stroke_width: f64,
        alpha: f64,
    ) -> &mut Self {
        self.raw(Stmt::UiCanvas {
            target: target.into(),
            op: UiCanvasAction::StrokeCircle.to_u8(),
            args: vec![
                canvas_num(cx),
                canvas_num(cy),
                canvas_num(r),
                color.into(),
                canvas_num(stroke_width),
                canvas_num(alpha),
            ],
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn canvas_draw_line(
        &mut self,
        target: impl Into<Expr>,
        x1: f64,
        y1: f64,
        x2: f64,
        y2: f64,
        color: impl Into<Expr>,
        stroke_width: f64,
        alpha: f64,
    ) -> &mut Self {
        self.raw(Stmt::UiCanvas {
            target: target.into(),
            op: UiCanvasAction::DrawLine.to_u8(),
            args: vec![
                canvas_num(x1),
                canvas_num(y1),
                canvas_num(x2),
                canvas_num(y2),
                color.into(),
                canvas_num(stroke_width),
                canvas_num(alpha),
            ],
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn canvas_draw_text(
        &mut self,
        target: impl Into<Expr>,
        text: impl Into<Expr>,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        color: impl Into<Expr>,
        font_size: f64,
        bold: bool,
        font_name: impl Into<Expr>,
        align: impl Into<Expr>,
    ) -> &mut Self {
        self.raw(Stmt::UiCanvas {
            target: target.into(),
            op: UiCanvasAction::DrawText.to_u8(),
            args: vec![
                text.into(),
                canvas_num(x),
                canvas_num(y),
                canvas_num(w),
                canvas_num(h),
                color.into(),
                canvas_num(font_size),
                Expr::bool(bold),
                font_name.into(),
                align.into(),
            ],
        })
    }

    /// Draw DirectWrite text using an ergonomic [`CanvasText`] spec (supports dynamic [`Expr`] geometry).
    pub fn canvas_text(&mut self, target: impl Into<Expr>, text: CanvasText) -> &mut Self {
        self.raw(Stmt::UiCanvas {
            target: target.into(),
            op: UiCanvasAction::DrawText.to_u8(),
            args: vec![
                text.text,
                text.rect.x,
                text.rect.y,
                text.rect.w,
                text.rect.h,
                text.color,
                text.font_size,
                Expr::bool(text.bold),
                text.font_name,
                text.align,
            ],
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn canvas_draw_image(
        &mut self,
        target: impl Into<Expr>,
        src: impl IntoPathExpr,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        opacity: f64,
    ) -> &mut Self {
        self.raw(Stmt::UiCanvas {
            target: target.into(),
            op: UiCanvasAction::DrawImage.to_u8(),
            args: vec![
                src.into_path_expr(),
                canvas_num(x),
                canvas_num(y),
                canvas_num(w),
                canvas_num(h),
                canvas_num(opacity),
            ],
        })
    }

    pub fn canvas_flush(&mut self, target: impl Into<Expr>) -> &mut Self {
        self.raw(Stmt::UiCanvas {
            target: target.into(),
            op: UiCanvasAction::Flush.to_u8(),
            args: Vec::new(),
        })
    }

    // --- Built-in native plugins ---

    pub fn ns_dialog(
        &mut self,
        dialog_op: NsDialogOpSpec,
        args: impl IntoIterator<Item = Expr>,
        result_var: Option<&str>,
    ) -> &mut Self {
        self.raw(Stmt::NsDialog {
            dialog_op,
            args: args.into_iter().collect(),
            result_var: result_var.map(str::to_string),
        })
    }

    pub fn ns_dialog_on_click(
        &mut self,
        hwnd: impl Into<Expr>,
        handler: impl FnOnce(&mut Self),
    ) -> &mut Self {
        let name = self.alloc_synth_fn("nsd_click", handler);
        self.ns_dialog(NsDialogOpSpec::OnClick, [hwnd.into(), Expr::str(name)], None)
    }

    pub fn ns_dialog_on_change(
        &mut self,
        hwnd: impl Into<Expr>,
        handler: impl FnOnce(&mut Self),
    ) -> &mut Self {
        let name = self.alloc_synth_fn("nsd_change", handler);
        self.ns_dialog(NsDialogOpSpec::OnChange, [hwnd.into(), Expr::str(name)], None)
    }

    pub fn ns_dialog_on_notify(
        &mut self,
        hwnd: impl Into<Expr>,
        handler: impl FnOnce(&mut Self),
    ) -> &mut Self {
        let name = self.alloc_synth_fn("nsd_notify", handler);
        self.ns_dialog(NsDialogOpSpec::OnNotify, [hwnd.into(), Expr::str(name)], None)
    }

    pub fn start_menu(
        &mut self,
        menu_op: StartMenuOpSpec,
        args: impl IntoIterator<Item = Expr>,
        result_var: Option<&str>,
    ) -> &mut Self {
        self.raw(Stmt::StartMenu {
            menu_op,
            args: args.into_iter().collect(),
            result_var: result_var.map(str::to_string),
        })
    }

    pub fn lang_dialog(
        &mut self,
        args: impl IntoIterator<Item = Expr>,
        result_var: Option<&str>,
    ) -> &mut Self {
        self.raw(Stmt::LangDialog {
            args: args.into_iter().collect(),
            result_var: result_var.map(str::to_string),
        })
    }

    pub fn user_info(&mut self, info_op: UserInfoOpSpec, result_var: Option<&str>) -> &mut Self {
        self.raw(Stmt::UserInfo {
            info_op,
            result_var: result_var.map(str::to_string),
        })
    }
}

/// Scoped Direct2D / DirectWrite canvas builder created via [`ScriptBuilder::canvas`].
pub struct CanvasBuilder<'a, 'b> {
    builder: &'a mut ScriptBuilder,
    target: &'b Expr,
}

impl CanvasBuilder<'_, '_> {
    pub fn clear(&mut self, color: impl Into<Expr>, alpha: f64) -> &mut Self {
        self.builder.canvas_clear(self.target.clone(), color, alpha);
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fill_rect(
        &mut self,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        color: impl Into<Expr>,
        radius: f64,
        alpha: f64,
    ) -> &mut Self {
        self.builder
            .canvas_fill_rect(self.target.clone(), x, y, w, h, color, radius, alpha);
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn stroke_rect(
        &mut self,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        color: impl Into<Expr>,
        stroke_width: f64,
        radius: f64,
        alpha: f64,
    ) -> &mut Self {
        self.builder.canvas_stroke_rect(
            self.target.clone(),
            x,
            y,
            w,
            h,
            color,
            stroke_width,
            radius,
            alpha,
        );
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fill_gradient(
        &mut self,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        from_color: impl Into<Expr>,
        to_color: impl Into<Expr>,
        angle_deg: f64,
        radius: f64,
    ) -> &mut Self {
        self.builder.canvas_fill_gradient(
            self.target.clone(),
            x,
            y,
            w,
            h,
            from_color,
            to_color,
            angle_deg,
            radius,
        );
        self
    }

    pub fn fill_circle(
        &mut self,
        cx: f64,
        cy: f64,
        r: f64,
        color: impl Into<Expr>,
        alpha: f64,
    ) -> &mut Self {
        self.builder
            .canvas_fill_circle(self.target.clone(), cx, cy, r, color, alpha);
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn stroke_circle(
        &mut self,
        cx: f64,
        cy: f64,
        r: f64,
        color: impl Into<Expr>,
        stroke_width: f64,
        alpha: f64,
    ) -> &mut Self {
        self.builder
            .canvas_stroke_circle(self.target.clone(), cx, cy, r, color, stroke_width, alpha);
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn draw_line(
        &mut self,
        x1: f64,
        y1: f64,
        x2: f64,
        y2: f64,
        color: impl Into<Expr>,
        stroke_width: f64,
        alpha: f64,
    ) -> &mut Self {
        self.builder
            .canvas_draw_line(self.target.clone(), x1, y1, x2, y2, color, stroke_width, alpha);
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn draw_text(
        &mut self,
        text: impl Into<Expr>,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        color: impl Into<Expr>,
        font_size: f64,
        bold: bool,
        font_name: impl Into<Expr>,
        align: impl Into<Expr>,
    ) -> &mut Self {
        self.builder.canvas_draw_text(
            self.target.clone(),
            text,
            x,
            y,
            w,
            h,
            color,
            font_size,
            bold,
            font_name,
            align,
        );
        self
    }

    /// Draw DirectWrite text using an ergonomic [`CanvasText`] specification.
    pub fn text(&mut self, text: CanvasText) -> &mut Self {
        self.builder.canvas_text(self.target.clone(), text);
        self
    }

    /// Fill a rectangle with dynamic [`Rect`] coordinates (`Rect::full()` fills the full canvas).
    pub fn rect(
        &mut self,
        rect: Rect,
        color: impl Into<Expr>,
        radius: impl CanvasNum,
        alpha: impl CanvasNum,
    ) -> &mut Self {
        self.builder.raw(Stmt::UiCanvas {
            target: self.target.clone(),
            op: UiCanvasAction::FillRect.to_u8(),
            args: vec![
                rect.x,
                rect.y,
                rect.w,
                rect.h,
                color.into(),
                radius.into_canvas_expr(),
                alpha.into_canvas_expr(),
            ],
        });
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn draw_image(
        &mut self,
        src: impl IntoPathExpr,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        opacity: f64,
    ) -> &mut Self {
        self.builder
            .canvas_draw_image(self.target.clone(), src, x, y, w, h, opacity);
        self
    }

    pub fn flush(&mut self) -> &mut Self {
        self.builder.canvas_flush(self.target.clone());
        self
    }
}

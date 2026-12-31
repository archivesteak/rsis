//! VM module builder (`VmBuilder`) and typed AST bytecode emitter (`FnEmitter`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use nsi_rs::ir::{CompressMode, DatablockAsset};
use nsi_rs::lang::{LangWarning, PlannedManifestLanguages};
use rsis_core::common::{OverwriteMode, RegRoot, RegValueKind, ShowWindowCmd};
use rsis_core::identity::{
    VERIFY_SIG_CERT_THUMBPRINTS, VERIFY_SIG_FLAG_REQUIRE_TIMESTAMP, VERIFY_SIG_GET_IDENTITY,
    VERIFY_SIG_GET_SPKI, VERIFY_SIG_GET_THUMBPRINT, VERIFY_SIG_SAME_PUBLISHER,
    VERIFY_SIG_SPKI_LIST, VERIFY_SIG_TRUSTED,
};
use rsis_core::vm::{
    CodeTarget, ConstValue, EnvAction, HostOp, KnownFolderId, ManifestUpgradePlan, NsDialogOp,
    ReceiptRecordKind, StartMenuOp, StringTemplate, TemplatePart, UserInfoOp, VmInstr, VmModule,
    BIT_AND, BIT_NOT, BIT_OR, BIT_SAR, BIT_SHL, BIT_SHR, BIT_XOR, CMP_EQ, CMP_GE, CMP_GT, CMP_LE,
    CMP_LT, CMP_NE, CMP_STREQ, CMP_STREQ_CI, CMP_STRICT_EQ, CMP_STRICT_NE, CMP_STRNE, CMP_STRNE_CI,
    LIST_LEN,
};

use crate::compiler::lower_common::VmModuleBuilder;
use crate::spec::ast::{BinaryOp, Expr, Stmt, UnaryOp};
use crate::spec::error::SpecError;
use crate::spec::lower::arp_uninstall::AutoUninstallInventory;
use crate::spec::lower::sections::{emit_ensure_parent_dir, emit_shortcut_entry};
use crate::spec::lower::template::{
    global_slot_to_builtin_id, parse_template_with_warnings, GlobalTable,
};
use crate::spec::resolve::{
    normalize_win_dest_path, resolve_file_timestamp, resolve_host_path_checked,
};
use crate::spec::validate::MAX_SPEC_DEPTH;

pub(super) struct VmBuilder<'a, 'p> {
    pub globals: &'a GlobalTable,
    pub planned: &'p PlannedManifestLanguages,
    pub inner: VmModuleBuilder,
    pub upgrade_plans: Vec<ManifestUpgradePlan>,
    pub lang_warnings: Vec<LangWarning>,
    pub warnings: Vec<String>,
}

impl<'a, 'p> VmBuilder<'a, 'p> {
    pub(super) fn new(globals: &'a GlobalTable, planned: &'p PlannedManifestLanguages) -> Self {
        Self {
            globals,
            planned,
            inner: VmModuleBuilder::new(),
            upgrade_plans: Vec::new(),
            lang_warnings: Vec::new(),
            warnings: Vec::new(),
        }
    }

    pub(super) fn register_code_target(&mut self, func_id: u32) -> i64 {
        self.inner.intern_code_target(CodeTarget::Function(func_id)) as i64
    }

    pub(super) fn intern_const(&mut self, val: ConstValue) -> u32 {
        self.inner.intern_const(val)
    }

    pub(super) fn reserve_function(&mut self, name: &str, param_count: u8) -> u32 {
        self.inner.reserve_function(name, param_count, 0)
    }

    pub(super) fn parse_template(&mut self, raw: &str) -> StringTemplate {
        parse_template_with_warnings(raw, self.globals, self.planned, Some(&mut self.warnings))
    }

    pub(super) fn into_module(self) -> VmModule {
        self.inner.into_module()
    }
}

struct LoopContext {
    break_patches: Vec<usize>,
    continue_patches: Vec<usize>,
    try_depth: usize,
}

pub(super) struct EmitterContext<'a> {
    pub base_dir: Option<&'a Path>,
    pub allowed_roots: &'a [PathBuf],
    pub source_date_epoch: Option<i64>,
    pub is_uninstall: bool,
}

pub(super) struct FnEmitter<'a, 'b, 'p> {
    pub vm: &'a mut VmBuilder<'b, 'p>,
    pub assets: &'a mut Vec<DatablockAsset>,
    pub fn_ids: &'a HashMap<String, u32>,
    pub base_dir: Option<&'a Path>,
    pub allowed_roots: &'a [PathBuf],
    pub source_date_epoch: Option<i64>,
    pub is_uninstall: bool,
    pub emit_receipt: bool,
    pub extracted_bytes: u64,
    pub code: Vec<VmInstr>,
    local_scopes: Vec<HashMap<String, u16>>,
    next_local: u16,
    loops: Vec<LoopContext>,
    try_depth: usize,
    depth: usize,
}

impl<'a, 'b, 'p> FnEmitter<'a, 'b, 'p> {
    pub(super) fn new(
        vm: &'a mut VmBuilder<'b, 'p>,
        assets: &'a mut Vec<DatablockAsset>,
        fn_ids: &'a HashMap<String, u32>,
        ctx: EmitterContext<'a>,
        params: &[String],
    ) -> Self {
        let mut root_locals = HashMap::new();
        for (i, p) in params.iter().enumerate() {
            root_locals.insert(p.to_ascii_lowercase(), i as u16);
        }
        Self {
            vm,
            assets,
            fn_ids,
            base_dir: ctx.base_dir,
            allowed_roots: ctx.allowed_roots,
            source_date_epoch: ctx.source_date_epoch,
            is_uninstall: ctx.is_uninstall,
            emit_receipt: false,
            extracted_bytes: 0,
            code: Vec::new(),
            local_scopes: vec![root_locals],
            next_local: params.len() as u16,
            loops: Vec::new(),
            try_depth: 0,
            depth: 0,
        }
    }

    pub(super) fn with_receipt(mut self, emit_receipt: bool) -> Self {
        self.emit_receipt = emit_receipt;
        self
    }

    fn push_scope(&mut self) {
        self.local_scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        if self.local_scopes.len() > 1 {
            self.local_scopes.pop();
        }
    }

    fn lookup_local(&self, lower_name: &str) -> Option<u16> {
        for scope in self.local_scopes.iter().rev() {
            if let Some(&slot) = scope.get(lower_name) {
                return Some(slot);
            }
        }
        None
    }

    pub(super) fn alloc_local(&mut self, name: Option<&str>) -> Result<u16, SpecError> {
        let slot = self.next_local;
        self.next_local = self.next_local.checked_add(1).ok_or_else(|| {
            SpecError::Lower("function exceeds maximum of 65535 local variables".into())
        })?;
        if let Some(n) = name {
            if let Some(scope) = self.local_scopes.last_mut() {
                scope.insert(n.to_ascii_lowercase(), slot);
            }
        }
        Ok(slot)
    }

    pub(super) fn add_asset(&mut self, asset: DatablockAsset) -> u32 {
        let id = self.assets.len() as u32;
        self.assets.push(asset);
        id
    }

    #[inline]
    pub(super) fn emit(&mut self, instr: VmInstr) -> usize {
        let pc = self.code.len();
        self.code.push(instr);
        pc
    }

    pub(super) fn emit_const_int(&mut self, v: i64) {
        let idx = self.vm.intern_const(ConstValue::Int(v));
        self.emit(VmInstr::PushConst(idx));
    }

    pub(super) fn emit_const_str(&mut self, s: &str) {
        let idx = self.vm.intern_const(ConstValue::Str(s.to_string()));
        self.emit(VmInstr::PushConst(idx));
    }

    pub(super) fn patch_jump(&mut self, pc: usize, target: usize) {
        let t = target as u32;
        match &mut self.code[pc] {
            VmInstr::Jump(dest)
            | VmInstr::JumpIfFalse(dest)
            | VmInstr::JumpIfTrue(dest)
            | VmInstr::TryPush(dest) => *dest = t,
            _ => unreachable!("attempted to patch non-jump instruction"),
        }
    }

    fn emit_load_var(&mut self, name: &str) -> Result<(), SpecError> {
        let clean = name.strip_prefix('$').unwrap_or(name);
        if let Some(slot) = self.lookup_local(&clean.to_ascii_lowercase()) {
            self.emit(VmInstr::LoadLocal(slot));
            return Ok(());
        }
        if let Some(kf) = KnownFolderId::from_nsis_name(clean) {
            self.emit(VmInstr::LoadKnownFolder(kf));
            return Ok(());
        }
        if let Some(slot) = self.vm.globals.lookup(clean) {
            if let Some(bid) = global_slot_to_builtin_id(slot) {
                self.emit(VmInstr::LoadBuiltin(bid));
            } else {
                self.emit(VmInstr::LoadGlobal(slot));
            }
            return Ok(());
        }
        Err(SpecError::Lower(format!("undeclared variable '{name}'")))
    }

    fn emit_store_var(&mut self, name: &str) -> Result<(), SpecError> {
        let clean = name.strip_prefix('$').unwrap_or(name);
        if let Some(slot) = self.lookup_local(&clean.to_ascii_lowercase()) {
            self.emit(VmInstr::StoreLocal(slot));
            return Ok(());
        }
        if let Some(slot) = self.vm.globals.lookup(clean) {
            if let Some(bid) = global_slot_to_builtin_id(slot) {
                self.emit(VmInstr::StoreBuiltin(bid));
            } else {
                self.emit(VmInstr::StoreGlobal(slot));
            }
            return Ok(());
        }
        // Implicitly allocate local when assigning an undeclared temporary variable (e.g., resultVar)
        let slot = self.alloc_local(Some(clean))?;
        self.emit(VmInstr::StoreLocal(slot));
        Ok(())
    }

    pub(super) fn emit_template_str(&mut self, raw: &str) {
        let tpl = self.vm.parse_template(raw);
        if tpl.0.is_empty() {
            self.emit_const_str("");
            return;
        }
        if tpl.0.len() == 1 {
            if let TemplatePart::Literal(ref s) = tpl.0[0] {
                self.emit_const_str(s);
                return;
            }
        }
        const CHUNK_LIMIT: usize = 4096;
        let mut pending: usize = 0;
        for part in tpl.0 {
            match part {
                TemplatePart::Literal(s) => self.emit_const_str(&s),
                TemplatePart::Global(slot) => {
                    if let Some(bid) = global_slot_to_builtin_id(slot) {
                        self.emit(VmInstr::LoadBuiltin(bid));
                    } else {
                        self.emit(VmInstr::LoadGlobal(slot));
                    }
                    self.emit(VmInstr::ToStr);
                }
                TemplatePart::KnownFolder(kf) => {
                    self.emit(VmInstr::LoadKnownFolder(kf));
                }
                TemplatePart::LangStr(slot) => {
                    self.emit_const_int(slot as i64);
                    self.emit(VmInstr::HostCall(HostOp::ResolveLangStr, 1));
                }
            }
            pending += 1;
            if pending == CHUNK_LIMIT {
                self.emit(VmInstr::StrConcat(CHUNK_LIMIT as u16));
                pending = 1;
            }
        }
        if pending > 1 {
            self.emit(VmInstr::StrConcat(pending as u16));
        }
    }

    fn emit_expr(&mut self, expr: &Expr) -> Result<(), SpecError> {
        if self.depth >= MAX_SPEC_DEPTH {
            return Err(SpecError::Lower(format!(
                "expression nesting exceeds maximum depth of {MAX_SPEC_DEPTH}"
            )));
        }
        self.depth += 1;
        let res = self.emit_expr_inner(expr);
        self.depth -= 1;
        res
    }

    fn emit_expr_inner(&mut self, expr: &Expr) -> Result<(), SpecError> {
        match expr {
            Expr::Null => {
                self.emit(VmInstr::PushNull);
            }
            Expr::Bool { value } => {
                self.emit(VmInstr::PushBool(*value));
            }
            Expr::Int { value } => {
                self.emit_const_int(*value);
            }
            Expr::Str { value } => {
                self.emit_const_str(value);
            }
            Expr::Template { value } => {
                self.emit_template_str(value);
            }
            Expr::Var { name } => {
                self.emit_load_var(name)?;
            }
            Expr::Builtin { id } => {
                self.emit(VmInstr::LoadBuiltin(id.to_vm()));
            }
            Expr::KnownFolder { id } => {
                self.emit(VmInstr::LoadKnownFolder((*id).into()));
            }
            Expr::LangStr { name } => {
                if let Some(slot) = self.vm.planned.slot_index(name) {
                    self.emit_const_int(slot as i64);
                    self.emit(VmInstr::HostCall(HostOp::ResolveLangStr, 1));
                } else {
                    self.vm
                        .lang_warnings
                        .push(LangWarning::UndefinedLangString { name: name.clone() });
                    self.emit_const_str("");
                }
            }
            Expr::List { items } => {
                for item in items {
                    self.emit_expr(item)?;
                }
                let count = u16::try_from(items.len())
                    .map_err(|_| SpecError::Lower("list literal exceeds u16::MAX items".into()))?;
                self.emit(VmInstr::NewList(count));
            }
            Expr::Map { entries } => {
                for (k, v) in entries {
                    self.emit_const_str(k);
                    self.emit_expr(v)?;
                }
                let count = u16::try_from(entries.len())
                    .map_err(|_| SpecError::Lower("map literal exceeds u16::MAX entries".into()))?;
                self.emit(VmInstr::NewMap(count));
            }
            Expr::Unary { op, expr } => {
                self.emit_expr(expr)?;
                match op {
                    UnaryOp::Neg => {
                        self.emit(VmInstr::Neg);
                    }
                    UnaryOp::Not => {
                        self.emit(VmInstr::Not);
                    }
                    UnaryOp::BitNot => {
                        self.emit(VmInstr::BitOp(BIT_NOT));
                    }
                    UnaryOp::ToInt => {
                        self.emit(VmInstr::ToInt(rsis_core::common::IntWidth::Bits64));
                    }
                    UnaryOp::ToStr => {
                        self.emit(VmInstr::ToStr);
                    }
                }
            }
            Expr::Binary { op, lhs, rhs } => match op {
                BinaryOp::And => {
                    self.emit_expr(lhs)?;
                    self.emit(VmInstr::Dup);
                    let jmp_false = self.emit(VmInstr::JumpIfFalse(0));
                    self.emit(VmInstr::Pop);
                    self.emit_expr(rhs)?;
                    let end = self.code.len();
                    self.patch_jump(jmp_false, end);
                }
                BinaryOp::Or => {
                    self.emit_expr(lhs)?;
                    self.emit(VmInstr::Dup);
                    let jmp_true = self.emit(VmInstr::JumpIfTrue(0));
                    self.emit(VmInstr::Pop);
                    self.emit_expr(rhs)?;
                    let end = self.code.len();
                    self.patch_jump(jmp_true, end);
                }
                BinaryOp::Concat => {
                    self.emit_expr(lhs)?;
                    self.emit(VmInstr::ToStr);
                    self.emit_expr(rhs)?;
                    self.emit(VmInstr::ToStr);
                    self.emit(VmInstr::StrConcat(2));
                }
                _ => {
                    self.emit_expr(lhs)?;
                    self.emit_expr(rhs)?;
                    let instr = match op {
                        BinaryOp::Add => VmInstr::Add,
                        BinaryOp::Sub => VmInstr::Sub,
                        BinaryOp::Mul => VmInstr::Mul,
                        BinaryOp::Div => VmInstr::Div,
                        BinaryOp::Mod => VmInstr::Mod,
                        BinaryOp::BitAnd => VmInstr::BitOp(BIT_AND),
                        BinaryOp::BitOr => VmInstr::BitOp(BIT_OR),
                        BinaryOp::BitXor => VmInstr::BitOp(BIT_XOR),
                        BinaryOp::Shl => VmInstr::BitOp(BIT_SHL),
                        BinaryOp::Sar => VmInstr::BitOp(BIT_SAR),
                        BinaryOp::Shr => VmInstr::BitOp(BIT_SHR),
                        BinaryOp::Eq => VmInstr::Cmp(CMP_EQ),
                        BinaryOp::Ne => VmInstr::Cmp(CMP_NE),
                        BinaryOp::Lt => VmInstr::Cmp(CMP_LT),
                        BinaryOp::Le => VmInstr::Cmp(CMP_LE),
                        BinaryOp::Gt => VmInstr::Cmp(CMP_GT),
                        BinaryOp::Ge => VmInstr::Cmp(CMP_GE),
                        BinaryOp::StrEq => VmInstr::Cmp(CMP_STREQ),
                        BinaryOp::StrNe => VmInstr::Cmp(CMP_STRNE),
                        BinaryOp::StrEqCi => VmInstr::Cmp(CMP_STREQ_CI),
                        BinaryOp::StrNeCi => VmInstr::Cmp(CMP_STRNE_CI),
                        BinaryOp::StrictEq => VmInstr::Cmp(CMP_STRICT_EQ),
                        BinaryOp::StrictNe => VmInstr::Cmp(CMP_STRICT_NE),
                        BinaryOp::And | BinaryOp::Or | BinaryOp::Concat => unreachable!(),
                    };
                    self.emit(instr);
                }
            },
            Expr::Index { target, index } => {
                self.emit_expr(target)?;
                self.emit_expr(index)?;
                self.emit(VmInstr::GetIndex);
            }
            Expr::Call { func, args } => {
                let &fid = self
                    .fn_ids
                    .get(&func.to_ascii_lowercase())
                    .ok_or_else(|| SpecError::Lower(format!("call to undefined function '{func}'")))?;
                for arg in args {
                    self.emit_expr(arg)?;
                }
                let argc = u8::try_from(args.len())
                    .map_err(|_| SpecError::Lower("function call exceeds 255 arguments".into()))?;
                self.emit(VmInstr::Call(fid, argc));
            }
            Expr::StrOp { op, args } => {
                for arg in args {
                    self.emit_expr(arg)?;
                }
                self.emit(VmInstr::StrOp(op.to_vm_op()));
            }
            Expr::ListOp { op, args } => {
                for arg in args {
                    self.emit_expr(arg)?;
                }
                self.emit(VmInstr::ListOp(op.to_vm_op()));
            }
            Expr::FileExists { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::HostCall(HostOp::FileExists, 1));
            }
            Expr::DirExists { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::HostCall(HostOp::DirExists, 1));
            }
            Expr::GetFileSize { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::HostCall(HostOp::GetFileSize, 1));
            }
            Expr::GetFullPath { path, short_name } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::PushBool(*short_name));
                self.emit(VmInstr::HostCall(HostOp::GetFullPathName, 2));
            }
            Expr::ReadTextFile { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::HostCall(HostOp::ReadTextFile, 1));
            }
            Expr::ReadDir { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::HostCall(HostOp::ReadDir, 1));
            }
            Expr::GetEnv { name } => {
                self.emit_expr(name)?;
                self.emit(VmInstr::HostCall(HostOp::GetEnv, 1));
            }
            Expr::ExpandEnv { input } => {
                self.emit_expr(input)?;
                self.emit(VmInstr::HostCall(HostOp::ExpandEnv, 1));
            }
            Expr::RegRead {
                root,
                subkey,
                name,
                as_dword,
            } => {
                self.emit_const_int(RegRoot::from(*root).to_u8() as i64);
                self.emit_expr(subkey)?;
                self.emit_expr(name)?;
                self.emit(VmInstr::PushBool(*as_dword));
                self.emit(VmInstr::HostCall(HostOp::RegRead, 4));
            }
            Expr::IniRead { file, section, key } => {
                self.emit_expr(file)?;
                self.emit_expr(section)?;
                self.emit_expr(key)?;
                self.emit(VmInstr::HostCall(HostOp::IniRead, 3));
            }
            Expr::IsAdmin => {
                self.emit(VmInstr::HostCall(HostOp::IsAdmin, 0));
            }
            Expr::IsWow64 => {
                self.emit(VmInstr::HostCall(HostOp::IsWow64, 0));
            }
            Expr::GetWinVer { field } => {
                self.emit_const_int(field.to_id());
                self.emit(VmInstr::HostCall(HostOp::GetWinVer, 1));
            }
            Expr::GetOsVersion => {
                self.emit(VmInstr::HostCall(HostOp::GetOsVersion, 0));
            }
            Expr::VerifySignature {
                path,
                match_self,
                spki_sha256,
                thumbprints,
                spki_sha256_list,
                thumbprints_list,
                require_timestamp,
            } => {
                let has_spki = !spki_sha256.is_empty() || spki_sha256_list.is_some();
                let has_thumb = !thumbprints.is_empty() || thumbprints_list.is_some();
                let pinning_modes =
                    usize::from(*match_self) + usize::from(has_spki) + usize::from(has_thumb);
                if pinning_modes > 1 {
                    return Err(SpecError::Lower(
                        "verifySignature options matchSelf, spkiSha256, and thumbprints are mutually exclusive"
                            .into(),
                    ));
                }
                self.emit_expr(path)?;
                let mut mode = if *match_self {
                    VERIFY_SIG_SAME_PUBLISHER
                } else if has_spki {
                    VERIFY_SIG_SPKI_LIST
                } else if has_thumb {
                    VERIFY_SIG_CERT_THUMBPRINTS
                } else {
                    VERIFY_SIG_TRUSTED
                };
                if *require_timestamp {
                    mode |= VERIFY_SIG_FLAG_REQUIRE_TIMESTAMP;
                }
                self.emit_const_int(mode);
                if let Some(list_expr) = spki_sha256_list.as_deref().or(thumbprints_list.as_deref())
                {
                    self.emit_expr(list_expr)?;
                } else {
                    let keys = if !spki_sha256.is_empty() {
                        spki_sha256
                    } else {
                        thumbprints
                    };
                    for k in keys {
                        self.emit_expr(k)?;
                    }
                    let key_count = u16::try_from(keys.len()).map_err(|_| {
                        SpecError::Lower(
                            "verifySignature key list exceeds u16::MAX entries".into(),
                        )
                    })?;
                    self.emit(VmInstr::NewList(key_count));
                }
                self.emit(VmInstr::HostCall(HostOp::VerifySignature, 3));
            }
            Expr::GetSignerPublicKeyHash { path } => {
                self.emit_expr(path)?;
                self.emit_const_int(VERIFY_SIG_GET_SPKI);
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::HostCall(HostOp::VerifySignature, 3));
            }
            Expr::GetSignerThumbprint { path } => {
                self.emit_expr(path)?;
                self.emit_const_int(VERIFY_SIG_GET_THUMBPRINT);
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::HostCall(HostOp::VerifySignature, 3));
            }
            Expr::GetInstallerIdentity { path } => {
                self.emit_expr(path)?;
                self.emit_const_int(VERIFY_SIG_GET_IDENTITY);
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::HostCall(HostOp::VerifySignature, 3));
            }
            Expr::ProcessRunning { name } => {
                self.emit_expr(name)?;
                self.emit(VmInstr::HostCall(HostOp::ProcessCheck, 1));
            }
            Expr::UiGetControl { id } => {
                self.emit_expr(id)?;
                self.emit(VmInstr::HostCall(HostOp::UiGetControl, 1));
            }
            Expr::UiControlState {
                target,
                action,
                args,
            } => {
                self.emit_expr(target)?;
                self.emit_const_int(*action as i64);
                for a in args {
                    self.emit_expr(a)?;
                }
                let argc = u8::try_from(2 + args.len()).map_err(|_| {
                    SpecError::Lower(format!(
                        "uiControlState exceeds maximum {} args (got {})",
                        u8::MAX - 2,
                        args.len()
                    ))
                })?;
                self.emit(VmInstr::HostCall(HostOp::UiControlState, argc));
            }
            Expr::UiSendMessage {
                target,
                msg,
                w_param,
                l_param,
            } => {
                self.emit_expr(target)?;
                self.emit_expr(msg)?;
                self.emit_expr(w_param)?;
                self.emit_expr(l_param)?;
                self.emit(VmInstr::HostCall(HostOp::UiSendMessage, 4));
            }
        }
        Ok(())
    }

    pub(super) fn emit_stmts(&mut self, stmts: &[Stmt]) -> Result<(), SpecError> {
        for stmt in stmts {
            self.emit_stmt(stmt)?;
        }
        Ok(())
    }

    fn emit_stmt(&mut self, stmt: &Stmt) -> Result<(), SpecError> {
        if self.depth >= MAX_SPEC_DEPTH {
            return Err(SpecError::Lower(format!(
                "statement nesting exceeds maximum depth of {MAX_SPEC_DEPTH}"
            )));
        }
        self.depth += 1;
        let res = self.emit_stmt_inner(stmt);
        self.depth -= 1;
        res
    }

    fn emit_stmt_inner(&mut self, stmt: &Stmt) -> Result<(), SpecError> {
        match stmt {
            Stmt::Let { name, value } => {
                self.emit_expr(value)?;
                let slot = self.alloc_local(Some(name))?;
                self.emit(VmInstr::StoreLocal(slot));
            }
            Stmt::Set { name, value } => {
                self.emit_expr(value)?;
                self.emit_store_var(name)?;
            }
            Stmt::Expr { expr } => {
                self.emit_expr(expr)?;
                self.emit(VmInstr::Pop);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.emit_expr(cond)?;
                let jmp_else = self.emit(VmInstr::JumpIfFalse(0));
                self.push_scope();
                let then_res = self.emit_stmts(then_body);
                self.pop_scope();
                then_res?;
                if else_body.is_empty() {
                    let end = self.code.len();
                    self.patch_jump(jmp_else, end);
                } else {
                    let jmp_end = self.emit(VmInstr::Jump(0));
                    let else_pc = self.code.len();
                    self.patch_jump(jmp_else, else_pc);
                    self.push_scope();
                    let else_res = self.emit_stmts(else_body);
                    self.pop_scope();
                    else_res?;
                    let end = self.code.len();
                    self.patch_jump(jmp_end, end);
                }
            }
            Stmt::ForEach {
                item_var,
                iterable,
                body,
            } => {
                self.emit_expr(iterable)?;
                self.push_scope();
                let list_slot = match self.alloc_local(None) {
                    Ok(s) => s,
                    Err(e) => {
                        self.pop_scope();
                        return Err(e);
                    }
                };
                let len_slot = match self.alloc_local(None) {
                    Ok(s) => s,
                    Err(e) => {
                        self.pop_scope();
                        return Err(e);
                    }
                };
                let idx_slot = match self.alloc_local(None) {
                    Ok(s) => s,
                    Err(e) => {
                        self.pop_scope();
                        return Err(e);
                    }
                };
                let item_slot = match self.alloc_local(Some(item_var)) {
                    Ok(s) => s,
                    Err(e) => {
                        self.pop_scope();
                        return Err(e);
                    }
                };

                self.emit(VmInstr::Dup);
                self.emit(VmInstr::StoreLocal(list_slot));
                self.emit(VmInstr::ListOp(LIST_LEN));
                self.emit(VmInstr::StoreLocal(len_slot));
                self.emit_const_int(0);
                self.emit(VmInstr::StoreLocal(idx_slot));

                let head_pc = self.code.len();
                self.emit(VmInstr::LoadLocal(idx_slot));
                self.emit(VmInstr::LoadLocal(len_slot));
                self.emit(VmInstr::Cmp(CMP_LT));
                let exit_jmp = self.emit(VmInstr::JumpIfFalse(0));

                self.emit(VmInstr::LoadLocal(list_slot));
                self.emit(VmInstr::LoadLocal(idx_slot));
                self.emit(VmInstr::GetIndex);
                self.emit(VmInstr::StoreLocal(item_slot));

                let try_depth = self.try_depth;
                self.loops.push(LoopContext {
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                    try_depth,
                });
                let body_res = self.emit_stmts(body);
                let ctx = self.loops.pop().unwrap();
                self.pop_scope();
                body_res?;

                let cont_pc = self.code.len();
                for p in ctx.continue_patches {
                    self.patch_jump(p, cont_pc);
                }
                self.emit(VmInstr::LoadLocal(idx_slot));
                self.emit_const_int(1);
                self.emit(VmInstr::Add);
                self.emit(VmInstr::StoreLocal(idx_slot));
                self.emit(VmInstr::Jump(head_pc as u32));

                let end_pc = self.code.len();
                self.patch_jump(exit_jmp, end_pc);
                for p in ctx.break_patches {
                    self.patch_jump(p, end_pc);
                }
            }
            Stmt::While { cond, body } => {
                let head_pc = self.code.len();
                self.emit_expr(cond)?;
                let exit_jmp = self.emit(VmInstr::JumpIfFalse(0));

                let try_depth = self.try_depth;
                self.loops.push(LoopContext {
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                    try_depth,
                });
                self.push_scope();
                let body_res = self.emit_stmts(body);
                self.pop_scope();
                let ctx = self.loops.pop().unwrap();
                body_res?;

                for p in ctx.continue_patches {
                    self.patch_jump(p, head_pc);
                }
                self.emit(VmInstr::Jump(head_pc as u32));

                let end_pc = self.code.len();
                self.patch_jump(exit_jmp, end_pc);
                for p in ctx.break_patches {
                    self.patch_jump(p, end_pc);
                }
            }
            Stmt::Break => {
                let target_try_depth = self
                    .loops
                    .last()
                    .ok_or_else(|| SpecError::Lower("break outside of loop".into()))?
                    .try_depth;
                for _ in target_try_depth..self.try_depth {
                    self.emit(VmInstr::TryPop);
                }
                let pc = self.emit(VmInstr::Jump(0));
                self.loops.last_mut().unwrap().break_patches.push(pc);
            }
            Stmt::Continue => {
                let target_try_depth = self
                    .loops
                    .last()
                    .ok_or_else(|| SpecError::Lower("continue outside of loop".into()))?
                    .try_depth;
                for _ in target_try_depth..self.try_depth {
                    self.emit(VmInstr::TryPop);
                }
                let pc = self.emit(VmInstr::Jump(0));
                self.loops.last_mut().unwrap().continue_patches.push(pc);
            }
            Stmt::Try {
                try_body,
                catch_var,
                catch_body,
            } => {
                let try_push = self.emit(VmInstr::TryPush(0));
                self.try_depth += 1;
                self.push_scope();
                let res = self.emit_stmts(try_body);
                self.pop_scope();
                self.try_depth -= 1;
                res?;
                self.emit(VmInstr::TryPop);
                let jmp_end = self.emit(VmInstr::Jump(0));

                let catch_pc = self.code.len();
                self.patch_jump(try_push, catch_pc);
                self.push_scope();
                let catch_res = (|| -> Result<(), SpecError> {
                    if let Some(ref var_name) = catch_var {
                        let slot = self.alloc_local(Some(var_name))?;
                        self.emit(VmInstr::StoreLocal(slot));
                    } else {
                        self.emit(VmInstr::Pop);
                    }
                    self.emit_stmts(catch_body)
                })();
                self.pop_scope();
                catch_res?;

                let end_pc = self.code.len();
                self.patch_jump(jmp_end, end_pc);
            }
            Stmt::Throw { value } => {
                self.emit_expr(value)?;
                self.emit(VmInstr::Throw);
            }
            Stmt::Return { value } => {
                match value {
                    Some(expr) => self.emit_expr(expr)?,
                    None => {
                        self.emit(VmInstr::PushNull);
                    }
                }
                for _ in 0..self.try_depth {
                    self.emit(VmInstr::TryPop);
                }
                self.emit(VmInstr::Return);
            }
            Stmt::SetOutDir { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::PushBool(true));
                self.emit(VmInstr::PushBool(false));
                self.emit(VmInstr::HostCall(HostOp::CreateDir, 3));
                self.emit(VmInstr::Pop);
            }
            Stmt::CreateDir { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::PushBool(false));
                self.emit(VmInstr::PushBool(false));
                self.emit(VmInstr::HostCall(HostOp::CreateDir, 3));
                self.emit(VmInstr::Pop);
            }
            Stmt::ExtractFile {
                source,
                dest,
                overwrite,
                reserve,
                no_compress,
            } => {
                let host = resolve_host_path_checked(
                    Path::new(source),
                    self.base_dir,
                    self.allowed_roots,
                    "extractFile.source",
                )?;
                let meta = std::fs::metadata(&host).map_err(|err| {
                    if err.kind() == std::io::ErrorKind::NotFound {
                        SpecError::MissingFile {
                            kind: "extractFile source",
                            path: host.clone(),
                        }
                    } else {
                        SpecError::io(
                            format!("reading metadata for extractFile source '{}'", host.display()),
                            err,
                        )
                    }
                })?;
                if !meta.is_file() {
                    return Err(SpecError::Lower(format!(
                        "extractFile source '{}' is not a regular file",
                        host.display()
                    )));
                }
                let ts = resolve_file_timestamp(&host, self.source_date_epoch);
                let mut a = DatablockAsset::from_path(&host);
                a.reserve = *reserve;
                a.no_compress = *no_compress;
                if *no_compress {
                    a.compress_mode = Some(CompressMode::Off);
                }
                a.for_uninstaller = self.is_uninstall;
                a.timestamp = ts;
                a.file_size = Some(meta.len());
                self.extracted_bytes = self.extracted_bytes.saturating_add(meta.len());
                let asset_id = self.add_asset(a);
                let (ft_low, ft_high) = ts.map_or((0i64, 0i64), |t| (t.low as i64, t.high as i64));

                if let Expr::Str { value: raw_dest } | Expr::Template { value: raw_dest } = dest {
                    let norm_dest = normalize_win_dest_path(raw_dest);
                    emit_ensure_parent_dir(self, &norm_dest);
                }

                if self.emit_receipt && !self.is_uninstall {
                    let dest_slot = self.alloc_local(None)?;
                    self.emit_expr(dest)?;
                    self.emit(VmInstr::StoreLocal(dest_slot));

                    self.emit_const_int(asset_id as i64);
                    self.emit(VmInstr::LoadLocal(dest_slot));
                    self.emit_const_int(OverwriteMode::from(*overwrite).to_u8() as i64);
                    self.emit(VmInstr::PushBool(true));
                    self.emit_const_int(ft_low);
                    self.emit_const_int(ft_high);
                    self.emit(VmInstr::HostCall(HostOp::ExtractAsset, 6));
                    self.emit(VmInstr::Pop);

                    self.emit_const_int(ReceiptRecordKind::File.to_u8() as i64);
                    self.emit(VmInstr::LoadLocal(dest_slot));
                    self.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 2));
                    self.emit(VmInstr::Pop);
                } else {
                    self.emit_const_int(asset_id as i64);
                    self.emit_expr(dest)?;
                    self.emit_const_int(OverwriteMode::from(*overwrite).to_u8() as i64);
                    self.emit(VmInstr::PushBool(true));
                    self.emit_const_int(ft_low);
                    self.emit_const_int(ft_high);
                    self.emit(VmInstr::HostCall(HostOp::ExtractAsset, 6));
                    self.emit(VmInstr::Pop);
                }
            }
            Stmt::DeleteFile { path, reboot_ok } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::PushBool(*reboot_ok));
                self.emit(VmInstr::HostCall(HostOp::DeleteFile, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::RmDir {
                path,
                recursive,
                reboot_ok,
            } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::PushBool(*recursive));
                self.emit(VmInstr::PushBool(*reboot_ok));
                self.emit(VmInstr::HostCall(HostOp::RmDir, 3));
                self.emit(VmInstr::Pop);
            }
            Stmt::Rename {
                source,
                dest,
                reboot_ok,
            } => {
                self.emit_expr(source)?;
                self.emit_expr(dest)?;
                self.emit(VmInstr::PushBool(*reboot_ok));
                self.emit(VmInstr::HostCall(HostOp::Rename, 3));
                self.emit(VmInstr::Pop);
            }
            Stmt::CopyFiles {
                source,
                dest,
                silent,
                files_only,
            } => {
                self.emit_expr(source)?;
                self.emit_expr(dest)?;
                self.emit(VmInstr::PushBool(*silent));
                self.emit(VmInstr::PushBool(*files_only));
                self.emit(VmInstr::HostCall(HostOp::CopyFiles, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::SetFileAttributes { path, attributes } => {
                self.emit_expr(path)?;
                self.emit_const_int(*attributes as i64);
                self.emit(VmInstr::HostCall(HostOp::SetFileAttributes, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::WriteTextFile { path, content } => {
                self.emit_expr(path)?;
                self.emit_expr(content)?;
                self.emit(VmInstr::HostCall(HostOp::WriteTextFile, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::RegWrite {
                root,
                subkey,
                name,
                kind,
                value,
            } => {
                self.emit_const_int(RegRoot::from(*root).to_u8() as i64);
                self.emit_expr(subkey)?;
                self.emit_expr(name)?;
                self.emit_const_int(RegValueKind::from(*kind).to_u8() as i64);
                self.emit_expr(value)?;
                self.emit(VmInstr::HostCall(HostOp::RegWrite, 5));
                self.emit(VmInstr::Pop);
            }
            Stmt::RegDeleteValue { root, subkey, name } => {
                self.emit_const_int(RegRoot::from(*root).to_u8() as i64);
                self.emit_expr(subkey)?;
                self.emit_expr(name)?;
                self.emit_const_int(0);
                self.emit(VmInstr::HostCall(HostOp::RegDelete, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::RegDeleteKey {
                root,
                subkey,
                only_if_empty,
            } => {
                self.emit_const_int(RegRoot::from(*root).to_u8() as i64);
                self.emit_expr(subkey)?;
                self.emit(VmInstr::PushNull);
                self.emit_const_int(if *only_if_empty { 3 } else { 0 });
                self.emit(VmInstr::HostCall(HostOp::RegDelete, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::IniWrite {
                file,
                section,
                key,
                value,
            } => {
                self.emit_expr(file)?;
                self.emit_expr(section)?;
                self.emit_expr(key)?;
                self.emit_expr(value)?;
                self.emit(VmInstr::HostCall(HostOp::IniWrite, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::IniDeleteKey { file, section, key } => {
                self.emit_expr(file)?;
                self.emit_expr(section)?;
                self.emit_expr(key)?;
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::HostCall(HostOp::IniWrite, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::IniDeleteSection { file, section } => {
                self.emit_expr(file)?;
                self.emit_expr(section)?;
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::HostCall(HostOp::IniWrite, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::IniFlush { file } => {
                self.emit_expr(file)?;
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::HostCall(HostOp::IniWrite, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::CreateShortcut {
                shortcut,
                link_expr,
                target_expr,
                parameters_expr,
                icon_file_expr,
                description_expr,
            } => {
                let has_dynamic = link_expr.is_some()
                    || target_expr.is_some()
                    || parameters_expr.is_some()
                    || icon_file_expr.is_some()
                    || description_expr.is_some();
                if !has_dynamic {
                    let mut dummy = AutoUninstallInventory::default();
                    let is_un = self.is_uninstall;
                    let rec = self.emit_receipt && !is_un;
                    emit_shortcut_entry(self, shortcut, &mut dummy, is_un, rec);
                } else {
                    let rec = self.emit_receipt && !self.is_uninstall && shortcut.remove_on_uninstall;
                    let link_slot = if rec { Some(self.alloc_local(None)?) } else { None };
                    if let Some(le) = link_expr {
                        if let Expr::Str { value: raw } | Expr::Template { value: raw } = le {
                            let norm = normalize_win_dest_path(raw);
                            emit_ensure_parent_dir(self, &norm);
                        }
                        self.emit_expr(le)?;
                    } else {
                        let norm = normalize_win_dest_path(&shortcut.link);
                        emit_ensure_parent_dir(self, &norm);
                        self.emit_template_str(&norm);
                    }
                    if let Some(slot) = link_slot {
                        self.emit(VmInstr::Dup);
                        self.emit(VmInstr::StoreLocal(slot));
                    }
                    if let Some(te) = target_expr {
                        self.emit_expr(te)?;
                    } else {
                        self.emit_template_str(&shortcut.target);
                    }
                    if let Some(pe) = parameters_expr {
                        self.emit_expr(pe)?;
                    } else {
                        self.emit_template_str(shortcut.parameters.as_deref().unwrap_or(""));
                    }
                    if let Some(ie) = icon_file_expr {
                        self.emit_expr(ie)?;
                    } else {
                        self.emit_template_str(shortcut.icon_file.as_deref().unwrap_or(""));
                    }
                    self.emit_const_int(shortcut.icon_index as i64);
                    let show = shortcut
                        .show_cmd
                        .map(ShowWindowCmd::from)
                        .unwrap_or(ShowWindowCmd::ShowNormal);
                    self.emit_const_int(show.to_i32() as i64);
                    self.emit_const_int(shortcut.hotkey as i64);
                    if let Some(de) = description_expr {
                        self.emit_expr(de)?;
                    } else {
                        self.emit_template_str(shortcut.description.as_deref().unwrap_or(""));
                    }
                    self.emit(VmInstr::PushBool(shortcut.no_working_dir));
                    self.emit(VmInstr::HostCall(HostOp::CreateShortcut, 9));
                    self.emit(VmInstr::Pop);

                    if let Some(slot) = link_slot {
                        self.emit_const_int(ReceiptRecordKind::Shortcut.to_u8() as i64);
                        self.emit(VmInstr::LoadLocal(slot));
                        self.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 2));
                        self.emit(VmInstr::Pop);
                    }
                }
            }
            Stmt::EnvSet { scope, name, value } => {
                self.emit_const_int(scope.to_id());
                self.emit_expr(name)?;
                self.emit_expr(value)?;
                self.emit_const_int(EnvAction::Set.to_u8() as i64);
                self.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::EnvDelete { scope, name } => {
                self.emit_const_int(scope.to_id());
                self.emit_expr(name)?;
                self.emit(VmInstr::PushNull);
                self.emit_const_int(EnvAction::Delete.to_u8() as i64);
                self.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::EnvPathAdd {
                scope,
                dir,
                prepend,
            } => {
                self.emit_const_int(scope.to_id());
                self.emit_const_str("PATH");
                self.emit_expr(dir)?;
                let action = if *prepend {
                    EnvAction::PrependPath
                } else {
                    EnvAction::AppendPath
                };
                self.emit_const_int(action.to_u8() as i64);
                self.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::EnvPathRemove { scope, dir } => {
                self.emit_const_int(scope.to_id());
                self.emit_const_str("PATH");
                self.emit_expr(dir)?;
                self.emit_const_int(EnvAction::RemovePath.to_u8() as i64);
                self.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::Exec {
                command,
                wait,
                exit_code_var,
            } => {
                self.emit_expr(command)?;
                self.emit(VmInstr::PushBool(*wait));
                self.emit(VmInstr::HostCall(HostOp::Exec, 2));
                if let Some(ref var) = exit_code_var {
                    self.emit_store_var(var)?;
                } else {
                    self.emit(VmInstr::Pop);
                }
            }
            Stmt::ShellExec {
                verb,
                file,
                params,
                show_cmd,
                wait,
            } => {
                self.emit_expr(verb)?;
                self.emit_expr(file)?;
                match params {
                    Some(p) => self.emit_expr(p)?,
                    None => self.emit_const_str(""),
                }
                self.emit_const_int(ShowWindowCmd::from(*show_cmd).to_i32() as i64);
                self.emit(VmInstr::PushBool(*wait));
                self.emit_const_int(0);
                self.emit(VmInstr::PushBool(false));
                self.emit(VmInstr::HostCall(HostOp::ShellExec, 7));
                self.emit(VmInstr::Pop);
            }
            Stmt::ProcessKill { name } => {
                self.emit_expr(name)?;
                self.emit_const_int(5000);
                self.emit(VmInstr::HostCall(HostOp::ProcessKill, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::RegDll { path, unregister } => {
                self.emit_expr(path)?;
                self.emit_const_str(if *unregister {
                    "DllUnregisterServer"
                } else {
                    "DllRegisterServer"
                });
                self.emit_const_int(i64::from(*unregister));
                self.emit(VmInstr::PushBool(false));
                self.emit(VmInstr::PushBool(false));
                self.emit(VmInstr::HostCall(HostOp::DllRegister, 5));
                self.emit(VmInstr::Pop);
            }
            Stmt::Sleep { ms } => {
                self.emit_expr(ms)?;
                self.emit(VmInstr::ToInt(rsis_core::common::IntWidth::Bits32));
                self.emit(VmInstr::HostCall(HostOp::Sleep, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::DetailPrint { text } => {
                self.emit_expr(text)?;
                self.emit_const_int(-1);
                self.emit(VmInstr::HostCall(HostOp::DetailPrint, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::MessageBox {
                flags,
                text,
                silent_default,
                result_var,
            } => {
                let packed_flags = match silent_default {
                    Some(sd) if *sd > 0 => (*flags & 0x001F_FFFF) | (((*sd as u32) & 0x7FF) << 21),
                    _ => *flags,
                };
                self.emit_const_int(packed_flags as i64);
                self.emit_expr(text)?;
                self.emit_const_int(silent_default.unwrap_or(0) as i64);
                self.emit(VmInstr::HostCall(HostOp::MessageBox, 3));
                if let Some(ref var) = result_var {
                    self.emit_store_var(var)?;
                } else {
                    self.emit(VmInstr::Pop);
                }
            }
            Stmt::UiSetControl { id, value } => {
                self.emit_expr(id)?;
                self.emit_expr(value)?;
                self.emit(VmInstr::HostCall(HostOp::UiSetControl, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::UiSetNextEnabled { enabled } => {
                self.emit_expr(enabled)?;
                self.emit(VmInstr::HostCall(HostOp::UiSetNextEnabled, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::UiSetHeader { title, subtitle } => {
                self.emit_expr(title)?;
                self.emit_expr(subtitle)?;
                self.emit(VmInstr::HostCall(HostOp::UiSetHeader, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::UiControlState {
                target,
                action,
                args,
                result_var,
            } => {
                self.emit_expr(target)?;
                self.emit_const_int(*action as i64);
                for a in args {
                    self.emit_expr(a)?;
                }
                let argc = u8::try_from(2 + args.len()).map_err(|_| {
                    SpecError::Lower(format!(
                        "uiControlState exceeds maximum {} args (got {})",
                        u8::MAX - 2,
                        args.len()
                    ))
                })?;
                self.emit(VmInstr::HostCall(HostOp::UiControlState, argc));
                if let Some(ref var) = result_var {
                    self.emit_store_var(var)?;
                } else {
                    self.emit(VmInstr::Pop);
                }
            }
            Stmt::UiWizardButton {
                which,
                action,
                value,
            } => {
                self.emit_const_int(*which as i64);
                self.emit_const_int(*action as i64);
                self.emit_expr(value)?;
                self.emit(VmInstr::HostCall(HostOp::UiWizardButton, 3));
                self.emit(VmInstr::Pop);
            }
            Stmt::UiCanvas { target, op, args } => {
                self.emit_expr(target)?;
                self.emit_const_int(*op as i64);
                for a in args {
                    self.emit_expr(a)?;
                }
                let argc = u8::try_from(2 + args.len()).map_err(|_| {
                    SpecError::Lower(format!(
                        "uiCanvas exceeds maximum {} args (got {})",
                        u8::MAX - 2,
                        args.len()
                    ))
                })?;
                self.emit(VmInstr::HostCall(HostOp::UiCanvas, argc));
                self.emit(VmInstr::Pop);
            }
            Stmt::UiSetTheme {
                color_scheme,
                backdrop,
                corner,
                accent_color,
            } => {
                self.emit_expr(color_scheme)?;
                self.emit_expr(backdrop)?;
                self.emit_expr(corner)?;
                self.emit_expr(accent_color)?;
                self.emit(VmInstr::HostCall(HostOp::UiSetTheme, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::UiSendMessage {
                target,
                msg,
                w_param,
                l_param,
                result_var,
            } => {
                self.emit_expr(target)?;
                self.emit_expr(msg)?;
                self.emit_expr(w_param)?;
                self.emit_expr(l_param)?;
                self.emit(VmInstr::HostCall(HostOp::UiSendMessage, 4));
                if let Some(ref var) = result_var {
                    self.emit_store_var(var)?;
                } else {
                    self.emit(VmInstr::Pop);
                }
            }
            Stmt::UiRunAsync {
                task_func,
                on_done_func,
            } => {
                let task_fid = self
                    .fn_ids
                    .get(&task_func.to_ascii_lowercase())
                    .copied()
                    .ok_or_else(|| {
                        SpecError::validation(
                            "ui.runBackground",
                            format!("unknown background task function '{task_func}'"),
                        )
                    })?;
                let done_fid = match on_done_func {
                    Some(name) => self
                        .fn_ids
                        .get(&name.to_ascii_lowercase())
                        .copied()
                        .map(|id| id as i64)
                        .ok_or_else(|| {
                            SpecError::validation(
                                "ui.runBackground",
                                format!("unknown onDone callback function '{name}'"),
                            )
                        })?,
                    None => -1,
                };
                self.emit_const_int(task_fid as i64);
                self.emit_const_int(done_fid);
                self.emit(VmInstr::HostCall(HostOp::UiRunAsync, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::SetBrandingText { text } => {
                self.emit_expr(text)?;
                self.emit(VmInstr::HostCall(HostOp::SetBrandingText, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::SetWindowTitle { title } => {
                self.emit_expr(title)?;
                self.emit(VmInstr::HostCall(HostOp::SetWindowTitle, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::NsDialog {
                dialog_op,
                args,
                result_var,
            } => {
                let op = NsDialogOp::from(*dialog_op);
                let cb_arg_idx: Option<usize> = match op {
                    NsDialogOp::OnClick | NsDialogOp::OnChange | NsDialogOp::OnNotify => Some(1),
                    NsDialogOp::OnBack | NsDialogOp::CreateTimer | NsDialogOp::KillTimer => Some(0),
                    _ => None,
                };
                for (i, arg) in args.iter().enumerate().rev() {
                    if cb_arg_idx == Some(i) {
                        if let Expr::Str { value: fn_name } | Expr::Template { value: fn_name } =
                            arg
                        {
                            if let Some(&fid) = self.fn_ids.get(&fn_name.to_ascii_lowercase()) {
                                let target_id = self.vm.register_code_target(fid);
                                self.emit_const_int(target_id);
                                self.emit(VmInstr::NsisPush);
                                continue;
                            }
                        }
                    }
                    self.emit_expr(arg)?;
                    self.emit(VmInstr::NsisPush);
                }
                self.emit(VmInstr::HostCall(HostOp::NsDialogs(op), 0));
                self.emit(VmInstr::Pop);
                if let Some(ref var) = result_var {
                    self.emit(VmInstr::NsisPop);
                    self.emit_store_var(var)?;
                }
            }
            Stmt::StartMenu {
                menu_op,
                args,
                result_var,
            } => {
                for arg in args.iter().rev() {
                    self.emit_expr(arg)?;
                    self.emit(VmInstr::NsisPush);
                }
                self.emit(VmInstr::HostCall(
                    HostOp::StartMenu(StartMenuOp::from(*menu_op)),
                    0,
                ));
                self.emit(VmInstr::Pop);
                if let Some(ref var) = result_var {
                    self.emit(VmInstr::NsisPop);
                    self.emit_store_var(var)?;
                }
            }
            Stmt::LangDialog { args, result_var } => {
                for arg in args.iter().rev() {
                    self.emit_expr(arg)?;
                    self.emit(VmInstr::NsisPush);
                }
                self.emit(VmInstr::HostCall(HostOp::LangDllDialog, 0));
                self.emit(VmInstr::Pop);
                if let Some(ref var) = result_var {
                    self.emit(VmInstr::NsisPop);
                    self.emit_store_var(var)?;
                }
            }
            Stmt::UserInfo {
                info_op,
                result_var,
            } => {
                self.emit(VmInstr::HostCall(
                    HostOp::UserInfo(UserInfoOp::from(*info_op)),
                    0,
                ));
                self.emit(VmInstr::Pop);
                if let Some(ref var) = result_var {
                    self.emit(VmInstr::NsisPop);
                    self.emit_store_var(var)?;
                }
            }
            Stmt::Abort { message } => {
                match message {
                    Some(m) => self.emit_expr(m)?,
                    None => {
                        self.emit(VmInstr::PushNull);
                    }
                }
                self.emit(VmInstr::HostCall(HostOp::Abort, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::Quit => {
                self.emit(VmInstr::HostCall(HostOp::Quit, 0));
                self.emit(VmInstr::Pop);
            }
            Stmt::Reboot => {
                self.emit(VmInstr::HostCall(HostOp::Reboot, 0));
                self.emit(VmInstr::Pop);
                self.emit(VmInstr::HostCall(HostOp::Quit, 0));
                self.emit(VmInstr::Pop);
            }
            Stmt::WriteUninstaller { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::HostCall(HostOp::WriteUninstaller, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::Assert { cond, message } => {
                self.emit_expr(cond)?;
                let jmp_ok = self.emit(VmInstr::JumpIfTrue(0));
                self.emit_expr(message)?;
                self.emit(VmInstr::HostCall(HostOp::Abort, 1));
                self.emit(VmInstr::Pop);
                let ok_pc = self.code.len();
                self.patch_jump(jmp_ok, ok_pc);
            }
        }
        Ok(())
    }

    pub(super) fn finish_into(mut self, func_id: u32, flags: u8) {
        if !matches!(self.code.last(), Some(VmInstr::Return)) {
            self.emit(VmInstr::PushNull);
            self.emit(VmInstr::Return);
        }
        let f = &mut self.vm.inner.functions[func_id as usize];
        f.local_count = self.next_local;
        f.flags = flags;
        f.code = self.code;
    }
}

//! Registry, environment/PATH, and map host API lowering.

use oxc_ast::ast::CallExpression;

use crate::spec::{EnvScopeSpec, Expr, ListOpKind, RegValueKindSpec, Stmt};
use crate::ts::error::TsError;

use super::super::FnLowerer;
use super::{parse_env_scope, parse_reg_value_kind};

impl<'a, 'c> FnLowerer<'a, 'c> {
    pub(super) fn lower_reg_env_map_expr(
        &mut self,
        ns: &str,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> Result<Option<Expr>, TsError> {
        match (ns, method) {
            ("env", "get") | ("", "getEnv") => {
                let name = self.require_arg_expr(call, 0, "ctx.env.get(name)")?;
                Ok(Some(Expr::GetEnv {
                    name: Box::new(name),
                }))
            }
            ("env", "expand") | ("", "expandEnv") => {
                let input = self.require_arg_expr(call, 0, "ctx.env.expand(input)")?;
                Ok(Some(Expr::ExpandEnv {
                    input: Box::new(input),
                }))
            }
            ("reg", "read" | "readStr" | "readDword") => {
                let root = self.require_reg_root_arg(call, 0)?;
                let (subkey, name) =
                    self.lower_ordered_2(call, 1, 2, "ctx.reg.read(root, subkey, name)")?;
                let as_dword = method == "readDword"
                    || self.opt_static_bool_arg(call, 3)?.unwrap_or(false);
                Ok(Some(Expr::RegRead {
                    root,
                    subkey: Box::new(subkey),
                    name: Box::new(name),
                    as_dword,
                }))
            }
            ("map", "keys") => {
                let m = self.require_arg_expr(call, 0, "ctx.map.keys(map)")?;
                Ok(Some(Expr::ListOp {
                    op: ListOpKind::MapKeys,
                    args: vec![m],
                }))
            }
            ("map", "has") => {
                let (m, k) = self.lower_ordered_2(call, 0, 1, "ctx.map.has(map, key)")?;
                Ok(Some(Expr::ListOp {
                    op: ListOpKind::MapHas,
                    args: vec![m, k],
                }))
            }
            ("map", "delete") => {
                let (m, k) = self.lower_ordered_2(call, 0, 1, "ctx.map.delete(map, key)")?;
                Ok(Some(Expr::ListOp {
                    op: ListOpKind::MapDelete,
                    args: vec![m, k],
                }))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn lower_reg_env_stmt(
        &mut self,
        ns: &str,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> Result<Option<Stmt>, TsError> {
        match (ns, method) {
            ("reg", "write" | "writeStr" | "writeExpandStr" | "writeDword" | "writeQword") => {
                let root = self.require_reg_root_arg(call, 0)?;
                let (subkey, name, value) = self.lower_ordered_3(
                    call,
                    1,
                    2,
                    3,
                    "ctx.reg.write(root, subkey, name, value)",
                )?;
                let kind = match method {
                    "writeStr" => RegValueKindSpec::Sz,
                    "writeExpandStr" => RegValueKindSpec::ExpandSz,
                    "writeDword" => RegValueKindSpec::Dword,
                    "writeQword" => RegValueKindSpec::Qword,
                    _ => match self.opt_static_string_arg(call, 4)? {
                        Some(k) => parse_reg_value_kind(&k, self.span(call.span))?,
                        None => RegValueKindSpec::Sz,
                    },
                };
                Ok(Some(Stmt::RegWrite {
                    root,
                    subkey,
                    name,
                    kind,
                    value,
                }))
            }
            ("reg", "deleteValue") => {
                let root = self.require_reg_root_arg(call, 0)?;
                let (subkey, name) =
                    self.lower_ordered_2(call, 1, 2, "ctx.reg.deleteValue(root, subkey, name)")?;
                Ok(Some(Stmt::RegDeleteValue { root, subkey, name }))
            }
            ("reg", "deleteKey") => {
                let root = self.require_reg_root_arg(call, 0)?;
                let subkey =
                    self.require_arg_expr(call, 1, "ctx.reg.deleteKey(root, subkey, opts?)")?;
                let only_if_empty = self.opt_bool_option(
                    call,
                    2,
                    "onlyIfEmpty",
                    "only_if_empty",
                    "ctx.reg.deleteKey",
                )?;
                Ok(Some(Stmt::RegDeleteKey {
                    root,
                    subkey,
                    only_if_empty,
                }))
            }
            ("env", "set") => {
                let (name, value) =
                    self.lower_ordered_2(call, 0, 1, "ctx.env.set(name, value, scope?)")?;
                let scope = self.opt_env_scope_arg(call, 2)?;
                Ok(Some(Stmt::EnvSet { scope, name, value }))
            }
            ("env", "delete" | "remove") => {
                let name = self.require_arg_expr(call, 0, "ctx.env.delete(name, scope?)")?;
                let scope = self.opt_env_scope_arg(call, 1)?;
                Ok(Some(Stmt::EnvDelete { scope, name }))
            }
            ("env", "addPath" | "pathAdd") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.env.addPath")?;
                let dir = self.require_arg_expr(call, 0, "ctx.env.addPath(dir, opts?)")?;
                let (scope, prepend) = if self.is_static_object_arg(call, 1) {
                    let opts = self.opt_static_object_arg(call, 1)?.unwrap_or_default();
                    self.validate_opt_keys(
                        &opts,
                        &["scope", "prepend"],
                        call.span,
                        "ctx.env.addPath",
                    )?;
                    let scope = match self.opt_str_field(
                        &opts,
                        "scope",
                        None,
                        call.span,
                        "ctx.env.addPath",
                    )? {
                        Some(s) => parse_env_scope(s, self.span(call.span))?,
                        None => EnvScopeSpec::default(),
                    };
                    let prepend = self.opt_bool_field(
                        &opts,
                        "prepend",
                        None,
                        call.span,
                        "ctx.env.addPath",
                    )?;
                    (scope, prepend)
                } else {
                    (self.opt_env_scope_arg(call, 1)?, false)
                };
                Ok(Some(Stmt::EnvPathAdd {
                    scope,
                    dir,
                    prepend,
                }))
            }
            ("env", "removePath" | "pathRemove") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.env.removePath")?;
                let dir = self.require_arg_expr(call, 0, "ctx.env.removePath(dir, scope?)")?;
                let scope = if self.is_static_object_arg(call, 1) {
                    let opts = self.opt_static_object_arg(call, 1)?.unwrap_or_default();
                    self.validate_opt_keys(&opts, &["scope"], call.span, "ctx.env.removePath")?;
                    match self.opt_str_field(
                        &opts,
                        "scope",
                        None,
                        call.span,
                        "ctx.env.removePath",
                    )? {
                        Some(s) => parse_env_scope(s, self.span(call.span))?,
                        None => EnvScopeSpec::default(),
                    }
                } else {
                    self.opt_env_scope_arg(call, 1)?
                };
                Ok(Some(Stmt::EnvPathRemove { scope, dir }))
            }
            _ => Ok(None),
        }
    }
}

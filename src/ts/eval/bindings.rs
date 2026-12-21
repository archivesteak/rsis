//! Compile-time lexical bindings backed by a flat scope arena.
//!
//! Closures capture only a `Copy` [`ScopeId`], avoiding exponential `O(2^N)` environment cloning
//! and enabling mutable captures, mutual recursion, and forward references to module-level bindings.

use std::collections::HashMap;

use indexmap::IndexMap;

use super::{BuiltinHelper, EvalValue, MAX_JSON_DEPTH};

pub(super) const RSIS_HELPERS: [&str; 5] = [
    "defineInstaller",
    "defineSection",
    "definePage",
    "defineScreen",
    "defineLanguage",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ScopeId(usize);

struct Scope<'a> {
    parent: Option<ScopeId>,
    names: IndexMap<String, EvalValue<'a>>,
}

#[derive(Default)]
pub(super) struct Bindings<'a> {
    scopes: Vec<Scope<'a>>,
}

impl<'a> Bindings<'a> {
    pub(super) fn module(&mut self) -> ScopeId {
        let scope = self.allocate(None);
        for name in RSIS_HELPERS {
            self.define(scope, name, EvalValue::Builtin(BuiltinHelper::Identity));
        }
        for (name, helper) in [
            ("String", BuiltinHelper::StringCtor),
            ("Number", BuiltinHelper::NumberCtor),
            ("Boolean", BuiltinHelper::BooleanCtor),
            ("parseInt", BuiltinHelper::ParseInt),
        ] {
            self.define(scope, name, EvalValue::Builtin(helper));
        }
        self.define(scope, "undefined", EvalValue::Undefined);
        scope
    }

    pub(super) fn child(&mut self, parent: ScopeId) -> ScopeId {
        self.allocate(Some(parent))
    }

    fn allocate(&mut self, parent: Option<ScopeId>) -> ScopeId {
        let id = ScopeId(self.scopes.len());
        self.scopes.push(Scope {
            parent,
            names: IndexMap::new(),
        });
        id
    }

    pub(super) fn define(&mut self, scope: ScopeId, name: impl Into<String>, value: EvalValue<'a>) {
        self.scopes[scope.0].names.insert(name.into(), value);
    }

    fn owner(&self, scope: ScopeId, name: &str) -> Option<ScopeId> {
        std::iter::successors(Some(scope), |id| self.scopes[id.0].parent)
            .find(|id| self.scopes[id.0].names.contains_key(name))
    }

    pub(super) fn exists(&self, scope: ScopeId, name: &str) -> bool {
        self.owner(scope, name).is_some()
    }

    pub(super) fn get(&self, scope: ScopeId, name: &str) -> Option<&EvalValue<'a>> {
        let id = self.owner(scope, name)?;
        self.scopes[id.0].names.get(name)
    }

    /// Assign into an existing lexical binding, returning `false` if `name` is undeclared.
    pub(super) fn set_existing(
        &mut self,
        scope: ScopeId,
        name: &str,
        value: EvalValue<'a>,
    ) -> bool {
        let Some(id) = self.owner(scope, name) else {
            return false;
        };
        self.define(id, name, value);
        true
    }

    /// Iteratively snapshot pure JSON-convertible constants visible from `scope`
    /// without recursing on the Rust call stack for deeply nested blocks.
    pub(super) fn capture_pure_consts(&self, scope: ScopeId) -> HashMap<String, serde_json::Value> {
        let mut chain = Vec::new();
        let mut cur = Some(scope);
        while let Some(id) = cur {
            chain.push(id);
            cur = self.scopes[id.0].parent;
        }

        let mut captures = HashMap::new();
        for id in chain.into_iter().rev() {
            for (key, value) in &self.scopes[id.0].names {
                if let Some(json) = value.to_pure_json_bounded(MAX_JSON_DEPTH) {
                    captures.insert(key.clone(), json);
                } else {
                    captures.remove(key);
                }
            }
        }
        captures
    }
}

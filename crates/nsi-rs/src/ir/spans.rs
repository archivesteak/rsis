//! Source-span side-table attached to [`crate::ir::InstallerIr`] for diagnostic precision.
//!
//! Spans are skipped during `serde` serialization and ignored by `PartialEq` / `Eq` so
//! programmatic and serialized IR equality semantics stay completely unchanged while
//! `InstallerIr::validate()` and compiler errors report exact `file:line` origins.

use std::collections::HashMap;

use crate::error::SourceSpan;

/// Identifies a code body (section index or lowercased function name) inside a program.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IrBlockKey {
    Section(usize),
    Function(String),
}

impl IrBlockKey {
    #[inline]
    pub fn section(index: usize) -> Self {
        Self::Section(index)
    }

    #[inline]
    pub fn function(name: &str) -> Self {
        Self::Function(name.to_ascii_lowercase())
    }
}

/// Optional source-span side-table recorded by `.nsi` frontends onto [`crate::ir::InstallerIr`].
#[derive(Debug, Clone, Default)]
pub struct IrDebugSpans {
    pub sections: HashMap<(bool, usize), SourceSpan>,
    pub functions: HashMap<(bool, String), SourceSpan>,
    pub pages: HashMap<(bool, usize), SourceSpan>,
    pub instructions: HashMap<(bool, IrBlockKey, usize), SourceSpan>,
    pub labels: HashMap<(bool, IrBlockKey, String), SourceSpan>,
    pub variables: HashMap<String, SourceSpan>,
    pub config_out_file: Option<SourceSpan>,
    pub config_compress_level: Option<SourceSpan>,
    pub config_dict_size: Option<SourceSpan>,
    pub config_target: Option<SourceSpan>,
    pub config_dir_var: Option<SourceSpan>,
    pub license_data: Option<SourceSpan>,
}

impl PartialEq for IrDebugSpans {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for IrDebugSpans {}

impl IrDebugSpans {
    pub fn record_section(&mut self, is_uninstall: bool, index: usize, span: SourceSpan) {
        self.sections.insert((is_uninstall, index), span);
    }

    pub fn record_function(&mut self, is_uninstall: bool, name: &str, span: SourceSpan) {
        self.functions
            .insert((is_uninstall, name.to_ascii_lowercase()), span);
    }

    pub fn record_page(&mut self, is_uninstall: bool, index: usize, span: SourceSpan) {
        self.pages.insert((is_uninstall, index), span);
    }

    pub fn record_instruction(
        &mut self,
        is_uninstall: bool,
        block: IrBlockKey,
        inst_idx: usize,
        span: SourceSpan,
    ) {
        self.instructions
            .insert((is_uninstall, block, inst_idx), span);
    }

    pub fn record_label(
        &mut self,
        is_uninstall: bool,
        block: IrBlockKey,
        label: &str,
        span: SourceSpan,
    ) {
        self.labels
            .insert((is_uninstall, block, label.to_ascii_lowercase()), span);
    }

    pub fn record_variable(&mut self, name: &str, span: SourceSpan) {
        self.variables.insert(name.to_ascii_lowercase(), span);
    }

    pub fn section_span(&self, is_uninstall: bool, index: usize) -> Option<&SourceSpan> {
        self.sections.get(&(is_uninstall, index))
    }

    pub fn function_span(&self, is_uninstall: bool, name: &str) -> Option<&SourceSpan> {
        self.functions
            .get(&(is_uninstall, name.to_ascii_lowercase()))
    }

    pub fn page_span(&self, is_uninstall: bool, index: usize) -> Option<&SourceSpan> {
        self.pages.get(&(is_uninstall, index))
    }

    pub fn instruction_span(
        &self,
        is_uninstall: bool,
        block: &IrBlockKey,
        inst_idx: usize,
    ) -> Option<&SourceSpan> {
        self.instructions
            .get(&(is_uninstall, block.clone(), inst_idx))
    }

    pub fn label_span(
        &self,
        is_uninstall: bool,
        block: &IrBlockKey,
        label: &str,
    ) -> Option<&SourceSpan> {
        self.labels
            .get(&(is_uninstall, block.clone(), label.to_ascii_lowercase()))
    }

    pub fn variable_span(&self, name: &str) -> Option<&SourceSpan> {
        self.variables.get(&name.to_ascii_lowercase())
    }
}

//! Shared lowering utilities used by both `crate::spec::lower` and `crate::compiler::lower_nsi_ir`.
//!
//! Centralizes:
//! - [`VmModuleBuilder`] (constant-pool interning, patchable constants, 1-based `CodeTarget`s,
//!   function reservation, and jump patching)
//! - [`decode_license_bytes_bom_aware`] (UTF-8/UTF-16LE/UTF-16BE/Windows-1252/RTF detection)
//! - [`derive_install_dir_auto_append`]
//! - [`normalize_section_inst_types`]
//! - [`mark_used_dialog`] using canonical `rsis_core::common` dialog IDs

use std::collections::HashMap;

use rsis_core::common::{
    PageKind, IDD_CUSTOM_HOST, IDD_DIR, IDD_FINISH, IDD_INSTFILES, IDD_LICENSE, IDD_LICENSE_FSCB,
    IDD_LICENSE_FSRB, IDD_SELCOM, IDD_UNINST, IDD_WELCOME, SF_RO, SF_SECGRP, SF_SECGRPEND,
    SF_SELECTED,
};
use rsis_core::vm::{
    CodeTarget, ConstValue, LicenseBody, ManifestSection, VmFunction, VmInstr, VmModule,
};

use crate::compiler::build_unit::UsedDialogs;

/// Shared accumulator for building a [`VmModule`] with deduplicated constants, 1-based
/// [`CodeTarget`] IDs, and reserved functions.
#[derive(Debug, Default)]
pub(crate) struct VmModuleBuilder {
    pub const_pool: Vec<ConstValue>,
    const_index: HashMap<ConstValue, u32>,
    pub code_targets: Vec<CodeTarget>,
    code_target_index: HashMap<CodeTarget, u32>,
    pub functions: Vec<VmFunction>,
}

impl VmModuleBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Intern `val` into `const_pool`, reusing an existing slot when equal.
    pub fn intern_const(&mut self, val: ConstValue) -> u32 {
        if let Some(&idx) = self.const_index.get(&val) {
            return idx;
        }
        let idx = self.const_pool.len() as u32;
        self.const_pool.push(val.clone());
        self.const_index.insert(val, idx);
        idx
    }

    /// Allocate a dedicated (non-deduplicated) constant-pool slot that will be backpatched later
    /// (e.g., `GetLabelAddr`, `Call :label`, or `DefaultBrandingImage`).
    pub fn alloc_patchable_const(&mut self, placeholder: ConstValue) -> u32 {
        let idx = self.const_pool.len() as u32;
        self.const_pool.push(placeholder);
        idx
    }

    /// Register a [`CodeTarget`] and return its 1-based runtime ID (`1..=N`).
    pub fn intern_code_target(&mut self, target: CodeTarget) -> u32 {
        if let Some(&id) = self.code_target_index.get(&target) {
            return id;
        }
        let id = (self.code_targets.len() + 1) as u32;
        self.code_targets.push(target);
        self.code_target_index.insert(target, id);
        id
    }

    /// Reserve a function slot and return its 0-based `func_id`.
    pub fn reserve_function(&mut self, name: &str, param_count: u8, local_count: u16) -> u32 {
        let fid = self.functions.len() as u32;
        self.functions.push(VmFunction {
            name: name.to_string(),
            param_count,
            local_count,
            flags: 0,
            code: Vec::new(),
        });
        fid
    }

    /// Consume the builder and produce a [`VmModule`].
    pub fn into_module(self) -> VmModule {
        VmModule {
            const_pool: self.const_pool,
            code_targets: self.code_targets,
            functions: self.functions,
        }
    }
}

/// Patch the target PC of a `Jump`, `JumpIfTrue`, or `JumpIfFalse` instruction at `pc`.
#[inline]
pub(crate) fn patch_local_jump(code: &mut [VmInstr], pc: usize, target_pc: u32) {
    match &mut code[pc] {
        VmInstr::Jump(dest) | VmInstr::JumpIfTrue(dest) | VmInstr::JumpIfFalse(dest) => {
            *dest = target_pc;
        }
        _ => unreachable!("attempted to patch non-jump instruction at pc {pc}"),
    }
}

/// BOM-aware license bytes decoder supporting UTF-8, UTF-16LE, UTF-16BE, Windows-1252, and RTF.
pub(crate) fn decode_license_bytes_bom_aware(raw: &[u8]) -> LicenseBody {
    if raw.starts_with(b"{\\rtf") {
        return LicenseBody::Rtf(raw.to_vec());
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let s = String::from_utf8_lossy(&raw[3..]).into_owned();
        return if s.starts_with("{\\rtf") {
            LicenseBody::Rtf(s.into_bytes())
        } else {
            LicenseBody::Text(s)
        };
    }
    if raw.starts_with(&[0xFF, 0xFE]) {
        let (cow, _) = encoding_rs::UTF_16LE.decode_without_bom_handling(&raw[2..]);
        let s = cow.into_owned();
        return if s.starts_with("{\\rtf") {
            LicenseBody::Rtf(s.into_bytes())
        } else {
            LicenseBody::Text(s)
        };
    }
    if raw.starts_with(&[0xFE, 0xFF]) {
        let (cow, _) = encoding_rs::UTF_16BE.decode_without_bom_handling(&raw[2..]);
        let s = cow.into_owned();
        return if s.starts_with("{\\rtf") {
            LicenseBody::Rtf(s.into_bytes())
        } else {
            LicenseBody::Text(s)
        };
    }
    let text = match std::str::from_utf8(raw) {
        Ok(s) => s.to_string(),
        Err(_) => {
            let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(raw);
            cow.into_owned()
        }
    };
    if text.starts_with("{\\rtf") {
        LicenseBody::Rtf(text.into_bytes())
    } else {
        LicenseBody::Text(text)
    }
}

/// Extract the trailing directory component from `install_dir` for Browse-dialog auto-append
/// (matching NSIS `InstallDir` behavior: skipped if empty or starting with `$`).
pub(crate) fn derive_install_dir_auto_append(install_dir: &str) -> Option<String> {
    let trimmed = install_dir.trim_end_matches(['\\', '/']);
    let idx = trimmed.rfind(['\\', '/'])?;
    let tail = &trimmed[idx + 1..];
    if tail.is_empty() || tail.starts_with('$') {
        None
    } else {
        Some(tail.to_string())
    }
}

/// Normalization policy for section `inst_types_mask` and initial `SF_SELECTED` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstTypeNormalizeMode {
    /// Legacy `.nsi` parity: strip `SF_SELECTED` for sections outside `InstType 1` only when
    /// every section starts selected (preserving explicit `Section /o` overrides).
    NsiCompat,
    /// Modern declarative spec: always align leaf sections' `SF_SELECTED` with `InstType 1`
    /// when `installTypes` are declared.
    Declarative,
}

/// Normalize hidden/read-only sections' `inst_types_mask` and initial `SF_SELECTED` bits.
pub(crate) fn normalize_section_inst_types(
    sections: &mut [ManifestSection],
    has_inst_types: bool,
    mode: InstTypeNormalizeMode,
) {
    for sec in sections.iter_mut() {
        if (sec.flags & (SF_SECGRP | SF_SECGRPEND)) == 0
            && (sec.name.is_empty() || (sec.flags & SF_RO) != 0)
            && sec.inst_types_mask == 0
        {
            sec.inst_types_mask = u32::MAX;
        }
    }
    if !has_inst_types {
        return;
    }
    let should_apply = match mode {
        InstTypeNormalizeMode::Declarative => true,
        InstTypeNormalizeMode::NsiCompat => sections
            .iter()
            .all(|s| (s.flags & (SF_SECGRP | SF_SECGRPEND)) != 0 || (s.flags & SF_SELECTED) != 0),
    };
    if should_apply {
        for sec in sections.iter_mut() {
            if (sec.flags & (SF_SECGRP | SF_SECGRPEND)) != 0 {
                continue;
            }
            if (sec.inst_types_mask & 1) == 0 {
                sec.flags &= !SF_SELECTED;
            }
        }
    }
}

/// Record which standard Win32 dialog resources are needed by a page (`kind` + `dlg_id`).
pub(crate) fn mark_used_dialog(used: &mut UsedDialogs, kind: PageKind, dlg_id: i32) {
    match kind {
        PageKind::License => match dlg_id {
            x if x == IDD_LICENSE_FSRB as i32 => used.license_fsrb = true,
            x if x == IDD_LICENSE_FSCB as i32 => used.license_fscb = true,
            _ => used.license_normal = true,
        },
        PageKind::Components => used.selcom = true,
        PageKind::Directory => used.dir = true,
        PageKind::UninstConfirm => used.uninstconfirm = true,
        PageKind::InstFiles => used.instlog = true,
        PageKind::Welcome => used.welcome = true,
        PageKind::Finish => used.finish = true,
        PageKind::NativeCustom => used.native_custom = true,
        PageKind::Completed | PageKind::Custom => {}
    }
    match dlg_id {
        x if x == IDD_LICENSE as i32 => used.license_normal = true,
        x if x == IDD_LICENSE_FSRB as i32 => used.license_fsrb = true,
        x if x == IDD_LICENSE_FSCB as i32 => used.license_fscb = true,
        x if x == IDD_SELCOM as i32 => used.selcom = true,
        x if x == IDD_DIR as i32 => used.dir = true,
        x if x == IDD_UNINST as i32 => used.uninstconfirm = true,
        x if x == IDD_INSTFILES as i32 => used.instlog = true,
        x if x == IDD_WELCOME as i32 => used.welcome = true,
        x if x == IDD_FINISH as i32 => used.finish = true,
        x if x == IDD_CUSTOM_HOST as i32 => used.native_custom = true,
        _ => {}
    }
}

//! NSIS runtime execution flags (`exec_flags_t`) matching `Source/exehead/api.h`.

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::error::FormatError;

/// Plugin ABI version 1.0 (`MAKELONG(0, 1)` = `0x00010000`).
pub const NSISPIAPIVER_1_0: i32 = 0x0001_0000;

/// Current NSIS Plugin ABI version (`NSISPIAPIVER_CURR`).
pub const NSISPIAPIVER_CURR: i32 = NSISPIAPIVER_1_0;

/// Exact byte size of `exec_flags_t` (14 `i32` fields = 56 bytes).
pub const EXEC_FLAGS_SIZE: usize = 56;

/// Field indices into `ExecFlags` as used by `EW_SETFLAG`, `EW_IFFLAG`, and `EW_GETFLAG`
/// via `FIELDN(g_exec_flags, id)`.
#[repr(u32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ExecFlagId {
    Autoclose = 0,
    AllUserVar = 1,
    ExecError = 2,
    Abort = 3,
    ExecReboot = 4,
    RebootCalled = 5,
    CurInstType = 6,
    PluginApiVersion = 7,
    Silent = 8,
    InstDirError = 9,
    Rtl = 10,
    ErrLvl = 11,
    AlterRegView = 12,
    StatusUpdate = 13,
}

impl ExecFlagId {
    /// Converts a raw `u32` field index to `ExecFlagId`.
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Autoclose),
            1 => Some(Self::AllUserVar),
            2 => Some(Self::ExecError),
            3 => Some(Self::Abort),
            4 => Some(Self::ExecReboot),
            5 => Some(Self::RebootCalled),
            6 => Some(Self::CurInstType),
            7 => Some(Self::PluginApiVersion),
            8 => Some(Self::Silent),
            9 => Some(Self::InstDirError),
            10 => Some(Self::Rtl),
            11 => Some(Self::ErrLvl),
            12 => Some(Self::AlterRegView),
            13 => Some(Self::StatusUpdate),
            _ => None,
        }
    }

    /// Returns the raw field index (`0..=13`).
    pub const fn to_u32(self) -> u32 {
        self as u32
    }
}

/// Exact `#[repr(C)]` match to `exec_flags_t` in `Source/exehead/api.h`.
///
/// Passed to NSIS plug-ins via `extra_parameters::exec_flags`.
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ExecFlags {
    /// `SetAutoClose`
    pub autoclose: i32,
    /// `SetShellVarContext`: User context = 0, Machine/All context = 1
    pub all_user_var: i32,
    /// `IfErrors` / `ClearErrors` / `SetErrors`
    pub exec_error: i32,
    /// `IfAbort`
    pub abort: i32,
    /// `IfRebootFlag` / `SetRebootFlag`
    pub exec_reboot: i32,
    /// Set non-zero when `Reboot` has been called
    pub reboot_called: i32,
    /// Deprecated (`XXX_cur_insttype`)
    pub cur_insttype: i32,
    /// Plug-in ABI version (`NSISPIAPIVER_CURR`)
    pub plugin_api_version: i32,
    /// `IfSilent` / `SetSilent`
    pub silent: i32,
    /// `GetInstDirError` (`0`, `NSIS_INSTDIR_INVALID`, `NSIS_INSTDIR_NOT_ENOUGH_SPACE`)
    pub instdir_error: i32,
    /// `IfRtlLanguage`: 1 if `$LANGUAGE` is a right-to-left language
    pub rtl: i32,
    /// `SetErrorLevel`
    pub errlvl: i32,
    /// `SetRegView`: default view = 0, alternative view = `KEY_WOW64_64KEY` / `KEY_WOW64_32KEY`
    pub alter_reg_view: i32,
    /// `SetDetailsPrint`
    pub status_update: i32,
}

impl Default for ExecFlags {
    fn default() -> Self {
        Self {
            autoclose: 0,
            all_user_var: 0,
            exec_error: 0,
            abort: 0,
            exec_reboot: 0,
            reboot_called: 0,
            cur_insttype: 0,
            plugin_api_version: NSISPIAPIVER_CURR,
            silent: 0,
            instdir_error: 0,
            rtl: 0,
            errlvl: 0,
            alter_reg_view: 0,
            status_update: 0,
        }
    }
}

impl ExecFlags {
    /// Reads the field identified by `id` (safe equivalent of `FIELDN(g_exec_flags, id)`).
    pub const fn get_field(&self, id: ExecFlagId) -> i32 {
        match id {
            ExecFlagId::Autoclose => self.autoclose,
            ExecFlagId::AllUserVar => self.all_user_var,
            ExecFlagId::ExecError => self.exec_error,
            ExecFlagId::Abort => self.abort,
            ExecFlagId::ExecReboot => self.exec_reboot,
            ExecFlagId::RebootCalled => self.reboot_called,
            ExecFlagId::CurInstType => self.cur_insttype,
            ExecFlagId::PluginApiVersion => self.plugin_api_version,
            ExecFlagId::Silent => self.silent,
            ExecFlagId::InstDirError => self.instdir_error,
            ExecFlagId::Rtl => self.rtl,
            ExecFlagId::ErrLvl => self.errlvl,
            ExecFlagId::AlterRegView => self.alter_reg_view,
            ExecFlagId::StatusUpdate => self.status_update,
        }
    }

    /// Writes the field identified by `id`.
    pub fn set_field(&mut self, id: ExecFlagId, value: i32) {
        match id {
            ExecFlagId::Autoclose => self.autoclose = value,
            ExecFlagId::AllUserVar => self.all_user_var = value,
            ExecFlagId::ExecError => self.exec_error = value,
            ExecFlagId::Abort => self.abort = value,
            ExecFlagId::ExecReboot => self.exec_reboot = value,
            ExecFlagId::RebootCalled => self.reboot_called = value,
            ExecFlagId::CurInstType => self.cur_insttype = value,
            ExecFlagId::PluginApiVersion => self.plugin_api_version = value,
            ExecFlagId::Silent => self.silent = value,
            ExecFlagId::InstDirError => self.instdir_error = value,
            ExecFlagId::Rtl => self.rtl = value,
            ExecFlagId::ErrLvl => self.errlvl = value,
            ExecFlagId::AlterRegView => self.alter_reg_view = value,
            ExecFlagId::StatusUpdate => self.status_update = value,
        }
    }

    /// Serializes `ExecFlags` into 56 little-endian bytes.
    pub fn to_le_bytes(&self) -> [u8; EXEC_FLAGS_SIZE] {
        let mut out = [0u8; EXEC_FLAGS_SIZE];
        let fields = [
            self.autoclose,
            self.all_user_var,
            self.exec_error,
            self.abort,
            self.exec_reboot,
            self.reboot_called,
            self.cur_insttype,
            self.plugin_api_version,
            self.silent,
            self.instdir_error,
            self.rtl,
            self.errlvl,
            self.alter_reg_view,
            self.status_update,
        ];
        for (i, val) in fields.into_iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&val.to_le_bytes());
        }
        out
    }

    /// Deserializes `ExecFlags` from at least 56 little-endian bytes.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < EXEC_FLAGS_SIZE {
            return Err(FormatError::BufferTooShort {
                expected: EXEC_FLAGS_SIZE,
                actual: bytes.len(),
            });
        }
        let read_i32 = |idx: usize| -> i32 {
            let off = idx * 4;
            i32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
        };
        Ok(Self {
            autoclose: read_i32(0),
            all_user_var: read_i32(1),
            exec_error: read_i32(2),
            abort: read_i32(3),
            exec_reboot: read_i32(4),
            reboot_called: read_i32(5),
            cur_insttype: read_i32(6),
            plugin_api_version: read_i32(7),
            silent: read_i32(8),
            instdir_error: read_i32(9),
            rtl: read_i32(10),
            errlvl: read_i32(11),
            alter_reg_view: read_i32(12),
            status_update: read_i32(13),
        })
    }
}

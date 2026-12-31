//! Filesystem, INI, Registry, File-Handle I/O, and FindFirst/Next/Close instruction lowering.

use crate::ir::{
    DelRegAction, FileAttributes, FileOpenMode, FileSeekOrigin, IniWriteAction, IrInstruction,
    JumpTarget, RegBinaryData, RegWriteValue, StringExpr,
};
use crate::error::{NsiError, Result, SourceSpan};
use crate::lexer::{parse_hex_bytes, LineParser};
use crate::preproc::{read_pe_version_info, resolve_path_ci_fallback, CheckedReadError};
use crate::tokens::TokenId;

use super::super::parse_helpers::{
    file_timestamp_from_path, non_empty_opt, parse_enum, parse_int_arg, parse_reg_root,
};
use super::super::NsiCompiler;

pub(super) fn is_io_reg_token(id: TokenId) -> bool {
    matches!(
        id,
        TokenId::IfFileExists
            | TokenId::CreateDir
            | TokenId::SetOutPath
            | TokenId::SetFileAttributes
            | TokenId::Delete
            | TokenId::RmDir
            | TokenId::Rename
            | TokenId::CopyFiles
            | TokenId::File
            | TokenId::ReserveFile
            | TokenId::WriteUninstaller
            | TokenId::GetFileTime
            | TokenId::GetFileTimeLocal
            | TokenId::GetDllVersion
            | TokenId::GetDllVersionLocal
            | TokenId::WriteIniStr
            | TokenId::DeleteIniStr
            | TokenId::DeleteIniSec
            | TokenId::FlushIni
            | TokenId::ReadIniStr
            | TokenId::ReadRegStr
            | TokenId::ReadRegDword
            | TokenId::DeleteRegKey
            | TokenId::DeleteRegValue
            | TokenId::WriteRegStr
            | TokenId::WriteRegExpandStr
            | TokenId::WriteRegDword
            | TokenId::WriteRegBin
            | TokenId::WriteRegMultiSz
            | TokenId::WriteRegNone
            | TokenId::EnumRegKey
            | TokenId::EnumRegVal
            | TokenId::FileOpen
            | TokenId::FileClose
            | TokenId::FileRead
            | TokenId::FileReadByte
            | TokenId::FileWrite
            | TokenId::FileWriteByte
            | TokenId::FileReadUtf16Le
            | TokenId::FileReadWord
            | TokenId::FileWriteUtf16Le
            | TokenId::FileWriteWord
            | TokenId::FileSeek
            | TokenId::FindFirst
            | TokenId::FindNext
            | TokenId::FindClose
    )
}

impl NsiCompiler {
    pub(super) fn execute_io_reg_token(
        &mut self,
        id: TokenId,
        line: &mut LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        match id {
            TokenId::IfFileExists => {
                let if_exists = self.parse_jump_target(line, 2, span, "IfFileExists")?;
                let if_not_exists = if line.num_tokens() >= 4 {
                    self.parse_jump_target(line, 3, span, "IfFileExists")?
                } else {
                    JumpTarget::Next
                };
                self.emit_inst(
                    IrInstruction::IfFileExists {
                        path: StringExpr::new(line.get_str(1)),
                        if_exists,
                        if_not_exists,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::CreateDir => {
                // H2: Strip trailing `\` / `/` and reject empty path (`script.cpp:3040-3050`).
                let stripped = line.get_str(1).trim_end_matches(['\\', '/']);
                if stripped.is_empty() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "CreateDirectory",
                        "directory path cannot be empty",
                    ));
                }
                self.emit_inst(
                    IrInstruction::CreateDir {
                        path: StringExpr::new(stripped),
                        set_out_path: false,
                        restrict_acl: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetOutPath => {
                // H2: Expand `SetOutPath "-"` -> `"$INSTDIR"` (`script.cpp:3030`).
                let raw = line.get_str(1);
                let out_path = if raw == "-" { "$INSTDIR" } else { raw };
                self.emit_inst(
                    IrInstruction::CreateDir {
                        path: StringExpr::new(out_path),
                        set_out_path: true,
                        restrict_acl: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetFileAttributes => self.handle_set_file_attributes(line, span),
            TokenId::Delete => {
                let mut idx = 1usize;
                let mut reboot_ok = false;
                if line.get_str(1).eq_ignore_ascii_case("/REBOOTOK") {
                    reboot_ok = true;
                    idx = 2;
                } else if line.get_str(1).starts_with('/') {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "Delete",
                        format!("unknown option '{}'", line.get_str(1)),
                    ));
                }
                if line.num_tokens() != idx + 1 {
                    return Err(NsiError::WrongArgCount {
                        span: span.clone(),
                        command: "Delete".into(),
                        expected: "1..=2".into(),
                        actual: line.num_tokens() - 1,
                    });
                }
                self.emit_inst(
                    IrInstruction::DeleteFile {
                        path: StringExpr::new(line.get_str(idx)),
                        reboot_ok,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::RmDir => {
                let mut idx = 1usize;
                let mut recursive = false;
                let mut reboot_ok = false;
                while idx < line.num_tokens() && line.get_str(idx).starts_with('/') {
                    let opt = line.get_str(idx);
                    if opt.eq_ignore_ascii_case("/r") {
                        recursive = true;
                    } else if opt.eq_ignore_ascii_case("/REBOOTOK") {
                        reboot_ok = true;
                    } else {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "RMDir",
                            format!("unknown option '{opt}'"),
                        ));
                    }
                    idx += 1;
                }
                if idx + 1 != line.num_tokens() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "RMDir",
                        "expected directory path",
                    ));
                }
                self.emit_inst(
                    IrInstruction::RmDir {
                        path: StringExpr::new(line.get_str(idx)),
                        recursive,
                        reboot_ok,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::Rename => {
                let mut idx = 1usize;
                let mut reboot_ok = false;
                if line.get_str(1).eq_ignore_ascii_case("/REBOOTOK") {
                    reboot_ok = true;
                    idx = 2;
                } else if line.get_str(1).starts_with('/') {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "Rename",
                        format!("unknown option '{}'", line.get_str(1)),
                    ));
                }
                if line.num_tokens() != idx + 2 {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "Rename",
                        "expected source and destination paths",
                    ));
                }
                self.emit_inst(
                    IrInstruction::Rename {
                        source: StringExpr::new(line.get_str(idx)),
                        dest: StringExpr::new(line.get_str(idx + 1)),
                        reboot_ok,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::CopyFiles => self.handle_copy_files(line, span),
            TokenId::File => self.handle_file_cmd(false, line, span),
            TokenId::ReserveFile => self.handle_file_cmd(true, line, span),
            TokenId::WriteUninstaller => {
                if self.uninstall_mode {
                    return Err(NsiError::InvalidPlacement {
                        span: span.clone(),
                        message: "WriteUninstaller only valid from install, not from uninstall"
                            .into(),
                    });
                }
                let path = line.get_str(1);
                if path.is_empty() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "WriteUninstaller",
                        "uninstaller filename cannot be empty",
                    ));
                }
                self.write_uninstaller_count += 1;
                self.emit_inst(
                    IrInstruction::WriteUninstaller {
                        path: StringExpr::new(path),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetFileTime => {
                let high_output = self.parse_writable_var(line, 2, span, "GetFileTime")?;
                let low_output = self.parse_writable_var(line, 3, span, "GetFileTime")?;
                self.emit_inst(
                    IrInstruction::GetFileTime {
                        file: StringExpr::new(line.get_str(1)),
                        high_output,
                        low_output,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetFileTimeLocal => self.handle_get_file_time_local(line, span),
            TokenId::GetDllVersion => {
                let mut idx = 1usize;
                let mut product_version = false;
                if line.get_str(1).eq_ignore_ascii_case("/ProductVersion") {
                    product_version = true;
                    idx = 2;
                }
                if idx + 3 != line.num_tokens() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "GetDLLVersion",
                        "expected [/ProductVersion] file high_out low_out",
                    ));
                }
                let high_output = self.parse_writable_var(line, idx + 1, span, "GetDLLVersion")?;
                let low_output = self.parse_writable_var(line, idx + 2, span, "GetDLLVersion")?;
                self.emit_inst(
                    IrInstruction::GetDllVersion {
                        file: StringExpr::new(line.get_str(idx)),
                        high_output,
                        low_output,
                        product_version,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetDllVersionLocal => self.handle_get_dll_version_local(line, span),

            // INI operations
            TokenId::WriteIniStr => {
                self.emit_inst(
                    IrInstruction::WriteIni {
                        ini_file: StringExpr::new(line.get_str(1)),
                        action: IniWriteAction::WriteStr {
                            section: StringExpr::new(line.get_str(2)),
                            key: StringExpr::new(line.get_str(3)),
                            value: StringExpr::new(line.get_str(4)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::DeleteIniStr => {
                self.emit_inst(
                    IrInstruction::WriteIni {
                        ini_file: StringExpr::new(line.get_str(1)),
                        action: IniWriteAction::DeleteStr {
                            section: StringExpr::new(line.get_str(2)),
                            key: StringExpr::new(line.get_str(3)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::DeleteIniSec => {
                self.emit_inst(
                    IrInstruction::WriteIni {
                        ini_file: StringExpr::new(line.get_str(1)),
                        action: IniWriteAction::DeleteSection {
                            section: StringExpr::new(line.get_str(2)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FlushIni => {
                self.emit_inst(
                    IrInstruction::WriteIni {
                        ini_file: StringExpr::new(line.get_str(1)),
                        action: IniWriteAction::Flush,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ReadIniStr => {
                let output = self.parse_writable_var(line, 1, span, "ReadINIStr")?;
                self.emit_inst(
                    IrInstruction::ReadIniStr {
                        output,
                        ini_file: StringExpr::new(line.get_str(2)),
                        section: StringExpr::new(line.get_str(3)),
                        key: StringExpr::new(line.get_str(4)),
                    },
                    false,
                );
                Ok(())
            }

            // Registry operations
            TokenId::ReadRegStr | TokenId::ReadRegDword => {
                let as_dword = id == TokenId::ReadRegDword;
                let cmd = if as_dword { "ReadRegDWORD" } else { "ReadRegStr" };
                let output = self.parse_writable_var(line, 1, span, cmd)?;
                let root = parse_reg_root(line, 2, span, cmd)?;
                self.emit_inst(
                    IrInstruction::ReadRegStr {
                        output,
                        root,
                        subkey: StringExpr::new(line.get_str(3)),
                        value_name: StringExpr::new(line.get_str(4)),
                        as_dword,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::DeleteRegKey | TokenId::DeleteRegValue => {
                self.handle_del_reg(id == TokenId::DeleteRegKey, line, span)
            }
            TokenId::WriteRegStr
            | TokenId::WriteRegExpandStr
            | TokenId::WriteRegDword
            | TokenId::WriteRegBin
            | TokenId::WriteRegMultiSz
            | TokenId::WriteRegNone => self.handle_write_reg(id, line, span),
            TokenId::EnumRegKey | TokenId::EnumRegVal => {
                let enumerate_keys = id == TokenId::EnumRegKey;
                let cmd = if enumerate_keys {
                    "EnumRegKey"
                } else {
                    "EnumRegValue"
                };
                let output = self.parse_writable_var(line, 1, span, cmd)?;
                let root = parse_reg_root(line, 2, span, cmd)?;
                self.emit_inst(
                    IrInstruction::RegEnum {
                        output,
                        root,
                        subkey: StringExpr::new(line.get_str(3)),
                        index: StringExpr::new(line.get_str(4)),
                        enumerate_keys,
                    },
                    false,
                );
                Ok(())
            }

            // File handle I/O & FindFirst/Next/Close
            TokenId::FileOpen => {
                let handle_output = self.parse_writable_var(line, 1, span, "FileOpen")?;
                let mode = parse_enum(
                    line,
                    3,
                    &[
                        ("r", FileOpenMode::Read),
                        ("w", FileOpenMode::Write),
                        ("a", FileOpenMode::Append),
                    ],
                    span,
                    "FileOpen",
                )?;
                self.emit_inst(
                    IrInstruction::FileOpen {
                        handle_output,
                        path: StringExpr::new(line.get_str(2)),
                        mode,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileClose => {
                let handle = self.parse_any_var(line, 1, span, "FileClose")?;
                self.emit_inst(IrInstruction::FileClose { handle }, false);
                Ok(())
            }
            TokenId::FileRead | TokenId::FileReadByte => {
                let read_byte = id == TokenId::FileReadByte;
                let cmd = if read_byte { "FileReadByte" } else { "FileRead" };
                let handle = self.parse_any_var(line, 1, span, cmd)?;
                let output = self.parse_writable_var(line, 2, span, cmd)?;
                let max_len = if read_byte {
                    Some(StringExpr::new("1"))
                } else {
                    non_empty_opt(line.get_str(3)).map(StringExpr::new)
                };
                self.emit_inst(
                    IrInstruction::FileRead {
                        handle,
                        output,
                        max_len,
                        read_byte,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileWrite | TokenId::FileWriteByte => {
                let write_byte = id == TokenId::FileWriteByte;
                let cmd = if write_byte {
                    "FileWriteByte"
                } else {
                    "FileWrite"
                };
                let handle = self.parse_any_var(line, 1, span, cmd)?;
                self.emit_inst(
                    IrInstruction::FileWrite {
                        handle,
                        data: StringExpr::new(line.get_str(2)),
                        write_byte,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileReadUtf16Le | TokenId::FileReadWord => {
                let read_word = id == TokenId::FileReadWord;
                let cmd = if read_word {
                    "FileReadWord"
                } else {
                    "FileReadUTF16LE"
                };
                let handle = self.parse_any_var(line, 1, span, cmd)?;
                let output = self.parse_writable_var(line, 2, span, cmd)?;
                let max_len = if read_word {
                    Some(StringExpr::new("1"))
                } else {
                    non_empty_opt(line.get_str(3)).map(StringExpr::new)
                };
                self.emit_inst(
                    IrInstruction::FileReadUtf16Le {
                        handle,
                        output,
                        max_len,
                        read_word,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileWriteUtf16Le => {
                let mut idx = 1usize;
                let mut write_bom = false;
                if line.get_str(idx).eq_ignore_ascii_case("/BOM") {
                    write_bom = true;
                    idx += 1;
                } else if line.get_str(idx).eq_ignore_ascii_case("/NoBOM") {
                    idx += 1;
                }
                if idx + 2 != line.num_tokens() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "FileWriteUTF16LE",
                        "expected [/BOM] handle text",
                    ));
                }
                let handle = self.parse_any_var(line, idx, span, "FileWriteUTF16LE")?;
                self.emit_inst(
                    IrInstruction::FileWriteUtf16Le {
                        handle,
                        data: StringExpr::new(line.get_str(idx + 1)),
                        write_word: false,
                        write_bom,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileWriteWord => {
                let handle = self.parse_any_var(line, 1, span, "FileWriteWord")?;
                self.emit_inst(
                    IrInstruction::FileWriteUtf16Le {
                        handle,
                        data: StringExpr::new(line.get_str(2)),
                        write_word: true,
                        write_bom: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileSeek => {
                let handle = self.parse_any_var(line, 1, span, "FileSeek")?;
                let mode_str = line.get_str(3);
                let origin = if mode_str.is_empty() {
                    FileSeekOrigin::Set
                } else {
                    parse_enum(
                        line,
                        3,
                        &[
                            ("SET", FileSeekOrigin::Set),
                            ("CUR", FileSeekOrigin::Current),
                            ("END", FileSeekOrigin::End),
                        ],
                        span,
                        "FileSeek",
                    )?
                };
                let position_output = if line.num_tokens() >= 5 && !line.get_str(4).is_empty() {
                    Some(self.parse_writable_var(line, 4, span, "FileSeek")?)
                } else {
                    None
                };
                self.emit_inst(
                    IrInstruction::FileSeek {
                        handle,
                        offset: StringExpr::new(line.get_str(2)),
                        origin,
                        position_output,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FindFirst => {
                let handle_output = self.parse_writable_var(line, 1, span, "FindFirst")?;
                let filename_output = self.parse_writable_var(line, 2, span, "FindFirst")?;
                self.emit_inst(
                    IrInstruction::FindFirst {
                        handle_output,
                        filename_output,
                        filespec: StringExpr::new(line.get_str(3)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FindNext => {
                let handle = self.parse_any_var(line, 1, span, "FindNext")?;
                let filename_output = self.parse_writable_var(line, 2, span, "FindNext")?;
                self.emit_inst(
                    IrInstruction::FindNext {
                        handle,
                        filename_output,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FindClose => {
                let handle = self.parse_any_var(line, 1, span, "FindClose")?;
                self.emit_inst(IrInstruction::FindClose { handle }, false);
                Ok(())
            }
            _ => unreachable!("non-io_reg token dispatched to execute_io_reg_token"),
        }
    }

    fn handle_set_file_attributes(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let path = StringExpr::new(line.get_str(1));
        let attr_str = line.get_str(2);
        let mut mask = 0u32;
        for part in attr_str.split('|') {
            let p = part.trim().to_ascii_uppercase();
            let bit = match p.as_str() {
                "FILE_ATTRIBUTE_NORMAL" | "NORMAL" | "0" => FileAttributes::NORMAL.raw(),
                "FILE_ATTRIBUTE_ARCHIVE" | "ARCHIVE" => FileAttributes::ARCHIVE.raw(),
                "FILE_ATTRIBUTE_HIDDEN" | "HIDDEN" => FileAttributes::HIDDEN.raw(),
                "FILE_ATTRIBUTE_OFFLINE" | "OFFLINE" => FileAttributes::OFFLINE.raw(),
                "FILE_ATTRIBUTE_READONLY" | "READONLY" => FileAttributes::READONLY.raw(),
                "FILE_ATTRIBUTE_SYSTEM" | "SYSTEM" => FileAttributes::SYSTEM.raw(),
                "FILE_ATTRIBUTE_TEMPORARY" | "TEMPORARY" => FileAttributes::TEMPORARY.raw(),
                "FILE_ATTRIBUTE_NOT_CONTENT_INDEXED" | "NOTINDEXED" => 0x0000_2000,
                _ => {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "SetFileAttributes",
                        format!("unknown file attribute '{part}'"),
                    ));
                }
            };
            mask |= bit;
        }
        self.emit_inst(
            IrInstruction::SetFileAttributes {
                path,
                attributes: FileAttributes(mask),
            },
            false,
        );
        Ok(())
    }

    fn handle_copy_files(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut silent = false;
        let mut files_only = false;
        while idx < line.num_tokens() && line.get_str(idx).starts_with('/') {
            let sw = line.get_str(idx);
            if sw.eq_ignore_ascii_case("/SILENT") {
                silent = true;
            } else if sw.eq_ignore_ascii_case("/FILESONLY") {
                files_only = true;
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "CopyFiles",
                    format!("unknown switch '{sw}'"),
                ));
            }
            idx += 1;
        }
        if idx + 2 > line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "CopyFiles",
                "expected source and destination paths",
            ));
        }
        if line.num_tokens() > idx + 3 {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: "CopyFiles".into(),
                expected: "2..=3".into(),
                actual: line.num_tokens().saturating_sub(idx),
            });
        }
        let source = StringExpr::new(line.get_str(idx));
        let dest = StringExpr::new(line.get_str(idx + 1));
        // C8: Store `size_kb` on `IrInstruction::CopyFiles` ONLY (do NOT double-count in `section.extra_size_kb`).
        let size_kb = if idx + 2 < line.num_tokens() && !line.get_str(idx + 2).is_empty() {
            let kb = parse_int_arg(line, idx + 2, span, "CopyFiles")?;
            Some(kb.max(0) as u32)
        } else {
            None
        };
        self.emit_inst(
            IrInstruction::CopyFiles {
                source,
                dest,
                silent,
                files_only,
                size_kb,
            },
            false,
        );
        Ok(())
    }

    fn handle_get_file_time_local(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let path = resolve_path_ci_fallback(&self.pp.resolve_path(line.get_str(1)));
        if self.pp.is_read_restricted() {
            self.pp
                .check_read_path_allowed(&path, span, "GetFileTimeLocal")?;
        }
        // M1: Unrounded host `FILETIME` on `GetFileTimeLocal` (`fat_round = false`).
        let ts = file_timestamp_from_path(&path, false, self.ir.config.source_date_epoch)
            .ok_or_else(|| NsiError::FileNotFound {
                span: span.clone(),
                path: line.get_str(1).to_string(),
            })?;
        let high_var = self.parse_writable_var(line, 2, span, "GetFileTimeLocal")?;
        let low_var = self.parse_writable_var(line, 3, span, "GetFileTimeLocal")?;
        self.emit_assign_u32_pair(high_var, ts.high, low_var, ts.low);
        Ok(())
    }

    fn handle_get_dll_version_local(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let mut idx = 1usize;
        let mut product_ver = false;
        if line.get_str(1).eq_ignore_ascii_case("/ProductVersion") {
            product_ver = true;
            idx = 2;
        }
        if idx + 3 != line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "GetDLLVersionLocal",
                "expected [/ProductVersion] localfile high_out low_out",
            ));
        }
        let path = resolve_path_ci_fallback(&self.pp.resolve_path(line.get_str(idx)));
        let bytes = match self.pp.read_file_checked(&path, span, "GetDLLVersionLocal") {
            Ok(b) => b,
            Err(CheckedReadError::Policy(err)) => return Err(err),
            Err(_) => {
                return Err(NsiError::FileNotFound {
                    span: span.clone(),
                    path: line.get_str(idx).to_string(),
                });
            }
        };
        let (high, low) = read_pe_version_info(&bytes, product_ver).ok_or_else(|| {
            NsiError::invalid_arg(
                span.clone(),
                "GetDLLVersionLocal",
                format!("error reading version info from '{}'", line.get_str(idx)),
            )
        })?;
        let high_var = self.parse_writable_var(line, idx + 1, span, "GetDLLVersionLocal")?;
        let low_var = self.parse_writable_var(line, idx + 2, span, "GetDLLVersionLocal")?;
        self.emit_assign_u32_pair(high_var, high, low_var, low);
        Ok(())
    }

    fn emit_assign_u32_pair(
        &mut self,
        high_var: crate::ir::VarRef,
        high: u32,
        low_var: crate::ir::VarRef,
        low: u32,
    ) {
        self.emit_inst(
            IrInstruction::AssignVar {
                target: high_var,
                value: StringExpr::from(high),
                max_len: None,
                start_offset: None,
                unsafe_write: false,
            },
            false,
        );
        self.emit_inst(
            IrInstruction::AssignVar {
                target: low_var,
                value: StringExpr::from(low),
                max_len: None,
                start_offset: None,
                unsafe_write: false,
            },
            true,
        );
    }

    fn handle_del_reg(&mut self, is_key: bool, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let cmd = if is_key {
            "DeleteRegKey"
        } else {
            "DeleteRegValue"
        };
        let mut idx = 1usize;
        let mut only_if_no_subkeys = false;
        let mut only_if_no_values = false;
        if is_key {
            while idx < line.num_tokens() {
                let tok = line.get_str(idx);
                if tok.eq_ignore_ascii_case("/ifempty") {
                    only_if_no_subkeys = true;
                    only_if_no_values = true;
                    idx += 1;
                } else if tok.eq_ignore_ascii_case("/ifnosubkeys") {
                    only_if_no_subkeys = true;
                    idx += 1;
                } else if tok.eq_ignore_ascii_case("/ifnovalues") {
                    only_if_no_values = true;
                    idx += 1;
                } else {
                    break;
                }
            }
            if idx + 2 != line.num_tokens() {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    cmd,
                    "expected [/ifempty|/ifnosubkeys|/ifnovalues] root_key subkey",
                ));
            }
        }
        let root = parse_reg_root(line, idx, span, cmd)?;
        let subkey = StringExpr::new(line.get_str(idx + 1));
        let action = if is_key {
            DelRegAction::Key {
                only_if_no_subkeys,
                only_if_no_values,
            }
        } else {
            DelRegAction::Value(StringExpr::new(line.get_str(idx + 2)))
        };
        self.emit_inst(
            IrInstruction::DelReg {
                root,
                subkey,
                action,
            },
            false,
        );
        Ok(())
    }

    fn handle_write_reg(
        &mut self,
        id: TokenId,
        line: &mut LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let cmd = line.get_str(0).to_string();
        let is_multisz = id == TokenId::WriteRegMultiSz;
        let has_regedit5 = line.get_str(1).eq_ignore_ascii_case("/REGEDIT5");
        if has_regedit5 {
            line.eat_token();
        }
        if has_regedit5 != is_multisz {
            return Err(NsiError::invalid_arg(
                span.clone(),
                &cmd,
                if is_multisz {
                    "WriteRegMultiStr requires /REGEDIT5"
                } else {
                    "/REGEDIT5 is only valid with WriteRegMultiStr"
                },
            ));
        }

        let root = parse_reg_root(line, 1, span, &cmd)?;
        let subkey = StringExpr::new(line.get_str(2));
        let value_name = StringExpr::new(line.get_str(3));

        let parse_hex = |raw: &str| {
            parse_hex_bytes(raw).map_err(|msg| {
                NsiError::invalid_arg(span.clone(), &cmd, format!("invalid hex data: {msg}"))
            })
        };

        let value = match id {
            TokenId::WriteRegStr => RegWriteValue::Str(StringExpr::new(line.get_str(4))),
            TokenId::WriteRegExpandStr => {
                RegWriteValue::ExpandStr(StringExpr::new(line.get_str(4)))
            }
            TokenId::WriteRegDword => RegWriteValue::Dword(StringExpr::new(line.get_str(4))),
            TokenId::WriteRegBin => RegWriteValue::Binary(RegBinaryData::Inline(parse_hex(line.get_str(4))?)),
            TokenId::WriteRegMultiSz => {
                let bytes = parse_hex(line.get_str(4))?;
                if bytes.len() < 4
                    || !bytes.len().is_multiple_of(2)
                    || bytes[bytes.len() - 4..] != [0, 0, 0, 0]
                {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        &cmd,
                        "REG_MULTI_SZ data must be even-length UTF-16LE bytes terminated with 4 zero bytes (00000000)",
                    ));
                }
                RegWriteValue::MultiStr(RegBinaryData::Inline(bytes))
            }
            TokenId::WriteRegNone => {
                let bytes = if line.num_tokens() >= 5 && !line.get_str(4).is_empty() {
                    parse_hex(line.get_str(4))?
                } else {
                    Vec::new()
                };
                RegWriteValue::None(RegBinaryData::Inline(bytes))
            }
            _ => unreachable!(),
        };

        self.emit_inst(
            IrInstruction::WriteReg {
                root,
                subkey,
                value_name,
                value,
            },
            false,
        );
        Ok(())
    }
}

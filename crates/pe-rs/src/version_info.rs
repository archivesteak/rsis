use serde::{Deserialize, Serialize};

use crate::binary::{checked_align_up_usize, BinaryReader, BinaryWriter};
use crate::error::{PeError, Result};
use crate::resource::{ResourceEditor, DEFAULT_LANG_ID, RT_VERSION};

/// Standard Win32 `RT_VERSION` resource ID (`VS_VERSION_INFO`).
pub const VS_VERSION_INFO_ID: u16 = 1;
/// `VS_FIXEDFILEINFO.dwSignature`.
pub const VS_FFI_SIGNATURE: u32 = 0xFEEF_04BD;
/// `VS_FIXEDFILEINFO.dwFileOS` default (`VOS__WINDOWS32`).
pub const VOS__WINDOWS32: u32 = 0x0000_0004;
/// `VS_FIXEDFILEINFO.dwFileType` default (`VFT_APP`).
pub const VFT_APP: u32 = 0x0000_0001;
/// Size of `VS_FIXEDFILEINFO` in bytes (13 DWORDs).
pub const SIZEOF_VS_FIXEDFILEINFO: usize = 52;
/// Default Unicode codepage for Win32 version string tables (`1200` / `0x04B0`).
pub const DEFAULT_VERSION_CODEPAGE: u16 = 1200;

/// Win32 `VS_FIXEDFILEINFO` (52 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixedFileInfo {
    pub signature: u32,
    pub struc_version: u32,
    pub file_version_ms: u32,
    pub file_version_ls: u32,
    pub product_version_ms: u32,
    pub product_version_ls: u32,
    pub file_flags_mask: u32,
    pub file_flags: u32,
    pub file_os: u32,
    pub file_type: u32,
    pub file_subtype: u32,
    pub file_date_ms: u32,
    pub file_date_ls: u32,
}

impl Default for FixedFileInfo {
    fn default() -> Self {
        // Matches CResourceVersionInfo::CResourceVersionInfo() in ResourceVersionInfo.cpp
        Self {
            signature: VS_FFI_SIGNATURE,
            struc_version: 0,
            file_version_ms: 0,
            file_version_ls: 0,
            product_version_ms: 0,
            product_version_ls: 0,
            file_flags_mask: 0,
            file_flags: 0,
            file_os: VOS__WINDOWS32,
            file_type: VFT_APP,
            file_subtype: 0,
            file_date_ms: 0,
            file_date_ls: 0,
        }
    }
}

impl FixedFileInfo {
    /// Returns `file_version` as `(major, minor, build, revision)`.
    #[inline]
    pub fn file_version_quad(&self) -> (u16, u16, u16, u16) {
        (
            (self.file_version_ms >> 16) as u16,
            (self.file_version_ms & 0xFFFF) as u16,
            (self.file_version_ls >> 16) as u16,
            (self.file_version_ls & 0xFFFF) as u16,
        )
    }

    /// Returns `product_version` as `(major, minor, build, revision)`.
    #[inline]
    pub fn product_version_quad(&self) -> (u16, u16, u16, u16) {
        (
            (self.product_version_ms >> 16) as u16,
            (self.product_version_ms & 0xFFFF) as u16,
            (self.product_version_ls >> 16) as u16,
            (self.product_version_ls & 0xFFFF) as u16,
        )
    }

    fn write(&self, writer: &mut BinaryWriter) {
        writer.write_u32(self.signature);
        writer.write_u32(self.struc_version);
        writer.write_u32(self.file_version_ms);
        writer.write_u32(self.file_version_ls);
        writer.write_u32(self.product_version_ms);
        writer.write_u32(self.product_version_ls);
        writer.write_u32(self.file_flags_mask);
        writer.write_u32(self.file_flags);
        writer.write_u32(self.file_os);
        writer.write_u32(self.file_type);
        writer.write_u32(self.file_subtype);
        writer.write_u32(self.file_date_ms);
        writer.write_u32(self.file_date_ls);
    }

    fn read(reader: &mut BinaryReader<'_>) -> Result<Self> {
        Ok(Self {
            signature: reader.read_u32("VS_FIXEDFILEINFO.dwSignature")?,
            struc_version: reader.read_u32("VS_FIXEDFILEINFO.dwStrucVersion")?,
            file_version_ms: reader.read_u32("VS_FIXEDFILEINFO.dwFileVersionMS")?,
            file_version_ls: reader.read_u32("VS_FIXEDFILEINFO.dwFileVersionLS")?,
            product_version_ms: reader.read_u32("VS_FIXEDFILEINFO.dwProductVersionMS")?,
            product_version_ls: reader.read_u32("VS_FIXEDFILEINFO.dwProductVersionLS")?,
            file_flags_mask: reader.read_u32("VS_FIXEDFILEINFO.dwFileFlagsMask")?,
            file_flags: reader.read_u32("VS_FIXEDFILEINFO.dwFileFlags")?,
            file_os: reader.read_u32("VS_FIXEDFILEINFO.dwFileOS")?,
            file_type: reader.read_u32("VS_FIXEDFILEINFO.dwFileType")?,
            file_subtype: reader.read_u32("VS_FIXEDFILEINFO.dwFileSubtype")?,
            file_date_ms: reader.read_u32("VS_FIXEDFILEINFO.dwFileDateMS")?,
            file_date_ls: reader.read_u32("VS_FIXEDFILEINFO.dwFileDateLS")?,
        })
    }
}

/// Language-specific `StringTable` inside `StringFileInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionStringTable {
    pub lang_id: u16,
    pub codepage: u16,
    pub entries: Vec<(String, String)>,
}

impl VersionStringTable {
    pub fn find_key(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
}

/// Parses an NSIS version string `"X.X.X.X"` into `(high_dword, low_dword)` where
/// `high = (major << 16) | minor` and `low = (build << 16) | revision`.
pub fn parse_version_quad(version: &str) -> Result<(u32, u32)> {
    let parts: Vec<&str> = version.trim().split('.').collect();
    if parts.len() != 4 {
        return Err(PeError::InvalidVersionFormat(version.to_string()));
    }
    let mut nums = [0u16; 4];
    for (i, part) in parts.iter().enumerate() {
        let val: i32 = part
            .trim()
            .parse()
            .map_err(|_| PeError::InvalidVersionFormat(version.to_string()))?;
        if !(0..=u16::MAX as i32).contains(&val) {
            return Err(PeError::InvalidVersionFormat(version.to_string()));
        }
        nums[i] = val as u16;
    }
    let high = ((nums[0] as u32) << 16) | (nums[1] as u32);
    let low = ((nums[2] as u32) << 16) | (nums[3] as u32);
    Ok((high, low))
}

/// Safe Rust port of NSIS `CResourceVersionInfo` (`ResourceVersionInfo.cpp`).
///
/// Builds exact Win32 UTF-16LE `VS_VERSIONINFO` binary resources (`RT_VERSION`, ID `1`)
/// supporting `VIProductVersion`, `VIFileVersion`, and `VIAddVersionKey`.
#[derive(Debug, Clone, Default)]
pub struct VersionInfoBuilder {
    fixed_info: FixedFileInfo,
    file_version_explicitly_set: bool,
    tables: Vec<VersionStringTable>,
}

impl VersionInfoBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn fixed_info(&self) -> &FixedFileInfo {
        &self.fixed_info
    }

    #[inline]
    pub fn fixed_info_mut(&mut self) -> &mut FixedFileInfo {
        &mut self.fixed_info
    }

    #[inline]
    pub fn tables(&self) -> &[VersionStringTable] {
        &self.tables
    }

    /// Sets `VIProductVersion` from `(major, minor, build, revision)`.
    /// Also sets `FileVersion` if `VIFileVersion` has not been set yet (matching `script.cpp` line 5022).
    pub fn set_product_version(
        &mut self,
        major: u16,
        minor: u16,
        build: u16,
        revision: u16,
    ) -> &mut Self {
        let high = ((major as u32) << 16) | (minor as u32);
        let low = ((build as u32) << 16) | (revision as u32);
        self.set_product_version_parts(high, low)
    }

    /// Sets `VIProductVersion` from raw `(high, low)` DWORD parts.
    pub fn set_product_version_parts(&mut self, high: u32, low: u32) -> &mut Self {
        self.fixed_info.product_version_ms = high;
        self.fixed_info.product_version_ls = low;
        if !self.file_version_explicitly_set {
            self.fixed_info.file_version_ms = high;
            self.fixed_info.file_version_ls = low;
        }
        self
    }

    /// Sets `VIProductVersion` from a dotted `"X.X.X.X"` string.
    pub fn set_product_version_str(&mut self, version: &str) -> Result<&mut Self> {
        let (high, low) = parse_version_quad(version)?;
        Ok(self.set_product_version_parts(high, low))
    }

    /// Sets `VIFileVersion` from `(major, minor, build, revision)`.
    pub fn set_file_version(
        &mut self,
        major: u16,
        minor: u16,
        build: u16,
        revision: u16,
    ) -> &mut Self {
        let high = ((major as u32) << 16) | (minor as u32);
        let low = ((build as u32) << 16) | (revision as u32);
        self.set_file_version_parts(high, low)
    }

    /// Sets `VIFileVersion` from raw `(high, low)` DWORD parts.
    pub fn set_file_version_parts(&mut self, high: u32, low: u32) -> &mut Self {
        self.fixed_info.file_version_ms = high;
        self.fixed_info.file_version_ls = low;
        self.file_version_explicitly_set = true;
        self
    }

    /// Sets `VIFileVersion` from a dotted `"X.X.X.X"` string.
    pub fn set_file_version_str(&mut self, version: &str) -> Result<&mut Self> {
        let (high, low) = parse_version_quad(version)?;
        Ok(self.set_file_version_parts(high, low))
    }

    /// Adds a key-value pair (`VIAddVersionKey`) for `(lang_id, codepage)`.
    /// Returns `Err(PeError::DuplicateVersionKey)` if `key` is already defined for `lang_id`
    /// (matching NSIS `TOK_VI_ADDKEY` semantics), or `Err(PeError::InvalidVersionFormat)` if
    /// `key` is empty or `codepage` conflicts with an existing table for `lang_id`.
    pub fn add_version_key(
        &mut self,
        lang_id: u16,
        codepage: u16,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<&mut Self> {
        let key = key.into();
        let value = value.into();
        if key.is_empty() {
            return Err(PeError::InvalidVersionFormat(
                "version info key name cannot be empty".into(),
            ));
        }

        let table = self.get_or_create_table(lang_id, codepage);
        if table.codepage != codepage {
            return Err(PeError::InvalidVersionFormat(format!(
                "conflicting codepage for language {lang_id}: existing {}, got {codepage}",
                table.codepage
            )));
        }
        if table.find_key(&key).is_some() {
            return Err(PeError::DuplicateVersionKey { lang_id, key });
        }
        // Keep sorted case-insensitively like NSIS DefineList
        let insert_pos = table
            .entries
            .binary_search_by(|(k, _)| k.to_ascii_lowercase().cmp(&key.to_ascii_lowercase()))
            .unwrap_or_else(|pos| pos);
        table.entries.insert(insert_pos, (key, value));
        Ok(self)
    }

    /// Adds a key-value pair under `DEFAULT_LANG_ID` (`1033`) and `DEFAULT_VERSION_CODEPAGE` (`1200`).
    pub fn add_version_key_default(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<&mut Self> {
        self.add_version_key(DEFAULT_LANG_ID, DEFAULT_VERSION_CODEPAGE, key, value)
    }

    /// Fallible variant of [`VersionInfoBuilder::set_version_key`] rejecting empty keys and
    /// conflicting codepages for an existing `lang_id`.
    pub fn try_set_version_key(
        &mut self,
        lang_id: u16,
        codepage: u16,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<&mut Self> {
        let key = key.into();
        if key.is_empty() {
            return Err(PeError::InvalidVersionFormat(
                "version info key name cannot be empty".into(),
            ));
        }
        let value = value.into();
        let table = self.get_or_create_table(lang_id, codepage);
        if table.codepage != codepage {
            return Err(PeError::InvalidVersionFormat(format!(
                "conflicting codepage for language {lang_id}: existing {}, got {codepage}",
                table.codepage
            )));
        }
        if let Some((_, existing)) = table
            .entries
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(&key))
        {
            *existing = value;
        } else {
            let insert_pos = table
                .entries
                .binary_search_by(|(k, _)| k.to_ascii_lowercase().cmp(&key.to_ascii_lowercase()))
                .unwrap_or_else(|pos| pos);
            table.entries.insert(insert_pos, (key, value));
        }
        Ok(self)
    }

    /// Inserts or overwrites a key-value pair for `(lang_id, codepage)` (ignores empty keys).
    pub fn set_version_key(
        &mut self,
        lang_id: u16,
        codepage: u16,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> &mut Self {
        let key = key.into();
        if key.is_empty() {
            return self;
        }
        let value = value.into();
        let table = self.get_or_create_table(lang_id, codepage);
        if let Some((_, existing)) = table
            .entries
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(&key))
        {
            *existing = value;
        } else {
            let insert_pos = table
                .entries
                .binary_search_by(|(k, _)| k.to_ascii_lowercase().cmp(&key.to_ascii_lowercase()))
                .unwrap_or_else(|pos| pos);
            table.entries.insert(insert_pos, (key, value));
        }
        self
    }

    /// Looks up a key in the string table for `lang_id`.
    pub fn find_key(&self, lang_id: u16, key: &str) -> Option<&str> {
        self.tables
            .iter()
            .find(|t| t.lang_id == lang_id)
            .and_then(|t| t.find_key(key))
    }

    fn get_or_create_table(&mut self, lang_id: u16, codepage: u16) -> &mut VersionStringTable {
        match self.tables.binary_search_by_key(&lang_id, |t| t.lang_id) {
            Ok(idx) => &mut self.tables[idx],
            Err(idx) => {
                self.tables.insert(
                    idx,
                    VersionStringTable {
                        lang_id,
                        codepage,
                        entries: Vec::new(),
                    },
                );
                &mut self.tables[idx]
            }
        }
    }

    /// Exports the binary `VS_VERSIONINFO` resource for table `index`,
    /// faithfully porting `CResourceVersionInfo::ExportToStream` (`ResourceVersionInfo.cpp` lines 195-276).
    pub fn export_table(&self, index: usize) -> Result<Vec<u8>> {
        let table = self.tables.get(index).ok_or(PeError::InvalidOffset {
            context: "VersionInfoBuilder::export_table",
            offset: index,
        })?;

        let mut strm = BinaryWriter::new();

        // 1. Root VS_VERSION_INFO header + VS_FIXEDFILEINFO
        write_version_header(&mut strm, 0, SIZEOF_VS_FIXEDFILEINFO as u16, 0, "VS_VERSION_INFO");
        self.fixed_info.write(&mut strm);

        // 2. StringFileInfo (if this table has string entries)
        if !table.entries.is_empty() {
            let mut string_table_buf = BinaryWriter::new();
            let lang_cp_key = format!("{:04x}{:04x}", table.lang_id, table.codepage);
            write_version_header(&mut string_table_buf, 0, 0, 0, &lang_cp_key);

            for (key, value) in &table.entries {
                string_table_buf.align_to(4);
                let entry_start = string_table_buf.len();
                let value_utf16: Vec<u16> = value.encode_utf16().collect();
                // For wType == 1 (text), wValueLength is in UTF-16 code units INCLUDING NUL!
                let value_len_wchars = value_utf16
                    .len()
                    .checked_add(1)
                    .ok_or_else(|| {
                        PeError::InvalidResourceSection(
                            "version String UTF-16 length overflow".into(),
                        )
                    })
                    .and_then(|n| checked_u16_len(n, "version String wValueLength"))?;
                write_version_header(&mut string_table_buf, 0, value_len_wchars, 1, key);
                for u in value_utf16 {
                    string_table_buf.write_u16(u);
                }
                string_table_buf.write_u16(0);

                let entry_len =
                    checked_u16_len(string_table_buf.len() - entry_start, "version String entry")?;
                string_table_buf.patch_u16(entry_start, entry_len);
            }

            let table_len = checked_u16_len(string_table_buf.len(), "version StringTable")?;
            string_table_buf.patch_u16(0, table_len);

            strm.align_to(4);
            let sfi_start = strm.len();
            write_version_header(&mut strm, 0, 0, 0, "StringFileInfo");
            strm.write_bytes(string_table_buf.as_slice());
            let sfi_len = checked_u16_len(strm.len() - sfi_start, "version StringFileInfo")?;
            strm.patch_u16(sfi_start, sfi_len);
        }

        // 3. VarFileInfo -> Translation (selected table first, followed by all other tables)
        if !self.tables.is_empty() {
            strm.align_to(4);
            let vfi_start = strm.len();
            write_version_header(&mut strm, 0, 0, 0, "VarFileInfo");
            strm.align_to(4);

            let trans_start = strm.len();
            let trans_value_len = self
                .tables
                .len()
                .checked_mul(4)
                .ok_or_else(|| {
                    PeError::InvalidResourceSection(
                        "version Translation table length overflow".into(),
                    )
                })
                .and_then(|n| checked_u16_len(n, "version Translation wValueLength"))?;
            write_version_header(&mut strm, 0, trans_value_len, 0, "Translation");

            // Selected language translation first (MAKELONG(lang_id, codepage))
            strm.write_u16(table.lang_id);
            strm.write_u16(table.codepage);
            for (k, other) in self.tables.iter().enumerate() {
                if k != index {
                    strm.write_u16(other.lang_id);
                    strm.write_u16(other.codepage);
                }
            }

            let trans_len = checked_u16_len(strm.len() - trans_start, "version Translation")?;
            strm.patch_u16(trans_start, trans_len);

            let vfi_len = checked_u16_len(strm.len() - vfi_start, "version VarFileInfo")?;
            strm.patch_u16(vfi_start, vfi_len);
        }

        let total_len = checked_u16_len(strm.len(), "VS_VERSION_INFO")?;
        strm.patch_u16(0, total_len);
        Ok(strm.into_vec())
    }

    /// Exports a `VS_VERSIONINFO` containing only `VS_FIXEDFILEINFO` (when no string tables exist).
    pub fn export_fixed_only(&self) -> Vec<u8> {
        let mut strm = BinaryWriter::new();
        write_version_header(&mut strm, 0, SIZEOF_VS_FIXEDFILEINFO as u16, 0, "VS_VERSION_INFO");
        self.fixed_info.write(&mut strm);
        let total_len = u16::try_from(strm.len()).expect("VS_FIXEDFILEINFO fits in u16");
        strm.patch_u16(0, total_len);
        strm.into_vec()
    }

    /// Fallible variant of [`VersionInfoBuilder::build_all`] returning an error if any
    /// language table exceeds the 16-bit Win32 version block length limit (`65_535` bytes).
    pub fn try_build_all(&self) -> Result<Vec<(u16, Vec<u8>)>> {
        let mut out = Vec::with_capacity(self.tables.len());
        for i in 0..self.tables.len() {
            let lang = self.tables[i].lang_id;
            let bytes = self.export_table(i)?;
            out.push((lang, bytes));
        }
        Ok(out)
    }

    /// Builds `(lang_id, resource_bytes)` pairs for every configured language table.
    ///
    /// Prefer [`VersionInfoBuilder::try_build_all`] when string values may exceed 64 KiB.
    pub fn build_all(&self) -> Vec<(u16, Vec<u8>)> {
        self.try_build_all()
            .expect("version info table serialization fits in u16")
    }

    /// Fallible variant of [`VersionInfoBuilder::apply_to_pe`].
    pub fn try_apply_to_pe(&self, editor: &mut ResourceEditor) -> Result<usize> {
        let resources = self.try_build_all()?;
        let count = resources.len();
        for (lang_id, bytes) in resources {
            editor.update_resource(RT_VERSION, VS_VERSION_INFO_ID, lang_id, bytes);
        }
        Ok(count)
    }

    /// Writes all built `RT_VERSION` (ID `1`) resources into `editor`.
    /// Returns the number of language version resources written.
    ///
    /// Prefer [`VersionInfoBuilder::try_apply_to_pe`] when string values may exceed 64 KiB.
    pub fn apply_to_pe(&self, editor: &mut ResourceEditor) -> usize {
        self.try_apply_to_pe(editor)
            .expect("version info table serialization fits in u16")
    }
}

fn checked_u16_len(len: usize, context: &'static str) -> Result<u16> {
    u16::try_from(len).map_err(|_| {
        PeError::InvalidResourceSection(format!(
            "{context} length ({len}) exceeds maximum 16-bit Win32 version block size ({})",
            u16::MAX
        ))
    })
}

/// Writes a version node header (`wLength`, `wValueLength`, `wType`, UTF-16LE NUL `szKey`, 4-byte pad).
fn write_version_header(
    strm: &mut BinaryWriter,
    length: u16,
    value_length: u16,
    val_type: u16,
    key: &str,
) {
    strm.write_u16(length);
    strm.write_u16(value_length);
    strm.write_u16(val_type);
    strm.write_utf16le_nul(key);
    strm.align_to(4);
}

/// Parsed representation of a Win32 `VS_VERSIONINFO` resource for inspection and verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedVersionInfo {
    pub fixed_info: Option<FixedFileInfo>,
    pub string_tables: Vec<VersionStringTable>,
    pub translations: Vec<(u16, u16)>,
}

impl ParsedVersionInfo {
    /// Parses a binary `RT_VERSION` (`VS_VERSIONINFO`) resource blob.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut reader = BinaryReader::new(data);
        let (root_len, root_val_len, _root_type, root_key) = read_version_header(&mut reader)?;
        if root_key != "VS_VERSION_INFO" {
            return Err(PeError::InvalidVersionFormat(format!(
                "unexpected root key '{root_key}' (expected 'VS_VERSION_INFO')"
            )));
        }

        let root_end = (root_len as usize).min(data.len());
        if root_end < reader.position() {
            return Err(PeError::InvalidVersionFormat(
                "VS_VERSION_INFO wLength smaller than header".into(),
            ));
        }
        let fixed_info = if root_val_len as usize >= SIZEOF_VS_FIXEDFILEINFO {
            let ffi = FixedFileInfo::read(&mut reader)?;
            if root_val_len as usize > SIZEOF_VS_FIXEDFILEINFO {
                reader.skip(
                    root_val_len as usize - SIZEOF_VS_FIXEDFILEINFO,
                    "VS_FIXEDFILEINFO extra",
                )?;
            }
            Some(ffi)
        } else {
            reader.skip(root_val_len as usize, "VS_VERSION_INFO value")?;
            None
        };

        let mut string_tables = Vec::new();
        let mut translations = Vec::new();

        while reader.position() < root_end {
            if checked_align_up_usize(reader.position(), 4).is_none_or(|p| p >= root_end) {
                break;
            }
            reader.align(4, "VS_VERSION_INFO child align")?;
            let child_start = reader.position();
            let (child_len, _child_val_len, _child_type, child_key) =
                read_version_header(&mut reader)?;
            if child_len == 0 {
                break;
            }
            let child_end = child_start
                .saturating_add(child_len as usize)
                .min(root_end);
            if child_end < reader.position() {
                return Err(PeError::InvalidVersionFormat(
                    "version child wLength smaller than header".into(),
                ));
            }

            if child_key == "StringFileInfo" {
                while reader.position() < child_end {
                    if checked_align_up_usize(reader.position(), 4).is_none_or(|p| p >= child_end)
                    {
                        break;
                    }
                    reader.align(4, "StringTable align")?;
                    let st_start = reader.position();
                    let (st_len, _st_val_len, _st_type, st_key) = read_version_header(&mut reader)?;
                    if st_len == 0 {
                        break;
                    }
                    let st_end = st_start.saturating_add(st_len as usize).min(child_end);
                    if st_end < reader.position() {
                        return Err(PeError::InvalidVersionFormat(
                            "StringTable wLength smaller than header".into(),
                        ));
                    }

                    let (lang_id, codepage) = parse_lang_cp_hex(&st_key);
                    let mut entries = Vec::new();

                    while reader.position() < st_end {
                        if checked_align_up_usize(reader.position(), 4).is_none_or(|p| p >= st_end)
                        {
                            break;
                        }
                        reader.align(4, "String entry align")?;
                        let e_start = reader.position();
                        let (e_len, e_val_len, e_type, e_key) = read_version_header(&mut reader)?;
                        if e_len == 0 {
                            break;
                        }
                        let e_end = e_start.saturating_add(e_len as usize).min(st_end);
                        if e_end < reader.position() {
                            return Err(PeError::InvalidVersionFormat(
                                "String entry wLength smaller than header".into(),
                            ));
                        }

                        let value = if e_val_len == 0 {
                            String::new()
                        } else if e_type == 1 {
                            let avail_wchars = e_end.saturating_sub(reader.position()) / 2;
                            let count = (e_val_len as usize).min(avail_wchars);
                            let s = reader.read_utf16le_len(count, "String entry value")?;
                            s.trim_end_matches('\0').to_string()
                        } else {
                            let avail = e_end.saturating_sub(reader.position());
                            let count = (e_val_len as usize).min(avail);
                            let raw = reader.read_bytes(count, "String entry raw value")?;
                            String::from_utf8_lossy(raw)
                                .trim_end_matches('\0')
                                .to_string()
                        };

                        entries.push((e_key, value));
                        reader.set_position(e_end, "String entry end")?;
                    }

                    string_tables.push(VersionStringTable {
                        lang_id,
                        codepage,
                        entries,
                    });
                    reader.set_position(st_end, "StringTable end")?;
                }
            } else if child_key == "VarFileInfo" {
                while reader.position() < child_end {
                    if checked_align_up_usize(reader.position(), 4).is_none_or(|p| p >= child_end)
                    {
                        break;
                    }
                    reader.align(4, "Var align")?;
                    let v_start = reader.position();
                    let (v_len, v_val_len, _v_type, v_key) = read_version_header(&mut reader)?;
                    if v_len == 0 {
                        break;
                    }
                    let v_end = v_start.saturating_add(v_len as usize).min(child_end);
                    if v_end < reader.position() {
                        return Err(PeError::InvalidVersionFormat(
                            "Var wLength smaller than header".into(),
                        ));
                    }
                    if v_key == "Translation" {
                        let pairs = (v_val_len as usize) / 4;
                        for _ in 0..pairs {
                            if v_end.saturating_sub(reader.position()) < 4 {
                                break;
                            }
                            let lang = reader.read_u16("Translation.lang")?;
                            let cp = reader.read_u16("Translation.codepage")?;
                            translations.push((lang, cp));
                        }
                    }
                    reader.set_position(v_end, "Var end")?;
                }
            }

            reader.set_position(child_end, "VS_VERSION_INFO child end")?;
        }

        Ok(Self {
            fixed_info,
            string_tables,
            translations,
        })
    }
}

fn read_version_header(reader: &mut BinaryReader<'_>) -> Result<(u16, u16, u16, String)> {
    let w_length = reader.read_u16("version wLength")?;
    let w_value_length = reader.read_u16("version wValueLength")?;
    let w_type = reader.read_u16("version wType")?;
    let key = reader.read_utf16le_nul("version szKey")?;
    reader.align(4, "version header padding")?;
    Ok((w_length, w_value_length, w_type, key))
}

fn parse_lang_cp_hex(s: &str) -> (u16, u16) {
    if s.len() == 8 && s.is_ascii() {
        let lang = u16::from_str_radix(&s[0..4], 16).unwrap_or(0);
        let cp = u16::from_str_radix(&s[4..8], 16).unwrap_or(0);
        (lang, cp)
    } else {
        (0, 0)
    }
}

//! Binary [`RsisInstallReceipt`] schema bundled as a trailing footer inside `uninstall.exe`
//! to enable zero-subprocess in-process upgrades and diff pruning with zero registry blobs
//! and zero extra metadata files in `$INSTDIR`.
//!
//! Compiles cleanly under `stub-core` with zero `serde` or `thiserror` dependencies and
//! enforces hard decode safety caps via [`CursorWriter`] / [`CursorReader`].

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::common::{ContainerError, CursorReader, CursorWriter, RegRoot, TLV_FLAG_CRITICAL};

/// Legacy binary magic header for an encoded v1 [`RsisInstallReceipt`] (`"RSISREC\x01"`).
pub const RECEIPT_MAGIC_V1: [u8; 8] = *b"RSISREC\x01";

/// Binary magic header for a TLV-framed v2 [`RsisInstallReceipt`] (`"RSISREC\x02"`).
pub const RECEIPT_MAGIC: [u8; 8] = *b"RSISREC\x02";

/// TLV section tag carrying the optional untrusted `app_id` string inside v2 receipts.
pub const RECEIPT_TLV_TAG_APP_ID: [u8; 4] = *b"APID";

/// Trailing 8-byte footer magic appended at the EOF of `uninstall.exe` (`"RSISRFT1"`).
pub const RECEIPT_FOOTER_MAGIC: [u8; 8] = *b"RSISRFT1";

/// Exact serialized size of the trailing receipt footer (`16` bytes: `len: u32`, `!len: u32`, `magic: [u8; 8]`).
pub const RECEIPT_FOOTER_SIZE: usize = 16;

/// Receipt flag: previous install included custom imperative uninstall steps, custom uninstall
/// sections, or uninstall callbacks, so upgrades should invoke its uninstaller executable
/// rather than skipping custom hooks.
pub const RECEIPT_FLAG_CUSTOM_UNINSTALL: u32 = 1 << 0;

/// Receipt flag: remove `install_dir` (non-recursively, if empty) during uninstall/upgrade.
pub const RECEIPT_FLAG_DELETE_INSTDIR: u32 = 1 << 1;

/// Maximum encoded receipt payload size bundled inside `uninstall.exe` (`16 MiB`).
pub const MAX_RECEIPT_BYTES: usize = 16 * 1024 * 1024;

const MAX_RECEIPT_ENTRIES: usize = 65_536;
const MAX_RECEIPT_STR_LEN: usize = 32_768;

/// `HostOp::ReceiptRecord` discriminator tags (arg 0).
pub const RECEIPT_REC_FILE: i64 = 0;
pub const RECEIPT_REC_SHORTCUT: i64 = 1;
pub const RECEIPT_REC_DIR: i64 = 2;
pub const RECEIPT_REC_INI: i64 = 3;
pub const RECEIPT_REC_REG_VALUE: i64 = 4;
pub const RECEIPT_REC_REG_KEY_IF_EMPTY: i64 = 5;
pub const RECEIPT_REC_ENV: i64 = 6;
pub const RECEIPT_REC_UNINSTALLER: i64 = 7;

/// `HostOp::UpgradePrevious` mode tags (arg 0).
pub const UPGRADE_MODE_NONE: i64 = 0;
pub const UPGRADE_MODE_REINSTALL: i64 = 1;
pub const UPGRADE_MODE_IN_PLACE: i64 = 2;

/// Environment variable / `PATH` cleanup entry recorded in an [`RsisInstallReceipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ReceiptEnvRemoval {
    /// `0` = user (`HKCU\Environment`), `1` = machine (`HKLM\...\Environment`).
    pub scope: u8,
    /// Environment variable name (e.g. `"PATH"`, `"MYAPP_HOME"`).
    pub name: String,
    /// Directory segment removed from `PATH` when `mode == 3`, or empty when `mode == 4`.
    pub value: String,
    /// Cleanup action: `3` = remove `PATH` segment, `4` = delete environment variable.
    pub mode: u8,
}

/// Structured machine-readable receipt of all tracked artifacts installed by an RSIS setup.
///
/// # Trust boundary
/// This receipt is written on the user's machine at installation time and is **untrusted local
/// state**. It MUST NEVER be treated as cryptographic proof of application authenticity —
/// build-time signed identity lives in [`crate::identity::RsisAppIdentity`] inside
/// `RsisManifest`. Cleanup paths in the receipt are strictly scoped to the authorized install dir.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct RsisInstallReceipt {
    /// Bitmask of `RECEIPT_FLAG_*` flags.
    pub flags: u32,
    /// Installed application version string (e.g. `"1.2.3"`).
    pub version: String,
    /// Resolved absolute `$INSTDIR` path at install time.
    pub install_dir: String,
    /// Resolved absolute uninstaller executable path (empty when no uninstaller was written).
    pub uninstaller_path: String,
    /// Resolved absolute paths of extracted files.
    pub files: Vec<String>,
    /// Resolved absolute paths of created `.lnk` shortcuts.
    pub shortcuts: Vec<String>,
    /// Resolved absolute paths of created directories (removed non-recursively, deepest-first).
    pub dirs: Vec<String>,
    /// Tracked INI keys `(file_path, section, key)`.
    pub ini_keys: Vec<(String, String, String)>,
    /// Tracked registry values `(concrete_root, subkey, value_name)`.
    pub reg_values: Vec<(RegRoot, String, String)>,
    /// Tracked registry keys to remove only if empty `(concrete_root, subkey)`.
    pub reg_keys_if_empty: Vec<(RegRoot, String)>,
    /// Tracked environment / `PATH` removals.
    pub env_removals: Vec<ReceiptEnvRemoval>,
    /// Untrusted install-time copy of `app_id` (used solely for unsigned-to-unsigned matching
    /// when no signed manifest identity is available).
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "String::is_empty"))]
    pub app_id: String,
}

impl RsisInstallReceipt {
    /// Encode into the compact TLV-framed `RSISREC\x02` binary representation.
    ///
    /// Paths located beneath `self.install_dir` are stored relative to `install_dir` to keep
    /// bundled trailers compact and fast to parse.
    pub fn encode(&self) -> Result<Vec<u8>, ContainerError> {
        let mut w = CursorWriter::with_capacity(256);
        w.write_bytes(&RECEIPT_MAGIC);
        w.write_u32(self.flags);
        w.try_write_str(&self.version)?;
        w.try_write_str(&self.install_dir)?;

        let base = trim_trailing_slash(&self.install_dir);
        write_compact_path(&mut w, base, &self.uninstaller_path)?;

        w.try_write_count(self.files.len(), "receipt.files")?;
        for f in &self.files {
            write_compact_path(&mut w, base, f)?;
        }

        w.try_write_count(self.shortcuts.len(), "receipt.shortcuts")?;
        for s in &self.shortcuts {
            write_compact_path(&mut w, base, s)?;
        }

        w.try_write_count(self.dirs.len(), "receipt.dirs")?;
        for d in &self.dirs {
            write_compact_path(&mut w, base, d)?;
        }

        w.try_write_count(self.ini_keys.len(), "receipt.ini_keys")?;
        for (file, section, key) in &self.ini_keys {
            write_compact_path(&mut w, base, file)?;
            w.try_write_str(section)?;
            w.try_write_str(key)?;
        }

        w.try_write_count(self.reg_values.len(), "receipt.reg_values")?;
        for (root, subkey, name) in &self.reg_values {
            w.write_u8(root.to_u8());
            w.try_write_str(subkey)?;
            w.try_write_str(name)?;
        }

        w.try_write_count(self.reg_keys_if_empty.len(), "receipt.reg_keys_if_empty")?;
        for (root, subkey) in &self.reg_keys_if_empty {
            w.write_u8(root.to_u8());
            w.try_write_str(subkey)?;
        }

        w.try_write_count(self.env_removals.len(), "receipt.env_removals")?;
        for ev in &self.env_removals {
            w.write_u8(ev.scope);
            w.try_write_str(&ev.name)?;
            w.try_write_str(&ev.value)?;
            w.write_u8(ev.mode);
        }

        if !self.app_id.is_empty() {
            let mut app_id_buf = CursorWriter::with_capacity(self.app_id.len() + 4);
            app_id_buf.try_write_str(&self.app_id)?;
            w.try_write_tlv(RECEIPT_TLV_TAG_APP_ID, 0, app_id_buf.as_slice())?;
        }

        Ok(w.into_vec())
    }

    /// Encode as a self-delimiting EOF trailer (`[RSISREC\x02 payload][16-byte footer]`)
    /// suitable for appending directly to `uninstall.exe`, returning an error if the payload
    /// exceeds [`MAX_RECEIPT_BYTES`] or `u32::MAX`.
    pub fn try_encode_trailer(&self) -> Result<Vec<u8>, ContainerError> {
        let mut buf = self.encode()?;
        if buf.len() > MAX_RECEIPT_BYTES {
            return Err(ContainerError::LimitExceeded {
                kind: "RsisInstallReceipt.bytes",
                limit: MAX_RECEIPT_BYTES,
            });
        }
        let len = u32::try_from(buf.len()).map_err(|_| ContainerError::LimitExceeded {
            kind: "RsisInstallReceipt.bytes",
            limit: u32::MAX as usize,
        })?;
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(&(!len).to_le_bytes());
        buf.extend_from_slice(&RECEIPT_FOOTER_MAGIC);
        Ok(buf)
    }

    /// Encode as a self-delimiting EOF trailer (`[RSISREC\x02 payload][16-byte footer]`)
    /// suitable for appending directly to `uninstall.exe`.
    pub fn encode_trailer(&self) -> Result<Vec<u8>, ContainerError> {
        self.try_encode_trailer()
    }

    /// Decode an embedded [`RsisInstallReceipt`] trailer from the end of an executable image
    /// (e.g. `uninstall.exe`). Returns `Ok(None)` if no receipt trailer is present.
    pub fn decode_trailer_from_bytes(file_bytes: &[u8]) -> Result<Option<Self>, ContainerError> {
        if file_bytes.len() < RECEIPT_FOOTER_SIZE + RECEIPT_MAGIC.len() {
            return Ok(None);
        }
        let footer_start = file_bytes.len() - RECEIPT_FOOTER_SIZE;
        let mut footer = [0u8; RECEIPT_FOOTER_SIZE];
        footer.copy_from_slice(&file_bytes[footer_start..]);
        let Some(payload_len) = parse_receipt_footer(&footer) else {
            return Ok(None);
        };
        if payload_len > footer_start {
            return Ok(None);
        }
        let payload = &file_bytes[footer_start - payload_len..footer_start];
        Self::decode(payload).map(Some)
    }

    /// Decode an [`RsisInstallReceipt`] from raw payload bytes with strict safety caps.
    pub fn decode(bytes: &[u8]) -> Result<Self, ContainerError> {
        if bytes.len() > MAX_RECEIPT_BYTES {
            return Err(ContainerError::LimitExceeded {
                kind: "RsisInstallReceipt.bytes",
                limit: MAX_RECEIPT_BYTES,
            });
        }
        let mut r = CursorReader::new(bytes);
        let magic = r.read_array::<8>()?;
        let is_v2 = if magic == RECEIPT_MAGIC {
            true
        } else if magic == RECEIPT_MAGIC_V1 {
            false
        } else {
            return Err(ContainerError::InvalidMagic);
        };

        let flags = r.read_u32()?;
        let version = r.read_str(MAX_RECEIPT_STR_LEN)?;
        let install_dir = r.read_str(MAX_RECEIPT_STR_LEN)?;
        let base = trim_trailing_slash(&install_dir);

        let uninstaller_path = read_compact_path(&mut r, base)?;

        let files_count = r.read_count(MAX_RECEIPT_ENTRIES, "receipt.files")?;
        let mut files = Vec::with_capacity(files_count.min(256));
        for _ in 0..files_count {
            files.push(read_compact_path(&mut r, base)?);
        }

        let shortcuts_count = r.read_count(MAX_RECEIPT_ENTRIES, "receipt.shortcuts")?;
        let mut shortcuts = Vec::with_capacity(shortcuts_count.min(64));
        for _ in 0..shortcuts_count {
            shortcuts.push(read_compact_path(&mut r, base)?);
        }

        let dirs_count = r.read_count(MAX_RECEIPT_ENTRIES, "receipt.dirs")?;
        let mut dirs = Vec::with_capacity(dirs_count.min(128));
        for _ in 0..dirs_count {
            dirs.push(read_compact_path(&mut r, base)?);
        }

        let ini_count = r.read_count(MAX_RECEIPT_ENTRIES, "receipt.ini_keys")?;
        let mut ini_keys = Vec::with_capacity(ini_count.min(64));
        for _ in 0..ini_count {
            let file = read_compact_path(&mut r, base)?;
            let section = r.read_str(MAX_RECEIPT_STR_LEN)?;
            let key = r.read_str(MAX_RECEIPT_STR_LEN)?;
            ini_keys.push((file, section, key));
        }

        let reg_val_count = r.read_count(MAX_RECEIPT_ENTRIES, "receipt.reg_values")?;
        let mut reg_values = Vec::with_capacity(reg_val_count.min(64));
        for _ in 0..reg_val_count {
            let raw_root = r.read_u8()?;
            let root = RegRoot::from_u8(raw_root).ok_or(ContainerError::InvalidEnum {
                kind: "RegRoot",
                value: raw_root as u32,
            })?;
            let subkey = r.read_str(MAX_RECEIPT_STR_LEN)?;
            let name = r.read_str(MAX_RECEIPT_STR_LEN)?;
            reg_values.push((root, subkey, name));
        }

        let reg_key_count = r.read_count(MAX_RECEIPT_ENTRIES, "receipt.reg_keys_if_empty")?;
        let mut reg_keys_if_empty = Vec::with_capacity(reg_key_count.min(32));
        for _ in 0..reg_key_count {
            let raw_root = r.read_u8()?;
            let root = RegRoot::from_u8(raw_root).ok_or(ContainerError::InvalidEnum {
                kind: "RegRoot",
                value: raw_root as u32,
            })?;
            let subkey = r.read_str(MAX_RECEIPT_STR_LEN)?;
            reg_keys_if_empty.push((root, subkey));
        }

        let env_count = r.read_count(MAX_RECEIPT_ENTRIES, "receipt.env_removals")?;
        let mut env_removals = Vec::with_capacity(env_count.min(32));
        for _ in 0..env_count {
            let scope = r.read_u8()?;
            let name = r.read_str(MAX_RECEIPT_STR_LEN)?;
            let value = r.read_str(MAX_RECEIPT_STR_LEN)?;
            let mode = r.read_u8()?;
            env_removals.push(ReceiptEnvRemoval {
                scope,
                name,
                value,
                mode,
            });
        }

        let app_id = if is_v2 {
            let mut found_app_id: Option<String> = None;
            while r.remaining() > 0 {
                let (tag, flags, payload) = r.read_tlv(MAX_RECEIPT_BYTES)?;
                if tag == RECEIPT_TLV_TAG_APP_ID {
                    if found_app_id.is_some() {
                        return Err(ContainerError::InvalidLayout(
                            "duplicate APID TLV in RsisInstallReceipt",
                        ));
                    }
                    let mut pr = CursorReader::new(payload);
                    let id = pr.read_str(512)?;
                    if pr.remaining() != 0 {
                        return Err(ContainerError::InvalidLayout(
                            "trailing bytes inside receipt APID TLV",
                        ));
                    }
                    found_app_id = Some(id);
                } else if (flags & TLV_FLAG_CRITICAL) != 0 {
                    return Err(ContainerError::InvalidLayout(
                        "unknown critical TLV in RsisInstallReceipt",
                    ));
                }
            }
            found_app_id.unwrap_or_default()
        } else {
            let id = if r.remaining() > 0 {
                r.read_str(512)?
            } else {
                String::new()
            };
            if r.remaining() != 0 {
                return Err(ContainerError::InvalidLayout(
                    "trailing bytes after RsisInstallReceipt payload",
                ));
            }
            id
        };

        Ok(Self {
            flags,
            version,
            install_dir,
            uninstaller_path,
            files,
            shortcuts,
            dirs,
            ini_keys,
            reg_values,
            reg_keys_if_empty,
            env_removals,
            app_id,
        })
    }
}

/// Parse and validate the 16-byte trailing receipt footer at EOF of `uninstall.exe`.
///
/// Returns `Some(payload_len)` iff the footer magic matches [`RECEIPT_FOOTER_MAGIC`], the
/// complement check (`inv == !len`) succeeds, and `payload_len` lies within valid bounds.
#[inline]
pub fn parse_receipt_footer(footer: &[u8; RECEIPT_FOOTER_SIZE]) -> Option<usize> {
    if footer[8..16] != RECEIPT_FOOTER_MAGIC {
        return None;
    }
    let len = u32::from_le_bytes([footer[0], footer[1], footer[2], footer[3]]);
    let inv = u32::from_le_bytes([footer[4], footer[5], footer[6], footer[7]]);
    if inv != !len {
        return None;
    }
    let len_usize = len as usize;
    if len_usize < RECEIPT_MAGIC.len() || len_usize > MAX_RECEIPT_BYTES {
        return None;
    }
    Some(len_usize)
}

/// Resolve `SHCTX*` registry roots into concrete `HKCU*` / `HKLM*` roots based on shell context.
#[inline]
pub const fn resolve_concrete_reg_root(root: RegRoot, all_users: bool) -> RegRoot {
    match (root, all_users) {
        (RegRoot::ShCtx, false) => RegRoot::Hkcu,
        (RegRoot::ShCtx, true) => RegRoot::Hklm,
        (RegRoot::ShCtx32, false) => RegRoot::Hkcu32,
        (RegRoot::ShCtx32, true) => RegRoot::Hklm32,
        (RegRoot::ShCtx64, false) => RegRoot::Hkcu64,
        (RegRoot::ShCtx64, true) => RegRoot::Hklm64,
        (RegRoot::ShCtxAny, false) => RegRoot::HkcuAny,
        (RegRoot::ShCtxAny, true) => RegRoot::HklmAny,
        (other, _) => other,
    }
}

fn trim_trailing_slash(s: &str) -> &str {
    let mut end = s.len();
    while end > 0 {
        let b = s.as_bytes()[end - 1];
        if (b == b'\\' || b == b'/') && !(end == 3 && s.as_bytes()[1] == b':') {
            end -= 1;
        } else {
            break;
        }
    }
    &s[..end]
}

fn write_compact_path(
    w: &mut CursorWriter,
    base: &str,
    path: &str,
) -> Result<(), ContainerError> {
    if !base.is_empty() && path.len() > base.len() + 1 {
        let sep = path.as_bytes()[base.len()];
        if (sep == b'\\' || sep == b'/') && path[..base.len()].eq_ignore_ascii_case(base) {
            w.write_u8(1);
            return w.try_write_str(&path[base.len() + 1..]);
        }
    }
    w.write_u8(0);
    w.try_write_str(path)
}

fn read_compact_path(r: &mut CursorReader<'_>, base: &str) -> Result<String, ContainerError> {
    match r.read_u8()? {
        0 => r.read_str(MAX_RECEIPT_STR_LEN),
        1 => {
            let rel = r.read_str(MAX_RECEIPT_STR_LEN)?;
            if base.is_empty() {
                Ok(rel)
            } else {
                let mut full = String::with_capacity(base.len() + 1 + rel.len());
                full.push_str(base);
                full.push('\\');
                full.push_str(&rel);
                Ok(full)
            }
        }
        other => Err(ContainerError::InvalidEnum {
            kind: "ReceiptPathKind",
            value: other as u32,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_roundtrip_and_relative_path_compression() {
        let receipt = RsisInstallReceipt {
            flags: RECEIPT_FLAG_DELETE_INSTDIR,
            version: "2.1.0".to_string(),
            install_dir: r"C:\Users\alex\AppData\Local\MyApp".to_string(),
            uninstaller_path: r"C:\Users\alex\AppData\Local\MyApp\uninstall.exe".to_string(),
            files: vec![
                r"C:\Users\alex\AppData\Local\MyApp\myapp.exe".to_string(),
                r"C:\Users\alex\AppData\Local\MyApp\plugins\core.dll".to_string(),
            ],
            shortcuts: vec![
                r"C:\Users\alex\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\MyApp.lnk"
                    .to_string(),
            ],
            dirs: vec![r"C:\Users\alex\AppData\Local\MyApp\plugins".to_string()],
            ini_keys: vec![(
                r"C:\Users\alex\AppData\Local\MyApp\config.ini".to_string(),
                "General".to_string(),
                "Installed".to_string(),
            )],
            reg_values: vec![(
                RegRoot::Hkcu,
                r"Software\MyApp".to_string(),
                "InstallDir".to_string(),
            )],
            reg_keys_if_empty: vec![(RegRoot::Hkcu, r"Software\MyApp".to_string())],
            env_removals: vec![ReceiptEnvRemoval {
                scope: 0,
                name: "PATH".to_string(),
                value: r"C:\Users\alex\AppData\Local\MyApp\bin".to_string(),
                mode: 3,
            }],
            app_id: "com.example.MyApp".to_string(),
        };

        let encoded = receipt.encode().expect("encode receipt");
        assert!(encoded.starts_with(&RECEIPT_MAGIC));
        // Compact relative encoding avoids repeating the install_dir prefix for every file.
        assert!(encoded.len() < 440, "expected compact receipt, got {} bytes", encoded.len());

        let decoded = RsisInstallReceipt::decode(&encoded).expect("decode receipt");
        assert_eq!(decoded, receipt);

        // Trailer roundtrip simulates bundling inside `uninstall.exe`
        let mut fake_exe = vec![0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00];
        fake_exe.extend_from_slice(&receipt.encode_trailer().expect("encode trailer"));
        let from_exe = RsisInstallReceipt::decode_trailer_from_bytes(&fake_exe)
            .expect("decode trailer")
            .expect("receipt trailer present");
        assert_eq!(from_exe, receipt);
        assert_eq!(
            RsisInstallReceipt::decode_trailer_from_bytes(b"plain pe bytes without trailer")
                .expect("no trailer returns Ok(None)"),
            None
        );
    }

    #[test]
    fn receipt_rejects_bad_magic_and_oversized_payloads() {
        assert!(matches!(
            RsisInstallReceipt::decode(b"BADMAGIC\x00\x00\x00\x00"),
            Err(ContainerError::InvalidMagic)
        ));
        let huge = vec![0u8; MAX_RECEIPT_BYTES + 1];
        assert!(matches!(
            RsisInstallReceipt::decode(&huge),
            Err(ContainerError::LimitExceeded { .. })
        ));
    }

    #[test]
    fn repro_receipt_rejects_trailing_bytes() {
        let receipt = RsisInstallReceipt {
            version: "1.0.0".into(),
            app_id: "com.example.App".into(),
            ..Default::default()
        };
        let mut bytes = receipt.encode().expect("encode receipt");
        bytes.extend_from_slice(&[0xDE, 0xAD]);
        assert!(matches!(
            RsisInstallReceipt::decode(&bytes),
            Err(ContainerError::BufferTooShort { .. } | ContainerError::InvalidLayout(_))
        ));
    }
}

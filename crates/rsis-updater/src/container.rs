//! Cross-platform `RSISPAK` v1 container verifier and codec-agnostic build-time
//! [`RsisAppIdentity`] extractor.
//!
//! Unconditionally verifies both `header_sha256` and `body_sha256`, then extracts
//! [`RsisAppIdentity`] in O(1) from the uncompressed pre-manifest `RSISPAK` TLV metadata block
//! (`FLAG_HAS_METADATA_TLV`) without requiring Zstd/LZMA decompression or parsing future
//! `VmModule` opcodes.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use rsis_core::identity::RsisAppIdentity;
use rsis_core::pak::{
    find_overlay, pe_end_hint_from_slice, pe_machine_from_slice, read_overlay_identity,
    verify_overlay_body, RustSha256,
};
use rsis_core::vm::RsisManifest;

use crate::fs_secure::open_pinned_read_file;
use crate::UpdaterError;

/// Maximum uncompressed `RsisManifest` size accepted during legacy fallback (`64 MiB`).
const MAX_MANIFEST_LEN: u64 = 64 * 1024 * 1024;
/// Maximum initial preallocation for manifest read buffer (`64 KiB`).
const MAX_INITIAL_MANIFEST_CAP: usize = 64 * 1024;
/// Maximum PE header scan window for O(1) section-table end computation (`64 KiB`).
const MAX_PE_HDR_SCAN: u64 = 64 * 1024;

/// Map a PE COFF `FileHeader.Machine` value to RSIS's canonical update architecture name.
pub fn pe_machine_to_arch(machine: u16) -> Option<&'static str> {
    match machine {
        0x8664 => Some("x64"),
        0x014C => Some("x86"),
        0xAA64 => Some("arm64"),
        _ => None,
    }
}

fn read_pe_header_prefix(file: &mut File, file_len: u64) -> Option<Vec<u8>> {
    if file_len < 64 {
        return None;
    }
    file.seek(SeekFrom::Start(0)).ok()?;
    let hdr_len = usize::try_from(file_len.min(MAX_PE_HDR_SCAN)).ok()?;
    let mut hdr = vec![0u8; hdr_len];
    file.read_exact(&mut hdr).ok()?;
    Some(hdr)
}

/// Inspect the PE COFF header of an already-opened pinned executable handle, verifying it is a
/// structurally valid PE32/PE32+ image and returning `(pe_machine, pe_end_hint)`.
pub fn inspect_pe_header_handle(file: &mut File) -> Result<(u16, u64), UpdaterError> {
    let file_len = file
        .metadata()
        .map_err(|e| UpdaterError::Io(format!("fstat installer: {e}")))?
        .len();
    let hdr = read_pe_header_prefix(file, file_len).ok_or_else(|| {
        UpdaterError::Container(
            "installer is too small or unreadable to be a valid PE executable".into(),
        )
    })?;
    let machine = pe_machine_from_slice(&hdr).ok_or_else(|| {
        UpdaterError::Container(
            "installer is not a valid PE32/PE32+ executable (missing MZ/PE header)".into(),
        )
    })?;
    let hint = pe_end_hint_from_slice(&hdr, file_len).ok_or_else(|| {
        UpdaterError::Container("installer has an invalid or truncated PE section table".into())
    })?;
    Ok((machine, hint))
}

/// Read exactly `expected_len` bytes incrementally without upfront allocation of the full size.
fn read_exact_incremental<R: Read>(
    reader: &mut R,
    expected_len: usize,
    label: &str,
) -> Result<Vec<u8>, UpdaterError> {
    let mut out = Vec::with_capacity(expected_len.min(MAX_INITIAL_MANIFEST_CAP));
    let mut limited = reader.take(expected_len as u64);
    limited
        .read_to_end(&mut out)
        .map_err(|e| UpdaterError::Container(format!("{label}: {e}")))?;
    if out.len() != expected_len {
        return Err(UpdaterError::Container(format!(
            "{label}: expected {expected_len} bytes, got {}",
            out.len()
        )));
    }
    Ok(out)
}

/// Inspects an already-opened pinned RSIS installer or uninstaller executable handle:
/// 1. Locates its `RSISPAK` v1 overlay and verifies `header_sha256` unconditionally.
/// 2. Verifies `body_sha256` unconditionally.
/// 3. Reads its build-time signed [`RsisAppIdentity`] directly from the uncompressed pre-manifest
///    TLV metadata block (`FLAG_HAS_METADATA_TLV`) in O(1) without decompressing `RsisManifest`
///    or parsing `VmModule` (works across Zstd, LZMA, solid, non-solid, and future VM versions).
///    Falls back to decoding uncompressed non-solid legacy manifests if `FLAG_HAS_METADATA_TLV`
///    is unset.
pub fn inspect_installer_identity_handle(
    file: &mut File,
) -> Result<Option<RsisAppIdentity>, UpdaterError> {
    let file_len = file
        .metadata()
        .map_err(|e| UpdaterError::Io(format!("fstat installer: {e}")))?
        .len();
    let (_machine, hint) = inspect_pe_header_handle(file)?;

    let overlay = find_overlay(file, file_len, Some(hint), RustSha256::new)
        .map_err(|e| UpdaterError::Container(format!("RSISPAK header check failed: {e}")))?;

    verify_overlay_body(file, &overlay, RustSha256::new(), |_, _| {})
        .map_err(|e| UpdaterError::Container(format!("RSISPAK body SHA-256 check failed: {e}")))?;

    // Fast, codec-agnostic, VM-version-agnostic path: read uncompressed pre-manifest identity TLV.
    if overlay.header.has_metadata_tlv() {
        return read_overlay_identity(file, &overlay)
            .map_err(|e| UpdaterError::Container(format!("RSISPAK metadata TLV decode failed: {e}")));
    }

    // Legacy fallback for uncompressed non-solid containers without pre-manifest metadata TLV.
    if !overlay.header.is_solid() && !overlay.header.is_manifest_compressed() {
        let payload_offset = overlay.payload_offset();
        let asset_table_offset = overlay.asset_table_file_offset();
        let manifest_len_u64 = overlay.header.manifest_uncompressed_len as u64;
        if manifest_len_u64 > MAX_MANIFEST_LEN {
            return Err(UpdaterError::Container(format!(
                "manifest_uncompressed_len ({manifest_len_u64}) exceeds maximum ({MAX_MANIFEST_LEN})"
            )));
        }
        let stored_len = overlay.header.manifest_stored_len;
        let max_stored = asset_table_offset
            .checked_sub(payload_offset)
            .ok_or_else(|| UpdaterError::Container("invalid overlay body bounds".into()))?;
        if stored_len > max_stored || stored_len != manifest_len_u64 {
            return Err(UpdaterError::Container(
                "uncompressed manifest length mismatch".into(),
            ));
        }
        let manifest_len = usize::try_from(manifest_len_u64)
            .map_err(|_| UpdaterError::Container("manifest length exceeds platform usize".into()))?;
        file.seek(SeekFrom::Start(payload_offset))
            .map_err(|e| UpdaterError::Io(e.to_string()))?;
        let mut bounded = file.take(stored_len);
        let manifest_bytes = read_exact_incremental(
            &mut bounded,
            manifest_len,
            "uncompressed manifest read failed",
        )?;
        let manifest = RsisManifest::decode(&manifest_bytes)
            .map_err(|e| UpdaterError::Container(format!("RsisManifest decode failed: {e}")))?;
        return Ok(manifest.identity);
    }

    Ok(None)
}

/// Inspects an RSIS installer or uninstaller executable on disk using a single pinned handle.
pub fn inspect_installer_identity(path: &Path) -> Result<Option<RsisAppIdentity>, UpdaterError> {
    let (mut file, _canon) = open_pinned_read_file(path)?;
    inspect_installer_identity_handle(&mut file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pe_end_hint_handles_e_lfanew_overflow_without_panic() {
        let mut hdr = vec![0u8; 128];
        hdr[0..2].copy_from_slice(b"MZ");
        hdr[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(pe_end_hint_from_slice(&hdr, 128), None);

        hdr[60..64].copy_from_slice(&(u32::MAX - 8).to_le_bytes());
        assert_eq!(pe_end_hint_from_slice(&hdr, 128), None);
    }
}

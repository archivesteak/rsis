//! Cross-platform `RSISPAK` v1 container verifier and build-time [`RsisAppIdentity`] extractor.
//!
//! Unconditionally verifies both `header_sha256` and `body_sha256` before decoding `RsisManifest`,
//! streams compressed overlays directly from disk without buffering entire solid archives, and
//! caps decompressed manifest allocations strictly.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use rsis_core::compress::StreamDecoder;
use rsis_core::identity::RsisAppIdentity;
use rsis_core::pak::{find_overlay, verify_overlay_body, RustSha256};
use rsis_core::vm::RsisManifest;

use crate::fs_secure::open_pinned_read_file;
use crate::UpdaterError;

/// Maximum uncompressed `RsisManifest` size accepted (`64 MiB`).
const MAX_MANIFEST_LEN: u64 = 64 * 1024 * 1024;
/// Maximum initial preallocation for manifest decompression buffer (`64 KiB`).
const MAX_INITIAL_MANIFEST_CAP: usize = 64 * 1024;
/// Maximum PE header scan window for O(1) section-table end computation (`64 KiB`).
const MAX_PE_HDR_SCAN: u64 = 64 * 1024;

/// Compute the PE section-table end offset hint (if valid PE32/PE32+) to locate `RSISPAK` in O(1).
fn pe_end_hint_from_slice(hdr: &[u8], file_len: u64) -> Option<u64> {
    if hdr.len() < 64 || &hdr[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([hdr[60], hdr[61], hdr[62], hdr[63]]) as usize;
    if e_lfanew.checked_add(24).is_none_or(|end| end > hdr.len())
        || &hdr[e_lfanew..e_lfanew + 4] != b"PE\0\0"
    {
        return None;
    }
    let num_sec = u16::from_le_bytes([hdr[e_lfanew + 6], hdr[e_lfanew + 7]]) as usize;
    let size_opt = u16::from_le_bytes([hdr[e_lfanew + 20], hdr[e_lfanew + 21]]) as usize;
    let sec_start = e_lfanew.checked_add(24)?.checked_add(size_opt)?;
    let sec_end = sec_start.checked_add(num_sec.checked_mul(40)?)?;
    if sec_end > hdr.len() {
        return None;
    }
    let mut max_end: u64 = 0;
    for i in 0..num_sec {
        let off = sec_start + i * 40;
        let raw_size = u32::from_le_bytes([
            hdr[off + 16],
            hdr[off + 17],
            hdr[off + 18],
            hdr[off + 19],
        ]) as u64;
        let raw_ptr = u32::from_le_bytes([
            hdr[off + 20],
            hdr[off + 21],
            hdr[off + 22],
            hdr[off + 23],
        ]) as u64;
        if raw_size > 0 {
            if let Some(end) = raw_ptr.checked_add(raw_size) {
                max_end = max_end.max(end);
            }
        }
    }
    if max_end > 0 && max_end <= file_len {
        Some(max_end)
    } else {
        None
    }
}

fn pe_end_hint(file: &mut File, file_len: u64) -> Option<u64> {
    if file_len < 64 {
        return None;
    }
    file.seek(SeekFrom::Start(0)).ok()?;
    let hdr_len = usize::try_from(file_len.min(MAX_PE_HDR_SCAN)).ok()?;
    let mut hdr = vec![0u8; hdr_len];
    file.read_exact(&mut hdr).ok()?;
    pe_end_hint_from_slice(&hdr, file_len)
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
/// 3. Streams and decodes its `RsisManifest` (solid or non-solid) and extracts its build-time
///    [`RsisAppIdentity`].
pub fn inspect_installer_identity_handle(
    file: &mut File,
) -> Result<Option<RsisAppIdentity>, UpdaterError> {
    let file_len = file
        .metadata()
        .map_err(|e| UpdaterError::Io(format!("fstat installer: {e}")))?
        .len();
    let hint = pe_end_hint(file, file_len);

    let overlay = find_overlay(file, file_len, hint, RustSha256::new)
        .map_err(|e| UpdaterError::Container(format!("RSISPAK header check failed: {e}")))?;

    verify_overlay_body(file, &overlay, RustSha256::new(), |_, _| {})
        .map_err(|e| UpdaterError::Container(format!("RSISPAK body SHA-256 check failed: {e}")))?;

    let body_offset = overlay.body_offset();
    let asset_table_offset = overlay.asset_table_file_offset();
    let manifest_len_u64 = overlay.header.manifest_uncompressed_len as u64;
    if manifest_len_u64 > MAX_MANIFEST_LEN {
        return Err(UpdaterError::Container(format!(
            "manifest_uncompressed_len ({manifest_len_u64}) exceeds maximum ({MAX_MANIFEST_LEN})"
        )));
    }
    let manifest_len = usize::try_from(manifest_len_u64)
        .map_err(|_| UpdaterError::Container("manifest length exceeds platform usize".into()))?;

    let manifest_bytes = if overlay.header.is_solid() {
        let solid_len = asset_table_offset
            .checked_sub(body_offset)
            .ok_or_else(|| UpdaterError::Container("invalid solid overlay bounds".into()))?;
        file.seek(SeekFrom::Start(body_offset))
            .map_err(|e| UpdaterError::Io(e.to_string()))?;
        let bounded = BufReader::new(file.take(solid_len));
        let mut dec = StreamDecoder::new(bounded, overlay.header.codec)
            .map_err(|e| UpdaterError::Container(format!("solid stream init failed: {e}")))?;
        let mut len_buf = [0u8; 8];
        dec.read_exact(&mut len_buf).map_err(|e| {
            UpdaterError::Container(format!("solid manifest length read failed: {e}"))
        })?;
        let entry0_len = u64::from_le_bytes(len_buf);
        if entry0_len != manifest_len_u64 {
            return Err(UpdaterError::Container(
                "solid manifest entry length mismatch".into(),
            ));
        }
        read_exact_incremental(&mut dec, manifest_len, "solid manifest read failed")?
    } else {
        let stored_len = overlay.header.manifest_stored_len;
        let max_stored = asset_table_offset
            .checked_sub(body_offset)
            .ok_or_else(|| UpdaterError::Container("invalid overlay body bounds".into()))?;
        if stored_len > max_stored {
            return Err(UpdaterError::Container(
                "manifest_stored_len exceeds overlay bounds".into(),
            ));
        }
        file.seek(SeekFrom::Start(body_offset))
            .map_err(|e| UpdaterError::Io(e.to_string()))?;
        if overlay.header.is_manifest_compressed() {
            let bounded = BufReader::new(file.take(stored_len));
            let mut dec = StreamDecoder::new(bounded, overlay.header.codec)
                .map_err(|e| UpdaterError::Container(format!("manifest decoder init failed: {e}")))?;
            read_exact_incremental(&mut dec, manifest_len, "manifest decompress failed")?
        } else {
            if stored_len != manifest_len_u64 {
                return Err(UpdaterError::Container(
                    "uncompressed manifest length mismatch".into(),
                ));
            }
            let mut bounded = file.take(stored_len);
            read_exact_incremental(
                &mut bounded,
                manifest_len,
                "uncompressed manifest read failed",
            )?
        }
    };

    let manifest = RsisManifest::decode(&manifest_bytes)
        .map_err(|e| UpdaterError::Container(format!("RsisManifest decode failed: {e}")))?;
    Ok(manifest.identity)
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

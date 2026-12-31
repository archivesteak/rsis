//! Windows Authenticode verification & X.509 SPKI SHA-256 publisher fingerprint extraction
//! for [`crate::RsisUpdater`], backed by the unified [`rsis_win32_sec`] security crate.

use std::fs::File;
use std::path::Path;

use rsis_core::identity::{extract_spki_from_x509_der, hex_encode_32};
pub use rsis_win32_sec::{generate_random_seed, AuthenticodeOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Structured Authenticode signature report for an executable on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticodeReport {
    /// `true` iff `WinVerifyTrust` returned `ERROR_SUCCESS` and leaf SPKI was extracted.
    pub signed: bool,
    /// `true` iff the file had no signature (`TRUST_E_NOSIGNATURE`), distinguishing unsigned
    /// binaries from tampered/untrusted binaries.
    pub unsigned: bool,
    /// Lowercase 64-hex SHA-256 hash of the leaf certificate's DER `SubjectPublicKeyInfo`.
    pub spki_sha256: String,
    /// Lowercase 64-hex SHA-256 thumbprint of the leaf X.509 certificate DER bytes.
    pub cert_sha256: String,
    /// `true` iff a verified RFC 3161 / Authenticode countersignature timestamp was present
    /// (`SGNR_TYPE_TIMESTAMP` with `dwError == 0` on primary or nested dual-signature signer).
    pub has_timestamp: bool,
    /// Raw Win32 `WinVerifyTrust` status (`0` on success, `0x800B0100` on `TRUST_E_NOSIGNATURE`).
    pub win32_status: u32,
}

impl From<rsis_win32_sec::AuthenticodeVerifyResult> for AuthenticodeReport {
    fn from(r: rsis_win32_sec::AuthenticodeVerifyResult) -> Self {
        Self {
            signed: r.signed,
            unsigned: r.unsigned,
            spki_sha256: r.spki_sha256,
            cert_sha256: r.cert_sha256,
            has_timestamp: r.has_timestamp,
            win32_status: r.win32_status,
        }
    }
}

/// Extract the lowercase 64-hex SHA-256 SPKI fingerprint directly from a DER-encoded X.509
/// certificate (`.cer` / `.der`), usable cross-platform.
pub fn spki_sha256_from_x509_der(cert_der: &[u8]) -> Option<String> {
    let spki = extract_spki_from_x509_der(cert_der)?;
    let digest: [u8; 32] = Sha256::digest(spki).into();
    Some(hex_encode_32(&digest))
}

/// Verify the Authenticode signature of an already-opened pinned file handle via Windows
/// `WinVerifyTrust` (avoiding TOCTOU re-open) with explicit [`AuthenticodeOptions`].
pub fn verify_authenticode_handle_with_options(
    file: &mut File,
    display_path: &Path,
    options: &AuthenticodeOptions,
) -> AuthenticodeReport {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::io::{Seek, SeekFrom};
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::AsRawHandle;

        let _ = file.seek(SeekFrom::Start(0));
        let mut wide: Vec<u16> = display_path.as_os_str().encode_wide().collect();
        wide.push(0);
        let h_file = file.as_raw_handle() as *mut c_void;
        let res = rsis_win32_sec::verify_authenticode_handle_with_hasher(
            h_file,
            &wide,
            options,
            |data| Some(Sha256::digest(data).into()),
        );
        let _ = file.seek(SeekFrom::Start(0));
        res.into()
    }
    #[cfg(not(windows))]
    {
        let _ = (file, display_path, options);
        AuthenticodeReport {
            signed: false,
            unsigned: true,
            spki_sha256: String::new(),
            cert_sha256: String::new(),
            has_timestamp: false,
            win32_status: rsis_win32_sec::TRUST_E_NOSIGNATURE,
        }
    }
}

/// Verify the Authenticode signature of `path` via Windows `WinVerifyTrust` with explicit
/// [`AuthenticodeOptions`].
pub fn verify_authenticode_file_with_options(
    path: &Path,
    options: &AuthenticodeOptions,
) -> AuthenticodeReport {
    #[cfg(windows)]
    {
        let Ok((mut file, canon)) = crate::fs_secure::open_pinned_read_file(path) else {
            return AuthenticodeReport {
                win32_status: rsis_win32_sec::E_FAIL,
                ..Default::default()
            };
        };
        verify_authenticode_handle_with_options(&mut file, &canon, options)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, options);
        AuthenticodeReport {
            signed: false,
            unsigned: true,
            spki_sha256: String::new(),
            cert_sha256: String::new(),
            has_timestamp: false,
            win32_status: rsis_win32_sec::TRUST_E_NOSIGNATURE,
        }
    }
}

/// Verify the Authenticode signature of `path` via Windows `WinVerifyTrust` (with whole-chain
/// revocation checking enabled) and return its leaf SPKI SHA-256 fingerprint, certificate
/// thumbprint, and timestamp status.
pub fn verify_authenticode_file(path: &Path) -> AuthenticodeReport {
    verify_authenticode_file_with_options(path, &AuthenticodeOptions::default())
}

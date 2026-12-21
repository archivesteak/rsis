//! Windows Authenticode verification & X.509 SPKI SHA-256 publisher fingerprint extraction
//! for [`crate::RsisUpdater`].
//!
//! Loads `wintrust.dll` and `bcrypt.dll` strictly from `System32` (`LOAD_LIBRARY_SEARCH_SYSTEM32`),
//! caches resolved function tables in `OnceLock`, enables whole-chain revocation checking by
//! default, and accepts an already-opened pinned `File` handle via `WinTrustFileInfo.h_file`
//! for zero-TOCTOU verification.

use std::fs::File;
use std::path::Path;

use rsis_core::identity::{extract_spki_from_x509_der, hex_encode_32};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Options controlling Windows Authenticode verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthenticodeOptions {
    /// When `true`, passes `WTD_CACHE_ONLY_URL_RETRIEVAL` so CRL/OCSP checks only consult the
    /// local Windows cache (for offline/airgapped deployments). Defaults to `false` (online
    /// revocation checking enabled with `WTD_REVOKE_WHOLECHAIN`).
    pub offline_revocation_cache_only: bool,
}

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
    /// with `dwError == 0`.
    pub has_timestamp: bool,
    /// Raw Win32 `WinVerifyTrust` status (`0` on success, `0x800B0100` on `TRUST_E_NOSIGNATURE`).
    pub win32_status: u32,
}

/// Extract the lowercase 64-hex SHA-256 SPKI fingerprint directly from a DER-encoded X.509
/// certificate (`.cer` / `.der`), usable cross-platform.
pub fn spki_sha256_from_x509_der(cert_der: &[u8]) -> Option<String> {
    let spki = extract_spki_from_x509_der(cert_der)?;
    let digest: [u8; 32] = Sha256::digest(spki).into();
    Some(hex_encode_32(&digest))
}

#[cfg(windows)]
mod win_impl {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::{Seek, SeekFrom};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;

    use rsis_core::identity::{extract_spki_from_x509_der, hex_encode_32};
    use sha2::{Digest, Sha256};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    use super::{AuthenticodeOptions, AuthenticodeReport};

    const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_WHOLECHAIN: u32 = 1;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;
    const WTD_UICONTEXT_EXECUTE: u32 = 0;

    const X509_ASN_ENCODING: u32 = 0x0000_0001;
    const E_FAIL: u32 = 0x8000_4005;
    const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
    const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;
    const MAX_CERT_DER_LEN: usize = 1024 * 1024;

    #[repr(C)]
    struct WinTrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: HANDLE,
        pg_known_subject: *const GUID,
    }

    #[repr(C)]
    struct WinTrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut c_void,
        p_sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WinTrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: HANDLE,
        pwsz_url_reference: *mut u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
    }

    #[repr(C)]
    struct CertContext {
        dw_cert_encoding_type: u32,
        pb_cert_encoded: *const u8,
        cb_cert_encoded: u32,
        p_cert_info: *mut c_void,
        h_cert_store: *mut c_void,
    }

    #[repr(C)]
    struct CryptProviderCert {
        cb_struct: u32,
        p_cert: *const CertContext,
    }

    #[repr(C)]
    struct CryptProviderSgnr {
        cb_struct: u32,
        sft_verify_as_of: [u32; 2],
        cs_cert_chain: u32,
        pas_cert_chain: *const c_void,
        dw_signer_type: u32,
        ps_signer: *const c_void,
        dw_error: u32,
    }

    type FarProc = unsafe extern "system" fn() -> isize;
    type WinVerifyTrustFn = unsafe extern "system" fn(HWND, *const GUID, *mut WinTrustData) -> i32;
    type WtHelperProvDataFromStateDataFn = unsafe extern "system" fn(HANDLE) -> *mut c_void;
    type WtHelperGetProvSignerFromChainFn =
        unsafe extern "system" fn(*mut c_void, u32, i32, u32) -> *mut CryptProviderSgnr;
    type WtHelperGetProvCertFromChainFn =
        unsafe extern "system" fn(*mut CryptProviderSgnr, u32) -> *const CryptProviderCert;

    struct WintrustApi {
        verify_trust: WinVerifyTrustFn,
        prov_data: WtHelperProvDataFromStateDataFn,
        prov_signer: WtHelperGetProvSignerFromChainFn,
        prov_cert: WtHelperGetProvCertFromChainFn,
    }

    static WINTRUST_CACHE: OnceLock<Option<WintrustApi>> = OnceLock::new();

    fn load_wintrust() -> Option<&'static WintrustApi> {
        WINTRUST_CACHE
            .get_or_init(|| {
                let dll_w: Vec<u16> = "wintrust.dll\0".encode_utf16().collect();
                let hmod = unsafe {
                    LoadLibraryExW(dll_w.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
                };
                if hmod.is_null() {
                    return None;
                }
                let get = |name: &[u8]| unsafe { GetProcAddress(hmod, name.as_ptr()) };
                let f1 = get(b"WinVerifyTrust\0")?;
                let f2 = get(b"WTHelperProvDataFromStateData\0")?;
                let f3 = get(b"WTHelperGetProvSignerFromChain\0")?;
                let f4 = get(b"WTHelperGetProvCertFromChain\0")?;
                unsafe {
                    Some(WintrustApi {
                        verify_trust: std::mem::transmute::<FarProc, WinVerifyTrustFn>(f1),
                        prov_data: std::mem::transmute::<FarProc, WtHelperProvDataFromStateDataFn>(
                            f2,
                        ),
                        prov_signer: std::mem::transmute::<FarProc, WtHelperGetProvSignerFromChainFn>(
                            f3,
                        ),
                        prov_cert: std::mem::transmute::<FarProc, WtHelperGetProvCertFromChainFn>(
                            f4,
                        ),
                    })
                }
            })
            .as_ref()
    }

    pub fn verify_authenticode_handle_with_options(
        file: &mut File,
        display_path: &Path,
        options: &AuthenticodeOptions,
    ) -> AuthenticodeReport {
        let Some(api) = load_wintrust() else {
            return AuthenticodeReport {
                win32_status: E_FAIL,
                ..Default::default()
            };
        };

        let _ = file.seek(SeekFrom::Start(0));

        let mut wide: Vec<u16> = display_path.as_os_str().encode_wide().collect();
        wide.push(0);

        let prov_flags = if options.offline_revocation_cache_only {
            WTD_CACHE_ONLY_URL_RETRIEVAL
        } else {
            0
        };

        let mut file_info = WinTrustFileInfo {
            cb_struct: size_of::<WinTrustFileInfo>() as u32,
            pcwsz_file_path: wide.as_ptr(),
            h_file: file.as_raw_handle() as HANDLE,
            pg_known_subject: null(),
        };
        let mut wvt = WinTrustData {
            cb_struct: size_of::<WinTrustData>() as u32,
            p_policy_callback_data: null_mut(),
            p_sip_client_data: null_mut(),
            dw_ui_choice: WTD_UI_NONE,
            fdw_revocation_checks: WTD_REVOKE_WHOLECHAIN,
            dw_union_choice: WTD_CHOICE_FILE,
            p_file: &mut file_info,
            dw_state_action: WTD_STATEACTION_VERIFY,
            h_wvt_state_data: null_mut(),
            pwsz_url_reference: null_mut(),
            // Preserve standard timestamp lifetime semantics across certificate renewal/expiration
            // while enforcing whole-chain revocation checking.
            dw_prov_flags: prov_flags,
            dw_ui_context: WTD_UICONTEXT_EXECUTE,
        };

        let status = unsafe {
            (api.verify_trust)(
                INVALID_HANDLE_VALUE as HWND,
                &WINTRUST_ACTION_GENERIC_VERIFY_V2,
                &mut wvt,
            )
        };

        let mut report = AuthenticodeReport {
            win32_status: status as u32,
            unsigned: matches!(
                status as u32,
                TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN
            ),
            ..Default::default()
        };

        if status == 0 {
            if wvt.h_wvt_state_data.is_null() {
                report.win32_status = E_FAIL;
            } else {
                let prov_data = unsafe { (api.prov_data)(wvt.h_wvt_state_data) };
                let signer = if !prov_data.is_null() {
                    unsafe { (api.prov_signer)(prov_data, 0, 0, 0) }
                } else {
                    null_mut()
                };
                let cs_ptr = if !prov_data.is_null() {
                    unsafe { (api.prov_signer)(prov_data, 0, 1, 0) }
                } else {
                    null_mut()
                };
                let has_timestamp = !cs_ptr.is_null()
                    && unsafe {
                        (*cs_ptr).cb_struct as usize >= size_of::<CryptProviderSgnr>()
                            && (*cs_ptr).dw_error == 0
                    };
                let prov_cert = if !signer.is_null() {
                    unsafe { (api.prov_cert)(signer, 0) }
                } else {
                    null()
                };
                if prov_cert.is_null() {
                    report.win32_status = TRUST_E_EXPLICIT_DISTRUST;
                } else {
                    let cert_ok = unsafe {
                        (*prov_cert).cb_struct as usize >= size_of::<CryptProviderCert>()
                    };
                    let cert_ctx = if cert_ok {
                        unsafe { (*prov_cert).p_cert }
                    } else {
                        null()
                    };
                    if cert_ctx.is_null() {
                        report.win32_status = TRUST_E_EXPLICIT_DISTRUST;
                    } else {
                        let (enc_type, der_ptr, der_len) = unsafe {
                            (
                                (*cert_ctx).dw_cert_encoding_type,
                                (*cert_ctx).pb_cert_encoded,
                                (*cert_ctx).cb_cert_encoded as usize,
                            )
                        };
                        if (enc_type & X509_ASN_ENCODING) == 0
                            || der_ptr.is_null()
                            || der_len == 0
                            || der_len > MAX_CERT_DER_LEN
                        {
                            report.win32_status = TRUST_E_EXPLICIT_DISTRUST;
                        } else {
                            let der = unsafe { std::slice::from_raw_parts(der_ptr, der_len) };
                            if let Some(spki_der) = extract_spki_from_x509_der(der) {
                                let spki_digest: [u8; 32] = Sha256::digest(spki_der).into();
                                let cert_digest: [u8; 32] = Sha256::digest(der).into();
                                report.signed = true;
                                report.unsigned = false;
                                report.spki_sha256 = hex_encode_32(&spki_digest);
                                report.cert_sha256 = hex_encode_32(&cert_digest);
                                report.has_timestamp = has_timestamp;
                            } else {
                                report.win32_status = TRUST_E_EXPLICIT_DISTRUST;
                            }
                        }
                    }
                }
            }
        }

        if !wvt.h_wvt_state_data.is_null() {
            wvt.dw_state_action = WTD_STATEACTION_CLOSE;
            unsafe {
                let _ = (api.verify_trust)(
                    INVALID_HANDLE_VALUE as HWND,
                    &WINTRUST_ACTION_GENERIC_VERIFY_V2,
                    &mut wvt,
                );
            }
        }

        let _ = file.seek(SeekFrom::Start(0));
        report
    }

    pub fn verify_authenticode_file_with_options(
        path: &Path,
        options: &AuthenticodeOptions,
    ) -> AuthenticodeReport {
        let Ok((mut file, canon)) = crate::fs_secure::open_pinned_read_file(path) else {
            return AuthenticodeReport {
                win32_status: E_FAIL,
                ..Default::default()
            };
        };
        verify_authenticode_handle_with_options(&mut file, &canon, options)
    }

    type BCryptGenRandomFn = unsafe extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32;
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    static BCRYPT_GEN_RANDOM: OnceLock<Option<BCryptGenRandomFn>> = OnceLock::new();

    pub fn generate_random_seed_win() -> Result<[u8; 32], String> {
        let gen_fn = BCRYPT_GEN_RANDOM
            .get_or_init(|| {
                let dll_w: Vec<u16> = "bcrypt.dll\0".encode_utf16().collect();
                let hmod = unsafe {
                    LoadLibraryExW(dll_w.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
                };
                if hmod.is_null() {
                    return None;
                }
                let proc_addr =
                    unsafe { GetProcAddress(hmod, c"BCryptGenRandom".as_ptr().cast::<u8>()) }?;
                Some(unsafe { std::mem::transmute::<FarProc, BCryptGenRandomFn>(proc_addr) })
            })
            .ok_or_else(|| "failed to load BCryptGenRandom from bcrypt.dll".to_string())?;
        let mut seed = [0u8; 32];
        let st = unsafe {
            gen_fn(
                null_mut(),
                seed.as_mut_ptr(),
                seed.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if st != 0 {
            return Err(format!(
                "BCryptGenRandom failed with NTSTATUS 0x{:08X}",
                st as u32
            ));
        }
        Ok(seed)
    }
}

#[cfg(not(windows))]
mod win_impl {
    use std::fs::File;
    use std::path::Path;

    use super::{AuthenticodeOptions, AuthenticodeReport};

    pub fn verify_authenticode_handle_with_options(
        _file: &mut File,
        _display_path: &Path,
        _options: &AuthenticodeOptions,
    ) -> AuthenticodeReport {
        AuthenticodeReport {
            signed: false,
            unsigned: true,
            spki_sha256: String::new(),
            cert_sha256: String::new(),
            has_timestamp: false,
            win32_status: 0x800B_0100,
        }
    }

    pub fn verify_authenticode_file_with_options(
        _path: &Path,
        _options: &AuthenticodeOptions,
    ) -> AuthenticodeReport {
        AuthenticodeReport {
            signed: false,
            unsigned: true,
            spki_sha256: String::new(),
            cert_sha256: String::new(),
            has_timestamp: false,
            win32_status: 0x800B_0100,
        }
    }
}

/// Verify the Authenticode signature of an already-opened pinned file handle via Windows
/// `WinVerifyTrust` (avoiding TOCTOU re-open) with explicit [`AuthenticodeOptions`].
pub fn verify_authenticode_handle_with_options(
    file: &mut File,
    display_path: &Path,
    options: &AuthenticodeOptions,
) -> AuthenticodeReport {
    win_impl::verify_authenticode_handle_with_options(file, display_path, options)
}

/// Verify the Authenticode signature of `path` via Windows `WinVerifyTrust` with explicit
/// [`AuthenticodeOptions`].
pub fn verify_authenticode_file_with_options(
    path: &Path,
    options: &AuthenticodeOptions,
) -> AuthenticodeReport {
    win_impl::verify_authenticode_file_with_options(path, options)
}

/// Verify the Authenticode signature of `path` via Windows `WinVerifyTrust` (with whole-chain
/// revocation checking enabled) and return its leaf SPKI SHA-256 fingerprint, certificate
/// thumbprint, and timestamp status.
pub fn verify_authenticode_file(path: &Path) -> AuthenticodeReport {
    verify_authenticode_file_with_options(path, &AuthenticodeOptions::default())
}

/// Fill a 32-byte array from the operating system CSPRNG (`BCryptGenRandom` on Windows,
/// `/dev/urandom` on Unix).
pub fn generate_random_seed() -> Result<[u8; 32], String> {
    #[cfg(windows)]
    {
        win_impl::generate_random_seed_win()
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| format!("open /dev/urandom: {e}"))?;
        let mut seed = [0u8; 32];
        f.read_exact(&mut seed)
            .map_err(|e| format!("read /dev/urandom: {e}"))?;
        Ok(seed)
    }
}

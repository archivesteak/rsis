//! Unified Windows Authenticode (`WinVerifyTrust`) verification and leaf X.509 SPKI
//! extraction shared by `rsis-stub` and `rsis-updater`.
//!
//! Security invariants enforced uniformly for EVERY caller:
//! 1. Loads `wintrust.dll` strictly from `System32` (`LOAD_LIBRARY_SEARCH_SYSTEM32`).
//! 2. Enables `WTD_REVOKE_WHOLECHAIN` (with optional `WTD_CACHE_ONLY_URL_RETRIEVAL` for
//!    offline/stub checks) and omits `WTD_LIFETIME_SIGNING_FLAG` so valid RFC 3161 /
//!    Authenticode countersignature timestamps survive certificate renewal/expiration.
//! 3. Inspects `SGNR_TYPE_TIMESTAMP` (`0x10`) with `cb_struct` and `dw_error == 0` across BOTH
//!    the primary signer AND nested dual-signature signers (SHA-1 + SHA-256 Authenticode).
//! 4. Validates `(*prov_cert).cb_struct >= size_of::<CryptProviderCert>()`,
//!    `((*cert_ctx).dw_cert_encoding_type & X509_ASN_ENCODING) != 0`, and bounded DER length
//!    (`1..=1 MiB`) before extracting `SubjectPublicKeyInfo` DER and computing SHA-256 via the
//!    caller's hasher (`BcryptSha256` in `rsis-stub`, `sha2::Sha256` in `rsis-updater`).
//! 5. Always closes `h_wvt_state_data` (`WTD_STATEACTION_CLOSE`) on every code path.

use std::ffi::c_void;

/// Generic Win32 failure (`E_FAIL`).
pub const E_FAIL: u32 = 0x8000_4005;
/// Returned when a file carries no Authenticode signature.
pub const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
/// Returned when a file format has no Authenticode Subject Interface Package.
pub const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
/// Returned when a signature fails policy or certificate extraction validation.
pub const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;

/// Options controlling Windows Authenticode verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthenticodeOptions {
    /// When `true`, passes `WTD_CACHE_ONLY_URL_RETRIEVAL` so CRL/OCSP checks only consult the
    /// local Windows cache without blocking on network calls. Defaults to `false`.
    pub offline_revocation_cache_only: bool,
}

/// Result of a single `WinVerifyTrust` verification pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthenticodeVerifyResult {
    /// `true` iff `WinVerifyTrust` succeeded AND leaf X.509 SPKI + cert SHA-256 were extracted.
    pub signed: bool,
    /// `true` iff the file had no Authenticode signature (`TRUST_E_NOSIGNATURE` or
    /// `TRUST_E_SUBJECT_FORM_UNKNOWN`).
    pub unsigned: bool,
    /// Lowercase 64-hex SHA-256 of the leaf certificate's DER `SubjectPublicKeyInfo`.
    pub spki_sha256: String,
    /// Lowercase 64-hex SHA-256 thumbprint of the leaf certificate's full DER bytes.
    pub cert_sha256: String,
    /// `true` iff a verified timestamp countersigner (`SGNR_TYPE_TIMESTAMP`, `dw_error == 0`)
    /// was found on the primary or any nested dual-signature signer.
    pub has_timestamp: bool,
    /// Raw Win32 `WinVerifyTrust` status (`0` on verified success).
    pub win32_status: u32,
}

/// Verifies the Windows Authenticode signature of an executable using an optional caller-owned
/// file handle (`h_file`, or null to let `WinVerifyTrust` open `display_path_wide`) and a
/// NUL-terminated UTF-16 `display_path_wide`.
///
/// `sha256` computes the 32-byte SHA-256 digest of a byte slice (e.g. CNG `BCryptHashData` in
/// `rsis-stub`, or `sha2::Sha256` in `rsis-updater`), failing closed if it returns `None`.
#[cfg(windows)]
pub fn verify_authenticode_handle_with_hasher<F>(
    h_file: *mut c_void,
    display_path_wide: &[u16],
    options: &AuthenticodeOptions,
    mut sha256: F,
) -> AuthenticodeVerifyResult
where
    F: FnMut(&[u8]) -> Option<[u8; 32]>,
{
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicPtr, Ordering};

    use rsis_core::identity::{extract_spki_from_x509_der, hex_encode_32};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE};

    use crate::sys_dll::get_system_proc;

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
    const SGNR_TYPE_TIMESTAMP: u32 = 0x0000_0010;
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
        pas_cert_chain: *mut c_void,
        dw_signer_type: u32,
        ps_signer: *mut c_void,
        dw_error: u32,
        cs_counter_signers: u32,
        pas_counter_signers: *mut CryptProviderSgnr,
    }

    type WinVerifyTrustFn = unsafe extern "system" fn(HWND, *const GUID, *mut WinTrustData) -> i32;
    type WtHelperProvDataFromStateDataFn = unsafe extern "system" fn(HANDLE) -> *mut c_void;
    type WtHelperGetProvSignerFromChainFn =
        unsafe extern "system" fn(*mut c_void, u32, i32, u32) -> *mut CryptProviderSgnr;
    type WtHelperGetProvCertFromChainFn =
        unsafe extern "system" fn(*mut CryptProviderSgnr, u32) -> *const CryptProviderCert;

    static FN_VERIFY_TRUST: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static FN_PROV_DATA: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static FN_PROV_SIGNER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static FN_PROV_CERT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

    fn cached_proc(slot: &AtomicPtr<c_void>, name: &str) -> Option<*const c_void> {
        let p = slot.load(Ordering::Acquire);
        if !p.is_null() {
            return Some(p as *const c_void);
        }
        let resolved = get_system_proc("WINTRUST", name)?;
        slot.store(resolved as *mut c_void, Ordering::Release);
        Some(resolved)
    }

    if display_path_wide.is_empty() || *display_path_wide.last().unwrap_or(&1) != 0 {
        return AuthenticodeVerifyResult {
            win32_status: E_FAIL,
            ..Default::default()
        };
    }

    let (Some(p1), Some(p2), Some(p3), Some(p4)) = (
        cached_proc(&FN_VERIFY_TRUST, "WinVerifyTrust"),
        cached_proc(&FN_PROV_DATA, "WTHelperProvDataFromStateData"),
        cached_proc(&FN_PROV_SIGNER, "WTHelperGetProvSignerFromChain"),
        cached_proc(&FN_PROV_CERT, "WTHelperGetProvCertFromChain"),
    ) else {
        return AuthenticodeVerifyResult {
            win32_status: E_FAIL,
            ..Default::default()
        };
    };

    let verify_trust: WinVerifyTrustFn = unsafe { std::mem::transmute(p1) };
    let prov_data_fn: WtHelperProvDataFromStateDataFn = unsafe { std::mem::transmute(p2) };
    let prov_signer_fn: WtHelperGetProvSignerFromChainFn = unsafe { std::mem::transmute(p3) };
    let prov_cert_fn: WtHelperGetProvCertFromChainFn = unsafe { std::mem::transmute(p4) };

    let opt_handle = if !h_file.is_null() && (h_file as HANDLE) != INVALID_HANDLE_VALUE {
        h_file as HANDLE
    } else {
        null_mut()
    };

    let prov_flags = if options.offline_revocation_cache_only {
        WTD_CACHE_ONLY_URL_RETRIEVAL
    } else {
        0
    };

    let mut file_info = WinTrustFileInfo {
        cb_struct: size_of::<WinTrustFileInfo>() as u32,
        pcwsz_file_path: display_path_wide.as_ptr(),
        h_file: opt_handle,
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
        dw_prov_flags: prov_flags,
        dw_ui_context: WTD_UICONTEXT_EXECUTE,
    };

    let status = unsafe {
        verify_trust(
            INVALID_HANDLE_VALUE as HWND,
            &WINTRUST_ACTION_GENERIC_VERIFY_V2,
            &mut wvt,
        )
    };

    let signer_has_valid_timestamp = |prov_data: *mut c_void, signer_idx: u32| -> bool {
        let signer = unsafe { prov_signer_fn(prov_data, signer_idx, 0, 0) };
        if signer.is_null() {
            return false;
        }
        let cs_count = unsafe {
            if ((*signer).cb_struct as usize) < size_of::<CryptProviderSgnr>()
                || (*signer).dw_error != 0
            {
                return false;
            }
            (*signer).cs_counter_signers.min(16)
        };
        for cs_idx in 0..cs_count {
            let ts_signer = unsafe { prov_signer_fn(prov_data, signer_idx, 1, cs_idx) };
            if !ts_signer.is_null() {
                let valid = unsafe {
                    ((*ts_signer).cb_struct as usize) >= size_of::<CryptProviderSgnr>()
                        && (*ts_signer).dw_error == 0
                        && ((*ts_signer).dw_signer_type & SGNR_TYPE_TIMESTAMP) != 0
                };
                if valid {
                    return true;
                }
            }
        }
        false
    };

    let mut report = AuthenticodeVerifyResult {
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
            let prov_data = unsafe { prov_data_fn(wvt.h_wvt_state_data) };
            let signer = if !prov_data.is_null() {
                unsafe { prov_signer_fn(prov_data, 0, 0, 0) }
            } else {
                null_mut()
            };

            let mut has_timestamp = !prov_data.is_null() && signer_has_valid_timestamp(prov_data, 0);
            if !has_timestamp && !prov_data.is_null() {
                for idx in 1..8u32 {
                    let nested = unsafe { prov_signer_fn(prov_data, idx, 0, 0) };
                    if nested.is_null() {
                        break;
                    }
                    if signer_has_valid_timestamp(prov_data, idx) {
                        has_timestamp = true;
                        break;
                    }
                }
            }

            let prov_cert = if !signer.is_null() {
                unsafe { prov_cert_fn(signer, 0) }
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
                        let extracted = extract_spki_from_x509_der(der)
                            .and_then(|spki| Some((sha256(spki)?, sha256(der)?)));
                        if let Some((spki_digest, cert_digest)) = extracted {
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
            let _ = verify_trust(
                INVALID_HANDLE_VALUE as HWND,
                &WINTRUST_ACTION_GENERIC_VERIFY_V2,
                &mut wvt,
            );
        }
    }

    report
}

/// Non-Windows fallback returning an unsigned result (`TRUST_E_NOSIGNATURE`).
#[cfg(not(windows))]
pub fn verify_authenticode_handle_with_hasher<F>(
    _h_file: *mut c_void,
    _display_path_wide: &[u16],
    _options: &AuthenticodeOptions,
    _sha256: F,
) -> AuthenticodeVerifyResult
where
    F: FnMut(&[u8]) -> Option<[u8; 32]>,
{
    AuthenticodeVerifyResult {
        signed: false,
        unsigned: true,
        spki_sha256: String::new(),
        cert_sha256: String::new(),
        has_timestamp: false,
        win32_status: TRUST_E_NOSIGNATURE,
    }
}

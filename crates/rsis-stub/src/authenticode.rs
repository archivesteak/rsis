//! Native Win32 Authenticode verification, X.509 SPKI SHA-256 publisher key extraction,
//! and trusted timestamp inspection.
//!
//! Loads `wintrust.dll` strictly from `System32` via [`get_system_proc`] (zero static IAT
//! imports, zero `crypt32.dll`, zero external crates) and extracts the verified leaf signer
//! certificate directly from `WinVerifyTrust`'s `hWVTStateData` handle to eliminate any
//! file re-open TOCTOU race.
//!
//! # Certificate renewal & timestamps
//! - Omits `WTD_LIFETIME_SIGNING_FLAG` so Windows honors valid RFC 3161 / Authenticode
//!   countersignature timestamps even after the leaf signing certificate has expired.
//! - Extracts the leaf certificate's DER `SubjectPublicKeyInfo` (SPKI) via
//!   [`extract_spki_from_x509_der`] and hashes it with Win32 CNG SHA-256 (`spki_sha256`), so
//!   certificate renewals reusing the publisher key pair continue matching automatically.

use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::rc::Rc;

use rsis_core::identity::{
    constant_time_eq_ascii, extract_spki_from_x509_der, hex_encode_32, normalize_sha256_hex,
    BinarySignatureState, VERIFY_SIG_CERT_THUMBPRINTS, VERIFY_SIG_FLAG_REQUIRE_TIMESTAMP,
    VERIFY_SIG_GET_IDENTITY, VERIFY_SIG_GET_SPKI, VERIFY_SIG_GET_THUMBPRINT, VERIFY_SIG_MODE_MASK,
    VERIFY_SIG_SAME_PUBLISHER, VERIFY_SIG_SPKI_LIST, VERIFY_SIG_TRUSTED,
};
use rsis_core::pak::Sha256Sink;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE};

use crate::container::{probe_rsis_container_from_exe, BcryptSha256, RsisContainerProbe};
use crate::state::{SortedStrMap, StubState};
use crate::tchar::to_wide;
use crate::vm::Value;
use crate::win32_util::get_system_proc;

/// `WINTRUST_ACTION_GENERIC_VERIFY_V2` (`{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}`).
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

/// Win32 trust error returned when a binary has no Authenticode signature.
pub const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
/// Win32 trust error returned when a file has no Authenticode Subject Interface Package
/// (e.g. non-PE script/file with no embedded signature).
pub const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
/// Win32 trust error returned when a signature is valid but fails policy checks.
pub const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;

/// Maximum DER-encoded X.509 leaf certificate size accepted for hashing (1 MiB).
const MAX_CERT_DER_LEN: usize = 1024 * 1024;

#[repr(C)]
struct WinTrustFileInfo {
    cb_struct: u32,
    pcwsz_file_path: *const u16,
    h_file: HANDLE,
    pg_known_subject: *const GUID,
}

/// Standard 12-field `WINTRUST_DATA` layout supported across all Windows versions (x86 & x64).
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
}

type WinVerifyTrustFn = unsafe extern "system" fn(HWND, *const GUID, *mut WinTrustData) -> i32;
type WtHelperProvDataFromStateDataFn = unsafe extern "system" fn(HANDLE) -> *mut c_void;
type WtHelperGetProvSignerFromChainFn =
    unsafe extern "system" fn(*mut c_void, u32, i32, u32) -> *mut c_void;
type WtHelperGetProvCertFromChainFn =
    unsafe extern "system" fn(*mut c_void, u32) -> *const CryptProviderCert;

struct WintrustFns {
    verify_trust: WinVerifyTrustFn,
    prov_data: WtHelperProvDataFromStateDataFn,
    prov_signer: WtHelperGetProvSignerFromChainFn,
    prov_cert: WtHelperGetProvCertFromChainFn,
}

fn resolve_wintrust_fns() -> Option<WintrustFns> {
    let verify_trust = get_system_proc("WINTRUST", "WinVerifyTrust")?;
    let prov_data = get_system_proc("WINTRUST", "WTHelperProvDataFromStateData")?;
    let prov_signer = get_system_proc("WINTRUST", "WTHelperGetProvSignerFromChain")?;
    let prov_cert = get_system_proc("WINTRUST", "WTHelperGetProvCertFromChain")?;
    unsafe {
        Some(WintrustFns {
            verify_trust: std::mem::transmute::<*const c_void, WinVerifyTrustFn>(verify_trust),
            prov_data: std::mem::transmute::<*const c_void, WtHelperProvDataFromStateDataFn>(
                prov_data,
            ),
            prov_signer: std::mem::transmute::<*const c_void, WtHelperGetProvSignerFromChainFn>(
                prov_signer,
            ),
            prov_cert: std::mem::transmute::<*const c_void, WtHelperGetProvCertFromChainFn>(
                prov_cert,
            ),
        })
    }
}

fn sha256_hex_bcrypt(data: &[u8]) -> Option<String> {
    let mut hasher = BcryptSha256::try_new()?;
    hasher.update(data);
    let digest = hasher.finalize_checked().ok()?;
    Some(hex_encode_32(&digest))
}

struct ExtractedLeafCert {
    spki_sha256: String,
    cert_sha256: String,
    has_timestamp: bool,
}

fn extract_leaf_info_from_state(fns: &WintrustFns, state_data: HANDLE) -> Option<ExtractedLeafCert> {
    let prov_data = unsafe { (fns.prov_data)(state_data) };
    if prov_data.is_null() {
        return None;
    }
    let signer = unsafe { (fns.prov_signer)(prov_data, 0, 0, 0) };
    if signer.is_null() {
        return None;
    }
    let ts_signer = unsafe { (fns.prov_signer)(prov_data, 0, 1, 0) } as *const CryptProviderSgnr;
    let has_timestamp = !ts_signer.is_null()
        && unsafe {
            (*ts_signer).cb_struct as usize >= size_of::<CryptProviderSgnr>()
                && (*ts_signer).dw_error == 0
        };

    let prov_cert = unsafe { (fns.prov_cert)(signer, 0) };
    if prov_cert.is_null() {
        return None;
    }
    let cert_ctx = unsafe { (*prov_cert).p_cert };
    if cert_ctx.is_null() {
        return None;
    }
    let (der_ptr, der_len) =
        unsafe { ((*cert_ctx).pb_cert_encoded, (*cert_ctx).cb_cert_encoded as usize) };
    if der_ptr.is_null() || der_len == 0 || der_len > MAX_CERT_DER_LEN {
        return None;
    }
    let der_bytes = unsafe { std::slice::from_raw_parts(der_ptr, der_len) };
    let spki_der = extract_spki_from_x509_der(der_bytes)?;
    let spki_sha256 = sha256_hex_bcrypt(spki_der)?;
    let cert_sha256 = sha256_hex_bcrypt(der_bytes)?;

    Some(ExtractedLeafCert {
        spki_sha256,
        cert_sha256,
        has_timestamp,
    })
}

/// Verifies `file_path`'s Windows Authenticode signature via `WinVerifyTrust` and returns its
/// structured [`BinarySignatureState`] (`Unsigned`, `Valid { spki_sha256, cert_sha256, has_timestamp }`,
/// or `Invalid(hresult)`).
#[inline(never)]
pub(crate) fn verify_authenticode_state(file_path: &str) -> BinarySignatureState {
    verify_authenticode_state_with_handle(file_path, null_mut())
}

/// Verifies `file_path`'s Windows Authenticode signature using an already-open caller-owned
/// `FILE_SHARE_READ` handle when available (eliminating check-then-open TOCTOU races).
#[inline(never)]
pub(crate) fn verify_authenticode_state_with_handle(
    file_path: &str,
    h_file: HANDLE,
) -> BinarySignatureState {
    if file_path.trim().is_empty() {
        return BinarySignatureState::Unsigned;
    }
    let Some(fns) = resolve_wintrust_fns() else {
        return BinarySignatureState::Invalid(TRUST_E_NOSIGNATURE);
    };

    let opt_handle = if !h_file.is_null() && h_file != INVALID_HANDLE_VALUE {
        h_file
    } else {
        null_mut()
    };
    let path_w = to_wide(file_path);
    let mut file_info = WinTrustFileInfo {
        cb_struct: size_of::<WinTrustFileInfo>() as u32,
        pcwsz_file_path: path_w.as_ptr(),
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
        // Omit WTD_LIFETIME_SIGNING_FLAG so RFC 3161 / Authenticode timestamps remain valid
        // after leaf certificate expiration, while honoring cached CRL/OCSP revocations
        // without blocking on network calls.
        dw_prov_flags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dw_ui_context: WTD_UICONTEXT_EXECUTE,
    };

    let status = unsafe {
        (fns.verify_trust)(
            INVALID_HANDLE_VALUE as HWND,
            &WINTRUST_ACTION_GENERIC_VERIFY_V2,
            &mut wvt,
        )
    };

    let outcome = if status == 0 && !wvt.h_wvt_state_data.is_null() {
        match extract_leaf_info_from_state(&fns, wvt.h_wvt_state_data) {
            Some(info) => BinarySignatureState::Valid {
                spki_sha256: info.spki_sha256,
                cert_sha256: info.cert_sha256,
                has_timestamp: info.has_timestamp,
            },
            None => BinarySignatureState::Invalid(TRUST_E_EXPLICIT_DISTRUST),
        }
    } else {
        let code = status as u32;
        if code == TRUST_E_NOSIGNATURE || code == TRUST_E_SUBJECT_FORM_UNKNOWN {
            BinarySignatureState::Unsigned
        } else {
            BinarySignatureState::Invalid(if code != 0 {
                code
            } else {
                TRUST_E_EXPLICIT_DISTRUST
            })
        }
    };

    // Always close WinTrust state handle to release provider resources.
    if !wvt.h_wvt_state_data.is_null() {
        wvt.dw_state_action = WTD_STATEACTION_CLOSE;
        unsafe {
            let _ = (fns.verify_trust)(
                INVALID_HANDLE_VALUE as HWND,
                &WINTRUST_ACTION_GENERIC_VERIFY_V2,
                &mut wvt,
            );
        }
    }

    outcome
}

fn hash_list_matches(raw_list: &[String], actual_hex: &str) -> bool {
    for raw in raw_list {
        if let Some(norm) = normalize_sha256_hex(raw) {
            if constant_time_eq_ascii(&norm, actual_hex) {
                return true;
            }
        }
    }
    false
}

/// Implements `HostOp::VerifySignature` (`0x4B`).
///
/// Arguments: `(file_path, mode_with_flags, keys_list?)`
/// - `VERIFY_SIG_TRUSTED (1)` -> `Bool(valid)`
/// - `VERIFY_SIG_SAME_PUBLISHER (2)` -> `Bool(valid && SPKI matches running exe or authorized keys)`
/// - `VERIFY_SIG_SPKI_LIST (3)` -> `Bool(valid && SPKI in keys_list)`
/// - `VERIFY_SIG_CERT_THUMBPRINTS (4)` -> `Bool(valid && cert thumbprint in keys_list)`
/// - `VERIFY_SIG_GET_SPKI (5)` -> `Str(spki_sha256 or "")`
/// - `VERIFY_SIG_GET_THUMBPRINT (6)` -> `Str(cert_sha256 or "")`
/// - `VERIFY_SIG_GET_IDENTITY (7)` -> `Map { appId, version, spkiSha256, thumbprint, signed, timestamped }`
#[inline(never)]
pub(crate) fn host_verify_signature(
    state: &StubState,
    args: &[Value],
) -> Result<Value, &'static str> {
    let path = args.first().map(Value::to_string_val).unwrap_or_default();
    let raw_mode = args.get(1).map(Value::to_i64).unwrap_or(VERIFY_SIG_TRUSTED);
    let mode = raw_mode & VERIFY_SIG_MODE_MASK;
    let require_timestamp = (raw_mode & VERIFY_SIG_FLAG_REQUIRE_TIMESTAMP) != 0;

    let keys: Vec<String> = match args.get(2) {
        Some(Value::List(list)) => list.borrow().iter().map(Value::to_string_val).collect(),
        Some(Value::Str(s)) if !s.is_empty() => vec![s.clone()],
        _ => Vec::new(),
    };

    let sig_state = verify_authenticode_state(&path);

    match mode {
        VERIFY_SIG_GET_SPKI => {
            let s = match sig_state {
                BinarySignatureState::Valid {
                    spki_sha256,
                    has_timestamp,
                    ..
                } if !require_timestamp || has_timestamp => spki_sha256,
                _ => String::new(),
            };
            Ok(Value::Str(s))
        }
        VERIFY_SIG_GET_THUMBPRINT => {
            let s = match sig_state {
                BinarySignatureState::Valid {
                    cert_sha256,
                    has_timestamp,
                    ..
                } if !require_timestamp || has_timestamp => cert_sha256,
                _ => String::new(),
            };
            Ok(Value::Str(s))
        }
        VERIFY_SIG_GET_IDENTITY => {
            let mut map = SortedStrMap::new();
            let (signed, timestamped, spki, thumb) = match sig_state {
                BinarySignatureState::Valid {
                    spki_sha256,
                    cert_sha256,
                    has_timestamp,
                } => (true, has_timestamp, spki_sha256, cert_sha256),
                _ => (false, false, String::new(), String::new()),
            };
            let (app_id, version) = match probe_rsis_container_from_exe(&path) {
                RsisContainerProbe::Rsis(Some(id)) => (id.app_id, id.version),
                _ => (String::new(), String::new()),
            };
            map.insert(String::from("appId"), Value::Str(app_id));
            map.insert(String::from("version"), Value::Str(version));
            map.insert(String::from("spkiSha256"), Value::Str(spki));
            map.insert(String::from("thumbprint"), Value::Str(thumb));
            map.insert(String::from("signed"), Value::Bool(signed));
            map.insert(String::from("timestamped"), Value::Bool(timestamped));
            Ok(Value::Map(Rc::new(RefCell::new(map))))
        }
        VERIFY_SIG_TRUSTED => {
            let ok = matches!(
                sig_state,
                BinarySignatureState::Valid { has_timestamp, .. }
                    if !require_timestamp || has_timestamp
            );
            Ok(Value::Bool(ok))
        }
        VERIFY_SIG_SAME_PUBLISHER => {
            let BinarySignatureState::Valid {
                spki_sha256: target_spki,
                has_timestamp,
                ..
            } = sig_state
            else {
                return Ok(Value::Bool(false));
            };
            if require_timestamp && !has_timestamp {
                return Ok(Value::Bool(false));
            }
            // Match running installer's verified SPKI or any authorized rotation key.
            let self_ok = match verify_authenticode_state(&state.exe_path()) {
                BinarySignatureState::Valid {
                    spki_sha256: self_spki,
                    ..
                } => constant_time_eq_ascii(&self_spki, &target_spki),
                _ => false,
            };
            let manifest_ok = state
                .manifest
                .identity
                .as_ref()
                .is_some_and(|id| hash_list_matches(&id.authorized_spki_sha256, &target_spki));
            let arg_ok = hash_list_matches(&keys, &target_spki);
            Ok(Value::Bool(self_ok || manifest_ok || arg_ok))
        }
        VERIFY_SIG_SPKI_LIST => {
            let ok = match sig_state {
                BinarySignatureState::Valid {
                    spki_sha256,
                    has_timestamp,
                    ..
                } if !require_timestamp || has_timestamp => hash_list_matches(&keys, &spki_sha256),
                _ => false,
            };
            Ok(Value::Bool(ok))
        }
        VERIFY_SIG_CERT_THUMBPRINTS => {
            let ok = match sig_state {
                BinarySignatureState::Valid {
                    cert_sha256,
                    has_timestamp,
                    ..
                } if !require_timestamp || has_timestamp => hash_list_matches(&keys, &cert_sha256),
                _ => false,
            };
            Ok(Value::Bool(ok))
        }
        _ => Ok(Value::Bool(false)),
    }
}

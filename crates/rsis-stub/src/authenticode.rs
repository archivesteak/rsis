//! Native Win32 Authenticode verification, X.509 SPKI SHA-256 publisher key extraction,
//! and trusted timestamp inspection.
//!
//! Delegates all `WinVerifyTrust` / `WTHelper*` verification and leaf X.509 SPKI extraction to
//! the shared [`rsis_win32_sec`] crate (using Win32 CNG `BcryptSha256` as the zero-bloat hasher)
//! so `rsis-stub` and `rsis-updater` enforce identical cryptographic invariants.

use std::cell::RefCell;
use std::ptr::null_mut;
use std::rc::Rc;

use rsis_core::identity::{
    constant_time_eq_ascii, normalize_sha256_hex, BinarySignatureState,
    VERIFY_SIG_CERT_THUMBPRINTS, VERIFY_SIG_FLAG_REQUIRE_TIMESTAMP, VERIFY_SIG_GET_IDENTITY,
    VERIFY_SIG_GET_SPKI, VERIFY_SIG_GET_THUMBPRINT, VERIFY_SIG_MODE_MASK,
    VERIFY_SIG_SAME_PUBLISHER, VERIFY_SIG_SPKI_LIST, VERIFY_SIG_TRUSTED,
};
use rsis_core::pak::Sha256Sink;
use rsis_win32_sec::{
    verify_authenticode_handle_with_hasher, AuthenticodeOptions, TRUST_E_EXPLICIT_DISTRUST,
};
use windows_sys::Win32::Foundation::{GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING;

use crate::container::{
    probe_rsis_container_from_source, BcryptSha256, ImageSource, RsisContainerProbe,
};
use crate::state::{SortedStrMap, StubState};
use crate::tchar::to_wide;
use crate::vm::Value;
use crate::win32_util::my_open_file_no_reparse;

fn sha256_bytes_bcrypt(data: &[u8]) -> Option<[u8; 32]> {
    let mut hasher = BcryptSha256::try_new()?;
    hasher.update(data).ok()?;
    hasher.finalize().ok()
}

/// Verifies the currently executing installer/uninstaller's Authenticode signature using its
/// already-open pinned [`ImageSource`] handle when available (zero path-reopen TOCTOU), caching
/// the verified state on `StubState`.
#[inline(never)]
pub(crate) fn verify_self_authenticode_state(state: &StubState) -> BinarySignatureState {
    if let Some(cached) = state.cached_self_sig_state() {
        return cached;
    }
    let exe_path = state.exe_path();
    let self_source = state.container_image_source();
    let sig = match self_source {
        Some(src) => src
            .with_raw_handle(|h| verify_authenticode_state_with_handle(&exe_path, h))
            .unwrap_or_else(|| verify_authenticode_state(&exe_path)),
        None => verify_authenticode_state(&exe_path),
    };
    state.set_cached_self_sig_state(sig.clone());
    sig
}

/// Verifies `file_path`'s Windows Authenticode signature via `WinVerifyTrust` and returns its
/// structured [`BinarySignatureState`].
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
    let opt_handle = if !h_file.is_null() && h_file != INVALID_HANDLE_VALUE {
        h_file
    } else {
        null_mut()
    };
    let path_w = to_wide(file_path);
    let opts = AuthenticodeOptions {
        offline_revocation_cache_only: true,
    };
    let res =
        verify_authenticode_handle_with_hasher(opt_handle, &path_w, &opts, sha256_bytes_bcrypt);
    if res.signed {
        BinarySignatureState::Valid {
            spki_sha256: res.spki_sha256,
            cert_sha256: res.cert_sha256,
            has_timestamp: res.has_timestamp,
        }
    } else if res.unsigned {
        BinarySignatureState::Unsigned
    } else {
        BinarySignatureState::Invalid(if res.win32_status != 0 {
            res.win32_status
        } else {
            TRUST_E_EXPLICIT_DISTRUST
        })
    }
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
/// Arguments: `(file_path, mode_with_flags, keys_list)`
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

    // Pin the target file ONCE via `my_open_file_no_reparse` so Authenticode verification and
    // RSIS container identity inspection operate on the exact same open handle (zero TOCTOU).
    let target_source = if !path.trim().is_empty() {
        let h = my_open_file_no_reparse(&path, GENERIC_READ, OPEN_EXISTING);
        if h != INVALID_HANDLE_VALUE {
            Some(ImageSource::from_handle(h))
        } else {
            None
        }
    } else {
        None
    };

    let sig_state = match target_source.as_ref() {
        Some(src) => src
            .with_raw_handle(|h| verify_authenticode_state_with_handle(&path, h))
            .unwrap_or(BinarySignatureState::Unsigned),
        None => BinarySignatureState::Unsigned,
    };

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
            let (app_id, version) = match target_source
                .as_ref()
                .map(probe_rsis_container_from_source)
                .unwrap_or(RsisContainerProbe::NonRsis)
            {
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
            let self_ok = match verify_self_authenticode_state(state) {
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

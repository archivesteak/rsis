//! C99-compatible FFI exports (`extern "C"`) for embedding `rsis-updater` inside C, C++, Qt,
//! C#, Electron, or Python applications.
//!
//! See `crates/rsis-updater/include/rsis_updater.h` for the matching C header declarations.
//! Every `extern "C"` entrypoint wraps execution in `std::panic::catch_unwind` so Rust panics
//! never unwind across the C ABI boundary.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::ptr::null_mut;

use rsis_core::identity::constant_time_eq_ascii;
use rsis_core::update::{
    parse_signed_envelope, ReleaseMetadata, RootMetadata, SignedEnvelope, UpdateError,
};

use crate::fs_secure::{is_strict_sha256_hex, open_pinned_read_file, parse_strict_json};
use crate::{
    hash_file_sha256_handle, inspect_installer_file, RsisUpdater, UpdaterError, VerifiedInstaller,
    DEFAULT_RELEASE_CHANNEL,
};

/// Opaque C handle retaining a sealed [`VerifiedInstaller`] AND its `FILE_SHARE_READ`-locked
/// Windows `HANDLE` across verification and launch (zero TOCTOU between verify and spawn).
pub struct RsisVerifiedInstaller {
    updater: RsisUpdater,
    verified: VerifiedInstaller,
}

pub const RSIS_UPDATER_OK: i32 = 0;
pub const RSIS_UPDATER_ERR_INVALID_ARG: i32 = 1;
pub const RSIS_UPDATER_ERR_JSON: i32 = 2;
pub const RSIS_UPDATER_ERR_METADATA: i32 = 3;
pub const RSIS_UPDATER_ERR_HASH_MISMATCH: i32 = 4;
pub const RSIS_UPDATER_ERR_AUTHENTICODE: i32 = 5;
pub const RSIS_UPDATER_ERR_PUBLISHER: i32 = 6;
pub const RSIS_UPDATER_ERR_APP_ID: i32 = 7;
pub const RSIS_UPDATER_ERR_DOWNGRADE: i32 = 8;
pub const RSIS_UPDATER_ERR_CONTAINER: i32 = 9;
pub const RSIS_UPDATER_ERR_IO: i32 = 10;
pub const RSIS_UPDATER_ERR_LAUNCH: i32 = 11;
pub const RSIS_UPDATER_ERR_INTERNAL: i32 = 12;
pub const RSIS_UPDATER_ERR_CHANNEL: i32 = 13;

pub const RSIS_UPDATER_FLAG_REQUIRE_TIMESTAMP: u32 = 1 << 0;
pub const RSIS_UPDATER_FLAG_ALLOW_DOWNGRADE: u32 = 1 << 1;
pub const RSIS_UPDATER_FLAG_ALLOW_UNSIGNED: u32 = 1 << 2;
pub const RSIS_UPDATER_FLAG_OFFLINE_REVOCATION: u32 = 1 << 3;
pub const RSIS_UPDATER_FLAG_REQUIRE_PINNED_SPKI: u32 = 1 << 4;

const KNOWN_FLAGS_MASK: u32 = RSIS_UPDATER_FLAG_REQUIRE_TIMESTAMP
    | RSIS_UPDATER_FLAG_ALLOW_DOWNGRADE
    | RSIS_UPDATER_FLAG_ALLOW_UNSIGNED
    | RSIS_UPDATER_FLAG_OFFLINE_REVOCATION
    | RSIS_UPDATER_FLAG_REQUIRE_PINNED_SPKI;

fn error_code(err: &UpdaterError) -> i32 {
    match err {
        UpdaterError::InvalidConfig(_) => RSIS_UPDATER_ERR_INVALID_ARG,
        UpdaterError::Metadata(inner) => match inner {
            UpdateError::InvalidJson(_) => RSIS_UPDATER_ERR_JSON,
            UpdateError::AppIdMismatch { .. } => RSIS_UPDATER_ERR_APP_ID,
            UpdateError::VersionDowngrade { .. } => RSIS_UPDATER_ERR_DOWNGRADE,
            UpdateError::ChannelMismatch { .. } => RSIS_UPDATER_ERR_CHANNEL,
            _ => RSIS_UPDATER_ERR_METADATA,
        },
        UpdaterError::Download(_) | UpdaterError::Io(_) => RSIS_UPDATER_ERR_IO,
        UpdaterError::HashMismatch { .. } => RSIS_UPDATER_ERR_HASH_MISMATCH,
        UpdaterError::AuthenticodeFailed { .. } => RSIS_UPDATER_ERR_AUTHENTICODE,
        UpdaterError::PublisherUnauthorized { .. } => RSIS_UPDATER_ERR_PUBLISHER,
        UpdaterError::Container(_) => RSIS_UPDATER_ERR_CONTAINER,
        UpdaterError::AppIdMismatch { .. } => RSIS_UPDATER_ERR_APP_ID,
        UpdaterError::VersionMismatch { .. } | UpdaterError::DowngradeBlocked { .. } => {
            RSIS_UPDATER_ERR_DOWNGRADE
        }
        UpdaterError::LaunchFailed(_) => RSIS_UPDATER_ERR_LAUNCH,
    }
}

unsafe fn read_c_str<'a>(ptr: *const c_char) -> Result<&'a str, i32> {
    if ptr.is_null() {
        return Err(RSIS_UPDATER_ERR_INVALID_ARG);
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| RSIS_UPDATER_ERR_INVALID_ARG)
}

unsafe fn write_out_string(slot: *mut *mut c_char, value: &str) {
    if slot.is_null() {
        return;
    }
    let clean = value.replace('\0', " ");
    if let Ok(cs) = CString::new(clean) {
        unsafe {
            *slot = cs.into_raw();
        }
    } else {
        unsafe {
            *slot = null_mut();
        }
    }
}

unsafe fn init_out(slot: *mut *mut c_char) {
    if !slot.is_null() {
        unsafe {
            *slot = null_mut();
        }
    }
}

unsafe fn free_slot(slot: *mut *mut c_char) {
    if !slot.is_null() {
        unsafe {
            if !(*slot).is_null() {
                let _ = CString::from_raw(*slot);
                *slot = null_mut();
            }
        }
    }
}

fn guard_ffi<F: FnOnce() -> i32>(out_error: *mut *mut c_char, f: F) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(rc) => rc,
        Err(_) => {
            unsafe {
                write_out_string(out_error, "internal panic in rsis-updater");
            }
            RSIS_UPDATER_ERR_INTERNAL
        }
    }
}

fn validate_flags(flags: u32, allowed_mask: u32, out_error: *mut *mut c_char) -> Result<(), i32> {
    let unknown = flags & !allowed_mask;
    if unknown != 0 {
        unsafe {
            write_out_string(
                out_error,
                &format!("unsupported RSIS_UPDATER_FLAG bits: 0x{unknown:08X}"),
            );
        }
        return Err(RSIS_UPDATER_ERR_INVALID_ARG);
    }
    Ok(())
}

/// Free a UTF-8 string returned by any `rsis_updater_*` C ABI function.
///
/// # Safety
/// `ptr` must either be null or a pointer previously returned by a `rsis_updater_*` function
/// that has not yet been freed.
#[no_mangle]
pub unsafe extern "C" fn rsis_updater_free_string(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            unsafe {
                let _ = CString::from_raw(ptr);
            }
        }
    }));
}

#[allow(clippy::too_many_arguments)]
unsafe fn verify_release_json_inner(
    pinned_root_json: *const c_char,
    root_updates_json: *const c_char,
    signed_release_json: *const c_char,
    current_version: *const c_char,
    expected_channel_opt: Option<*const c_char>,
    min_metadata_version: u64,
    now_unix: i64,
    flags: u32,
    out_active_root_json: *mut *mut c_char,
    out_verified_release_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    unsafe {
        init_out(out_active_root_json);
        init_out(out_verified_release_json);
        init_out(out_error);
    }

    if let Err(code) = validate_flags(flags, KNOWN_FLAGS_MASK, out_error) {
        return code;
    }

    let (root_s, rel_s, cur_ver) = match unsafe {
        (
            read_c_str(pinned_root_json),
            read_c_str(signed_release_json),
            read_c_str(current_version),
        )
    } {
        (Ok(a), Ok(b), Ok(c)) => (a, b, c),
        _ => {
            unsafe {
                write_out_string(out_error, "null or invalid UTF-8 argument");
            }
            return RSIS_UPDATER_ERR_INVALID_ARG;
        }
    };

    let expected_channel = match expected_channel_opt {
        None => DEFAULT_RELEASE_CHANNEL,
        Some(ptr) => match unsafe { read_c_str(ptr) } {
            Ok(s) => s,
            Err(_) => {
                unsafe {
                    write_out_string(out_error, "null or invalid UTF-8 expected_channel");
                }
                return RSIS_UPDATER_ERR_INVALID_ARG;
            }
        },
    };

    let pinned_root: RootMetadata = match parse_strict_json(root_s) {
        Ok(r) => r,
        Err(e) => {
            unsafe {
                write_out_string(out_error, &format!("invalid pinned root JSON: {e}"));
            }
            return RSIS_UPDATER_ERR_JSON;
        }
    };

    let root_updates: Vec<SignedEnvelope<RootMetadata>> = if root_updates_json.is_null() {
        Vec::new()
    } else {
        match unsafe { read_c_str(root_updates_json) } {
            Ok(s) if !s.trim().is_empty() => match parse_strict_json(s) {
                Ok(v) => v,
                Err(e) => {
                    unsafe {
                        write_out_string(out_error, &format!("invalid root updates JSON: {e}"));
                    }
                    return RSIS_UPDATER_ERR_JSON;
                }
            },
            Ok(_) => Vec::new(),
            Err(code) => {
                unsafe {
                    write_out_string(out_error, "invalid UTF-8 in root_updates_json");
                }
                return code;
            }
        }
    };

    let signed_release: SignedEnvelope<ReleaseMetadata> = match parse_signed_envelope(rel_s) {
        Ok(r) => r,
        Err(e) => {
            unsafe {
                write_out_string(out_error, &e.to_string());
            }
            return RSIS_UPDATER_ERR_JSON;
        }
    };

    let mut updater = match RsisUpdater::new(pinned_root, cur_ver, "x64") {
        Ok(u) => u
            .with_min_metadata_version(min_metadata_version)
            .with_expected_channel(expected_channel)
            .with_allow_downgrade((flags & RSIS_UPDATER_FLAG_ALLOW_DOWNGRADE) != 0)
            .with_require_timestamp((flags & RSIS_UPDATER_FLAG_REQUIRE_TIMESTAMP) != 0)
            .with_require_authenticode((flags & RSIS_UPDATER_FLAG_ALLOW_UNSIGNED) == 0)
            .with_offline_revocation_cache_only((flags & RSIS_UPDATER_FLAG_OFFLINE_REVOCATION) != 0)
            .with_require_pinned_spki((flags & RSIS_UPDATER_FLAG_REQUIRE_PINNED_SPKI) != 0),
        Err(e) => {
            let c = error_code(&e);
            unsafe {
                write_out_string(out_error, &e.to_string());
            }
            return c;
        }
    };
    if now_unix > 0 {
        updater = updater.with_now_unix(now_unix);
    }

    if let Err(e) = updater.apply_root_updates(&root_updates) {
        let c = error_code(&e);
        unsafe {
            write_out_string(out_error, &e.to_string());
        }
        return c;
    }
    let verified_rel = match updater.verify_signed_release(&signed_release) {
        Ok(r) => r,
        Err(e) => {
            let c = error_code(&e);
            unsafe {
                write_out_string(out_error, &e.to_string());
            }
            return c;
        }
    };

    if !out_active_root_json.is_null() {
        match serde_json::to_string(updater.active_root()) {
            Ok(json) => unsafe {
                write_out_string(out_active_root_json, &json);
            },
            Err(e) => {
                unsafe {
                    write_out_string(out_error, &format!("failed to serialize active root: {e}"));
                }
                return RSIS_UPDATER_ERR_JSON;
            }
        }
    }

    if !out_verified_release_json.is_null() {
        match serde_json::to_string(verified_rel.release()) {
            Ok(json) => unsafe {
                write_out_string(out_verified_release_json, &json);
            },
            Err(e) => {
                unsafe {
                    free_slot(out_active_root_json);
                    write_out_string(
                        out_error,
                        &format!("failed to serialize verified release: {e}"),
                    );
                }
                return RSIS_UPDATER_ERR_JSON;
            }
        }
    }

    RSIS_UPDATER_OK
}

/// Verify a pinned [`RootMetadata`], optional JSON array of sequential signed root rotations,
/// and a signed [`ReleaseMetadata`] envelope using strict defaults (`expected_channel = "stable"`,
/// `flags = 0`).
///
/// # Safety
/// All non-null input pointers must point to valid NUL-terminated UTF-8 C strings; all non-null
/// output pointers must be valid, writable, properly aligned pointers.
#[no_mangle]
pub unsafe extern "C" fn rsis_updater_verify_release_json(
    pinned_root_json: *const c_char,
    root_updates_json: *const c_char,
    signed_release_json: *const c_char,
    current_version: *const c_char,
    min_metadata_version: u64,
    now_unix: i64,
    out_active_root_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    guard_ffi(out_error, || unsafe {
        verify_release_json_inner(
            pinned_root_json,
            root_updates_json,
            signed_release_json,
            current_version,
            None,
            min_metadata_version,
            now_unix,
            0,
            out_active_root_json,
            null_mut(),
            out_error,
        )
    })
}

/// Extended release verification accepting explicit `expected_channel`, `flags`, and returning
/// canonical re-serialized `out_active_root_json` and `out_verified_release_json`.
///
/// # Safety
/// All non-null input pointers must point to valid NUL-terminated UTF-8 C strings; all non-null
/// output pointers must be valid, writable, properly aligned pointers.
#[no_mangle]
pub unsafe extern "C" fn rsis_updater_verify_release_json_ex(
    pinned_root_json: *const c_char,
    root_updates_json: *const c_char,
    signed_release_json: *const c_char,
    current_version: *const c_char,
    expected_channel: *const c_char,
    min_metadata_version: u64,
    now_unix: i64,
    flags: u32,
    out_active_root_json: *mut *mut c_char,
    out_verified_release_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    guard_ffi(out_error, || unsafe {
        verify_release_json_inner(
            pinned_root_json,
            root_updates_json,
            signed_release_json,
            current_version,
            Some(expected_channel),
            min_metadata_version,
            now_unix,
            flags,
            out_active_root_json,
            out_verified_release_json,
            out_error,
        )
    })
}

#[allow(clippy::too_many_arguments)]
unsafe fn verify_installer_handle_inner(
    active_root_json: *const c_char,
    signed_release_json: *const c_char,
    installer_path: *const c_char,
    current_version: *const c_char,
    arch: *const c_char,
    expected_channel_opt: Option<*const c_char>,
    min_metadata_version: u64,
    now_unix: i64,
    flags: u32,
    out_handle: *mut *mut RsisVerifiedInstaller,
    out_verified_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    unsafe {
        if !out_handle.is_null() {
            *out_handle = null_mut();
        }
        init_out(out_verified_json);
        init_out(out_error);
    }

    if let Err(code) = validate_flags(flags, KNOWN_FLAGS_MASK, out_error) {
        return code;
    }

    let (root_s, rel_s, path_s, cur_ver, arch_s) = match unsafe {
        (
            read_c_str(active_root_json),
            read_c_str(signed_release_json),
            read_c_str(installer_path),
            read_c_str(current_version),
            read_c_str(arch),
        )
    } {
        (Ok(a), Ok(b), Ok(c), Ok(d), Ok(e)) => (a, b, c, d, e),
        _ => {
            unsafe {
                write_out_string(out_error, "null or invalid UTF-8 argument");
            }
            return RSIS_UPDATER_ERR_INVALID_ARG;
        }
    };

    let expected_channel = match expected_channel_opt {
        None => DEFAULT_RELEASE_CHANNEL,
        Some(ptr) => match unsafe { read_c_str(ptr) } {
            Ok(s) => s,
            Err(_) => {
                unsafe {
                    write_out_string(out_error, "null or invalid UTF-8 expected_channel");
                }
                return RSIS_UPDATER_ERR_INVALID_ARG;
            }
        },
    };

    let active_root: RootMetadata = match parse_strict_json(root_s) {
        Ok(r) => r,
        Err(e) => {
            unsafe {
                write_out_string(out_error, &format!("invalid active root JSON: {e}"));
            }
            return RSIS_UPDATER_ERR_JSON;
        }
    };
    let signed_release: SignedEnvelope<ReleaseMetadata> = match parse_signed_envelope(rel_s) {
        Ok(r) => r,
        Err(e) => {
            unsafe {
                write_out_string(out_error, &e.to_string());
            }
            return RSIS_UPDATER_ERR_JSON;
        }
    };

    let mut updater = match RsisUpdater::new(active_root, cur_ver, arch_s) {
        Ok(u) => u
            .with_min_metadata_version(min_metadata_version)
            .with_expected_channel(expected_channel)
            .with_require_timestamp((flags & RSIS_UPDATER_FLAG_REQUIRE_TIMESTAMP) != 0)
            .with_allow_downgrade((flags & RSIS_UPDATER_FLAG_ALLOW_DOWNGRADE) != 0)
            .with_require_authenticode((flags & RSIS_UPDATER_FLAG_ALLOW_UNSIGNED) == 0)
            .with_offline_revocation_cache_only((flags & RSIS_UPDATER_FLAG_OFFLINE_REVOCATION) != 0)
            .with_require_pinned_spki((flags & RSIS_UPDATER_FLAG_REQUIRE_PINNED_SPKI) != 0),
        Err(e) => {
            let c = error_code(&e);
            unsafe {
                write_out_string(out_error, &e.to_string());
            }
            return c;
        }
    };
    if now_unix > 0 {
        updater = updater.with_now_unix(now_unix);
    }

    let verified_release = match updater.verify_signed_release(&signed_release) {
        Ok(r) => r,
        Err(e) => {
            let c = error_code(&e);
            unsafe {
                write_out_string(out_error, &e.to_string());
            }
            return c;
        }
    };

    match updater.verify_installer_file(&verified_release, Path::new(path_s)) {
        Ok(verified) => {
            if !out_verified_json.is_null() {
                match serde_json::to_string(&verified) {
                    Ok(json) => unsafe {
                        write_out_string(out_verified_json, &json);
                    },
                    Err(e) => {
                        unsafe {
                            write_out_string(
                                out_error,
                                &format!("failed to serialize verified installer: {e}"),
                            );
                        }
                        return RSIS_UPDATER_ERR_JSON;
                    }
                }
            }
            if !out_handle.is_null() {
                let boxed = Box::new(RsisVerifiedInstaller { updater, verified });
                unsafe {
                    *out_handle = Box::into_raw(boxed);
                }
            }
            RSIS_UPDATER_OK
        }
        Err(e) => {
            let c = error_code(&e);
            unsafe {
                write_out_string(out_error, &e.to_string());
            }
            c
        }
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn verify_installer_file_inner(
    active_root_json: *const c_char,
    signed_release_json: *const c_char,
    installer_path: *const c_char,
    current_version: *const c_char,
    arch: *const c_char,
    expected_channel_opt: Option<*const c_char>,
    min_metadata_version: u64,
    now_unix: i64,
    flags: u32,
    out_verified_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    unsafe {
        verify_installer_handle_inner(
            active_root_json,
            signed_release_json,
            installer_path,
            current_version,
            arch,
            expected_channel_opt,
            min_metadata_version,
            now_unix,
            flags,
            null_mut(),
            out_verified_json,
            out_error,
        )
    }
}

/// Verify a downloaded installer executable and return an opaque [`RsisVerifiedInstaller`] handle
/// retaining the `FILE_SHARE_READ`-locked Windows handle through [`rsis_updater_launch_handle`].
///
/// The returned handle MUST be freed with [`rsis_updater_free_verified`].
///
/// # Safety
/// All non-null input pointers must point to valid NUL-terminated UTF-8 C strings; `out_handle`
/// and any non-null output pointers must be valid, writable, properly aligned pointers.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn rsis_updater_verify_installer_handle(
    active_root_json: *const c_char,
    signed_release_json: *const c_char,
    installer_path: *const c_char,
    current_version: *const c_char,
    arch: *const c_char,
    expected_channel: *const c_char,
    min_metadata_version: u64,
    now_unix: i64,
    flags: u32,
    out_handle: *mut *mut RsisVerifiedInstaller,
    out_verified_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    guard_ffi(out_error, || {
        if out_handle.is_null() {
            unsafe {
                init_out(out_verified_json);
                write_out_string(out_error, "out_handle must not be null");
            }
            return RSIS_UPDATER_ERR_INVALID_ARG;
        }
        unsafe {
            verify_installer_handle_inner(
                active_root_json,
                signed_release_json,
                installer_path,
                current_version,
                arch,
                Some(expected_channel),
                min_metadata_version,
                now_unix,
                flags,
                out_handle,
                out_verified_json,
                out_error,
            )
        }
    })
}

/// Launch a verified installer directly from an opaque [`RsisVerifiedInstaller`] handle while
/// keeping its `FILE_SHARE_READ`-locked handle alive across process spawn.
///
/// # Safety
/// `handle` must be a valid pointer returned by [`rsis_updater_verify_installer_handle`] that has
/// not been freed.
#[no_mangle]
pub unsafe extern "C" fn rsis_updater_launch_handle(
    handle: *const RsisVerifiedInstaller,
    silent: i32,
    wait: i32,
    out_exit_code: *mut u32,
    out_error: *mut *mut c_char,
) -> i32 {
    guard_ffi(out_error, || {
        unsafe {
            init_out(out_error);
        }
        if !out_exit_code.is_null() {
            unsafe {
                *out_exit_code = 0;
            }
        }
        if handle.is_null() {
            unsafe {
                write_out_string(out_error, "null RsisVerifiedInstaller handle");
            }
            return RSIS_UPDATER_ERR_INVALID_ARG;
        }
        let h = unsafe { &*handle };
        match h.updater.launch_verified(&h.verified, silent != 0, &[], wait != 0) {
            Ok(code) => {
                if wait != 0 && !out_exit_code.is_null() {
                    unsafe {
                        *out_exit_code = code;
                    }
                }
                RSIS_UPDATER_OK
            }
            Err(e) => {
                let c = error_code(&e);
                unsafe {
                    write_out_string(out_error, &e.to_string());
                }
                c
            }
        }
    })
}

/// Release an opaque [`RsisVerifiedInstaller`] handle and its pinned `FILE_SHARE_READ` lock.
///
/// # Safety
/// `handle` must either be null or a pointer returned by [`rsis_updater_verify_installer_handle`]
/// that has not yet been freed.
#[no_mangle]
pub unsafe extern "C" fn rsis_updater_free_verified(handle: *mut RsisVerifiedInstaller) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            unsafe {
                drop(Box::from_raw(handle));
            }
        }
    }));
}

/// Verify a downloaded installer executable against an active verified [`RootMetadata`] JSON
/// and a signed [`ReleaseMetadata`] envelope JSON using strict defaults.
///
/// # Safety
/// All non-null input pointers must point to valid NUL-terminated UTF-8 C strings; all non-null
/// output pointers must be valid, writable, properly aligned pointers.
#[no_mangle]
pub unsafe extern "C" fn rsis_updater_verify_installer_file(
    active_root_json: *const c_char,
    signed_release_json: *const c_char,
    installer_path: *const c_char,
    current_version: *const c_char,
    arch: *const c_char,
    now_unix: i64,
    out_verified_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    guard_ffi(out_error, || unsafe {
        verify_installer_file_inner(
            active_root_json,
            signed_release_json,
            installer_path,
            current_version,
            arch,
            None,
            1,
            now_unix,
            0,
            out_verified_json,
            out_error,
        )
    })
}

/// Extended verification pipeline on a downloaded installer executable accepting explicit
/// `expected_channel`, `min_metadata_version`, and `RSIS_UPDATER_FLAG_*` policy flags.
///
/// # Safety
/// All non-null input pointers must point to valid NUL-terminated UTF-8 C strings; all non-null
/// output pointers must be valid, writable, properly aligned pointers.
#[no_mangle]
pub unsafe extern "C" fn rsis_updater_verify_installer_file_ex(
    active_root_json: *const c_char,
    signed_release_json: *const c_char,
    installer_path: *const c_char,
    current_version: *const c_char,
    arch: *const c_char,
    expected_channel: *const c_char,
    min_metadata_version: u64,
    now_unix: i64,
    flags: u32,
    out_verified_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    guard_ffi(out_error, || unsafe {
        verify_installer_file_inner(
            active_root_json,
            signed_release_json,
            installer_path,
            current_version,
            arch,
            Some(expected_channel),
            min_metadata_version,
            now_unix,
            flags,
            out_verified_json,
            out_error,
        )
    })
}

/// Inspect an RSIS installer executable on disk using a single locked handle and return its JSON
/// report (SHA-256, Authenticode SPKI/thumbprint/timestamp, and build-time `RsisAppIdentity`).
///
/// # Safety
/// `installer_path` must point to a valid NUL-terminated UTF-8 C string; non-null output pointers
/// must be valid, writable, properly aligned pointers.
#[no_mangle]
pub unsafe extern "C" fn rsis_updater_inspect_installer(
    installer_path: *const c_char,
    out_report_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    guard_ffi(out_error, || {
        unsafe {
            init_out(out_report_json);
            init_out(out_error);
        }

        let Ok(path_s) = (unsafe { read_c_str(installer_path) }) else {
            unsafe {
                write_out_string(out_error, "null or invalid UTF-8 installer_path");
            }
            return RSIS_UPDATER_ERR_INVALID_ARG;
        };

        match inspect_installer_file(Path::new(path_s)) {
            Ok(report) => {
                if !out_report_json.is_null() {
                    match serde_json::to_string(&report) {
                        Ok(json) => unsafe {
                            write_out_string(out_report_json, &json);
                        },
                        Err(e) => {
                            unsafe {
                                write_out_string(
                                    out_error,
                                    &format!("failed to serialize inspection report: {e}"),
                                );
                            }
                            return RSIS_UPDATER_ERR_JSON;
                        }
                    }
                }
                RSIS_UPDATER_OK
            }
            Err(e) => {
                let c = error_code(&e);
                unsafe {
                    write_out_string(out_error, &e.to_string());
                }
                c
            }
        }
    })
}

/// Open `installer_path` (must be an absolute path to a regular non-symlink disk file) with
/// `FILE_SHARE_READ`, strictly verify its 64-char hex SHA-256 on that locked handle, and spawn
/// the canonical path while keeping the handle open across `CreateProcessW`.
///
/// Full Authenticode, SPKI pinning, and `RsisAppIdentity` verification must be performed via
/// `rsis_updater_verify_installer_file_ex` prior to launching.
///
/// # Safety
/// `installer_path` and `expected_sha256` must point to valid NUL-terminated UTF-8 C strings;
/// non-null output pointers must be valid, writable, properly aligned pointers.
#[no_mangle]
pub unsafe extern "C" fn rsis_updater_launch_verified(
    installer_path: *const c_char,
    expected_sha256: *const c_char,
    silent: i32,
    wait: i32,
    out_exit_code: *mut u32,
    out_error: *mut *mut c_char,
) -> i32 {
    guard_ffi(out_error, || {
        unsafe {
            init_out(out_error);
        }
        if !out_exit_code.is_null() {
            unsafe {
                *out_exit_code = 0;
            }
        }

        let (path_s, want_hex_raw) = match unsafe {
            (read_c_str(installer_path), read_c_str(expected_sha256))
        } {
            (Ok(a), Ok(b)) => (a, b),
            _ => {
                unsafe {
                    write_out_string(out_error, "null or invalid UTF-8 argument");
                }
                return RSIS_UPDATER_ERR_INVALID_ARG;
            }
        };

        let Some(want_hex) = is_strict_sha256_hex(want_hex_raw) else {
            unsafe {
                write_out_string(
                    out_error,
                    "invalid expected_sha256 (expected exactly 64 ASCII hex chars with no separators)",
                );
            }
            return RSIS_UPDATER_ERR_INVALID_ARG;
        };

        let req_path = Path::new(path_s);
        if !req_path.is_absolute() {
            unsafe {
                write_out_string(
                    out_error,
                    "installer_path must be an absolute path (refusing relative/bare filename)",
                );
            }
            return RSIS_UPDATER_ERR_INVALID_ARG;
        }

        // Hold locked FILE_SHARE_READ handle across hashing and process creation.
        let (mut locked_file, canon_path) = match open_pinned_read_file(req_path) {
            Ok(v) => v,
            Err(e) => {
                let c = error_code(&e);
                unsafe {
                    write_out_string(out_error, &e.to_string());
                }
                return c;
            }
        };

        if let Err(e) = crate::inspect_pe_header_handle(&mut locked_file) {
            let c = error_code(&e);
            unsafe {
                write_out_string(out_error, &e.to_string());
            }
            return c;
        }

        let (_, actual_hex) = match hash_file_sha256_handle(&mut locked_file) {
            Ok(v) => v,
            Err(e) => {
                let c = error_code(&e);
                unsafe {
                    write_out_string(out_error, &e.to_string());
                }
                return c;
            }
        };
        if !constant_time_eq_ascii(&want_hex, &actual_hex) {
            unsafe {
                write_out_string(
                    out_error,
                    &format!("pre-launch SHA-256 mismatch: expected {want_hex}, got {actual_hex}"),
                );
            }
            return RSIS_UPDATER_ERR_HASH_MISMATCH;
        }

        let args: &[&str] = if silent != 0 { &["/S"] } else { &[] };
        match crate::launch_verified_exe_path(&canon_path, args, wait != 0) {
            Ok(code) => {
                if wait != 0 && !out_exit_code.is_null() {
                    unsafe {
                        *out_exit_code = code;
                    }
                }
                RSIS_UPDATER_OK
            }
            Err(e) => {
                let c = error_code(&e);
                unsafe {
                    write_out_string(out_error, &e.to_string());
                }
                c
            }
        }
    })
}

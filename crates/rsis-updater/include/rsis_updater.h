/*
 * rsis_updater.h — C99 ABI for the RSIS Authenticated Updater library (`rsis-updater`).
 *
 * Verifies TUF-style signed RootMetadata & ReleaseMetadata (Ed25519 threshold signatures,
 * key rotation, channel binding, expiration, monotonic rollback protection, local downgrade
 * consent), installer SHA-256 digests, Windows Authenticode SPKI publisher pinning (with
 * whole-chain revocation checking enabled by default), and signed RSISPAK RsisAppIdentity.
 *
 * Every non-NULL `out_*` string returned by these functions MUST be released with
 * `rsis_updater_free_string()`.
 */

#ifndef RSIS_UPDATER_H
#define RSIS_UPDATER_H

#include <stdint.h>

#if defined(_WIN32) && defined(RSIS_UPDATER_DLL)
#  if defined(RSIS_UPDATER_EXPORTS)
#    define RSIS_UPDATER_API __declspec(dllexport)
#  else
#    define RSIS_UPDATER_API __declspec(dllimport)
#  endif
#else
#  define RSIS_UPDATER_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define RSIS_UPDATER_OK                  0
#define RSIS_UPDATER_ERR_INVALID_ARG     1
#define RSIS_UPDATER_ERR_JSON            2
#define RSIS_UPDATER_ERR_METADATA        3
#define RSIS_UPDATER_ERR_HASH_MISMATCH   4
#define RSIS_UPDATER_ERR_AUTHENTICODE    5
#define RSIS_UPDATER_ERR_PUBLISHER       6
#define RSIS_UPDATER_ERR_APP_ID          7
#define RSIS_UPDATER_ERR_DOWNGRADE       8
#define RSIS_UPDATER_ERR_CONTAINER       9
#define RSIS_UPDATER_ERR_IO             10
#define RSIS_UPDATER_ERR_LAUNCH         11
#define RSIS_UPDATER_ERR_INTERNAL       12
#define RSIS_UPDATER_ERR_CHANNEL        13

/* Policy bitflags for `rsis_updater_verify_*_ex()` */
#define RSIS_UPDATER_FLAG_REQUIRE_TIMESTAMP    (1u << 0)
#define RSIS_UPDATER_FLAG_ALLOW_DOWNGRADE      (1u << 1)
#define RSIS_UPDATER_FLAG_ALLOW_UNSIGNED       (1u << 2)
#define RSIS_UPDATER_FLAG_OFFLINE_REVOCATION   (1u << 3)
#define RSIS_UPDATER_FLAG_REQUIRE_PINNED_SPKI  (1u << 4)

/**
 * Opaque proof-carrying handle retaining a verified installer AND its `FILE_SHARE_READ`-locked
 * Windows handle from verification through launch. Free with `rsis_updater_free_verified()`.
 */
typedef struct RsisVerifiedInstaller RsisVerifiedInstaller;

/**
 * Free a heap-allocated UTF-8 string returned by any `rsis_updater_*` function.
 */
RSIS_UPDATER_API void rsis_updater_free_string(char *ptr);

/**
 * Free an opaque `RsisVerifiedInstaller` handle returned by `rsis_updater_verify_installer_handle()`,
 * releasing its pinned `FILE_SHARE_READ` handle lock.
 */
RSIS_UPDATER_API void rsis_updater_free_verified(RsisVerifiedInstaller *handle);

/**
 * Verify a pinned `RootMetadata` JSON, optional JSON array of sequential signed root rotations
 * (pass NULL or empty string if none), and a signed `ReleaseMetadata` envelope JSON using strict
 * defaults (`expected_channel = "stable"`, `flags = 0`).
 *
 * New hosts should prefer `rsis_updater_verify_release_json_ex()` to receive the canonical
 * re-serialized verified `ReleaseMetadata` JSON and pass explicit channel/policy flags.
 *
 * Pass `now_unix <= 0` to use the current system UTC clock.
 * On success, writes the active verified `RootMetadata` JSON to `*out_active_root_json` (if non-NULL).
 */
RSIS_UPDATER_API int32_t rsis_updater_verify_release_json(
    const char *pinned_root_json,
    const char *root_updates_json,
    const char *signed_release_json,
    const char *current_version,
    uint64_t min_metadata_version,
    int64_t now_unix,
    char **out_active_root_json,
    char **out_error
);

/**
 * Extended release verification accepting explicit `expected_channel`, `flags`, and returning
 * both the canonical active `RootMetadata` JSON and canonical verified `ReleaseMetadata` JSON
 * (eliminating raw-JSON duplicate-key/unknown-field parser differentials in host applications).
 *
 * Pass `now_unix <= 0` to use the current system UTC clock.
 */
RSIS_UPDATER_API int32_t rsis_updater_verify_release_json_ex(
    const char *pinned_root_json,
    const char *root_updates_json,
    const char *signed_release_json,
    const char *current_version,
    const char *expected_channel,
    uint64_t min_metadata_version,
    int64_t now_unix,
    uint32_t flags,
    char **out_active_root_json,
    char **out_verified_release_json,
    char **out_error
);

/**
 * Execute the full verification pipeline on a downloaded installer executable using strict
 * defaults (`expected_channel = "stable"`, `min_metadata_version = 1`, `flags = 0`).
 *
 * New hosts should prefer `rsis_updater_verify_installer_file_ex()` to pass explicit
 * `expected_channel`, `min_metadata_version`, and policy flags.
 *
 * On success, writes the `VerifiedInstaller` JSON report to `*out_verified_json` (if non-NULL).
 */
RSIS_UPDATER_API int32_t rsis_updater_verify_installer_file(
    const char *active_root_json,
    const char *signed_release_json,
    const char *installer_path,
    const char *current_version,
    const char *arch,
    int64_t now_unix,
    char **out_verified_json,
    char **out_error
);

/**
 * Extended full verification pipeline on a downloaded installer executable accepting explicit
 * `expected_channel`, `min_metadata_version`, and `RSIS_UPDATER_FLAG_*` policy flags.
 *
 * Note: `RSIS_UPDATER_FLAG_ALLOW_UNSIGNED` never bypasses Authenticode when `active_root_json`
 * specifies `authorizedAuthenticodeSpkiSha256` or when `RSIS_UPDATER_FLAG_REQUIRE_TIMESTAMP` is set.
 *
 * On success, writes the `VerifiedInstaller` JSON report to `*out_verified_json` (if non-NULL).
 */
RSIS_UPDATER_API int32_t rsis_updater_verify_installer_file_ex(
    const char *active_root_json,
    const char *signed_release_json,
    const char *installer_path,
    const char *current_version,
    const char *arch,
    const char *expected_channel,
    uint64_t min_metadata_version,
    int64_t now_unix,
    uint32_t flags,
    char **out_verified_json,
    char **out_error
);

/**
 * Preferred handle-retaining verification pipeline: verifies the downloaded installer executable
 * and returns an opaque `RsisVerifiedInstaller*` keeping its `FILE_SHARE_READ` lock alive until
 * `rsis_updater_free_verified()` is called. Pass the handle directly to `rsis_updater_launch_handle()`.
 */
RSIS_UPDATER_API int32_t rsis_updater_verify_installer_handle(
    const char *active_root_json,
    const char *signed_release_json,
    const char *installer_path,
    const char *current_version,
    const char *arch,
    const char *expected_channel,
    uint64_t min_metadata_version,
    int64_t now_unix,
    uint32_t flags,
    RsisVerifiedInstaller **out_handle,
    char **out_verified_json,
    char **out_error
);

/**
 * Launch a verified installer directly from an opaque `RsisVerifiedInstaller*` handle while
 * retaining the pinned `FILE_SHARE_READ` lock across `CreateProcessW`.
 */
RSIS_UPDATER_API int32_t rsis_updater_launch_handle(
    const RsisVerifiedInstaller *handle,
    int32_t silent,
    int32_t wait,
    uint32_t *out_exit_code,
    char **out_error
);

/**
 * Inspect an RSIS installer executable on disk using a single locked handle for its SHA-256
 * digest, Authenticode SPKI/thumbprint, and build-time `RsisAppIdentity`.
 * Writes JSON to `*out_report_json`.
 */
RSIS_UPDATER_API int32_t rsis_updater_inspect_installer(
    const char *installer_path,
    char **out_report_json,
    char **out_error
);

/**
 * Open `installer_path` (must be an absolute path to a regular non-symlink disk file) with
 * `FILE_SHARE_READ`, verify its SHA-256 digest strictly against the 64-char hex `expected_sha256`
 * on that exact locked handle, and spawn the canonical path while holding the handle.
 *
 * Callers requiring Authenticode, SPKI pinning, and `RsisAppIdentity` verification MUST call
 * `rsis_updater_verify_installer_file_ex()` first and pass the verified `path` and `sha256`.
 * Set `silent != 0` to pass `/S`, and `wait != 0` to wait for exit and populate `*out_exit_code`.
 */
RSIS_UPDATER_API int32_t rsis_updater_launch_verified(
    const char *installer_path,
    const char *expected_sha256,
    int32_t silent,
    int32_t wait,
    uint32_t *out_exit_code,
    char **out_error
);

#ifdef __cplusplus
}
#endif

#endif /* RSIS_UPDATER_H */

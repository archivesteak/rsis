//! Lightweight embeddable RSIS authenticated updater library (`rsis-updater`).
//!
//! Enforces the full cryptographic update verification pipeline driven strictly by the
//! **existing application's pinned trust root** (never trusting keys embedded in a downloaded
//! installer):
//! 1. Verify TUF-style signed [`RootMetadata`] rotation chain (threshold $m$-of-$n$, immutable `app_id`, expiration).
//! 2. Verify signed [`ReleaseMetadata`] (delegated release threshold, channel binding, expiration, monotonic `metadata_version`, local-policy-gated SemVer rollback).
//! 3. Open the installer once with `FILE_SHARE_READ` (no write/delete sharing, rejecting symlinks/devices) and verify exact byte length and SHA-256 digest from that handle.
//! 4. Verify Windows Authenticode signature via `WinVerifyTrust` using the exact open `HANDLE` (whole-chain revocation enabled by default; honoring trusted timestamps).
//! 5. Verify publisher SPKI SHA-256 against the active [`RootMetadata`]'s authorized Authenticode keys (delegated `ReleaseMetadata` can never disable root-pinned Authenticode).
//! 6. Verify `RSISPAK` SHA-256 integrity and non-empty build-time signed [`RsisAppIdentity`] (`app_id` & `version`) from the same open handle.
//! 7. Keep the locked file handle attached to [`VerifiedInstaller`] through launch.
//!
//! Also exposes a C99-compatible ABI (`ffi` + `include/rsis_updater.h`) for C, C++, C#, Qt,
//! Electron, and Python host applications.

pub mod authenticode;
pub mod container;
pub mod download;
#[cfg(feature = "ffi")]
pub mod ffi;
pub mod fs_secure;

use std::cmp::Ordering;
use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rsis_core::identity::{
    compare_versions, constant_time_eq_ascii, normalize_sha256_hex, RsisAppIdentity,
};
use rsis_core::update::{
    canonical_arch_name, verify_release_with_options, verify_root_chain, ReleaseArtifact,
    ReleaseMetadata, ReleaseVerifyOptions, RootMetadata, SignedEnvelope, UpdateError,
};
#[cfg(windows)]
use rsis_win32_sec::quote_win32_arg;
use serde::{Deserialize, Serialize};

pub use authenticode::{
    generate_random_seed, spki_sha256_from_x509_der, verify_authenticode_file,
    verify_authenticode_file_with_options, verify_authenticode_handle_with_options,
    AuthenticodeOptions, AuthenticodeReport,
};
pub use container::{
    inspect_installer_identity, inspect_installer_identity_handle, inspect_pe_header_handle,
    pe_machine_to_arch,
};
pub use download::{
    download_verified_file, download_verified_file_with_options, hash_file_sha256,
    hash_file_sha256_handle, validate_artifact_url, DownloadOptions,
};
pub use fs_secure::{
    create_private_new_file, create_private_temp_file, is_strict_sha256_hex,
    open_pinned_read_file, parse_strict_json, write_file_atomic, zeroize_bytes, zeroize_string,
};
pub use rsis_core::ed25519::{Ed25519PublicKey, Ed25519Signature, Ed25519SigningKey};
pub use rsis_core::update;

/// Default release channel bound by [`RsisUpdater`] unless overridden via
/// [`RsisUpdater::with_expected_channel`].
pub const DEFAULT_RELEASE_CHANNEL: &str = "stable";

/// Errors produced by [`RsisUpdater`] during metadata verification, download, installer
/// authentication, or launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdaterError {
    InvalidConfig(String),
    Metadata(UpdateError),
    Download(String),
    Io(String),
    HashMismatch { expected: String, actual: String },
    AuthenticodeFailed { status: u32, message: String },
    PublisherUnauthorized { actual_spki: String },
    Container(String),
    AppIdMismatch { expected: String, actual: String },
    VersionMismatch { expected: String, actual: String },
    DowngradeBlocked { current: String, candidate: String },
    LaunchFailed(String),
}

impl fmt::Display for UpdaterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(m) => write!(f, "invalid updater configuration: {m}"),
            Self::Metadata(e) => write!(f, "TUF metadata verification failed: {e}"),
            Self::Download(m) => write!(f, "update download failed: {m}"),
            Self::Io(m) => write!(f, "I/O error: {m}"),
            Self::HashMismatch { expected, actual } => {
                write!(
                    f,
                    "installer SHA-256 mismatch: expected {expected}, got {actual}"
                )
            }
            Self::AuthenticodeFailed { status, message } => {
                write!(
                    f,
                    "Authenticode verification failed (0x{status:08X}): {message}"
                )
            }
            Self::PublisherUnauthorized { actual_spki } => write!(
                f,
                "installer publisher SPKI '{actual_spki}' is not authorized by active trust root"
            ),
            Self::Container(m) => write!(f, "RSIS container verification failed: {m}"),
            Self::AppIdMismatch { expected, actual } => write!(
                f,
                "installer application identity mismatch: expected '{expected}', got '{actual}'"
            ),
            Self::VersionMismatch { expected, actual } => write!(
                f,
                "installer manifest version mismatch: release says '{expected}', installer says '{actual}'"
            ),
            Self::DowngradeBlocked { current, candidate } => write!(
                f,
                "downgrade blocked: installed '{current}' -> installer '{candidate}'"
            ),
            Self::LaunchFailed(m) => write!(f, "failed to launch verified installer: {m}"),
        }
    }
}

impl std::error::Error for UpdaterError {}

impl From<UpdateError> for UpdaterError {
    fn from(value: UpdateError) -> Self {
        Self::Metadata(value)
    }
}

/// Complete inspection report of an RSIS installer executable (PE machine/arch, Authenticode,
/// and build-time `RsisAppIdentity`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallerInspection {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default)]
    pub pe_machine: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_arch: Option<String>,
    pub authenticode: AuthenticodeReport,
    pub identity: Option<RsisAppIdentity>,
}

/// Proof-carrying verified release metadata returned only by [`RsisUpdater::verify_signed_release`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRelease(ReleaseMetadata);

impl VerifiedRelease {
    /// Borrow the verified [`ReleaseMetadata`].
    pub fn release(&self) -> &ReleaseMetadata {
        &self.0
    }

    /// Consume and extract the inner [`ReleaseMetadata`].
    pub fn into_inner(self) -> ReleaseMetadata {
        self.0
    }
}

impl std::ops::Deref for VerifiedRelease {
    type Target = ReleaseMetadata;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Serializable, non-launchable summary DTO produced from a [`VerifiedInstaller`] for logging,
/// telemetry, or JSON display. Cannot be converted back into a launchable [`VerifiedInstaller`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedInstallerSummary {
    pub path: PathBuf,
    pub app_id: String,
    pub version: String,
    pub metadata_version: u64,
    pub arch: String,
    pub sha256: String,
    pub size: u64,
    pub authenticode: AuthenticodeReport,
    pub manifest_identity: Option<RsisAppIdentity>,
}

/// Sealed proof-carrying descriptor returned ONLY after an installer has passed every
/// cryptographic verification step (TUF root/release, SHA-256, Windows Authenticode SPKI,
/// and `RSISPAK` signed `RsisAppIdentity`).
///
/// All fields are private and `Deserialize` is intentionally NOT implemented, preventing callers
/// from forging or mutating a `VerifiedInstaller` before [`RsisUpdater::launch_verified`].
/// On Windows, retains the `FILE_SHARE_READ`-locked `File` handle across launch and resolves the
/// executable path directly from the locked handle via `GetFinalPathNameByHandleW`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedInstaller {
    path: PathBuf,
    app_id: String,
    version: String,
    metadata_version: u64,
    arch: String,
    sha256: String,
    size: u64,
    authenticode: AuthenticodeReport,
    manifest_identity: Option<RsisAppIdentity>,
    #[serde(skip)]
    pinned_file: Arc<Mutex<File>>,
}

impl VerifiedInstaller {
    /// Canonical absolute path of the verified installer executable.
    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Verified reverse-DNS application identifier (`app_id`).
    #[inline]
    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    /// Verified release version string.
    #[inline]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Verified TUF release `metadata_version`.
    #[inline]
    pub fn metadata_version(&self) -> u64 {
        self.metadata_version
    }

    /// Verified canonical architecture (`"x64"`, `"x86"`, or `"arm64"`).
    #[inline]
    pub fn arch(&self) -> &str {
        &self.arch
    }

    /// Verified lowercase 64-hex SHA-256 digest of the installer file.
    #[inline]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Verified exact byte length of the installer file.
    #[inline]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Verified Windows Authenticode report.
    #[inline]
    pub fn authenticode(&self) -> &AuthenticodeReport {
        &self.authenticode
    }

    /// Verified build-time signed `RsisAppIdentity` extracted from the container.
    #[inline]
    pub fn manifest_identity(&self) -> Option<&RsisAppIdentity> {
        self.manifest_identity.as_ref()
    }

    /// Produce a serializable, non-launchable [`VerifiedInstallerSummary`] snapshot.
    pub fn summary(&self) -> VerifiedInstallerSummary {
        VerifiedInstallerSummary {
            path: self.path.clone(),
            app_id: self.app_id.clone(),
            version: self.version.clone(),
            metadata_version: self.metadata_version,
            arch: self.arch.clone(),
            sha256: self.sha256.clone(),
            size: self.size,
            authenticode: self.authenticode.clone(),
            manifest_identity: self.manifest_identity.clone(),
        }
    }
}

impl PartialEq for VerifiedInstaller {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
            && self.app_id == other.app_id
            && self.version == other.version
            && self.metadata_version == other.metadata_version
            && self.arch == other.arch
            && self.sha256 == other.sha256
            && self.size == other.size
            && self.authenticode == other.authenticode
            && self.manifest_identity == other.manifest_identity
    }
}

impl Eq for VerifiedInstaller {}

/// Inspect any installer `.exe` on disk using a single pinned handle (zero TOCTOU between SHA-256,
/// Authenticode SPKI/thumbprint, and build-time `RsisAppIdentity`).
pub fn inspect_installer_file(path: &Path) -> Result<InstallerInspection, UpdaterError> {
    inspect_installer_file_with_options(path, &AuthenticodeOptions::default())
}

/// Inspect any installer `.exe` on disk using a single pinned handle and explicit
/// [`AuthenticodeOptions`].
pub fn inspect_installer_file_with_options(
    path: &Path,
    auth_options: &AuthenticodeOptions,
) -> Result<InstallerInspection, UpdaterError> {
    let (mut file, canon) = open_pinned_read_file(path)?;
    let (pe_machine, _) = inspect_pe_header_handle(&mut file)?;
    let (size, sha256) = hash_file_sha256_handle(&mut file)?;
    let authenticode = verify_authenticode_handle_with_options(&mut file, &canon, auth_options);
    let identity = inspect_installer_identity_handle(&mut file)?;
    Ok(InstallerInspection {
        path: canon.display().to_string(),
        size,
        sha256,
        pe_machine,
        pe_arch: pe_machine_to_arch(pe_machine).map(ToString::to_string),
        authenticode,
        identity,
    })
}

/// Native RSIS authenticated updater driven by the installed application's pinned [`RootMetadata`].
#[derive(Debug, Clone)]
pub struct RsisUpdater {
    active_root: RootMetadata,
    current_version: String,
    arch: String,
    expected_channel: String,
    min_metadata_version: u64,
    now_unix_override: Option<i64>,
    require_timestamp: bool,
    require_authenticode: bool,
    require_pinned_spki: bool,
    allow_downgrade: bool,
    allow_local_urls: bool,
    offline_revocation_cache_only: bool,
}

impl RsisUpdater {
    /// Construct an updater anchored to the application's pinned trust [`RootMetadata`].
    ///
    /// Security defaults:
    /// - `expected_channel = "stable"`
    /// - `require_authenticode = true`
    /// - `allow_downgrade = false`
    /// - `allow_local_urls = false`
    /// - online whole-chain Authenticode revocation checking enabled
    pub fn new(
        pinned_root: RootMetadata,
        current_version: impl Into<String>,
        arch: impl Into<String>,
    ) -> Result<Self, UpdaterError> {
        pinned_root.validate()?;
        let arch_raw = arch.into();
        let canon_arch = canonical_arch_name(&arch_raw).ok_or_else(|| {
            UpdaterError::InvalidConfig(format!(
                "unsupported target architecture '{arch_raw}' (expected x64, x86, or arm64)"
            ))
        })?;
        Ok(Self {
            active_root: pinned_root,
            current_version: current_version.into(),
            arch: canon_arch.to_string(),
            expected_channel: DEFAULT_RELEASE_CHANNEL.to_string(),
            min_metadata_version: 1,
            now_unix_override: None,
            require_timestamp: false,
            require_authenticode: true,
            require_pinned_spki: false,
            allow_downgrade: false,
            allow_local_urls: false,
            offline_revocation_cache_only: false,
        })
    }

    /// Set the expected release channel (default `"stable"`). Empty/whitespace channels are
    /// rejected during verification.
    pub fn with_expected_channel(mut self, channel: impl Into<String>) -> Self {
        self.expected_channel = channel.into();
        self
    }

    /// Set the last-seen release `metadata_version` floor (rollback protection across runs).
    pub fn with_min_metadata_version(mut self, min_ver: u64) -> Self {
        self.min_metadata_version = min_ver.max(1);
        self
    }

    /// Override the wall-clock UNIX timestamp (primarily for deterministic testing).
    pub fn with_now_unix(mut self, now_unix: i64) -> Self {
        self.now_unix_override = Some(now_unix);
        self
    }

    /// Require Authenticode signatures to carry a trusted RFC 3161 / countersignature timestamp.
    pub fn with_require_timestamp(mut self, require: bool) -> Self {
        self.require_timestamp = require;
        self
    }

    /// Configure whether Authenticode verification is required even when the active root leaves
    /// `authorized_authenticode_spki_sha256` empty. Note: setting `false` NEVER disables
    /// Authenticode when `!active_root.authorized_authenticode_spki_sha256.is_empty()` or when
    /// `require_timestamp == true`.
    pub fn with_require_authenticode(mut self, require: bool) -> Self {
        self.require_authenticode = require;
        self
    }

    /// Reject verification if the active root has an empty `authorized_authenticode_spki_sha256`.
    pub fn with_require_pinned_spki(mut self, require: bool) -> Self {
        self.require_pinned_spki = require;
        self
    }

    /// Local client opt-in allowing downgrades ONLY when the signed `ReleaseMetadata` also sets
    /// `allow_downgrade: true`. Defaults to `false`.
    pub fn with_allow_downgrade(mut self, allow: bool) -> Self {
        self.allow_downgrade = allow;
        self
    }

    /// Explicitly permit `file:///` and schemeless local regular-file URLs in
    /// [`Self::download_and_verify`] (default `false`; UNC and device paths remain rejected).
    pub fn with_allow_local_urls(mut self, allow: bool) -> Self {
        self.allow_local_urls = allow;
        self
    }

    /// Restrict Authenticode revocation checks to the local Windows cache only
    /// (`WTD_CACHE_ONLY_URL_RETRIEVAL`) for offline/airgapped deployments. Defaults to `false`.
    pub fn with_offline_revocation_cache_only(mut self, offline: bool) -> Self {
        self.offline_revocation_cache_only = offline;
        self
    }

    /// Currently active verified [`RootMetadata`].
    pub fn active_root(&self) -> &RootMetadata {
        &self.active_root
    }

    fn effective_now_unix(&self) -> Result<i64, UpdaterError> {
        if let Some(ts) = self.now_unix_override {
            return Ok(ts);
        }
        let dur = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| {
            UpdaterError::InvalidConfig(
                "system clock precedes UNIX epoch (refusing to bypass expiration checks)".into(),
            )
        })?;
        i64::try_from(dur.as_secs()).map_err(|_| {
            UpdaterError::InvalidConfig("system clock overflowed i64 UNIX timestamp".into())
        })
    }

    fn validate_expected_channel(&self) -> Result<&str, UpdaterError> {
        if self.expected_channel.trim().is_empty() {
            return Err(UpdaterError::InvalidConfig(
                "expected release channel must not be empty".into(),
            ));
        }
        Ok(self.expected_channel.as_str())
    }

    fn ensure_not_expired(&self, release: &VerifiedRelease) -> Result<(), UpdaterError> {
        let now = self.effective_now_unix()?;
        if now >= self.active_root.expires_unix {
            return Err(UpdateError::MetadataExpired {
                role: "root",
                expires_unix: self.active_root.expires_unix,
                now_unix: now,
            }
            .into());
        }
        if now >= release.expires_unix {
            return Err(UpdateError::MetadataExpired {
                role: "release",
                expires_unix: release.expires_unix,
                now_unix: now,
            }
            .into());
        }
        if release.app_id != self.active_root.app_id {
            return Err(UpdaterError::AppIdMismatch {
                expected: self.active_root.app_id.clone(),
                actual: release.app_id.clone(),
            });
        }
        Ok(())
    }

    /// Apply and verify sequential signed TUF root rotations (`v+1`, `v+2`, ...), updating
    /// `self.active_root` only if the entire chain succeeds.
    pub fn apply_root_updates(
        &mut self,
        root_updates: &[SignedEnvelope<RootMetadata>],
    ) -> Result<&RootMetadata, UpdaterError> {
        let now = self.effective_now_unix()?;
        let next = verify_root_chain(&self.active_root, root_updates, now)?;
        self.active_root = next;
        Ok(&self.active_root)
    }

    /// Step 1 (proof-carrying): Verify signed [`ReleaseMetadata`] against `self.active_root`
    /// and return a [`VerifiedRelease`].
    pub fn verify_signed_release(
        &self,
        signed_release: &SignedEnvelope<ReleaseMetadata>,
    ) -> Result<VerifiedRelease, UpdaterError> {
        if self.require_pinned_spki
            && self
                .active_root
                .authorized_authenticode_spki_sha256
                .is_empty()
        {
            return Err(UpdaterError::InvalidConfig(
                "active root has empty authorizedAuthenticodeSpkiSha256 while pinned SPKI is required".into(),
            ));
        }
        let expected_ch = self.validate_expected_channel()?;
        let now = self.effective_now_unix()?;
        let rel = verify_release_with_options(
            &self.active_root,
            signed_release,
            &ReleaseVerifyOptions {
                current_installed_version: &self.current_version,
                min_metadata_version: self.min_metadata_version,
                now_unix: now,
                expected_channel: Some(expected_ch),
                allow_downgrade: self.allow_downgrade,
            },
        )?;
        Ok(VerifiedRelease(rel))
    }

    /// Step 1: Verify signed [`ReleaseMetadata`] against `self.active_root` (delegated threshold
    /// signatures, `app_id`, channel binding, expiration, monotonic `metadata_version`, and
    /// local-policy-gated SemVer rollback).
    pub fn verify_release(
        &self,
        signed_release: &SignedEnvelope<ReleaseMetadata>,
    ) -> Result<ReleaseMetadata, UpdaterError> {
        Ok(self.verify_signed_release(signed_release)?.into_inner())
    }

    /// Alias for [`Self::verify_installer_file`] using a proof-carrying [`VerifiedRelease`].
    pub fn verify_installer_for_verified_release(
        &self,
        release: &VerifiedRelease,
        installer_path: &Path,
    ) -> Result<VerifiedInstaller, UpdaterError> {
        self.verify_installer_file(release, installer_path)
    }

    /// Steps 2–6: Verify an already-downloaded installer executable against a proof-carrying
    /// [`VerifiedRelease`] returned by [`Self::verify_signed_release`] and `self.active_root`.
    ///
    /// Runs hashing, Authenticode (`WinVerifyTrust` with `h_file`), and `RSISPAK` inspection
    /// against a single `FILE_SHARE_READ`-locked file handle retained inside the sealed
    /// [`VerifiedInstaller`].
    pub fn verify_installer_file(
        &self,
        release: &VerifiedRelease,
        installer_path: &Path,
    ) -> Result<VerifiedInstaller, UpdaterError> {
        self.ensure_not_expired(release)?;

        let artifact: &ReleaseArtifact = release.find_artifact(&self.arch)?;
        let canon_arch = canonical_arch_name(&artifact.arch).ok_or_else(|| {
            UpdaterError::InvalidConfig(format!("unsupported artifact arch '{}'", artifact.arch))
        })?;

        // Open once with FILE_SHARE_READ (rejecting symlinks/reparse points and devices).
        let (mut file, canon_path) = open_pinned_read_file(installer_path)?;

        // Step 2: Verify exact file size and SHA-256 digest from the pinned handle.
        let want_hash = normalize_sha256_hex(&artifact.sha256).ok_or_else(|| {
            UpdaterError::InvalidConfig(format!("invalid artifact sha256 '{}'", artifact.sha256))
        })?;
        let (actual_size, actual_hash) = hash_file_sha256_handle(&mut file)?;
        if actual_size != artifact.size || !constant_time_eq_ascii(&want_hash, &actual_hash) {
            return Err(UpdaterError::HashMismatch {
                expected: format!("{want_hash} ({} bytes)", artifact.size),
                actual: format!("{actual_hash} ({actual_size} bytes)"),
            });
        }

        // Step 3 & 4: Verify Windows Authenticode signature & authorized publisher SPKI key from
        // the EXISTING app's active trust root. Delegated ReleaseMetadata can NEVER disable
        // Authenticode when root pins SPKI keys, timestamp is required, or policy requires it.
        let root_has_pinned_spki = !self.active_root.authorized_authenticode_spki_sha256.is_empty();
        let must_verify_authenticode =
            self.require_authenticode || self.require_timestamp || root_has_pinned_spki;

        if must_verify_authenticode && !artifact.authenticode_required {
            return Err(UpdaterError::AuthenticodeFailed {
                status: 0x800B_0111, // TRUST_E_EXPLICIT_DISTRUST
                message: "release artifact attempted to disable Authenticode required by trust root or updater policy".into(),
            });
        }

        if self.require_pinned_spki && !root_has_pinned_spki {
            return Err(UpdaterError::InvalidConfig(
                "active root has empty authorizedAuthenticodeSpkiSha256 while pinned SPKI is required".into(),
            ));
        }

        let auth_opts = AuthenticodeOptions {
            offline_revocation_cache_only: self.offline_revocation_cache_only,
        };
        let auth = verify_authenticode_handle_with_options(&mut file, &canon_path, &auth_opts);
        if must_verify_authenticode || artifact.authenticode_required {
            if !auth.signed {
                return Err(UpdaterError::AuthenticodeFailed {
                    status: auth.win32_status,
                    message: if auth.unsigned {
                        "installer binary is unsigned".into()
                    } else {
                        "Windows WinVerifyTrust rejected installer signature".into()
                    },
                });
            }
            if self.require_timestamp && !auth.has_timestamp {
                return Err(UpdaterError::AuthenticodeFailed {
                    status: auth.win32_status,
                    message: "installer signature is missing a trusted timestamp".into(),
                });
            }

            // Root-level authorized SPKI list takes precedence; if both root and artifact specify
            // SPKI keys, the signer MUST appear in BOTH (artifact can narrow, never widen root!).
            if root_has_pinned_spki
                && !spki_list_contains(
                    &self.active_root.authorized_authenticode_spki_sha256,
                    &auth.spki_sha256,
                )
            {
                return Err(UpdaterError::PublisherUnauthorized {
                    actual_spki: auth.spki_sha256,
                });
            }
            if !artifact.spki_sha256.is_empty()
                && !spki_list_contains(&artifact.spki_sha256, &auth.spki_sha256)
            {
                return Err(UpdaterError::PublisherUnauthorized {
                    actual_spki: auth.spki_sha256,
                });
            }
        }

        // Step 5: Verify `RSISPAK` SHA-256 container integrity and non-empty build-time
        // `RsisAppIdentity` from the exact same pinned handle.
        let manifest_identity = inspect_installer_identity_handle(&mut file)?;
        let Some(ref id) = manifest_identity else {
            return Err(UpdaterError::AppIdMismatch {
                expected: self.active_root.app_id.clone(),
                actual: String::new(),
            });
        };
        if id.app_id.trim().is_empty() || id.app_id != self.active_root.app_id {
            return Err(UpdaterError::AppIdMismatch {
                expected: self.active_root.app_id.clone(),
                actual: id.app_id.clone(),
            });
        }
        if id.version.trim().is_empty()
            || compare_versions(&id.version, &release.version) != Ordering::Equal
        {
            return Err(UpdaterError::VersionMismatch {
                expected: release.version.clone(),
                actual: id.version.clone(),
            });
        }

        Ok(VerifiedInstaller {
            path: canon_path,
            app_id: self.active_root.app_id.clone(),
            version: release.version.clone(),
            metadata_version: release.metadata_version,
            arch: canon_arch.to_string(),
            sha256: actual_hash,
            size: actual_size,
            authenticode: auth,
            manifest_identity,
            pinned_file: Arc::new(Mutex::new(file)),
        })
    }

    /// Download the matching architecture artifact for a proof-carrying [`VerifiedRelease`] into
    /// a unique private staging file inside `dest_dir` and execute the full verification pipeline.
    /// Deletes only the staging file automatically if any check fails.
    pub fn download_and_verify(
        &self,
        release: &VerifiedRelease,
        dest_dir: &Path,
    ) -> Result<VerifiedInstaller, UpdaterError> {
        self.ensure_not_expired(release)?;

        let artifact = release.find_artifact(&self.arch)?;
        let canon_arch = canonical_arch_name(&artifact.arch).ok_or_else(|| {
            UpdaterError::InvalidConfig(format!("unsupported artifact arch '{}'", artifact.arch))
        })?;
        let safe_ver: String = release
            .version
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let rand_seed = generate_random_seed()
            .map_err(|e| UpdaterError::Io(format!("CSPRNG failed for staging filename: {e}")))?;
        let rand_tag = &rsis_core::identity::hex_encode_32(&rand_seed)[..16];
        let file_name = format!(
            "{}-{}-{}-{}.exe",
            self.active_root.app_id, safe_ver, canon_arch, rand_tag
        );
        let dest_path = dest_dir.join(file_name);

        let dl_opts = DownloadOptions {
            allow_local_files: self.allow_local_urls,
            allow_unc_paths: false,
            allow_private_hosts: false,
            timeout_ms: 30_000,
        };
        download_verified_file_with_options(
            &artifact.url,
            &dest_path,
            artifact.size,
            &artifact.sha256,
            &dl_opts,
        )?;
        match self.verify_installer_file(release, &dest_path) {
            Ok(verified) => Ok(verified),
            Err(err) => {
                let _ = std::fs::remove_file(&dest_path);
                Err(err)
            }
        }
    }

    /// Step 7: Re-verify the installer's PE header, `.exe` extension, and SHA-256 on the pinned
    /// handle immediately before spawning the handle's canonical absolute path while keeping the
    /// handle locked across `CreateProcessW` (falling back to `ShellExecuteExW("runas")` on
    /// Windows `ERROR_ELEVATION_REQUIRED`).
    pub fn launch_verified(
        &self,
        verified: &VerifiedInstaller,
        silent: bool,
        extra_args: &[&str],
        wait: bool,
    ) -> Result<u32, UpdaterError> {
        let mut f = verified
            .pinned_file
            .lock()
            .map_err(|_| UpdaterError::LaunchFailed("pinned file mutex poisoned".into()))?;
        let _ = inspect_pe_header_handle(&mut f)?;
        let (actual_size, actual_hash) = hash_file_sha256_handle(&mut f)?;
        if actual_size != verified.size || !constant_time_eq_ascii(&verified.sha256, &actual_hash) {
            return Err(UpdaterError::HashMismatch {
                expected: verified.sha256.clone(),
                actual: actual_hash,
            });
        }

        // Derive the launch path directly from the pinned handle on Windows so the spawned binary
        // is provably the locked handle (zero path/handle divergence).
        #[cfg(windows)]
        let launch_path = crate::fs_secure::final_path_from_handle(&f)?;
        #[cfg(not(windows))]
        let launch_path = {
            if !verified.path.is_absolute() {
                return Err(UpdaterError::InvalidConfig(
                    "verified installer path must be absolute".into(),
                ));
            }
            verified.path.clone()
        };

        let mut args: Vec<&str> = Vec::with_capacity(extra_args.len() + usize::from(silent));
        if silent {
            args.push("/S");
        }
        args.extend_from_slice(extra_args);
        launch_verified_exe_path(&launch_path, &args, wait)
    }
}

pub(crate) fn launch_verified_exe_path(
    launch_path: &Path,
    args: &[&str],
    wait: bool,
) -> Result<u32, UpdaterError> {
    let is_exe = launch_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    if !is_exe {
        return Err(UpdaterError::InvalidConfig(format!(
            "refusing to launch non-.exe verified installer '{}'",
            launch_path.display()
        )));
    }

    let mut cmd = Command::new(launch_path);
    for arg in args {
        cmd.arg(arg);
    }

    if wait {
        match cmd.status() {
            Ok(status) => Ok(status.code().unwrap_or(1) as u32),
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(740) => {
                launch_elevated_shellexec(launch_path, args, true)
            }
            Err(e) => Err(UpdaterError::LaunchFailed(e.to_string())),
        }
    } else {
        match cmd.spawn() {
            Ok(_) => Ok(0),
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(740) => {
                launch_elevated_shellexec(launch_path, args, false)
            }
            Err(e) => Err(UpdaterError::LaunchFailed(e.to_string())),
        }
    }
}

#[cfg(windows)]
fn launch_elevated_shellexec(
    launch_path: &Path,
    args: &[&str],
    wait: bool,
) -> Result<u32, UpdaterError> {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HINSTANCE, HWND};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: HWND,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: HINSTANCE,
        lp_id_list: *mut c_void,
        lp_class: *const u16,
        hkey_class: *mut c_void,
        dw_hot_key: u32,
        h_monitor: HANDLE,
        h_process: HANDLE,
    }

    type FarProc = unsafe extern "system" fn() -> isize;
    type ShellExecuteExWFn = unsafe extern "system" fn(*mut ShellExecuteInfoW) -> i32;

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SEE_MASK_FLAG_NO_UI: u32 = 0x0000_0400;
    const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
    const SW_SHOWNORMAL: i32 = 1;

    let dll_w: Vec<u16> = "shell32.dll\0".encode_utf16().collect();
    let hmod =
        unsafe { LoadLibraryExW(dll_w.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if hmod.is_null() {
        return Err(UpdaterError::LaunchFailed(
            "failed to load shell32.dll for UAC elevation".into(),
        ));
    }
    let proc = unsafe { GetProcAddress(hmod, b"ShellExecuteExW\0".as_ptr()) }.ok_or_else(|| {
        UpdaterError::LaunchFailed("ShellExecuteExW not found in shell32.dll".into())
    })?;
    let shell_exec: ShellExecuteExWFn =
        unsafe { std::mem::transmute::<FarProc, ShellExecuteExWFn>(proc) };

    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let file_w: Vec<u16> = launch_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let params_str: String = args
        .iter()
        .map(|a| quote_win32_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let params_w: Vec<u16> = params_str
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let dir_w: Option<Vec<u16>> = launch_path.parent().map(|p| {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });

    let mut sei = ShellExecuteInfoW {
        cb_size: size_of::<ShellExecuteInfoW>() as u32,
        f_mask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        hwnd: null_mut(),
        lp_verb: verb_w.as_ptr(),
        lp_file: file_w.as_ptr(),
        lp_parameters: if params_str.is_empty() {
            null()
        } else {
            params_w.as_ptr()
        },
        lp_directory: dir_w.as_ref().map_or(null(), |d| d.as_ptr()),
        n_show: SW_SHOWNORMAL,
        h_inst_app: null_mut(),
        lp_id_list: null_mut(),
        lp_class: null(),
        hkey_class: null_mut(),
        dw_hot_key: 0,
        h_monitor: null_mut(),
        h_process: null_mut(),
    };

    if unsafe { shell_exec(&mut sei) } == 0 {
        let err = std::io::Error::last_os_error();
        return Err(UpdaterError::LaunchFailed(format!(
            "ShellExecuteExW(runas) failed: {err}"
        )));
    }

    let mut exit_code = 0u32;
    if !sei.h_process.is_null() {
        if wait {
            unsafe {
                WaitForSingleObject(sei.h_process, INFINITE);
                GetExitCodeProcess(sei.h_process, &mut exit_code);
            }
        }
        unsafe {
            CloseHandle(sei.h_process);
        }
    }
    Ok(exit_code)
}

fn spki_list_contains(list: &[String], actual_spki: &str) -> bool {
    for raw in list {
        if let Some(norm) = normalize_sha256_hex(raw) {
            if constant_time_eq_ascii(&norm, actual_spki) {
                return true;
            }
        }
    }
    false
}

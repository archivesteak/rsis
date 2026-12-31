//! TUF-style two-tier signed update metadata (`RootMetadata` + `ReleaseMetadata`) with
//! independent long-lived trust root, $m$-of-$n$ threshold signing, key rotation, expiration
//! (freeze protection), and strict monotonic rollback protection.
//!
//! # Security model
//! - The installed application pins its trusted [`RootMetadata`] (version $v_0$) and current
//!   installed version. The trust root NEVER comes from a downloaded installer.
//! - Root keys (typically offline/HSM) can rotate both themselves, delegated CI release-signing
//!   keys (`release_keys`), and authorized Windows Authenticode publisher public keys
//!   (`authorized_authenticode_spki_sha256`) without losing application identity.
//! - Every [`RootMetadata`] transition $v \to v+1$ requires meeting BOTH the previous root's
//!   threshold AND the new root's threshold, with immutable `app_id`.
//! - Every [`ReleaseMetadata`] requires meeting `active_root.release_threshold` distinct valid
//!   Ed25519 signatures, unexpired timestamp, non-decreasing `metadata_version`, matching `app_id`,
//!   and SemVer rollback compliance.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value as JsonValue;

use crate::ed25519::{Ed25519PublicKey, Ed25519Signature, Ed25519SigningKey};
use crate::identity::{compare_versions, is_valid_app_id, is_valid_version, normalize_sha256_hex};

/// Current TUF-style metadata schema version (`1`).
pub const UPDATE_METADATA_SPEC_VERSION: u32 = 1;

/// Maximum signatures inspected on a single [`SignedEnvelope`] to bound DoS work.
pub const MAX_ENVELOPE_SIGNATURES: usize = 64;

/// Domain separation prefix hashed/signed before canonical JSON bytes so metadata signatures
/// can never collide with other Ed25519 signing domains.
const TUF_SIGNING_DOMAIN_PREFIX: &[u8] = b"rsis-tuf-v1\0";

/// Errors produced while verifying or signing RSIS TUF-style update metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    InvalidJson(String),
    InvalidMetadata(String),
    InvalidAppId(String),
    AppIdMismatch { expected: String, actual: String },
    InvalidKey(String),
    InvalidSignature(String),
    ThresholdNotMet {
        role: &'static str,
        required: u32,
        valid: u32,
    },
    RootVersionSequence { expected: u64, actual: u64 },
    MetadataExpired {
        role: &'static str,
        expires_unix: i64,
        now_unix: i64,
    },
    MetadataRollback {
        role: &'static str,
        min_version: u64,
        actual: u64,
    },
    VersionDowngrade {
        current: String,
        candidate: String,
    },
    ChannelMismatch {
        expected: String,
        actual: String,
    },
    ArtifactNotFound { arch: String },
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(m) => write!(f, "invalid metadata JSON: {m}"),
            Self::InvalidMetadata(m) => write!(f, "invalid update metadata: {m}"),
            Self::InvalidAppId(id) => write!(f, "invalid application id '{id}'"),
            Self::AppIdMismatch { expected, actual } => {
                write!(f, "application id mismatch: expected '{expected}', got '{actual}'")
            }
            Self::InvalidKey(m) => write!(f, "invalid public key: {m}"),
            Self::InvalidSignature(m) => write!(f, "invalid signature: {m}"),
            Self::ThresholdNotMet {
                role,
                required,
                valid,
            } => write!(
                f,
                "{role} signature threshold not met: needed {required}, verified {valid}"
            ),
            Self::RootVersionSequence { expected, actual } => write!(
                f,
                "invalid root version progression: expected {expected}, got {actual}"
            ),
            Self::MetadataExpired {
                role,
                expires_unix,
                now_unix,
            } => write!(
                f,
                "{role} metadata expired at {expires_unix} (now: {now_unix})"
            ),
            Self::MetadataRollback {
                role,
                min_version,
                actual,
            } => write!(
                f,
                "{role} metadata rollback rejected: minimum version {min_version}, got {actual}"
            ),
            Self::VersionDowngrade { current, candidate } => write!(
                f,
                "release downgrade rejected: installed '{current}' -> candidate '{candidate}'"
            ),
            Self::ChannelMismatch { expected, actual } => write!(
                f,
                "release channel mismatch: expected '{expected}', got '{actual}'"
            ),
            Self::ArtifactNotFound { arch } => {
                write!(f, "no release artifact matching architecture '{arch}'")
            }
        }
    }
}

impl std::error::Error for UpdateError {}

/// Single Ed25519 signature attached to a [`SignedEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureEntry {
    /// Canonical key identifier (`sha256(public_key_bytes)` lowercase 64-hex).
    pub key_id: String,
    /// 64-byte Ed25519 signature encoded as 128 lowercase hex characters.
    pub sig: String,
}

/// Cryptographically signed TUF metadata envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedEnvelope<T> {
    pub signed: T,
    pub signatures: Vec<SignatureEntry>,
}

/// Long-lived TUF trust root binding an application ID to root keys, delegated release keys,
/// and authorized Windows Authenticode publisher public-key (SPKI) fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RootMetadata {
    /// Metadata schema version (`1`).
    pub spec_version: u32,
    /// Permanent application identifier (immutable across root rotations).
    pub app_id: String,
    /// Strictly sequential root version (`1`, `2`, `3`, ...).
    pub version: u64,
    /// Expiration UNIX timestamp in seconds (freeze-attack protection).
    pub expires_unix: i64,
    /// Minimum distinct `root_keys` signatures required to authorize a root rotation.
    pub root_threshold: u32,
    /// Authorized Ed25519 root public keys (64-char hex).
    pub root_keys: Vec<String>,
    /// Minimum distinct `release_keys` signatures required to authorize a [`ReleaseMetadata`].
    pub release_threshold: u32,
    /// Authorized Ed25519 release-signing public keys (64-char hex).
    pub release_keys: Vec<String>,
    /// Authorized Windows Authenticode publisher SPKI SHA-256 fingerprints (64-char hex).
    ///
    /// Rotating or revoking a compromised code-signing certificate only requires publishing a
    /// new signed [`RootMetadata`] version without changing the application's trust root or ID.
    #[serde(default)]
    pub authorized_authenticode_spki_sha256: Vec<String>,
}

/// Downloadable installer artifact listed inside a signed [`ReleaseMetadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseArtifact {
    /// Target architecture (`"x64"`, `"x86"`, `"arm64"`).
    pub arch: String,
    /// HTTPS download URL (or relative/local path for offline/airgapped deployments).
    pub url: String,
    /// Exact SHA-256 digest of the installer executable (64-char hex).
    pub sha256: String,
    /// Exact byte length of the installer executable.
    pub size: u64,
    /// Whether Windows Authenticode verification is mandatory for this artifact (default `true`).
    #[serde(default = "default_true")]
    pub authenticode_required: bool,
    /// Optional artifact-specific subset/override of SPKI SHA-256 hashes (must still be authorized
    /// by `RootMetadata.authorized_authenticode_spki_sha256` when the root specifies keys).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spki_sha256: Vec<String>,
}

fn default_true() -> bool {
    true
}

/// Delegated signed release metadata listing verified installer artifacts for an application version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseMetadata {
    /// Metadata schema version (`1`).
    pub spec_version: u32,
    /// Permanent application identifier (must match `RootMetadata.app_id`).
    pub app_id: String,
    /// Strictly monotonic release metadata version (prevents replay of older signed feeds).
    pub metadata_version: u64,
    /// Expiration UNIX timestamp in seconds (prevents freeze attacks).
    pub expires_unix: i64,
    /// Release channel (e.g. `"stable"`, `"beta"`).
    pub channel: String,
    /// Application release version string (e.g. `"10.1.0"`).
    pub version: String,
    /// Optional minimum currently installed version eligible for this release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_from_version: Option<String>,
    /// Explicitly allow rolling back to a version older than currently installed (default `false`).
    #[serde(default)]
    pub allow_downgrade: bool,
    /// Optional release notes / summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Architecture-specific installer artifacts.
    pub artifacts: Vec<ReleaseArtifact>,
}

impl RootMetadata {
    /// Validate internal structural invariants (valid `app_id`, non-zero thresholds, valid Ed25519
    /// public keys, valid SPKI SHA-256 hex digests).
    pub fn validate(&self) -> Result<(), UpdateError> {
        if self.spec_version != UPDATE_METADATA_SPEC_VERSION {
            return Err(UpdateError::InvalidMetadata(format!(
                "unsupported root specVersion {}",
                self.spec_version
            )));
        }
        if !is_valid_app_id(&self.app_id) {
            return Err(UpdateError::InvalidAppId(self.app_id.clone()));
        }
        if self.version == 0 {
            return Err(UpdateError::InvalidMetadata(
                "root version must be >= 1".into(),
            ));
        }
        if self.root_threshold == 0 || (self.root_threshold as usize) > self.root_keys.len() {
            return Err(UpdateError::InvalidMetadata(format!(
                "rootThreshold ({}) must be between 1 and rootKeys.len() ({})",
                self.root_threshold,
                self.root_keys.len()
            )));
        }
        if self.release_threshold == 0
            || (self.release_threshold as usize) > self.release_keys.len()
        {
            return Err(UpdateError::InvalidMetadata(format!(
                "releaseThreshold ({}) must be between 1 and releaseKeys.len() ({})",
                self.release_threshold,
                self.release_keys.len()
            )));
        }
        let mut seen_root = BTreeSet::new();
        for k in &self.root_keys {
            let pk = Ed25519PublicKey::from_hex(k)
                .ok_or_else(|| UpdateError::InvalidKey(format!("invalid root Ed25519 key '{k}'")))?;
            if !seen_root.insert(pk.key_id()) {
                return Err(UpdateError::InvalidMetadata(
                    "duplicate key in rootKeys".into(),
                ));
            }
        }
        let mut seen_rel = BTreeSet::new();
        for k in &self.release_keys {
            let pk = Ed25519PublicKey::from_hex(k).ok_or_else(|| {
                UpdateError::InvalidKey(format!("invalid release Ed25519 key '{k}'"))
            })?;
            if !seen_rel.insert(pk.key_id()) {
                return Err(UpdateError::InvalidMetadata(
                    "duplicate key in releaseKeys".into(),
                ));
            }
        }
        for spki in &self.authorized_authenticode_spki_sha256 {
            if normalize_sha256_hex(spki).is_none() {
                return Err(UpdateError::InvalidKey(format!(
                    "invalid authorizedAuthenticodeSpkiSha256 '{spki}'"
                )));
            }
        }
        Ok(())
    }
}

impl ReleaseMetadata {
    /// Validate internal structural invariants of release metadata.
    pub fn validate(&self) -> Result<(), UpdateError> {
        if self.spec_version != UPDATE_METADATA_SPEC_VERSION {
            return Err(UpdateError::InvalidMetadata(format!(
                "unsupported release specVersion {}",
                self.spec_version
            )));
        }
        if !is_valid_app_id(&self.app_id) {
            return Err(UpdateError::InvalidAppId(self.app_id.clone()));
        }
        if self.metadata_version == 0 {
            return Err(UpdateError::InvalidMetadata(
                "release metadataVersion must be >= 1".into(),
            ));
        }
        if self.channel.trim().is_empty() {
            return Err(UpdateError::InvalidMetadata(
                "release channel must not be empty".into(),
            ));
        }
        if !is_valid_version(&self.version) {
            return Err(UpdateError::InvalidMetadata(format!(
                "invalid release version '{}'",
                self.version
            )));
        }
        if let Some(ref min_from) = self.min_from_version {
            if !min_from.trim().is_empty() && !is_valid_version(min_from) {
                return Err(UpdateError::InvalidMetadata(format!(
                    "invalid release minFromVersion '{min_from}'"
                )));
            }
        }
        if self.artifacts.is_empty() {
            return Err(UpdateError::InvalidMetadata(
                "release must declare at least one artifact".into(),
            ));
        }
        let mut seen_arches = BTreeSet::new();
        for art in &self.artifacts {
            let Some(canon_arch) = canonical_arch_name(&art.arch) else {
                return Err(UpdateError::InvalidMetadata(format!(
                    "unsupported artifact arch '{}'",
                    art.arch
                )));
            };
            if !seen_arches.insert(canon_arch) {
                return Err(UpdateError::InvalidMetadata(format!(
                    "duplicate artifact arch '{canon_arch}'"
                )));
            }
            if art.url.trim().is_empty() || art.size == 0 {
                return Err(UpdateError::InvalidMetadata(
                    "artifact url and non-zero size are required".into(),
                ));
            }
            if normalize_sha256_hex(&art.sha256).is_none() {
                return Err(UpdateError::InvalidMetadata(format!(
                    "invalid artifact sha256 '{}'",
                    art.sha256
                )));
            }
            for spki in &art.spki_sha256 {
                if normalize_sha256_hex(spki).is_none() {
                    return Err(UpdateError::InvalidKey(format!(
                        "invalid artifact spkiSha256 '{spki}'"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Locate the artifact matching `arch` (case-insensitive, normalizing `"amd64"`/`"x86_64"` -> `"x64"`).
    pub fn find_artifact(&self, arch: &str) -> Result<&ReleaseArtifact, UpdateError> {
        let want = canonical_arch_name(arch).ok_or_else(|| UpdateError::ArtifactNotFound {
            arch: arch.to_string(),
        })?;
        self.artifacts
            .iter()
            .find(|a| canonical_arch_name(&a.arch) == Some(want))
            .ok_or_else(|| UpdateError::ArtifactNotFound {
                arch: arch.to_string(),
            })
    }
}

/// Normalize a target architecture name into its canonical static label (`"x64"`, `"x86"`,
/// or `"arm64"`), returning `None` for unrecognized values (preventing `"unknown"` collisions
/// and path traversal when building destination filenames).
pub fn canonical_arch_name(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x64" | "amd64" | "x86_64" => Some("x64"),
        "x86" | "i686" | "win32" => Some("x86"),
        "arm64" | "aarch64" => Some("arm64"),
        _ => None,
    }
}

// ============================================================================
// Deterministic Canonical JSON Signing & Verification
// ============================================================================

/// Serialize any `Serialize` metadata payload into deterministic, sorted-key canonical JSON bytes
/// prefixed with [`TUF_SIGNING_DOMAIN_PREFIX`].
pub fn canonical_signing_bytes<T: Serialize>(payload: &T) -> Result<Vec<u8>, UpdateError> {
    let val = serde_json::to_value(payload)
        .map_err(|e| UpdateError::InvalidJson(e.to_string()))?;
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(TUF_SIGNING_DOMAIN_PREFIX);
    write_canonical_json(&val, &mut out)?;
    Ok(out)
}

fn write_canonical_json(val: &JsonValue, out: &mut Vec<u8>) -> Result<(), UpdateError> {
    match val {
        JsonValue::Null => out.extend_from_slice(b"null"),
        JsonValue::Bool(true) => out.extend_from_slice(b"true"),
        JsonValue::Bool(false) => out.extend_from_slice(b"false"),
        JsonValue::Number(n) => {
            let s = serde_json::to_string(n)
                .map_err(|e| UpdateError::InvalidJson(e.to_string()))?;
            out.extend_from_slice(s.as_bytes());
        }
        JsonValue::String(s) => {
            let enc = serde_json::to_string(s)
                .map_err(|e| UpdateError::InvalidJson(e.to_string()))?;
            out.extend_from_slice(enc.as_bytes());
        }
        JsonValue::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(b']');
        }
        JsonValue::Object(map) => {
            // Recursively sort keys lexicographically by UTF-8 codepoint order (`BTreeMap`).
            let sorted: BTreeMap<&String, &JsonValue> = map.iter().collect();
            out.push(b'{');
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                let k_enc = serde_json::to_string(k)
                    .map_err(|e| UpdateError::InvalidJson(e.to_string()))?;
                out.extend_from_slice(k_enc.as_bytes());
                out.push(b':');
                write_canonical_json(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Sign `payload` with one or more Ed25519 keys into a [`SignedEnvelope`].
pub fn sign_envelope<T: Serialize>(
    payload: T,
    signers: &[&Ed25519SigningKey],
) -> Result<SignedEnvelope<T>, UpdateError> {
    let msg = canonical_signing_bytes(&payload)?;
    let mut signatures = Vec::with_capacity(signers.len());
    let mut seen = BTreeSet::new();
    for sk in signers {
        let key_id = sk.public_key().key_id();
        if !seen.insert(key_id.clone()) {
            continue;
        }
        let sig = sk.sign(&msg);
        signatures.push(SignatureEntry {
            key_id,
            sig: sig.to_hex(),
        });
    }
    Ok(SignedEnvelope {
        signed: payload,
        signatures,
    })
}

/// Verify that `envelope` carries at least `threshold` valid signatures from distinct authorized
/// keys in `authorized_hex_keys`.
pub fn verify_threshold_signatures<T: Serialize>(
    role: &'static str,
    envelope: &SignedEnvelope<T>,
    authorized_hex_keys: &[String],
    threshold: u32,
) -> Result<(), UpdateError> {
    if threshold == 0 {
        return Err(UpdateError::InvalidMetadata(format!(
            "{role} threshold must be >= 1"
        )));
    }
    if envelope.signatures.len() > MAX_ENVELOPE_SIGNATURES {
        return Err(UpdateError::InvalidMetadata(format!(
            "{role} signature count ({}) exceeds maximum ({MAX_ENVELOPE_SIGNATURES})",
            envelope.signatures.len()
        )));
    }
    let msg = canonical_signing_bytes(&envelope.signed)?;

    let mut key_map: BTreeMap<String, Ed25519PublicKey> = BTreeMap::new();
    for hex_key in authorized_hex_keys {
        let pk = Ed25519PublicKey::from_hex(hex_key)
            .ok_or_else(|| UpdateError::InvalidKey(format!("invalid {role} public key")))?;
        key_map.insert(pk.key_id(), pk);
    }

    let mut verified_key_ids = BTreeSet::new();
    for entry in &envelope.signatures {
        let kid = entry.key_id.trim().to_ascii_lowercase();
        let Some(&pk) = key_map.get(&kid) else {
            continue;
        };
        if verified_key_ids.contains(&kid) {
            continue;
        }
        let Some(sig) = Ed25519Signature::from_hex(&entry.sig) else {
            continue;
        };
        if pk.verify(&msg, &sig) {
            verified_key_ids.insert(kid);
            if verified_key_ids.len() as u32 >= threshold {
                return Ok(());
            }
        }
    }

    let valid = verified_key_ids.len() as u32;
    Err(UpdateError::ThresholdNotMet {
        role,
        required: threshold,
        valid,
    })
}

/// Strict `serde_json::Value` wrapper that rejects duplicate keys anywhere in a JSON document.
struct StrictJsonValue(JsonValue);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = JsonValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(JsonValue::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(JsonValue::Number(v.into()))
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(JsonValue::Number(v.into()))
            }

            fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E>
            where
                E: de::Error,
            {
                serde_json::Number::from_f64(v)
                    .map(JsonValue::Number)
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(JsonValue::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
                Ok(JsonValue::String(v))
            }

            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(JsonValue::Null)
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(JsonValue::Null)
            }

            fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut vec = Vec::new();
                while let Some(StrictJsonValue(elem)) = seq.next_element()? {
                    vec.push(elem);
                }
                Ok(JsonValue::Array(vec))
            }

            fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut obj = serde_json::Map::new();
                while let Some((k, StrictJsonValue(v))) = map.next_entry::<String, StrictJsonValue>()? {
                    if obj.insert(k.clone(), v).is_some() {
                        return Err(de::Error::custom(format!("duplicate JSON key '{k}'")));
                    }
                }
                Ok(JsonValue::Object(obj))
            }
        }

        deserializer.deserialize_any(StrictVisitor).map(StrictJsonValue)
    }
}

/// Parse arbitrary JSON strictly, rejecting duplicate object keys at any nesting depth.
pub fn parse_strict_json(json: &str) -> Result<JsonValue, UpdateError> {
    let StrictJsonValue(val) =
        serde_json::from_str(json).map_err(|e| UpdateError::InvalidJson(e.to_string()))?;
    Ok(val)
}

/// Parse a [`SignedEnvelope`] from JSON, rejecting duplicate object keys and unknown fields.
pub fn parse_signed_envelope<T: DeserializeOwned>(json: &str) -> Result<SignedEnvelope<T>, UpdateError> {
    let val = parse_strict_json(json)?;
    serde_json::from_value(val).map_err(|e| UpdateError::InvalidJson(e.to_string()))
}

// ============================================================================
// TUF Root Chain & Release Verification
// ============================================================================

/// Verify a pinned [`RootMetadata`] and apply zero or more sequential signed root rotations
/// (`v+1`, `v+2`, ...), enforcing dual-threshold handoff (both old AND new root thresholds),
/// immutable `app_id`, and expiration on the final active root.
pub fn verify_root_chain(
    pinned_root: &RootMetadata,
    root_updates: &[SignedEnvelope<RootMetadata>],
    now_unix: i64,
) -> Result<RootMetadata, UpdateError> {
    pinned_root.validate()?;
    let mut current = pinned_root.clone();

    for next_env in root_updates {
        let next = &next_env.signed;
        next.validate()?;

        if next.app_id != current.app_id {
            return Err(UpdateError::AppIdMismatch {
                expected: current.app_id.clone(),
                actual: next.app_id.clone(),
            });
        }
        let expected_ver = current.version.checked_add(1).ok_or_else(|| {
            UpdateError::InvalidMetadata("root version overflow at u64::MAX".into())
        })?;
        if next.version != expected_ver {
            return Err(UpdateError::RootVersionSequence {
                expected: expected_ver,
                actual: next.version,
            });
        }
        // TUF spec §5.3.4: root N+1 MUST be signed by BOTH threshold of root N AND threshold of root N+1.
        verify_threshold_signatures("root(previous)", next_env, &current.root_keys, current.root_threshold)?;
        verify_threshold_signatures("root(next)", next_env, &next.root_keys, next.root_threshold)?;
        current = next.clone();
    }

    // Freeze protection on the final active root (TUF: expired when now >= expires).
    if now_unix >= current.expires_unix {
        return Err(UpdateError::MetadataExpired {
            role: "root",
            expires_unix: current.expires_unix,
            now_unix,
        });
    }

    Ok(current)
}

/// Policy options for [`verify_release_with_options`].
#[derive(Debug, Clone, Copy)]
pub struct ReleaseVerifyOptions<'a> {
    pub current_installed_version: &'a str,
    pub min_metadata_version: u64,
    pub now_unix: i64,
    /// When `Some(ch)`, enforces `release.channel == ch` (preventing cross-channel feed replay).
    pub expected_channel: Option<&'a str>,
    /// Local client consent allowing downgrade when `release.allow_downgrade` is also `true`.
    pub allow_downgrade: bool,
}

/// Verify a signed [`ReleaseMetadata`] against an active verified [`RootMetadata`] and policy
/// options, binding `channel` and gating `allow_downgrade` on local policy.
pub fn verify_release_with_options(
    active_root: &RootMetadata,
    signed_release: &SignedEnvelope<ReleaseMetadata>,
    options: &ReleaseVerifyOptions<'_>,
) -> Result<ReleaseMetadata, UpdateError> {
    verify_release_inner(
        active_root,
        signed_release,
        options.current_installed_version,
        options.min_metadata_version,
        options.now_unix,
        options.expected_channel,
        options.allow_downgrade,
    )
}

/// Convenience wrapper binding release verification to an `expected_channel` (with local
/// downgrades disabled).
pub fn verify_release_for_channel(
    active_root: &RootMetadata,
    signed_release: &SignedEnvelope<ReleaseMetadata>,
    expected_channel: &str,
    current_installed_version: &str,
    min_metadata_version: u64,
    now_unix: i64,
) -> Result<ReleaseMetadata, UpdateError> {
    verify_release_with_options(
        active_root,
        signed_release,
        &ReleaseVerifyOptions {
            current_installed_version,
            min_metadata_version,
            now_unix,
            expected_channel: Some(expected_channel),
            allow_downgrade: false,
        },
    )
}

/// Verify a signed [`ReleaseMetadata`] against an active verified [`RootMetadata`], enforcing:
/// - `active_root.release_threshold` distinct valid Ed25519 signatures
/// - Matching `app_id`
/// - Every artifact-specific `spki_sha256` is authorized by `active_root.authorized_authenticode_spki_sha256`
///   when the root specifies keys
/// - Unexpired timestamp (`now_unix < expires_unix`)
/// - Non-decreasing `metadata_version` (`>= min_metadata_version`)
/// - SemVer rollback protection against `current_installed_version` (unless `allow_downgrade` is true)
///   and `min_from_version` eligibility.
///
/// Deprecated: use [`verify_release_for_channel`] or [`verify_release_with_options`] to enforce
/// channel binding and explicit local downgrade consent. Always disables downgrades
/// (`local_allow_downgrade = false`).
#[deprecated(
    note = "use verify_release_for_channel or verify_release_with_options to bind channel and downgrade policy"
)]
pub fn verify_release(
    active_root: &RootMetadata,
    signed_release: &SignedEnvelope<ReleaseMetadata>,
    current_installed_version: &str,
    min_metadata_version: u64,
    now_unix: i64,
) -> Result<ReleaseMetadata, UpdateError> {
    verify_release_inner(
        active_root,
        signed_release,
        current_installed_version,
        min_metadata_version,
        now_unix,
        None,
        false,
    )
}

fn verify_release_inner(
    active_root: &RootMetadata,
    signed_release: &SignedEnvelope<ReleaseMetadata>,
    current_installed_version: &str,
    min_metadata_version: u64,
    now_unix: i64,
    expected_channel: Option<&str>,
    local_allow_downgrade: bool,
) -> Result<ReleaseMetadata, UpdateError> {
    active_root.validate()?;
    if now_unix >= active_root.expires_unix {
        return Err(UpdateError::MetadataExpired {
            role: "root",
            expires_unix: active_root.expires_unix,
            now_unix,
        });
    }

    let rel = &signed_release.signed;
    rel.validate()?;

    if rel.app_id != active_root.app_id {
        return Err(UpdateError::AppIdMismatch {
            expected: active_root.app_id.clone(),
            actual: rel.app_id.clone(),
        });
    }

    if let Some(expected_ch) = expected_channel {
        if rel.channel != expected_ch {
            return Err(UpdateError::ChannelMismatch {
                expected: expected_ch.to_string(),
                actual: rel.channel.clone(),
            });
        }
    }

    verify_threshold_signatures(
        "release",
        signed_release,
        &active_root.release_keys,
        active_root.release_threshold,
    )?;

    if now_unix >= rel.expires_unix {
        return Err(UpdateError::MetadataExpired {
            role: "release",
            expires_unix: rel.expires_unix,
            now_unix,
        });
    }

    if rel.metadata_version < min_metadata_version {
        return Err(UpdateError::MetadataRollback {
            role: "release",
            min_version: min_metadata_version,
            actual: rel.metadata_version,
        });
    }

    // Enforce that artifact-level SPKI hashes cannot widen or bypass RootMetadata's pinned keys.
    if !active_root.authorized_authenticode_spki_sha256.is_empty() {
        let root_spkis: BTreeSet<String> = active_root
            .authorized_authenticode_spki_sha256
            .iter()
            .filter_map(|s| normalize_sha256_hex(s))
            .collect();
        for art in &rel.artifacts {
            if !art.authenticode_required {
                return Err(UpdateError::InvalidMetadata(format!(
                    "artifact '{}' cannot set authenticodeRequired=false when active root pins Authenticode SPKI keys",
                    art.arch
                )));
            }
            for spki in &art.spki_sha256 {
                let norm = normalize_sha256_hex(spki).ok_or_else(|| {
                    UpdateError::InvalidKey(format!("invalid artifact spkiSha256 '{spki}'"))
                })?;
                if !root_spkis.contains(&norm) {
                    return Err(UpdateError::InvalidKey(format!(
                        "artifact spkiSha256 '{norm}' is not authorized by active root"
                    )));
                }
            }
        }
    }

    let cur = current_installed_version.trim();
    if !cur.is_empty() {
        if let Some(ref min_from) = rel.min_from_version {
            if !min_from.trim().is_empty()
                && compare_versions(cur, min_from) == Ordering::Less
            {
                return Err(UpdateError::InvalidMetadata(format!(
                    "installed version '{cur}' is older than release minFromVersion '{min_from}'"
                )));
            }
        }
        let allow_downgrade = local_allow_downgrade && rel.allow_downgrade;
        if !allow_downgrade && compare_versions(&rel.version, cur) == Ordering::Less {
            return Err(UpdateError::VersionDowngrade {
                current: cur.to_string(),
                candidate: rel.version.clone(),
            });
        }
    }

    Ok(rel.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(byte: u8) -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed([byte; 32])
    }

    #[test]
    #[allow(deprecated)]
    fn tuf_root_rotation_release_verification_and_attack_rejections() {
        let root_k1 = test_key(1);
        let root_k2 = test_key(2);
        let root_k3 = test_key(3);
        let rel_k1 = test_key(10);
        let rel_k2 = test_key(11);
        let attacker_k = test_key(99);

        let spki_v1 = "11".repeat(32);
        let spki_v2 = "22".repeat(32);

        let root_v1 = RootMetadata {
            spec_version: UPDATE_METADATA_SPEC_VERSION,
            app_id: "org.prismlauncher.PrismLauncher".into(),
            version: 1,
            expires_unix: 2_000_000_000,
            root_threshold: 2,
            root_keys: vec![
                root_k1.public_key().to_hex(),
                root_k2.public_key().to_hex(),
            ],
            release_threshold: 1,
            release_keys: vec![rel_k1.public_key().to_hex()],
            authorized_authenticode_spki_sha256: vec![spki_v1.clone()],
        };

        // Rotate root (replace root_k2 -> root_k3), rotate release key (rel_k1 -> rel_k2),
        // and rotate Windows Authenticode SPKI (spki_v1 -> spki_v2)!
        let root_v2 = RootMetadata {
            spec_version: UPDATE_METADATA_SPEC_VERSION,
            app_id: "org.prismlauncher.PrismLauncher".into(),
            version: 2,
            expires_unix: 2_100_000_000,
            root_threshold: 2,
            root_keys: vec![
                root_k1.public_key().to_hex(),
                root_k3.public_key().to_hex(),
            ],
            release_threshold: 1,
            release_keys: vec![rel_k2.public_key().to_hex()],
            authorized_authenticode_spki_sha256: vec![spki_v2.clone()],
        };

        // Missing new root key signature (only old root keys signed) -> rejected!
        let bad_rot = sign_envelope(root_v2.clone(), &[&root_k1, &root_k2]).unwrap();
        assert!(matches!(
            verify_root_chain(&root_v1, &[bad_rot], 1_700_000_000),
            Err(UpdateError::ThresholdNotMet {
                role: "root(next)",
                required: 2,
                valid: 1
            })
        ));

        // Properly signed by old threshold (k1, k2) AND new threshold (k1, k3) -> succeeds!
        let good_rot = sign_envelope(root_v2.clone(), &[&root_k1, &root_k2, &root_k3]).unwrap();
        let active_root = verify_root_chain(&root_v1, &[good_rot], 1_700_000_000).unwrap();
        assert_eq!(active_root.version, 2);
        assert_eq!(active_root.authorized_authenticode_spki_sha256, vec![spki_v2]);

        // Valid release signed by rotated release key `rel_k2`
        let release = ReleaseMetadata {
            spec_version: UPDATE_METADATA_SPEC_VERSION,
            app_id: "org.prismlauncher.PrismLauncher".into(),
            metadata_version: 5,
            expires_unix: 1_800_000_000,
            channel: "stable".into(),
            version: "10.1.0".into(),
            min_from_version: Some("9.0.0".into()),
            allow_downgrade: false,
            notes: Some("Security release".into()),
            artifacts: vec![ReleaseArtifact {
                arch: "x64".into(),
                url: "https://example.invalid/PrismLauncher-10.1.0-x64.exe".into(),
                sha256: "ab".repeat(32),
                size: 12_345_678,
                authenticode_required: true,
                spki_sha256: vec![],
            }],
        };

        let signed_rel = sign_envelope(release.clone(), &[&rel_k2]).unwrap();
        let verified = verify_release(&active_root, &signed_rel, "10.0.0", 4, 1_700_000_000)
            .expect("verify rotated release");
        assert_eq!(verified.version, "10.1.0");

        // Old compromised/revoked release key `rel_k1` can no longer sign releases!
        let revoked_rel = sign_envelope(release.clone(), &[&rel_k1]).unwrap();
        assert!(matches!(
            verify_release(&active_root, &revoked_rel, "10.0.0", 4, 1_700_000_000),
            Err(UpdateError::ThresholdNotMet {
                role: "release",
                required: 1,
                valid: 0
            })
        ));

        // Attacker key rejected
        let evil_rel = sign_envelope(release.clone(), &[&attacker_k]).unwrap();
        assert!(matches!(
            verify_release(&active_root, &evil_rel, "10.0.0", 4, 1_700_000_000),
            Err(UpdateError::ThresholdNotMet { .. })
        ));

        // Freeze attack (expired release) rejected
        assert!(matches!(
            verify_release(&active_root, &signed_rel, "10.0.0", 4, 1_900_000_000),
            Err(UpdateError::MetadataExpired { role: "release", .. })
        ));

        // Metadata rollback rejected (min_metadata_version = 6 > 5)
        assert!(matches!(
            verify_release(&active_root, &signed_rel, "10.0.0", 6, 1_700_000_000),
            Err(UpdateError::MetadataRollback {
                role: "release",
                min_version: 6,
                actual: 5
            })
        ));

        // Version downgrade rejected (installed 10.2.0 -> candidate 10.1.0)
        assert!(matches!(
            verify_release(&active_root, &signed_rel, "10.2.0", 4, 1_700_000_000),
            Err(UpdateError::VersionDowngrade { .. })
        ));

        // Cross-app substitution rejected
        let mut wrong_app = release;
        wrong_app.app_id = "org.prismlauncher.DifferentApp".into();
        let wrong_app_signed = sign_envelope(wrong_app, &[&rel_k2]).unwrap();
        assert!(matches!(
            verify_release(&active_root, &wrong_app_signed, "10.0.0", 4, 1_700_000_000),
            Err(UpdateError::AppIdMismatch { .. })
        ));
    }

    #[test]
    #[allow(deprecated)]
    fn repro_update_security_spki_root_max_channel_arch_json_and_expiry() {
        let root_k = test_key(1);
        let rel_k = test_key(2);
        let root_spki = "11".repeat(32);
        let rogue_spki = "99".repeat(32);

        let root = RootMetadata {
            spec_version: UPDATE_METADATA_SPEC_VERSION,
            app_id: "com.example.App".into(),
            version: 1,
            expires_unix: 2_000_000_000,
            root_threshold: 1,
            root_keys: vec![root_k.public_key().to_hex()],
            release_threshold: 1,
            release_keys: vec![rel_k.public_key().to_hex()],
            authorized_authenticode_spki_sha256: vec![root_spki],
        };

        let base_rel = ReleaseMetadata {
            spec_version: UPDATE_METADATA_SPEC_VERSION,
            app_id: "com.example.App".into(),
            metadata_version: 1,
            expires_unix: 1_800_000_000,
            channel: "stable".into(),
            version: "1.1.0".into(),
            min_from_version: None,
            allow_downgrade: false,
            notes: None,
            artifacts: vec![ReleaseArtifact {
                arch: "x64".into(),
                url: "https://example.invalid/app.exe".into(),
                sha256: "ab".repeat(32),
                size: 100,
                authenticode_required: true,
                spki_sha256: vec![rogue_spki],
            }],
        };

        // 1. Artifact SPKI not authorized by root must be rejected.
        let rogue_env = sign_envelope(base_rel.clone(), &[&rel_k]).unwrap();
        assert!(verify_release(&root, &rogue_env, "1.0.0", 1, 1_700_000_000).is_err());

        // 2. Root version u64::MAX must reject rotation instead of saturating to u64::MAX.
        let mut root_max = root.clone();
        root_max.version = u64::MAX;
        let max_rot = sign_envelope(root_max.clone(), &[&root_k]).unwrap();
        assert!(verify_root_chain(&root_max, &[max_rot], 1_700_000_000).is_err());

        // 3. Exact expiration timestamp (`now == expires`) must be rejected.
        let mut ok_rel = base_rel.clone();
        ok_rel.artifacts[0].spki_sha256.clear();
        let ok_env = sign_envelope(ok_rel.clone(), &[&rel_k]).unwrap();
        assert!(matches!(
            verify_release(&root, &ok_env, "1.0.0", 1, 1_800_000_000),
            Err(UpdateError::MetadataExpired { role: "release", .. })
        ));

        // 4. Empty channel, unknown arch, and duplicate normalized arch must be rejected.
        let mut empty_ch = ok_rel.clone();
        empty_ch.channel = "  ".into();
        assert!(empty_ch.validate().is_err());

        let mut bad_arch = ok_rel.clone();
        bad_arch.artifacts[0].arch = "../../evil".into();
        assert!(bad_arch.validate().is_err());
        assert!(bad_arch.find_artifact("win64").is_err());

        let mut dup_arch = ok_rel.clone();
        let mut second = dup_arch.artifacts[0].clone();
        second.arch = "amd64".into();
        dup_arch.artifacts.push(second);
        assert!(dup_arch.validate().is_err());

        // 5. Duplicate JSON keys and unknown fields rejected by parse_signed_envelope.
        let good_json = serde_json::to_string(&ok_env).unwrap();
        assert!(parse_signed_envelope::<ReleaseMetadata>(&good_json).is_ok());

        let dup_key_json = good_json.replace(
            "\"channel\":\"stable\"",
            "\"channel\":\"beta\",\"channel\":\"stable\"",
        );
        assert!(parse_signed_envelope::<ReleaseMetadata>(&dup_key_json).is_err());

        let extra_field_json = good_json.replace(
            "\"channel\":\"stable\"",
            "\"channel\":\"stable\",\"unexpectedField\":true",
        );
        assert!(parse_signed_envelope::<ReleaseMetadata>(&extra_field_json).is_err());
    }
}

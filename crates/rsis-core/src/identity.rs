//! Cryptographic application identity ([`RsisAppIdentity`]), X.509 SPKI DER extraction,
//! semantic/dotted version comparison, and unified upgrade authentication policy.
//!
//! Compiles cleanly under `stub-core` (`default-features = false`) with `#![forbid(unsafe_code)]`
//! and zero external dependencies.
//!
//! # Security separation
//! [`RsisAppIdentity`] is embedded inside `RsisManifest` at **build time** (hashed by
//! `RSISPAK`'s `body_sha256` and covered by the executable's PE Authenticode signature).
//! It is strictly separate from [`crate::vm::RsisInstallReceipt`], which is untrusted local
//! install-time state used solely for artifact cleanup.

use std::cmp::Ordering;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::common::{ContainerError, CursorReader, CursorWriter};

/// Binary magic tag introducing an optional trailing [`RsisAppIdentity`] block in `RsisManifest`.
pub const MANIFEST_IDENTITY_MAGIC: [u8; 8] = *b"RSISID\x01\0";

/// Maximum authorized publisher SPKI fingerprints embedded in a single manifest.
pub const MAX_AUTHORIZED_SPKI_KEYS: usize = 64;

/// Maximum string length for `app_id` or `version` fields inside [`RsisAppIdentity`].
pub const MAX_IDENTITY_STR_LEN: usize = 512;

// ============================================================================
// Authentication Error Codes (NEVER bypassed by `onFailure: "ignore"`)
// ============================================================================

/// Inclusive lower bound for authentication/identity upgrade failure exit codes.
///
/// Any exit code in `UPGRADE_ERR_AUTH_BASE..=UPGRADE_ERR_AUTH_MAX` represents a security
/// verification failure that MUST abort immediately and cannot be bypassed by `onFailure: "ignore"`.
pub const UPGRADE_ERR_AUTH_BASE: u32 = 0x5253_0100;
/// Inclusive upper bound for authentication/identity upgrade failure exit codes.
pub const UPGRADE_ERR_AUTH_MAX: u32 = 0x5253_01FF;

/// Existing or incoming executable has a corrupted, tampered, or untrusted Authenticode signature.
pub const UPGRADE_ERR_AUTH_SIGNATURE_INVALID: u32 = 0x5253_0101;
/// Existing installation is cryptographically signed, but the incoming installer is unsigned.
pub const UPGRADE_ERR_AUTH_UNSIGNED_INCOMING: u32 = 0x5253_0102;
/// Incoming installer is signed by a different, unauthorized publisher public key (SPKI).
pub const UPGRADE_ERR_AUTH_PUBLISHER_MISMATCH: u32 = 0x5253_0103;
/// Application ID does not match the existing installation's signed application identity.
pub const UPGRADE_ERR_AUTH_APP_ID_MISMATCH: u32 = 0x5253_0104;
/// Incoming release version is older than the existing installation (downgrade blocked)
/// or below the existing installation's `min_upgrade_version`.
pub const UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED: u32 = 0x5253_0105;
/// Signed RSIS installer encountered a legacy non-RSIS or unsigned installation without an
/// explicit `legacyMigration` policy permitting migration.
pub const UPGRADE_ERR_AUTH_LEGACY_BLOCKED: u32 = 0x5253_0106;
/// Explicit `verifyTarget` binary was declared but could not be found or verified.
pub const UPGRADE_ERR_AUTH_TARGET_MISSING: u32 = 0x5253_0107;

/// Returns `true` if `code` is an unbypassable RSIS upgrade authentication error.
#[inline]
pub const fn is_upgrade_auth_error(code: u32) -> bool {
    code >= UPGRADE_ERR_AUTH_BASE && code <= UPGRADE_ERR_AUTH_MAX
}

/// Human-readable diagnostic message for an `UPGRADE_ERR_AUTH_*` error code.
pub const fn upgrade_auth_error_message(code: u32) -> &'static str {
    match code {
        UPGRADE_ERR_AUTH_SIGNATURE_INVALID => {
            "Upgrade blocked: digital signature is invalid, tampered, or untrusted."
        }
        UPGRADE_ERR_AUTH_UNSIGNED_INCOMING => {
            "Upgrade blocked: cannot replace a signed installation with an unsigned installer."
        }
        UPGRADE_ERR_AUTH_PUBLISHER_MISMATCH => {
            "Upgrade blocked: installer publisher key is not authorized for the existing installation."
        }
        UPGRADE_ERR_AUTH_APP_ID_MISMATCH => {
            "Upgrade blocked: application identity (id) does not match the existing installation."
        }
        UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED => {
            "Upgrade blocked: installing an older version over a newer installation is not allowed."
        }
        UPGRADE_ERR_AUTH_LEGACY_BLOCKED => {
            "Upgrade blocked: migrating from a legacy/unsigned installation requires an explicit migration policy."
        }
        UPGRADE_ERR_AUTH_TARGET_MISSING => {
            "Upgrade blocked: required signed verification target binary was not found."
        }
        _ => "Upgrade blocked: cryptographic identity verification failed.",
    }
}

// ============================================================================
// Legacy Migration & HostOp::VerifySignature Mode Constants
// ============================================================================

/// Legacy migration policy tags passed to `HostOp::UpgradePrevious`.
///
/// - `AUTO (0)`: blocks when incoming installer is signed (requiring explicit migration policy
///   for legacy NSIS -> signed RSIS), allows unsigned-to-unsigned legacy upgrades.
/// - `BLOCK (1)`: always blocks migrating over non-RSIS / legacy installations.
/// - `PROMPT (2)`: allows migration only after interactive confirmation (blocked when silent).
/// - `ALLOW (3)`: explicitly authorizes migrating from legacy NSIS / non-RSIS installations.
pub const LEGACY_MIGRATION_AUTO: i64 = 0;
pub const LEGACY_MIGRATION_BLOCK: i64 = 1;
pub const LEGACY_MIGRATION_PROMPT: i64 = 2;
pub const LEGACY_MIGRATION_ALLOW: i64 = 3;

/// `HostOp::VerifySignature` (`0x4B`) mode discriminators (low 8 bits).
pub const VERIFY_SIG_TRUSTED: i64 = 1;
pub const VERIFY_SIG_SAME_PUBLISHER: i64 = 2;
pub const VERIFY_SIG_SPKI_LIST: i64 = 3;
pub const VERIFY_SIG_CERT_THUMBPRINTS: i64 = 4;
pub const VERIFY_SIG_GET_SPKI: i64 = 5;
pub const VERIFY_SIG_GET_THUMBPRINT: i64 = 6;
pub const VERIFY_SIG_GET_IDENTITY: i64 = 7;

/// Optional flag bit ORed into `HostOp::VerifySignature` mode to require a trusted timestamp.
pub const VERIFY_SIG_FLAG_REQUIRE_TIMESTAMP: i64 = 1 << 8;

/// Bitmask for extracting the base mode from `HostOp::VerifySignature` mode argument.
pub const VERIFY_SIG_MODE_MASK: i64 = 0xFF;

// ============================================================================
// RsisAppIdentity (Build-time Signed Identity Embedded in RsisManifest)
// ============================================================================

/// Build-time cryptographic application identity embedded inside `RsisManifest` (in both
/// installer and uninstaller `RSISPAK` containers).
///
/// When the executable is Authenticode-signed, this entire structure is cryptographically bound
/// to the publisher's signature via `RsisPakHeader.body_sha256`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct RsisAppIdentity {
    /// Permanent reverse-DNS / canonical application identifier (e.g. `"org.prismlauncher.PrismLauncher"`).
    /// Independent of the display name.
    pub app_id: String,
    /// Release version string (e.g. `"10.0.0"`), used for rollback/downgrade protection.
    pub version: String,
    /// Explicitly authorized publisher public key SHA-256 SPKI fingerprints (lowercase 64-hex),
    /// enabling seamless signing-key rotation without losing application identity.
    pub authorized_spki_sha256: Vec<String>,
    /// Optional minimum target version accepted when upgrading from this installation.
    pub min_upgrade_version: Option<String>,
    /// Whether upgrading to an older version is explicitly permitted (`false` by default).
    pub allow_downgrade: bool,
}

impl RsisAppIdentity {
    /// Returns `true` if no identity fields are populated.
    pub fn is_empty(&self) -> bool {
        self.app_id.is_empty()
            && self.version.is_empty()
            && self.authorized_spki_sha256.is_empty()
            && self.min_upgrade_version.is_none()
            && !self.allow_downgrade
    }

    /// Encode the identity payload body (excluding [`MANIFEST_IDENTITY_MAGIC`]).
    pub fn write_to(&self, w: &mut CursorWriter) {
        w.write_str(&self.app_id);
        w.write_str(&self.version);
        w.write_u32(self.authorized_spki_sha256.len() as u32);
        for key in &self.authorized_spki_sha256 {
            w.write_str(key);
        }
        w.write_opt_str(self.min_upgrade_version.as_deref());
        w.write_bool(self.allow_downgrade);
    }

    /// Decode the identity payload body (after [`MANIFEST_IDENTITY_MAGIC`] has been validated).
    pub fn read_from(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
        let app_id = r.read_str(MAX_IDENTITY_STR_LEN)?;
        let version = r.read_str(MAX_IDENTITY_STR_LEN)?;
        let key_count = r.read_count(MAX_AUTHORIZED_SPKI_KEYS, "identity.authorized_spki")?;
        let mut authorized_spki_sha256 = Vec::with_capacity(key_count.min(16));
        for _ in 0..key_count {
            authorized_spki_sha256.push(r.read_str(128)?);
        }
        let min_upgrade_version = r.read_opt_str(MAX_IDENTITY_STR_LEN)?;
        let allow_downgrade = r.read_bool()?;
        Ok(Self {
            app_id,
            version,
            authorized_spki_sha256,
            min_upgrade_version,
            allow_downgrade,
        })
    }
}

// ============================================================================
// Validation, Constant-Time Comparison, and Hex Normalization
// ============================================================================

/// Validates a canonical application ID (e.g. `"org.prismlauncher.PrismLauncher"` or `"com.acme.my-app"`).
///
/// Rules:
/// - Non-empty and at most 255 bytes.
/// - ASCII alphanumeric characters plus `.`, `-`, `_`.
/// - Must not start or end with `.`, must not contain `..`.
pub fn is_valid_app_id(id: &str) -> bool {
    let b = id.as_bytes();
    if b.is_empty() || b.len() > 255 {
        return false;
    }
    if b[0] == b'.' || b[b.len() - 1] == b'.' {
        return false;
    }
    let mut prev_dot = false;
    for &ch in b {
        let ok = ch.is_ascii_alphanumeric() || ch == b'.' || ch == b'-' || ch == b'_';
        if !ok {
            return false;
        }
        if ch == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }
    true
}

/// Normalizes a 256-bit SHA-256 fingerprint hex string (stripping `:`, `-`, and ASCII whitespace)
/// into lowercase 64-character hex. Returns `None` if malformed or wrong length.
pub fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(64);
    for b in raw.bytes() {
        if b == b':' || b == b'-' || b.is_ascii_whitespace() {
            continue;
        }
        if b.is_ascii_hexdigit() {
            out.push((b as char).to_ascii_lowercase());
        } else {
            return None;
        }
    }
    if out.len() == 64 {
        Some(out)
    } else {
        None
    }
}

/// Constant-time byte-slice equality comparison.
#[inline]
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Constant-time ASCII string equality comparison.
#[inline]
pub fn constant_time_eq_ascii(a: &str, b: &str) -> bool {
    constant_time_eq_bytes(a.as_bytes(), b.as_bytes())
}

/// Format a 32-byte digest as lowercase 64-character ASCII hex.
pub fn hex_encode_32(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Decode a lowercase/uppercase ASCII hex string into bytes (ignoring no whitespace).
pub fn hex_decode_exact<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// Pure-Rust ASN.1 DER X.509 SubjectPublicKeyInfo (SPKI) Extractor
// ============================================================================

/// Read a single ASN.1 DER TLV element starting at `input[pos..]`.
///
/// Returns `(tag, total_tlv_slice, value_slice, next_pos)` or `None` on malformed/truncated DER.
fn der_read_tlv(input: &[u8], pos: usize) -> Option<(u8, &[u8], &[u8], usize)> {
    let tag = *input.get(pos)?;
    let len_byte = *input.get(pos + 1)?;
    let (value_len, header_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        // Reject indefinite length (0) and overly large length fields (> 4 bytes).
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let len_start = pos + 2;
        let len_end = len_start.checked_add(num_octets)?;
        let len_bytes = input.get(len_start..len_end)?;
        // Enforce DER minimal length encoding (no leading zero byte, length >= 128).
        if len_bytes[0] == 0 {
            return None;
        }
        let mut len: usize = 0;
        for &b in len_bytes {
            len = (len << 8) | (b as usize);
        }
        if len < 128 {
            return None;
        }
        (len, 2 + num_octets)
    };
    let val_start = pos.checked_add(header_len)?;
    let val_end = val_start.checked_add(value_len)?;
    if val_end > input.len() {
        return None;
    }
    Some((tag, &input[pos..val_end], &input[val_start..val_end], val_end))
}

/// Extracts the exact DER-encoded `SubjectPublicKeyInfo` TLV slice from a DER-encoded X.509
/// v1/v2/v3 certificate (RFC 5280 §4.1).
///
/// Hashing the returned slice with SHA-256 produces the canonical **SHA-256 SPKI fingerprint**,
/// which remains stable across certificate renewals that preserve the publisher's key pair.
pub fn extract_spki_from_x509_der(cert_der: &[u8]) -> Option<&[u8]> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_tag, _, cert_body, cert_end) = der_read_tlv(cert_der, 0)?;
    if cert_tag != 0x30 || cert_end != cert_der.len() {
        return None;
    }
    // tbsCertificate ::= SEQUENCE { ... }
    let (tbs_tag, _, tbs_body, after_tbs) = der_read_tlv(cert_body, 0)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // signatureAlgorithm + signatureValue must follow cleanly with no trailing bytes in Certificate
    let (sig_alg_tag, _, _, after_sig_alg) = der_read_tlv(cert_body, after_tbs)?;
    if sig_alg_tag != 0x30 {
        return None;
    }
    let (sig_val_tag, _, _, after_sig_val) = der_read_tlv(cert_body, after_sig_alg)?;
    if sig_val_tag != 0x03 || after_sig_val != cert_body.len() {
        return None;
    }

    let mut pos = 0usize;
    // 1. Optional version [0] EXPLICIT Version DEFAULT v1 (tag 0xA0)
    if let Some(&first_tag) = tbs_body.get(pos) {
        if first_tag == 0xA0 {
            let (_, _, ver_body, next) = der_read_tlv(tbs_body, pos)?;
            let (ver_tag, _, _, ver_end) = der_read_tlv(ver_body, 0)?;
            if ver_tag != 0x02 || ver_end != ver_body.len() {
                return None;
            }
            pos = next;
        }
    }
    // 2. serialNumber INTEGER (0x02)
    let (tag, _, _, next) = der_read_tlv(tbs_body, pos)?;
    if tag != 0x02 {
        return None;
    }
    pos = next;
    // 3. signature AlgorithmIdentifier SEQUENCE (0x30)
    let (tag, _, _, next) = der_read_tlv(tbs_body, pos)?;
    if tag != 0x30 {
        return None;
    }
    pos = next;
    // 4. issuer Name SEQUENCE (0x30)
    let (tag, _, _, next) = der_read_tlv(tbs_body, pos)?;
    if tag != 0x30 {
        return None;
    }
    pos = next;
    // 5. validity Validity SEQUENCE (0x30)
    let (tag, _, _, next) = der_read_tlv(tbs_body, pos)?;
    if tag != 0x30 {
        return None;
    }
    pos = next;
    // 6. subject Name SEQUENCE (0x30)
    let (tag, _, _, next) = der_read_tlv(tbs_body, pos)?;
    if tag != 0x30 {
        return None;
    }
    pos = next;
    // 7. subjectPublicKeyInfo SubjectPublicKeyInfo SEQUENCE (0x30)
    let (spki_tag, spki_tlv, spki_val, _) = der_read_tlv(tbs_body, pos)?;
    if spki_tag != 0x30 || spki_val.is_empty() {
        return None;
    }
    // Sanity-check inner SPKI structure: AlgorithmIdentifier (SEQUENCE) + subjectPublicKey (BIT STRING)
    let (alg_tag, _, _, after_alg) = der_read_tlv(spki_val, 0)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (pk_tag, _, _, after_pk) = der_read_tlv(spki_val, after_alg)?;
    if pk_tag != 0x03 || after_pk != spki_val.len() {
        return None;
    }
    Some(spki_tlv)
}

// ============================================================================
// SemVer 2.0 + Windows Dotted-Version Comparator
// ============================================================================

/// Compares two release version strings (`"10.0.0"`, `"1.2.3.4"`, `"2.0.0-rc.1"`, `"v1.5.0+build7"`).
///
/// Rules:
/// - Strips optional leading `v`/`V` and ignores `+build` metadata (SemVer 2.0 §10).
/// - Compares dot-separated core segments numerically where possible (trailing `.0` segments are
///   normalized so `"1.2"` == `"1.2.0"` == `"1.2.0.0"`).
/// - Prerelease suffix (`-alpha.1`) has strictly lower precedence than the corresponding stable
///   release (`"1.0.0-rc.1" < "1.0.0"`), with numeric identifiers compared numerically.
/// Returns `true` if `raw` is a well-formed SemVer 2.0 or Windows dotted version string
/// (strictly numeric dot-separated core segments, optional `-prerelease` and `+build` metadata).
pub fn is_valid_version(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_IDENTITY_STR_LEN {
        return false;
    }
    let no_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let (before_build, build_opt) = match no_v.find('+') {
        Some(idx) => (&no_v[..idx], Some(&no_v[idx + 1..])),
        None => (no_v, None),
    };
    let (core, pre_opt) = match before_build.find('-') {
        Some(idx) => (&before_build[..idx], Some(&before_build[idx + 1..])),
        None => (before_build, None),
    };
    if core.is_empty() {
        return false;
    }
    for seg in core.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if seg.parse::<u128>().is_err() {
            return false;
        }
    }
    if let Some(pre) = pre_opt {
        if pre.is_empty() {
            return false;
        }
        for seg in pre.split('.') {
            if seg.is_empty()
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return false;
            }
        }
    }
    if let Some(build) = build_opt {
        if build.is_empty() {
            return false;
        }
        for seg in build.split('.') {
            if seg.is_empty()
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return false;
            }
        }
    }
    true
}

pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (a_core, a_pre) = split_version(a);
    let (b_core, b_pre) = split_version(b);

    let a_parts: Vec<&str> = a_core.split('.').filter(|s| !s.is_empty()).collect();
    let b_parts: Vec<&str> = b_core.split('.').filter(|s| !s.is_empty()).collect();
    let max_len = a_parts.len().max(b_parts.len());

    for i in 0..max_len {
        let sa = a_parts.get(i).copied().unwrap_or("0");
        let sb = b_parts.get(i).copied().unwrap_or("0");
        let ord = compare_core_ident(sa, sb);
        if ord != Ordering::Equal {
            return ord;
        }
    }

    match (a_pre, b_pre) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(pa), Some(pb)) => {
            let mut ia = pa.split('.');
            let mut ib = pb.split('.');
            loop {
                match (ia.next(), ib.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(x), Some(y)) => {
                        let ord = compare_ident(x, y);
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}

fn split_version(raw: &str) -> (&str, Option<&str>) {
    let trimmed = raw.trim();
    let no_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let without_build = match no_v.find('+') {
        Some(idx) => &no_v[..idx],
        None => no_v,
    };
    match without_build.find('-') {
        Some(idx) => {
            let pre = &without_build[idx + 1..];
            (&without_build[..idx], if pre.is_empty() { None } else { Some(pre) })
        }
        None => (without_build, None),
    }
}

fn compare_core_ident(a: &str, b: &str) -> Ordering {
    match (a.parse::<u128>(), b.parse::<u128>()) {
        (Ok(na), Ok(nb)) => na.cmp(&nb),
        // Core version segments MUST be numeric; treat non-numeric malformed segments as strictly
        // lower than numeric segments so e.g. "latest" or "1_old" never beats "10.0.0".
        (Ok(_), Err(_)) => Ordering::Greater,
        (Err(_), Ok(_)) => Ordering::Less,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

fn compare_ident(a: &str, b: &str) -> Ordering {
    match (a.parse::<u128>(), b.parse::<u128>()) {
        (Ok(na), Ok(nb)) => na.cmp(&nb),
        // Per SemVer 2.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric.
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

// ============================================================================
// Unified Cryptographic Upgrade Decision Engine
// ============================================================================

/// Signature status of an installer or installed binary evaluated by [`evaluate_upgrade_auth`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinarySignatureState {
    /// No Authenticode signature present (`TRUST_E_NOSIGNATURE`).
    Unsigned,
    /// Valid OS-trusted Authenticode signature with verified leaf SPKI SHA-256.
    Valid {
        spki_sha256: String,
        cert_sha256: String,
        has_timestamp: bool,
    },
    /// Signature is present or required, but tampered, untrusted, or malformed.
    Invalid(u32),
}

/// Inputs describing an upgrade authorization decision between an existing installation and an
/// incoming installer.
#[derive(Debug, Clone)]
pub struct UpgradeAuthRequest<'a> {
    /// Whether cryptographic publisher verification is active (`verifyPublisher: true`).
    pub verify_publisher: bool,
    /// Whether existing installation is a legacy non-RSIS installation (no signed RSIS manifest).
    pub existing_is_legacy_non_rsis: bool,
    /// Legacy migration policy (`LEGACY_MIGRATION_*`).
    pub legacy_migration: i64,
    /// Existing binary signature state (e.g. previous `uninstall.exe` or `verifyTarget`).
    pub existing_sig: &'a BinarySignatureState,
    /// Incoming installer signature state.
    pub incoming_sig: &'a BinarySignatureState,
    /// Existing build-time signed identity (from previous `RsisManifest`, if RSIS).
    pub existing_identity: Option<&'a RsisAppIdentity>,
    /// Untrusted fallback existing version (e.g. ARP `DisplayVersion` / receipt version).
    pub existing_fallback_version: &'a str,
    /// Untrusted fallback existing app ID (from receipt, used ONLY for unsigned-to-unsigned safety).
    pub existing_fallback_app_id: &'a str,
    /// Incoming build-time signed identity (from incoming `RsisManifest`).
    pub incoming_identity: Option<&'a RsisAppIdentity>,
    /// Additional authorized SPKI SHA-256 keys configured on the incoming upgrade policy.
    pub incoming_authorized_keys: &'a [String],
    /// Whether downgrades are permitted (`false` by default).
    pub allow_downgrade: bool,
}

/// Outcome returned by [`evaluate_upgrade_auth`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeAuthOutcome {
    /// Upgrade is authorized to proceed immediately.
    Allow,
    /// Legacy/unsigned migration requires explicit interactive user confirmation (blocked if silent).
    PromptLegacyMigration,
    /// Upgrade MUST be blocked immediately with an unbypassable `UPGRADE_ERR_AUTH_*` code.
    Block(u32),
}

fn key_list_contains(list: &[String], target_spki: &str) -> bool {
    for raw in list {
        if let Some(norm) = normalize_sha256_hex(raw) {
            if constant_time_eq_ascii(&norm, target_spki) {
                return true;
            }
        }
    }
    false
}

/// Evaluates the RSIS cryptographic upgrade authorization matrix.
///
/// Decision rules (when `verify_publisher == true`):
/// - Existing Signed + Incoming Signed (same SPKI or authorized rotation key + matching `app_id`
///   + non-downgrade) -> `Allow`
/// - Existing Signed + Incoming Signed (different unauthorized publisher) -> `Block(PUBLISHER_MISMATCH)`
/// - Existing Signed + Incoming Unsigned -> `Block(UNSIGNED_INCOMING)`
/// - Existing Signed + Incoming Signed (same publisher, different `app_id`) -> `Block(APP_ID_MISMATCH)`
/// - Existing Signed + Incoming Older Version (when `!allow_downgrade`) -> `Block(DOWNGRADE_BLOCKED)`
/// - Existing Tampered Signature -> `Block(SIGNATURE_INVALID)`
/// - Existing Unsigned + Incoming Unsigned (matching `app_id` & non-downgrade) -> `Allow`
/// - Legacy non-RSIS + Incoming Signed RSIS -> governed by explicit `legacy_migration` policy
///   (`Auto`/`Block` -> `Block(LEGACY_BLOCKED)`, `Prompt` -> `PromptLegacyMigration`, `Allow` -> `Allow`).
pub fn evaluate_upgrade_auth(req: &UpgradeAuthRequest<'_>) -> UpgradeAuthOutcome {
    let in_app_id = req
        .incoming_identity
        .map(|i| i.app_id.as_str())
        .unwrap_or("");
    let in_version = req
        .incoming_identity
        .map(|i| i.version.as_str())
        .unwrap_or("");

    // 1. Check broken/tampered signatures first whenever publisher verification is enabled.
    if req.verify_publisher {
        if let BinarySignatureState::Invalid(_) = req.existing_sig {
            return UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_SIGNATURE_INVALID);
        }
        if let BinarySignatureState::Invalid(_) = req.incoming_sig {
            return UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_SIGNATURE_INVALID);
        }
    }

    // 2. Evaluate publisher signature compatibility.
    match (req.existing_sig, req.incoming_sig) {
        (
            BinarySignatureState::Valid { .. },
            BinarySignatureState::Unsigned,
        ) => {
            if req.verify_publisher {
                return UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_UNSIGNED_INCOMING);
            }
        }
        (
            BinarySignatureState::Valid {
                spki_sha256: prev_spki,
                ..
            },
            BinarySignatureState::Valid {
                spki_sha256: in_spki,
                ..
            },
        ) => {
            if req.verify_publisher {
                // Trust for silent key rotation flows strictly forward from the already-installed
                // trusted binary (`same_key` or explicitly listed in `existing_identity.authorized_spki_sha256`).
                // Never allow the incoming installer to self-authorize replacing a signed installation.
                let publisher_ok = constant_time_eq_ascii(prev_spki, in_spki)
                    || req
                        .existing_identity
                        .is_some_and(|id| key_list_contains(&id.authorized_spki_sha256, in_spki));

                if !publisher_ok {
                    return UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_PUBLISHER_MISMATCH);
                }
            }
        }
        (BinarySignatureState::Unsigned, BinarySignatureState::Valid { .. }) => {
            // Signed RSIS upgrading over an unsigned/legacy installation -> explicit migration policy.
            if req.verify_publisher {
                match req.legacy_migration {
                    LEGACY_MIGRATION_ALLOW => {}
                    LEGACY_MIGRATION_PROMPT => {
                        return UpgradeAuthOutcome::PromptLegacyMigration;
                    }
                    // `AUTO` and `BLOCK` both require an explicit opt-in before a signed RSIS
                    // installer replaces an unsigned or legacy installation.
                    _ => return UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_LEGACY_BLOCKED),
                }
            }
        }
        (BinarySignatureState::Unsigned, BinarySignatureState::Unsigned) => {
            // Unsigned -> Unsigned: allow normal unsigned RSIS upgrades; only enforce explicit
            // `legacyMigration: block|prompt` if the developer explicitly asked for it on legacy.
            if req.existing_is_legacy_non_rsis {
                match req.legacy_migration {
                    LEGACY_MIGRATION_BLOCK => {
                        return UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_LEGACY_BLOCKED);
                    }
                    LEGACY_MIGRATION_PROMPT => {
                        return UpgradeAuthOutcome::PromptLegacyMigration;
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }

    // 3. Legacy non-RSIS migration policy even when legacy binary was signed (e.g. signed legacy NSIS).
    if req.existing_is_legacy_non_rsis
        && req.verify_publisher
        && matches!(req.incoming_sig, BinarySignatureState::Valid { .. })
    {
        match req.legacy_migration {
            LEGACY_MIGRATION_ALLOW => {}
            LEGACY_MIGRATION_PROMPT => return UpgradeAuthOutcome::PromptLegacyMigration,
            _ => return UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_LEGACY_BLOCKED),
        }
    }

    // 4. Application Identity (`app_id`) check: two apps signed by the same company are still
    //    different apps and MUST NOT silently overwrite each other.
    let prev_app_id = req
        .existing_identity
        .map(|i| i.app_id.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(req.existing_fallback_app_id);

    if !prev_app_id.is_empty() {
        if in_app_id.is_empty() {
            if req.verify_publisher
                && req.existing_identity.is_some_and(|id| !id.app_id.is_empty())
            {
                return UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_APP_ID_MISMATCH);
            }
        } else if in_app_id != prev_app_id {
            return UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_APP_ID_MISMATCH);
        }
    }

    // 5. Release Version & Rollback Protection.
    let prev_version = req
        .existing_identity
        .map(|i| i.version.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(req.existing_fallback_version);

    // An installed binary's explicit `allow_downgrade == false` policy cannot be overridden by
    // the incoming installer even when `min_upgrade_version` is `None`.
    let effective_allow_downgrade = req.allow_downgrade
        && req
            .existing_identity
            .is_none_or(|id| id.allow_downgrade);

    if !prev_version.is_empty() {
        if in_version.is_empty() {
            if req.verify_publisher
                && !effective_allow_downgrade
                && req.existing_identity.is_some_and(|id| !id.version.is_empty())
            {
                return UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED);
            }
        } else {
            if !effective_allow_downgrade
                && compare_versions(in_version, prev_version) == Ordering::Less
            {
                return UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED);
            }
            if let Some(min_ver) = req
                .existing_identity
                .and_then(|id| id.min_upgrade_version.as_deref())
                .filter(|s| !s.is_empty())
            {
                if compare_versions(in_version, min_ver) == Ordering::Less {
                    return UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED);
                }
            }
        }
    }

    UpgradeAuthOutcome::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_sig(spki: &str) -> BinarySignatureState {
        BinarySignatureState::Valid {
            spki_sha256: spki.to_string(),
            cert_sha256: "f".repeat(64),
            has_timestamp: true,
        }
    }

    #[test]
    fn app_id_and_sha256_validation() {
        assert!(is_valid_app_id("org.prismlauncher.PrismLauncher"));
        assert!(is_valid_app_id("com.acme.my_app-2"));
        assert!(!is_valid_app_id(""));
        assert!(!is_valid_app_id(".leading.dot"));
        assert!(!is_valid_app_id("trailing.dot."));
        assert!(!is_valid_app_id("double..dot"));
        assert!(!is_valid_app_id("has space"));
        assert!(!is_valid_app_id(r"bad\slash"));

        let fp = "AA:BB:CC:DD ".repeat(8);
        assert_eq!(
            normalize_sha256_hex(&fp),
            Some("aabbccdd".repeat(8))
        );
        assert_eq!(normalize_sha256_hex("deadbeef"), None);
        assert_eq!(normalize_sha256_hex(&"z".repeat(64)), None);
    }

    #[test]
    fn version_comparison_handles_semver_and_windows_dotted_versions() {
        assert_eq!(compare_versions("10.0.0", "9.9.9"), Ordering::Greater);
        assert_eq!(compare_versions("1.2.0", "1.2.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("v2.1.0", "2.1.0+build.42"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.0-rc.1", "1.0.0"), Ordering::Less);
        assert_eq!(compare_versions("1.0.0-alpha.2", "1.0.0-alpha.10"), Ordering::Less);
        assert_eq!(compare_versions("1.0.0-beta", "1.0.0-alpha"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0", "2.0.0"), Ordering::Less);
    }

    #[test]
    fn x509_der_spki_extractor_parses_v3_and_v1_certificates() {
        fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 128 {
                out.push(body.len() as u8);
            } else if body.len() < 256 {
                out.push(0x81);
                out.push(body.len() as u8);
            } else {
                out.push(0x82);
                out.push((body.len() >> 8) as u8);
                out.push((body.len() & 0xFF) as u8);
            }
            out.extend_from_slice(body);
            out
        }

        // Construct synthetic X.509 v3 TBSCertificate with realistic SPKI
        let spki_alg = wrap_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70]); // Ed25519 OID
        let mut pubkey_bytes = vec![0x00]; // 0 unused bits
        pubkey_bytes.extend_from_slice(&[0x42u8; 32]);
        let spki_pk = wrap_tlv(0x03, &pubkey_bytes);
        let mut spki_inner = Vec::new();
        spki_inner.extend_from_slice(&spki_alg);
        spki_inner.extend_from_slice(&spki_pk);
        let expected_spki = wrap_tlv(0x30, &spki_inner);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&wrap_tlv(0xA0, &wrap_tlv(0x02, &[0x02]))); // v3
        tbs_body.extend_from_slice(&wrap_tlv(0x02, &[0x01, 0x02, 0x03])); // serial
        tbs_body.extend_from_slice(&wrap_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70])); // sigAlg
        tbs_body.extend_from_slice(&wrap_tlv(0x30, &[])); // issuer
        tbs_body.extend_from_slice(&wrap_tlv(0x30, &[])); // validity
        tbs_body.extend_from_slice(&wrap_tlv(0x30, &[])); // subject
        tbs_body.extend_from_slice(&expected_spki); // SPKI

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&wrap_tlv(0x30, &tbs_body));
        cert_body.extend_from_slice(&wrap_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70]));
        cert_body.extend_from_slice(&wrap_tlv(0x03, &[0x00, 0xAA, 0xBB]));
        let cert_der = wrap_tlv(0x30, &cert_body);

        let extracted = extract_spki_from_x509_der(&cert_der).expect("extract v3 SPKI");
        assert_eq!(extracted, expected_spki.as_slice());

        // Truncated DER fails cleanly without panicking.
        assert_eq!(extract_spki_from_x509_der(&cert_der[..12]), None);
        assert_eq!(extract_spki_from_x509_der(&[]), None);
    }

    #[test]
    fn upgrade_auth_decision_matrix_matches_security_contract() {
        let key_a = "a".repeat(64);
        let key_b = "b".repeat(64);
        let key_evil = "e".repeat(64);

        let prev_v1 = RsisAppIdentity {
            app_id: "org.prismlauncher.PrismLauncher".into(),
            version: "10.0.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        };
        let in_v2 = RsisAppIdentity {
            app_id: "org.prismlauncher.PrismLauncher".into(),
            version: "10.1.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        };

        let sig_a = valid_sig(&key_a);
        let sig_b = valid_sig(&key_b);
        let sig_evil = valid_sig(&key_evil);

        // 1. Signed + Same publisher + Same app + Newer version -> Allow
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: false,
                legacy_migration: LEGACY_MIGRATION_AUTO,
                existing_sig: &sig_a,
                incoming_sig: &sig_a,
                existing_identity: Some(&prev_v1),
                existing_fallback_version: "",
                existing_fallback_app_id: "",
                incoming_identity: Some(&in_v2),
                incoming_authorized_keys: &[],
                allow_downgrade: false,
            }),
            UpgradeAuthOutcome::Allow
        );

        // 2. Signed + Renewed/rotated authorized key -> Allow
        let prev_rot = RsisAppIdentity {
            authorized_spki_sha256: vec![key_b.clone()],
            ..prev_v1.clone()
        };
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: false,
                legacy_migration: LEGACY_MIGRATION_AUTO,
                existing_sig: &sig_a,
                incoming_sig: &sig_b,
                existing_identity: Some(&prev_rot),
                existing_fallback_version: "",
                existing_fallback_app_id: "",
                incoming_identity: Some(&in_v2),
                incoming_authorized_keys: &[],
                allow_downgrade: false,
            }),
            UpgradeAuthOutcome::Allow
        );

        // 3. Signed + Different unauthorized publisher -> Block
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: false,
                legacy_migration: LEGACY_MIGRATION_AUTO,
                existing_sig: &sig_a,
                incoming_sig: &sig_evil,
                existing_identity: Some(&prev_v1),
                existing_fallback_version: "",
                existing_fallback_app_id: "",
                incoming_identity: Some(&in_v2),
                incoming_authorized_keys: &[],
                allow_downgrade: false,
            }),
            UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_PUBLISHER_MISMATCH)
        );

        // 4. Signed + Unsigned incoming -> Block
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: false,
                legacy_migration: LEGACY_MIGRATION_AUTO,
                existing_sig: &sig_a,
                incoming_sig: &BinarySignatureState::Unsigned,
                existing_identity: Some(&prev_v1),
                existing_fallback_version: "",
                existing_fallback_app_id: "",
                incoming_identity: Some(&in_v2),
                incoming_authorized_keys: &[],
                allow_downgrade: false,
            }),
            UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_UNSIGNED_INCOMING)
        );

        // 5. Signed + Same publisher + Different app ID -> Block
        let other_app = RsisAppIdentity {
            app_id: "org.prismlauncher.OtherTool".into(),
            ..in_v2.clone()
        };
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: false,
                legacy_migration: LEGACY_MIGRATION_AUTO,
                existing_sig: &sig_a,
                incoming_sig: &sig_a,
                existing_identity: Some(&prev_v1),
                existing_fallback_version: "",
                existing_fallback_app_id: "",
                incoming_identity: Some(&other_app),
                incoming_authorized_keys: &[],
                allow_downgrade: false,
            }),
            UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_APP_ID_MISMATCH)
        );

        // 6. Signed + Older version -> Block downgrade
        let older_v0 = RsisAppIdentity {
            version: "9.4.0".into(),
            ..in_v2.clone()
        };
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: false,
                legacy_migration: LEGACY_MIGRATION_AUTO,
                existing_sig: &sig_a,
                incoming_sig: &sig_a,
                existing_identity: Some(&prev_v1),
                existing_fallback_version: "",
                existing_fallback_app_id: "",
                incoming_identity: Some(&older_v0),
                incoming_authorized_keys: &[],
                allow_downgrade: false,
            }),
            UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED)
        );

        // 7. Unsigned + Unsigned -> Allow normal unsigned upgrades
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: false,
                legacy_migration: LEGACY_MIGRATION_AUTO,
                existing_sig: &BinarySignatureState::Unsigned,
                incoming_sig: &BinarySignatureState::Unsigned,
                existing_identity: Some(&prev_v1),
                existing_fallback_version: "",
                existing_fallback_app_id: "",
                incoming_identity: Some(&in_v2),
                incoming_authorized_keys: &[],
                allow_downgrade: false,
            }),
            UpgradeAuthOutcome::Allow
        );

        // 8. Legacy NSIS + Signed RSIS -> Blocked under AUTO, Allowed under ALLOW, Prompt under PROMPT
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: true,
                legacy_migration: LEGACY_MIGRATION_AUTO,
                existing_sig: &BinarySignatureState::Unsigned,
                incoming_sig: &sig_a,
                existing_identity: None,
                existing_fallback_version: "8.0.0",
                existing_fallback_app_id: "",
                incoming_identity: Some(&in_v2),
                incoming_authorized_keys: &[],
                allow_downgrade: false,
            }),
            UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_LEGACY_BLOCKED)
        );
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: true,
                legacy_migration: LEGACY_MIGRATION_ALLOW,
                existing_sig: &BinarySignatureState::Unsigned,
                incoming_sig: &sig_a,
                existing_identity: None,
                existing_fallback_version: "8.0.0",
                existing_fallback_app_id: "",
                incoming_identity: Some(&in_v2),
                incoming_authorized_keys: &[],
                allow_downgrade: false,
            }),
            UpgradeAuthOutcome::Allow
        );
    }

    #[test]
    fn repro_in_authorizes_prev_self_auth_bypass_rejected() {
        let key_victim = "a".repeat(64);
        let key_attacker = "b".repeat(64);
        let prev_v1 = RsisAppIdentity {
            app_id: "org.example.Victim".into(),
            version: "10.0.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        };
        let attacker_v2 = RsisAppIdentity {
            app_id: "org.example.Victim".into(),
            version: "10.1.0".into(),
            authorized_spki_sha256: vec![key_victim.clone()],
            min_upgrade_version: None,
            allow_downgrade: false,
        };
        // Attacker lists victim's SPKI in incoming_identity and incoming_authorized_keys.
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: false,
                legacy_migration: LEGACY_MIGRATION_AUTO,
                existing_sig: &valid_sig(&key_victim),
                incoming_sig: &valid_sig(&key_attacker),
                existing_identity: Some(&prev_v1),
                existing_fallback_version: "",
                existing_fallback_app_id: "",
                incoming_identity: Some(&attacker_v2),
                incoming_authorized_keys: std::slice::from_ref(&key_victim),
                allow_downgrade: false,
            }),
            UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_PUBLISHER_MISMATCH)
        );
    }

    #[test]
    fn repro_incoming_allow_downgrade_cannot_override_existing_policy() {
        let key_a = "a".repeat(64);
        let prev_v2 = RsisAppIdentity {
            app_id: "org.example.App".into(),
            version: "2.0.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        };
        let older_v1 = RsisAppIdentity {
            app_id: "org.example.App".into(),
            version: "1.0.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: true,
        };
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: false,
                legacy_migration: LEGACY_MIGRATION_AUTO,
                existing_sig: &valid_sig(&key_a),
                incoming_sig: &valid_sig(&key_a),
                existing_identity: Some(&prev_v2),
                existing_fallback_version: "",
                existing_fallback_app_id: "",
                incoming_identity: Some(&older_v1),
                incoming_authorized_keys: &[],
                allow_downgrade: true,
            }),
            UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED)
        );
    }

    #[test]
    fn repro_empty_incoming_app_id_and_version_rejected() {
        let key_a = "a".repeat(64);
        let prev_v2 = RsisAppIdentity {
            app_id: "org.example.App".into(),
            version: "2.0.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        };
        let empty_app_id = RsisAppIdentity {
            app_id: String::new(),
            version: "3.0.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        };
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: false,
                legacy_migration: LEGACY_MIGRATION_AUTO,
                existing_sig: &valid_sig(&key_a),
                incoming_sig: &valid_sig(&key_a),
                existing_identity: Some(&prev_v2),
                existing_fallback_version: "",
                existing_fallback_app_id: "",
                incoming_identity: Some(&empty_app_id),
                incoming_authorized_keys: &[],
                allow_downgrade: false,
            }),
            UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_APP_ID_MISMATCH)
        );

        let empty_ver = RsisAppIdentity {
            app_id: "org.example.App".into(),
            version: String::new(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        };
        assert_eq!(
            evaluate_upgrade_auth(&UpgradeAuthRequest {
                verify_publisher: true,
                existing_is_legacy_non_rsis: false,
                legacy_migration: LEGACY_MIGRATION_AUTO,
                existing_sig: &valid_sig(&key_a),
                incoming_sig: &valid_sig(&key_a),
                existing_identity: Some(&prev_v2),
                existing_fallback_version: "",
                existing_fallback_app_id: "",
                incoming_identity: Some(&empty_ver),
                incoming_authorized_keys: &[],
                allow_downgrade: false,
            }),
            UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED)
        );
    }

    #[test]
    fn repro_non_numeric_core_semver_does_not_beat_numeric() {
        assert_eq!(compare_versions("latest", "10.0.0"), Ordering::Less);
        assert_eq!(compare_versions("1_old.0.0", "10.0.0"), Ordering::Less);
        assert_eq!(compare_versions("10.0.0", "latest"), Ordering::Greater);
        // Prerelease identifiers still follow SemVer 2.0 §11.4.3.
        assert_eq!(compare_versions("1.0.0-alpha", "1.0.0-1"), Ordering::Greater);
    }

    #[test]
    fn repro_x509_der_rejects_trailing_bytes() {
        fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag, body.len() as u8];
            out.extend_from_slice(body);
            out
        }
        let spki_alg = wrap_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70]);
        let spki_pk = wrap_tlv(0x03, &[0x00, 0x42, 0x43]);
        let mut spki_inner = Vec::new();
        spki_inner.extend_from_slice(&spki_alg);
        spki_inner.extend_from_slice(&spki_pk);
        let expected_spki = wrap_tlv(0x30, &spki_inner);

        let mut tbs = Vec::new();
        tbs.extend_from_slice(&wrap_tlv(0x02, &[0x01]));
        tbs.extend_from_slice(&wrap_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70]));
        tbs.extend_from_slice(&wrap_tlv(0x30, &[]));
        tbs.extend_from_slice(&wrap_tlv(0x30, &[]));
        tbs.extend_from_slice(&wrap_tlv(0x30, &[]));
        tbs.extend_from_slice(&expected_spki);

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&wrap_tlv(0x30, &tbs));
        cert_body.extend_from_slice(&wrap_tlv(0x30, &[]));
        cert_body.extend_from_slice(&wrap_tlv(0x03, &[0x00]));
        let mut cert = wrap_tlv(0x30, &cert_body);
        assert_eq!(extract_spki_from_x509_der(&cert), Some(expected_spki.as_slice()));
        cert.push(0x99);
        assert_eq!(extract_spki_from_x509_der(&cert), None);
    }
}

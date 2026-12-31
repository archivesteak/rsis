//! `rsis update` CLI commands:
//! - `rsis update keygen`: generate Ed25519 signing keypairs (exclusive write, restricted ACL/mode, zeroized)
//! - `rsis update init-root`: create/sign TUF `RootMetadata` (enforces SPKI pinning unless opted out)
//! - `rsis update sign-release`: single-handle inspect & validate built RSIS installers and emit signed `release.json`
//! - `rsis update verify`: run full TUF + channel + SHA-256 + Authenticode SPKI + `RsisAppIdentity` + rollback verification

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rsis_core::ed25519::{Ed25519PublicKey, Ed25519SigningKey};
use rsis_core::identity::{compare_versions, is_valid_app_id, is_valid_version, normalize_sha256_hex};
use rsis_core::update::{
    canonical_arch_name, parse_signed_envelope, sign_envelope, verify_root_chain,
    verify_threshold_signatures, ReleaseArtifact, ReleaseMetadata, RootMetadata, SignedEnvelope,
    UPDATE_METADATA_SPEC_VERSION,
};
use rsis_updater::{
    generate_random_seed, inspect_installer_file, parse_strict_json, spki_sha256_from_x509_der,
    validate_artifact_url, verify_authenticode_file, write_file_atomic, zeroize_bytes,
    zeroize_string, RsisUpdater, UpdaterError,
};
use serde::{Deserialize, Serialize};

use crate::cli::args::{
    UpdateArgs, UpdateCommand, UpdateInitRootArgs, UpdateKeygenArgs, UpdateRotateRootArgs,
    UpdateSignReleaseArgs, UpdateVerifyArgs,
};
use crate::cli::error::{CliError, Result};

/// Maximum X.509 DER certificate size read directly into memory (`1 MiB`).
const MAX_CERT_DER_BYTES: u64 = 1024 * 1024;
/// Maximum JSON metadata / keypair file size read directly into memory (`1 MiB`).
const MAX_METADATA_JSON_BYTES: u64 = 1024 * 1024;

fn read_bounded_text_file(path: &Path, label: &str) -> Result<String> {
    use std::io::Read as _;
    let f = fs::File::open(path)
        .map_err(|e| CliError::io(format!("opening {label} '{}'", path.display()), e))?;
    if let Ok(meta) = f.metadata() {
        if meta.len() > MAX_METADATA_JSON_BYTES {
            return Err(CliError::Usage(format!(
                "{label} '{}' exceeds maximum allowed size of {} bytes ({} bytes)",
                path.display(),
                MAX_METADATA_JSON_BYTES,
                meta.len()
            )));
        }
    }
    let mut buf = Vec::new();
    f.take(MAX_METADATA_JSON_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| CliError::io(format!("reading {label} '{}'", path.display()), e))?;
    if (buf.len() as u64) > MAX_METADATA_JSON_BYTES {
        return Err(CliError::Usage(format!(
            "{label} '{}' exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_METADATA_JSON_BYTES
        )));
    }
    String::from_utf8(buf).map_err(|e| {
        CliError::Usage(format!(
            "{label} '{}' is not valid UTF-8: {e}",
            path.display()
        ))
    })
}

/// JSON representation of a generated Ed25519 keypair file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeypairFile {
    pub algorithm: String,
    pub key_id: String,
    pub public_key: String,
    pub seed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

fn now_unix_secs() -> Result<i64> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| {
        CliError::Usage("system clock precedes UNIX epoch; refusing to generate/verify metadata".into())
    })?;
    i64::try_from(dur.as_secs())
        .map_err(|_| CliError::Usage("system clock overflowed i64 UNIX timestamp".into()))
}

fn compute_expires_unix(now: i64, expires_days: i64) -> i64 {
    let secs = expires_days.max(1).saturating_mul(86_400);
    now.saturating_add(secs)
}

fn load_signing_key(path: &Path) -> Result<Ed25519SigningKey> {
    let mut raw = read_bounded_text_file(path, "keypair")?;
    let res = (|| -> Result<Ed25519SigningKey> {
        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            let mut kp: KeypairFile = parse_strict_json(trimmed).map_err(|e| {
                CliError::Usage(format!("invalid keypair JSON '{}': {e}", path.display()))
            })?;
            let parse_res = (|| -> Result<Ed25519SigningKey> {
                if !kp.algorithm.eq_ignore_ascii_case("ed25519") {
                    return Err(CliError::Usage(format!(
                        "unsupported keypair algorithm '{}' in '{}' (expected 'ed25519')",
                        kp.algorithm,
                        path.display()
                    )));
                }
                let sk = Ed25519SigningKey::from_hex(&kp.seed).ok_or_else(|| {
                    CliError::Usage(format!("invalid Ed25519 seed hex in '{}'", path.display()))
                })?;
                let derived_pk = sk.public_key();
                if !kp.public_key.trim().eq_ignore_ascii_case(&derived_pk.to_hex()) {
                    return Err(CliError::Usage(format!(
                        "keypair '{}' publicKey does not match derived key from seed",
                        path.display()
                    )));
                }
                if !kp.key_id.trim().eq_ignore_ascii_case(&derived_pk.key_id()) {
                    return Err(CliError::Usage(format!(
                        "keypair '{}' keyId does not match derived key from seed",
                        path.display()
                    )));
                }
                Ok(sk)
            })();
            zeroize_string(&mut kp.seed);
            parse_res
        } else {
            Ed25519SigningKey::from_hex(trimmed).ok_or_else(|| {
                CliError::Usage(format!("invalid Ed25519 seed hex in '{}'", path.display()))
            })
        }
    })();
    zeroize_string(&mut raw);
    res
}

fn load_unique_signing_keys(paths: &[PathBuf]) -> Result<Vec<Ed25519SigningKey>> {
    let mut loaded = Vec::with_capacity(paths.len());
    let mut seen_ids = BTreeSet::new();
    for p in paths {
        let sk = load_signing_key(p)?;
        let kid = sk.public_key().key_id();
        if !seen_ids.insert(kid.clone()) {
            return Err(CliError::Usage(format!(
                "duplicate --sign-key detected (keyId '{kid}', file '{}')",
                p.display()
            )));
        }
        loaded.push(sk);
    }
    Ok(loaded)
}

fn resolve_public_key_hex(spec: &str) -> Result<String> {
    if let Some(pk) = Ed25519PublicKey::from_hex(spec) {
        return Ok(pk.to_hex());
    }
    let p = Path::new(spec);
    if p.is_file() {
        let mut raw = read_bounded_text_file(p, "key file")?;
        let res = (|| -> Result<String> {
            let trimmed = raw.trim();
            if trimmed.starts_with('{') {
                let mut kp: KeypairFile = parse_strict_json(trimmed).map_err(|e| {
                    CliError::Usage(format!("invalid keypair JSON '{}': {e}", p.display()))
                })?;
                zeroize_string(&mut kp.seed);
                if !kp.algorithm.eq_ignore_ascii_case("ed25519") {
                    return Err(CliError::Usage(format!(
                        "unsupported keypair algorithm '{}' in '{}'",
                        kp.algorithm,
                        p.display()
                    )));
                }
                let pk = Ed25519PublicKey::from_hex(&kp.public_key).ok_or_else(|| {
                    CliError::Usage(format!("invalid publicKey hex in '{}'", p.display()))
                })?;
                if !kp.key_id.trim().eq_ignore_ascii_case(&pk.key_id()) {
                    return Err(CliError::Usage(format!(
                        "keypair '{}' keyId does not match publicKey",
                        p.display()
                    )));
                }
                return Ok(pk.to_hex());
            }
            if let Some(pk) = Ed25519PublicKey::from_hex(trimmed) {
                return Ok(pk.to_hex());
            }
            Err(CliError::Usage(format!(
                "invalid Ed25519 public key or keypair path '{spec}'"
            )))
        })();
        zeroize_string(&mut raw);
        return res;
    }
    Err(CliError::Usage(format!(
        "invalid Ed25519 public key or keypair path '{spec}'"
    )))
}

fn resolve_spki_hex(spec: &str) -> Result<String> {
    if let Some(norm) = normalize_sha256_hex(spec) {
        return Ok(norm);
    }
    let p = Path::new(spec);
    if p.is_file() {
        // 1. Only read small files (<= 1 MiB) into memory to probe DER X.509 certificate.
        let file_len = fs::metadata(p)
            .map_err(|e| CliError::io(format!("stat certificate/binary '{}'", p.display()), e))?
            .len();
        if file_len <= MAX_CERT_DER_BYTES {
            let bytes = fs::read(p).map_err(|e| {
                CliError::io(format!("reading certificate/binary '{}'", p.display()), e)
            })?;
            if let Some(spki) = spki_sha256_from_x509_der(&bytes) {
                return Ok(spki);
            }
        }
        // 2. Try Authenticode-signed Windows binary (`.exe` / `.dll`) via pinned handle.
        let report = verify_authenticode_file(p);
        if report.signed && !report.spki_sha256.is_empty() {
            return Ok(report.spki_sha256);
        }
        return Err(CliError::Usage(format!(
            "file '{}' is neither a DER X.509 certificate nor a valid Authenticode-signed binary (WinVerifyTrust status 0x{:08X})",
            p.display(),
            report.win32_status
        )));
    }
    Err(CliError::Usage(format!(
        "invalid --spki '{spec}': expected 64-hex SHA-256, DER certificate path, or signed .exe path"
    )))
}

fn write_or_print_json<T: Serialize>(
    out: Option<&Path>,
    value: &T,
    overwrite: bool,
    secret: bool,
) -> Result<()> {
    let mut json = serde_json::to_string_pretty(value)?;
    json.push('\n');
    let res = if let Some(path) = out {
        write_file_atomic(path, json.as_bytes(), overwrite, secret).map_err(CliError::Update)
    } else {
        print!("{json}");
        Ok(())
    };
    if secret {
        zeroize_string(&mut json);
    }
    res
}

/// Dispatch `rsis update <subcommand>`.
pub fn run_update(args: UpdateArgs) -> Result<()> {
    match args.action {
        UpdateCommand::Keygen(a) => run_keygen(a),
        UpdateCommand::InitRoot(a) => run_init_root(a),
        UpdateCommand::RotateRoot(a) => run_rotate_root(a),
        UpdateCommand::SignRelease(a) => run_sign_release(a),
        UpdateCommand::Verify(a) => run_verify(a),
    }
}

fn run_keygen(args: UpdateKeygenArgs) -> Result<()> {
    if args.out.is_none() && !args.print_secret {
        return Err(CliError::Usage(
            "refusing to print unencrypted Ed25519 secret seed to stdout; pass --out <path> or --print-secret"
                .into(),
        ));
    }

    let mut seed = generate_random_seed()
        .map_err(|e| CliError::Update(UpdaterError::Io(format!("CSPRNG failed: {e}"))))?;
    let sk = Ed25519SigningKey::from_seed(seed);
    zeroize_bytes(&mut seed);

    let pk = sk.public_key();
    let mut kp = KeypairFile {
        algorithm: "ed25519".to_string(),
        key_id: pk.key_id(),
        public_key: pk.to_hex(),
        seed: sk.to_seed_hex(),
        label: args.label,
    };

    let mut json_bytes = serde_json::to_vec_pretty(&kp)?;
    json_bytes.push(b'\n');
    zeroize_string(&mut kp.seed);

    let res = if let Some(path) = args.out.as_deref() {
        write_file_atomic(path, &json_bytes, args.force, true).map_err(CliError::Update)
    } else {
        let s = String::from_utf8_lossy(&json_bytes);
        print!("{s}");
        Ok(())
    };
    zeroize_bytes(&mut json_bytes);
    res
}

fn run_init_root(args: UpdateInitRootArgs) -> Result<()> {
    if !is_valid_app_id(&args.app_id) {
        return Err(CliError::Usage(format!(
            "invalid --id '{}'",
            args.app_id
        )));
    }
    let mut root_keys = Vec::with_capacity(args.root_keys.len());
    for raw in &args.root_keys {
        root_keys.push(resolve_public_key_hex(raw)?);
    }
    let mut release_keys = Vec::with_capacity(args.release_keys.len());
    for raw in &args.release_keys {
        release_keys.push(resolve_public_key_hex(raw)?);
    }
    let mut spki_list = Vec::with_capacity(args.spki.len());
    for raw in &args.spki {
        spki_list.push(resolve_spki_hex(raw)?);
    }

    if spki_list.is_empty() {
        if !args.allow_unpinned_spki {
            return Err(CliError::Usage(
                "at least one --spki Authenticode publisher pin is required (pass --allow-unpinned-spki only for dev/testing)"
                    .into(),
            ));
        }
        eprintln!(
            "warning: creating root with empty authorizedAuthenticodeSpkiSha256; any OS-trusted Authenticode publisher can sign releases if release keys are compromised"
        );
    }

    let expires_unix = compute_expires_unix(now_unix_secs()?, args.expires_days);
    let root = RootMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: args.app_id,
        version: args.version,
        expires_unix,
        root_threshold: args.root_threshold,
        root_keys,
        release_threshold: args.release_threshold,
        release_keys,
        authorized_authenticode_spki_sha256: spki_list,
    };
    root.validate()
        .map_err(|e| CliError::Update(UpdaterError::from(e)))?;

    if args.sign_keys.is_empty() {
        write_or_print_json(args.out.as_deref(), &root, true, false)
    } else {
        let loaded = load_unique_signing_keys(&args.sign_keys)?;
        let refs: Vec<&Ed25519SigningKey> = loaded.iter().collect();
        let env = sign_envelope(root, &refs).map_err(|e| CliError::Update(UpdaterError::from(e)))?;
        verify_threshold_signatures(
            "root",
            &env,
            &env.signed.root_keys,
            env.signed.root_threshold,
        )
        .map_err(|e| CliError::Update(UpdaterError::from(e)))?;
        write_or_print_json(args.out.as_deref(), &env, true, false)
    }
}

/// Load a previous root file accepting either raw `RootMetadata` (`root.v1.json`) or a
/// `SignedEnvelope<RootMetadata>` (`root.v2.json`).
fn load_prev_root_metadata(path: &Path) -> Result<RootMetadata> {
    let raw = read_bounded_text_file(path, "previous root")?;
    if let Ok(root) = parse_strict_json::<RootMetadata>(&raw) {
        return Ok(root);
    }
    let env = parse_signed_envelope::<RootMetadata>(&raw)
        .map_err(|e| CliError::Update(UpdaterError::from(e)))?;
    Ok(env.signed)
}

fn run_rotate_root(args: UpdateRotateRootArgs) -> Result<()> {
    let prev = load_prev_root_metadata(&args.prev_root)?;
    prev.validate()
        .map_err(|e| CliError::Update(UpdaterError::from(e)))?;

    let next_version = prev.version.checked_add(1).ok_or_else(|| {
        CliError::Usage("previous root version overflowed u64::MAX".into())
    })?;

    let root_keys = if args.root_keys.is_empty() {
        prev.root_keys.clone()
    } else {
        let mut out = Vec::with_capacity(args.root_keys.len());
        for raw in &args.root_keys {
            out.push(resolve_public_key_hex(raw)?);
        }
        out
    };
    let release_keys = if args.release_keys.is_empty() {
        prev.release_keys.clone()
    } else {
        let mut out = Vec::with_capacity(args.release_keys.len());
        for raw in &args.release_keys {
            out.push(resolve_public_key_hex(raw)?);
        }
        out
    };
    let spki_list = if args.spki.is_empty() {
        prev.authorized_authenticode_spki_sha256.clone()
    } else {
        let mut out = Vec::with_capacity(args.spki.len());
        for raw in &args.spki {
            out.push(resolve_spki_hex(raw)?);
        }
        out
    };

    if spki_list.is_empty() {
        if !args.allow_unpinned_spki {
            return Err(CliError::Usage(
                "rotated root would have empty authorizedAuthenticodeSpkiSha256; pass --spki or --allow-unpinned-spki for dev/testing"
                    .into(),
            ));
        }
        eprintln!(
            "warning: rotating root with empty authorizedAuthenticodeSpkiSha256; publisher SPKI pinning is disabled"
        );
    }

    let now = now_unix_secs()?;
    let expires_unix = compute_expires_unix(now, args.expires_days);
    let next_root = RootMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: prev.app_id.clone(),
        version: next_version,
        expires_unix,
        root_threshold: args.root_threshold.unwrap_or(prev.root_threshold),
        root_keys,
        release_threshold: args.release_threshold.unwrap_or(prev.release_threshold),
        release_keys,
        authorized_authenticode_spki_sha256: spki_list,
    };
    next_root
        .validate()
        .map_err(|e| CliError::Update(UpdaterError::from(e)))?;

    let loaded = load_unique_signing_keys(&args.sign_keys)?;
    let refs: Vec<&Ed25519SigningKey> = loaded.iter().collect();
    let env = sign_envelope(next_root, &refs)
        .map_err(|e| CliError::Update(UpdaterError::from(e)))?;

    // Enforce full TUF dual-threshold handoff (signed by BOTH previous root AND new root).
    verify_root_chain(&prev, std::slice::from_ref(&env), now)
        .map_err(|e| CliError::Update(UpdaterError::from(e)))?;

    write_or_print_json(args.out.as_deref(), &env, true, false)
}

/// Parse `<arch>=<local_exe_path>=<download_url>`, tolerating `=` inside both `<local_exe_path>`
/// and URL query strings (`?a=b`).
fn parse_artifact_arg(raw: &str) -> Result<(String, String, String)> {
    let (arch, rest) = raw.split_once('=').ok_or_else(|| {
        CliError::Usage(format!(
            "invalid --artifact '{raw}': expected '<arch>=<local_exe_path>=<download_url>'"
        ))
    })?;
    let arch = arch.trim();

    let lower = rest.to_ascii_lowercase();
    let split_pos = ["=https://", "=http://", "=file://"]
        .iter()
        .filter_map(|needle| lower.find(needle))
        .min()
        .or_else(|| {
            // For local/non-URL destinations (under `--allow-local-url`), a local path may contain
            // `=` (e.g. `C:\builds\v=1\app.exe=C:\mirror\app.exe`). Prefer a split whose left-hand
            // side exists as a file, falling back to `rfind('=')`.
            rest.match_indices('=')
                .rev()
                .map(|(idx, _)| idx)
                .find(|&idx| Path::new(rest[..idx].trim()).is_file())
                .or_else(|| rest.rfind('='))
        });

    let Some(idx) = split_pos else {
        return Err(CliError::Usage(format!(
            "invalid --artifact '{raw}': expected '<arch>=<local_exe_path>=<download_url>'"
        )));
    };
    let local_path = rest[..idx].trim();
    let url = rest[idx + 1..].trim();
    if arch.is_empty() || local_path.is_empty() || url.is_empty() {
        return Err(CliError::Usage(format!(
            "invalid --artifact '{raw}': expected '<arch>=<local_exe_path>=<download_url>'"
        )));
    }
    Ok((arch.to_string(), local_path.to_string(), url.to_string()))
}

fn run_sign_release(args: UpdateSignReleaseArgs) -> Result<()> {
    if !is_valid_app_id(&args.app_id) {
        return Err(CliError::Usage(format!(
            "invalid --id '{}'",
            args.app_id
        )));
    }
    if !is_valid_version(&args.version) {
        return Err(CliError::Usage(format!(
            "invalid --version '{}': expected numeric SemVer or dotted version",
            args.version
        )));
    }
    if let Some(ref min_from) = args.min_from_version {
        if !min_from.trim().is_empty() && !is_valid_version(min_from) {
            return Err(CliError::Usage(format!(
                "invalid --min-from-version '{min_from}'"
            )));
        }
    }
    if args.channel.trim().is_empty() {
        return Err(CliError::Usage("--channel must not be empty".into()));
    }

    let mut seen_arches = BTreeSet::new();
    let mut artifacts = Vec::with_capacity(args.artifacts.len());
    for raw in &args.artifacts {
        let (arch_raw, local_path, url) = parse_artifact_arg(raw)?;
        let canon_arch = canonical_arch_name(&arch_raw).ok_or_else(|| {
            CliError::Usage(format!(
                "unsupported artifact arch '{arch_raw}' (expected x64, x86, or arm64)"
            ))
        })?;
        if !seen_arches.insert(canon_arch) {
            return Err(CliError::Usage(format!(
                "duplicate artifact architecture '{canon_arch}'"
            )));
        }
        validate_artifact_url(&url, args.allow_local_url).map_err(CliError::Update)?;

        let path = Path::new(&local_path);
        if !path.is_file() {
            return Err(CliError::InputNotFound(path.to_path_buf()));
        }

        // Single pinned handle inspection: zero TOCTOU between SHA-256, PE arch, Authenticode, and RSISPAK identity.
        let inspection = inspect_installer_file(path).map_err(CliError::Update)?;

        match inspection.pe_arch.as_deref() {
            Some(actual_arch) if actual_arch == canon_arch => {}
            Some(actual_arch) => {
                return Err(CliError::Usage(format!(
                    "artifact '{}' PE architecture '{}' (machine 0x{:04X}) does not match declared --artifact arch '{}'",
                    path.display(),
                    actual_arch,
                    inspection.pe_machine,
                    canon_arch
                )));
            }
            None => {
                return Err(CliError::Usage(format!(
                    "artifact '{}' has unsupported PE machine 0x{:04X} (expected arch '{}')",
                    path.display(),
                    inspection.pe_machine,
                    canon_arch
                )));
            }
        }

        match inspection.identity {
            Some(id) => {
                if id.app_id.trim().is_empty() || id.app_id != args.app_id {
                    return Err(CliError::Usage(format!(
                        "artifact '{}' manifest app_id '{}' does not match --id '{}'",
                        path.display(),
                        id.app_id,
                        args.app_id
                    )));
                }
                if id.version.trim().is_empty()
                    || compare_versions(&id.version, &args.version) != std::cmp::Ordering::Equal
                {
                    return Err(CliError::Usage(format!(
                        "artifact '{}' manifest version '{}' does not match --version '{}'",
                        path.display(),
                        id.version,
                        args.version
                    )));
                }
            }
            None => {
                if !args.allow_missing_identity {
                    return Err(CliError::Usage(format!(
                        "artifact '{}' is missing embedded RsisAppIdentity (pass --allow-missing-identity only for dev/testing)",
                        path.display()
                    )));
                }
                eprintln!(
                    "warning: signing artifact '{}' without embedded RsisAppIdentity",
                    path.display()
                );
            }
        }

        let auth = inspection.authenticode;
        if !args.allow_unsigned && !auth.signed {
            return Err(CliError::Usage(format!(
                "artifact '{}' is not Authenticode-signed (WinVerifyTrust status 0x{:08X}; pass --allow-unsigned for unsigned dev feeds)",
                path.display(),
                auth.win32_status
            )));
        }

        let spki_sha256 = if auth.signed && !auth.spki_sha256.is_empty() {
            vec![auth.spki_sha256]
        } else {
            Vec::new()
        };

        artifacts.push(ReleaseArtifact {
            arch: canon_arch.to_string(),
            url,
            sha256: inspection.sha256,
            size: inspection.size,
            authenticode_required: !args.allow_unsigned,
            spki_sha256,
        });
    }

    let expires_unix = compute_expires_unix(now_unix_secs()?, args.expires_days);
    let release = ReleaseMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: args.app_id,
        metadata_version: args.metadata_version,
        expires_unix,
        channel: args.channel,
        version: args.version,
        min_from_version: args.min_from_version,
        allow_downgrade: args.allow_downgrade,
        notes: args.notes,
        artifacts,
    };
    release
        .validate()
        .map_err(|e| CliError::Update(UpdaterError::from(e)))?;

    let signers = load_unique_signing_keys(&args.sign_keys)?;
    let refs: Vec<&Ed25519SigningKey> = signers.iter().collect();
    let envelope = sign_envelope(release, &refs)
        .map_err(|e| CliError::Update(UpdaterError::from(e)))?;
    write_or_print_json(args.out.as_deref(), &envelope, true, false)
}

fn run_verify(args: UpdateVerifyArgs) -> Result<()> {
    let root_raw = read_bounded_text_file(&args.root, "root")?;
    let pinned_root: RootMetadata = parse_strict_json(&root_raw)
        .map_err(|e| CliError::Update(UpdaterError::Metadata(rsis_core::update::UpdateError::InvalidJson(e))))?;

    let mut root_updates: Vec<SignedEnvelope<RootMetadata>> =
        Vec::with_capacity(args.root_updates.len());
    for p in &args.root_updates {
        let raw = read_bounded_text_file(p, "root update")?;
        let env = parse_signed_envelope::<RootMetadata>(&raw)
            .map_err(|e| CliError::Update(UpdaterError::from(e)))?;
        root_updates.push(env);
    }

    let rel_raw = read_bounded_text_file(&args.release, "release")?;
    let signed_release = parse_signed_envelope::<ReleaseMetadata>(&rel_raw)
        .map_err(|e| CliError::Update(UpdaterError::from(e)))?;

    if args.current_version.trim().is_empty() {
        if !args.allow_empty_current_version {
            return Err(CliError::Usage(
                "--current-version is required for rollback protection (pass --allow-empty-current-version only to explicitly skip installed-version downgrade checks)"
                    .into(),
            ));
        }
        eprintln!(
            "warning: --current-version omitted with --allow-empty-current-version; installed-version downgrade checks are skipped"
        );
    }

    let mut updater = RsisUpdater::new(pinned_root, &args.current_version, args.arch.as_str())
        .map_err(CliError::Update)?
        .with_min_metadata_version(args.min_metadata_version)
        .with_expected_channel(&args.channel)
        .with_require_timestamp(args.require_timestamp)
        .with_allow_downgrade(args.allow_downgrade)
        .with_require_authenticode(!args.allow_unsigned);

    let active_root = updater
        .apply_root_updates(&root_updates)
        .map_err(CliError::Update)?
        .clone();

    if active_root.authorized_authenticode_spki_sha256.is_empty() && !args.allow_unsigned {
        eprintln!(
            "warning: active root has empty authorizedAuthenticodeSpkiSha256; publisher SPKI pinning is disabled"
        );
    }

    let verified_release = updater
        .verify_signed_release(&signed_release)
        .map_err(CliError::Update)?;

    let verified_installer = if let Some(ref inst_path) = args.installer {
        Some(
            updater
                .verify_installer_for_verified_release(&verified_release, inst_path)
                .map_err(CliError::Update)?,
        )
    } else {
        None
    };

    if args.json {
        let out = serde_json::json!({
            "ok": true,
            "activeRootVersion": active_root.version,
            "appId": verified_release.app_id,
            "version": verified_release.version,
            "metadataVersion": verified_release.metadata_version,
            "channel": verified_release.channel,
            "installer": verified_installer,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("Verified TUF Update:");
        println!("  App ID:           {}", verified_release.app_id);
        println!("  Active Root:      v{}", active_root.version);
        println!(
            "  Release:          {} (metadata v{}, channel={})",
            verified_release.version, verified_release.metadata_version, verified_release.channel
        );
        if let Some(ref vi) = verified_installer {
            println!("  Installer:        {} ({} bytes)", vi.path().display(), vi.size());
            println!("  SHA-256:          {}", vi.sha256());
            println!(
                "  Authenticode:     {}",
                if vi.authenticode().signed {
                    format!(
                        "SIGNED (spki={}, timestamped={})",
                        vi.authenticode().spki_sha256, vi.authenticode().has_timestamp
                    )
                } else {
                    "UNSIGNED (explicitly permitted by --allow-unsigned)".to_string()
                }
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn expires_days_does_not_overflow() {
        let now = 1_700_000_000i64;
        assert_eq!(compute_expires_unix(now, i64::MAX), i64::MAX);
        assert_eq!(compute_expires_unix(now, 0), now + 86_400);
        assert_eq!(compute_expires_unix(now, -5), now + 86_400);
    }

    #[test]
    fn parse_artifact_arg_handles_equals_in_path_and_query() {
        let (arch, path, url) =
            parse_artifact_arg("x64=C:/dir=1/setup=v2.exe=https://cdn.example/app.exe?tok=abc=1")
                .unwrap();
        assert_eq!(arch, "x64");
        assert_eq!(path, "C:/dir=1/setup=v2.exe");
        assert_eq!(url, "https://cdn.example/app.exe?tok=abc=1");

        let (arch2, path2, url2) =
            parse_artifact_arg("arm64=C:/tmp/a=b.exe=file:///C:/tmp/a=b.exe").unwrap();
        assert_eq!(arch2, "arm64");
        assert_eq!(path2, "C:/tmp/a=b.exe");
        assert_eq!(url2, "file:///C:/tmp/a=b.exe");

        assert!(parse_artifact_arg("x64=only_two").is_err());
    }

    #[test]
    fn keygen_guards_overwrite_and_stdout_secret_and_validates_keypair() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("root.key.json");

        // Refuses stdout secret without --print-secret
        assert!(run_keygen(UpdateKeygenArgs {
            out: None,
            force: false,
            print_secret: false,
            label: None,
        })
        .is_err());

        // Generates private keypair exclusively
        run_keygen(UpdateKeygenArgs {
            out: Some(key_path.clone()),
            force: false,
            print_secret: false,
            label: Some("root-1".into()),
        })
        .unwrap();
        let first_bytes = fs::read_to_string(&key_path).unwrap();

        // Second run without --force refuses overwrite and leaves original untouched
        assert!(run_keygen(UpdateKeygenArgs {
            out: Some(key_path.clone()),
            force: false,
            print_secret: false,
            label: Some("root-2".into()),
        })
        .is_err());
        assert_eq!(fs::read_to_string(&key_path).unwrap(), first_bytes);

        // Duplicate --sign-key rejected
        assert!(load_unique_signing_keys(&[key_path.clone(), key_path.clone()]).is_err());

        // Tampered algorithm / publicKey / keyId rejected
        let mut kp: KeypairFile = serde_json::from_str(&first_bytes).unwrap();
        let bad_alg_path = tmp.path().join("bad_alg.json");
        let mut bad_alg = kp.clone();
        bad_alg.algorithm = "rsa".into();
        fs::write(&bad_alg_path, serde_json::to_string(&bad_alg).unwrap()).unwrap();
        assert!(load_signing_key(&bad_alg_path).is_err());

        let bad_pk_path = tmp.path().join("bad_pk.json");
        let mut bad_pk = kp.clone();
        bad_pk.public_key = "00".repeat(32);
        fs::write(&bad_pk_path, serde_json::to_string(&bad_pk).unwrap()).unwrap();
        assert!(load_signing_key(&bad_pk_path).is_err());

        let bad_kid_path = tmp.path().join("bad_kid.json");
        kp.key_id = "11".repeat(32);
        fs::write(&bad_kid_path, serde_json::to_string(&kp).unwrap()).unwrap();
        assert!(load_signing_key(&bad_kid_path).is_err());

        // Force overwrite works
        run_keygen(UpdateKeygenArgs {
            out: Some(key_path.clone()),
            force: true,
            print_secret: false,
            label: Some("root-replaced".into()),
        })
        .unwrap();
        assert_ne!(fs::read_to_string(&key_path).unwrap(), first_bytes);
    }

    #[test]
    fn init_root_requires_spki_and_threshold_and_sign_release_checks_url_and_version() {
        let tmp = TempDir::new().unwrap();
        let root_k = tmp.path().join("rk.json");
        let root_k2 = tmp.path().join("rk2.json");
        let rel_k = tmp.path().join("relk.json");
        for p in [&root_k, &root_k2, &rel_k] {
            run_keygen(UpdateKeygenArgs {
                out: Some(p.clone()),
                force: false,
                print_secret: false,
                label: None,
            })
            .unwrap();
        }

        // Empty --spki rejected without --allow-unpinned-spki
        assert!(run_init_root(UpdateInitRootArgs {
            app_id: "com.acme.App".into(),
            version: 1,
            root_threshold: 1,
            root_keys: vec![root_k.display().to_string()],
            release_threshold: 1,
            release_keys: vec![rel_k.display().to_string()],
            spki: vec![],
            allow_unpinned_spki: false,
            expires_days: 30,
            sign_keys: vec![],
            out: Some(tmp.path().join("root.json")),
        })
        .is_err());

        // --sign-key below root_threshold rejected
        assert!(run_init_root(UpdateInitRootArgs {
            app_id: "com.acme.App".into(),
            version: 1,
            root_threshold: 2,
            root_keys: vec![
                root_k.display().to_string(),
                root_k2.display().to_string(),
            ],
            release_threshold: 1,
            release_keys: vec![rel_k.display().to_string()],
            spki: vec!["ab".repeat(32)],
            allow_unpinned_spki: false,
            expires_days: 30,
            sign_keys: vec![root_k.clone()],
            out: Some(tmp.path().join("root_under.json")),
        })
        .is_err());

        // Invalid version rejected in sign-release
        let dummy = tmp.path().join("dummy.exe");
        fs::write(&dummy, b"MZ").unwrap();
        assert!(run_sign_release(UpdateSignReleaseArgs {
            app_id: "com.acme.App".into(),
            version: "latest".into(),
            metadata_version: 1,
            channel: "stable".into(),
            min_from_version: None,
            allow_downgrade: false,
            notes: None,
            expires_days: 30,
            artifacts: vec![format!("x64={}={}", dummy.display(), "https://example.invalid/a.exe")],
            allow_unsigned: true,
            allow_local_url: false,
            allow_missing_identity: true,
            sign_keys: vec![rel_k.clone()],
            out: None,
        })
        .is_err());

        // Non-HTTPS URL rejected in sign-release
        assert!(run_sign_release(UpdateSignReleaseArgs {
            app_id: "com.acme.App".into(),
            version: "1.0.0".into(),
            metadata_version: 1,
            channel: "stable".into(),
            min_from_version: None,
            allow_downgrade: false,
            notes: None,
            expires_days: 30,
            artifacts: vec![format!("x64={}={}", dummy.display(), "http://example.invalid/a.exe")],
            allow_unsigned: true,
            allow_local_url: false,
            allow_missing_identity: true,
            sign_keys: vec![rel_k],
            out: None,
        })
        .is_err());
    }
}

//! End-to-end Rust API and C99 ABI (`ffi`) tests for `rsis-updater`:
//! - TUF root chain rotation, release verification, channel binding, rollback & freeze protection
//! - HTTPS-only defaults, explicit local-file opt-in, UNC/device rejection, atomic staging
//! - Solid and non-solid `RSISPAK` v1 container SHA-256 + non-empty `RsisAppIdentity` checks
//! - Real Windows Authenticode (`WinVerifyTrust` with `h_file` + whole-chain revocation) + SPKI pinning
//! - Handle-locked `VerifiedInstaller` preventing concurrent write/delete/rename across launch
//! - C ABI (`rsis_updater_*` and `rsis_updater_*_ex`) roundtrip, canonical JSON, and exact error codes

#[cfg(feature = "ffi")]
use std::ffi::{CStr, CString};
use std::fs;
use std::path::Path;
#[cfg(feature = "ffi")]
use std::ptr::{null, null_mut};

use rsis_core::compress::{CompressOptions, CompressionMethod};
use rsis_core::identity::RsisAppIdentity;
use rsis_core::pak::{
    align_up_512, encode_asset_table, encode_pak_metadata_identity, AssetLocation, RsisPakHeader,
    RustSha256, Sha256Sink, FLAG_HAS_METADATA_TLV, FLAG_SOLID, RSISPAK_HEADER_SIZE,
    RSISPAK_VERSION,
};
use rsis_core::update::{
    sign_envelope, ReleaseArtifact, ReleaseMetadata, RootMetadata, UPDATE_METADATA_SPEC_VERSION,
};
use rsis_core::vm::RsisManifest;
#[cfg(feature = "ffi")]
use rsis_updater::ffi::{
    rsis_updater_free_string, rsis_updater_free_verified, rsis_updater_inspect_installer,
    rsis_updater_launch_handle, rsis_updater_launch_verified, rsis_updater_verify_installer_file,
    rsis_updater_verify_installer_file_ex, rsis_updater_verify_installer_handle,
    rsis_updater_verify_release_json, rsis_updater_verify_release_json_ex, RSIS_UPDATER_ERR_APP_ID,
    RSIS_UPDATER_ERR_AUTHENTICODE, RSIS_UPDATER_ERR_CHANNEL, RSIS_UPDATER_ERR_DOWNGRADE,
    RSIS_UPDATER_ERR_HASH_MISMATCH, RSIS_UPDATER_ERR_INVALID_ARG, RSIS_UPDATER_ERR_JSON,
    RSIS_UPDATER_ERR_METADATA, RSIS_UPDATER_FLAG_ALLOW_DOWNGRADE, RSIS_UPDATER_FLAG_ALLOW_UNSIGNED,
    RSIS_UPDATER_FLAG_REQUIRE_PINNED_SPKI, RSIS_UPDATER_OK,
};
#[cfg(windows)]
use rsis_updater::{
    verify_authenticode_file, verify_authenticode_file_with_options, AuthenticodeOptions,
};
use rsis_updater::{
    download_verified_file, download_verified_file_with_options, generate_random_seed,
    hash_file_sha256, inspect_installer_file, inspect_installer_identity, write_file_atomic,
    DownloadOptions, Ed25519SigningKey, RsisUpdater, UpdaterError, VerifiedInstallerSummary,
};
use tempfile::TempDir;

/// Build a minimal valid 512-byte PE32+ (AMD64) prefix with 1 section covering bytes `0..512`.
fn make_minimal_pe_prefix(machine: u16) -> Vec<u8> {
    let mut exe = vec![0u8; 512];
    exe[0..2].copy_from_slice(b"MZ");
    let e_lfanew: usize = 0x80;
    exe[60..64].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
    exe[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
    exe[e_lfanew + 4..e_lfanew + 6].copy_from_slice(&machine.to_le_bytes());
    exe[e_lfanew + 6..e_lfanew + 8].copy_from_slice(&1u16.to_le_bytes());
    exe[e_lfanew + 20..e_lfanew + 22].copy_from_slice(&0u16.to_le_bytes());
    let sec = e_lfanew + 24;
    exe[sec..sec + 5].copy_from_slice(b".text");
    exe[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes());
    exe[sec + 20..sec + 24].copy_from_slice(&0x100u32.to_le_bytes());
    exe
}

/// Synthesize a valid PE-prefixed `RSISPAK` v1 executable carrying `identity` in BOTH the
/// uncompressed pre-manifest TLV metadata block (`FLAG_HAS_METADATA_TLV`) and `RsisManifest`
/// (with real `header_sha256` and `body_sha256`) for isolated `rsis-updater` testing.
fn make_synthetic_rsis_exe(path: &Path, identity: Option<RsisAppIdentity>) {
    let meta_tlv = match identity.as_ref().filter(|id| !id.is_empty()) {
        Some(id) => encode_pak_metadata_identity(id).expect("encode identity TLV"),
        None => Vec::new(),
    };
    let manifest = RsisManifest {
        identity,
        ..RsisManifest::default()
    };
    let manifest_bytes = manifest.encode().expect("encode manifest");

    let mut exe = make_minimal_pe_prefix(0x8664);

    let overlay_offset = align_up_512(exe.len() as u64).unwrap();
    exe.resize(overlay_offset as usize, 0);

    let asset_table = encode_asset_table(&[] as &[AssetLocation]);
    let manifest_len = manifest_bytes.len() as u32;
    let flags = if meta_tlv.is_empty() {
        0
    } else {
        FLAG_HAS_METADATA_TLV
    };
    let asset_table_offset = (RSISPAK_HEADER_SIZE as u64)
        + (meta_tlv.len() as u64)
        + (manifest_bytes.len() as u64);
    let overlay_size = asset_table_offset + (asset_table.len() as u64);

    let mut body_hasher = RustSha256::new();
    body_hasher.update(&meta_tlv).unwrap();
    body_hasher.update(&manifest_bytes).unwrap();
    body_hasher.update(&asset_table).unwrap();
    let body_sha256 = body_hasher.finalize().unwrap();

    let hdr = RsisPakHeader {
        version: RSISPAK_VERSION,
        header_size: RSISPAK_HEADER_SIZE as u16,
        flags,
        codec: CompressionMethod::None,
        manifest_uncompressed_len: manifest_len,
        overlay_size,
        manifest_stored_len: manifest_bytes.len() as u64,
        asset_table_offset,
        asset_count: 0,
        metadata_len: meta_tlv.len() as u32,
        uncompressed_total_size: manifest_bytes.len() as u64,
        body_sha256,
        header_sha256: [0u8; 32],
    };
    let hdr_bytes = hdr.to_le_bytes_with_hasher(RustSha256::new()).unwrap();

    exe.extend_from_slice(&hdr_bytes);
    exe.extend_from_slice(&meta_tlv);
    exe.extend_from_slice(&manifest_bytes);
    exe.extend_from_slice(&asset_table);

    fs::write(path, &exe).expect("write synthetic RSIS exe");
}

/// Synthesize a valid PE-prefixed **solid** `RSISPAK` v1 executable (Zstd or LZMA compressed
/// solid stream) with uncompressed pre-manifest `FLAG_HAS_METADATA_TLV` identity block.
fn make_synthetic_solid_rsis_exe_with_codec(
    path: &Path,
    codec: CompressionMethod,
    identity: Option<RsisAppIdentity>,
    override_meta_tlv: Option<Vec<u8>>,
) {
    use std::io::Write;
    let meta_tlv = override_meta_tlv.unwrap_or_else(|| {
        match identity.as_ref().filter(|id| !id.is_empty()) {
            Some(id) => encode_pak_metadata_identity(id).expect("encode identity TLV"),
            None => Vec::new(),
        }
    });
    let manifest = RsisManifest {
        identity,
        ..RsisManifest::default()
    };
    let manifest_bytes = manifest.encode().expect("encode manifest");

    let mut solid_payload = Vec::new();
    solid_payload.extend_from_slice(&(manifest_bytes.len() as u64).to_le_bytes());
    solid_payload.extend_from_slice(&manifest_bytes);

    let mut compressed = Vec::new();
    {
        let opts = match codec {
            CompressionMethod::Zstd => CompressOptions::zstd(1),
            CompressionMethod::Lzma => CompressOptions::lzma(1, 1024 * 1024),
            CompressionMethod::None => CompressOptions::none(),
        };
        let mut enc = rsis_core::compress::StreamEncoder::new(&mut compressed, &opts)
            .expect("solid encoder");
        enc.write_all(&solid_payload).unwrap();
        enc.finish().unwrap();
    }

    let mut exe = make_minimal_pe_prefix(0x8664);

    let overlay_offset = align_up_512(exe.len() as u64).unwrap();
    exe.resize(overlay_offset as usize, 0);

    let asset_table = encode_asset_table(&[] as &[AssetLocation]);
    let manifest_len = manifest_bytes.len() as u32;
    let mut flags = FLAG_SOLID;
    if !meta_tlv.is_empty() {
        flags |= FLAG_HAS_METADATA_TLV;
    }
    let asset_table_offset = (RSISPAK_HEADER_SIZE as u64)
        + (meta_tlv.len() as u64)
        + (compressed.len() as u64);
    let overlay_size = asset_table_offset + (asset_table.len() as u64);

    let mut body_hasher = RustSha256::new();
    body_hasher.update(&meta_tlv).unwrap();
    body_hasher.update(&compressed).unwrap();
    body_hasher.update(&asset_table).unwrap();
    let body_sha256 = body_hasher.finalize().unwrap();

    let hdr = RsisPakHeader {
        version: RSISPAK_VERSION,
        header_size: RSISPAK_HEADER_SIZE as u16,
        flags,
        codec,
        manifest_uncompressed_len: manifest_len,
        overlay_size,
        manifest_stored_len: 0,
        asset_table_offset,
        asset_count: 0,
        metadata_len: meta_tlv.len() as u32,
        uncompressed_total_size: manifest_bytes.len() as u64,
        body_sha256,
        header_sha256: [0u8; 32],
    };
    let hdr_bytes = hdr.to_le_bytes_with_hasher(RustSha256::new()).unwrap();

    exe.extend_from_slice(&hdr_bytes);
    exe.extend_from_slice(&meta_tlv);
    exe.extend_from_slice(&compressed);
    exe.extend_from_slice(&asset_table);

    fs::write(path, &exe).expect("write synthetic solid RSIS exe");
}

#[cfg(windows)]
fn find_signed_windows_binary() -> (String, rsis_updater::AuthenticodeReport) {
    let candidates = [
        r"C:\Windows\System32\ntoskrnl.exe",
        r"C:\Windows\explorer.exe",
        r"C:\Windows\System32\msiexec.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r"C:\Windows\System32\consent.exe",
    ];
    for c in candidates {
        // Test offline cache-only first if network CRL is slow; prefer online check when available.
        let rep = verify_authenticode_file(Path::new(c));
        if rep.signed {
            return (c.to_string(), rep);
        }
    }
    for c in candidates {
        let rep = verify_authenticode_file_with_options(
            Path::new(c),
            &AuthenticodeOptions {
                offline_revocation_cache_only: true,
            },
        );
        if rep.signed {
            return (c.to_string(), rep);
        }
    }
    panic!("expected at least one embedded-signed Windows binary");
}

#[test]
fn updater_rust_api_full_tuf_rotation_download_and_security_rejections() {
    let tmp = TempDir::new().unwrap();

    // 1. OS CSPRNG produces distinct non-zero 32-byte seeds.
    let s1 = generate_random_seed().expect("seed 1");
    let s2 = generate_random_seed().expect("seed 2");
    assert_ne!(s1, [0u8; 32]);
    assert_ne!(s1, s2);

    let root_k1 = Ed25519SigningKey::from_seed([11u8; 32]);
    let root_k2 = Ed25519SigningKey::from_seed([22u8; 32]);
    let rel_k1 = Ed25519SigningKey::from_seed([33u8; 32]);
    let rel_k2 = Ed25519SigningKey::from_seed([44u8; 32]);

    let exe_v2 = tmp.path().join("prism-10.1.0-x64.exe");
    make_synthetic_rsis_exe(
        &exe_v2,
        Some(RsisAppIdentity {
            app_id: "org.prismlauncher.PrismLauncher".into(),
            version: "10.1.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        }),
    );
    let (v2_size, v2_sha256) = hash_file_sha256(&exe_v2).unwrap();

    // Inspection returns exact manifest identity & SHA-256 via single locked handle.
    let insp = inspect_installer_file(&exe_v2).unwrap();
    assert_eq!(insp.sha256, v2_sha256);
    assert_eq!(
        insp.identity.as_ref().unwrap().app_id,
        "org.prismlauncher.PrismLauncher"
    );

    // Pinned Root v1 -> Rotated Root v2 (new root key + new release key)
    let root_v1 = RootMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "org.prismlauncher.PrismLauncher".into(),
        version: 1,
        expires_unix: 2_000_000_000,
        root_threshold: 1,
        root_keys: vec![root_k1.public_key().to_hex()],
        release_threshold: 1,
        release_keys: vec![rel_k1.public_key().to_hex()],
        authorized_authenticode_spki_sha256: vec![],
    };
    let root_v2 = RootMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "org.prismlauncher.PrismLauncher".into(),
        version: 2,
        expires_unix: 2_100_000_000,
        root_threshold: 1,
        root_keys: vec![root_k2.public_key().to_hex()],
        release_threshold: 1,
        release_keys: vec![rel_k2.public_key().to_hex()],
        authorized_authenticode_spki_sha256: vec![],
    };
    let root_v2_env = sign_envelope(root_v2, &[&root_k1, &root_k2]).unwrap();

    let local_url = format!("file:///{}", exe_v2.display().to_string().replace('\\', "/"));
    let rel = ReleaseMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "org.prismlauncher.PrismLauncher".into(),
        metadata_version: 7,
        expires_unix: 1_900_000_000,
        channel: "stable".into(),
        version: "10.1.0".into(),
        min_from_version: Some("9.0.0".into()),
        allow_downgrade: false,
        notes: None,
        artifacts: vec![ReleaseArtifact {
            arch: "x64".into(),
            url: local_url,
            sha256: v2_sha256.clone(),
            size: v2_size,
            authenticode_required: false,
            spki_sha256: vec![],
        }],
    };
    let signed_rel = sign_envelope(rel.clone(), &[&rel_k2]).unwrap();

    // 2. Successful root rotation + proof-carrying release verify + explicit opt-in file:// download.
    let mut updater = RsisUpdater::new(root_v1.clone(), "10.0.0", "x64")
        .unwrap()
        .with_min_metadata_version(6)
        .with_now_unix(1_700_000_000)
        .with_require_authenticode(false)
        .with_allow_local_urls(true);
    updater
        .apply_root_updates(std::slice::from_ref(&root_v2_env))
        .unwrap();
    let verified_rel = updater.verify_signed_release(&signed_rel).unwrap();
    let dl_dir = tmp.path().join("downloads");
    let verified = updater.download_and_verify(&verified_rel, &dl_dir).unwrap();
    assert_eq!(verified.app_id(), "org.prismlauncher.PrismLauncher");
    assert_eq!(verified.version(), "10.1.0");
    assert_eq!(verified.sha256(), v2_sha256);
    assert!(verified.path().is_file());
    // Summary DTO roundtrips JSON independently while VerifiedInstaller stays sealed.
    let summary_json = serde_json::to_string(&verified).unwrap();
    let parsed_summary: VerifiedInstallerSummary = serde_json::from_str(&summary_json).unwrap();
    assert_eq!(parsed_summary, verified.summary());

    // On Windows, VerifiedInstaller holds a FILE_SHARE_READ lock preventing write/delete/rename.
    #[cfg(windows)]
    {
        assert!(fs::OpenOptions::new().write(true).open(verified.path()).is_err());
        assert!(fs::remove_file(verified.path()).is_err());
        assert!(fs::rename(verified.path(), dl_dir.join("renamed.exe")).is_err());
    }
    drop(verified);

    // 3. Default updater rejects local file:// URLs and insecure http:// URLs.
    let strict_updater = RsisUpdater::new(root_v1.clone(), "10.0.0", "x64")
        .unwrap()
        .with_now_unix(1_700_000_000);
    let signed_rel_v1 = sign_envelope(rel.clone(), &[&rel_k1]).unwrap();
    let strict_vrel = strict_updater.verify_signed_release(&signed_rel_v1).unwrap();
    assert!(matches!(
        strict_updater.download_and_verify(&strict_vrel, &dl_dir),
        Err(UpdaterError::Download(_))
    ));
    let mut http_rel = rel.clone();
    http_rel.artifacts[0].url = "http://insecure.example.invalid/setup.exe".into();
    let http_vrel = updater
        .verify_signed_release(&sign_envelope(http_rel, &[&rel_k2]).unwrap())
        .unwrap();
    assert!(matches!(
        updater.download_and_verify(&http_vrel, &dl_dir),
        Err(UpdaterError::Download(_))
    ));

    // 4. Authenticode required on unsigned installer MUST fail cleanly.
    let mut signed_req_rel = rel.clone();
    signed_req_rel.artifacts[0].authenticode_required = true;
    let signed_req_vrel = updater
        .verify_signed_release(&sign_envelope(signed_req_rel, &[&rel_k2]).unwrap())
        .unwrap();
    assert!(matches!(
        updater.verify_installer_file(&signed_req_vrel, &exe_v2),
        Err(UpdaterError::AuthenticodeFailed { .. })
    ));

    // 5. Cross-app manifest inside installer MUST fail (`AppIdMismatch`).
    let wrong_app_exe = tmp.path().join("wrong_app.exe");
    make_synthetic_rsis_exe(
        &wrong_app_exe,
        Some(RsisAppIdentity {
            app_id: "org.prismlauncher.OtherProduct".into(),
            version: "10.1.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        }),
    );
    let (wa_size, wa_hash) = hash_file_sha256(&wrong_app_exe).unwrap();
    let mut wa_rel = rel.clone();
    wa_rel.artifacts[0].size = wa_size;
    wa_rel.artifacts[0].sha256 = wa_hash;
    let wa_vrel = updater
        .verify_signed_release(&sign_envelope(wa_rel, &[&rel_k2]).unwrap())
        .unwrap();
    assert!(matches!(
        updater.verify_installer_file(&wa_vrel, &wrong_app_exe),
        Err(UpdaterError::AppIdMismatch { .. })
    ));

    // 6. Manifest version lying relative to signed release MUST fail (`VersionMismatch`).
    let wrong_ver_exe = tmp.path().join("wrong_ver.exe");
    make_synthetic_rsis_exe(
        &wrong_ver_exe,
        Some(RsisAppIdentity {
            app_id: "org.prismlauncher.PrismLauncher".into(),
            version: "9.9.9".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        }),
    );
    let (wv_size, wv_hash) = hash_file_sha256(&wrong_ver_exe).unwrap();
    let mut wv_rel = rel.clone();
    wv_rel.artifacts[0].size = wv_size;
    wv_rel.artifacts[0].sha256 = wv_hash;
    let wv_vrel = updater
        .verify_signed_release(&sign_envelope(wv_rel, &[&rel_k2]).unwrap())
        .unwrap();
    assert!(matches!(
        updater.verify_installer_file(&wv_vrel, &wrong_ver_exe),
        Err(UpdaterError::VersionMismatch { .. })
    ));

    // 7. verify_signed_release rejects expired metadata, metadata_version rollback, and wrong channel.
    let mut exp_rel = rel.clone();
    exp_rel.expires_unix = 1_600_000_000;
    assert!(matches!(
        updater.verify_signed_release(&sign_envelope(exp_rel, &[&rel_k2]).unwrap()),
        Err(UpdaterError::Metadata(_))
    ));
    let mut low_meta_rel = rel.clone();
    low_meta_rel.metadata_version = 1;
    assert!(matches!(
        updater.verify_signed_release(&sign_envelope(low_meta_rel, &[&rel_k2]).unwrap()),
        Err(UpdaterError::Metadata(_))
    ));
    let mut wrong_ch_rel = rel.clone();
    wrong_ch_rel.channel = "beta".into();
    assert!(matches!(
        updater.verify_signed_release(&sign_envelope(wrong_ch_rel, &[&rel_k2]).unwrap()),
        Err(UpdaterError::Metadata(_))
    ));

    // 8. Codec-agnostic O(1) TLV identity probe works across Zstd AND LZMA solid containers
    //    WITHOUT bundling Zstd/LZMA into rsis-updater, and rejects corrupt/critical TLVs.
    let expected_id = RsisAppIdentity {
        app_id: "org.prismlauncher.PrismLauncher".into(),
        version: "10.1.0".into(),
        authorized_spki_sha256: vec![],
        min_upgrade_version: None,
        allow_downgrade: false,
    };
    for (name, codec) in [
        ("solid_zstd.exe", CompressionMethod::Zstd),
        ("solid_lzma.exe", CompressionMethod::Lzma),
    ] {
        let solid_ok = tmp.path().join(name);
        make_synthetic_solid_rsis_exe_with_codec(&solid_ok, codec, Some(expected_id.clone()), None);
        let solid_id = inspect_installer_identity(&solid_ok).unwrap().unwrap();
        assert_eq!(solid_id.app_id, "org.prismlauncher.PrismLauncher");
        assert_eq!(solid_id.version, "10.1.0");
    }

    // Corrupt TLV payload must be rejected with Container error.
    let solid_bad = tmp.path().join("solid_bad.exe");
    make_synthetic_solid_rsis_exe_with_codec(
        &solid_bad,
        CompressionMethod::Zstd,
        Some(expected_id),
        Some(b"CRIT\x01\x00\x02\x00\x00\x00\xAA\xBB".to_vec()),
    );
    assert!(matches!(
        inspect_installer_identity(&solid_bad),
        Err(UpdaterError::Container(_))
    ));
}

#[test]
fn download_atomic_preserves_existing_file_and_self_copy() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("same.exe");
    let data = b"MZ-identical-payload-bytes";
    fs::write(&src, data).unwrap();
    let (sz, sha) = hash_file_sha256(&src).unwrap();

    let opts = DownloadOptions {
        allow_local_files: true,
        allow_unc_paths: false,
        allow_private_hosts: false,
        timeout_ms: 5_000,
    };
    let url = format!("file:///{}", src.display().to_string().replace('\\', "/"));

    // Copying onto the same path must not truncate src to 0 bytes!
    download_verified_file_with_options(&url, &src, sz, &sha, &opts).unwrap();
    assert_eq!(fs::read(&src).unwrap(), data);

    // Failed download must NOT delete or truncate pre-existing dest_path!
    let wrong_sha = "00".repeat(32);
    assert!(matches!(
        download_verified_file_with_options(&url, &src, sz, &wrong_sha, &opts),
        Err(UpdaterError::HashMismatch { .. })
    ));
    assert_eq!(fs::read(&src).unwrap(), data);

    // write_file_atomic refuses overwrite when overwrite=false
    assert!(write_file_atomic(&src, b"new", false, true).is_err());
    assert_eq!(fs::read(&src).unwrap(), data);

    // Protected DACL on Windows secret files (only current user SID, no inherited Users/Everyone)
    let secret_path = tmp.path().join("secret.key.json");
    write_file_atomic(&secret_path, b"{\"seed\":\"00\"}", false, true).unwrap();
    #[cfg(windows)]
    {
        let out = std::process::Command::new("icacls")
            .arg(&secret_path)
            .output()
            .expect("run icacls");
        assert!(out.status.success());
        let acl_text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !acl_text.contains("(I)"),
            "expected protected non-inherited ACL on secret key file, got:\n{acl_text}"
        );
    }
}

#[cfg(feature = "ffi")]
#[test]
fn updater_c_abi_ffi_roundtrip_rotation_and_exact_error_codes() {
    let tmp = TempDir::new().unwrap();
    let root_k1 = Ed25519SigningKey::from_seed([55u8; 32]);
    let root_k2 = Ed25519SigningKey::from_seed([56u8; 32]);
    let rel_k1 = Ed25519SigningKey::from_seed([66u8; 32]);
    let rel_k2 = Ed25519SigningKey::from_seed([67u8; 32]);

    let exe = tmp.path().join("ffi_v2.exe");
    make_synthetic_rsis_exe(
        &exe,
        Some(RsisAppIdentity {
            app_id: "com.acme.CAbiApp".into(),
            version: "2.0.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        }),
    );
    let (size, sha256) = hash_file_sha256(&exe).unwrap();

    let root_v1 = RootMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "com.acme.CAbiApp".into(),
        version: 1,
        expires_unix: 2_000_000_000,
        root_threshold: 1,
        root_keys: vec![root_k1.public_key().to_hex()],
        release_threshold: 1,
        release_keys: vec![rel_k1.public_key().to_hex()],
        authorized_authenticode_spki_sha256: vec![],
    };
    let root_v2 = RootMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "com.acme.CAbiApp".into(),
        version: 2,
        expires_unix: 2_100_000_000,
        root_threshold: 1,
        root_keys: vec![root_k2.public_key().to_hex()],
        release_threshold: 1,
        release_keys: vec![rel_k2.public_key().to_hex()],
        authorized_authenticode_spki_sha256: vec![],
    };
    let rot_env = sign_envelope(root_v2.clone(), &[&root_k1, &root_k2]).unwrap();
    let rot_arr_c = CString::new(serde_json::to_string(&vec![rot_env]).unwrap()).unwrap();

    let rel = ReleaseMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "com.acme.CAbiApp".into(),
        metadata_version: 5,
        expires_unix: 1_900_000_000,
        channel: "stable".into(),
        version: "2.0.0".into(),
        min_from_version: None,
        allow_downgrade: false,
        notes: None,
        artifacts: vec![ReleaseArtifact {
            arch: "x64".into(),
            url: "https://example.invalid/ffi_v2.exe".into(),
            sha256: sha256.clone(),
            size,
            authenticode_required: false,
            spki_sha256: vec![],
        }],
    };
    let signed_rel_v1 = sign_envelope(rel.clone(), &[&rel_k1]).unwrap();
    let signed_rel_v2 = sign_envelope(rel.clone(), &[&rel_k2]).unwrap();

    let root_v1_c = CString::new(serde_json::to_string(&root_v1).unwrap()).unwrap();
    let root_v2_c = CString::new(serde_json::to_string(&root_v2).unwrap()).unwrap();
    let rel_v1_c = CString::new(serde_json::to_string(&signed_rel_v1).unwrap()).unwrap();
    let rel_v2_c = CString::new(serde_json::to_string(&signed_rel_v2).unwrap()).unwrap();
    let ver_ok = CString::new("1.0.0").unwrap();
    let ver_newer = CString::new("3.0.0").unwrap();
    let arch_c = CString::new("x64").unwrap();
    let ch_stable = CString::new("stable").unwrap();
    let ch_beta = CString::new("beta").unwrap();
    let exe_c = CString::new(exe.display().to_string()).unwrap();

    unsafe {
        // 1. Legacy verify_release_json succeeds with v1 root + v1 release.
        let mut active_root_ptr = null_mut();
        let mut err_ptr = null_mut();
        let rc = rsis_updater_verify_release_json(
            root_v1_c.as_ptr(),
            null(),
            rel_v1_c.as_ptr(),
            ver_ok.as_ptr(),
            1,
            1_700_000_000,
            &mut active_root_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc, RSIS_UPDATER_OK);
        assert!(err_ptr.is_null());
        assert!(!active_root_ptr.is_null());
        let active_s = CStr::from_ptr(active_root_ptr).to_str().unwrap().to_string();
        assert!(active_s.contains("com.acme.CAbiApp"));
        rsis_updater_free_string(active_root_ptr);

        // 2. Extended verify_release_json_ex applies root rotation and returns canonical verified release JSON.
        let mut verified_rel_ptr = null_mut();
        let rc_ex = rsis_updater_verify_release_json_ex(
            root_v1_c.as_ptr(),
            rot_arr_c.as_ptr(),
            rel_v2_c.as_ptr(),
            ver_ok.as_ptr(),
            ch_stable.as_ptr(),
            4,
            1_700_000_000,
            0,
            &mut active_root_ptr,
            &mut verified_rel_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_ex, RSIS_UPDATER_OK);
        let active_v2_s = CStr::from_ptr(active_root_ptr).to_str().unwrap();
        let vrel_s = CStr::from_ptr(verified_rel_ptr).to_str().unwrap();
        assert!(active_v2_s.contains("\"version\":2"));
        assert!(vrel_s.contains("\"channel\":\"stable\""));
        assert!(vrel_s.contains("\"version\":\"2.0.0\""));
        rsis_updater_free_string(active_root_ptr);
        rsis_updater_free_string(verified_rel_ptr);

        // 3. Duplicate JSON key in root JSON rejected with RSIS_UPDATER_ERR_JSON.
        let dup_root_s = serde_json::to_string(&root_v1)
            .unwrap()
            .replace("\"version\":1", "\"version\":1,\"version\":2");
        let dup_root_c = CString::new(dup_root_s).unwrap();
        let rc_dup = rsis_updater_verify_release_json_ex(
            dup_root_c.as_ptr(),
            null(),
            rel_v1_c.as_ptr(),
            ver_ok.as_ptr(),
            ch_stable.as_ptr(),
            1,
            1_700_000_000,
            0,
            &mut active_root_ptr,
            &mut verified_rel_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_dup, RSIS_UPDATER_ERR_JSON);
        assert!(!err_ptr.is_null());
        rsis_updater_free_string(err_ptr);

        // 4. Invalid UTF-8 in root_updates_json populates out_error.
        let bad_utf8: [u8; 2] = [0xFF, 0x00];
        let rc_utf8 = rsis_updater_verify_release_json(
            root_v1_c.as_ptr(),
            bad_utf8.as_ptr().cast(),
            rel_v1_c.as_ptr(),
            ver_ok.as_ptr(),
            1,
            1_700_000_000,
            &mut active_root_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_utf8, RSIS_UPDATER_ERR_INVALID_ARG);
        assert!(!err_ptr.is_null());
        rsis_updater_free_string(err_ptr);

        // 5. Legacy verify_installer_file enforces Authenticode by default and rejects unsigned.
        let mut verified_ptr = null_mut();
        let rc_leg_unsig = rsis_updater_verify_installer_file(
            root_v1_c.as_ptr(),
            rel_v1_c.as_ptr(),
            exe_c.as_ptr(),
            ver_ok.as_ptr(),
            arch_c.as_ptr(),
            1_700_000_000,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_leg_unsig, RSIS_UPDATER_ERR_AUTHENTICODE);
        assert!(!err_ptr.is_null());
        rsis_updater_free_string(err_ptr);

        // 6. Extended verify_installer_file_ex succeeds with explicit RSIS_UPDATER_FLAG_ALLOW_UNSIGNED.
        let rc2 = rsis_updater_verify_installer_file_ex(
            root_v2_c.as_ptr(),
            rel_v2_c.as_ptr(),
            exe_c.as_ptr(),
            ver_ok.as_ptr(),
            arch_c.as_ptr(),
            ch_stable.as_ptr(),
            5,
            1_700_000_000,
            RSIS_UPDATER_FLAG_ALLOW_UNSIGNED,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc2, RSIS_UPDATER_OK);
        assert!(!verified_ptr.is_null());
        let v_json = CStr::from_ptr(verified_ptr).to_str().unwrap();
        assert!(v_json.contains("\"version\":\"2.0.0\""));
        rsis_updater_free_string(verified_ptr);

        // 7. Unknown flag bits rejected with RSIS_UPDATER_ERR_INVALID_ARG.
        let rc_flag = rsis_updater_verify_installer_file_ex(
            root_v2_c.as_ptr(),
            rel_v2_c.as_ptr(),
            exe_c.as_ptr(),
            ver_ok.as_ptr(),
            arch_c.as_ptr(),
            ch_stable.as_ptr(),
            1,
            1_700_000_000,
            0x8000_0000,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_flag, RSIS_UPDATER_ERR_INVALID_ARG);
        rsis_updater_free_string(err_ptr);

        // 8. RSIS_UPDATER_FLAG_REQUIRE_PINNED_SPKI rejects root with empty SPKI list.
        let rc_pin_req = rsis_updater_verify_installer_file_ex(
            root_v2_c.as_ptr(),
            rel_v2_c.as_ptr(),
            exe_c.as_ptr(),
            ver_ok.as_ptr(),
            arch_c.as_ptr(),
            ch_stable.as_ptr(),
            1,
            1_700_000_000,
            RSIS_UPDATER_FLAG_ALLOW_UNSIGNED | RSIS_UPDATER_FLAG_REQUIRE_PINNED_SPKI,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_pin_req, RSIS_UPDATER_ERR_INVALID_ARG);
        rsis_updater_free_string(err_ptr);

        // 9. min_metadata_version floor enforced in verify_installer_file_ex.
        let rc_meta_floor = rsis_updater_verify_installer_file_ex(
            root_v2_c.as_ptr(),
            rel_v2_c.as_ptr(),
            exe_c.as_ptr(),
            ver_ok.as_ptr(),
            arch_c.as_ptr(),
            ch_stable.as_ptr(),
            6,
            1_700_000_000,
            RSIS_UPDATER_FLAG_ALLOW_UNSIGNED,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_meta_floor, RSIS_UPDATER_ERR_METADATA);
        rsis_updater_free_string(err_ptr);

        // 10. Channel mismatch returns exact RSIS_UPDATER_ERR_CHANNEL (13).
        let rc_ch = rsis_updater_verify_installer_file_ex(
            root_v2_c.as_ptr(),
            rel_v2_c.as_ptr(),
            exe_c.as_ptr(),
            ver_ok.as_ptr(),
            arch_c.as_ptr(),
            ch_beta.as_ptr(),
            1,
            1_700_000_000,
            RSIS_UPDATER_FLAG_ALLOW_UNSIGNED,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_ch, RSIS_UPDATER_ERR_CHANNEL);
        rsis_updater_free_string(err_ptr);

        // 11. Downgrade returns EXACT RSIS_UPDATER_ERR_DOWNGRADE (8).
        let rc_down = rsis_updater_verify_installer_file_ex(
            root_v2_c.as_ptr(),
            rel_v2_c.as_ptr(),
            exe_c.as_ptr(),
            ver_newer.as_ptr(),
            arch_c.as_ptr(),
            ch_stable.as_ptr(),
            1,
            1_700_000_000,
            RSIS_UPDATER_FLAG_ALLOW_UNSIGNED,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_down, RSIS_UPDATER_ERR_DOWNGRADE);
        assert!(!err_ptr.is_null());
        rsis_updater_free_string(err_ptr);

        // 12. Delegated allow_downgrade=true still blocked without local flag, allowed with flag.
        let mut dg_rel = rel.clone();
        dg_rel.allow_downgrade = true;
        let dg_rel_c = CString::new(
            serde_json::to_string(&sign_envelope(dg_rel, &[&rel_k2]).unwrap()).unwrap(),
        )
        .unwrap();
        let rc_dg_block = rsis_updater_verify_installer_file_ex(
            root_v2_c.as_ptr(),
            dg_rel_c.as_ptr(),
            exe_c.as_ptr(),
            ver_newer.as_ptr(),
            arch_c.as_ptr(),
            ch_stable.as_ptr(),
            1,
            1_700_000_000,
            RSIS_UPDATER_FLAG_ALLOW_UNSIGNED,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_dg_block, RSIS_UPDATER_ERR_DOWNGRADE);
        rsis_updater_free_string(err_ptr);

        let rc_dg_ok = rsis_updater_verify_installer_file_ex(
            root_v2_c.as_ptr(),
            dg_rel_c.as_ptr(),
            exe_c.as_ptr(),
            ver_newer.as_ptr(),
            arch_c.as_ptr(),
            ch_stable.as_ptr(),
            1,
            1_700_000_000,
            RSIS_UPDATER_FLAG_ALLOW_UNSIGNED | RSIS_UPDATER_FLAG_ALLOW_DOWNGRADE,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_dg_ok, RSIS_UPDATER_OK);
        rsis_updater_free_string(verified_ptr);

        // 13. C ABI inspect_installer returns JSON containing app_id and version.
        let mut insp_ptr = null_mut();
        let rc_insp = rsis_updater_inspect_installer(exe_c.as_ptr(), &mut insp_ptr, &mut err_ptr);
        assert_eq!(rc_insp, RSIS_UPDATER_OK);
        assert!(!insp_ptr.is_null());
        let insp_s = CStr::from_ptr(insp_ptr).to_str().unwrap();
        assert!(insp_s.contains("com.acme.CAbiApp"));
        rsis_updater_free_string(insp_ptr);

        // 14. Authenticode-required unsigned installer fails with RSIS_UPDATER_ERR_AUTHENTICODE.
        let mut auth_rel = rel.clone();
        auth_rel.artifacts[0].authenticode_required = true;
        let auth_rel_c = CString::new(
            serde_json::to_string(&sign_envelope(auth_rel, &[&rel_k2]).unwrap()).unwrap(),
        )
        .unwrap();
        let rc_auth = rsis_updater_verify_installer_file_ex(
            root_v2_c.as_ptr(),
            auth_rel_c.as_ptr(),
            exe_c.as_ptr(),
            ver_ok.as_ptr(),
            arch_c.as_ptr(),
            ch_stable.as_ptr(),
            1,
            1_700_000_000,
            RSIS_UPDATER_FLAG_ALLOW_UNSIGNED,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_auth, RSIS_UPDATER_ERR_AUTHENTICODE);
        rsis_updater_free_string(err_ptr);

        // 15. Tampered file fails with RSIS_UPDATER_ERR_HASH_MISMATCH.
        let mut bytes = fs::read(&exe).unwrap();
        bytes[10] ^= 0xFF;
        let bad_exe = tmp.path().join("bad_hash.exe");
        fs::write(&bad_exe, &bytes).unwrap();
        let bad_c = CString::new(bad_exe.display().to_string()).unwrap();
        let rc_hash = rsis_updater_verify_installer_file_ex(
            root_v2_c.as_ptr(),
            rel_v2_c.as_ptr(),
            bad_c.as_ptr(),
            ver_ok.as_ptr(),
            arch_c.as_ptr(),
            ch_stable.as_ptr(),
            1,
            1_700_000_000,
            RSIS_UPDATER_FLAG_ALLOW_UNSIGNED,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_hash, RSIS_UPDATER_ERR_HASH_MISMATCH);
        rsis_updater_free_string(err_ptr);

        // 16. Cross-app installer fails with RSIS_UPDATER_ERR_APP_ID.
        let wrong_exe = tmp.path().join("wrong_id_ffi.exe");
        make_synthetic_rsis_exe(
            &wrong_exe,
            Some(RsisAppIdentity {
                app_id: "com.acme.WrongId".into(),
                version: "2.0.0".into(),
                authorized_spki_sha256: vec![],
                min_upgrade_version: None,
                allow_downgrade: false,
            }),
        );
        let (ws, wh) = hash_file_sha256(&wrong_exe).unwrap();
        let mut wrong_rel = rel;
        wrong_rel.artifacts[0].size = ws;
        wrong_rel.artifacts[0].sha256 = wh;
        let wrong_rel_c = CString::new(
            serde_json::to_string(&sign_envelope(wrong_rel, &[&rel_k2]).unwrap()).unwrap(),
        )
        .unwrap();
        let wrong_c = CString::new(wrong_exe.display().to_string()).unwrap();
        let rc_app = rsis_updater_verify_installer_file_ex(
            root_v2_c.as_ptr(),
            wrong_rel_c.as_ptr(),
            wrong_c.as_ptr(),
            ver_ok.as_ptr(),
            arch_c.as_ptr(),
            ch_stable.as_ptr(),
            1,
            1_700_000_000,
            RSIS_UPDATER_FLAG_ALLOW_UNSIGNED,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_app, RSIS_UPDATER_ERR_APP_ID);
        rsis_updater_free_string(err_ptr);

        // 17. Opaque handle C ABI retains FILE_SHARE_READ lock until rsis_updater_free_verified.
        let mut handle_ptr = null_mut();
        let rc_h = rsis_updater_verify_installer_handle(
            root_v2_c.as_ptr(),
            rel_v2_c.as_ptr(),
            exe_c.as_ptr(),
            ver_ok.as_ptr(),
            arch_c.as_ptr(),
            ch_stable.as_ptr(),
            5,
            1_700_000_000,
            RSIS_UPDATER_FLAG_ALLOW_UNSIGNED,
            &mut handle_ptr,
            &mut verified_ptr,
            &mut err_ptr,
        );
        assert_eq!(rc_h, RSIS_UPDATER_OK);
        assert!(!handle_ptr.is_null());
        assert!(!verified_ptr.is_null());
        rsis_updater_free_string(verified_ptr);
        #[cfg(windows)]
        {
            assert!(
                fs::OpenOptions::new().write(true).open(&exe).is_err(),
                "opaque handle must keep FILE_SHARE_READ lock alive"
            );
        }
        // Null handle rejected cleanly by launch_handle.
        assert_eq!(
            rsis_updater_launch_handle(null(), 0, 0, null_mut(), &mut err_ptr),
            RSIS_UPDATER_ERR_INVALID_ARG
        );
        rsis_updater_free_string(err_ptr);
        rsis_updater_free_verified(handle_ptr);
        #[cfg(windows)]
        {
            assert!(
                fs::OpenOptions::new().write(true).open(&exe).is_ok(),
                "lock must be released after rsis_updater_free_verified"
            );
        }
    }
}

#[cfg(windows)]
#[test]
fn updater_authenticode_winverifytrust_spki_pinning_and_launch_verified() {
    let (path, rep) = find_signed_windows_binary();
    assert_eq!(rep.spki_sha256.len(), 64);
    assert_eq!(rep.cert_sha256.len(), 64);
    assert_ne!(rep.spki_sha256, rep.cert_sha256);

    // 1-byte tampered copy must fail WinVerifyTrust (and never leave win32_status == 0).
    let tmp = TempDir::new().unwrap();
    let mut data = fs::read(&path).unwrap();
    let mid = data.len() / 2;
    data[mid] ^= 0x01;
    let tampered = tmp.path().join("tampered_sys.exe");
    fs::write(&tampered, &data).unwrap();
    let bad = verify_authenticode_file_with_options(
        &tampered,
        &AuthenticodeOptions {
            offline_revocation_cache_only: true,
        },
    );
    assert!(!bad.signed);
    assert!(!bad.unsigned);
    assert_ne!(bad.win32_status, 0);

    // Verify SPKI pinning match & mismatch against real signed binary (even before RSISPAK check).
    let root_k = Ed25519SigningKey::from_seed([81u8; 32]);
    let rel_k = Ed25519SigningKey::from_seed([82u8; 32]);
    let (bin_size, bin_sha) = hash_file_sha256(Path::new(&path)).unwrap();

    let matching_root = RootMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "com.microsoft.TestPin".into(),
        version: 1,
        expires_unix: 2_000_000_000,
        root_threshold: 1,
        root_keys: vec![root_k.public_key().to_hex()],
        release_threshold: 1,
        release_keys: vec![rel_k.public_key().to_hex()],
        authorized_authenticode_spki_sha256: vec![rep.spki_sha256.clone()],
    };
    let wrong_spki_root = RootMetadata {
        authorized_authenticode_spki_sha256: vec!["ff".repeat(32)],
        ..matching_root.clone()
    };
    let rel = ReleaseMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "com.microsoft.TestPin".into(),
        metadata_version: 1,
        expires_unix: 1_900_000_000,
        channel: "stable".into(),
        version: "1.0.0".into(),
        min_from_version: None,
        allow_downgrade: false,
        notes: None,
        artifacts: vec![ReleaseArtifact {
            arch: "x64".into(),
            url: "https://example.invalid/sys.exe".into(),
            sha256: bin_sha.clone(),
            size: bin_size,
            authenticode_required: true,
            spki_sha256: vec![],
        }],
    };
    let up_match = RsisUpdater::new(matching_root, "0.1.0", "x64")
        .unwrap()
        .with_now_unix(1_700_000_000)
        .with_offline_revocation_cache_only(true);
    let signed_rel = sign_envelope(rel, &[&rel_k]).unwrap();
    let vrel_match = up_match.verify_signed_release(&signed_rel).unwrap();
    // Matching SPKI passes Authenticode + SPKI pinning and proceeds to RSISPAK container check.
    assert!(matches!(
        up_match.verify_installer_file(&vrel_match, Path::new(&path)),
        Err(UpdaterError::Container(_))
    ));

    // Mismatched SPKI fails specifically with PublisherUnauthorized.
    let up_mismatch = RsisUpdater::new(wrong_spki_root, "0.1.0", "x64")
        .unwrap()
        .with_now_unix(1_700_000_000)
        .with_offline_revocation_cache_only(true);
    let vrel_mismatch = up_mismatch.verify_signed_release(&signed_rel).unwrap();
    assert!(matches!(
        up_mismatch.verify_installer_file(&vrel_mismatch, Path::new(&path)),
        Err(UpdaterError::PublisherUnauthorized { .. })
    ));

    // Real rsis_updater_launch_verified on a benign signed Windows utility (`hostname.exe`)
    // verifies SHA-256 on a FILE_SHARE_READ handle and executes while holding the lock.
    #[cfg(feature = "ffi")]
    {
        let hostname_path = Path::new(r"C:\Windows\System32\hostname.exe");
        if hostname_path.is_file() {
            let (_, hn_sha) = hash_file_sha256(hostname_path).unwrap();
            let hn_c = CString::new(hostname_path.display().to_string()).unwrap();
            let sha_c = CString::new(hn_sha.clone()).unwrap();
            let bare_c = CString::new("hostname.exe").unwrap();
            let wrong_sha_c = CString::new("00".repeat(32)).unwrap();
            let mut exit_code: u32 = 999;
            let mut err_ptr = null_mut();
            unsafe {
                assert_eq!(
                    rsis_updater_launch_verified(
                        hn_c.as_ptr(),
                        sha_c.as_ptr(),
                        0,
                        1,
                        &mut exit_code,
                        &mut err_ptr
                    ),
                    RSIS_UPDATER_OK
                );
                assert_eq!(exit_code, 0);
                assert!(err_ptr.is_null());

                // Bare relative filename rejected
                assert_eq!(
                    rsis_updater_launch_verified(
                        bare_c.as_ptr(),
                        sha_c.as_ptr(),
                        0,
                        1,
                        &mut exit_code,
                        &mut err_ptr
                    ),
                    RSIS_UPDATER_ERR_INVALID_ARG
                );
                rsis_updater_free_string(err_ptr);

                // Wrong SHA-256 rejected
                assert_eq!(
                    rsis_updater_launch_verified(
                        hn_c.as_ptr(),
                        wrong_sha_c.as_ptr(),
                        0,
                        1,
                        &mut exit_code,
                        &mut err_ptr
                    ),
                    RSIS_UPDATER_ERR_HASH_MISMATCH
                );
                rsis_updater_free_string(err_ptr);
            }
        }
    }
}

#[test]
fn repro_security_findings_all_fixed() {
    let tmp = TempDir::new().unwrap();
    let root_k = Ed25519SigningKey::from_seed([71u8; 32]);
    let rel_k = Ed25519SigningKey::from_seed([72u8; 32]);
    let pinned_spki = "aa".repeat(32);

    let exe = tmp.path().join("repro.exe");
    make_synthetic_rsis_exe(
        &exe,
        Some(RsisAppIdentity {
            app_id: "com.acme.ReproApp".into(),
            version: "1.0.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        }),
    );
    let (exe_size, exe_sha) = hash_file_sha256(&exe).unwrap();

    // High #2: delegated ReleaseMetadata sets authenticode_required=false while root pins SPKI.
    let pinned_root = RootMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "com.acme.ReproApp".into(),
        version: 1,
        expires_unix: 2_000_000_000,
        root_threshold: 1,
        root_keys: vec![root_k.public_key().to_hex()],
        release_threshold: 1,
        release_keys: vec![rel_k.public_key().to_hex()],
        authorized_authenticode_spki_sha256: vec![pinned_spki],
    };
    let rel_disable_auth = ReleaseMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "com.acme.ReproApp".into(),
        metadata_version: 1,
        expires_unix: 1_900_000_000,
        channel: "stable".into(),
        version: "1.0.0".into(),
        min_from_version: None,
        allow_downgrade: false,
        notes: None,
        artifacts: vec![ReleaseArtifact {
            arch: "x64".into(),
            url: "https://example.invalid/repro.exe".into(),
            sha256: exe_sha.clone(),
            size: exe_size,
            authenticode_required: false,
            spki_sha256: vec![],
        }],
    };
    // Even with with_require_authenticode(false), pinned root SPKI rejects authenticode_required=false
    // immediately at signed-release verification AND rejects unsigned binaries at file verification.
    let updater_pinned = RsisUpdater::new(pinned_root.clone(), "0.9.0", "x64")
        .unwrap()
        .with_now_unix(1_700_000_000)
        .with_require_authenticode(false);
    assert!(updater_pinned
        .verify_signed_release(&sign_envelope(rel_disable_auth.clone(), &[&rel_k]).unwrap())
        .is_err());

    let mut rel_require_auth = rel_disable_auth.clone();
    rel_require_auth.artifacts[0].authenticode_required = true;
    let vrel_require_auth = updater_pinned
        .verify_signed_release(&sign_envelope(rel_require_auth, &[&rel_k]).unwrap())
        .unwrap();
    assert!(matches!(
        updater_pinned.verify_installer_file(&vrel_require_auth, &exe),
        Err(UpdaterError::AuthenticodeFailed { .. })
    ));

    // High #4: download_verified_file rejects file:/// and schemeless local paths by default.
    let file_url = format!("file:///{}", exe.display().to_string().replace('\\', "/"));
    let dl_dest = tmp.path().join("dl_blocked.exe");
    assert!(download_verified_file(&file_url, &dl_dest, exe_size, &exe_sha).is_err());
    assert!(download_verified_file(&exe.display().to_string(), &dl_dest, exe_size, &exe_sha).is_err());

    // High #6: channel mismatch (nightly served to stable updater) rejected.
    let unpinned_root = RootMetadata {
        authorized_authenticode_spki_sha256: vec![],
        ..pinned_root.clone()
    };
    let updater_stable = RsisUpdater::new(unpinned_root.clone(), "0.9.0", "x64")
        .unwrap()
        .with_now_unix(1_700_000_000)
        .with_require_authenticode(false);
    let mut nightly_rel = rel_disable_auth.clone();
    nightly_rel.channel = "nightly".into();
    let nightly_env = sign_envelope(nightly_rel, &[&rel_k]).unwrap();
    assert!(updater_stable.verify_release(&nightly_env).is_err());

    // High #7: delegated allow_downgrade=true rejected without local opt-in.
    let updater_newer = RsisUpdater::new(unpinned_root.clone(), "2.0.0", "x64")
        .unwrap()
        .with_now_unix(1_700_000_000)
        .with_require_authenticode(false);
    let mut downgrade_rel = rel_disable_auth.clone();
    downgrade_rel.allow_downgrade = true;
    let downgrade_env = sign_envelope(downgrade_rel, &[&rel_k]).unwrap();
    assert!(updater_newer.verify_release(&downgrade_env).is_err());

    // Medium #9: partially empty RsisAppIdentity (empty app_id or empty version) rejected.
    let empty_id_exe = tmp.path().join("empty_id.exe");
    make_synthetic_rsis_exe(
        &empty_id_exe,
        Some(RsisAppIdentity {
            app_id: String::new(),
            version: "1.0.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        }),
    );
    let (ei_size, ei_sha) = hash_file_sha256(&empty_id_exe).unwrap();
    let mut ei_rel = rel_disable_auth.clone();
    ei_rel.artifacts[0].size = ei_size;
    ei_rel.artifacts[0].sha256 = ei_sha;
    let ei_vrel = updater_stable
        .verify_signed_release(&sign_envelope(ei_rel, &[&rel_k]).unwrap())
        .unwrap();
    assert!(updater_stable.verify_installer_file(&ei_vrel, &empty_id_exe).is_err());

    let empty_ver_exe = tmp.path().join("empty_ver.exe");
    make_synthetic_rsis_exe(
        &empty_ver_exe,
        Some(RsisAppIdentity {
            app_id: "com.acme.ReproApp".into(),
            version: String::new(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        }),
    );
    let (ev_size, ev_sha) = hash_file_sha256(&empty_ver_exe).unwrap();
    let mut ev_rel = rel_disable_auth.clone();
    ev_rel.artifacts[0].size = ev_size;
    ev_rel.artifacts[0].sha256 = ev_sha;
    let ev_vrel = updater_stable
        .verify_signed_release(&sign_envelope(ev_rel, &[&rel_k]).unwrap())
        .unwrap();
    assert!(updater_stable.verify_installer_file(&ev_vrel, &empty_ver_exe).is_err());

    // Medium #13: unknown architecture and traversal arch rejected.
    assert!(RsisUpdater::new(unpinned_root.clone(), "0.9.0", "win64").is_err());
    assert!(RsisUpdater::new(unpinned_root, "0.9.0", "../../evil").is_err());

    // Low #18: rsis_updater_launch_verified rejects non-strict hex containing colons.
    #[cfg(feature = "ffi")]
    {
        let colon_sha = exe_sha
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        let exe_c = CString::new(exe.display().to_string()).unwrap();
        let colon_c = CString::new(colon_sha).unwrap();
        let mut err_ptr = null_mut();
        unsafe {
            let rc = rsis_updater_launch_verified(
                exe_c.as_ptr(),
                colon_c.as_ptr(),
                0,
                0,
                null_mut(),
                &mut err_ptr,
            );
            assert_eq!(rc, RSIS_UPDATER_ERR_INVALID_ARG);
            assert!(!err_ptr.is_null());
            rsis_updater_free_string(err_ptr);
        }
    }
}

#[test]
fn audit_regressions_upd_001_002_003_004_cli_008() {
    use rsis_updater::{
        open_pinned_read_file, validate_artifact_url,
    };

    let tmp = TempDir::new().unwrap();

    // UPD-001: SSRF filter blocks non-canonical IPv4 literals (hex/octal/integer/short),
    // IPv6 NAT64 / IPv4-compatible / loopback / ULA / link-local, and enforces on initial URL.
    let ssrf_dest = tmp.path().join("ssrf_blocked.exe");
    let dummy_sha = "00".repeat(32);
    for blocked in [
        "https://0x7f000001/setup.exe",
        "https://2130706433/setup.exe",
        "https://0177.0.0.1/setup.exe",
        "https://127.1/setup.exe",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/setup.exe",
        "https://100.64.0.1/setup.exe",
        "https://[::1]/setup.exe",
        "https://[::ffff:127.0.0.1]/setup.exe",
        "https://[::127.0.0.1]/setup.exe",
        "https://[64:ff9b::169.254.169.254]/setup.exe",
        "https://[fe80::1]/setup.exe",
        "https://[fc00::1]/setup.exe",
        "https://localhost/setup.exe",
    ] {
        assert!(
            matches!(
                download_verified_file(blocked, &ssrf_dest, 1024, &dummy_sha),
                Err(UpdaterError::Download(_))
            ),
            "UPD-001: SSRF host must be blocked by default before network/FS access: {blocked}"
        );
    }

    // UPD-002: Multi-byte UTF-8 URL shorter than/straddling byte 7 must NEVER panic!
    let utf8_url = "https://пример.рф/обновление.exe";
    let _ = validate_artifact_url(utf8_url, false);
    let short_utf8 = "🎉🚀🔥";
    assert!(
        download_verified_file_with_options(
            short_utf8,
            &tmp.path().join("out.exe"),
            10,
            &dummy_sha,
            &DownloadOptions {
                allow_local_files: true,
                allow_unc_paths: false,
                allow_private_hosts: false,
                timeout_ms: 1000,
            },
        )
        .is_err()
    );

    // UPD-003: Non-PE file (even with embedded RSISPAK bytes) rejected by inspect_installer_file
    // and require_pinned_spki enforced during verify_signed_release.
    let non_pe = tmp.path().join("fake_not_pe.exe");
    fs::write(&non_pe, b"NOT_A_PE_HEADER_AT_ALL_0123456789").unwrap();
    assert!(
        inspect_installer_file(&non_pe).is_err(),
        "UPD-003: non-PE binary must be rejected by inspect_installer_file"
    );

    let root_k = Ed25519SigningKey::from_seed([91u8; 32]);
    let rel_k = Ed25519SigningKey::from_seed([92u8; 32]);
    let unpinned_root = RootMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "com.acme.Upd003".into(),
        version: 1,
        expires_unix: 2_000_000_000,
        root_threshold: 1,
        root_keys: vec![root_k.public_key().to_hex()],
        release_threshold: 1,
        release_keys: vec![rel_k.public_key().to_hex()],
        authorized_authenticode_spki_sha256: vec![],
    };
    let rel = ReleaseMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "com.acme.Upd003".into(),
        channel: "stable".into(),
        metadata_version: 1,
        version: "2.0.0".into(),
        expires_unix: 2_000_000_000,
        min_from_version: None,
        allow_downgrade: false,
        notes: None,
        artifacts: vec![ReleaseArtifact {
            arch: "x64".into(),
            url: "https://downloads.example.com/app.exe".into(),
            size: 1024,
            sha256: "22".repeat(32),
            authenticode_required: true,
            spki_sha256: vec![],
        }],
    };
    let env = sign_envelope(rel, &[&rel_k]).unwrap();
    let updater_pin_req = RsisUpdater::new(unpinned_root, "1.0.0", "x64")
        .unwrap()
        .with_now_unix(1_700_000_100)
        .with_require_pinned_spki(true);
    assert!(
        matches!(
            updater_pin_req.verify_signed_release(&env),
            Err(UpdaterError::InvalidConfig(_))
        ),
        "UPD-003: require_pinned_spki must reject empty root SPKI in verify_signed_release"
    );

    // UPD-004 & CLI-008: open_pinned_read_file accepts canonical `\\?\<drive>:\...` paths on Windows,
    // and InstallerInspection exposes `pe_machine` and `pe_arch` from the pinned handle.
    let valid_exe = tmp.path().join("arch_x64.exe");
    make_synthetic_rsis_exe(
        &valid_exe,
        Some(RsisAppIdentity {
            app_id: "com.acme.Cli008".into(),
            version: "1.0.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        }),
    );
    #[cfg(windows)]
    {
        let canon = fs::canonicalize(&valid_exe).unwrap();
        assert!(
            canon.to_string_lossy().starts_with(r"\\?\"),
            "std::fs::canonicalize returns \\\\?\\ prefix on Windows"
        );
        let (_f, opened_canon) =
            open_pinned_read_file(&canon).expect("UPD-004: \\\\?\\drive:\\ path must be accepted");
        assert!(opened_canon.is_absolute());
    }
    let insp = inspect_installer_file(&valid_exe).expect("inspect valid x64 PE");
    assert_eq!(insp.pe_machine, 0x8664, "CLI-008: AMD64 PE machine word");
    assert_eq!(insp.pe_arch.as_deref(), Some("x64"), "CLI-008: canonical pe_arch");
}

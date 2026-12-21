//! End-to-end Rust API and C99 ABI (`ffi`) tests for `rsis-updater`:
//! - TUF root chain rotation, release verification, channel binding, rollback & freeze protection
//! - HTTPS-only defaults, explicit local-file opt-in, UNC/device rejection, atomic staging
//! - Solid and non-solid `RSISPAK` v1 container SHA-256 + non-empty `RsisAppIdentity` checks
//! - Real Windows Authenticode (`WinVerifyTrust` with `h_file` + whole-chain revocation) + SPKI pinning
//! - Handle-locked `VerifiedInstaller` preventing concurrent write/delete/rename across launch
//! - C ABI (`rsis_updater_*` and `rsis_updater_*_ex`) roundtrip, canonical JSON, and exact error codes

use std::ffi::{CStr, CString};
use std::fs;
use std::path::Path;
use std::ptr::{null, null_mut};

use rsis_core::compress::{CompressOptions, CompressionMethod};
use rsis_core::identity::RsisAppIdentity;
use rsis_core::pak::{
    align_up_512, encode_asset_table, AssetLocation, RsisPakHeader, RustSha256, Sha256Sink,
    FLAG_SOLID, RSISPAK_HEADER_SIZE, RSISPAK_VERSION,
};
use rsis_core::update::{
    sign_envelope, ReleaseArtifact, ReleaseMetadata, RootMetadata, UPDATE_METADATA_SPEC_VERSION,
};
use rsis_core::vm::RsisManifest;
use rsis_updater::ffi::{
    rsis_updater_free_string, rsis_updater_inspect_installer, rsis_updater_launch_verified,
    rsis_updater_verify_installer_file, rsis_updater_verify_installer_file_ex,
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
    DownloadOptions, Ed25519SigningKey, RsisUpdater, UpdaterError,
};
use tempfile::TempDir;

/// Synthesize a valid PE-prefixed `RSISPAK` v1 executable carrying `identity` inside `RsisManifest`
/// (with real `header_sha256` and `body_sha256`) for isolated `rsis-updater` testing.
fn make_synthetic_rsis_exe(path: &Path, identity: Option<RsisAppIdentity>) {
    let manifest = RsisManifest {
        identity,
        ..RsisManifest::default()
    };
    let manifest_bytes = manifest.encode();

    let mut exe = vec![0u8; 512];
    exe[0..2].copy_from_slice(b"MZ");

    let overlay_offset = align_up_512(exe.len() as u64).unwrap();
    exe.resize(overlay_offset as usize, 0);

    let asset_table = encode_asset_table(&[] as &[AssetLocation]);
    let manifest_len = manifest_bytes.len() as u32;
    let asset_table_offset = (RSISPAK_HEADER_SIZE as u64) + (manifest_bytes.len() as u64);
    let overlay_size = asset_table_offset + (asset_table.len() as u64);

    let mut body_hasher = RustSha256::new();
    body_hasher.update(&manifest_bytes);
    body_hasher.update(&asset_table);
    let body_sha256 = body_hasher.finalize();

    let hdr = RsisPakHeader {
        version: RSISPAK_VERSION,
        header_size: RSISPAK_HEADER_SIZE as u16,
        flags: 0,
        codec: CompressionMethod::None,
        manifest_uncompressed_len: manifest_len,
        overlay_size,
        manifest_stored_len: manifest_bytes.len() as u64,
        asset_table_offset,
        asset_count: 0,
        uncompressed_total_size: manifest_bytes.len() as u64,
        body_sha256,
        header_sha256: [0u8; 32],
    };
    let hdr_bytes = hdr.to_le_bytes_with_hasher(RustSha256::new()).unwrap();

    exe.extend_from_slice(&hdr_bytes);
    exe.extend_from_slice(&manifest_bytes);
    exe.extend_from_slice(&asset_table);

    fs::write(path, &exe).expect("write synthetic RSIS exe");
}

/// Synthesize a valid PE-prefixed **solid** `RSISPAK` v1 executable (Zstd-compressed solid stream).
fn make_synthetic_solid_rsis_exe(
    path: &Path,
    identity: Option<RsisAppIdentity>,
    override_entry0_len: Option<u64>,
) {
    use std::io::Write;
    let manifest = RsisManifest {
        identity,
        ..RsisManifest::default()
    };
    let manifest_bytes = manifest.encode();

    let mut solid_payload = Vec::new();
    let entry0_len = override_entry0_len.unwrap_or(manifest_bytes.len() as u64);
    solid_payload.extend_from_slice(&entry0_len.to_le_bytes());
    solid_payload.extend_from_slice(&manifest_bytes);

    let mut compressed = Vec::new();
    {
        let opts = CompressOptions::zstd(1);
        let mut enc =
            rsis_core::compress::StreamEncoder::new(&mut compressed, &opts).expect("zstd solid encoder");
        enc.write_all(&solid_payload).unwrap();
        enc.finish().unwrap();
    }

    let mut exe = vec![0u8; 512];
    exe[0..2].copy_from_slice(b"MZ");

    let overlay_offset = align_up_512(exe.len() as u64).unwrap();
    exe.resize(overlay_offset as usize, 0);

    let asset_table = encode_asset_table(&[] as &[AssetLocation]);
    let manifest_len = manifest_bytes.len() as u32;
    let asset_table_offset = (RSISPAK_HEADER_SIZE as u64) + (compressed.len() as u64);
    let overlay_size = asset_table_offset + (asset_table.len() as u64);

    let mut body_hasher = RustSha256::new();
    body_hasher.update(&compressed);
    body_hasher.update(&asset_table);
    let body_sha256 = body_hasher.finalize();

    let hdr = RsisPakHeader {
        version: RSISPAK_VERSION,
        header_size: RSISPAK_HEADER_SIZE as u16,
        flags: FLAG_SOLID,
        codec: CompressionMethod::Zstd,
        manifest_uncompressed_len: manifest_len,
        overlay_size,
        manifest_stored_len: 0,
        asset_table_offset,
        asset_count: 0,
        uncompressed_total_size: manifest_bytes.len() as u64,
        body_sha256,
        header_sha256: [0u8; 32],
    };
    let hdr_bytes = hdr.to_le_bytes_with_hasher(RustSha256::new()).unwrap();

    exe.extend_from_slice(&hdr_bytes);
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
    assert_eq!(verified.app_id, "org.prismlauncher.PrismLauncher");
    assert_eq!(verified.version, "10.1.0");
    assert_eq!(verified.sha256, v2_sha256);
    assert!(verified.path.is_file());

    // On Windows, VerifiedInstaller holds a FILE_SHARE_READ lock preventing write/delete/rename.
    #[cfg(windows)]
    {
        assert!(fs::OpenOptions::new().write(true).open(&verified.path).is_err());
        assert!(fs::remove_file(&verified.path).is_err());
        assert!(fs::rename(&verified.path, dl_dir.join("renamed.exe")).is_err());
    }
    drop(verified);

    // 3. Default updater rejects local file:// URLs and insecure http:// URLs.
    let strict_updater = RsisUpdater::new(root_v1.clone(), "10.0.0", "x64")
        .unwrap()
        .with_now_unix(1_700_000_000);
    assert!(matches!(
        strict_updater.download_and_verify(&rel, &dl_dir),
        Err(UpdaterError::Download(_))
    ));
    let mut http_rel = rel.clone();
    http_rel.artifacts[0].url = "http://insecure.example.invalid/setup.exe".into();
    assert!(matches!(
        updater.download_and_verify(&http_rel, &dl_dir),
        Err(UpdaterError::Download(_))
    ));

    // 4. Authenticode required on unsigned installer MUST fail cleanly.
    let mut signed_req_rel = rel.clone();
    signed_req_rel.artifacts[0].authenticode_required = true;
    assert!(matches!(
        updater.verify_installer_file(&signed_req_rel, &exe_v2),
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
    assert!(matches!(
        updater.verify_installer_file(&wa_rel, &wrong_app_exe),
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
    assert!(matches!(
        updater.verify_installer_file(&wv_rel, &wrong_ver_exe),
        Err(UpdaterError::VersionMismatch { .. })
    ));

    // 7. verify_installer_file defensively re-checks expiration, min_metadata_version, and channel.
    let mut exp_rel = rel.clone();
    exp_rel.expires_unix = 1_600_000_000;
    assert!(matches!(
        updater.verify_installer_file(&exp_rel, &exe_v2),
        Err(UpdaterError::Metadata(_))
    ));
    let mut low_meta_rel = rel.clone();
    low_meta_rel.metadata_version = 1;
    assert!(matches!(
        updater.verify_installer_file(&low_meta_rel, &exe_v2),
        Err(UpdaterError::Metadata(_))
    ));
    let mut wrong_ch_rel = rel.clone();
    wrong_ch_rel.channel = "beta".into();
    assert!(matches!(
        updater.verify_installer_file(&wrong_ch_rel, &exe_v2),
        Err(UpdaterError::Metadata(_))
    ));

    // 8. Solid RSISPAK container inspection works and rejects lying entry0 length.
    let solid_ok = tmp.path().join("solid_ok.exe");
    make_synthetic_solid_rsis_exe(
        &solid_ok,
        Some(RsisAppIdentity {
            app_id: "org.prismlauncher.PrismLauncher".into(),
            version: "10.1.0".into(),
            authorized_spki_sha256: vec![],
            min_upgrade_version: None,
            allow_downgrade: false,
        }),
        None,
    );
    let solid_id = inspect_installer_identity(&solid_ok).unwrap().unwrap();
    assert_eq!(solid_id.app_id, "org.prismlauncher.PrismLauncher");
    assert_eq!(solid_id.version, "10.1.0");

    let solid_bad = tmp.path().join("solid_bad.exe");
    make_synthetic_solid_rsis_exe(&solid_bad, Some(solid_id), Some(99999));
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
    // Matching SPKI passes Authenticode + SPKI pinning and proceeds to RSISPAK container check.
    assert!(matches!(
        up_match.verify_installer_file(&rel, Path::new(&path)),
        Err(UpdaterError::Container(_))
    ));

    // Mismatched SPKI fails specifically with PublisherUnauthorized.
    let up_mismatch = RsisUpdater::new(wrong_spki_root, "0.1.0", "x64")
        .unwrap()
        .with_now_unix(1_700_000_000)
        .with_offline_revocation_cache_only(true);
    assert!(matches!(
        up_mismatch.verify_installer_file(&rel, Path::new(&path)),
        Err(UpdaterError::PublisherUnauthorized { .. })
    ));

    // Real rsis_updater_launch_verified on a benign signed Windows utility (`hostname.exe`)
    // verifies SHA-256 on a FILE_SHARE_READ handle and executes while holding the lock.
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
    // Even with with_require_authenticode(false), pinned root SPKI forces Authenticode rejection.
    let updater_pinned = RsisUpdater::new(pinned_root.clone(), "0.9.0", "x64")
        .unwrap()
        .with_now_unix(1_700_000_000)
        .with_require_authenticode(false);
    assert!(matches!(
        updater_pinned.verify_installer_file(&rel_disable_auth, &exe),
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
    assert!(updater_stable.verify_installer_file(&ei_rel, &empty_id_exe).is_err());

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
    assert!(updater_stable.verify_installer_file(&ev_rel, &empty_ver_exe).is_err());

    // Medium #13: unknown architecture and traversal arch rejected.
    assert!(RsisUpdater::new(unpinned_root.clone(), "0.9.0", "win64").is_err());
    assert!(RsisUpdater::new(unpinned_root, "0.9.0", "../../evil").is_err());

    // Low #18: rsis_updater_launch_verified rejects non-strict hex containing colons.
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

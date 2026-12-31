//! Integration tests for CPack External Generator (`1.0`) JSON ingestion and CMake integration:
//! - `parse_cpack_json`, `cpack_to_spec`, `from_cpack_file` with multi-component staging trees,
//!   component groups, and installation types.
//! - TOML `--merge` overlay application and explicit rejection of `.json` `--merge` overlays.
//! - End-to-end compilation & silent execution of a CPack-generated Windows `.exe`.
//! - Verification of `cmake/RsisConfig.cmake` (TOML generation, multi-config `$<CONFIG>` /
//!   `$<TARGET_FILE:...>`, `_rsis_toml_escape`) and `cmake/RsisCPack.cmake`.
//! - Optional live `cmake -P` script check exercising `_rsis_toml_escape` when `cmake` is on `PATH`.

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
#[cfg(windows)]
use std::time::Duration;

#[cfg(not(windows))]
use common::{assert_no_legacy_branding_file, compile_spec_with_rsis, ParsedInstaller};
#[cfg(windows)]
use common::{
    assert_no_legacy_branding_file, compile_spec_with_rsis, run_installer_silent, ParsedInstaller,
};
use rsis::compress::CompressionMethod;
use rsis::cpack::{cpack_to_spec, from_cpack_file, parse_cpack_json, CPackError, CPackOptions};
use rsis::spec::{CompressionCodecSpec, ExecutionLevelSpec, TargetArchSpec};
use tempfile::TempDir;

#[cfg(windows)]
const EXEC_TIMEOUT: Duration = Duration::from_secs(30);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn cpack_1_0_json_components_staging_and_toml_merge_overlay_e2e() {
    let work = TempDir::new().unwrap();
    let stage = work.path().join("stage");
    fs::create_dir_all(stage.join("runtime/bin")).unwrap();
    fs::create_dir_all(stage.join("docs/share")).unwrap();

    let exe_payload = b"MZ\x90\x00CPACK_STAGED_APP_BIN".to_vec();
    let doc_payload = b"# CPack Staged Manual\r\nVersion 2.4.0\r\n".to_vec();
    fs::write(stage.join("runtime/bin/mytool.exe"), &exe_payload).unwrap();
    fs::write(stage.join("docs/share/manual.txt"), &doc_payload).unwrap();

    let cpack_json_path = work.path().join("cpack.json");
    let cpack_json = serde_json::json!({
        "formatVersionMajor": 1,
        "formatVersionMinor": 0,
        "packageName": "CpackDemo",
        "packageVersion": "2.4.0",
        "packageVendor": "RSIS CMake Labs",
        "packageDescriptionSummary": "Packaged via CPack External Generator 1.0",
        "packageFileName": "CpackDemo-2.4.0-win64",
        "packageInstallDirectory": "CpackDemo",
        "projects": [
            {
                "projectName": "CpackDemo",
                "components": ["runtime", "docs"]
            }
        ],
        "installationTypes": {
            "full": { "name": "full", "displayName": "Full Install" },
            "minimal": { "name": "minimal", "displayName": "Minimal Install" }
        },
        "componentGroups": {
            "core_grp": {
                "name": "core_grp",
                "displayName": "Core Components",
                "isExpandedByDefault": true,
                "components": ["runtime"]
            }
        },
        "components": {
            "runtime": {
                "name": "runtime",
                "displayName": "Runtime Binaries",
                "description": "Core executable",
                "isRequired": true,
                "installationTypes": ["full", "minimal"]
            },
            "docs": {
                "name": "docs",
                "displayName": "Documentation",
                "description": "User manual",
                "isDisabledByDefault": false,
                "installationTypes": ["full"]
            }
        }
    });
    fs::write(
        &cpack_json_path,
        serde_json::to_string_pretty(&cpack_json).unwrap(),
    )
    .unwrap();

    // User TOML merge overlay customizing compression, arch, execution level, and autoUninstall
    let overlay_toml = work.path().join("overlay.toml");
    fs::write(
        &overlay_toml,
        r#"
arch = "x64"
autoUninstall = false

[compression]
codec = "lzma"
solid = true
level = 5

[pe]
requestExecutionLevel = "user"
"#,
    )
    .unwrap();

    let opts = CPackOptions {
        staging_dir: Some(stage.clone()),
        merge_spec: Some(overlay_toml.clone()),
        out_file: None,
        arch: None,
    };
    let spec = from_cpack_file(&cpack_json_path, &opts).expect("convert CPack JSON + TOML merge");
    spec.validate().expect("converted CPack spec must validate");

    assert_eq!(spec.name, "CpackDemo");
    assert_eq!(spec.version.as_deref(), Some("2.4.0"));
    assert_eq!(spec.publisher.as_deref(), Some("RSIS CMake Labs"));
    assert_eq!(spec.arch, TargetArchSpec::X64);
    assert_eq!(spec.compression.codec, CompressionCodecSpec::Lzma);
    assert!(spec.compression.solid);
    assert_eq!(spec.pe.request_execution_level, ExecutionLevelSpec::User);
    assert!(!spec.sections.is_empty());

    // Compile to a real Windows .exe and execute silently to verify staged files extract!
    let out_exe = work.path().join("cpack_demo.exe");
    compile_spec_with_rsis(&spec, &out_exe);
    assert_no_legacy_branding_file(&out_exe);

    let parsed = ParsedInstaller::from_file(&out_exe).unwrap();
    assert_eq!(parsed.codec(), CompressionMethod::Lzma);
    assert!(parsed.is_solid());

    #[cfg(windows)]
    {
        let install_dir = work.path().join("installed");
        let (_pid, status) = run_installer_silent(&out_exe, &install_dir, EXEC_TIMEOUT);
        assert!(
            status.success(),
            "cpack_demo.exe exited with {:?}",
            status.code()
        );
        assert_eq!(
            fs::read(install_dir.join(r"bin\mytool.exe")).unwrap(),
            exe_payload
        );
        assert_eq!(
            fs::read(install_dir.join(r"share\manual.txt")).unwrap(),
            doc_payload
        );
    }
}

#[test]
fn cpack_rejects_json_merge_overlay_and_unsupported_major_version() {
    let work = TempDir::new().unwrap();
    let stage = work.path().join("stage");
    fs::create_dir_all(&stage).unwrap();
    fs::write(stage.join("app.txt"), b"hi").unwrap();

    // 1. Reject unsupported formatVersionMajor != 1
    let bad_ver = r#"{ "formatVersionMajor": 2, "formatVersionMinor": 0, "packageName": "Future" }"#;
    assert!(matches!(
        parse_cpack_json(bad_ver),
        Err(CPackError::UnsupportedFormatVersion { major: 2, minor: 0 })
    ));

    // 2. Reject `.json` merge overlay cleanly!
    let valid_doc = parse_cpack_json(
        r#"{ "formatVersionMajor": 1, "formatVersionMinor": 0, "packageName": "NoJsonMerge" }"#,
    )
    .unwrap();
    let bad_merge = work.path().join("overlay.json");
    fs::write(&bad_merge, r#"{ "arch": "x64" }"#).unwrap();

    let err = cpack_to_spec(
        &valid_doc,
        &CPackOptions {
            staging_dir: Some(stage),
            merge_spec: Some(bad_merge),
            out_file: None,
            arch: None,
        },
    )
    .expect_err(".json --merge overlay must be rejected");
    assert!(
        err.to_string().to_ascii_lowercase().contains("json")
            || err.to_string().to_ascii_lowercase().contains("toml"),
        "expected clear JSON-merge rejection error, got: {err}"
    );
}

#[test]
fn verify_cmake_config_and_cpack_modules_and_optional_cmake_escape_check() {
    let config_path = repo_root().join("cmake").join("RsisConfig.cmake");
    let cpack_path = repo_root().join("cmake").join("RsisCPack.cmake");

    let config_src = fs::read_to_string(&config_path).expect("read cmake/RsisConfig.cmake");
    let cpack_src = fs::read_to_string(&cpack_path).expect("read cmake/RsisCPack.cmake");

    // Verify RsisConfig.cmake invariants: TOML generation, multi-config $<CONFIG>, $<TARGET_FILE:...>, _rsis_toml_escape
    assert!(config_src.contains("function(rsis_add_installer"));
    assert!(config_src.contains("function(_rsis_toml_escape"));
    assert!(config_src.contains("file(GENERATE OUTPUT"));
    assert!(config_src.contains("$<CONFIG>"));
    assert!(config_src.contains("$<TARGET_FILE:"));
    assert!(config_src.contains("$<TARGET_FILE_NAME:"));
    assert!(config_src.contains("rsis_${target_name}_$<CONFIG>.toml"));
    assert!(config_src.contains("schemaVersion = 1"));
    assert!(!config_src.contains("Nullsoft"));
    assert!(!config_src.contains("makensis"));

    // Verify RsisCPack.cmake invariants
    assert!(cpack_src.contains("function(rsis_configure_cpack"));
    assert!(cpack_src.contains("CPACK_GENERATOR \"External\""));
    assert!(cpack_src.contains("CPACK_EXTERNAL_ENABLE_STAGING ON"));
    assert!(cpack_src.contains("CPACK_EXTERNAL_PACKAGE_SCRIPT"));
    assert!(cpack_src.contains("cpack"));
    assert!(!cpack_src.contains("Nullsoft"));

    // Optional: if `cmake` is installed on PATH, exercise `_rsis_toml_escape` live via `cmake -P`!
    if let Ok(ver_out) = Command::new("cmake").arg("--version").output() {
        if ver_out.status.success() {
            let tmp = TempDir::new().unwrap();
            let probe = tmp.path().join("probe.cmake");
            let config_fwd = config_path.to_string_lossy().replace('\\', "/");
            fs::write(
                &probe,
                format!(
                    r#"
set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{config_fwd}")
_rsis_toml_escape(escaped "C:\\Program Files\\\"MyApp\"")
if(NOT escaped STREQUAL "C:\\\\Program Files\\\\\\\"MyApp\\\"")
    message(FATAL_ERROR "unexpected _rsis_toml_escape output: ${{escaped}}")
endif()
message(STATUS "CMAKE_TOML_ESCAPE_OK")
"#
                ),
            )
            .unwrap();
            let run = Command::new("cmake")
                .arg("-P")
                .arg(&probe)
                .output()
                .expect("run cmake -P probe");
            assert!(
                run.status.success(),
                "cmake -P RsisConfig.cmake probe failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&run.stdout),
                String::from_utf8_lossy(&run.stderr)
            );
            assert!(String::from_utf8_lossy(&run.stdout).contains("CMAKE_TOML_ESCAPE_OK"));
        }
    }
}

#[test]
fn repro_wave2_cpack_traversal_fallback_and_edge_cases() {
    use rsis::cpack::{cpack_to_spec, from_cpack_file, parse_cpack_json, CPackError, CPackOptions};

    let tmp = TempDir::new().unwrap();
    let staging = tmp.path().join("staging");
    fs::create_dir_all(staging.join("comp_a")).unwrap();
    fs::write(staging.join("comp_a").join("a.txt"), b"alpha").unwrap();

    // High #3a: reject path traversal / separators / drive prefixes in component names and keys.
    for bad_name in ["../../secrets", r"..\evil", "a/b", r"C:\Windows", "/etc"] {
        let json = serde_json::json!({
            "formatVersionMajor": 1,
            "formatVersionMinor": 0,
            "packageName": "TravApp",
            "components": {
                "safe_key": { "name": bad_name }
            }
        });
        let doc = parse_cpack_json(&json.to_string()).unwrap();
        let err = cpack_to_spec(
            &doc,
            &CPackOptions {
                staging_dir: Some(staging.clone()),
                ..CPackOptions::default()
            },
        )
        .expect_err(&format!("component name '{bad_name}' must be rejected"));
        assert!(
            matches!(err, CPackError::InvalidComponentName { .. }),
            "expected InvalidComponentName for '{bad_name}', got {err:?}"
        );

        let json_key = serde_json::json!({
            "formatVersionMajor": 1,
            "formatVersionMinor": 0,
            "packageName": "TravApp",
            "components": {
                (bad_name): { "name": "" }
            }
        });
        let doc_k = parse_cpack_json(&json_key.to_string()).unwrap();
        assert!(
            cpack_to_spec(
                &doc_k,
                &CPackOptions {
                    staging_dir: Some(staging.clone()),
                    ..CPackOptions::default()
                },
            )
            .is_err(),
            "component key '{bad_name}' must be rejected"
        );
    }

    // High #3b: multi-component manifest must NOT fall back to staging_dir when a component dir is missing.
    let multi = serde_json::json!({
        "formatVersionMajor": 1,
        "formatVersionMinor": 0,
        "packageName": "MultiComp",
        "components": {
            "comp_a": { "name": "comp_a" },
            "comp_empty": { "name": "comp_empty" }
        }
    });
    let doc_m = parse_cpack_json(&multi.to_string()).unwrap();
    let spec_m = cpack_to_spec(
        &doc_m,
        &CPackOptions {
            staging_dir: Some(staging.clone()),
            ..CPackOptions::default()
        },
    )
    .expect("multi-component conversion");
    assert_eq!(spec_m.sections.len(), 2);
    assert_eq!(spec_m.sections[0].files_glob.len(), 1);
    assert!(
        spec_m.sections[1].files_glob.is_empty(),
        "missing dir in multi-component CPack must emit empty component, got {:?}",
        spec_m.sections[1].files_glob
    );

    // Low #15a: staging_dir must be a directory, not a regular file.
    let not_a_dir = tmp.path().join("file.txt");
    fs::write(&not_a_dir, b"hi").unwrap();
    let min_doc = parse_cpack_json(r#"{"formatVersionMajor":1,"packageName":"X"}"#).unwrap();
    assert!(cpack_to_spec(
        &min_doc,
        &CPackOptions {
            staging_dir: Some(not_a_dir),
            ..CPackOptions::default()
        },
    )
    .is_err());

    // Low #15b: >32 installationTypes must error instead of truncating.
    let mut it_map = serde_json::Map::new();
    for i in 0..33 {
        it_map.insert(
            format!("t{i}"),
            serde_json::json!({ "name": format!("t{i}"), "displayName": format!("Type {i}") }),
        );
    }
    let too_many_it = serde_json::json!({
        "formatVersionMajor": 1,
        "packageName": "ManyTypes",
        "installationTypes": it_map
    });
    let doc_it = parse_cpack_json(&too_many_it.to_string()).unwrap();
    assert!(cpack_to_spec(
        &doc_it,
        &CPackOptions {
            staging_dir: Some(staging.clone()),
            ..CPackOptions::default()
        },
    )
    .is_err());

    // Low #15c: cyclic componentGroups must error instead of silently dropping.
    let cyclic = serde_json::json!({
        "formatVersionMajor": 1,
        "packageName": "Cyclic",
        "componentGroups": {
            "g1": { "name": "g1", "parentGroup": "g2", "components": [] },
            "g2": { "name": "g2", "parentGroup": "g1", "components": [] }
        },
        "components": {
            "comp_a": { "name": "comp_a", "group": "g1" }
        }
    });
    let doc_cyc = parse_cpack_json(&cyclic.to_string()).unwrap();
    assert!(cpack_to_spec(
        &doc_cyc,
        &CPackOptions {
            staging_dir: Some(staging.clone()),
            ..CPackOptions::default()
        },
    )
    .is_err());

    // Low #15d: relative licenseFile resolved against CPack JSON directory.
    let json_dir = tmp.path().join("meta");
    fs::create_dir_all(&json_dir).unwrap();
    let lic = json_dir.join("LICENSE.txt");
    fs::write(&lic, b"MIT").unwrap();
    let cpack_file = json_dir.join("cpack.json");
    fs::write(
        &cpack_file,
        serde_json::json!({
            "formatVersionMajor": 1,
            "packageName": "RelLic",
            "licenseFile": "LICENSE.txt"
        })
        .to_string(),
    )
    .unwrap();
    let spec_lic = from_cpack_file(
        &cpack_file,
        &CPackOptions {
            staging_dir: Some(staging.clone()),
            ..CPackOptions::default()
        },
    )
    .expect("from_cpack_file");
    assert_eq!(
        spec_lic.ui.license.and_then(|l| l.file),
        Some(lic),
        "relative licenseFile should resolve against CPack JSON directory"
    );

    // Low #15e: snake_case inside newly inserted nested overlay table is normalized.
    let overlay = tmp.path().join("overlay.toml");
    fs::write(
        &overlay,
        r#"
[upgrade]
mode = "reinstall"
verify_publisher = false
"#,
    )
    .unwrap();
    let merged = cpack_to_spec(
        &min_doc,
        &CPackOptions {
            staging_dir: Some(staging),
            merge_spec: Some(overlay),
            ..CPackOptions::default()
        },
    )
    .expect("merge with nested snake_case table");
    assert_eq!(
        merged.upgrade.unwrap().verify_publisher,
        false,
        "verify_publisher inside new [upgrade] table must normalize to verifyPublisher"
    );
}

#[test]
fn review4_cpack_001_002_003_regressions() {
    let tmp = TempDir::new().unwrap();
    let staging = tmp.path().join("staging");
    fs::create_dir_all(staging.join("comp_a")).unwrap();
    fs::write(staging.join("comp_a").join("a.txt"), b"hello").unwrap();

    // CPACK-001: dotted version in packageFileName still gets .exe appended
    let dotted = serde_json::json!({
        "formatVersionMajor": 1,
        "packageName": "CpackDemo",
        "packageFileName": "CpackDemo-2.4.0-win64"
    });
    let doc_d = parse_cpack_json(&dotted.to_string()).unwrap();
    let spec_d = cpack_to_spec(
        &doc_d,
        &CPackOptions {
            staging_dir: Some(staging.clone()),
            ..CPackOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        spec_d.out_file.to_string_lossy(),
        "CpackDemo-2.4.0-win64.exe",
        "CPACK-001: dotted packageFileName must append .exe"
    );

    // CPACK-002: R -> A -> B -> A subgroup cycle caught by 3-color DFS
    let deep_cycle = serde_json::json!({
        "formatVersionMajor": 1,
        "packageName": "DeepCycle",
        "componentGroups": {
            "R": { "name": "R", "subgroups": ["A"], "components": [] },
            "A": { "name": "A", "parentGroup": "R", "subgroups": ["B"], "components": [] },
            "B": { "name": "B", "parentGroup": "A", "subgroups": ["A"], "components": [] }
        },
        "components": {
            "comp_a": { "name": "comp_a", "group": "A" }
        }
    });
    let doc_dc = parse_cpack_json(&deep_cycle.to_string()).unwrap();
    assert!(
        cpack_to_spec(
            &doc_dc,
            &CPackOptions {
                staging_dir: Some(staging.clone()),
                ..CPackOptions::default()
            },
        )
        .is_err(),
        "CPACK-002: R -> A -> B -> A subgroup cycle must fail"
    );

    // CPACK-002: additive overlay array normalization + post-merge arch -> $PROGRAMFILES32
    let overlay = tmp.path().join("x86_overlay.toml");
    fs::write(
        &overlay,
        r#"
arch = "x86"
[[files]]
inline_bytes = [120]
dest = "$INSTDIR\\extra.txt"
no_compress = true
"#,
    )
    .unwrap();
    let base_doc = parse_cpack_json(
        r#"{"formatVersionMajor":1,"packageName":"OverlayX86","packageInstallDirectory":"OverlayX86"}"#,
    )
    .unwrap();
    let merged = cpack_to_spec(
        &base_doc,
        &CPackOptions {
            staging_dir: Some(staging.clone()),
            merge_spec: Some(overlay),
            ..CPackOptions::default()
        },
    )
    .unwrap();
    assert_eq!(merged.arch, rsis::spec::TargetArchSpec::X86);
    assert_eq!(
        merged.install_dir.as_deref(),
        Some(r"$PROGRAMFILES32\OverlayX86"),
        "CPACK-002: arch=x86 in merge overlay must select $PROGRAMFILES32"
    );
    assert_eq!(merged.files.len(), 1);
    assert!(
        merged.files[0].no_compress,
        "CPACK-002: additive [[files]] no_compress must be normalized"
    );

    // CPACK-003: dependencies / isDownloaded emits clear warning
    let dep_doc_path = tmp.path().join("dep_cpack.json");
    fs::write(
        &dep_doc_path,
        serde_json::json!({
            "formatVersionMajor": 1,
            "packageName": "DepWarn",
            "components": {
                "comp_a": { "name": "comp_a", "dependencies": ["other"], "isDownloaded": true }
            }
        })
        .to_string(),
    )
    .unwrap();
    let (_spec_w, warnings) = rsis::cpack::from_cpack_file_with_warnings(
        &dep_doc_path,
        &CPackOptions {
            staging_dir: Some(staging),
            ..CPackOptions::default()
        },
    )
    .unwrap();
    assert!(
        warnings.iter().any(|w| w.contains("dependencies")),
        "CPACK-003: expected warning for unsupported dependencies, got {warnings:?}"
    );
}

#[test]
fn syn_cpack_01_merge_overlay_sections_preserves_and_merges_cpack_components() {
    let tmp = TempDir::new().unwrap();
    let staging = tmp.path().join("staging");
    fs::create_dir_all(staging.join("runtime/bin")).unwrap();
    fs::create_dir_all(staging.join("docs/share")).unwrap();
    fs::write(staging.join("runtime/bin/app.exe"), b"MZ_RUNTIME").unwrap();
    fs::write(staging.join("docs/share/readme.txt"), b"DOCS").unwrap();

    let cpack_json = serde_json::json!({
        "formatVersionMajor": 1,
        "formatVersionMinor": 0,
        "packageName": "MergeSectionsDemo",
        "packageVersion": "1.0.0",
        "componentGroups": {
            "core_grp": {
                "name": "core_grp",
                "displayName": "Core Group",
                "components": ["runtime"]
            }
        },
        "components": {
            "runtime": {
                "name": "runtime",
                "displayName": "Runtime",
                "isRequired": true
            },
            "docs": {
                "name": "docs",
                "displayName": "Documentation"
            }
        }
    });
    let doc = parse_cpack_json(&cpack_json.to_string()).unwrap();

    // Overlay modifies nested `runtime` section by `id` AND appends a brand new `shortcuts` section.
    let overlay = tmp.path().join("overlay_sections.toml");
    fs::write(
        &overlay,
        r#"
[[sections]]
id = "runtime"
description = "Runtime augmented by overlay"
[[sections.shortcuts]]
link = "$SMPROGRAMS\\MergeSectionsDemo\\App.lnk"
target = "$INSTDIR\\bin\\app.exe"

[[sections]]
id = "post_install"
name = "Post-Install Extras"
[[sections.files]]
inline_text = "post-install marker"
dest = "$INSTDIR\\marker.txt"
"#,
    )
    .unwrap();

    let spec = cpack_to_spec(
        &doc,
        &CPackOptions {
            staging_dir: Some(staging),
            merge_spec: Some(overlay),
            ..CPackOptions::default()
        },
    )
    .expect("CPack merge with [[sections]] must succeed");

    // Must preserve both original top-level entries (`core_grp` containing `runtime`, plus `docs`)
    // AND append `post_install`!
    assert_eq!(
        spec.sections.len(),
        3,
        "expected core_grp, docs, and appended post_install; got: {:?}",
        spec.sections.iter().map(|s| &s.name).collect::<Vec<_>>()
    );
    assert_eq!(spec.sections[0].id.as_deref(), Some("core_grp"));
    assert_eq!(spec.sections[0].children.len(), 1);
    let runtime = &spec.sections[0].children[0];
    assert_eq!(runtime.id.as_deref(), Some("runtime"));
    assert_eq!(runtime.name, "Runtime", "existing section name preserved");
    assert_eq!(
        runtime.description.as_deref(),
        Some("Runtime augmented by overlay")
    );
    assert_eq!(
        runtime.files_glob.len(),
        1,
        "CPack staged filesGlob must not be wiped out"
    );
    assert_eq!(runtime.shortcuts.len(), 1);

    assert_eq!(spec.sections[1].id.as_deref(), Some("docs"));
    assert_eq!(spec.sections[1].files_glob.len(), 1);

    assert_eq!(spec.sections[2].id.as_deref(), Some("post_install"));
    assert_eq!(spec.sections[2].name, "Post-Install Extras");
    assert_eq!(spec.sections[2].files.len(), 1);
    assert_eq!(
        spec.sections[2].files[0].inline_text.as_deref(),
        Some("post-install marker")
    );
}

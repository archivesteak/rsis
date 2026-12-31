//! Integration tests for `rsis::spec` (TOML-only declarative specs, Draft 2020-12 JSON Schema,
//! deterministic `globset` + `walkdir` sorting, reproducible `SOURCE_DATE_EPOCH` builds,
//! `autoUninstall` + ARP synthesis, and the Pure Rust `Installer` fluent builder).

mod common;

use std::fs;
use std::path::Path;

use common::stub_dir;
use rsis::compiler::{compile_spec_to_bytes, CompileOptions};
use rsis::spec::{
    expand_file_glob, from_file, from_reader_with_base_dir, from_toml, spec_json_schema,
    spec_json_schema_pretty, to_toml_pretty, ArpSpec, CompressionCodecSpec, EnvScopeSpec,
    ExecutionLevelSpec, FileGlobSpec, Installer, InstallerSpec, OverwriteModeSpec, RegRootSpec,
    SpecError, SpecFormat, Stmt, TargetArchSpec, UninstallerPayloadMode,
};
use rsis::vm::UninstallerPayload;
use tempfile::TempDir;

#[test]
fn toml_only_parsing_roundtrip_and_explicit_json_rejection() {
    let dir = TempDir::new().unwrap();
    let toml_path = dir.path().join("rsis.toml");

    let toml_doc = r#"#:schema ./rsis.schema.json
schemaVersion = 1
name = "SpecTomlApp"
version = "2.3.4.0"
publisher = "RSIS Labs"
arch = "x64"
autoUninstall = true

[compression]
codec = "zstd"
solid = true
level = 6

[langStrings.Greeting]
1033 = "Hello"
1031 = "Hallo"

[[files]]
inlineBytes = [10, 20, 30, 40]
dest = "$INSTDIR\\data.bin"
"#;

    fs::write(&toml_path, toml_doc).unwrap();
    let loaded = from_file(&toml_path).expect("parse rsis.toml with #:schema directive");
    loaded.validate().expect("loaded spec must validate");
    assert_eq!(loaded.name, "SpecTomlApp");
    assert_eq!(loaded.version.as_deref(), Some("2.3.4.0"));
    assert_eq!(loaded.lang_strings["Greeting"][&1033], "Hello");
    assert_eq!(loaded.lang_strings["Greeting"][&1031], "Hallo");

    // Lossless `to_toml_pretty` -> `from_toml` roundtrip (including u16 LANGID map keys!)
    let re_toml = to_toml_pretty(&loaded).expect("serialize InstallerSpec with langStrings to TOML");
    let reparsed = from_toml(&re_toml).expect("reparse serialized TOML");
    assert_eq!(reparsed.name, loaded.name);
    assert_eq!(reparsed.lang_strings, loaded.lang_strings);
    assert_eq!(reparsed.compression, loaded.compression);

    // UTF-8 BOM stripped cleanly
    let bom_toml = format!("\u{FEFF}{re_toml}");
    assert_eq!(from_toml(&bom_toml).unwrap().name, "SpecTomlApp");

    // Explicit rejection of `.json` file paths and `{ ... }` JSON payloads
    let json_path = dir.path().join("installer.json");
    fs::write(&json_path, r#"{ "schemaVersion": 1, "name": "BadJson" }"#).unwrap();
    assert!(matches!(
        from_file(&json_path),
        Err(SpecError::UnsupportedFormat { ref format, .. }) if format == "json"
    ));
    assert!(matches!(
        from_toml(r#"  { "name": "BadJson" }"#),
        Err(SpecError::UnsupportedFormat { ref format, .. }) if format == "json"
    ));
    assert!(matches!(
        from_reader_with_base_dir(
            br#"{ "name": "BadJson" }"#.as_slice(),
            SpecFormat::Toml,
            None
        ),
        Err(SpecError::UnsupportedFormat { ref format, .. }) if format == "json"
    ));
}

#[test]
fn draft_2020_12_json_schema_structure_for_toml_ide_autocomplete() {
    let schema_obj = spec_json_schema();
    let schema_json = spec_json_schema_pretty().expect("generate Draft 2020-12 JSON Schema");
    let val: serde_json::Value = serde_json::from_str(&schema_json).expect("valid schema JSON");
    assert_eq!(serde_json::to_value(&schema_obj).unwrap(), val);

    let meta = val["$schema"]
        .as_str()
        .expect("$schema URI present in generated schema");
    assert!(
        meta.contains("2020-12"),
        "expected Draft 2020-12 JSON Schema, got {meta}"
    );

    let props = val["properties"]
        .as_object()
        .expect("top-level properties object");
    for required_prop in [
        "schemaVersion",
        "id",
        "name",
        "version",
        "arch",
        "compression",
        "pe",
        "ui",
        "files",
        "filesGlob",
        "sections",
        "registry",
        "shortcuts",
        "arp",
        "upgrade",
        "autoUninstall",
        "uninstall",
        "languages",
        "langStrings",
    ] {
        assert!(
            props.contains_key(required_prop),
            "JSON Schema missing expected property '{required_prop}'"
        );
    }

    // Verify no legacy zlib/bzip2 codec values appear in the generated schema
    assert!(!schema_json.contains("\"bzip2\""));
    assert!(!schema_json.contains("\"zlib\""));
}

#[test]
fn deterministic_globset_walkdir_sorting_and_reproducible_builds() {
    let dir = TempDir::new().unwrap();
    let dist = dir.path().join("dist");
    fs::create_dir_all(dist.join("z_dir")).unwrap();
    fs::create_dir_all(dist.join("a_dir/nested")).unwrap();
    fs::create_dir_all(dist.join("debug")).unwrap();

    // Create files in non-sorted order
    fs::write(dist.join("z_dir/zeta.dll"), b"ZETA").unwrap();
    fs::write(dist.join("a_dir/nested/beta.dll"), b"BETA").unwrap();
    fs::write(dist.join("a_dir/alpha.exe"), b"ALPHA").unwrap();
    fs::write(dist.join("debug/symbols.pdb"), b"SKIP_PDB").unwrap();
    fs::write(dist.join("temp.tmp"), b"SKIP_TMP").unwrap();

    let rule = FileGlobSpec {
        base_dir: Path::new("dist").to_path_buf(),
        include: vec!["**/*.exe".into(), "**/*.dll".into()],
        exclude: vec!["**/*.pdb".into(), "**/*.tmp".into()],
        dest_dir: "$INSTDIR\\app".into(),
        preserve_structure: true,
        fail_if_empty: true,
        overwrite: OverwriteModeSpec::On,
        reserve: false,
        no_compress: false,
    };

    let resolved = expand_file_glob(&rule, Some(dir.path()), "filesGlob[0]", None)
        .expect("expand deterministic glob");
    let dests: Vec<&str> = resolved.iter().map(|r| r.dest_path.as_str()).collect();
    assert_eq!(
        dests,
        vec![
            r"$INSTDIR\app\a_dir\alpha.exe",
            r"$INSTDIR\app\a_dir\nested\beta.dll",
            r"$INSTDIR\app\z_dir\zeta.dll",
        ],
        "globset + walkdir expansion must be strictly deterministically sorted"
    );

    // fail_if_empty = true errors cleanly when nothing matches
    let empty_rule = FileGlobSpec {
        include: vec!["**/*.nonexistent".into()],
        fail_if_empty: true,
        ..rule.clone()
    };
    assert!(expand_file_glob(&empty_rule, Some(dir.path()), "filesGlob[0]", None).is_err());

    // Reproducible byte-identical compilation using SOURCE_DATE_EPOCH + glob rule
    let build_once = |epoch: i64| {
        let mut spec = Installer::new("ReproGlobApp")
            .arch(TargetArchSpec::X64)
            .base_dir(dir.path())
            .source_date_epoch(epoch)
            .compression(CompressionCodecSpec::Zstd, Some(4))
            .execution_level(ExecutionLevelSpec::User)
            .auto_uninstall(true)
            .build_unchecked();
        spec.files_glob.push(rule.clone());
        spec.validate().unwrap();

        let opts = CompileOptions::new()
            .with_stub_dir(stub_dir())
            .write_output(false);
        compile_spec_to_bytes(&spec, &opts).unwrap().0
    };

    let a = build_once(1_700_000_000);
    let b = build_once(1_700_000_000);
    let c = build_once(1_710_000_000);
    assert_eq!(a, b, "same SOURCE_DATE_EPOCH must yield byte-identical .exe");
    assert_ne!(a, c, "different SOURCE_DATE_EPOCH must change PE timestamp");
}

#[test]
fn auto_uninstall_arp_synthesis_and_pure_rust_fluent_builder() {
    let spec = Installer::new("FluentSuite")
        .version("5.0.0.0")
        .publisher("Fluent Co")
        .description("Full Pure Rust Builder Test")
        .arch(TargetArchSpec::X64)
        .install_dir(r"$LOCALAPPDATA\FluentSuite")
        .compression(CompressionCodecSpec::Lzma, Some(5))
        .solid(true)
        .dict_size_mb(16)
        .execution_level(ExecutionLevelSpec::User)
        .welcome("Welcome", "Install FluentSuite")
        .license_text("MIT License")
        .install_type("Full")
        .install_type("Minimal")
        .auto_uninstall(true)
        .uninstaller_payload(UninstallerPayloadMode::Compact)
        .arp(ArpSpec {
            enabled: true,
            registry_root: Some(RegRootSpec::Hkcu),
            registry_key: Some("Software\\FluentCo\\ARP".into()),
            display_name: Some("FluentSuite 5".into()),
            display_version: Some("5.0.0.0".into()),
            publisher: Some("Fluent Co".into()),
            ..ArpSpec::default()
        })
        .section("Core", |s| {
            s.id("SEC_CORE")
                .description("Required runtime files")
                .read_only()
                .bold()
                .install_types([1, 2])
                .file_bytes(b"CORE_DATA".to_vec(), "core.bin")
                .reg_str(RegRootSpec::Hkcu, r"Software\FluentCo", "Dir", "$INSTDIR")
                .ini_str(r"$INSTDIR\app.ini", "Main", "Ver", "5.0")
                .shortcut(r"$DESKTOP\Fluent.lnk", r"$INSTDIR\core.bin")
                .env_path(EnvScopeSpec::User, r"$INSTDIR\bin")
        })
        .section("Extras", |g| {
            g.child("Docs", |c| {
                c.optional()
                    .install_types([1])
                    .file_bytes(b"DOCS".to_vec(), r"docs\index.txt")
            })
        })
        .build()
        .expect("fluent builder spec must validate");

    assert!(spec.effective_uninstall().is_some_and(|u| u.auto_uninstall));
    assert!(spec.effective_arp().is_some_and(|a| a.enabled));

    let unit = Installer::from_spec(spec).lower().expect("lower fluent spec");
    assert!(unit.has_uninstaller());
    assert_eq!(unit.install_assets.len(), 2);
    assert!(unit.uninstall_manifest.is_some());
    assert!(matches!(
        unit.uninstaller_mode,
        UninstallerPayloadMode::Compact
    ));

    // Verify compiled binary carries Compact uninstaller payload and ARP VM bytecode
    let opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .write_output(false);
    let (exe_bytes, _) = compile_spec_to_bytes(
        &Installer::new("AutoArpMin")
            .arch(TargetArchSpec::X64)
            .auto_uninstall(true)
            .file_bytes(b"abc".to_vec(), "a.txt")
            .build()
            .unwrap(),
        &opts,
    )
    .unwrap();
    let parsed = common::ParsedInstaller::from_bytes(&exe_bytes).unwrap();
    assert!(matches!(
        parsed.manifest.uninstaller,
        Some(UninstallerPayload::Compact { .. })
    ));
    let inst_disasm = parsed.manifest.vm.disassemble();
    assert!(
        inst_disasm.contains("WriteArp") || inst_disasm.contains("WriteUninstaller"),
        "expected ARP / uninstaller synthesis in install VM bytecode:\n{inst_disasm}"
    );

    // Validation diagnostics report precise field paths
    let mut bad = InstallerSpec::new("");
    bad.schema_version = 42;
    bad.compression.codec = CompressionCodecSpec::Lzma;
    bad.compression.dict_size_mb = 512;
    bad.steps.push(Stmt::Break);
    let diags = bad.validate_all();
    let paths: Vec<&str> = diags.iter().map(|d| d.path.as_str()).collect();
    assert!(paths.contains(&"schemaVersion"));
    assert!(paths.contains(&"name"));
    assert!(paths.contains(&"compression.dictSizeMb"));
    assert!(paths.contains(&"steps[0]"));

    // Upgrade validation rejects invalid app id, malformed authorizedKeys, traversal verifyTarget,
    // empty process names, and upgrade modes without ARP/uninstaller/registryKey
    let mut bad_upg = InstallerSpec::new("NoArpUpgrade");
    bad_upg.id = Some("bad..id with space".to_string());
    bad_upg.upgrade = Some(rsis::spec::UpgradeSpec {
        mode: rsis::spec::UpgradeModeSpec::Reinstall,
        authorized_keys: vec!["not-a-sha256".to_string()],
        verify_target: Some(r"..\Windows\cmd.exe".to_string()),
        close_processes: vec!["   ".to_string()],
        ..Default::default()
    });
    let upg_diags = bad_upg.validate_all();
    let upg_paths: Vec<&str> = upg_diags.iter().map(|d| d.path.as_str()).collect();
    assert!(upg_paths.contains(&"id"));
    assert!(upg_paths.contains(&"upgrade.authorizedKeys[0]"));
    assert!(upg_paths.contains(&"upgrade.verifyTarget"));
    assert!(upg_paths.contains(&"upgrade.closeProcesses[0]"));
    assert!(upg_paths.contains(&"upgrade.mode"));
}

#[test]
fn repro_wave2_spec_security_lowering_and_validation() {
    use rsis::spec::{
        lower_spec_with_base_dir, BinaryOp, BuiltinVarSpec, Expr, FinishPageSpec, LayoutAlignSpec,
        LicensePageSpec, PageKindSpec, RegEntrySpec, RegValueKindSpec, ShortcutSpec,
        SpecCustomControl, SpecLayoutContainer, SpecLayoutNode, SpecPage, UiTheme, UninstallSpec,
        WelcomePageSpec,
    };
    use rsis::vm::{HostOp, VmInstr};

    // High #2: expand_file_glob must NOT follow symlinks/junctions outside base_dir.
    {
        let outer = TempDir::new().unwrap();
        let base = outer.path().join("stage");
        let secret_dir = outer.path().join("secret");
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&secret_dir).unwrap();
        fs::write(base.join("safe.txt"), b"ok").unwrap();
        fs::write(secret_dir.join("leak.txt"), b"TOP_SECRET").unwrap();

        let link_path = base.join("escape_dir");
        #[cfg(windows)]
        let linked = {
            std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link_path.to_string_lossy(),
                    &secret_dir.to_string_lossy(),
                ])
                .status()
                .is_ok_and(|s| s.success())
        };
        #[cfg(not(windows))]
        let linked = std::os::unix::fs::symlink(&secret_dir, &link_path).is_ok();

        if linked {
            let glob = FileGlobSpec {
                base_dir: base.clone(),
                include: vec!["**/*".to_string()],
                exclude: Vec::new(),
                dest_dir: "$INSTDIR".to_string(),
                preserve_structure: true,
                fail_if_empty: true,
                overwrite: OverwriteModeSpec::On,
                reserve: false,
                no_compress: false,
            };
            let matched = expand_file_glob(&glob, None, "filesGlob[0]", None)
                .expect("glob should succeed without following external junction/symlink");
            let rels: Vec<&str> = matched
                .iter()
                .map(|f| f.normalized_rel_path.as_str())
                .collect();
            assert_eq!(rels, vec!["safe.txt"], "external symlink/junction leaked: {rels:?}");
        }
    }

    // Cross-review #1 (Review 7 #5): break / continue / return inside Try must emit TryPop.
    {
        let spec = Installer::new("TryUnwindApp")
            .function(
                "try_return",
                Vec::<&str>::new(),
                vec![Stmt::Try {
                    try_body: vec![Stmt::Return {
                        value: Some(Expr::int(42)),
                    }],
                    catch_var: Some("e".into()),
                    catch_body: Vec::new(),
                }],
            )
            .section("Main", |s| {
                s.run(|ctx| {
                    ctx.while_(Expr::bool(true), |w| {
                        w.try_catch(
                            |t| {
                                t.break_();
                            },
                            None,
                            |_| {},
                        );
                    });
                    ctx.while_(Expr::bool(true), |w| {
                        w.try_catch(
                            |t| {
                                t.continue_();
                            },
                            None,
                            |_| {},
                        );
                    });
                })
            })
            .build()
            .unwrap();
        let unit = lower_spec_with_base_dir(&spec, None).expect("lower TryUnwindApp");
        let ret_fn = unit
            .install_manifest
            .vm
            .functions
            .iter()
            .find(|f| f.name == "try_return")
            .unwrap();
        let ret_idx = ret_fn
            .code
            .iter()
            .position(|i| matches!(i, VmInstr::Return))
            .unwrap();
        assert!(
            ret_idx > 0 && matches!(ret_fn.code[ret_idx - 1], VmInstr::TryPop),
            "expected TryPop before Return in try_return: {:?}",
            ret_fn.code
        );

        let sec_fn = unit
            .install_manifest
            .vm
            .functions
            .iter()
            .find(|f| f.name != "try_return")
            .unwrap();
        let try_pushes = sec_fn
            .code
            .iter()
            .filter(|i| matches!(i, VmInstr::TryPush(_)))
            .count();
        let try_pops = sec_fn
            .code
            .iter()
            .filter(|i| matches!(i, VmInstr::TryPop))
            .count();
        assert!(
            try_pops >= try_pushes * 2,
            "expected TryPop on both break and continue paths (pushes={try_pushes}, pops={try_pops}): {:?}",
            sec_fn.code
        );
    }

    // Cross-review #2 (Review 7 #9): verifySignature rejects mutually exclusive pinning options.
    {
        let mut bad_vs = InstallerSpec::new("VerifySigConflict");
        bad_vs.steps.push(Stmt::Expr {
            expr: Expr::VerifySignature {
                path: Box::new(Expr::str("$INSTDIR\\app.exe")),
                match_self: true,
                spki_sha256: vec![Expr::str("aa".repeat(32))],
                thumbprints: Vec::new(),
                spki_sha256_list: None,
                thumbprints_list: None,
                require_timestamp: false,
            },
        });
        assert!(
            bad_vs.validate().is_err(),
            "matchSelf + spkiSha256 must be rejected"
        );
        bad_vs.steps.clear();
        bad_vs.steps.push(Stmt::Expr {
            expr: Expr::VerifySignature {
                path: Box::new(Expr::str("$INSTDIR\\app.exe")),
                match_self: false,
                spki_sha256: vec![Expr::str("aa".repeat(32))],
                thumbprints: vec![Expr::str("bb".repeat(32))],
                spki_sha256_list: None,
                thumbprints_list: None,
                require_timestamp: false,
            },
        });
        assert!(
            bad_vs.validate().is_err(),
            "spkiSha256 + thumbprints must be rejected"
        );
    }

    // High #1 (compiler side): MultiSz must encode double-NUL-terminated UTF-16LE bytes.
    {
        let mut spec = InstallerSpec::new("MultiSzApp");
        spec.registry.push(RegEntrySpec {
            root: RegRootSpec::Hkcu,
            subkey: r"Software\MultiSzTest".to_string(),
            name: "Items".to_string(),
            kind: RegValueKindSpec::MultiSz,
            value: "alpha\0beta".to_string(),
            remove_on_uninstall: false,
        });
        let unit = lower_spec_with_base_dir(&spec, None).expect("lower MultiSzApp");
        assert_eq!(unit.install_assets.len(), 1);
        let raw = match &unit.install_assets[0].source {
            rsis::compiler::DatablockSource::Bytes(b) => b.clone(),
            _ => panic!("expected inline asset bytes for MultiSz"),
        };
        let mut expected = Vec::new();
        for s in ["alpha", "beta"] {
            for cu in s.encode_utf16() {
                expected.extend_from_slice(&cu.to_le_bytes());
            }
            expected.extend_from_slice(&[0, 0]);
        }
        expected.extend_from_slice(&[0, 0]);
        assert_eq!(raw, expected, "MultiSz must be double-NUL UTF-16LE");
    }

    // Medium #5: UiControlState / UiCanvas argc overflow (> 255) returns Err instead of saturating.
    {
        let mut spec = InstallerSpec::new("ArgcOverflow");
        spec.steps.push(Stmt::UiCanvas {
            target: Expr::str("canvas1"),
            op: 1,
            args: vec![Expr::int(0); 254], // 2 + 254 = 256 > u8::MAX
        });
        assert!(
            lower_spec_with_base_dir(&spec, None).is_err(),
            "UiCanvas with 256 total args must fail lowering"
        );
        let mut spec2 = InstallerSpec::new("ArgcOverflowExpr");
        spec2.steps.push(Stmt::Expr {
            expr: Expr::UiControlState {
                target: Box::new(Expr::str("ctrl1")),
                action: 1,
                args: vec![Expr::int(0); 254],
            },
        });
        assert!(
            lower_spec_with_base_dir(&spec2, None).is_err(),
            "Expr::UiControlState with 256 total args must fail lowering"
        );
    }

    // Medium #8: validate_pages traverses page.layout and rejects layout + controls together.
    {
        let mut spec = InstallerSpec::new("LayoutValidation");
        let mut page = SpecPage::new(PageKindSpec::Custom);
        page.on_create.push(Stmt::DetailPrint {
            text: Expr::str("hi"),
        });
        let mut bad_ctrl = SpecCustomControl::default();
        bad_ctrl.id = "".to_string();
        bad_ctrl.on_click = Some("missing_fn".to_string());
        page.layout = Some(SpecLayoutNode::Container(SpecLayoutContainer {
            node_type: rsis::spec::LayoutNodeKindSpec::Column,
            id: None,
            gap: 0,
            padding: None,
            margin: None,
            align: LayoutAlignSpec::Stretch,
            justify: rsis::spec::LayoutJustifySpec::Start,
            columns: 0,
            flex: 0,
            width: 0,
            height: 0,
            min_width: 0,
            min_height: 0,
            max_width: 0,
            max_height: 0,
            col_span: 0,
            bg_color: None,
            border_color: None,
            border_radius: 0,
            gradient_to: None,
            gradient_angle: 0,
            children: vec![SpecLayoutNode::Control(Box::new(bad_ctrl))],
        }));
        page.controls.push(SpecCustomControl {
            id: "dup".to_string(),
            ..SpecCustomControl::default()
        });
        spec.ui.pages.push(page);
        let diags = spec.validate_all();
        let paths: Vec<&str> = diags.iter().map(|d| d.path.as_str()).collect();
        assert!(
            paths.iter().any(|p| p.contains("layout") && p.contains("id")),
            "expected layout control id diagnostic, got {diags:?}"
        );
        assert!(
            paths.iter().any(|p| p.contains("onClick")),
            "expected layout control onClick diagnostic, got {diags:?}"
        );
        assert!(
            paths.iter().any(|p| p.contains("controls")),
            "expected layout+controls conflict diagnostic, got {diags:?}"
        );
    }

    // Medium #10: Stmt::ExtractFile fails on missing file.
    {
        let mut spec = InstallerSpec::new("ExtractMissing");
        spec.steps.push(Stmt::ExtractFile {
            source: "does_not_exist_12345.bin".to_string(),
            dest: Expr::str("$INSTDIR\\out.bin"),
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
        });
        let err = lower_spec_with_base_dir(&spec, None)
            .expect_err("Stmt::ExtractFile with missing host file must fail");
        assert!(
            matches!(err, SpecError::MissingFile { .. }),
            "expected MissingFile, got {err:?}"
        );
    }

    // Medium #12: Stmt::WriteUninstaller embeds uninstaller even when uninstall/autoUninstall disabled.
    {
        let mut spec = InstallerSpec::new("ExplicitWriteUninst");
        spec.auto_uninstall = Some(false);
        spec.uninstall = Some(UninstallSpec {
            enabled: false,
            ..UninstallSpec::default()
        });
        spec.steps.push(Stmt::WriteUninstaller {
            path: Expr::str("$INSTDIR\\uninst.exe"),
        });
        let unit = lower_spec_with_base_dir(&spec, None).expect("lower ExplicitWriteUninst");
        assert!(
            unit.uninstall_manifest.is_some(),
            "Stmt::WriteUninstaller must embed an uninstaller manifest"
        );
    }

    // Low #13: explicit Finish page controls, uninstall Completed page, UTF-16LE license,
    // UiTheme::Silent uninstaller flags, next_button_text, license button_text, undefined LangStr warning.
    {
        let tmp = TempDir::new().unwrap();
        let lic_path = tmp.path().join("lic_utf16.txt");
        let mut utf16 = vec![0xFFu8, 0xFEu8];
        for cu in "License Text".encode_utf16() {
            utf16.extend_from_slice(&cu.to_le_bytes());
        }
        fs::write(&lic_path, utf16).unwrap();

        let mut spec = InstallerSpec::new("Low13App");
        spec.ui.welcome = Some(WelcomePageSpec {
            title: Some("Hi".into()),
            text: Some("Body".into()),
            next_button_text: Some("&Proceed".into()),
        });
        spec.ui.license = Some(LicensePageSpec {
            file: Some(lic_path),
            button_text: Some("&Accept".into()),
            ..LicensePageSpec::default()
        });
        spec.ui.finish = Some(FinishPageSpec {
            run: Some("$INSTDIR\\app.exe".into()),
            show_readme: Some("$INSTDIR\\readme.txt".into()),
            ..FinishPageSpec::default()
        });
        spec.ui.pages = vec![
            SpecPage::new(PageKindSpec::Welcome),
            SpecPage::new(PageKindSpec::License),
            SpecPage::new(PageKindSpec::InstFiles),
            SpecPage::new(PageKindSpec::Finish),
        ];
        spec.auto_uninstall = Some(true);
        spec.uninstall = Some(UninstallSpec {
            enabled: true,
            pages: vec![
                SpecPage::new(PageKindSpec::UninstConfirm),
                SpecPage::new(PageKindSpec::InstFiles),
            ],
            ..UninstallSpec::default()
        });
        spec.steps.push(Stmt::DetailPrint {
            text: Expr::LangStr {
                name: "NO_SUCH_LANGSTR".into(),
            },
        });
        let unit = lower_spec_with_base_dir(&spec, None).expect("lower Low13App");
        let fin_page = unit
            .install_manifest
            .pages
            .iter()
            .find(|p| p.kind == rsis::common::PageKind::Finish)
            .unwrap();
        assert!(
            fin_page.controls.iter().any(|c| c.id == "finish_run")
                && fin_page.controls.iter().any(|c| c.id == "finish_readme"),
            "explicit Finish page must emit finish_run/finish_readme controls"
        );
        let wel_page = &unit.install_manifest.pages[0];
        assert_eq!(
            wel_page.next_text,
            Some(rsis::vm::StringTemplate::literal("&Proceed"))
        );
        let lic_page = &unit.install_manifest.pages[1];
        assert_eq!(
            lic_page.next_text,
            Some(rsis::vm::StringTemplate::literal("&Accept"))
        );
        assert_eq!(
            lic_page.license_body,
            Some(rsis::vm::LicenseBody::Text("License Text".into()))
        );
        let un_pages = &unit.uninstall_manifest.as_ref().unwrap().pages;
        assert_eq!(
            un_pages.last().map(|p| p.kind),
            Some(rsis::common::PageKind::Completed),
            "explicit uninstall.pages must auto-append Completed after InstFiles"
        );
        assert!(
            unit.lang_warnings
                .iter()
                .any(|w| w.to_string().contains("NO_SUCH_LANGSTR")),
            "undefined LangString should emit warning, got {:?}",
            unit.lang_warnings
        );

        let mut silent = InstallerSpec::new("SilentThemeApp");
        silent.ui.theme = UiTheme::Silent;
        silent.auto_uninstall = Some(true);
        let silent_unit = lower_spec_with_base_dir(&silent, None).unwrap();
        assert_ne!(
            silent_unit.uninstall_manifest.unwrap().ui_flags & rsis::common::CH_FLAGS_SILENT,
            0,
            "UiTheme::Silent must set CH_FLAGS_SILENT on uninstaller"
        );

        // Shortcut under $STARTMENU\Programs must not emit RmDir for shared Programs dir.
        let mut sc_spec = InstallerSpec::new("ShortcutDirApp");
        sc_spec.auto_uninstall = Some(true);
        sc_spec.shortcuts.push(ShortcutSpec {
            link: r"$STARTMENU\Programs\MyTool.lnk".into(),
            target: r"$INSTDIR\app.exe".into(),
            parameters: None,
            icon_file: None,
            icon_index: 0,
            show_cmd: None,
            hotkey: 0,
            description: None,
            no_working_dir: false,
            remove_on_uninstall: true,
        });
        let sc_unit = lower_spec_with_base_dir(&sc_spec, None).unwrap();
        let un_disasm = sc_unit.uninstall_manifest.unwrap().vm.disassemble();
        assert!(
            !un_disasm.contains("str(\"\\\\Programs\")"),
            "must not schedule RmDir on shared $STARTMENU\\Programs:\n{un_disasm}"
        );
        assert_eq!(
            un_disasm.matches("HostCall(RmDir").count(),
            1,
            "only InstDir RmDir should be emitted:\n{un_disasm}"
        );
        let _ = (BinaryOp::Add, BuiltinVarSpec::InstDir, HostOp::WriteUninstaller);
    }

    // Low #14: validation checks (fileBufSizeMb > 64, dictSizeMb ignored for zstd, Windows glob,
    // uninstall.filename traversal, empty dest_dir, undefined Call target).
    {
        let mut s = InstallerSpec::new("Low14Val");
        s.file_buf_size_mb = Some(128);
        s.compression.codec = CompressionCodecSpec::Zstd;
        s.compression.dict_size_mb = 512; // ignored for zstd
        s.files_glob.push(FileGlobSpec {
            base_dir: Path::new(".").to_path_buf(),
            include: vec![r"bin\**\*.dll".into()],
            exclude: Vec::new(),
            dest_dir: "  ".into(),
            preserve_structure: true,
            fail_if_empty: false,
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
        });
        s.uninstall = Some(UninstallSpec {
            enabled: true,
            filename: r"..\evil.exe".into(),
            ..UninstallSpec::default()
        });
        s.steps.push(Stmt::Expr {
            expr: Expr::Call {
                func: "nope".into(),
                args: Vec::new(),
            },
        });
        let paths: Vec<String> = s.validate_all().into_iter().map(|d| d.path).collect();
        assert!(paths.iter().any(|p| p == "fileBufSizeMb"), "{paths:?}");
        assert!(
            !paths.iter().any(|p| p == "compression.dictSizeMb"),
            "dictSizeMb should not be enforced for Zstd: {paths:?}"
        );
        assert!(
            paths.iter().any(|p| p == "filesGlob[0].destDir"),
            "{paths:?}"
        );
        assert!(
            paths.iter().any(|p| p == "uninstall.filename"),
            "{paths:?}"
        );
        assert!(
            paths.iter().any(|p| p == "steps[0]"),
            "undefined Expr::Call target should be caught: {paths:?}"
        );
    }
}

#[test]
fn review3_spec_001_to_007_confinement_sections_scoping_and_validation() {
    use rsis::spec::{
        lower_spec_with_base_dir, Expr, FileEntrySpec, IniEntrySpec, OverwriteModeSpec,
        RegEntrySpec, RegRootSpec, RegValueKindSpec, ShortcutSpec, SpecLanguage, SpecSection,
        Stmt, UninstallSpec,
    };
    use rsis::vm::VmInstr;

    // SPEC-001: host read confinement rejects files outside allowed_read_roots,
    // and validate_all rejects .. segments in dest/destDir/dirs/shortcuts/ini.
    {
        let allowed = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, "do-not-read").unwrap();

        let mut confined = InstallerSpec::new("ConfinedApp")
            .with_allowed_read_roots(vec![allowed.path().to_path_buf()]);
        confined.files.push(FileEntrySpec {
            source: Some(secret.clone()),
            inline_bytes: None,
            inline_text: None,
            dest: r"$INSTDIR\secret.txt".into(),
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
            compress_level: None,
            attributes: None,
        });
        assert!(
            lower_spec_with_base_dir(&confined, Some(allowed.path())).is_err(),
            "SPEC-001: host file outside allowed_read_roots must be rejected"
        );

        let mut bad_paths = InstallerSpec::new("BadDestPaths");
        bad_paths.files.push(FileEntrySpec {
            source: None,
            inline_bytes: Some(vec![1]),
            inline_text: None,
            dest: r"$INSTDIR\..\escape.txt".into(),
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
            compress_level: None,
            attributes: None,
        });
        bad_paths.dirs.push(r"$INSTDIR\..\evil".into());
        bad_paths.shortcuts.push(ShortcutSpec {
            link: r"$DESKTOP\..\evil.lnk".into(),
            target: r"$INSTDIR\app.exe".into(),
            parameters: None,
            icon_file: None,
            icon_index: 0,
            show_cmd: None,
            hotkey: 0,
            description: None,
            no_working_dir: false,
            remove_on_uninstall: false,
        });
        bad_paths.ini.push(IniEntrySpec {
            file: r"$INSTDIR\..\evil.ini".into(),
            section: "s".into(),
            key: "k".into(),
            value: "v".into(),
            remove_on_uninstall: false,
        });
        let diags: Vec<String> = bad_paths.validate_all().into_iter().map(|d| d.path).collect();
        assert!(diags.iter().any(|p| p == "files[0].dest"), "{diags:?}");
        assert!(diags.iter().any(|p| p == "dirs[0]"), "{diags:?}");
        assert!(diags.iter().any(|p| p == "shortcuts[0].link"), "{diags:?}");
        assert!(diags.iter().any(|p| p == "ini[0].file"), "{diags:?}");
    }

    // SPEC-002: installTypes + top-level files + sections gives synthetic MAIN section all install types
    {
        let mut s = InstallerSpec::new("InstTypesMain");
        s.install_types = vec!["Full".into(), "Minimal".into()];
        s.files.push(FileEntrySpec {
            source: None,
            inline_bytes: Some(b"core".to_vec()),
            inline_text: None,
            dest: r"$INSTDIR\core.txt".into(),
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
            compress_level: None,
            attributes: None,
        });
        let mut extra = SpecSection::new("Extra");
        extra.install_types = vec![1];
        s.sections.push(extra);
        let unit = lower_spec_with_base_dir(&s, None).expect("lower InstTypesMain");
        assert!(unit.install_manifest.sections.len() >= 2);
        let main_sec = &unit.install_manifest.sections[0];
        assert_ne!(
            main_sec.inst_types_mask & 0b11,
            0,
            "SPEC-002: synthetic MAIN section must be selected in install types"
        );
        assert_eq!(main_sec.inst_types_mask & 0b11, 0b11);
    }

    // SPEC-003: lexical block scoping prevents inner Let from overwriting outer local
    {
        let mut s = InstallerSpec::new("LexicalScopes");
        s.steps = vec![
            Stmt::Let {
                name: "x".into(),
                value: Expr::str("outer"),
            },
            Stmt::If {
                cond: Expr::bool(true),
                then_body: vec![
                    Stmt::Let {
                        name: "x".into(),
                        value: Expr::str("inner"),
                    },
                    Stmt::DetailPrint {
                        text: Expr::var("x"),
                    },
                ],
                else_body: Vec::new(),
            },
            Stmt::DetailPrint {
                text: Expr::var("x"),
            },
        ];
        let unit = lower_spec_with_base_dir(&s, None).expect("lower LexicalScopes");
        let sec_fn = &unit.install_manifest.vm.functions[0];
        assert!(
            sec_fn.local_count >= 2,
            "SPEC-003: inner Let must allocate a distinct local slot (got local_count={})",
            sec_fn.local_count
        );
    }

    // SPEC-004: spec.variables initializers are emitted into uninstaller callbacks too
    {
        let mut s = InstallerSpec::new("UninstVars");
        s.auto_uninstall = Some(true);
        s.variables.insert("APP_CHANNEL".into(), "stable".into());
        s.uninstall = Some(UninstallSpec {
            enabled: true,
            steps: vec![Stmt::DetailPrint {
                text: Expr::var("APP_CHANNEL"),
            }],
            ..UninstallSpec::default()
        });
        let unit = lower_spec_with_base_dir(&s, None).expect("lower UninstVars");
        let un_man = unit.uninstall_manifest.expect("uninstaller manifest");
        let un_on_init = un_man.callbacks[rsis::common::CallbackKind::OnInit.as_index()]
            .expect("SPEC-004: uninstaller must have .onInit initializing spec.variables");
        let disasm = un_man.vm.functions[un_on_init as usize].code.clone();
        assert!(
            disasm.iter().any(|i| matches!(i, VmInstr::StoreGlobal(_))),
            "SPEC-004: uninstaller .onInit must store spec.variables defaults"
        );
    }

    // SPEC-007: invalid REG_BINARY hex and unknown ^Builtin rejected
    {
        let mut bad = InstallerSpec::new("BadRegAndBuiltin");
        bad.registry.push(RegEntrySpec {
            root: RegRootSpec::Hkcu,
            subkey: r"Software\Bad".into(),
            name: "Bin".into(),
            kind: RegValueKindSpec::Binary,
            value: "ZZ1".into(),
            remove_on_uninstall: false,
        });
        let mut lang = SpecLanguage {
            lang_id: 1033,
            name: None,
            font_name: None,
            font_size: None,
            rtl: false,
            file: None,
            strings: Default::default(),
        };
        lang.strings.insert("^NoSuchBuiltinKey".into(), "x".into());
        bad.languages.push(lang);
        let diags: Vec<String> = bad.validate_all().into_iter().map(|d| d.path).collect();
        assert!(diags.iter().any(|p| p == "registry[0].value"), "{diags:?}");
        assert!(
            diags.iter().any(|p| p.contains("languages[0].strings")),
            "{diags:?}"
        );
    }
}

#[test]
fn pass2_spec_inline_text_unknown_fields_flat_enums_camelcase_ast_and_prelude() {
    use rsis::prelude::*;
    use rsis::spec::{Expr, LicenseForceSelectionSpec, SpecInstallColors, SpecLicenseBg, SupportedOsListSpec};

    // 1. Native `inlineText` + `#RRGGBB` colors + ergonomic flat enums in TOML
    let toml_doc = r##"
schemaVersion = 1
name = "ErgonomicApp"
version = "1.0.0"
outFile = "ergo.exe"
uninstall = false

[pe]
dpiAware = true
longPathAware = true
supportedOs = ["Win8.1", "Win10"]

[ui]
theme = "mui2"
accentColor = "#3B82F6"
licenseBg = "#F8FAFC"
installColors = { foreground = "#FFFFFF", background = "#111827" }
spaceTexts = false

[ui.license]
text = "MIT License"
forceSelection = "checkbox"

[[files]]
inlineText = "Hello native inlineText\n"
dest = "$INSTDIR\\hello.txt"
"##;
    let spec = from_toml(toml_doc).expect("ergonomic TOML parses");
    spec.validate().expect("ergonomic TOML validates");
    assert_eq!(spec.files[0].inline_text.as_deref(), Some("Hello native inlineText\n"));
    assert_eq!(spec.files[0].effective_inline_bytes().as_deref(), Some(b"Hello native inlineText\n".as_slice()));
    assert_eq!(spec.ui.accent_color, Some(0x3B82F6));
    assert_eq!(spec.ui.license_bg, Some(SpecLicenseBg::Rgb(0xF8FAFC)));
    assert_eq!(
        spec.ui.install_colors,
        Some(SpecInstallColors::Custom {
            foreground_rgb: 0xFFFFFF,
            background_rgb: 0x111827
        })
    );
    assert_eq!(
        spec.pe.supported_os,
        SupportedOsListSpec::Explicit(vec!["Win8.1".into(), "Win10".into()])
    );
    assert_eq!(
        spec.ui.license.as_ref().unwrap().force_selection,
        LicenseForceSelectionSpec::Checkbox { accept_text: None }
    );
    assert!(!spec.uninstall.as_ref().unwrap().enabled);

    // 2. Mutual exclusion between `inlineText` and `source` / `inlineBytes`
    let bad_file = from_toml(
        r#"
name = "Conflict"
[[files]]
inlineText = "abc"
inlineBytes = [1, 2, 3]
dest = "$INSTDIR\\x.txt"
"#,
    )
    .expect("parses before validate");
    let err = bad_file.validate().expect_err("must reject inlineText + inlineBytes");
    assert!(err.to_string().contains("inlineText"), "got: {err}");

    // 3. Strict unknown-field diagnostics with Levenshtein "did you mean" hints
    let typo_err = from_toml(
        r#"
name = "TypoApp"
outFil = "typo.exe"
[ui]
them = "mui2"
"#,
    )
    .expect_err("unknown fields must fail");
    let msg = typo_err.to_string();
    assert!(msg.contains("outFil") && msg.contains("outFile"), "expected outFile hint, got: {msg}");
    assert!(msg.contains("them") && msg.contains("theme"), "expected theme hint, got: {msg}");

    // 4. Canonical `camelCase` serialized AST JSON + `snake_case` deserialization backward compat
    let stmt = Stmt::DeleteFile {
        path: Expr::str("$INSTDIR\\old.bin"),
        reboot_ok: true,
    };
    let json_val = serde_json::to_value(&stmt).expect("serialize Stmt");
    assert_eq!(json_val["rebootOk"], serde_json::Value::Bool(true));
    assert!(json_val.get("reboot_ok").is_none());

    let legacy_snake = r#"{
        "type": "deleteFile",
        "path": { "type": "str", "value": "$INSTDIR\\old.bin" },
        "reboot_ok": true
    }"#;
    let parsed_legacy: Stmt = serde_json::from_str(legacy_snake).expect("legacy snake_case AST still parses");
    assert_eq!(parsed_legacy, stmt);

    // 5. Prelude builder ergonomics: lossless SectionBuilder, non-double-nested ScreenBuilder::layout, Page.on_show
    let built_sec = SectionBuilder::new("Opt")
        .file_text("hello", "$INSTDIR\\opt.txt")
        .run(|ctx| {
            ctx.detail_print(expr::template("Hi"));
            let _ = Expr::from(7u32) + Expr::from(3i32);
        })
        .build_bundle();
    assert!(!built_sec.section.steps.is_empty());

    let inst = Installer::new("PreludeApp")
        .arch(Arch::X64)
        .compression(Codec::Zstd, Some(3))
        .execution_level(ExecLevel::User)
        .callbacks(|cb| cb.on_init(|ctx| { ctx.detail_print("init"); }))
        .screen(|s| {
            s.layout(|l| l.row(|r| r.label("lbl", "Hello")))
                .on_show_inline(|ctx| { ctx.detail_print("shown"); })
        })
        .page(SpecPage::new(PageKind::InstFiles))
        .build()
        .expect("prelude builder valid");
    // Root layout must be Row directly (NOT double-nested Column -> Row!)
    match inst.ui.pages[0].layout.as_ref().expect("layout present") {
        rsis::spec::SpecLayoutNode::Container(c) => {
            assert_eq!(c.node_type, LayoutKind::Row, "layout must not double-wrap Row in Column");
        }
        other => panic!("expected Container, got {other:?}"),
    }
    assert!(!inst.ui.pages[0].on_show.is_empty(), "SpecPage.on_show must be populated");

    // Inline onShow statements also deserialize from TOML directly onto SpecPage.on_show
    let toml_on_show = from_toml(
        r#"
name = "OnShowApp"
[[ui.pages]]
kind = "welcome"
[[ui.pages.onShow]]
type = "detailPrint"
text = { type = "str", value = "welcome shown" }
[[ui.pages]]
kind = "instFiles"
[[sections]]
name = "Main"
[[sections.files]]
dest = "$INSTDIR\\app.txt"
inlineText = "ok"
"#,
    )
    .expect("TOML page.onShow should parse");
    assert_eq!(toml_on_show.ui.pages[0].on_show.len(), 1);
}

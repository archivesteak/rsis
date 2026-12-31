//! Comprehensive localization & `.nlf` v2..=v6 / JSON / programmatic language catalog tests
//! for `rsis::lang`.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use rsis::lang::{
    extract_references, parse_direct_lang_ref, parse_nlf, parse_nlf_v6, trim_nlf_quotes,
    unescape_nlf_string, BuiltinStringId, JsonLanguageSource, LangError, LangTablePlanner,
    LangWarning, LanguageCatalog, LanguageSource, LanguageSpec, MissingTranslationPolicy,
    NlfFileSource, NlfStringId, ProgrammaticLanguageSource, ResolvedString, TableMode,
    BUILTIN_STRING_TABLE, DEFAULT_ASCII_CODEPAGE, DEFAULT_LANG_ID, NLF_STRINGS_NO_SPECIAL,
    NLF_STRING_COUNT, NLF_STRING_TABLE, UNICODE_CODEPAGE,
};
use rsis::vm::UiStringId;

// ============================================================================
// 1. Optional verification of host .nlf files when NSIS is configured/installed
// ============================================================================

fn optional_host_nsis_dir() -> Option<PathBuf> {
    for var in ["RSIS_TEST_NSIS_DIR", "NSISDIR"] {
        if let Some(val) = std::env::var_os(var) {
            let dir = PathBuf::from(val);
            if dir.is_dir() {
                return Some(dir);
            }
        }
    }
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(pf) = std::env::var_os(var) {
            let dir = PathBuf::from(pf).join("NSIS");
            if dir.is_dir() {
                return Some(dir);
            }
        }
    }
    None
}

#[test]
fn load_host_nsis_nlf_files_when_present() {
    let Some(nsis_dir) = optional_host_nsis_dir() else {
        return;
    };
    let dir = nsis_dir.join("Contrib").join("Language files");
    if !dir.is_dir() {
        return;
    }

    let mut nlf_paths: Vec<_> = fs::read_dir(dir)
        .expect("read NSIS Language files dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("nlf"))
        })
        .collect();
    nlf_paths.sort();

    assert!(
        nlf_paths.len() >= 60,
        "Expected ~67+ .nlf files, found {}",
        nlf_paths.len()
    );

    let mut seen_lang_ids = HashSet::new();
    let mut rtl_languages = Vec::new();
    let mut unicode_only_languages = Vec::new();

    for path in &nlf_paths {
        let source = NlfFileSource::from_path(path);
        let spec = source.load().unwrap_or_else(|err| {
            panic!("Failed to parse {}: {err}", path.display());
        });

        let expected_name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("valid UTF-8 file stem");

        assert_ne!(spec.lang_id, 0, "{} had LANGID 0", path.display());
        assert!(
            seen_lang_ids.insert(spec.lang_id),
            "Duplicate LANGID {} in {}",
            spec.lang_id,
            path.display()
        );
        assert_eq!(spec.name.as_deref(), Some(expected_name));
        assert_eq!(
            spec.strings.len(),
            NlfStringId::FILE_ENTRY_COUNT,
            "{} should have all 89 file strings",
            path.display()
        );
        assert!(spec.has_all_builtin_strings());

        for id in NlfStringId::file_entries() {
            let val = spec
                .get_string(id)
                .unwrap_or_else(|| panic!("{} missing {:?}", path.display(), id));
            if id != NlfStringId::UnDirSubText {
                assert!(
                    !val.is_empty(),
                    "{} had empty string for {:?} ({})",
                    path.display(),
                    id,
                    id.lang_string_name()
                );
            }
        }

        if spec.rtl {
            rtl_languages.push(expected_name.to_string());
        }
        if spec.is_unicode_only() {
            unicode_only_languages.push(expected_name.to_string());
        }

        match expected_name {
            "English" => {
                assert_eq!(spec.lang_id, 1033);
                assert_eq!(spec.codepage, 1252);
                assert_eq!(spec.font_name, None);
                assert_eq!(spec.font_size, None);
                assert!(!spec.rtl);
                assert_eq!(spec.get_string(NlfStringId::UnDirSubText), Some(""));
                assert_eq!(
                    spec.get_string(NlfStringId::SpaceAvail),
                    Some("Space available: ")
                );
                assert_eq!(spec.get_string(NlfStringId::Kilo), Some(" K"));
            }
            "Arabic" => {
                assert_eq!(spec.lang_id, 1025);
                assert_eq!(spec.codepage, 1256);
                assert!(spec.rtl);
            }
            "Hebrew" => {
                assert_eq!(spec.lang_id, 1037);
                assert_eq!(spec.codepage, 1255);
                assert!(spec.rtl);
                assert!(spec
                    .get_string(NlfStringId::Byte)
                    .unwrap()
                    .starts_with('"'));
            }
            "Japanese" => {
                assert_eq!(spec.lang_id, 1041);
                assert_eq!(spec.codepage, 932);
                assert_eq!(spec.font_size, Some(9));
                assert!(!spec.rtl);
            }
            _ => {}
        }
    }

    assert_eq!(
        rtl_languages,
        vec!["Arabic", "Farsi", "Hebrew", "Pashto"],
        "RTL detection must match Arabic, Farsi, Hebrew, Pashto"
    );
    assert!(
        unicode_only_languages.contains(&"Armenian".to_string())
            && unicode_only_languages.contains(&"Georgian".to_string())
            && unicode_only_languages.contains(&"Hindi".to_string()),
        "Expected Armenian, Georgian, Hindi to be detected as codepage 1200 Unicode-only"
    );
}

// ============================================================================
// 2. Verify BuiltinStringId table invariants and clean RSIS branding
// ============================================================================

#[test]
fn builtin_string_id_invariants_and_clean_rsis_defaults() {
    assert_eq!(NlfStringId::COUNT, 95);
    assert_eq!(NlfStringId::NO_SPECIAL_COUNT, 91);
    assert_eq!(NlfStringId::FILE_ENTRY_COUNT, 89);
    assert_eq!(NLF_STRING_TABLE.len(), NLF_STRING_COUNT);
    assert_eq!(NlfStringId::all().len(), NLF_STRING_COUNT);
    assert_eq!(NlfStringId::file_entries().count(), 89);

    assert_eq!(
        BuiltinStringId::Branding.default_english(),
        Some("RSIS Installer %s")
    );
    assert_eq!(BuiltinStringId::NameDA.default_english(), None);
    assert_eq!(BuiltinStringId::LicenseData.default_english(), None);

    for (idx, meta) in NLF_STRING_TABLE.iter().enumerate() {
        assert_eq!(meta.id.index(), idx, "Index mismatch at {idx}");
        assert_eq!(NlfStringId::from_index(idx), Some(meta.id));
        assert_eq!(
            NlfStringId::from_lang_string_name(meta.lang_string_name),
            Some(meta.id)
        );
        assert_eq!(
            NlfStringId::from_lang_string_name(&meta.lang_string_name.to_ascii_lowercase()),
            Some(meta.id)
        );
        if let Some(default_text) = meta.default_english {
            assert!(
                !default_text.contains("Nullsoft"),
                "built-in default for {} must not contain legacy Nullsoft branding",
                meta.lang_string_name
            );
        }
    }
    assert_eq!(NlfStringId::from_index(NLF_STRING_COUNT), None);

    // Every UiStringId maps 1:1 to a BuiltinStringId and back.
    for ui_id in UiStringId::ALL {
        let builtin = BuiltinStringId::from_ui_string_id(ui_id);
        assert_eq!(builtin.to_ui_string_id(), Some(ui_id));
    }
}

// ============================================================================
// 3. Multi-language LanguageCatalog with ZERO .nlf files (Programmatic + JSON)
// ============================================================================

#[test]
fn multi_language_catalog_without_nlf_files_and_manifest_planning() {
    let mut catalog = LanguageCatalog::default_english();
    assert_eq!(catalog.language_count(), 1);
    assert!(catalog.contains_language(DEFAULT_LANG_ID));

    // Add PirateEnglish via ProgrammaticLanguageSource
    let pirate = ProgrammaticLanguageSource::new(2057)
        .name("PirateEnglish")
        .font("Trebuchet MS", 9)
        .codepage(1252)
        .rtl(false)
        .string(NlfStringId::BtnNext, "&Sail On >")
        .string(NlfStringId::BtnBack, "< &Astern")
        .string(NlfStringId::BtnInstall, "&Plunder")
        .string(NlfStringId::Caption, "$(^Name) Voyage");

    assert_eq!(catalog.add_source(&pirate).expect("add pirate"), 2057);

    // Add German via JsonLanguageSource (accepts both PascalCase & ^Internal aliases)
    let custom_json = r#"{
        "lang_id": 1031,
        "name": "DeutschCustom",
        "font_name": null,
        "font_size": null,
        "codepage": 1252,
        "rtl": false,
        "strings": {
            "BtnNext": "&Weiter >",
            "^BackBtn": "< &Zurück",
            "BtnInstall": "&Installieren"
        }
    }"#;
    let tmp = tempfile::NamedTempFile::new().expect("create temp json file");
    fs::write(tmp.path(), custom_json).expect("write json language file");
    assert_eq!(
        catalog
            .add_source(&JsonLanguageSource::from_path(tmp.path()))
            .expect("add json source"),
        1031
    );

    // JsonLanguageSource roundtrip
    let german_spec = catalog.language(1031).unwrap();
    let serialized_spec = JsonLanguageSource::serialize_spec_pretty(german_spec).unwrap();
    assert!(!serialized_spec.contains("NLF v6"));
    let reloaded_spec = JsonLanguageSource::from_json(serialized_spec)
        .load()
        .unwrap();
    assert_eq!(&reloaded_spec, german_spec);

    // Configure global inner strings and user LangStrings + LicenseLangStrings
    catalog.set_app_name("Foo & Bar", None);
    catalog.set_branding_version("1.0.0");

    assert!(catalog
        .define_lang_string("WelcomeMsg", 1033, "Welcome to $(^Name)!")
        .is_none());
    assert!(catalog
        .define_lang_string("WelcomeMsg", 2057, "Ahoy from $(^Name)!")
        .is_none());

    let dup_warn = catalog.define_lang_string("WelcomeMsg", 2057, "Ahoy, welcome to $(^Name)!");
    assert!(matches!(
        dup_warn,
        Some(LangWarning::DuplicateLangString { lang_id: 2057, .. })
    ));

    assert!(catalog
        .define_license_lang_string("AppLicense", 1033, "MIT License $(not_expanded)")
        .is_none());
    assert!(catalog
        .define_license_lang_string("AppLicense", 1031, r"{\rtf1\ansi Deutsche Lizenz}")
        .is_none());
    assert!(!catalog.get_lang_string("AppLicense").unwrap().is_rtf(1033));
    assert!(catalog.get_lang_string("AppLicense").unwrap().is_rtf(1031));

    // Full LanguageCatalog JSON roundtrip
    let catalog_json = serde_json::to_string_pretty(&catalog).expect("serialize LanguageCatalog");
    let catalog_rt: LanguageCatalog =
        serde_json::from_str(&catalog_json).expect("deserialize LanguageCatalog");
    assert_eq!(catalog_rt, catalog);

    // $(Name) / $(^Internal) expansion across all 3 languages
    let en_exp = catalog_rt
        .expand_references("$(WelcomeMsg) [$(^NextBtn)] $(^DirText)", 1033)
        .unwrap();
    assert!(en_exp.warnings.is_empty());
    assert!(en_exp
        .text
        .starts_with("Welcome to Foo & Bar! [&Next >] Setup will install Foo && Bar"));

    let pirate_exp = catalog_rt
        .expand_references("$(WelcomeMsg) [$(^NextBtn)] [$(^Font)/$(^FontSize)]", 2057)
        .unwrap();
    assert!(pirate_exp.warnings.is_empty());
    assert_eq!(
        pirate_exp.text,
        "Ahoy, welcome to Foo & Bar! [&Sail On >] [Trebuchet MS/9]"
    );

    let de_exp = catalog_rt
        .expand_references("$(WelcomeMsg) [$(^NextBtn)] [$(^BackBtn)]", 1031)
        .unwrap();
    assert_eq!(
        de_exp.text,
        "Welcome to Foo & Bar! [&Weiter >] [< &Zurück]"
    );
    assert_eq!(de_exp.warnings.len(), 1);
    assert!(matches!(
        &de_exp.warnings[0],
        LangWarning::MissingTranslation {
            name,
            lang_id: 1031,
            lang_name: Some(lname),
            fallback_lang_id: Some(1033),
        } if name == "WelcomeMsg" && lname == "DeutschCustom"
    ));

    // LicenseLangString does NOT expand $(not_expanded)
    let lic_exp = catalog_rt.expand_references("$(AppLicense)", 1033).unwrap();
    assert!(lic_exp.warnings.is_empty());
    assert_eq!(lic_exp.text, "MIT License $(not_expanded)");

    // Dense 0..N manifest language planning (natural registration order: 1033, 2057, 1031!)
    let planned = catalog_rt
        .plan_manifest_languages(
            TableMode::Install,
            &["^Branding", "^SetupCaption", "WelcomeMsg", "AppLicense", "^NextBtn"],
        )
        .expect("plan manifest languages");

    assert_eq!(planned.languages.len(), 3);
    assert_eq!(
        planned.languages.iter().map(|l| l.lang_id).collect::<Vec<_>>(),
        vec![1033, 2057, 1031]
    );
    assert_eq!(planned.language(1033).unwrap().dlg_offset, 0);
    assert_eq!(planned.language(2057).unwrap().dlg_offset, 100);
    assert_eq!(planned.language(1031).unwrap().dlg_offset, 0);

    let brand_slot = planned.ui_slot(UiStringId::Branding).unwrap();
    assert_eq!(
        planned.language(1033).unwrap().get_slot(brand_slot),
        Some("RSIS Installer 1.0.0")
    );
    assert_eq!(
        planned.language(2057).unwrap().get_ui_string(UiStringId::Caption),
        Some("$(^Name) Voyage")
    );

    let lic_slot = planned.slot_index("AppLicense").unwrap();
    assert!(!planned.slots[lic_slot as usize].process);
    assert!(planned.slots[lic_slot as usize].is_license);
    assert_eq!(
        planned.language(2057).unwrap().get_slot(lic_slot),
        Some("MIT License $(not_expanded)")
    );
    assert_eq!(planned.warnings.len(), 2);
}

// ============================================================================
// 4. First-language fallback when English (1033) is NOT registered
// ============================================================================

#[test]
fn first_language_fallback_without_english() {
    let mut catalog = LanguageCatalog::new();
    catalog
        .add_source(
            &ProgrammaticLanguageSource::new(1031)
                .name("German")
                .string(NlfStringId::BtnNext, "&Weiter >"),
        )
        .unwrap();
    catalog
        .add_source(&ProgrammaticLanguageSource::new(1036).name("French"))
        .unwrap();

    catalog.define_lang_string("Greeting", 1031, "Hallo Welt");

    let resolved = catalog.resolve_lang_string("Greeting", 1036);
    assert_eq!(resolved.value, "Hallo Welt");
    assert!(resolved.used_fallback);
    assert_eq!(resolved.fallback_lang_id, Some(1031));
    assert!(matches!(
        resolved.warning,
        Some(LangWarning::MissingTranslation {
            lang_id: 1036,
            fallback_lang_id: Some(1031),
            ..
        })
    ));

    let btn_next = catalog.resolve_lang_string("^NextBtn", 1036);
    assert_eq!(btn_next.value, "&Weiter >");
    assert!(btn_next.used_fallback);
    assert_eq!(btn_next.fallback_lang_id, Some(1031));
}

// ============================================================================
// 5. Incremental LangTablePlanner, transitive refs, recursion & escaping
// ============================================================================

#[test]
fn planner_transitive_refs_and_cycle_detection() {
    let mut catalog = LanguageCatalog::default_english();
    catalog.define_lang_string("Outer", 1033, "Prefix $(Inner) $$(Escaped)");
    catalog.define_lang_string("Inner", 1033, "Core $(^DirSubText)");

    assert_eq!(
        extract_references("Prefix $(Inner) $$(Escaped) $$$(Third) $(Unclosed"),
        vec!["Inner".to_string(), "Third".to_string()]
    );
    assert_eq!(parse_direct_lang_ref("$(Inner)"), Some("Inner"));
    assert_eq!(parse_direct_lang_ref("$(Inner) extra"), None);

    let mut planner = LangTablePlanner::new(TableMode::Install);
    let outer_slot = planner.define_lang_string("Outer");
    assert_eq!(outer_slot, 0);

    let planned = planner.plan_manifest_languages(&catalog).unwrap();
    assert_eq!(planned.slot_index("Outer"), Some(0));
    assert!(planned.slot_index("Inner").is_some());
    assert!(planned.slot_index("^DirSubText").is_some());
    assert_eq!(planned.slot_index("Escaped"), None);

    // Cycle detection
    let mut cyclic = LanguageCatalog::default_english();
    cyclic.define_lang_string("A", 1033, "Hi $(B)");
    cyclic.define_lang_string("B", 1033, "Yo $(A)");

    let err = cyclic
        .plan_manifest_languages(TableMode::Install, &["A"])
        .expect_err("expected recursive cycle error");
    assert!(matches!(err, LangError::RecursiveLangString { lang_id: 1033, .. }));

    let exp_err = cyclic
        .expand_references("$(A)", 1033)
        .expect_err("expected expand cycle error");
    assert!(matches!(
        exp_err,
        LangError::RecursiveLangString { lang_id: 1033, .. }
    ));
}

#[test]
fn empty_catalog_synthesizes_default_english_for_plan_all() {
    let empty = LanguageCatalog::new();
    let planned = empty
        .plan_all_manifest_languages(TableMode::Uninstall)
        .unwrap();
    assert_eq!(planned.languages.len(), 1);
    assert_eq!(planned.languages[0].lang_id, DEFAULT_LANG_ID);
    assert!(planned.ui_slot(UiStringId::UninstallCaption).is_some());
    assert!(planned.ui_slot(UiStringId::Branding).is_some());
    assert_eq!(
        planned.languages[0].get_ui_string(UiStringId::UninstallCaption),
        Some("$(^Name) Uninstall")
    );
}

// ============================================================================
// 6. NLF v6 parser encodings (UTF-8 BOM, UTF-16LE/BE, ANSI CP1251, CP932) & errors
// ============================================================================

fn build_synthetic_nlf_text(lang_id: u16, font: &str, size: &str, cp: &str, rtl: &str) -> String {
    let mut lines = vec![
        "# Header comment".to_string(),
        "; Semicolon comment".to_string(),
        String::new(),
        "NLF v6".to_string(),
        lang_id.to_string(),
        font.to_string(),
        size.to_string(),
        cp.to_string(),
        rtl.to_string(),
    ];
    for id in NlfStringId::file_entries() {
        lines.push(format!("# {}", id.lang_string_name()));
        let val = id.default_english().unwrap();
        let escaped = val
            .replace('\r', "\\r")
            .replace('\n', "\\n")
            .replace('\t', "\\t");
        if escaped.is_empty() || escaped.starts_with(' ') || escaped.ends_with(' ') {
            lines.push(format!("\"{escaped}\""));
        } else {
            lines.push(escaped);
        }
    }
    lines.join("\r\n")
}

#[test]
fn nlf_encodings_utf8_utf16le_utf16be_and_ansi_codepages() {
    // 1) UTF-16LE BOM
    let text = build_synthetic_nlf_text(1033, "-", "-", "-", "-");
    let mut utf16le = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    let spec_le = NlfFileSource::from_bytes_named("EnglishLE", utf16le)
        .load()
        .expect("parse UTF-16LE NLF");
    assert_eq!(spec_le.lang_id, 1033);
    assert_eq!(spec_le.codepage, DEFAULT_ASCII_CODEPAGE);
    assert_eq!(spec_le.name.as_deref(), Some("EnglishLE"));
    assert_eq!(spec_le.strings.len(), 89);

    // 2) UTF-16BE BOM
    let mut utf16be = vec![0xFE, 0xFF];
    for unit in text.encode_utf16() {
        utf16be.extend_from_slice(&unit.to_be_bytes());
    }
    let spec_be = NlfFileSource::from_bytes(utf16be)
        .with_name("EnglishBE")
        .load()
        .expect("parse UTF-16BE NLF");
    assert_eq!(spec_be.lang_id, 1033);
    assert_eq!(spec_be.name.as_deref(), Some("EnglishBE"));
    assert_eq!(spec_be.strings, spec_le.strings);

    // 3) ANSI CP1251 (Russian, NO BOM!)
    let mut ru_text = build_synthetic_nlf_text(1049, "-", "-", "1251", "-");
    ru_text = ru_text.replace("Cancel", "Отмена");
    let (cp1251_bytes, _, had_unmappable) = encoding_rs::WINDOWS_1251.encode(&ru_text);
    assert!(!had_unmappable);
    let spec_ru = parse_nlf_v6(&cp1251_bytes, Some("Russian".to_string()))
        .expect("parse ANSI CP1251 NLF");
    assert_eq!(spec_ru.lang_id, 1049);
    assert_eq!(spec_ru.codepage, 1251);
    assert_eq!(spec_ru.get_string(NlfStringId::BtnCancel), Some("Отмена"));

    // 4) ANSI CP932 (Japanese Shift_JIS with non-ASCII font name BEFORE codepage line, NO BOM!)
    let mut jp_text = build_synthetic_nlf_text(1041, "ＭＳ Ｐゴシック", "9", "932", "-");
    jp_text = jp_text.replace("Cancel", "キャンセル");
    let (sjis_bytes, _, had_unmappable) = encoding_rs::SHIFT_JIS.encode(&jp_text);
    assert!(!had_unmappable);
    let spec_jp = parse_nlf_v6(&sjis_bytes, Some("Japanese".to_string()))
        .expect("parse ANSI CP932 NLF");
    assert_eq!(spec_jp.lang_id, 1041);
    assert_eq!(spec_jp.codepage, 932);
    assert_eq!(spec_jp.font_name.as_deref(), Some("ＭＳ Ｐゴシック"));
    assert_eq!(spec_jp.font_size, Some(9));
    assert_eq!(spec_jp.get_string(NlfStringId::BtnCancel), Some("キャンセル"));
}

#[test]
fn nlf_strict_validation_unescape_rules_and_zero_lang_id() {
    assert_eq!(unescape_nlf_string(r"a\rb\nc\td"), "a\rb\nc\td");
    assert_eq!(unescape_nlf_string(r#"\\ \" \I \C"#), r#"\\ \" \I \C"#);
    assert_eq!(unescape_nlf_string(r"\\n"), r"\\n");
    assert_eq!(unescape_nlf_string(r"trailing\"), r"trailing\");

    assert_eq!(trim_nlf_quotes(r#""""#), "");
    assert_eq!(trim_nlf_quotes(r#""Space: ""#), "Space: ");
    assert_eq!(trim_nlf_quotes(r#""ב"#), r#""ב"#);
    assert_eq!(trim_nlf_quotes(" K"), " K");

    let v1 = build_synthetic_nlf_text(1033, "-", "-", "-", "-").replace("NLF v6", "NLF v1");
    assert!(matches!(
        parse_nlf_v6(v1.as_bytes(), None),
        Err(LangError::UnsupportedNlfVersion {
            version: 1,
            expected: 6
        })
    ));
    let v7 = build_synthetic_nlf_text(1033, "-", "-", "-", "-").replace("NLF v6", "NLF v7");
    assert!(matches!(
        parse_nlf_v6(v7.as_bytes(), None),
        Err(LangError::UnsupportedNlfVersion {
            version: 7,
            expected: 6
        })
    ));

    assert!(matches!(
        parse_nlf_v6(b"NOT_NLF\n1033\n", None),
        Err(LangError::InvalidNlfHeader { .. })
    ));

    let bad_cp = build_synthetic_nlf_text(1033, "-", "-", "65001", "-");
    assert!(matches!(
        parse_nlf_v6(bad_cp.as_bytes(), None),
        Err(LangError::InvalidUnicodeCodepage(65001))
    ));

    let mut u_nlf = vec![0xEF, 0xBB, 0xBF];
    u_nlf.extend_from_slice(build_synthetic_nlf_text(1081, "-", "-", "1200", "-").as_bytes());
    let u_spec = parse_nlf_v6(&u_nlf, Some("Hindi".to_string())).unwrap();
    assert_eq!(u_spec.codepage, UNICODE_CODEPAGE);
    assert!(u_spec.is_unicode_only());

    assert!(matches!(
        parse_nlf_v6(b"NLF v6\n1033\n-\n-\n-\n-\nOnlyOneLine\n", None),
        Err(LangError::UnexpectedEof { .. })
    ));

    let mut cat = LanguageCatalog::default_english();
    assert!(matches!(
        cat.add_language(LanguageSpec::default_english()),
        Err(LangError::DuplicateLanguage(1033))
    ));

    assert!(matches!(
        ProgrammaticLanguageSource::new(0).name("Bad").load(),
        Err(LangError::InvalidLangId { .. })
    ));
    assert!(matches!(
        JsonLanguageSource::from_json(r#"{"lang_id": 0, "name": "Bad"}"#).load(),
        Err(LangError::InvalidLangId { .. })
    ));

    let mut cat2 = LanguageCatalog::new();
    cat2.add_source(&ProgrammaticLanguageSource::new(1031).name("German"))
        .unwrap();
    cat2.define_lang_string("AutoLang", 0, "Automatisch");
    assert_eq!(
        cat2.get_lang_string("AutoLang")
            .unwrap()
            .translations
            .get(&1031)
            .map(String::as_str),
        Some("Automatisch")
    );
}

#[test]
fn missing_translation_policy_empty_vs_fallback() {
    let mut catalog = LanguageCatalog::default_english();
    catalog
        .add_source(&ProgrammaticLanguageSource::new(1031).name("German"))
        .unwrap();
    catalog.define_lang_string("OnlyInEnglish", 1033, "Hello from English");

    let empty_res = catalog.resolve_lang_string_with_policy(
        "OnlyInEnglish",
        1031,
        MissingTranslationPolicy::Empty,
    );
    assert_eq!(empty_res.value, "");
    assert!(!empty_res.used_fallback);
    assert_eq!(empty_res.fallback_lang_id, None);
    assert!(matches!(
        empty_res.warning,
        Some(LangWarning::MissingTranslation {
            lang_id: 1031,
            fallback_lang_id: None,
            ..
        })
    ));

    catalog.set_missing_translation_policy(MissingTranslationPolicy::Empty);
    assert_eq!(
        catalog.missing_translation_policy(),
        MissingTranslationPolicy::Empty
    );

    let exp = catalog
        .expand_references("Prefix [$(OnlyInEnglish)] [$(^NextBtn)]", 1031)
        .unwrap();
    assert_eq!(exp.text, "Prefix [] [&Next >]");
    assert_eq!(exp.warnings.len(), 1);

    let planned = catalog
        .plan_manifest_languages(TableMode::Install, &["OnlyInEnglish"])
        .unwrap();
    let slot = planned.slot_index("OnlyInEnglish").unwrap();
    assert_eq!(
        planned.language(1033).unwrap().get_slot(slot),
        Some("Hello from English")
    );
    assert_eq!(planned.language(1031).unwrap().get_slot(slot), Some(""));

    let json = serde_json::to_string(&catalog).unwrap();
    let rt: LanguageCatalog = serde_json::from_str(&json).unwrap();
    assert_eq!(
        rt.missing_translation_policy(),
        MissingTranslationPolicy::Empty
    );
}

#[test]
fn nlf_v2_through_v5_compatibility_fills_missing_with_english_defaults() {
    let min_ver = |id: BuiltinStringId| -> u32 {
        match id {
            BuiltinStringId::BtnLicenseAgree | BuiltinStringId::BtnLicenseDisagree => 3,
            BuiltinStringId::LogInstallProcess
            | BuiltinStringId::Byte
            | BuiltinStringId::Kilo
            | BuiltinStringId::Mega
            | BuiltinStringId::Giga
            | BuiltinStringId::Registering
            | BuiltinStringId::Unregistering => 4,
            BuiltinStringId::FileErrorNoIgnore => 5,
            BuiltinStringId::UnSubCaptionOptions
            | BuiltinStringId::UnSubCaptionDir
            | BuiltinStringId::ClickNext
            | BuiltinStringId::ClickInstall
            | BuiltinStringId::ClickUninstall
            | BuiltinStringId::LicenseText
            | BuiltinStringId::LicenseTextFsCb
            | BuiltinStringId::LicenseTextFsRb
            | BuiltinStringId::UnLicenseText
            | BuiltinStringId::UnLicenseTextFsCb
            | BuiltinStringId::UnLicenseTextFsRb
            | BuiltinStringId::CompText
            | BuiltinStringId::UnCompText
            | BuiltinStringId::UnCompSubText1
            | BuiltinStringId::UnCompSubText1NoInstTypes
            | BuiltinStringId::UnCompSubText2
            | BuiltinStringId::DirText
            | BuiltinStringId::DirBrowseText
            | BuiltinStringId::UnDirText
            | BuiltinStringId::UnDirSubText
            | BuiltinStringId::UnDirBrowseText
            | BuiltinStringId::UninstText => 6,
            _ => 2,
        }
    };

    let build_nlf_version = |ver: u32| -> String {
        let mut lines = vec![
            format!("NLF v{ver}"),
            "1031".to_string(),
            "-".to_string(),
            "-".to_string(),
            "1252".to_string(),
            "-".to_string(),
        ];
        for id in BuiltinStringId::file_entries() {
            if min_ver(id) <= ver {
                lines.push(format!("V{ver}_{}", id.lang_string_name()));
            }
        }
        lines.join("\r\n")
    };

    let v5_text = build_nlf_version(5);
    let spec_v5 = parse_nlf(v5_text.as_bytes(), Some("LegacyV5".into())).expect("parse NLF v5");
    assert_eq!(spec_v5.lang_id, 1031);
    assert_eq!(spec_v5.strings.len(), BuiltinStringId::FILE_ENTRY_COUNT);
    assert!(spec_v5.has_all_builtin_strings());
    assert_eq!(
        spec_v5.get_string(BuiltinStringId::BtnNext),
        Some("V5_^NextBtn")
    );
    assert_eq!(
        spec_v5.get_string(BuiltinStringId::ClickNext),
        BuiltinStringId::ClickNext.default_english()
    );

    let v2_text = build_nlf_version(2);
    let spec_v2 = parse_nlf(v2_text.as_bytes(), Some("LegacyV2".into())).expect("parse NLF v2");
    assert_eq!(spec_v2.strings.len(), BuiltinStringId::FILE_ENTRY_COUNT);
    assert_eq!(
        spec_v2.get_string(BuiltinStringId::Branding),
        Some("V2_^Branding")
    );
    assert_eq!(
        spec_v2.get_string(BuiltinStringId::UninstText),
        BuiltinStringId::UninstText.default_english()
    );
}

#[test]
fn builtin_string_id_aliases_and_catalog_helpers() {
    let id: BuiltinStringId = NlfStringId::BtnNext;
    assert_eq!(id, BuiltinStringId::BtnNext);
    assert_eq!(BUILTIN_STRING_TABLE, NLF_STRING_TABLE);

    let direct = ResolvedString::direct("Hello");
    assert_eq!(direct.value, "Hello");
    assert!(!direct.used_fallback);
    assert_eq!(direct.fallback_lang_id, None);
    assert_eq!(direct.warning, None);

    let mut cat = LanguageCatalog::new();
    assert_eq!(cat.default_codepage(), DEFAULT_ASCII_CODEPAGE);
    assert!(!cat.has_inner_override(BuiltinStringId::Caption));
    cat.set_inner_string(BuiltinStringId::Caption, "My Custom Setup");
    assert!(cat.has_inner_override(BuiltinStringId::Caption));

    cat.add_source(
        &ProgrammaticLanguageSource::new(1049)
            .name("Russian")
            .codepage(1251),
    )
    .unwrap();
    assert_eq!(cat.default_codepage(), 1251);
    assert_eq!(NLF_STRINGS_NO_SPECIAL, 91);
}

#[test]
fn h2_lang_catalog_dag_expansion_and_long_chain_are_bounded() {
    let mut cat = LanguageCatalog::new();
    cat.add_source(&ProgrammaticLanguageSource::new(1033).name("English"))
        .unwrap();
    cat.define_lang_string("L0", 1033, "base");
    for i in 1..=18 {
        let prev = i - 1;
        cat.define_lang_string(
            format!("L{i}"),
            1033,
            format!("$(L{prev})$(L{prev})$(L{prev})$(L{prev})"),
        );
    }
    let err = cat
        .expand_references("$(L18)", 1033)
        .expect_err("DAG LangString expansion must fail instead of OOM/hang");
    assert!(!err.to_string().is_empty());

    // Long non-cyclic LangString chain must not stack-overflow dfs_cycle
    let mut chain_cat = LanguageCatalog::new();
    chain_cat
        .add_source(&ProgrammaticLanguageSource::new(1033).name("English"))
        .unwrap();
    chain_cat.define_lang_string("C0", 1033, "leaf");
    for i in 1..=1200 {
        chain_cat.define_lang_string(format!("C{i}"), 1033, format!("$(C{})", i - 1));
    }
    assert!(
        chain_cat.plan_all_manifest_languages(TableMode::Install).is_ok(),
        "long non-cyclic LangString chain should succeed iteratively"
    );
}

#[test]
fn l6_invalid_nlf_header_message_mentions_v2_to_v6() {
    let err = parse_nlf(b"BAD HEADER\n", Some("Bad".into())).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("v2") && msg.contains("v6"),
        "unexpected InvalidNlfHeader message: {msg}"
    );
}

#[test]
fn l6_empty_inner_override_is_preserved() {
    let mut cat = LanguageCatalog::default_english();
    cat.set_inner_string(BuiltinStringId::Completed, "");
    let resolved = cat.resolve_lang_string("^Completed", DEFAULT_LANG_ID);
    assert_eq!(resolved.value, "");
}

#[test]
fn review3_nsi_010_and_014_fallback_cycle_inner_cycle_and_nlf_header_trim() {
    // NSI-010: Cross-language fallback cycle (1031 defines A -> $(B); fallback 1033 defines B -> $(A))
    let mut fb_cat = LanguageCatalog::default_english();
    fb_cat
        .add_source(&ProgrammaticLanguageSource::new(1031).name("German"))
        .unwrap();
    fb_cat.define_lang_string("A", 1031, "$(B)");
    fb_cat.define_lang_string("B", 1033, "$(A)");
    let fb_err = fb_cat
        .plan_all_manifest_languages(TableMode::Install)
        .expect_err("NSI-010: fallback-induced cycle must be detected");
    assert!(
        matches!(fb_err, LangError::RecursiveLangString { .. }),
        "expected RecursiveLangString, got {fb_err:?}"
    );

    // NSI-010: inner_overrides cycle (^SetupCaption -> $(^Branding), ^Branding -> $(^SetupCaption))
    let mut inner_cat = LanguageCatalog::default_english();
    inner_cat.set_inner_string(BuiltinStringId::Caption, "$(^Branding)");
    inner_cat.set_inner_string(BuiltinStringId::Branding, "$(^SetupCaption)");
    let inner_err = inner_cat
        .plan_all_manifest_languages(TableMode::Install)
        .expect_err("NSI-010: inner_overrides cycle must be detected");
    assert!(
        matches!(inner_err, LangError::RecursiveLangString { .. }),
        "expected RecursiveLangString, got {inner_err:?}"
    );

    // NSI-014: .nlf header line with leading/trailing spaces parses cleanly
    let padded_nlf = build_synthetic_nlf_text(1033, "-", "-", "-", "-")
        .replace("NLF v6", "  NLF v6  ");
    let spec = parse_nlf_v6(padded_nlf.as_bytes(), Some("Padded".into()))
        .expect("NSI-014: trimmed NLF header must parse");
    assert_eq!(spec.lang_id, 1033);
}

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use rsis::lang::{
    extract_references, parse_direct_lang_ref, parse_nlf, parse_nlf_v6, trim_nlf_quotes,
    unescape_nlf_string, BuiltinStringId, JsonLanguageSource, LangError, LangTablePlanner,
    LangWarning, LanguageCatalog, LanguageSource, LanguageSpec, MissingTranslationPolicy,
    NlfFileSource, NlfStringId, ProgrammaticLanguageSource, ResolvedString, StaticSlotScope,
    TableMode, BUILTIN_STRING_TABLE, DEFAULT_ASCII_CODEPAGE, LANGTABLE_HEADER_BYTES,
    NLF_STRINGS_NO_SPECIAL, NLF_STRING_COUNT, NLF_STRING_TABLE, NSIS_DEFAULT_LANG,
    STATIC_LANG_STRING_COUNT, UNICODE_CODEPAGE,
};

// ============================================================================
// 1. Verify EVERY SINGLE .nlf file in D:\NSIS\Contrib\Language files\*.nlf
// ============================================================================

#[test]
fn load_all_nsis_nlf_files() {
    let dir = Path::new(r"D:\NSIS\Contrib\Language files");
    assert!(
        dir.is_dir(),
        "Expected NSIS language files directory at {}",
        dir.display()
    );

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

        // Every string except UnDirSubText (which is intentionally `""`) must be non-empty.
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

        // Spot-check key language metadata
        match expected_name {
            "English" => {
                assert_eq!(spec.lang_id, 1033);
                assert_eq!(spec.codepage, 1252);
                assert_eq!(spec.font_name, None);
                assert_eq!(spec.font_size, None);
                assert!(!spec.rtl);
                assert_eq!(
                    spec.get_string(NlfStringId::Branding),
                    Some("Nullsoft Install System %s")
                );
                assert_eq!(spec.get_string(NlfStringId::UnDirSubText), Some(""));
                assert_eq!(
                    spec.get_string(NlfStringId::SpaceAvail),
                    Some("Space available: ")
                );
                assert_eq!(spec.get_string(NlfStringId::Kilo), Some(" K"));
                assert!(spec
                    .get_string(NlfStringId::FileError)
                    .unwrap()
                    .contains("\r\n\r\n$0\r\n\r\n"));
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
                // Hebrew ^Byte line is `"ב` (single leading quote, must NOT be stripped)
                assert!(spec
                    .get_string(NlfStringId::Byte)
                    .unwrap()
                    .starts_with('"'));
            }
            "Farsi" => {
                assert_eq!(spec.lang_id, 1065);
                assert_eq!(spec.codepage, 1256);
                assert!(spec.rtl);
            }
            "Pashto" => {
                assert_eq!(spec.lang_id, 1123);
                assert_eq!(spec.codepage, 1256);
                assert!(spec.rtl);
            }
            "Japanese" => {
                assert_eq!(spec.lang_id, 1041);
                assert_eq!(spec.codepage, 932);
                assert_eq!(spec.font_name.as_deref(), Some("ＭＳ Ｐゴシック"));
                assert_eq!(spec.font_size, Some(9));
                assert!(!spec.rtl);
            }
            "Korean" => {
                assert_eq!(spec.lang_id, 1042);
                assert_eq!(spec.codepage, 949);
                assert_eq!(spec.font_name.as_deref(), Some("굴림"));
                assert_eq!(spec.font_size, Some(9));
            }
            "SimpChinese" => {
                assert_eq!(spec.lang_id, 2052);
                assert_eq!(spec.codepage, 936);
                assert_eq!(spec.font_name.as_deref(), Some("宋体"));
                assert_eq!(spec.font_size, Some(9));
            }
            "TradChinese" => {
                assert_eq!(spec.lang_id, 1028);
                assert_eq!(spec.codepage, 950);
                assert_eq!(spec.font_name.as_deref(), Some("新細明體"));
                assert_eq!(spec.font_size, Some(9));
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
// 2. Verify NlfStringId count, indices, defaults & static IDs vs ref/nsis
// ============================================================================

#[test]
fn nlf_string_id_matches_ref_nsis_lang_cpp_and_lang_h() {
    // Structural invariants
    assert_eq!(NlfStringId::COUNT, 95);
    assert_eq!(NlfStringId::NO_SPECIAL_COUNT, 91);
    assert_eq!(NlfStringId::FILE_ENTRY_COUNT, 89);
    assert_eq!(NLF_STRING_TABLE.len(), NLF_STRING_COUNT);
    assert_eq!(NlfStringId::all().len(), NLF_STRING_COUNT);
    assert_eq!(NlfStringId::file_entries().count(), 89);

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
    }
    assert_eq!(NlfStringId::from_index(NLF_STRING_COUNT), None);

    // Verify exact 36 static slots for both Install and Uninstall modes matching exehead/lang.h
    let install_statics: Vec<_> = NlfStringId::static_ids(TableMode::Install).collect();
    let uninstall_statics: Vec<_> = NlfStringId::static_ids(TableMode::Uninstall).collect();
    assert_eq!(install_statics.len(), STATIC_LANG_STRING_COUNT);
    assert_eq!(uninstall_statics.len(), STATIC_LANG_STRING_COUNT);

    assert_eq!(install_statics[0], NlfStringId::Branding);
    assert_eq!(install_statics[1], NlfStringId::Caption);
    assert_eq!(install_statics[2], NlfStringId::Name);
    assert_eq!(install_statics[3], NlfStringId::SpaceAvail);
    assert_eq!(install_statics[4], NlfStringId::SpaceReq);
    assert_eq!(install_statics[5], NlfStringId::CantWrite);
    assert_eq!(install_statics[35], NlfStringId::Giga);

    assert_eq!(uninstall_statics[0], NlfStringId::Branding);
    assert_eq!(uninstall_statics[1], NlfStringId::UninstallCaption);
    assert_eq!(uninstall_statics[2], NlfStringId::Name);
    assert_eq!(uninstall_statics[35], NlfStringId::Giga);

    assert_eq!(NlfStringId::Branding.static_nsis_ref(TableMode::Install), Some(-1));
    assert_eq!(NlfStringId::Caption.static_nsis_ref(TableMode::Install), Some(-2));
    assert_eq!(NlfStringId::Caption.static_nsis_ref(TableMode::Uninstall), None);
    assert_eq!(
        NlfStringId::UninstallCaption.static_nsis_ref(TableMode::Uninstall),
        Some(-2)
    );
    assert_eq!(NlfStringId::Giga.static_nsis_ref(TableMode::Install), Some(-36));

    // Cross-check every single entry directly against D:\Downoloads\rsis\ref\nsis\Source\lang.cpp
    let lang_cpp_path = Path::new(r"D:\Downoloads\rsis\ref\nsis\Source\lang.cpp");
    assert!(
        lang_cpp_path.is_file(),
        "Expected reference file at {}",
        lang_cpp_path.display()
    );
    let lang_cpp = fs::read_to_string(lang_cpp_path).expect("read lang.cpp");
    let start = lang_cpp
        .find("NLFString NLFStrings[NLF_STRINGS] = {")
        .expect("find NLFStrings table in lang.cpp");
    let after_start = &lang_cpp[start..];
    let end = after_start.find("};").expect("find end of NLFStrings table");
    let table_body = &after_start[..end];

    let mut cpp_entries: Vec<(String, Option<String>, StaticSlotScope)> = Vec::new();
    for line in table_body.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("{_T(\"") {
            continue;
        }
        // Parse: {_T("^Name"), _T("default"), STATIC}, or {_T("^NameDA"), 0, NONE_STATIC},
        let after_first = trimmed.strip_prefix("{_T(\"").unwrap();
        let name_end = after_first.find("\")").unwrap();
        let name = after_first[..name_end].to_string();

        let rest = after_first[name_end + 2..].trim_start();
        let rest = rest.strip_prefix(',').unwrap().trim_start();

        let (default_val, after_default) = if let Some(after_zero) = rest.strip_prefix('0') {
            (None, after_zero.trim_start())
        } else {
            let after_t = rest.strip_prefix("_T(\"").unwrap();
            let mut decoded = String::new();
            let mut chars = after_t.chars();
            let mut byte_idx = 0;
            while let Some(ch) = chars.next() {
                byte_idx += ch.len_utf8();
                if ch == '"' {
                    break;
                }
                if ch == '\\' {
                    let esc = chars.next().unwrap();
                    byte_idx += esc.len_utf8();
                    match esc {
                        'r' => decoded.push('\r'),
                        'n' => decoded.push('\n'),
                        't' => decoded.push('\t'),
                        '"' => decoded.push('"'),
                        '\\' => decoded.push('\\'),
                        other => panic!("unexpected escape \\{other} in lang.cpp"),
                    }
                } else {
                    decoded.push(ch);
                }
            }
            let tail = after_t[byte_idx..].trim_start();
            let tail = tail.strip_prefix(')').unwrap().trim_start();
            (Some(decoded), tail)
        };

        let scope_str = after_default
            .strip_prefix(',')
            .unwrap()
            .trim_start()
            .split('}')
            .next()
            .unwrap()
            .trim();
        let scope = match scope_str {
            "NONE_STATIC" => StaticSlotScope::None,
            "INSTALL_STATIC" => StaticSlotScope::Install,
            "UNINSTALL_STATIC" => StaticSlotScope::Uninstall,
            "BOTH_STATIC" => StaticSlotScope::Both,
            other => panic!("unexpected STATICID `{other}` in lang.cpp"),
        };

        cpp_entries.push((name, default_val, scope));
    }

    assert_eq!(
        cpp_entries.len(),
        NLF_STRING_COUNT,
        "Parsed entry count from lang.cpp must equal NLF_STRING_COUNT (95)"
    );

    for (idx, (cpp_name, cpp_default, cpp_scope)) in cpp_entries.iter().enumerate() {
        let meta = &NLF_STRING_TABLE[idx];
        assert_eq!(
            meta.lang_string_name,
            cpp_name.as_str(),
            "Name mismatch at index {idx}"
        );
        assert_eq!(
            meta.default_english,
            cpp_default.as_deref(),
            "Default English mismatch at index {idx} ({cpp_name})"
        );
        assert_eq!(
            meta.static_scope, *cpp_scope,
            "StaticSlotScope mismatch at index {idx} ({cpp_name})"
        );
    }

    // Also verify enum count in lang.h (NLF_STRINGS_NO_SPECIAL = 91, NLF_STRINGS = 95)
    let lang_h_path = Path::new(r"D:\Downoloads\rsis\ref\nsis\Source\lang.h");
    let lang_h = fs::read_to_string(lang_h_path).expect("read lang.h");
    let enum_start = lang_h.find("enum {\r\n  NLF_BRANDING").or_else(|| lang_h.find("enum {\n  NLF_BRANDING")).expect("find NLF enum in lang.h");
    let enum_body = &lang_h[enum_start..];
    let enum_end = enum_body.find("};").expect("find end of NLF enum");
    let enum_slice = &enum_body[..enum_end];

    let mut non_special = 0usize;
    let mut special = 0usize;
    let mut past_marker = false;
    for line in enum_slice.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("NLF_STRINGS_NO_SPECIAL") {
            past_marker = true;
            continue;
        }
        if trimmed.starts_with("NLF_STRINGS") {
            break;
        }
        if trimmed.starts_with("NLF_") {
            if past_marker {
                special += 1;
            } else {
                non_special += 1;
            }
        }
    }
    assert_eq!(non_special, NLF_STRINGS_NO_SPECIAL);
    assert_eq!(non_special + special, NLF_STRING_COUNT);
}

// ============================================================================
// 3. Multi-language LanguageCatalog with ZERO .nlf files (Programmatic + JSON)
// ============================================================================

#[test]
fn multi_language_catalog_without_nlf_files_and_serde_roundtrip() {
    // Start with built-in English defaults (zero .nlf files)
    let mut catalog = LanguageCatalog::default_english();
    assert_eq!(catalog.language_count(), 1);
    assert!(catalog.contains_language(NSIS_DEFAULT_LANG));

    // Add a custom language via ProgrammaticLanguageSource (fluent builder)
    let pirate = ProgrammaticLanguageSource::new(2057)
        .name("PirateEnglish")
        .font("Trebuchet MS", 9)
        .codepage(1252)
        .rtl(false)
        .string(NlfStringId::BtnNext, "&Sail On >")
        .string(NlfStringId::BtnBack, "< &Astern")
        .string(NlfStringId::BtnInstall, "&Plunder")
        .string(NlfStringId::Caption, "$(^Name) Voyage");

    let pirate_id = catalog.add_source(&pirate).expect("add programmatic source");
    assert_eq!(pirate_id, 2057);

    // Add a third language via JsonLanguageSource (zero .nlf syntax, tested via tempfile too!)
    // Includes both PascalCase variant names and ^Internal alias keys!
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

    let json_source = JsonLanguageSource::from_path(tmp.path());
    let german_id = catalog.add_source(&json_source).expect("add json source");
    assert_eq!(german_id, 1031);

    // Also test JsonLanguageSource serialization roundtrip on LanguageSpec
    let german_spec = catalog.language(1031).unwrap();
    let serialized_spec = JsonLanguageSource::serialize_spec_pretty(german_spec).unwrap();
    assert!(
        !serialized_spec.contains("NLF v6"),
        "JSON serialization must have zero .nlf syntax"
    );
    let reloaded_spec = JsonLanguageSource::from_json(serialized_spec).load().unwrap();
    assert_eq!(&reloaded_spec, german_spec);

    // Configure global inner strings and user LangStrings + LicenseLangStrings
    catalog.set_app_name("Foo & Bar", None);
    catalog.set_branding_version("v3.12");

    // Welcome defined for English (1033) and Pirate (2057), deliberately MISSING for German (1031)!
    assert!(catalog
        .define_lang_string("WelcomeMsg", 1033, "Welcome to $(^Name)!")
        .is_none());
    assert!(catalog
        .define_lang_string("WelcomeMsg", 2057, "Ahoy from $(^Name)!")
        .is_none());

    // Overwriting emits non-fatal DuplicateLangString warning
    let dup_warn = catalog.define_lang_string("WelcomeMsg", 2057, "Ahoy, welcome to $(^Name)!");
    assert!(matches!(
        dup_warn,
        Some(LangWarning::DuplicateLangString { lang_id: 2057, .. })
    ));

    // LicenseLangString (plain text for English, RTF for German, missing for Pirate -> English fallback)
    assert!(catalog
        .define_license_lang_string("AppLicense", 1033, "MIT License $(not_expanded)")
        .is_none());
    assert!(catalog
        .define_license_lang_string("AppLicense", 1031, r"{\rtf1\ansi Deutsche Lizenz}")
        .is_none());

    assert!(!catalog.get_lang_string("AppLicense").unwrap().is_rtf(1033));
    assert!(catalog.get_lang_string("AppLicense").unwrap().is_rtf(1031));

    // Full LanguageCatalog JSON serialization roundtrip (as embedded by rsis::ir)
    let catalog_json = serde_json::to_string_pretty(&catalog).expect("serialize LanguageCatalog");
    let catalog_rt: LanguageCatalog =
        serde_json::from_str(&catalog_json).expect("deserialize LanguageCatalog");
    assert_eq!(catalog_rt, catalog);

    // Verify $(Name) / $(^Internal) expansion across all 3 languages
    // 1) English (1033)
    let en_exp = catalog_rt
        .expand_references("$(WelcomeMsg) [$(^NextBtn)] $(^DirText)", 1033)
        .unwrap();
    assert!(en_exp.warnings.is_empty());
    assert!(en_exp.text.starts_with("Welcome to Foo & Bar! [&Next >] Setup will install Foo && Bar"));

    // 2) Pirate (2057) — custom BtnNext + custom WelcomeMsg + fallback DirText
    let pirate_exp = catalog_rt
        .expand_references("$(WelcomeMsg) [$(^NextBtn)] [$(^Font)/$(^FontSize)]", 2057)
        .unwrap();
    assert!(pirate_exp.warnings.is_empty());
    assert_eq!(
        pirate_exp.text,
        "Ahoy, welcome to Foo & Bar! [&Sail On >] [Trebuchet MS/9]"
    );

    // 3) German (1031) — missing WelcomeMsg -> falls back to English + emits non-fatal warning!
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

    // 4) LicenseLangString does NOT expand `$(not_expanded)`!
    let lic_exp = catalog_rt.expand_references("$(AppLicense)", 1033).unwrap();
    assert!(lic_exp.warnings.is_empty());
    assert_eq!(lic_exp.text, "MIT License $(not_expanded)");

    // 5) Resolve full NSIS NB_LANGTABLES-compatible tables
    let resolved = catalog_rt
        .resolve_tables(TableMode::Install, &["WelcomeMsg", "AppLicense", "^NextBtn"])
        .expect("resolve tables");

    // 36 static slots + WelcomeMsg (36) + AppLicense (37) + ^NextBtn (38) = 39 slots
    // (^Name referenced by WelcomeMsg is already static slot 2!)
    assert_eq!(resolved.slot_count(), 39);
    assert_eq!(resolved.slot_index("^Branding"), Some(0));
    assert_eq!(resolved.nsis_ref("^Branding"), Some(-1));
    assert_eq!(resolved.slot_index("^SetupCaption"), Some(1));
    assert_eq!(resolved.nsis_ref("^SetupCaption"), Some(-2));
    assert_eq!(resolved.slot_index("^Name"), Some(2));
    assert_eq!(resolved.nsis_ref("^Name"), Some(-3));
    assert_eq!(resolved.slot_index("WelcomeMsg"), Some(36));
    assert_eq!(resolved.nsis_ref("welcomemsg"), Some(-37)); // case-insensitive!
    assert_eq!(resolved.slot_index("AppLicense"), Some(37));
    assert!(!resolved.slots[37].process);
    assert!(resolved.slots[37].is_license);
    assert_eq!(resolved.slot_index("^NextBtn"), Some(38));

    // Verify table size = 10 + 4 * 39 = 166 bytes
    assert_eq!(resolved.langtable_size_bytes(), LANGTABLE_HEADER_BYTES + 39 * 4);
    assert_eq!(resolved.tables.len(), 3);

    // Verify dlg_offset: English=0 (no font, LTR), Pirate=100 (custom font), German=0 (no font, LTR)
    assert_eq!(resolved.table_for_lang(1033).unwrap().dlg_offset, 0);
    assert_eq!(resolved.table_for_lang(2057).unwrap().dlg_offset, 100);
    assert_eq!(resolved.table_for_lang(1031).unwrap().dlg_offset, 0);

    // Verify ^Branding has %s formatted with v3.12
    assert_eq!(
        resolved.table_for_lang(1033).unwrap().get_slot(0),
        Some("Nullsoft Install System v3.12")
    );
    // Verify Pirate's custom ^SetupCaption
    assert_eq!(
        resolved.table_for_lang(2057).unwrap().get_slot(1),
        Some("$(^Name) Voyage")
    );
    // Verify German's fallback WelcomeMsg and Pirate's fallback AppLicense generated 2 warnings
    assert_eq!(resolved.warnings.len(), 2);
    assert_eq!(
        resolved.table_for_lang(1031).unwrap().get_slot(36),
        Some("Welcome to $(^Name)!")
    );
    assert_eq!(
        resolved.table_for_lang(2057).unwrap().get_slot(37),
        Some("MIT License $(not_expanded)")
    );

    // Verify NB_LANGTABLES binary packing (written in reverse registration order: 1031, 2057, 1033)
    let packed = resolved.pack_nb_langtables(|table, slot, _text| {
        (table.lang_id as i32) * 1000 + (slot.slot as i32)
    });
    let table_sz = resolved.langtable_size_bytes();
    assert_eq!(packed.len(), 3 * table_sz);

    // First binary record is last registered language (1031)
    assert_eq!(u16::from_le_bytes([packed[0], packed[1]]), 1031);
    assert_eq!(i32::from_le_bytes(packed[2..6].try_into().unwrap()), 0);
    assert_eq!(i32::from_le_bytes(packed[6..10].try_into().unwrap()), 0);
    assert_eq!(i32::from_le_bytes(packed[10..14].try_into().unwrap()), 1_031_000);

    // Second binary record is Pirate (2057, dlg_offset = 100)
    let off1 = table_sz;
    assert_eq!(u16::from_le_bytes([packed[off1], packed[off1 + 1]]), 2057);
    assert_eq!(
        i32::from_le_bytes(packed[off1 + 2..off1 + 6].try_into().unwrap()),
        100
    );

    // Third binary record is English (1033 — checked first by exehead's reverse loop!)
    let off2 = 2 * table_sz;
    assert_eq!(u16::from_le_bytes([packed[off2], packed[off2 + 1]]), 1033);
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

    // Only German defined; French must fall back to German (first registered language!)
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

    // Built-in string missing in French falls back to first language (German) when defined there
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
    let outer_ref = planner.define_lang_string("Outer").unwrap();
    assert_eq!(outer_ref, -37); // slot 36

    let tables = planner.finish(&catalog).unwrap();
    // Transitive discovery should allocate Inner (slot 37) and ^DirSubText (slot 38), NOT Escaped!
    assert_eq!(tables.slot_index("Outer"), Some(36));
    assert_eq!(tables.slot_index("Inner"), Some(37));
    assert_eq!(tables.slot_index("^DirSubText"), Some(38));
    assert_eq!(tables.slot_index("Escaped"), None);

    // Cycle detection
    let mut cyclic = LanguageCatalog::default_english();
    cyclic.define_lang_string("A", 1033, "Hi $(B)");
    cyclic.define_lang_string("B", 1033, "Yo $(A)");

    let err = cyclic
        .resolve_tables(TableMode::Install, &["A"])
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
fn empty_catalog_synthesizes_default_english_and_ansi_validation() {
    let empty = LanguageCatalog::new();
    let tables = empty.resolve_tables(TableMode::Uninstall, &[]).unwrap();
    assert_eq!(tables.tables.len(), 1);
    assert_eq!(tables.tables[0].lang_id, NSIS_DEFAULT_LANG);
    assert_eq!(tables.slot_count(), STATIC_LANG_STRING_COUNT);
    assert_eq!(tables.slots[1].name, "^UninstallCaption");

    // Unicode-only language rejected for ANSI target
    let mut unicode_cat = LanguageCatalog::default_english();
    unicode_cat
        .add_source(
            &ProgrammaticLanguageSource::new(1081)
                .name("Hindi")
                .unicode_only(),
        )
        .unwrap();
    assert!(matches!(
        unicode_cat.validate_for_ansi(),
        Err(LangError::UnicodeOnlyLanguageInAnsi { lang_id: 1081, .. })
    ));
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
fn nlf_strict_validation_and_unescape_rules() {
    // Unescape exact NSIS lang.cpp semantics
    assert_eq!(unescape_nlf_string(r"a\rb\nc\td"), "a\rb\nc\td");
    assert_eq!(unescape_nlf_string(r#"\\ \" \I \C"#), r#"\\ \" \I \C"#);
    assert_eq!(unescape_nlf_string(r"\\n"), r"\\n");
    assert_eq!(unescape_nlf_string(r"trailing\"), r"trailing\");

    // Quote trimming
    assert_eq!(trim_nlf_quotes(r#""""#), "");
    assert_eq!(trim_nlf_quotes(r#""Space: ""#), "Space: ");
    assert_eq!(trim_nlf_quotes(r#""ב"#), r#""ב"#);
    assert_eq!(trim_nlf_quotes(" K"), " K");

    // Reject NLF v1 and v7 (only v2..=v6 are supported, matching lang.cpp:969-974)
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

    // Reject bogus header
    assert!(matches!(
        parse_nlf_v6(b"NOT_NLF\n1033\n", None),
        Err(LangError::InvalidNlfHeader { .. })
    ));

    // Reject Unicode codepage 65001 (must be 1200 per lang.cpp:1045)
    let bad_cp = build_synthetic_nlf_text(1033, "-", "-", "65001", "-");
    assert!(matches!(
        parse_nlf_v6(bad_cp.as_bytes(), None),
        Err(LangError::InvalidUnicodeCodepage(65001))
    ));

    // Accept codepage 1200 with UTF-8 BOM
    let mut u_nlf = vec![0xEF, 0xBB, 0xBF];
    u_nlf.extend_from_slice(build_synthetic_nlf_text(1081, "-", "-", "1200", "-").as_bytes());
    let u_spec = parse_nlf_v6(&u_nlf, Some("Hindi".to_string())).unwrap();
    assert_eq!(u_spec.codepage, UNICODE_CODEPAGE);
    assert!(u_spec.is_unicode_only());

    // Reject truncated NLF file
    assert!(matches!(
        parse_nlf_v6(b"NLF v6\n1033\n-\n-\n-\n-\nOnlyOneLine\n", None),
        Err(LangError::UnexpectedEof { .. })
    ));

    // Duplicate language registration returns DuplicateLanguage
    let mut cat = LanguageCatalog::default_english();
    assert!(matches!(
        cat.add_language(LanguageSpec::default_english()),
        Err(LangError::DuplicateLanguage(1033))
    ));

    // lang_id == 0 uses last_used_lang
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

// ============================================================================
// 7. Regression tests: negative alias deref, ANSI codepages, Empty policy, NLF v2..v5
// ============================================================================

#[test]
fn pack_nb_langtables_dereferences_negative_alias_chains() {
    let mut catalog = LanguageCatalog::default_english();
    // Name without '&' => ^NameDA resolves to "$(^Name)" (a direct LangString alias!)
    catalog.set_app_name("PlainAppName", None);
    // Multi-hop user LangString alias chain (both forward and reverse slot ordering)
    catalog.define_lang_string("AliasFirst", 1033, "$(AliasMiddle)");
    catalog.define_lang_string("AliasMiddle", 1033, "$(AliasLeaf)");
    catalog.define_lang_string("AliasLeaf", 1033, "Resolved Leaf Text");
    catalog.define_lang_string("ReverseAlias", 1033, "$(AliasFirst)");

    let resolved = catalog
        .resolve_tables(
            TableMode::Install,
            &["^NameDA", "AliasFirst", "ReverseAlias"],
        )
        .expect("resolve alias tables");

    let name_slot = resolved.slot_index("^Name").unwrap();
    let nameda_slot = resolved.slot_index("^NameDA").unwrap();
    let first_slot = resolved.slot_index("AliasFirst").unwrap();
    let mid_slot = resolved.slot_index("AliasMiddle").unwrap();
    let leaf_slot = resolved.slot_index("AliasLeaf").unwrap();
    let rev_slot = resolved.slot_index("ReverseAlias").unwrap();

    // Verify ^NameDA actually holds "$(^Name)" before packing
    assert_eq!(
        resolved.table_for_lang(1033).unwrap().get_slot(nameda_slot),
        Some("$(^Name)")
    );

    // Simulate compiler's NB_STRINGS encoder: returns negative ref for direct `$(X)` aliases,
    // positive string-pool offset otherwise.
    let mut next_offset: i32 = 100;
    let packed = resolved.pack_nb_langtables(|_table, _slot, text| {
        if text.is_empty() {
            return 0;
        }
        if let Some(target) = parse_direct_lang_ref(text) {
            if let Some(neg_ref) = resolved.nsis_ref(target) {
                return neg_ref;
            }
        }
        let off = next_offset;
        next_offset += 10;
        off
    });

    assert_eq!(packed.len(), resolved.langtable_size_bytes());
    let slot_offsets: Vec<i32> = (0..resolved.slot_count())
        .map(|s| {
            let off = LANGTABLE_HEADER_BYTES + s * 4;
            i32::from_le_bytes(packed[off..off + 4].try_into().unwrap())
        })
        .collect();

    // NO raw negative integers may ever appear in NB_LANGTABLES!
    for (idx, &val) in slot_offsets.iter().enumerate() {
        assert!(
            val >= 0,
            "slot {idx} ({}) leaked negative offset {val} into NB_LANGTABLES",
            resolved.slots[idx].name
        );
    }

    // ^NameDA must resolve to the exact same positive NB_STRINGS offset as ^Name
    assert!(slot_offsets[name_slot] > 0);
    assert_eq!(slot_offsets[nameda_slot], slot_offsets[name_slot]);

    // Multi-hop chains (both forward and reverse slot indices) must all equal AliasLeaf's offset
    let leaf_off = slot_offsets[leaf_slot];
    assert!(leaf_off > 0);
    assert_eq!(slot_offsets[mid_slot], leaf_off);
    assert_eq!(slot_offsets[first_slot], leaf_off);
    assert_eq!(slot_offsets[rev_slot], leaf_off);

    // Defensive check: synthetic cycle or out-of-bounds negative ref terminates cleanly with 0
    let cyclic_packed = resolved.pack_nb_langtables(|_table, slot, _| {
        if slot.slot == first_slot {
            -(mid_slot as i32) - 1
        } else if slot.slot == mid_slot {
            -(first_slot as i32) - 1
        } else if slot.slot == leaf_slot {
            -9999 // out-of-bounds
        } else {
            42
        }
    });
    let read_slot = |s: usize| {
        let off = LANGTABLE_HEADER_BYTES + s * 4;
        i32::from_le_bytes(cyclic_packed[off..off + 4].try_into().unwrap())
    };
    assert_eq!(read_slot(first_slot), 0);
    assert_eq!(read_slot(mid_slot), 0);
    assert_eq!(read_slot(leaf_slot), 0);
}

#[test]
fn ansi_validation_rejects_all_unicode_and_unknown_codepages_and_zero_lang_id() {
    // Reject all Unicode codepages: 1200, 1201, 12000, 12001, 65001
    for cp in [1200u32, 1201, 12000, 12001, 65001] {
        let mut cat = LanguageCatalog::default_english();
        cat.add_source(
            &ProgrammaticLanguageSource::new(1081)
                .name(format!("UnicodeCP{cp}"))
                .codepage(cp),
        )
        .unwrap();
        assert!(
            matches!(
                cat.validate_for_ansi(),
                Err(LangError::UnicodeOnlyLanguageInAnsi { lang_id: 1081, .. })
            ),
            "expected validate_for_ansi() to reject Unicode codepage {cp}"
        );
    }

    // Reject unknown/unsupported codepage
    let mut unknown_cat = LanguageCatalog::default_english();
    unknown_cat
        .add_source(
            &ProgrammaticLanguageSource::new(1082)
                .name("UnknownCP")
                .codepage(99999),
        )
        .unwrap();
    assert!(matches!(
        unknown_cat.validate_for_ansi(),
        Err(LangError::UnsupportedCodepage(99999))
    ));

    // Reject lang_id == 0 in JsonLanguageSource and ProgrammaticLanguageSource
    assert!(matches!(
        ProgrammaticLanguageSource::new(0).name("Bad").load(),
        Err(LangError::InvalidLangId { .. })
    ));
    assert!(matches!(
        JsonLanguageSource::from_json(r#"{"lang_id": 0, "name": "Bad"}"#).load(),
        Err(LangError::InvalidLangId { .. })
    ));
}

#[test]
fn missing_translation_policy_empty_vs_fallback() {
    let mut catalog = LanguageCatalog::default_english();
    catalog
        .add_source(&ProgrammaticLanguageSource::new(1031).name("German"))
        .unwrap();
    catalog.define_lang_string("OnlyInEnglish", 1033, "Hello from English");

    // Explicit per-call Empty policy (NSIS lang.cpp:586-596 parity)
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

    // Catalog-level Empty policy applies to resolve_lang_string, expand_references, and resolve_tables
    catalog.set_missing_translation_policy(MissingTranslationPolicy::Empty);
    assert_eq!(
        catalog.missing_translation_policy(),
        MissingTranslationPolicy::Empty
    );

    let exp = catalog
        .expand_references("Prefix [$(OnlyInEnglish)] [$(^NextBtn)]", 1031)
        .unwrap();
    // User string left empty, built-in ^NextBtn still falls back to English default
    assert_eq!(exp.text, "Prefix [] [&Next >]");
    assert_eq!(exp.warnings.len(), 1);

    let resolved = catalog
        .resolve_tables(TableMode::Install, &["OnlyInEnglish"])
        .unwrap();
    let slot = resolved.slot_index("OnlyInEnglish").unwrap();
    assert_eq!(
        resolved.table_for_lang(1033).unwrap().get_slot(slot),
        Some("Hello from English")
    );
    assert_eq!(resolved.table_for_lang(1031).unwrap().get_slot(slot), Some(""));

    // JSON round-trip preserves MissingTranslationPolicy::Empty
    let json = serde_json::to_string(&catalog).unwrap();
    let rt: LanguageCatalog = serde_json::from_str(&json).unwrap();
    assert_eq!(
        rt.missing_translation_policy(),
        MissingTranslationPolicy::Empty
    );
}

#[test]
fn nlf_v2_through_v5_compatibility_fills_missing_with_english_defaults() {
    // Helper to build a synthetic NLF file for any version 2..=6 omitting newer entries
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

    // NLF v5 (67 entries present, 22 v6-only entries filled with English defaults)
    let v5_text = build_nlf_version(5);
    let spec_v5 = parse_nlf(v5_text.as_bytes(), Some("LegacyV5".into())).expect("parse NLF v5");
    assert_eq!(spec_v5.lang_id, 1031);
    assert_eq!(spec_v5.strings.len(), BuiltinStringId::FILE_ENTRY_COUNT);
    assert!(spec_v5.has_all_builtin_strings());
    // v5 entries came from the file
    assert_eq!(
        spec_v5.get_string(BuiltinStringId::BtnNext),
        Some("V5_^NextBtn")
    );
    assert_eq!(
        spec_v5.get_string(BuiltinStringId::FileErrorNoIgnore),
        Some("V5_^FileError_NoIgnore")
    );
    // v6-only entries were filled with English defaults
    assert_eq!(
        spec_v5.get_string(BuiltinStringId::ClickNext),
        BuiltinStringId::ClickNext.default_english()
    );
    assert_eq!(
        spec_v5.get_string(BuiltinStringId::DirText),
        BuiltinStringId::DirText.default_english()
    );

    // NLF v2 (57 entries present; v3, v4, v5, v6 entries filled with English defaults)
    let v2_text = build_nlf_version(2);
    let spec_v2 = parse_nlf(v2_text.as_bytes(), Some("LegacyV2".into())).expect("parse NLF v2");
    assert_eq!(spec_v2.strings.len(), BuiltinStringId::FILE_ENTRY_COUNT);
    assert_eq!(
        spec_v2.get_string(BuiltinStringId::Branding),
        Some("V2_^Branding")
    );
    assert_eq!(
        spec_v2.get_string(BuiltinStringId::BtnLicenseAgree),
        BuiltinStringId::BtnLicenseAgree.default_english()
    );
    assert_eq!(
        spec_v2.get_string(BuiltinStringId::Byte),
        BuiltinStringId::Byte.default_english()
    );
    assert_eq!(
        spec_v2.get_string(BuiltinStringId::FileErrorNoIgnore),
        BuiltinStringId::FileErrorNoIgnore.default_english()
    );
    assert_eq!(
        spec_v2.get_string(BuiltinStringId::UninstText),
        BuiltinStringId::UninstText.default_english()
    );
}

#[test]
fn builtin_string_id_aliases_and_catalog_planner_helpers() {
    // Compatibility alias check
    let id: BuiltinStringId = NlfStringId::BtnNext;
    assert_eq!(id, BuiltinStringId::BtnNext);
    assert_eq!(BUILTIN_STRING_TABLE, NLF_STRING_TABLE);

    // ResolvedString::direct helper
    let direct = ResolvedString::direct("Hello");
    assert_eq!(direct.value, "Hello");
    assert!(!direct.used_fallback);
    assert_eq!(direct.fallback_lang_id, None);
    assert_eq!(direct.warning, None);

    // Catalog helpers: has_inner_override & default_codepage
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

    // LangTablePlanner used-slot tracking (with populate_unused_static_slots = false)
    cat.define_lang_string("Greet", 1049, "Hi $(^Name)");
    let mut planner = LangTablePlanner::new(TableMode::Install);
    planner.set_populate_unused_static_slots(false);
    assert!(!planner.is_slot_used(0)); // ^Branding starts unused
    let branding_ref = planner
        .define_used_inner_lang_string(BuiltinStringId::Branding)
        .unwrap();
    assert_eq!(branding_ref, -1);
    assert!(planner.is_slot_used(0));
    planner.define_lang_string("Greet").unwrap();

    let tables = planner.finish(&cat).unwrap();
    let ru = tables.table_for_lang(1049).unwrap();
    // Explicitly used static slot (^Branding = 0) and transitively used (^Name = 2) are populated
    assert!(!ru.get_slot(0).unwrap().is_empty());
    assert!(!ru.get_slot(2).unwrap().is_empty());
    // Unreferenced static slot (^CopyFailed = 6) stays empty ""
    let copy_failed_slot = tables.slot_index("^CopyFailed").unwrap();
    assert_eq!(ru.get_slot(copy_failed_slot), Some(""));
}

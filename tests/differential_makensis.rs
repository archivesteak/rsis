//! Differential verification suite: compiles 9 real NSIS v3.12 example scripts with BOTH
//! `rsis` (using our genuine Rust `stub` binaries) and reference `D:\NSIS\makensis.exe`,
//! then parses both resulting PE executables and asserts structural, header, page, section,
//! language table, CRC32, and PE resource parity.

mod common;

use std::fs;
use std::path::Path;

use rsis::format::{BlockKind, CallbackKind, Opcode, StringTable, SF_EXPAND, SF_SECGRP, SF_SECGRPEND};
use rsis::pe::{IDD_INST, RT_DIALOG};
use common::{
    compile_nsi_file_with_makensis, compile_nsi_file_with_rsis, nsis_example, ParsedInstaller,
};
use tempfile::TempDir;

fn verify_differential_script(
    label: &str,
    script: &Path,
    mk_unicode_override: Option<bool>,
) -> (ParsedInstaller, ParsedInstaller) {
    let tmp = TempDir::new().expect("create tempdir");
    let stem = script
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("installer");
    let rsis_out = tmp.path().join(format!("{stem}_rsis.exe"));
    let makensis_out = tmp.path().join(format!("{stem}_makensis.exe"));

    // 1. Compile with RSIS (using genuine Rust stub from target/stubs)
    let (ir, report) = compile_nsi_file_with_rsis(script, &rsis_out);

    // 2. Compile with reference D:\NSIS\makensis.exe
    let _mk_output = compile_nsi_file_with_makensis(script, &makensis_out);

    let method = ir.config.compression;
    let solid = ir.config.solid;
    let unicode = ir.config.unicode;
    let mk_unicode = mk_unicode_override.unwrap_or(unicode);
    let is_64bit = ir.config.target_arch.is_64bit();

    // 3. Parse BOTH executables (PE, .rsrc, overlay, CRC32, decompression, header blocks)
    let rsis_parsed = ParsedInstaller::from_file(&rsis_out, method, solid, unicode, is_64bit)
        .unwrap_or_else(|e| {
            panic!(
                "[{label}] failed to parse RSIS output '{}' (stub={}): {e}",
                rsis_out.display(),
                report.stub_source
            )
        });
    let mk_parsed = ParsedInstaller::from_file(&makensis_out, method, solid, mk_unicode, is_64bit)
        .unwrap_or_else(|e| {
            panic!(
                "[{label}] failed to parse makensis output '{}': {e}",
                makensis_out.display()
            )
        });

    let rel_path = label;

    // 4. CRC32 & FirstHeader flags
    assert!(
        rsis_parsed.overlay.first_header.has_crc(),
        "[{rel_path}] RSIS FirstHeader should have CRC enabled"
    );
    assert!(
        rsis_parsed.overlay.crc32.is_some(),
        "[{rel_path}] RSIS overlay CRC32 must be present and valid"
    );
    assert!(
        mk_parsed.overlay.crc32.is_some(),
        "[{rel_path}] makensis overlay CRC32 must be present and valid"
    );
    assert_eq!(
        rsis_parsed.overlay.first_header.flags,
        mk_parsed.overlay.first_header.flags,
        "[{rel_path}] FirstHeader::flags mismatch (rsis vs makensis)"
    );

    // 5. CommonHeader flags, colors, registry key root, and callback presence
    assert_eq!(
        rsis_parsed.common_header.flags,
        mk_parsed.common_header.flags,
        "[{rel_path}] CommonHeader::flags mismatch (rsis=0x{:X}, makensis=0x{:X})",
        rsis_parsed.common_header.flags,
        mk_parsed.common_header.flags
    );
    assert_eq!(
        rsis_parsed.common_header.install_reg_rootkey,
        mk_parsed.common_header.install_reg_rootkey,
        "[{rel_path}] CommonHeader::install_reg_rootkey mismatch"
    );
    assert_eq!(
        rsis_parsed.common_header.bg_color1, mk_parsed.common_header.bg_color1,
        "[{rel_path}] CommonHeader::bg_color1 mismatch"
    );
    assert_eq!(
        rsis_parsed.common_header.bg_color2, mk_parsed.common_header.bg_color2,
        "[{rel_path}] CommonHeader::bg_color2 mismatch"
    );
    assert_eq!(
        rsis_parsed.common_header.license_bg, mk_parsed.common_header.license_bg,
        "[{rel_path}] CommonHeader::license_bg mismatch"
    );
    for cb in [
        CallbackKind::OnInit,
        CallbackKind::OnInstSuccess,
        CallbackKind::OnInstFailed,
        CallbackKind::OnUserAbort,
        CallbackKind::OnGuiInit,
        CallbackKind::OnGuiEnd,
        CallbackKind::OnMouseOverSection,
        CallbackKind::OnVerifyInstDir,
        CallbackKind::OnSelChange,
        CallbackKind::OnRebootFailed,
    ] {
        let rsis_has = rsis_parsed.common_header.callback(cb) >= 0;
        let mk_has = mk_parsed.common_header.callback(cb) >= 0;
        assert_eq!(
            rsis_has, mk_has,
            "[{rel_path}] callback {cb:?} presence mismatch (rsis={rsis_has}, makensis={mk_has})"
        );
    }

    // 6. Pages count, dlg_id, and wndproc_id parity
    assert_eq!(
        rsis_parsed.pages.len(),
        mk_parsed.pages.len(),
        "[{rel_path}] page count mismatch (rsis={}, makensis={})",
        rsis_parsed.pages.len(),
        mk_parsed.pages.len()
    );
    let rsis_page_sigs: Vec<(i32, i32)> = rsis_parsed
        .pages
        .iter()
        .map(|p| (p.dlg_id, p.wndproc_id))
        .collect();
    let mk_page_sigs: Vec<(i32, i32)> = mk_parsed
        .pages
        .iter()
        .map(|p| (p.dlg_id, p.wndproc_id))
        .collect();
    assert_eq!(
        rsis_page_sigs, mk_page_sigs,
        "[{rel_path}] pages (dlg_id, wndproc_id) mismatch"
    );

    // 7. Sections count, strict flags, install_types, and SF_SECGRPEND sentinel parity
    assert_eq!(
        rsis_parsed.sections.len(),
        mk_parsed.sections.len(),
        "[{rel_path}] section count mismatch (rsis={}, makensis={})",
        rsis_parsed.sections.len(),
        mk_parsed.sections.len()
    );
    let rsis_sec_flags: Vec<(u32, u32)> = rsis_parsed
        .sections
        .iter()
        .map(|s| (s.flags, s.install_types))
        .collect();
    let mk_sec_flags: Vec<(u32, u32)> = mk_parsed
        .sections
        .iter()
        .map(|s| (s.flags, s.install_types))
        .collect();
    assert_eq!(
        rsis_sec_flags, mk_sec_flags,
        "[{rel_path}] strict section (flags, install_types) mismatch"
    );
    let rsis_st = StringTable::from_bytes(rsis_parsed.strings_raw.clone(), unicode)
        .expect("parse rsis string table");
    let mk_st = StringTable::from_bytes(mk_parsed.strings_raw.clone(), mk_unicode)
        .expect("parse makensis string table");
    for (idx, (rs, ms)) in rsis_parsed
        .sections
        .iter()
        .zip(mk_parsed.sections.iter())
        .enumerate()
    {
        if (rs.flags & SF_SECGRPEND) != 0 {
            assert_ne!(
                rs.name_ptr, 0,
                "[{rel_path}] RSIS SF_SECGRPEND section #{idx} must have non-zero name_ptr"
            );
            assert_ne!(
                ms.name_ptr, 0,
                "[{rel_path}] makensis SF_SECGRPEND section #{idx} must have non-zero name_ptr"
            );
            let r_tokens = rsis_st.get_tokens(rs.name_ptr as u32).expect("rsis secgrpend name");
            let m_tokens = mk_st.get_tokens(ms.name_ptr as u32).expect("mk secgrpend name");
            assert_eq!(
                r_tokens, m_tokens,
                "[{rel_path}] SF_SECGRPEND section #{idx} name token mismatch"
            );
        }
    }

    // 8. Language tables count, LANGIDs, and RTL flags
    assert_eq!(
        rsis_parsed.lang_tables.len(),
        mk_parsed.lang_tables.len(),
        "[{rel_path}] language table count mismatch (rsis={}, makensis={})",
        rsis_parsed.lang_tables.len(),
        mk_parsed.lang_tables.len()
    );
    assert_eq!(
        rsis_parsed.lang_ids(),
        mk_parsed.lang_ids(),
        "[{rel_path}] language table LANGIDs mismatch"
    );
    let rsis_rtl: Vec<i32> = rsis_parsed.lang_tables.iter().map(|l| l.rtl).collect();
    let mk_rtl: Vec<i32> = mk_parsed.lang_tables.iter().map(|l| l.rtl).collect();
    assert_eq!(
        rsis_rtl, mk_rtl,
        "[{rel_path}] language table RTL flags mismatch"
    );

    // 9. PE Resources: RT_DIALOG (IDD_INST + all page dlg_ids), RT_VERSION, RT_MANIFEST, RT_GROUP_ICON
    assert!(
        rsis_parsed.has_resource(RT_DIALOG, IDD_INST),
        "[{rel_path}] RSIS PE missing RT_DIALOG IDD_INST ({IDD_INST})"
    );
    assert!(
        mk_parsed.has_resource(RT_DIALOG, IDD_INST),
        "[{rel_path}] makensis PE missing RT_DIALOG IDD_INST ({IDD_INST})"
    );
    for page in &rsis_parsed.pages {
        if page.dlg_id > 0 {
            let id = page.dlg_id as u16;
            assert!(
                rsis_parsed.has_resource(RT_DIALOG, id),
                "[{rel_path}] RSIS PE missing RT_DIALOG #{id} referenced by page"
            );
            assert!(
                mk_parsed.has_resource(RT_DIALOG, id),
                "[{rel_path}] makensis PE missing RT_DIALOG #{id} referenced by page"
            );
        }
    }
    assert_eq!(
        rsis_parsed.dialog_ids(),
        mk_parsed.dialog_ids(),
        "[{rel_path}] RT_DIALOG resource ID set mismatch"
    );

    assert_eq!(
        rsis_parsed.has_version_info(),
        mk_parsed.has_version_info(),
        "[{rel_path}] RT_VERSION presence mismatch"
    );
    if mk_parsed.has_version_info() {
        let rsis_vi = rsis_parsed
            .parsed_version_info()
            .expect("rsis version info present")
            .unwrap_or_else(|e| panic!("[{rel_path}] failed to parse RSIS RT_VERSION: {e}"));
        let mk_vi = mk_parsed
            .parsed_version_info()
            .expect("makensis version info present")
            .unwrap_or_else(|e| panic!("[{rel_path}] failed to parse makensis RT_VERSION: {e}"));
        assert_eq!(
            rsis_vi.fixed_info.map(|f| f.product_version_quad()),
            mk_vi.fixed_info.map(|f| f.product_version_quad()),
            "[{rel_path}] RT_VERSION product_version_quad mismatch"
        );
        assert_eq!(
            rsis_vi.fixed_info.map(|f| f.file_version_quad()),
            mk_vi.fixed_info.map(|f| f.file_version_quad()),
            "[{rel_path}] RT_VERSION file_version_quad mismatch"
        );
        assert_eq!(
            rsis_vi.string_tables.len(),
            mk_vi.string_tables.len(),
            "[{rel_path}] RT_VERSION string table count mismatch"
        );
        for (rt, mt) in rsis_vi.string_tables.iter().zip(mk_vi.string_tables.iter()) {
            assert_eq!(
                rt.lang_id, mt.lang_id,
                "[{rel_path}] RT_VERSION string table lang_id mismatch"
            );
            assert_eq!(
                rt.entries, mt.entries,
                "[{rel_path}] RT_VERSION string table entries mismatch"
            );
        }
    }

    assert_eq!(
        rsis_parsed.has_manifest(),
        mk_parsed.has_manifest(),
        "[{rel_path}] RT_MANIFEST presence mismatch"
    );
    if let (Some(rm), Some(mm)) = (rsis_parsed.manifest_xml(), mk_parsed.manifest_xml()) {
        // Verify execution level attribute parity if present in makensis manifest
        for level in ["asInvoker", "highestAvailable", "requireAdministrator"] {
            let marker = format!("level=\"{level}\"");
            if mm.contains(&marker) {
                assert!(
                    rm.contains(&marker),
                    "[{rel_path}] RSIS manifest missing '{marker}'.\nRSIS:\n{rm}\nMAKENSIS:\n{mm}"
                );
            }
        }
    }

    assert_eq!(
        rsis_parsed.has_group_icon(),
        mk_parsed.has_group_icon(),
        "[{rel_path}] RT_GROUP_ICON presence mismatch"
    );
    assert!(
        rsis_parsed.has_group_icon(),
        "[{rel_path}] expected RT_GROUP_ICON in compiled RSIS executable"
    );

    // 10. CtlColors (`blocks[NB_CTLCOLORS].num == 0` + parsed count) & BgFont parity,
    //     plus non-negative NB_LANGTABLES entries
    assert_eq!(
        rsis_parsed.common_header.block(BlockKind::CtlColors).num,
        0,
        "[{rel_path}] RSIS blocks[NB_CTLCOLORS].num must be 0 matching upstream makensis"
    );
    assert_eq!(
        rsis_parsed.common_header.block(BlockKind::CtlColors).num,
        mk_parsed.common_header.block(BlockKind::CtlColors).num,
        "[{rel_path}] blocks[NB_CTLCOLORS].num mismatch"
    );
    assert_eq!(
        rsis_parsed.ctl_colors.len(),
        mk_parsed.ctl_colors.len(),
        "[{rel_path}] CtlColors count mismatch (rsis={}, makensis={})",
        rsis_parsed.ctl_colors.len(),
        mk_parsed.ctl_colors.len()
    );
    assert_eq!(
        rsis_parsed.bg_font.is_some(),
        mk_parsed.bg_font.is_some(),
        "[{rel_path}] BgFont presence mismatch"
    );
    for lt in &rsis_parsed.lang_tables {
        for (slot_idx, &off) in lt.strings.iter().enumerate() {
            assert!(
                off >= 0,
                "[{rel_path}] RSIS LANGID {} slot #{slot_idx} has unresolved negative offset {off}",
                lt.lang_id
            );
        }
    }

    (rsis_parsed, mk_parsed)
}

fn verify_differential_example(rel_path: &str) {
    let script = nsis_example(rel_path);
    let _ = verify_differential_script(rel_path, &script, None);
}

#[test]
fn diff_example1() {
    verify_differential_example("example1.nsi");
}

#[test]
fn diff_example2() {
    verify_differential_example("example2.nsi");
}

#[test]
fn diff_silent() {
    verify_differential_example("silent.nsi");
}

#[test]
fn diff_unicode() {
    verify_differential_example("unicode.nsi");
}

#[test]
fn diff_languages() {
    verify_differential_example("languages.nsi");
}

#[test]
fn diff_logiclib() {
    verify_differential_example("LogicLib.nsi");
}

#[test]
fn diff_version_info() {
    verify_differential_example("VersionInfo.nsi");
}

#[test]
fn diff_modern_ui_basic() {
    verify_differential_example(r"Modern UI\Basic.nsi");
}

#[test]
fn diff_modern_ui_welcome_finish() {
    verify_differential_example(r"Modern UI\WelcomeFinish.nsi");
}

#[test]
fn diff_bigtest() {
    let script = nsis_example("bigtest.nsi");
    let (rsis_parsed, mk_parsed) = verify_differential_script("bigtest.nsi", &script, None);

    // Verify SectionGroup flags (`SectionGroup /e SectionGroup1`, `SectionGroup Group2`) & InstTypes
    assert!(
        rsis_parsed
            .sections
            .iter()
            .any(|s| (s.flags & (SF_SECGRP | SF_EXPAND)) == (SF_SECGRP | SF_EXPAND)),
        "bigtest.nsi should contain an expanded SectionGroup"
    );
    assert!(
        rsis_parsed
            .sections
            .iter()
            .any(|s| (s.flags & SF_SECGRPEND) != 0),
        "bigtest.nsi should contain SectionGroupEnd markers"
    );

    // Verify BringToFront single-expansion parity with makensis.exe
    let rsis_btf = rsis_parsed
        .entries
        .iter()
        .filter(|e| e.which == Opcode::BringToFront)
        .count();
    let mk_btf = mk_parsed
        .entries
        .iter()
        .filter(|e| e.which == Opcode::BringToFront)
        .count();
    assert_eq!(rsis_btf, mk_btf, "bigtest.nsi BringToFront opcode count mismatch");
    assert_eq!(
        rsis_btf, 2,
        "bigtest.nsi contains 2 BringToFront commands and must emit exactly 2 opcodes (single expansion)"
    );
}

#[test]
fn diff_section_group_insttype_nameda_and_single_expansion() {
    let tmp = TempDir::new().expect("create tempdir");
    let script = tmp.path().join("secgrp_parity.nsi");
    fs::write(
        &script,
        r#"
Unicode True
Name "Alpha & Beta"
OutFile "secgrp_parity.exe"
RequestExecutionLevel user
BGGradient 000080 000000 FFFFFF
BGFont "Arial" 18 700

InstType "Full"
InstType "Minimal"

Page components
Page directory
Page instfiles

Section "Core"
  SectionIn 1 2 RO
  Nop
SectionEnd

SectionGroup /e "Extras"
  Section "Docs"
    SectionIn 1
    Nop
  SectionEnd

  Section /o "Tools"
    SectionIn 1
    Goto done_ops
    BringToFront
    Reboot
  done_ops:
    DetailPrint "$(^NameDA)"
  SectionEnd
SectionGroupEnd
"#,
    )
    .expect("write secgrp_parity.nsi");

    let (rsis_parsed, mk_parsed) =
        verify_differential_script("secgrp_parity.nsi", &script, Some(true));

    assert_eq!(
        rsis_parsed
            .entries
            .iter()
            .filter(|e| e.which == Opcode::BringToFront)
            .count(),
        1
    );
    assert_eq!(
        mk_parsed
            .entries
            .iter()
            .filter(|e| e.which == Opcode::BringToFront)
            .count(),
        1
    );
    assert_eq!(
        rsis_parsed
            .entries
            .iter()
            .filter(|e| e.which == Opcode::Reboot)
            .count(),
        1
    );
    assert_eq!(
        mk_parsed
            .entries
            .iter()
            .filter(|e| e.which == Opcode::Reboot)
            .count(),
        1
    );
}

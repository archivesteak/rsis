//! Integration tests for the TypeScript / JavaScript installer frontend (`rsis::ts`):
//! - `.ts`, `.mts`, `.js`, `.mjs` parsing with spreads, template literals, `as const`,
//!   `satisfies`, enums, compile-time helper functions, and `process.env` / defines.
//! - Local relative `.ts`, `.js`, and `.json` imports + cyclic import detection.
//! - Standalone `"noLib": true` `rsis.d.ts` + `NoInfer<T>` + `tsconfig.json` generation.
//! - Precise `file:line:col` span error diagnostics.
//! - Runtime VM callbacks (`ctx.*`, `nsDialogs`) lowered into `VmModule`.
//! - End-to-end compilation of a `.ts` script into a working Windows `.exe` + silent execution.

mod common;

use std::fs;
#[cfg(windows)]
use std::time::Duration;

#[cfg(not(windows))]
use common::{
    assert_no_crt_dll_imports, assert_no_legacy_branding_file, assert_used_rust_stub,
    compile_ts_str_with_rsis, ParsedInstaller,
};
#[cfg(windows)]
use common::{
    assert_no_crt_dll_imports, assert_no_legacy_branding_file, assert_used_rust_stub,
    compile_spec_with_rsis, compile_ts_str_with_rsis, run_installer_raw_args,
    run_installer_silent, run_uninstaller_silent, HkcuTestKeyGuard, ParsedInstaller,
};
#[cfg(not(windows))]
use rsis::spec::{lower_spec_with_base_dir, CompressionCodecSpec, TargetArchSpec};
#[cfg(windows)]
use rsis::compress::CompressionMethod;
#[cfg(windows)]
use rsis::spec::{
    lower_spec_with_base_dir, CallbackAction, CompressionCodecSpec, ExecutionLevelSpec,
    RegRootSpec, TargetArchSpec,
};
use rsis::ts::{
    generate_dts, generate_tsconfig_nolib, parse_ts_file, parse_ts_file_with_options,
    parse_ts_str, parse_ts_str_with_options, TsError, TsEvalOptions,
};
use tempfile::TempDir;
#[cfg(windows)]
use windows_sys::Win32::System::Registry::REG_SZ;

#[cfg(windows)]
const EXEC_TIMEOUT: Duration = Duration::from_secs(30);

#[test]
fn parses_ts_mts_js_mjs_with_spreads_templates_as_const_and_satisfies() {
    let dir = TempDir::new().unwrap();

    let ts_src = r#"
import type { InstallerConfig } from "./rsis";

enum Flavor {
  Pro = "pro",
  Lite = "lite",
}

const APP = "AuroraSuite" as const;
const VER = process.env.BUILD_VER ?? "4.2.0";

const baseCompression = {
  codec: "zstd",
  solid: true,
} as const;

function makeDoc(name: string) {
  return {
    inlineBytes: [65, 66, 67],
    dest: `$INSTDIR\\docs\\${name}`,
  };
}

const config = {
  schemaVersion: 1,
  name: `${APP} (${Flavor.Pro})`,
  version: VER,
  publisher: "Aurora Labs",
  arch: "x64",
  compression: {
    ...baseCompression,
    level: 7,
  },
  files: [makeDoc("guide.txt"), makeDoc("notes.txt")],
} satisfies InstallerConfig;

export default defineInstaller(config);
"#;

    let mut opts = TsEvalOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..TsEvalOptions::default()
    };
    opts.defines.insert("BUILD_VER".into(), "4.3.1".into());

    for ext in ["ts", "mts"] {
        let spec = parse_ts_str_with_options(ts_src, &format!("installer.{ext}"), &opts)
            .unwrap_or_else(|e| panic!("failed to parse .{ext}: {e}"));
        spec.validate().expect("spec must validate");
        assert_eq!(spec.name, "AuroraSuite (pro)");
        assert_eq!(spec.version.as_deref(), Some("4.3.1"));
        assert_eq!(spec.arch, TargetArchSpec::X64);
        assert_eq!(spec.compression.codec, CompressionCodecSpec::Zstd);
        assert!(spec.compression.solid);
        assert_eq!(spec.compression.level, Some(7));
        assert_eq!(spec.files.len(), 2);
        assert_eq!(spec.files[0].dest, r"$INSTDIR\docs\guide.txt");
    }

    // Pure JS & MJS (no TS-only syntax)
    let js_src = r#"
const shared = { arch: "x64", autoUninstall: false };
export default defineInstaller({
  ...shared,
  name: `JsPkg-${1 + 2}`,
  version: "1.0.0",
  files: [{ inlineBytes: [1, 2, 3], dest: "a.bin" }],
});
"#;
    for ext in ["js", "mjs"] {
        let p = dir.path().join(format!("installer.{ext}"));
        fs::write(&p, js_src).unwrap();
        let spec = parse_ts_file(&p).unwrap_or_else(|e| panic!("failed to parse .{ext}: {e}"));
        spec.validate().unwrap();
        assert_eq!(spec.name, "JsPkg-3");
        assert_eq!(spec.files.len(), 1);
    }
}

#[test]
fn local_relative_ts_js_json_imports_and_cycle_detection() {
    let dir = TempDir::new().unwrap();

    fs::write(
        dir.path().join("meta.json"),
        r#"{ "product": "ImportedApp", "ver": "2.5.0" }"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("helpers.ts"),
        r#"
export const PUBLISHER = "Imported Co" as const;
export function buildFile(rel: string) {
  return { inlineBytes: [72, 105], dest: `$INSTDIR\\${rel}` };
}
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("extra.js"),
        r#"
export const EXTRA_TAG = "js-mod";
"#,
    )
    .unwrap();
    let entry = dir.path().join("installer.ts");
    fs::write(
        &entry,
        r#"
import meta from "./meta.json";
import { PUBLISHER, buildFile } from "./helpers.ts";
import { EXTRA_TAG } from "./extra.js";

export default defineInstaller({
  name: `${meta.product}-${EXTRA_TAG}`,
  version: meta.ver,
  publisher: PUBLISHER,
  arch: "x64",
  files: [buildFile("hello.txt")],
});
"#,
    )
    .unwrap();

    let spec = parse_ts_file(&entry).expect("relative .ts/.js/.json imports must resolve");
    spec.validate().unwrap();
    assert_eq!(spec.name, "ImportedApp-js-mod");
    assert_eq!(spec.version.as_deref(), Some("2.5.0"));
    assert_eq!(spec.publisher.as_deref(), Some("Imported Co"));
    assert_eq!(spec.files[0].dest, r"$INSTDIR\hello.txt");

    // Cyclic imports must fail cleanly
    let cyc_a = dir.path().join("cyc_a.ts");
    let cyc_b = dir.path().join("cyc_b.ts");
    fs::write(&cyc_a, r#"import { b } from "./cyc_b.ts"; export const a = b;"#).unwrap();
    fs::write(&cyc_b, r#"import { a } from "./cyc_a.ts"; export const b = a;"#).unwrap();
    let cyc_err = parse_ts_file(&cyc_a).expect_err("cyclic import must fail");
    assert!(
        cyc_err.to_string().to_ascii_lowercase().contains("cycl"),
        "expected cycle error, got: {cyc_err}"
    );
}

#[test]
fn section_groups_cannot_silently_discard_install_or_uninstall_actions() {
    let source = r#"
export default defineInstaller({
  name: "Nested",
  sections: [{
    name: "Parent",
    files: [{ dest: "parent.txt", inlineText: "parent" }],
    run(ctx) { ctx.log("parent"); },
    children: [{ name: "Child", files: [{ dest: "child.txt", inlineText: "child" }] }],
  }],
  uninstall: {
    sections: [{
      name: "Uninstall",
      children: [{ name: "Nested group", group: true, dirs: ["logs"] }],
    }],
  },
});
"#;
    let spec = parse_ts_str(source, "groups.ts", None).unwrap();
    let err = lower_spec_with_base_dir(&spec, None).unwrap_err().to_string();
    for path in [
        "sections[0].files",
        "sections[0].steps",
        "uninstall.sections[0].children[0].dirs",
    ] {
        assert!(err.contains(path), "missing diagnostic for {path}: {err}");
    }

    let valid = r#"
export default {
  name: "Nested",
  sections: [{ name: "Parent", children: [
    { name: "Child", files: [{ dest: "child.txt", inlineText: "child" }] },
  ] }],
};
"#;
    let spec = parse_ts_str(valid, "valid.ts", None).unwrap();
    let unit = lower_spec_with_base_dir(&spec, None).unwrap();
    assert_eq!(unit.install_assets.len(), 1);
}

#[test]
fn dts_nolib_tsconfig_and_noinfer_and_file_line_col_span_errors() {
    let dts = generate_dts();
    assert!(dts.contains("export type NoInfer<T>"));
    assert!(dts.contains("function defineInstaller<"));
    assert!(dts.contains("interface NsDialogsContext"));
    assert!(dts.contains("interface InstallContext<"));
    assert!(dts.contains("interface String"));
    assert!(dts.contains("interface Array<T>"));

    let tsconfig_str = generate_tsconfig_nolib();
    let tsconfig: serde_json::Value = serde_json::from_str(&tsconfig_str).unwrap();
    assert_eq!(tsconfig["compilerOptions"]["noLib"], serde_json::Value::Bool(true));
    assert_eq!(
        tsconfig["compilerOptions"]["types"],
        serde_json::Value::Array(vec![])
    );

    // Syntax error carries exact `file:line:col` span
    let bad_syntax = "export default defineInstaller({\n  name: \"Oops\",\n  version: (,\n});\n";
    let err1 = parse_ts_str(bad_syntax, "bad_syntax.ts", None).expect_err("syntax error");
    let msg1 = err1.to_string();
    assert!(
        msg1.contains("bad_syntax.ts:3:"),
        "expected file:line:col span in syntax error, got:\n{msg1}"
    );

    // Evaluation error (unknown identifier) carries exact `file:line:col` span
    let bad_eval = "export default defineInstaller({\n  name: undefinedSymbol,\n});\n";
    let err2 = parse_ts_str(bad_eval, "bad_eval.ts", None).expect_err("unknown symbol");
    let msg2 = err2.to_string();
    assert!(
        msg2.contains("bad_eval.ts:2:"),
        "expected file:line:col span in eval error, got:\n{msg2}"
    );

    // Schema type error reports field mismatch cleanly
    let bad_field = "export default defineInstaller({\n  name: 999,\n});\n";
    let err3 = parse_ts_str(bad_field, "bad_field.ts", None).expect_err("bad field type");
    assert!(
        err3.to_string().contains("expected a string"),
        "expected schema type error, got:\n{err3}"
    );
}

#[cfg(windows)]
#[test]
fn runtime_vm_callbacks_and_nsdialogs_lower_and_execute_live_exe() {
    let work = TempDir::new().unwrap();
    let install_dir = work.path().join("ts_rt_inst");
    let exe_path = work.path().join("ts_rt_app.exe");
    let reg_guard = HkcuTestKeyGuard::new("ts_frontend");
    let key_escaped = reg_guard.subkey().replace('\\', "\\\\");

    fs::write(work.path().join("core.bin"), b"TS_CORE_PAYLOAD_BYTES").unwrap();

    let ts_src = format!(
        r#"
export default defineInstaller({{
  name: "TsVmCallbacksApp",
  version: "1.2.3",
  arch: "x64",
  autoUninstall: false,
  pe: {{ requestExecutionLevel: "user" }},
  ui: {{
    pages: [
      {{
        kind: "custom",
        pre: (ctx) => {{
          const dlg = ctx.nsDialogs.create(1018);
          ctx.nsDialogs.createControl("STATIC", 0x50000000, 0, 0, 0, "100%", "12u", "TS nsDialogs");
          if (dlg !== 0) {{
            ctx.nsDialogs.show();
          }}
        }},
      }},
      {{ kind: "instFiles" }},
    ],
  }},
  files: [{{ source: "core.bin", dest: "core.bin" }}],
  callbacks: {{
    onInit: (ctx) => {{
      const acct = ctx.userInfo.getAccountType();
      ctx.reg.writeStr("HKCU", "{key_escaped}", "InitAcct", acct);
    }},
    onInstSuccess: (ctx) => {{
      const sum = 20 + 22;
      ctx.fs.writeTextFile(`${{ctx.instDir}}\\vm_result.txt`, `SUM=${{sum}}`);
      ctx.ini.write(`${{ctx.instDir}}\\vm.ini`, "TS", "Result", `OK_${{sum}}`);
    }},
  }},
}});
"#
    );

    // First verify AST + VM lowering directly
    let parsed_spec = parse_ts_str(&ts_src, "callbacks.ts", Some(work.path().to_path_buf()))
        .expect("parse callbacks.ts");
    assert!(matches!(
        parsed_spec.callbacks.on_init,
        Some(CallbackAction::Statements(_))
    ));
    assert!(matches!(
        parsed_spec.callbacks.on_inst_success,
        Some(CallbackAction::Statements(_))
    ));
    let unit = lower_spec_with_base_dir(&parsed_spec, Some(work.path())).unwrap();
    let disasm = unit.install_manifest.vm.disassemble();
    assert!(
        disasm.contains("NsDialogs") || disasm.contains("nsDialogs") || disasm.contains("Create"),
        "expected lowered nsDialogs VM bytecode in disassembly:\n{disasm}"
    );

    // Compile to real Windows PE + RSISPAK v1 .exe and execute silently!
    let (_spec, report) =
        compile_ts_str_with_rsis(&ts_src, "callbacks.ts", work.path(), &exe_path);
    assert_used_rust_stub(&report);
    assert_no_crt_dll_imports(&exe_path);
    assert_no_legacy_branding_file(&exe_path);

    let parsed = ParsedInstaller::from_file(&exe_path).unwrap();
    assert_eq!(parsed.codec(), CompressionMethod::Zstd);

    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(status.success(), "ts_rt_app.exe exited with {:?}", status.code());

    assert_eq!(
        fs::read(install_dir.join("core.bin")).unwrap(),
        b"TS_CORE_PAYLOAD_BYTES"
    );
    assert_eq!(
        fs::read_to_string(install_dir.join("vm_result.txt")).unwrap(),
        "SUM=42"
    );
    assert!(fs::read_to_string(install_dir.join("vm.ini"))
        .unwrap()
        .contains("Result=OK_42"));
    let (ty, acct) = reg_guard
        .read_string(None, "InitAcct")
        .expect("onInit callback must have written InitAcct");
    assert_eq!(ty, REG_SZ);
    assert!(matches!(acct.as_str(), "Admin" | "Power" | "User" | "Guest"));
}

#[cfg(all(feature = "cli", windows))]
#[test]
fn default_ts_template_native_receipt_upgrade_inplace_fallback_and_uninstall_live_exe() {
    use rsis::cli::args::InitTemplateArg;
    use rsis::cli::init_cmd::plan_init_files;
    use rsis::spec::{lower_spec_with_base_dir, UpgradeFailurePolicySpec, UpgradeModeSpec};
    use rsis::vm::{
        RsisInstallReceipt, RECEIPT_FLAG_CUSTOM_UNINSTALL, RECEIPT_FLAG_DELETE_INSTDIR,
    };

    // 1. Inspect the unmodified `rsis init --template ts` modern declarative spec contract
    let planned = plan_init_files(InitTemplateArg::Ts, "PrismDemo").expect("plan ts template");
    assert_eq!(planned.len(), 3);
    let raw_template = &planned[0].content;

    let raw_spec = parse_ts_str(raw_template, "installer.ts", None)
        .expect("default TS template must parse");
    raw_spec.validate().expect("default TS template must validate");
    assert_eq!(raw_spec.pe.request_execution_level, ExecutionLevelSpec::User);
    assert!(!raw_spec.pe.allow_skip_files);
    assert_eq!(
        raw_spec.install_dir.as_deref(),
        Some(r"$LOCALAPPDATA\PrismDemo")
    );
    assert!(
        raw_spec.install_dir_reg_key.is_none(),
        "default TS template must not create a redundant Software\\<App> registry key when ARP is enabled"
    );

    // Lowering automatically wires `install_dir_reg` to ARP's `InstallLocation`!
    let lowered_unit = lower_spec_with_base_dir(&raw_spec, None).expect("lower starter spec");
    let auto_dir_reg = lowered_unit
        .install_manifest
        .install_dir_reg
        .as_ref()
        .expect("ARP-enabled spec must auto-derive install_dir_reg from ARP InstallLocation");
    assert_eq!(
        auto_dir_reg.subkey,
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall\PrismDemo"
    );
    assert_eq!(auto_dir_reg.value_name, "InstallLocation");

    let upgrade = raw_spec
        .upgrade
        .as_ref()
        .expect("default TS template must use declarative `upgrade`");
    assert_eq!(upgrade.mode, UpgradeModeSpec::Reinstall);
    assert_eq!(upgrade.on_failure, UpgradeFailurePolicySpec::Prompt);
    assert_eq!(upgrade.close_processes, vec!["prismdemo.exe".to_string()]);

    let arp = raw_spec
        .arp
        .as_ref()
        .expect("default TS template must configure ARP");
    assert_eq!(arp.registry_root, Some(RegRootSpec::Hkcu));
    assert!(
        arp.quiet_uninstall_string.is_none(),
        "default TS template should not hardcode legacy `_?=` workarounds in ARP"
    );
    assert!(
        raw_spec.functions.is_empty(),
        "default TS template should not need a hand-written `runUninstall` helper"
    );
    assert!(
        raw_spec.uninstall_callbacks.on_inst_success.is_none(),
        "default TS template should not need manual `uninstallCallbacks` for registry cleanup"
    );
    assert_eq!(raw_spec.sections.len(), 3);
    assert!(raw_spec.sections[0].read_only, "core section must be readOnly");
    assert!(raw_spec.sections[1].selected, "Start Menu shortcut selected by default");
    assert!(!raw_spec.sections[2].selected, "Desktop shortcut unselected by default");

    // 2. Stage isolated HKCU ARP key and temp shortcut directories so the live `.exe` suite
    //    exercises the real starter template safely without touching system paths.
    let work = TempDir::new().unwrap();
    let sm_dir = work.path().join("sm_programs");
    let desktop_dir = work.path().join("desktop");
    fs::create_dir_all(&sm_dir).unwrap();
    fs::create_dir_all(&desktop_dir).unwrap();

    let reg_guard = HkcuTestKeyGuard::new("ts_bundled_receipt_upgrade");
    let uninst_subkey = format!(r"{}\Uninstall", reg_guard.subkey());

    let isolate_template = |src: &str| -> String {
        let uninst_ts = uninst_subkey.replace('\\', "\\\\");
        let sm_ts = sm_dir.to_string_lossy().replace('\\', "\\\\");
        let desk_ts = desktop_dir.to_string_lossy().replace('\\', "\\\\");
        src.replace(
            r#"registryRoot: "HKCU","#,
            &format!("registryRoot: \"HKCU\",\n    registryKey: \"{uninst_ts}\","),
        )
        .replace(r"$SMPROGRAMS\\", &format!("{sm_ts}\\\\"))
        .replace(r"$DESKTOP\\", &format!("{desk_ts}\\\\"))
    };

    let build_version = |ts_src: &str, version: &str, out_name: &str| -> std::path::PathBuf {
        let mut opts = TsEvalOptions {
            base_dir: Some(work.path().to_path_buf()),
            ..TsEvalOptions::default()
        };
        opts.defines.insert("APP_VERSION".into(), version.into());
        let spec = parse_ts_str_with_options(ts_src, "installer.ts", &opts)
            .unwrap_or_else(|e| panic!("failed to parse template v{version}: {e}"));
        spec.validate().expect("isolated template spec validates");
        let exe_path = work.path().join(out_name);
        let report = compile_spec_with_rsis(&spec, &exe_path);
        assert_used_rust_stub(&report);
        exe_path
    };

    let read_bundled_receipt = |uninst_exe: &std::path::Path| -> RsisInstallReceipt {
        let bytes = fs::read(uninst_exe).expect("read uninstall.exe");
        RsisInstallReceipt::decode_trailer_from_bytes(&bytes)
            .expect("decode receipt trailer")
            .expect("uninstall.exe must contain bundled RSISREC trailer")
    };

    let base_isolated = isolate_template(raw_template);
    // v1 includes an extra obsolete file to prove receipt cleanup removes dropped files.
    let v1_src = base_isolated.replace(
        r#"dest: "$INSTDIR\\README.txt","#,
        r#"dest: "$INSTDIR\\README.txt",
        },
        {
          inlineText: "obsolete v1 payload\n",
          dest: "$INSTDIR\\legacy_v1.txt","#,
    );
    assert_ne!(v1_src, base_isolated);

    // v2 includes an extra file that v3 (`inPlace`) will surgically diff-prune.
    let v2_src = base_isolated.replace(
        r#"dest: "$INSTDIR\\README.txt","#,
        r#"dest: "$INSTDIR\\README.txt",
        },
        {
          inlineText: "obsolete v2 payload\n",
          dest: "$INSTDIR\\obsolete_v2.txt","#,
    );
    assert_ne!(v2_src, base_isolated);

    // v3 switches upgrade mode to `inPlace` (post-install receipt diff pruning).
    let v3_inplace_src = base_isolated.replace(r#"mode: "reinstall","#, r#"mode: "inPlace","#);
    assert_ne!(v3_inplace_src, base_isolated);

    let exe_v1 = build_version(&v1_src, "1.0.0", "modern_v1.exe");
    let exe_v2 = build_version(&v2_src, "2.0.0", "modern_v2.exe");
    let exe_v3 = build_version(&v3_inplace_src, "3.0.0", "modern_v3_inplace.exe");

    // ------------------------------------------------------------------------
    // Phase 1: Initial v1 install — bundles receipt inside `uninstall.exe`, ZERO registry blobs,
    // ZERO redundant `Software\<App>` key!
    // ------------------------------------------------------------------------
    let dir_v1 = work.path().join("inst_v1");
    let (_pid, st1) = run_installer_silent(&exe_v1, &dir_v1, EXEC_TIMEOUT);
    assert!(st1.success(), "v1 install exited with {:?}", st1.code());
    assert_eq!(
        fs::read_to_string(dir_v1.join("README.txt")).unwrap(),
        "Hello from PrismDemo 1.0.0\n"
    );
    assert!(dir_v1.join("legacy_v1.txt").is_file());
    assert!(dir_v1.join("uninstall.exe").is_file());
    assert!(sm_dir.join("PrismDemo.lnk").is_file());
    assert!(!desktop_dir.join("PrismDemo.lnk").exists());
    assert_eq!(
        reg_guard.read_string(Some("Uninstall"), "InstallLocation"),
        Some((REG_SZ, dir_v1.to_string_lossy().into_owned()))
    );
    assert_eq!(
        reg_guard.read_string(Some("Uninstall"), "DisplayVersion"),
        Some((REG_SZ, "1.0.0".into()))
    );
    assert!(
        reg_guard.read_binary(Some("Uninstall"), "RsisReceipt").is_none(),
        "receipt must be bundled in uninstall.exe, NOT written as a registry binary blob"
    );

    // Verify bundled receipt AND intact RSISPAK SHA-256 overlay inside `uninstall.exe`!
    let uninst_v1_bytes = fs::read(dir_v1.join("uninstall.exe")).unwrap();
    let parsed_uninst_v1 = common::ParsedInstaller::from_bytes(&uninst_v1_bytes)
        .expect("uninstall.exe with bundled receipt must keep valid RSISPAK header + body SHA-256");
    assert!(parsed_uninst_v1.overlay.has_trailing_data);
    let receipt_v1 = read_bundled_receipt(&dir_v1.join("uninstall.exe"));
    assert_eq!(receipt_v1.version, "1.0.0");
    assert_eq!(receipt_v1.flags & RECEIPT_FLAG_CUSTOM_UNINSTALL, 0);
    assert_ne!(receipt_v1.flags & RECEIPT_FLAG_DELETE_INSTDIR, 0);
    assert_eq!(receipt_v1.files.len(), 2);
    assert_eq!(receipt_v1.shortcuts.len(), 1);

    // ------------------------------------------------------------------------
    // Phase 2: Zero-subprocess in-process RSIS -> RSIS `reinstall` upgrade (dir_v1 -> dir_v2).
    // Corrupt the PE "MZ" header of `dir_v1\uninstall.exe` (keeping the receipt trailer intact)
    // to PROVE v2 reads the receipt without ever executing `dir_v1\uninstall.exe`!
    // ------------------------------------------------------------------------
    let mut non_exec_v1 = uninst_v1_bytes;
    non_exec_v1[0] = b'X';
    non_exec_v1[1] = b'X';
    fs::write(dir_v1.join("uninstall.exe"), &non_exec_v1).unwrap();

    let dir_v2 = work.path().join("inst_v2");
    let (_pid, st2) = run_installer_silent(&exe_v2, &dir_v2, EXEC_TIMEOUT);
    assert!(st2.success(), "v2 in-process reinstall exited with {:?}", st2.code());
    assert!(!dir_v1.join("legacy_v1.txt").exists(), "v1 obsolete file must be removed in-process");
    assert!(!dir_v1.join("uninstall.exe").exists(), "old uninstaller must be deleted in-process");
    assert!(!dir_v1.exists(), "empty previous install directory dir_v1 must be removed");
    assert_eq!(
        fs::read_to_string(dir_v2.join("README.txt")).unwrap(),
        "Hello from PrismDemo 2.0.0\n"
    );
    assert!(dir_v2.join("obsolete_v2.txt").is_file());
    assert!(dir_v2.join("uninstall.exe").is_file());
    assert_eq!(
        reg_guard.read_string(Some("Uninstall"), "InstallLocation"),
        Some((REG_SZ, dir_v2.to_string_lossy().into_owned()))
    );
    assert_eq!(
        reg_guard.read_string(Some("Uninstall"), "DisplayVersion"),
        Some((REG_SZ, "2.0.0".into()))
    );

    // ------------------------------------------------------------------------
    // Phase 3: Zero-subprocess `inPlace` diff-pruning upgrade (v2 -> v3 in dir_v2, NO `/D=`).
    // Verifies auto-derived ARP `InstallLocation` reuses `dir_v2`, updates `README.txt` in-place,
    // prunes `obsolete_v2.txt`, and preserves user data untouched!
    // ------------------------------------------------------------------------
    let user_data = dir_v2.join("user_settings.json");
    fs::write(&user_data, r#"{"keep":true}"#).unwrap();
    let (_pid, st3) = run_installer_raw_args(&exe_v3, "/S", EXEC_TIMEOUT);
    assert!(st3.success(), "v3 in-place diff upgrade exited with {:?}", st3.code());
    assert_eq!(
        fs::read_to_string(dir_v2.join("README.txt")).unwrap(),
        "Hello from PrismDemo 3.0.0\n"
    );
    assert!(
        !dir_v2.join("obsolete_v2.txt").exists(),
        "inPlace receipt diff must prune obsolete_v2.txt"
    );
    assert_eq!(
        fs::read_to_string(&user_data).unwrap(),
        r#"{"keep":true}"#,
        "user data in install dir must be preserved"
    );
    let receipt_v3 = read_bundled_receipt(&dir_v2.join("uninstall.exe"));
    assert_eq!(receipt_v3.version, "3.0.0");
    assert_eq!(receipt_v3.files.len(), 1);

    // ------------------------------------------------------------------------
    // Phase 4: Custom imperative `uninstall.run` fallback (`RECEIPT_FLAG_CUSTOM_UNINSTALL`).
    // ------------------------------------------------------------------------
    let custom_marker = work.path().join("custom_uninstall_marker.txt");
    let marker_ts = custom_marker.to_string_lossy().replace('\\', "\\\\");
    let v4_custom_src = base_isolated.replace(
        "  arp: {",
        &format!(
            r#"  uninstall: {{
    enabled: true,
    autoUninstall: true,
    deleteInstallDir: true,
    run(ctx) {{
      ctx.fs.writeTextFile("{marker_ts}", "custom_hook_ran");
    }},
  }},

  arp: {{"#
        ),
    );
    assert_ne!(v4_custom_src, base_isolated);
    let exe_v4_custom = build_version(&v4_custom_src, "4.0.0", "modern_v4_custom.exe");
    let exe_v5 = build_version(&base_isolated, "5.0.0", "modern_v5.exe");

    let dir_v4 = work.path().join("inst_v4_custom");
    let (_pid, st4a) = run_installer_silent(&exe_v4_custom, &dir_v4, EXEC_TIMEOUT);
    assert!(st4a.success(), "v4 custom install exited with {:?}", st4a.code());
    let receipt_v4 = read_bundled_receipt(&dir_v4.join("uninstall.exe"));
    assert_ne!(
        receipt_v4.flags & RECEIPT_FLAG_CUSTOM_UNINSTALL,
        0,
        "custom `uninstall.run` must set RECEIPT_FLAG_CUSTOM_UNINSTALL"
    );

    let dir_v5 = work.path().join("inst_v5");
    let (_pid, st4b) = run_installer_silent(&exe_v5, &dir_v5, EXEC_TIMEOUT);
    assert!(st4b.success(), "v5 upgrade over custom v4 exited with {:?}", st4b.code());
    assert_eq!(
        fs::read_to_string(&custom_marker).unwrap_or_default(),
        "custom_hook_ran",
        "upgrade over custom-uninstall v4 must execute v4's custom uninstall hook"
    );
    assert!(!dir_v4.exists(), "previous custom-uninstall dir_v4 must be cleaned up");
    assert_eq!(
        fs::read_to_string(dir_v5.join("README.txt")).unwrap(),
        "Hello from PrismDemo 5.0.0\n"
    );

    // ------------------------------------------------------------------------
    // Phase 5: Legacy / missing uninstaller fallback (`ERROR_BAD_PATHNAME = 161`).
    // ------------------------------------------------------------------------
    // 5a. `onFailure: "prompt"` continues silently (`silentDefault: IDYES`) without hanging.
    fs::remove_file(dir_v5.join("uninstall.exe")).unwrap();
    let dir_v5b = work.path().join("inst_v5_prompt");
    let (_pid, st5a) = run_installer_silent(&exe_v5, &dir_v5b, EXEC_TIMEOUT);
    assert!(
        st5a.success(),
        "missing uninstaller with onFailure=prompt must continue silently, got {:?}",
        st5a.code()
    );
    assert!(dir_v5b.join("README.txt").is_file());

    // 5b. `onFailure: "abort"` aborts cleanly before extracting any files.
    fs::remove_file(dir_v5b.join("uninstall.exe")).unwrap();
    let abort_src = base_isolated.replace(r#"onFailure: "prompt","#, r#"onFailure: "abort","#);
    assert_ne!(abort_src, base_isolated);
    let exe_abort = build_version(&abort_src, "6.0.0", "modern_abort.exe");
    let dir_v6 = work.path().join("inst_v6_abort");
    let (_pid, st5b) = run_installer_silent(&exe_abort, &dir_v6, EXEC_TIMEOUT);
    assert!(
        !st5b.success(),
        "missing uninstaller with onFailure=abort must fail, got {:?}",
        st5b.code()
    );
    assert!(
        !dir_v6.join("README.txt").exists(),
        "aborted upgrade must not extract files"
    );

    // ------------------------------------------------------------------------
    // Phase 6: Fresh install + standalone silent uninstall (proves receipt-bundled
    // `uninstall.exe` verifies CNG SHA-256 and cleans up files, shortcuts, and ARP cleanly).
    // ------------------------------------------------------------------------
    let dir_clean = work.path().join("inst_clean");
    let (_pid, st6a) = run_installer_silent(&exe_v5, &dir_clean, EXEC_TIMEOUT);
    assert!(st6a.success(), "clean install exited with {:?}", st6a.code());
    assert!(reg_guard.exists(Some("Uninstall")));

    let (_upid, st6b) =
        run_uninstaller_silent(&dir_clean.join("uninstall.exe"), &dir_clean, EXEC_TIMEOUT);
    assert!(st6b.success(), "standalone uninstall exited with {:?}", st6b.code());
    assert!(!dir_clean.join("README.txt").exists());
    assert!(!sm_dir.join("PrismDemo.lnk").exists());
    assert!(!reg_guard.exists(Some("Uninstall")));

    // ------------------------------------------------------------------------
    // Phase 7: 100% ZERO-REGISTRY install & in-process upgrade (`arp: { enabled: false }`).
    // Verifies `uninstall.exe`-bundled receipts work with ZERO registry keys touched!
    // ------------------------------------------------------------------------
    let zero_reg_v1_src = v1_src.replace("enabled: true,", "enabled: false,");
    let zero_reg_v2_src = v3_inplace_src.replace("enabled: true,", "enabled: false,");
    let exe_zero_v1 = build_version(&zero_reg_v1_src, "1.0.0", "zero_reg_v1.exe");
    let exe_zero_v2 = build_version(&zero_reg_v2_src, "2.0.0", "zero_reg_v2.exe");

    let dir_zero = work.path().join("inst_zero_reg");
    let (_pid, st7a) = run_installer_silent(&exe_zero_v1, &dir_zero, EXEC_TIMEOUT);
    assert!(st7a.success(), "zero-reg v1 install exited with {:?}", st7a.code());
    assert!(!reg_guard.exists(Some("Uninstall")), "zero-reg install must write ZERO ARP keys");
    assert!(dir_zero.join("legacy_v1.txt").is_file());
    let zero_user = dir_zero.join("portable_data.txt");
    fs::write(&zero_user, "keep-portable").unwrap();

    let (_pid, st7b) = run_installer_silent(&exe_zero_v2, &dir_zero, EXEC_TIMEOUT);
    assert!(st7b.success(), "zero-reg v2 in-place upgrade exited with {:?}", st7b.code());
    assert!(!reg_guard.exists(Some("Uninstall")), "zero-reg upgrade must write ZERO ARP keys");
    assert!(
        !dir_zero.join("legacy_v1.txt").exists(),
        "zero-reg in-process upgrade must prune obsolete v1 files via uninstall.exe receipt"
    );
    assert_eq!(
        fs::read_to_string(dir_zero.join("README.txt")).unwrap(),
        "Hello from PrismDemo 2.0.0\n"
    );
    assert_eq!(fs::read_to_string(&zero_user).unwrap(), "keep-portable");
}

#[cfg(windows)]
#[test]
fn cryptographic_identity_downgrade_app_id_and_authenticode_e2e() {
    let work = TempDir::new().expect("tempdir");
    let reg_guard = HkcuTestKeyGuard::new("CryptoIdE2E");
    let arp_key_ts = reg_guard.subkey().replace('\\', "\\\\") + "\\\\Uninstall";

    let build_inst = |id: &str,
                      version: &str,
                      allow_downgrade: bool,
                      verify_target: Option<&str>,
                      extra_run: &str,
                      exe_name: &str| {
        let vt_line = verify_target
            .map(|t| format!("verifyTarget: \"{t}\","))
            .unwrap_or_default();
        let src = format!(
            r#"import {{ defineInstaller }} from "./rsis";
export default defineInstaller({{
  schemaVersion: 1,
  id: "{id}",
  name: "IdentityDemo",
  version: "{version}",
  outFile: "{exe_name}",
  arch: "x64",
  installDir: "$LOCALAPPDATA\\IdentityDemo",
  autoUninstall: true,
  pe: {{ requestExecutionLevel: "user", allowSkipFiles: false }},
  upgrade: {{
    mode: "reinstall",
    verifyPublisher: true,
    onFailure: "ignore",
    allowDowngrade: {allow_downgrade},
    {vt_line}
  }},
  arp: {{
    enabled: true,
    registryRoot: "HKCU",
    registryKey: "{arp_key_ts}",
  }},
  sections: [
    {{
      id: "core",
      name: "IdentityDemo",
      readOnly: true,
      files: [
        {{ inlineText: "id={id};ver={version}", dest: "$INSTDIR\\version.txt" }},
      ],
      run(ctx) {{
        {extra_run}
      }},
    }},
  ],
}});
"#
        );
        let out = work.path().join(exe_name);
        compile_ts_str_with_rsis(&src, "installer.ts", work.path(), &out);
        out
    };

    // 1. Build v1 (1.0.0) & v2 (2.0.0) and verify build-time RsisAppIdentity is embedded in manifest.
    let exe_v1 = build_inst(
        "org.prismlauncher.IdentityDemo",
        "1.0.0",
        false,
        None,
        "",
        "id_v1.exe",
    );
    let parsed_v1 = ParsedInstaller::from_bytes(&fs::read(&exe_v1).unwrap()).unwrap();
    let man_id = parsed_v1
        .manifest
        .identity
        .as_ref()
        .expect("RsisAppIdentity must be embedded in compiled manifest");
    assert_eq!(man_id.app_id, "org.prismlauncher.IdentityDemo");
    assert_eq!(man_id.version, "1.0.0");
    assert!(!man_id.allow_downgrade);

    let exe_v2 = build_inst(
        "org.prismlauncher.IdentityDemo",
        "2.0.0",
        false,
        None,
        "",
        "id_v2.exe",
    );

    let inst_dir = work.path().join("inst_app");
    let (_p1, st1) = run_installer_silent(&exe_v1, &inst_dir, EXEC_TIMEOUT);
    assert!(st1.success(), "v1 install failed: {:?}", st1.code());
    assert_eq!(
        fs::read_to_string(inst_dir.join("version.txt")).unwrap(),
        "id=org.prismlauncher.IdentityDemo;ver=1.0.0"
    );

    // Same app, newer version (unsigned -> unsigned): allowed.
    let (_p2, st2) = run_installer_silent(&exe_v2, &inst_dir, EXEC_TIMEOUT);
    assert!(st2.success(), "v1->v2 upgrade failed: {:?}", st2.code());
    assert_eq!(
        fs::read_to_string(inst_dir.join("version.txt")).unwrap(),
        "id=org.prismlauncher.IdentityDemo;ver=2.0.0"
    );

    // 2. Cross-app substitution (DIFFERENT app id, even with `onFailure: "ignore"`): MUST BLOCK!
    let exe_other_app = build_inst(
        "org.prismlauncher.DifferentApp",
        "9.0.0",
        false,
        None,
        "",
        "id_other_app.exe",
    );
    let (_p3, st3) = run_installer_silent(&exe_other_app, &inst_dir, EXEC_TIMEOUT);
    assert!(
        !st3.success(),
        "cross-app overwrite MUST be blocked even when onFailure='ignore', got {:?}",
        st3.code()
    );
    assert_eq!(
        fs::read_to_string(inst_dir.join("version.txt")).unwrap(),
        "id=org.prismlauncher.IdentityDemo;ver=2.0.0",
        "blocked cross-app installer must leave existing installation intact"
    );

    // 3. Downgrade attack (1.5.0 over 2.0.0, even with `onFailure: "ignore"`): MUST BLOCK!
    let exe_downgrade_blocked = build_inst(
        "org.prismlauncher.IdentityDemo",
        "1.5.0",
        false,
        None,
        "",
        "id_downgrade_blocked.exe",
    );
    let (_p4, st4) = run_installer_silent(&exe_downgrade_blocked, &inst_dir, EXEC_TIMEOUT);
    assert!(
        !st4.success(),
        "downgrade MUST be blocked by default even when onFailure='ignore', got {:?}",
        st4.code()
    );
    assert_eq!(
        fs::read_to_string(inst_dir.join("version.txt")).unwrap(),
        "id=org.prismlauncher.IdentityDemo;ver=2.0.0"
    );

    // 4. Incoming `allowDowngrade: true` MUST NOT override an installed binary's
    //    explicit `allowDowngrade: false` policy.
    let exe_downgrade_ok = build_inst(
        "org.prismlauncher.IdentityDemo",
        "1.5.0",
        true,
        None,
        "",
        "id_downgrade_ok.exe",
    );
    let (_p5a, st5a) = run_installer_silent(&exe_downgrade_ok, &inst_dir, EXEC_TIMEOUT);
    assert!(
        !st5a.success(),
        "incoming allowDowngrade=true must NOT override installed allowDowngrade=false, got {:?}",
        st5a.code()
    );
    assert_eq!(
        fs::read_to_string(inst_dir.join("version.txt")).unwrap(),
        "id=org.prismlauncher.IdentityDemo;ver=2.0.0"
    );

    // 5. Existing SIGNED binary + incoming UNSIGNED installer (`onFailure: "ignore"`): MUST BLOCK!
    // Locate a real embedded-signed Microsoft system binary and copy it into `inst_dir\signed_app.exe`.
    let signed_candidates = [
        r"C:\Windows\System32\ntoskrnl.exe",
        r"C:\Windows\explorer.exe",
        r"C:\Windows\System32\msiexec.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r"C:\Windows\System32\consent.exe",
    ];
    let signed_sys_exe = signed_candidates
        .iter()
        .find(|p| rsis_updater::verify_authenticode_file(std::path::Path::new(p)).signed)
        .copied()
        .expect("expected an embedded-signed Windows system binary");
    fs::copy(signed_sys_exe, inst_dir.join("signed_app.exe")).expect("copy signed binary");

    let exe_unsigned_over_signed = build_inst(
        "org.prismlauncher.IdentityDemo",
        "3.0.0",
        false,
        Some("signed_app.exe"),
        "",
        "id_unsigned_over_signed.exe",
    );
    let (_p6, st6) = run_installer_silent(&exe_unsigned_over_signed, &inst_dir, EXEC_TIMEOUT);
    assert!(
        !st6.success(),
        "unsigned installer MUST be blocked from replacing a signed installation even with onFailure='ignore', got {:?}",
        st6.code()
    );
    assert_eq!(
        fs::read_to_string(inst_dir.join("version.txt")).unwrap(),
        "id=org.prismlauncher.IdentityDemo;ver=2.0.0",
        "blocked unsigned upgrade over signed target must leave existing install untouched"
    );

    // 6. Live VM runtime `ctx.os.verifySignature`, `getSignerPublicKeyHash`, `getSignerThumbprint`,
    //    and `getInstallerIdentity` inside an executed `.exe`.
    let report_path = work.path().join("os_sig_report.txt");
    let report_ts = report_path.display().to_string().replace('\\', "\\\\");
    let signed_ts = signed_sys_exe.replace('\\', "\\\\");
    let uninst_ts = inst_dir.join("uninstall.exe").display().to_string().replace('\\', "\\\\");
    let extra_run = format!(
        r#"
        const trusted = ctx.os.verifySignature("{signed_ts}");
        const spki = ctx.os.getSignerPublicKeyHash("{signed_ts}");
        const thumb = ctx.os.getSignerThumbprint("{signed_ts}");
        const pinned = ctx.os.verifySignature("{signed_ts}", {{ spkiSha256: [spki] }});
        const wrongPin = ctx.os.verifySignature("{signed_ts}", {{ spkiSha256: ["0000000000000000000000000000000000000000000000000000000000000000"] }});
        const unsignedOk = ctx.os.verifySignature("{uninst_ts}");
        const idInfo = ctx.os.getInstallerIdentity("{uninst_ts}");
        ctx.fs.writeTextFile(
          "{report_ts}",
          `trusted=${{trusted}}\npinned=${{pinned}}\nwrongPin=${{wrongPin}}\nunsigned=${{unsignedOk}}\nspkiLen=${{spki.length}}\nthumbLen=${{thumb.length}}\nspkiNeThumb=${{spki !== thumb}}\nappId=${{idInfo.appId}}\nver=${{idInfo.version}}`
        );
        "#
    );
    let probe_dir = work.path().join("probe_dir");
    // Use isolated ARP key so probe doesn't collide with `IdentityDemo`
    let probe_src = format!(
        r#"import {{ defineInstaller }} from "./rsis";
export default defineInstaller({{
  schemaVersion: 1,
  id: "org.prismlauncher.ProbeOnly",
  name: "ProbeOnly",
  version: "1.0.0",
  outFile: "id_os_probe2.exe",
  arch: "x64",
  pe: {{ requestExecutionLevel: "user" }},
  sections: [{{ name: "Probe", run(ctx) {{ {extra_run} }} }}],
}});
"#
    );
    let exe_probe2 = work.path().join("id_os_probe2.exe");
    compile_ts_str_with_rsis(&probe_src, "probe.ts", work.path(), &exe_probe2);
    let (_p7, st7) = run_installer_silent(&exe_probe2, &probe_dir, EXEC_TIMEOUT);
    assert!(st7.success(), "runtime Authenticode probe exe failed: {:?}", st7.code());
    let report = fs::read_to_string(&report_path).expect("read os_sig_report.txt");
    assert!(report.contains("trusted=1"), "report:\n{report}");
    assert!(report.contains("pinned=1"), "report:\n{report}");
    assert!(report.contains("wrongPin=0"), "report:\n{report}");
    assert!(report.contains("unsigned=0"), "report:\n{report}");
    assert!(report.contains("spkiLen=64"), "report:\n{report}");
    assert!(report.contains("thumbLen=64"), "report:\n{report}");
    assert!(report.contains("spkiNeThumb=1"), "report:\n{report}");
    assert!(report.contains("appId=org.prismlauncher.IdentityDemo"), "report:\n{report}");
    assert!(report.contains("ver=2.0.0"), "report:\n{report}");

    // 7. When the installed binary itself opted into `allowDowngrade: true`, downgrading
    //    from 2.0.0 -> 1.5.0 with `allowDowngrade: true` succeeds.
    let down_dir = work.path().join("inst_app_downgradeable");
    let exe_v2_downgradeable = build_inst(
        "org.prismlauncher.IdentityDemo",
        "2.0.0",
        true,
        None,
        "",
        "id_v2_downgradeable.exe",
    );
    let (_p8a, st8a) = run_installer_silent(&exe_v2_downgradeable, &down_dir, EXEC_TIMEOUT);
    assert!(
        st8a.success(),
        "v2 downgradeable install failed: {:?}",
        st8a.code()
    );
    let (_p8b, st8b) = run_installer_silent(&exe_downgrade_ok, &down_dir, EXEC_TIMEOUT);
    assert!(
        st8b.success(),
        "explicit allowDowngrade=true on both installed and incoming must succeed: {:?}",
        st8b.code()
    );
    assert_eq!(
        fs::read_to_string(down_dir.join("version.txt")).unwrap(),
        "id=org.prismlauncher.IdentityDemo;ver=1.5.0"
    );
}

#[test]
fn mui2_default_pe_dialogs_banners_and_programmable_screens_compile_cleanly() {
    use rsis::common::CH_FLAGS_MUI2;
    use rsis::pe::{
        DialogTemplate, ResourceEditor, ResourceId, DEFAULT_LANG_ID, IDD_INST, IDD_SELCOM,
        RT_BITMAP, RT_DIALOG,
    };
    use rsis::spec::{IDD_NATIVE_FINISH, IDD_NATIVE_WELCOME};
    use rsis::vm::{StringTemplate, TemplatePart};

    let fixture_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("ts_types")
        .join("positive")
        .join("programmable_screens.ts");
    let ts_src = fs::read_to_string(&fixture_path).expect("read programmable_screens.ts");

    let work = TempDir::new().unwrap();
    let exe_path = work.path().join("screens_demo.exe");
    let (spec, report) =
        compile_ts_str_with_rsis(&ts_src, "programmable_screens.ts", work.path(), &exe_path);
    assert_used_rust_stub(&report);
    assert_no_crt_dll_imports(&exe_path);
    assert_no_legacy_branding_file(&exe_path);
    assert_eq!(spec.ui.pages.len(), 7);

    // 1. Inspect compiled PE resources: MUST be authentic MUI2 (331x222), NEVER 1999 Classic (280x162)!
    let pe_bytes = fs::read(&exe_path).unwrap();
    let editor = ResourceEditor::from_pe_bytes(&pe_bytes).expect("parse PE resources");

    let raw_inst = editor
        .get_resource(RT_DIALOG, IDD_INST, DEFAULT_LANG_ID)
        .expect("IDD_INST present");
    let dlg_inst = DialogTemplate::parse(raw_inst).expect("parse IDD_INST");
    assert_eq!(
        (dlg_inst.width, dlg_inst.height),
        (331, 222),
        "default MUI2 IDD_INST must be 331x222 DLUs, never 1999 Classic 280x162"
    );
    for ctrl_id in [1034u16, 1035, 1036, 1037, 1038, 1039, 1044, 1045, 1256] {
        assert!(
            dlg_inst.items.iter().any(|i| i.id == ctrl_id),
            "MUI2 IDD_INST missing control {ctrl_id}"
        );
    }

    let raw_welcome = editor
        .get_resource(RT_DIALOG, IDD_NATIVE_WELCOME as u16, DEFAULT_LANG_ID)
        .expect("IDD_WELCOME present");
    let dlg_welcome = DialogTemplate::parse(raw_welcome).expect("parse IDD_WELCOME");
    assert_eq!((dlg_welcome.width, dlg_welcome.height), (331, 193));

    let raw_finish = editor
        .get_resource(RT_DIALOG, IDD_NATIVE_FINISH as u16, DEFAULT_LANG_ID)
        .expect("IDD_FINISH present");
    let dlg_finish = DialogTemplate::parse(raw_finish).expect("parse IDD_FINISH");
    assert_eq!((dlg_finish.width, dlg_finish.height), (331, 193));

    let raw_selcom = editor
        .get_resource(RT_DIALOG, IDD_SELCOM, DEFAULT_LANG_ID)
        .expect("IDD_SELCOM present");
    let dlg_selcom = DialogTemplate::parse(raw_selcom).expect("parse IDD_SELCOM");
    assert_eq!((dlg_selcom.width, dlg_selcom.height), (300, 140));
    assert!(
        dlg_selcom.items.iter().any(|i| i.id == 1042)
            && dlg_selcom.items.iter().any(|i| i.id == 1043),
        "MUI2 IDD_SELCOM must include Description groupbox (1042/1043)"
    );

    assert!(
        editor
            .get_resource(RT_BITMAP, ResourceId::Name("MUI_WELCOME".into()), DEFAULT_LANG_ID)
            .is_some(),
        "default MUI2 build must embed MUI_WELCOME sidebar banner bitmap"
    );

    // 2. Inspect RSISPAK manifest: CH_FLAGS_MUI2, MUI2 metadata, section descriptions, and nsDialogs code_targets!
    let parsed = ParsedInstaller::from_file(&exe_path).expect("parse RSISPAK");
    let manifest = &parsed.manifest;
    assert_ne!(
        manifest.ui_flags & CH_FLAGS_MUI2,
        0,
        "MUI2 manifest must set CH_FLAGS_MUI2"
    );
    let mui2 = manifest
        .mui2_meta
        .as_ref()
        .expect("MUI2 manifest must carry RSISUI metadata extension");
    assert_eq!(mui2.pages.len(), manifest.pages.len());
    assert_eq!(
        mui2.pages[1].header_title.as_ref(),
        Some(&StringTemplate::literal("Server Connection"))
    );
    assert_eq!(
        mui2.pages[2].header_title.as_ref(),
        Some(&StringTemplate::literal("Advanced Runtime Screen"))
    );
    assert_eq!(
        mui2.pages.last().and_then(|p| p.finish_link_url.as_ref()),
        Some(&StringTemplate::literal("https://example.com/docs"))
    );
    assert!(
        mui2.section_descriptions.iter().any(|opt| {
            opt.as_ref().is_some_and(|tpl| {
                tpl.0.iter().any(|part| {
                    matches!(part, TemplatePart::Literal(s) if s.contains("main application files"))
                })
            })
        }),
        "MUI2 manifest must include section descriptions: {:?}",
        mui2.section_descriptions
    );
    assert!(
        manifest.vm.code_targets.len() >= 2,
        "inline TypeScript nsDialogs onClick/onChange closures must compile into VM code_targets (got {})",
        manifest.vm.code_targets.len()
    );
}

// ============================================================================
// Wave 2 Regression Tests (Evaluator unification, safety, synth_fns, imports)
// ============================================================================

#[test]
fn many_sequential_closures_do_not_explode_exponentially() {
    let mut src = String::from("import { defineInstaller } from \"./rsis\";\n");
    for i in 0..32 {
        src.push_str(&format!("const f{i} = () => {i};\n"));
    }
    src.push_str(
        r#"
export default defineInstaller({
  name: `ClosureScale_${f0() + f31()}`,
  version: "1.0.0",
});
"#,
    );
    let spec = parse_ts_str(&src, "closure_scale.ts", None).expect("32 closures evaluate cleanly");
    assert_eq!(spec.name, "ClosureScale_31");
}

#[test]
fn recursive_helper_returns_depth_error_instead_of_stack_overflow() {
    let rec_src = r#"
function boom(n: number): number {
  return boom(n + 1);
}
export default defineInstaller({
  name: String(boom(0)),
});
"#;
    let err = parse_ts_str(rec_src, "recursion.ts", None).expect_err("infinite recursion must fail");
    assert!(matches!(err, TsError::Eval { .. }), "got: {err}");
    assert!(
        err.to_string().to_ascii_lowercase().contains("depth"),
        "expected depth limit error, got: {err}"
    );
}

#[test]
fn deeply_nested_expression_returns_error_instead_of_stack_overflow() {
    // 1. Parses cleanly, then trips `MAX_EXPR_DEPTH` inside `eval_expr`
    let mut eval_nested = String::from("1");
    for _ in 0..80 {
        eval_nested = format!("({eval_nested} + 1)");
    }
    let eval_deep_src = format!(
        "export default defineInstaller({{ name: String({eval_nested}) }});\n"
    );
    let eval_err =
        parse_ts_str(&eval_deep_src, "eval_deep.ts", None).expect_err("deep expr must fail");
    assert!(matches!(eval_err, TsError::Eval { .. }), "got: {eval_err}");

    // 2. Trips pre-parse `MAX_SOURCE_NESTING_DEPTH` before `oxc_parser` can overflow the OS stack
    let mut parse_nested = String::from("1");
    for _ in 0..500 {
        parse_nested = format!("({parse_nested} + 1)");
    }
    let parse_deep_src = format!(
        "export default defineInstaller({{ name: String({parse_nested}) }});\n"
    );
    let parse_err =
        parse_ts_str(&parse_deep_src, "deep_expr.ts", None).expect_err("deeply nested expr must fail");
    assert!(matches!(parse_err, TsError::Parse { .. }), "got: {parse_err}");
}

#[test]
fn mutable_closure_captures_and_forward_references_work() {
    let src = r#"
function nonExportedHelper() {
  return LATE_CONST;
}
function even(n: number): boolean {
  return n === 0 ? true : odd(n - 1);
}
function odd(n: number): boolean {
  return n === 0 ? false : even(n - 1);
}
export const bundle = {
  readLate() {
    return LATE_CONST;
  },
};
const LATE_CONST = "ready";

let counter = 0;
const mapped = ["a", "b", "c"].map((item, idx, arr) => {
  counter += 1;
  return `${item}:${idx}/${arr.length}:${counter}`;
});

export default defineInstaller({
  name: `${nonExportedHelper()}-${bundle.readLate()}-${even(4)}-${odd(3)}`,
  version: `${counter}`,
  description: mapped.join("|"),
});
"#;
    let spec = parse_ts_str(src, "closures.ts", None).expect("closures and forward refs");
    assert_eq!(spec.name, "ready-ready-true-true");
    assert_eq!(spec.version.as_deref(), Some("3"));
    assert_eq!(
        spec.description.as_deref(),
        Some("a:0/3:1|b:1/3:2|c:2/3:3")
    );
}

#[test]
fn evaluator_short_circuit_compound_assign_equality_globals_and_catch_semantics() {
    let src = r#"
let calls = 0;
function tick(v: any) {
  calls += 1;
  return v;
}
let a: any = "keep";
a ||= tick("bad1");
let b: any = 0;
b ??= tick("bad2");
let c: any = "";
c &&= tick("bad3");

let caught = "no";
try {
  throw "boom";
} catch (e) {
  caught = String(e);
}

let finRan = 0;
function retWithFinally() {
  try {
    return 10;
  } finally {
    finRan += 1;
  }
}
const rv = retWithFinally();

let eqChecks = [
  null == "null",
  undefined == "undefined",
  false == "false",
  null == undefined,
  0 == "",
  0 === "",
  0 in ["first"],
].join(",");

const obj: any = { fn: undefined };
const optCall = obj?.fn?.();

const nums = [1, 2];
const pushedLen = nums.push(3, 4);
const popped = nums.pop();

const utf16Idx = "😀a".indexOf("a");
const utf16Slice = "😀ab".slice(2, 3);
const subSwap = "abcdef".substring(4, 1);

export default defineInstaller({
  name: `c=${calls}|rv=${rv}|fin=${finRan}|caught=${caught}`,
  version: `${pushedLen}:${popped}:${nums.join("-")}`,
  description: `eq=${eqChecks}|opt=${String(optCall)}|u16=${utf16Idx}:${utf16Slice}|sub=${subSwap}|pi=${parseInt("12px", 10)}:${parseInt("0x10")}|n=${String(Number("abc"))}:${String(Number(undefined))}|r=${(15).toString(16)}`,
  variables: {
    SLOTS: "",
  },
  files: [{ inlineText: "hi", dest: "$INSTDIR\\hi.txt" }],
});
"#;
    let spec = parse_ts_str(src, "eval_semantics.ts", None).expect("eval semantics");
    assert_eq!(spec.name, "c=0|rv=10|fin=1|caught=boom");
    assert_eq!(spec.version.as_deref(), Some("4:4:1-2-3"));
    assert_eq!(
        spec.description.as_deref(),
        Some("eq=false,false,false,true,true,false,true|opt=undefined|u16=2:a|sub=bcd|pi=12:16|n=NaN:NaN|r=f")
    );

    // Undeclared assignment and `++` must error instead of silently creating bindings
    for bad in [
        r#"undeclaredVar = 1; export default { name: "x" };"#,
        r#"missingCount++; export default { name: "x" };"#,
        r#"outer: for (let i = 0; i < 1; i++) { break outer; } export default { name: "x" };"#,
        r#"export { doesNotExist }; export default { name: "x" };"#,
        r#"export default { name: "a".repeat(50000) };"#,
        r#"const x: any = null; export default { name: String(x.prop) };"#,
        r#"export default { name: "x", uninstall: { run: 123 } };"#,
        r#"export default { name: "x", ui: { pages: [{ kind: "custom", onShow: 123 }] } };"#,
        r#"export default { name: "x", files: [{ inlineText: 123, dest: "a" }] };"#,
        r#"export default { name: "x", files: [{ inlineText: "a", inlineBytes: [65], dest: "a" }] };"#,
    ] {
        assert!(
            parse_ts_str(bad, "bad_eval.ts", None).is_err(),
            "expected error for: {bad}"
        );
    }

    // `try/catch` must NOT swallow step-limit errors
    let mut opts = TsEvalOptions::default();
    opts.max_eval_steps = 50;
    let step_src = r#"
let survived = false;
try {
  while (true) {}
} catch (_e) {
  survived = true;
}
export default { name: String(survived) };
"#;
    let err = parse_ts_str_with_options(step_src, "step_limit.ts", &opts)
        .expect_err("catch must not swallow max_eval_steps");
    assert!(
        err.to_string().to_ascii_lowercase().contains("step"),
        "got: {err}"
    );
}

#[test]
fn preserves_undefined_array_slots_as_null_in_json() {
    let src = r#"
export default defineInstaller({
  name: "NullSlots",
  variables: {
    ARR: JSON.stringify([1, undefined, 3]),
  },
});
"#;
    let spec = parse_ts_str(src, "null_slots.ts", None).expect("eval");
    assert_eq!(spec.variables.get("ARR").map(String::as_str), Some("[1,null,3]"));
}

#[test]
fn layout_bind_var_is_registered_in_declared_globals() {
    let src = r#"
export default defineInstaller({
  name: "LayoutBindVar",
  ui: {
    pages: [
      {
        caption: "Custom",
        layout: {
          type: "card",
          children: [
            { id: "tok", kind: "textInput", bindVar: "LAYOUT_TOKEN" },
          ],
        },
        onLeave(ctx) {
          ctx.ui.detailPrint(ctx.vars.LAYOUT_TOKEN);
        },
      },
    ],
  },
});
"#;
    let spec = parse_ts_str(src, "layout_bindvar.ts", None)
        .expect("layout bindVar must be recognized in declared_globals");
    spec.validate().expect("spec validates");
    let _ = lower_spec_with_base_dir(&spec, None).expect("spec lowers cleanly");
}

#[test]
fn synth_fns_preserved_across_all_callback_contexts_and_unique_across_modules() {
    // 1. All callback contexts preserving inline runBackground / onClick synth_fns
    let src = r#"
export default defineInstaller({
  name: "SynthEverywhere",
  run(ctx) {
    ctx.ui.runBackground(
      (bg) => { bg.sleep(10); },
      (ui) => { ui.ui.detailPrint("top-run"); },
    );
  },
  callbacks: {
    onInit(ctx) {
      ctx.ui.runBackground(
        (bg) => { bg.sleep(10); },
        (ui) => { ui.ui.detailPrint("cb-init"); },
      );
    },
  },
  uninstallCallbacks: {
    onInit(ctx) {
      ctx.ui.runBackground(
        (bg) => { bg.sleep(10); },
        (ui) => { ui.ui.detailPrint("uninst-cb-init"); },
      );
    },
  },
  sections: [
    {
      name: "Main",
      run(ctx) {
        ctx.ui.runBackground(
          (bg) => { bg.sleep(10); },
          (ui) => { ui.ui.detailPrint("sec-run"); },
        );
      },
    },
  ],
  uninstall: {
    run(ctx) {
      ctx.ui.runBackground(
        (bg) => { bg.sleep(10); },
        (ui) => { ui.ui.detailPrint("uninst-run"); },
      );
    },
  },
  autoUninstall: true,
});
"#;
    let spec = parse_ts_str(src, "synth_all.ts", None).expect("parse synth_all");
    spec.validate().expect("spec validates");
    // 5 runBackground calls * 2 closures each = 10 synthesized functions across inst/uninst
    assert_eq!(spec.functions.len(), 6, "expected 6 install synth fns: {:?}", spec.functions);
    assert_eq!(
        spec.uninstall_functions.len(),
        4,
        "expected 4 uninstall synth fns: {:?}",
        spec.uninstall_functions
    );
    let _ = lower_spec_with_base_dir(&spec, None).expect("all synth fns lower cleanly");

    // 2. Two imported modules with inline callbacks at the EXACT same byte offset
    let dir = TempDir::new().unwrap();
    let mod_src = r#"export const s = { caption: "S", onCreate(ctx: any) { const b = ctx.nsDialogs.createButton(0, 0, 10, 10, "Go"); ctx.nsDialogs.onClick(b, (c: any) => { c.ui.detailPrint("hi"); }); } };"#;
    fs::write(dir.path().join("screen_a.ts"), mod_src).unwrap();
    fs::write(dir.path().join("screen_b.ts"), mod_src).unwrap();
    let entry = dir.path().join("installer.ts");
    fs::write(
        &entry,
        r#"
import { s as a } from "./screen_a.ts";
import { s as b } from "./screen_b.ts";
export default defineInstaller({
  name: "UniqueSynthAcrossModules",
  ui: { pages: [a, b] },
});
"#,
    )
    .unwrap();
    let multi_spec = parse_ts_file(&entry).expect("parse multi-module");
    multi_spec.validate().expect("no duplicate __ts_nsd_cb_* names");
    let fn_names: std::collections::HashSet<&str> =
        multi_spec.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(fn_names.len(), multi_spec.functions.len());
    let _ = lower_spec_with_base_dir(&multi_spec, None).expect("multi-module lowers cleanly");
}

#[test]
fn import_confinement_file_size_limit_and_host_env_isolation() {
    let outer = TempDir::new().unwrap();
    let proj = outer.path().join("proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(outer.path().join("secret.json"), r#"{"token":"leak"}"#).unwrap();

    let entry = proj.join("installer.ts");
    fs::write(
        &entry,
        r#"
import secret from "../secret.json";
export default defineInstaller({ name: secret.token });
"#,
    )
    .unwrap();

    // Default: parent traversal rejected
    let err = parse_ts_file(&entry).expect_err("parent traversal must be rejected by default");
    assert!(matches!(err, TsError::Import { .. }), "got: {err}");

    // Opt-in: allow_parent_imports permits it
    let allow_opts = TsEvalOptions {
        allow_parent_imports: true,
        ..TsEvalOptions::default()
    };
    let ok = parse_ts_file_with_options(&entry, &allow_opts)
        .expect("opt-in parent import should succeed");
    assert_eq!(ok.name, "leak");

    // File size cap
    let big = proj.join("big.ts");
    fs::write(&big, "export default { name: \"big\" };\n").unwrap();
    let tiny_opts = TsEvalOptions {
        max_module_bytes: 8,
        ..TsEvalOptions::default()
    };
    assert!(parse_ts_file_with_options(&big, &tiny_opts).is_err());

    // Ambient host env vars are NOT exposed unless allow_host_env = true
    std::env::set_var("RSIS_TEST_SECRET_ENV_FIX7", "hidden-value");
    let env_src = r#"
export default defineInstaller({
  name: process.env.RSIS_TEST_SECRET_ENV_FIX7 ?? "blocked",
  version: process.env.EXPLICIT_DEF ?? "none",
});
"#;
    let mut def_opts = TsEvalOptions::default();
    def_opts
        .defines
        .insert("EXPLICIT_DEF".to_string(), "explicit-1.0".to_string());
    let isolated = parse_ts_str_with_options(env_src, "env.ts", &def_opts).expect("isolated env");
    assert_eq!(isolated.name, "blocked");
    assert_eq!(isolated.version.as_deref(), Some("explicit-1.0"));

    def_opts.allow_host_env = true;
    let exposed = parse_ts_str_with_options(env_src, "env.ts", &def_opts).expect("opted-in env");
    assert_eq!(exposed.name, "hidden-value");
    std::env::remove_var("RSIS_TEST_SECRET_ENV_FIX7");
}

#[test]
fn review3_ts_frontend_security_and_semantics_regressions() {
    // TS-001: Deeply nested template literal ${...} is rejected before parser stack overflow
    let mut tpl = String::from("`x`");
    for _ in 0..160 {
        tpl = format!("`${{{tpl}}}`");
    }
    let tpl_src = format!("export default defineInstaller({{ name: {tpl} }});");
    assert!(
        parse_ts_str(&tpl_src, "ts001_tpl.ts", None).is_err(),
        "TS-001: deeply nested template literal must return Err"
    );

    // TS-002: Cumulative memory budget is uncatchable by try/catch (repeat & replaceAll)
    let repeat_bomb = r#"
let out = "ok";
try {
  const big = "x".repeat(10_000_000);
  out = String(big.length);
} catch (e) {
  out = "caught";
}
export default defineInstaller({ name: out });
"#;
    assert!(
        parse_ts_str(repeat_bomb, "ts002_repeat.ts", None).is_err(),
        "TS-002: repeat memory budget overflow must NOT be catchable by try/catch"
    );

    let replace_bomb = r#"
let s = "aaaaaaaa";
try {
  for (let i = 0; i < 16; i++) {
    s = s.replaceAll("a", "aaaa");
  }
} catch (e) {}
export default defineInstaller({ name: String(s.length) });
"#;
    assert!(
        parse_ts_str(replace_bomb, "ts002_replace.ts", None).is_err(),
        "TS-002: replaceAll memory explosion must fail uncatchably"
    );

    // TS-004: ECMA-262 ToUint32/ToInt32 for all 7 bitwise ops (high-bit Win32 flags)
    let bitwise_src = r#"
const hi = 0x80000000;
const orSigned = hi | 0;
const ushr0 = (-1) >>> 0;
const ushr1 = hi >>> 1;
const not0 = ~0;
const xorHi = (hi ^ 1) >>> 0;
const shl31 = 1 << 31;
const sarHi = hi >> 1;
export default defineInstaller({
  name: `${orSigned}|${ushr0}|${ushr1}|${not0}|${xorHi}|${shl31}|${sarHi}`,
});
"#;
    let bw = parse_ts_str(bitwise_src, "ts004_bitwise.ts", None).expect("TS-004 bitwise");
    assert_eq!(bw.name, "-2147483648|4294967295|1073741824|-1|2147483649|-2147483648|-1073741824");

    // TS-007, TS-010, TS-013: spread args, Math.round(-0.5), typeof undeclared, const immutability, ../../rsis
    let sem_src = r#"
import { defineInstaller } from "../../rsis";
const nums = [5, 1, 9];
const mn = Math.min(...nums);
const mx = Math.max(...nums);
const rNegHalf = Math.round(-0.5);
const tUndef = typeof neverDeclaredIdent;
export default defineInstaller({
  name: `${mn}:${mx}:${rNegHalf}:${tUndef}`,
});
"#;
    let sem = parse_ts_str(sem_src, "ts010_sem.ts", None).expect("TS-007/010/013");
    assert_eq!(sem.name, "1:9:0:undefined");

    let const_mut = r#"
const X = 1;
X = 2;
export default defineInstaller({ name: String(X) });
"#;
    assert!(
        parse_ts_str(const_mut, "ts010_const.ts", None).is_err(),
        "TS-010: reassigning compile-time const must fail"
    );
}

#[test]
fn pass2_ts_spanned_unknown_fields_refcell_mutation_type_elision_and_host_env() {
    // 1. SpannedValue exact file:line:col span on unknown spec field + Levenshtein hint
    let typo_src = r#"export default defineInstaller({
  name: "SpanTest",
  outFil: "bad.exe",
});
"#;
    let err = parse_ts_str(typo_src, "span_typo.ts", None).expect_err("unknown field must fail");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("span_typo.ts:3:"),
        "expected exact line 3 span for `outFil`, got: {err_msg}"
    );
    assert!(
        err_msg.contains("outFile"),
        "expected Levenshtein hint for `outFile`, got: {err_msg}"
    );

    // 2. Reference-semantic array/object mutation, switch, do...while, Array.reduce/sort, String.padStart,
    //    AND type-only import elision without `import type` via oxc_semantic!
    let eval_src = r#"
import { defineInstaller, InstallerConfig } from "./rsis";

const holder = { tags: ["b", "a"] };
holder.tags.push("c");
holder.tags.sort();
holder.tags[0] = holder.tags[0].padStart(3, "0");

let acc = 0;
let k = 0;
do {
  switch (k) {
    case 0:
      acc += 10;
      break;
    case 1:
      acc += 20;
      break;
    default:
      acc += 5;
  }
  k++;
} while (k < 3);

const sum = [1, 2, 3, 4].reduce((a, b) => a + b, 0);
const idx = holder.tags.indexOf("b");

const cfg: InstallerConfig = {
  name: `${holder.tags.join(",")}|${acc}|${sum}|${idx}`,
  files: [{ inlineText: "native-ts-inline-text\n", dest: "$INSTDIR\\t.txt" }],
};
export default defineInstaller(cfg);
"#;
    let spec = parse_ts_str(eval_src, "pass2_eval.ts", None).expect("pass2 eval features succeed");
    spec.validate().expect("spec validates");
    assert_eq!(spec.name, "00a,b,c|35|10|1");
    assert_eq!(
        spec.files[0].inline_text.as_deref(),
        Some("native-ts-inline-text\n")
    );

    // 3. Conflicting page hook aliases (`onCreate` + `pre`) must be rejected
    let conflict_hooks = r#"
export default defineInstaller({
  name: "HookConflict",
  ui: {
    pages: [
      {
        kind: "custom",
        pre(ctx) { ctx.log("a"); },
        onCreate(ctx) { ctx.log("b"); },
      },
      { kind: "instFiles" },
    ],
  },
});
"#;
    assert!(
        parse_ts_str(conflict_hooks, "hook_conflict.ts", None).is_err(),
        "conflicting page hook aliases `pre` + `onCreate` must fail"
    );

    // 4. `allow_host_env: false` by default vs `allow_host_env: true` opt-in
    let env_src = r#"
export default defineInstaller({
  name: process.env.PATH ? "HAS_HOST_PATH" : "ISOLATED",
});
"#;
    let isolated = parse_ts_str_with_options(env_src, "env.ts", &TsEvalOptions::default())
        .expect("default isolated env");
    assert_eq!(isolated.name, "ISOLATED");
    let opts_allow = TsEvalOptions {
        allow_host_env: true,
        ..TsEvalOptions::default()
    };
    let with_host = parse_ts_str_with_options(env_src, "env.ts", &opts_allow)
        .expect("allow_host_env opt-in");
    assert_eq!(with_host.name, "HAS_HOST_PATH");
}

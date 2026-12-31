//! Structural and TypeScript compiler (`tsc`) tests for generated `rsis.d.ts` and `tsconfig.json`.
//!
//! - Pure-Rust contract and frontend parsing tests run unconditionally via `cargo test --test ts_types`
//!   with zero Node.js or TypeScript dependency.
//! - Compiler-backed `tsc` tests are marked `#[ignore]` so Rust-only and end-user `cargo test`
//!   runs never require Node/tsc. Run them explicitly in CI or locally with:
//!
//!   `cargo test --test ts_types -- --ignored`
//!
//!   Override the TypeScript compiler location when needed with `RSIS_TSC_JS=/path/to/lib/tsc.js`
//!   (invoked via `node`, or `RSIS_NODE`) or `RSIS_TSC_BIN=/path/to/tsc`.

#![cfg(feature = "ts")]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[cfg(feature = "cli")]
use rsis::cli::args::InitTemplateArg;
#[cfg(feature = "cli")]
use rsis::cli::init_cmd::plan_init_files;
use rsis::ts::{generate_dts, generate_tsconfig_nolib, parse_ts_file, RSIS_DTS_FILENAME};
use serde_json::Value;
use tempfile::TempDir;

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("ts_types")
}

// ============================================================================
// Pure-Rust Contract & Frontend Tests (No Node.js / `tsc` Required)
// ============================================================================

#[test]
fn generated_dts_and_tsconfig_match_authoring_contract() {
    let dts = generate_dts();
    assert!(!dts.contains('\r'), "generated rsis.d.ts must use LF line endings");

    // Mergeable ambient globals for both `"noLib": true` and standard `lib.es2022`
    for expected in [
        "interface Boolean {}",
        "var Boolean: BooleanConstructor;",
        "var Number: NumberConstructor;",
        "var Object: ObjectConstructor;",
        "var Error: ErrorConstructor;",
        "var Symbol: SymbolConstructor;",
        "interface String extends RsisStringIndex, RsisIterable<string>",
        "var String: StringConstructor;",
        "interface Array<T> extends RsisArrayIndex<T>, RsisIterable<T>",
        "var Array: ArrayConstructor;",
        "interface ReadonlyArray<T> extends RsisReadonlyArrayIndex<T>, RsisIterable<T>",
        "var Math: Math;",
        "var JSON: JSON;",
        "var console: Console;",
        "var process:",
        "var RSIS_DEFINES:",
    ] {
        assert!(dts.contains(expected), "missing ambient global declaration `{expected}`");
    }

    // Core authoring types, writable `ctx.vars`, checked `langStrings`, split `SectionConfig` & `FileEntryConfig`
    for expected in [
        "export type NoInfer<T>",
        "export type RsisVarsMap<TVars extends RsisStringMap = RsisStringMap>",
        "-readonly [K in keyof TVars as K extends string ? K : never]: string;",
        "readonly vars: RsisVarsMap<TVars>;",
        "langStr(key: NoInfer<TLangKey>): string;",
        "t(key: NoInfer<TLangKey>): string;",
        "export interface MapContext",
        "export interface NsDialogsContext",
        "export interface InstallContext<",
        "export interface FileEntryOptions",
        "export interface SourceFileEntryConfig extends FileEntryOptions",
        "export interface InlineBytesFileEntryConfig extends FileEntryOptions",
        "export interface InlineTextFileEntryConfig extends FileEntryOptions",
        "export type FileEntryConfig =",
        "export interface SectionLeafConfig<",
        "export interface SectionGroupBaseConfig extends SectionBaseConfig",
        "export type SectionGroupConfig<",
        "export type SectionConfig<",
        "export type UpgradeMode =",
        "export type UpgradeFailurePolicy =",
        "export type LegacyMigrationPolicy =",
        "export interface UpgradeConfig",
        "export interface VerifySignatureOptions",
        "export interface InstallerIdentityInfo",
        "verifySignature(path: string, options?: VerifySignatureOptions): boolean;",
        "getSignerPublicKeyHash(path: string): string;",
        "getSignerThumbprint(path: string): string;",
        "getInstallerIdentity(path: string): InstallerIdentityInfo;",
        "export function defineInstaller<",
        "export function defineSection<",
        "export function definePage<",
        "export function defineScreen<",
        "export function defineLanguage(",
        "export interface ScreenConfig<",
        "setHeader(title: string, subtitle?: string): void;",
        "createLabel(",
        "createButton(",
        "setControlColors(",
    ] {
        assert!(dts.contains(expected), "missing authoring type declaration `{expected}`");
    }

    // Assignable vs readonly built-in properties aligned with `src/ts/lower/bindings.rs`
    for expected in [
        "  instDir: string;",
        "  outDir: string;",
        "  language: number;",
        "  readonly cmdLine: string;",
        "  readonly silent: boolean;",
        "  readonly rebootFlag: boolean;",
        "  readonly errorFlag: boolean;",
        "  readonly abortFlag: boolean;",
        "  readonly shellContextAllUsers: boolean;",
        "  readonly regView: number;",
        "  readonly overwriteMode: number;",
        "  readonly detailsPrint: number;",
        "  readonly allowSkipFiles: boolean;",
        "  readonly autoClose: boolean;",
    ] {
        assert!(dts.contains(expected), "missing expected InstallContext field `{expected}`");
    }

    // Generated `"noLib": true` tsconfig supports local `.ts`, `.js`, and `.json` imports
    let tsconfig_str = generate_tsconfig_nolib();
    assert!(!tsconfig_str.contains('\r'), "generated tsconfig.json must use LF line endings");
    let tsconfig: Value = serde_json::from_str(&tsconfig_str).expect("valid tsconfig.json");
    let opts = &tsconfig["compilerOptions"];
    assert_eq!(opts["strict"], Value::Bool(true));
    assert_eq!(opts["noLib"], Value::Bool(true));
    assert_eq!(opts["types"], Value::Array(Vec::new()));
    assert_eq!(opts["noEmit"], Value::Bool(true));
    assert_eq!(opts["skipLibCheck"], Value::Bool(false));
    assert_eq!(opts["allowImportingTsExtensions"], Value::Bool(true));
    assert_eq!(opts["allowJs"], Value::Bool(true));
    assert_eq!(opts["resolveJsonModule"], Value::Bool(true));
    assert_eq!(opts["verbatimModuleSyntax"], Value::Bool(true));
}

#[cfg(feature = "schema")]
#[test]
fn spec_json_schema_and_generated_dts_stay_in_sync() {
    let dts = generate_dts();
    let schema = serde_json::to_value(rsis::spec::spec_json_schema()).expect("schema JSON");

    // Fields that are intentionally declarative-AST-only (TS uses `run(ctx)` / inline callbacks
    // or host CLI options instead of raw AST JSON arrays).
    const SPEC_ONLY_ROOT_FIELDS: &[&str] = &["steps", "allowedReadRoots"];
    const SPEC_ONLY_SUB_FIELDS: &[(&str, &str)] = &[
        ("SpecSection", "steps"),
        ("SpecPage", "preSteps"),
        ("SpecPage", "showSteps"),
        ("SpecPage", "leaveSteps"),
        ("SpecPage", "onCreate"),
        ("SpecPage", "onShow"),
        ("SpecPage", "onLeave"),
        ("SpecCustomControl", "onChangeSteps"),
        ("SpecCustomControl", "onClickSteps"),
        ("UninstallSpec", "steps"),
    ];

    let has_dts_prop = |prop: &str| {
        dts.contains(&format!("  {prop}?:"))
            || dts.contains(&format!("  {prop}:"))
            || dts.contains(&format!("readonly {prop}?:"))
            || dts.contains(&format!("readonly {prop}:"))
    };

    // 1. Every top-level `InstallerSpec` property must exist in `rsis.d.ts` (unless explicitly AST-only).
    let root_props = schema["properties"]
        .as_object()
        .expect("root schema properties");
    let mut missing = Vec::new();
    for prop in root_props.keys() {
        if SPEC_ONLY_ROOT_FIELDS.contains(&prop.as_str()) {
            continue;
        }
        if !has_dts_prop(prop) {
            missing.push(format!("InstallerSpec.{prop}"));
        }
    }

    // 2. Every sub-struct property and string enum variant in `$defs` must exist in `rsis.d.ts`.
    let defs = schema["$defs"].as_object().expect("$defs object");
    let checked_structs = [
        "CompressionSpec",
        "PeSpec",
        "UiSpec",
        "ArpSpec",
        "UpgradeSpec",
        "UninstallSpec",
        "FileEntrySpec",
        "FileGlobSpec",
        "RegEntrySpec",
        "IniEntrySpec",
        "ShortcutSpec",
        "EnvVarSpec",
        "SpecSection",
        "SpecPage",
        "SpecCustomControl",
        "SpecLayoutContainer",
        "SpecLanguage",
        "SpecVersionInfo",
        "SpecBranding",
        "SpecFont",
        "SpecBgGradient",
        "SpecBgFont",
        "WelcomePageSpec",
        "LicensePageSpec",
        "StartMenuSpec",
        "FinishPageSpec",
        "UiWindowSizeSpec",
    ];
    for def_name in checked_structs {
        let Some(def) = defs.get(def_name) else {
            missing.push(format!("missing $defs.{def_name} in schema"));
            continue;
        };
        if let Some(props) = def.get("properties").and_then(Value::as_object) {
            for prop in props.keys() {
                if SPEC_ONLY_SUB_FIELDS.contains(&(def_name, prop.as_str())) {
                    continue;
                }
                if !has_dts_prop(prop) {
                    missing.push(format!("{def_name}.{prop}"));
                }
            }
        }
    }

    let checked_enums = [
        "TargetArchSpec",
        "CompressionCodecSpec",
        "CompressModeSpec",
        "ExecutionLevelSpec",
        "CrcCheckSpec",
        "UiTheme",
        "UiColorSchemeSpec",
        "UiBackdropSpec",
        "UiCornerPreferenceSpec",
        "PageKindSpec",
        "CustomControlKindSpec",
        "LayoutNodeKindSpec",
        "LayoutAlignSpec",
        "LayoutJustifySpec",
        "ImageFitSpec",
        "OverwriteModeSpec",
        "RegRootSpec",
        "RegValueKindSpec",
        "ShowWindowCmdSpec",
        "EnvScopeSpec",
        "UpgradeModeSpec",
        "UpgradeFailurePolicySpec",
        "LegacyMigrationPolicySpec",
        "UninstallerPayloadMode",
        "BrandingPositionSpec",
        "BrandingTrimSpec",
        "SilentInstallSpec",
        "SilentUninstallSpec",
        "ShowDetailsSpec",
    ];
    for enum_name in checked_enums {
        let Some(def) = defs.get(enum_name) else {
            missing.push(format!("missing $defs.{enum_name} in schema"));
            continue;
        };
        if let Some(variants) = def.get("enum").and_then(Value::as_array) {
            for v in variants {
                if let Some(s) = v.as_str() {
                    let quoted = format!("\"{s}\"");
                    if !dts.contains(&quoted) {
                        missing.push(format!("{enum_name}::{s}"));
                    }
                }
            }
        }
    }

    assert!(
        missing.is_empty(),
        "Schema <-> rsis.d.ts drift detected! Missing declarations:\n  - {}",
        missing.join("\n  - ")
    );
}

#[test]
fn positive_fixtures_parse_and_validate_with_zero_node_rsis_frontend() {
    let pos = fixtures_root().join("positive");
    for rel in [
        "vm_demo.ts",
        "sections_and_files.ts",
        "generic_vars_fallback.ts",
        "programmable_screens.ts",
        "rich_modern_ui.ts",
        "local_imports/installer.ts",
    ] {
        let path = pos.join(rel);
        let spec = parse_ts_file(&path)
            .unwrap_or_else(|err| panic!("failed to parse fixture `{rel}`: {err}"));
        spec.validate()
            .unwrap_or_else(|err| panic!("fixture `{rel}` failed spec validation: {err}"));
    }
}

#[cfg(feature = "cli")]
#[test]
fn init_ts_template_preserves_three_file_scaffold() {
    let files = plan_init_files(InitTemplateArg::Ts, "DemoApp").expect("plan ts template");
    assert_eq!(files.len(), 3);
    assert_eq!(files[0].relative_path, "installer.ts");
    assert_eq!(files[1].relative_path, RSIS_DTS_FILENAME);
    assert_eq!(files[2].relative_path, "tsconfig.json");
    assert_eq!(files[1].content, generate_dts());
    assert_eq!(files[2].content, generate_tsconfig_nolib());
}

// ============================================================================
// Compiler-Backed TypeScript (`tsc`) Harness (`-- --ignored`)
// ============================================================================

#[derive(Debug, Clone)]
struct TscInvocation {
    program: PathBuf,
    prefix_args: Vec<String>,
}

impl TscInvocation {
    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.prefix_args);
        cmd
    }
}

fn resolve_tsc() -> TscInvocation {
    let node_bin = env::var_os("RSIS_NODE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("node"));

    // 1. Explicit `RSIS_TSC_JS=/path/to/typescript/lib/tsc.js`
    if let Some(tsc_js) = env::var_os("RSIS_TSC_JS") {
        let path = PathBuf::from(&tsc_js);
        assert!(
            path.is_file(),
            "RSIS_TSC_JS points to non-existent file: {}",
            path.display()
        );
        return TscInvocation {
            program: node_bin,
            prefix_args: vec![path.to_string_lossy().into_owned()],
        };
    }

    // 2. Explicit `RSIS_TSC_BIN=/path/to/tsc`
    if let Some(tsc_bin) = env::var_os("RSIS_TSC_BIN") {
        return TscInvocation {
            program: PathBuf::from(tsc_bin),
            prefix_args: Vec::new(),
        };
    }

    // 3. Global `tsc` on PATH
    let path_candidates: &[&str] = if cfg!(windows) {
        &["tsc.cmd", "tsc"]
    } else {
        &["tsc"]
    };
    for candidate in path_candidates {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success())
        {
            return TscInvocation {
                program: PathBuf::from(candidate),
                prefix_args: Vec::new(),
            };
        }
    }

    // 4. Local `node_modules/typescript/lib/tsc.js`
    let local_tsc_js = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("node_modules")
        .join("typescript")
        .join("lib")
        .join("tsc.js");
    if local_tsc_js.is_file() {
        return TscInvocation {
            program: node_bin,
            prefix_args: vec![local_tsc_js.to_string_lossy().into_owned()],
        };
    }

    // 5. Bun install cache (`~/.bun/install/cache/typescript@*/lib/tsc.js`)
    if let Some(cached) = find_bun_cached_tsc_js() {
        return TscInvocation {
            program: node_bin,
            prefix_args: vec![cached.to_string_lossy().into_owned()],
        };
    }

    panic!(
        "TypeScript compiler (`tsc`) not found. Install TypeScript on PATH or set \
         RSIS_TSC_JS=/path/to/typescript/lib/tsc.js (or RSIS_TSC_BIN=/path/to/tsc)."
    );
}

fn find_bun_cached_tsc_js() -> Option<PathBuf> {
    let home = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME"))?;
    let cache_dir = PathBuf::from(home).join(".bun").join("install").join("cache");
    let entries = fs::read_dir(cache_dir).ok()?;
    let mut matches: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .filter_map(|entry| {
            let name = entry.file_name();
            let name_str = name.to_str()?;
            if !name_str.starts_with("typescript@") {
                return None;
            }
            let tsc_js = entry.path().join("lib").join("tsc.js");
            tsc_js.is_file().then_some(tsc_js)
        })
        .collect();
    matches.sort();
    matches.pop()
}

fn make_tsconfig_for_libs(libs: Option<&[&str]>) -> String {
    let mut val: Value =
        serde_json::from_str(&generate_tsconfig_nolib()).expect("valid generated tsconfig");
    if let Some(lib_list) = libs {
        let opts = val["compilerOptions"]
            .as_object_mut()
            .expect("compilerOptions object");
        opts.insert("noLib".to_string(), Value::Bool(false));
        opts.insert(
            "lib".to_string(),
            Value::Array(lib_list.iter().map(|s| Value::String((*s).to_string())).collect()),
        );
    }
    serde_json::to_string_pretty(&val).expect("serialize tsconfig")
}

fn run_tsc_project(tsc: &TscInvocation, project_dir: &Path) -> Output {
    tsc.command()
        .current_dir(project_dir)
        .args(["-p", "tsconfig.json"])
        .output()
        .unwrap_or_else(|err| {
            panic!(
                "failed to execute tsc ({:?} {:?}): {err}",
                tsc.program, tsc.prefix_args
            )
        })
}

fn assert_tsc_passes(tsc: &TscInvocation, project_dir: &Path, label: &str) {
    let out = run_tsc_project(tsc, project_dir);
    assert!(
        out.status.success(),
        "tsc failed for {label} (exit={:?})\n--- stdout ---\n{}\n--- stderr ---\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn assert_tsc_fails(tsc: &TscInvocation, project_dir: &Path, label: &str, expected_substr: &str) {
    let out = run_tsc_project(tsc, project_dir);
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "expected tsc to reject {label}, but it exited 0!\n{combined}"
    );
    assert!(
        combined.contains(expected_substr),
        "expected diagnostic `{expected_substr}` for {label}, got:\n{combined}"
    );
}

fn stage_single_fixture(
    fixture_path: &Path,
    tsconfig_json: &str,
) -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    fs::write(dir.path().join(RSIS_DTS_FILENAME), generate_dts()).expect("write rsis.d.ts");
    fs::write(dir.path().join("tsconfig.json"), tsconfig_json).expect("write tsconfig.json");
    let file_name = fixture_path.file_name().expect("fixture file name");
    fs::copy(fixture_path, dir.path().join(file_name)).expect("copy fixture");
    dir
}

fn stage_dir_fixture(src_dir: &Path, tsconfig_json: &str) -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    fs::write(dir.path().join(RSIS_DTS_FILENAME), generate_dts()).expect("write rsis.d.ts");
    fs::write(dir.path().join("tsconfig.json"), tsconfig_json).expect("write tsconfig.json");
    for entry in fs::read_dir(src_dir).expect("read fixture dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_file() {
            fs::copy(&path, dir.path().join(entry.file_name())).expect("copy dir fixture file");
        }
    }
    dir
}

fn run_full_fixture_matrix(tsc: &TscInvocation, mode_label: &str, libs: Option<&[&str]>) {
    let tsconfig = make_tsconfig_for_libs(libs);
    let root = fixtures_root();

    // 1. Positive standalone fixtures (including `src/ts/mod.rs:224-315` VM sample)
    for rel in [
        "positive/vm_demo.ts",
        "positive/sections_and_files.ts",
        "positive/generic_vars_fallback.ts",
        "positive/programmable_screens.ts",
        "positive/rich_modern_ui.ts",
    ] {
        let staged = stage_single_fixture(&root.join(rel), &tsconfig);
        assert_tsc_passes(tsc, staged.path(), &format!("{mode_label}:{rel}"));
    }

    // 2. Positive multi-file local `.ts`/`.js`/`.json` imports fixture
    let staged_imports = stage_dir_fixture(&root.join("positive/local_imports"), &tsconfig);
    assert_tsc_passes(
        tsc,
        staged_imports.path(),
        &format!("{mode_label}:positive/local_imports"),
    );

    // 3. `rsis init --template ts` generated starter files
    #[cfg(feature = "cli")]
    {
        let init_dir = TempDir::new().expect("tempdir");
        for f in plan_init_files(InitTemplateArg::Ts, "DemoApp").expect("plan ts init") {
            let content = if f.relative_path == "tsconfig.json" {
                tsconfig.clone()
            } else {
                f.content
            };
            fs::write(init_dir.path().join(f.relative_path), content).expect("write init file");
        }
        assert_tsc_passes(tsc, init_dir.path(), &format!("{mode_label}:init_ts_template"));
    }

    // 4. Negative `@ts-expect-error` fixtures (every directive MUST suppress a real error;
    //    any unused directive fails with TS2578).
    for rel in [
        "negative/vars_and_builtins.ts",
        "negative/lang_strings.ts",
        "negative/sections_and_files.ts",
    ] {
        let staged = stage_single_fixture(&root.join(rel), &tsconfig);
        assert_tsc_passes(tsc, staged.path(), &format!("{mode_label}:{rel}"));
    }
}

#[test]
#[ignore = "requires Node.js and TypeScript (tsc); run with `cargo test --test ts_types -- --ignored`"]
fn tsc_typechecks_positive_and_negative_fixtures_in_nolib_mode() {
    let tsc = resolve_tsc();
    run_full_fixture_matrix(&tsc, "noLib", None);
}

#[test]
#[ignore = "requires Node.js and TypeScript (tsc); run with `cargo test --test ts_types -- --ignored`"]
fn tsc_typechecks_positive_and_negative_fixtures_in_es2022_mode() {
    let tsc = resolve_tsc();
    run_full_fixture_matrix(&tsc, "lib.es2022", Some(&["ES2022"]));

    // Verify ES2022 stdlib features (`Map`, `Set`, `Iterable`, `filter` narrowing, `flat(depth)`)
    // work alongside `rsis.d.ts` with zero shadowing or collision.
    let es2022_tsconfig = make_tsconfig_for_libs(Some(&["ES2022"]));
    let staged_stdlib = stage_single_fixture(
        &fixtures_root().join("positive/es2022_stdlib_interop.ts"),
        &es2022_tsconfig,
    );
    assert_tsc_passes(
        &tsc,
        staged_stdlib.path(),
        "lib.es2022:positive/es2022_stdlib_interop.ts",
    );

    // Also verify `lib: ["ES2022", "DOM"]` has zero ambient collisions (`console`, etc.).
    let dom_tsconfig = make_tsconfig_for_libs(Some(&["ES2022", "DOM"]));
    let staged_dom = stage_single_fixture(
        &fixtures_root().join("positive/es2022_stdlib_interop.ts"),
        &dom_tsconfig,
    );
    assert_tsc_passes(
        &tsc,
        staged_dom.path(),
        "lib.es2022+dom:positive/es2022_stdlib_interop.ts",
    );
}

#[test]
#[ignore = "requires Node.js and TypeScript (tsc); run with `cargo test --test ts_types -- --ignored`"]
fn tsc_rejects_unannotated_type_errors_in_both_modes() {
    let tsc = resolve_tsc();
    let cases = [
        (
            "misspelled_var",
            r#"export default defineInstaller({
  name: "BadVar",
  variables: { TOKEN: "" },
  run(ctx) { ctx.vars.TOKN = "x"; },
});"#,
            "TOKN",
        ),
        (
            "readonly_builtin",
            r#"export default defineInstaller({
  name: "BadBuiltin",
  run(ctx) { ctx.silent = true; },
});"#,
            "read-only",
        ),
        (
            "misspelled_lang_str",
            r#"export default defineInstaller({
  name: "BadLang",
  langStrings: { HELLO: { 1033: "Hi" } },
  run(ctx) { ctx.langStr("HELO"); },
});"#,
            "HELO",
        ),
        (
            "group_with_files",
            r#"export default defineInstaller({
  name: "BadGroup",
  sections: [{ name: "G", group: true, files: [{ inlineText: "x", dest: "x.txt" }] }],
});"#,
            "files",
        ),
        (
            "file_with_two_sources",
            r#"export default defineInstaller({
  name: "BadFile",
  files: [{ source: "a.bin", inlineText: "x", dest: "a.bin" }],
});"#,
            "inlineText",
        ),
        (
            "misspelled_bind_var",
            r#"export default defineInstaller({
  name: "BadBindVar",
  variables: { SERVER_URL: "" },
  ui: {
    pages: [
      {
        kind: "nativeCustom",
        controls: [{ id: "u", kind: "textInput", bindVar: "SRVER_URL" }],
      },
      { kind: "instFiles" },
    ],
  },
});"#,
            "SRVER_URL",
        ),
        (
            "unused_ts_expect_error",
            r#"export default defineInstaller({
  name: "Valid",
  // @ts-expect-error should fail because next line is valid
  version: "1.0.0",
});"#,
            "TS2578",
        ),
    ];

    for (mode, libs) in [("noLib", None), ("lib.es2022", Some(&["ES2022"][..]))] {
        let tsconfig = make_tsconfig_for_libs(libs);
        for (name, src, expected) in cases {
            let dir = TempDir::new().expect("tempdir");
            fs::write(dir.path().join(RSIS_DTS_FILENAME), generate_dts()).expect("write rsis.d.ts");
            fs::write(dir.path().join("tsconfig.json"), &tsconfig).expect("write tsconfig.json");
            fs::write(dir.path().join("bad.ts"), src).expect("write bad.ts");
            assert_tsc_fails(&tsc, dir.path(), &format!("{mode}:{name}"), expected);
        }
    }
}

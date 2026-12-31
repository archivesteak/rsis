//! TypeScript / JavaScript installer frontend (`rsis::ts`) powered by `oxc_parser` + `oxc_semantic`.
//!
//! Parses `.ts`, `.mts`, `.js`, and `.mjs` installer scripts with zero Node.js runtime, evaluates
//! declarative configuration objects (including spreads, template literals, `as const`, `satisfies`,
//! pure compile-time helper functions, and local relative `.ts`/`.js`/`.json` imports), lowers
//! runtime callback/section/page/`nsDialogs` bodies directly into typed [`crate::spec::Stmt`] /
//! [`crate::spec::Expr`] VM AST nodes, and generates standalone `"noLib": true` `rsis.d.ts` types.

pub mod dts;
pub mod error;
pub mod eval;
pub mod lower;
pub use lower as lower_vm;

use std::path::{Path, PathBuf};

use crate::spec::InstallerSpec;

pub use dts::{generate_dts, generate_tsconfig_nolib, RSIS_DTS_FILENAME};
pub use error::{locate_offset, TsError, TsSpan};
pub use eval::{eval_ts_file, eval_ts_str, TsEvalOptions};

/// Parse and evaluate a `.ts`/`.mts`/`.js`/`.mjs` installer file on disk into an [`InstallerSpec`].
pub fn parse_ts_file(path: &Path) -> Result<InstallerSpec, TsError> {
    eval_ts_file(path, &TsEvalOptions::default())
}

/// Parse and evaluate a `.ts`/`.mts`/`.js`/`.mjs` installer file on disk with explicit [`TsEvalOptions`].
pub fn parse_ts_file_with_options(
    path: &Path,
    opts: &TsEvalOptions,
) -> Result<InstallerSpec, TsError> {
    eval_ts_file(path, opts)
}

/// Parse and evaluate an in-memory TypeScript/JavaScript installer definition into an [`InstallerSpec`].
pub fn parse_ts_str(
    source: &str,
    virtual_name: &str,
    base_dir: Option<PathBuf>,
) -> Result<InstallerSpec, TsError> {
    let opts = TsEvalOptions {
        base_dir,
        ..TsEvalOptions::default()
    };
    eval_ts_str(source, virtual_name, &opts)
}

/// Parse and evaluate an in-memory TypeScript/JavaScript installer definition with explicit [`TsEvalOptions`].
pub fn parse_ts_str_with_options(
    source: &str,
    virtual_name: &str,
    opts: &TsEvalOptions,
) -> Result<InstallerSpec, TsError> {
    eval_ts_str(source, virtual_name, opts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::{
        lower_spec_with_base_dir, CallbackAction, CompressionCodecSpec, Expr, PageKindSpec, Stmt,
        TargetArchSpec,
    };

    #[test]
    fn evaluates_ts_mts_js_mjs_configs_spreads_helpers_enums_and_defines() {
        let ts_src = r#"
import type { InstallerConfig } from "./rsis";

enum Channel {
  Stable = "stable",
  Beta = "beta",
}

const APP_NAME = "NovaApp" as const;
const VERSION = process.env.APP_VERSION ?? "3.1.0";

function makeFile(name: string, destSubdir: string) {
  return {
    inlineText: `content:${name}`,
    dest: `$INSTDIR\\${destSubdir}\\${name}`,
  };
}

const basePe = {
  requestExecutionLevel: "admin",
  dpiAware: "perMonitor",
} as const;

const cfg = {
  schemaVersion: 1,
  name: APP_NAME,
  version: VERSION,
  publisher: "Nova Labs",
  description: `Installer (${Channel.Stable})`,
  arch: "x64",
  autoUninstall: true,
  compression: {
    codec: "zstd",
    solid: true,
    level: 6,
  },
  pe: {
    ...basePe,
    crcCheck: "force",
  },
  variables: {
    INSTALL_MODE: "standard",
  },
  langStrings: {
    WELCOME_MSG: { 1033: "Welcome to NovaApp!" },
  },
  files: [
    makeFile("nova.txt", "bin"),
    makeFile("readme.txt", "docs"),
  ],
} satisfies InstallerConfig;

export default defineInstaller(cfg);
"#;

        let mut opts = TsEvalOptions::default();
        opts.defines
            .insert("APP_VERSION".to_string(), "4.2.0".to_string());

        let spec = parse_ts_str_with_options(ts_src, "installer.ts", &opts)
            .expect("evaluate .ts installer");
        assert_eq!(spec.name, "NovaApp");
        assert_eq!(spec.version.as_deref(), Some("4.2.0"));
        assert_eq!(spec.description.as_deref(), Some("Installer (stable)"));
        assert_eq!(spec.arch, TargetArchSpec::X64);
        assert_eq!(spec.compression.codec, CompressionCodecSpec::Zstd);
        assert!(spec.compression.solid);
        assert_eq!(spec.compression.level, Some(6));
        assert_eq!(spec.files.len(), 2);
        assert_eq!(spec.files[0].inline_text.as_deref(), Some("content:nova.txt"));
        assert_eq!(
            spec.files[0].effective_inline_bytes().as_deref(),
            Some(b"content:nova.txt".as_slice())
        );
        assert_eq!(spec.files[0].dest, "$INSTDIR\\bin\\nova.txt");
        spec.validate().expect("spec validates cleanly");

        // Also test .mts, .js, and .mjs plain default exports.
        let js_src = r#"
const name = "PlainJsApp";
export default {
  name,
  version: "1.0.0",
  files: [{ inlineText: "hi", dest: "$INSTDIR\\hi.txt" }],
};
"#;
        for ext_name in ["setup.mts", "setup.js", "setup.mjs"] {
            let s = parse_ts_str(js_src, ext_name, None).expect(ext_name);
            assert_eq!(s.name, "PlainJsApp");
            assert_eq!(s.files.len(), 1);
            s.validate().expect("plain JS/MJS/MTS spec validates");
        }
    }

    #[test]
    fn evaluates_local_relative_ts_and_json_imports_and_detects_cycles() {
        let tmp = std::env::temp_dir().join(format!("rsis_ts_imports_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("create temp dir");

        std::fs::write(
            tmp.join("meta.json"),
            r#"{ "product": "ImportedApp", "ver": "2.5.0" }"#,
        )
        .expect("write meta.json");

        std::fs::write(
            tmp.join("helpers.ts"),
            r#"
import meta from "./meta.json";

export const PUBLISHER = "Imported Corp";
export function buildMeta() {
  return {
    name: meta.product,
    version: meta.ver,
  };
}
"#,
        )
        .expect("write helpers.ts");

        let entry = tmp.join("installer.ts");
        std::fs::write(
            &entry,
            r#"
import { PUBLISHER, buildMeta } from "./helpers.js";

const info = buildMeta();
export default defineInstaller({
  ...info,
  publisher: PUBLISHER,
  files: [{ inlineText: "ok", dest: "$INSTDIR\\ok.txt" }],
});
"#,
        )
        .expect("write installer.ts");

        let spec = parse_ts_file(&entry).expect("parse with local imports");
        assert_eq!(spec.name, "ImportedApp");
        assert_eq!(spec.version.as_deref(), Some("2.5.0"));
        assert_eq!(spec.publisher.as_deref(), Some("Imported Corp"));
        assert!(spec.base_dir.is_some());
        spec.validate().expect("imported spec validates");

        // Cyclic import detection
        let cyc_a = tmp.join("cyc_a.ts");
        let cyc_b = tmp.join("cyc_b.ts");
        std::fs::write(&cyc_a, r#"import { b } from "./cyc_b"; export const a = b;"#).unwrap();
        std::fs::write(&cyc_b, r#"import { a } from "./cyc_a"; export const b = a;"#).unwrap();
        let err = parse_ts_file(&cyc_a).expect_err("cyclic import must fail");
        assert!(matches!(err, TsError::CyclicImport { .. }), "got: {err}");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn lowers_runtime_vm_callbacks_control_flow_host_apis_and_nsdialogs() {
        let src = r#"
const DEFAULT_KEY = "Software\\Acme\\VmDemo";

export default defineInstaller({
  name: "VmDemo",
  version: "1.0.0",
  variables: {
    USER_TOKEN: "",
  },
  langStrings: {
    INSTALLING: { 1033: "Installing files..." },
  },
  functions: {
    checkRunning(ctx, procName: string) {
      if (ctx.process.isRunning(procName)) {
        ctx.process.kill(procName);
        return true;
      }
      return false;
    },
  },
  callbacks: {
    onInit(ctx) {
      if (!ctx.os.isAdmin()) {
        ctx.ui.detailPrint("Non-admin mode");
      }
      const ver = ctx.os.winVer("major");
      ctx.assert(ver >= 6, "Windows Vista or newer required");
    },
  },
  ui: {
    pages: [
      {
        kind: "custom",
        caption: "Options",
        onCreate(ctx) {
          const dlg = ctx.nsDialogs.create(1018);
          ctx.nsDialogs.createControl("STATIC", 0, 0, 0, 0, 100, 12, "Enter token");
          ctx.nsDialogs.show();
          return dlg;
        },
        onLeave(ctx) {
          ctx.ui.detailPrint("Leaving options page");
        },
      },
      { kind: "instFiles" },
    ],
  },
  sections: [
    {
      name: "Core",
      files: [{ inlineText: "payload", dest: "$INSTDIR\\app.exe" }],
      run(ctx) {
        const items = ["a", "b", "c"];
        let count = 0;
        for (const item of items) {
          if (item === "b") {
            continue;
          }
          count += 1;
          ctx.ui.detailPrint(`Item ${item}: ${count}`);
        }

        let i = 0;
        while (i < 3) {
          i++;
          if (i === 2) {
            break;
          }
        }

        try {
          const rc = ctx.exec(`"${ctx.instDir}\\app.exe" --register`, { wait: true });
          if (rc !== 0) {
            throw new Error("registration failed");
          }
        } catch (err) {
          ctx.ui.detailPrint(`Caught: ${err}`);
        }

        ctx.fs.createDir(`${ctx.instDir}\\logs`);
        ctx.reg.writeStr("HKCU", DEFAULT_KEY, "InstallDir", ctx.instDir);
        ctx.ini.write(`${ctx.instDir}\\app.ini`, "General", "Mode", "prod");
        ctx.env.addPath(`${ctx.instDir}\\bin`, { scope: "user" });
        ctx.vars.USER_TOKEN = ctx.langStr("INSTALLING");
        ctx.call("checkRunning", "app.exe");
        ctx.writeUninstaller(`${ctx.instDir}\\uninstall.exe`);
      },
    },
  ],
  autoUninstall: true,
});
"#;

        let spec = parse_ts_str(src, "vm_demo.ts", None).expect("parse and lower VM demo");
        spec.validate().expect("spec validates");

        // Check callback lowered to Statements
        assert!(matches!(
            spec.callbacks.on_init,
            Some(CallbackAction::Statements(ref stmts)) if !stmts.is_empty()
        ));

        // Check custom function lowered
        assert_eq!(spec.functions.len(), 1);
        assert_eq!(spec.functions[0].name, "checkRunning");
        assert_eq!(spec.functions[0].params, vec!["procName"]);

        // Check custom nsDialogs page lowered
        assert_eq!(spec.ui.pages.len(), 2);
        assert_eq!(spec.ui.pages[0].kind, PageKindSpec::Custom);
        assert!(!spec.ui.pages[0].on_create.is_empty());
        assert!(!spec.ui.pages[0].on_leave.is_empty());

        // Check section runtime body contains ForEach, While, Try, RegWrite, IniWrite, EnvPath, Call
        let steps = &spec.sections[0].steps;
        assert!(steps.iter().any(|s| matches!(s, Stmt::ForEach { .. })));
        assert!(steps.iter().any(|s| matches!(s, Stmt::While { .. })));
        assert!(steps.iter().any(|s| matches!(s, Stmt::Try { .. })));
        assert!(steps.iter().any(|s| matches!(s, Stmt::RegWrite { .. })));
        assert!(steps.iter().any(|s| matches!(s, Stmt::IniWrite { .. })));
        assert!(steps.iter().any(|s| matches!(s, Stmt::EnvPathAdd { .. })));
        assert!(steps
            .iter()
            .any(|s| matches!(s, Stmt::WriteUninstaller { .. })));

        // Verify captured compile-time constant `DEFAULT_KEY` was inlined into RegWrite
        let has_inlined_key = steps.iter().any(|s| {
            matches!(
                s,
                Stmt::RegWrite {
                    subkey: Expr::Str { value },
                    ..
                } if value == "Software\\Acme\\VmDemo"
            )
        });
        assert!(has_inlined_key, "expected DEFAULT_KEY to be inlined");

        // Lower full TS-derived InstallerSpec all the way into BuildUnit -> RsisManifest -> VmModule!
        let unit = lower_spec_with_base_dir(&spec, None).expect("lower TS spec into BuildUnit");
        assert!(!unit.install_manifest.vm.functions.is_empty());
        let encoded = unit.install_manifest.encode().expect("encode manifest");
        let decoded = rsis_core::vm::RsisManifest::decode(&encoded).expect("manifest roundtrip");
        assert_eq!(decoded, unit.install_manifest);
    }

    #[test]
    fn reports_file_line_col_spans_on_parse_and_lower_errors() {
        let bad_syntax = "export default {\n  name: ,\n};\n";
        let err = parse_ts_str(bad_syntax, "broken.ts", None).expect_err("syntax error");
        let span = err.span().expect("parse error must carry TsSpan");
        assert_eq!(span.file, "broken.ts");
        assert_eq!(span.line, 2);

        let async_cb = r#"
export default defineInstaller({
  name: "AsyncFail",
  callbacks: {
    async onInit(ctx) {
      ctx.ui.detailPrint("no async");
    },
  },
});
"#;
        let err2 = parse_ts_str(async_cb, "async_fail.ts", None).expect_err("async rejected");
        assert!(matches!(err2, TsError::Lower { .. }), "got: {err2}");
        let span2 = err2.span().expect("lower error must carry TsSpan");
        assert_eq!(span2.file, "async_fail.ts");
        assert!(span2.line >= 5);
    }

    #[test]
    fn generates_nolib_dts_and_tsconfig_with_noinfer_lang_keys() {
        let dts = generate_dts();
        assert!(dts.contains("export type NoInfer<T>"));
        assert!(dts.contains("langStr(key: NoInfer<TLangKey>): string;"));
        assert!(dts.contains("t(key: NoInfer<TLangKey>): string;"));
        assert!(dts.contains("export function defineInstaller<"));
        assert!(dts.contains("export interface NsDialogsContext"));
        assert!(dts.contains("export interface InstallContext"));

        let tsconfig = generate_tsconfig_nolib();
        let val: serde_json::Value =
            serde_json::from_str(&tsconfig).expect("valid tsconfig JSON");
        assert_eq!(val["compilerOptions"]["noLib"], serde_json::Value::Bool(true));
        assert_eq!(
            val["compilerOptions"]["types"],
            serde_json::Value::Array(Vec::new())
        );
    }
}

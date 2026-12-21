// ============================================================================
// rsis-sdk — Zero-dependency TypeScript & JavaScript SDK for RSIS
// ============================================================================

export {
  defineInstaller,
  defineSection,
  definePage,
  defineScreen,
  defineLanguage,
  scriptBlock,
  normalizeSpec,
} from "./src/helpers.mjs";

export {
  ExprNode,
  expr,
  isExprNode,
  toExpr,
  toPathExpr,
  toCanvasArg,
} from "./src/expr.mjs";

export {
  ScriptBuilder,
  isScriptBuilder,
  script,
} from "./src/script.mjs";

export {
  Installer,
  SectionBuilder,
  ScreenBuilder,
  LayoutBuilder,
  ControlBuilder,
} from "./src/builder.mjs";

export {
  SDK_PROTOCOL,
  SDK_VERSION,
  RsisSdkError,
  RsisCli,
  findRsisBinary,
  toSdkRequest,
  buildInstaller,
  buildInstallerSync,
  validateInstaller,
  validateInstallerSync,
  dumpIr,
  dumpIrSync,
  doctor,
  doctorSync,
  schema,
  schemaSync,
} from "./src/cli.mjs";

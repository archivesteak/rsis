// ============================================================================
// rsis-sdk — Strict TypeScript Definitions (`rsis-sdk/v1`)
// Harmonized with RSIS zero-Node `rsis.d.ts` (`src/ts/types/{enums,context,config}.d.ts`)
// ============================================================================

export type NoInfer<T> = [T][T extends any ? 0 : never];

export type RsisStringMap = { readonly [key: string]: string };
export type RsisLangTable = { readonly [langId: number]: string };
export type RsisLangStringsMap = { readonly [name: string]: RsisLangTable };
type StringKeyOf<T> = keyof T extends infer K ? (K extends string ? K : never) : never;

export type RsisVarsMap<TVars extends RsisStringMap = RsisStringMap> = {
  -readonly [K in keyof TVars as K extends string ? K : never]: string;
};

// ============================================================================
// Enums & Scalar Option Types
// ============================================================================

export type TargetArch = "x86" | "x64" | "arm64";
export type CompressionCodec = "zstd" | "lzma" | "none";
export type CompressMode = "auto" | "force" | "off";
export type CrcCheckMode = "on" | "off" | "force";
export type SilentInstallMode = "normal" | "silent" | "silentLog";
export type SilentUninstallMode = "normal" | "silent";
export type ShowDetailsMode = "hide" | "show" | "neverShow";
export type ExecutionLevel = "none" | "user" | "highest" | "admin";
export type DpiAwareMode = "notSet" | "false" | "true" | "perMonitor" | "explorer";
export type LongPathAwareMode = "notSet" | "false" | "true";
export type BrandingTrimMode = "none" | "left" | "right" | "center";
export type BrandingPosition = "top" | "left" | "bottom" | "right";
export type OverwriteMode = "on" | "off" | "try" | "ifNewer" | "ifDiff";
export type UiTheme = "classic" | "mui2" | "silent";
export type UninstallerPayloadMode = "compact" | "standalone";
export type UpgradeMode = "none" | "reinstall" | "inPlace";
export type UpgradeFailurePolicy = "prompt" | "abort" | "ignore";
export type LegacyMigrationPolicy = "auto" | "block" | "prompt" | "allow";
export type EnvScope = "user" | "machine";
export type WinVerField = "major" | "minor" | "build" | "servicePack" | "product" | "ntddiMajMin";

export type RegRoot =
  | "HKCR" | "HKCU" | "HKLM" | "HKU" | "HKPD" | "HKCC" | "HKDD" | "SHCTX"
  | "HKCR32" | "HKCR64" | "HKCRANY"
  | "HKCU32" | "HKCU64" | "HKCUANY"
  | "HKLM32" | "HKLM64" | "HKLMANY"
  | "SHCTX32" | "SHCTX64" | "SHCTXANY";

export type RegValueKind = "sz" | "expandSz" | "dword" | "qword" | "binary" | "multiSz" | "none";

export type ShowWindowCmd =
  | "hide" | "showNormal" | "showMinimized" | "showMaximized" | "showNoActivate"
  | "show" | "minimize" | "showMinNoActive" | "showNa" | "restore" | "showDefault" | "forceMinimize";

export type KnownFolder =
  | "winDir" | "sysDir" | "smPrograms" | "smStartup" | "desktop" | "startMenu" | "quickLaunch"
  | "documents" | "sendTo" | "recent" | "favorites" | "music" | "pictures" | "videos" | "netHood"
  | "fonts" | "templates" | "appData" | "localAppData" | "printHood" | "internetCache" | "cookies"
  | "history" | "profile" | "adminTools" | "resources" | "resourcesLocalized" | "cdBurnArea"
  | "userAppData" | "userLocalAppData" | "userTemplates" | "userStartMenu" | "userSmPrograms"
  | "userDesktop" | "commonLocalAppData" | "commonProgramData" | "commonTemplates"
  | "commonStartMenu" | "commonSmPrograms" | "commonDesktop" | "programFiles" | "programFiles32"
  | "programFiles64" | "commonFiles" | "commonFiles32" | "commonFiles64" | "downloads";

export type BuiltinVar =
  | "instDir" | "outDir" | "origOutDir" | "exeDir" | "exePath" | "exeFile" | "tempDir"
  | "pluginsDir" | "language" | "cmdLine" | "hwndParent" | "clickText" | "appName" | "silent"
  | "rebootFlag" | "errorFlag" | "abortFlag" | "instDirError" | "shellContextAllUsers" | "regView"
  | "overwriteMode" | "detailsPrint" | "allowSkipFiles" | "autoClose" | "currentPage";

export type PageKind =
  | "license" | "components" | "directory" | "instFiles" | "uninstConfirm"
  | "completed" | "custom" | "welcome" | "finish" | "nativeCustom";

export type CustomControlKind =
  | "label" | "textInput" | "passwordInput" | "checkbox" | "radioButton" | "comboBox"
  | "dirPicker" | "filePicker" | "groupBox" | "button" | "link" | "progressBar" | "hLine"
  | "vLine" | "bitmap" | "icon" | "listBox" | "richText" | "card" | "accentButton"
  | "modernProgress" | "image" | "canvas" | "slider";

export type UiColorScheme = "light" | "dark" | "system";
export type UiBackdrop = "none" | "mica" | "micaAlt" | "acrylic";
export type UiCornerPreference = "default" | "round" | "roundSmall" | "square";
export type ImageFit = "contain" | "cover" | "stretch";
export type LayoutAlign = "start" | "center" | "end" | "stretch";
export type LayoutJustify = "start" | "center" | "end" | "spaceBetween" | "spaceAround";
export type LayoutContainerType = "column" | "row" | "grid" | "stack" | "spacer" | "card";
export type LayoutEdges =
  | number
  | readonly [number, number]
  | readonly [number, number, number, number];

export type NsDialogOp =
  | "create" | "createControl" | "setRtl" | "show" | "onClick" | "onChange" | "onNotify"
  | "onBack" | "setUserData" | "getUserData" | "createTimer" | "killTimer"
  | "selectFileDialog" | "selectFolderDialog";

// ============================================================================
// Portable `$script` & Typed VM AST (`Expr`, `Stmt`, `ExprNode`, `ScriptBuilder`)
// ============================================================================

export interface ScriptBlock {
  readonly $script: string;
  readonly params?: readonly string[];
  readonly bindings?: Record<string, unknown>;
}

export type Expr = { readonly type: string; readonly [key: string]: any };
export type Stmt = { readonly type: string; readonly [key: string]: any };
export type ExprLike = ExprNode | Expr | string | number | boolean | null | undefined | ExprLike[] | { readonly [key: string]: ExprLike };

export class ExprNode {
  constructor(node: Expr);
  toJson(): Expr;
  toJSON(): Expr;
  eq(rhs: ExprLike): ExprNode;
  ne(rhs: ExprLike): ExprNode;
  lt(rhs: ExprLike): ExprNode;
  le(rhs: ExprLike): ExprNode;
  gt(rhs: ExprLike): ExprNode;
  ge(rhs: ExprLike): ExprNode;
  strEq(rhs: ExprLike): ExprNode;
  strNe(rhs: ExprLike): ExprNode;
  strEqCi(rhs: ExprLike): ExprNode;
  strNeCi(rhs: ExprLike): ExprNode;
  strictEq(rhs: ExprLike): ExprNode;
  strictNe(rhs: ExprLike): ExprNode;
  and(rhs: ExprLike): ExprNode;
  or(rhs: ExprLike): ExprNode;
  not(): ExprNode;
  add(rhs: ExprLike): ExprNode;
  sub(rhs: ExprLike): ExprNode;
  mul(rhs: ExprLike): ExprNode;
  div(rhs: ExprLike): ExprNode;
  mod(rhs: ExprLike): ExprNode;
  neg(): ExprNode;
  bitAnd(rhs: ExprLike): ExprNode;
  bitOr(rhs: ExprLike): ExprNode;
  bitXor(rhs: ExprLike): ExprNode;
  bitNot(): ExprNode;
  shl(rhs: ExprLike): ExprNode;
  sar(rhs: ExprLike): ExprNode;
  shr(rhs: ExprLike): ExprNode;
  toInt(): ExprNode;
  toStr(): ExprNode;
  at(index: ExprLike): ExprNode;
  concat(...parts: ExprLike[]): ExprNode;
  len(): ExprNode;
  slice(start: ExprLike, end?: ExprLike): ExprNode;
  lower(): ExprNode;
  upper(): ExprNode;
  trim(): ExprNode;
  contains(needle: ExprLike): ExprNode;
  startsWith(prefix: ExprLike): ExprNode;
  endsWith(suffix: ExprLike): ExprNode;
  replace(from: ExprLike, to: ExprLike): ExprNode;
  split(delimiter: ExprLike): ExprNode;
  indexOf(needle: ExprLike): ExprNode;
  listLen(): ExprNode;
  listContains(item: ExprLike): ExprNode;
  join(separator?: ExprLike): ExprNode;
  push(item: ExprLike): ExprNode;
  pop(): ExprNode;
  mapKeys(): ExprNode;
  mapHas(key: ExprLike): ExprNode;
  mapDelete(key: ExprLike): ExprNode;
}

export function isExprNode(value: unknown): value is ExprNode;
export function toExpr(value: unknown): Expr;
/**
 * Convert a path argument into an `Expr` JSON node, automatically promoting plain strings
 * containing `$` (e.g. `"$INSTDIR\\config.ini"`) to `{ type: "template", value }`.
 * Explicit `ExprNode` instances (including `expr.str("$LITERAL")`) and raw `{ type }` AST
 * objects pass through untouched.
 */
export function toPathExpr(value: unknown): Expr;
export function toCanvasArg(value: unknown): Expr;

export const expr: {
  raw(node: Expr): ExprNode;
  null_(): ExprNode;
  bool(value: boolean): ExprNode;
  int(value: number | bigint): ExprNode;
  str(value: string): ExprNode;
  template(value: string): ExprNode;
  /**
   * Create a path expression that auto-promotes plain strings containing `$` to `template`
   * while preserving explicit `ExprNode` values (such as `expr.str("$LITERAL")`) verbatim.
   */
  path(value: ExprLike): ExprNode;
  var_(name: string): ExprNode;
  builtin(id: BuiltinVar): ExprNode;
  knownFolder(id: KnownFolder): ExprNode;
  langStr(name: string): ExprNode;
  list(items?: readonly ExprLike[]): ExprNode;
  map(entries?: Record<string, ExprLike>): ExprNode;
  unary(op: "neg" | "not" | "bitNot" | "toInt" | "toStr", value: ExprLike): ExprNode;
  binary(
    op:
      | "add" | "sub" | "mul" | "div" | "mod" | "bitAnd" | "bitOr" | "bitXor"
      | "shl" | "sar" | "shr" | "eq" | "ne" | "lt" | "le" | "gt" | "ge"
      | "strEq" | "strNe" | "strEqCi" | "strNeCi" | "strictEq" | "strictNe" | "and" | "or" | "concat",
    lhs: ExprLike,
    rhs: ExprLike,
  ): ExprNode;
  call(func: string, args?: readonly ExprLike[]): ExprNode;
  strOp(
    op:
      | "len" | "slice" | "lower" | "upper" | "trim" | "contains"
      | "startsWith" | "endsWith" | "replace" | "split" | "indexOf",
    ...args: ExprLike[]
  ): ExprNode;
  listOp(
    op: "len" | "push" | "pop" | "join" | "contains" | "mapKeys" | "mapHas" | "mapDelete",
    ...args: ExprLike[]
  ): ExprNode;
  isAdmin(): ExprNode;
  isWow64(): ExprNode;
  winVer(field: WinVerField): ExprNode;
  osVersion(): ExprNode;
  fileExists(path: ExprLike): ExprNode;
  dirExists(path: ExprLike): ExprNode;
  fileSize(path: ExprLike): ExprNode;
  fullPath(path: ExprLike, shortName?: boolean): ExprNode;
  readTextFile(path: ExprLike): ExprNode;
  readDir(path: ExprLike): ExprNode;
  getEnv(name: ExprLike): ExprNode;
  expandEnv(input: ExprLike): ExprNode;
  regReadStr(root: RegRoot, subkey: ExprLike, name: ExprLike): ExprNode;
  regReadDword(root: RegRoot, subkey: ExprLike, name: ExprLike): ExprNode;
  iniRead(file: ExprLike, section: ExprLike, key: ExprLike): ExprNode;
  processRunning(name: ExprLike): ExprNode;
  uiGetControl(id: ExprLike): ExprNode;
  uiGetState(target: ExprLike): ExprNode;
  uiGetSelection(target: ExprLike): ExprNode;
  uiGetText(target: ExprLike): ExprNode;
  uiSendMessage(target: ExprLike, msg: ExprLike, wParam?: ExprLike, lParam?: ExprLike): ExprNode;
  verifySignature(path: ExprLike, options?: VerifySignatureOptions): ExprNode;
  signerSpki(path: ExprLike): ExprNode;
  signerThumbprint(path: ExprLike): ExprNode;
  installerIdentity(path: ExprLike): ExprNode;
  instDir(): ExprNode;
  outDir(): ExprNode;
  exeDir(): ExprNode;
  exePath(): ExprNode;
  tempDir(): ExprNode;
  silent(): ExprNode;
  appName(): ExprNode;
};

export type ScriptBlockInput = ScriptBuilder | Stmt[] | ((s: ScriptBuilder) => void);

/** Target-bound chainable Direct2D canvas builder returned by `canvas.target(id)`. */
export interface ScopedCanvasBuilder {
  clear(color: ExprLike, alpha?: ExprLike): this;
  fillRect(x: ExprLike, y: ExprLike, w: ExprLike, h: ExprLike, color: ExprLike, radius?: ExprLike, alpha?: ExprLike): this;
  strokeRect(x: ExprLike, y: ExprLike, w: ExprLike, h: ExprLike, color: ExprLike, strokeWidth?: ExprLike, radius?: ExprLike, alpha?: ExprLike): this;
  fillGradient(x: ExprLike, y: ExprLike, w: ExprLike, h: ExprLike, fromColor: ExprLike, toColor: ExprLike, angleDeg?: ExprLike, radius?: ExprLike): this;
  fillCircle(cx: ExprLike, cy: ExprLike, r: ExprLike, color: ExprLike, alpha?: ExprLike): this;
  strokeCircle(cx: ExprLike, cy: ExprLike, r: ExprLike, color: ExprLike, strokeWidth?: ExprLike, alpha?: ExprLike): this;
  drawLine(x1: ExprLike, y1: ExprLike, x2: ExprLike, y2: ExprLike, color: ExprLike, strokeWidth?: ExprLike, alpha?: ExprLike): this;
  drawText(
    text: ExprLike,
    x: ExprLike,
    y: ExprLike,
    w: ExprLike,
    h: ExprLike,
    color: ExprLike,
    optionsOrSize?: CanvasTextOptions | ExprLike,
    bold?: boolean,
    fontName?: string,
    align?: "left" | "center" | "right",
  ): this;
  drawImage(src: ExprLike, x: ExprLike, y: ExprLike, w: ExprLike, h: ExprLike, opacity?: ExprLike): this;
  flush(): this;
}

export interface ScriptCanvasBuilder {
  clear(target: ExprLike, color: ExprLike, alpha?: ExprLike): ScriptBuilder;
  fillRect(target: ExprLike, x: ExprLike, y: ExprLike, w: ExprLike, h: ExprLike, color: ExprLike, radius?: ExprLike, alpha?: ExprLike): ScriptBuilder;
  strokeRect(target: ExprLike, x: ExprLike, y: ExprLike, w: ExprLike, h: ExprLike, color: ExprLike, strokeWidth?: ExprLike, radius?: ExprLike, alpha?: ExprLike): ScriptBuilder;
  fillGradient(target: ExprLike, x: ExprLike, y: ExprLike, w: ExprLike, h: ExprLike, fromColor: ExprLike, toColor: ExprLike, angleDeg?: ExprLike, radius?: ExprLike): ScriptBuilder;
  fillCircle(target: ExprLike, cx: ExprLike, cy: ExprLike, r: ExprLike, color: ExprLike, alpha?: ExprLike): ScriptBuilder;
  strokeCircle(target: ExprLike, cx: ExprLike, cy: ExprLike, r: ExprLike, color: ExprLike, strokeWidth?: ExprLike, alpha?: ExprLike): ScriptBuilder;
  drawLine(target: ExprLike, x1: ExprLike, y1: ExprLike, x2: ExprLike, y2: ExprLike, color: ExprLike, strokeWidth?: ExprLike, alpha?: ExprLike): ScriptBuilder;
  drawText(
    target: ExprLike,
    text: ExprLike,
    x: ExprLike,
    y: ExprLike,
    w: ExprLike,
    h: ExprLike,
    color: ExprLike,
    optionsOrSize?: CanvasTextOptions | ExprLike,
    bold?: boolean,
    fontName?: string,
    align?: "left" | "center" | "right",
  ): ScriptBuilder;
  drawImage(target: ExprLike, src: ExprLike, x: ExprLike, y: ExprLike, w: ExprLike, h: ExprLike, opacity?: ExprLike): ScriptBuilder;
  flush(target: ExprLike): ScriptBuilder;
  /** Return a chainable target-bound Direct2D canvas builder. */
  target(id: ExprLike): ScopedCanvasBuilder;
  /**
   * Draw onto a target Direct2D canvas inside a scoped callback `(c) => ...`.
   * Call `c.flush()` explicitly when finished committing the frame.
   */
  draw(id: ExprLike, fn: (c: ScopedCanvasBuilder) => void): ScriptBuilder;
}

export class ScriptBuilder {
  readonly ui: {
    readonly canvas: ScriptCanvasBuilder;
    detailPrint(text: ExprLike): ScriptBuilder;
    messageBox(text: ExprLike, options?: { flags?: number; silentDefault?: number; resultVar?: string } | number): ScriptBuilder;
    setControl(id: ExprLike, value: ExprLike): ScriptBuilder;
    getControl(id: ExprLike, resultVar: string): ScriptBuilder;
    setHeader(title: ExprLike, subtitle?: ExprLike): ScriptBuilder;
    setNextEnabled(enabled: ExprLike): ScriptBuilder;
    setBrandingText(text: ExprLike): ScriptBuilder;
    setWindowTitle(title: ExprLike): ScriptBuilder;
    controlState(target: ExprLike, action: number, args?: readonly ExprLike[], resultVar?: string): ScriptBuilder;
    setControlEnabled(target: ExprLike, enabled: ExprLike): ScriptBuilder;
    setControlVisible(target: ExprLike, visible: ExprLike): ScriptBuilder;
    getControlState(target: ExprLike, resultVar: string): ScriptBuilder;
    setControlState(target: ExprLike, checked: ExprLike): ScriptBuilder;
    setControlColors(target: ExprLike, fgRgb?: ExprLike, bgRgb?: ExprLike | "transparent"): ScriptBuilder;
    setControlFont(target: ExprLike, face: ExprLike, sizePt: ExprLike, weight?: ExprLike): ScriptBuilder;
    addControlItem(target: ExprLike, text: ExprLike): ScriptBuilder;
    getControlSelection(target: ExprLike, resultVar: string): ScriptBuilder;
    setControlImage(target: ExprLike, resourceOrPath: ExprLike): ScriptBuilder;
    getControlText(target: ExprLike, resultVar: string): ScriptBuilder;
    setControlText(target: ExprLike, text: ExprLike): ScriptBuilder;
    setControlBounds(target: ExprLike, x: ExprLike, y: ExprLike, w: ExprLike, h: ExprLike, rawPx?: boolean): ScriptBuilder;
    setControlPlaceholder(target: ExprLike, text: ExprLike): ScriptBuilder;
    setControlProgress(target: ExprLike, value: ExprLike, max?: ExprLike): ScriptBuilder;
    setControlMarquee(target: ExprLike, enabled: ExprLike, speedMs?: ExprLike): ScriptBuilder;
    setControlTooltip(target: ExprLike, text: ExprLike): ScriptBuilder;
    wizardButton(which: 0 | 1 | 2, action: 0 | 1 | 2, value: ExprLike): ScriptBuilder;
    setBackEnabled(enabled: ExprLike): ScriptBuilder;
    setCancelEnabled(enabled: ExprLike): ScriptBuilder;
    setNextVisible(visible: ExprLike): ScriptBuilder;
    setBackVisible(visible: ExprLike): ScriptBuilder;
    setCancelVisible(visible: ExprLike): ScriptBuilder;
    setNextText(text: ExprLike): ScriptBuilder;
    setBackText(text: ExprLike): ScriptBuilder;
    setCancelText(text: ExprLike): ScriptBuilder;
    setTheme(theme: UiColorScheme | UiThemeUpdateOptions & { corner?: UiCornerPreference }): ScriptBuilder;
    sendMessage(target: ExprLike, msg: ExprLike, wParam?: ExprLike, lParam?: ExprLike, resultVar?: string): ScriptBuilder;
    runBackground(taskFunc: string, onDoneFunc?: string | null): ScriptBuilder;
  };
  readonly fs: {
    setOutDir(path: ExprLike): ScriptBuilder;
    createDir(path: ExprLike): ScriptBuilder;
    mkdir(path: ExprLike): ScriptBuilder;
    extractFile(source: string, dest: ExprLike, options?: ExtractFileOptions): ScriptBuilder;
    deleteFile(path: ExprLike, options?: DeleteFileOptions | boolean): ScriptBuilder;
    delete(path: ExprLike, options?: DeleteFileOptions | boolean): ScriptBuilder;
    rmDir(path: ExprLike, options?: RmDirOptions): ScriptBuilder;
    rmdir(path: ExprLike, options?: RmDirOptions): ScriptBuilder;
    rename(source: ExprLike, dest: ExprLike, options?: DeleteFileOptions | boolean): ScriptBuilder;
    copyFiles(source: ExprLike, dest: ExprLike, options?: CopyFilesOptions): ScriptBuilder;
    setFileAttributes(path: ExprLike, attributes: number): ScriptBuilder;
    writeTextFile(path: ExprLike, content: ExprLike): ScriptBuilder;
    createShortcut(shortcut: ShortcutConfig): ScriptBuilder;
  };
  readonly reg: {
    write(root: RegRoot, subkey: ExprLike, name: ExprLike, value: ExprLike, kind?: RegValueKind): ScriptBuilder;
    writeStr(root: RegRoot, subkey: ExprLike, name: ExprLike, value: ExprLike): ScriptBuilder;
    writeExpandStr(root: RegRoot, subkey: ExprLike, name: ExprLike, value: ExprLike): ScriptBuilder;
    writeDword(root: RegRoot, subkey: ExprLike, name: ExprLike, value: ExprLike): ScriptBuilder;
    writeQword(root: RegRoot, subkey: ExprLike, name: ExprLike, value: ExprLike): ScriptBuilder;
    deleteValue(root: RegRoot, subkey: ExprLike, name: ExprLike): ScriptBuilder;
    deleteKey(root: RegRoot, subkey: ExprLike, onlyIfEmpty?: RegDeleteKeyOptions | boolean): ScriptBuilder;
  };
  readonly ini: {
    write(file: ExprLike, section: ExprLike, key: ExprLike, value: ExprLike): ScriptBuilder;
    deleteKey(file: ExprLike, section: ExprLike, key: ExprLike): ScriptBuilder;
    deleteSection(file: ExprLike, section: ExprLike): ScriptBuilder;
    flush(file: ExprLike): ScriptBuilder;
  };
  readonly env: {
    set(name: ExprLike, value: ExprLike, scope?: EnvScope | EnvScopeOptions): ScriptBuilder;
    delete(name: ExprLike, scope?: EnvScope | EnvScopeOptions): ScriptBuilder;
    remove(name: ExprLike, scope?: EnvScope | EnvScopeOptions): ScriptBuilder;
    pathAdd(dir: ExprLike, options?: EnvPathOptions | EnvScope, prepend?: boolean): ScriptBuilder;
    addPath(dir: ExprLike, options?: EnvPathOptions | EnvScope, prepend?: boolean): ScriptBuilder;
    pathRemove(dir: ExprLike, scope?: EnvScope | EnvScopeOptions): ScriptBuilder;
    removePath(dir: ExprLike, scope?: EnvScope | EnvScopeOptions): ScriptBuilder;
  };
  readonly process: {
    kill(name: ExprLike): ScriptBuilder;
    regDll(path: ExprLike): ScriptBuilder;
    unregDll(path: ExprLike): ScriptBuilder;
  };
  readonly nsDialogs: {
    call(dialogOp: NsDialogOp, args?: readonly ExprLike[], resultVar?: string): ScriptBuilder;
    create(dialogId?: boolean | number, resultVar?: string): ScriptBuilder;
    createControl(className: ExprLike, style: ExprLike, exStyle: ExprLike, x: ExprLike, y: ExprLike, width: ExprLike, height: ExprLike, text?: ExprLike, resultVar?: string): ScriptBuilder;
    setRtl(rtl: boolean | number): ScriptBuilder;
    show(): ScriptBuilder;
    onClick(hwnd: ExprLike, funcName: string): ScriptBuilder;
    onChange(hwnd: ExprLike, funcName: string): ScriptBuilder;
    onNotify(hwnd: ExprLike, funcName: string): ScriptBuilder;
    onBack(funcName: string): ScriptBuilder;
    setUserData(hwnd: ExprLike, data: ExprLike): ScriptBuilder;
    getUserData(hwnd: ExprLike, resultVar: string): ScriptBuilder;
    createTimer(funcName: string, intervalMs: ExprLike): ScriptBuilder;
    killTimer(funcName: string): ScriptBuilder;
    selectFileDialog(mode: "open" | "save", initialFile: ExprLike, filter: ExprLike, resultVar?: string): ScriptBuilder;
    selectFolderDialog(title: ExprLike, initialDir?: ExprLike, resultVar?: string): ScriptBuilder;
  };
  readonly startMenu: {
    init(args?: readonly ExprLike[], resultVar?: string): ScriptBuilder;
    show(args?: readonly ExprLike[], resultVar?: string): ScriptBuilder;
  };
  readonly langDll: {
    dialog(args?: readonly ExprLike[], resultVar?: string): ScriptBuilder;
  };
  readonly userInfo: {
    getAccountType(resultVar: string): ScriptBuilder;
    getOriginalAccountType(resultVar: string): ScriptBuilder;
    getName(resultVar: string): ScriptBuilder;
  };
  let_(name: string, value: ExprLike): this;
  set(name: string, value: ExprLike): this;
  exprStmt(value: ExprLike): this;
  call(func: string, args?: readonly ExprLike[]): this;
  if_(cond: ExprLike, thenFn: ScriptBlockInput, elseFn?: ScriptBlockInput): this;
  forEach(itemVar: string, iterable: ExprLike, bodyFn: ScriptBlockInput): this;
  while_(cond: ExprLike, bodyFn: ScriptBlockInput): this;
  tryCatch(tryFn: ScriptBlockInput, catchVar?: string | null, catchFn?: ScriptBlockInput): this;
  ret(value?: ExprLike): this;
  break_(): this;
  continue_(): this;
  throw_(value: ExprLike): this;
  abort(message?: ExprLike): this;
  quit(): this;
  reboot(): this;
  assert_(cond: ExprLike, message: ExprLike): this;
  exec(command: ExprLike, options?: { wait?: boolean; exitCodeVar?: string }): this;
  shellExec(verb: ExprLike, file: ExprLike, params?: ExprLike | null, options?: ShellExecOptions): this;
  sleep(ms: ExprLike): this;
  writeUninstaller(path: ExprLike): this;
  detailPrint(text: ExprLike): this;
  stmt(rawStmt: Stmt): this;
  rawScript(code: string | Function, bindings?: Record<string, unknown>): ScriptBlock;
  toStmts(): Stmt[];
  toJSON(): Stmt[];
}

export function isScriptBuilder(value: unknown): value is ScriptBuilder;
export function script(fnOrBuilder: ScriptBuilder | ((s: ScriptBuilder) => void)): Stmt[];
/**
 * Create a portable `{ "$script": "...", params?, bindings? }` block from a JS/TS function or code string.
 *
 * Use this in Node.js / Bun `rsis-sdk` whenever a callback references outer JS/TS constants:
 * because `fn.toString()` strips lexical closures, pass `{ MY_CONST }` (or
 * `{ params: [...], bindings: { MY_CONST } }`) so RSIS inlines them as compile-time constants.
 * (By contrast, zero-Node `rsis build installer.ts` captures outer `const`s statically via `oxc`.)
 */
export function scriptBlock(
  fnOrCode: string | Function,
  bindingsOrOptions?: Record<string, unknown> | { params?: readonly string[]; bindings?: Record<string, unknown> },
): ScriptBlock;

// ============================================================================
// Runtime Host Context (for zero-Node & `$script` callback authoring)
// ============================================================================

export interface ExtractFileOptions { overwrite?: OverwriteMode; reserve?: boolean; noCompress?: boolean; }
export interface DeleteFileOptions { rebootOk?: boolean; }
export interface RmDirOptions { recursive?: boolean; rebootOk?: boolean; }
export interface CopyFilesOptions { silent?: boolean; filesOnly?: boolean; }
export interface RegDeleteKeyOptions { onlyIfEmpty?: boolean; }
export interface EnvPathOptions { scope?: EnvScope; prepend?: boolean; }
export interface EnvScopeOptions { scope?: EnvScope; }
export interface ExecOptions { wait?: boolean; }
export interface ShellExecOptions { showCmd?: ShowWindowCmd; wait?: boolean; }
export interface MessageBoxOptions { flags?: number; silentDefault?: number; }
export interface VerifySignatureOptions {
  matchSelf?: boolean;
  spkiSha256?: readonly string[];
  thumbprints?: readonly string[];
  requireTimestamp?: boolean;
}
export interface InstallerIdentityInfo {
  readonly appId: string;
  readonly version: string;
  readonly spkiSha256: string;
  readonly thumbprint: string;
  readonly signed: boolean;
  readonly timestamped: boolean;
}
export interface UiThemeUpdateOptions {
  colorScheme?: UiColorScheme;
  backdrop?: UiBackdrop;
  cornerPreference?: UiCornerPreference;
  accentColor?: number | null;
}
export interface CanvasTextOptions {
  fontSize?: number;
  bold?: boolean;
  fontName?: string;
  align?: "left" | "center" | "right";
}

export interface FsContext {
  setOutDir(path: string): void;
  createDir(path: string): void;
  mkdir(path: string): void;
  extractFile(source: string, dest: string, options?: ExtractFileOptions): void;
  deleteFile(path: string, options?: DeleteFileOptions | boolean): void;
  delete(path: string, options?: DeleteFileOptions | boolean): void;
  rmDir(path: string, options?: RmDirOptions): void;
  rmdir(path: string, options?: RmDirOptions): void;
  rename(source: string, dest: string, options?: DeleteFileOptions | boolean): void;
  copyFiles(source: string, dest: string, options?: CopyFilesOptions): void;
  setFileAttributes(path: string, attributes: number): void;
  readTextFile(path: string): string;
  writeTextFile(path: string, content: string): void;
  readDir(path: string): string[];
  exists(path: string): boolean;
  fileExists(path: string): boolean;
  dirExists(path: string): boolean;
  getFileSize(path: string): number;
  getFullPath(path: string, shortName?: boolean): string;
}

export interface RegContext {
  read(root: RegRoot, subkey: string, name: string): string;
  read(root: RegRoot, subkey: string, name: string, asDword: false): string;
  read(root: RegRoot, subkey: string, name: string, asDword: true): number;
  read(root: RegRoot, subkey: string, name: string, asDword?: boolean): string | number;
  readStr(root: RegRoot, subkey: string, name: string): string;
  readDword(root: RegRoot, subkey: string, name: string): number;
  write(root: RegRoot, subkey: string, name: string, value: string | number, kind?: RegValueKind): void;
  writeStr(root: RegRoot, subkey: string, name: string, value: string): void;
  writeExpandStr(root: RegRoot, subkey: string, name: string, value: string): void;
  writeDword(root: RegRoot, subkey: string, name: string, value: number): void;
  writeQword(root: RegRoot, subkey: string, name: string, value: number): void;
  deleteValue(root: RegRoot, subkey: string, name: string): void;
  deleteKey(root: RegRoot, subkey: string, options?: RegDeleteKeyOptions | boolean): void;
}

export interface IniContext {
  read(file: string, section: string, key: string): string;
  write(file: string, section: string, key: string, value: string): void;
  deleteKey(file: string, section: string, key: string): void;
  deleteSection(file: string, section: string): void;
  flush(file: string): void;
}

export interface EnvContext {
  get(name: string): string;
  expand(input: string): string;
  set(name: string, value: string, scope?: EnvScope): void;
  delete(name: string, scope?: EnvScope): void;
  remove(name: string, scope?: EnvScope): void;
  addPath(dir: string, options?: EnvPathOptions | EnvScope): void;
  pathAdd(dir: string, options?: EnvPathOptions | EnvScope): void;
  removePath(dir: string, scope?: EnvScope | EnvScopeOptions): void;
  pathRemove(dir: string, scope?: EnvScope | EnvScopeOptions): void;
}

export interface MapContext {
  keys(map: { readonly [key: string]: unknown }): string[];
  has(map: { readonly [key: string]: unknown }, key: string): boolean;
  delete(map: { [key: string]: unknown }, key: string): boolean;
}

export interface ProcessContext {
  isRunning(name: string): boolean;
  running(name: string): boolean;
  kill(name: string): void;
}

export interface OsContext {
  isAdmin(): boolean;
  isWow64(): boolean;
  winVer(field: WinVerField): number;
  getWinVer(field: WinVerField): number;
  version(): string;
  getOsVersion(): string;
  verifySignature(path: string, options?: VerifySignatureOptions): boolean;
  getSignerPublicKeyHash(path: string): string;
  getSignerThumbprint(path: string): string;
  getInstallerIdentity(path: string): InstallerIdentityInfo;
}

export interface UiCanvasContext {
  clear(id: string | number, colorRgb: number, alpha?: number): void;
  fillRect(id: string | number, x: number, y: number, w: number, h: number, colorRgb: number, radius?: number, alpha?: number): void;
  strokeRect(id: string | number, x: number, y: number, w: number, h: number, colorRgb: number, strokeWidth?: number, radius?: number, alpha?: number): void;
  fillGradient(id: string | number, x: number, y: number, w: number, h: number, fromRgb: number, toRgb: number, angleDeg?: number, radius?: number): void;
  fillCircle(id: string | number, cx: number, cy: number, r: number, colorRgb: number, alpha?: number): void;
  strokeCircle(id: string | number, cx: number, cy: number, r: number, colorRgb: number, strokeWidth?: number, alpha?: number): void;
  drawLine(id: string | number, x1: number, y1: number, x2: number, y2: number, colorRgb: number, strokeWidth?: number, alpha?: number): void;
  drawText(id: string | number, text: string, x: number, y: number, w: number, h: number, colorRgb: number, optionsOrSize?: CanvasTextOptions | number, bold?: boolean, fontName?: string, align?: "left" | "center" | "right"): void;
  drawImage(id: string | number, pathOrAssetId: string | number, x: number, y: number, w: number, h: number, opacity?: number): void;
  flush(id: string | number): void;
}

export interface UiContext<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> {
  detailPrint(text: string): void;
  messageBox(text: string, options?: MessageBoxOptions | number): number;
  getControl(id: string): string;
  setControl(id: string, value: string | boolean | number): void;
  getControlState(id: string): boolean;
  setControlState(id: string, checked: boolean): void;
  getControlSelection(id: string): string;
  setControlEnabled(id: string, enabled: boolean): void;
  setControlVisible(id: string, visible: boolean): void;
  setControlColors(id: string, fgRgb: number, bgRgb?: number | "transparent"): void;
  setControlFont(id: string, faceName: string, sizePt: number, weight?: number): void;
  addControlItem(id: string, text: string): void;
  setControlImage(id: string, resourceOrPath: string): boolean;
  setControlBounds(id: string | number, x: number, y: number, w: number, h: number, rawPx?: boolean): void;
  setControlPlaceholder(id: string | number, text: string): void;
  setControlProgress(id: string | number, value: number, max?: number): void;
  setControlMarquee(id: string | number, enabled: boolean, speedMs?: number): void;
  setControlTooltip(id: string | number, text: string): void;
  sendMessage(target: string | number, msg: number, wParam?: number, lParam?: number | string): number;
  setTheme(theme: UiColorScheme | UiThemeUpdateOptions): void;
  runBackground(task: CallbackRef<TLangKey, TVars>, onDone?: CallbackRef<TLangKey, TVars>): void;
  readonly canvas: UiCanvasContext;
  setHeader(title: string, subtitle?: string): void;
  setNextEnabled(enabled: boolean): void;
  setBackEnabled(enabled: boolean): void;
  setCancelEnabled(enabled: boolean): void;
  setNextVisible(visible: boolean): void;
  setBackVisible(visible: boolean): void;
  setCancelVisible(visible: boolean): void;
  setNextText(text: string): void;
  setBackText(text: string): void;
  setCancelText(text: string): void;
  setBrandingText(text: string): void;
  setWindowTitle(title: string): void;
}

export interface NsDialogsContext<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> {
  create(fullWindowOrDialogId?: boolean | number): number;
  createControl(className: string, style: number | string, exStyle: number | string, x: number | string, y: number | string, width: number | string, height: number | string, text: string): number;
  createLabel(x: number | string, y: number | string, width: number | string, height: number | string, text: string): number;
  createButton(x: number | string, y: number | string, width: number | string, height: number | string, text: string): number;
  createText(x: number | string, y: number | string, width: number | string, height: number | string, text?: string): number;
  createPassword(x: number | string, y: number | string, width: number | string, height: number | string, text?: string): number;
  createNumber(x: number | string, y: number | string, width: number | string, height: number | string, text?: string): number;
  createCheckbox(x: number | string, y: number | string, width: number | string, height: number | string, text: string): number;
  createRadioButton(x: number | string, y: number | string, width: number | string, height: number | string, text: string): number;
  createGroupBox(x: number | string, y: number | string, width: number | string, height: number | string, text: string): number;
  createComboBox(x: number | string, y: number | string, width: number | string, height: number | string, text?: string): number;
  createListBox(x: number | string, y: number | string, width: number | string, height: number | string, text?: string): number;
  createHLine(x: number | string, y: number | string, width: number | string, height?: number | string): number;
  createVLine(x: number | string, y: number | string, width: number | string, height: number | string): number;
  createLink(x: number | string, y: number | string, width: number | string, height: number | string, text: string): number;
  createBitmap(x: number | string, y: number | string, width: number | string, height: number | string, text?: string): number;
  createProgressBar(x: number | string, y: number | string, width: number | string, height: number | string): number;
  getText(hwnd: number): string;
  setText(hwnd: number, text: string): void;
  getState(hwnd: number): boolean;
  setState(hwnd: number, checked: boolean): void;
  setEnabled(hwnd: number, enabled: boolean): void;
  setVisible(hwnd: number, visible: boolean): void;
  setColors(hwnd: number, fgRgb: number, bgRgb?: number | "transparent"): void;
  setFont(hwnd: number, faceName: string, sizePt: number, weight?: number): void;
  addItem(hwnd: number, text: string): void;
  getSelection(hwnd: number): string;
  setImage(hwnd: number, resourceOrPath: string): boolean;
  setBounds(hwnd: number, x: number, y: number, w: number, h: number, rawPx?: boolean): void;
  setPlaceholder(hwnd: number, text: string): void;
  setProgress(hwnd: number, value: number, max?: number): void;
  setMarquee(hwnd: number, enabled: boolean, speedMs?: number): void;
  setTooltip(hwnd: number, text: string): void;
  sendMessage(hwnd: number, msg: number, wParam?: number, lParam?: number | string): number;
  setRtl(rtl: boolean | number): void;
  show(): void;
  onClick(hwnd: number, callback: string | ((ctx: InstallContext<TLangKey, TVars>, hwnd: number) => void)): void;
  onChange(hwnd: number, callback: string | ((ctx: InstallContext<TLangKey, TVars>, hwnd: number) => void)): void;
  onNotify(hwnd: number, callback: string | ((ctx: InstallContext<TLangKey, TVars>, hwnd: number, code: number, nmhdr: number) => void)): void;
  onBack(callback: CallbackRef<TLangKey, TVars>): void;
  setUserData(hwnd: number, data: string): void;
  getUserData(hwnd: number): string;
  createTimer(callback: CallbackRef<TLangKey, TVars>, intervalMs: number): void;
  killTimer(callback: CallbackRef<TLangKey, TVars>): void;
  selectFileDialog(mode: "open" | "save", initialFile: string, filter: string): string;
  selectFolderDialog(title: string, initialDir?: string): string;
}

export interface StartMenuContext { init(...args: (string | number)[]): string; show(...args: (string | number)[]): string; }
export interface LangDllContext { dialog(...args: (string | number)[]): string; langDialog(...args: (string | number)[]): string; }
export interface UserInfoContext { getAccountType(): string; getOriginalAccountType(): string; getName(): string; }
export type KnownFoldersMap = { readonly [K in KnownFolder]: string };

export interface InstallContext<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> {
  instDir: string;
  outDir: string;
  readonly origOutDir: string;
  readonly exeDir: string;
  readonly exePath: string;
  readonly exeFile: string;
  readonly tempDir: string;
  readonly pluginsDir: string;
  language: number;
  readonly cmdLine: string;
  readonly hwndParent: number;
  readonly clickText: string;
  readonly appName: string;
  readonly silent: boolean;
  readonly rebootFlag: boolean;
  readonly errorFlag: boolean;
  readonly abortFlag: boolean;
  readonly instDirError: number;
  readonly shellContextAllUsers: boolean;
  readonly regView: number;
  readonly overwriteMode: number;
  readonly detailsPrint: number;
  readonly allowSkipFiles: boolean;
  readonly autoClose: boolean;
  readonly currentPage: number;
  readonly vars: RsisVarsMap<TVars>;
  readonly folders: KnownFoldersMap;
  getVar(name: string): string;
  setVar(name: string, value: string): void;
  knownFolder(id: KnownFolder): string;
  folder(id: KnownFolder): string;
  template(raw: string): string;
  langStr(key: NoInfer<TLangKey>): string;
  t(key: NoInfer<TLangKey>): string;
  readonly fs: FsContext;
  readonly reg: RegContext;
  readonly ini: IniContext;
  readonly env: EnvContext;
  readonly map: MapContext;
  readonly process: ProcessContext;
  readonly os: OsContext;
  readonly ui: UiContext<TLangKey, TVars>;
  readonly nsDialogs: NsDialogsContext<TLangKey, TVars>;
  readonly startMenu: StartMenuContext;
  readonly langDll: LangDllContext;
  readonly userInfo: UserInfoContext;
  setOutDir(path: string): void;
  createDir(path: string): void;
  mkdir(path: string): void;
  extractFile(source: string, dest: string, options?: ExtractFileOptions): void;
  deleteFile(path: string, options?: DeleteFileOptions | boolean): void;
  delete(path: string, options?: DeleteFileOptions | boolean): void;
  rmDir(path: string, options?: RmDirOptions): void;
  rmdir(path: string, options?: RmDirOptions): void;
  rename(source: string, dest: string, options?: DeleteFileOptions | boolean): void;
  copyFiles(source: string, dest: string, options?: CopyFilesOptions): void;
  setFileAttributes(path: string, attributes: number): void;
  readTextFile(path: string): string;
  writeTextFile(path: string, content: string): void;
  readDir(path: string): string[];
  fileExists(path: string): boolean;
  dirExists(path: string): boolean;
  getFileSize(path: string): number;
  getFullPath(path: string, shortName?: boolean): string;
  getEnv(name: string): string;
  expandEnv(input: string): string;
  createShortcut(shortcut: ShortcutConfig): void;
  createShortcut(link: string, target: string, options?: OmitShortcutLinkTarget): void;
  shortcut(shortcut: ShortcutConfig): void;
  shortcut(link: string, target: string, options?: OmitShortcutLinkTarget): void;
  exec(command: string, options?: ExecOptions): number;
  shellExec(verb: string, file: string, params?: string, options?: ShellExecOptions): void;
  processRunning(name: string): boolean;
  processKill(name: string): void;
  regDll(path: string): void;
  unregDll(path: string): void;
  sleep(ms: number): void;
  isAdmin(): boolean;
  isWow64(): boolean;
  getWinVer(field: WinVerField): number;
  getOsVersion(): string;
  detailPrint(text: string): void;
  log(text: string): void;
  messageBox(text: string, options?: MessageBoxOptions | number): number;
  getControl(id: string): string;
  setControl(id: string, value: string | boolean | number): void;
  setHeader(title: string, subtitle?: string): void;
  setNextEnabled(enabled: boolean): void;
  setBrandingText(text: string): void;
  setWindowTitle(title: string): void;
  langDialog(...args: (string | number)[]): string;
  abort(message?: string): void;
  quit(): void;
  reboot(): void;
  writeUninstaller(path: string): void;
  assert(condition: boolean, message?: string): void;
  call(funcName: string, ...args: unknown[]): unknown;
}

export type RuntimeCallback<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> =
  | ((ctx: InstallContext<TLangKey, TVars>) => void)
  | ScriptBlock
  | ScriptBuilder
  | readonly Stmt[];

export type CallbackRef<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> =
  | string
  | RuntimeCallback<TLangKey, TVars>;

export type RuntimeFunctionMap<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> =
  | { readonly [name: string]: ((ctx: InstallContext<TLangKey, TVars>, ...args: any[]) => any) | ScriptBlock | ScriptBuilder | readonly Stmt[] | { readonly params?: readonly string[]; readonly body: readonly Stmt[] | ScriptBlock | ScriptBuilder } }
  | readonly { readonly name: string; readonly params?: readonly string[]; readonly body?: readonly Stmt[] | ScriptBlock | ScriptBuilder; readonly $script?: string; readonly bindings?: Record<string, unknown> }[];

// ============================================================================
// Declarative Configuration Interfaces
// ============================================================================

export interface CompressionConfig { codec?: CompressionCodec; solid?: boolean; mode?: CompressMode; level?: number; dictSizeMb?: number; datablockOptimize?: boolean; }
export interface VersionInfoConfig { productVersion?: string; fileVersion?: string; fileDescription?: string; companyName?: string; legalCopyright?: string; originalFilename?: string; productName?: string; comments?: string; extraKeys?: RsisStringMap; }
export interface ExtraIconConfig { resourceId: number; path: string; langId?: number; }
export interface BrandingImageConfig { position: BrandingPosition; size: number; padding?: number; dialogUnits?: boolean; }
export interface BrandingConfig { text?: string; trim?: BrandingTrimMode; images?: readonly BrandingImageConfig[]; }
export interface ManifestAppendConfig { xpath: string; xml: string; }
export interface PeConfig {
  requestExecutionLevel?: ExecutionLevel;
  xpStyle?: boolean;
  dpiAware?: DpiAwareMode;
  dpiAwareness?: string;
  longPathAware?: LongPathAwareMode;
  supportedOs?: "default" | "none" | "all" | { readonly explicit: readonly string[] };
  maxVersionTested?: string;
  gdiScaling?: boolean;
  disableWindowFiltering?: boolean;
  segmentHeap?: boolean;
  activeCodePage?: string;
  customManifestAppends?: readonly ManifestAppendConfig[];
  versionInfo?: VersionInfoConfig;
  icon?: string;
  uninstallIcon?: string;
  extraIcons?: readonly ExtraIconConfig[];
  branding?: BrandingConfig;
  crcCheck?: CrcCheckMode;
  allowSkipFiles?: boolean;
  dllCharacteristicsAdd?: number;
  dllCharacteristicsRemove?: number;
  subsystemVersion?: readonly [number, number];
}
export interface FontConfig { faceName: string; size: number; }
export interface BgGradientConfig { topRgb: number; bottomRgb: number; textRgb?: number; }
export interface BgFontConfig { faceName: string; height?: number; weight?: number; italic?: boolean; underline?: boolean; strikeOut?: boolean; }
export type InstallColorsConfig = "windows" | { readonly custom: { readonly foregroundRgb: number; readonly backgroundRgb: number } };
export type LicenseBgConfig = "gray" | "windows" | { readonly rgb: number };
export interface ButtonTextsConfig { back?: string; next?: string; cancel?: string; close?: string; install?: string; uninstall?: string; details?: string; }
export type SpaceTextsConfig = "disabled" | { readonly custom: { readonly required?: string; readonly available?: string } };
export interface FileErrorTextConfig { withIgnore?: string; withoutIgnore?: string; }
export type LicenseForceSelectionConfig = "off" | { readonly checkbox: { readonly acceptText?: string } } | { readonly radioButtons: { readonly acceptText?: string; readonly declineText?: string } };
export interface WelcomePageConfig { title?: string; text?: string; nextButtonText?: string; }
export interface LicensePageConfig { file?: string; text?: string; rtf?: string; langString?: string; forceSelection?: LicenseForceSelectionConfig; headerText?: string; buttonText?: string; }
export interface StartMenuConfig { defaultFolder?: string; registryRoot?: RegRoot; registryKey?: string; registryValue?: string; disableCheckbox?: boolean; varName?: string; }
export interface FinishPageConfig { title?: string; text?: string; run?: string; runParameters?: string; runText?: string; runChecked?: boolean; showReadme?: string; showReadmeText?: string; showReadmeChecked?: boolean; linkText?: string; linkLocation?: string; rebootSupport?: boolean; }
export interface UiWindowSizeConfig { width: number; height: number; }

export interface CustomControlConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> {
  id: string;
  kind: CustomControlKind;
  x?: number; y?: number; width?: number; height?: number;
  text?: string;
  bindVar?: string;
  options?: readonly string[];
  checked?: boolean;
  flags?: number;
  onChange?: CallbackRef<TLangKey, TVars>;
  onClick?: CallbackRef<TLangKey, TVars>;
  fontName?: string;
  fontSize?: number;
  bold?: boolean;
  color?: number;
  bgColor?: number;
  bgTransparent?: boolean;
  placeholder?: string;
  tooltip?: string;
  borderRadius?: number;
  borderColor?: number;
  gradientTo?: number;
  gradientAngle?: number;
  src?: string;
  fit?: ImageFit;
  value?: number;
  min?: number;
  max?: number;
  marquee?: boolean;
  disabled?: boolean;
  hidden?: boolean;
  flex?: number;
  minWidth?: number; minHeight?: number; maxWidth?: number; maxHeight?: number;
  colSpan?: number;
  margin?: LayoutEdges;
}

export interface LayoutContainerConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> {
  type: LayoutContainerType;
  id?: string;
  gap?: number;
  padding?: LayoutEdges;
  margin?: LayoutEdges;
  align?: LayoutAlign;
  justify?: LayoutJustify;
  columns?: number;
  flex?: number;
  width?: number; height?: number;
  minWidth?: number; minHeight?: number; maxWidth?: number; maxHeight?: number;
  colSpan?: number;
  bgColor?: number;
  borderColor?: number;
  borderRadius?: number;
  gradientTo?: number;
  gradientAngle?: number;
  children?: readonly LayoutNodeConfig<TLangKey, TVars>[];
}

export type LayoutNodeConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> =
  | LayoutContainerConfig<TLangKey, TVars>
  | CustomControlConfig<TLangKey, TVars>;

export interface UiPageBaseConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> {
  dlgId?: number;
  preFunc?: string; showFunc?: string; leaveFunc?: string;
  pre?: CallbackRef<TLangKey, TVars>;
  show?: CallbackRef<TLangKey, TVars>;
  leave?: CallbackRef<TLangKey, TVars>;
  onCreate?: CallbackRef<TLangKey, TVars>;
  onShow?: CallbackRef<TLangKey, TVars>;
  onLeave?: CallbackRef<TLangKey, TVars>;
  caption?: string;
  headerTitle?: string;
  headerSubtitle?: string;
  fullWindow?: boolean;
  finishRunChecked?: boolean;
  finishReadmeChecked?: boolean;
  finishLinkUrl?: string;
  backText?: string; nextText?: string; clickNextText?: string; cancelText?: string;
  dirVar?: string;
  license?: LicensePageConfig;
  flags?: number;
  parms?: readonly string[];
  controls?: readonly CustomControlConfig<TLangKey, TVars>[];
  layout?: LayoutNodeConfig<TLangKey, TVars>;
}

export interface UiPageConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> extends UiPageBaseConfig<TLangKey, TVars> { kind: PageKind; }
export interface ScreenConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> extends UiPageBaseConfig<TLangKey, TVars> { kind?: PageKind; }

export interface UiConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> {
  theme?: UiTheme;
  uiFile?: string; checkBitmap?: string; windowIcon?: boolean;
  headerBitmap?: string; headerBitmapRight?: boolean; welcomeBitmap?: string; unwelcomeBitmap?: string;
  bgColor?: number; textColor?: number; headerTransparentText?: boolean;
  windowSize?: UiWindowSizeConfig;
  resizable?: boolean;
  colorScheme?: UiColorScheme;
  backdrop?: UiBackdrop;
  cornerPreference?: UiCornerPreference;
  accentColor?: number;
  font?: FontConfig; bgGradient?: BgGradientConfig; bgFont?: BgFontConfig;
  installColors?: InstallColorsConfig; licenseBg?: LicenseBgConfig;
  progressSmooth?: boolean; progressColored?: boolean;
  caption?: string; uninstallCaption?: string; completedText?: string;
  buttonTexts?: ButtonTextsConfig; spaceTexts?: SpaceTextsConfig; fileErrorText?: FileErrorTextConfig;
  welcome?: WelcomePageConfig; license?: LicensePageConfig; startMenu?: StartMenuConfig; finish?: FinishPageConfig;
  pages?: readonly UiPageConfig<TLangKey, TVars>[];
  enableLastPageCancel?: boolean; uninstEnableLastPageCancel?: boolean;
}

export interface LanguageConfig { langId: number; name?: string; fontName?: string; fontSize?: number; rtl?: boolean; file?: string; strings?: RsisStringMap; }
export interface FileEntryOptions { dest: string; overwrite?: OverwriteMode; reserve?: boolean; noCompress?: boolean; compressLevel?: number; attributes?: number; }
export interface SourceFileEntryConfig extends FileEntryOptions { source: string; inlineBytes?: never; inlineText?: never; inlineBase64?: never; }
export interface InlineBytesFileEntryConfig extends FileEntryOptions { inlineBytes: readonly number[]; source?: never; inlineText?: never; inlineBase64?: never; }
export interface InlineTextFileEntryConfig extends FileEntryOptions { inlineText: string; source?: never; inlineBytes?: never; inlineBase64?: never; }
export interface InlineBase64FileEntryConfig extends FileEntryOptions { inlineBase64: string; source?: never; inlineBytes?: never; inlineText?: never; }
export type FileEntryConfig = SourceFileEntryConfig | InlineBytesFileEntryConfig | InlineTextFileEntryConfig | InlineBase64FileEntryConfig;
export interface FileGlobConfig { baseDir: string; include?: readonly string[]; exclude?: readonly string[]; destDir?: string; preserveStructure?: boolean; failIfEmpty?: boolean; overwrite?: OverwriteMode; reserve?: boolean; noCompress?: boolean; }
export interface RegEntryConfig { root: RegRoot; subkey: string; name?: string; kind?: RegValueKind; value?: string; removeOnUninstall?: boolean; }
export interface IniEntryConfig { file: string; section: string; key: string; value: string; removeOnUninstall?: boolean; }
export interface OmitShortcutLinkTarget { parameters?: string; iconFile?: string; iconIndex?: number; showCmd?: ShowWindowCmd; hotkey?: number; description?: string; noWorkingDir?: boolean; removeOnUninstall?: boolean; }
export interface ShortcutConfig extends OmitShortcutLinkTarget { link: string; target: string; }
export interface EnvVarConfig { scope?: EnvScope; name: string; value: string; appendPath?: boolean; prependPath?: boolean; removeOnUninstall?: boolean; }
export interface InstallDirRegKeyConfig { root: RegRoot; subkey: string; valueName: string; autoWrite?: boolean; }

export interface SectionBaseConfig {
  id?: string; name: string; description?: string;
  selected?: boolean; readOnly?: boolean; bold?: boolean; hidden?: boolean; expanded?: boolean;
  installTypes?: readonly number[]; extraSizeKb?: number;
}
export interface SectionLeafConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> extends SectionBaseConfig {
  group?: false;
  children?: readonly [];
  files?: readonly FileEntryConfig[];
  filesGlob?: readonly FileGlobConfig[];
  dirs?: readonly string[];
  registry?: readonly RegEntryConfig[];
  ini?: readonly IniEntryConfig[];
  shortcuts?: readonly ShortcutConfig[];
  envVars?: readonly EnvVarConfig[];
  run?: RuntimeCallback<TLangKey, TVars>;
  steps?: readonly Stmt[] | ScriptBlock;
}
export interface SectionGroupBaseConfig extends SectionBaseConfig {
  files?: never; filesGlob?: never; dirs?: never; registry?: never; ini?: never; shortcuts?: never; envVars?: never; run?: never; steps?: never;
}
export interface ExplicitSectionGroupConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> extends SectionGroupBaseConfig {
  group: true; children?: readonly SectionConfig<TLangKey, TVars>[];
}
export interface ChildrenSectionGroupConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> extends SectionGroupBaseConfig {
  group?: true; children: readonly [SectionConfig<TLangKey, TVars>, ...SectionConfig<TLangKey, TVars>[]];
}
export type SectionGroupConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> =
  | ExplicitSectionGroupConfig<TLangKey, TVars>
  | ChildrenSectionGroupConfig<TLangKey, TVars>;
export type SectionConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> =
  | SectionLeafConfig<TLangKey, TVars>
  | SectionGroupConfig<TLangKey, TVars>;

export interface ArpConfig {
  enabled?: boolean; registryRoot?: RegRoot; registryKey?: string; displayName?: string;
  displayVersion?: string; publisher?: string; displayIcon?: string; installLocation?: string;
  uninstallString?: string; quietUninstallString?: string; urlInfoAbout?: string; helpLink?: string;
  urlUpdateInfo?: string; contact?: string; comments?: string; estimatedSizeKb?: number;
  noModify?: boolean; noRepair?: boolean;
}
export interface UpgradeConfig {
  mode?: UpgradeMode; onFailure?: UpgradeFailurePolicy; verifyPublisher?: boolean;
  authorizedKeys?: readonly string[]; allowDowngrade?: boolean; minUpgradeVersion?: string;
  legacyMigration?: LegacyMigrationPolicy; verifyTarget?: string; closeProcesses?: readonly string[];
  registryRoot?: RegRoot; registryKey?: string; failurePrompt?: string; processCloseTimeoutMs?: number;
}
export interface UninstallConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> {
  enabled?: boolean; autoUninstall?: boolean; filename?: string; payload?: UninstallerPayloadMode;
  deleteInstallDir?: boolean; run?: RuntimeCallback<TLangKey, TVars>;
  steps?: readonly Stmt[] | ScriptBlock;
  sections?: readonly SectionConfig<TLangKey, TVars>[];
  pages?: readonly UiPageConfig<TLangKey, TVars>[];
}
export interface CallbacksConfig<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap> {
  onInit?: CallbackRef<TLangKey, TVars>;
  onInstSuccess?: CallbackRef<TLangKey, TVars>;
  onInstFailed?: CallbackRef<TLangKey, TVars>;
  onUserAbort?: CallbackRef<TLangKey, TVars>;
  onGuiInit?: CallbackRef<TLangKey, TVars>;
  onGuiEnd?: CallbackRef<TLangKey, TVars>;
  onMouseOverSection?: CallbackRef<TLangKey, TVars>;
  onVerifyInstDir?: CallbackRef<TLangKey, TVars>;
  onSelChange?: CallbackRef<TLangKey, TVars>;
  onRebootFailed?: CallbackRef<TLangKey, TVars>;
}

export type CallbackSlotName = keyof CallbacksConfig;

export interface InstallerConfig<TLangStrings extends RsisLangStringsMap = RsisLangStringsMap, TGlobalVars extends RsisStringMap = RsisStringMap> {
  schemaVersion?: 1;
  id?: string;
  name: string;
  nameDa?: string;
  version?: string;
  publisher?: string;
  description?: string;
  outFile?: string;
  arch?: TargetArch;
  installDir?: string;
  installDirAutoAppend?: string;
  installDirRegKey?: InstallDirRegKeyConfig;
  sourceDateEpoch?: number;
  baseDir?: string;
  silentInstall?: SilentInstallMode;
  silentUninstall?: SilentUninstallMode;
  autoClose?: boolean;
  showInstDetails?: ShowDetailsMode;
  showUninstDetails?: ShowDetailsMode;
  allowRootDir?: boolean;
  fileBufSizeMb?: number;
  compression?: CompressionConfig;
  pe?: PeConfig;
  ui?: UiConfig<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;
  languages?: readonly LanguageConfig[];
  langStrings?: TLangStrings;
  licenseLangStrings?: RsisLangStringsMap;
  installTypes?: readonly string[];
  customInstallTypeText?: string;
  noCustomInstallType?: boolean;
  componentsOnlyOnCustom?: boolean;
  sections?: readonly SectionConfig<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>[];
  files?: readonly FileEntryConfig[];
  filesGlob?: readonly FileGlobConfig[];
  dirs?: readonly string[];
  registry?: readonly RegEntryConfig[];
  ini?: readonly IniEntryConfig[];
  shortcuts?: readonly ShortcutConfig[];
  envVars?: readonly EnvVarConfig[];
  run?: RuntimeCallback<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;
  steps?: readonly Stmt[] | ScriptBlock;
  arp?: ArpConfig;
  upgrade?: UpgradeConfig;
  uninstall?: UninstallConfig<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;
  autoUninstall?: boolean;
  variables?: TGlobalVars;
  functions?: RuntimeFunctionMap<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;
  uninstallFunctions?: RuntimeFunctionMap<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;
  callbacks?: CallbacksConfig<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;
  uninstallCallbacks?: CallbacksConfig<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;
}

// ============================================================================
// Declarative Helpers & Spec Normalizer
// ============================================================================

/**
 * Identity helper providing strict TypeScript inference for `InstallerConfig`.
 *
 * Closure capture note:
 * - Zero-Node `rsis build installer.ts` compiles via RSIS's embedded `oxc` compiler and
 *   statically captures referenced outer `const` bindings.
 * - Node.js / Bun `rsis-sdk` serializes inline JS callback functions via `fn.toString()`,
 *   which cannot capture lexical outer variables automatically. Use
 *   `scriptBlock(fn, { MY_CONST })` (or `ctx.vars.*` / `script(...)`) whenever a callback
 *   needs values from the enclosing JS/TS scope.
 */
export function defineInstaller<
  const TLangStrings extends RsisLangStringsMap = RsisLangStringsMap,
  const TGlobalVars extends RsisStringMap = RsisStringMap,
>(config: InstallerConfig<TLangStrings, TGlobalVars>): InstallerConfig<TLangStrings, TGlobalVars>;

export function defineSection<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap>(
  section: SectionConfig<TLangKey, TVars>,
): SectionConfig<TLangKey, TVars>;

export function definePage<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap>(
  page: UiPageConfig<TLangKey, TVars>,
): UiPageConfig<TLangKey, TVars>;

/**
 * Identity helper for programmable wizard screens.
 * Note: inside `defineInstaller({ variables, langStrings })`, pass a plain page object
 * (or explicit `defineScreen<TLangKey, TVars>(...)`) to preserve strict `langStr`/`vars` checking.
 */
export function defineScreen<TLangKey extends string = string, TVars extends RsisStringMap = RsisStringMap>(
  screen: ScreenConfig<TLangKey, TVars>,
): UiPageConfig<TLangKey, TVars>;

export function defineLanguage(language: LanguageConfig): LanguageConfig;
export function normalizeSpec(config: InstallerConfig<any, any> | Record<string, any>): Record<string, any>;

// ============================================================================
// Fluent Programmatic Builders
// ============================================================================

export class ControlBuilder {
  constructor(id: string, kind: CustomControlKind);
  id(value: string): this;
  kind(value: CustomControlKind): this;
  bounds(x: number, y: number, width: number, height: number): this;
  x(value: number): this;
  y(value: number): this;
  width(value: number): this;
  height(value: number): this;
  text(value: string): this;
  bindVar(varName: string): this;
  options(items: readonly string[]): this;
  checked(value?: boolean): this;
  flags(value: number): this;
  font(fontName: string, fontSize?: number, bold?: boolean): this;
  fontName(value: string): this;
  fontSize(value: number): this;
  bold(value?: boolean): this;
  color(rgb: number): this;
  bgColor(rgb: number): this;
  bgTransparent(value?: boolean): this;
  placeholder(value: string): this;
  tooltip(value: string): this;
  borderRadius(px: number): this;
  borderColor(rgb: number): this;
  gradient(toRgb: number, angleDeg?: number): this;
  src(path: string, fit?: ImageFit): this;
  fit(value: ImageFit): this;
  value(val: number): this;
  range(min: number, max: number): this;
  marquee(enabled?: boolean): this;
  disabled(value?: boolean): this;
  hidden(value?: boolean): this;
  flex(weight: number): this;
  minSize(minWidth: number, minHeight: number): this;
  maxSize(maxWidth: number, maxHeight: number): this;
  colSpan(span: number): this;
  margin(edges: LayoutEdges): this;
  onClick(handler: ScriptBlockInput | ScriptBlock | string): this;
  onClickScript(fnOrCode: string | Function, bindings?: Record<string, unknown>): this;
  onChange(handler: ScriptBlockInput | ScriptBlock | string): this;
  onChangeScript(fnOrCode: string | Function, bindings?: Record<string, unknown>): this;
  toSpec(): CustomControlConfig;
  toJSON(): CustomControlConfig;
}

export class LayoutBuilder {
  constructor(type?: LayoutContainerType);
  id(value: string): this;
  gap(value: number): this;
  padding(edges: LayoutEdges): this;
  margin(edges: LayoutEdges): this;
  align(value: LayoutAlign): this;
  justify(value: LayoutJustify): this;
  columns(count: number): this;
  flex(weight: number): this;
  width(value: number): this;
  height(value: number): this;
  minSize(minWidth: number, minHeight: number): this;
  maxSize(maxWidth: number, maxHeight: number): this;
  colSpan(span: number): this;
  bgColor(rgb: number): this;
  borderColor(rgb: number): this;
  borderRadius(px: number): this;
  gradient(toRgb: number, angleDeg?: number): this;
  container(type: LayoutContainerType, fn?: (b: LayoutBuilder) => void): this;
  row(fn?: (b: LayoutBuilder) => void): this;
  column(fn?: (b: LayoutBuilder) => void): this;
  grid(columns: number, fn?: (b: LayoutBuilder) => void): this;
  stack(fn?: (b: LayoutBuilder) => void): this;
  card(fn?: (b: LayoutBuilder) => void): this;
  spacer(flex?: number): this;
  control(node: ControlBuilder | CustomControlConfig): this;
  control(id: string, kind: CustomControlKind, fn?: (c: ControlBuilder) => void): this;
  child(node: LayoutBuilder | ControlBuilder | LayoutNodeConfig): this;
  toSpec(): LayoutContainerConfig;
  toJSON(): LayoutContainerConfig;
}

export class ScreenBuilder {
  constructor(kind?: PageKind);
  kind(value: PageKind): this;
  dlgId(value: number): this;
  caption(value: string): this;
  header(title: string, subtitle?: string): this;
  fullWindow(value?: boolean): this;
  backText(value: string): this;
  nextText(value: string): this;
  clickNextText(value: string): this;
  cancelText(value: string): this;
  dirVar(value: string): this;
  license(config: LicensePageConfig): this;
  flags(value: number): this;
  parms(items: readonly string[]): this;
  finishRunChecked(value?: boolean): this;
  finishReadmeChecked(value?: boolean): this;
  finishLinkUrl(url: string): this;
  onCreate(handler: ScriptBlockInput | ScriptBlock | string): this;
  onCreateScript(fnOrCode: string | Function, bindings?: Record<string, unknown>): this;
  onShow(handler: ScriptBlockInput | ScriptBlock | string): this;
  onShowScript(fnOrCode: string | Function, bindings?: Record<string, unknown>): this;
  onLeave(handler: ScriptBlockInput | ScriptBlock | string): this;
  onLeaveScript(fnOrCode: string | Function, bindings?: Record<string, unknown>): this;
  control(node: ControlBuilder | CustomControlConfig): this;
  control(id: string, kind: CustomControlKind, fn?: (c: ControlBuilder) => void): this;
  layout(type: LayoutContainerType, fn?: (b: LayoutBuilder) => void): this;
  layout(node: LayoutBuilder | LayoutNodeConfig): this;
  toSpec(): UiPageConfig;
  toJSON(): UiPageConfig;
}

export class SectionBuilder {
  constructor(name: string);
  id(value: string): this;
  name(value: string): this;
  description(value: string): this;
  selected(value?: boolean): this;
  readOnly(value?: boolean): this;
  bold(value?: boolean): this;
  hidden(value?: boolean): this;
  expanded(value?: boolean): this;
  group(value?: boolean): this;
  installTypes(indices: readonly number[]): this;
  extraSizeKb(kb: number): this;
  file(source: string, dest: string, options?: Omit<FileEntryOptions, "dest">): this;
  inlineText(text: string, dest: string, options?: Omit<FileEntryOptions, "dest">): this;
  inlineBytes(bytes: readonly number[] | Uint8Array, dest: string, options?: Omit<FileEntryOptions, "dest">): this;
  inlineBase64(base64: string, dest: string, options?: Omit<FileEntryOptions, "dest">): this;
  glob(config: FileGlobConfig): this;
  dir(path: string): this;
  reg(entry: RegEntryConfig): this;
  ini(file: string, section: string, key: string, value: string, removeOnUninstall?: boolean): this;
  shortcut(entry: ShortcutConfig): this;
  envVar(entry: EnvVarConfig): this;
  section(name: string, fn?: (s: SectionBuilder) => void): this;
  run(handler: ScriptBlockInput | ScriptBlock): this;
  runScript(fnOrCode: string | Function, bindings?: Record<string, unknown>): this;
  toSpec(): SectionConfig;
  toJSON(): SectionConfig;
}

export class Installer {
  constructor(name: string);
  id(value: string): this;
  name(value: string): this;
  nameDa(value: string): this;
  version(value: string): this;
  publisher(value: string): this;
  description(value: string): this;
  outFile(value: string): this;
  arch(value: TargetArch): this;
  installDir(value: string): this;
  installDirAutoAppend(value: string): this;
  installDirRegKey(config: InstallDirRegKeyConfig): this;
  sourceDateEpoch(epoch: number): this;
  baseDir(value: string): this;
  silentInstall(mode: SilentInstallMode): this;
  silentUninstall(mode: SilentUninstallMode): this;
  autoClose(value?: boolean): this;
  showInstDetails(mode: ShowDetailsMode): this;
  showUninstDetails(mode: ShowDetailsMode): this;
  allowRootDir(value?: boolean): this;
  fileBufSizeMb(mb: number): this;
  customInstallTypeText(value: string): this;
  noCustomInstallType(value?: boolean): this;
  componentsOnlyOnCustom(value?: boolean): this;
  compression(config: CompressionConfig): this;
  pe(config: PeConfig): this;
  ui(config: UiConfig): this;
  arp(config: ArpConfig): this;
  upgrade(config: UpgradeConfig): this;
  uninstall(config: UninstallConfig): this;
  uninstallSteps(handler: ScriptBlockInput | ScriptBlock): this;
  uninstallRun(handler: ScriptBlockInput | ScriptBlock): this;
  uninstallRunScript(fnOrCode: string | Function, bindings?: Record<string, unknown>): this;
  autoUninstall(value?: boolean): this;
  variable(name: string, initialValue?: string): this;
  variables(map: Record<string, string>): this;
  language(lang: LanguageConfig): this;
  langString(key: string, langId: number, text: string): this;
  licenseLangString(key: string, langId: number, text: string): this;
  installType(displayName: string): this;
  file(source: string, dest: string, options?: Omit<FileEntryOptions, "dest">): this;
  inlineText(text: string, dest: string, options?: Omit<FileEntryOptions, "dest">): this;
  inlineBytes(bytes: readonly number[] | Uint8Array, dest: string, options?: Omit<FileEntryOptions, "dest">): this;
  inlineBase64(base64: string, dest: string, options?: Omit<FileEntryOptions, "dest">): this;
  glob(config: FileGlobConfig): this;
  dir(path: string): this;
  reg(entry: RegEntryConfig): this;
  ini(file: string, section: string, key: string, value: string, removeOnUninstall?: boolean): this;
  shortcut(entry: ShortcutConfig): this;
  envVar(entry: EnvVarConfig): this;
  section(name: string, fn?: (s: SectionBuilder) => void): this;
  page(kind: PageKind, fn?: (p: ScreenBuilder) => void): this;
  page(page: ScreenBuilder | UiPageConfig): this;
  screen(fn: (s: ScreenBuilder) => void): this;
  run(handler: ScriptBlockInput | ScriptBlock): this;
  runScript(fnOrCode: string | Function, bindings?: Record<string, unknown>): this;
  fn(name: string, handler: ScriptBlockInput | ScriptBlock): this;
  fn(name: string, params: readonly string[], handler: ScriptBlockInput | ScriptBlock): this;
  fnScript(name: string, fnOrCode: string | Function, bindingsOrOptions?: Record<string, unknown> | { params?: readonly string[]; bindings?: Record<string, unknown> }): this;
  uninstallFn(name: string, handler: ScriptBlockInput | ScriptBlock): this;
  uninstallFn(name: string, params: readonly string[], handler: ScriptBlockInput | ScriptBlock): this;
  uninstallFnScript(name: string, fnOrCode: string | Function, bindingsOrOptions?: Record<string, unknown> | { params?: readonly string[]; bindings?: Record<string, unknown> }): this;
  callbacks(map: Partial<Record<CallbackSlotName, ScriptBlockInput | ScriptBlock | string | null | undefined>>): this;
  callbacksScript(map: Partial<Record<CallbackSlotName, Function | string | ScriptBlock | null | undefined>>): this;
  uninstallCallbacks(map: Partial<Record<CallbackSlotName, ScriptBlockInput | ScriptBlock | string | null | undefined>>): this;
  uninstallCallbacksScript(map: Partial<Record<CallbackSlotName, Function | string | ScriptBlock | null | undefined>>): this;
  toSpec(): Record<string, any>;
  toRequest(options?: RsisCliOptions): SdkRequest;
  toJSON(): Record<string, any>;
  build(options?: RsisCliOptions): Promise<BuildJsonReport>;
  buildSync(options?: RsisCliOptions): BuildJsonReport;
  validate(options?: RsisCliOptions): Promise<ValidationReport>;
  validateSync(options?: RsisCliOptions): ValidationReport;
  dumpIr(options?: RsisDumpIrOptions & { disasm: true }): Promise<string>;
  dumpIr(options?: RsisDumpIrOptions & { disasm?: false }): Promise<DumpIrReport>;
  dumpIrSync(options?: RsisDumpIrOptions & { disasm: true }): string;
  dumpIrSync(options?: RsisDumpIrOptions & { disasm?: false }): DumpIrReport;
}

// ============================================================================
// Wire Protocol (`rsis-sdk/v1`) & CLI Bridge
// ============================================================================

export const SDK_PROTOCOL: "rsis-sdk/v1";
export const SDK_VERSION: string;

export interface SdkBuildOptions {
  out?: string;
  baseDir?: string;
  stubDir?: string;
  stub?: string;
  arch?: TargetArch;
  compressor?: CompressionCodec;
  solid?: boolean;
  level?: number;
  dictSize?: number;
  dictSizeMb?: number;
  reproducible?: boolean;
  warningsAsErrors?: boolean;
}

export interface RsisAbortSignalLike {
  readonly aborted: boolean;
  readonly reason?: unknown;
  addEventListener?(type: string, listener: (...args: any[]) => void, options?: any): void;
  removeEventListener?(type: string, listener: (...args: any[]) => void, options?: any): void;
}

export interface RsisCliOptions extends SdkBuildOptions {
  rsisPath?: string;
  cwd?: string;
  timeoutMs?: number;
  signal?: RsisAbortSignalLike;
  sdkLanguage?: string;
  sdkVersion?: string;
}

export interface RsisDumpIrOptions extends RsisCliOptions {
  disasm?: boolean;
}

export interface SdkRequest {
  protocol: "rsis-sdk/v1";
  sdk?: { language: string; version?: string };
  options: Omit<SdkBuildOptions, "dictSizeMb">;
  spec: Record<string, any>;
}

export interface ValidationDiagnostic {
  path: string;
  message: string;
}

export interface ValidationReport {
  ok: boolean;
  protocol: string;
  diagnostics: ValidationDiagnostic[];
  error?: string;
}

export interface BuildUnitStats {
  page_count: number;
  section_count: number;
  function_count: number;
  instruction_count: number;
  const_count?: number;
  code_target_count?: number;
  ctl_colors_count?: number;
  lang_count: number;
  manifest_uncompressed_bytes: number;
}

export interface BuildJsonReport {
  ok: boolean;
  protocol?: string;
  frontend: string;
  out_path: string;
  target: string;
  codec: string;
  solid: boolean;
  stub_source: string;
  total_size: number;
  overlay_offset: number;
  overlay_size: number;
  payload_size: number;
  uncompressed_total_size: number;
  header_sha256: string;
  body_sha256: string;
  unique_assets: number;
  deduplicated_assets: number;
  install: BuildUnitStats;
  uninstall?: BuildUnitStats;
  warnings: string[];
  echoes?: string[];
}

export interface DumpIrReport {
  frontend: string;
  protocol: string;
  target: string;
  codec: string;
  solid: boolean;
  out_file: string;
  install_asset_count: number;
  uninstall_asset_count: number;
  install_manifest: Record<string, any>;
  uninstall_manifest?: Record<string, any>;
}

export interface DoctorCapabilities {
  scriptBlocks: boolean;
  inlineText: boolean;
  inlineBase64: boolean;
  camelCaseAst: boolean;
  strictEq: boolean;
  zstd: boolean;
  lzma: boolean;
}

export interface DoctorReport {
  ok: boolean;
  version: string;
  protocol: string;
  supportedProtocols?: string[];
  capabilities?: DoctorCapabilities;
  executable: string;
  stubsDir: string | null;
  availableStubs: string[];
}

export class RsisSdkError extends Error {
  diagnostics: ValidationDiagnostic[];
  exitCode: number | null;
  report: any;
  command: string[];
  stderr: string;
  constructor(
    message: string,
    details?: {
      diagnostics?: ValidationDiagnostic[];
      exitCode?: number | null;
      report?: any;
      command?: string[];
      stderr?: string;
    },
  );
}

export type SpecOrInstaller = Installer | InstallerConfig<any, any> | Record<string, any>;

export function findRsisBinary(rsisPath?: string): string;
export function toSdkRequest(specOrInstaller: SpecOrInstaller, options?: RsisCliOptions): SdkRequest;
export function buildInstaller(specOrInstaller: SpecOrInstaller, options?: RsisCliOptions): Promise<BuildJsonReport>;
export function buildInstallerSync(specOrInstaller: SpecOrInstaller, options?: RsisCliOptions): BuildJsonReport;
export function validateInstaller(specOrInstaller: SpecOrInstaller, options?: RsisCliOptions): Promise<ValidationReport>;
export function validateInstallerSync(specOrInstaller: SpecOrInstaller, options?: RsisCliOptions): ValidationReport;
export function dumpIr(specOrInstaller: SpecOrInstaller, options: RsisDumpIrOptions & { disasm: true }): Promise<string>;
export function dumpIr(specOrInstaller: SpecOrInstaller, options?: RsisDumpIrOptions & { disasm?: false }): Promise<DumpIrReport>;
export function dumpIrSync(specOrInstaller: SpecOrInstaller, options: RsisDumpIrOptions & { disasm: true }): string;
export function dumpIrSync(specOrInstaller: SpecOrInstaller, options?: RsisDumpIrOptions & { disasm?: false }): DumpIrReport;
export type DoctorCliOptions = Pick<RsisCliOptions, "rsisPath" | "stubDir" | "cwd" | "timeoutMs" | "signal">;
export type SchemaCliOptions = Pick<RsisCliOptions, "rsisPath" | "cwd" | "timeoutMs" | "signal">;

export function doctor(options?: DoctorCliOptions): Promise<DoctorReport>;
export function doctorSync(options?: Pick<RsisCliOptions, "rsisPath" | "stubDir" | "cwd" | "timeoutMs">): DoctorReport;
export function schema(options?: SchemaCliOptions): Promise<Record<string, any>>;
export function schemaSync(options?: Pick<RsisCliOptions, "rsisPath" | "cwd" | "timeoutMs">): Record<string, any>;

export class RsisCli {
  constructor(defaults?: RsisCliOptions);
  binary(): string;
  build(specOrInstaller: SpecOrInstaller, options?: RsisCliOptions): Promise<BuildJsonReport>;
  buildSync(specOrInstaller: SpecOrInstaller, options?: RsisCliOptions): BuildJsonReport;
  validate(specOrInstaller: SpecOrInstaller, options?: RsisCliOptions): Promise<ValidationReport>;
  validateSync(specOrInstaller: SpecOrInstaller, options?: RsisCliOptions): ValidationReport;
  dumpIr(specOrInstaller: SpecOrInstaller, options: RsisDumpIrOptions & { disasm: true }): Promise<string>;
  dumpIr(specOrInstaller: SpecOrInstaller, options?: RsisDumpIrOptions & { disasm?: false }): Promise<DumpIrReport>;
  dumpIrSync(specOrInstaller: SpecOrInstaller, options: RsisDumpIrOptions & { disasm: true }): string;
  dumpIrSync(specOrInstaller: SpecOrInstaller, options?: RsisDumpIrOptions & { disasm?: false }): DumpIrReport;
  doctor(options?: DoctorCliOptions): Promise<DoctorReport>;
  doctorSync(options?: Pick<RsisCliOptions, "rsisPath" | "stubDir" | "cwd" | "timeoutMs">): DoctorReport;
  schema(options?: SchemaCliOptions): Promise<Record<string, any>>;
  schemaSync(options?: Pick<RsisCliOptions, "rsisPath" | "cwd" | "timeoutMs">): Record<string, any>;
}

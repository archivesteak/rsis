// ============================================================================
// Runtime Host API (`InstallContext` & `NsDialogsContext`)
// ============================================================================

export interface ExtractFileOptions {
  overwrite?: OverwriteMode;
  reserve?: boolean;
  noCompress?: boolean;
}

export interface DeleteFileOptions {
  rebootOk?: boolean;
}

export interface RmDirOptions {
  recursive?: boolean;
  rebootOk?: boolean;
}

export interface CopyFilesOptions {
  silent?: boolean;
  filesOnly?: boolean;
}

export interface RegDeleteKeyOptions {
  onlyIfEmpty?: boolean;
}

export interface EnvPathOptions {
  scope?: EnvScope;
  prepend?: boolean;
}

export interface EnvScopeOptions {
  scope?: EnvScope;
}

export interface ExecOptions {
  wait?: boolean;
}

export interface ShellExecOptions {
  showCmd?: ShowWindowCmd;
  wait?: boolean;
}

export interface MessageBoxOptions {
  flags?: number;
  silentDefault?: number;
}

export interface FsContext {
  setOutDir(path: string): void;
  createDir(path: string): void;
  mkdir(path: string): void;
  /** Extract a host file (`source` must be a compile-time constant path) to `dest`. */
  extractFile(source: string, dest: string, options?: ExtractFileOptions): void;
  deleteFile(path: string, options?: DeleteFileOptions | boolean): void;
  delete(path: string, options?: DeleteFileOptions | boolean): void;
  rmDir(path: string, options?: RmDirOptions): void;
  rmdir(path: string, options?: RmDirOptions): void;
  rename(source: string, dest: string, options?: DeleteFileOptions | boolean): void;
  copyFiles(source: string, dest: string, options?: CopyFilesOptions): void;
  /** Set Win32 file attributes (`attributes` must be a compile-time integer constant). */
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
  write(
    root: RegRoot,
    subkey: string,
    name: string,
    value: string | number,
    kind?: RegValueKind,
  ): void;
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
  exec(command: string, options?: ExecOptions): number;
  shellExec(verb: string, file: string, params?: string, options?: ShellExecOptions): void;
  sleep(ms: number): void;
}

export interface VerifySignatureOptions {
  /** Require the target binary's verified Authenticode SPKI to match the running installer (or its authorized rotation keys). */
  matchSelf?: boolean;
  /** Allowlist of authorized publisher public-key SHA-256 SPKI fingerprints (64-char hex, survives certificate renewal). */
  spkiSha256?: readonly string[];
  /** Allowlist of exact leaf certificate SHA-256 thumbprints (64-char hex). */
  thumbprints?: readonly string[];
  /** Require a trusted RFC 3161 / Authenticode countersignature timestamp. */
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

export interface OsContext {
  isAdmin(): boolean;
  isWow64(): boolean;
  winVer(field: WinVerField): number;
  getWinVer(field: WinVerField): number;
  version(): string;
  getOsVersion(): string;
  /** Verify a Windows Authenticode signature via `WinVerifyTrust`, optionally pinning publisher SPKI or certificate thumbprints. */
  verifySignature(path: string, options?: VerifySignatureOptions): boolean;
  /** Return the lowercase 64-hex SHA-256 SPKI public-key hash of a verified Authenticode signer (or `""`). */
  getSignerPublicKeyHash(path: string): string;
  /** Return the lowercase 64-hex SHA-256 leaf certificate thumbprint of a verified Authenticode signer (or `""`). */
  getSignerThumbprint(path: string): string;
  /** Inspect an RSIS executable's build-time application identity and Authenticode signature status. */
  getInstallerIdentity(path: string): InstallerIdentityInfo;
  regDll(path: string): void;
  unregDll(path: string): void;
}

export interface UiThemeUpdateOptions {
  colorScheme?: UiColorScheme;
  backdrop?: UiBackdrop;
  cornerPreference?: UiCornerPreference;
  /** Accent RGB (`0xRRGGBB`), or `null` to restore Windows system accent. */
  accentColor?: number | null;
}

export interface CanvasTextOptions {
  fontSize?: number;
  bold?: boolean;
  fontName?: string;
  align?: "left" | "center" | "right";
}

/** Scoped Direct2D drawing surface passed to `ctx.ui.canvas.draw(id, (c) => { ... })`. */
export interface ScopedUiCanvasContext {
  clear(colorRgb: number, alpha?: number): void;
  /** Draw a filled rectangle (`w <= 0` / `h <= 0` stretches to canvas width/height minus inset). */
  fillRect(x: number, y: number, w: number, h: number, colorRgb: number, radius?: number, alpha?: number): void;
  /** Draw a stroked rectangle (`w <= 0` / `h <= 0` stretches to canvas width/height minus inset). */
  strokeRect(x: number, y: number, w: number, h: number, colorRgb: number, strokeWidth?: number, radius?: number, alpha?: number): void;
  /** Draw a linear gradient rectangle (`w <= 0` / `h <= 0` fills full canvas dimensions). */
  fillGradient(x: number, y: number, w: number, h: number, fromRgb: number, toRgb: number, angleDeg?: number, radius?: number): void;
  fillCircle(cx: number, cy: number, r: number, colorRgb: number, alpha?: number): void;
  strokeCircle(cx: number, cy: number, r: number, colorRgb: number, strokeWidth?: number, alpha?: number): void;
  drawLine(x1: number, y1: number, x2: number, y2: number, colorRgb: number, strokeWidth?: number, alpha?: number): void;
  drawText(
    text: string,
    x: number,
    y: number,
    w: number,
    h: number,
    colorRgb: number,
    optionsOrSize?: CanvasTextOptions | number,
    bold?: boolean,
    fontName?: string,
    align?: "left" | "center" | "right",
  ): void;
  drawImage(pathOrAssetId: string | number, x: number, y: number, w: number, h: number, opacity?: number): void;
  flush(): void;
}

/**
 * Retained OS Direct2D / DirectWrite / WIC vector drawing API for `kind: "canvas"` controls.
 *
 * Geometry sentinel note: passing `w <= 0` or `h <= 0` to `fillRect` / `strokeRect` /
 * `fillGradient` uses the full canvas width/height (`0` = full size, negative `-k` = inset by `k`).
 */
export interface UiCanvasContext {
  /** Scoped drawing helper avoiding repeated canvas IDs across draw calls. */
  draw(id: string | number, fn: (c: ScopedUiCanvasContext) => void): void;
  clear(id: string | number, colorRgb: number, alpha?: number): void;
  fillRect(id: string | number, x: number, y: number, w: number, h: number, colorRgb: number, radius?: number, alpha?: number): void;
  strokeRect(id: string | number, x: number, y: number, w: number, h: number, colorRgb: number, strokeWidth?: number, radius?: number, alpha?: number): void;
  fillGradient(id: string | number, x: number, y: number, w: number, h: number, fromRgb: number, toRgb: number, angleDeg?: number, radius?: number): void;
  fillCircle(id: string | number, cx: number, cy: number, r: number, colorRgb: number, alpha?: number): void;
  strokeCircle(id: string | number, cx: number, cy: number, r: number, colorRgb: number, strokeWidth?: number, alpha?: number): void;
  drawLine(id: string | number, x1: number, y1: number, x2: number, y2: number, colorRgb: number, strokeWidth?: number, alpha?: number): void;
  drawText(
    id: string | number,
    text: string,
    x: number,
    y: number,
    w: number,
    h: number,
    colorRgb: number,
    optionsOrSize?: CanvasTextOptions | number,
    bold?: boolean,
    fontName?: string,
    align?: "left" | "center" | "right",
  ): void;
  drawImage(id: string | number, pathOrAssetId: string | number, x: number, y: number, w: number, h: number, opacity?: number): void;
  flush(id: string | number): void;
}

export interface UiContext<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> {
  detailPrint(text: string): void;
  messageBox(text: string, options?: MessageBoxOptions | number): number;
  getControl(id: string | number): string;
  setControl(id: string | number, value: string | boolean | number): void;
  getControlState(id: string | number): boolean;
  setControlState(id: string | number, checked: boolean): void;
  getControlSelection(id: string | number): string;
  setControlEnabled(id: string | number, enabled: boolean): void;
  setControlVisible(id: string | number, visible: boolean): void;
  setControlColors(id: string | number, fgRgb: number, bgRgb?: number | "transparent"): void;
  setControlFont(id: string | number, faceName: string, sizePt: number, weight?: number): void;
  addControlItem(id: string | number, text: string): void;
  setControlImage(id: string | number, resourceOrPath: string): boolean;
  setControlBounds(id: string | number, x: number, y: number, w: number, h: number, rawPx?: boolean): void;
  setControlPlaceholder(id: string | number, text: string): void;
  setControlProgress(id: string | number, value: number, max?: number): void;
  setControlMarquee(id: string | number, enabled: boolean, speedMs?: number): void;
  setControlTooltip(id: string | number, text: string): void;
  /** Send a raw Win32 message (`SendMessageW`) to any control ID or HWND. */
  sendMessage(target: string | number, msg: number, wParam?: number, lParam?: number | string): number;
  /** Live-switch dark/light mode, Windows 11 Mica/Acrylic backdrop, corner rounding, or accent color. */
  setTheme(theme: UiColorScheme | UiThemeUpdateOptions): void;
  /** Execute a task off the UI thread and optionally run `onDone` back on the UI thread when finished. */
  runBackground(task: CallbackRef<TLangKey, TVars>, onDone?: CallbackRef<TLangKey, TVars>): void;
  /** OS-native Direct2D / DirectWrite vector drawing surface API. */
  readonly canvas: UiCanvasContext;
  /** Update the MUI2 white top header banner title & subtitle dynamically at runtime. */
  setHeader(title: string, subtitle?: string): void;
  setNextEnabled(enabled: boolean): void;
  setBackEnabled(enabled: boolean): void;
  setCancelEnabled(enabled: boolean): void;
  setNextText(text: string): void;
  setBackText(text: string): void;
  setCancelText(text: string): void;
  setBrandingText(text: string): void;
  setWindowTitle(title: string): void;
}

/** Native built-in programmatic screen builder (`nsDialogs`, zero external DLLs). */
export interface NsDialogsContext<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> {
  /** Create the dialog canvas. Pass `true` (or `1044`) for full-window white `331x193`, or omit/`false` (`1018`) for standard `300x140` under the MUI2 header. */
  create(fullWindowOrDialogId?: boolean | number): number;
  createControl(
    className: string,
    style: number | string,
    exStyle: number | string,
    x: number | string,
    y: number | string,
    width: number | string,
    height: number | string,
    text: string,
  ): number;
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
  /** Register a click callback (inline `(ctx, hwnd) => { ... }` or named function; share other HWNDs via `ctx.vars` or `setUserData`). */
  onClick(hwnd: number, callback: string | ((ctx: InstallContext<TLangKey, TVars>, hwnd: number) => void)): void;
  /** Register a change callback (inline `(ctx, hwnd) => { ... }` or named function; share other HWNDs via `ctx.vars` or `setUserData`). */
  onChange(hwnd: number, callback: string | ((ctx: InstallContext<TLangKey, TVars>, hwnd: number) => void)): void;
  /** Register a WM_NOTIFY callback (inline `(ctx, hwnd, code, nmhdr) => { ... }` or named function). */
  onNotify(hwnd: number, callback: string | ((ctx: InstallContext<TLangKey, TVars>, hwnd: number, code: number, nmhdr: number) => void)): void;
  onBack(callback: CallbackRef<TLangKey, TVars>): void;
  setUserData(hwnd: number, data: string): void;
  getUserData(hwnd: number): string;
  createTimer(callback: CallbackRef<TLangKey, TVars>, intervalMs: number): void;
  killTimer(callback: CallbackRef<TLangKey, TVars>): void;
  selectFileDialog(mode: "open" | "save", initialFile: string, filter: string): string;
  selectFolderDialog(title: string, initialDir?: string): string;
}

export interface StartMenuContext {
  init(...args: (string | number)[]): string;
  show(...args: (string | number)[]): string;
}

export interface LangDllContext {
  dialog(...args: (string | number)[]): string;
  langDialog(...args: (string | number)[]): string;
}

export interface UserInfoContext {
  getAccountType(): string;
  getOriginalAccountType(): string;
  getName(): string;
}

export type KnownFoldersMap = {
  readonly [K in KnownFolder]: string;
};

/**
 * Runtime VM execution context passed into section, page, and lifecycle callbacks.
 *
 * Runtime VM subset notes:
 * - Numbers are 64-bit signed integers (`i64`); floats are only accepted by `ctx.ui.canvas.*`.
 * - Unlike declarative config strings (`files[].dest`), runtime strings do **not** auto-expand
 *   `"$INSTDIR\\..."`; use template literals `` `${ctx.instDir}\\...` `` or `ctx.template(...)`.
 * - In VM truthiness/stringification, `"0"` is falsy and booleans format as `"1"`/`"0"`.
 * - Higher-order array methods (`.map`, `.filter`, `.reduce`) run only at compile time; inside
 *   callbacks use `for (const x of arr)` loops with `.push()`.
 */
export interface InstallContext<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> {
  // Built-in runtime state variables (only `instDir`, `outDir`, and `language` are assignable)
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

  // Variables, known folders, templates, and compile-time checked localized strings
  readonly vars: RsisVarsMap<TVars>;
  readonly folders: KnownFoldersMap;
  getVar(name: string): string;
  setVar(name: string, value: string): void;
  knownFolder(id: KnownFolder): string;
  folder(id: KnownFolder): string;
  template(raw: string): string;
  /** Resolve a localized string key checked against `config.langStrings`. */
  langStr(key: NoInfer<TLangKey>): string;
  /** Shorthand alias for `langStr(key)`. */
  t(key: NoInfer<TLangKey>): string;

  // Namespaced host APIs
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

  // Direct convenience aliases on `ctx`
  setOutDir(path: string): void;
  createDir(path: string): void;
  mkdir(path: string): void;
  /** Extract a host file (`source` must be a compile-time constant path) to `dest`. */
  extractFile(source: string, dest: string, options?: ExtractFileOptions): void;
  deleteFile(path: string, options?: DeleteFileOptions | boolean): void;
  delete(path: string, options?: DeleteFileOptions | boolean): void;
  rmDir(path: string, options?: RmDirOptions): void;
  rmdir(path: string, options?: RmDirOptions): void;
  rename(source: string, dest: string, options?: DeleteFileOptions | boolean): void;
  copyFiles(source: string, dest: string, options?: CopyFilesOptions): void;
  /** Set Win32 file attributes (`attributes` must be a compile-time integer constant). */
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

export type RuntimeCallback<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> = (ctx: InstallContext<TLangKey, TVars>) => void;

export type CallbackRef<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> = string | RuntimeCallback<TLangKey, TVars>;

export type RuntimeFunctionMap<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> = {
  readonly [name: string]: (ctx: InstallContext<TLangKey, TVars>, ...args: any[]) => any;
};

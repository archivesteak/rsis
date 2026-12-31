// ============================================================================
// Declarative Configuration Interfaces
// ============================================================================

export interface CompressionConfig {
  codec?: CompressionCodec;
  solid?: boolean;
  mode?: CompressMode;
  level?: number;
  dictSizeMb?: number;
  datablockOptimize?: boolean;
}

export interface VersionInfoConfig {
  productVersion?: string;
  fileVersion?: string;
  fileDescription?: string;
  companyName?: string;
  legalCopyright?: string;
  originalFilename?: string;
  productName?: string;
  comments?: string;
  extraKeys?: RsisStringMap;
}

export interface ExtraIconConfig {
  resourceId: number;
  path: string;
  langId?: number;
}

export interface BrandingImageConfig {
  position: BrandingPosition;
  size: number;
  padding?: number;
  dialogUnits?: boolean;
}

export interface BrandingConfig {
  text?: string;
  trim?: BrandingTrimMode;
  images?: readonly BrandingImageConfig[];
}

export interface ManifestAppendConfig {
  xpath: string;
  xml: string;
}

export interface PeConfig {
  requestExecutionLevel?: ExecutionLevel;
  xpStyle?: boolean;
  dpiAware?: DpiAwareMode | boolean;
  dpiAwareness?: string;
  longPathAware?: LongPathAwareMode | boolean;
  supportedOs?:
    | "default"
    | "none"
    | "all"
    | readonly string[]
    | { readonly explicit: readonly string[] };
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

export interface FontConfig {
  faceName: string;
  size: number;
}

export interface BgGradientConfig {
  topRgb: ColorValue;
  bottomRgb: ColorValue;
  textRgb?: ColorValue;
}

export interface BgFontConfig {
  faceName: string;
  height?: number;
  weight?: number;
  italic?: boolean;
  underline?: boolean;
  strikeOut?: boolean;
}

export type InstallColorsConfig =
  | "windows"
  | { readonly foregroundRgb: ColorValue; readonly backgroundRgb: ColorValue }
  | { readonly foreground: ColorValue; readonly background: ColorValue }
  | { readonly custom: { readonly foregroundRgb: ColorValue; readonly backgroundRgb: ColorValue } };

export type LicenseBgConfig = "gray" | "windows" | ColorValue | { readonly rgb: ColorValue };

export interface ButtonTextsConfig {
  back?: string;
  next?: string;
  cancel?: string;
  close?: string;
  install?: string;
  uninstall?: string;
  details?: string;
}

export type SpaceTextsConfig =
  | "disabled"
  | false
  | { readonly required?: string; readonly available?: string }
  | { readonly custom: { readonly required?: string; readonly available?: string } };

export interface FileErrorTextConfig {
  withIgnore?: string;
  withoutIgnore?: string;
}

export type LicenseForceSelectionConfig =
  | "off"
  | false
  | "checkbox"
  | "radioButtons"
  | {
      readonly mode: "off" | "checkbox" | "radioButtons";
      readonly acceptText?: string;
      readonly declineText?: string;
    }
  | { readonly checkbox: { readonly acceptText?: string } }
  | { readonly radioButtons: { readonly acceptText?: string; readonly declineText?: string } };

export interface WelcomePageConfig {
  title?: string;
  text?: string;
  nextButtonText?: string;
}

export interface LicensePageConfig<TLangKey extends string = string> {
  file?: string;
  text?: string;
  rtf?: string;
  langString?: NoInfer<TLangKey>;
  forceSelection?: LicenseForceSelectionConfig;
  headerText?: string;
  buttonText?: string;
}

export interface StartMenuConfig<TVars extends RsisStringMap = RsisStringMap> {
  defaultFolder?: string;
  registryRoot?: RegRoot;
  registryKey?: string;
  registryValue?: string;
  disableCheckbox?: boolean;
  varName?: NoInfer<StringKeyOf<TVars>>;
}

export interface FinishPageConfig {
  title?: string;
  text?: string;
  run?: string;
  runParameters?: string;
  runText?: string;
  runChecked?: boolean;
  showReadme?: string;
  showReadmeText?: string;
  showReadmeChecked?: boolean;
  linkText?: string;
  linkLocation?: string;
  rebootSupport?: boolean;
}

export interface UiWindowSizeConfig {
  /** Window width in Win32 dialog units (classic MUI2 default is `331`). */
  width: number;
  /** Window height in Win32 dialog units (classic MUI2 default is `222`). */
  height: number;
}

export interface CustomControlConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> {
  id: string;
  kind: CustomControlKind;
  x?: number;
  y?: number;
  width?: number;
  height?: number;
  /** Control text (note: single `&` creates a Win32 accelerator mnemonic; escape literal ampersands as `&&`). */
  text?: string;
  /** Variable in `config.variables` bound two-way to this control's value. */
  bindVar?: NoInfer<StringKeyOf<TVars>>;
  options?: readonly string[];
  /** Initial checked state for `checkbox` / `radioButton` controls. */
  checked?: boolean;
  flags?: number;
  onChange?: CallbackRef<TLangKey, TVars>;
  onClick?: CallbackRef<TLangKey, TVars>;
  // Rich declarative styling & media
  fontName?: string;
  fontSize?: number;
  bold?: boolean;
  /** Foreground RGB color (`0xRRGGBB` or `"#RRGGBB"`). */
  color?: ColorValue;
  /** Background fill RGB color (`0xRRGGBB` or `"#RRGGBB"`). */
  bgColor?: ColorValue;
  bgTransparent?: boolean;
  /** Cue banner placeholder text for `textInput` / `passwordInput` / pickers. */
  placeholder?: string;
  /** Native Win32 hover tooltip text. */
  tooltip?: string;
  /** Corner radius in pixels for `card`, `accentButton`, `modernProgress`, `image`. */
  borderRadius?: number;
  /** Optional stroke border RGB color (`0xRRGGBB` or `"#RRGGBB"`). */
  borderColor?: ColorValue;
  /** Optional linear gradient end RGB color (`0xRRGGBB` or `"#RRGGBB"`) for `card` / `accentButton`. */
  gradientTo?: ColorValue;
  /** Linear gradient angle in degrees (`0` = horizontal, `90` = vertical). */
  gradientAngle?: number;
  /** Image file path (`.png`, `.jpg`, `.bmp`) bundled automatically for `image` / `bitmap`. */
  src?: string;
  fit?: ImageFit;
  /** Initial numeric value for `progressBar`, `modernProgress`, or `slider`. */
  value?: number;
  min?: number;
  max?: number;
  marquee?: boolean;
  disabled?: boolean;
  hidden?: boolean;
  // Flex / Grid sizing hints when used inside `page.layout`
  flex?: number;
  minWidth?: number;
  minHeight?: number;
  maxWidth?: number;
  maxHeight?: number;
  colSpan?: number;
  margin?: LayoutEdges;
}

/** Declarative Flex / Grid / Stack / Card / Spacer auto-layout container. */
export interface LayoutContainerConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> {
  type: LayoutContainerType;
  id?: string;
  gap?: number;
  padding?: LayoutEdges;
  margin?: LayoutEdges;
  align?: LayoutAlign;
  justify?: LayoutJustify;
  columns?: number;
  flex?: number;
  width?: number;
  height?: number;
  minWidth?: number;
  minHeight?: number;
  maxWidth?: number;
  maxHeight?: number;
  colSpan?: number;
  /** Card background RGB (`0xRRGGBB` or `"#RRGGBB"`) when `type === "card"`. */
  bgColor?: ColorValue;
  /** Card border RGB (`0xRRGGBB` or `"#RRGGBB"`) when `type === "card"`. */
  borderColor?: ColorValue;
  /** Card corner radius in pixels when `type === "card"`. */
  borderRadius?: number;
  /** Card gradient end RGB (`0xRRGGBB` or `"#RRGGBB"`) when `type === "card"`. */
  gradientTo?: ColorValue;
  gradientAngle?: number;
  children?: readonly LayoutNodeConfig<TLangKey, TVars>[];
}

/** Node inside a declarative Flex / Grid / Stack / Card layout tree. */
export type LayoutNodeConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> = LayoutContainerConfig<TLangKey, TVars> | CustomControlConfig<TLangKey, TVars>;

/** Shared wizard page fields (MUI2, Classic, native Welcome/Finish/Custom, or programmatic `nsDialogs`). */
export interface UiPageBaseConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> {
  dlgId?: number;
  preFunc?: string;
  showFunc?: string;
  leaveFunc?: string;
  pre?: CallbackRef<TLangKey, TVars>;
  show?: CallbackRef<TLangKey, TVars>;
  leave?: CallbackRef<TLangKey, TVars>;
  onCreate?: CallbackRef<TLangKey, TVars>;
  onShow?: CallbackRef<TLangKey, TVars>;
  onLeave?: CallbackRef<TLangKey, TVars>;
  caption?: string;
  /** Bold title displayed in the MUI2 white top header bar. */
  headerTitle?: string;
  /** Subtitle displayed under `headerTitle` in the MUI2 white top header bar. */
  headerSubtitle?: string;
  /** Render in MUI2's full-window `331x193` white container (hiding the top header bar). */
  fullWindow?: boolean;
  /** Initial checked state for Finish page Run checkbox. */
  finishRunChecked?: boolean;
  /** Initial checked state for Finish page Readme checkbox. */
  finishReadmeChecked?: boolean;
  /** Target URL opened when clicking the Finish page link (separate from display text). */
  finishLinkUrl?: string;
  backText?: string;
  nextText?: string;
  clickNextText?: string;
  cancelText?: string;
  dirVar?: NoInfer<StringKeyOf<TVars>>;
  license?: LicensePageConfig<TLangKey>;
  flags?: number;
  parms?: readonly string[];
  controls?: readonly CustomControlConfig<TLangKey, TVars>[];
  /** Declarative Flex/Row/Column/Grid/Stack/Card auto-layout tree (reflows live on resize). */
  layout?: LayoutNodeConfig<TLangKey, TVars>;
}

/** Wizard page configuration (MUI2, Classic, native Welcome/Finish/Custom, or programmatic `nsDialogs`). */
export interface UiPageConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> extends UiPageBaseConfig<TLangKey, TVars> {
  kind: PageKind;
}

/** Ergonomic programmable screen configuration for `defineScreen(...)` (`kind` defaults to `"nativeCustom"` if `controls` or `layout` is set, else `"custom"`). */
export interface ScreenConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> extends UiPageBaseConfig<TLangKey, TVars> {
  kind?: PageKind;
}

export interface UiConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> {
  theme?: UiTheme;
  uiFile?: string;
  checkBitmap?: string;
  windowIcon?: boolean;
  headerBitmap?: string;
  headerBitmapRight?: boolean;
  welcomeBitmap?: string;
  unwelcomeBitmap?: string;
  /** MUI2 background color RGB (`0xRRGGBB` or `"#RRGGBB"`, defaults to pure white `0xFFFFFF`). */
  bgColor?: ColorValue;
  /** MUI2 foreground text color RGB (`0xRRGGBB` or `"#RRGGBB"`, defaults to black `0x000000`). */
  textColor?: ColorValue;
  /** Paint MUI2 header title/subtitle transparently over a full-bleed `headerBitmap`. */
  headerTransparentText?: boolean;
  /** Optional custom outer wizard size in DLUs (classic MUI2 default is `331x222`). */
  windowSize?: UiWindowSizeConfig;
  /** Allow live user window resizing (`WS_THICKFRAME | WS_MAXIMIZEBOX`) with auto-layout reflow. */
  resizable?: boolean;
  /** Opt-in color scheme (`"light"` default keeps NSIS MUI2 parity; `"dark"` or `"system"` enables dark DWM/UxTheme chrome). */
  colorScheme?: UiColorScheme;
  /** Opt-in Windows 11 DWM backdrop material (`"none"`, `"mica"`, `"micaAlt"`, `"acrylic"`). */
  backdrop?: UiBackdrop;
  /** Opt-in Windows 11 DWM corner preference (`"default"`, `"round"`, `"roundSmall"`, `"square"`). */
  cornerPreference?: UiCornerPreference;
  /** Optional accent RGB color (`0xRRGGBB` or `"#RRGGBB"`, defaults to Windows system accent color). */
  accentColor?: ColorValue;
  font?: FontConfig;
  bgGradient?: BgGradientConfig;
  bgFont?: BgFontConfig;
  installColors?: InstallColorsConfig;
  licenseBg?: LicenseBgConfig;
  progressSmooth?: boolean;
  progressColored?: boolean;
  caption?: string;
  uninstallCaption?: string;
  completedText?: string;
  buttonTexts?: ButtonTextsConfig;
  spaceTexts?: SpaceTextsConfig;
  fileErrorText?: FileErrorTextConfig;
  welcome?: WelcomePageConfig;
  license?: LicensePageConfig<TLangKey>;
  startMenu?: StartMenuConfig<TVars>;
  finish?: FinishPageConfig;
  pages?: readonly UiPageConfig<TLangKey, TVars>[];
  enableLastPageCancel?: boolean;
  uninstEnableLastPageCancel?: boolean;
}

export interface LanguageConfig {
  langId: number;
  name?: string;
  fontName?: string;
  fontSize?: number;
  rtl?: boolean;
  file?: string;
  strings?: RsisStringMap;
}

/** Options shared by all file entry payload variants. */
export interface FileEntryOptions {
  dest: string;
  overwrite?: OverwriteMode;
  reserve?: boolean;
  noCompress?: boolean;
  compressLevel?: number;
  attributes?: number;
}

/** File entry backed by a host file on disk (`source`). */
export interface SourceFileEntryConfig extends FileEntryOptions {
  source: string;
  inlineBytes?: never;
  inlineText?: never;
}

/** File entry backed by inline raw bytes (`inlineBytes`). */
export interface InlineBytesFileEntryConfig extends FileEntryOptions {
  inlineBytes: readonly number[];
  source?: never;
  inlineText?: never;
}

/** File entry backed by inline UTF-8 text (`inlineText`). */
export interface InlineTextFileEntryConfig extends FileEntryOptions {
  inlineText: string;
  source?: never;
  inlineBytes?: never;
}

/** File entry specifying exactly one of `source`, `inlineBytes`, or `inlineText`. */
export type FileEntryConfig =
  | SourceFileEntryConfig
  | InlineBytesFileEntryConfig
  | InlineTextFileEntryConfig;

export interface FileGlobConfig {
  baseDir: string;
  include?: readonly string[];
  exclude?: readonly string[];
  destDir?: string;
  preserveStructure?: boolean;
  failIfEmpty?: boolean;
  overwrite?: OverwriteMode;
  reserve?: boolean;
  noCompress?: boolean;
}

export interface RegEntryConfig {
  root: RegRoot;
  subkey: string;
  name?: string;
  kind?: RegValueKind;
  value?: string;
  removeOnUninstall?: boolean;
}

export interface IniEntryConfig {
  file: string;
  section: string;
  key: string;
  value: string;
  removeOnUninstall?: boolean;
}

export interface OmitShortcutLinkTarget {
  parameters?: string;
  iconFile?: string;
  iconIndex?: number;
  showCmd?: ShowWindowCmd;
  hotkey?: number;
  description?: string;
  noWorkingDir?: boolean;
  removeOnUninstall?: boolean;
}

export interface ShortcutConfig extends OmitShortcutLinkTarget {
  link: string;
  target: string;
}

export interface EnvVarConfig {
  scope?: EnvScope;
  name: string;
  value: string;
  appendPath?: boolean;
  prependPath?: boolean;
  removeOnUninstall?: boolean;
}

export interface InstallDirRegKeyConfig {
  root: RegRoot;
  subkey: string;
  valueName: string;
  /** Automatically write `$INSTDIR` on install and clean up on uninstall (default `true`). */
  autoWrite?: boolean;
}

/** Metadata shared by both leaf sections and section groups. */
export interface SectionBaseConfig {
  id?: string;
  name: string;
  description?: string;
  selected?: boolean;
  readOnly?: boolean;
  bold?: boolean;
  hidden?: boolean;
  expanded?: boolean;
  installTypes?: readonly number[];
  extraSizeKb?: number;
}

/** Leaf component section that may carry files, registry/INI/shortcut/env entries, and `run(ctx)`. */
export interface SectionLeafConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> extends SectionBaseConfig {
  group?: false;
  children?: readonly [];
  files?: readonly FileEntryConfig[];
  filesGlob?: readonly FileGlobConfig[];
  dirs?: readonly string[];
  registry?: readonly RegEntryConfig[];
  ini?: readonly IniEntryConfig[];
  shortcuts?: readonly ShortcutConfig[];
  envVars?: readonly EnvVarConfig[];
  /** Runtime installation callback compiled directly into RSIS VM bytecode. */
  run?: RuntimeCallback<TLangKey, TVars>;
}

/** Base shape for section groups (groups cannot carry leaf payloads or `run`). */
export interface SectionGroupBaseConfig extends SectionBaseConfig {
  files?: never;
  filesGlob?: never;
  dirs?: never;
  registry?: never;
  ini?: never;
  shortcuts?: never;
  envVars?: never;
  run?: never;
}

/** Explicit section group marked with `group: true`. */
export interface ExplicitSectionGroupConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> extends SectionGroupBaseConfig {
  group: true;
  children?: readonly SectionConfig<TLangKey, TVars>[];
}

/** Implicit section group defined by a non-empty `children` tuple. */
export interface ChildrenSectionGroupConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> extends SectionGroupBaseConfig {
  group?: true;
  children: readonly [
    SectionConfig<TLangKey, TVars>,
    ...SectionConfig<TLangKey, TVars>[],
  ];
}

/** Nested section group (`group: true` or non-empty `children`). */
export type SectionGroupConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> =
  | ExplicitSectionGroupConfig<TLangKey, TVars>
  | ChildrenSectionGroupConfig<TLangKey, TVars>;

/** Component section (leaf) or nested section group configuration. */
export type SectionConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> = SectionLeafConfig<TLangKey, TVars> | SectionGroupConfig<TLangKey, TVars>;

export interface ArpConfig {
  enabled?: boolean;
  registryRoot?: RegRoot;
  registryKey?: string;
  displayName?: string;
  displayVersion?: string;
  publisher?: string;
  displayIcon?: string;
  installLocation?: string;
  uninstallString?: string;
  quietUninstallString?: string;
  urlInfoAbout?: string;
  helpLink?: string;
  urlUpdateInfo?: string;
  contact?: string;
  comments?: string;
  estimatedSizeKb?: number;
  noModify?: boolean;
  noRepair?: boolean;
}

/** First-class declarative upgrade, reinstall, cryptographic identity verification, and process-shutdown configuration. */
export interface UpgradeConfig {
  /** Upgrade cleanup strategy (`"none"` default, `"reinstall"`, or `"inPlace"`). */
  mode?: UpgradeMode;
  /**
   * Action when non-authentication cleanup fails (`"prompt"` default, `"abort"`, or `"ignore"`).
   * Cryptographic publisher, application identity, and downgrade failures are never bypassed by `"ignore"`.
   */
  onFailure?: UpgradeFailurePolicy;
  /** Automatically verify Windows Authenticode signatures, publisher SPKI public keys, application identity, and rollback rules (default `true`). */
  verifyPublisher?: boolean;
  /** Explicitly authorized publisher public-key SHA-256 SPKI fingerprints (64-char hex) for signing-key rotation. */
  authorizedKeys?: readonly string[];
  /** Permit installing an older release over a newer existing version (default `false` — blocks downgrades). */
  allowDowngrade?: boolean;
  /** Optional minimum target version accepted when upgrading from this installation. */
  minUpgradeVersion?: string;
  /** Migration policy when a signed RSIS installer encounters a legacy NSIS/non-RSIS or unsigned install (`"auto"` default, `"block"`, `"prompt"`, `"allow"`). */
  legacyMigration?: LegacyMigrationPolicy;
  /** Optional relative binary path inside `$INSTDIR` (e.g. `"MyApp.exe"`) whose Authenticode signature is verified instead of `uninstall.exe`. */
  verifyTarget?: string;
  /** Process executable names (e.g. `["myapp.exe"]`) stopped automatically before install and uninstall. */
  closeProcesses?: readonly string[];
  /** Optional explicit registry root for locating the previous ARP key (defaults to `arp.registryRoot` / `SHCTX`). */
  registryRoot?: RegRoot;
  /** Optional explicit ARP uninstall subkey (defaults to `arp.registryKey` / `Uninstall\\<name>`). */
  registryKey?: string;
  /** Custom failure prompt text when `onFailure === "prompt"` (supports string templates). */
  failurePrompt?: string;
  /** Timeout in milliseconds when stopping processes in `closeProcesses` (default `5000`). */
  processCloseTimeoutMs?: number;
}

export interface UninstallConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> {
  enabled?: boolean;
  autoUninstall?: boolean;
  /** Alias for `autoUninstall`. */
  autoCleanup?: boolean;
  filename?: string;
  payload?: UninstallerPayloadMode;
  deleteInstallDir?: boolean;
  run?: RuntimeCallback<TLangKey, TVars>;
  sections?: readonly SectionConfig<TLangKey, TVars>[];
  pages?: readonly UiPageConfig<TLangKey, TVars>[];
}

export interface CallbacksConfig<
  TLangKey extends string = string,
  TVars extends RsisStringMap = RsisStringMap,
> {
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

/** Top-level RSIS installer definition passed to `defineInstaller(...)`. */
export interface InstallerConfig<
  TLangStrings extends RsisLangStringsMap = RsisLangStringsMap,
  TGlobalVars extends RsisStringMap = RsisStringMap,
> {
  schemaVersion?: 1;
  /** Permanent canonical application ID (e.g. `"org.prismlauncher.PrismLauncher"`), independent of display `name`. */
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
  /** Top-level runtime installation callback compiled directly to VM bytecode. */
  run?: RuntimeCallback<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;

  arp?: ArpConfig;
  upgrade?: UpgradeConfig;
  uninstall?: boolean | UninstallConfig<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;
  autoUninstall?: boolean;

  variables?: TGlobalVars;
  functions?: RuntimeFunctionMap<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;
  uninstallFunctions?: RuntimeFunctionMap<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;
  callbacks?: CallbacksConfig<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;
  uninstallCallbacks?: CallbacksConfig<NoInfer<StringKeyOf<TLangStrings>>, NoInfer<TGlobalVars>>;
}

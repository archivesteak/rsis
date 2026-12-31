// ============================================================================
// Core Utility Types, Enums & Scalar Option Types
// ============================================================================

/** Prevents TypeScript type inference from widening a type parameter at usage sites. */
export type NoInfer<T> = [T][T extends any ? 0 : never];

export type RsisStringMap = { readonly [key: string]: string };
export type RsisLangTable = { readonly [langId: number]: string };
export type RsisLangStringsMap = { readonly [name: string]: RsisLangTable };
/** 24-bit RGB color accepted as integer `0xRRGGBB` or hex string `"#RRGGBB"` / `"#RGB"`. */
export type ColorValue = number | `#${string}`;

type StringKeyOf<T> = keyof T extends infer K ? (K extends string ? K : never) : never;

/**
 * Writable runtime variable view exposed as `ctx.vars`.
 *
 * Strips `readonly` modifiers from keys declared in `config.variables` (inferred via `const`
 * type parameters) and rejects misspelled keys without widening the inferred variable map.
 * Falls back to `{ [key: string]: string }` when `TVars` is the default generic `RsisStringMap`.
 */
export type RsisVarsMap<TVars extends RsisStringMap = RsisStringMap> = {
  -readonly [K in keyof TVars as K extends string ? K : never]: string;
};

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
  | "HKCR"
  | "HKCU"
  | "HKLM"
  | "HKU"
  | "HKPD"
  | "HKCC"
  | "HKDD"
  | "SHCTX"
  | "HKCR32"
  | "HKCR64"
  | "HKCRANY"
  | "HKCU32"
  | "HKCU64"
  | "HKCUANY"
  | "HKLM32"
  | "HKLM64"
  | "HKLMANY"
  | "SHCTX32"
  | "SHCTX64"
  | "SHCTXANY";

export type RegValueKind =
  | "sz"
  | "expandSz"
  | "dword"
  | "qword"
  | "binary"
  | "multiSz"
  | "none";

export type ShowWindowCmd =
  | "hide"
  | "showNormal"
  | "showMinimized"
  | "showMaximized"
  | "showNoActivate"
  | "show"
  | "minimize"
  | "showMinNoActive"
  | "showNa"
  | "restore"
  | "showDefault"
  | "forceMinimize";

export type KnownFolder =
  | "winDir"
  | "sysDir"
  | "smPrograms"
  | "smStartup"
  | "desktop"
  | "startMenu"
  | "quickLaunch"
  | "documents"
  | "sendTo"
  | "recent"
  | "favorites"
  | "music"
  | "pictures"
  | "videos"
  | "netHood"
  | "fonts"
  | "templates"
  | "appData"
  | "localAppData"
  | "printHood"
  | "internetCache"
  | "cookies"
  | "history"
  | "profile"
  | "adminTools"
  | "resources"
  | "resourcesLocalized"
  | "cdBurnArea"
  | "userAppData"
  | "userLocalAppData"
  | "userTemplates"
  | "userStartMenu"
  | "userSmPrograms"
  | "userDesktop"
  | "commonLocalAppData"
  | "commonProgramData"
  | "commonTemplates"
  | "commonStartMenu"
  | "commonSmPrograms"
  | "commonDesktop"
  | "programFiles"
  | "programFiles32"
  | "programFiles64"
  | "commonFiles"
  | "commonFiles32"
  | "commonFiles64"
  | "downloads";

export type PageKind =
  | "license"
  | "components"
  | "directory"
  | "instFiles"
  | "uninstConfirm"
  | "completed"
  | "custom"
  | "welcome"
  | "finish"
  | "nativeCustom";

export type CustomControlKind =
  | "label"
  | "textInput"
  | "passwordInput"
  | "checkbox"
  | "radioButton"
  | "comboBox"
  | "dirPicker"
  | "filePicker"
  | "groupBox"
  | "button"
  | "link"
  | "progressBar"
  | "hLine"
  | "vLine"
  | "bitmap"
  | "icon"
  | "listBox"
  | "richText"
  | "card"
  | "accentButton"
  | "modernProgress"
  | "image"
  | "canvas"
  | "slider";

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

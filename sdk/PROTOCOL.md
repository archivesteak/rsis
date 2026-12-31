# RSIS Multi-Language SDK Protocol (`rsis-sdk/v1`)

This document is the canonical, self-contained wire protocol specification for all RSIS language SDKs (TypeScript/JS, C#/.NET, Go, Python, CMake, Kotlin raw & Gradle, and Rust CLI bridges).

> [!IMPORTANT]
> Human-authored `.json` spec files remain **intentionally rejected** by `rsis build`, `rsis init`, and `rsis cpack`. Machine-to-machine SDK traffic uses `rsis sdk <subcommand>` with the versioned `rsis-sdk/v1` envelope below.

---

## 1. CLI Discovery & Environment Variables

SDKs MUST resolve the `rsis` executable in priority order:

1. Explicit SDK option (`rsisPath`)
2. `RSIS_BIN` environment variable
3. `RSIS_EXECUTABLE` environment variable
4. `rsis` (or `rsis.exe` on Windows) on `PATH`

Stub directory discovery priority:

1. Explicit SDK option (`stubDir`) or CLI `--stub-dir`
2. `RSIS_STUB_DIR` or `RSIS_STUBS_DIR` environment variable
3. `<exe_dir>/stubs`
4. `<workspace>/target/stubs` (walked up from `current_exe`, `current_dir`, `CARGO_MANIFEST_DIR`)

### SDK-Specific Discovery Conveniences

- **CMake (`cmake/RsisConfig.cmake`)**: additionally searches `RSIS_ROOT` and `CARGO_HOME/bin`.
- **C# / .NET (`sdk/dotnet`)**: `RsisCli` additionally supports `RSIS_OUT`, `RSIS_ARCH`, and `RSIS_REPRODUCIBLE` as MSBuild-friendly build option defaults when not explicitly passed in `RsisBuildOptions`.

---

## 1.5 Exit Codes

- `0`: Success (`build`, `validate` with `ok: true`, `dump-ir`, `doctor`, `schema`).
- `1`: Runtime, preprocessing, script compilation, build, or validation failure (`ok: false`).
- `2`: CLI argument / usage parsing error (`ok: false`, JSON envelope emitted for `rsis sdk build|validate|dump-ir|doctor`).

---

## 2. Wire Envelope (`SdkRequest`)

Every request sent to `rsis sdk build|validate|dump-ir` is UTF-8 JSON (optional leading UTF-8 BOM stripped):

```json
{
  "protocol": "rsis-sdk/v1",
  "sdk": {
    "language": "python",
    "version": "0.1.0"
  },
  "options": {
    "out": "dist/myapp-setup.exe",
    "baseDir": ".",
    "stubDir": null,
    "stub": null,
    "arch": "x64",
    "compressor": "zstd",
    "solid": false,
    "level": 6,
    "dictSize": 8,
    "reproducible": false,
    "warningsAsErrors": false
  },
  "spec": {
    "schemaVersion": 1,
    "name": "MyApp"
  }
}
```

### Fields

| Field | Type | Required | Notes |
| :--- | :--- | :---: | :--- |
| `protocol` | `string` | yes | MUST equal `"rsis-sdk/v1"`. |
| `sdk` | `object \| null` | no | `{ "language": string, "version"?: string }`. Reported as `frontend: "sdk:<language>"`. |
| `options` | `object` | no | All fields optional; CLI flags override envelope values. |
| `options.out` | `string \| null` | no | Overrides `spec.outFile`. |
| `options.baseDir` | `string \| null` | no | Resolves relative host paths (falls back to `spec.baseDir`, then `--request` parent dir). |
| `options.stubDir` | `string \| null` | no | Directory containing compiled `.exe` stubs. |
| `options.stub` | `string \| null` | no | Explicit path to one stub `.exe` (overrides `stubDir`). |
| `options.arch` | `"x86" \| "x64" \| "arm64"` | no | Overrides `spec.arch`. |
| `options.compressor` | `"zstd" \| "lzma" \| "none"` | no | Overrides `spec.compression.codec`. |
| `options.solid` | `bool` | no | Overrides `spec.compression.solid`. |
| `options.level` | `u32` | no | Overrides `spec.compression.level` (`1..=22` zstd, `0..=9` lzma). |
| `options.dictSize` | `u32` | no | Overrides `spec.compression.dictSizeMb` (aliases: `dict_size`, `dictSizeMb`, `dict_size_mb`). |
| `options.reproducible` | `bool` | no | Default `false`. Uses `SOURCE_DATE_EPOCH` (or `0` when unset). |
| `options.warningsAsErrors` | `bool` | no | Default `false`. Aborts without writing `out` if any warning is emitted. |
| `spec` | `object` | yes | Canonical `InstallerSpec` JSON plus shared SDK ergonomics (Section 4). |

---

## 3. CLI Subcommands & Responses

Input may be passed via `--request <path>` OR piped on stdin (`--stdin`, or omitted `--request` defaults to stdin).

### `rsis sdk build`

Flags: `[REQUEST | --request <path> | --stdin] [-o <path>] [--base-dir <dir>] [--stub-dir <dir>] [--stub <path>] [--arch <x86|x64|arm64>] [--compressor <zstd|lzma|none>] [--solid | --no-solid] [--level <n>] [--dict-size <mb>] [--reproducible] [-W | --warnings-as-errors]`

Overrides from `options` and CLI flags are applied **before** final semantic validation across `build`, `validate`, and `dump-ir`.

- Exit code `0` — stdout JSON (`BuildJsonReport`):
  ```json
  {
    "ok": true,
    "protocol": "rsis-sdk/v1",
    "frontend": "sdk:python",
    "out_path": "dist/myapp-setup.exe",
    "target": "amd64-unicode",
    "codec": "zstd",
    "solid": false,
    "stub_source": "...",
    "total_size": 123456,
    "overlay_offset": 12345,
    "overlay_size": 111111,
    "payload_size": 100000,
    "uncompressed_total_size": 200000,
    "header_sha256": "<64-hex>",
    "body_sha256": "<64-hex>",
    "unique_assets": 2,
    "deduplicated_assets": 0,
    "install": {
      "page_count": 4,
      "section_count": 1,
      "function_count": 1,
      "instruction_count": 12,
      "const_count": 8,
      "code_target_count": 2,
      "ctl_colors_count": 0,
      "lang_count": 1,
      "manifest_uncompressed_bytes": 512
    },
    "uninstall": { "...": "..." },
    "warnings": []
  }
  ```
  - `uninstall` is omitted when no uninstaller is generated.
  - `echoes` (`string[]`) is omitted when empty (`#[serde(skip_serializing_if = "Vec::is_empty")]`).
- Exit code `1` (or `2` on CLI usage error) — stdout JSON:
  ```json
  {
    "ok": false,
    "protocol": "rsis-sdk/v1",
    "error": "installer spec validation failed ...",
    "diagnostics": [
      { "path": "name", "message": "installer name must not be empty" }
    ]
  }
  ```
  (`diagnostics` is included whenever semantic validation fails; `warnings` is included when failing under `--warnings-as-errors`.)

### `rsis sdk validate`

Flags: `[REQUEST | --request <path> | --stdin] [--base-dir <dir>]`

- Exit code `0` when valid, `1` when invalid, `2` on CLI usage error.
- stdout JSON:
  ```json
  {
    "ok": true,
    "protocol": "rsis-sdk/v1",
    "diagnostics": []
  }
  ```
  On failure (`ok: false`), `diagnostics` contains structured `{ "path": string, "message": string }` entries (preserving exact field/script paths on preprocessing and `$script` failures as well as semantic validation diagnostics; `error` is also included if preprocessing failed).

### `rsis sdk dump-ir`

Flags: `[REQUEST | --request <path> | --stdin] [--base-dir <dir>] [--disasm] [-o <path>]`

- Without `--disasm`: stdout (or `-o`) JSON `{ "frontend", "protocol", "target", "codec", "solid", "out_file", "install_asset_count", "uninstall_asset_count", "install_manifest", "uninstall_manifest"? }`.
- With `--disasm`: human-readable `VmModule` disassembly text.

### `rsis sdk doctor`

Flags: `[--stub-dir <dir>]`

- Exit code `0`, stdout JSON:
  ```json
  {
    "ok": true,
    "version": "0.1.0",
    "protocol": "rsis-sdk/v1",
    "supportedProtocols": ["rsis-sdk/v1"],
    "capabilities": {
      "scriptBlocks": true,
      "inlineText": true,
      "inlineBase64": true,
      "camelCaseAst": true,
      "strictEq": true,
      "zstd": true,
      "lzma": true
    },
    "executable": "C:\\path\\to\\rsis.exe",
    "stubsDir": "C:\\path\\to\\stubs",
    "availableStubs": ["lzma-x64.exe", "lzma-x86.exe", "stub-x64.exe", "stub-x86.exe", "zstd-x64.exe", "zstd-x86.exe"]
  }
  ```

### `rsis sdk schema`

Flags: `[-o <path>]`

- Emits combined Draft 2020-12 JSON Schema covering `SdkRequest`, the nested `InstallerSpec`, and all `rsis-sdk/v1` wire sugar (`SdkScriptBlock`, `SdkStmtBlock`, `SdkCallbackSlot`, `SdkFunctionsField`, `FileEntrySpec.inlineText`/`inlineBase64`, `run`, and optional inferred `SpecPage.kind`).

---

## 4. Shared SDK Ergonomics (Preprocessed by `preprocess_sdk_spec`)

All SDKs automatically share these normalizations inside `spec`:

1. **`inlineText` & `inlineBase64` on file entries**: Top-level `files[]`, recursive `sections[].files[]`, and `uninstall.sections[].files[]` accept `{ "inlineText": "UTF-8 string", "dest": "..." }` (native on `FileEntrySpec`, alias `inline_text`) AND `{ "inlineBase64": "<RFC 4648 base64>", "dest": "..." }` (alias `inline_base64`, decoded directly to raw bytes without JSON number-array overhead), alongside `{ "inlineBytes": [u8, ...], "dest": "..." }` and `{ "source": "...", "dest": "..." }`. Exactly one payload field must be set per file entry.
2. **Portable `$script` blocks**: Anywhere statements or callbacks are accepted (`steps`, `run`, `callbacks.*`, `uninstallCallbacks.*`, `uninstall.steps`, `uninstall.run`, `sections[].run`, `sections[].steps`, `page.onCreate`, `page.onLeave`, `page.onShow`, `control.onClick`, `control.onChange`, recursive `layout` controls, `functions`, `uninstallFunctions`):
   - **Mode A (Native typed AST)**: JSON array of `Stmt` objects (`[{ "type": "detailPrint", "text": ... }]`).
   - **Mode B (Portable `$script`)**:
     ```json
     {
       "$script": "ctx.ui.detailPrint(`Hello ${NAME}`);",
       "params": ["optionalParam"],
       "bindings": { "NAME": "RSIS" }
     }
     ```
     `$script` accepts ALL of:
     - Full arrow functions: `(ctx) => { ... }`, `ctx => expr`
     - Full function expressions: `function(ctx, a) { ... }`
     - Object method shorthand (e.g. JS `fn.toString()`): `run(ctx) { ... }`
     - Bare statement bodies (auto-wrapped as `function __rsis_script(ctx, ...params) { <body> }`)
   - `bindings` are inlined as compile-time constants (`LowerContext.captured_consts`).
   - `variables`, `ui.startMenu.varName` (default `"STARTMENU_FOLDER"`), `ui.pages[].dirVar`, `controls[].bindVar`, and recursive `layout` `bindVar` are auto-registered in `LowerContext.declared_globals`.
   - Synthesized inline callbacks (from `ctx.ui.runBackground(...)` and `ctx.nsDialogs.onClick(...)`, `page.onShow`, `control.onClick`, `control.onChange`) are automatically appended to `functions` / `uninstallFunctions` with collision-free names.
3. **`functions` / `uninstallFunctions` shapes**:
   - Object map `{ "myFn": { "$script": "..." } | { "params": [...], "body": Stmt[] | { "$script": "..." } } | Stmt[] }`
   - OR array `[{ "name": "myFn", "params": [...], "body": Stmt[] | { "$script": "..." } }]` (or inline `"$script"` at top level of the entry).
4. **Inline page & control handlers**:
   - `page.onShow` / `control.onClick` / `control.onChange` accept: `null`, function name string, `Stmt[]` (auto-synthesized into `SpecFunction`), or `{ "$script": ... }` (compiled + auto-synthesized).
   - `page.onCreate` / `page.onLeave` accept: `null`, function name string (mapped to `preFunc`/`leaveFunc`), `Stmt[]`, or `{ "$script": ... }`.
5. **Screen `kind` shorthand**:
   - In `ui.pages[]` and `uninstall.pages[]`, omitting `kind` defaults to `"nativeCustom"` if `controls` or `layout` is present, or `"custom"` if `onCreate` is present.
   - **Important**: whenever `ui.pages` is non-empty, it **replaces** automatic wizard page synthesis. Always include `{ "kind": "instFiles" }` (and optional `"welcome"`, `"directory"`, `"components"`, `"finish"`) so installer sections execute!
6. **Top-level / section / uninstall `run`**:
   - Merged into `steps` (works with both `Stmt[]` and `{ "$script": ... }`).

---

## 5. Canonical `InstallerSpec` Schema Summary

All object keys use `camelCase` (snake_case aliases are also accepted on optional/multi-word fields).

### Top-Level `InstallerSpec`

- `schemaVersion`: `1` (default `1`)
- `id`: `string?` (permanent app ID, aliases: `appId`, `app_id`; 1..=255 `[A-Za-z0-9._-]`, no leading/trailing/consecutive dots)
- `name`: `string` (required, non-empty)
- `nameDa`: `string?`
- `version`: `string?`
- `publisher`: `string?`
- `description`: `string?`
- `outFile`: `string` (default `"setup.exe"`)
- `arch`: `"x86" | "x64" | "arm64"` (default `"x64"`; aliases `i686`, `amd64`, `x86_64`, `aarch64`)
- `installDir`: `string?` (default `"$PROGRAMFILES64\\<name>"`)
- `installDirAutoAppend`: `string?`
- `installDirRegKey`: `{ root, subkey, valueName, autoWrite? }`
- `sourceDateEpoch`: `i64?`
- `baseDir`: `string?`
- `silentInstall`: `"normal" | "silent" | "silentLog"`
- `silentUninstall`: `"normal" | "silent"`
- `autoClose`: `bool`
- `showInstDetails` / `showUninstDetails`: `"hide" | "show" | "neverShow"`
- `allowRootDir`: `bool`
- `fileBufSizeMb`: `u32?` (`>= 1`)
- `compression`: `CompressionSpec`
- `pe`: `PeSpec`
- `ui`: `UiSpec`
- `languages`: `SpecLanguage[]`
- `langStrings`: `Record<string, Record<string /* decimal LANGID */, string>>`
- `licenseLangStrings`: `Record<string, Record<string, string>>`
- `installTypes`: `string[]` (max 32)
- `customInstallTypeText`: `string?`
- `noCustomInstallType`: `bool`
- `componentsOnlyOnCustom`: `bool`
- `sections`: `SpecSection[]`
- `files`: `FileEntrySpec[]`
- `filesGlob`: `FileGlobSpec[]`
- `dirs`: `string[]`
- `registry`: `RegEntrySpec[]`
- `ini`: `IniEntrySpec[]`
- `shortcuts`: `ShortcutSpec[]`
- `envVars`: `EnvVarSpec[]`
- `steps`: `Stmt[]` (or `$script`)
- `run`: `Stmt[]` (or `$script`, SDK shorthand merged into `steps`)
- `arp`: `ArpSpec?`
- `upgrade`: `UpgradeSpec?`
- `uninstall`: `UninstallSpec?`
- `autoUninstall`: `bool?`
- `variables`: `Record<string, string>`
- `functions`: `SpecFunction[] | Record<string, ...>`
- `uninstallFunctions`: `SpecFunction[] | Record<string, ...>`
- `callbacks`: `SpecCallbacks`
- `uninstallCallbacks`: `SpecCallbacks`

### Core Nested Objects & Enums

- **`CompressionSpec`**: `{ codec: "none"|"zstd"|"lzma" (default "zstd"), solid: bool, mode: "auto"|"force"|"off", level?: u32, dictSizeMb: u32 (default 8, 1..=256 / <=128 on x86), datablockOptimize: bool (default true) }`
- **`PeSpec`**: `{ requestExecutionLevel: "none"|"user"|"highest"|"admin" (default "admin"), xpStyle: bool (true), dpiAware: "notSet"|"false"|"true"|"perMonitor"|"explorer", dpiAwareness?: string, longPathAware: "notSet"|"false"|"true", supportedOs: "default"|"none"|"all"|{ explicit: string[] }, maxVersionTested?: string, gdiScaling: bool, disableWindowFiltering: bool, segmentHeap: bool, activeCodePage?: string, customManifestAppends: { xpath, xml }[], versionInfo?: { productVersion?, fileVersion?, fileDescription?, companyName?, legalCopyright?, originalFilename?, productName?, comments?, extraKeys? }, icon?: string, uninstallIcon?: string, extraIcons: { resourceId: u16, path: string, langId?: u16 }[], branding?: { text?, trim: "none"|"left"|"right"|"center", images: { position: "top"|"left"|"bottom"|"right", size: u16, padding?: u16, dialogUnits: bool }[] }, crcCheck: "on"|"off"|"force" ("on"), allowSkipFiles: bool (true), dllCharacteristicsAdd: u16, dllCharacteristicsRemove: u16, subsystemVersion?: [u16, u16] }`
- **`UiSpec`**: `{ theme: "classic"|"mui2"|"silent" ("mui2"), uiFile?, checkBitmap?, windowIcon: bool (true), headerBitmap?, headerBitmapRight: bool, welcomeBitmap?, unwelcomeBitmap?, bgColor?: u32 (0xRRGGBB), textColor?: u32, headerTransparentText: bool, windowSize?: { width: i16, height: i16 }, resizable: bool, colorScheme: "light"|"dark"|"system" ("light"), backdrop: "none"|"mica"|"micaAlt"|"acrylic" ("none"), cornerPreference: "default"|"round"|"roundSmall"|"square" ("default"), accentColor?: u32, font?: { faceName, size }, bgGradient?: { topRgb, bottomRgb, textRgb? }, bgFont?: { faceName, height, weight, italic, underline, strikeOut }, installColors?: "windows" | { custom: { foregroundRgb, backgroundRgb } }, licenseBg?: "gray" | "windows" | { rgb: u32 }, progressSmooth: bool, progressColored: bool, caption?, uninstallCaption?, completedText?, buttonTexts?: { back?, next?, cancel?, close?, install?, uninstall?, details? }, spaceTexts?: "disabled" | { custom: { required?, available? } }, fileErrorText?: { withIgnore?, withoutIgnore? }, welcome?: { title?, text?, nextButtonText? }, license?: { file?, text?, rtf?, langString?, forceSelection: "off" | { checkbox: { acceptText? } } | { radioButtons: { acceptText?, declineText? } }, headerText?, buttonText? }, startMenu?: { defaultFolder?, registryRoot?, registryKey?, registryValue?, disableCheckbox: bool, varName? }, finish?: { title?, text?, run?, runParameters?, runText?, runChecked: bool (true), showReadme?, showReadmeText?, showReadmeChecked: bool, linkText?, linkLocation?, rebootSupport: bool }, pages: SpecPage[], enableLastPageCancel: bool, uninstEnableLastPageCancel: bool }`
- **`SpecPage`**: `{ kind: "license"|"components"|"directory"|"instFiles"|"uninstConfirm"|"completed"|"custom"|"welcome"|"finish"|"nativeCustom", dlgId?, preFunc?, showFunc?, leaveFunc?, onCreate?, onShow?, onLeave?, caption?, headerTitle?, headerSubtitle?, fullWindow: bool, finishRunChecked?, finishReadmeChecked?, finishLinkUrl?, backText?, nextText?, clickNextText?, cancelText?, dirVar?, license?, flags: u32, parms: string[], controls: SpecCustomControl[], layout?: SpecLayoutNode }`
- **`SpecLayoutContainer`** (untagged union with `SpecCustomControl` inside `SpecLayoutNode`): `{ type: "column"|"row"|"grid"|"stack"|"spacer"|"card", id?, gap: i16, padding?: i16 | [i16, i16] | [i16, i16, i16, i16], margin?: SpecEdges, align: "start"|"center"|"end"|"stretch" ("stretch"), justify: "start"|"center"|"end"|"spaceBetween"|"spaceAround" ("start"), columns: u8, flex: u16, width: i16, height: i16, minWidth: i16, minHeight: i16, maxWidth: i16, maxHeight: i16, colSpan: u8, bgColor?: u32, borderColor?: u32, borderRadius: u16, gradientTo?: u32, gradientAngle: u16, children: SpecLayoutNode[] }`
- **`SpecCustomControl`**: `{ id, kind: "label"|"textInput"|"passwordInput"|"checkbox"|"radioButton"|"comboBox"|"dirPicker"|"filePicker"|"groupBox"|"button"|"link"|"progressBar"|"hLine"|"vLine"|"bitmap"|"icon"|"listBox"|"richText"|"card"|"accentButton"|"modernProgress"|"image"|"canvas"|"slider", x, y, width, height, text, bindVar?, options: string[], checked: bool, flags: u32, onChange?, onClick?, fontName?, fontSize: u16, bold: bool, color?: u32, bgColor?: u32, bgTransparent: bool, placeholder?, tooltip?, borderRadius: u16, borderColor?: u32, gradientTo?: u32, gradientAngle: u16, src?, fit: "contain"|"cover"|"stretch" ("contain"), value: i32, min: i32, max: i32, marquee: bool, disabled: bool, hidden: bool, flex: u16, minWidth: i16, minHeight: i16, maxWidth: i16, maxHeight: i16, colSpan: u8, margin?: SpecEdges }`
- **`SpecSection`**: `{ id?, name, description?, selected: bool (true), readOnly: bool, bold: bool, hidden: bool, expanded: bool, group: bool, children: SpecSection[], installTypes: usize[], extraSizeKb: i64, files: FileEntrySpec[], filesGlob: FileGlobSpec[], dirs: string[], registry: RegEntrySpec[], ini: IniEntrySpec[], shortcuts: ShortcutSpec[], envVars: EnvVarSpec[], steps: Stmt[], run?: Stmt[]|$script }`
- **`FileEntrySpec`**: `{ source?: string, inlineBytes?: u8[], inlineBase64?: string (base64 SDK shorthand), inlineText?: string, dest: string, overwrite: "on"|"off"|"try"|"ifNewer"|"ifDiff" ("on"), reserve: bool, noCompress: bool, compressLevel?: u32, attributes?: u32 }`
- **`FileGlobSpec`**: `{ baseDir: string, include: string[], exclude: string[], destDir: string ("$INSTDIR"), preserveStructure: bool (true), failIfEmpty: bool (true), overwrite, reserve: bool, noCompress: bool }`
- **`RegEntrySpec`**: `{ root: RegRootSpec, subkey: string, name: string, kind: "sz"|"expandSz"|"dword"|"qword"|"binary"|"multiSz"|"none" ("sz"), value: string, removeOnUninstall: bool (true) }`
  - `RegRootSpec`: `"HKCR" | "HKCU" | "HKLM" | "HKU" | "HKPD" | "HKCC" | "HKDD" | "SHCTX" | "HKCR32" | "HKCR64" | "HKCRANY" | "HKCU32" | "HKCU64" | "HKCUANY" | "HKLM32" | "HKLM64" | "HKLMANY" | "SHCTX32" | "SHCTX64" | "SHCTXANY"` (also accepts `HKEY_*` and lowercase aliases).
- **`IniEntrySpec`**: `{ file, section, key, value, removeOnUninstall: bool (true) }`
- **`ShortcutSpec`**: `{ link, target, parameters?, iconFile?, iconIndex: u16, showCmd?: ShowWindowCmdSpec, hotkey: u16, description?, noWorkingDir: bool, removeOnUninstall: bool (true) }`
- **`EnvVarSpec`**: `{ scope: "user"|"machine" ("user"), name, value, appendPath: bool, prependPath: bool, removeOnUninstall: bool (true) }`
- **`ArpSpec`**: `{ enabled: bool (true), registryRoot?, registryKey?, displayName?, displayVersion?, publisher?, displayIcon?, installLocation?, uninstallString?, quietUninstallString?, urlInfoAbout?, helpLink?, urlUpdateInfo?, contact?, comments?, estimatedSizeKb?, noModify: bool (true), noRepair: bool (true) }`
- **`UpgradeSpec`**: `{ mode: "none"|"reinstall"|"inPlace" ("none"), onFailure: "prompt"|"abort"|"ignore" ("prompt"), verifyPublisher: bool (true), authorizedKeys: string[], allowDowngrade: bool, minUpgradeVersion?, legacyMigration: "auto"|"block"|"prompt"|"allow" ("auto"), verifyTarget?, closeProcesses: string[], registryRoot?, registryKey?, failurePrompt?, processCloseTimeoutMs?: u32 }`
- **`UninstallSpec`**: `{ enabled: bool (true), autoUninstall: bool (true), filename: string ("uninstall.exe"), payload: "compact"|"standalone" ("compact"), deleteInstallDir: bool (true), steps: Stmt[], run?: Stmt[]|$script, sections: SpecSection[], pages: SpecPage[] }`
- **`SpecLanguage`**: `{ langId: u16, name?, fontName?, fontSize?, rtl: bool, file?, strings: Record<string, string> }`
- **`SpecCallbacks`**: keys `onInit`, `onInstSuccess`, `onInstFailed`, `onUserAbort`, `onGuiInit`, `onGuiEnd`, `onMouseOverSection`, `onVerifyInstDir`, `onSelChange`, `onRebootFailed` — each value is `null`, function name `string`, `Stmt[]`, or `{ "$script": ... }`.
- **`SpecFunction`**: `{ name: string, params: string[], body: Stmt[] }`.
- **`ShowWindowCmdSpec`**: `"hide" | "showNormal" | "showMinimized" | "showMaximized" | "showNoActivate" | "show" | "minimize" | "showMinNoActive" | "showNa" | "restore" | "showDefault" | "forceMinimize"`.
- **`KnownFolderSpec`**: `"winDir" | "sysDir" | "smPrograms" | "smStartup" | "desktop" | "startMenu" | "quickLaunch" | "documents" | "sendTo" | "recent" | "favorites" | "music" | "pictures" | "videos" | "netHood" | "fonts" | "templates" | "appData" | "localAppData" | "printHood" | "internetCache" | "cookies" | "history" | "profile" | "adminTools" | "resources" | "resourcesLocalized" | "cdBurnArea" | "userAppData" | "userLocalAppData" | "userTemplates" | "userStartMenu" | "userSmPrograms" | "userDesktop" | "commonLocalAppData" | "commonProgramData" | "commonTemplates" | "commonStartMenu" | "commonSmPrograms" | "commonDesktop" | "programFiles" | "programFiles32" | "programFiles64" | "commonFiles" | "commonFiles32" | "commonFiles64" | "downloads"`.

---

## 6. Typed VM AST Encoding (`Expr` & `Stmt`)

Both `Expr` and `Stmt` are internally tagged with `"type"` (`camelCase` variant names). Multi-word fields canonically serialize as **`camelCase`**, and **BOTH `camelCase` and `snake_case` are accepted on deserialization** via `#[serde(alias = "...")]`.

### `Expr` Variants (`"type"` tag)

| `"type"` | Fields (canonical `camelCase` / accepted `snake_case`) |
| :--- | :--- |
| `"null"` | _(none)_ |
| `"bool"` | `value: bool` |
| `"int"` | `value: i64` |
| `"str"` | `value: string` |
| `"template"` | `value: string` |
| `"var"` | `name: string` |
| `"builtin"` | `id: BuiltinVarSpec` (`"instDir"`, `"outDir"`, `"origOutDir"`, `"exeDir"`, `"exePath"`, `"exeFile"`, `"tempDir"`, `"pluginsDir"`, `"language"`, `"cmdLine"`, `"hwndParent"`, `"clickText"`, `"appName"`, `"silent"`, `"rebootFlag"`, `"errorFlag"`, `"abortFlag"`, `"instDirError"`, `"shellContextAllUsers"`, `"regView"`, `"overwriteMode"`, `"detailsPrint"`, `"allowSkipFiles"`, `"autoClose"`, `"currentPage"`) |
| `"knownFolder"` | `id: KnownFolderSpec` |
| `"langStr"` | `name: string` |
| `"list"` | `items: Expr[]` |
| `"map"` | `entries: Record<string, Expr>` |
| `"unary"` | `op: "neg"\|"not"\|"bitNot"\|"toInt"\|"toStr"`, `expr: Expr` |
| `"binary"` | `op: "add"\|"sub"\|"mul"\|"div"\|"mod"\|"bitAnd"\|"bitOr"\|"bitXor"\|"shl"\|"sar"\|"shr"\|"eq"\|"ne"\|"lt"\|"le"\|"gt"\|"ge"\|"strEq"\|"strNe"\|"strEqCi"\|"strNeCi"\|"strictEq"\|"strictNe"\|"and"\|"or"\|"concat"`, `lhs: Expr`, `rhs: Expr` |
| `"index"` | `target: Expr`, `index: Expr` |
| `"call"` | `func: string`, `args: Expr[]` |
| `"strOp"` | `op: "len"\|"slice"\|"lower"\|"upper"\|"trim"\|"contains"\|"startsWith"\|"endsWith"\|"replace"\|"split"\|"indexOf"`, `args: Expr[]` |
| `"listOp"` | `op: "len"\|"push"\|"pop"\|"join"\|"contains"\|"mapKeys"\|"mapHas"\|"mapDelete"`, `args: Expr[]` |
| `"fileExists"` | `path: Expr` |
| `"dirExists"` | `path: Expr` |
| `"getFileSize"` | `path: Expr` |
| `"getFullPath"` | `path: Expr`, `short_name` / `shortName: bool` |
| `"readTextFile"` | `path: Expr` |
| `"readDir"` | `path: Expr` |
| `"getEnv"` | `name: Expr` |
| `"expandEnv"` | `input: Expr` |
| `"regRead"` | `root: RegRootSpec`, `subkey: Expr`, `name: Expr`, `as_dword` / `asDword: bool` |
| `"iniRead"` | `file: Expr`, `section: Expr`, `key: Expr` |
| `"isAdmin"` | _(none)_ |
| `"isWow64"` | _(none)_ |
| `"getWinVer"` | `field: "major"\|"minor"\|"build"\|"servicePack"\|"product"\|"ntddiMajMin"` |
| `"getOsVersion"` | _(none)_ |
| `"verifySignature"` | `path: Expr`, `match_self` / `matchSelf: bool`, `spki_sha256` / `spkiSha256: Expr[]`, `thumbprints: Expr[]`, `require_timestamp` / `requireTimestamp: bool` |
| `"getSignerPublicKeyHash"` | `path: Expr` |
| `"getSignerThumbprint"` | `path: Expr` |
| `"getInstallerIdentity"` | `path: Expr` |
| `"processRunning"` | `name: Expr` |
| `"uiGetControl"` | `id: Expr` |
| `"uiControlState"` | `target: Expr`, `action: u8`, `args: Expr[]` |
| `"uiSendMessage"` | `target: Expr`, `msg: Expr`, `w_param` / `wParam: Expr`, `l_param` / `lParam: Expr` |

### `Stmt` Variants (`"type"` tag)

| `"type"` | Fields (canonical `snake_case` / accepted `camelCase`) |
| :--- | :--- |
| `"let"` | `name: string`, `value: Expr` |
| `"set"` | `name: string`, `value: Expr` |
| `"expr"` | `expr: Expr` |
| `"if"` | `cond: Expr`, `then_body` / `thenBody: Stmt[]`, `else_body` / `elseBody: Stmt[]` |
| `"forEach"` | `item_var` / `itemVar: string`, `iterable: Expr`, `body: Stmt[]` |
| `"while"` | `cond: Expr`, `body: Stmt[]` |
| `"try"` | `try_body` / `tryBody: Stmt[]`, `catch_var` / `catchVar: string?`, `catch_body` / `catchBody: Stmt[]` |
| `"throw"` | `value: Expr` |
| `"return"` | `value: Expr?` |
| `"break"` | _(none)_ |
| `"continue"` | _(none)_ |
| `"setOutDir"` | `path: Expr` |
| `"createDir"` | `path: Expr` |
| `"extractFile"` | `source: string`, `dest: Expr`, `overwrite: OverwriteModeSpec`, `reserve: bool`, `no_compress` / `noCompress: bool` |
| `"deleteFile"` | `path: Expr`, `reboot_ok` / `rebootOk: bool` |
| `"rmDir"` | `path: Expr`, `recursive: bool`, `reboot_ok` / `rebootOk: bool` |
| `"rename"` | `source: Expr`, `dest: Expr`, `reboot_ok` / `rebootOk: bool` |
| `"copyFiles"` | `source: Expr`, `dest: Expr`, `silent: bool`, `files_only` / `filesOnly: bool` |
| `"setFileAttributes"` | `path: Expr`, `attributes: u32` |
| `"writeTextFile"` | `path: Expr`, `content: Expr` |
| `"regWrite"` | `root: RegRootSpec`, `subkey: Expr`, `name: Expr`, `kind: RegValueKindSpec`, `value: Expr` |
| `"regDeleteValue"` | `root: RegRootSpec`, `subkey: Expr`, `name: Expr` |
| `"regDeleteKey"` | `root: RegRootSpec`, `subkey: Expr`, `only_if_empty` / `onlyIfEmpty: bool` |
| `"iniWrite"` | `file: Expr`, `section: Expr`, `key: Expr`, `value: Expr` |
| `"iniDeleteKey"` | `file: Expr`, `section: Expr`, `key: Expr` |
| `"iniDeleteSection"` | `file: Expr`, `section: Expr` |
| `"iniFlush"` | `file: Expr` |
| `"createShortcut"` | `shortcut: ShortcutSpec` |
| `"envSet"` | `scope: EnvScopeSpec`, `name: Expr`, `value: Expr` |
| `"envDelete"` | `scope: EnvScopeSpec`, `name: Expr` |
| `"envPathAdd"` | `scope: EnvScopeSpec`, `dir: Expr`, `prepend: bool` |
| `"envPathRemove"` | `scope: EnvScopeSpec`, `dir: Expr` |
| `"exec"` | `command: Expr`, `wait: bool (true)`, `exit_code_var` / `exitCodeVar: string?` |
| `"shellExec"` | `verb: Expr`, `file: Expr`, `params: Expr?`, `show_cmd` / `showCmd: ShowWindowCmdSpec`, `wait: bool` |
| `"processKill"` | `name: Expr` |
| `"regDll"` | `path: Expr`, `unregister: bool` |
| `"sleep"` | `ms: Expr` |
| `"detailPrint"` | `text: Expr` |
| `"messageBox"` | `flags: u32`, `text: Expr`, `silent_default` / `silentDefault: i32?`, `result_var` / `resultVar: string?` |
| `"uiSetControl"` | `id: Expr`, `value: Expr` |
| `"uiSetNextEnabled"` | `enabled: Expr` |
| `"uiSetHeader"` | `title: Expr`, `subtitle: Expr` |
| `"uiControlState"` | `target: Expr`, `action: u8`, `args: Expr[]`, `result_var` / `resultVar: string?` |
| `"uiWizardButton"` | `which: u8`, `action: u8`, `value: Expr` |
| `"uiCanvas"` | `target: Expr`, `op: u8`, `args: Expr[]` |
| `"uiSetTheme"` | `color_scheme` / `colorScheme: Expr`, `backdrop: Expr`, `corner: Expr`, `accent_color` / `accentColor: Expr` |
| `"uiSendMessage"` | `target: Expr`, `msg: Expr`, `w_param` / `wParam: Expr`, `l_param` / `lParam: Expr`, `result_var` / `resultVar: string?` |
| `"uiRunAsync"` | `task_func` / `taskFunc: string`, `on_done_func` / `onDoneFunc: string?` |
| `"setBrandingText"` | `text: Expr` |
| `"setWindowTitle"` | `title: Expr` |
| `"nsDialog"` | `dialog_op` / `dialogOp: NsDialogOpSpec`, `args: Expr[]`, `result_var` / `resultVar: string?` |
| `"startMenu"` | `menu_op` / `menuOp: StartMenuOpSpec`, `args: Expr[]`, `result_var` / `resultVar: string?` |
| `"langDialog"` | `args: Expr[]`, `result_var` / `resultVar: string?` |
| `"userInfo"` | `info_op` / `infoOp: UserInfoOpSpec`, `result_var` / `resultVar: string?` |
| `"abort"` | `message: Expr?` |
| `"quit"` | _(none)_ |
| `"reboot"` | _(none)_ |
| `"writeUninstaller"` | `path: Expr` |
| `"assert"` | `cond: Expr`, `message: Expr` |

---

## 7. Numeric UI Opcodes

### `UiControlState` Actions (`0..=15`)

| Action | Kind | Operation | `args` |
| :---: | :---: | :--- | :--- |
| `0` | Stmt | `setEnabled` | `[enabled: bool]` |
| `1` | Stmt | `setVisible` | `[visible: bool]` |
| `2` | Expr | `getState` | `[]` |
| `3` | Stmt | `setState` | `[checked: bool]` |
| `4` | Stmt | `setColors` | `[fgRgb: int (-1 default), bgRgb: int (-1 transparent)]` |
| `5` | Stmt | `setFont` | `[face: str, sizePt: int, weight: int (400 default)]` |
| `6` | Stmt | `addItem` | `[text: str]` |
| `7` | Expr | `getSelection` | `[]` |
| `8` | Stmt | `setImage` | `[resourceOrPath: str]` |
| `9` | Expr | `getText` | `[]` |
| `10` | Stmt | `setText` | `[text: str]` |
| `11` | Stmt | `setBounds` | `[x, y, w, h, rawPx: bool]` |
| `12` | Stmt | `setPlaceholder` | `[text: str]` |
| `13` | Stmt | `setProgress` | `[value: int, max?: int]` |
| `14` | Stmt | `setMarquee` | `[enabled: bool, speedMs: int (30 default)]` |
| `15` | Stmt | `setTooltip` | `[text: str]` |

### `UiWizardButton`

- `which`: `0` = Next (`IDOK`), `1` = Back (`IDC_BACK`), `2` = Cancel (`IDCANCEL`)
- `action`: `0` = enabled (`bool`), `1` = visible (`bool`), `2` = text (`string`)

### `UiCanvas` Operations (`0..=9`)

> [!NOTE]
> **Float-as-string rule**: Whole numbers may be encoded as `{ "type": "int", "value": N }`; fractional finite floats MUST be encoded as `{ "type": "str", "value": "1.5" }`.

| `op` | Method | `args` |
| :---: | :--- | :--- |
| `0` | `clear` | `[color, alpha (default 1)]` |
| `1` | `fillRect` | `[x, y, w, h, color, radius (0), alpha (1)]` |
| `2` | `strokeRect` | `[x, y, w, h, color, strokeWidth (1), radius (0), alpha (1)]` |
| `3` | `fillGradient` | `[x, y, w, h, fromColor, toColor, angleDeg (0), radius (0)]` |
| `4` | `fillCircle` | `[cx, cy, r, color, alpha (1)]` |
| `5` | `strokeCircle` | `[cx, cy, r, color, strokeWidth (1), alpha (1)]` |
| `6` | `drawLine` | `[x1, y1, x2, y2, color, strokeWidth (1), alpha (1)]` |
| `7` | `drawText` | `[text, x, y, w, h, color, fontSize (14), bold (false), fontName ("Segoe UI"), align ("left")]` |
| `8` | `drawImage` | `[src, x, y, w, h, opacity (1)]` |
| `9` | `flush` | `[]` |

### `UiSetTheme` Sentinels

- `colorScheme` (`color_scheme`): `""` (unchanged) | `"light"` | `"dark"` | `"system"`
- `backdrop`: `""` (unchanged) | `"none"` | `"mica"` | `"micaAlt"` | `"acrylic"`
- `corner`: `""` (unchanged) | `"default"` | `"round"` | `"roundSmall"` | `"square"`
- `accentColor` (`accent_color`): `-2` (unchanged), `-1` (reset to Windows system accent), or `0x00RRGGBB` non-negative integer.

### Plugin Op Enums

- **`NsDialogOpSpec`**: `"create" | "createControl" | "setRtl" | "show" | "onClick" | "onChange" | "onNotify" | "onBack" | "setUserData" | "getUserData" | "createTimer" | "killTimer" | "selectFileDialog" | "selectFolderDialog"`
- **`StartMenuOpSpec`**: `"init" | "show"`
- **`UserInfoOpSpec`**: `"getAccountType" | "getOriginalAccountType" | "getName"`

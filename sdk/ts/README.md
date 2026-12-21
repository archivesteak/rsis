# `rsis-sdk` — TypeScript & JavaScript SDK for RSIS

Zero-dependency, zero-build-step ESM SDK for **RSIS** (the native Rust Windows installer compiler with Direct2D Canvas, Win32 Flex/Grid layout, and portable VM bytecode).

Works out of the box in **Node.js 18+/24**, **Bun**, **TypeScript**, **Vite**, **Electron**, and **Tauri** — and stays 100% harmonized with zero-Node `rsis build installer.ts`.

---

## Three Ways to Author Installers

### 1. Zero-Node Standalone TypeScript (`rsis build installer.ts`)

Write a single self-contained `.ts` file compiled directly by RSIS's embedded `oxc` compiler (no Node or Bun required):

```ts
import { defineInstaller, defineScreen } from "./rsis";

export default defineInstaller({
  name: "MyApp",
  version: "1.0.0",
  outFile: "myapp-setup.exe",
  installDir: "$LOCALAPPDATA\\MyApp",
  autoUninstall: true,
  ui: {
    pages: [
      defineScreen({
        headerTitle: "Welcome",
        controls: [{ id: "lbl", kind: "label", text: "Hello from zero-Node TS", x: 10, y: 10, width: 280, height: 14 }],
      }),
      { kind: "instFiles" },
    ],
  },
  sections: [
    {
      name: "Core",
      files: [{ inlineText: "hello\n", dest: "$INSTDIR\\hello.txt" }],
      run(ctx) {
        ctx.ini.write(`${ctx.instDir}\\config.ini`, "App", "Version", "1.0.0");
      },
    },
  ],
});
```

Compile with:

```powershell
rsis build installer.ts -o dist\myapp-setup.exe
```

### 2. Declarative Mode via Node.js / Bun (`defineInstaller` + `buildInstaller`)

`defineInstaller` and `normalizeSpec` automatically serialize real JS functions in `run`, `sections[].run`, `callbacks.*`, `pages[].onCreate`/`onShow`/`onLeave` (`pre`/`show`/`leave`), `controls[].onClick`/`onChange` (including recursive `layout` controls), `functions`, and `uninstallFunctions` into portable `{ "$script": fn.toString() }` blocks — and also accept typed `script((s) => ...)` AST blocks and `scriptBlock(fn, bindings)`.

```js
import { defineInstaller, defineScreen, script, expr, buildInstaller } from "rsis-sdk";

const config = defineInstaller({
  id: "com.example.myapp",
  name: "MyApp",
  version: "1.0.0",
  arch: "x64",
  installDir: "$LOCALAPPDATA\\MyApp",
  autoUninstall: true,
  ui: {
    colorScheme: "dark",
    backdrop: "mica",
    cornerPreference: "round",
    pages: [
      defineScreen({
        fullWindow: true,
        onShow: script((s) => {
          s.ui.canvas.clear("hero", 0x000000, 0);
          s.ui.canvas.fillGradient("hero", 0, 0, 0, 0, 0x1e3a8a, 0x6d28d9, 25, 10);
          s.ui.canvas.drawLine("hero", 16, 62, 220, 62, 0x60a5fa, 1.5, 0.7);
          s.ui.canvas.flush("hero");
        }),
        layout: {
          type: "column",
          padding: 12,
          gap: 8,
          children: [{ id: "hero", kind: "canvas", height: 64 }],
        },
      }),
      { kind: "instFiles" },
    ],
  },
  sections: [
    {
      name: "Core",
      files: [{ inlineText: "MyApp payload\n", dest: "$INSTDIR\\app.txt" }],
      run(ctx) {
        ctx.ini.write(`${ctx.instDir}\\config.ini`, "App", "Mode", "declarative");
      },
    },
  ],
});

const report = await buildInstaller(config, {
  out: "dist/myapp-setup.exe",
  baseDir: import.meta.dirname,
});
console.log(report.out_path, report.total_size);
```

### 3. Fluent Programmatic Builder Mode (`Installer` + `ScriptBuilder`)

```ts
import { Installer, expr } from "rsis-sdk";

const report = await new Installer("MyApp")
  .id("com.example.myapp")
  .version("1.0.0")
  .publisher("Example Inc.")
  .arch("x64")
  .installDir("$LOCALAPPDATA\\MyApp")
  .autoUninstall(true)
  .ui({ colorScheme: "dark", backdrop: "mica", cornerPreference: "round" })
  .section("Core", (s) =>
    s
      .inlineText("hello\n", "$INSTDIR\\hello.txt")
      .run((b) =>
        b
          .detailPrint("Configuring MyApp...")
          .ini.write(expr.template("$INSTDIR\\config.ini"), "App", "Channel", "stable"),
      ),
  )
  .screen((p) =>
    p
      .fullWindow(true)
      .layout("column", (l) =>
        l.padding(12).gap(8).control("hero", "canvas", (c) => c.height(60)),
      ),
  )
  .page("instFiles")
  .build({ out: "dist/myapp-setup.exe" });
```

> **Note:** Whenever `ui.pages` is non-empty, include `{ kind: "instFiles" }` (or `.page("instFiles")`) so installer sections execute.

---

## Closure Capture: Zero-Node vs `rsis-sdk`

The two TypeScript execution modes capture outer variables differently:

| Mode | How callbacks are compiled | Outer `const` variables |
| :--- | :--- | :--- |
| **Zero-Node (`rsis build installer.ts`)** | Embedded `oxc` compiler inspects the module AST | Statically captured automatically |
| **Node.js / Bun (`rsis-sdk`)** | `normalizeSpec` serializes functions via `fn.toString()` | **NOT captured** (lexical closures are stripped) |

In Node.js / Bun `rsis-sdk`, whenever a callback references values from the enclosing JS/TS scope, pass them explicitly via `scriptBlock(fn, { MY_CONST })`, store them in `variables` (`ctx.vars.MY_VAR`), or build a typed `script((s) => ...)` AST block where JS values are evaluated directly into AST nodes:

```ts
import { scriptBlock } from "rsis-sdk";

const BUILD_TAG = "release-2026";

const hook = scriptBlock(
  function (ctx) {
    ctx.ini.write(`${ctx.instDir}\\config.ini`, "Meta", "Tag", BUILD_TAG);
  },
  { BUILD_TAG },
);
```

## Auto-Template Paths & Scoped Canvas Helper

In `ScriptBuilder` path-taking methods (`fs.*`, `ini.*`, `env.pathAdd`/`addPath`, `env.pathRemove`/`removePath`, `process.regDll`/`unregDll`, `writeUninstaller`) and `expr` path helpers (`fileExists`, `dirExists`, `fileSize`, `fullPath`, `readTextFile`, `readDir`, `iniRead`), plain strings containing `$` (such as `"$INSTDIR\\config.ini"`) are automatically encoded as `{ type: "template", value }`. Plain strings without `$` stay literal `{ type: "str", value }`, and explicit `ExprNode` values (including `expr.str("$LITERAL")`) pass through untouched.

For Direct2D canvas drawing in `ScriptBuilder`, use `s.ui.canvas.target(id)` or `s.ui.canvas.draw(id, (c) => ...)`:

```ts
s.ui.canvas.draw("hero", (c) => {
  c.clear(0x000000, 0)
    .fillGradient(0, 0, 0, 0, 0x065f46, 0x0f766e, 20, 12)
    .drawText("Hello", 20, 14, 300, 32, 0xffffff, { fontSize: 20, bold: true })
    .flush();
});
```

---

## CLI Discovery (`rsis-sdk/v1`)

1. Explicit `rsisPath` option
2. `RSIS_BIN` environment variable
3. `RSIS_EXECUTABLE` environment variable
4. `rsis` (`rsis.exe` on Windows) on `PATH`

All bridge calls pipe UTF-8 `rsis-sdk/v1` JSON over stdin/stdout and throw typed `RsisSdkError` (with `.diagnostics`, `.exitCode`, and `.report`) on failure:

- `buildInstaller(spec, opts?)` / `buildInstallerSync`
- `validateInstaller(spec, opts?)` / `validateInstallerSync`
- `dumpIr(spec, opts?)` / `dumpIrSync` (`{ disasm: true }` returns VM disassembly text)
- `doctor(opts?)` / `doctorSync`
- `schema(opts?)` / `schemaSync`
- `new RsisCli(defaults)` reusable client

---

## Running Tests

```powershell
node --test test/sdk.test.mjs
bun test test/sdk.test.mjs
```

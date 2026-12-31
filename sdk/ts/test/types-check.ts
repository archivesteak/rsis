// Strict TypeScript 5.9 typecheck suite for `rsis-sdk` (`index.d.ts`).
// Run via:
//   node <path-to-tsc.js> -p tsconfig.typecheck.json

import {
  SDK_PROTOCOL,
  SDK_VERSION,
  RsisSdkError,
  RsisCli,
  defineInstaller,
  defineSection,
  definePage,
  defineScreen,
  defineLanguage,
  scriptBlock,
  normalizeSpec,
  ExprNode,
  expr,
  isExprNode,
  toExpr,
  toPathExpr,
  toCanvasArg,
  ScriptBuilder,
  isScriptBuilder,
  script,
  Installer,
  SectionBuilder,
  ScreenBuilder,
  LayoutBuilder,
  ControlBuilder,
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
  type ScopedCanvasBuilder,
  type BuildJsonReport,
  type DumpIrReport,
  type ValidationReport,
  type DoctorReport,
  type Expr,
  type Stmt,
  type ScriptBlock,
  type SdkRequest,
} from "../index.mjs";

// ---- 1. defineInstaller with typed variables & langStrings (NoInfer + readonly builtins) ----

const typedInstaller = defineInstaller({
  schemaVersion: 1,
  id: "com.example.typed",
  name: "TypedApp",
  version: "1.0.0",
  arch: "x64",
  installDir: "$LOCALAPPDATA\\TypedApp",
  autoUninstall: true,
  variables: {
    CHANNEL: "stable",
    STATUS: "ready",
  },
  langStrings: {
    TITLE: { 1033: "Typed App", 1031: "Typisierte App" },
    WELCOME_MSG: { 1033: "Welcome" },
  },
  languages: [defineLanguage({ langId: 1033, name: "English" })],
  ui: {
    colorScheme: "dark",
    backdrop: "mica",
    cornerPreference: "round",
    pages: [
      definePage({ kind: "welcome" }),
      {
        kind: "nativeCustom",
        fullWindow: true,
        onShow(ctx) {
          const title: string = ctx.langStr("TITLE");
          const msg: string = ctx.t("WELCOME_MSG");
          ctx.vars.CHANNEL = "beta";
          ctx.vars.STATUS = `${title}:${msg}`;
          ctx.instDir = "C:\\Custom";
          ctx.outDir = "C:\\Custom";
          ctx.language = 1033;

          // @ts-expect-error invalid langStr key
          ctx.langStr("DOES_NOT_EXIST");
          // @ts-expect-error invalid t() key
          ctx.t("NOPE");
          // @ts-expect-error undeclared ctx.vars key
          ctx.vars.UNKNOWN_VAR = "x";
          // @ts-expect-error readonly builtin exePath
          ctx.exePath = "C:\\evil.exe";
          // @ts-expect-error readonly builtin silent
          ctx.silent = true;
          // @ts-expect-error readonly builtin appName
          ctx.appName = "Other";
        },
        controls: [
          {
            id: "btn",
            kind: "accentButton",
            text: "Go",
            onClick(ctx) {
              ctx.vars.STATUS = ctx.langStr("TITLE");
              // @ts-expect-error invalid langStr key inside control handler
              ctx.langStr("BAD_KEY");
              // @ts-expect-error invalid var key inside control handler
              ctx.vars.MISSING = "1";
            },
          },
        ],
      },
      defineScreen({
        fullWindow: true,
        controls: [{ id: "lbl", kind: "label", text: "Standalone defineScreen" }],
      }),
      defineScreen<"TITLE" | "WELCOME_MSG", { CHANNEL: string; STATUS: string }>({
        onShow(ctx) {
          ctx.vars.STATUS = ctx.langStr("TITLE");
          // @ts-expect-error invalid langStr key with explicit defineScreen generics
          ctx.langStr("WRONG_KEY");
          // @ts-expect-error invalid var key with explicit defineScreen generics
          ctx.vars.NOPE = "1";
        },
      }),
      definePage({ kind: "instFiles" }),
    ],
  },
  sections: [
    defineSection({
      name: "StandaloneSection",
      files: [{ inlineText: "hi", dest: "$INSTDIR\\hi.txt" }],
      run(ctx) {
        ctx.detailPrint(ctx.appName);
      },
    }),
    {
      name: "TypedSection",
      files: [{ source: "assets/a.bin", dest: "$INSTDIR\\a.bin" }],
      run(ctx) {
        ctx.vars.CHANNEL = "nightly";
        const s: string = ctx.langStr("WELCOME_MSG");
        ctx.detailPrint(s);
        // @ts-expect-error invalid langStr key in section run
        ctx.langStr("BAD");
        // @ts-expect-error invalid var in section run
        ctx.vars.NOT_DECLARED = "x";
        // @ts-expect-error readonly builtin tempDir
        ctx.tempDir = "C:\\tmp";
      },
    },
    {
      name: "GroupSection",
      group: true,
      children: [
        {
          name: "Child",
          run(ctx) {
            ctx.vars.STATUS = "child-ok";
          },
        },
      ],
    },
  ],
  callbacks: {
    onInit(ctx) {
      const _t: string = ctx.langStr("TITLE");
      ctx.vars.STATUS = _t;
      // @ts-expect-error invalid langStr key in callback
      ctx.langStr("WRONG");
      // @ts-expect-error readonly builtin origOutDir
      ctx.origOutDir = "C:\\x";
    },
  },
  uninstallCallbacks: {
    onInit(ctx) {
      ctx.detailPrint(ctx.vars.CHANNEL);
    },
  },
  functions: {
    helper(ctx, name: string) {
      ctx.detailPrint(`${ctx.langStr("TITLE")} ${name}`);
    },
  },
  uninstallFunctions: [
    {
      name: "cleanup",
      params: ["dir"],
      body: script((s) => {
        s.fs.rmDir("$INSTDIR\\data", { recursive: true });
      }),
    },
  ],
});

// Negative enum / schema checks
defineInstaller({
  name: "BadArch",
  // @ts-expect-error invalid TargetArch enum value
  arch: "mips64",
});

defineInstaller({
  name: "BadColorScheme",
  ui: {
    // @ts-expect-error invalid UiColorScheme enum value
    colorScheme: "sepia",
  },
});

defineInstaller({
  name: "BadCompression",
  compression: {
    // @ts-expect-error invalid CompressionCodec enum value
    codec: "brotli",
  },
});

defineInstaller({
  name: "BadPage",
  ui: {
    pages: [
      // @ts-expect-error invalid PageKind enum value
      { kind: "nonexistentPage" },
    ],
  },
});

defineInstaller({
  name: "BadGroupWithFiles",
  sections: [
    // @ts-expect-error group section cannot specify files
    { name: "BadGroup", group: true, files: [{ inlineText: "x", dest: "$INSTDIR\\x" }] },
  ],
});

// ---- 2. scriptBlock, normalizeSpec, expr.*, toPathExpr ----

const blk1: ScriptBlock = scriptBlock((ctx: { detailPrint(s: string): void }) => ctx.detailPrint("hi"), { TAG: "v1" });
const blk2: ScriptBlock = scriptBlock("ctx.detailPrint(msg);", { params: ["msg"], bindings: { X: 1 } });
const _norm: Record<string, any> = normalizeSpec(typedInstaller);

const _p1: Expr = toPathExpr("$INSTDIR\\config.ini");
const _p2: Expr = toPathExpr(expr.str("$LITERAL"));
const _e1: Expr = toExpr(123);
const _c1: Expr = toCanvasArg(1.5);
const _node: ExprNode = expr
  .path("$INSTDIR\\app.ini")
  .concat(".bak")
  .lower()
  .trim();
const _lit: ExprNode = expr.path(expr.str("$LITERAL"));
const _isNode: boolean = isExprNode(_node);
const _exists: ExprNode = expr.fileExists("$INSTDIR\\app.ini");
const _dirExists: ExprNode = expr.dirExists("$INSTDIR\\data");
const _size: ExprNode = expr.fileSize("$INSTDIR\\app.ini");
const _full: ExprNode = expr.fullPath("$INSTDIR\\app.ini", true);
const _txt: ExprNode = expr.readTextFile("$INSTDIR\\app.ini");
const _entries: ExprNode = expr.readDir("$INSTDIR\\data");
const _ini: ExprNode = expr.iniRead("$INSTDIR\\app.ini", "App", "Key");
const _chain: ExprNode = expr
  .var_("COUNT")
  .toInt()
  .add(1)
  .ge(2)
  .and(expr.isAdmin())
  .or(expr.regReadDword("HKCU", "Software\\X", "Flag").eq(1))
  .not();
const _sig: ExprNode = expr.verifySignature("$INSTDIR\\app.exe", {
  matchSelf: true,
  spkiSha256: ["abc"],
  requireTimestamp: true,
});
const _list: ExprNode = expr.list([1, "two", expr.bool(true)]).listContains(1);
const _map: ExprNode = expr.map({ k: "v" }).mapHas("k");

// @ts-expect-error invalid BuiltinVar
expr.builtin("notABuiltin");
// @ts-expect-error invalid RegRoot
expr.regReadStr("HKINVALID", "Sub", "Val");
// @ts-expect-error invalid WinVerField
expr.winVer("kernelPatch");

// ---- 3. ScriptBuilder & ScopedCanvasBuilder ----

const sb = new ScriptBuilder();
const _isSb: boolean = isScriptBuilder(sb);
const scoped: ScopedCanvasBuilder = sb.ui.canvas
  .target("hero")
  .clear(0x000000, 0)
  .fillRect(0, 0, 100, 40, 0x112233, 6, 0.8)
  .strokeRect(1, 1, 98, 38, 0xffffff, 1.5, 6, 0.5)
  .fillGradient(0, 0, 100, 40, 0x065f46, 0x0f766e, 20, 8)
  .fillCircle(50, 20, 12, 0x34d399, 0.3)
  .strokeCircle(50, 20, 12, 0xffffff, 1.25, 0.7)
  .drawLine(0, 39, 100, 39, 0x6ee7b7, 1.5, 0.6)
  .drawText("Hi", 10, 8, 80, 20, 0xffffff, { fontSize: 16, bold: true, align: "center" })
  .drawImage("logo.png", 4, 4, 16, 16, 0.9)
  .flush();
void scoped;

const stmts: Stmt[] = script((s) => {
  s.ui.canvas
    .draw("hero", (c) => {
      c.clear(0x000000, 0)
        .fillGradient(0, 0, 0, 0, 0x065f46, 0x0f766e, 20, 12)
        .drawText("Scoped", 16, 12, 200, 24, 0xffffff, { fontSize: 18, bold: true })
        .flush();
    })
    .ui.canvas.clear("badge", 0x112233, 1)
    .ui.canvas.flush("badge");

  s.fs.setOutDir("$INSTDIR");
  s.fs.createDir("$INSTDIR\\sub");
  s.fs.mkdir("$INSTDIR\\sub2");
  s.fs.extractFile("assets/a.txt", "$INSTDIR\\a.txt");
  s.fs.deleteFile("$INSTDIR\\old.txt");
  s.fs.delete("$INSTDIR\\old2.txt", true);
  s.fs.rmDir("$INSTDIR\\data", { recursive: true });
  s.fs.rmdir("$INSTDIR\\data2", { recursive: true, rebootOk: false });
  s.fs.rename("$INSTDIR\\a.txt", "$INSTDIR\\b.txt");
  s.fs.copyFiles("$INSTDIR\\b.txt", "$INSTDIR\\c.txt", { silent: true });
  s.fs.setFileAttributes("$INSTDIR\\c.txt", 0x80);
  s.fs.writeTextFile("$INSTDIR\\note.txt", "hello $LITERAL");
  s.ini.write("$INSTDIR\\cfg.ini", "App", "Key", "Val");
  s.ini.deleteKey("$INSTDIR\\cfg.ini", "App", "Key");
  s.ini.deleteSection("$INSTDIR\\cfg.ini", "App");
  s.ini.flush("$INSTDIR\\cfg.ini");
  s.env.pathAdd("$INSTDIR\\bin", { scope: "user", prepend: false });
  s.env.addPath("$INSTDIR\\bin2", "user", true);
  s.env.pathRemove("$INSTDIR\\bin", "user");
  s.env.removePath("$INSTDIR\\bin2", { scope: "user" });
  s.env.set("APP_HOME", "$INSTDIR", "user");
  s.reg.write("HKCU", "Software\\App", "Ver", "1.0", "sz");
  s.process.regDll("$INSTDIR\\ext.dll");
  s.process.unregDll("$INSTDIR\\ext.dll");
  s.writeUninstaller("$INSTDIR\\uninstall.exe");
  s.ui.setTheme({ colorScheme: "dark", backdrop: "acrylic", cornerPreference: "round", accentColor: null });
  s.if_(expr.fileExists("$INSTDIR\\c.txt"), (t) => t.detailPrint("exists"), (e) => e.abort("missing"));
  s.forEach("item", expr.readDir("$INSTDIR"), (b) => b.detailPrint(expr.var_("item")));
  s.while_(expr.bool(false), (b) => b.break_());
  s.tryCatch((t) => t.throw_("err"), "e", (c) => c.detailPrint(expr.var_("e")));
});

// @ts-expect-error invalid EnvScope on addPath
sb.env.addPath("$INSTDIR\\bin", "global");
// @ts-expect-error invalid ScopedCanvasBuilder method arity (target is pre-bound)
sb.ui.canvas.draw("hero", (c) => c.clear("hero", 0x000000, 0));

// ---- 4. Fluent Installer, SectionBuilder, ScreenBuilder, LayoutBuilder, ControlBuilder ----

const ctrl = new ControlBuilder("btn_ok", "accentButton")
  .bounds(0, 0, 120, 24)
  .text("OK")
  .borderRadius(6)
  .onClick((s) => s.ui.setControl("lbl", "clicked"))
  .onClickScript("ctx.detailPrint(X);", { X: 1 })
  .onChange((s) => s.ui.setNextEnabled(true))
  .onChangeScript("ctx.detailPrint('changed');");

const layout = new LayoutBuilder("column")
  .padding([12, 16])
  .gap(8)
  .row((r) => r.control("lbl", "label", (c) => c.text("Hello").height(14)).spacer(1))
  .grid(2, (g) => g.control(ctrl))
  .card((card) => card.borderRadius(8).control("hero", "canvas", (c) => c.height(60)));

const screen = new ScreenBuilder()
  .fullWindow(true)
  .header("Welcome", "Subtitle")
  .layout(layout)
  .onShow((s) => s.ui.canvas.draw("hero", (c) => c.clear(0, 0).flush()));

const sec = new SectionBuilder("Core")
  .readOnly(true)
  .inlineText("hello", "$INSTDIR\\hello.txt")
  .inlineBytes(new Uint8Array([1, 2, 3]), "$INSTDIR\\bin.dat")
  .run((b) => b.detailPrint("core"))
  .runScript("ctx.detailPrint(TAG);", { TAG: "ok" });

const fluent = new Installer("FluentTyped")
  .id("com.example.fluent-typed")
  .version("2.0.0")
  .arch("x64")
  .installDir("$LOCALAPPDATA\\FluentTyped")
  .compression({ codec: "zstd", level: 6, solid: false })
  .pe({ requestExecutionLevel: "user" })
  .ui({ colorScheme: "dark", backdrop: "mica", cornerPreference: "round" })
  .autoUninstall(true)
  .variable("MODE", "fluent")
  .section("Parent", (s) => s.section("Child", (c) => c.inlineText("x", "$INSTDIR\\x.txt")))
  .page(screen)
  .page("instFiles")
  .fn("greet", ["who"], (b) => b.detailPrint(expr.var_("who")))
  .fnScript("greetJs", "ctx.detailPrint(msg);", { params: ["msg"], bindings: { P: 1 } })
  .customInstallTypeText("Custom")
  .noCustomInstallType(false)
  .componentsOnlyOnCustom(false)
  .uninstallSteps((b) => b.fs.deleteFile("$INSTDIR\\cache.dat"))
  .callbacks({ onInit: (b) => b.detailPrint("init") });

// @ts-expect-error invalid callback slot typo on Installer.callbacks
fluent.callbacks({ onInitt: (b) => b.detailPrint("typo") });
// @ts-expect-error invalid target arch on Installer
fluent.arch("riscv64");
// @ts-expect-error invalid control kind on ControlBuilder
new ControlBuilder("bad", "carousel");

// ---- 5. CLI Bridge Functions & RsisCli ----

async function verifyCliTypes(): Promise<void> {
  const _proto: "rsis-sdk/v1" = SDK_PROTOCOL;
  const _ver: string = SDK_VERSION;
  const _bin: string = findRsisBinary();
  const _req: SdkRequest = toSdkRequest(fluent, { out: "dist/out.exe" });

  const rep: BuildJsonReport = await buildInstaller(typedInstaller, { out: "dist/typed.exe" });
  const _repProto: string | undefined = rep.protocol;
  const _warnings: string[] = rep.warnings;
  const repSync: BuildJsonReport = buildInstallerSync(fluent, { out: "dist/fluent.exe" });

  const val: ValidationReport = await validateInstaller(typedInstaller);
  const valSync: ValidationReport = validateInstallerSync(fluent);

  const ir: DumpIrReport = await dumpIr(fluent);
  const irDisasm: string = await dumpIr(fluent, { disasm: true });
  const irSync: DumpIrReport = dumpIrSync(fluent);
  const irDisasmSync: string = dumpIrSync(fluent, { disasm: true });

  const doc: DoctorReport = await doctor();
  const docSync: DoctorReport = doctorSync();
  const sch: Record<string, any> = await schema();
  const schSync: Record<string, any> = schemaSync();

  const cli = new RsisCli({ stubDir: "target/stubs" });
  const _cliBin: string = cli.binary();
  const _cliBuild: BuildJsonReport = await cli.build(fluent);
  const _cliBuildSync: BuildJsonReport = cli.buildSync(fluent);
  const _cliVal: ValidationReport = await cli.validate(fluent);
  const _cliValSync: ValidationReport = cli.validateSync(fluent);
  const _cliIr: DumpIrReport = await cli.dumpIr(fluent);
  const _cliDisasm: string = await cli.dumpIr(fluent, { disasm: true });
  const _cliIrSync: DumpIrReport = cli.dumpIrSync(fluent);
  const _cliDisasmSync: string = cli.dumpIrSync(fluent, { disasm: true });
  const _cliDoc: DoctorReport = await cli.doctor();
  const _cliDocSync: DoctorReport = cli.doctorSync();
  const _cliSch: Record<string, any> = await cli.schema();
  const _cliSchSync: Record<string, any> = cli.schemaSync();

  const err = new RsisSdkError("boom", { diagnostics: [{ path: "name", message: "empty" }], exitCode: 1 });
  const _errDiags = err.diagnostics;

  void [
    _proto, _ver, _bin, _req, _repProto, _warnings, repSync, val, valSync, ir, irDisasm,
    irSync, irDisasmSync, doc, docSync, sch, schSync, _cliBin, _cliBuild,
    _cliBuildSync, _cliVal, _cliValSync, _cliIr, _cliDisasm, _cliIrSync,
    _cliDisasmSync, _cliDoc, _cliDocSync, _cliSch, _cliSchSync, _errDiags,
  ];
}

void [
  blk1, blk2, _norm, _p1, _p2, _e1, _c1, _node, _lit, _isNode, _exists,
  _dirExists, _size, _full, _txt, _entries, _ini, _chain, _sig, _list, _map,
  _isSb, stmts, sec, verifyCliTypes,
];

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  SDK_PROTOCOL,
  RsisSdkError,
  RsisCli,
  defineInstaller,
  defineSection,
  definePage,
  defineScreen,
  defineLanguage,
  scriptBlock,
  normalizeSpec,
  expr,
  toExpr,
  toPathExpr,
  ScriptBuilder,
  script,
  Installer,
  ControlBuilder,
  LayoutBuilder,
  ScreenBuilder,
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
} from "../index.mjs";

const RSIS_BIN = process.env.RSIS_BIN || path.resolve(import.meta.dirname, "..", "..", "..", "target", "debug", "rsis.exe");
const STUBS_DIR = process.env.RSIS_STUBS_DIR || path.resolve(import.meta.dirname, "..", "..", "..", "target", "stubs");

test("declarative helpers preserve config and normalizeSpec serializes JS functions without mutation", () => {
  const lang = defineLanguage({ langId: 1033, name: "English" });
  const sec = defineSection({
    name: "Core",
    files: [{ inlineText: "hi", dest: "$INSTDIR\\hi.txt" }],
    run(ctx) {
      ctx.detailPrint("section");
    },
    children: [],
  });
  const screen = defineScreen({
    fullWindow: true,
    pre(ctx) {
      ctx.detailPrint("pre");
    },
    show(ctx) {
      ctx.detailPrint("show");
    },
    leave(ctx) {
      ctx.detailPrint("leave");
    },
    controls: [
      {
        id: "btn",
        kind: "button",
        text: "Go",
        onClick(ctx) {
          ctx.ui.setControl("lbl", "clicked");
        },
        onChange: (ctx) => ctx.ui.setNextEnabled(true),
      },
    ],
    layout: {
      type: "column",
      gap: 8,
      children: [
        {
          type: "row",
          children: [
            {
              id: "nested_btn",
              kind: "accentButton",
              text: "Nested",
              onClick: (ctx) => ctx.detailPrint("nested"),
            },
          ],
        },
      ],
    },
  });
  const inst = defineInstaller({
    name: "TestApp",
    version: "1.2.3",
    languages: [lang],
    run: (ctx) => ctx.detailPrint("top"),
    callbacks: {
      onInit: (ctx) => ctx.detailPrint("init"),
      onGuiEnd: null,
    },
    uninstallCallbacks: {
      onInit: (ctx) => ctx.detailPrint("uninit"),
    },
    uninstall: {
      run: (ctx) => ctx.detailPrint("uninstall"),
      sections: [
        {
          name: "Clean",
          run: (ctx) => ctx.detailPrint("clean"),
        },
      ],
    },
    functions: {
      helper: (ctx, a) => ctx.detailPrint(a),
      astFn: script((s) => s.detailPrint("ast")),
      metaFn: {
        params: ["x"],
        body: (ctx, x) => ctx.detailPrint(x),
      },
    },
    uninstallFunctions: [
      {
        name: "bye",
        params: ["p"],
        body: (ctx, p) => ctx.detailPrint(p),
      },
    ],
    ui: {
      pages: [definePage({ kind: "welcome" }), screen, { kind: "instFiles" }],
    },
    sections: [
      sec,
      {
        name: "Group",
        group: true,
        children: [
          {
            name: "Sub",
            run: (ctx) => ctx.detailPrint("sub"),
          },
        ],
      },
    ],
  });

  // Original caller object must not be mutated.
  assert.equal(typeof inst.run, "function");
  assert.equal(typeof inst.sections[0].run, "function");

  const norm = normalizeSpec(inst);
  assert.equal(norm.schemaVersion, 1);
  assert.match(norm.run.$script, /detailPrint\("top"\)/);
  assert.match(norm.callbacks.onInit.$script, /detailPrint\("init"\)/);
  assert.equal("onGuiEnd" in norm.callbacks, false);
  assert.match(norm.uninstallCallbacks.onInit.$script, /detailPrint\("uninit"\)/);
  assert.match(norm.uninstall.run.$script, /detailPrint\("uninstall"\)/);
  assert.match(norm.uninstall.sections[0].run.$script, /detailPrint\("clean"\)/);
  assert.match(norm.sections[0].run.$script, /detailPrint\("section"\)/);
  assert.match(norm.sections[1].children[0].run.$script, /detailPrint\("sub"\)/);

  // Page pre/show/leave mapped to onCreate/onShow/onLeave.
  const normScreen = norm.ui.pages[1];
  assert.equal("pre" in normScreen, false);
  assert.equal("show" in normScreen, false);
  assert.equal("leave" in normScreen, false);
  assert.match(normScreen.onCreate.$script, /detailPrint\("pre"\)/);
  assert.match(normScreen.onShow.$script, /detailPrint\("show"\)/);
  assert.match(normScreen.onLeave.$script, /detailPrint\("leave"\)/);
  assert.match(normScreen.controls[0].onClick.$script, /clicked/);
  assert.match(normScreen.controls[0].onChange.$script, /setNextEnabled/);
  assert.match(normScreen.layout.children[0].children[0].onClick.$script, /nested/);

  // Functions object map + array shapes.
  assert.match(norm.functions.helper.$script, /detailPrint\(a\)/);
  assert.equal(Array.isArray(norm.functions.astFn), true);
  assert.match(norm.functions.metaFn.body.$script, /detailPrint\(x\)/);
  assert.match(norm.uninstallFunctions[0].body.$script, /detailPrint\(p\)/);
});

test("scriptBlock captures bindings and optional params", () => {
  const b1 = scriptBlock((ctx) => ctx.detailPrint(APP_TITLE), { APP_TITLE: "Demo" });
  assert.equal(typeof b1.$script, "string");
  assert.deepEqual(b1.bindings, { APP_TITLE: "Demo" });
  assert.equal("params" in b1, false);

  const b2 = scriptBlock("ctx.detailPrint(msg);", {
    params: ["msg"],
    bindings: { PREFIX: "Hi" },
  });
  assert.equal(b2.$script, "ctx.detailPrint(msg);");
  assert.deepEqual(b2.params, ["msg"]);
  assert.deepEqual(b2.bindings, { PREFIX: "Hi" });

  // Literal user binding named `params` with non-array value stays as binding.
  const b3 = scriptBlock("ctx.detailPrint(params);", { params: "literal-val" });
  assert.deepEqual(b3.bindings, { params: "literal-val" });
});

test("expr constructors and fluent operators emit canonical rsis-sdk/v1 AST", () => {
  assert.deepEqual(expr.null_().toJson(), { type: "null" });
  assert.deepEqual(expr.bool(true).toJson(), { type: "bool", value: true });
  assert.deepEqual(expr.int(42).toJson(), { type: "int", value: 42 });
  assert.deepEqual(expr.str("abc").toJson(), { type: "str", value: "abc" });
  assert.deepEqual(expr.template("$INSTDIR\\app").toJson(), { type: "template", value: "$INSTDIR\\app" });
  assert.deepEqual(expr.var_("FOO").toJson(), { type: "var", name: "FOO" });
  assert.deepEqual(expr.builtin("instDir").toJson(), { type: "builtin", id: "instDir" });
  assert.deepEqual(expr.knownFolder("localAppData").toJson(), { type: "knownFolder", id: "localAppData" });
  assert.deepEqual(expr.langStr("TITLE").toJson(), { type: "langStr", name: "TITLE" });
  assert.deepEqual(expr.isAdmin().toJson(), { type: "isAdmin" });
  assert.deepEqual(expr.isWow64().toJson(), { type: "isWow64" });
  assert.deepEqual(expr.winVer("build").toJson(), { type: "getWinVer", field: "build" });
  assert.deepEqual(expr.osVersion().toJson(), { type: "getOsVersion" });
  assert.deepEqual(expr.fileExists("a").toJson(), { type: "fileExists", path: { type: "str", value: "a" } });
  assert.deepEqual(expr.dirExists("d").toJson(), { type: "dirExists", path: { type: "str", value: "d" } });
  assert.deepEqual(expr.fileSize("f").toJson(), { type: "getFileSize", path: { type: "str", value: "f" } });
  assert.deepEqual(expr.fullPath("f", true).toJson(), {
    type: "getFullPath",
    path: { type: "str", value: "f" },
    shortName: true,
  });
  assert.deepEqual(expr.readTextFile("f").toJson(), { type: "readTextFile", path: { type: "str", value: "f" } });
  assert.deepEqual(expr.readDir("d").toJson(), { type: "readDir", path: { type: "str", value: "d" } });
  assert.deepEqual(expr.getEnv("PATH").toJson(), { type: "getEnv", name: { type: "str", value: "PATH" } });
  assert.deepEqual(expr.expandEnv("%TEMP%").toJson(), { type: "expandEnv", input: { type: "str", value: "%TEMP%" } });
  assert.deepEqual(expr.regReadStr("HKCU", "Software\\X", "V").toJson(), {
    type: "regRead",
    root: "HKCU",
    subkey: { type: "str", value: "Software\\X" },
    name: { type: "str", value: "V" },
    asDword: false,
  });
  assert.deepEqual(expr.regReadDword("HKCU", "Software\\X", "N").toJson().asDword, true);
  assert.deepEqual(expr.iniRead("a.ini", "S", "K").toJson().type, "iniRead");
  assert.deepEqual(expr.processRunning("app.exe").toJson().type, "processRunning");
  assert.deepEqual(expr.uiGetControl("id").toJson().type, "uiGetControl");
  assert.deepEqual(expr.uiGetState("chk").toJson().action, 2);
  assert.deepEqual(expr.uiGetSelection("cmb").toJson().action, 7);
  assert.deepEqual(expr.uiSendMessage("h", 0x10, 1, 2).toJson(), {
    type: "uiSendMessage",
    target: { type: "str", value: "h" },
    msg: { type: "int", value: 16 },
    wParam: { type: "int", value: 1 },
    lParam: { type: "int", value: 2 },
  });
  assert.deepEqual(expr.verifySignature("app.exe", { matchSelf: true, requireTimestamp: true }).toJson(), {
    type: "verifySignature",
    path: { type: "str", value: "app.exe" },
    matchSelf: true,
    spkiSha256: [],
    thumbprints: [],
    requireTimestamp: true,
  });
  assert.equal(expr.signerSpki("app.exe").toJson().type, "getSignerPublicKeyHash");
  assert.equal(expr.signerThumbprint("app.exe").toJson().type, "getSignerThumbprint");
  assert.equal(expr.installerIdentity("app.exe").toJson().type, "getInstallerIdentity");

  // Chained binary/string/list ops.
  const chain = expr.var_("NAME").trim().upper().contains("RSIS").and(expr.int(10).add(5).ge(15)).or(expr.bool(false).not());
  assert.equal(chain.toJson().type, "binary");
  assert.equal(chain.toJson().op, "or");

  assert.equal(expr.str("a").concat("b", "c").toJson().op, "concat");
  assert.equal(expr.str("a,b").split(",").join(";").toJson().op, "join");
  assert.equal(expr.str("hi").replace("h", "b").lower().len().toJson().op, "len");
  assert.deepEqual(expr.list([1, "two"]).toJson(), {
    type: "list",
    items: [{ type: "int", value: 1 }, { type: "str", value: "two" }],
  });
  assert.deepEqual(expr.map({ k: 1 }).toJson(), {
    type: "map",
    entries: { k: { type: "int", value: 1 } },
  });
});

test("ScriptBuilder emits all 10 canvas ops (with float-as-string rule), theme sentinels, control states, and control flow", () => {
  const stmts = script((s) => {
    // All 10 canvas ops (0..=9)
    s.ui.canvas
      .clear("c", 0x000000, 0)
      .ui.canvas.fillRect("c", 0, 0, 100, 50, 0x112233, 8, 0.5)
      .ui.canvas.strokeRect("c", 1, 1, -1, -1, 0x93c5fd, 1.5, 10, 0.35)
      .ui.canvas.fillGradient("c", 0, 0, 0, 0, 0x1e3a8a, 0x6d28d9, 20, 12)
      .ui.canvas.fillCircle("c", 50, 50, 12.5, 0x38bdf8, 0.22)
      .ui.canvas.strokeCircle("c", 50, 50, 12, 0xffffff, 2.25, 0.9)
      .ui.canvas.drawLine("c", 0, 0, 100, 20, 0x60a5fa, 1.75, 0.65)
      .ui.canvas.drawText("c", "Hello", 10, 10, 200, 30, 0xffffff, {
        fontSize: 18,
        bold: true,
        fontName: "Segoe UI",
        align: "center",
      })
      .ui.canvas.drawImage("c", "logo.png", 4, 4, 24, 24, 0.8)
      .ui.canvas.flush("c");

    // Theme sentinels
    s.ui.setTheme({ colorScheme: "dark" }); // accentColor omitted -> -2
    s.ui.setTheme({ accentColor: null }); // reset -> -1
    s.ui.setTheme({ colorScheme: "light", backdrop: "mica", cornerPreference: "round", accentColor: 0x3b82f6 });

    // Control states 0..=15
    s.ui.setControlEnabled("x", true);
    s.ui.setControlVisible("x", false);
    s.ui.getControlState("x", "st");
    s.ui.setControlState("x", true);
    s.ui.setControlColors("x", 0xffffff, "transparent");
    s.ui.setControlFont("x", "Segoe UI", 10, 700);
    s.ui.addControlItem("x", "item");
    s.ui.getControlSelection("x", "sel");
    s.ui.setControlImage("x", "logo.png");
    s.ui.getControlText("x", "txt");
    s.ui.setControlText("x", "hi");
    s.ui.setControlBounds("x", 1, 2, 3, 4, true);
    s.ui.setControlPlaceholder("x", "ph");
    s.ui.setControlProgress("x", 50, 100);
    s.ui.setControlMarquee("x", true, 24);
    s.ui.setControlTooltip("x", "tip");

    // Wizard buttons + runBackground
    s.ui.setNextText("Go");
    s.ui.setBackEnabled(false);
    s.ui.setCancelVisible(true);
    s.ui.runBackground("workerFn", "doneFn");

    // Namespaces & control flow
    s.fs.createDir(expr.template("$INSTDIR\\sub"));
    s.fs.writeTextFile(expr.template("$INSTDIR\\note.txt"), "ok");
    s.reg.writeStr("HKCU", "Software\\Test", "Key", "Val");
    s.reg.writeDword("HKCU", "Software\\Test", "Num", 7);
    s.ini.write(expr.template("$INSTDIR\\cfg.ini"), "App", "Mode", "ast");
    s.env.set("MY_VAR", "1", "user");
    s.process.kill("noop.exe");
    s.nsDialogs.create(true, "dlg");
    s.startMenu.init(["App"], "sm");
    s.langDll.dialog(["en"], "lang");
    s.userInfo.getAccountType("acct");
    s.let_("count", 0);
    s.if_(expr.var_("count").eq(0), (t) => t.set("count", 1), (e) => e.set("count", 2));
    s.forEach("item", ["a", "b"], (b) => b.detailPrint(expr.var_("item")));
    s.while_(expr.var_("count").lt(2), (b) => b.set("count", expr.var_("count").add(1)));
    s.tryCatch((t) => t.throw_("boom"), "err", (c) => c.detailPrint(expr.var_("err")));
    s.exec("cmd.exe /c echo hi", { exitCodeVar: "rc" });
    s.shellExec("open", "https://example.com");
    s.sleep(10);
    s.writeUninstaller(expr.template("$INSTDIR\\uninstall.exe"));
    s.assert_(expr.bool(true), "ok");
    s.call("helper", [1]);
    s.ret();
  });

  // Verify canvas ops 0..=9 sequence & float-as-string rule
  const canvasStmts = stmts.filter((st) => st.type === "uiCanvas");
  assert.deepEqual(
    canvasStmts.map((c) => c.op),
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  );
  // op 1 fillRect alpha = 0.5 -> str "0.5", radius = 8 -> int 8
  assert.deepEqual(canvasStmts[1].args[5], { type: "int", value: 8 });
  assert.deepEqual(canvasStmts[1].args[6], { type: "str", value: "0.5" });
  // op 2 strokeRect strokeWidth = 1.5 -> str "1.5"
  assert.deepEqual(canvasStmts[2].args[5], { type: "str", value: "1.5" });
  // op 7 drawText options object
  assert.deepEqual(canvasStmts[7].args[6], { type: "int", value: 18 });
  assert.deepEqual(canvasStmts[7].args[7], { type: "bool", value: true });
  assert.deepEqual(canvasStmts[7].args[8], { type: "str", value: "Segoe UI" });
  assert.deepEqual(canvasStmts[7].args[9], { type: "str", value: "center" });

  // Theme sentinels
  const themes = stmts.filter((st) => st.type === "uiSetTheme");
  assert.deepEqual(themes[0].accentColor, { type: "int", value: -2 });
  assert.deepEqual(themes[1].accentColor, { type: "int", value: -1 });
  assert.deepEqual(themes[2].accentColor, { type: "int", value: 0x3b82f6 });

  // Control states 0..=15
  const ctrlStates = stmts.filter((st) => st.type === "uiControlState");
  assert.deepEqual(
    ctrlStates.map((c) => c.action),
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  );
  assert.equal(ctrlStates[4].args[1].value, -1); // "transparent" -> -1
  assert.equal(ctrlStates[2].resultVar, "st");

  // RawScript helper
  const sb = new ScriptBuilder();
  const blk = sb.rawScript("ctx.detailPrint(X);", { X: 1 });
  assert.deepEqual(blk, { $script: "ctx.detailPrint(X);", bindings: { X: 1 } });
});

test("toPathExpr and expr.path auto-template $-strings while preserving explicit literals and AST nodes", () => {
  assert.deepEqual(toPathExpr("$INSTDIR\\config.ini"), { type: "template", value: "$INSTDIR\\config.ini" });
  assert.deepEqual(toPathExpr("plain\\config.ini"), { type: "str", value: "plain\\config.ini" });
  assert.deepEqual(toPathExpr(expr.str("$LITERAL")), { type: "str", value: "$LITERAL" });
  assert.deepEqual(toPathExpr(expr.var_("OUT_PATH")), { type: "var", name: "OUT_PATH" });
  const raw = { type: "builtin", id: "instDir" };
  assert.equal(toPathExpr(raw), raw);

  assert.deepEqual(expr.path("$LOCALAPPDATA\\App").toJson(), { type: "template", value: "$LOCALAPPDATA\\App" });
  assert.deepEqual(expr.path("relative.txt").toJson(), { type: "str", value: "relative.txt" });
  const lit = expr.str("$LITERAL");
  assert.equal(expr.path(lit), lit);

  // expr path helpers auto-template `$`-strings and preserve explicit expr.str().
  assert.deepEqual(expr.fileExists("$INSTDIR\\a.txt").toJson().path, { type: "template", value: "$INSTDIR\\a.txt" });
  assert.deepEqual(expr.fileExists(expr.str("$LIT")).toJson().path, { type: "str", value: "$LIT" });
  assert.deepEqual(expr.dirExists("$INSTDIR\\data").toJson().path, { type: "template", value: "$INSTDIR\\data" });
  assert.deepEqual(expr.fileSize("$INSTDIR\\a.txt").toJson().path, { type: "template", value: "$INSTDIR\\a.txt" });
  assert.deepEqual(expr.fullPath("$INSTDIR\\a.txt").toJson().path, { type: "template", value: "$INSTDIR\\a.txt" });
  assert.deepEqual(expr.readTextFile("$INSTDIR\\a.txt").toJson().path, { type: "template", value: "$INSTDIR\\a.txt" });
  assert.deepEqual(expr.readDir("$INSTDIR\\data").toJson().path, { type: "template", value: "$INSTDIR\\data" });
  assert.deepEqual(expr.iniRead("$INSTDIR\\cfg.ini", "App", "Key").toJson().file, {
    type: "template",
    value: "$INSTDIR\\cfg.ini",
  });

  // ScriptBuilder path-taking methods auto-template `$`-strings; writeTextFile content stays literal.
  const stmts = script((s) => {
    s.fs.setOutDir("$INSTDIR");
    s.fs.createDir("$INSTDIR\\a");
    s.fs.mkdir("$INSTDIR\\b");
    s.fs.extractFile("assets/a.txt", "$INSTDIR\\a.txt");
    s.fs.deleteFile("$INSTDIR\\old.txt");
    s.fs.delete("$INSTDIR\\old2.txt");
    s.fs.rmDir("$INSTDIR\\data", { recursive: true });
    s.fs.rmdir("$INSTDIR\\data2", { recursive: true });
    s.fs.rename("$INSTDIR\\a.txt", "$INSTDIR\\b.txt");
    s.fs.copyFiles("$INSTDIR\\b.txt", "$INSTDIR\\c.txt");
    s.fs.setFileAttributes("$INSTDIR\\c.txt", 0x80);
    s.fs.writeTextFile("$INSTDIR\\note.txt", "literal $DOLLAR");
    s.ini.write("$INSTDIR\\cfg.ini", "App", "K", "V");
    s.ini.deleteKey("$INSTDIR\\cfg.ini", "App", "K");
    s.ini.deleteSection("$INSTDIR\\cfg.ini", "App");
    s.ini.flush("$INSTDIR\\cfg.ini");
    s.env.addPath("$INSTDIR\\bin", "user");
    s.env.pathAdd("$INSTDIR\\bin2", { scope: "user", prepend: true });
    s.env.removePath("$INSTDIR\\bin", "user");
    s.env.pathRemove("$INSTDIR\\bin2", { scope: "user" });
    s.process.regDll("$INSTDIR\\ext.dll");
    s.process.unregDll("$INSTDIR\\ext.dll");
    s.writeUninstaller("$INSTDIR\\uninstall.exe");
    s.fs.deleteFile(expr.str("$LITERAL_FILE"));
    s.fs.setOutDir("plain_dir");
  });

  assert.equal(stmts[0].path.type, "template");
  assert.equal(stmts[1].path.type, "template");
  assert.equal(stmts[2].path.type, "template");
  assert.equal(stmts[3].dest.type, "template");
  assert.equal(stmts[4].path.type, "template");
  assert.equal(stmts[5].path.type, "template");
  assert.equal(stmts[6].path.type, "template");
  assert.equal(stmts[7].path.type, "template");
  assert.equal(stmts[8].source.type, "template");
  assert.equal(stmts[8].dest.type, "template");
  assert.equal(stmts[9].source.type, "template");
  assert.equal(stmts[9].dest.type, "template");
  assert.equal(stmts[10].path.type, "template");
  assert.deepEqual(stmts[11].path, { type: "template", value: "$INSTDIR\\note.txt" });
  assert.deepEqual(stmts[11].content, { type: "str", value: "literal $DOLLAR" });
  assert.equal(stmts[12].file.type, "template");
  assert.equal(stmts[13].file.type, "template");
  assert.equal(stmts[14].file.type, "template");
  assert.equal(stmts[15].file.type, "template");
  assert.equal(stmts[16].dir.type, "template");
  assert.equal(stmts[17].dir.type, "template");
  assert.equal(stmts[18].dir.type, "template");
  assert.equal(stmts[19].dir.type, "template");
  assert.equal(stmts[20].path.type, "template");
  assert.equal(stmts[21].path.type, "template");
  assert.equal(stmts[22].path.type, "template");
  assert.deepEqual(stmts[23].path, { type: "str", value: "$LITERAL_FILE" });
  assert.deepEqual(stmts[24].path, { type: "str", value: "plain_dir" });
});

test("canvas.target(id) and canvas.draw(id, fn) emit target-bound chainable canvas ops", () => {
  const sb = new ScriptBuilder();
  const scoped = sb.ui.canvas.target("hero");
  const chained = scoped
    .clear(0x000000, 0)
    .fillRect(0, 0, 100, 40, 0x112233, 6, 0.5)
    .strokeRect(1, 1, 98, 38, 0xffffff, 1.5, 6, 0.35)
    .fillGradient(0, 0, 0, 0, 0x065f46, 0x0f766e, 20, 12)
    .fillCircle(50, 20, 12.5, 0x34d399, 0.25)
    .strokeCircle(50, 20, 12, 0xffffff, 2.25, 0.9)
    .drawLine(0, 39, 100, 39, 0x6ee7b7, 1.75, 0.65)
    .drawText("Hero", 10, 8, 80, 24, 0xffffff, { fontSize: 16, bold: true, align: "center" })
    .drawImage("logo.png", 4, 4, 16, 16, 0.8)
    .flush();
  assert.equal(chained, scoped);

  const afterDraw = sb.ui.canvas.draw("badge", (c) => {
    c.clear(0x112233, 1).fillCircle(8, 8, 6, 0x10b981, 0.9).flush();
  });
  assert.equal(afterDraw, sb);

  const all = sb.toStmts();
  assert.deepEqual(
    all.slice(0, 10).map((st) => st.op),
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  );
  assert.ok(all.slice(0, 10).every((st) => st.target.value === "hero"));
  assert.deepEqual(all[1].args[6], { type: "str", value: "0.5" });
  assert.deepEqual(all[2].args[5], { type: "str", value: "1.5" });
  assert.deepEqual(
    all.slice(10).map((st) => st.op),
    [0, 4, 9],
  );
  assert.ok(all.slice(10).every((st) => st.target.value === "badge"));

  assert.throws(() => sb.ui.canvas.draw("badge", /** @type {any} */ ("not-a-fn")), TypeError);
});

test("fluent Installer, SectionBuilder, ScreenBuilder, LayoutBuilder, and ControlBuilder compose cleanly", () => {
  const inst = new Installer("FluentApp")
    .id("com.example.fluent")
    .version("2.1.0")
    .publisher("Example Org")
    .arch("x64")
    .installDir("$LOCALAPPDATA\\FluentApp")
    .compression({ codec: "zstd", level: 6 })
    .pe({ requestExecutionLevel: "user" })
    .ui({ colorScheme: "dark", backdrop: "mica", cornerPreference: "round" })
    .upgrade({ mode: "reinstall", verifyPublisher: true })
    .arp({ enabled: true, registryRoot: "HKCU" })
    .autoUninstall(true)
    .variable("CHANNEL", "stable")
    .section("Core", (s) =>
      s
        .readOnly(true)
        .inlineText("fluent\n", "$INSTDIR\\app.txt")
        .run((b) => b.detailPrint("installing core")),
    )
    .screen((p) =>
      p
        .fullWindow(true)
        .layout(
          new LayoutBuilder("column")
            .padding(12)
            .gap(8)
            .control(new ControlBuilder("hero", "canvas").height(50))
            .spacer(1),
        )
        .onShow((b) => b.ui.canvas.clear("hero", 0x000000, 0).ui.canvas.flush("hero")),
    )
    .page(new ScreenBuilder("instFiles"))
    .callbacks({
      onInit: (b) => b.detailPrint("hello"),
    });

  const req = inst.toRequest({ out: "dist/fluent.exe" });
  assert.equal(req.protocol, SDK_PROTOCOL);
  assert.equal(req.sdk.language, "ts");
  assert.equal(req.options.out, "dist/fluent.exe");
  assert.equal(req.spec.id, "com.example.fluent");
  assert.equal(req.spec.ui.pages[0].kind, "nativeCustom");
  assert.equal(req.spec.ui.pages[1].kind, "instFiles");
});

test("findRsisBinary respects exact PROTOCOL.md priority order", () => {
  const prevBin = process.env.RSIS_BIN;
  const prevExe = process.env.RSIS_EXECUTABLE;
  try {
    process.env.RSIS_BIN = "from-bin.exe";
    process.env.RSIS_EXECUTABLE = "from-exe.exe";
    assert.equal(findRsisBinary("explicit.exe"), "explicit.exe");
    assert.equal(findRsisBinary(), "from-bin.exe");
    delete process.env.RSIS_BIN;
    assert.equal(findRsisBinary(), "from-exe.exe");
    delete process.env.RSIS_EXECUTABLE;
    assert.equal(findRsisBinary(), process.platform === "win32" ? "rsis.exe" : "rsis");
  } finally {
    if (prevBin === undefined) delete process.env.RSIS_BIN;
    else process.env.RSIS_BIN = prevBin;
    if (prevExe === undefined) delete process.env.RSIS_EXECUTABLE;
    else process.env.RSIS_EXECUTABLE = prevExe;
  }
});

test("live RSIS CLI bridge: doctor, schema, validate, dumpIr, build (async + sync), and error diagnostics", async () => {
  const doc = await doctor({ rsisPath: RSIS_BIN, stubDir: STUBS_DIR });
  assert.equal(doc.ok, true);
  assert.equal(doc.protocol, SDK_PROTOCOL);
  assert.ok(doc.availableStubs.includes("zstd-x64.exe"));

  const docSync = doctorSync({ rsisPath: RSIS_BIN, stubDir: STUBS_DIR });
  assert.equal(docSync.ok, true);

  const jsonSchema = await schema({ rsisPath: RSIS_BIN });
  assert.equal(typeof jsonSchema, "object");
  assert.ok(jsonSchema.$schema || jsonSchema.properties || jsonSchema.title);

  const inst = new Installer("SdkUnitTest")
    .id("com.example.sdk-unit-test")
    .version("0.1.0")
    .publisher("RSIS Tests")
    .arch("x64")
    .installDir("$LOCALAPPDATA\\SdkUnitTest")
    .pe({ requestExecutionLevel: "user" })
    .autoUninstall(true)
    .section("Core", (s) =>
      s
        .inlineText("sdk-unit-ok\n", "$INSTDIR\\ok.txt")
        .run((b) =>
          b.ini.write(expr.template("$INSTDIR\\config.ini"), "Test", "Source", "ScriptBuilder"),
        ),
    )
    .section("JsHook", (s) =>
      s.runScript(function (ctx) {
        ctx.ini.write(`${ctx.instDir}\\config.ini`, "Test", "JsHook", TAG);
      }, { TAG: "bound-ok" }),
    );

  // validate (async + sync)
  const valOk = await validateInstaller(inst, { rsisPath: RSIS_BIN });
  assert.equal(valOk.ok, true);
  assert.deepEqual(valOk.diagnostics, []);
  assert.equal(validateInstallerSync(inst, { rsisPath: RSIS_BIN }).ok, true);

  // invalid spec produces diagnostics
  const valBad = await validateInstaller({ name: "" }, { rsisPath: RSIS_BIN });
  assert.equal(valBad.ok, false);
  assert.ok(valBad.diagnostics.length > 0);

  // dumpIr (JSON + disasm)
  const ir = await dumpIr(inst, { rsisPath: RSIS_BIN });
  assert.equal(ir.protocol, SDK_PROTOCOL);
  assert.equal(ir.frontend, "sdk:ts");
  assert.ok(ir.install_manifest);

  const disasm = dumpIrSync(inst, { rsisPath: RSIS_BIN, disasm: true });
  assert.equal(typeof disasm, "string");
  assert.ok(disasm.length > 0);

  // build (async + sync) into temp dir
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rsis-ts-sdk-test-"));
  try {
    const outAsync = path.join(tmpDir, "async-setup.exe");
    const outSync = path.join(tmpDir, "sync-setup.exe");
    const cli = new RsisCli({ rsisPath: RSIS_BIN, stubDir: STUBS_DIR });

    const repAsync = await cli.build(inst, { out: outAsync });
    assert.equal(repAsync.ok, true);
    assert.equal(repAsync.frontend, "sdk:ts");
    assert.ok(fs.existsSync(outAsync));
    assert.ok(fs.statSync(outAsync).size > 0);

    const repSync = cli.buildSync(inst, { out: outSync });
    assert.equal(repSync.ok, true);
    assert.ok(fs.existsSync(outSync));

    // Failing build throws RsisSdkError with diagnostics
    await assert.rejects(
      () => buildInstaller({ name: "" }, { rsisPath: RSIS_BIN, stubDir: STUBS_DIR, out: path.join(tmpDir, "bad.exe") }),
      (err) => {
        assert.ok(err instanceof RsisSdkError);
        assert.ok(Array.isArray(err.diagnostics) && err.diagnostics.length > 0);
        return true;
      },
    );

    // Sync builder convenience
    const repDirect = buildInstallerSync(
      defineInstaller({
        name: "DirectSync",
        version: "1.0.0",
        installDir: "$LOCALAPPDATA\\DirectSync",
        pe: { requestExecutionLevel: "user" },
        sections: [{ name: "Main", files: [{ inlineText: "direct", dest: "$INSTDIR\\d.txt" }] }],
      }),
      { rsisPath: RSIS_BIN, stubDir: STUBS_DIR, out: path.join(tmpDir, "direct.exe") },
    );
    assert.equal(repDirect.ok, true);

    // ui.pages without `instFiles` surfaces a warning in BuildJsonReport.warnings
    const repNoInstFiles = await buildInstaller(
      defineInstaller({
        name: "NoInstFilesWarn",
        version: "1.0.0",
        installDir: "$LOCALAPPDATA\\NoInstFilesWarn",
        pe: { requestExecutionLevel: "user" },
        ui: {
          pages: [{ kind: "welcome" }],
        },
        sections: [{ name: "Main", files: [{ inlineText: "x", dest: "$INSTDIR\\x.txt" }] }],
      }),
      { rsisPath: RSIS_BIN, stubDir: STUBS_DIR, out: path.join(tmpDir, "no-instfiles.exe") },
    );
    assert.equal(repNoInstFiles.ok, true);
    assert.ok(
      repNoInstFiles.warnings.some((w) => /instFiles/i.test(w)),
      `Expected missing-instFiles warning, got: ${JSON.stringify(repNoInstFiles.warnings)}`,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("regression: toExpr rejects unknown type passthrough, bigint overflow, NaN; Installer rejects mixed steps/$script and bare params fn", () => {
  // Plain object with arbitrary string `type` must become map expr, not raw AST passthrough
  const plainObj = toExpr({ type: "release", name: "app" });
  assert.equal(plainObj.type, "map");
  assert.deepEqual(plainObj.entries.type, { type: "str", value: "release" });
  assert.deepEqual(plainObj.entries.name, { type: "str", value: "app" });

  // Unsafe bigint, fractional float, & non-finite int must throw RangeError
  assert.throws(() => toExpr(9007199254740993n), RangeError);
  assert.throws(() => expr.int(9007199254740993n), RangeError);
  assert.throws(() => expr.int(1.9), RangeError);
  assert.throws(() => expr.int(Number.NaN), RangeError);
  assert.throws(() => expr.int(Number.POSITIVE_INFINITY), RangeError);

  // SYN-SDKTS-01: Unified InstallContext-aligned arg order for reg.write & env.* + runtime guard
  const unifiedStmts = script((s) => {
    s.reg.write("HKCU", "Software\\App", "Ver", "1.0", "sz");
    s.reg.write("HKCU", "Software\\App", "Count", 7, "dword");
    s.env.set("APP_HOME", "$INSTDIR", "user");
    s.env.set("APP_DEFAULT", "1");
    s.env.delete("OLD_VAR", { scope: "machine" });
    s.env.pathAdd("$INSTDIR\\bin", { scope: "user", prepend: true });
    s.env.pathRemove("$INSTDIR\\bin", "user");
  });
  assert.deepEqual(unifiedStmts[0], {
    type: "regWrite",
    root: "HKCU",
    subkey: { type: "str", value: "Software\\App" },
    name: { type: "str", value: "Ver" },
    kind: "sz",
    value: { type: "str", value: "1.0" },
  });
  assert.equal(unifiedStmts[1].kind, "dword");
  assert.equal(unifiedStmts[1].value.value, 7);
  assert.equal(unifiedStmts[2].scope, "user");
  assert.equal(unifiedStmts[2].name.value, "APP_HOME");
  assert.equal(unifiedStmts[3].scope, "user");
  assert.equal(unifiedStmts[4].scope, "machine");
  assert.equal(unifiedStmts[5].prepend, true);
  assert.throws(() => new ScriptBuilder().env.set("user", "MY_VAR", "1"), RangeError);
  assert.throws(() => new ScriptBuilder().reg.write("HKCU", "Sub", "N", "sz", "1.0"), RangeError);

  // SYN-SDKTS-02: new Installer root setters, uninstallSteps, inlineBase64, strictEq
  const extraInst = new Installer("ExtraSetters")
    .customInstallTypeText("Custom Setup")
    .noCustomInstallType(true)
    .componentsOnlyOnCustom(true)
    .inlineBase64("UlNJUw==", "$INSTDIR\\stamp.bin")
    .uninstallSteps((b) => b.fs.deleteFile("$INSTDIR\\stamp.bin"))
    .toSpec();
  assert.equal(extraInst.customInstallTypeText, "Custom Setup");
  assert.equal(extraInst.noCustomInstallType, true);
  assert.equal(extraInst.componentsOnlyOnCustom, true);
  assert.equal(extraInst.files[0].inlineBase64, "UlNJUw==");
  assert.equal(extraInst.uninstall.steps[0].type, "deleteFile");
  assert.equal(expr.var_("X").strictEq(1).toJson().op, "strictEq");

  // Mixing steps and $script must throw
  assert.throws(() => {
    new Installer("Mix1")
      .run((b) => b.detailPrint("a"))
      .runScript("ctx.ui.detailPrint('b');");
  }, /Cannot assign \$script/);
  assert.throws(() => {
    new Installer("Mix2")
      .runScript("ctx.ui.detailPrint('a');")
      .run((b) => b.detailPrint("b"));
  }, /Cannot mix/);
  assert.throws(() => {
    new Installer("MixSec").section("S", (s) =>
      s.run([/** @type {any} */ ({ $script: "ctx.ui.detailPrint('a');" })]),
    );
  }, /Cannot mix \$script/);

  // Installer.fn with bare string parameter array and omitted handler must throw
  assert.throws(() => {
    new Installer("BadFn").fn("foo", ["a", "b"]);
  }, TypeError);

  // rawScript returns standalone $script block without mutating ScriptBuilder statements
  const sb = new ScriptBuilder();
  const blk = sb.rawScript("ctx.ui.detailPrint('hi');", { X: 1 });
  assert.equal(blk.$script, "ctx.ui.detailPrint('hi');");
  assert.deepEqual(blk.bindings, { X: 1 });
  assert.equal(sb.toStmts().length, 0);
});

test("review4 TS-001..004: dumpIr({out}), Buffer/Uint8Array inlineBytes, exit-code 2, map/AST brand, path auto-template", async () => {
  // TS-002: Buffer and Uint8Array in inlineBytes serialize as integer arrays, not objects
  const norm = normalizeSpec({
    name: "BinApp",
    files: [
      { dest: "$INSTDIR\\a.bin", inlineBytes: Buffer.from([1, 2, 3]) },
      { dest: "$INSTDIR\\b.bin", inlineBytes: new Uint8Array([4, 5]) },
    ],
  });
  assert.deepEqual(norm.files[0].inlineBytes, [1, 2, 3]);
  assert.deepEqual(norm.files[1].inlineBytes, [4, 5]);

  // TS-003: user map literal with type:"map" or type:"str" encodes as map AST, not raw passthrough
  const mapLit = toExpr({ type: "map", k: "v" });
  assert.equal(mapLit.type, "map");
  assert.deepEqual(mapLit.entries.k, { type: "str", value: "v" });

  // TS-003: snake_case on_create / on_show / on_leave on pages are normalized
  const pageNorm = normalizeSpec({
    name: "SnakePage",
    ui: {
      pages: [
        {
          kind: "custom",
          on_create(ctx) { ctx.detailPrint("c"); },
          on_show(ctx) { ctx.detailPrint("s"); },
          on_leave(ctx) { ctx.detailPrint("l"); },
        },
        { kind: "instFiles" },
      ],
    },
  });
  assert.ok(pageNorm.ui.pages[0].onCreate?.$script);
  assert.ok(pageNorm.ui.pages[0].onShow?.$script);
  assert.ok(pageNorm.ui.pages[0].onLeave?.$script);

  // TS-003: verifySignature, signerSpki, signerThumbprint, installerIdentity, shellExec auto-template $
  assert.equal(expr.verifySignature("$INSTDIR\\app.exe").toJSON().path.type, "template");
  assert.equal(expr.signerSpki("$INSTDIR\\app.exe").toJSON().path.type, "template");
  assert.equal(expr.signerThumbprint("$INSTDIR\\app.exe").toJSON().path.type, "template");
  assert.equal(expr.installerIdentity("$INSTDIR\\app.exe").toJSON().path.type, "template");
  const shStmts = new ScriptBuilder().shellExec("open", "$INSTDIR\\app.exe").toStmts();
  assert.equal(shStmts[0].file.type, "template");

  // TS-004: new Installer fluent helpers
  const fluent = new Installer("FluentNew")
    .inlineBytes(new Uint8Array([9, 8]), "$INSTDIR\\x.bin")
    .installType("Full")
    .licenseLangString("LIC", 1033, "MIT")
    .uninstallFn("u_clean", (b) => b.detailPrint("clean"))
    .toSpec();
  assert.deepEqual(fluent.files[0].inlineBytes, [9, 8]);
  assert.deepEqual(fluent.installTypes, ["Full"]);
  assert.equal(fluent.licenseLangStrings.LIC["1033"], "MIT");
  assert.equal(fluent.uninstallFunctions[0].name, "u_clean");

  // TS-001: dumpIr & dumpIrSync with options.out succeed cleanly
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rsis-ts-dumpir-"));
  try {
    const outJson = path.join(tmpDir, "ir.json");
    const outDisasm = path.join(tmpDir, "ir.txt");
    const inst = new Installer("DumpOutApp").inlineText("hi", "$INSTDIR\\a.txt");
    const ir = await dumpIr(inst, { rsisPath: RSIS_BIN, out: outJson });
    assert.equal(ir.protocol, SDK_PROTOCOL);
    assert.ok(fs.existsSync(outJson));
    const disasm = dumpIrSync(inst, { rsisPath: RSIS_BIN, disasm: true, out: outDisasm });
    assert.equal(typeof disasm, "string");
    assert.ok(disasm.length > 0);
    assert.ok(fs.existsSync(outDisasm));

    // TS-003 + CLI-009: validateInstaller throws RsisSdkError on exit code 2 (protocol/CLI error)
    await assert.rejects(
      () => validateInstaller(inst, { rsisPath: RSIS_BIN, baseDir: "--bogus-flag-exit2" }),
      (err) => err instanceof RsisSdkError && err.exitCode === 2,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

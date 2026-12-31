// ============================================================================
// Typed VM Statement Builder (`ScriptBuilder`)
// ============================================================================

import { expr, toCanvasArg, toExpr, toPathExpr } from "./expr.mjs";

const SCRIPT_BUILDER_BRAND = Symbol.for("@rsis/sdk/ScriptBuilder");
const VALID_REG_KINDS = new Set(["sz", "expandSz", "dword", "qword", "binary", "multiSz", "none"]);
const VALID_ENV_SCOPES = new Set(["user", "machine"]);

function resolveEnvScope(scopeOrOptions, methodName) {
  if (scopeOrOptions === undefined || scopeOrOptions === null) {
    return "user";
  }
  const raw = typeof scopeOrOptions === "object" ? (scopeOrOptions.scope ?? "user") : scopeOrOptions;
  const scope = String(raw);
  if (!VALID_ENV_SCOPES.has(scope)) {
    throw new RangeError(
      `ScriptBuilder.env.${methodName}: invalid scope '${scope}' (expected "user" or "machine"; note canonical argument order is (name/dir, ..., scope?))`,
    );
  }
  return scope;
}

/**
 * Check whether a value is a `ScriptBuilder`.
 * @param {unknown} value
 * @returns {value is ScriptBuilder}
 */
export function isScriptBuilder(value) {
  return Boolean(value && typeof value === "object" && value[SCRIPT_BUILDER_BRAND] === true);
}

function captureBlock(fnOrStmts) {
  if (!fnOrStmts) return [];
  if (Array.isArray(fnOrStmts)) return fnOrStmts;
  if (isScriptBuilder(fnOrStmts)) return fnOrStmts.toStmts();
  if (typeof fnOrStmts === "function") {
    const sub = new ScriptBuilder();
    fnOrStmts(sub);
    return sub.toStmts();
  }
  throw new TypeError("Expected a ScriptBuilder callback function, ScriptBuilder, or Stmt[]");
}

function encodeThemeColor(accentColor) {
  if (accentColor === undefined) return toExpr(-2); // unchanged sentinel
  if (accentColor === null) return toExpr(-1); // reset to Windows system accent
  return toExpr(accentColor);
}

/**
 * Fluent builder emitting canonical `rsis-sdk/v1` `Stmt[]` arrays.
 */
export class ScriptBuilder {
  constructor() {
    /** @private @type {Record<string, any>[]} */
    this._stmts = [];
    this[SCRIPT_BUILDER_BRAND] = true;

    const push = (stmt) => {
      this._stmts.push(stmt);
      return this;
    };

    /** Direct2D / DirectWrite / WIC retained vector canvas API (ops `0..=9`). */
    const canvas = {
      clear: (target, color, alpha = 1) =>
        push({
          type: "uiCanvas",
          target: toExpr(target),
          op: 0,
          args: [toCanvasArg(color), toCanvasArg(alpha)],
        }),
      fillRect: (target, x, y, w, h, color, radius = 0, alpha = 1) =>
        push({
          type: "uiCanvas",
          target: toExpr(target),
          op: 1,
          args: [x, y, w, h, color, radius, alpha].map(toCanvasArg),
        }),
      strokeRect: (target, x, y, w, h, color, strokeWidth = 1, radius = 0, alpha = 1) =>
        push({
          type: "uiCanvas",
          target: toExpr(target),
          op: 2,
          args: [x, y, w, h, color, strokeWidth, radius, alpha].map(toCanvasArg),
        }),
      fillGradient: (target, x, y, w, h, fromColor, toColor, angleDeg = 0, radius = 0) =>
        push({
          type: "uiCanvas",
          target: toExpr(target),
          op: 3,
          args: [x, y, w, h, fromColor, toColor, angleDeg, radius].map(toCanvasArg),
        }),
      fillCircle: (target, cx, cy, r, color, alpha = 1) =>
        push({
          type: "uiCanvas",
          target: toExpr(target),
          op: 4,
          args: [cx, cy, r, color, alpha].map(toCanvasArg),
        }),
      strokeCircle: (target, cx, cy, r, color, strokeWidth = 1, alpha = 1) =>
        push({
          type: "uiCanvas",
          target: toExpr(target),
          op: 5,
          args: [cx, cy, r, color, strokeWidth, alpha].map(toCanvasArg),
        }),
      drawLine: (target, x1, y1, x2, y2, color, strokeWidth = 1, alpha = 1) =>
        push({
          type: "uiCanvas",
          target: toExpr(target),
          op: 6,
          args: [x1, y1, x2, y2, color, strokeWidth, alpha].map(toCanvasArg),
        }),
      drawText: (
        target,
        text,
        x,
        y,
        w,
        h,
        color,
        optionsOrSize = 14,
        bold = false,
        fontName = "Segoe UI",
        align = "left",
      ) => {
        let size = optionsOrSize;
        let isBold = bold;
        let face = fontName;
        let textAlign = align;
        if (optionsOrSize && typeof optionsOrSize === "object" && !("type" in optionsOrSize) && !optionsOrSize.toJson) {
          size = optionsOrSize.fontSize ?? 14;
          isBold = optionsOrSize.bold ?? false;
          face = optionsOrSize.fontName ?? "Segoe UI";
          textAlign = optionsOrSize.align ?? "left";
        }
        return push({
          type: "uiCanvas",
          target: toExpr(target),
          op: 7,
          args: [
            toExpr(text),
            toCanvasArg(x),
            toCanvasArg(y),
            toCanvasArg(w),
            toCanvasArg(h),
            toCanvasArg(color),
            toCanvasArg(size),
            toExpr(Boolean(isBold)),
            toExpr(face),
            toExpr(textAlign),
          ],
        });
      },
      drawImage: (target, src, x, y, w, h, opacity = 1) =>
        push({
          type: "uiCanvas",
          target: toExpr(target),
          op: 8,
          args: [
            toExpr(src),
            toCanvasArg(x),
            toCanvasArg(y),
            toCanvasArg(w),
            toCanvasArg(h),
            toCanvasArg(opacity),
          ],
        }),
      flush: (target) =>
        push({
          type: "uiCanvas",
          target: toExpr(target),
          op: 9,
          args: [],
        }),
    };

    /** Return a chainable target-bound Direct2D canvas builder. */
    canvas.target = (id) => {
      const scoped = {
        clear: (color, alpha = 1) => {
          canvas.clear(id, color, alpha);
          return scoped;
        },
        fillRect: (x, y, w, h, color, radius = 0, alpha = 1) => {
          canvas.fillRect(id, x, y, w, h, color, radius, alpha);
          return scoped;
        },
        strokeRect: (x, y, w, h, color, strokeWidth = 1, radius = 0, alpha = 1) => {
          canvas.strokeRect(id, x, y, w, h, color, strokeWidth, radius, alpha);
          return scoped;
        },
        fillGradient: (x, y, w, h, fromColor, toColor, angleDeg = 0, radius = 0) => {
          canvas.fillGradient(id, x, y, w, h, fromColor, toColor, angleDeg, radius);
          return scoped;
        },
        fillCircle: (cx, cy, r, color, alpha = 1) => {
          canvas.fillCircle(id, cx, cy, r, color, alpha);
          return scoped;
        },
        strokeCircle: (cx, cy, r, color, strokeWidth = 1, alpha = 1) => {
          canvas.strokeCircle(id, cx, cy, r, color, strokeWidth, alpha);
          return scoped;
        },
        drawLine: (x1, y1, x2, y2, color, strokeWidth = 1, alpha = 1) => {
          canvas.drawLine(id, x1, y1, x2, y2, color, strokeWidth, alpha);
          return scoped;
        },
        drawText: (
          text,
          x,
          y,
          w,
          h,
          color,
          optionsOrSize = 14,
          bold = false,
          fontName = "Segoe UI",
          align = "left",
        ) => {
          canvas.drawText(id, text, x, y, w, h, color, optionsOrSize, bold, fontName, align);
          return scoped;
        },
        drawImage: (src, x, y, w, h, opacity = 1) => {
          canvas.drawImage(id, src, x, y, w, h, opacity);
          return scoped;
        },
        flush: () => {
          canvas.flush(id);
          return scoped;
        },
      };
      return scoped;
    };

    /**
     * Draw onto a target Direct2D canvas inside a scoped callback `(c) => ...`.
     * Call `c.flush()` explicitly when finished committing the frame.
     */
    canvas.draw = (id, fn) => {
      if (typeof fn !== "function") {
        throw new TypeError("canvas.draw() expects a callback `(c: ScopedCanvasBuilder) => void`");
      }
      fn(canvas.target(id));
      return this;
    };

    /** UI & Window control namespace. */
    this.ui = {
      canvas,
      detailPrint: (text) => push({ type: "detailPrint", text: toExpr(text) }),
      messageBox: (text, options = {}) => {
        const opts = typeof options === "number" ? { flags: options } : options;
        const stmt = {
          type: "messageBox",
          flags: opts.flags ?? 0,
          text: toExpr(text),
        };
        if (opts.silentDefault !== undefined) stmt.silentDefault = opts.silentDefault;
        if (opts.resultVar !== undefined) stmt.resultVar = String(opts.resultVar);
        return push(stmt);
      },
      setControl: (id, value) =>
        push({ type: "uiSetControl", id: toExpr(id), value: toExpr(value) }),
      getControl: (id, resultVar) =>
        this.let_(resultVar, expr.uiGetControl(id)),
      setHeader: (title, subtitle = "") =>
        push({ type: "uiSetHeader", title: toExpr(title), subtitle: toExpr(subtitle) }),
      setNextEnabled: (enabled) =>
        push({ type: "uiSetNextEnabled", enabled: toExpr(enabled) }),
      setBrandingText: (text) =>
        push({ type: "setBrandingText", text: toExpr(text) }),
      setWindowTitle: (title) =>
        push({ type: "setWindowTitle", title: toExpr(title) }),

      // ---- UiControlState actions (0..=15) ----
      controlState: (target, action, args = [], resultVar = undefined) => {
        const stmt = {
          type: "uiControlState",
          target: toExpr(target),
          action,
          args: args.map(toExpr),
        };
        if (resultVar !== undefined) stmt.resultVar = String(resultVar);
        return push(stmt);
      },
      setControlEnabled: (target, enabled) =>
        this.ui.controlState(target, 0, [enabled]),
      setControlVisible: (target, visible) =>
        this.ui.controlState(target, 1, [visible]),
      getControlState: (target, resultVar) =>
        this.ui.controlState(target, 2, [], resultVar),
      setControlState: (target, checked) =>
        this.ui.controlState(target, 3, [checked]),
      setControlColors: (target, fgRgb = -1, bgRgb = -1) =>
        this.ui.controlState(target, 4, [fgRgb, bgRgb === "transparent" ? -1 : bgRgb]),
      setControlFont: (target, face, sizePt, weight = 400) =>
        this.ui.controlState(target, 5, [face, sizePt, weight]),
      addControlItem: (target, text) =>
        this.ui.controlState(target, 6, [text]),
      getControlSelection: (target, resultVar) =>
        this.ui.controlState(target, 7, [], resultVar),
      setControlImage: (target, resourceOrPath) =>
        this.ui.controlState(target, 8, [resourceOrPath]),
      getControlText: (target, resultVar) =>
        this.ui.controlState(target, 9, [], resultVar),
      setControlText: (target, text) =>
        this.ui.controlState(target, 10, [text]),
      setControlBounds: (target, x, y, w, h, rawPx = false) =>
        this.ui.controlState(target, 11, [x, y, w, h, Boolean(rawPx)]),
      setControlPlaceholder: (target, text) =>
        this.ui.controlState(target, 12, [text]),
      setControlProgress: (target, value, max = undefined) =>
        this.ui.controlState(target, 13, max === undefined ? [value] : [value, max]),
      setControlMarquee: (target, enabled, speedMs = 30) =>
        this.ui.controlState(target, 14, [Boolean(enabled), speedMs]),
      setControlTooltip: (target, text) =>
        this.ui.controlState(target, 15, [text]),

      // ---- UiWizardButton (`which`: 0 Next, 1 Back, 2 Cancel; `action`: 0 enabled, 1 visible, 2 text) ----
      wizardButton: (which, action, value) =>
        push({ type: "uiWizardButton", which, action, value: toExpr(value) }),
      setBackEnabled: (enabled) => this.ui.wizardButton(1, 0, enabled),
      setCancelEnabled: (enabled) => this.ui.wizardButton(2, 0, enabled),
      setNextVisible: (visible) => this.ui.wizardButton(0, 1, visible),
      setBackVisible: (visible) => this.ui.wizardButton(1, 1, visible),
      setCancelVisible: (visible) => this.ui.wizardButton(2, 1, visible),
      setNextText: (text) => this.ui.wizardButton(0, 2, text),
      setBackText: (text) => this.ui.wizardButton(1, 2, text),
      setCancelText: (text) => this.ui.wizardButton(2, 2, text),

      // ---- Theme switching (with -2 unchanged / -1 reset sentinels) ----
      setTheme: (theme) => {
        const opts = typeof theme === "string" ? { colorScheme: theme } : (theme ?? {});
        return push({
          type: "uiSetTheme",
          colorScheme: toExpr(opts.colorScheme ?? ""),
          backdrop: toExpr(opts.backdrop ?? ""),
          corner: toExpr(opts.cornerPreference ?? opts.corner ?? ""),
          accentColor: encodeThemeColor(opts.accentColor),
        });
      },

      // ---- Raw Win32 SendMessageW ----
      sendMessage: (target, msg, wParam = 0, lParam = 0, resultVar = undefined) => {
        const stmt = {
          type: "uiSendMessage",
          target: toExpr(target),
          msg: toExpr(msg),
          wParam: toExpr(wParam),
          lParam: toExpr(lParam),
        };
        if (resultVar !== undefined) stmt.resultVar = String(resultVar);
        return push(stmt);
      },

      // ---- Background Worker Thread ----
      runBackground: (taskFunc, onDoneFunc = undefined) => {
        const stmt = {
          type: "uiRunAsync",
          taskFunc: String(taskFunc),
        };
        if (onDoneFunc !== undefined && onDoneFunc !== null) {
          stmt.onDoneFunc = String(onDoneFunc);
        }
        return push(stmt);
      },
    };

    /** Filesystem operations namespace. */
    this.fs = {
      setOutDir: (path) => push({ type: "setOutDir", path: toPathExpr(path) }),
      createDir: (path) => push({ type: "createDir", path: toPathExpr(path) }),
      mkdir: (path) => push({ type: "createDir", path: toPathExpr(path) }),
      extractFile: (source, dest, options = {}) =>
        push({
          type: "extractFile",
          source: String(source),
          dest: toPathExpr(dest),
          overwrite: options.overwrite ?? "on",
          reserve: Boolean(options.reserve ?? false),
          noCompress: Boolean(options.noCompress ?? false),
        }),
      deleteFile: (path, options = {}) => {
        const rebootOk = typeof options === "boolean" ? options : Boolean(options.rebootOk ?? false);
        return push({ type: "deleteFile", path: toPathExpr(path), rebootOk });
      },
      delete: (path, options = {}) => this.fs.deleteFile(path, options),
      rmDir: (path, options = {}) =>
        push({
          type: "rmDir",
          path: toPathExpr(path),
          recursive: Boolean(options.recursive ?? false),
          rebootOk: Boolean(options.rebootOk ?? false),
        }),
      rmdir: (path, options = {}) => this.fs.rmDir(path, options),
      rename: (source, dest, options = {}) => {
        const rebootOk = typeof options === "boolean" ? options : Boolean(options.rebootOk ?? false);
        return push({
          type: "rename",
          source: toPathExpr(source),
          dest: toPathExpr(dest),
          rebootOk,
        });
      },
      copyFiles: (source, dest, options = {}) =>
        push({
          type: "copyFiles",
          source: toPathExpr(source),
          dest: toPathExpr(dest),
          silent: Boolean(options.silent ?? false),
          filesOnly: Boolean(options.filesOnly ?? false),
        }),
      setFileAttributes: (path, attributes) =>
        push({ type: "setFileAttributes", path: toPathExpr(path), attributes: Number(attributes) }),
      writeTextFile: (path, content) =>
        push({ type: "writeTextFile", path: toPathExpr(path), content: toExpr(content) }),
      createShortcut: (shortcut) =>
        push({ type: "createShortcut", shortcut }),
    };

    /** Windows Registry namespace (aligned with `InstallContext.reg`: `(root, subkey, name, value, kind?)`). */
    this.reg = {
      write: (root, subkey, name, value, kind = "sz") => {
        const k = String(kind);
        if (!VALID_REG_KINDS.has(k)) {
          throw new RangeError(
            `ScriptBuilder.reg.write: invalid registry value kind '${k}' (expected one of sz, expandSz, dword, qword, binary, multiSz, none; note canonical order is (root, subkey, name, value, kind?))`,
          );
        }
        return push({
          type: "regWrite",
          root: String(root),
          subkey: toExpr(subkey),
          name: toExpr(name),
          kind: k,
          value: toExpr(value),
        });
      },
      writeStr: (root, subkey, name, value) =>
        this.reg.write(root, subkey, name, value, "sz"),
      writeExpandStr: (root, subkey, name, value) =>
        this.reg.write(root, subkey, name, value, "expandSz"),
      writeDword: (root, subkey, name, value) =>
        this.reg.write(root, subkey, name, value, "dword"),
      writeQword: (root, subkey, name, value) =>
        this.reg.write(root, subkey, name, value, "qword"),
      deleteValue: (root, subkey, name) =>
        push({
          type: "regDeleteValue",
          root: String(root),
          subkey: toExpr(subkey),
          name: toExpr(name),
        }),
      deleteKey: (root, subkey, onlyIfEmpty = false) =>
        push({
          type: "regDeleteKey",
          root: String(root),
          subkey: toExpr(subkey),
          onlyIfEmpty: typeof onlyIfEmpty === "object" ? Boolean(onlyIfEmpty.onlyIfEmpty) : Boolean(onlyIfEmpty),
        }),
    };

    /** INI file operations namespace. */
    this.ini = {
      write: (file, section, key, value) =>
        push({
          type: "iniWrite",
          file: toPathExpr(file),
          section: toExpr(section),
          key: toExpr(key),
          value: toExpr(value),
        }),
      deleteKey: (file, section, key) =>
        push({
          type: "iniDeleteKey",
          file: toPathExpr(file),
          section: toExpr(section),
          key: toExpr(key),
        }),
      deleteSection: (file, section) =>
        push({
          type: "iniDeleteSection",
          file: toPathExpr(file),
          section: toExpr(section),
        }),
      flush: (file) => push({ type: "iniFlush", file: toPathExpr(file) }),
    };

    /** Environment variables & PATH operations namespace (aligned with `InstallContext.env`). */
    this.env = {
      set: (name, value, scopeOrOptions = "user") =>
        push({
          type: "envSet",
          scope: resolveEnvScope(scopeOrOptions, "set"),
          name: toExpr(name),
          value: toExpr(value),
        }),
      delete: (name, scopeOrOptions = "user") =>
        push({
          type: "envDelete",
          scope: resolveEnvScope(scopeOrOptions, "delete"),
          name: toExpr(name),
        }),
      remove: (name, scopeOrOptions = "user") => this.env.delete(name, scopeOrOptions),
      pathAdd: (dir, optionsOrScope = "user", prependArg = undefined) => {
        const scope = resolveEnvScope(optionsOrScope, "pathAdd");
        const prepend =
          typeof optionsOrScope === "object" && optionsOrScope !== null
            ? Boolean(optionsOrScope.prepend ?? false)
            : Boolean(prependArg ?? false);
        return push({ type: "envPathAdd", scope, dir: toPathExpr(dir), prepend });
      },
      addPath: (dir, optionsOrScope = "user", prependArg = undefined) =>
        this.env.pathAdd(dir, optionsOrScope, prependArg),
      pathRemove: (dir, scopeOrOptions = "user") =>
        push({
          type: "envPathRemove",
          scope: resolveEnvScope(scopeOrOptions, "pathRemove"),
          dir: toPathExpr(dir),
        }),
      removePath: (dir, scopeOrOptions = "user") => this.env.pathRemove(dir, scopeOrOptions),
    };

    /** Process & COM DLL operations namespace. */
    this.process = {
      kill: (name) => push({ type: "processKill", name: toExpr(name) }),
      regDll: (path) => push({ type: "regDll", path: toPathExpr(path), unregister: false }),
      unregDll: (path) => push({ type: "regDll", path: toPathExpr(path), unregister: true }),
    };

    /** Built-in programmatic screen builder (`nsDialogs` opcodes). */
    this.nsDialogs = {
      call: (dialogOp, args = [], resultVar = undefined) => {
        const stmt = {
          type: "nsDialog",
          dialogOp: String(dialogOp),
          args: args.map(toExpr),
        };
        if (resultVar !== undefined) stmt.resultVar = String(resultVar);
        return push(stmt);
      },
      create: (dialogId = 1018, resultVar = undefined) =>
        this.nsDialogs.call("create", [dialogId === true ? 1044 : dialogId === false ? 1018 : dialogId], resultVar),
      createControl: (className, style, exStyle, x, y, width, height, text = "", resultVar = undefined) =>
        this.nsDialogs.call("createControl", [className, style, exStyle, x, y, width, height, text], resultVar),
      setRtl: (rtl) => this.nsDialogs.call("setRtl", [rtl ? 1 : 0]),
      show: () => this.nsDialogs.call("show", []),
      onClick: (hwnd, funcName) => this.nsDialogs.call("onClick", [hwnd, funcName]),
      onChange: (hwnd, funcName) => this.nsDialogs.call("onChange", [hwnd, funcName]),
      onNotify: (hwnd, funcName) => this.nsDialogs.call("onNotify", [hwnd, funcName]),
      onBack: (funcName) => this.nsDialogs.call("onBack", [funcName]),
      setUserData: (hwnd, data) => this.nsDialogs.call("setUserData", [hwnd, data]),
      getUserData: (hwnd, resultVar) => this.nsDialogs.call("getUserData", [hwnd], resultVar),
      createTimer: (funcName, intervalMs) => this.nsDialogs.call("createTimer", [funcName, intervalMs]),
      killTimer: (funcName) => this.nsDialogs.call("killTimer", [funcName]),
      selectFileDialog: (mode, initialFile, filter, resultVar = undefined) =>
        this.nsDialogs.call("selectFileDialog", [mode, initialFile, filter], resultVar),
      selectFolderDialog: (title, initialDir = "", resultVar = undefined) =>
        this.nsDialogs.call("selectFolderDialog", [title, initialDir], resultVar),
    };

    /** Start Menu folder page plugin ops. */
    this.startMenu = {
      init: (args = [], resultVar = undefined) => {
        const stmt = { type: "startMenu", menuOp: "init", args: args.map(toExpr) };
        if (resultVar !== undefined) stmt.resultVar = String(resultVar);
        return push(stmt);
      },
      show: (args = [], resultVar = undefined) => {
        const stmt = { type: "startMenu", menuOp: "show", args: args.map(toExpr) };
        if (resultVar !== undefined) stmt.resultVar = String(resultVar);
        return push(stmt);
      },
    };

    /** Language selector dialog plugin ops. */
    this.langDll = {
      dialog: (args = [], resultVar = undefined) => {
        const stmt = { type: "langDialog", args: args.map(toExpr) };
        if (resultVar !== undefined) stmt.resultVar = String(resultVar);
        return push(stmt);
      },
    };

    /** User account info plugin ops. */
    this.userInfo = {
      getAccountType: (resultVar) =>
        push({ type: "userInfo", infoOp: "getAccountType", resultVar: String(resultVar) }),
      getOriginalAccountType: (resultVar) =>
        push({ type: "userInfo", infoOp: "getOriginalAccountType", resultVar: String(resultVar) }),
      getName: (resultVar) =>
        push({ type: "userInfo", infoOp: "getName", resultVar: String(resultVar) }),
    };
  }

  // ---- Variables & Expressions ----
  let_(name, value) {
    this._stmts.push({ type: "let", name: String(name), value: toExpr(value) });
    return this;
  }

  set(name, value) {
    this._stmts.push({ type: "set", name: String(name), value: toExpr(value) });
    return this;
  }

  exprStmt(value) {
    this._stmts.push({ type: "expr", expr: toExpr(value) });
    return this;
  }

  call(func, args = []) {
    return this.exprStmt(expr.call(func, args));
  }

  // ---- Control Flow ----
  if_(cond, thenFn, elseFn = undefined) {
    this._stmts.push({
      type: "if",
      cond: toExpr(cond),
      thenBody: captureBlock(thenFn),
      elseBody: captureBlock(elseFn),
    });
    return this;
  }

  forEach(itemVar, iterable, bodyFn) {
    this._stmts.push({
      type: "forEach",
      itemVar: String(itemVar),
      iterable: toExpr(iterable),
      body: captureBlock(bodyFn),
    });
    return this;
  }

  while_(cond, bodyFn) {
    this._stmts.push({
      type: "while",
      cond: toExpr(cond),
      body: captureBlock(bodyFn),
    });
    return this;
  }

  tryCatch(tryFn, catchVar, catchFn) {
    const stmt = {
      type: "try",
      tryBody: captureBlock(tryFn),
      catchBody: captureBlock(catchFn),
    };
    if (catchVar !== undefined && catchVar !== null) {
      stmt.catchVar = String(catchVar);
    }
    this._stmts.push(stmt);
    return this;
  }

  ret(value = undefined) {
    const stmt = { type: "return" };
    if (value !== undefined) stmt.value = toExpr(value);
    this._stmts.push(stmt);
    return this;
  }

  break_() {
    this._stmts.push({ type: "break" });
    return this;
  }

  continue_() {
    this._stmts.push({ type: "continue" });
    return this;
  }

  throw_(value) {
    this._stmts.push({ type: "throw", value: toExpr(value) });
    return this;
  }

  abort(message = undefined) {
    const stmt = { type: "abort" };
    if (message !== undefined) stmt.message = toExpr(message);
    this._stmts.push(stmt);
    return this;
  }

  quit() {
    this._stmts.push({ type: "quit" });
    return this;
  }

  reboot() {
    this._stmts.push({ type: "reboot" });
    return this;
  }

  assert_(cond, message) {
    this._stmts.push({ type: "assert", cond: toExpr(cond), message: toExpr(message) });
    return this;
  }

  // ---- Execution & Misc ----
  exec(command, options = {}) {
    const stmt = {
      type: "exec",
      command: toExpr(command),
      wait: options.wait ?? true,
    };
    if (options.exitCodeVar !== undefined) {
      stmt.exitCodeVar = String(options.exitCodeVar);
    }
    this._stmts.push(stmt);
    return this;
  }

  shellExec(verb, file, params = undefined, options = {}) {
    const stmt = {
      type: "shellExec",
      verb: toExpr(verb),
      file: toPathExpr(file),
      showCmd: options.showCmd ?? "showNormal",
      wait: Boolean(options.wait ?? false),
    };
    if (params !== undefined && params !== null) {
      stmt.params = toExpr(params);
    }
    this._stmts.push(stmt);
    return this;
  }

  sleep(ms) {
    this._stmts.push({ type: "sleep", ms: toExpr(ms) });
    return this;
  }

  writeUninstaller(path) {
    this._stmts.push({ type: "writeUninstaller", path: toPathExpr(path) });
    return this;
  }

  detailPrint(text) {
    return this.ui.detailPrint(text);
  }

  /** Append a raw `rsis-sdk/v1` `Stmt` object. */
  stmt(rawStmt) {
    this._stmts.push(rawStmt);
    return this;
  }

  /** Construct and return a standalone portable `$script` block without appending to `this._stmts`. */
  rawScript(code, bindings = undefined) {
    if (typeof code === "function") {
      code = code.toString();
    }
    const obj = { $script: String(code) };
    if (bindings && Object.keys(bindings).length > 0) {
      obj.bindings = bindings;
    }
    return obj;
  }

  /** Return the built `Stmt[]` array. */
  toStmts() {
    return this._stmts.slice();
  }

  /** Standard `JSON.stringify()` hook. */
  toJSON() {
    return this.toStmts();
  }
}

/**
 * Build a typed VM `Stmt[]` array using a `ScriptBuilder` callback.
 * @param {((s: ScriptBuilder) => void) | ScriptBuilder} fnOrBuilder
 * @returns {Record<string, any>[]}
 */
export function script(fnOrBuilder) {
  if (isScriptBuilder(fnOrBuilder)) {
    return fnOrBuilder.toStmts();
  }
  if (typeof fnOrBuilder !== "function") {
    throw new TypeError("script() expects a callback `(s: ScriptBuilder) => void` or a ScriptBuilder");
  }
  const builder = new ScriptBuilder();
  fnOrBuilder(builder);
  return builder.toStmts();
}

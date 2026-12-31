// ============================================================================
// Declarative Helpers & Magic JS-Function Serializer (`normalizeSpec`)
// ============================================================================

import { isExprNode } from "./expr.mjs";
import { isScriptBuilder } from "./script.mjs";

const CALLBACK_KEYS = [
  "onInit",
  "onInstSuccess",
  "onInstFailed",
  "onUserAbort",
  "onGuiInit",
  "onGuiEnd",
  "onMouseOverSection",
  "onVerifyInstDir",
  "onSelChange",
  "onRebootFailed",
];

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
export function defineInstaller(config) {
  return config;
}

/** Identity helper providing strict TypeScript inference for `SectionConfig`. */
export function defineSection(section) {
  return section;
}

/** Identity helper providing strict TypeScript inference for `UiPageConfig`. */
export function definePage(page) {
  return page;
}

/** Identity helper for programmable wizard screens (`kind` defaults to `"nativeCustom"` if `controls`/`layout` present, else `"custom"`). */
export function defineScreen(screen) {
  return screen;
}

/** Identity helper providing strict TypeScript inference for `LanguageConfig`. */
export function defineLanguage(language) {
  return language;
}

/**
 * Create a portable `{ "$script": "...", params?, bindings? }` block from a JS/TS function or code string.
 *
 * Use this in Node.js / Bun `rsis-sdk` whenever a callback references outer JS/TS constants:
 * because `fn.toString()` strips lexical closures, pass `{ MY_CONST }` (or
 * `{ params: [...], bindings: { MY_CONST } }`) so RSIS inlines them as compile-time constants.
 * (By contrast, zero-Node `rsis build installer.ts` captures outer `const`s statically via `oxc`.)
 * @param {Function | string} fnOrCode
 * @param {Record<string, any> | { params?: string[], bindings?: Record<string, any> }} [bindingsOrOptions]
 */
export function scriptBlock(fnOrCode, bindingsOrOptions = undefined) {
  const code = typeof fnOrCode === "function" ? fnOrCode.toString() : String(fnOrCode);
  /** @type {Record<string, any>} */
  const out = { $script: code };

  if (bindingsOrOptions && typeof bindingsOrOptions === "object" && !Array.isArray(bindingsOrOptions)) {
    const keys = Object.keys(bindingsOrOptions);
    const isOptionsShape =
      keys.length > 0 &&
      keys.every((k) => k === "params" || k === "bindings") &&
      (bindingsOrOptions.params === undefined || Array.isArray(bindingsOrOptions.params)) &&
      (bindingsOrOptions.bindings === undefined ||
        (bindingsOrOptions.bindings !== null &&
          typeof bindingsOrOptions.bindings === "object" &&
          !Array.isArray(bindingsOrOptions.bindings)));

    if (isOptionsShape) {
      if (bindingsOrOptions.params && bindingsOrOptions.params.length > 0) {
        out.params = [...bindingsOrOptions.params];
      }
      if (bindingsOrOptions.bindings && Object.keys(bindingsOrOptions.bindings).length > 0) {
        out.bindings = clonePlain(bindingsOrOptions.bindings);
      }
    } else if (keys.length > 0) {
      out.bindings = clonePlain(bindingsOrOptions);
    }
  }

  return out;
}

function clonePlain(value) {
  if (value === null || value === undefined) return value;
  if (isExprNode(value)) return value.toJson();
  if (isScriptBuilder(value)) return value.toStmts();
  if (value instanceof Uint8Array) return Array.from(value);
  if (ArrayBuffer.isView(value)) {
    return Array.from(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
  }
  if (Array.isArray(value)) return value.map(clonePlain);
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v !== undefined) {
        out[k] = clonePlain(v);
      }
    }
    return out;
  }
  return value;
}

function normalizeScriptSlot(value) {
  if (value === undefined || value === null) return value;
  if (typeof value === "function") {
    return { $script: value.toString() };
  }
  if (isScriptBuilder(value)) {
    return value.toStmts();
  }
  if (typeof value === "string") {
    return value;
  }
  return clonePlain(value);
}

function normalizeFunctionEntry(value) {
  if (typeof value === "function") {
    return { $script: value.toString() };
  }
  if (isScriptBuilder(value)) {
    return value.toStmts();
  }
  if (Array.isArray(value)) {
    return value.map(clonePlain);
  }
  if (value && typeof value === "object") {
    const out = clonePlain(value);
    if ("body" in value && value.body !== undefined) {
      out.body = normalizeScriptSlot(value.body);
    }
    if ("$script" in value && typeof value.$script === "function") {
      out.$script = value.$script.toString();
    }
    return out;
  }
  return value;
}

function normalizeFunctions(fns) {
  if (fns === undefined || fns === null) return fns;
  if (Array.isArray(fns)) {
    return fns.map((entry) => normalizeFunctionEntry(entry));
  }
  if (typeof fns === "object") {
    const out = {};
    for (const [name, entry] of Object.entries(fns)) {
      if (entry !== undefined) {
        out[name] = normalizeFunctionEntry(entry);
      }
    }
    return out;
  }
  return fns;
}

function normalizeCallbacks(cbs) {
  if (!cbs || typeof cbs !== "object") return cbs;
  const out = {};
  for (const [key, val] of Object.entries(cbs)) {
    if (val === undefined || val === null) continue;
    if (CALLBACK_KEYS.includes(key) || typeof val === "function" || isScriptBuilder(val)) {
      out[key] = normalizeScriptSlot(val);
    } else {
      out[key] = clonePlain(val);
    }
  }
  return out;
}

function normalizeControl(ctrl) {
  if (!ctrl || typeof ctrl !== "object") return ctrl;
  const out = clonePlain(ctrl);
  if ("onClick" in ctrl && ctrl.onClick !== undefined) {
    out.onClick = normalizeScriptSlot(ctrl.onClick);
  }
  if ("onChange" in ctrl && ctrl.onChange !== undefined) {
    out.onChange = normalizeScriptSlot(ctrl.onChange);
  }
  if ("on_click" in ctrl && ctrl.on_click !== undefined) {
    out.onClick = normalizeScriptSlot(ctrl.on_click);
    delete out.on_click;
  }
  if ("on_change" in ctrl && ctrl.on_change !== undefined) {
    out.onChange = normalizeScriptSlot(ctrl.on_change);
    delete out.on_change;
  }
  return out;
}

function normalizeLayoutNode(node) {
  if (!node || typeof node !== "object") return node;
  if ("type" in node && !("kind" in node)) {
    const out = clonePlain(node);
    if (Array.isArray(node.children)) {
      out.children = node.children.map(normalizeLayoutNode);
    }
    return out;
  }
  return normalizeControl(node);
}

function normalizePage(page) {
  if (!page || typeof page !== "object") return page;
  const out = clonePlain(page);

  // Harmonize `pre`/`show`/`leave` and snake_case `on_create`/`on_show`/`on_leave` aliases onto `onCreate`/`onShow`/`onLeave`.
  if (page.onCreate !== undefined) {
    out.onCreate = normalizeScriptSlot(page.onCreate);
  } else if (page.on_create !== undefined) {
    out.onCreate = normalizeScriptSlot(page.on_create);
    delete out.on_create;
  } else if (page.pre !== undefined) {
    out.onCreate = normalizeScriptSlot(page.pre);
    delete out.pre;
  }

  if (page.onShow !== undefined) {
    out.onShow = normalizeScriptSlot(page.onShow);
  } else if (page.on_show !== undefined) {
    out.onShow = normalizeScriptSlot(page.on_show);
    delete out.on_show;
  } else if (page.show !== undefined) {
    out.onShow = normalizeScriptSlot(page.show);
    delete out.show;
  }

  if (page.onLeave !== undefined) {
    out.onLeave = normalizeScriptSlot(page.onLeave);
  } else if (page.on_leave !== undefined) {
    out.onLeave = normalizeScriptSlot(page.on_leave);
    delete out.on_leave;
  } else if (page.leave !== undefined) {
    out.onLeave = normalizeScriptSlot(page.leave);
    delete out.leave;
  }

  if (Array.isArray(page.controls)) {
    out.controls = page.controls.map(normalizeControl);
  }
  if (page.layout && typeof page.layout === "object") {
    out.layout = normalizeLayoutNode(page.layout);
  }

  return out;
}

function normalizeSection(sec) {
  if (!sec || typeof sec !== "object") return sec;
  const out = clonePlain(sec);
  if ("run" in sec && sec.run !== undefined) {
    out.run = normalizeScriptSlot(sec.run);
  }
  if ("steps" in sec && sec.steps !== undefined) {
    out.steps = normalizeScriptSlot(sec.steps);
  }
  if (Array.isArray(sec.children)) {
    out.children = sec.children.map(normalizeSection);
  }
  return out;
}

/**
 * Deep-clone and normalize a declarative `InstallerConfig` into a wire-ready `rsis-sdk/v1` `spec`.
 * Automatically converts JS functions in all script/callback slots to `{ "$script": fn.toString() }`,
 * unwraps `ScriptBuilder` and `ExprNode` instances, and maps `page.pre`/`show`/`leave` to `onCreate`/`onShow`/`onLeave`.
 * @param {Record<string, any>} config
 * @returns {Record<string, any>}
 */
export function normalizeSpec(config) {
  if (!config || typeof config !== "object") {
    throw new TypeError("RSIS installer spec must be an object");
  }
  const out = clonePlain(config);

  if (out.schemaVersion === undefined) {
    out.schemaVersion = 1;
  }

  if ("run" in config && config.run !== undefined) {
    out.run = normalizeScriptSlot(config.run);
  }
  if ("steps" in config && config.steps !== undefined) {
    out.steps = normalizeScriptSlot(config.steps);
  }
  if ("callbacks" in config && config.callbacks !== undefined) {
    out.callbacks = normalizeCallbacks(config.callbacks);
  }
  if ("uninstallCallbacks" in config && config.uninstallCallbacks !== undefined) {
    out.uninstallCallbacks = normalizeCallbacks(config.uninstallCallbacks);
  }
  if ("uninstall_callbacks" in config && config.uninstall_callbacks !== undefined) {
    out.uninstallCallbacks = normalizeCallbacks(config.uninstall_callbacks);
    delete out.uninstall_callbacks;
  }
  if (Array.isArray(config.sections)) {
    out.sections = config.sections.map(normalizeSection);
  }
  if (config.ui && typeof config.ui === "object") {
    out.ui = clonePlain(config.ui);
    if (Array.isArray(config.ui.pages)) {
      out.ui.pages = config.ui.pages.map(normalizePage);
    }
  }
  if (config.uninstall && typeof config.uninstall === "object") {
    out.uninstall = clonePlain(config.uninstall);
    if ("run" in config.uninstall && config.uninstall.run !== undefined) {
      out.uninstall.run = normalizeScriptSlot(config.uninstall.run);
    }
    if ("steps" in config.uninstall && config.uninstall.steps !== undefined) {
      out.uninstall.steps = normalizeScriptSlot(config.uninstall.steps);
    }
    if (Array.isArray(config.uninstall.sections)) {
      out.uninstall.sections = config.uninstall.sections.map(normalizeSection);
    }
    if (Array.isArray(config.uninstall.pages)) {
      out.uninstall.pages = config.uninstall.pages.map(normalizePage);
    }
  }
  if ("functions" in config && config.functions !== undefined) {
    out.functions = normalizeFunctions(config.functions);
  }
  if ("uninstallFunctions" in config && config.uninstallFunctions !== undefined) {
    out.uninstallFunctions = normalizeFunctions(config.uninstallFunctions);
  }
  if ("uninstall_functions" in config && config.uninstall_functions !== undefined) {
    out.uninstallFunctions = normalizeFunctions(config.uninstall_functions);
    delete out.uninstall_functions;
  }

  return out;
}

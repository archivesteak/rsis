// ============================================================================
// Fluent Programmatic Builders (`Installer`, `SectionBuilder`, `ScreenBuilder`,
// `LayoutBuilder`, `ControlBuilder`)
// ============================================================================

import { isExprNode } from "./expr.mjs";
import { normalizeSpec, scriptBlock } from "./helpers.mjs";
import { isScriptBuilder, ScriptBuilder } from "./script.mjs";
import {
  buildInstaller,
  buildInstallerSync,
  dumpIr,
  dumpIrSync,
  toSdkRequest,
  validateInstaller,
  validateInstallerSync,
} from "./cli.mjs";

function resolveScriptArg(value) {
  if (value === undefined || value === null) return value;
  if (isScriptBuilder(value)) return value.toStmts();
  if (Array.isArray(value)) return value;
  if (typeof value === "string") return value;
  if (typeof value === "function") {
    const sb = new ScriptBuilder();
    value(sb);
    return sb.toStmts();
  }
  return value;
}

function assertNoScriptConflict(target, key, incomingKind) {
  const otherKey = key === "steps" ? "run" : "steps";
  const current = target[key];
  const other = target[otherKey];
  if (incomingKind === "script") {
    if (current && ((Array.isArray(current) && current.length > 0) || !Array.isArray(current))) {
      throw new Error(`Cannot assign $script block when '${key}' already has statements or a $script block.`);
    }
    if (other && ((Array.isArray(other) && other.length > 0) || !Array.isArray(other))) {
      throw new Error(`Cannot assign $script block when '${otherKey}' already has statements or a $script block.`);
    }
  } else {
    if (current && !Array.isArray(current)) {
      throw new Error(`Cannot mix statement steps with an existing $script block on '${key}'.`);
    }
    if (other && !Array.isArray(other)) {
      throw new Error(`Cannot mix statement steps with an existing $script block on '${otherKey}'.`);
    }
  }
}

function appendSteps(target, key, value) {
  const resolved = resolveScriptArg(value);
  if (!resolved) return;
  if (Array.isArray(resolved)) {
    if (resolved.length === 0) return;
    if (resolved.some((s) => s && typeof s === "object" && "$script" in s)) {
      throw new Error(`Cannot mix $script blocks inside a statement array for '${key}'.`);
    }
    assertNoScriptConflict(target, key, "steps");
    if (!Array.isArray(target[key])) {
      target[key] = [];
    }
    target[key].push(...resolved);
  } else {
    assertNoScriptConflict(target, key, "script");
    target[key] = resolved;
  }
}

function setRunScript(target, fnOrCode, bindings) {
  assertNoScriptConflict(target, "run", "script");
  target.run = scriptBlock(fnOrCode, bindings);
}

/**
 * Fluent builder for a single `SpecCustomControl`.
 */
export class ControlBuilder {
  /** @param {string} id @param {string} kind */
  constructor(id, kind) {
    /** @private @type {Record<string, any>} */
    this._ctrl = { id: String(id), kind: String(kind) };
  }

  id(value) { this._ctrl.id = String(value); return this; }
  kind(value) { this._ctrl.kind = String(value); return this; }
  bounds(x, y, width, height) {
    this._ctrl.x = x;
    this._ctrl.y = y;
    this._ctrl.width = width;
    this._ctrl.height = height;
    return this;
  }
  x(value) { this._ctrl.x = value; return this; }
  y(value) { this._ctrl.y = value; return this; }
  width(value) { this._ctrl.width = value; return this; }
  height(value) { this._ctrl.height = value; return this; }
  text(value) { this._ctrl.text = String(value); return this; }
  bindVar(varName) { this._ctrl.bindVar = String(varName); return this; }
  options(items) { this._ctrl.options = [...items]; return this; }
  checked(value = true) { this._ctrl.checked = Boolean(value); return this; }
  flags(value) { this._ctrl.flags = value; return this; }
  font(fontName, fontSize = undefined, bold = undefined) {
    this._ctrl.fontName = fontName;
    if (fontSize !== undefined) this._ctrl.fontSize = fontSize;
    if (bold !== undefined) this._ctrl.bold = Boolean(bold);
    return this;
  }
  fontName(value) { this._ctrl.fontName = value; return this; }
  fontSize(value) { this._ctrl.fontSize = value; return this; }
  bold(value = true) { this._ctrl.bold = Boolean(value); return this; }
  color(rgb) { this._ctrl.color = rgb; return this; }
  bgColor(rgb) { this._ctrl.bgColor = rgb; return this; }
  bgTransparent(value = true) { this._ctrl.bgTransparent = Boolean(value); return this; }
  placeholder(value) { this._ctrl.placeholder = String(value); return this; }
  tooltip(value) { this._ctrl.tooltip = String(value); return this; }
  borderRadius(px) { this._ctrl.borderRadius = px; return this; }
  borderColor(rgb) { this._ctrl.borderColor = rgb; return this; }
  gradient(toRgb, angleDeg = 0) {
    this._ctrl.gradientTo = toRgb;
    this._ctrl.gradientAngle = angleDeg;
    return this;
  }
  src(path, fit = undefined) {
    this._ctrl.src = String(path);
    if (fit !== undefined) this._ctrl.fit = fit;
    return this;
  }
  fit(value) { this._ctrl.fit = value; return this; }
  value(val) { this._ctrl.value = val; return this; }
  range(min, max) { this._ctrl.min = min; this._ctrl.max = max; return this; }
  marquee(enabled = true) { this._ctrl.marquee = Boolean(enabled); return this; }
  disabled(value = true) { this._ctrl.disabled = Boolean(value); return this; }
  hidden(value = true) { this._ctrl.hidden = Boolean(value); return this; }
  flex(weight) { this._ctrl.flex = weight; return this; }
  minSize(minWidth, minHeight) { this._ctrl.minWidth = minWidth; this._ctrl.minHeight = minHeight; return this; }
  maxSize(maxWidth, maxHeight) { this._ctrl.maxWidth = maxWidth; this._ctrl.maxHeight = maxHeight; return this; }
  colSpan(span) { this._ctrl.colSpan = span; return this; }
  margin(edges) { this._ctrl.margin = edges; return this; }

  /** Attach a typed `ScriptBuilder` callback, `Stmt[]`, `{ $script }`, or function name string. */
  onClick(handler) {
    this._ctrl.onClick = resolveScriptArg(handler);
    return this;
  }

  /** Attach a portable JS/TS `$script` `onClick` handler (optionally with compile-time `bindings`). */
  onClickScript(fnOrCode, bindings = undefined) {
    this._ctrl.onClick = scriptBlock(fnOrCode, bindings);
    return this;
  }

  /** Attach a typed `ScriptBuilder` callback, `Stmt[]`, `{ $script }`, or function name string. */
  onChange(handler) {
    this._ctrl.onChange = resolveScriptArg(handler);
    return this;
  }

  /** Attach a portable JS/TS `$script` `onChange` handler (optionally with compile-time `bindings`). */
  onChangeScript(fnOrCode, bindings = undefined) {
    this._ctrl.onChange = scriptBlock(fnOrCode, bindings);
    return this;
  }

  toSpec() {
    return { ...this._ctrl };
  }

  toJSON() {
    return this.toSpec();
  }
}

/**
 * Fluent builder for declarative Flex / Grid / Stack / Card / Spacer layout containers.
 */
export class LayoutBuilder {
  /** @param {"column"|"row"|"grid"|"stack"|"spacer"|"card"} type */
  constructor(type = "column") {
    /** @private @type {Record<string, any>} */
    this._node = { type: String(type), children: [] };
  }

  id(value) { this._node.id = String(value); return this; }
  gap(value) { this._node.gap = value; return this; }
  padding(edges) { this._node.padding = edges; return this; }
  margin(edges) { this._node.margin = edges; return this; }
  align(value) { this._node.align = value; return this; }
  justify(value) { this._node.justify = value; return this; }
  columns(count) { this._node.columns = count; return this; }
  flex(weight) { this._node.flex = weight; return this; }
  width(value) { this._node.width = value; return this; }
  height(value) { this._node.height = value; return this; }
  minSize(minWidth, minHeight) { this._node.minWidth = minWidth; this._node.minHeight = minHeight; return this; }
  maxSize(maxWidth, maxHeight) { this._node.maxWidth = maxWidth; this._node.maxHeight = maxHeight; return this; }
  colSpan(span) { this._node.colSpan = span; return this; }
  bgColor(rgb) { this._node.bgColor = rgb; return this; }
  borderColor(rgb) { this._node.borderColor = rgb; return this; }
  borderRadius(px) { this._node.borderRadius = px; return this; }
  gradient(toRgb, angleDeg = 0) {
    this._node.gradientTo = toRgb;
    this._node.gradientAngle = angleDeg;
    return this;
  }

  /** Append a child layout container node. */
  container(type, fn) {
    const child = new LayoutBuilder(type);
    if (fn) fn(child);
    this._node.children.push(child.toSpec());
    return this;
  }

  row(fn) { return this.container("row", fn); }
  column(fn) { return this.container("column", fn); }
  grid(columns, fn) {
    const child = new LayoutBuilder("grid").columns(columns);
    if (fn) fn(child);
    this._node.children.push(child.toSpec());
    return this;
  }
  stack(fn) { return this.container("stack", fn); }
  card(fn) { return this.container("card", fn); }

  spacer(flex = 1) {
    this._node.children.push({ type: "spacer", flex });
    return this;
  }

  /** Append a control node via `ControlBuilder` callback or raw control object. */
  control(idOrNode, kindOrFn = undefined, fn = undefined) {
    if (typeof idOrNode === "object" && idOrNode !== null) {
      this._node.children.push(
        typeof idOrNode.toSpec === "function" ? idOrNode.toSpec() : idOrNode,
      );
      return this;
    }
    const ctrl = new ControlBuilder(idOrNode, kindOrFn);
    if (typeof fn === "function") fn(ctrl);
    this._node.children.push(ctrl.toSpec());
    return this;
  }

  /** Append a pre-built layout container or control object. */
  child(node) {
    this._node.children.push(typeof node.toSpec === "function" ? node.toSpec() : node);
    return this;
  }

  toSpec() {
    const out = { ...this._node };
    if (out.type === "spacer" && out.children.length === 0) {
      delete out.children;
    } else {
      out.children = [...this._node.children];
    }
    return out;
  }

  toJSON() {
    return this.toSpec();
  }
}

/**
 * Fluent builder for a wizard page / custom screen (`SpecPage`).
 */
export class ScreenBuilder {
  /** @param {string | undefined} [kind] */
  constructor(kind = undefined) {
    /** @private @type {Record<string, any>} */
    this._page = {};
    if (kind !== undefined) {
      this._page.kind = String(kind);
    }
  }

  kind(value) { this._page.kind = String(value); return this; }
  dlgId(value) { this._page.dlgId = value; return this; }
  caption(value) { this._page.caption = String(value); return this; }
  header(title, subtitle = undefined) {
    this._page.headerTitle = String(title);
    if (subtitle !== undefined) this._page.headerSubtitle = String(subtitle);
    return this;
  }
  fullWindow(value = true) { this._page.fullWindow = Boolean(value); return this; }
  backText(value) { this._page.backText = String(value); return this; }
  nextText(value) { this._page.nextText = String(value); return this; }
  clickNextText(value) { this._page.clickNextText = String(value); return this; }
  cancelText(value) { this._page.cancelText = String(value); return this; }
  dirVar(value) { this._page.dirVar = String(value); return this; }
  license(config) { this._page.license = config; return this; }
  flags(value) { this._page.flags = value; return this; }
  parms(items) { this._page.parms = [...items]; return this; }
  finishRunChecked(value = true) { this._page.finishRunChecked = Boolean(value); return this; }
  finishReadmeChecked(value = true) { this._page.finishReadmeChecked = Boolean(value); return this; }
  finishLinkUrl(url) { this._page.finishLinkUrl = String(url); return this; }

  onCreate(handler) {
    this._page.onCreate = resolveScriptArg(handler);
    return this;
  }
  onCreateScript(fnOrCode, bindings = undefined) {
    this._page.onCreate = scriptBlock(fnOrCode, bindings);
    return this;
  }
  onShow(handler) {
    this._page.onShow = resolveScriptArg(handler);
    return this;
  }
  onShowScript(fnOrCode, bindings = undefined) {
    this._page.onShow = scriptBlock(fnOrCode, bindings);
    return this;
  }
  onLeave(handler) {
    this._page.onLeave = resolveScriptArg(handler);
    return this;
  }
  onLeaveScript(fnOrCode, bindings = undefined) {
    this._page.onLeave = scriptBlock(fnOrCode, bindings);
    return this;
  }

  control(idOrNode, kind = undefined, fn = undefined) {
    if (!Array.isArray(this._page.controls)) {
      this._page.controls = [];
    }
    if (typeof idOrNode === "object" && idOrNode !== null) {
      this._page.controls.push(
        typeof idOrNode.toSpec === "function" ? idOrNode.toSpec() : idOrNode,
      );
      return this;
    }
    const ctrl = new ControlBuilder(idOrNode, kind);
    if (typeof fn === "function") fn(ctrl);
    this._page.controls.push(ctrl.toSpec());
    return this;
  }

  layout(typeOrBuilderOrNode, fn = undefined) {
    if (typeof typeOrBuilderOrNode === "string") {
      const lb = new LayoutBuilder(typeOrBuilderOrNode);
      if (typeof fn === "function") fn(lb);
      this._page.layout = lb.toSpec();
    } else if (typeOrBuilderOrNode && typeof typeOrBuilderOrNode.toSpec === "function") {
      this._page.layout = typeOrBuilderOrNode.toSpec();
    } else {
      this._page.layout = typeOrBuilderOrNode;
    }
    return this;
  }

  toSpec() {
    const out = { ...this._page };
    if (!out.kind) {
      if (out.controls || out.layout) out.kind = "nativeCustom";
      else if (out.onCreate) out.kind = "custom";
    }
    return out;
  }

  toJSON() {
    return this.toSpec();
  }
}

/**
 * Fluent builder for a `SpecSection` (leaf component or nested group).
 */
export class SectionBuilder {
  /** @param {string} name */
  constructor(name) {
    /** @private @type {Record<string, any>} */
    this._sec = { name: String(name), selected: true };
  }

  id(value) { this._sec.id = String(value); return this; }
  name(value) { this._sec.name = String(value); return this; }
  description(value) { this._sec.description = String(value); return this; }
  selected(value = true) { this._sec.selected = Boolean(value); return this; }
  readOnly(value = true) { this._sec.readOnly = Boolean(value); return this; }
  bold(value = true) { this._sec.bold = Boolean(value); return this; }
  hidden(value = true) { this._sec.hidden = Boolean(value); return this; }
  expanded(value = true) { this._sec.expanded = Boolean(value); return this; }
  group(value = true) { this._sec.group = Boolean(value); return this; }
  installTypes(indices) { this._sec.installTypes = [...indices]; return this; }
  extraSizeKb(kb) { this._sec.extraSizeKb = kb; return this; }

  file(source, dest, options = {}) {
    if (!Array.isArray(this._sec.files)) this._sec.files = [];
    this._sec.files.push({ source: String(source), dest: String(dest), ...options });
    return this;
  }

  inlineText(text, dest, options = {}) {
    if (!Array.isArray(this._sec.files)) this._sec.files = [];
    this._sec.files.push({ inlineText: String(text), dest: String(dest), ...options });
    return this;
  }

  inlineBytes(bytes, dest, options = {}) {
    if (!Array.isArray(this._sec.files)) this._sec.files = [];
    this._sec.files.push({ inlineBytes: Array.from(bytes), dest: String(dest), ...options });
    return this;
  }

  inlineBase64(base64, dest, options = {}) {
    if (!Array.isArray(this._sec.files)) this._sec.files = [];
    this._sec.files.push({ inlineBase64: String(base64), dest: String(dest), ...options });
    return this;
  }

  glob(config) {
    if (!Array.isArray(this._sec.filesGlob)) this._sec.filesGlob = [];
    this._sec.filesGlob.push(config);
    return this;
  }

  dir(path) {
    if (!Array.isArray(this._sec.dirs)) this._sec.dirs = [];
    this._sec.dirs.push(String(path));
    return this;
  }

  reg(entry) {
    if (!Array.isArray(this._sec.registry)) this._sec.registry = [];
    this._sec.registry.push(entry);
    return this;
  }

  ini(file, section, key, value, removeOnUninstall = true) {
    if (!Array.isArray(this._sec.ini)) this._sec.ini = [];
    this._sec.ini.push({ file, section, key, value, removeOnUninstall });
    return this;
  }

  shortcut(entry) {
    if (!Array.isArray(this._sec.shortcuts)) this._sec.shortcuts = [];
    this._sec.shortcuts.push(entry);
    return this;
  }

  envVar(entry) {
    if (!Array.isArray(this._sec.envVars)) this._sec.envVars = [];
    this._sec.envVars.push(entry);
    return this;
  }

  section(name, fn) {
    if (!Array.isArray(this._sec.children)) this._sec.children = [];
    this._sec.group = true;
    const child = new SectionBuilder(name);
    if (fn) fn(child);
    this._sec.children.push(child.toSpec());
    return this;
  }

  /** Append typed VM statements via a `ScriptBuilder` callback, `ScriptBuilder`, or `Stmt[]`. */
  run(handler) {
    appendSteps(this._sec, "steps", handler);
    return this;
  }

  /** Attach a portable JS/TS `$script` block for this section (optionally with compile-time `bindings`). */
  runScript(fnOrCode, bindings = undefined) {
    setRunScript(this._sec, fnOrCode, bindings);
    return this;
  }

  toSpec() {
    return { ...this._sec };
  }

  toJSON() {
    return this.toSpec();
  }
}

/**
 * Fluent programmatic builder for an RSIS Windows installer.
 */
export class Installer {
  /** @param {string} name */
  constructor(name) {
    /** @private @type {Record<string, any>} */
    this._spec = {
      schemaVersion: 1,
      name: String(name),
    };
  }

  id(value) { this._spec.id = String(value); return this; }
  name(value) { this._spec.name = String(value); return this; }
  nameDa(value) { this._spec.nameDa = String(value); return this; }
  version(value) { this._spec.version = String(value); return this; }
  publisher(value) { this._spec.publisher = String(value); return this; }
  description(value) { this._spec.description = String(value); return this; }
  outFile(value) { this._spec.outFile = String(value); return this; }
  arch(value) { this._spec.arch = value; return this; }
  installDir(value) { this._spec.installDir = String(value); return this; }
  installDirAutoAppend(value) { this._spec.installDirAutoAppend = String(value); return this; }
  installDirRegKey(config) { this._spec.installDirRegKey = config; return this; }
  sourceDateEpoch(epoch) { this._spec.sourceDateEpoch = epoch; return this; }
  baseDir(value) { this._spec.baseDir = String(value); return this; }
  silentInstall(mode) { this._spec.silentInstall = mode; return this; }
  silentUninstall(mode) { this._spec.silentUninstall = mode; return this; }
  autoClose(value = true) { this._spec.autoClose = Boolean(value); return this; }
  showInstDetails(mode) { this._spec.showInstDetails = mode; return this; }
  showUninstDetails(mode) { this._spec.showUninstDetails = mode; return this; }
  allowRootDir(value = true) { this._spec.allowRootDir = Boolean(value); return this; }
  fileBufSizeMb(mb) { this._spec.fileBufSizeMb = mb; return this; }
  customInstallTypeText(value) { this._spec.customInstallTypeText = String(value); return this; }
  noCustomInstallType(value = true) { this._spec.noCustomInstallType = Boolean(value); return this; }
  componentsOnlyOnCustom(value = true) { this._spec.componentsOnlyOnCustom = Boolean(value); return this; }

  compression(config) {
    this._spec.compression = { ...(this._spec.compression ?? {}), ...config };
    return this;
  }

  pe(config) {
    this._spec.pe = { ...(this._spec.pe ?? {}), ...config };
    return this;
  }

  ui(config) {
    this._spec.ui = { ...(this._spec.ui ?? {}), ...config };
    return this;
  }

  arp(config) {
    this._spec.arp = { ...(this._spec.arp ?? {}), ...config };
    return this;
  }

  upgrade(config) {
    this._spec.upgrade = { ...(this._spec.upgrade ?? {}), ...config };
    return this;
  }

  uninstall(config) {
    this._spec.uninstall = { ...(this._spec.uninstall ?? {}), ...config };
    return this;
  }

  uninstallSteps(handler) {
    if (!this._spec.uninstall || typeof this._spec.uninstall !== "object") {
      this._spec.uninstall = {};
    }
    appendSteps(this._spec.uninstall, "steps", handler);
    return this;
  }

  uninstallRun(handler) {
    return this.uninstallSteps(handler);
  }

  uninstallRunScript(fnOrCode, bindings = undefined) {
    if (!this._spec.uninstall || typeof this._spec.uninstall !== "object") {
      this._spec.uninstall = {};
    }
    setRunScript(this._spec.uninstall, fnOrCode, bindings);
    return this;
  }

  autoUninstall(value = true) {
    this._spec.autoUninstall = Boolean(value);
    return this;
  }

  variable(name, initialValue = "") {
    if (!this._spec.variables) this._spec.variables = {};
    this._spec.variables[String(name)] = String(initialValue);
    return this;
  }

  variables(map) {
    this._spec.variables = { ...(this._spec.variables ?? {}), ...map };
    return this;
  }

  language(lang) {
    if (!Array.isArray(this._spec.languages)) this._spec.languages = [];
    this._spec.languages.push(lang);
    return this;
  }

  langString(key, langId, text) {
    if (!this._spec.langStrings) this._spec.langStrings = {};
    if (!this._spec.langStrings[key]) this._spec.langStrings[key] = {};
    this._spec.langStrings[key][String(langId)] = String(text);
    return this;
  }

  licenseLangString(key, langId, text) {
    if (!this._spec.licenseLangStrings) this._spec.licenseLangStrings = {};
    if (!this._spec.licenseLangStrings[key]) this._spec.licenseLangStrings[key] = {};
    this._spec.licenseLangStrings[key][String(langId)] = String(text);
    return this;
  }

  installType(displayName) {
    if (!Array.isArray(this._spec.installTypes)) this._spec.installTypes = [];
    this._spec.installTypes.push(String(displayName));
    return this;
  }

  file(source, dest, options = {}) {
    if (!Array.isArray(this._spec.files)) this._spec.files = [];
    this._spec.files.push({ source: String(source), dest: String(dest), ...options });
    return this;
  }

  inlineText(text, dest, options = {}) {
    if (!Array.isArray(this._spec.files)) this._spec.files = [];
    this._spec.files.push({ inlineText: String(text), dest: String(dest), ...options });
    return this;
  }

  inlineBytes(bytes, dest, options = {}) {
    if (!Array.isArray(this._spec.files)) this._spec.files = [];
    this._spec.files.push({ inlineBytes: Array.from(bytes), dest: String(dest), ...options });
    return this;
  }

  inlineBase64(base64, dest, options = {}) {
    if (!Array.isArray(this._spec.files)) this._spec.files = [];
    this._spec.files.push({ inlineBase64: String(base64), dest: String(dest), ...options });
    return this;
  }

  glob(config) {
    if (!Array.isArray(this._spec.filesGlob)) this._spec.filesGlob = [];
    this._spec.filesGlob.push(config);
    return this;
  }

  dir(path) {
    if (!Array.isArray(this._spec.dirs)) this._spec.dirs = [];
    this._spec.dirs.push(String(path));
    return this;
  }

  reg(entry) {
    if (!Array.isArray(this._spec.registry)) this._spec.registry = [];
    this._spec.registry.push(entry);
    return this;
  }

  ini(file, section, key, value, removeOnUninstall = true) {
    if (!Array.isArray(this._spec.ini)) this._spec.ini = [];
    this._spec.ini.push({ file, section, key, value, removeOnUninstall });
    return this;
  }

  shortcut(entry) {
    if (!Array.isArray(this._spec.shortcuts)) this._spec.shortcuts = [];
    this._spec.shortcuts.push(entry);
    return this;
  }

  envVar(entry) {
    if (!Array.isArray(this._spec.envVars)) this._spec.envVars = [];
    this._spec.envVars.push(entry);
    return this;
  }

  section(name, fn) {
    if (!Array.isArray(this._spec.sections)) this._spec.sections = [];
    const sec = new SectionBuilder(name);
    if (fn) fn(sec);
    this._spec.sections.push(sec.toSpec());
    return this;
  }

  page(kindOrPage, fn = undefined) {
    if (!this._spec.ui) this._spec.ui = {};
    if (!Array.isArray(this._spec.ui.pages)) this._spec.ui.pages = [];
    if (typeof kindOrPage === "string") {
      const sb = new ScreenBuilder(kindOrPage);
      if (typeof fn === "function") fn(sb);
      this._spec.ui.pages.push(sb.toSpec());
    } else if (kindOrPage && typeof kindOrPage.toSpec === "function") {
      this._spec.ui.pages.push(kindOrPage.toSpec());
    } else {
      this._spec.ui.pages.push(kindOrPage);
    }
    return this;
  }

  screen(fn) {
    if (!this._spec.ui) this._spec.ui = {};
    if (!Array.isArray(this._spec.ui.pages)) this._spec.ui.pages = [];
    const sb = new ScreenBuilder();
    if (typeof fn === "function") fn(sb);
    this._spec.ui.pages.push(sb.toSpec());
    return this;
  }

  run(handler) {
    appendSteps(this._spec, "steps", handler);
    return this;
  }

  runScript(fnOrCode, bindings = undefined) {
    setRunScript(this._spec, fnOrCode, bindings);
    return this;
  }

  fn(name, paramsOrHandler, handler = undefined) {
    if (!this._spec.functions) this._spec.functions = [];
    if (typeof paramsOrHandler === "function" || isScriptBuilder(paramsOrHandler)) {
      this._spec.functions.push({
        name: String(name),
        params: [],
        body: resolveScriptArg(paramsOrHandler),
      });
    } else if (Array.isArray(paramsOrHandler) && handler !== undefined) {
      this._spec.functions.push({
        name: String(name),
        params: [...paramsOrHandler],
        body: resolveScriptArg(handler),
      });
    } else if (paramsOrHandler && typeof paramsOrHandler === "object" && "$script" in paramsOrHandler) {
      this._spec.functions.push({ name: String(name), ...paramsOrHandler });
    } else if (Array.isArray(paramsOrHandler)) {
      if (paramsOrHandler.some((item) => !item || typeof item !== "object" || typeof item.type !== "string")) {
        throw new TypeError(
          `Installer.fn('${name}'): when passing parameter names, a handler argument is required.`,
        );
      }
      this._spec.functions.push({
        name: String(name),
        params: [],
        body: paramsOrHandler,
      });
    } else {
      throw new TypeError(
        `Installer.fn('${name}'): expected a ScriptBuilder callback, Stmt[], or scriptBlock().`,
      );
    }
    return this;
  }

  fnScript(name, fnOrCode, bindingsOrOptions = undefined) {
    if (!this._spec.functions) this._spec.functions = [];
    const blk = scriptBlock(fnOrCode, bindingsOrOptions);
    this._spec.functions.push({ name: String(name), ...blk });
    return this;
  }

  uninstallFn(name, paramsOrHandler, handler = undefined) {
    if (!this._spec.uninstallFunctions) this._spec.uninstallFunctions = [];
    if (typeof paramsOrHandler === "function" || isScriptBuilder(paramsOrHandler)) {
      this._spec.uninstallFunctions.push({
        name: String(name),
        params: [],
        body: resolveScriptArg(paramsOrHandler),
      });
    } else if (Array.isArray(paramsOrHandler) && handler !== undefined) {
      this._spec.uninstallFunctions.push({
        name: String(name),
        params: [...paramsOrHandler],
        body: resolveScriptArg(handler),
      });
    } else if (paramsOrHandler && typeof paramsOrHandler === "object" && "$script" in paramsOrHandler) {
      this._spec.uninstallFunctions.push({ name: String(name), ...paramsOrHandler });
    } else if (Array.isArray(paramsOrHandler)) {
      if (paramsOrHandler.some((item) => !item || typeof item !== "object" || typeof item.type !== "string")) {
        throw new TypeError(
          `Installer.uninstallFn('${name}'): when passing parameter names, a handler argument is required.`,
        );
      }
      this._spec.uninstallFunctions.push({
        name: String(name),
        params: [],
        body: paramsOrHandler,
      });
    } else {
      throw new TypeError(
        `Installer.uninstallFn('${name}'): expected a ScriptBuilder callback, Stmt[], or scriptBlock().`,
      );
    }
    return this;
  }

  uninstallFnScript(name, fnOrCode, bindingsOrOptions = undefined) {
    if (!this._spec.uninstallFunctions) this._spec.uninstallFunctions = [];
    const blk = scriptBlock(fnOrCode, bindingsOrOptions);
    this._spec.uninstallFunctions.push({ name: String(name), ...blk });
    return this;
  }

  /**
   * Register installer callbacks. Function values are invoked immediately as typed
   * `ScriptBuilder` callbacks (unlike `defineInstaller`, which serializes JS functions
   * as `$script` blocks via `fn.toString()`). Use `callbacksScript` for `$script` callbacks.
   */
  callbacks(map) {
    if (!this._spec.callbacks) this._spec.callbacks = {};
    for (const [k, v] of Object.entries(map)) {
      if (v !== undefined && v !== null) {
        this._spec.callbacks[k] = typeof v === "function" ? resolveScriptArg(v) : v;
      }
    }
    return this;
  }

  callbacksScript(map) {
    if (!this._spec.callbacks) this._spec.callbacks = {};
    for (const [k, v] of Object.entries(map)) {
      if (v !== undefined && v !== null) {
        this._spec.callbacks[k] = typeof v === "function" || typeof v === "string" ? scriptBlock(v) : v;
      }
    }
    return this;
  }

  uninstallCallbacks(map) {
    if (!this._spec.uninstallCallbacks) this._spec.uninstallCallbacks = {};
    for (const [k, v] of Object.entries(map)) {
      if (v !== undefined && v !== null) {
        this._spec.uninstallCallbacks[k] = typeof v === "function" ? resolveScriptArg(v) : v;
      }
    }
    return this;
  }

  uninstallCallbacksScript(map) {
    if (!this._spec.uninstallCallbacks) this._spec.uninstallCallbacks = {};
    for (const [k, v] of Object.entries(map)) {
      if (v !== undefined && v !== null) {
        this._spec.uninstallCallbacks[k] =
          typeof v === "function" || typeof v === "string" ? scriptBlock(v) : v;
      }
    }
    return this;
  }

  /** Return the normalized `InstallerSpec` plain JSON object. */
  toSpec() {
    return normalizeSpec(this._spec);
  }

  /** Return a full `rsis-sdk/v1` `SdkRequest` envelope. */
  toRequest(options = {}) {
    return toSdkRequest(this._spec, options);
  }

  toJSON() {
    return this.toSpec();
  }

  build(options = {}) {
    return buildInstaller(this._spec, options);
  }

  buildSync(options = {}) {
    return buildInstallerSync(this._spec, options);
  }

  validate(options = {}) {
    return validateInstaller(this._spec, options);
  }

  validateSync(options = {}) {
    return validateInstallerSync(this._spec, options);
  }

  dumpIr(options = {}) {
    return dumpIr(this._spec, options);
  }

  dumpIrSync(options = {}) {
    return dumpIrSync(this._spec, options);
  }
}

export { isExprNode };

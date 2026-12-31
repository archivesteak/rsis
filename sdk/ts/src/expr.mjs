// ============================================================================
// Typed VM Expression AST (`ExprNode` & `expr.*` constructors)
// ============================================================================

const EXPR_BRAND = Symbol.for("@rsis/sdk/ExprNode");
const RAW_AST_BRAND = Symbol.for("@rsis/sdk/RawExprAst");

function tagRawAst(node) {
  if (node && typeof node === "object" && !Object.prototype.hasOwnProperty.call(node, RAW_AST_BRAND)) {
    Object.defineProperty(node, RAW_AST_BRAND, { value: true, enumerable: false });
  }
  return node;
}

const EXACT_KEYS = (obj, allowed) => {
  const keys = Object.keys(obj);
  return keys.length === allowed.length && allowed.every((k) => Object.prototype.hasOwnProperty.call(obj, k));
};

const SUBSET_KEYS = (obj, required, allowed) => {
  const keys = Object.keys(obj);
  return (
    required.every((k) => Object.prototype.hasOwnProperty.call(obj, k)) &&
    keys.every((k) => allowed.includes(k))
  );
};

function isRawExprAst(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  if (value[RAW_AST_BRAND] === true) return true;
  if (typeof value.type !== "string" || !KNOWN_EXPR_TYPES.has(value.type)) return false;
  switch (value.type) {
    case "null":
    case "isAdmin":
    case "isWow64":
    case "getOsVersion":
      return EXACT_KEYS(value, ["type"]);
    case "bool":
      return EXACT_KEYS(value, ["type", "value"]) && typeof value.value === "boolean";
    case "int":
      return EXACT_KEYS(value, ["type", "value"]) && typeof value.value === "number";
    case "str":
    case "template":
      return EXACT_KEYS(value, ["type", "value"]) && typeof value.value === "string";
    case "var":
    case "langStr":
      return EXACT_KEYS(value, ["type", "name"]) && typeof value.name === "string";
    case "builtin":
    case "knownFolder":
      return EXACT_KEYS(value, ["type", "id"]) && typeof value.id === "string";
    case "list":
      return EXACT_KEYS(value, ["type", "items"]) && Array.isArray(value.items);
    case "map":
      return (
        EXACT_KEYS(value, ["type", "entries"]) &&
        Boolean(value.entries) &&
        typeof value.entries === "object" &&
        !Array.isArray(value.entries)
      );
    case "unary":
      return EXACT_KEYS(value, ["type", "op", "expr"]) && typeof value.op === "string";
    case "binary":
      return EXACT_KEYS(value, ["type", "op", "lhs", "rhs"]) && typeof value.op === "string";
    case "index":
      return EXACT_KEYS(value, ["type", "target", "index"]);
    case "call":
      return EXACT_KEYS(value, ["type", "func", "args"]) && typeof value.func === "string" && Array.isArray(value.args);
    case "strOp":
    case "listOp":
      return EXACT_KEYS(value, ["type", "op", "args"]) && typeof value.op === "string" && Array.isArray(value.args);
    case "fileExists":
    case "dirExists":
    case "getFileSize":
    case "readTextFile":
    case "readDir":
    case "getSignerPublicKeyHash":
    case "getSignerThumbprint":
    case "getInstallerIdentity":
      return EXACT_KEYS(value, ["type", "path"]);
    case "getFullPath":
      return SUBSET_KEYS(value, ["type", "path"], ["type", "path", "short_name", "shortName"]);
    case "getEnv":
    case "processRunning":
      return EXACT_KEYS(value, ["type", "name"]);
    case "expandEnv":
      return EXACT_KEYS(value, ["type", "input"]);
    case "regRead":
      return SUBSET_KEYS(value, ["type", "root", "subkey", "name"], ["type", "root", "subkey", "name", "as_dword", "asDword"]);
    case "iniRead":
      return EXACT_KEYS(value, ["type", "file", "section", "key"]);
    case "getWinVer":
      return EXACT_KEYS(value, ["type", "field"]);
    case "verifySignature":
      return SUBSET_KEYS(
        value,
        ["type", "path"],
        ["type", "path", "match_self", "matchSelf", "spki_sha256", "spkiSha256", "thumbprints", "require_timestamp", "requireTimestamp"],
      );
    case "uiGetControl":
      return EXACT_KEYS(value, ["type", "id"]);
    case "uiControlState":
      return SUBSET_KEYS(value, ["type", "target", "action"], ["type", "target", "action", "args"]);
    case "uiSendMessage":
      return SUBSET_KEYS(value, ["type", "target", "msg"], ["type", "target", "msg", "w_param", "wParam", "l_param", "lParam"]);
    default:
      return false;
  }
}

const KNOWN_EXPR_TYPES = new Set([
  "null",
  "bool",
  "int",
  "str",
  "template",
  "var",
  "builtin",
  "knownFolder",
  "langStr",
  "list",
  "map",
  "unary",
  "binary",
  "index",
  "call",
  "strOp",
  "listOp",
  "fileExists",
  "dirExists",
  "getFileSize",
  "getFullPath",
  "readTextFile",
  "readDir",
  "getEnv",
  "expandEnv",
  "regRead",
  "iniRead",
  "isAdmin",
  "isWow64",
  "getWinVer",
  "getOsVersion",
  "verifySignature",
  "getSignerPublicKeyHash",
  "getSignerThumbprint",
  "getInstallerIdentity",
  "processRunning",
  "uiGetControl",
  "uiControlState",
  "uiSendMessage",
]);

function bigintToSafeInt(value) {
  if (value < BigInt(Number.MIN_SAFE_INTEGER) || value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError(`bigint value out of safe JSON integer range: ${value}`);
  }
  return Number(value);
}

/**
 * Check whether a value is an `ExprNode` wrapper.
 * @param {unknown} value
 * @returns {value is ExprNode}
 */
export function isExprNode(value) {
  return Boolean(value && typeof value === "object" && value[EXPR_BRAND] === true);
}

/**
 * Convert a raw JS primitive, array, plain object, `ExprNode`, or raw AST `Expr` into a JSON `Expr` object.
 * @param {unknown} value
 * @returns {Record<string, any>}
 */
export function toExpr(value) {
  if (isExprNode(value)) {
    return value.toJson();
  }
  if (value === null || value === undefined) {
    return { type: "null" };
  }
  if (typeof value === "boolean") {
    return { type: "bool", value };
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError(`Cannot encode non-finite number as RSIS Expr: ${value}`);
    }
    if (Number.isInteger(value)) {
      return { type: "int", value };
    }
    // Preserve finite fractional values accurately (required by Direct2D canvas ops).
    return { type: "str", value: String(value) };
  }
  if (typeof value === "bigint") {
    return { type: "int", value: bigintToSafeInt(value) };
  }
  if (typeof value === "string") {
    return { type: "str", value };
  }
  if (Array.isArray(value)) {
    return { type: "list", items: value.map(toExpr) };
  }
  if (typeof value === "object") {
    if (isRawExprAst(value)) {
      return value;
    }
    const entries = {};
    for (const [k, v] of Object.entries(value)) {
      if (v !== undefined) {
        entries[k] = toExpr(v);
      }
    }
    return tagRawAst({ type: "map", entries });
  }
  throw new TypeError(`Unsupported value for RSIS Expr: ${typeof value}`);
}

/**
 * Convert a path argument into an `Expr` JSON node.
 * Plain strings containing `$` (e.g. `"$INSTDIR\\config.ini"`) are automatically
 * encoded as `{ type: "template", value }`; plain strings without `$` encode as
 * `{ type: "str", value }`. Explicit `ExprNode` instances (including
 * `expr.str("$LITERAL")`) and raw `{ type }` AST objects pass through untouched.
 * @param {unknown} value
 * @returns {Record<string, any>}
 */
export function toPathExpr(value) {
  if (isExprNode(value)) {
    return value.toJson();
  }
  if (typeof value === "string") {
    return value.includes("$")
      ? { type: "template", value }
      : { type: "str", value };
  }
  return toExpr(value);
}

/**
 * Encode a numeric or expression argument for Direct2D canvas operations.
 * Whole integers encode as `{ type: "int" }`; finite fractional floats encode as `{ type: "str" }`.
 * @param {unknown} value
 * @returns {Record<string, any>}
 */
export function toCanvasArg(value) {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError(`Canvas argument must be finite, got ${value}`);
    }
    return Number.isInteger(value)
      ? { type: "int", value }
      : { type: "str", value: String(value) };
  }
  return toExpr(value);
}

/**
 * Immutable typed wrapper around a canonical `rsis-sdk/v1` `Expr` JSON node.
 */
export class ExprNode {
  /** @param {Record<string, any>} node */
  constructor(node) {
    /** @private @readonly */
    this._node = tagRawAst(node);
    this[EXPR_BRAND] = true;
  }

  /** Return the raw canonical `Expr` JSON object. */
  toJson() {
    return this._node;
  }

  /** Standard `JSON.stringify()` hook so `ExprNode` embeds cleanly inside specs. */
  toJSON() {
    return this._node;
  }

  // ---- Comparisons & Boolean Logic ----
  eq(rhs) { return binary("eq", this, rhs); }
  ne(rhs) { return binary("ne", this, rhs); }
  lt(rhs) { return binary("lt", this, rhs); }
  le(rhs) { return binary("le", this, rhs); }
  gt(rhs) { return binary("gt", this, rhs); }
  ge(rhs) { return binary("ge", this, rhs); }
  strEq(rhs) { return binary("strEq", this, rhs); }
  strNe(rhs) { return binary("strNe", this, rhs); }
  strEqCi(rhs) { return binary("strEqCi", this, rhs); }
  strNeCi(rhs) { return binary("strNeCi", this, rhs); }
  strictEq(rhs) { return binary("strictEq", this, rhs); }
  strictNe(rhs) { return binary("strictNe", this, rhs); }
  and(rhs) { return binary("and", this, rhs); }
  or(rhs) { return binary("or", this, rhs); }
  not() { return unary("not", this); }

  // ---- Arithmetic & Bitwise ----
  add(rhs) { return binary("add", this, rhs); }
  sub(rhs) { return binary("sub", this, rhs); }
  mul(rhs) { return binary("mul", this, rhs); }
  div(rhs) { return binary("div", this, rhs); }
  mod(rhs) { return binary("mod", this, rhs); }
  neg() { return unary("neg", this); }
  bitAnd(rhs) { return binary("bitAnd", this, rhs); }
  bitOr(rhs) { return binary("bitOr", this, rhs); }
  bitXor(rhs) { return binary("bitXor", this, rhs); }
  bitNot() { return unary("bitNot", this); }
  shl(rhs) { return binary("shl", this, rhs); }
  sar(rhs) { return binary("sar", this, rhs); }
  shr(rhs) { return binary("shr", this, rhs); }

  // ---- Conversions & Indexing ----
  toInt() { return unary("toInt", this); }
  toStr() { return unary("toStr", this); }
  at(index) { return new ExprNode({ type: "index", target: this._node, index: toExpr(index) }); }

  // ---- String Operations ----
  concat(...parts) {
    return parts.reduce((acc, p) => binary("concat", acc, p), this);
  }
  len() { return strOp("len", this); }
  slice(start, end) {
    return end === undefined ? strOp("slice", this, start) : strOp("slice", this, start, end);
  }
  lower() { return strOp("lower", this); }
  upper() { return strOp("upper", this); }
  trim() { return strOp("trim", this); }
  contains(needle) { return strOp("contains", this, needle); }
  startsWith(prefix) { return strOp("startsWith", this, prefix); }
  endsWith(suffix) { return strOp("endsWith", this, suffix); }
  replace(from, to) { return strOp("replace", this, from, to); }
  split(delimiter) { return strOp("split", this, delimiter); }
  indexOf(needle) { return strOp("indexOf", this, needle); }

  // ---- List & Map Operations ----
  listLen() { return listOp("len", this); }
  listContains(item) { return listOp("contains", this, item); }
  join(separator = ",") { return listOp("join", this, separator); }
  push(item) { return listOp("push", this, item); }
  pop() { return listOp("pop", this); }
  mapKeys() { return listOp("mapKeys", this); }
  mapHas(key) { return listOp("mapHas", this, key); }
  mapDelete(key) { return listOp("mapDelete", this, key); }
}

function unary(op, value) {
  return new ExprNode({ type: "unary", op, expr: toExpr(value) });
}

function binary(op, lhs, rhs) {
  return new ExprNode({ type: "binary", op, lhs: toExpr(lhs), rhs: toExpr(rhs) });
}

function strOp(op, ...args) {
  return new ExprNode({ type: "strOp", op, args: args.map(toExpr) });
}

function listOp(op, ...args) {
  return new ExprNode({ type: "listOp", op, args: args.map(toExpr) });
}

/**
 * Typed constructors for every `rsis-sdk/v1` `Expr` variant.
 */
export const expr = {
  /** Wrap a raw AST `Expr` object in an `ExprNode`. */
  raw(node) {
    return new ExprNode(node);
  },

  /** Literal `null`. */
  null_() {
    return new ExprNode({ type: "null" });
  },

  /** Literal boolean. */
  bool(value) {
    return new ExprNode({ type: "bool", value: Boolean(value) });
  },

  /** Literal 64-bit integer. */
  int(value) {
    if (typeof value === "bigint") {
      return new ExprNode({ type: "int", value: bigintToSafeInt(value) });
    }
    const num = Number(value);
    if (!Number.isFinite(num) || !Number.isInteger(num)) {
      throw new RangeError(`RSIS int Expr requires a finite integer (got ${value}); use expr.str(...) or canvas float args for decimals`);
    }
    return new ExprNode({ type: "int", value: num });
  },

  /** Literal string. */
  str(value) {
    return new ExprNode({ type: "str", value: String(value) });
  },

  /** RSIS `$VAR` / `$INSTDIR` template string interpolated at runtime. */
  template(value) {
    return new ExprNode({ type: "template", value: String(value) });
  },

  /**
   * Path expression that auto-promotes plain strings containing `$` to `template`,
   * encodes plain strings without `$` as `str`, and passes explicit `ExprNode`
   * values (including `expr.str("$LITERAL")`) or raw `Expr` objects through untouched.
   */
  path(value) {
    return isExprNode(value) ? value : new ExprNode(toPathExpr(value));
  },

  /** Read a VM local or declared global variable by name. */
  var_(name) {
    return new ExprNode({ type: "var", name: String(name) });
  },

  /** Read a built-in installer runtime variable (`instDir`, `outDir`, `exePath`, `silent`, ...). */
  builtin(id) {
    return new ExprNode({ type: "builtin", id: String(id) });
  },

  /** Resolve a Windows known folder (`programFiles64`, `localAppData`, `desktop`, ...). */
  knownFolder(id) {
    return new ExprNode({ type: "knownFolder", id: String(id) });
  },

  /** Resolve a localized string table entry from `langStrings`. */
  langStr(name) {
    return new ExprNode({ type: "langStr", name: String(name) });
  },

  /** Construct a list expression. */
  list(items = []) {
    return new ExprNode({ type: "list", items: items.map(toExpr) });
  },

  /** Construct a map expression. */
  map(entries = {}) {
    const encoded = {};
    for (const [k, v] of Object.entries(entries)) {
      if (v !== undefined) {
        encoded[k] = toExpr(v);
      }
    }
    return new ExprNode({ type: "map", entries: encoded });
  },

  /** Unary expression constructor. */
  unary,

  /** Binary expression constructor. */
  binary,

  /** Call a VM function by name with expression arguments. */
  call(func, args = []) {
    return new ExprNode({ type: "call", func: String(func), args: args.map(toExpr) });
  },

  /** Direct string op constructor. */
  strOp,

  /** Direct list/map op constructor. */
  listOp,

  // ---- OS / Environment / Filesystem ----
  isAdmin() {
    return new ExprNode({ type: "isAdmin" });
  },
  isWow64() {
    return new ExprNode({ type: "isWow64" });
  },
  winVer(field) {
    return new ExprNode({ type: "getWinVer", field: String(field) });
  },
  osVersion() {
    return new ExprNode({ type: "getOsVersion" });
  },
  fileExists(path) {
    return new ExprNode({ type: "fileExists", path: toPathExpr(path) });
  },
  dirExists(path) {
    return new ExprNode({ type: "dirExists", path: toPathExpr(path) });
  },
  fileSize(path) {
    return new ExprNode({ type: "getFileSize", path: toPathExpr(path) });
  },
  fullPath(path, shortName = false) {
    return new ExprNode({ type: "getFullPath", path: toPathExpr(path), shortName: Boolean(shortName) });
  },
  readTextFile(path) {
    return new ExprNode({ type: "readTextFile", path: toPathExpr(path) });
  },
  readDir(path) {
    return new ExprNode({ type: "readDir", path: toPathExpr(path) });
  },
  getEnv(name) {
    return new ExprNode({ type: "getEnv", name: toExpr(name) });
  },
  expandEnv(input) {
    return new ExprNode({ type: "expandEnv", input: toExpr(input) });
  },

  // ---- Registry / INI / Processes ----
  regReadStr(root, subkey, name) {
    return new ExprNode({
      type: "regRead",
      root: String(root),
      subkey: toExpr(subkey),
      name: toExpr(name),
      asDword: false,
    });
  },
  regReadDword(root, subkey, name) {
    return new ExprNode({
      type: "regRead",
      root: String(root),
      subkey: toExpr(subkey),
      name: toExpr(name),
      asDword: true,
    });
  },
  iniRead(file, section, key) {
    return new ExprNode({
      type: "iniRead",
      file: toPathExpr(file),
      section: toExpr(section),
      key: toExpr(key),
    });
  },
  processRunning(name) {
    return new ExprNode({ type: "processRunning", name: toExpr(name) });
  },

  // ---- UI Expressions ----
  uiGetControl(id) {
    return new ExprNode({ type: "uiGetControl", id: toExpr(id) });
  },
  uiGetState(target) {
    return new ExprNode({
      type: "uiControlState",
      target: toExpr(target),
      action: 2,
      args: [],
    });
  },
  uiGetSelection(target) {
    return new ExprNode({
      type: "uiControlState",
      target: toExpr(target),
      action: 7,
      args: [],
    });
  },
  uiGetText(target) {
    return new ExprNode({
      type: "uiControlState",
      target: toExpr(target),
      action: 9,
      args: [],
    });
  },
  uiSendMessage(target, msg, wParam = 0, lParam = 0) {
    return new ExprNode({
      type: "uiSendMessage",
      target: toExpr(target),
      msg: toExpr(msg),
      wParam: toExpr(wParam),
      lParam: toExpr(lParam),
    });
  },

  // ---- Authenticode / Cryptographic Identity ----
  verifySignature(path, options = {}) {
    return new ExprNode({
      type: "verifySignature",
      path: toPathExpr(path),
      matchSelf: Boolean(options.matchSelf ?? false),
      spkiSha256: (options.spkiSha256 ?? []).map(toExpr),
      thumbprints: (options.thumbprints ?? []).map(toExpr),
      requireTimestamp: Boolean(options.requireTimestamp ?? false),
    });
  },
  signerSpki(path) {
    return new ExprNode({ type: "getSignerPublicKeyHash", path: toPathExpr(path) });
  },
  signerThumbprint(path) {
    return new ExprNode({ type: "getSignerThumbprint", path: toPathExpr(path) });
  },
  installerIdentity(path) {
    return new ExprNode({ type: "getInstallerIdentity", path: toPathExpr(path) });
  },

  // ---- Shorthand Built-in Accessors ----
  instDir() { return expr.builtin("instDir"); },
  outDir() { return expr.builtin("outDir"); },
  exeDir() { return expr.builtin("exeDir"); },
  exePath() { return expr.builtin("exePath"); },
  tempDir() { return expr.builtin("tempDir"); },
  silent() { return expr.builtin("silent"); },
  appName() { return expr.builtin("appName"); },
};

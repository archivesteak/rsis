// ============================================================================
// Shared CLI Bridge (`rsis-sdk/v1` over stdin/stdout)
// ============================================================================

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import { normalizeSpec } from "./helpers.mjs";

const MAX_CLI_BUFFER_BYTES = 64 * 1024 * 1024;

export const SDK_PROTOCOL = "rsis-sdk/v1";
export const SDK_VERSION = "0.1.0";

/**
 * Error thrown when an `rsis sdk` invocation fails or reports diagnostics.
 */
export class RsisSdkError extends Error {
  /**
   * @param {string} message
   * @param {{ diagnostics?: { path: string, message: string }[], exitCode?: number | null, report?: any, command?: string[], stderr?: string }} [details]
   */
  constructor(message, details = {}) {
    super(message);
    this.name = "RsisSdkError";
    /** @type {{ path: string, message: string }[]} */
    this.diagnostics = Array.isArray(details.diagnostics) ? details.diagnostics : [];
    /** @type {number | null} */
    this.exitCode = details.exitCode ?? null;
    /** @type {any} */
    this.report = details.report ?? null;
    /** @type {string[]} */
    this.command = details.command ?? [];
    /** @type {string} */
    this.stderr = details.stderr ?? "";
  }
}

/**
 * Resolve the `rsis` CLI executable in canonical `PROTOCOL.md` priority order:
 * 1. Explicit `rsisPath`
 * 2. `RSIS_BIN` environment variable
 * 3. `RSIS_EXECUTABLE` environment variable
 * 4. `rsis` (or `rsis.exe` on Windows) on `PATH`
 *
 * @param {string} [rsisPath]
 * @returns {string}
 */
export function findRsisBinary(rsisPath = undefined) {
  if (rsisPath && String(rsisPath).trim().length > 0) {
    return String(rsisPath).trim();
  }
  if (process.env.RSIS_BIN && process.env.RSIS_BIN.trim().length > 0) {
    return process.env.RSIS_BIN.trim();
  }
  if (process.env.RSIS_EXECUTABLE && process.env.RSIS_EXECUTABLE.trim().length > 0) {
    return process.env.RSIS_EXECUTABLE.trim();
  }
  return process.platform === "win32" ? "rsis.exe" : "rsis";
}

function extractBuildOptions(options = {}) {
  /** @type {Record<string, any>} */
  const out = {};
  const fields = [
    "out",
    "baseDir",
    "stubDir",
    "stub",
    "arch",
    "compressor",
    "solid",
    "level",
    "dictSize",
    "reproducible",
    "warningsAsErrors",
  ];
  for (const key of fields) {
    if (options[key] !== undefined && options[key] !== null) {
      out[key] = options[key];
    }
  }
  if (out.dictSize === undefined && options.dictSizeMb !== undefined) {
    out.dictSize = options.dictSizeMb;
  }
  return out;
}

/**
 * Wrap an `InstallerConfig` or `Installer` in a wire-ready `rsis-sdk/v1` `SdkRequest` envelope.
 * @param {Record<string, any>} specOrInstaller
 * @param {Record<string, any>} [options]
 */
export function toSdkRequest(specOrInstaller, options = {}) {
  const rawSpec =
    specOrInstaller && typeof specOrInstaller.toSpec === "function"
      ? specOrInstaller.toSpec()
      : specOrInstaller;

  return {
    protocol: SDK_PROTOCOL,
    sdk: {
      language: options.sdkLanguage ?? "ts",
      version: options.sdkVersion ?? SDK_VERSION,
    },
    options: extractBuildOptions(options),
    spec: normalizeSpec(rawSpec),
  };
}

function stripBom(text) {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

function tryParseJson(text) {
  const trimmed = stripBom(String(text || "")).trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    return null;
  }
}

function runCliSync(rsisBin, args, input = undefined, options = {}) {
  const cwd = typeof options === "string" ? options : options?.cwd;
  const timeout = typeof options === "object" && options?.timeoutMs !== undefined ? options.timeoutMs : undefined;
  const res = spawnSync(rsisBin, args, {
    input,
    cwd,
    timeout,
    encoding: "utf8",
    maxBuffer: MAX_CLI_BUFFER_BYTES,
    windowsHide: true,
  });
  if (res.error) {
    throw new RsisSdkError(`Failed to execute RSIS CLI '${rsisBin}': ${res.error.message}`, {
      command: [rsisBin, ...args],
    });
  }
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function runCliAsync(rsisBin, args, input = undefined, options = {}) {
  const cwd = typeof options === "string" ? options : options?.cwd;
  const timeoutMs = typeof options === "object" ? options?.timeoutMs : undefined;
  const signal = typeof options === "object" ? options?.signal : undefined;

  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(
        new RsisSdkError(`RSIS CLI invocation aborted before start`, {
          command: [rsisBin, ...args],
        }),
      );
      return;
    }

    const child = spawn(rsisBin, args, {
      cwd,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    const stdoutChunks = [];
    const stderrChunks = [];
    let stdoutLen = 0;
    let stderrLen = 0;
    let settled = false;
    let timer = null;

    const cleanup = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        child.kill();
      } catch {
        // Ignore kill failures if child already exited.
      }
      reject(err);
    };

    const onAbort = () => {
      fail(
        new RsisSdkError(`RSIS CLI invocation aborted`, {
          command: [rsisBin, ...args],
        }),
      );
    };

    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }
    if (typeof timeoutMs === "number" && timeoutMs > 0) {
      timer = setTimeout(() => {
        fail(
          new RsisSdkError(`RSIS CLI timed out after ${timeoutMs} ms`, {
            command: [rsisBin, ...args],
          }),
        );
      }, timeoutMs);
      if (typeof timer.unref === "function") {
        timer.unref();
      }
    }

    child.stdout.on("data", (chunk) => {
      stdoutLen += chunk.length;
      if (stdoutLen > MAX_CLI_BUFFER_BYTES) {
        fail(
          new RsisSdkError(
            `RSIS CLI stdout exceeded maxBuffer limit of ${MAX_CLI_BUFFER_BYTES} bytes`,
            { command: [rsisBin, ...args] },
          ),
        );
        return;
      }
      stdoutChunks.push(chunk);
    });
    child.stderr.on("data", (chunk) => {
      stderrLen += chunk.length;
      if (stderrLen > MAX_CLI_BUFFER_BYTES) {
        fail(
          new RsisSdkError(
            `RSIS CLI stderr exceeded maxBuffer limit of ${MAX_CLI_BUFFER_BYTES} bytes`,
            { command: [rsisBin, ...args] },
          ),
        );
        return;
      }
      stderrChunks.push(chunk);
    });
    child.on("error", (err) => {
      fail(
        new RsisSdkError(`Failed to execute RSIS CLI '${rsisBin}': ${err.message}`, {
          command: [rsisBin, ...args],
        }),
      );
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve({
        status: code ?? -1,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
      });
    });

    if (input !== undefined) {
      child.stdin.on("error", () => {
        // Process may exit early on protocol/parse error before consuming all stdin.
      });
      child.stdin.end(input, "utf8");
    } else {
      child.stdin.end();
    }
  });
}

function handleBuildResult(res, args, rsisBin) {
  const parsed = tryParseJson(res.stdout);
  if (res.status !== 0 || (parsed && parsed.ok === false)) {
    const message =
      parsed?.error ||
      stripBom(res.stderr).trim() ||
      stripBom(res.stdout).trim() ||
      `rsis sdk build failed with exit code ${res.status}`;
    throw new RsisSdkError(message, {
      diagnostics: parsed?.diagnostics ?? [],
      exitCode: res.status,
      report: parsed,
      command: [rsisBin, ...args],
      stderr: res.stderr,
    });
  }
  if (!parsed) {
    throw new RsisSdkError(`rsis sdk build produced non-JSON output: ${res.stdout.slice(0, 200)}`, {
      exitCode: res.status,
      command: [rsisBin, ...args],
      stderr: res.stderr,
    });
  }
  return parsed;
}

function handleValidateResult(res, args, rsisBin) {
  const parsed = tryParseJson(res.stdout);
  if (res.status !== 0 && res.status !== 1) {
    const message =
      parsed?.error ||
      stripBom(res.stderr).trim() ||
      stripBom(res.stdout).trim() ||
      `rsis sdk validate failed with exit code ${res.status}`;
    throw new RsisSdkError(message, {
      diagnostics: parsed?.diagnostics ?? [],
      exitCode: res.status,
      report: parsed,
      command: [rsisBin, ...args],
      stderr: res.stderr,
    });
  }
  if (parsed && typeof parsed.ok === "boolean") {
    return parsed;
  }
  const message =
    stripBom(res.stderr).trim() ||
    stripBom(res.stdout).trim() ||
    `rsis sdk validate failed with exit code ${res.status}`;
  throw new RsisSdkError(message, {
    exitCode: res.status,
    command: [rsisBin, ...args],
    stderr: res.stderr,
  });
}

function handleDumpIrResult(res, args, rsisBin, disasm, outPath = undefined) {
  if (res.status !== 0) {
    const parsed = tryParseJson(res.stdout);
    const message =
      parsed?.error ||
      stripBom(res.stderr).trim() ||
      stripBom(res.stdout).trim() ||
      `rsis sdk dump-ir failed with exit code ${res.status}`;
    throw new RsisSdkError(message, {
      diagnostics: parsed?.diagnostics ?? [],
      exitCode: res.status,
      report: parsed,
      command: [rsisBin, ...args],
      stderr: res.stderr,
    });
  }
  let rawText = res.stdout;
  if (outPath && !stripBom(rawText).trim()) {
    try {
      rawText = fs.readFileSync(String(outPath), "utf8");
    } catch (err) {
      throw new RsisSdkError(
        `rsis sdk dump-ir wrote to '${outPath}', but reading it back failed: ${err.message}`,
        {
          exitCode: res.status,
          command: [rsisBin, ...args],
          stderr: res.stderr,
        },
      );
    }
  }
  if (disasm) {
    return stripBom(rawText);
  }
  const parsed = tryParseJson(rawText);
  if (!parsed) {
    throw new RsisSdkError(`rsis sdk dump-ir produced non-JSON output: ${rawText.slice(0, 200)}`, {
      exitCode: res.status,
      command: [rsisBin, ...args],
      stderr: res.stderr,
    });
  }
  return parsed;
}

function handleDoctorResult(res, args, rsisBin) {
  const parsed = tryParseJson(res.stdout);
  if (res.status !== 0 || !parsed) {
    const message =
      parsed?.error ||
      stripBom(res.stderr).trim() ||
      `rsis sdk doctor failed with exit code ${res.status}`;
    throw new RsisSdkError(message, {
      exitCode: res.status,
      report: parsed,
      command: [rsisBin, ...args],
      stderr: res.stderr,
    });
  }
  return parsed;
}

function handleSchemaResult(res, args, rsisBin) {
  const parsed = tryParseJson(res.stdout);
  if (res.status !== 0 || !parsed) {
    const message =
      stripBom(res.stderr).trim() ||
      `rsis sdk schema failed with exit code ${res.status}`;
    throw new RsisSdkError(message, {
      exitCode: res.status,
      command: [rsisBin, ...args],
      stderr: res.stderr,
    });
  }
  return parsed;
}

function makeBuildArgs(options = {}) {
  const args = ["sdk", "build", "--stdin"];
  if (options.out) args.push("-o", String(options.out));
  if (options.baseDir) args.push("--base-dir", String(options.baseDir));
  if (options.stubDir) args.push("--stub-dir", String(options.stubDir));
  if (options.stub) args.push("--stub", String(options.stub));
  if (options.arch) args.push("--arch", String(options.arch));
  if (options.compressor) args.push("--compressor", String(options.compressor));
  if (options.solid === true) args.push("--solid");
  else if (options.solid === false) args.push("--no-solid");
  if (options.level !== undefined && options.level !== null) args.push("--level", String(options.level));
  const dict = options.dictSize ?? options.dictSizeMb;
  if (dict !== undefined && dict !== null) args.push("--dict-size", String(dict));
  if (options.reproducible) args.push("--reproducible");
  if (options.warningsAsErrors) args.push("--warnings-as-errors");
  return args;
}

function makeValidateArgs(options = {}) {
  const args = ["sdk", "validate", "--stdin"];
  if (options.baseDir) args.push("--base-dir", String(options.baseDir));
  return args;
}

function makeDumpIrArgs(options = {}) {
  const args = ["sdk", "dump-ir", "--stdin"];
  if (options.baseDir) args.push("--base-dir", String(options.baseDir));
  if (options.disasm) args.push("--disasm");
  if (options.out) args.push("-o", String(options.out));
  return args;
}

function makeDoctorArgs(options = {}) {
  const args = ["sdk", "doctor"];
  if (options.stubDir) args.push("--stub-dir", String(options.stubDir));
  return args;
}

// ---- Standalone Async & Sync Functions ----

export async function buildInstaller(specOrInstaller, options = {}) {
  const rsisBin = findRsisBinary(options.rsisPath);
  const args = makeBuildArgs(options);
  const payload = JSON.stringify(toSdkRequest(specOrInstaller, options));
  const res = await runCliAsync(rsisBin, args, payload, options);
  return handleBuildResult(res, args, rsisBin);
}

export function buildInstallerSync(specOrInstaller, options = {}) {
  const rsisBin = findRsisBinary(options.rsisPath);
  const args = makeBuildArgs(options);
  const payload = JSON.stringify(toSdkRequest(specOrInstaller, options));
  const res = runCliSync(rsisBin, args, payload, options);
  return handleBuildResult(res, args, rsisBin);
}

export async function validateInstaller(specOrInstaller, options = {}) {
  const rsisBin = findRsisBinary(options.rsisPath);
  const args = makeValidateArgs(options);
  const payload = JSON.stringify(toSdkRequest(specOrInstaller, options));
  const res = await runCliAsync(rsisBin, args, payload, options);
  return handleValidateResult(res, args, rsisBin);
}

export function validateInstallerSync(specOrInstaller, options = {}) {
  const rsisBin = findRsisBinary(options.rsisPath);
  const args = makeValidateArgs(options);
  const payload = JSON.stringify(toSdkRequest(specOrInstaller, options));
  const res = runCliSync(rsisBin, args, payload, options);
  return handleValidateResult(res, args, rsisBin);
}

export async function dumpIr(specOrInstaller, options = {}) {
  const rsisBin = findRsisBinary(options.rsisPath);
  const args = makeDumpIrArgs(options);
  const payload = JSON.stringify(toSdkRequest(specOrInstaller, options));
  const res = await runCliAsync(rsisBin, args, payload, options);
  return handleDumpIrResult(res, args, rsisBin, Boolean(options.disasm), options.out);
}

export function dumpIrSync(specOrInstaller, options = {}) {
  const rsisBin = findRsisBinary(options.rsisPath);
  const args = makeDumpIrArgs(options);
  const payload = JSON.stringify(toSdkRequest(specOrInstaller, options));
  const res = runCliSync(rsisBin, args, payload, options);
  return handleDumpIrResult(res, args, rsisBin, Boolean(options.disasm), options.out);
}

export async function doctor(options = {}) {
  const rsisBin = findRsisBinary(options.rsisPath);
  const args = makeDoctorArgs(options);
  const res = await runCliAsync(rsisBin, args, undefined, options);
  return handleDoctorResult(res, args, rsisBin);
}

export function doctorSync(options = {}) {
  const rsisBin = findRsisBinary(options.rsisPath);
  const args = makeDoctorArgs(options);
  const res = runCliSync(rsisBin, args, undefined, options);
  return handleDoctorResult(res, args, rsisBin);
}

export async function schema(options = {}) {
  const rsisBin = findRsisBinary(options.rsisPath);
  const args = ["sdk", "schema"];
  const res = await runCliAsync(rsisBin, args, undefined, options);
  return handleSchemaResult(res, args, rsisBin);
}

export function schemaSync(options = {}) {
  const rsisBin = findRsisBinary(options.rsisPath);
  const args = ["sdk", "schema"];
  const res = runCliSync(rsisBin, args, undefined, options);
  return handleSchemaResult(res, args, rsisBin);
}

/**
 * Reusable configured RSIS CLI client holding default `rsisPath`, `stubDir`, `baseDir`, etc.
 */
export class RsisCli {
  /** @param {Record<string, any>} [defaults] */
  constructor(defaults = {}) {
    /** @private @readonly */
    this._defaults = { ...defaults };
  }

  /** Merge default options with per-call overrides. */
  _merge(options = {}) {
    return { ...this._defaults, ...options };
  }

  binary() { return findRsisBinary(this._defaults.rsisPath); }
  build(specOrInstaller, options = {}) { return buildInstaller(specOrInstaller, this._merge(options)); }
  buildSync(specOrInstaller, options = {}) { return buildInstallerSync(specOrInstaller, this._merge(options)); }
  validate(specOrInstaller, options = {}) { return validateInstaller(specOrInstaller, this._merge(options)); }
  validateSync(specOrInstaller, options = {}) { return validateInstallerSync(specOrInstaller, this._merge(options)); }
  dumpIr(specOrInstaller, options = {}) { return dumpIr(specOrInstaller, this._merge(options)); }
  dumpIrSync(specOrInstaller, options = {}) { return dumpIrSync(specOrInstaller, this._merge(options)); }
  doctor(options = {}) { return doctor(this._merge(options)); }
  doctorSync(options = {}) { return doctorSync(this._merge(options)); }
  schema(options = {}) { return schema(this._merge(options)); }
  schemaSync(options = {}) { return schemaSync(this._merge(options)); }
}

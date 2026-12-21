import { defineInstaller, type InstallContext, type InstallerConfig } from "./rsis";

// Generic helper using default `InstallContext` gets writable dynamic `ctx.vars`.
function writeDynamicVars(ctx: InstallContext) {
  ctx.vars.DYNAMIC_KEY = "hello";
  const current: string = ctx.vars.DYNAMIC_KEY;
  ctx.ui.detailPrint(`${current}:${ctx.langStr("ANY_KEY")}`);
}

// `defineInstaller` with omitted `variables` falls back to writable `Record<string, string>`-like vars.
export const noVarsConfig = defineInstaller({
  name: "NoDeclaredVarsApp",
  version: "1.0.0",
  files: [{ inlineText: "ok", dest: "$INSTDIR\\ok.txt" }],
  callbacks: {
    onInit(ctx) {
      ctx.vars.ANY_RUNTIME_VAR = "set";
      writeDynamicVars(ctx);
    },
  },
});

// `satisfies InstallerConfig` pattern (mirrors `src/ts/mod.rs:90-119`).
const satisfied = {
  schemaVersion: 1,
  name: "SatisfiesApp",
  version: process.env.APP_VERSION ?? "1.0.0",
  variables: {
    INSTALL_MODE: "standard",
  },
  langStrings: {
    WELCOME_MSG: { 1033: "Welcome!" },
  },
  files: [{ inlineText: "hi", dest: "$INSTDIR\\hi.txt" }],
  run(ctx) {
    ctx.vars.INSTALL_MODE = "custom";
    ctx.ui.detailPrint(ctx.langStr("WELCOME_MSG"));
  },
} satisfies InstallerConfig;

export default defineInstaller(satisfied);

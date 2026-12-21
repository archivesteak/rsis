import { defineInstaller } from "./rsis";

// 1. Declared variables: writable for declared keys, misspelled keys rejected without widening.
export const declaredVars = defineInstaller({
  name: "DeclaredVarsNegative",
  variables: {
    USER_TOKEN: "",
    INSTALL_MODE: "standard",
  },
  sections: [
    {
      name: "Core",
      run(ctx) {
        // Valid writes to declared keys
        ctx.vars.USER_TOKEN = "abc";
        ctx.vars.INSTALL_MODE = "custom";
        ctx.vars["USER_TOKEN"] = "def";

        // @ts-expect-error misspelled variable write must be rejected
        ctx.vars.USER_TOKN = "typo";

        // @ts-expect-error misspelled variable read must be rejected
        const missing = ctx.vars.NO_SUCH_KEY;
        ctx.detailPrint(String(missing));

        // @ts-expect-error computed misspelled variable write must be rejected
        ctx.vars["MISSPELLED_VAR"] = "typo";

        // @ts-expect-error non-string assignment to declared variable must be rejected
        ctx.vars.USER_TOKEN = 123;

        // @ts-expect-error earlier typos must not widen inferred variable keys
        ctx.vars.STILL_UNDECLARED = "nope";

        // @ts-expect-error `ctx.vars` container property itself is readonly
        ctx.vars = { USER_TOKEN: "a", INSTALL_MODE: "b" };

        // Valid writable builtins (`src/ts/lower/bindings.rs`)
        ctx.instDir = "C:\\Program Files\\Demo";
        ctx.outDir = "C:\\Program Files\\Demo\\bin";
        ctx.language = 1033;

        // Nonassignable builtins must be readonly (`src/ts/lower/bindings.rs`)
        // @ts-expect-error ctx.silent is readonly
        ctx.silent = true;
        // @ts-expect-error ctx.rebootFlag is readonly
        ctx.rebootFlag = true;
        // @ts-expect-error ctx.errorFlag is readonly
        ctx.errorFlag = false;
        // @ts-expect-error ctx.abortFlag is readonly
        ctx.abortFlag = true;
        // @ts-expect-error ctx.shellContextAllUsers is readonly
        ctx.shellContextAllUsers = true;
        // @ts-expect-error ctx.regView is readonly
        ctx.regView = 64;
        // @ts-expect-error ctx.overwriteMode is readonly
        ctx.overwriteMode = 1;
        // @ts-expect-error ctx.detailsPrint is readonly
        ctx.detailsPrint = 2;
        // @ts-expect-error ctx.allowSkipFiles is readonly
        ctx.allowSkipFiles = false;
        // @ts-expect-error ctx.autoClose is readonly
        ctx.autoClose = true;
        // @ts-expect-error ctx.cmdLine is readonly
        ctx.cmdLine = "/S";
        // @ts-expect-error ctx.exeDir is readonly
        ctx.exeDir = "C:\\";
        // @ts-expect-error ctx.currentPage is readonly
        ctx.currentPage = 1;
      },
    },
  ],
});

// 2. Callback listed BEFORE `variables` still checks keys without widening.
export const callbackBeforeVars = defineInstaller({
  name: "OrderIndependentVars",
  callbacks: {
    onInit(ctx) {
      ctx.vars.TARGET_ENV = "prod";
      // @ts-expect-error undeclared key must fail even when callback precedes `variables`
      ctx.vars.TARGET_EVN = "typo";
    },
  },
  variables: {
    TARGET_ENV: "dev",
  },
});

// 3. Explicitly empty `variables: {}` rejects any `ctx.vars.<key>` access.
export const emptyDeclaredVars = defineInstaller({
  name: "EmptyVars",
  variables: {},
  run(ctx) {
    // @ts-expect-error no keys declared in `variables: {}`
    ctx.vars.ANYTHING = "nope";
  },
});

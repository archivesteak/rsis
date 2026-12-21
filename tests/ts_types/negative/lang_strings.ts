import { defineInstaller } from "./rsis";

export const checkedLangStrings = defineInstaller({
  name: "CheckedLangStringsNegative",
  langStrings: {
    WELCOME: { 1033: "Welcome" },
    DONE: { 1033: "Done" },
  },
  callbacks: {
    onInit(ctx) {
      ctx.detailPrint(ctx.langStr("WELCOME"));
      ctx.detailPrint(ctx.t("DONE"));

      // @ts-expect-error unknown langStrings key must fail
      ctx.langStr("WELCOM");

      // @ts-expect-error unknown langStrings key in shorthand `t()` must fail
      ctx.t("UNKNOWN_KEY");

      // @ts-expect-error previous invalid calls must not widen TLangKey
      ctx.langStr("STILL_INVALID");
    },
  },
  ui: {
    pages: [
      {
        kind: "custom",
        onCreate(ctx) {
          ctx.detailPrint(ctx.langStr("WELCOME"));
          // @ts-expect-error invalid key in page callback
          ctx.t("BAD_PAGE_KEY");
        },
      },
    ],
  },
  sections: [
    {
      name: "Main",
      run(ctx) {
        ctx.detailPrint(ctx.t("DONE"));
        // @ts-expect-error invalid key in section callback
        ctx.langStr("BAD_SECTION_KEY");
      },
    },
  ],
  uninstall: {
    run(ctx) {
      ctx.detailPrint(ctx.langStr("DONE"));
      // @ts-expect-error invalid key in uninstall callback
      ctx.t("BAD_UNINSTALL_KEY");
    },
  },
  functions: {
    helper(ctx) {
      ctx.detailPrint(ctx.t("WELCOME"));
      // @ts-expect-error invalid key in runtime function
      ctx.langStr("BAD_FN_KEY");
    },
  },
});

import {
  defineInstaller,
  defineLanguage,
  definePage,
  defineSection,
  type FileEntryConfig,
  type SectionConfig,
} from "./rsis";

const BUILD_CHANNEL = RSIS_DEFINES.CHANNEL ?? process.env.CHANNEL ?? "stable";

const files: readonly FileEntryConfig[] = [
  {
    source: "dist/app.exe",
    dest: "$INSTDIR\\app.exe",
    overwrite: "ifNewer",
    reserve: true,
    compressLevel: 6,
  },
  {
    inlineBytes: [72, 101, 108, 108, 111],
    dest: "$INSTDIR\\hello.bin",
    noCompress: true,
    attributes: 0x20,
  },
  {
    inlineText: `Channel=${BUILD_CHANNEL}\n`,
    dest: "$INSTDIR\\channel.txt",
    overwrite: "on",
  },
];

const docsLeaf = defineSection<"TITLE" | "DONE", { readonly CHANNEL: string }>({
  id: "docs",
  name: "Documentation",
  group: false,
  children: [],
  files: [{ inlineText: "README", dest: "$INSTDIR\\README.txt" }],
  run(ctx) {
    ctx.vars.CHANNEL = BUILD_CHANNEL;
    ctx.ui.detailPrint(ctx.t("DONE"));
  },
});

const emptyExplicitGroup: SectionConfig<"TITLE" | "DONE", { readonly CHANNEL: string }> = {
  id: "empty_grp",
  name: "Empty Explicit Group",
  group: true,
  expanded: true,
  children: [],
};

const pages = [
  definePage<"TITLE" | "DONE", { readonly CHANNEL: string }>({
    kind: "custom",
    caption: "Custom Step",
    pre: (ctx) => {
      const dlg = ctx.nsDialogs.create(1018);
      ctx.nsDialogs.createControl("STATIC", 0x50000000, 0, 0, 0, "100%", "12u", ctx.langStr("TITLE"));
      if (dlg !== 0) {
        ctx.nsDialogs.show();
      }
    },
    leave: (ctx) => {
      ctx.vars.CHANNEL = ctx.vars.CHANNEL.trim().toLowerCase();
    },
  }),
  definePage<"TITLE" | "DONE", { readonly CHANNEL: string }>({
    kind: "instFiles",
  }),
];

const enUs = defineLanguage({
  langId: 1033,
  name: "English",
});

export default defineInstaller({
  schemaVersion: 1,
  id: "com.acme.SectionsAndFilesApp",
  name: "SectionsAndFilesApp",
  version: "2.1.0",
  arch: "x64",
  upgrade: {
    mode: "reinstall",
    verifyPublisher: true,
    authorizedKeys: [
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ],
    allowDowngrade: false,
    legacyMigration: "auto",
    verifyTarget: "app.exe",
    closeProcesses: ["app.exe"],
  },
  languages: [enUs],
  variables: {
    CHANNEL: "stable",
    INSTALL_TAG: "",
  },
  langStrings: {
    TITLE: { 1033: "Install SectionsAndFilesApp" },
    DONE: { 1033: "Finished!" },
  },
  ui: {
    theme: "mui2",
    pages,
  },
  files,
  sections: [
    {
      id: "core",
      name: "Core",
      readOnly: true,
      bold: true,
      files: [
        { inlineText: "core", dest: "$INSTDIR\\core.txt" },
      ],
      dirs: ["$INSTDIR\\data"],
      registry: [
        {
          root: "HKCU",
          subkey: "Software\\Acme\\SectionsAndFilesApp",
          name: "Channel",
          kind: "sz",
          value: BUILD_CHANNEL,
        },
      ],
      ini: [
        {
          file: "$INSTDIR\\app.ini",
          section: "App",
          key: "Channel",
          value: BUILD_CHANNEL,
        },
      ],
      shortcuts: [
        {
          link: "$SMPROGRAMS\\SectionsAndFilesApp\\App.lnk",
          target: "$INSTDIR\\app.exe",
        },
      ],
      envVars: [
        {
          scope: "user",
          name: "PATH",
          value: "$INSTDIR\\bin",
          appendPath: true,
        },
      ],
      run(ctx) {
        // Assignable builtins
        ctx.instDir = `${ctx.folders.localAppData}\\SectionsAndFilesApp`;
        ctx.outDir = `${ctx.instDir}\\bin`;
        ctx.language = 1033;

        // Read nonassignable builtins
        const status = `${ctx.appName}:${ctx.silent}:${ctx.rebootFlag}:${ctx.errorFlag}:${ctx.abortFlag}:${ctx.currentPage}:${ctx.cmdLine}`;
        ctx.detailPrint(status);

        // Writable declared vars
        ctx.vars.CHANNEL = BUILD_CHANNEL;
        ctx.vars["INSTALL_TAG"] = `${ctx.langStr("TITLE")} (${ctx.t("DONE")})`;

        // Aligned host APIs
        const regStr: string = ctx.reg.read("HKCU", "Software\\Acme", "Str");
        const regNum: number = ctx.reg.read("HKCU", "Software\\Acme", "Num", true);
        ctx.reg.writeQword("HKCU", "Software\\Acme", "Big", regNum);
        ctx.reg.deleteKey("HKCU", "Software\\Acme\\Temp", true);
        ctx.fs.delete(`${ctx.instDir}\\old.tmp`, true);
        ctx.env.addPath(`${ctx.instDir}\\bin`, "user");
        ctx.env.removePath(`${ctx.instDir}\\old`, { scope: "user" });
        const metaMap: { [k: string]: unknown } = { a: regStr };
        const keys: string[] = ctx.map.keys(metaMap);
        const hasA: boolean = ctx.map.has(metaMap, "a");
        const deleted: boolean = ctx.map.delete(metaMap, "a");
        ctx.assert(keys.length >= 0 && hasA && deleted);
        const isTrusted: boolean = ctx.os.verifySignature(`${ctx.instDir}\\app.exe`);
        const isSamePub: boolean = ctx.os.verifySignature(`${ctx.instDir}\\app.exe`, {
          matchSelf: true,
          requireTimestamp: false,
        });
        const spkiHash: string = ctx.os.getSignerPublicKeyHash(`${ctx.instDir}\\app.exe`);
        const thumbHash: string = ctx.os.getSignerThumbprint(`${ctx.instDir}\\app.exe`);
        const hasPin: boolean = ctx.os.verifySignature(`${ctx.instDir}\\app.exe`, {
          spkiSha256: [spkiHash],
        });
        const idInfo = ctx.os.getInstallerIdentity(`${ctx.instDir}\\uninstall.exe`);
        ctx.detailPrint(
          `${isTrusted}:${isSamePub}:${hasPin}:${thumbHash}:${idInfo.appId}:${idInfo.version}`,
        );
        ctx.messageBox("Done", 0);
        console.log("Installed", ctx.vars.CHANNEL);
      },
    },
    {
      id: "extras_implicit_group",
      name: "Extras (Implicit Group)",
      expanded: true,
      children: [
        docsLeaf,
        {
          id: "nested_explicit_group",
          name: "Nested Explicit Group",
          group: true,
          children: [
            {
              id: "deep_leaf",
              name: "Deep Leaf",
              run(ctx) {
                ctx.vars.INSTALL_TAG = ctx.langStr("DONE");
              },
            },
          ],
        },
      ],
    },
    emptyExplicitGroup,
    {
      id: "minimal_leaf",
      name: "Minimal Leaf",
    },
  ],
  autoUninstall: true,
});

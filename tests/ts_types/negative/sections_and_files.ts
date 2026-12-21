import {
  defineInstaller,
  defineSection,
  type FileEntryConfig,
  type InstallContext,
  type RegEntryConfig,
  type SectionConfig,
} from "./rsis";

// ============================================================================
// FileEntryConfig: must specify exactly one of `source`, `inlineBytes`, `inlineText`
// ============================================================================

// @ts-expect-error missing all of source / inlineBytes / inlineText
export const fileNone: FileEntryConfig = {
  dest: "$INSTDIR\\empty.txt",
};

// @ts-expect-error missing dest
export const fileNoDest: FileEntryConfig = {
  source: "dist/app.exe",
};

// @ts-expect-error cannot combine source and inlineBytes
export const fileSourceAndBytes: FileEntryConfig = {
  source: "dist/app.exe",
  inlineBytes: [1, 2, 3],
  dest: "$INSTDIR\\app.exe",
};

// @ts-expect-error cannot combine source and inlineText
export const fileSourceAndText: FileEntryConfig = {
  source: "dist/readme.txt",
  inlineText: "hello",
  dest: "$INSTDIR\\readme.txt",
};

// @ts-expect-error cannot combine inlineBytes and inlineText
export const fileBytesAndText: FileEntryConfig = {
  inlineBytes: [65, 66],
  inlineText: "AB",
  dest: "$INSTDIR\\ab.txt",
};

// @ts-expect-error cannot combine all three payload sources
export const fileAllThree: FileEntryConfig = {
  source: "dist/all.bin",
  inlineBytes: [1],
  inlineText: "x",
  dest: "$INSTDIR\\all.bin",
};

// ============================================================================
// SectionConfig: explicit groups (`group: true`) cannot carry leaf payload fields
// ============================================================================

// @ts-expect-error explicit group cannot have files
export const groupWithFiles: SectionConfig = {
  name: "BadGroupFiles",
  group: true,
  files: [{ inlineText: "a", dest: "$INSTDIR\\a.txt" }],
};

// @ts-expect-error explicit group cannot have filesGlob
export const groupWithFilesGlob: SectionConfig = {
  name: "BadGroupGlob",
  group: true,
  filesGlob: [{ baseDir: "dist" }],
};

// @ts-expect-error explicit group cannot have dirs
export const groupWithDirs: SectionConfig = {
  name: "BadGroupDirs",
  group: true,
  dirs: ["$INSTDIR\\sub"],
};

const validReg: RegEntryConfig = { root: "HKCU", subkey: "Software\\Acme" };

// @ts-expect-error explicit group cannot have registry
export const groupWithRegistry: SectionConfig = {
  name: "BadGroupRegistry",
  group: true,
  registry: [validReg],
};

// @ts-expect-error explicit group cannot have ini
export const groupWithIni: SectionConfig = {
  name: "BadGroupIni",
  group: true,
  ini: [{ file: "$INSTDIR\\a.ini", section: "S", key: "K", value: "V" }],
};

// @ts-expect-error explicit group cannot have shortcuts
export const groupWithShortcuts: SectionConfig = {
  name: "BadGroupShortcuts",
  group: true,
  shortcuts: [{ link: "$DESKTOP\\A.lnk", target: "$INSTDIR\\a.exe" }],
};

// @ts-expect-error explicit group cannot have envVars
export const groupWithEnvVars: SectionConfig = {
  name: "BadGroupEnvVars",
  group: true,
  envVars: [{ name: "APP_HOME", value: "$INSTDIR" }],
};

// @ts-expect-error explicit group cannot have run
export const groupWithRun: SectionConfig = {
  name: "BadGroupRun",
  group: true,
  run(ctx: InstallContext) {
    ctx.detailPrint("should fail");
  },
};

// ============================================================================
// SectionConfig: implicit groups (non-empty `children`) cannot carry leaf payload fields
// ============================================================================

const validChild: SectionConfig = { name: "Child" };

// @ts-expect-error non-empty children group cannot have files
export const childrenGroupWithFiles: SectionConfig = {
  name: "BadChildrenFiles",
  children: [validChild],
  files: [{ inlineText: "a", dest: "$INSTDIR\\a.txt" }],
};

// @ts-expect-error non-empty children group cannot have filesGlob
export const childrenGroupWithFilesGlob: SectionConfig = {
  name: "BadChildrenGlob",
  children: [validChild],
  filesGlob: [{ baseDir: "dist" }],
};

// @ts-expect-error non-empty children group cannot have dirs
export const childrenGroupWithDirs: SectionConfig = {
  name: "BadChildrenDirs",
  children: [validChild],
  dirs: ["$INSTDIR\\sub"],
};

// @ts-expect-error non-empty children group cannot have registry
export const childrenGroupWithRegistry: SectionConfig = {
  name: "BadChildrenRegistry",
  children: [validChild],
  registry: [validReg],
};

// @ts-expect-error non-empty children group cannot have ini
export const childrenGroupWithIni: SectionConfig = {
  name: "BadChildrenIni",
  children: [validChild],
  ini: [{ file: "$INSTDIR\\a.ini", section: "S", key: "K", value: "V" }],
};

// @ts-expect-error non-empty children group cannot have shortcuts
export const childrenGroupWithShortcuts: SectionConfig = {
  name: "BadChildrenShortcuts",
  children: [validChild],
  shortcuts: [{ link: "$DESKTOP\\A.lnk", target: "$INSTDIR\\a.exe" }],
};

// @ts-expect-error non-empty children group cannot have envVars
export const childrenGroupWithEnvVars: SectionConfig = {
  name: "BadChildrenEnvVars",
  children: [validChild],
  envVars: [{ name: "APP_HOME", value: "$INSTDIR" }],
};

// @ts-expect-error non-empty children group cannot have run
export const childrenGroupWithRun: SectionConfig = {
  name: "BadChildrenRun",
  children: [validChild],
  run(ctx: InstallContext) {
    ctx.detailPrint("should fail");
  },
};

// @ts-expect-error group: false contradicts non-empty children
export const leafFalseWithChildren: SectionConfig = {
  name: "ContradictoryGroup",
  group: false,
  children: [validChild],
};

// Verify `defineSection` and `defineInstaller` enforce these rules too.
export const badHelperSection = defineSection(
  // @ts-expect-error defineSection rejects group with files
  {
    name: "BadViaDefineSection",
    group: true,
    files: [{ source: "a.bin", dest: "a.bin" }],
  },
);

export const badInlineInstaller = defineInstaller({
  name: "BadInlineInstaller",
  files: [
    // @ts-expect-error defineInstaller rejects file entry with both source and inlineText
    {
      source: "a.txt",
      inlineText: "dup",
      dest: "$INSTDIR\\a.txt",
    },
  ],
  sections: [
    // @ts-expect-error defineInstaller rejects implicit group with run
    {
      name: "BadInlineGroup",
      children: [{ name: "Sub" }],
      run(ctx: InstallContext) {
        ctx.detailPrint("bad");
      },
    },
  ],
  upgrade: {
    // @ts-expect-error invalid upgrade mode
    mode: "wipeAll",
    // @ts-expect-error invalid failure policy
    onFailure: "panic",
    // @ts-expect-error invalid legacy migration policy
    legacyMigration: "yolo",
    // @ts-expect-error verifyPublisher expects boolean
    verifyPublisher: "always",
  },
});

export const badSigCheckInstaller = defineInstaller({
  name: "BadSigCheck",
  sections: [
    {
      name: "Core",
      run(ctx) {
        // @ts-expect-error verifySignature path must be string
        ctx.os.verifySignature(123);
        // @ts-expect-error verifySignature spkiSha256 must be string[]
        ctx.os.verifySignature("$INSTDIR\\app.exe", { spkiSha256: "not-an-array" });
        // @ts-expect-error unknown verifySignature option
        ctx.os.verifySignature("$INSTDIR\\app.exe", { unknownFlag: true });
      },
    },
  ],
});

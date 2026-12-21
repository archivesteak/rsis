// Mirrors the unit-test VM sample in `src/ts/mod.rs:224-315`.
const DEFAULT_KEY = "Software\\Acme\\VmDemo";

export default defineInstaller({
  name: "VmDemo",
  version: "1.0.0",
  variables: {
    USER_TOKEN: "",
  },
  langStrings: {
    INSTALLING: { 1033: "Installing files..." },
  },
  functions: {
    checkRunning(ctx, procName: string) {
      if (ctx.process.isRunning(procName)) {
        ctx.process.kill(procName);
        return true;
      }
      return false;
    },
  },
  callbacks: {
    onInit(ctx) {
      if (!ctx.os.isAdmin()) {
        ctx.ui.detailPrint("Non-admin mode");
      }
      const ver = ctx.os.winVer("major");
      ctx.assert(ver >= 6, "Windows Vista or newer required");
    },
  },
  ui: {
    pages: [
      {
        kind: "custom",
        caption: "Options",
        onCreate(ctx) {
          const dlg = ctx.nsDialogs.create(1018);
          ctx.nsDialogs.createControl("STATIC", 0, 0, 0, 0, 100, 12, "Enter token");
          ctx.nsDialogs.show();
          return dlg;
        },
        onLeave(ctx) {
          ctx.ui.detailPrint("Leaving options page");
        },
      },
      { kind: "instFiles" },
    ],
  },
  sections: [
    {
      name: "Core",
      files: [{ inlineText: "payload", dest: "$INSTDIR\\app.exe" }],
      run(ctx) {
        const items = ["a", "b", "c"];
        let count = 0;
        for (const item of items) {
          if (item === "b") {
            continue;
          }
          count += 1;
          ctx.ui.detailPrint(`Item ${item}: ${count}`);
        }

        let i = 0;
        while (i < 3) {
          i++;
          if (i === 2) {
            break;
          }
        }

        try {
          const rc = ctx.exec(`"${ctx.instDir}\\app.exe" --register`, { wait: true });
          if (rc !== 0) {
            throw new Error("registration failed");
          }
        } catch (err) {
          ctx.ui.detailPrint(`Caught: ${err}`);
        }

        ctx.fs.createDir(`${ctx.instDir}\\logs`);
        ctx.reg.writeStr("HKCU", DEFAULT_KEY, "InstallDir", ctx.instDir);
        ctx.ini.write(`${ctx.instDir}\\app.ini`, "General", "Mode", "prod");
        ctx.env.addPath(`${ctx.instDir}\\bin`, { scope: "user" });
        ctx.vars.USER_TOKEN = ctx.langStr("INSTALLING");
        ctx.call("checkRunning", "app.exe");
        ctx.writeUninstaller(`${ctx.instDir}\\uninstall.exe`);
      },
    },
  ],
  autoUninstall: true,
});

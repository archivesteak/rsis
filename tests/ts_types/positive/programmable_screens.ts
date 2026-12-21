import { defineInstaller, defineScreen } from "./rsis";

export default defineInstaller({
  schemaVersion: 1,
  id: "com.example.programmable-screens",
  name: "Programmable Screens Demo",
  version: "1.0.0",
  outFile: "screens-demo.exe",
  arch: "x64",
  variables: {
    SERVER_URL: "https://api.example.com",
    ENABLE_SYNC: "1",
    HOST_INPUT_HWND: "",
    STATUS_LABEL_HWND: "",
  },
  ui: {
    theme: "mui2",
    welcome: {
      title: "Welcome to Programmable Screens Demo",
    },
    finish: {
      title: "Setup Complete",
      linkText: "Visit Documentation",
      linkLocation: "https://example.com/docs",
    },
    pages: [
      { kind: "welcome" },
      // 1. Declarative reactive TypeScript screen (auto-inferred `nativeCustom`)
      defineScreen({
        headerTitle: "Server Connection",
        headerSubtitle: "Configure how Programmable Screens Demo connects to your server.",
        nextText: "Continue >",
        controls: [
          {
            id: "lbl",
            kind: "label",
            text: "Server URL:",
            x: 0,
            y: 8,
            width: 280,
            height: 12,
          },
          {
            id: "server_url",
            kind: "textInput",
            text: "https://api.example.com",
            x: 0,
            y: 22,
            width: 280,
            height: 14,
            bindVar: "SERVER_URL",
            onChange(ctx) {
              const url = ctx.ui.getControl("server_url");
              ctx.ui.setNextEnabled(url.length > 0);
            },
          },
          {
            id: "enable_sync",
            kind: "checkbox",
            text: "Enable background synchronization",
            x: 0,
            y: 44,
            width: 240,
            height: 12,
            checked: true,
            bindVar: "ENABLE_SYNC",
          },
          {
            id: "test_btn",
            kind: "button",
            text: "Reset Default",
            x: 0,
            y: 64,
            width: 90,
            height: 16,
            onClick(ctx) {
              ctx.ui.setControl("server_url", "https://api.example.com");
              ctx.ui.setNextEnabled(true);
            },
          },
        ],
        onShow(ctx) {
          ctx.ui.setControlColors("lbl", 0x00222222, "transparent");
          const current = ctx.ui.getControl("server_url");
          ctx.ui.setNextEnabled(current.length > 0);
        },
        onLeave(ctx) {
          const url = ctx.ui.getControl("server_url");
          if (url.length === 0) {
            ctx.abort("Server URL is required");
          }
          ctx.vars.SERVER_URL = url;
        },
      }),
      // 2. Imperative programmable Win32 screen via `ctx.nsDialogs` with inline event closures
      defineScreen({
        headerTitle: "Advanced Runtime Screen",
        headerSubtitle: "Constructed imperatively in TypeScript with live callbacks.",
        onCreate(ctx) {
          ctx.nsDialogs.create();
          ctx.ui.setHeader(
            "Advanced Runtime Screen",
            "Dynamic header updated right before display.",
          );
          const lbl = ctx.nsDialogs.createLabel(
            "0",
            "4u",
            "100%",
            "12u",
            "Enter an optional workspace folder:",
          );
          ctx.vars.STATUS_LABEL_HWND = `${lbl}`;
          const input = ctx.nsDialogs.createText("0", "20u", "75%", "14u", ctx.vars.SERVER_URL);
          ctx.vars.HOST_INPUT_HWND = `${input}`;
          const browseBtn = ctx.nsDialogs.createButton("78%", "19u", "22%", "16u", "Browse...");
          ctx.nsDialogs.onClick(browseBtn, (innerCtx, _hwnd) => {
            const picked = innerCtx.nsDialogs.selectFolderDialog("Choose workspace");
            if (picked.length > 0) {
              innerCtx.nsDialogs.setText(Number(innerCtx.vars.HOST_INPUT_HWND), picked);
            }
          });
          ctx.nsDialogs.onChange(input, (innerCtx, hwnd) => {
            const txt = innerCtx.nsDialogs.getText(hwnd);
            innerCtx.ui.setNextEnabled(txt.length > 0);
          });
          ctx.nsDialogs.show();
        },
        onLeave(ctx) {
          const txt = ctx.nsDialogs.getText(Number(ctx.vars.HOST_INPUT_HWND));
          if (txt.length === 0) {
            ctx.abort("Please provide a value");
          }
          ctx.vars.SERVER_URL = txt;
        },
      }),
      { kind: "components" },
      { kind: "directory" },
      { kind: "instFiles" },
      { kind: "finish" },
    ],
  },
  sections: [
    {
      id: "core",
      name: "Core Application",
      description: "Installs the main application files and runtime configuration.",
      readOnly: true,
      files: [{ inlineText: "hello\n", dest: "$INSTDIR\\app.txt" }],
    },
  ],
});

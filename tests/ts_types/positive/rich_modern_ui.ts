import { defineInstaller, defineScreen } from "./rsis";

export default defineInstaller({
  schemaVersion: 1,
  id: "com.example.rich-modern-ui",
  name: "Rich Modern UI Demo",
  version: "2.0.0",
  outFile: "rich-modern-ui.exe",
  arch: "x64",
  variables: {
    API_ENDPOINT: "",
    WORKERS: "4",
    THEME_MODE: "dark",
    STATUS_MSG: "Ready",
  },
  ui: {
    theme: "mui2",
    windowSize: { width: 420, height: 295 },
    resizable: true,
    colorScheme: "dark",
    backdrop: "mica",
    cornerPreference: "round",
    accentColor: 0x3b82f6,
    pages: [
      defineScreen({
        fullWindow: true,
        nextText: "Continue >",
        onShow: (ctx) => {
          ctx.ui.canvas.clear("hero_canvas", 0x16161c, 1);
          ctx.ui.canvas.fillGradient("hero_canvas", 0, 0, 640, 120, 0x1d4ed8, 0x7c3aed, 25, 10);
          ctx.ui.canvas.fillCircle("hero_canvas", 560, 20, 44, 0x38bdf8, 0.25);
          ctx.ui.canvas.strokeRect("hero_canvas", 1, 1, 638, 118, 0x60a5fa, 1.5, 10, 0.45);
          ctx.ui.canvas.drawLine("hero_canvas", 20, 86, 220, 86, 0x93c5fd, 1, 0.5);
          ctx.ui.canvas.drawText("hero_canvas", "Rich Native Win32 + Direct2D", 20, 18, 420, 36, 0xffffff, {
            fontSize: 20,
            bold: true,
            fontName: "Segoe UI",
            align: "left",
          });
          ctx.ui.canvas.flush("hero_canvas");
          ctx.ui.setControlPlaceholder("endpoint", "https://api.example.com/v2");
          ctx.ui.setControlTooltip("toggle_theme", "Switch between Windows 11 Dark and Light mode");
          ctx.ui.setControlProgress("health_bar", 72, 100);
        },
        layout: {
          type: "column",
          padding: 12,
          gap: 8,
          children: [
            { id: "hero_canvas", kind: "canvas", height: 64 },
            {
              type: "row",
              gap: 10,
              flex: 1,
              children: [
                {
                  type: "card",
                  flex: 1,
                  padding: 10,
                  gap: 6,
                  borderRadius: 10,
                  children: [
                    {
                      id: "card1_title",
                      kind: "label",
                      text: "Cluster Endpoint",
                      height: 12,
                      bold: true,
                      fontSize: 10,
                    },
                    {
                      id: "endpoint",
                      kind: "textInput",
                      height: 14,
                      bindVar: "API_ENDPOINT",
                      placeholder: "https://api.example.com",
                      tooltip: "Primary API endpoint URL",
                    },
                    {
                      id: "workers_lbl",
                      kind: "label",
                      text: "Worker Threads",
                      height: 10,
                    },
                    {
                      id: "workers_slider",
                      kind: "slider",
                      height: 16,
                      min: 1,
                      max: 16,
                      value: 4,
                      bindVar: "WORKERS",
                      onChange: (ctx) => {
                        const v = ctx.ui.getControl("workers_slider");
                        ctx.ui.setControl("workers_lbl", "Worker Threads: " + v);
                      },
                    },
                  ],
                },
                {
                  type: "card",
                  flex: 1,
                  padding: 10,
                  gap: 6,
                  borderRadius: 10,
                  children: [
                    {
                      id: "card2_title",
                      kind: "label",
                      text: "System Check",
                      height: 12,
                      bold: true,
                      fontSize: 10,
                    },
                    {
                      id: "health_bar",
                      kind: "modernProgress",
                      height: 8,
                      value: 50,
                      max: 100,
                      borderRadius: 4,
                    },
                    {
                      id: "status_lbl",
                      kind: "label",
                      text: "Ready to probe environment",
                      height: 12,
                    },
                    { type: "spacer", flex: 1 },
                    {
                      type: "row",
                      gap: 6,
                      height: 18,
                      children: [
                        {
                          id: "run_probe",
                          kind: "accentButton",
                          text: "Run Async Check",
                          flex: 1,
                          borderRadius: 6,
                          onClick: (ctx) => {
                            ctx.ui.setControlMarquee("health_bar", true, 25);
                            ctx.ui.runBackground(
                              (bg) => {
                                bg.sleep(100);
                                bg.vars.STATUS_MSG = "Verified OK";
                              },
                              (ui) => {
                                ui.ui.setControlMarquee("health_bar", false);
                                ui.ui.setControlProgress("health_bar", 100, 100);
                                ui.ui.setControl("status_lbl", ui.vars.STATUS_MSG);
                              },
                            );
                          },
                        },
                        {
                          id: "toggle_theme",
                          kind: "accentButton",
                          text: "Theme",
                          width: 54,
                          bgColor: 0x3f3f46,
                          borderRadius: 6,
                          onClick: (ctx) => {
                            if (ctx.vars.THEME_MODE === "dark") {
                              ctx.vars.THEME_MODE = "light";
                              ctx.ui.setTheme({ colorScheme: "light", backdrop: "mica" });
                            } else {
                              ctx.vars.THEME_MODE = "dark";
                              ctx.ui.setTheme({ colorScheme: "dark", backdrop: "mica" });
                            }
                          },
                        },
                      ],
                    },
                  ],
                },
              ],
            },
          ],
        },
      }),
      { kind: "instFiles" },
      { kind: "finish" },
    ],
  },
  files: [{ inlineText: "ok\n", dest: "$INSTDIR\\ok.txt" }],
});

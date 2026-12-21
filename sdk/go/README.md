# RSIS Go SDK (`github.com/archivesteak/rsis/sdk/go`)

Zero-dependency Go SDK for building RSIS Windows installers over the `rsis-sdk/v1` protocol (`rsis sdk build|validate|dump-ir|doctor`).

Requires Go 1.22+ and uses only the Go standard library.

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"log"

	rsis "github.com/archivesteak/rsis/sdk/go"
)

func main() {
	installer := rsis.NewInstaller("MyApp").
		ID("com.example.myapp").
		Version("1.0.0").
		Publisher("Example Corp").
		OutFile("dist/myapp-setup.exe").
		Arch(rsis.ArchX64).
		InstallDir(`$LOCALAPPDATA\MyApp`).
		AutoUninstall(true).
		FileText(`$INSTDIR\README.txt`, "Hello from RSIS Go SDK!\n").
		Section("Core", func(s *rsis.SectionBuilder) {
			s.IniStr(`$INSTDIR\config.ini`, "app", "version", "1.0.0")
		})

	rep, err := installer.Build(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Built %s (%d bytes)\n", rep.OutPath, rep.TotalSize)
}
```

## Layout

- `enums.go` — Typed string enums, numeric UI/Canvas/Wizard opcodes, theme sentinels, LANGID constants.
- `types.go` — Full `InstallerSpec` and `SDKRequest` wire types (`Edges`, `ByteArray`, `LayoutNode`, `CallbackAction`, `StepList`, `ScriptBlock`, and union types).
- `expr.go` — Complete typed VM expression AST constructors, combinators, `Path` (auto-template for strings containing `$`), and `FloatExpr` (float-as-string rule).
- `script.go` — Complete `ScriptBuilder` (every `Stmt` variant, all 16 `UiControlState` actions, `UiWizardButton`, `UISetTheme`, `UIRunBackground`, `CanvasID`/`CanvasBuilder` for ops `0..=9`, `NsDialogs`, `StartMenu`, `LangDialog`, `UserInfo`, and `NewScriptBlock`).
- `ui.go` — Fluent `UiBuilder`, `ScreenBuilder`, `LayoutBuilder`, and `ControlBuilder` with automatic collision-free function synthesis for inline callbacks.
- `builder.go` — Fluent `InstallerBuilder`, `SectionBuilder`, `CompressionBuilder`, `PeBuilder`, `UpgradeBuilder`, `ArpBuilder`, `UninstallBuilder`, and `LanguageBuilder`.
- `cli.go` — Context-aware CLI bridge (`ResolveRsisExecutable`, `ToSDKRequestJSON`, `Doctor`, `Validate`, `DumpIR`, `DumpIRDisasm`, `Build`, and typed `*SDKError`).

## CLI Discovery Order

1. `RunOptions.RsisPath`
2. `RSIS_BIN`
3. `RSIS_EXECUTABLE`
4. `rsis` / `rsis.exe` on `PATH`

## Notes

- Whenever `ui.pages` is non-empty, include `rsis.PageKindInstFiles` so installer sections execute (otherwise `rsis sdk build` emits a warning in `BuildReport.Warnings`).
- Use `rsis.Path(s)` for path expressions that should auto-select `Template(s)` when `s` contains `$` and `Str(s)` otherwise; use `rsis.Str(s)` explicitly for literal `$` strings.
- Use `s.CanvasID("hero_canvas", func(c *rsis.CanvasBuilder) { ... })` when targeting a canvas control by ID; do not wrap a canvas control ID in `rsis.UIGetControl(...)`, which evaluates to the control's text value instead of its ID.
- `FileEntrySpec.InlineBytes` uses `ByteArray`, which encodes as a JSON array of integers (`0..255`) rather than base64.
- `CanvasBuilder` automatically encodes fractional floats as strings via `FloatExpr`.

## Running Tests

```powershell
go test -v ./...
```

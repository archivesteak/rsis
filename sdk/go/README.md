# RSIS Go SDK (`github.com/archivesteak/rsis/sdk/go`)

Zero-dependency Go SDK for building RSIS Windows installers over the `rsis-sdk/v1` protocol (`rsis sdk build|validate|dump-ir|doctor`).

Requires Go 1.22+ and uses only the Go standard library.

## Quick Start (Classic Native Win32 MUI2 — Default)

Out of the box, RSIS builds classic native Win32 MUI2 installers matching NSIS's visual layout:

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
		PE(func(p *rsis.PeBuilder) {
			p.RequestExecutionLevel(rsis.ExecLevelUser)
		}).
		InlineText("Hello from RSIS Go SDK!\n", `$INSTDIR\README.txt`).
		Section("Core", func(s *rsis.SectionBuilder) {
			s.IniStr(`$INSTDIR\config.ini`, "app", "version", "1.0.0")
		}).
		Callbacks(func(cb *rsis.CallbacksBuilder) {
			cb.OnInit(func(s *rsis.ScriptBuilder) {
				s.DetailPrint(rsis.Str("Initializing MyApp setup..."))
			})
		})

	rep, err := installer.Build(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Built %s (%s, %d bytes)\n", rep.OutPath, rep.Protocol, rep.TotalSize)
}
```

## Opt-In Modern Theme & Direct2D Canvas

Built-in Classic and MUI2 pages remain pure native Win32 by default. Installer authors who want a custom branded screen can opt in to Windows 11 DWM theming (`rsis.ColorSchemeDark`, `rsis.BackdropMica`) and custom Direct2D `CanvasID` controls via `UI(...)` and `Screen(rsis.PageKindNativeCustom, ...)`.

## Notes

- Zero-panic builder ergonomics: construction errors (duplicate function names, duplicate `RunScript`, non-finite canvas floats) are captured as sticky errors returned by `Err()`, `TryBuildSpec()`, `ToSDKRequestJSON()`, `Validate()`, `DumpIR()`, and `Build()`.
- Prefer `InlineText(content, dest)` / `InlineBytes(data, dest)` / `InlineBase64(b64, dest)` (matching `File(source, dest)` argument order). Legacy `FileText(dest, content)` / `FileBytes(dest, data)` remain supported as deprecated aliases.
- Use `rsis.Ptr(v)` for optional pointer fields on `RunOptions` and spec structs.
- Whenever `ui.pages` is non-empty, include `rsis.PageKindInstFiles` so installer sections execute (otherwise `rsis sdk build` emits a warning in `BuildReport.Warnings`).
- Use `rsis.Path(s)` for path expressions that should auto-select `Template(s)` when `s` contains `$` and `Str(s)` otherwise; use `rsis.Str(s)` explicitly for literal `$` strings.
- Use `s.CanvasID("hero_canvas", func(c *rsis.CanvasBuilder) { ... })` when targeting a canvas control by ID; do not wrap a canvas control ID in `rsis.UIGetControl(...)`, which evaluates to the control's text value instead of its ID.
- `FileEntrySpec.InlineBytes` uses `ByteArray`, which encodes as a JSON array of integers (`0..255`) rather than base64.
- `CanvasBuilder` automatically encodes fractional floats as strings via `TryFloatExpr`.

## Running Tests

```powershell
go test -v ./...
```

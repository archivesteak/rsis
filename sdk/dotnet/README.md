# Rsis.Sdk (.NET)

Zero-dependency C# / .NET SDK for building Windows installers with [RSIS](../../sdk/PROTOCOL.md) over the `rsis-sdk/v1` wire protocol.

- Targets `net8.0` (runs on .NET 8, 9, and 10 with **zero** NuGet packages — only `System.Text.Json` and `System.Diagnostics.Process`).
- Fluent builders for every `InstallerSpec` section, PE/UI/Upgrade/ARP/Uninstall configuration, Flex/Grid/Card layouts, and Direct2D canvases.
- Strongly-typed `RsisExpr` AST with C# operator overloading (`!`, `-`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `+`, `-`, `*`, `/`, `%`, `&`, `|`, and implicit conversions from `string`, `int`, `long`, `bool`).
- Strongly-typed `ScriptBuilder` + `CanvasBuilder` (honoring the RSIS float-as-string rule) plus portable `$script` blocks.
- Auto-synthesizes unique `SpecFunction` entries for inline `OnClick`, `OnChange`, `OnCreate`, `OnShow`, `OnLeave`, and `RunBackground` handlers.
- Includes `build/Rsis.Sdk.targets` for MSBuild / `dotnet publish` integration.

## Quick Start (Classic Native Win32 MUI2 — Default)

Out of the box, RSIS builds classic native Win32 MUI2 installers matching NSIS's visual layout:

```csharp
using Rsis.Sdk;

var report = new RsisInstaller("MyApp")
    .Id("com.example.myapp")
    .Version("1.0.0")
    .Publisher("Example Corp")
    .InstallDir(@"$LOCALAPPDATA\MyApp")
    .AutoUninstall(true)
    .Compression(CompressionCodec.Zstd, level: 6)
    .Pe(p => p.RequestExecutionLevel(ExecutionLevel.User))
    .Ui(u => u
        .Theme(UiTheme.Mui2)
        .Welcome(w => { w.Title = "Welcome to MyApp"; w.Text = "Click Next to install."; })
        .Finish(f => { f.Title = "Setup Complete"; f.Text = "MyApp has been installed."; }))
    .Page(PageKind.Welcome)
    .Page(PageKind.Directory)
    .Page(PageKind.InstFiles)
    .Page(PageKind.Finish)
    .Section("Core", sec => sec
        .ReadOnly()
        .FileText("hello world", @"$INSTDIR\hello.txt")
        .Run(r => r
            .If(RsisExpr.WinVer(WinVerField.Major) >= 10, t =>
                t.IniWrite(@"$INSTDIR\config.ini", "App", "Ready", "true"))
            .ScriptBlock("ctx.ui.detailPrint(`Installed ${APP}`);",
                new Dictionary<string, object?> { ["APP"] = "MyApp" })))
    .Build(new BuildOptions
    {
        Out = @"dist\myapp-setup.exe",
    });

Console.WriteLine($"Built {report.OutPath} ({report.Protocol}, {report.TotalSize} bytes)");
```

## Opt-In Modern Theme & Direct2D Canvas

Built-in Classic and MUI2 pages remain pure native Win32 by default. Installer authors who want a custom branded screen can opt in to Windows 11 DWM theming (`UiColorScheme.Dark`, `UiBackdrop.Mica`) and custom Direct2D `Canvas` controls:

```csharp
installer
    .Ui(u => u
        .Theme(UiTheme.Mui2)
        .ColorScheme(UiColorScheme.Dark)
        .Backdrop(UiBackdrop.Mica))
    .Screen("Welcome", s => s
        .Column(col => col
            .Gap(8)
            .Padding(12)
            .Label("title", "Install MyApp")
            .Canvas("hero", cv => cv.Height(48))));
```

> **Note on `RsisExpr` `+`**: `+` performs 64-bit integer addition and throws `InvalidOperationException` on string literals/expressions to prevent silent numeric-add bugs. Use `.Concat(...)` / `RsisExpr.Concat(...)` or `RsisExpr.Template(...)` for strings.

## CLI Discovery Order

`RsisCli.ResolveExecutable` matches `PROTOCOL.md`:

1. `BuildOptions.RsisPath`
2. `RSIS_BIN` environment variable
3. `RSIS_EXECUTABLE` environment variable
4. `rsis` / `rsis.exe` on `PATH`

## MSBuild Integration

Import or reference the NuGet package `Rsis.Sdk` (which packs `build/Rsis.Sdk.targets` and `buildTransitive/Rsis.Sdk.targets`), then set:

```xml
<PropertyGroup>
  <RsisInstallerProject>..\MyApp.Installer\MyApp.Installer.csproj</RsisInstallerProject>
  <RsisBuildOnPublish>true</RsisBuildOnPublish>
</PropertyGroup>
```

Or run manually:

```powershell
dotnet build -t:BuildRsisInstaller -p:RsisInstallerProject=..\MyApp.Installer\MyApp.Installer.csproj
```

MSBuild properties (`RsisBin`, `RsisStubDir`, `RsisInstallerOut`, `RsisArch`, `RsisReproducible`) are forwarded via `RSIS_BIN`, `RSIS_STUBS_DIR`, `RSIS_OUT`, `RSIS_ARCH`, and `RSIS_REPRODUCIBLE`. `RsisCli` honors those environment variables automatically whenever the corresponding `BuildOptions` property is unset.

## Running Tests

```powershell
dotnet run --project tests/Rsis.Sdk.Tests
```

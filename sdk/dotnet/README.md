# Rsis.Sdk (.NET)

Zero-dependency C# / .NET SDK for building Windows installers with [RSIS](../../sdk/PROTOCOL.md) over the `rsis-sdk/v1` wire protocol.

- Targets `net8.0` (runs on .NET 8, 9, and 10 with **zero** NuGet packages — only `System.Text.Json` and `System.Diagnostics.Process`).
- Fluent builders for every `InstallerSpec` section, PE/UI/Upgrade/ARP/Uninstall configuration, Flex/Grid/Card layouts, and Direct2D canvases.
- Strongly-typed `RsisExpr` AST with C# operator overloading (`!`, `-`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `+`, `-`, `*`, `/`, `%`, `&`, `|`, and implicit conversions from `string`, `int`, `long`, `bool`).
- Strongly-typed `ScriptBuilder` + `CanvasBuilder` (honoring the RSIS float-as-string rule) plus portable `$script` blocks.
- Auto-synthesizes unique `SpecFunction` entries for inline `OnClick`, `OnChange`, `OnCreate`, `OnShow`, `OnLeave`, and `RunBackground` handlers.
- Includes `build/Rsis.Sdk.targets` for MSBuild / `dotnet publish` integration.

## Quick Start

```csharp
using Rsis.Sdk;

var report = new RsisInstaller("MyApp")
    .Id("com.example.myapp")
    .Version("1.0.0")
    .Publisher("Example Corp")
    .InstallDir(@"$LOCALAPPDATA\MyApp")
    .AutoUninstall(true)
    .Compression(CompressionCodec.Zstd, level: 6)
    .Ui(u => u
        .Theme(UiTheme.Mui2)
        .ColorScheme(UiColorScheme.Dark)
        .Backdrop(UiBackdrop.Mica))
    .Screen("Welcome", s => s
        .Column(col => col
            .Gap(8)
            .Padding(12)
            .Label("title", "Install MyApp")
            .Canvas("hero", cv => cv.Height(48))))
    .Page(PageKind.InstFiles)
    .Section("Core", sec => sec
        .ReadOnly()
        .FileText("hello world", @"$INSTDIR\hello.txt")
        .Run(r => r
            .If(RsisExpr.WinVer(WinVerField.Major) >= 10, t =>
                t.IniWrite(RsisExpr.Template(@"$INSTDIR\config.ini"), "App", "Ready", "true"))
            .ScriptBlock("ctx.ui.detailPrint(`Installed ${APP}`);",
                new Dictionary<string, object?> { ["APP"] = "MyApp" })))
    .Build(new BuildOptions
    {
        Out = @"dist\myapp-setup.exe",
    });

Console.WriteLine($"Built {report.OutPath} ({report.TotalSize} bytes)");
```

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

## Running Tests

```powershell
dotnet run --project tests/Rsis.Sdk.Tests
```

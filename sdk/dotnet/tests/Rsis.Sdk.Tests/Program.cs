using System.Text.Json;
using System.Text.Json.Nodes;
using Rsis.Sdk;

static string FindRepoRoot()
{
    foreach (string start in new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory })
    {
        var dir = new DirectoryInfo(start);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Cargo.toml"))
                && Directory.Exists(Path.Combine(dir.FullName, "sdk", "dotnet")))
            {
                return dir.FullName;
            }
            dir = dir.Parent;
        }
    }
    return Directory.GetCurrentDirectory();
}

static string ResolveDefaultRsisPath(string repoRoot)
{
    string exeName = OperatingSystem.IsWindows() ? "rsis.exe" : "rsis";
    string debugBin = Path.Combine(repoRoot, "target", "debug", exeName);
    if (File.Exists(debugBin)) return debugBin;
    string releaseBin = Path.Combine(repoRoot, "target", "release", exeName);
    if (File.Exists(releaseBin)) return releaseBin;
    return debugBin;
}

string repoRoot = FindRepoRoot();
string DefaultRsisPath = ResolveDefaultRsisPath(repoRoot);
string DefaultStubDir = Path.Combine(repoRoot, "target", "stubs");

int passed = 0;
int failed = 0;

void Test(string name, Action body)
{
    try
    {
        body();
        passed++;
        Console.WriteLine($"[PASS] {name}");
    }
    catch (Exception ex)
    {
        failed++;
        Console.WriteLine($"[FAIL] {name}: {ex.Message}");
    }
}

static void AssertTrue(bool cond, string message)
{
    if (!cond) throw new Exception($"Assertion failed: {message}");
}

static void AssertEq<T>(T expected, T actual, string message)
{
    if (!EqualityComparer<T>.Default.Equals(expected, actual))
    {
        throw new Exception($"Assertion failed ({message}): expected '{expected}', got '{actual}'.");
    }
}

string rsisExe = Environment.GetEnvironmentVariable("RSIS_BIN") ?? DefaultRsisPath;
string stubDir = Environment.GetEnvironmentVariable("RSIS_STUBS_DIR") ?? DefaultStubDir;

// ------------------------------------------------------------------
// 1. Enum serialization & nested tagged unions
// ------------------------------------------------------------------
Test("Enum serialization exact wire values", () =>
{
    var installer = new RsisInstaller("EnumCheck")
        .Arch(TargetArch.Arm64)
        .Compression(CompressionCodec.Lzma, solid: true, level: 5, dictSizeMb: 16, mode: CompressMode.Force)
        .SilentInstall(SilentInstallMode.SilentLog)
        .ShowInstDetails(ShowDetailsMode.NeverShow)
        .Pe(p => p
            .RequestExecutionLevel(ExecutionLevel.Highest)
            .DpiAware(DpiAwareMode.PerMonitor)
            .LongPathAware(LongPathAwareMode.True)
            .SupportedOs(SupportedOsList.Explicit("win10", "win11"))
            .CrcCheck(CrcCheckMode.Force)
            .Branding("Test", BrandingTrim.Center))
        .Ui(u => u
            .Theme(UiTheme.Mui2)
            .ColorScheme(UiColorScheme.Dark)
            .Backdrop(UiBackdrop.MicaAlt)
            .CornerPreference(UiCornerPreference.RoundSmall)
            .InstallColors(InstallColors.Custom(0xFFFFFF, 0x101010))
            .LicenseBg(LicenseBg.Rgb(0x202020))
            .SpaceTexts(SpaceTexts.Custom("Req: ", "Free: "))
            .License(l => l.ForceSelection = LicenseForceSelection.RadioButtons("Yes", "No")))
        .RegStr(RegRoot.HKLM64, @"Software\EnumCheck", "Key", "Val")
        .RegDword(RegRoot.SHCTXANY, @"Software\EnumCheck", "Flag", 1)
        .Upgrade(u => u
            .Mode(UpgradeMode.InPlace)
            .OnFailure(UpgradeFailurePolicy.Abort)
            .LegacyMigration(LegacyMigrationPolicy.Prompt))
        .Uninstall(u => u.Payload(UninstallerPayloadMode.Standalone));

    var root = JsonNode.Parse(installer.ToSdkRequestJson())!.AsObject();
    AssertEq("rsis-sdk/v1", root["protocol"]!.GetValue<string>(), "protocol");
    AssertEq("dotnet", root["sdk"]!["language"]!.GetValue<string>(), "sdk.language");

    var spec = root["spec"]!.AsObject();
    AssertEq("arm64", spec["arch"]!.GetValue<string>(), "arch");
    AssertEq("lzma", spec["compression"]!["codec"]!.GetValue<string>(), "codec");
    AssertEq("force", spec["compression"]!["mode"]!.GetValue<string>(), "mode");
    AssertEq("silentLog", spec["silentInstall"]!.GetValue<string>(), "silentInstall");
    AssertEq("neverShow", spec["showInstDetails"]!.GetValue<string>(), "showInstDetails");
    AssertEq("highest", spec["pe"]!["requestExecutionLevel"]!.GetValue<string>(), "executionLevel");
    AssertEq("perMonitor", spec["pe"]!["dpiAware"]!.GetValue<string>(), "dpiAware");
    AssertEq("win10", spec["pe"]!["supportedOs"]!["explicit"]![0]!.GetValue<string>(), "supportedOs.explicit[0]");
    AssertEq("micaAlt", spec["ui"]!["backdrop"]!.GetValue<string>(), "ui.backdrop");
    AssertEq("roundSmall", spec["ui"]!["cornerPreference"]!.GetValue<string>(), "ui.cornerPreference");
    AssertEq(0xFFFFFFu, spec["ui"]!["installColors"]!["custom"]!["foregroundRgb"]!.GetValue<uint>(), "installColors");
    AssertEq("Yes", spec["ui"]!["license"]!["forceSelection"]!["radioButtons"]!["acceptText"]!.GetValue<string>(), "forceSelection");
    AssertEq("HKLM64", spec["registry"]![0]!["root"]!.GetValue<string>(), "reg[0].root");
    AssertEq("SHCTXANY", spec["registry"]![1]!["root"]!.GetValue<string>(), "reg[1].root");
    AssertEq("inPlace", spec["upgrade"]!["mode"]!.GetValue<string>(), "upgrade.mode");
    AssertEq("standalone", spec["uninstall"]!["payload"]!.GetValue<string>(), "uninstall.payload");
});

// ------------------------------------------------------------------
// 2. RsisExpr operator overloading & helpers
// ------------------------------------------------------------------
Test("RsisExpr operators and static factories", () =>
{
    var a = RsisExpr.Var("COUNT");
    var cond = (a + 2 * 3 > 5) & !(a == 0) | (RsisExpr.IsAdmin() & (RsisExpr.WinVer(WinVerField.Major) >= 10));
    var json = cond.ToJsonObject();
    AssertEq("binary", json["type"]!.GetValue<string>(), "root type");
    AssertEq("or", json["op"]!.GetValue<string>(), "root op");
    AssertEq("and", json["lhs"]!["op"]!.GetValue<string>(), "lhs op");
    AssertEq("gt", json["lhs"]!["lhs"]!["op"]!.GetValue<string>(), "gt op");
    AssertEq("not", json["lhs"]!["rhs"]!["op"]!.GetValue<string>(), "not op");
    AssertEq("eq", json["lhs"]!["rhs"]!["expr"]!["op"]!.GetValue<string>(), "eq op");

    var chained = RsisExpr.GetEnv("PATH").Trim().Lower().Replace(";", ",").Split(",").Join("|");
    AssertEq("listOp", chained.ToJsonObject()["type"]!.GetValue<string>(), "listOp");
    AssertEq("join", chained.ToJsonObject()["op"]!.GetValue<string>(), "join");

    var neg = -RsisExpr.Int(42);
    AssertEq("neg", neg.ToJsonObject()["op"]!.GetValue<string>(), "neg");

    var idx = RsisExpr.List("a", "b")[1];
    AssertEq("index", idx.ToJsonObject()["type"]!.GetValue<string>(), "index");

    var ui = RsisExpr.UiGetSelection("combo1");
    AssertEq((byte)7, ui.ToJsonObject()["action"]!.GetValue<byte>(), "uiGetSelection action");
    AssertEq((byte)2, RsisExpr.UiGetState("chk1").ToJsonObject()["action"]!.GetValue<byte>(), "uiGetState action");
    AssertEq((byte)9, RsisExpr.UiGetText("txt1").ToJsonObject()["action"]!.GetValue<byte>(), "uiGetText action");
});

// ------------------------------------------------------------------
// 2b. RsisPath auto-template ergonomics
// ------------------------------------------------------------------
Test("RsisPath auto-template ergonomics and explicit Str preservation", () =>
{
    var tplPath = RsisExpr.Path(@"$INSTDIR\a.ini").ToJsonObject();
    AssertEq("template", tplPath["type"]!.GetValue<string>(), "Path($INSTDIR\\a.ini) type");
    AssertEq(@"$INSTDIR\a.ini", tplPath["value"]!.GetValue<string>(), "Path($INSTDIR\\a.ini) value");

    var plainPath = RsisExpr.Path("plain.txt").ToJsonObject();
    AssertEq("str", plainPath["type"]!.GetValue<string>(), "Path(plain.txt) type");
    AssertEq("plain.txt", plainPath["value"]!.GetValue<string>(), "Path(plain.txt) value");

    var exprTpl = RsisExpr.FileExists(@"$INSTDIR\a.ini").ToJsonObject()["path"]!.AsObject();
    AssertEq("template", exprTpl["type"]!.GetValue<string>(), "FileExists template");
    var exprPlain = RsisExpr.DirExists("plain").ToJsonObject()["path"]!.AsObject();
    AssertEq("str", exprPlain["type"]!.GetValue<string>(), "DirExists plain");
    var exprLiteral = RsisExpr.ReadTextFile(RsisExpr.Str("$LITERAL")).ToJsonObject()["path"]!.AsObject();
    AssertEq("str", exprLiteral["type"]!.GetValue<string>(), "ReadTextFile explicit Str");
    AssertEq("$LITERAL", exprLiteral["value"]!.GetValue<string>(), "ReadTextFile explicit Str value");

    var sb = new ScriptBuilder()
        .SetOutDir(@"$INSTDIR\out")
        .CreateDir("sub")
        .ExtractFile("src.bin", @"$INSTDIR\dst.bin")
        .DeleteFile(RsisExpr.Str("$LITERAL"))
        .RmDir(@"$INSTDIR\data", recursive: true)
        .Rename("old.txt", @"$INSTDIR\new.txt")
        .CopyFiles(@"a\$INSTDIR", "b")
        .SetFileAttributes(@"$INSTDIR\f.txt", 0x80)
        .WriteTextFile("note.txt", "hi")
        .IniWrite(@"$INSTDIR\a.ini", "S", "K", "V")
        .IniDeleteKey("plain.txt", "S", "K")
        .IniDeleteSection(RsisExpr.Str("$LITERAL"), "S")
        .IniFlush(@"$INSTDIR\a.ini")
        .EnvPathAdd(EnvScope.User, @"$INSTDIR\bin")
        .EnvPathRemove(EnvScope.User, "bin")
        .RegDll(@"$INSTDIR\ext.dll")
        .WriteUninstaller(@"$INSTDIR\uninstall.exe");

    var stmts = sb.Build();
    AssertEq("template", stmts[0].ToJsonObject()["path"]!["type"]!.GetValue<string>(), "SetOutDir template");
    AssertEq("str", stmts[1].ToJsonObject()["path"]!["type"]!.GetValue<string>(), "CreateDir str");
    AssertEq("template", stmts[2].ToJsonObject()["dest"]!["type"]!.GetValue<string>(), "ExtractFile dest template");
    AssertEq("str", stmts[3].ToJsonObject()["path"]!["type"]!.GetValue<string>(), "DeleteFile explicit Str");
    AssertEq("$LITERAL", stmts[3].ToJsonObject()["path"]!["value"]!.GetValue<string>(), "DeleteFile explicit Str value");
    AssertEq("template", stmts[4].ToJsonObject()["path"]!["type"]!.GetValue<string>(), "RmDir template");
    AssertEq("str", stmts[5].ToJsonObject()["source"]!["type"]!.GetValue<string>(), "Rename source str");
    AssertEq("template", stmts[5].ToJsonObject()["dest"]!["type"]!.GetValue<string>(), "Rename dest template");
    AssertEq("template", stmts[6].ToJsonObject()["source"]!["type"]!.GetValue<string>(), "CopyFiles source template");
    AssertEq("str", stmts[6].ToJsonObject()["dest"]!["type"]!.GetValue<string>(), "CopyFiles dest str");
    AssertEq("template", stmts[7].ToJsonObject()["path"]!["type"]!.GetValue<string>(), "SetFileAttributes template");
    AssertEq("str", stmts[8].ToJsonObject()["path"]!["type"]!.GetValue<string>(), "WriteTextFile str");
    AssertEq("template", stmts[9].ToJsonObject()["file"]!["type"]!.GetValue<string>(), "IniWrite template");
    AssertEq("str", stmts[10].ToJsonObject()["file"]!["type"]!.GetValue<string>(), "IniDeleteKey str");
    AssertEq("str", stmts[11].ToJsonObject()["file"]!["type"]!.GetValue<string>(), "IniDeleteSection explicit Str");
    AssertEq("template", stmts[12].ToJsonObject()["file"]!["type"]!.GetValue<string>(), "IniFlush template");
    AssertEq("template", stmts[13].ToJsonObject()["dir"]!["type"]!.GetValue<string>(), "EnvPathAdd template");
    AssertEq("str", stmts[14].ToJsonObject()["dir"]!["type"]!.GetValue<string>(), "EnvPathRemove str");
    AssertEq("template", stmts[15].ToJsonObject()["path"]!["type"]!.GetValue<string>(), "RegDll template");
    AssertEq("template", stmts[16].ToJsonObject()["path"]!["type"]!.GetValue<string>(), "WriteUninstaller template");

    // Verify all remaining RsisExpr path helpers accept string and explicit RsisExpr cleanly
    AssertEq("template", RsisExpr.FileSize(@"$INSTDIR\a").ToJsonObject()["path"]!["type"]!.GetValue<string>(), "FileSize template");
    AssertEq("str", RsisExpr.FullPath("a").ToJsonObject()["path"]!["type"]!.GetValue<string>(), "FullPath str");
    AssertEq("str", RsisExpr.ReadDir(RsisExpr.Str("$DIR")).ToJsonObject()["path"]!["type"]!.GetValue<string>(), "ReadDir explicit Str");
    AssertEq("template", RsisExpr.IniRead(@"$INSTDIR\a.ini", "S", "K").ToJsonObject()["file"]!["type"]!.GetValue<string>(), "IniRead template");

    // Implicit conversion back to RsisExpr
    RsisPath p = @"$INSTDIR\x.txt";
    RsisExpr asExpr = p;
    AssertEq("template", asExpr.ToJsonObject()["type"]!.GetValue<string>(), "RsisPath -> RsisExpr");
});

// ------------------------------------------------------------------
// 3. CanvasBuilder float-as-string rule & UI opcodes
// ------------------------------------------------------------------
Test("CanvasBuilder float-as-string rule and SetTheme sentinels", () =>
{
    var sb = new ScriptBuilder();
    sb.Canvas("hero", c => c
        .Clear(0x112233, 1.0)
        .FillRect(10, 20.5, 100, 40, 0x3366FF, radius: 8, alpha: 0.75)
        .StrokeRect(1, 2, 30, 40, 0xFFFFFF, strokeWidth: 1.5)
        .FillGradient(0, 0, 120, 60, 0x000000, 0x111111, angleDeg: 45, radius: 4)
        .FillCircle(50, 50, 12.25, 0xFF0000)
        .StrokeCircle(50, 50, 15, 0x00FF00, strokeWidth: 2.0)
        .DrawLine(0, 0, 100, 50.5, 0x0000FF, strokeWidth: 1.25)
        .DrawText("Hello", 12, 8, 80, 20, 0xFFFFFF, fontSize: 14.5, bold: true)
        .DrawImage("logo.png", 0, 0, 32, 32, opacity: 0.9)
        .Flush());
    sb.SetTheme(colorScheme: UiColorScheme.Dark, accentColor: -2);
    sb.SetTheme(accentColor: -1);
    sb.SetControlProgress("prog", 50, 100);
    sb.SetWizardButtonText(WizardButton.Next, "Install Now");

    var stmts = sb.Build();
    AssertEq(14, stmts.Count, "stmt count");

    // Whole float 1.0 => int 1
    var clear = stmts[0].ToJsonObject();
    AssertEq((byte)0, clear["op"]!.GetValue<byte>(), "clear op");
    AssertEq("int", clear["args"]![1]!["type"]!.GetValue<string>(), "1.0 encodes as int");

    // Fractional float 20.5 & 0.75 => str
    var fill = stmts[1].ToJsonObject();
    AssertEq("str", fill["args"]![1]!["type"]!.GetValue<string>(), "20.5 encodes as str");
    AssertEq("20.5", fill["args"]![1]!["value"]!.GetValue<string>(), "20.5 value");
    AssertEq("str", fill["args"]![6]!["type"]!.GetValue<string>(), "0.75 encodes as str");

    // Theme sentinels
    var themeKeep = stmts[10].ToJsonObject();
    AssertEq("dark", themeKeep["colorScheme"]!["value"]!.GetValue<string>(), "dark scheme");
    AssertEq("", themeKeep["backdrop"]!["value"]!.GetValue<string>(), "unchanged backdrop");
    AssertEq(-2L, themeKeep["accentColor"]!["value"]!.GetValue<long>(), "-2 sentinel");

    var themeReset = stmts[11].ToJsonObject();
    AssertEq(-1L, themeReset["accentColor"]!["value"]!.GetValue<long>(), "-1 sentinel");

    // Control action 13 & wizard button 0/2
    AssertEq((byte)13, stmts[12].ToJsonObject()["action"]!.GetValue<byte>(), "progress action");
    AssertEq((byte)0, stmts[13].ToJsonObject()["which"]!.GetValue<byte>(), "wizard Next");
    AssertEq((byte)2, stmts[13].ToJsonObject()["action"]!.GetValue<byte>(), "wizard text action");
});

// ------------------------------------------------------------------
// 4. Function synthesis for OnClick, OnChange, RunBackground, and nested Sections
// ------------------------------------------------------------------
Test("Auto-synthesis of handlers and nested sections", () =>
{
    var installer = new RsisInstaller("SynthApp")
        .Variable("USER_NOTE", "hello")
        .Screen("Options", s => s
            .Column(col => col
                .Gap(6)
                .Padding(10, 12)
                .TextInput("noteInput", "hi", t => t
                    .BindVar("USER_NOTE")
                    .OnChange(ch => ch.DetailPrint(RsisExpr.Template("Changed: $USER_NOTE"))))
                .AccentButton("runBg", "Probe", b => b
                    .OnClick(clk => clk.RunBackground(
                        task => task.Sleep(10),
                        done => done.DetailPrint("Done"))))))
        .Page(PageKind.InstFiles)
        .Section("Suite", g => g
            .Expanded()
            .Child("Core", c => c
                .ReadOnly()
                .Bold()
                .FileText("core", "$INSTDIR\\core.txt"))
            .Child("Extras", c => c
                .Optional()
                .InstallTypes(1, 2)
                .FileBytes([1, 2, 3, 4], "$INSTDIR\\extra.bin")));

    var spec = installer.ToSpec();
    AssertTrue(spec.Functions.Count == 4, $"expected 4 synthesized functions, got {spec.Functions.Count}");
    AssertTrue(spec.Sections[0].Group, "outer section should be group");
    AssertEq(2, spec.Sections[0].Children.Count, "child count");
    AssertTrue(spec.Sections[0].Children[0].ReadOnly, "Core readOnly");
    AssertTrue(!spec.Sections[0].Children[1].Selected, "Extras optional => unselected");

    var reqJson = JsonNode.Parse(installer.ToSdkRequestJson())!.AsObject();
    var bytesNode = reqJson["spec"]!["sections"]![0]!["children"]![1]!["files"]![0]!["inlineBytes"]!.AsArray();
    AssertEq(4, bytesNode.Count, "inlineBytes JSON array length");
    AssertEq((byte)1, bytesNode[0]!.GetValue<byte>(), "inlineBytes[0]");
    AssertEq((byte)4, bytesNode[3]!.GetValue<byte>(), "inlineBytes[3]");
});

Test("InstallTypes rejects out-of-range indices and enforces 1-based", () =>
{
    bool threwZero = false;
    try
    {
        new RsisInstaller("BadType0").Section("S", s => s.InstallTypes(0));
    }
    catch (ArgumentOutOfRangeException) { threwZero = true; }
    AssertTrue(threwZero, "InstallTypes(0) must throw");

    bool threw33 = false;
    try
    {
        new RsisInstaller("BadType33").Section("S", s => s.InstallTypes(33));
    }
    catch (ArgumentOutOfRangeException) { threw33 = true; }
    AssertTrue(threw33, "InstallTypes(33) must throw");

    var valid = new RsisInstaller("ValidTypes")
        .InstallType("Full")
        .InstallType("Minimal")
        .Section("S", s => s.InstallTypes(1, 2).FileText("ok", @"$INSTDIR\ok.txt"));
    AssertEq(1, valid.ToSpec().Sections[0].InstallTypes[0], "1-based index preserved");
    AssertEq(2, valid.ToSpec().Sections[0].InstallTypes[1], "1-based index 2 preserved");
});

Test("Case-insensitive duplicate function tracking and int32 DlgId", () =>
{
    bool threwDup = false;
    try
    {
        new RsisInstaller("DupFn")
            .Function("MyHelper", b => b.DetailPrint("a"))
            .Function("myhelper", b => b.DetailPrint("b"));
    }
    catch (ArgumentException) { threwDup = true; }
    AssertTrue(threwDup, "case-insensitive duplicate function name must throw");

    var page = new SpecPage { Kind = PageKind.Custom, DlgId = 70000 };
    AssertEq(70000, page.DlgId, "DlgId accepts int32 > ushort.MaxValue");
});

Test("Live rsis sdk schema returns JSON schema", () =>
{
    var schema = RsisCli.Schema(rsisExe);
    var parsed = JsonNode.Parse(schema)!.AsObject();
    AssertTrue(parsed.ContainsKey("$schema") || parsed.ContainsKey("type"), "schema JSON object");
});

Test("RsisCli rejects unexpected Validate exit codes and strips BOM / survives broken pipe", () =>
{
    string tmpDir = Path.Combine(Path.GetTempPath(), "rsis-dotnet-cli-edge-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(tmpDir);
    try
    {
        // Use a small .cmd that emits BOM-prefixed JSON and exits 2 immediately without reading stdin.
        string fakeCmd = Path.Combine(tmpDir, "fake_exit2.cmd");
        File.WriteAllText(fakeCmd, "@echo off\r\n" +
            "powershell -NoProfile -Command \"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; [Console]::Out.Write([char]0xFEFF + '{\\\"ok\\\":false,\\\"error\\\":\\\"boom\\\",\\\"diagnostics\\\":[{\\\"path\\\":\\\"p\\\",\\\"message\\\":\\\"m\\\"}]}'); exit 2\"\r\n");

        var installer = new RsisInstaller("PipeTest").FileText("x", @"$INSTDIR\x.txt");
        RsisSdkException? caught = null;
        try
        {
            installer.Validate(new BuildOptions { RsisPath = fakeCmd });
        }
        catch (RsisSdkException ex)
        {
            caught = ex;
        }
        AssertTrue(caught is not null, "Validate must throw on exit code 2");
        AssertEq("boom", caught!.Message, "BOM-prefixed error message parsed");
        AssertEq(1, caught.Diagnostics.Count, "BOM-prefixed diagnostics parsed");
        AssertEq(2, caught.ExitCode, "exit code preserved");
    }
    finally
    {
        try { Directory.Delete(tmpDir, recursive: true); } catch { }
    }
});

// ------------------------------------------------------------------
// 5. CLI discovery priority order
// ------------------------------------------------------------------
Test("RsisCli.ResolveExecutable priority order", () =>
{
    var origBin = Environment.GetEnvironmentVariable("RSIS_BIN");
    var origExe = Environment.GetEnvironmentVariable("RSIS_EXECUTABLE");
    try
    {
        Environment.SetEnvironmentVariable("RSIS_BIN", "from-bin.exe");
        Environment.SetEnvironmentVariable("RSIS_EXECUTABLE", "from-exe.exe");

        AssertEq("explicit.exe", RsisCli.ResolveExecutable("explicit.exe"), "explicit wins");
        AssertEq("from-bin.exe", RsisCli.ResolveExecutable(), "RSIS_BIN beats RSIS_EXECUTABLE");

        Environment.SetEnvironmentVariable("RSIS_BIN", null);
        AssertEq("from-exe.exe", RsisCli.ResolveExecutable(), "RSIS_EXECUTABLE fallback");

        Environment.SetEnvironmentVariable("RSIS_EXECUTABLE", null);
        var fallback = RsisCli.ResolveExecutable();
        AssertTrue(fallback == "rsis.exe" || fallback == "rsis", $"PATH fallback was {fallback}");
    }
    finally
    {
        Environment.SetEnvironmentVariable("RSIS_BIN", origBin);
        Environment.SetEnvironmentVariable("RSIS_EXECUTABLE", origExe);
    }
});

// ------------------------------------------------------------------
// 6. Live CLI tests against rsis.exe
// ------------------------------------------------------------------
Test("Live rsis sdk doctor", () =>
{
    var doc = RsisCli.Doctor(rsisExe, stubDir);
    AssertTrue(doc.Ok, "doctor ok");
    AssertEq("rsis-sdk/v1", doc.Protocol, "doctor protocol");
    AssertTrue(doc.SupportedProtocols.Contains("rsis-sdk/v1"), "supportedProtocols contains v1");
    AssertTrue(doc.Capabilities.TryGetValue("inlineBase64", out var b64Cap) && b64Cap, "inlineBase64 capability");
    AssertTrue(doc.AvailableStubs.Count > 0, "stubs available");
});

Test("Live rsis sdk validate (valid + invalid diagnostics)", () =>
{
    var valid = new RsisInstaller("ValidDotNet")
        .Id("com.rsis.dotnet.test")
        .Version("1.0.0")
        .FileText("hello from dotnet sdk", @"$INSTDIR\hello.txt")
        .Section("Core", s => s
            .Run(r => r
                .DetailPrint(RsisExpr.Template("Installing $INSTDIR"))
                .ScriptBlock("ctx.ui.detailPrint(`Bound=${MSG}`);", new Dictionary<string, object?> { ["MSG"] = "ok" })));

    var vOk = valid.Validate(new BuildOptions { RsisPath = rsisExe });
    AssertTrue(vOk.Ok, $"expected valid spec, error={vOk.Error}, diags={string.Join("; ", vOk.Diagnostics)}");
    AssertEq(0, vOk.Diagnostics.Count, "no diagnostics");

    var invalid = new RsisInstaller("BadId")
        .Id("invalid..id..");
    var vBad = invalid.Validate(new BuildOptions { RsisPath = rsisExe });
    AssertTrue(!vBad.Ok, "expected invalid spec");
    AssertTrue(vBad.Diagnostics.Count > 0, "expected diagnostics");
});

Test("Live rsis sdk dump-ir JSON and disasm", () =>
{
    var installer = new RsisInstaller("DumpIrDotNet")
        .Id("com.rsis.dotnet.dumpir")
        .Version("1.2.3")
        .FileText("payload", @"$INSTDIR\payload.txt")
        .Run(r => r.DetailPrint("hi"));

    var irJson = installer.DumpIr(new BuildOptions { RsisPath = rsisExe }, disasm: false);
    var parsed = JsonNode.Parse(irJson)!.AsObject();
    AssertEq("sdk:dotnet", parsed["frontend"]!.GetValue<string>(), "frontend");
    AssertEq("rsis-sdk/v1", parsed["protocol"]!.GetValue<string>(), "protocol");

    var disasm = installer.DumpIr(new BuildOptions { RsisPath = rsisExe }, disasm: true);
    AssertTrue(disasm.Length > 0, "non-empty disassembly");
});

Test("Live rsis sdk build end-to-end", () =>
{
    string tmpDir = Path.Combine(Path.GetTempPath(), "rsis-dotnet-sdk-test-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(tmpDir);
    try
    {
        string outExe = Path.Combine(tmpDir, "unit-setup.exe");
        var installer = new RsisInstaller("DotNetUnitApp")
            .Id("com.rsis.dotnet.unit")
            .Version("0.1.0")
            .Publisher("RSIS")
            .InstallDir(@"$LOCALAPPDATA\DotNetUnitApp")
            .AutoUninstall(true)
            .Compression(CompressionCodec.Zstd, level: 3)
            .Variable("GREETING", "ready")
            .Screen("Canvas Preview", s => s
                .Column(col => col
                    .Gap(4)
                    .Canvas("banner", cv => cv.Height(40))
                    .Label("lbl", "Unit Test App")))
            .Page(PageKind.InstFiles)
            .Section("Main", s => s
                .FileText("ok", @"$INSTDIR\ok.txt")
                .Run(r => r
                    .Canvas("banner", cv => cv
                        .Clear(0x1E1E2E, 1.0)
                        .FillRect(4, 4.5, 100, 20, 0x89B4FA, radius: 6, alpha: 0.9)
                        .DrawText("RSIS", 12, 6, 80, 16, 0xFFFFFF, fontSize: 12.5, bold: true)
                        .Flush())
                    .If(RsisExpr.IsAdmin() | !RsisExpr.IsAdmin(), t =>
                        t.WriteUnitIni())))
            .Uninstall(u => u.Filename("uninstall.exe"));

        var report = installer.Build(new BuildOptions
        {
            RsisPath = rsisExe,
            StubDir = stubDir,
            Out = outExe,
            Reproducible = true,
        });

        AssertTrue(report.Ok, "build ok");
        AssertEq("rsis-sdk/v1", report.Protocol, "protocol");
        AssertEq("sdk:dotnet", report.Frontend, "frontend");
        AssertTrue(File.Exists(outExe), "output exe exists");
        AssertTrue(report.TotalSize > 0, "total size > 0");
        AssertEq(64, report.HeaderSha256.Length, "header sha256 len");
        AssertEq(64, report.BodySha256.Length, "body sha256 len");
    }
    finally
    {
        try { Directory.Delete(tmpDir, recursive: true); } catch { }
    }
});

Test("Live rsis sdk build surfaces missing instFiles warning", () =>
{
    string tmpDir = Path.Combine(Path.GetTempPath(), "rsis-dotnet-sdk-warn-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(tmpDir);
    try
    {
        string outExe = Path.Combine(tmpDir, "warn-setup.exe");
        var installer = new RsisInstaller("DotNetWarnApp")
            .Id("com.rsis.dotnet.warn")
            .Version("0.1.0")
            .FileText("payload", @"$INSTDIR\payload.txt")
            .Page(PageKind.Welcome);

        var report = installer.Build(new BuildOptions
        {
            RsisPath = rsisExe,
            StubDir = stubDir,
            Out = outExe,
            Reproducible = true,
        });

        AssertTrue(report.Ok, "build ok");
        AssertTrue(
            report.Warnings.Any(w => w.Contains("instFiles", StringComparison.OrdinalIgnoreCase)),
            $"expected instFiles warning in BuildReport.Warnings, got: [{string.Join("; ", report.Warnings)}]");
    }
    finally
    {
        try { Directory.Delete(tmpDir, recursive: true); } catch { }
    }
});

Test("Review4 DOTNET-001/002: CanvasNumber 2^63, checked SpecEdges, ulong EstimatedSizeKb, RsisPath, env defaults", () =>
{
    // DOTNET-002: 2^63 (9223372036854775808.0) must NOT overflow to long.MinValue
    var bigNum = RsisExpr.CanvasNumber(9223372036854775808.0).ToJsonObject();
    AssertEq("str", bigNum["type"]?.GetValue<string>(), "2^63 encodes as str");

    // DOTNET-002: SpecEdges implicit int conversion checks overflow
    bool threwOverflow = false;
    try { SpecEdges _ = 70000; } catch (OverflowException) { threwOverflow = true; }
    AssertTrue(threwOverflow, "SpecEdges(70000) must throw OverflowException");

    // DOTNET-002: ulong EstimatedSizeKb & int DlgId & RsisPath on signature/shellExec
    var inst = new RsisInstaller("DotnetRev4")
        .Arp(a => a.EstimatedSizeKb(1UL << 33))
        .Screen("S", s => s.DlgId(70000))
        .Run(r => r.ShellExec("open", @"$INSTDIR\app.exe"))
        .ToSpec();
    AssertEq(1UL << 33, inst.Arp?.EstimatedSizeKb, "ulong EstimatedSizeKb");
    AssertEq(70000, inst.Ui.Pages[0].DlgId, "int DlgId");
    AssertEq("template", RsisExpr.VerifySignature(@"$INSTDIR\app.exe").ToJsonObject()["path"]?["type"]?.GetValue<string>(), "VerifySignature auto-template");
    AssertEq("template", RsisExpr.SignerSpki(@"$INSTDIR\app.exe").ToJsonObject()["path"]?["type"]?.GetValue<string>(), "SignerSpki auto-template");
    AssertEq("template", RsisExpr.SignerThumbprint(@"$INSTDIR\app.exe").ToJsonObject()["path"]?["type"]?.GetValue<string>(), "SignerThumbprint auto-template");
    AssertEq("template", RsisExpr.InstallerIdentity(@"$INSTDIR\app.exe").ToJsonObject()["path"]?["type"]?.GetValue<string>(), "InstallerIdentity auto-template");

    // DOTNET-001: RSIS_OUT / RSIS_ARCH / RSIS_STUBS_DIR / RSIS_REPRODUCIBLE honored when unset
    var prevArch = Environment.GetEnvironmentVariable("RSIS_ARCH");
    try
    {
        Environment.SetEnvironmentVariable("RSIS_ARCH", "invalid-arch-test");
        bool threwBadArch = false;
        try
        {
            RsisCli.Validate(new SdkRequest { Spec = new InstallerSpec { Name = "EnvTest" } });
        }
        catch (RsisSdkException ex)
        {
            threwBadArch = ex.Message.Contains("RSIS_ARCH", StringComparison.Ordinal);
        }
        AssertTrue(threwBadArch, "invalid RSIS_ARCH must be read and rejected by RsisCli");
    }
    finally
    {
        Environment.SetEnvironmentVariable("RSIS_ARCH", prevArch);
    }
});

Test("Pass3 SYN-CS-01..04: string '+' guard, bidirectional JSON roundtrip, CallbacksBuilder, DumpIrReport, FileBase64", () =>
{
    // SYN-CS-01: string + RsisExpr and string-typed RsisExpr + RsisExpr must throw InvalidOperationException
    var x = RsisExpr.Var("X");
    bool threw1 = false;
    try { _ = x + @"\bin"; } catch (InvalidOperationException) { threw1 = true; }
    AssertTrue(threw1, "expr + string must throw InvalidOperationException");

    bool threw2 = false;
    try { _ = "prefix-" + x; } catch (InvalidOperationException) { threw2 = true; }
    AssertTrue(threw2, "string + expr must throw InvalidOperationException");

    bool threw3 = false;
    try { _ = RsisExpr.Str("a") + RsisExpr.Str("b"); } catch (InvalidOperationException) { threw3 = true; }
    AssertTrue(threw3, "Str + Str must throw InvalidOperationException");

    bool threw4 = false;
    try { _ = RsisExpr.Template("$INSTDIR") + 1; } catch (InvalidOperationException) { threw4 = true; }
    AssertTrue(threw4, "Template + int must throw InvalidOperationException");

    // Explicit Concat, Add, StrictEq, StrictNe work cleanly
    AssertEq("concat", RsisExpr.Concat(x, @"\bin").ToJsonObject()["op"]?.GetValue<string>(), "Concat op");
    AssertEq("add", x.Add(5).ToJsonObject()["op"]?.GetValue<string>(), "Add op");
    AssertEq("strictEq", x.StrictEq(1).ToJsonObject()["op"]?.GetValue<string>(), "StrictEq op");
    AssertEq("strictNe", x.StrictNe(2).ToJsonObject()["op"]?.GetValue<string>(), "StrictNe op");

    // SYN-CS-02 & SYN-CS-03: bidirectional JsonConverter round-trip + CallbacksBuilder 10+10 overloads + canonical PreFunc/ShowFunc/LeaveFunc + FileBase64
    var rich = new RsisInstaller("RoundTripApp")
        .Id("com.rsis.dotnet.roundtrip")
        .Version("1.0.0")
        .FileBase64("aGVsbG8=", @"$INSTDIR\b64.txt")
        .Pe(p => p.SupportedOs(SupportedOsList.Explicit("win8.1", "win10")))
        .Ui(u => u
            .InstallColors(InstallColors.Custom(0xAABBCC, 0x112233))
            .LicenseBg(LicenseBg.Rgb(0x445566))
            .SpaceTexts(SpaceTexts.Custom("Req", "Avail"))
            .License(l => l.ForceSelection = LicenseForceSelection.Checkbox("Agree")))
        .Screen("Custom", s => s
            .OnCreate(c => c.DetailPrint("create"))
            .OnShow(c => c.DetailPrint("show"))
            .OnLeave(c => c.DetailPrint("leave"))
            .Column(col => col.Label("lbl", "Hi").Spacer()))
        .Page(PageKind.InstFiles)
        .Function("handleAbort", f => f.DetailPrint("abort"))
        .UninstallFunction("handleUninstFail", f => f.DetailPrint("ufail"))
        .Callbacks(cb => cb
            .OnInitScript("ctx.ui.detailPrint('init');")
            .OnUserAbort("handleAbort")
            .OnRebootFailedScript("ctx.ui.detailPrint('reboot');"))
        .UninstallCallbacks(ucb => ucb
            .OnInstFailed("handleUninstFail")
            .OnGuiEndScript("ctx.ui.detailPrint('bye');"));

    string reqJson = rich.ToSdkRequestJson(new BuildOptions { RsisPath = rsisExe });
    var roundTripped = JsonSerializer.Deserialize<SdkRequest>(reqJson, new JsonSerializerOptions
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    });
    AssertTrue(roundTripped is not null, "SdkRequest deserialized cleanly via bidirectional converters");
    AssertEq("RoundTripApp", roundTripped!.Spec.Name, "round-tripped name");
    AssertEq("aGVsbG8=", roundTripped.Spec.Files[0].InlineBase64, "round-tripped inlineBase64");
    AssertTrue(roundTripped.Spec.Ui.Pages[0].PreFunc is not null, "canonical preFunc set");
    AssertTrue(roundTripped.Spec.Ui.Pages[0].ShowFunc is not null, "canonical showFunc set");
    AssertTrue(roundTripped.Spec.Ui.Pages[0].LeaveFunc is not null, "canonical leaveFunc set");
    AssertTrue(roundTripped.Spec.Ui.Pages[0].OnCreate is null, "OnCreate not populated for delegate");
    AssertTrue(roundTripped.Spec.Ui.Pages[0].Layout is SpecLayoutContainer, "SpecLayoutNode round-trips container");

    var irRep = rich.DumpIrReport(new BuildOptions { RsisPath = rsisExe });
    AssertEq("rsis-sdk/v1", irRep.Protocol, "DumpIrReport.Protocol");
    AssertEq("sdk:dotnet", irRep.Frontend, "DumpIrReport.Frontend");
});

Console.WriteLine($"Tests completed: {passed} passed, {failed} failed.");
return failed == 0 ? 0 : 1;

file static class TestScriptExtensions
{
    public static ScriptBuilder WriteUnitIni(this ScriptBuilder s) =>
        s.IniWrite(RsisExpr.Template(@"$INSTDIR\unit.ini"), "Meta", "Status", RsisExpr.Var("GREETING"));
}

using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Rsis.Sdk;

/// <summary>Metadata identifying the calling SDK inside the <c>rsis-sdk/v1</c> envelope.</summary>
public sealed class SdkMetadata
{
    /// <summary>SDK language identifier (default <c>"dotnet"</c>).</summary>
    public string Language { get; set; } = "dotnet";
    /// <summary>SDK version string.</summary>
    public string? Version { get; set; } = "0.1.0";
}

/// <summary>Compiler invocation options for <c>rsis sdk</c> commands.</summary>
public sealed class BuildOptions
{
    /// <summary>Explicit path to the <c>rsis</c> executable (highest discovery priority).</summary>
    [JsonIgnore]
    public string? RsisPath { get; set; }
    /// <summary>Overrides <c>spec.outFile</c>.</summary>
    public string? Out { get; set; }
    /// <summary>Base directory used to resolve relative host paths.</summary>
    public string? BaseDir { get; set; }
    /// <summary>Directory containing compiled stub executables.</summary>
    public string? StubDir { get; set; }
    /// <summary>Explicit path to a single stub executable.</summary>
    public string? Stub { get; set; }
    /// <summary>Overrides <c>spec.arch</c>.</summary>
    public TargetArch? Arch { get; set; }
    /// <summary>Overrides <c>spec.compression.codec</c>.</summary>
    public CompressionCodec? Compressor { get; set; }
    /// <summary>Overrides <c>spec.compression.solid</c>.</summary>
    public bool? Solid { get; set; }
    /// <summary>Overrides <c>spec.compression.level</c>.</summary>
    public uint? Level { get; set; }
    /// <summary>Overrides <c>spec.compression.dictSizeMb</c>.</summary>
    public uint? DictSize { get; set; }
    /// <summary>Enable reproducible deterministic builds.</summary>
    public bool Reproducible { get; set; }
    /// <summary>Treat compiler warnings as errors.</summary>
    public bool WarningsAsErrors { get; set; }
}

/// <summary>Top-level <c>rsis-sdk/v1</c> wire envelope.</summary>
public sealed class SdkRequest
{
    /// <summary>Canonical wire protocol identifier.</summary>
    public const string ProtocolV1 = "rsis-sdk/v1";

    /// <summary>Protocol version string.</summary>
    public string Protocol { get; set; } = ProtocolV1;
    /// <summary>SDK metadata.</summary>
    public SdkMetadata? Sdk { get; set; } = new();
    /// <summary>Invocation options.</summary>
    public BuildOptions Options { get; set; } = new();
    /// <summary>Installer specification payload.</summary>
    public InstallerSpec Spec { get; set; } = new();
}

/// <summary>Single semantic validation diagnostic reported by <c>rsis</c>.</summary>
public sealed class ValidationDiagnostic
{
    /// <summary>JSON/spec path where the diagnostic occurred.</summary>
    [JsonPropertyName("path")]
    public string Path { get; set; } = string.Empty;

    /// <summary>Human-readable error message.</summary>
    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;

    /// <inheritdoc />
    public override string ToString() => string.IsNullOrEmpty(Path) ? Message : $"{Path}: {Message}";
}

/// <summary>Summary statistics for a compiled install or uninstall manifest.</summary>
public sealed class ManifestStats
{
    /// <summary>Number of wizard pages.</summary>
    [JsonPropertyName("page_count")]
    public int PageCount { get; set; }
    /// <summary>Number of sections.</summary>
    [JsonPropertyName("section_count")]
    public int SectionCount { get; set; }
    /// <summary>Number of VM functions.</summary>
    [JsonPropertyName("function_count")]
    public int FunctionCount { get; set; }
    /// <summary>Number of VM bytecode instructions.</summary>
    [JsonPropertyName("instruction_count")]
    public int InstructionCount { get; set; }
    /// <summary>Number of included languages.</summary>
    [JsonPropertyName("lang_count")]
    public int LangCount { get; set; }
    /// <summary>Number of constants in the constant pool.</summary>
    [JsonPropertyName("const_count")]
    public int ConstCount { get; set; }
    /// <summary>Number of code jump/call targets.</summary>
    [JsonPropertyName("code_target_count")]
    public int CodeTargetCount { get; set; }
    /// <summary>Number of control color entries.</summary>
    [JsonPropertyName("ctl_colors_count")]
    public int CtlColorsCount { get; set; }
    /// <summary>Uncompressed manifest size in bytes.</summary>
    [JsonPropertyName("manifest_uncompressed_bytes")]
    public long ManifestUncompressedBytes { get; set; }
}

/// <summary>Structured build report returned by <c>rsis sdk build</c>.</summary>
public sealed class BuildReport
{
    /// <summary>Indicates whether the build succeeded.</summary>
    [JsonPropertyName("ok")]
    public bool Ok { get; set; }
    /// <summary>Wire protocol identifier reported by <c>rsis</c>.</summary>
    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = SdkRequest.ProtocolV1;
    /// <summary>Reported frontend name (e.g. <c>sdk:dotnet</c>).</summary>
    [JsonPropertyName("frontend")]
    public string Frontend { get; set; } = string.Empty;
    /// <summary>Output installer executable path.</summary>
    [JsonPropertyName("out_path")]
    public string OutPath { get; set; } = string.Empty;
    /// <summary>Target architecture label.</summary>
    [JsonPropertyName("target")]
    public string Target { get; set; } = string.Empty;
    /// <summary>Compression codec used.</summary>
    [JsonPropertyName("codec")]
    public string Codec { get; set; } = string.Empty;
    /// <summary>Whether solid compression was used.</summary>
    [JsonPropertyName("solid")]
    public bool Solid { get; set; }
    /// <summary>Path or identifier of the stub binary used.</summary>
    [JsonPropertyName("stub_source")]
    public string StubSource { get; set; } = string.Empty;
    /// <summary>Total installer executable size in bytes.</summary>
    [JsonPropertyName("total_size")]
    public long TotalSize { get; set; }
    /// <summary>Offset where the RSISPAK overlay begins.</summary>
    [JsonPropertyName("overlay_offset")]
    public long OverlayOffset { get; set; }
    /// <summary>Total RSISPAK overlay size in bytes.</summary>
    [JsonPropertyName("overlay_size")]
    public long OverlaySize { get; set; }
    /// <summary>Compressed payload size in bytes.</summary>
    [JsonPropertyName("payload_size")]
    public long PayloadSize { get; set; }
    /// <summary>Uncompressed total asset size in bytes.</summary>
    [JsonPropertyName("uncompressed_total_size")]
    public long UncompressedTotalSize { get; set; }
    /// <summary>SHA-256 hex digest of the RSISPAK header.</summary>
    [JsonPropertyName("header_sha256")]
    public string HeaderSha256 { get; set; } = string.Empty;
    /// <summary>SHA-256 hex digest of the RSISPAK body.</summary>
    [JsonPropertyName("body_sha256")]
    public string BodySha256 { get; set; } = string.Empty;
    /// <summary>Number of unique stored assets.</summary>
    [JsonPropertyName("unique_assets")]
    public int UniqueAssets { get; set; }
    /// <summary>Number of deduplicated assets.</summary>
    [JsonPropertyName("deduplicated_assets")]
    public int DeduplicatedAssets { get; set; }
    /// <summary>Install manifest statistics.</summary>
    [JsonPropertyName("install")]
    public ManifestStats? Install { get; set; }
    /// <summary>Optional uninstall manifest statistics.</summary>
    [JsonPropertyName("uninstall")]
    public ManifestStats? Uninstall { get; set; }
    /// <summary>Non-fatal warnings emitted during compilation.</summary>
    [JsonPropertyName("warnings")]
    public List<string> Warnings { get; set; } = [];
    /// <summary>Diagnostic echo messages emitted during compilation.</summary>
    [JsonPropertyName("echoes")]
    public List<string> Echoes { get; set; } = [];
}

/// <summary>Result returned by <c>rsis sdk validate</c>.</summary>
public sealed class ValidationReport
{
    /// <summary>True when the specification is valid.</summary>
    [JsonPropertyName("ok")]
    public bool Ok { get; set; }
    /// <summary>Protocol identifier reported by <c>rsis</c>.</summary>
    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = string.Empty;
    /// <summary>Optional top-level error message (e.g. script compile error).</summary>
    [JsonPropertyName("error")]
    public string? Error { get; set; }
    /// <summary>Semantic validation diagnostics.</summary>
    [JsonPropertyName("diagnostics")]
    public List<ValidationDiagnostic> Diagnostics { get; set; } = [];
}

/// <summary>Environment report returned by <c>rsis sdk doctor</c>.</summary>
public sealed class DoctorReport
{
    /// <summary>True when the environment check succeeded.</summary>
    [JsonPropertyName("ok")]
    public bool Ok { get; set; }
    /// <summary>RSIS compiler version.</summary>
    [JsonPropertyName("version")]
    public string Version { get; set; } = string.Empty;
    /// <summary>Wire protocol version.</summary>
    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = string.Empty;
    /// <summary>Supported SDK wire protocol versions.</summary>
    [JsonPropertyName("supportedProtocols")]
    public List<string> SupportedProtocols { get; set; } = [];
    /// <summary>Feature capability flags supported by the RSIS compiler.</summary>
    [JsonPropertyName("capabilities")]
    public Dictionary<string, bool> Capabilities { get; set; } = [];
    /// <summary>Resolved path to <c>rsis</c>.</summary>
    [JsonPropertyName("executable")]
    public string Executable { get; set; } = string.Empty;
    /// <summary>Resolved stubs directory path, if found.</summary>
    [JsonPropertyName("stubsDir")]
    public string? StubsDir { get; set; }
    /// <summary>Stub executables present in <see cref="StubsDir"/>.</summary>
    [JsonPropertyName("availableStubs")]
    public List<string> AvailableStubs { get; set; } = [];
}

/// <summary>Structured JSON IR report returned by <c>rsis sdk dump-ir</c>.</summary>
public sealed class DumpIrReport
{
    /// <summary>Reported frontend identifier.</summary>
    [JsonPropertyName("frontend")]
    public string Frontend { get; set; } = string.Empty;
    /// <summary>Wire protocol version.</summary>
    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = string.Empty;
    /// <summary>Target architecture label.</summary>
    [JsonPropertyName("target")]
    public string Target { get; set; } = string.Empty;
    /// <summary>Compression codec.</summary>
    [JsonPropertyName("codec")]
    public string Codec { get; set; } = string.Empty;
    /// <summary>Whether solid compression is enabled.</summary>
    [JsonPropertyName("solid")]
    public bool Solid { get; set; }
    /// <summary>Output executable path.</summary>
    [JsonPropertyName("out_file")]
    public string OutFile { get; set; } = string.Empty;
    /// <summary>Number of install payload assets.</summary>
    [JsonPropertyName("install_asset_count")]
    public int InstallAssetCount { get; set; }
    /// <summary>Number of uninstall payload assets.</summary>
    [JsonPropertyName("uninstall_asset_count")]
    public int UninstallAssetCount { get; set; }
    /// <summary>Lowered install VM manifest JSON.</summary>
    [JsonPropertyName("install_manifest")]
    public JsonNode? InstallManifest { get; set; }
    /// <summary>Optional lowered uninstall VM manifest JSON.</summary>
    [JsonPropertyName("uninstall_manifest")]
    public JsonNode? UninstallManifest { get; set; }
}

/// <summary>Exception thrown when an <c>rsis sdk</c> command fails.</summary>
public sealed class RsisSdkException : Exception
{
    /// <summary>Creates a new <see cref="RsisSdkException"/>.</summary>
    public RsisSdkException(
        string message,
        IReadOnlyList<ValidationDiagnostic>? diagnostics = null,
        int? exitCode = null,
        string? rawOutput = null)
        : base(message)
    {
        Diagnostics = diagnostics ?? [];
        ExitCode = exitCode;
        RawOutput = rawOutput;
    }

    /// <summary>Structured validation diagnostics, if provided by <c>rsis</c>.</summary>
    public IReadOnlyList<ValidationDiagnostic> Diagnostics { get; }

    /// <summary>Process exit code, if the CLI was executed.</summary>
    public int? ExitCode { get; }

    /// <summary>Raw stdout/stderr payload from <c>rsis</c>.</summary>
    public string? RawOutput { get; }
}

/// <summary>Process bridge to the RSIS compiler (<c>rsis sdk</c> subcommands).</summary>
public static class RsisCli
{
    /// <summary>
    /// Resolves the <c>rsis</c> executable in <c>PROTOCOL.md</c> priority order:
    /// <paramref name="rsisPath"/> &gt; <c>RSIS_BIN</c> &gt; <c>RSIS_EXECUTABLE</c> &gt; <c>PATH</c>.
    /// </summary>
    public static string ResolveExecutable(string? rsisPath = null)
    {
        if (!string.IsNullOrWhiteSpace(rsisPath))
        {
            return rsisPath.Trim();
        }

        var envBin = Environment.GetEnvironmentVariable("RSIS_BIN");
        if (!string.IsNullOrWhiteSpace(envBin))
        {
            return envBin.Trim();
        }

        var envExe = Environment.GetEnvironmentVariable("RSIS_EXECUTABLE");
        if (!string.IsNullOrWhiteSpace(envExe))
        {
            return envExe.Trim();
        }

        return OperatingSystem.IsWindows() ? "rsis.exe" : "rsis";
    }

    private static TargetArch ParseArchEnv(string raw) =>
        raw.Trim().ToLowerInvariant() switch
        {
            "x64" or "amd64" or "x86_64" => TargetArch.X64,
            "x86" or "i386" or "i686" or "win32" => TargetArch.X86,
            "arm64" or "aarch64" => TargetArch.Arm64,
            _ => throw new RsisSdkException($"Unsupported RSIS_ARCH environment value '{raw}' (expected x64, x86, or arm64)."),
        };

    private static BuildOptions ResolveEffectiveOptions(BuildOptions? source)
    {
        var src = source ?? new BuildOptions();
        var effective = new BuildOptions
        {
            RsisPath = src.RsisPath,
            Out = src.Out,
            BaseDir = src.BaseDir,
            StubDir = src.StubDir,
            Stub = src.Stub,
            Arch = src.Arch,
            Compressor = src.Compressor,
            Solid = src.Solid,
            Level = src.Level,
            DictSize = src.DictSize,
            Reproducible = src.Reproducible,
            WarningsAsErrors = src.WarningsAsErrors,
        };

        if (string.IsNullOrWhiteSpace(effective.Out))
        {
            var envOut = Environment.GetEnvironmentVariable("RSIS_OUT");
            if (!string.IsNullOrWhiteSpace(envOut)) effective.Out = envOut.Trim();
        }
        if (string.IsNullOrWhiteSpace(effective.StubDir))
        {
            var envStubs = Environment.GetEnvironmentVariable("RSIS_STUBS_DIR");
            if (!string.IsNullOrWhiteSpace(envStubs)) effective.StubDir = envStubs.Trim();
        }
        if (!effective.Arch.HasValue)
        {
            var envArch = Environment.GetEnvironmentVariable("RSIS_ARCH");
            if (!string.IsNullOrWhiteSpace(envArch)) effective.Arch = ParseArchEnv(envArch);
        }
        if (!effective.Reproducible)
        {
            var envRepro = Environment.GetEnvironmentVariable("RSIS_REPRODUCIBLE")?.Trim();
            if (string.Equals(envRepro, "true", StringComparison.OrdinalIgnoreCase)
                || string.Equals(envRepro, "1", StringComparison.Ordinal))
            {
                effective.Reproducible = true;
            }
        }
        return effective;
    }

    private static SdkRequest WithEffectiveOptions(SdkRequest request, BuildOptions effective) =>
        new()
        {
            Protocol = request.Protocol,
            Sdk = request.Sdk,
            Options = effective,
            Spec = request.Spec,
        };

    /// <summary>Serializes an <see cref="SdkRequest"/> envelope to UTF-8 JSON.</summary>
    public static string ToSdkRequestJson(SdkRequest request, bool indented = true)
    {
        ArgumentNullException.ThrowIfNull(request);
        return JsonSerializer.Serialize(request, indented ? RsisJson.PrettyOptions : RsisJson.WireOptions);
    }

    /// <summary>Compiles an <see cref="SdkRequest"/> synchronously via <c>rsis sdk build</c>.</summary>
    public static BuildReport Build(SdkRequest request) =>
        RunSync(() => BuildAsync(request));

    /// <summary>Compiles an <see cref="SdkRequest"/> asynchronously via <c>rsis sdk build</c>.</summary>
    public static async Task<BuildReport> BuildAsync(SdkRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var opts = ResolveEffectiveOptions(request.Options);
        var effectiveReq = WithEffectiveOptions(request, opts);
        var args = new List<string> { "sdk", "build", "--stdin" };
        AppendCommonBuildArgs(args, opts);

        var json = ToSdkRequestJson(effectiveReq, indented: false);
        var res = await RunAsync(opts.RsisPath, args, json, cancellationToken).ConfigureAwait(false);
        if (res.ExitCode != 0)
        {
            ThrowFromFailure("rsis sdk build", res);
        }

        var report = JsonSerializer.Deserialize<BuildReport>(StripBom(res.Stdout), RsisJson.WireOptions);
        if (report is null || !report.Ok)
        {
            ThrowFromFailure("rsis sdk build", res);
        }
        return report!;
    }

    /// <summary>Validates an <see cref="SdkRequest"/> synchronously via <c>rsis sdk validate</c>.</summary>
    public static ValidationReport Validate(SdkRequest request) =>
        RunSync(() => ValidateAsync(request));

    /// <summary>Validates an <see cref="SdkRequest"/> asynchronously via <c>rsis sdk validate</c>.</summary>
    public static async Task<ValidationReport> ValidateAsync(SdkRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var opts = ResolveEffectiveOptions(request.Options);
        var effectiveReq = WithEffectiveOptions(request, opts);
        var args = new List<string> { "sdk", "validate", "--stdin" };
        if (!string.IsNullOrWhiteSpace(opts.BaseDir))
        {
            args.Add("--base-dir");
            args.Add(opts.BaseDir);
        }

        var json = ToSdkRequestJson(effectiveReq, indented: false);
        var res = await RunAsync(opts.RsisPath, args, json, cancellationToken).ConfigureAwait(false);
        var cleanStdout = StripBom(res.Stdout);
        if ((res.ExitCode is 0 or 1) && !string.IsNullOrWhiteSpace(cleanStdout))
        {
            try
            {
                var report = JsonSerializer.Deserialize<ValidationReport>(cleanStdout, RsisJson.WireOptions);
                if (report is not null)
                {
                    return report;
                }
            }
            catch (JsonException)
            {
                // Fall through to throw with raw output.
            }
        }

        ThrowFromFailure("rsis sdk validate", res);
        return null!;
    }

    /// <summary>Lowers an <see cref="SdkRequest"/> synchronously via <c>rsis sdk dump-ir</c>.</summary>
    public static string DumpIr(SdkRequest request, bool disasm = false) =>
        RunSync(() => DumpIrAsync(request, disasm));

    /// <summary>Lowers an <see cref="SdkRequest"/> synchronously and parses the typed <see cref="DumpIrReport"/>.</summary>
    public static DumpIrReport DumpIrReport(SdkRequest request) =>
        RunSync(() => DumpIrReportAsync(request));

    /// <summary>Lowers an <see cref="SdkRequest"/> asynchronously and parses the typed <see cref="DumpIrReport"/>.</summary>
    public static async Task<DumpIrReport> DumpIrReportAsync(
        SdkRequest request,
        CancellationToken cancellationToken = default)
    {
        var raw = await DumpIrAsync(request, disasm: false, cancellationToken).ConfigureAwait(false);
        return JsonSerializer.Deserialize<DumpIrReport>(StripBom(raw), RsisJson.WireOptions)
            ?? throw new RsisSdkException("Failed to parse JSON output from rsis sdk dump-ir.", rawOutput: raw);
    }

    /// <summary>Lowers an <see cref="SdkRequest"/> asynchronously via <c>rsis sdk dump-ir</c>.</summary>
    public static async Task<string> DumpIrAsync(
        SdkRequest request,
        bool disasm = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var opts = ResolveEffectiveOptions(request.Options);
        var effectiveReq = WithEffectiveOptions(request, opts);
        var args = new List<string> { "sdk", "dump-ir", "--stdin" };
        if (!string.IsNullOrWhiteSpace(opts.BaseDir))
        {
            args.Add("--base-dir");
            args.Add(opts.BaseDir);
        }
        if (disasm)
        {
            args.Add("--disasm");
        }

        var json = ToSdkRequestJson(effectiveReq, indented: false);
        var res = await RunAsync(opts.RsisPath, args, json, cancellationToken).ConfigureAwait(false);
        if (res.ExitCode != 0)
        {
            ThrowFromFailure("rsis sdk dump-ir", res);
        }
        return res.Stdout;
    }

    /// <summary>Inspects the resolved <c>rsis</c> binary and stubs directory synchronously.</summary>
    public static DoctorReport Doctor(string? rsisPath = null, string? stubDir = null) =>
        RunSync(() => DoctorAsync(rsisPath, stubDir));

    /// <summary>Inspects the resolved <c>rsis</c> binary and stubs directory asynchronously.</summary>
    public static async Task<DoctorReport> DoctorAsync(
        string? rsisPath = null,
        string? stubDir = null,
        CancellationToken cancellationToken = default)
    {
        var args = new List<string> { "sdk", "doctor" };
        var effectiveStubDir = !string.IsNullOrWhiteSpace(stubDir)
            ? stubDir.Trim()
            : Environment.GetEnvironmentVariable("RSIS_STUBS_DIR")?.Trim();
        if (!string.IsNullOrWhiteSpace(effectiveStubDir))
        {
            args.Add("--stub-dir");
            args.Add(effectiveStubDir);
        }

        var res = await RunAsync(rsisPath, args, stdinPayload: null, cancellationToken).ConfigureAwait(false);
        if (res.ExitCode != 0)
        {
            ThrowFromFailure("rsis sdk doctor", res);
        }

        return JsonSerializer.Deserialize<DoctorReport>(StripBom(res.Stdout), RsisJson.WireOptions)
            ?? throw new RsisSdkException("Failed to parse JSON output from rsis sdk doctor.", rawOutput: res.Stdout);
    }

    /// <summary>Fetches the combined Draft 2020-12 JSON Schema from <c>rsis sdk schema</c>.</summary>
    public static string Schema(string? rsisPath = null) =>
        RunSync(() => SchemaAsync(rsisPath));

    /// <summary>
    /// Executes an async CLI operation off any caller <see cref="SynchronizationContext"/>
    /// so synchronous wrappers never deadlock under UI or single-threaded synchronization contexts.
    /// </summary>
    private static T RunSync<T>(Func<Task<T>> operation) =>
        Task.Run(operation).GetAwaiter().GetResult();

    /// <summary>Fetches the combined Draft 2020-12 JSON Schema asynchronously from <c>rsis sdk schema</c>.</summary>
    public static async Task<string> SchemaAsync(string? rsisPath = null, CancellationToken cancellationToken = default)
    {
        var res = await RunAsync(rsisPath, ["sdk", "schema"], stdinPayload: null, cancellationToken).ConfigureAwait(false);
        if (res.ExitCode != 0)
        {
            ThrowFromFailure("rsis sdk schema", res);
        }
        return res.Stdout;
    }

    private static void AppendCommonBuildArgs(List<string> args, BuildOptions opts)
    {
        if (!string.IsNullOrWhiteSpace(opts.Out))
        {
            args.Add("-o");
            args.Add(opts.Out);
        }
        if (!string.IsNullOrWhiteSpace(opts.BaseDir))
        {
            args.Add("--base-dir");
            args.Add(opts.BaseDir);
        }
        if (!string.IsNullOrWhiteSpace(opts.StubDir))
        {
            args.Add("--stub-dir");
            args.Add(opts.StubDir);
        }
        if (!string.IsNullOrWhiteSpace(opts.Stub))
        {
            args.Add("--stub");
            args.Add(opts.Stub);
        }
        if (opts.Arch.HasValue)
        {
            args.Add("--arch");
            args.Add(RsisEnumMaps.ToWire(RsisEnumMaps.TargetArchMap, opts.Arch.Value));
        }
        if (opts.Reproducible)
        {
            args.Add("--reproducible");
        }
        if (opts.WarningsAsErrors)
        {
            args.Add("--warnings-as-errors");
        }
    }

    private sealed record ProcessResult(int ExitCode, string Stdout, string Stderr);

    private static string StripBom(string text) =>
        text.Length > 0 && text[0] == '\uFEFF' ? text[1..] : text;

    private static async Task<ProcessResult> RunAsync(
        string? rsisPath,
        IReadOnlyList<string> args,
        string? stdinPayload,
        CancellationToken cancellationToken)
    {
        string exe = ResolveExecutable(rsisPath);
        var psi = new ProcessStartInfo
        {
            FileName = exe,
            UseShellExecute = false,
            RedirectStandardInput = stdinPayload is not null,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        if (stdinPayload is not null)
        {
            psi.StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        }

        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        using var process = new Process { StartInfo = psi };
        try
        {
            if (!process.Start())
            {
                throw new RsisSdkException($"Failed to launch RSIS executable '{exe}'.");
            }
        }
        catch (Exception ex) when (ex is not RsisSdkException)
        {
            throw new RsisSdkException($"Could not start RSIS executable '{exe}': {ex.Message}");
        }

        var stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);

        try
        {
            if (stdinPayload is not null)
            {
                try
                {
                    await process.StandardInput.WriteAsync(stdinPayload.AsMemory(), cancellationToken).ConfigureAwait(false);
                    await process.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (IOException) when (!cancellationToken.IsCancellationRequested)
                {
                    // Child may exit early on CLI/protocol error before draining stdin.
                }
                catch (ObjectDisposedException) when (!cancellationToken.IsCancellationRequested)
                {
                }
                finally
                {
                    try { process.StandardInput.Close(); }
                    catch (IOException) { }
                    catch (ObjectDisposedException) { }
                }
            }

            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            string stdout = await stdoutTask.ConfigureAwait(false);
            string stderr = await stderrTask.ConfigureAwait(false);

            return new ProcessResult(process.ExitCode, stdout, stderr);
        }
        catch (OperationCanceledException)
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Ignore race where the child exited between HasExited and Kill.
            }
            throw;
        }
    }

    private static void ThrowFromFailure(string command, ProcessResult res)
    {
        string? errorMsg = null;
        var diagnostics = new List<ValidationDiagnostic>();

        var cleanStdout = StripBom(res.Stdout);
        if (!string.IsNullOrWhiteSpace(cleanStdout))
        {
            try
            {
                var obj = JsonNode.Parse(cleanStdout) as JsonObject;
                if (obj is not null)
                {
                    errorMsg = obj["error"]?.GetValue<string>();
                    if (obj["diagnostics"] is JsonArray diagArr)
                    {
                        foreach (var node in diagArr)
                        {
                            var diag = node?.Deserialize<ValidationDiagnostic>(RsisJson.WireOptions);
                            if (diag is not null) diagnostics.Add(diag);
                        }
                    }
                }
            }
            catch (JsonException)
            {
                // Ignore non-JSON failure output and fall back to stderr/stdout text.
            }
        }

        if (string.IsNullOrWhiteSpace(errorMsg))
        {
            var fallback = !string.IsNullOrWhiteSpace(res.Stderr) ? res.Stderr.Trim() : res.Stdout.Trim();
            errorMsg = string.IsNullOrWhiteSpace(fallback)
                ? $"{command} failed with exit code {res.ExitCode}."
                : $"{command} failed (exit {res.ExitCode}): {fallback}";
        }

        throw new RsisSdkException(errorMsg, diagnostics, res.ExitCode,
            string.IsNullOrEmpty(res.Stdout) ? res.Stderr : res.Stdout);
    }
}

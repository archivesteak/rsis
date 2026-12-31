using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Rsis.Sdk;

internal static class RsisJson
{
    public static readonly JsonSerializerOptions WireOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };

    public static readonly JsonSerializerOptions PrettyOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true,
    };
}

/// <summary>Edge insets in DLUs: uniform scalar, <c>[vertical, horizontal]</c>, or <c>[top, right, bottom, left]</c>.</summary>
[JsonConverter(typeof(SpecEdgesJsonConverter))]
public sealed record SpecEdges
{
    /// <summary>Creates uniform edge insets.</summary>
    public SpecEdges(short all) { Values = [all]; }

    /// <summary>Creates vertical/horizontal edge insets.</summary>
    public SpecEdges(short vertical, short horizontal) { Values = [vertical, horizontal]; }

    /// <summary>Creates explicit top/right/bottom/left edge insets.</summary>
    public SpecEdges(short top, short right, short bottom, short left) { Values = [top, right, bottom, left]; }

    /// <summary>Raw serialized edge components (length 1, 2, or 4).</summary>
    public short[] Values { get; }

    /// <summary>Uniform inset helper.</summary>
    public static SpecEdges All(short value) => new(value);

    /// <summary>Vertical/horizontal inset helper.</summary>
    public static SpecEdges Symmetric(short vertical, short horizontal) => new(vertical, horizontal);

    /// <summary>Explicit edge inset helper.</summary>
    public static SpecEdges Trbl(short top, short right, short bottom, short left) => new(top, right, bottom, left);

    /// <summary>Implicit conversion from a uniform scalar.</summary>
    public static implicit operator SpecEdges(short all) => new(all);

    /// <summary>Implicit conversion from an integer scalar (checked to <see cref="short"/>).</summary>
    public static implicit operator SpecEdges(int all) => new(checked((short)all));
}

internal sealed class SpecEdgesJsonConverter : JsonConverter<SpecEdges>
{
    public override SpecEdges Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Number)
        {
            return new SpecEdges(reader.GetInt16());
        }
        var items = JsonSerializer.Deserialize<short[]>(ref reader, options) ?? [];
        return items.Length switch
        {
            1 => new SpecEdges(items[0]),
            2 => new SpecEdges(items[0], items[1]),
            4 => new SpecEdges(items[0], items[1], items[2], items[3]),
            _ => throw new JsonException($"SpecEdges array must have 1, 2, or 4 elements, got {items.Length}."),
        };
    }

    public override void Write(Utf8JsonWriter writer, SpecEdges value, JsonSerializerOptions options)
    {
        if (value.Values.Length == 1)
        {
            writer.WriteNumberValue(value.Values[0]);
            return;
        }
        writer.WriteStartArray();
        foreach (var v in value.Values) writer.WriteNumberValue(v);
        writer.WriteEndArray();
    }
}

/// <summary>Supported OS compatibility list in the PE application manifest.</summary>
[JsonConverter(typeof(SupportedOsListJsonConverter))]
public sealed class SupportedOsList
{
    private readonly string? _mode;
    private readonly List<string>? _explicit;

    private SupportedOsList(string? mode, List<string>? explicitList)
    {
        _mode = mode;
        _explicit = explicitList;
    }

    /// <summary>Default RSIS OS compatibility list.</summary>
    public static SupportedOsList Default => new("default", null);

    /// <summary>Emit no supportedOS GUIDs.</summary>
    public static SupportedOsList None => new("none", null);

    /// <summary>Emit all known Windows supportedOS GUIDs.</summary>
    public static SupportedOsList All => new("all", null);

    /// <summary>Emit explicit Windows version identifiers or GUIDs.</summary>
    public static SupportedOsList Explicit(params string[] versions) => new(null, [.. versions]);

    internal void WriteJson(Utf8JsonWriter writer)
    {
        if (_mode is not null)
        {
            writer.WriteStringValue(_mode);
            return;
        }
        writer.WriteStartObject();
        writer.WritePropertyName("explicit");
        writer.WriteStartArray();
        foreach (var item in _explicit ?? []) writer.WriteStringValue(item);
        writer.WriteEndArray();
        writer.WriteEndObject();
    }
}

internal sealed class SupportedOsListJsonConverter : JsonConverter<SupportedOsList>
{
    public override SupportedOsList Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String)
        {
            return reader.GetString() switch
            {
                "default" => SupportedOsList.Default,
                "none" => SupportedOsList.None,
                "all" => SupportedOsList.All,
                var other => throw new JsonException($"Unknown SupportedOsList value '{other}'."),
            };
        }
        var obj = JsonNode.Parse(ref reader) as JsonObject
            ?? throw new JsonException("Expected string or object for SupportedOsList.");
        if (obj["explicit"] is JsonArray arr)
        {
            var items = new List<string>(arr.Count);
            foreach (var n in arr)
            {
                if (n is not null) items.Add(n.GetValue<string>());
            }
            return SupportedOsList.Explicit([.. items]);
        }
        throw new JsonException("SupportedOsList object must contain an 'explicit' array.");
    }

    public override void Write(Utf8JsonWriter writer, SupportedOsList value, JsonSerializerOptions options) =>
        value.WriteJson(writer);
}

/// <summary>License acceptance requirement mode.</summary>
[JsonConverter(typeof(LicenseForceSelectionJsonConverter))]
public sealed class LicenseForceSelection
{
    private readonly JsonNode _node;
    private LicenseForceSelection(JsonNode node) { _node = node; }

    /// <summary>No forced acceptance control.</summary>
    public static LicenseForceSelection Off => new(JsonValue.Create("off")!);

    /// <summary>Require checking an acceptance checkbox.</summary>
    public static LicenseForceSelection Checkbox(string? acceptText = null)
    {
        var inner = new JsonObject();
        if (acceptText is not null) inner["acceptText"] = acceptText;
        return new(new JsonObject { ["checkbox"] = inner });
    }

    /// <summary>Require choosing an acceptance radio button.</summary>
    public static LicenseForceSelection RadioButtons(string? acceptText = null, string? declineText = null)
    {
        var inner = new JsonObject();
        if (acceptText is not null) inner["acceptText"] = acceptText;
        if (declineText is not null) inner["declineText"] = declineText;
        return new(new JsonObject { ["radioButtons"] = inner });
    }

    internal void WriteJson(Utf8JsonWriter writer, JsonSerializerOptions options) => _node.WriteTo(writer, options);
}

internal sealed class LicenseForceSelectionJsonConverter : JsonConverter<LicenseForceSelection>
{
    public override LicenseForceSelection Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var node = JsonNode.Parse(ref reader)
            ?? throw new JsonException("Expected string or object for LicenseForceSelection.");
        if (node is JsonValue val && val.TryGetValue<string>(out var s))
        {
            return s switch
            {
                "off" => LicenseForceSelection.Off,
                "checkbox" => LicenseForceSelection.Checkbox(),
                "radioButtons" => LicenseForceSelection.RadioButtons(),
                _ => throw new JsonException($"Unknown LicenseForceSelection string '{s}'."),
            };
        }
        if (node is JsonObject obj)
        {
            if (obj["checkbox"] is JsonObject cb)
            {
                return LicenseForceSelection.Checkbox(
                    (cb["acceptText"] ?? cb["accept_text"])?.GetValue<string>());
            }
            if (obj["radioButtons"] is JsonObject rb)
            {
                return LicenseForceSelection.RadioButtons(
                    (rb["acceptText"] ?? rb["accept_text"])?.GetValue<string>(),
                    (rb["declineText"] ?? rb["decline_text"])?.GetValue<string>());
            }
        }
        throw new JsonException("Invalid LicenseForceSelection JSON representation.");
    }

    public override void Write(Utf8JsonWriter writer, LicenseForceSelection value, JsonSerializerOptions options) =>
        value.WriteJson(writer, options);
}

/// <summary>Installation log listbox colors.</summary>
[JsonConverter(typeof(InstallColorsJsonConverter))]
public sealed class InstallColors
{
    private readonly JsonNode _node;
    private InstallColors(JsonNode node) { _node = node; }

    /// <summary>Default Windows system colors.</summary>
    public static InstallColors Windows => new(JsonValue.Create("windows")!);

    /// <summary>Custom RGB foreground and background colors (<c>0xRRGGBB</c>).</summary>
    public static InstallColors Custom(uint foregroundRgb, uint backgroundRgb) =>
        new(new JsonObject
        {
            ["custom"] = new JsonObject
            {
                ["foregroundRgb"] = foregroundRgb,
                ["backgroundRgb"] = backgroundRgb,
            },
        });

    internal void WriteJson(Utf8JsonWriter writer, JsonSerializerOptions options) => _node.WriteTo(writer, options);
}

internal sealed class InstallColorsJsonConverter : JsonConverter<InstallColors>
{
    public override InstallColors Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var node = JsonNode.Parse(ref reader)
            ?? throw new JsonException("Expected string or object for InstallColors.");
        if (node is JsonValue val && val.TryGetValue<string>(out var s))
        {
            if (s == "windows") return InstallColors.Windows;
            throw new JsonException($"Unknown InstallColors string '{s}'.");
        }
        if (node is JsonObject obj && obj["custom"] is JsonObject custom)
        {
            uint fg = (custom["foregroundRgb"] ?? custom["foreground_rgb"])?.GetValue<uint>()
                ?? throw new JsonException("InstallColors.custom missing foregroundRgb.");
            uint bg = (custom["backgroundRgb"] ?? custom["background_rgb"])?.GetValue<uint>()
                ?? throw new JsonException("InstallColors.custom missing backgroundRgb.");
            return InstallColors.Custom(fg, bg);
        }
        throw new JsonException("Invalid InstallColors JSON representation.");
    }

    public override void Write(Utf8JsonWriter writer, InstallColors value, JsonSerializerOptions options) =>
        value.WriteJson(writer, options);
}

/// <summary>License RichEdit background color.</summary>
[JsonConverter(typeof(LicenseBgJsonConverter))]
public sealed class LicenseBg
{
    private readonly JsonNode _node;
    private LicenseBg(JsonNode node) { _node = node; }

    /// <summary>System gray background.</summary>
    public static LicenseBg Gray => new(JsonValue.Create("gray")!);

    /// <summary>Default Windows background.</summary>
    public static LicenseBg Windows => new(JsonValue.Create("windows")!);

    /// <summary>Custom RGB background color (<c>0xRRGGBB</c>).</summary>
    public static LicenseBg Rgb(uint rgb) => new(new JsonObject { ["rgb"] = rgb });

    internal void WriteJson(Utf8JsonWriter writer, JsonSerializerOptions options) => _node.WriteTo(writer, options);
}

internal sealed class LicenseBgJsonConverter : JsonConverter<LicenseBg>
{
    public override LicenseBg Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var node = JsonNode.Parse(ref reader)
            ?? throw new JsonException("Expected string or object for LicenseBg.");
        if (node is JsonValue val && val.TryGetValue<string>(out var s))
        {
            return s switch
            {
                "gray" => LicenseBg.Gray,
                "windows" => LicenseBg.Windows,
                _ => throw new JsonException($"Unknown LicenseBg string '{s}'."),
            };
        }
        if (node is JsonObject obj && obj["rgb"] is JsonNode rgb)
        {
            return LicenseBg.Rgb(rgb.GetValue<uint>());
        }
        throw new JsonException("Invalid LicenseBg JSON representation.");
    }

    public override void Write(Utf8JsonWriter writer, LicenseBg value, JsonSerializerOptions options) =>
        value.WriteJson(writer, options);
}

/// <summary>Disk space text overrides.</summary>
[JsonConverter(typeof(SpaceTextsJsonConverter))]
public sealed class SpaceTexts
{
    private readonly JsonNode _node;
    private SpaceTexts(JsonNode node) { _node = node; }

    /// <summary>Disable disk space text labels.</summary>
    public static SpaceTexts Disabled => new(JsonValue.Create("disabled")!);

    /// <summary>Custom required and available disk space labels.</summary>
    public static SpaceTexts Custom(string? required = null, string? available = null)
    {
        var inner = new JsonObject();
        if (required is not null) inner["required"] = required;
        if (available is not null) inner["available"] = available;
        return new(new JsonObject { ["custom"] = inner });
    }

    internal void WriteJson(Utf8JsonWriter writer, JsonSerializerOptions options) => _node.WriteTo(writer, options);
}

internal sealed class SpaceTextsJsonConverter : JsonConverter<SpaceTexts>
{
    public override SpaceTexts Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var node = JsonNode.Parse(ref reader)
            ?? throw new JsonException("Expected string or object for SpaceTexts.");
        if (node is JsonValue val && val.TryGetValue<string>(out var s))
        {
            if (s == "disabled") return SpaceTexts.Disabled;
            throw new JsonException($"Unknown SpaceTexts string '{s}'.");
        }
        if (node is JsonObject obj && obj["custom"] is JsonObject custom)
        {
            return SpaceTexts.Custom(
                custom["required"]?.GetValue<string>(),
                custom["available"]?.GetValue<string>());
        }
        throw new JsonException("Invalid SpaceTexts JSON representation.");
    }

    public override void Write(Utf8JsonWriter writer, SpaceTexts value, JsonSerializerOptions options) =>
        value.WriteJson(writer, options);
}

/// <summary>Polymorphic layout node serialized as either a <see cref="SpecLayoutContainer"/> or a <see cref="SpecCustomControl"/>.</summary>
[JsonConverter(typeof(SpecLayoutNodeJsonConverter))]
public abstract class SpecLayoutNode
{
}

internal sealed class SpecLayoutNodeJsonConverter : JsonConverter<SpecLayoutNode>
{
    public override SpecLayoutNode Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var obj = JsonNode.Parse(ref reader) as JsonObject
            ?? throw new JsonException("Expected JSON object for SpecLayoutNode.");
        if (obj.ContainsKey("type") && !obj.ContainsKey("kind"))
        {
            return obj.Deserialize<SpecLayoutContainer>(options)
                ?? throw new JsonException("Failed to deserialize SpecLayoutContainer.");
        }
        return obj.Deserialize<SpecCustomControl>(options)
            ?? throw new JsonException("Failed to deserialize SpecCustomControl.");
    }

    public override void Write(Utf8JsonWriter writer, SpecLayoutNode value, JsonSerializerOptions options)
    {
        switch (value)
        {
            case SpecLayoutContainer container:
                JsonSerializer.Serialize(writer, container, options);
                break;
            case SpecCustomControl control:
                JsonSerializer.Serialize(writer, control, options);
                break;
            default:
                throw new JsonException($"Unsupported SpecLayoutNode type: {value.GetType().Name}");
        }
    }
}

/// <summary>Callback handler: function name string, typed statement array, or portable <see cref="Rsis.Sdk.ScriptBlock"/>.</summary>
[JsonConverter(typeof(CallbackActionJsonConverter))]
public sealed class CallbackAction
{
    private readonly string? _funcName;
    private readonly List<RsisStmt>? _stmts;
    private readonly ScriptBlock? _script;

    private CallbackAction(string? funcName, List<RsisStmt>? stmts, ScriptBlock? script)
    {
        _funcName = funcName;
        _stmts = stmts;
        _script = script;
    }

    /// <summary>References a named function in <c>functions</c> / <c>uninstallFunctions</c>.</summary>
    public static CallbackAction FromFunction(string name) => new(name, null, null);

    /// <summary>Embeds typed VM statements directly.</summary>
    public static CallbackAction FromStatements(IEnumerable<RsisStmt> stmts) => new(null, [.. stmts], null);

    /// <summary>Embeds a portable <c>$script</c> block directly.</summary>
    public static CallbackAction FromScript(ScriptBlock script) => new(null, null, script);

    internal void WriteJson(Utf8JsonWriter writer, JsonSerializerOptions options)
    {
        if (_funcName is not null)
        {
            writer.WriteStringValue(_funcName);
        }
        else if (_script is not null)
        {
            JsonSerializer.Serialize(writer, _script, options);
        }
        else
        {
            JsonSerializer.Serialize(writer, _stmts ?? [], options);
        }
    }
}

internal sealed class CallbackActionJsonConverter : JsonConverter<CallbackAction>
{
    public override CallbackAction Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var node = JsonNode.Parse(ref reader)
            ?? throw new JsonException("Expected string, array, or object for CallbackAction.");
        if (node is JsonValue val && val.TryGetValue<string>(out var fn))
        {
            return CallbackAction.FromFunction(fn);
        }
        if (node is JsonArray arr)
        {
            var stmts = arr.Deserialize<List<RsisStmt>>(options) ?? [];
            return CallbackAction.FromStatements(stmts);
        }
        if (node is JsonObject obj && obj.ContainsKey("$script"))
        {
            var script = obj.Deserialize<ScriptBlock>(options)
                ?? throw new JsonException("Failed to deserialize ScriptBlock in CallbackAction.");
            return CallbackAction.FromScript(script);
        }
        throw new JsonException("Invalid CallbackAction JSON representation.");
    }

    public override void Write(Utf8JsonWriter writer, CallbackAction value, JsonSerializerOptions options) =>
        value.WriteJson(writer, options);
}

/// <summary>Function body accepting either typed statements or a portable <see cref="Rsis.Sdk.ScriptBlock"/>.</summary>
[JsonConverter(typeof(ScriptOrStmtsJsonConverter))]
public sealed class ScriptOrStmts
{
    private readonly List<RsisStmt>? _stmts;
    private readonly ScriptBlock? _script;

    private ScriptOrStmts(List<RsisStmt>? stmts, ScriptBlock? script)
    {
        _stmts = stmts;
        _script = script;
    }

    /// <summary>Creates a typed statement list body.</summary>
    public static ScriptOrStmts FromStatements(IEnumerable<RsisStmt> stmts) => new([.. stmts], null);

    /// <summary>Creates a portable <c>$script</c> body.</summary>
    public static ScriptOrStmts FromScript(ScriptBlock script) => new(null, script);

    internal void WriteJson(Utf8JsonWriter writer, JsonSerializerOptions options)
    {
        if (_script is not null)
        {
            JsonSerializer.Serialize(writer, _script, options);
        }
        else
        {
            JsonSerializer.Serialize(writer, _stmts ?? [], options);
        }
    }
}

internal sealed class ScriptOrStmtsJsonConverter : JsonConverter<ScriptOrStmts>
{
    public override ScriptOrStmts Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var node = JsonNode.Parse(ref reader)
            ?? throw new JsonException("Expected array or $script object for ScriptOrStmts.");
        if (node is JsonArray arr)
        {
            var stmts = arr.Deserialize<List<RsisStmt>>(options) ?? [];
            return ScriptOrStmts.FromStatements(stmts);
        }
        if (node is JsonObject obj && obj.ContainsKey("$script"))
        {
            var script = obj.Deserialize<ScriptBlock>(options)
                ?? throw new JsonException("Failed to deserialize ScriptBlock in ScriptOrStmts.");
            return ScriptOrStmts.FromScript(script);
        }
        throw new JsonException("Invalid ScriptOrStmts JSON representation.");
    }

    public override void Write(Utf8JsonWriter writer, ScriptOrStmts value, JsonSerializerOptions options) =>
        value.WriteJson(writer, options);
}

/// <summary>Top-level RSIS <c>InstallerSpec</c> payload (<c>rsis-sdk/v1</c>).</summary>
public sealed class InstallerSpec
{
    /// <summary>Spec schema version (always 1).</summary>
    public int SchemaVersion { get; set; } = 1;
    /// <summary>Permanent application identifier.</summary>
    public string? Id { get; set; }
    /// <summary>Display name of the installer (required).</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Double-ampersand escaped display name variant.</summary>
    public string? NameDa { get; set; }
    /// <summary>Application version string.</summary>
    public string? Version { get; set; }
    /// <summary>Application publisher name.</summary>
    public string? Publisher { get; set; }
    /// <summary>Application description.</summary>
    public string? Description { get; set; }
    /// <summary>Output installer executable path.</summary>
    public string OutFile { get; set; } = "setup.exe";
    /// <summary>Target PE architecture.</summary>
    public TargetArch Arch { get; set; } = TargetArch.X64;
    /// <summary>Default install directory template.</summary>
    public string? InstallDir { get; set; }
    /// <summary>Subdirectory automatically appended when user browses.</summary>
    public string? InstallDirAutoAppend { get; set; }
    /// <summary>Registry key used to remember <c>$INSTDIR</c>.</summary>
    public SpecInstallDirRegKey? InstallDirRegKey { get; set; }
    /// <summary>Deterministic build timestamp epoch seconds.</summary>
    public long? SourceDateEpoch { get; set; }
    /// <summary>Base directory for resolving relative host paths.</summary>
    public string? BaseDir { get; set; }
    /// <summary>Silent installation mode.</summary>
    public SilentInstallMode SilentInstall { get; set; } = SilentInstallMode.Normal;
    /// <summary>Silent uninstallation mode.</summary>
    public SilentUninstallMode SilentUninstall { get; set; } = SilentUninstallMode.Normal;
    /// <summary>Close wizard automatically after installation completes.</summary>
    public bool AutoClose { get; set; }
    /// <summary>Install details log visibility.</summary>
    public ShowDetailsMode ShowInstDetails { get; set; } = ShowDetailsMode.Hide;
    /// <summary>Uninstall details log visibility.</summary>
    public ShowDetailsMode ShowUninstDetails { get; set; } = ShowDetailsMode.Hide;
    /// <summary>Allow installing directly to a drive root directory.</summary>
    public bool AllowRootDir { get; set; }
    /// <summary>File copy buffer size in MiB.</summary>
    public uint? FileBufSizeMb { get; set; }
    /// <summary>Compression configuration.</summary>
    public CompressionSpec Compression { get; set; } = new();
    /// <summary>PE executable, manifest, version info, and branding configuration.</summary>
    public PeSpec Pe { get; set; } = new();
    /// <summary>UI theme, window styling, wizard chrome, and pages.</summary>
    public UiSpec Ui { get; set; } = new();
    /// <summary>Included UI languages.</summary>
    public List<SpecLanguage> Languages { get; set; } = [];
    /// <summary>Localized string table keyed by string name then decimal LANGID.</summary>
    public Dictionary<string, Dictionary<string, string>> LangStrings { get; set; } = [];
    /// <summary>Localized license texts keyed by string name then decimal LANGID.</summary>
    public Dictionary<string, Dictionary<string, string>> LicenseLangStrings { get; set; } = [];
    /// <summary>Named install types (presets, max 32).</summary>
    public List<string> InstallTypes { get; set; } = [];
    /// <summary>Label for the Custom install type.</summary>
    public string? CustomInstallTypeText { get; set; }
    /// <summary>Hide the Custom install type option.</summary>
    public bool NoCustomInstallType { get; set; }
    /// <summary>Show component tree only when Custom install type is chosen.</summary>
    public bool ComponentsOnlyOnCustom { get; set; }
    /// <summary>Installer sections and component groups.</summary>
    public List<SpecSection> Sections { get; set; } = [];
    /// <summary>Top-level files.</summary>
    public List<FileEntrySpec> Files { get; set; } = [];
    /// <summary>Top-level file globs.</summary>
    public List<FileGlobSpec> FilesGlob { get; set; } = [];
    /// <summary>Top-level directories to create.</summary>
    public List<string> Dirs { get; set; } = [];
    /// <summary>Top-level registry entries.</summary>
    public List<RegEntrySpec> Registry { get; set; } = [];
    /// <summary>Top-level INI entries.</summary>
    public List<IniEntrySpec> Ini { get; set; } = [];
    /// <summary>Top-level shortcuts.</summary>
    public List<ShortcutSpec> Shortcuts { get; set; } = [];
    /// <summary>Top-level environment variable entries.</summary>
    public List<EnvVarSpec> EnvVars { get; set; } = [];
    /// <summary>Top-level typed VM statements.</summary>
    public List<RsisStmt>? Steps { get; set; }
    /// <summary>Top-level SDK shorthand script block (merged into steps).</summary>
    public ScriptBlock? Run { get; set; }
    /// <summary>Windows Add/Remove Programs metadata.</summary>
    public ArpSpec? Arp { get; set; }
    /// <summary>In-place/reinstall upgrade policy.</summary>
    public UpgradeSpec? Upgrade { get; set; }
    /// <summary>Uninstaller configuration.</summary>
    public UninstallSpec? Uninstall { get; set; }
    /// <summary>Enable automatic uninstall tracking for declarative resources.</summary>
    public bool? AutoUninstall { get; set; }
    /// <summary>Declared global VM variables and default values.</summary>
    public Dictionary<string, string> Variables { get; set; } = [];
    /// <summary>Installer VM functions.</summary>
    public List<SpecFunction> Functions { get; set; } = [];
    /// <summary>Uninstaller VM functions.</summary>
    public List<SpecFunction> UninstallFunctions { get; set; } = [];
    /// <summary>Installer lifecycle callbacks.</summary>
    public SpecCallbacks Callbacks { get; set; } = new();
    /// <summary>Uninstaller lifecycle callbacks.</summary>
    public SpecCallbacks UninstallCallbacks { get; set; } = new();
}

/// <summary>Registry lookup used to pre-populate and persist <c>$INSTDIR</c>.</summary>
public sealed class SpecInstallDirRegKey
{
    /// <summary>Registry hive root.</summary>
    public RegRoot Root { get; set; } = RegRoot.HKLM;
    /// <summary>Registry subkey path.</summary>
    public string Subkey { get; set; } = string.Empty;
    /// <summary>Registry value name.</summary>
    public string ValueName { get; set; } = string.Empty;
    /// <summary>Persist <c>$INSTDIR</c> on install and clean up on uninstall.</summary>
    public bool AutoWrite { get; set; } = true;
}

/// <summary>Payload compression specification.</summary>
public sealed class CompressionSpec
{
    /// <summary>Compression codec.</summary>
    public CompressionCodec Codec { get; set; } = CompressionCodec.Zstd;
    /// <summary>Compress all files in a single solid stream.</summary>
    public bool Solid { get; set; }
    /// <summary>Compression activation mode.</summary>
    public CompressMode Mode { get; set; } = CompressMode.Auto;
    /// <summary>Compression level (<c>1..=22</c> zstd, <c>0..=9</c> lzma).</summary>
    public uint? Level { get; set; }
    /// <summary>Dictionary size in MiB.</summary>
    public uint DictSizeMb { get; set; } = 8;
    /// <summary>Deduplicate identical datablocks.</summary>
    public bool DatablockOptimize { get; set; } = true;
}

/// <summary>PE executable, manifest, version info, icon, and branding configuration.</summary>
public sealed class PeSpec
{
    /// <summary>UAC requested execution level.</summary>
    public ExecutionLevel RequestExecutionLevel { get; set; } = ExecutionLevel.Admin;
    /// <summary>Enable Common Controls v6 visual styles.</summary>
    public bool XpStyle { get; set; } = true;
    /// <summary>Manifest DPI awareness level.</summary>
    public DpiAwareMode DpiAware { get; set; } = DpiAwareMode.NotSet;
    /// <summary>Raw <c>dpiAwareness</c> manifest element value.</summary>
    public string? DpiAwareness { get; set; }
    /// <summary>Manifest long path awareness flag.</summary>
    public LongPathAwareMode LongPathAware { get; set; } = LongPathAwareMode.NotSet;
    /// <summary>Supported OS compatibility list.</summary>
    public SupportedOsList SupportedOs { get; set; } = SupportedOsList.Default;
    /// <summary>Manifest <c>maxversiontested</c> GUID/version.</summary>
    public string? MaxVersionTested { get; set; }
    /// <summary>Enable GDI scaling.</summary>
    public bool GdiScaling { get; set; }
    /// <summary>Disable window filtering.</summary>
    public bool DisableWindowFiltering { get; set; }
    /// <summary>Enable Windows segment heap.</summary>
    public bool SegmentHeap { get; set; }
    /// <summary>Manifest active code page (e.g. <c>"UTF-8"</c>).</summary>
    public string? ActiveCodePage { get; set; }
    /// <summary>Custom XML snippets appended to the Win32 application manifest.</summary>
    public List<SpecManifestAppend> CustomManifestAppends { get; set; } = [];
    /// <summary>Win32 <c>VS_VERSIONINFO</c> resource strings.</summary>
    public SpecVersionInfo? VersionInfo { get; set; }
    /// <summary>Installer icon path.</summary>
    public string? Icon { get; set; }
    /// <summary>Uninstaller icon path.</summary>
    public string? UninstallIcon { get; set; }
    /// <summary>Extra PE icon resources.</summary>
    public List<SpecExtraIcon> ExtraIcons { get; set; } = [];
    /// <summary>Branding text and outer-dialog image slots.</summary>
    public SpecBranding? Branding { get; set; }
    /// <summary>CRC integrity verification mode.</summary>
    public CrcCheckMode CrcCheck { get; set; } = CrcCheckMode.On;
    /// <summary>Allow skipping locked files on write errors.</summary>
    public bool AllowSkipFiles { get; set; } = true;
    /// <summary>PE <c>DllCharacteristics</c> bits to set.</summary>
    public ushort DllCharacteristicsAdd { get; set; }
    /// <summary>PE <c>DllCharacteristics</c> bits to clear.</summary>
    public ushort DllCharacteristicsRemove { get; set; }
    /// <summary>PE subsystem <c>[major, minor]</c> version.</summary>
    public ushort[]? SubsystemVersion { get; set; }
}

/// <summary>Custom manifest XML append entry.</summary>
public sealed class SpecManifestAppend
{
    /// <summary>Target XPath inside the manifest.</summary>
    public string Xpath { get; set; } = string.Empty;
    /// <summary>XML fragment to append.</summary>
    public string Xml { get; set; } = string.Empty;
}

/// <summary>Win32 <c>VS_VERSIONINFO</c> metadata.</summary>
public sealed class SpecVersionInfo
{
    /// <summary>Product version dotted quad (<c>major.minor.build.revision</c>).</summary>
    public string? ProductVersion { get; set; }
    /// <summary>File version dotted quad.</summary>
    public string? FileVersion { get; set; }
    /// <summary>File description string.</summary>
    public string? FileDescription { get; set; }
    /// <summary>Company name string.</summary>
    public string? CompanyName { get; set; }
    /// <summary>Legal copyright string.</summary>
    public string? LegalCopyright { get; set; }
    /// <summary>Original filename string.</summary>
    public string? OriginalFilename { get; set; }
    /// <summary>Product name string.</summary>
    public string? ProductName { get; set; }
    /// <summary>Comments string.</summary>
    public string? Comments { get; set; }
    /// <summary>Extra string table key/value entries.</summary>
    public Dictionary<string, string> ExtraKeys { get; set; } = [];
}

/// <summary>Extra embedded PE icon resource.</summary>
public sealed class SpecExtraIcon
{
    /// <summary>Numeric resource ID.</summary>
    public ushort ResourceId { get; set; }
    /// <summary>Path to the <c>.ico</c> file.</summary>
    public string Path { get; set; } = string.Empty;
    /// <summary>Optional LANGID.</summary>
    public ushort? LangId { get; set; }
}

/// <summary>Branding text and outer-dialog image slots.</summary>
public sealed class SpecBranding
{
    /// <summary>Footer branding text.</summary>
    public string? Text { get; set; }
    /// <summary>Text trimming mode.</summary>
    public BrandingTrim Trim { get; set; } = BrandingTrim.None;
    /// <summary>Outer-dialog branding image slots.</summary>
    public List<SpecBrandingImage> Images { get; set; } = [];
}

/// <summary>Branding image slot.</summary>
public sealed class SpecBrandingImage
{
    /// <summary>Edge position.</summary>
    public BrandingPosition Position { get; set; } = BrandingPosition.Top;
    /// <summary>Image thickness in pixels or DLUs.</summary>
    public ushort Size { get; set; }
    /// <summary>Optional padding around the slot.</summary>
    public ushort? Padding { get; set; }
    /// <summary>Interpret <see cref="Size"/> and <see cref="Padding"/> as dialog units.</summary>
    public bool DialogUnits { get; set; }
}

/// <summary>Installer UI theme, window chrome, wizard options, and pages.</summary>
public sealed class UiSpec
{
    /// <summary>UI theme.</summary>
    public UiTheme Theme { get; set; } = UiTheme.Mui2;
    /// <summary>Custom dialog UI file.</summary>
    public string? UiFile { get; set; }
    /// <summary>Custom checkbox bitmap.</summary>
    public string? CheckBitmap { get; set; }
    /// <summary>Show window icon in title bar.</summary>
    public bool WindowIcon { get; set; } = true;
    /// <summary>Header bitmap path.</summary>
    public string? HeaderBitmap { get; set; }
    /// <summary>Align header bitmap to the right.</summary>
    public bool HeaderBitmapRight { get; set; }
    /// <summary>Welcome page sidebar bitmap path.</summary>
    public string? WelcomeBitmap { get; set; }
    /// <summary>Unwelcome/finish page sidebar bitmap path.</summary>
    public string? UnwelcomeBitmap { get; set; }
    /// <summary>Background RGB color (<c>0xRRGGBB</c>).</summary>
    public uint? BgColor { get; set; }
    /// <summary>Foreground text RGB color (<c>0xRRGGBB</c>).</summary>
    public uint? TextColor { get; set; }
    /// <summary>Render header text transparently over the bitmap.</summary>
    public bool HeaderTransparentText { get; set; }
    /// <summary>Custom wizard window dimensions.</summary>
    public UiWindowSize? WindowSize { get; set; }
    /// <summary>Allow resizing the wizard window.</summary>
    public bool Resizable { get; set; }
    /// <summary>Modern window color scheme.</summary>
    public UiColorScheme ColorScheme { get; set; } = UiColorScheme.Light;
    /// <summary>Windows DWM backdrop material.</summary>
    public UiBackdrop Backdrop { get; set; } = UiBackdrop.None;
    /// <summary>Windows 11 corner preference.</summary>
    public UiCornerPreference CornerPreference { get; set; } = UiCornerPreference.Default;
    /// <summary>Custom accent RGB color (<c>0xRRGGBB</c>).</summary>
    public uint? AccentColor { get; set; }
    /// <summary>Dialog font override.</summary>
    public SpecFont? Font { get; set; }
    /// <summary>Full-screen background gradient colors.</summary>
    public SpecBgGradient? BgGradient { get; set; }
    /// <summary>Background gradient title font.</summary>
    public SpecBgFont? BgFont { get; set; }
    /// <summary>Installation log listbox colors.</summary>
    public InstallColors? InstallColors { get; set; }
    /// <summary>License RichEdit background color.</summary>
    public LicenseBg? LicenseBg { get; set; }
    /// <summary>Use smooth progress bar.</summary>
    public bool ProgressSmooth { get; set; }
    /// <summary>Use colored progress bar.</summary>
    public bool ProgressColored { get; set; }
    /// <summary>Window caption override.</summary>
    public string? Caption { get; set; }
    /// <summary>Uninstaller window caption override.</summary>
    public string? UninstallCaption { get; set; }
    /// <summary>Completed status text override.</summary>
    public string? CompletedText { get; set; }
    /// <summary>Global wizard button text overrides.</summary>
    public SpecButtonTexts? ButtonTexts { get; set; }
    /// <summary>Disk space text overrides.</summary>
    public SpaceTexts? SpaceTexts { get; set; }
    /// <summary>File write error dialog text overrides.</summary>
    public SpecFileErrorText? FileErrorText { get; set; }
    /// <summary>Welcome page content.</summary>
    public WelcomePageSpec? Welcome { get; set; }
    /// <summary>License page configuration.</summary>
    public LicensePageSpec? License { get; set; }
    /// <summary>Start Menu folder selection page configuration.</summary>
    public StartMenuSpec? StartMenu { get; set; }
    /// <summary>Finish page configuration.</summary>
    public FinishPageSpec? Finish { get; set; }
    /// <summary>Ordered wizard pages. Non-empty overrides default page synthesis.</summary>
    public List<SpecPage> Pages { get; set; } = [];
    /// <summary>Enable Cancel button on the last installer page.</summary>
    public bool EnableLastPageCancel { get; set; }
    /// <summary>Enable Cancel button on the last uninstaller page.</summary>
    public bool UninstEnableLastPageCancel { get; set; }
}

/// <summary>Wizard window size in DLUs.</summary>
public sealed class UiWindowSize
{
    /// <summary>Window width.</summary>
    public short Width { get; set; }
    /// <summary>Window height.</summary>
    public short Height { get; set; }
}

/// <summary>Dialog font specification.</summary>
public sealed class SpecFont
{
    /// <summary>Font face name.</summary>
    public string FaceName { get; set; } = "Segoe UI";
    /// <summary>Font size in points.</summary>
    public uint Size { get; set; } = 9;
}

/// <summary>Background gradient window colors.</summary>
public sealed class SpecBgGradient
{
    /// <summary>Top RGB color (<c>0xRRGGBB</c>).</summary>
    public uint TopRgb { get; set; }
    /// <summary>Bottom RGB color (<c>0xRRGGBB</c>).</summary>
    public uint BottomRgb { get; set; }
    /// <summary>Optional title text RGB color.</summary>
    public uint? TextRgb { get; set; }
}

/// <summary>Background gradient font specification.</summary>
public sealed class SpecBgFont
{
    /// <summary>Font face name.</summary>
    public string FaceName { get; set; } = "Segoe UI";
    /// <summary>Font height.</summary>
    public int Height { get; set; } = 40;
    /// <summary>Font weight.</summary>
    public int Weight { get; set; } = 700;
    /// <summary>Italic flag.</summary>
    public bool Italic { get; set; }
    /// <summary>Underline flag.</summary>
    public bool Underline { get; set; }
    /// <summary>Strike-out flag.</summary>
    public bool StrikeOut { get; set; }
}

/// <summary>Global wizard button text overrides.</summary>
public sealed class SpecButtonTexts
{
    /// <summary>Back button text.</summary>
    public string? Back { get; set; }
    /// <summary>Next button text.</summary>
    public string? Next { get; set; }
    /// <summary>Cancel button text.</summary>
    public string? Cancel { get; set; }
    /// <summary>Close button text.</summary>
    public string? Close { get; set; }
    /// <summary>Install button text.</summary>
    public string? Install { get; set; }
    /// <summary>Uninstall button text.</summary>
    public string? Uninstall { get; set; }
    /// <summary>Show details button text.</summary>
    public string? Details { get; set; }
}

/// <summary>File write error text overrides.</summary>
public sealed class SpecFileErrorText
{
    /// <summary>Message shown when Ignore is available.</summary>
    public string? WithIgnore { get; set; }
    /// <summary>Message shown when Ignore is not available.</summary>
    public string? WithoutIgnore { get; set; }
}

/// <summary>Welcome page content.</summary>
public sealed class WelcomePageSpec
{
    /// <summary>Welcome headline.</summary>
    public string? Title { get; set; }
    /// <summary>Welcome body text.</summary>
    public string? Text { get; set; }
    /// <summary>Custom Next button text.</summary>
    public string? NextButtonText { get; set; }
}

/// <summary>License page configuration.</summary>
public sealed class LicensePageSpec
{
    /// <summary>Host path to a license text/RTF file.</summary>
    public string? File { get; set; }
    /// <summary>Inline plain-text license body.</summary>
    public string? Text { get; set; }
    /// <summary>Inline RTF license body.</summary>
    public string? Rtf { get; set; }
    /// <summary>Name of a <c>licenseLangStrings</c> entry.</summary>
    public string? LangString { get; set; }
    /// <summary>Forced acceptance mode.</summary>
    public LicenseForceSelection ForceSelection { get; set; } = LicenseForceSelection.Off;
    /// <summary>Header instruction text.</summary>
    public string? HeaderText { get; set; }
    /// <summary>Agree/Next button text.</summary>
    public string? ButtonText { get; set; }
}

/// <summary>Start Menu folder page configuration.</summary>
public sealed class StartMenuSpec
{
    /// <summary>Default folder name.</summary>
    public string? DefaultFolder { get; set; }
    /// <summary>Registry root for persisting the chosen folder.</summary>
    public RegRoot? RegistryRoot { get; set; }
    /// <summary>Registry subkey for persisting the chosen folder.</summary>
    public string? RegistryKey { get; set; }
    /// <summary>Registry value name.</summary>
    public string? RegistryValue { get; set; }
    /// <summary>Show a "do not create shortcuts" checkbox.</summary>
    public bool DisableCheckbox { get; set; }
    /// <summary>Global variable storing the chosen folder (default <c>STARTMENU_FOLDER</c>).</summary>
    public string? VarName { get; set; }
}

/// <summary>Finish page configuration.</summary>
public sealed class FinishPageSpec
{
    /// <summary>Finish headline.</summary>
    public string? Title { get; set; }
    /// <summary>Finish body text.</summary>
    public string? Text { get; set; }
    /// <summary>Optional program to launch on finish.</summary>
    public string? Run { get; set; }
    /// <summary>Parameters passed to <see cref="Run"/>.</summary>
    public string? RunParameters { get; set; }
    /// <summary>Checkbox label for <see cref="Run"/>.</summary>
    public string? RunText { get; set; }
    /// <summary>Default checked state for <see cref="Run"/>.</summary>
    public bool RunChecked { get; set; } = true;
    /// <summary>Optional README file path or URL to open.</summary>
    public string? ShowReadme { get; set; }
    /// <summary>Checkbox label for <see cref="ShowReadme"/>.</summary>
    public string? ShowReadmeText { get; set; }
    /// <summary>Default checked state for <see cref="ShowReadme"/>.</summary>
    public bool ShowReadmeChecked { get; set; }
    /// <summary>Hyperlink text.</summary>
    public string? LinkText { get; set; }
    /// <summary>Hyperlink target URL.</summary>
    public string? LinkLocation { get; set; }
    /// <summary>Support reboot prompt radio buttons when <c>rebootFlag</c> is set.</summary>
    public bool RebootSupport { get; set; }
}

/// <summary>Wizard page or native custom screen specification.</summary>
public sealed class SpecPage
{
    /// <summary>Page kind (defaults by SDK preprocessor when omitted).</summary>
    public PageKind? Kind { get; set; }
    /// <summary>Optional custom dialog resource ID.</summary>
    public int? DlgId { get; set; }
    /// <summary>Pre-function name.</summary>
    public string? PreFunc { get; set; }
    /// <summary>Show-function name.</summary>
    public string? ShowFunc { get; set; }
    /// <summary>Leave-function name.</summary>
    public string? LeaveFunc { get; set; }
    /// <summary>SDK create handler (function name, statements, or <c>$script</c>).</summary>
    public CallbackAction? OnCreate { get; set; }
    /// <summary>SDK show handler (function name, statements, or <c>$script</c>).</summary>
    public CallbackAction? OnShow { get; set; }
    /// <summary>SDK leave handler (function name, statements, or <c>$script</c>).</summary>
    public CallbackAction? OnLeave { get; set; }
    /// <summary>Optional window caption override for this page.</summary>
    public string? Caption { get; set; }
    /// <summary>Header title text.</summary>
    public string? HeaderTitle { get; set; }
    /// <summary>Header subtitle text.</summary>
    public string? HeaderSubtitle { get; set; }
    /// <summary>Expand custom screen over the full wizard client area.</summary>
    public bool FullWindow { get; set; }
    /// <summary>Override default checked state of Finish run checkbox.</summary>
    public bool? FinishRunChecked { get; set; }
    /// <summary>Override default checked state of Finish readme checkbox.</summary>
    public bool? FinishReadmeChecked { get; set; }
    /// <summary>Override Finish link URL.</summary>
    public string? FinishLinkUrl { get; set; }
    /// <summary>Back button label override.</summary>
    public string? BackText { get; set; }
    /// <summary>Next button label override.</summary>
    public string? NextText { get; set; }
    /// <summary>Click-next prompt text override.</summary>
    public string? ClickNextText { get; set; }
    /// <summary>Cancel button label override.</summary>
    public string? CancelText { get; set; }
    /// <summary>Directory variable bound to a Directory page.</summary>
    public string? DirVar { get; set; }
    /// <summary>Per-page license configuration override.</summary>
    public LicensePageSpec? License { get; set; }
    /// <summary>Page flags bitmask.</summary>
    public uint Flags { get; set; }
    /// <summary>Optional extra string parameters.</summary>
    public List<string> Parms { get; set; } = [];
    /// <summary>Absolutely positioned custom controls.</summary>
    public List<SpecCustomControl> Controls { get; set; } = [];
    /// <summary>Declarative Flex/Grid/Stack/Card layout tree.</summary>
    public SpecLayoutNode? Layout { get; set; }
}

/// <summary>Flex, Grid, Stack, Card, or Spacer layout container node.</summary>
public sealed class SpecLayoutContainer : SpecLayoutNode
{
    /// <summary>Container kind.</summary>
    public LayoutNodeKind Type { get; set; } = LayoutNodeKind.Column;
    /// <summary>Optional container identifier.</summary>
    public string? Id { get; set; }
    /// <summary>Gap between children in DLUs.</summary>
    public short Gap { get; set; }
    /// <summary>Inner padding in DLUs.</summary>
    public SpecEdges? Padding { get; set; }
    /// <summary>Outer margin in DLUs.</summary>
    public SpecEdges? Margin { get; set; }
    /// <summary>Cross-axis alignment.</summary>
    public LayoutAlign Align { get; set; } = LayoutAlign.Stretch;
    /// <summary>Main-axis justification.</summary>
    public LayoutJustify Justify { get; set; } = LayoutJustify.Start;
    /// <summary>Grid column count.</summary>
    public byte Columns { get; set; }
    /// <summary>Flex grow weight.</summary>
    public ushort Flex { get; set; }
    /// <summary>Explicit width in DLUs (0 = auto).</summary>
    public short Width { get; set; }
    /// <summary>Explicit height in DLUs (0 = auto).</summary>
    public short Height { get; set; }
    /// <summary>Minimum width in DLUs.</summary>
    public short MinWidth { get; set; }
    /// <summary>Minimum height in DLUs.</summary>
    public short MinHeight { get; set; }
    /// <summary>Maximum width in DLUs.</summary>
    public short MaxWidth { get; set; }
    /// <summary>Maximum height in DLUs.</summary>
    public short MaxHeight { get; set; }
    /// <summary>Grid column span.</summary>
    public byte ColSpan { get; set; }
    /// <summary>Background RGB color (<c>0xRRGGBB</c>).</summary>
    public uint? BgColor { get; set; }
    /// <summary>Border RGB color (<c>0xRRGGBB</c>).</summary>
    public uint? BorderColor { get; set; }
    /// <summary>Corner radius in pixels/DLUs.</summary>
    public ushort BorderRadius { get; set; }
    /// <summary>Optional gradient end RGB color (<c>0xRRGGBB</c>).</summary>
    public uint? GradientTo { get; set; }
    /// <summary>Gradient angle in degrees.</summary>
    public ushort GradientAngle { get; set; }
    /// <summary>Child layout nodes.</summary>
    public List<SpecLayoutNode> Children { get; set; } = [];
}

/// <summary>Native custom screen control specification.</summary>
public sealed class SpecCustomControl : SpecLayoutNode
{
    /// <summary>Unique control ID within the screen.</summary>
    public string Id { get; set; } = string.Empty;
    /// <summary>Control kind.</summary>
    public CustomControlKind Kind { get; set; } = CustomControlKind.Label;
    /// <summary>X coordinate in DLUs (for absolute layout).</summary>
    public short X { get; set; }
    /// <summary>Y coordinate in DLUs (for absolute layout).</summary>
    public short Y { get; set; }
    /// <summary>Width in DLUs.</summary>
    public short Width { get; set; }
    /// <summary>Height in DLUs.</summary>
    public short Height { get; set; }
    /// <summary>Control display text.</summary>
    public string Text { get; set; } = string.Empty;
    /// <summary>Global variable bound to this control.</summary>
    public string? BindVar { get; set; }
    /// <summary>Option items for comboBox/listBox controls.</summary>
    public List<string> Options { get; set; } = [];
    /// <summary>Initial checked state.</summary>
    public bool Checked { get; set; }
    /// <summary>Raw Win32 style flags.</summary>
    public uint Flags { get; set; }
    /// <summary>Change handler (function name, statements, or <c>$script</c>).</summary>
    public CallbackAction? OnChange { get; set; }
    /// <summary>Click handler (function name, statements, or <c>$script</c>).</summary>
    public CallbackAction? OnClick { get; set; }
    /// <summary>Font face name override.</summary>
    public string? FontName { get; set; }
    /// <summary>Font size in points (0 = default).</summary>
    public ushort FontSize { get; set; }
    /// <summary>Bold font weight.</summary>
    public bool Bold { get; set; }
    /// <summary>Foreground RGB color (<c>0xRRGGBB</c>).</summary>
    public uint? Color { get; set; }
    /// <summary>Background RGB color (<c>0xRRGGBB</c>).</summary>
    public uint? BgColor { get; set; }
    /// <summary>Transparent background flag.</summary>
    public bool BgTransparent { get; set; }
    /// <summary>Input placeholder text.</summary>
    public string? Placeholder { get; set; }
    /// <summary>Tooltip text.</summary>
    public string? Tooltip { get; set; }
    /// <summary>Border radius.</summary>
    public ushort BorderRadius { get; set; }
    /// <summary>Border RGB color (<c>0xRRGGBB</c>).</summary>
    public uint? BorderColor { get; set; }
    /// <summary>Optional gradient end RGB color (<c>0xRRGGBB</c>).</summary>
    public uint? GradientTo { get; set; }
    /// <summary>Gradient angle in degrees.</summary>
    public ushort GradientAngle { get; set; }
    /// <summary>Image source path or embedded asset key.</summary>
    public string? Src { get; set; }
    /// <summary>Image fit mode.</summary>
    public ImageFit Fit { get; set; } = ImageFit.Contain;
    /// <summary>Initial numeric value (progress/slider).</summary>
    public int Value { get; set; }
    /// <summary>Minimum numeric value.</summary>
    public int Min { get; set; }
    /// <summary>Maximum numeric value.</summary>
    public int Max { get; set; }
    /// <summary>Indeterminate marquee progress flag.</summary>
    public bool Marquee { get; set; }
    /// <summary>Initial disabled flag.</summary>
    public bool Disabled { get; set; }
    /// <summary>Initial hidden flag.</summary>
    public bool Hidden { get; set; }
    /// <summary>Flex grow weight.</summary>
    public ushort Flex { get; set; }
    /// <summary>Minimum width in DLUs.</summary>
    public short MinWidth { get; set; }
    /// <summary>Minimum height in DLUs.</summary>
    public short MinHeight { get; set; }
    /// <summary>Maximum width in DLUs.</summary>
    public short MaxWidth { get; set; }
    /// <summary>Maximum height in DLUs.</summary>
    public short MaxHeight { get; set; }
    /// <summary>Grid column span.</summary>
    public byte ColSpan { get; set; }
    /// <summary>Outer margin in DLUs.</summary>
    public SpecEdges? Margin { get; set; }
}

/// <summary>Installer or uninstaller component section (or section group).</summary>
public sealed class SpecSection
{
    /// <summary>Optional section identifier.</summary>
    public string? Id { get; set; }
    /// <summary>Display name.</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Component tooltip/description.</summary>
    public string? Description { get; set; }
    /// <summary>Selected by default.</summary>
    public bool Selected { get; set; } = true;
    /// <summary>Cannot be deselected by the user.</summary>
    public bool ReadOnly { get; set; }
    /// <summary>Display in bold text.</summary>
    public bool Bold { get; set; }
    /// <summary>Hide from the components tree.</summary>
    public bool Hidden { get; set; }
    /// <summary>Expand group by default.</summary>
    public bool Expanded { get; set; }
    /// <summary>True if this section is a group containing <see cref="Children"/>.</summary>
    public bool Group { get; set; }
    /// <summary>Nested child sections.</summary>
    public List<SpecSection> Children { get; set; } = [];
    /// <summary>One-based install type indices (<c>1..=32</c>) that select this section.</summary>
    public List<int> InstallTypes { get; set; } = [];
    /// <summary>Additional size estimate in KiB.</summary>
    public long ExtraSizeKb { get; set; }
    /// <summary>Files installed by this section.</summary>
    public List<FileEntrySpec> Files { get; set; } = [];
    /// <summary>File globs installed by this section.</summary>
    public List<FileGlobSpec> FilesGlob { get; set; } = [];
    /// <summary>Directories created by this section.</summary>
    public List<string> Dirs { get; set; } = [];
    /// <summary>Registry entries written by this section.</summary>
    public List<RegEntrySpec> Registry { get; set; } = [];
    /// <summary>INI entries written by this section.</summary>
    public List<IniEntrySpec> Ini { get; set; } = [];
    /// <summary>Shortcuts created by this section.</summary>
    public List<ShortcutSpec> Shortcuts { get; set; } = [];
    /// <summary>Environment variable edits applied by this section.</summary>
    public List<EnvVarSpec> EnvVars { get; set; } = [];
    /// <summary>Typed VM statements executed by this section.</summary>
    public List<RsisStmt> Steps { get; set; } = [];
    /// <summary>Optional SDK shorthand <c>$script</c> block merged into steps.</summary>
    public ScriptBlock? Run { get; set; }
}

internal sealed class ByteArrayAsIntArrayConverter : JsonConverter<byte[]>
{
    public override byte[] Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartArray)
        {
            throw new JsonException("Expected JSON array of byte integers for inlineBytes.");
        }
        var list = new List<byte>();
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
        {
            list.Add(reader.GetByte());
        }
        return [.. list];
    }

    public override void Write(Utf8JsonWriter writer, byte[] value, JsonSerializerOptions options)
    {
        writer.WriteStartArray();
        foreach (byte b in value) writer.WriteNumberValue(b);
        writer.WriteEndArray();
    }
}

/// <summary>Single file asset entry.</summary>
public sealed class FileEntrySpec
{
    /// <summary>Host source file path.</summary>
    public string? Source { get; set; }
    /// <summary>Raw embedded byte content (serialized as a JSON array of 0..255 integers).</summary>
    [JsonConverter(typeof(ByteArrayAsIntArrayConverter))]
    public byte[]? InlineBytes { get; set; }
    /// <summary>Base64-encoded inline binary content.</summary>
    public string? InlineBase64 { get; set; }
    /// <summary>UTF-8 inline text content.</summary>
    public string? InlineText { get; set; }
    /// <summary>Destination file path inside the target machine.</summary>
    public string Dest { get; set; } = string.Empty;
    /// <summary>Overwrite policy.</summary>
    public OverwriteMode Overwrite { get; set; } = OverwriteMode.On;
    /// <summary>Place in reserve block for early extraction.</summary>
    public bool Reserve { get; set; }
    /// <summary>Store uncompressed.</summary>
    public bool NoCompress { get; set; }
    /// <summary>Per-file compression level override.</summary>
    public uint? CompressLevel { get; set; }
    /// <summary>Optional Win32 file attributes.</summary>
    public uint? Attributes { get; set; }
}

/// <summary>Recursive glob file entry specification.</summary>
public sealed class FileGlobSpec
{
    /// <summary>Host root directory for glob matching.</summary>
    public string BaseDir { get; set; } = string.Empty;
    /// <summary>Include glob patterns.</summary>
    public List<string> Include { get; set; } = [];
    /// <summary>Exclude glob patterns.</summary>
    public List<string> Exclude { get; set; } = [];
    /// <summary>Destination directory template.</summary>
    public string DestDir { get; set; } = "$INSTDIR";
    /// <summary>Preserve relative directory hierarchy.</summary>
    public bool PreserveStructure { get; set; } = true;
    /// <summary>Fail compilation if zero files match.</summary>
    public bool FailIfEmpty { get; set; } = true;
    /// <summary>Overwrite policy.</summary>
    public OverwriteMode Overwrite { get; set; } = OverwriteMode.On;
    /// <summary>Place matched files in reserve block.</summary>
    public bool Reserve { get; set; }
    /// <summary>Store matched files uncompressed.</summary>
    public bool NoCompress { get; set; }
}

/// <summary>Declarative Windows registry write entry.</summary>
public sealed class RegEntrySpec
{
    /// <summary>Registry hive/view root.</summary>
    public RegRoot Root { get; set; } = RegRoot.HKCU;
    /// <summary>Registry subkey path.</summary>
    public string Subkey { get; set; } = string.Empty;
    /// <summary>Value name (empty string for default value).</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Registry value kind.</summary>
    public RegValueKind Kind { get; set; } = RegValueKind.Sz;
    /// <summary>Serialized value text.</summary>
    public string Value { get; set; } = string.Empty;
    /// <summary>Remove value on automatic uninstall.</summary>
    public bool RemoveOnUninstall { get; set; } = true;
}

/// <summary>Declarative INI file entry.</summary>
public sealed class IniEntrySpec
{
    /// <summary>INI file path.</summary>
    public string File { get; set; } = string.Empty;
    /// <summary>INI section name.</summary>
    public string Section { get; set; } = string.Empty;
    /// <summary>INI key name.</summary>
    public string Key { get; set; } = string.Empty;
    /// <summary>INI value.</summary>
    public string Value { get; set; } = string.Empty;
    /// <summary>Remove key on automatic uninstall.</summary>
    public bool RemoveOnUninstall { get; set; } = true;
}

/// <summary>Windows shell shortcut (<c>.lnk</c>) specification.</summary>
public sealed class ShortcutSpec
{
    /// <summary>Destination <c>.lnk</c> path.</summary>
    public string Link { get; set; } = string.Empty;
    /// <summary>Target executable or path.</summary>
    public string Target { get; set; } = string.Empty;
    /// <summary>Optional command-line arguments.</summary>
    public string? Parameters { get; set; }
    /// <summary>Optional icon file path.</summary>
    public string? IconFile { get; set; }
    /// <summary>Icon index.</summary>
    public ushort IconIndex { get; set; }
    /// <summary>Optional window show command.</summary>
    public ShowWindowCmd? ShowCmd { get; set; }
    /// <summary>Virtual hotkey code.</summary>
    public ushort Hotkey { get; set; }
    /// <summary>Shortcut tooltip description.</summary>
    public string? Description { get; set; }
    /// <summary>Do not set working directory to the target's folder.</summary>
    public bool NoWorkingDir { get; set; }
    /// <summary>Remove shortcut on automatic uninstall.</summary>
    public bool RemoveOnUninstall { get; set; } = true;
}

/// <summary>Declarative environment variable or PATH entry.</summary>
public sealed class EnvVarSpec
{
    /// <summary>Target environment scope.</summary>
    public EnvScope Scope { get; set; } = EnvScope.User;
    /// <summary>Environment variable name.</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Value or directory entry.</summary>
    public string Value { get; set; } = string.Empty;
    /// <summary>Append <see cref="Value"/> to a semicolon-delimited PATH variable.</summary>
    public bool AppendPath { get; set; }
    /// <summary>Prepend <see cref="Value"/> to a semicolon-delimited PATH variable.</summary>
    public bool PrependPath { get; set; }
    /// <summary>Undo change on automatic uninstall.</summary>
    public bool RemoveOnUninstall { get; set; } = true;
}

/// <summary>Windows Add/Remove Programs (Uninstall) registry registration.</summary>
public sealed class ArpSpec
{
    /// <summary>Enable ARP registration.</summary>
    public bool Enabled { get; set; } = true;
    /// <summary>Optional registry root override.</summary>
    public RegRoot? RegistryRoot { get; set; }
    /// <summary>Optional registry subkey override.</summary>
    public string? RegistryKey { get; set; }
    /// <summary>Display name.</summary>
    public string? DisplayName { get; set; }
    /// <summary>Display version.</summary>
    public string? DisplayVersion { get; set; }
    /// <summary>Publisher name.</summary>
    public string? Publisher { get; set; }
    /// <summary>Display icon path.</summary>
    public string? DisplayIcon { get; set; }
    /// <summary>Install location path.</summary>
    public string? InstallLocation { get; set; }
    /// <summary>Interactive uninstall command string.</summary>
    public string? UninstallString { get; set; }
    /// <summary>Silent uninstall command string.</summary>
    public string? QuietUninstallString { get; set; }
    /// <summary>Info/about URL.</summary>
    public string? UrlInfoAbout { get; set; }
    /// <summary>Help/support URL.</summary>
    public string? HelpLink { get; set; }
    /// <summary>Update info URL.</summary>
    public string? UrlUpdateInfo { get; set; }
    /// <summary>Contact email/person.</summary>
    public string? Contact { get; set; }
    /// <summary>Comments.</summary>
    public string? Comments { get; set; }
    /// <summary>Estimated size in KiB.</summary>
    public ulong? EstimatedSizeKb { get; set; }
    /// <summary>Set <c>NoModify=1</c>.</summary>
    public bool NoModify { get; set; } = true;
    /// <summary>Set <c>NoRepair=1</c>.</summary>
    public bool NoRepair { get; set; } = true;
}

/// <summary>Upgrade and migration configuration.</summary>
public sealed class UpgradeSpec
{
    /// <summary>Upgrade execution mode.</summary>
    public UpgradeMode Mode { get; set; } = UpgradeMode.None;
    /// <summary>Policy when upgrade preparation fails.</summary>
    public UpgradeFailurePolicy OnFailure { get; set; } = UpgradeFailurePolicy.Prompt;
    /// <summary>Verify publisher signature on existing uninstaller.</summary>
    public bool VerifyPublisher { get; set; } = true;
    /// <summary>Authorized signer SPKI hashes / thumbprints.</summary>
    public List<string> AuthorizedKeys { get; set; } = [];
    /// <summary>Allow downgrading to an older version.</summary>
    public bool AllowDowngrade { get; set; }
    /// <summary>Minimum version allowed to upgrade.</summary>
    public string? MinUpgradeVersion { get; set; }
    /// <summary>Policy for migrating legacy installs lacking an identity marker.</summary>
    public LegacyMigrationPolicy LegacyMigration { get; set; } = LegacyMigrationPolicy.Auto;
    /// <summary>Optional target executable to verify signature against.</summary>
    public string? VerifyTarget { get; set; }
    /// <summary>Processes to close prior to upgrading.</summary>
    public List<string> CloseProcesses { get; set; } = [];
    /// <summary>Optional upgrade registry root override.</summary>
    public RegRoot? RegistryRoot { get; set; }
    /// <summary>Optional upgrade registry key override.</summary>
    public string? RegistryKey { get; set; }
    /// <summary>Custom prompt shown on upgrade failure.</summary>
    public string? FailurePrompt { get; set; }
    /// <summary>Graceful process close timeout in milliseconds.</summary>
    public uint? ProcessCloseTimeoutMs { get; set; }
}

/// <summary>Uninstaller generation specification.</summary>
public sealed class UninstallSpec
{
    /// <summary>Emit an uninstaller executable.</summary>
    public bool Enabled { get; set; } = true;
    /// <summary>Automatically uninstall declaratively registered resources.</summary>
    public bool AutoUninstall { get; set; } = true;
    /// <summary>Uninstaller executable filename (relative to <c>$INSTDIR</c>).</summary>
    public string Filename { get; set; } = "uninstall.exe";
    /// <summary>Uninstaller payload mode.</summary>
    public UninstallerPayloadMode Payload { get; set; } = UninstallerPayloadMode.Compact;
    /// <summary>Remove <c>$INSTDIR</c> when empty after uninstall.</summary>
    public bool DeleteInstallDir { get; set; } = true;
    /// <summary>Typed VM statements executed during uninstall.</summary>
    public List<RsisStmt> Steps { get; set; } = [];
    /// <summary>Optional SDK shorthand <c>$script</c> block merged into uninstall steps.</summary>
    public ScriptBlock? Run { get; set; }
    /// <summary>Uninstall sections.</summary>
    public List<SpecSection> Sections { get; set; } = [];
    /// <summary>Uninstall wizard pages.</summary>
    public List<SpecPage> Pages { get; set; } = [];
}

/// <summary>Language pack configuration.</summary>
public sealed class SpecLanguage
{
    /// <summary>Windows LANGID (e.g. 1033 for en-US).</summary>
    public ushort LangId { get; set; }
    /// <summary>Optional language display name.</summary>
    public string? Name { get; set; }
    /// <summary>Optional language font face override.</summary>
    public string? FontName { get; set; }
    /// <summary>Optional language font size override.</summary>
    public uint? FontSize { get; set; }
    /// <summary>Right-to-left layout flag.</summary>
    public bool Rtl { get; set; }
    /// <summary>Optional external language file path.</summary>
    public string? File { get; set; }
    /// <summary>Language string overrides.</summary>
    public Dictionary<string, string> Strings { get; set; } = [];
}

/// <summary>Named VM function specification.</summary>
public sealed class SpecFunction
{
    /// <summary>Function name.</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Function parameter names.</summary>
    public List<string> Params { get; set; } = [];
    /// <summary>Function body (typed VM statements or portable <c>$script</c>).</summary>
    public ScriptOrStmts Body { get; set; } = ScriptOrStmts.FromStatements([]);
}

/// <summary>Lifecycle callbacks container for installer or uninstaller.</summary>
public sealed class SpecCallbacks
{
    /// <summary>Invoked before the first wizard page is shown.</summary>
    public CallbackAction? OnInit { get; set; }
    /// <summary>Invoked after installation succeeds.</summary>
    public CallbackAction? OnInstSuccess { get; set; }
    /// <summary>Invoked after installation fails.</summary>
    public CallbackAction? OnInstFailed { get; set; }
    /// <summary>Invoked when the user cancels installation.</summary>
    public CallbackAction? OnUserAbort { get; set; }
    /// <summary>Invoked when the outer GUI window is initialized.</summary>
    public CallbackAction? OnGuiInit { get; set; }
    /// <summary>Invoked when the outer GUI window is closing.</summary>
    public CallbackAction? OnGuiEnd { get; set; }
    /// <summary>Invoked when hovering a section in the components tree.</summary>
    public CallbackAction? OnMouseOverSection { get; set; }
    /// <summary>Invoked to validate the selected install directory.</summary>
    public CallbackAction? OnVerifyInstDir { get; set; }
    /// <summary>Invoked when component selection changes.</summary>
    public CallbackAction? OnSelChange { get; set; }
    /// <summary>Invoked when rebooting fails.</summary>
    public CallbackAction? OnRebootFailed { get; set; }
}

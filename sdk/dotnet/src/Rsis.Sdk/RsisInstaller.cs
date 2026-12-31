using System.Globalization;

namespace Rsis.Sdk;

/// <summary>
/// Fluent top-level builder for defining, validating, and compiling Windows installers with RSIS.
/// </summary>
public sealed class RsisInstaller
{
    private readonly InstallerSpec _spec;
    private readonly FunctionRegistry _instFunctions;
    private readonly FunctionRegistry _uninstFunctions;

    /// <summary>Creates a new RSIS installer definition with the given display name.</summary>
    public RsisInstaller(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("Installer name must not be empty.", nameof(name));
        }

        _spec = new InstallerSpec { Name = name };
        _instFunctions = new FunctionRegistry(_spec.Functions);
        _uninstFunctions = new FunctionRegistry(_spec.UninstallFunctions);
    }

    /// <summary>Sets the permanent application ID (<c>spec.id</c>).</summary>
    public RsisInstaller Id(string id) { _spec.Id = id; return this; }
    /// <summary>Sets the double-ampersand escaped display name.</summary>
    public RsisInstaller NameDa(string nameDa) { _spec.NameDa = nameDa; return this; }
    /// <summary>Sets the application version string.</summary>
    public RsisInstaller Version(string version) { _spec.Version = version; return this; }
    /// <summary>Sets the publisher name.</summary>
    public RsisInstaller Publisher(string publisher) { _spec.Publisher = publisher; return this; }
    /// <summary>Sets the application description.</summary>
    public RsisInstaller Description(string description) { _spec.Description = description; return this; }
    /// <summary>Sets the output installer executable path.</summary>
    public RsisInstaller OutFile(string outFile) { _spec.OutFile = outFile; return this; }
    /// <summary>Sets the target PE architecture.</summary>
    public RsisInstaller Arch(TargetArch arch) { _spec.Arch = arch; return this; }
    /// <summary>Sets the default install directory template.</summary>
    public RsisInstaller InstallDir(string installDir) { _spec.InstallDir = installDir; return this; }
    /// <summary>Sets the subdirectory appended automatically when browsing.</summary>
    public RsisInstaller InstallDirAutoAppend(string suffix) { _spec.InstallDirAutoAppend = suffix; return this; }
    /// <summary>Configures registry persistence for <c>$INSTDIR</c>.</summary>
    public RsisInstaller InstallDirRegKey(RegRoot root, string subkey, string valueName, bool autoWrite = true)
    {
        _spec.InstallDirRegKey = new SpecInstallDirRegKey
        {
            Root = root,
            Subkey = subkey,
            ValueName = valueName,
            AutoWrite = autoWrite,
        };
        return this;
    }
    /// <summary>Sets deterministic build timestamp epoch seconds.</summary>
    public RsisInstaller SourceDateEpoch(long epochSeconds) { _spec.SourceDateEpoch = epochSeconds; return this; }
    /// <summary>Sets base directory for resolving relative host file paths.</summary>
    public RsisInstaller BaseDir(string baseDir) { _spec.BaseDir = baseDir; return this; }
    /// <summary>Sets silent install mode.</summary>
    public RsisInstaller SilentInstall(SilentInstallMode mode) { _spec.SilentInstall = mode; return this; }
    /// <summary>Sets silent uninstall mode.</summary>
    public RsisInstaller SilentUninstall(SilentUninstallMode mode) { _spec.SilentUninstall = mode; return this; }
    /// <summary>Closes the wizard automatically when installation finishes.</summary>
    public RsisInstaller AutoClose(bool autoClose = true) { _spec.AutoClose = autoClose; return this; }
    /// <summary>Controls install details log visibility.</summary>
    public RsisInstaller ShowInstDetails(ShowDetailsMode mode) { _spec.ShowInstDetails = mode; return this; }
    /// <summary>Controls uninstall details log visibility.</summary>
    public RsisInstaller ShowUninstDetails(ShowDetailsMode mode) { _spec.ShowUninstDetails = mode; return this; }
    /// <summary>Allows installing to a drive root directory.</summary>
    public RsisInstaller AllowRootDir(bool allow = true) { _spec.AllowRootDir = allow; return this; }
    /// <summary>Sets file copy buffer size in MiB.</summary>
    public RsisInstaller FileBufSizeMb(uint mb) { _spec.FileBufSizeMb = mb; return this; }
    /// <summary>Enables or disables automatic uninstall tracking for declarative resources.</summary>
    public RsisInstaller AutoUninstall(bool enabled = true) { _spec.AutoUninstall = enabled; return this; }

    /// <summary>Configures payload compression.</summary>
    public RsisInstaller Compression(
        CompressionCodec codec,
        bool solid = false,
        uint? level = null,
        uint dictSizeMb = 8,
        CompressMode mode = CompressMode.Auto,
        bool datablockOptimize = true)
    {
        _spec.Compression.Codec = codec;
        _spec.Compression.Solid = solid;
        _spec.Compression.Level = level;
        _spec.Compression.DictSizeMb = dictSizeMb;
        _spec.Compression.Mode = mode;
        _spec.Compression.DatablockOptimize = datablockOptimize;
        return this;
    }

    /// <summary>Configures payload compression via a fluent builder.</summary>
    public RsisInstaller Compression(Action<CompressionBuilder> configure)
    {
        configure(new CompressionBuilder(_spec.Compression));
        return this;
    }

    /// <summary>Configures PE executable, manifest, version info, and branding options.</summary>
    public RsisInstaller Pe(Action<PeBuilder> configure)
    {
        configure(new PeBuilder(_spec.Pe));
        return this;
    }

    /// <summary>Configures UI theme, window chrome, wizard content, and pages.</summary>
    public RsisInstaller Ui(Action<UiBuilder> configure)
    {
        configure(new UiBuilder(_spec.Ui, _instFunctions));
        return this;
    }

    /// <summary>Configures upgrade and migration policy.</summary>
    public RsisInstaller Upgrade(Action<UpgradeBuilder> configure)
    {
        _spec.Upgrade ??= new UpgradeSpec();
        configure(new UpgradeBuilder(_spec.Upgrade));
        return this;
    }

    /// <summary>Configures Windows Add/Remove Programs registration.</summary>
    public RsisInstaller Arp(Action<ArpBuilder> configure)
    {
        _spec.Arp ??= new ArpSpec();
        configure(new ArpBuilder(_spec.Arp));
        return this;
    }

    /// <summary>Configures uninstaller generation.</summary>
    public RsisInstaller Uninstall(Action<UninstallBuilder> configure)
    {
        _spec.Uninstall ??= new UninstallSpec();
        configure(new UninstallBuilder(_spec.Uninstall, _uninstFunctions));
        return this;
    }

    /// <summary>Declares a global VM variable and initial value.</summary>
    public RsisInstaller Variable(string name, string value = "")
    {
        _spec.Variables[name] = value;
        return this;
    }

    /// <summary>Adds a localized string entry for a specific LANGID.</summary>
    public RsisInstaller LangString(string name, ushort langId, string value)
    {
        if (!_spec.LangStrings.TryGetValue(name, out var map))
        {
            map = new Dictionary<string, string>(StringComparer.Ordinal);
            _spec.LangStrings[name] = map;
        }
        map[langId.ToString(CultureInfo.InvariantCulture)] = value;
        return this;
    }

    /// <summary>Adds multiple localized string entries for a name.</summary>
    public RsisInstaller LangString(string name, IDictionary<ushort, string> values)
    {
        foreach (var (langId, text) in values)
        {
            LangString(name, langId, text);
        }
        return this;
    }

    /// <summary>Adds a localized license text entry for a specific LANGID.</summary>
    public RsisInstaller LicenseLangString(string name, ushort langId, string value)
    {
        if (!_spec.LicenseLangStrings.TryGetValue(name, out var map))
        {
            map = new Dictionary<string, string>(StringComparer.Ordinal);
            _spec.LicenseLangStrings[name] = map;
        }
        map[langId.ToString(CultureInfo.InvariantCulture)] = value;
        return this;
    }

    /// <summary>Includes a language pack.</summary>
    public RsisInstaller Language(ushort langId, Action<LanguageBuilder>? configure = null)
    {
        var lang = new SpecLanguage { LangId = langId };
        configure?.Invoke(new LanguageBuilder(lang));
        _spec.Languages.Add(lang);
        return this;
    }

    /// <summary>Adds a named install type preset.</summary>
    public RsisInstaller InstallType(string name) { _spec.InstallTypes.Add(name); return this; }
    /// <summary>Sets the Custom install type label.</summary>
    public RsisInstaller CustomInstallTypeText(string text) { _spec.CustomInstallTypeText = text; return this; }
    /// <summary>Hides the Custom install type preset.</summary>
    public RsisInstaller NoCustomInstallType(bool hide = true) { _spec.NoCustomInstallType = hide; return this; }
    /// <summary>Shows components only when Custom install type is selected.</summary>
    public RsisInstaller ComponentsOnlyOnCustom(bool only = true) { _spec.ComponentsOnlyOnCustom = only; return this; }

    /// <summary>Adds a top-level host file entry.</summary>
    public RsisInstaller File(
        string source,
        string dest,
        OverwriteMode overwrite = OverwriteMode.On,
        bool reserve = false,
        bool noCompress = false,
        uint? compressLevel = null,
        uint? attributes = null)
    {
        _spec.Files.Add(new FileEntrySpec
        {
            Source = source,
            Dest = dest,
            Overwrite = overwrite,
            Reserve = reserve,
            NoCompress = noCompress,
            CompressLevel = compressLevel,
            Attributes = attributes,
        });
        return this;
    }

    /// <summary>Adds a top-level inline UTF-8 text file (<c>inlineText</c>).</summary>
    public RsisInstaller FileText(
        string text,
        string dest,
        OverwriteMode overwrite = OverwriteMode.On,
        bool reserve = false,
        bool noCompress = false)
    {
        _spec.Files.Add(new FileEntrySpec
        {
            InlineText = text,
            Dest = dest,
            Overwrite = overwrite,
            Reserve = reserve,
            NoCompress = noCompress,
        });
        return this;
    }

    /// <summary>Adds a top-level inline binary file (<c>inlineBytes</c>).</summary>
    public RsisInstaller FileBytes(
        byte[] bytes,
        string dest,
        OverwriteMode overwrite = OverwriteMode.On,
        bool reserve = false,
        bool noCompress = false)
    {
        _spec.Files.Add(new FileEntrySpec
        {
            InlineBytes = bytes,
            Dest = dest,
            Overwrite = overwrite,
            Reserve = reserve,
            NoCompress = noCompress,
        });
        return this;
    }

    /// <summary>Adds a top-level base64-encoded inline binary file (<c>inlineBase64</c>).</summary>
    public RsisInstaller FileBase64(
        string base64Data,
        string dest,
        OverwriteMode overwrite = OverwriteMode.On,
        bool reserve = false,
        bool noCompress = false)
    {
        _spec.Files.Add(new FileEntrySpec
        {
            InlineBase64 = base64Data,
            Dest = dest,
            Overwrite = overwrite,
            Reserve = reserve,
            NoCompress = noCompress,
        });
        return this;
    }

    /// <summary>Adds a top-level recursive file glob.</summary>
    public RsisInstaller FilesGlob(
        string baseDir,
        IEnumerable<string> include,
        string destDir = "$INSTDIR",
        IEnumerable<string>? exclude = null,
        bool preserveStructure = true,
        bool failIfEmpty = true,
        OverwriteMode overwrite = OverwriteMode.On)
    {
        _spec.FilesGlob.Add(new FileGlobSpec
        {
            BaseDir = baseDir,
            Include = [.. include],
            Exclude = exclude is not null ? [.. exclude] : [],
            DestDir = destDir,
            PreserveStructure = preserveStructure,
            FailIfEmpty = failIfEmpty,
            Overwrite = overwrite,
        });
        return this;
    }

    /// <summary>Adds a top-level directory to create.</summary>
    public RsisInstaller Dir(string path) { _spec.Dirs.Add(path); return this; }

    /// <summary>Adds a top-level <c>REG_SZ</c> registry entry.</summary>
    public RsisInstaller RegStr(RegRoot root, string subkey, string name, string value, bool removeOnUninstall = true)
    {
        _spec.Registry.Add(new RegEntrySpec
        {
            Root = root,
            Subkey = subkey,
            Name = name,
            Kind = RegValueKind.Sz,
            Value = value,
            RemoveOnUninstall = removeOnUninstall,
        });
        return this;
    }

    /// <summary>Adds a top-level <c>REG_DWORD</c> registry entry.</summary>
    public RsisInstaller RegDword(RegRoot root, string subkey, string name, uint value, bool removeOnUninstall = true)
    {
        _spec.Registry.Add(new RegEntrySpec
        {
            Root = root,
            Subkey = subkey,
            Name = name,
            Kind = RegValueKind.Dword,
            Value = value.ToString(CultureInfo.InvariantCulture),
            RemoveOnUninstall = removeOnUninstall,
        });
        return this;
    }

    /// <summary>Adds a top-level INI entry.</summary>
    public RsisInstaller IniStr(string file, string section, string key, string value, bool removeOnUninstall = true)
    {
        _spec.Ini.Add(new IniEntrySpec
        {
            File = file,
            Section = section,
            Key = key,
            Value = value,
            RemoveOnUninstall = removeOnUninstall,
        });
        return this;
    }

    /// <summary>Adds a top-level Windows shell shortcut.</summary>
    public RsisInstaller Shortcut(
        string link,
        string target,
        string? parameters = null,
        string? description = null,
        string? iconFile = null,
        ushort iconIndex = 0,
        ShowWindowCmd? showCmd = null,
        bool removeOnUninstall = true)
    {
        _spec.Shortcuts.Add(new ShortcutSpec
        {
            Link = link,
            Target = target,
            Parameters = parameters,
            Description = description,
            IconFile = iconFile,
            IconIndex = iconIndex,
            ShowCmd = showCmd,
            RemoveOnUninstall = removeOnUninstall,
        });
        return this;
    }

    /// <summary>Adds a top-level PATH entry.</summary>
    public RsisInstaller EnvPath(
        string dir,
        EnvScope scope = EnvScope.User,
        string name = "PATH",
        bool prepend = false,
        bool removeOnUninstall = true)
    {
        _spec.EnvVars.Add(new EnvVarSpec
        {
            Scope = scope,
            Name = name,
            Value = dir,
            AppendPath = !prepend,
            PrependPath = prepend,
            RemoveOnUninstall = removeOnUninstall,
        });
        return this;
    }

    /// <summary>Adds a top-level environment variable entry.</summary>
    public RsisInstaller EnvVar(string name, string value, EnvScope scope = EnvScope.User, bool removeOnUninstall = true)
    {
        _spec.EnvVars.Add(new EnvVarSpec
        {
            Scope = scope,
            Name = name,
            Value = value,
            RemoveOnUninstall = removeOnUninstall,
        });
        return this;
    }

    /// <summary>Adds an installer component section (or group if nested children are added).</summary>
    public RsisInstaller Section(string name, Action<SectionBuilder> configure)
    {
        var section = new SpecSection { Name = name };
        configure(new SectionBuilder(section, _instFunctions));
        _spec.Sections.Add(section);
        return this;
    }

    /// <summary>Adds a native custom UI screen to <c>ui.pages</c>.</summary>
    public RsisInstaller Screen(Action<ScreenBuilder> configure)
    {
        var page = new SpecPage { Kind = PageKind.NativeCustom };
        configure(new ScreenBuilder(page, _instFunctions));
        _spec.Ui.Pages.Add(page);
        return this;
    }

    /// <summary>Adds a native custom UI screen with a header title to <c>ui.pages</c>.</summary>
    public RsisInstaller Screen(string headerTitle, Action<ScreenBuilder> configure)
    {
        var page = new SpecPage { Kind = PageKind.NativeCustom, HeaderTitle = headerTitle };
        configure(new ScreenBuilder(page, _instFunctions));
        _spec.Ui.Pages.Add(page);
        return this;
    }

    /// <summary>Adds a wizard page to <c>ui.pages</c> (include <see cref="PageKind.InstFiles"/> whenever pages are set).</summary>
    public RsisInstaller Page(PageKind kind, Action<ScreenBuilder>? configure = null)
    {
        var page = new SpecPage { Kind = kind };
        if (configure is not null) configure(new ScreenBuilder(page, _instFunctions));
        _spec.Ui.Pages.Add(page);
        return this;
    }

    /// <summary>Declares a named installer VM function.</summary>
    public RsisInstaller Function(string name, Action<ScriptBuilder> body) =>
        Function(name, [], body);

    /// <summary>Declares a named installer VM function with parameters.</summary>
    public RsisInstaller Function(string name, IEnumerable<string> parameters, Action<ScriptBuilder> body)
    {
        var sb = new ScriptBuilder(_instFunctions);
        body(sb);
        _instFunctions.RegisterNamed(name, parameters, sb.ToScriptOrStmts());
        return this;
    }

    /// <summary>Declares a named installer VM function backed by a portable <c>$script</c> block.</summary>
    public RsisInstaller Function(string name, ScriptBlock script)
    {
        _instFunctions.RegisterNamed(name, script.Params ?? [], ScriptOrStmts.FromScript(new ScriptBlock(script.Code, script.Bindings, null)));
        return this;
    }

    /// <summary>Declares a named uninstaller VM function.</summary>
    public RsisInstaller UninstallFunction(string name, Action<ScriptBuilder> body) =>
        UninstallFunction(name, [], body);

    /// <summary>Declares a named uninstaller VM function with parameters.</summary>
    public RsisInstaller UninstallFunction(string name, IEnumerable<string> parameters, Action<ScriptBuilder> body)
    {
        var sb = new ScriptBuilder(_uninstFunctions);
        body(sb);
        _uninstFunctions.RegisterNamed(name, parameters, sb.ToScriptOrStmts());
        return this;
    }

    /// <summary>Declares a named uninstaller VM function backed by a portable <c>$script</c> block.</summary>
    public RsisInstaller UninstallFunction(string name, ScriptBlock script)
    {
        _uninstFunctions.RegisterNamed(name, script.Params ?? [], ScriptOrStmts.FromScript(new ScriptBlock(script.Code, script.Bindings, null)));
        return this;
    }

    /// <summary>Appends top-level typed VM statements.</summary>
    public RsisInstaller Run(Action<ScriptBuilder> configure)
    {
        var sb = new ScriptBuilder(_instFunctions);
        configure(sb);
        if ((_spec.Steps is null || _spec.Steps.Count == 0) && _spec.Run is null && sb.SingleScript is not null)
        {
            _spec.Run = sb.SingleScript;
            return this;
        }
        _spec.Steps ??= [];
        _spec.Steps.AddRange(sb.Build());
        return this;
    }

    /// <summary>Appends a top-level portable <c>$script</c> block.</summary>
    public RsisInstaller RunScript(
        string code,
        IDictionary<string, object?>? bindings = null,
        IEnumerable<string>? parameters = null)
    {
        var block = new ScriptBlock(code, bindings, parameters);
        if ((_spec.Steps is null || _spec.Steps.Count == 0) && _spec.Run is null)
        {
            _spec.Run = block;
            return this;
        }
        _spec.Steps ??= [];
        string fnName = _instFunctions.RegisterGeneratedScript("top_script", block);
        _spec.Steps.Add(new ScriptBuilder(_instFunctions).Call(fnName).Build()[0]);
        return this;
    }

    /// <summary>Configures installer lifecycle callbacks.</summary>
    public RsisInstaller Callbacks(Action<CallbacksBuilder> configure)
    {
        configure(new CallbacksBuilder(_spec.Callbacks, _instFunctions));
        return this;
    }

    /// <summary>Configures uninstaller lifecycle callbacks.</summary>
    public RsisInstaller UninstallCallbacks(Action<CallbacksBuilder> configure)
    {
        configure(new CallbacksBuilder(_spec.UninstallCallbacks, _uninstFunctions));
        return this;
    }

    /// <summary>Sets the <c>onInit</c> lifecycle callback.</summary>
    public RsisInstaller OnInit(Action<ScriptBuilder> handler)
    {
        var sb = new ScriptBuilder(_instFunctions);
        handler(sb);
        _spec.Callbacks.OnInit = sb.ToCallbackAction();
        return this;
    }

    /// <summary>Sets the <c>onInit</c> lifecycle callback to a named function.</summary>
    public RsisInstaller OnInit(string functionName) { _spec.Callbacks.OnInit = CallbackAction.FromFunction(functionName); return this; }

    /// <summary>Sets the <c>onInit</c> lifecycle callback to a portable <c>$script</c> block.</summary>
    public RsisInstaller OnInitScript(string code, IDictionary<string, object?>? bindings = null)
    {
        _spec.Callbacks.OnInit = CallbackAction.FromScript(new ScriptBlock(code, bindings));
        return this;
    }

    /// <summary>Sets the <c>onInstSuccess</c> lifecycle callback.</summary>
    public RsisInstaller OnInstSuccess(Action<ScriptBuilder> handler)
    {
        var sb = new ScriptBuilder(_instFunctions);
        handler(sb);
        _spec.Callbacks.OnInstSuccess = sb.ToCallbackAction();
        return this;
    }

    /// <summary>Sets the <c>onInstSuccess</c> lifecycle callback to a named function.</summary>
    public RsisInstaller OnInstSuccess(string functionName) { _spec.Callbacks.OnInstSuccess = CallbackAction.FromFunction(functionName); return this; }

    /// <summary>Sets the <c>onInstSuccess</c> lifecycle callback to a portable <c>$script</c> block.</summary>
    public RsisInstaller OnInstSuccessScript(string code, IDictionary<string, object?>? bindings = null)
    {
        _spec.Callbacks.OnInstSuccess = CallbackAction.FromScript(new ScriptBlock(code, bindings));
        return this;
    }

    /// <summary>Returns the underlying <see cref="InstallerSpec"/> model.</summary>
    public InstallerSpec ToSpec() => _spec;

    /// <summary>Wraps this installer inside an <c>rsis-sdk/v1</c> <see cref="SdkRequest"/> envelope.</summary>
    public SdkRequest ToSdkRequest(BuildOptions? options = null) => new()
    {
        Protocol = SdkRequest.ProtocolV1,
        Sdk = new SdkMetadata { Language = "dotnet", Version = "0.1.0" },
        Options = options ?? new BuildOptions(),
        Spec = _spec,
    };

    /// <summary>Serializes the complete <c>rsis-sdk/v1</c> request envelope to JSON.</summary>
    public string ToSdkRequestJson(BuildOptions? options = null, bool indented = true) =>
        RsisCli.ToSdkRequestJson(ToSdkRequest(options), indented);

    /// <summary>Validates this installer via <c>rsis sdk validate</c>.</summary>
    public ValidationReport Validate(BuildOptions? options = null) =>
        RsisCli.Validate(ToSdkRequest(options));

    /// <summary>Validates this installer asynchronously via <c>rsis sdk validate</c>.</summary>
    public Task<ValidationReport> ValidateAsync(BuildOptions? options = null, CancellationToken cancellationToken = default) =>
        RsisCli.ValidateAsync(ToSdkRequest(options), cancellationToken);

    /// <summary>Dumps lowered manifest JSON or VM disassembly via <c>rsis sdk dump-ir</c>.</summary>
    public string DumpIr(BuildOptions? options = null, bool disasm = false) =>
        RsisCli.DumpIr(ToSdkRequest(options), disasm);

    /// <summary>Dumps lowered manifest JSON or VM disassembly asynchronously via <c>rsis sdk dump-ir</c>.</summary>
    public Task<string> DumpIrAsync(BuildOptions? options = null, bool disasm = false, CancellationToken cancellationToken = default) =>
        RsisCli.DumpIrAsync(ToSdkRequest(options), disasm, cancellationToken);

    /// <summary>Dumps and parses the typed <see cref="DumpIrReport"/> via <c>rsis sdk dump-ir</c>.</summary>
    public DumpIrReport DumpIrReport(BuildOptions? options = null) =>
        RsisCli.DumpIrReport(ToSdkRequest(options));

    /// <summary>Dumps and parses the typed <see cref="DumpIrReport"/> asynchronously via <c>rsis sdk dump-ir</c>.</summary>
    public Task<DumpIrReport> DumpIrReportAsync(BuildOptions? options = null, CancellationToken cancellationToken = default) =>
        RsisCli.DumpIrReportAsync(ToSdkRequest(options), cancellationToken);

    /// <summary>Compiles this installer into a Windows executable via <c>rsis sdk build</c>.</summary>
    public BuildReport Build(BuildOptions? options = null) =>
        RsisCli.Build(ToSdkRequest(options));

    /// <summary>Compiles this installer asynchronously via <c>rsis sdk build</c>.</summary>
    public Task<BuildReport> BuildAsync(BuildOptions? options = null, CancellationToken cancellationToken = default) =>
        RsisCli.BuildAsync(ToSdkRequest(options), cancellationToken);
}

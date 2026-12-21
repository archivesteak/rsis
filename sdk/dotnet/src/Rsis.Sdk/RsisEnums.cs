using System.Text.Json;
using System.Text.Json.Serialization;

namespace Rsis.Sdk;

internal sealed class MappedStringEnumConverter<TEnum> : JsonConverter<TEnum>
    where TEnum : struct, Enum
{
    private readonly IReadOnlyDictionary<TEnum, string> _toWire;
    private readonly Dictionary<string, TEnum> _fromWire;

    public MappedStringEnumConverter(IReadOnlyDictionary<TEnum, string> mapping)
    {
        _toWire = mapping;
        _fromWire = new Dictionary<string, TEnum>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in mapping)
        {
            _fromWire[v] = k;
        }
    }

    public override TEnum Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var raw = reader.GetString()
            ?? throw new JsonException($"Expected string value for enum {typeof(TEnum).Name}.");
        if (_fromWire.TryGetValue(raw, out var value))
        {
            return value;
        }
        throw new JsonException($"Unknown {typeof(TEnum).Name} value '{raw}'.");
    }

    public override void Write(Utf8JsonWriter writer, TEnum value, JsonSerializerOptions options)
    {
        if (_toWire.TryGetValue(value, out var wire))
        {
            writer.WriteStringValue(wire);
            return;
        }
        throw new JsonException($"Unmapped {typeof(TEnum).Name} value '{value}'.");
    }
}

internal static class RsisEnumMaps
{
    public static readonly IReadOnlyDictionary<TargetArch, string> TargetArchMap = new Dictionary<TargetArch, string>
    {
        [TargetArch.X86] = "x86",
        [TargetArch.X64] = "x64",
        [TargetArch.Arm64] = "arm64",
    };

    public static readonly IReadOnlyDictionary<CompressionCodec, string> CompressionCodecMap = new Dictionary<CompressionCodec, string>
    {
        [CompressionCodec.None] = "none",
        [CompressionCodec.Zstd] = "zstd",
        [CompressionCodec.Lzma] = "lzma",
    };

    public static readonly IReadOnlyDictionary<CompressMode, string> CompressModeMap = new Dictionary<CompressMode, string>
    {
        [CompressMode.Auto] = "auto",
        [CompressMode.Force] = "force",
        [CompressMode.Off] = "off",
    };

    public static readonly IReadOnlyDictionary<SilentInstallMode, string> SilentInstallMap = new Dictionary<SilentInstallMode, string>
    {
        [SilentInstallMode.Normal] = "normal",
        [SilentInstallMode.Silent] = "silent",
        [SilentInstallMode.SilentLog] = "silentLog",
    };

    public static readonly IReadOnlyDictionary<SilentUninstallMode, string> SilentUninstallMap = new Dictionary<SilentUninstallMode, string>
    {
        [SilentUninstallMode.Normal] = "normal",
        [SilentUninstallMode.Silent] = "silent",
    };

    public static readonly IReadOnlyDictionary<ShowDetailsMode, string> ShowDetailsMap = new Dictionary<ShowDetailsMode, string>
    {
        [ShowDetailsMode.Hide] = "hide",
        [ShowDetailsMode.Show] = "show",
        [ShowDetailsMode.NeverShow] = "neverShow",
    };

    public static readonly IReadOnlyDictionary<OverwriteMode, string> OverwriteModeMap = new Dictionary<OverwriteMode, string>
    {
        [OverwriteMode.On] = "on",
        [OverwriteMode.Off] = "off",
        [OverwriteMode.Try] = "try",
        [OverwriteMode.IfNewer] = "ifNewer",
        [OverwriteMode.IfDiff] = "ifDiff",
    };

    public static readonly IReadOnlyDictionary<ExecutionLevel, string> ExecutionLevelMap = new Dictionary<ExecutionLevel, string>
    {
        [ExecutionLevel.None] = "none",
        [ExecutionLevel.User] = "user",
        [ExecutionLevel.Highest] = "highest",
        [ExecutionLevel.Admin] = "admin",
    };

    public static readonly IReadOnlyDictionary<DpiAwareMode, string> DpiAwareMap = new Dictionary<DpiAwareMode, string>
    {
        [DpiAwareMode.NotSet] = "notSet",
        [DpiAwareMode.False] = "false",
        [DpiAwareMode.True] = "true",
        [DpiAwareMode.PerMonitor] = "perMonitor",
        [DpiAwareMode.Explorer] = "explorer",
    };

    public static readonly IReadOnlyDictionary<LongPathAwareMode, string> LongPathAwareMap = new Dictionary<LongPathAwareMode, string>
    {
        [LongPathAwareMode.NotSet] = "notSet",
        [LongPathAwareMode.False] = "false",
        [LongPathAwareMode.True] = "true",
    };

    public static readonly IReadOnlyDictionary<CrcCheckMode, string> CrcCheckMap = new Dictionary<CrcCheckMode, string>
    {
        [CrcCheckMode.On] = "on",
        [CrcCheckMode.Off] = "off",
        [CrcCheckMode.Force] = "force",
    };

    public static readonly IReadOnlyDictionary<BrandingTrim, string> BrandingTrimMap = new Dictionary<BrandingTrim, string>
    {
        [BrandingTrim.None] = "none",
        [BrandingTrim.Left] = "left",
        [BrandingTrim.Right] = "right",
        [BrandingTrim.Center] = "center",
    };

    public static readonly IReadOnlyDictionary<BrandingPosition, string> BrandingPositionMap = new Dictionary<BrandingPosition, string>
    {
        [BrandingPosition.Top] = "top",
        [BrandingPosition.Left] = "left",
        [BrandingPosition.Bottom] = "bottom",
        [BrandingPosition.Right] = "right",
    };

    public static readonly IReadOnlyDictionary<UiTheme, string> UiThemeMap = new Dictionary<UiTheme, string>
    {
        [UiTheme.Classic] = "classic",
        [UiTheme.Mui2] = "mui2",
        [UiTheme.Silent] = "silent",
    };

    public static readonly IReadOnlyDictionary<UiColorScheme, string> UiColorSchemeMap = new Dictionary<UiColorScheme, string>
    {
        [UiColorScheme.Light] = "light",
        [UiColorScheme.Dark] = "dark",
        [UiColorScheme.System] = "system",
    };

    public static readonly IReadOnlyDictionary<UiBackdrop, string> UiBackdropMap = new Dictionary<UiBackdrop, string>
    {
        [UiBackdrop.None] = "none",
        [UiBackdrop.Mica] = "mica",
        [UiBackdrop.MicaAlt] = "micaAlt",
        [UiBackdrop.Acrylic] = "acrylic",
    };

    public static readonly IReadOnlyDictionary<UiCornerPreference, string> UiCornerMap = new Dictionary<UiCornerPreference, string>
    {
        [UiCornerPreference.Default] = "default",
        [UiCornerPreference.Round] = "round",
        [UiCornerPreference.RoundSmall] = "roundSmall",
        [UiCornerPreference.Square] = "square",
    };

    public static readonly IReadOnlyDictionary<PageKind, string> PageKindMap = new Dictionary<PageKind, string>
    {
        [PageKind.License] = "license",
        [PageKind.Components] = "components",
        [PageKind.Directory] = "directory",
        [PageKind.InstFiles] = "instFiles",
        [PageKind.UninstConfirm] = "uninstConfirm",
        [PageKind.Completed] = "completed",
        [PageKind.Custom] = "custom",
        [PageKind.Welcome] = "welcome",
        [PageKind.Finish] = "finish",
        [PageKind.NativeCustom] = "nativeCustom",
    };

    public static readonly IReadOnlyDictionary<LayoutNodeKind, string> LayoutNodeKindMap = new Dictionary<LayoutNodeKind, string>
    {
        [LayoutNodeKind.Column] = "column",
        [LayoutNodeKind.Row] = "row",
        [LayoutNodeKind.Grid] = "grid",
        [LayoutNodeKind.Stack] = "stack",
        [LayoutNodeKind.Spacer] = "spacer",
        [LayoutNodeKind.Card] = "card",
    };

    public static readonly IReadOnlyDictionary<LayoutAlign, string> LayoutAlignMap = new Dictionary<LayoutAlign, string>
    {
        [LayoutAlign.Start] = "start",
        [LayoutAlign.Center] = "center",
        [LayoutAlign.End] = "end",
        [LayoutAlign.Stretch] = "stretch",
    };

    public static readonly IReadOnlyDictionary<LayoutJustify, string> LayoutJustifyMap = new Dictionary<LayoutJustify, string>
    {
        [LayoutJustify.Start] = "start",
        [LayoutJustify.Center] = "center",
        [LayoutJustify.End] = "end",
        [LayoutJustify.SpaceBetween] = "spaceBetween",
        [LayoutJustify.SpaceAround] = "spaceAround",
    };

    public static readonly IReadOnlyDictionary<CustomControlKind, string> CustomControlKindMap = new Dictionary<CustomControlKind, string>
    {
        [CustomControlKind.Label] = "label",
        [CustomControlKind.TextInput] = "textInput",
        [CustomControlKind.PasswordInput] = "passwordInput",
        [CustomControlKind.Checkbox] = "checkbox",
        [CustomControlKind.RadioButton] = "radioButton",
        [CustomControlKind.ComboBox] = "comboBox",
        [CustomControlKind.DirPicker] = "dirPicker",
        [CustomControlKind.FilePicker] = "filePicker",
        [CustomControlKind.GroupBox] = "groupBox",
        [CustomControlKind.Button] = "button",
        [CustomControlKind.Link] = "link",
        [CustomControlKind.ProgressBar] = "progressBar",
        [CustomControlKind.HLine] = "hLine",
        [CustomControlKind.VLine] = "vLine",
        [CustomControlKind.Bitmap] = "bitmap",
        [CustomControlKind.Icon] = "icon",
        [CustomControlKind.ListBox] = "listBox",
        [CustomControlKind.RichText] = "richText",
        [CustomControlKind.Card] = "card",
        [CustomControlKind.AccentButton] = "accentButton",
        [CustomControlKind.ModernProgress] = "modernProgress",
        [CustomControlKind.Image] = "image",
        [CustomControlKind.Canvas] = "canvas",
        [CustomControlKind.Slider] = "slider",
    };

    public static readonly IReadOnlyDictionary<ImageFit, string> ImageFitMap = new Dictionary<ImageFit, string>
    {
        [ImageFit.Contain] = "contain",
        [ImageFit.Cover] = "cover",
        [ImageFit.Stretch] = "stretch",
    };

    public static readonly IReadOnlyDictionary<RegRoot, string> RegRootMap = new Dictionary<RegRoot, string>
    {
        [RegRoot.HKCR] = "HKCR",
        [RegRoot.HKCU] = "HKCU",
        [RegRoot.HKLM] = "HKLM",
        [RegRoot.HKU] = "HKU",
        [RegRoot.HKPD] = "HKPD",
        [RegRoot.HKCC] = "HKCC",
        [RegRoot.HKDD] = "HKDD",
        [RegRoot.SHCTX] = "SHCTX",
        [RegRoot.HKCR32] = "HKCR32",
        [RegRoot.HKCR64] = "HKCR64",
        [RegRoot.HKCRANY] = "HKCRANY",
        [RegRoot.HKCU32] = "HKCU32",
        [RegRoot.HKCU64] = "HKCU64",
        [RegRoot.HKCUANY] = "HKCUANY",
        [RegRoot.HKLM32] = "HKLM32",
        [RegRoot.HKLM64] = "HKLM64",
        [RegRoot.HKLMANY] = "HKLMANY",
        [RegRoot.SHCTX32] = "SHCTX32",
        [RegRoot.SHCTX64] = "SHCTX64",
        [RegRoot.SHCTXANY] = "SHCTXANY",
    };

    public static readonly IReadOnlyDictionary<RegValueKind, string> RegValueKindMap = new Dictionary<RegValueKind, string>
    {
        [RegValueKind.Sz] = "sz",
        [RegValueKind.ExpandSz] = "expandSz",
        [RegValueKind.Dword] = "dword",
        [RegValueKind.Qword] = "qword",
        [RegValueKind.Binary] = "binary",
        [RegValueKind.MultiSz] = "multiSz",
        [RegValueKind.None] = "none",
    };

    public static readonly IReadOnlyDictionary<EnvScope, string> EnvScopeMap = new Dictionary<EnvScope, string>
    {
        [EnvScope.User] = "user",
        [EnvScope.Machine] = "machine",
    };

    public static readonly IReadOnlyDictionary<UpgradeMode, string> UpgradeModeMap = new Dictionary<UpgradeMode, string>
    {
        [UpgradeMode.None] = "none",
        [UpgradeMode.Reinstall] = "reinstall",
        [UpgradeMode.InPlace] = "inPlace",
    };

    public static readonly IReadOnlyDictionary<UpgradeFailurePolicy, string> UpgradeFailurePolicyMap = new Dictionary<UpgradeFailurePolicy, string>
    {
        [UpgradeFailurePolicy.Prompt] = "prompt",
        [UpgradeFailurePolicy.Abort] = "abort",
        [UpgradeFailurePolicy.Ignore] = "ignore",
    };

    public static readonly IReadOnlyDictionary<LegacyMigrationPolicy, string> LegacyMigrationPolicyMap = new Dictionary<LegacyMigrationPolicy, string>
    {
        [LegacyMigrationPolicy.Auto] = "auto",
        [LegacyMigrationPolicy.Block] = "block",
        [LegacyMigrationPolicy.Prompt] = "prompt",
        [LegacyMigrationPolicy.Allow] = "allow",
    };

    public static readonly IReadOnlyDictionary<UninstallerPayloadMode, string> UninstallerPayloadMap = new Dictionary<UninstallerPayloadMode, string>
    {
        [UninstallerPayloadMode.Compact] = "compact",
        [UninstallerPayloadMode.Standalone] = "standalone",
    };

    public static readonly IReadOnlyDictionary<ShowWindowCmd, string> ShowWindowCmdMap = new Dictionary<ShowWindowCmd, string>
    {
        [ShowWindowCmd.Hide] = "hide",
        [ShowWindowCmd.ShowNormal] = "showNormal",
        [ShowWindowCmd.ShowMinimized] = "showMinimized",
        [ShowWindowCmd.ShowMaximized] = "showMaximized",
        [ShowWindowCmd.ShowNoActivate] = "showNoActivate",
        [ShowWindowCmd.Show] = "show",
        [ShowWindowCmd.Minimize] = "minimize",
        [ShowWindowCmd.ShowMinNoActive] = "showMinNoActive",
        [ShowWindowCmd.ShowNa] = "showNa",
        [ShowWindowCmd.Restore] = "restore",
        [ShowWindowCmd.ShowDefault] = "showDefault",
        [ShowWindowCmd.ForceMinimize] = "forceMinimize",
    };

    public static readonly IReadOnlyDictionary<KnownFolder, string> KnownFolderMap = new Dictionary<KnownFolder, string>
    {
        [KnownFolder.WinDir] = "winDir",
        [KnownFolder.SysDir] = "sysDir",
        [KnownFolder.SmPrograms] = "smPrograms",
        [KnownFolder.SmStartup] = "smStartup",
        [KnownFolder.Desktop] = "desktop",
        [KnownFolder.StartMenu] = "startMenu",
        [KnownFolder.QuickLaunch] = "quickLaunch",
        [KnownFolder.Documents] = "documents",
        [KnownFolder.SendTo] = "sendTo",
        [KnownFolder.Recent] = "recent",
        [KnownFolder.Favorites] = "favorites",
        [KnownFolder.Music] = "music",
        [KnownFolder.Pictures] = "pictures",
        [KnownFolder.Videos] = "videos",
        [KnownFolder.NetHood] = "netHood",
        [KnownFolder.Fonts] = "fonts",
        [KnownFolder.Templates] = "templates",
        [KnownFolder.AppData] = "appData",
        [KnownFolder.LocalAppData] = "localAppData",
        [KnownFolder.PrintHood] = "printHood",
        [KnownFolder.InternetCache] = "internetCache",
        [KnownFolder.Cookies] = "cookies",
        [KnownFolder.History] = "history",
        [KnownFolder.Profile] = "profile",
        [KnownFolder.AdminTools] = "adminTools",
        [KnownFolder.Resources] = "resources",
        [KnownFolder.ResourcesLocalized] = "resourcesLocalized",
        [KnownFolder.CdBurnArea] = "cdBurnArea",
        [KnownFolder.UserAppData] = "userAppData",
        [KnownFolder.UserLocalAppData] = "userLocalAppData",
        [KnownFolder.UserTemplates] = "userTemplates",
        [KnownFolder.UserStartMenu] = "userStartMenu",
        [KnownFolder.UserSmPrograms] = "userSmPrograms",
        [KnownFolder.UserDesktop] = "userDesktop",
        [KnownFolder.CommonLocalAppData] = "commonLocalAppData",
        [KnownFolder.CommonProgramData] = "commonProgramData",
        [KnownFolder.CommonTemplates] = "commonTemplates",
        [KnownFolder.CommonStartMenu] = "commonStartMenu",
        [KnownFolder.CommonSmPrograms] = "commonSmPrograms",
        [KnownFolder.CommonDesktop] = "commonDesktop",
        [KnownFolder.ProgramFiles] = "programFiles",
        [KnownFolder.ProgramFiles32] = "programFiles32",
        [KnownFolder.ProgramFiles64] = "programFiles64",
        [KnownFolder.CommonFiles] = "commonFiles",
        [KnownFolder.CommonFiles32] = "commonFiles32",
        [KnownFolder.CommonFiles64] = "commonFiles64",
        [KnownFolder.Downloads] = "downloads",
    };

    public static readonly IReadOnlyDictionary<BuiltinVar, string> BuiltinVarMap = new Dictionary<BuiltinVar, string>
    {
        [BuiltinVar.InstDir] = "instDir",
        [BuiltinVar.OutDir] = "outDir",
        [BuiltinVar.OrigOutDir] = "origOutDir",
        [BuiltinVar.ExeDir] = "exeDir",
        [BuiltinVar.ExePath] = "exePath",
        [BuiltinVar.ExeFile] = "exeFile",
        [BuiltinVar.TempDir] = "tempDir",
        [BuiltinVar.PluginsDir] = "pluginsDir",
        [BuiltinVar.Language] = "language",
        [BuiltinVar.CmdLine] = "cmdLine",
        [BuiltinVar.HwndParent] = "hwndParent",
        [BuiltinVar.ClickText] = "clickText",
        [BuiltinVar.AppName] = "appName",
        [BuiltinVar.Silent] = "silent",
        [BuiltinVar.RebootFlag] = "rebootFlag",
        [BuiltinVar.ErrorFlag] = "errorFlag",
        [BuiltinVar.AbortFlag] = "abortFlag",
        [BuiltinVar.InstDirError] = "instDirError",
        [BuiltinVar.ShellContextAllUsers] = "shellContextAllUsers",
        [BuiltinVar.RegView] = "regView",
        [BuiltinVar.OverwriteMode] = "overwriteMode",
        [BuiltinVar.DetailsPrint] = "detailsPrint",
        [BuiltinVar.AllowSkipFiles] = "allowSkipFiles",
        [BuiltinVar.AutoClose] = "autoClose",
        [BuiltinVar.CurrentPage] = "currentPage",
    };

    public static readonly IReadOnlyDictionary<WinVerField, string> WinVerFieldMap = new Dictionary<WinVerField, string>
    {
        [WinVerField.Major] = "major",
        [WinVerField.Minor] = "minor",
        [WinVerField.Build] = "build",
        [WinVerField.ServicePack] = "servicePack",
        [WinVerField.Product] = "product",
        [WinVerField.NtddiMajMin] = "ntddiMajMin",
    };

    public static readonly IReadOnlyDictionary<NsDialogOp, string> NsDialogOpMap = new Dictionary<NsDialogOp, string>
    {
        [NsDialogOp.Create] = "create",
        [NsDialogOp.CreateControl] = "createControl",
        [NsDialogOp.SetRtl] = "setRtl",
        [NsDialogOp.Show] = "show",
        [NsDialogOp.OnClick] = "onClick",
        [NsDialogOp.OnChange] = "onChange",
        [NsDialogOp.OnNotify] = "onNotify",
        [NsDialogOp.OnBack] = "onBack",
        [NsDialogOp.SetUserData] = "setUserData",
        [NsDialogOp.GetUserData] = "getUserData",
        [NsDialogOp.CreateTimer] = "createTimer",
        [NsDialogOp.KillTimer] = "killTimer",
        [NsDialogOp.SelectFileDialog] = "selectFileDialog",
        [NsDialogOp.SelectFolderDialog] = "selectFolderDialog",
    };

    public static readonly IReadOnlyDictionary<StartMenuOp, string> StartMenuOpMap = new Dictionary<StartMenuOp, string>
    {
        [StartMenuOp.Init] = "init",
        [StartMenuOp.Show] = "show",
    };

    public static readonly IReadOnlyDictionary<UserInfoOp, string> UserInfoOpMap = new Dictionary<UserInfoOp, string>
    {
        [UserInfoOp.GetAccountType] = "getAccountType",
        [UserInfoOp.GetOriginalAccountType] = "getOriginalAccountType",
        [UserInfoOp.GetName] = "getName",
    };

    public static readonly IReadOnlyDictionary<WizardButton, byte> WizardButtonMap = new Dictionary<WizardButton, byte>
    {
        [WizardButton.Next] = 0,
        [WizardButton.Back] = 1,
        [WizardButton.Cancel] = 2,
    };

    public static string ToWire<TEnum>(IReadOnlyDictionary<TEnum, string> map, TEnum value)
        where TEnum : struct, Enum => map[value];
}

internal sealed class TargetArchConverter : JsonConverter<TargetArch>
{
    private static readonly MappedStringEnumConverter<TargetArch> Inner = new(RsisEnumMaps.TargetArchMap);
    public override TargetArch Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, TargetArch v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class CompressionCodecConverter : JsonConverter<CompressionCodec>
{
    private static readonly MappedStringEnumConverter<CompressionCodec> Inner = new(RsisEnumMaps.CompressionCodecMap);
    public override CompressionCodec Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, CompressionCodec v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class CompressModeConverter : JsonConverter<CompressMode>
{
    private static readonly MappedStringEnumConverter<CompressMode> Inner = new(RsisEnumMaps.CompressModeMap);
    public override CompressMode Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, CompressMode v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class SilentInstallModeConverter : JsonConverter<SilentInstallMode>
{
    private static readonly MappedStringEnumConverter<SilentInstallMode> Inner = new(RsisEnumMaps.SilentInstallMap);
    public override SilentInstallMode Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, SilentInstallMode v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class SilentUninstallModeConverter : JsonConverter<SilentUninstallMode>
{
    private static readonly MappedStringEnumConverter<SilentUninstallMode> Inner = new(RsisEnumMaps.SilentUninstallMap);
    public override SilentUninstallMode Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, SilentUninstallMode v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class ShowDetailsModeConverter : JsonConverter<ShowDetailsMode>
{
    private static readonly MappedStringEnumConverter<ShowDetailsMode> Inner = new(RsisEnumMaps.ShowDetailsMap);
    public override ShowDetailsMode Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, ShowDetailsMode v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class OverwriteModeConverter : JsonConverter<OverwriteMode>
{
    private static readonly MappedStringEnumConverter<OverwriteMode> Inner = new(RsisEnumMaps.OverwriteModeMap);
    public override OverwriteMode Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, OverwriteMode v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class ExecutionLevelConverter : JsonConverter<ExecutionLevel>
{
    private static readonly MappedStringEnumConverter<ExecutionLevel> Inner = new(RsisEnumMaps.ExecutionLevelMap);
    public override ExecutionLevel Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, ExecutionLevel v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class DpiAwareModeConverter : JsonConverter<DpiAwareMode>
{
    private static readonly MappedStringEnumConverter<DpiAwareMode> Inner = new(RsisEnumMaps.DpiAwareMap);
    public override DpiAwareMode Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, DpiAwareMode v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class LongPathAwareModeConverter : JsonConverter<LongPathAwareMode>
{
    private static readonly MappedStringEnumConverter<LongPathAwareMode> Inner = new(RsisEnumMaps.LongPathAwareMap);
    public override LongPathAwareMode Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, LongPathAwareMode v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class CrcCheckModeConverter : JsonConverter<CrcCheckMode>
{
    private static readonly MappedStringEnumConverter<CrcCheckMode> Inner = new(RsisEnumMaps.CrcCheckMap);
    public override CrcCheckMode Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, CrcCheckMode v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class BrandingTrimConverter : JsonConverter<BrandingTrim>
{
    private static readonly MappedStringEnumConverter<BrandingTrim> Inner = new(RsisEnumMaps.BrandingTrimMap);
    public override BrandingTrim Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, BrandingTrim v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class BrandingPositionConverter : JsonConverter<BrandingPosition>
{
    private static readonly MappedStringEnumConverter<BrandingPosition> Inner = new(RsisEnumMaps.BrandingPositionMap);
    public override BrandingPosition Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, BrandingPosition v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class UiThemeConverter : JsonConverter<UiTheme>
{
    private static readonly MappedStringEnumConverter<UiTheme> Inner = new(RsisEnumMaps.UiThemeMap);
    public override UiTheme Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, UiTheme v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class UiColorSchemeConverter : JsonConverter<UiColorScheme>
{
    private static readonly MappedStringEnumConverter<UiColorScheme> Inner = new(RsisEnumMaps.UiColorSchemeMap);
    public override UiColorScheme Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, UiColorScheme v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class UiBackdropConverter : JsonConverter<UiBackdrop>
{
    private static readonly MappedStringEnumConverter<UiBackdrop> Inner = new(RsisEnumMaps.UiBackdropMap);
    public override UiBackdrop Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, UiBackdrop v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class UiCornerPreferenceConverter : JsonConverter<UiCornerPreference>
{
    private static readonly MappedStringEnumConverter<UiCornerPreference> Inner = new(RsisEnumMaps.UiCornerMap);
    public override UiCornerPreference Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, UiCornerPreference v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class PageKindConverter : JsonConverter<PageKind>
{
    private static readonly MappedStringEnumConverter<PageKind> Inner = new(RsisEnumMaps.PageKindMap);
    public override PageKind Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, PageKind v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class LayoutNodeKindConverter : JsonConverter<LayoutNodeKind>
{
    private static readonly MappedStringEnumConverter<LayoutNodeKind> Inner = new(RsisEnumMaps.LayoutNodeKindMap);
    public override LayoutNodeKind Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, LayoutNodeKind v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class LayoutAlignConverter : JsonConverter<LayoutAlign>
{
    private static readonly MappedStringEnumConverter<LayoutAlign> Inner = new(RsisEnumMaps.LayoutAlignMap);
    public override LayoutAlign Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, LayoutAlign v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class LayoutJustifyConverter : JsonConverter<LayoutJustify>
{
    private static readonly MappedStringEnumConverter<LayoutJustify> Inner = new(RsisEnumMaps.LayoutJustifyMap);
    public override LayoutJustify Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, LayoutJustify v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class CustomControlKindConverter : JsonConverter<CustomControlKind>
{
    private static readonly MappedStringEnumConverter<CustomControlKind> Inner = new(RsisEnumMaps.CustomControlKindMap);
    public override CustomControlKind Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, CustomControlKind v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class ImageFitConverter : JsonConverter<ImageFit>
{
    private static readonly MappedStringEnumConverter<ImageFit> Inner = new(RsisEnumMaps.ImageFitMap);
    public override ImageFit Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, ImageFit v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class RegRootConverter : JsonConverter<RegRoot>
{
    private static readonly MappedStringEnumConverter<RegRoot> Inner = new(RsisEnumMaps.RegRootMap);
    public override RegRoot Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, RegRoot v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class RegValueKindConverter : JsonConverter<RegValueKind>
{
    private static readonly MappedStringEnumConverter<RegValueKind> Inner = new(RsisEnumMaps.RegValueKindMap);
    public override RegValueKind Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, RegValueKind v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class EnvScopeConverter : JsonConverter<EnvScope>
{
    private static readonly MappedStringEnumConverter<EnvScope> Inner = new(RsisEnumMaps.EnvScopeMap);
    public override EnvScope Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, EnvScope v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class UpgradeModeConverter : JsonConverter<UpgradeMode>
{
    private static readonly MappedStringEnumConverter<UpgradeMode> Inner = new(RsisEnumMaps.UpgradeModeMap);
    public override UpgradeMode Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, UpgradeMode v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class UpgradeFailurePolicyConverter : JsonConverter<UpgradeFailurePolicy>
{
    private static readonly MappedStringEnumConverter<UpgradeFailurePolicy> Inner = new(RsisEnumMaps.UpgradeFailurePolicyMap);
    public override UpgradeFailurePolicy Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, UpgradeFailurePolicy v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class LegacyMigrationPolicyConverter : JsonConverter<LegacyMigrationPolicy>
{
    private static readonly MappedStringEnumConverter<LegacyMigrationPolicy> Inner = new(RsisEnumMaps.LegacyMigrationPolicyMap);
    public override LegacyMigrationPolicy Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, LegacyMigrationPolicy v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class UninstallerPayloadModeConverter : JsonConverter<UninstallerPayloadMode>
{
    private static readonly MappedStringEnumConverter<UninstallerPayloadMode> Inner = new(RsisEnumMaps.UninstallerPayloadMap);
    public override UninstallerPayloadMode Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, UninstallerPayloadMode v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class ShowWindowCmdConverter : JsonConverter<ShowWindowCmd>
{
    private static readonly MappedStringEnumConverter<ShowWindowCmd> Inner = new(RsisEnumMaps.ShowWindowCmdMap);
    public override ShowWindowCmd Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, ShowWindowCmd v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class KnownFolderConverter : JsonConverter<KnownFolder>
{
    private static readonly MappedStringEnumConverter<KnownFolder> Inner = new(RsisEnumMaps.KnownFolderMap);
    public override KnownFolder Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, KnownFolder v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class BuiltinVarConverter : JsonConverter<BuiltinVar>
{
    private static readonly MappedStringEnumConverter<BuiltinVar> Inner = new(RsisEnumMaps.BuiltinVarMap);
    public override BuiltinVar Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, BuiltinVar v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class WinVerFieldConverter : JsonConverter<WinVerField>
{
    private static readonly MappedStringEnumConverter<WinVerField> Inner = new(RsisEnumMaps.WinVerFieldMap);
    public override WinVerField Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, WinVerField v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class NsDialogOpConverter : JsonConverter<NsDialogOp>
{
    private static readonly MappedStringEnumConverter<NsDialogOp> Inner = new(RsisEnumMaps.NsDialogOpMap);
    public override NsDialogOp Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, NsDialogOp v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class StartMenuOpConverter : JsonConverter<StartMenuOp>
{
    private static readonly MappedStringEnumConverter<StartMenuOp> Inner = new(RsisEnumMaps.StartMenuOpMap);
    public override StartMenuOp Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, StartMenuOp v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

internal sealed class UserInfoOpConverter : JsonConverter<UserInfoOp>
{
    private static readonly MappedStringEnumConverter<UserInfoOp> Inner = new(RsisEnumMaps.UserInfoOpMap);
    public override UserInfoOp Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Inner.Read(ref r, t, o);
    public override void Write(Utf8JsonWriter w, UserInfoOp v, JsonSerializerOptions o) => Inner.Write(w, v, o);
}

#pragma warning disable CS1591
/// <summary>Target PE CPU architecture.</summary>
[JsonConverter(typeof(TargetArchConverter))]
public enum TargetArch { X86, X64, Arm64 }

/// <summary>Payload compression codec.</summary>
[JsonConverter(typeof(CompressionCodecConverter))]
public enum CompressionCodec { None, Zstd, Lzma }

/// <summary>Compression activation mode.</summary>
[JsonConverter(typeof(CompressModeConverter))]
public enum CompressMode { Auto, Force, Off }

/// <summary>Silent installation mode.</summary>
[JsonConverter(typeof(SilentInstallModeConverter))]
public enum SilentInstallMode { Normal, Silent, SilentLog }

/// <summary>Silent uninstallation mode.</summary>
[JsonConverter(typeof(SilentUninstallModeConverter))]
public enum SilentUninstallMode { Normal, Silent }

/// <summary>Installation/uninstallation details log visibility.</summary>
[JsonConverter(typeof(ShowDetailsModeConverter))]
public enum ShowDetailsMode { Hide, Show, NeverShow }

/// <summary>File overwrite policy.</summary>
[JsonConverter(typeof(OverwriteModeConverter))]
public enum OverwriteMode { On, Off, Try, IfNewer, IfDiff }

/// <summary>Windows UAC requested execution level.</summary>
[JsonConverter(typeof(ExecutionLevelConverter))]
public enum ExecutionLevel { None, User, Highest, Admin }

/// <summary>PE manifest DPI awareness setting.</summary>
[JsonConverter(typeof(DpiAwareModeConverter))]
public enum DpiAwareMode { NotSet, False, True, PerMonitor, Explorer }

/// <summary>PE manifest long path awareness setting.</summary>
[JsonConverter(typeof(LongPathAwareModeConverter))]
public enum LongPathAwareMode { NotSet, False, True }

/// <summary>Installer CRC integrity check mode.</summary>
[JsonConverter(typeof(CrcCheckModeConverter))]
public enum CrcCheckMode { On, Off, Force }

/// <summary>Branding text trim direction.</summary>
[JsonConverter(typeof(BrandingTrimConverter))]
public enum BrandingTrim { None, Left, Right, Center }

/// <summary>Outer-dialog branding image slot position.</summary>
[JsonConverter(typeof(BrandingPositionConverter))]
public enum BrandingPosition { Top, Left, Bottom, Right }

/// <summary>Installer UI theme.</summary>
[JsonConverter(typeof(UiThemeConverter))]
public enum UiTheme { Classic, Mui2, Silent }

/// <summary>Modern window color scheme.</summary>
[JsonConverter(typeof(UiColorSchemeConverter))]
public enum UiColorScheme { Light, Dark, System }

/// <summary>Modern Windows DWM window backdrop material.</summary>
[JsonConverter(typeof(UiBackdropConverter))]
public enum UiBackdrop { None, Mica, MicaAlt, Acrylic }

/// <summary>Windows 11 window corner preference.</summary>
[JsonConverter(typeof(UiCornerPreferenceConverter))]
public enum UiCornerPreference { Default, Round, RoundSmall, Square }

/// <summary>Installer wizard page kind.</summary>
[JsonConverter(typeof(PageKindConverter))]
public enum PageKind
{
    License,
    Components,
    Directory,
    InstFiles,
    UninstConfirm,
    Completed,
    Custom,
    Welcome,
    Finish,
    NativeCustom,
}

/// <summary>Layout container node kind.</summary>
[JsonConverter(typeof(LayoutNodeKindConverter))]
public enum LayoutNodeKind { Column, Row, Grid, Stack, Spacer, Card }

/// <summary>Cross-axis alignment in flex/grid containers.</summary>
[JsonConverter(typeof(LayoutAlignConverter))]
public enum LayoutAlign { Start, Center, End, Stretch }

/// <summary>Main-axis justification in flex containers.</summary>
[JsonConverter(typeof(LayoutJustifyConverter))]
public enum LayoutJustify { Start, Center, End, SpaceBetween, SpaceAround }

/// <summary>Native custom screen control kind.</summary>
[JsonConverter(typeof(CustomControlKindConverter))]
public enum CustomControlKind
{
    Label,
    TextInput,
    PasswordInput,
    Checkbox,
    RadioButton,
    ComboBox,
    DirPicker,
    FilePicker,
    GroupBox,
    Button,
    Link,
    ProgressBar,
    HLine,
    VLine,
    Bitmap,
    Icon,
    ListBox,
    RichText,
    Card,
    AccentButton,
    ModernProgress,
    Image,
    Canvas,
    Slider,
}

/// <summary>Image scaling fit mode.</summary>
[JsonConverter(typeof(ImageFitConverter))]
public enum ImageFit { Contain, Cover, Stretch }

/// <summary>Windows registry hive/view root.</summary>
[JsonConverter(typeof(RegRootConverter))]
public enum RegRoot
{
    HKCR,
    HKCU,
    HKLM,
    HKU,
    HKPD,
    HKCC,
    HKDD,
    SHCTX,
    HKCR32,
    HKCR64,
    HKCRANY,
    HKCU32,
    HKCU64,
    HKCUANY,
    HKLM32,
    HKLM64,
    HKLMANY,
    SHCTX32,
    SHCTX64,
    SHCTXANY,
}

/// <summary>Windows registry value type.</summary>
[JsonConverter(typeof(RegValueKindConverter))]
public enum RegValueKind { Sz, ExpandSz, Dword, Qword, Binary, MultiSz, None }

/// <summary>Environment variable scope.</summary>
[JsonConverter(typeof(EnvScopeConverter))]
public enum EnvScope { User, Machine }

/// <summary>Upgrade handling mode.</summary>
[JsonConverter(typeof(UpgradeModeConverter))]
public enum UpgradeMode { None, Reinstall, InPlace }

/// <summary>Upgrade failure handling policy.</summary>
[JsonConverter(typeof(UpgradeFailurePolicyConverter))]
public enum UpgradeFailurePolicy { Prompt, Abort, Ignore }

/// <summary>Legacy (unidentified) installation migration policy.</summary>
[JsonConverter(typeof(LegacyMigrationPolicyConverter))]
public enum LegacyMigrationPolicy { Auto, Block, Prompt, Allow }

/// <summary>Uninstaller executable payload mode.</summary>
[JsonConverter(typeof(UninstallerPayloadModeConverter))]
public enum UninstallerPayloadMode { Compact, Standalone }

/// <summary>Win32 ShowWindow command.</summary>
[JsonConverter(typeof(ShowWindowCmdConverter))]
public enum ShowWindowCmd
{
    Hide,
    ShowNormal,
    ShowMinimized,
    ShowMaximized,
    ShowNoActivate,
    Show,
    Minimize,
    ShowMinNoActive,
    ShowNa,
    Restore,
    ShowDefault,
    ForceMinimize,
}

/// <summary>Windows known shell folder identifier.</summary>
[JsonConverter(typeof(KnownFolderConverter))]
public enum KnownFolder
{
    WinDir,
    SysDir,
    SmPrograms,
    SmStartup,
    Desktop,
    StartMenu,
    QuickLaunch,
    Documents,
    SendTo,
    Recent,
    Favorites,
    Music,
    Pictures,
    Videos,
    NetHood,
    Fonts,
    Templates,
    AppData,
    LocalAppData,
    PrintHood,
    InternetCache,
    Cookies,
    History,
    Profile,
    AdminTools,
    Resources,
    ResourcesLocalized,
    CdBurnArea,
    UserAppData,
    UserLocalAppData,
    UserTemplates,
    UserStartMenu,
    UserSmPrograms,
    UserDesktop,
    CommonLocalAppData,
    CommonProgramData,
    CommonTemplates,
    CommonStartMenu,
    CommonSmPrograms,
    CommonDesktop,
    ProgramFiles,
    ProgramFiles32,
    ProgramFiles64,
    CommonFiles,
    CommonFiles32,
    CommonFiles64,
    Downloads,
}

/// <summary>Built-in RSIS VM variable identifier.</summary>
[JsonConverter(typeof(BuiltinVarConverter))]
public enum BuiltinVar
{
    InstDir,
    OutDir,
    OrigOutDir,
    ExeDir,
    ExePath,
    ExeFile,
    TempDir,
    PluginsDir,
    Language,
    CmdLine,
    HwndParent,
    ClickText,
    AppName,
    Silent,
    RebootFlag,
    ErrorFlag,
    AbortFlag,
    InstDirError,
    ShellContextAllUsers,
    RegView,
    OverwriteMode,
    DetailsPrint,
    AllowSkipFiles,
    AutoClose,
    CurrentPage,
}

/// <summary>Windows version query field.</summary>
[JsonConverter(typeof(WinVerFieldConverter))]
public enum WinVerField { Major, Minor, Build, ServicePack, Product, NtddiMajMin }

/// <summary>nsDialogs plugin operation.</summary>
[JsonConverter(typeof(NsDialogOpConverter))]
public enum NsDialogOp
{
    Create,
    CreateControl,
    SetRtl,
    Show,
    OnClick,
    OnChange,
    OnNotify,
    OnBack,
    SetUserData,
    GetUserData,
    CreateTimer,
    KillTimer,
    SelectFileDialog,
    SelectFolderDialog,
}

/// <summary>StartMenu plugin operation.</summary>
[JsonConverter(typeof(StartMenuOpConverter))]
public enum StartMenuOp { Init, Show }

/// <summary>UserInfo plugin operation.</summary>
[JsonConverter(typeof(UserInfoOpConverter))]
public enum UserInfoOp { GetAccountType, GetOriginalAccountType, GetName }

/// <summary>Wizard navigation button identifier for <c>uiWizardButton</c>.</summary>
public enum WizardButton : byte
{
    /// <summary>Next / Install / Finish button (<c>IDOK</c>, opcode 0).</summary>
    Next = 0,
    /// <summary>Back button (<c>IDC_BACK</c>, opcode 1).</summary>
    Back = 1,
    /// <summary>Cancel / Close button (<c>IDCANCEL</c>, opcode 2).</summary>
    Cancel = 2,
}
#pragma warning restore CS1591

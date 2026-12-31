namespace Rsis.Sdk;

/// <summary>Fluent builder for <see cref="CompressionSpec"/>.</summary>
public sealed class CompressionBuilder
{
    private readonly CompressionSpec _spec;
    internal CompressionBuilder(CompressionSpec spec) { _spec = spec; }

    /// <summary>Sets the compression codec.</summary>
    public CompressionBuilder Codec(CompressionCodec codec) { _spec.Codec = codec; return this; }
    /// <summary>Enables or disables solid compression.</summary>
    public CompressionBuilder Solid(bool solid = true) { _spec.Solid = solid; return this; }
    /// <summary>Sets the compression activation mode.</summary>
    public CompressionBuilder Mode(CompressMode mode) { _spec.Mode = mode; return this; }
    /// <summary>Sets the codec compression level.</summary>
    public CompressionBuilder Level(uint level) { _spec.Level = level; return this; }
    /// <summary>Sets the dictionary size in MiB.</summary>
    public CompressionBuilder DictSizeMb(uint mb) { _spec.DictSizeMb = mb; return this; }
    /// <summary>Enables or disables datablock deduplication.</summary>
    public CompressionBuilder DatablockOptimize(bool optimize = true) { _spec.DatablockOptimize = optimize; return this; }
}

/// <summary>Fluent builder for <see cref="PeSpec"/>.</summary>
public sealed class PeBuilder
{
    private readonly PeSpec _spec;
    internal PeBuilder(PeSpec spec) { _spec = spec; }

    /// <summary>Sets the UAC execution level.</summary>
    public PeBuilder RequestExecutionLevel(ExecutionLevel level) { _spec.RequestExecutionLevel = level; return this; }
    /// <summary>Enables or disables Common Controls v6 visual styles.</summary>
    public PeBuilder XpStyle(bool enabled = true) { _spec.XpStyle = enabled; return this; }
    /// <summary>Sets manifest DPI awareness.</summary>
    public PeBuilder DpiAware(DpiAwareMode mode) { _spec.DpiAware = mode; return this; }
    /// <summary>Sets raw manifest <c>dpiAwareness</c> value.</summary>
    public PeBuilder DpiAwareness(string value) { _spec.DpiAwareness = value; return this; }
    /// <summary>Sets manifest long path awareness.</summary>
    public PeBuilder LongPathAware(LongPathAwareMode mode) { _spec.LongPathAware = mode; return this; }
    /// <summary>Sets supported OS manifest entries.</summary>
    public PeBuilder SupportedOs(SupportedOsList osList) { _spec.SupportedOs = osList; return this; }
    /// <summary>Sets <c>maxversiontested</c> manifest attribute.</summary>
    public PeBuilder MaxVersionTested(string value) { _spec.MaxVersionTested = value; return this; }
    /// <summary>Enables or disables GDI scaling.</summary>
    public PeBuilder GdiScaling(bool enabled = true) { _spec.GdiScaling = enabled; return this; }
    /// <summary>Enables or disables window filtering suppression.</summary>
    public PeBuilder DisableWindowFiltering(bool enabled = true) { _spec.DisableWindowFiltering = enabled; return this; }
    /// <summary>Enables or disables Windows segment heap.</summary>
    public PeBuilder SegmentHeap(bool enabled = true) { _spec.SegmentHeap = enabled; return this; }
    /// <summary>Sets active code page (e.g. <c>"UTF-8"</c>).</summary>
    public PeBuilder ActiveCodePage(string codePage) { _spec.ActiveCodePage = codePage; return this; }
    /// <summary>Appends a custom XML fragment to the application manifest.</summary>
    public PeBuilder ManifestAppend(string xpath, string xml)
    {
        _spec.CustomManifestAppends.Add(new SpecManifestAppend { Xpath = xpath, Xml = xml });
        return this;
    }
    /// <summary>Sets installer icon path.</summary>
    public PeBuilder Icon(string path) { _spec.Icon = path; return this; }
    /// <summary>Sets uninstaller icon path.</summary>
    public PeBuilder UninstallIcon(string path) { _spec.UninstallIcon = path; return this; }
    /// <summary>Embeds an extra PE icon resource.</summary>
    public PeBuilder ExtraIcon(ushort resourceId, string path, ushort? langId = null)
    {
        _spec.ExtraIcons.Add(new SpecExtraIcon { ResourceId = resourceId, Path = path, LangId = langId });
        return this;
    }
    /// <summary>Configures Win32 <c>VS_VERSIONINFO</c> metadata.</summary>
    public PeBuilder VersionInfo(Action<SpecVersionInfo> configure)
    {
        _spec.VersionInfo ??= new SpecVersionInfo();
        configure(_spec.VersionInfo);
        return this;
    }
    /// <summary>Configures branding footer text and outer-dialog image slots.</summary>
    public PeBuilder Branding(string? text, BrandingTrim trim = BrandingTrim.None, Action<SpecBranding>? configure = null)
    {
        _spec.Branding ??= new SpecBranding();
        if (text is not null) _spec.Branding.Text = text;
        _spec.Branding.Trim = trim;
        configure?.Invoke(_spec.Branding);
        return this;
    }
    /// <summary>Sets CRC integrity check mode.</summary>
    public PeBuilder CrcCheck(CrcCheckMode mode) { _spec.CrcCheck = mode; return this; }
    /// <summary>Enables or disables skipping locked files.</summary>
    public PeBuilder AllowSkipFiles(bool allow = true) { _spec.AllowSkipFiles = allow; return this; }
    /// <summary>Sets PE <c>DllCharacteristics</c> flags to add.</summary>
    public PeBuilder DllCharacteristicsAdd(ushort mask) { _spec.DllCharacteristicsAdd = mask; return this; }
    /// <summary>Sets PE <c>DllCharacteristics</c> flags to remove.</summary>
    public PeBuilder DllCharacteristicsRemove(ushort mask) { _spec.DllCharacteristicsRemove = mask; return this; }
    /// <summary>Sets PE subsystem version.</summary>
    public PeBuilder SubsystemVersion(ushort major, ushort minor) { _spec.SubsystemVersion = [major, minor]; return this; }
}

/// <summary>Fluent builder for <see cref="UiSpec"/>.</summary>
public sealed class UiBuilder
{
    private readonly UiSpec _spec;
    private readonly FunctionRegistry _registry;

    internal UiBuilder(UiSpec spec, FunctionRegistry registry)
    {
        _spec = spec;
        _registry = registry;
    }

    /// <summary>Sets the UI theme.</summary>
    public UiBuilder Theme(UiTheme theme) { _spec.Theme = theme; return this; }
    /// <summary>Sets a custom UI dialog file path.</summary>
    public UiBuilder UiFile(string path) { _spec.UiFile = path; return this; }
    /// <summary>Sets a custom checkbox bitmap path.</summary>
    public UiBuilder CheckBitmap(string path) { _spec.CheckBitmap = path; return this; }
    /// <summary>Shows or hides the window icon.</summary>
    public UiBuilder WindowIcon(bool show = true) { _spec.WindowIcon = show; return this; }
    /// <summary>Sets the header bitmap path.</summary>
    public UiBuilder HeaderBitmap(string path, bool right = false)
    {
        _spec.HeaderBitmap = path;
        _spec.HeaderBitmapRight = right;
        return this;
    }
    /// <summary>Sets the welcome sidebar bitmap path.</summary>
    public UiBuilder WelcomeBitmap(string path) { _spec.WelcomeBitmap = path; return this; }
    /// <summary>Sets the finish/unwelcome sidebar bitmap path.</summary>
    public UiBuilder UnwelcomeBitmap(string path) { _spec.UnwelcomeBitmap = path; return this; }
    /// <summary>Sets background RGB color (<c>0xRRGGBB</c>).</summary>
    public UiBuilder BgColor(uint rgb) { _spec.BgColor = rgb; return this; }
    /// <summary>Sets foreground text RGB color (<c>0xRRGGBB</c>).</summary>
    public UiBuilder TextColor(uint rgb) { _spec.TextColor = rgb; return this; }
    /// <summary>Enables transparent header text.</summary>
    public UiBuilder HeaderTransparentText(bool transparent = true) { _spec.HeaderTransparentText = transparent; return this; }
    /// <summary>Sets wizard window size in DLUs.</summary>
    public UiBuilder WindowSize(short width, short height) { _spec.WindowSize = new UiWindowSize { Width = width, Height = height }; return this; }
    /// <summary>Allows resizing the wizard window.</summary>
    public UiBuilder Resizable(bool resizable = true) { _spec.Resizable = resizable; return this; }
    /// <summary>Sets the modern color scheme.</summary>
    public UiBuilder ColorScheme(UiColorScheme scheme) { _spec.ColorScheme = scheme; return this; }
    /// <summary>Sets the Windows DWM backdrop material.</summary>
    public UiBuilder Backdrop(UiBackdrop backdrop) { _spec.Backdrop = backdrop; return this; }
    /// <summary>Sets the Windows 11 corner preference.</summary>
    public UiBuilder CornerPreference(UiCornerPreference corner) { _spec.CornerPreference = corner; return this; }
    /// <summary>Sets the custom accent RGB color (<c>0xRRGGBB</c>).</summary>
    public UiBuilder AccentColor(uint rgb) { _spec.AccentColor = rgb; return this; }
    /// <summary>Overrides the dialog font.</summary>
    public UiBuilder Font(string faceName, uint size) { _spec.Font = new SpecFont { FaceName = faceName, Size = size }; return this; }
    /// <summary>Configures the full-screen background gradient.</summary>
    public UiBuilder BgGradient(uint topRgb, uint bottomRgb, uint? textRgb = null)
    {
        _spec.BgGradient = new SpecBgGradient { TopRgb = topRgb, BottomRgb = bottomRgb, TextRgb = textRgb };
        return this;
    }
    /// <summary>Configures the background gradient font.</summary>
    public UiBuilder BgFont(Action<SpecBgFont> configure)
    {
        _spec.BgFont ??= new SpecBgFont();
        configure(_spec.BgFont);
        return this;
    }
    /// <summary>Configures installation log colors.</summary>
    public UiBuilder InstallColors(InstallColors colors) { _spec.InstallColors = colors; return this; }
    /// <summary>Configures license box background color.</summary>
    public UiBuilder LicenseBg(LicenseBg bg) { _spec.LicenseBg = bg; return this; }
    /// <summary>Enables smooth progress bar rendering.</summary>
    public UiBuilder ProgressSmooth(bool smooth = true) { _spec.ProgressSmooth = smooth; return this; }
    /// <summary>Enables colored progress bar rendering.</summary>
    public UiBuilder ProgressColored(bool colored = true) { _spec.ProgressColored = colored; return this; }
    /// <summary>Sets the installer window caption.</summary>
    public UiBuilder Caption(string caption) { _spec.Caption = caption; return this; }
    /// <summary>Sets the uninstaller window caption.</summary>
    public UiBuilder UninstallCaption(string caption) { _spec.UninstallCaption = caption; return this; }
    /// <summary>Sets the completed status label.</summary>
    public UiBuilder CompletedText(string text) { _spec.CompletedText = text; return this; }
    /// <summary>Overrides global wizard button texts.</summary>
    public UiBuilder ButtonTexts(Action<SpecButtonTexts> configure)
    {
        _spec.ButtonTexts ??= new SpecButtonTexts();
        configure(_spec.ButtonTexts);
        return this;
    }
    /// <summary>Overrides disk space text labels.</summary>
    public UiBuilder SpaceTexts(SpaceTexts texts) { _spec.SpaceTexts = texts; return this; }
    /// <summary>Overrides file error dialog text.</summary>
    public UiBuilder FileErrorText(string? withIgnore = null, string? withoutIgnore = null)
    {
        _spec.FileErrorText = new SpecFileErrorText { WithIgnore = withIgnore, WithoutIgnore = withoutIgnore };
        return this;
    }
    /// <summary>Configures the Welcome page.</summary>
    public UiBuilder Welcome(Action<WelcomePageSpec> configure)
    {
        _spec.Welcome ??= new WelcomePageSpec();
        configure(_spec.Welcome);
        return this;
    }
    /// <summary>Configures the License page.</summary>
    public UiBuilder License(Action<LicensePageSpec> configure)
    {
        _spec.License ??= new LicensePageSpec();
        configure(_spec.License);
        return this;
    }
    /// <summary>Configures the Start Menu folder page.</summary>
    public UiBuilder StartMenu(Action<StartMenuSpec> configure)
    {
        _spec.StartMenu ??= new StartMenuSpec();
        configure(_spec.StartMenu);
        return this;
    }
    /// <summary>Configures the Finish page.</summary>
    public UiBuilder Finish(Action<FinishPageSpec> configure)
    {
        _spec.Finish ??= new FinishPageSpec();
        configure(_spec.Finish);
        return this;
    }
    /// <summary>Enables the Cancel button on the last installer page.</summary>
    public UiBuilder EnableLastPageCancel(bool enabled = true) { _spec.EnableLastPageCancel = enabled; return this; }
    /// <summary>Enables the Cancel button on the last uninstaller page.</summary>
    public UiBuilder UninstEnableLastPageCancel(bool enabled = true) { _spec.UninstEnableLastPageCancel = enabled; return this; }

    /// <summary>Adds a wizard page (remember to include <see cref="PageKind.InstFiles"/> whenever pages are specified).</summary>
    public UiBuilder Page(PageKind kind, Action<ScreenBuilder>? configure = null)
    {
        var page = new SpecPage { Kind = kind };
        if (configure is not null)
        {
            configure(new ScreenBuilder(page, _registry));
        }
        _spec.Pages.Add(page);
        return this;
    }

    /// <summary>Adds a native custom screen page.</summary>
    public UiBuilder Screen(Action<ScreenBuilder> configure)
    {
        var page = new SpecPage { Kind = PageKind.NativeCustom };
        configure(new ScreenBuilder(page, _registry));
        _spec.Pages.Add(page);
        return this;
    }

    /// <summary>Adds a native custom screen page with the given header title.</summary>
    public UiBuilder Screen(string headerTitle, Action<ScreenBuilder> configure)
    {
        var page = new SpecPage { Kind = PageKind.NativeCustom, HeaderTitle = headerTitle };
        configure(new ScreenBuilder(page, _registry));
        _spec.Pages.Add(page);
        return this;
    }
}

/// <summary>Fluent builder for a wizard page or native custom screen (<see cref="SpecPage"/>).</summary>
public sealed class ScreenBuilder
{
    private readonly SpecPage _page;
    private readonly FunctionRegistry _registry;

    internal ScreenBuilder(SpecPage page, FunctionRegistry registry)
    {
        _page = page;
        _registry = registry;
    }

    /// <summary>Sets the page kind.</summary>
    public ScreenBuilder Kind(PageKind kind) { _page.Kind = kind; return this; }
    /// <summary>Sets a custom dialog resource ID.</summary>
    public ScreenBuilder DlgId(int dlgId) { _page.DlgId = dlgId; return this; }
    /// <summary>Sets the page caption override.</summary>
    public ScreenBuilder Caption(string caption) { _page.Caption = caption; return this; }
    /// <summary>Sets the header title and optional subtitle.</summary>
    public ScreenBuilder Header(string title, string? subtitle = null)
    {
        _page.HeaderTitle = title;
        if (subtitle is not null) _page.HeaderSubtitle = subtitle;
        return this;
    }
    /// <summary>Expands a custom screen over the full client area.</summary>
    public ScreenBuilder FullWindow(bool full = true) { _page.FullWindow = full; return this; }
    /// <summary>Sets the directory variable bound to a Directory page.</summary>
    public ScreenBuilder DirVar(string varName) { _page.DirVar = varName; return this; }
    /// <summary>Overrides Back button text.</summary>
    public ScreenBuilder BackText(string text) { _page.BackText = text; return this; }
    /// <summary>Overrides Next button text.</summary>
    public ScreenBuilder NextText(string text) { _page.NextText = text; return this; }
    /// <summary>Overrides click-next text.</summary>
    public ScreenBuilder ClickNextText(string text) { _page.ClickNextText = text; return this; }
    /// <summary>Overrides Cancel button text.</summary>
    public ScreenBuilder CancelText(string text) { _page.CancelText = text; return this; }
    /// <summary>Sets page flags bitmask.</summary>
    public ScreenBuilder Flags(uint flags) { _page.Flags = flags; return this; }
    /// <summary>Sets optional page parameters.</summary>
    public ScreenBuilder Parms(params string[] parms) { _page.Parms.AddRange(parms); return this; }
    /// <summary>Overrides Finish run checkbox state.</summary>
    public ScreenBuilder FinishRunChecked(bool isChecked) { _page.FinishRunChecked = isChecked; return this; }
    /// <summary>Overrides Finish readme checkbox state.</summary>
    public ScreenBuilder FinishReadmeChecked(bool isChecked) { _page.FinishReadmeChecked = isChecked; return this; }
    /// <summary>Overrides Finish link URL.</summary>
    public ScreenBuilder FinishLinkUrl(string url) { _page.FinishLinkUrl = url; return this; }
    /// <summary>Overrides per-page license configuration.</summary>
    public ScreenBuilder License(Action<LicensePageSpec> configure)
    {
        _page.License ??= new LicensePageSpec();
        configure(_page.License);
        return this;
    }

    /// <summary>Registers a page create handler via synthesized function (canonical <c>preFunc</c>).</summary>
    public ScreenBuilder OnCreate(Action<ScriptBuilder> handler)
    {
        _page.PreFunc = _registry.RegisterGenerated("page_onCreate", handler);
        return this;
    }
    /// <summary>Binds a named page create handler (canonical <c>preFunc</c>).</summary>
    public ScreenBuilder OnCreate(string functionName) { _page.PreFunc = functionName; return this; }
    /// <summary>Binds a portable <c>$script</c> page create handler.</summary>
    public ScreenBuilder OnCreateScript(string code, IDictionary<string, object?>? bindings = null)
    {
        _page.OnCreate = CallbackAction.FromScript(new ScriptBlock(code, bindings));
        return this;
    }

    /// <summary>Registers a page show handler via synthesized function (canonical <c>showFunc</c>).</summary>
    public ScreenBuilder OnShow(Action<ScriptBuilder> handler)
    {
        _page.ShowFunc = _registry.RegisterGenerated("page_onShow", handler);
        return this;
    }
    /// <summary>Binds a named page show handler (canonical <c>showFunc</c>).</summary>
    public ScreenBuilder OnShow(string functionName) { _page.ShowFunc = functionName; return this; }
    /// <summary>Binds a portable <c>$script</c> page show handler.</summary>
    public ScreenBuilder OnShowScript(string code, IDictionary<string, object?>? bindings = null)
    {
        _page.OnShow = CallbackAction.FromScript(new ScriptBlock(code, bindings));
        return this;
    }

    /// <summary>Registers a page leave handler via synthesized function (canonical <c>leaveFunc</c>).</summary>
    public ScreenBuilder OnLeave(Action<ScriptBuilder> handler)
    {
        _page.LeaveFunc = _registry.RegisterGenerated("page_onLeave", handler);
        return this;
    }
    /// <summary>Binds a named page leave handler (canonical <c>leaveFunc</c>).</summary>
    public ScreenBuilder OnLeave(string functionName) { _page.LeaveFunc = functionName; return this; }
    /// <summary>Binds a portable <c>$script</c> page leave handler.</summary>
    public ScreenBuilder OnLeaveScript(string code, IDictionary<string, object?>? bindings = null)
    {
        _page.OnLeave = CallbackAction.FromScript(new ScriptBlock(code, bindings));
        return this;
    }

    /// <summary>Adds an absolutely positioned control to the screen.</summary>
    public ScreenBuilder Control(string id, CustomControlKind kind, Action<ControlBuilder>? configure = null)
    {
        var ctrl = new SpecCustomControl { Id = id, Kind = kind };
        configure?.Invoke(new ControlBuilder(ctrl, _registry));
        _page.Controls.Add(ctrl);
        return this;
    }

    /// <summary>Sets the root layout tree to a vertical <see cref="LayoutNodeKind.Column"/> container.</summary>
    public ScreenBuilder Column(Action<LayoutBuilder> configure) => SetRootContainer(LayoutNodeKind.Column, configure);
    /// <summary>Sets the root layout tree to a horizontal <see cref="LayoutNodeKind.Row"/> container.</summary>
    public ScreenBuilder Row(Action<LayoutBuilder> configure) => SetRootContainer(LayoutNodeKind.Row, configure);
    /// <summary>Sets the root layout tree to a <see cref="LayoutNodeKind.Grid"/> container.</summary>
    public ScreenBuilder Grid(byte columns, Action<LayoutBuilder> configure)
    {
        var c = new SpecLayoutContainer { Type = LayoutNodeKind.Grid, Columns = columns };
        configure(new LayoutBuilder(c, _registry));
        _page.Layout = c;
        return this;
    }
    /// <summary>Sets the root layout tree to a <see cref="LayoutNodeKind.Stack"/> container.</summary>
    public ScreenBuilder Stack(Action<LayoutBuilder> configure) => SetRootContainer(LayoutNodeKind.Stack, configure);
    /// <summary>Sets the root layout tree to a <see cref="LayoutNodeKind.Card"/> container.</summary>
    public ScreenBuilder Card(Action<LayoutBuilder> configure) => SetRootContainer(LayoutNodeKind.Card, configure);
    /// <summary>Sets an explicit layout container as root.</summary>
    public ScreenBuilder Layout(SpecLayoutNode root) { _page.Layout = root; return this; }

    private ScreenBuilder SetRootContainer(LayoutNodeKind kind, Action<LayoutBuilder> configure)
    {
        var c = new SpecLayoutContainer { Type = kind };
        configure(new LayoutBuilder(c, _registry));
        _page.Layout = c;
        return this;
    }
}

/// <summary>Fluent builder for Flex / Grid / Stack / Card / Spacer layout containers.</summary>
public sealed class LayoutBuilder
{
    private readonly SpecLayoutContainer _container;
    private readonly FunctionRegistry _registry;

    internal LayoutBuilder(SpecLayoutContainer container, FunctionRegistry registry)
    {
        _container = container;
        _registry = registry;
    }

    /// <summary>Sets optional container ID.</summary>
    public LayoutBuilder Id(string id) { _container.Id = id; return this; }
    /// <summary>Sets spacing gap between children in DLUs.</summary>
    public LayoutBuilder Gap(short gap) { _container.Gap = gap; return this; }
    /// <summary>Sets inner padding.</summary>
    public LayoutBuilder Padding(SpecEdges edges) { _container.Padding = edges; return this; }
    /// <summary>Sets symmetric vertical/horizontal padding.</summary>
    public LayoutBuilder Padding(short vertical, short horizontal) { _container.Padding = new SpecEdges(vertical, horizontal); return this; }
    /// <summary>Sets explicit top/right/bottom/left padding.</summary>
    public LayoutBuilder Padding(short top, short right, short bottom, short left) { _container.Padding = new SpecEdges(top, right, bottom, left); return this; }
    /// <summary>Sets outer margin.</summary>
    public LayoutBuilder Margin(SpecEdges edges) { _container.Margin = edges; return this; }
    /// <summary>Sets cross-axis alignment.</summary>
    public LayoutBuilder Align(LayoutAlign align) { _container.Align = align; return this; }
    /// <summary>Sets main-axis justification.</summary>
    public LayoutBuilder Justify(LayoutJustify justify) { _container.Justify = justify; return this; }
    /// <summary>Sets grid column count.</summary>
    public LayoutBuilder Columns(byte columns) { _container.Columns = columns; return this; }
    /// <summary>Sets flex grow factor.</summary>
    public LayoutBuilder Flex(ushort flex) { _container.Flex = flex; return this; }
    /// <summary>Sets explicit width in DLUs.</summary>
    public LayoutBuilder Width(short width) { _container.Width = width; return this; }
    /// <summary>Sets explicit height in DLUs.</summary>
    public LayoutBuilder Height(short height) { _container.Height = height; return this; }
    /// <summary>Sets minimum width and height in DLUs.</summary>
    public LayoutBuilder MinSize(short minWidth, short minHeight) { _container.MinWidth = minWidth; _container.MinHeight = minHeight; return this; }
    /// <summary>Sets maximum width and height in DLUs.</summary>
    public LayoutBuilder MaxSize(short maxWidth, short maxHeight) { _container.MaxWidth = maxWidth; _container.MaxHeight = maxHeight; return this; }
    /// <summary>Sets grid column span.</summary>
    public LayoutBuilder ColSpan(byte span) { _container.ColSpan = span; return this; }
    /// <summary>Sets background RGB color (<c>0xRRGGBB</c>).</summary>
    public LayoutBuilder BgColor(uint rgb) { _container.BgColor = rgb; return this; }
    /// <summary>Sets border RGB color (<c>0xRRGGBB</c>).</summary>
    public LayoutBuilder BorderColor(uint rgb) { _container.BorderColor = rgb; return this; }
    /// <summary>Sets corner radius.</summary>
    public LayoutBuilder BorderRadius(ushort radius) { _container.BorderRadius = radius; return this; }
    /// <summary>Sets gradient target RGB color and angle.</summary>
    public LayoutBuilder Gradient(uint toRgb, ushort angleDeg = 0) { _container.GradientTo = toRgb; _container.GradientAngle = angleDeg; return this; }

    /// <summary>Adds a nested <see cref="LayoutNodeKind.Column"/> container.</summary>
    public LayoutBuilder Column(Action<LayoutBuilder> configure) => AddContainer(LayoutNodeKind.Column, configure);
    /// <summary>Adds a nested <see cref="LayoutNodeKind.Row"/> container.</summary>
    public LayoutBuilder Row(Action<LayoutBuilder> configure) => AddContainer(LayoutNodeKind.Row, configure);
    /// <summary>Adds a nested <see cref="LayoutNodeKind.Grid"/> container.</summary>
    public LayoutBuilder Grid(byte columns, Action<LayoutBuilder> configure)
    {
        var child = new SpecLayoutContainer { Type = LayoutNodeKind.Grid, Columns = columns };
        configure(new LayoutBuilder(child, _registry));
        _container.Children.Add(child);
        return this;
    }
    /// <summary>Adds a nested <see cref="LayoutNodeKind.Stack"/> container.</summary>
    public LayoutBuilder Stack(Action<LayoutBuilder> configure) => AddContainer(LayoutNodeKind.Stack, configure);
    /// <summary>Adds a nested <see cref="LayoutNodeKind.Card"/> container.</summary>
    public LayoutBuilder Card(Action<LayoutBuilder> configure) => AddContainer(LayoutNodeKind.Card, configure);

    /// <summary>Adds a flexible or fixed <see cref="LayoutNodeKind.Spacer"/> node.</summary>
    public LayoutBuilder Spacer(short size = 0, ushort flex = 1)
    {
        _container.Children.Add(new SpecLayoutContainer
        {
            Type = LayoutNodeKind.Spacer,
            Width = size,
            Height = size,
            Flex = size == 0 ? flex : (ushort)0,
        });
        return this;
    }

    /// <summary>Adds a child custom control.</summary>
    public LayoutBuilder Control(string id, CustomControlKind kind, Action<ControlBuilder>? configure = null)
    {
        var ctrl = new SpecCustomControl { Id = id, Kind = kind };
        configure?.Invoke(new ControlBuilder(ctrl, _registry));
        _container.Children.Add(ctrl);
        return this;
    }

    /// <summary>Adds a label control.</summary>
    public LayoutBuilder Label(string id, string text, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.Label, c => { c.Text(text); configure?.Invoke(c); });

    /// <summary>Adds a single-line text input control.</summary>
    public LayoutBuilder TextInput(string id, string? text = null, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.TextInput, c => { if (text is not null) c.Text(text); configure?.Invoke(c); });

    /// <summary>Adds a password input control.</summary>
    public LayoutBuilder PasswordInput(string id, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.PasswordInput, configure);

    /// <summary>Adds a checkbox control.</summary>
    public LayoutBuilder Checkbox(string id, string text, bool isChecked = false, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.Checkbox, c => { c.Text(text).Checked(isChecked); configure?.Invoke(c); });

    /// <summary>Adds a radio button control.</summary>
    public LayoutBuilder RadioButton(string id, string text, bool isChecked = false, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.RadioButton, c => { c.Text(text).Checked(isChecked); configure?.Invoke(c); });

    /// <summary>Adds a combo box control.</summary>
    public LayoutBuilder ComboBox(string id, IEnumerable<string> options, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.ComboBox, c => { c.Options(options); configure?.Invoke(c); });

    /// <summary>Adds a button control.</summary>
    public LayoutBuilder Button(string id, string text, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.Button, c => { c.Text(text); configure?.Invoke(c); });

    /// <summary>Adds a modern accent button control.</summary>
    public LayoutBuilder AccentButton(string id, string text, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.AccentButton, c => { c.Text(text); configure?.Invoke(c); });

    /// <summary>Adds a hyperlink control.</summary>
    public LayoutBuilder Link(string id, string text, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.Link, c => { c.Text(text); configure?.Invoke(c); });

    /// <summary>Adds a classic progress bar control.</summary>
    public LayoutBuilder ProgressBar(string id, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.ProgressBar, configure);

    /// <summary>Adds a modern progress bar control.</summary>
    public LayoutBuilder ModernProgress(string id, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.ModernProgress, configure);

    /// <summary>Adds a Direct2D canvas control.</summary>
    public LayoutBuilder Canvas(string id, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.Canvas, configure);

    /// <summary>Adds an image control.</summary>
    public LayoutBuilder Image(string id, string src, ImageFit fit = ImageFit.Contain, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.Image, c => { c.Src(src, fit); configure?.Invoke(c); });

    /// <summary>Adds a slider control.</summary>
    public LayoutBuilder Slider(string id, int min, int max, int value, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.Slider, c => { c.Range(min, max, value); configure?.Invoke(c); });

    /// <summary>Adds a horizontal separator line.</summary>
    public LayoutBuilder HLine(string id, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.HLine, configure);

    /// <summary>Adds a vertical separator line.</summary>
    public LayoutBuilder VLine(string id, Action<ControlBuilder>? configure = null) =>
        Control(id, CustomControlKind.VLine, configure);

    private LayoutBuilder AddContainer(LayoutNodeKind kind, Action<LayoutBuilder> configure)
    {
        var child = new SpecLayoutContainer { Type = kind };
        configure(new LayoutBuilder(child, _registry));
        _container.Children.Add(child);
        return this;
    }
}

/// <summary>Fluent builder for a native custom screen control (<see cref="SpecCustomControl"/>).</summary>
public sealed class ControlBuilder
{
    private readonly SpecCustomControl _ctrl;
    private readonly FunctionRegistry _registry;

    internal ControlBuilder(SpecCustomControl ctrl, FunctionRegistry registry)
    {
        _ctrl = ctrl;
        _registry = registry;
    }

    /// <summary>Sets control position and size in DLUs.</summary>
    public ControlBuilder Bounds(short x, short y, short width, short height)
    {
        _ctrl.X = x; _ctrl.Y = y; _ctrl.Width = width; _ctrl.Height = height;
        return this;
    }
    /// <summary>Sets explicit width and height in DLUs.</summary>
    public ControlBuilder Size(short width, short height) { _ctrl.Width = width; _ctrl.Height = height; return this; }
    /// <summary>Sets width in DLUs.</summary>
    public ControlBuilder Width(short width) { _ctrl.Width = width; return this; }
    /// <summary>Sets height in DLUs.</summary>
    public ControlBuilder Height(short height) { _ctrl.Height = height; return this; }
    /// <summary>Sets display text.</summary>
    public ControlBuilder Text(string text) { _ctrl.Text = text; return this; }
    /// <summary>Binds this control to a global variable.</summary>
    public ControlBuilder BindVar(string varName) { _ctrl.BindVar = varName; return this; }
    /// <summary>Sets options for comboBox/listBox controls.</summary>
    public ControlBuilder Options(IEnumerable<string> options) { _ctrl.Options = [.. options]; return this; }
    /// <summary>Sets options for comboBox/listBox controls.</summary>
    public ControlBuilder Options(params string[] options) { _ctrl.Options = [.. options]; return this; }
    /// <summary>Sets initial checked state.</summary>
    public ControlBuilder Checked(bool isChecked = true) { _ctrl.Checked = isChecked; return this; }
    /// <summary>Sets raw Win32 flags.</summary>
    public ControlBuilder Flags(uint flags) { _ctrl.Flags = flags; return this; }
    /// <summary>Sets font face, size, and weight.</summary>
    public ControlBuilder Font(string faceName, ushort sizePt = 0, bool bold = false)
    {
        _ctrl.FontName = faceName;
        _ctrl.FontSize = sizePt;
        _ctrl.Bold = bold;
        return this;
    }
    /// <summary>Sets font size and optional bold flag.</summary>
    public ControlBuilder FontSize(ushort sizePt, bool bold = false) { _ctrl.FontSize = sizePt; _ctrl.Bold = bold; return this; }
    /// <summary>Sets bold styling.</summary>
    public ControlBuilder Bold(bool bold = true) { _ctrl.Bold = bold; return this; }
    /// <summary>Sets foreground RGB color (<c>0xRRGGBB</c>).</summary>
    public ControlBuilder Color(uint rgb) { _ctrl.Color = rgb; return this; }
    /// <summary>Sets background RGB color (<c>0xRRGGBB</c>).</summary>
    public ControlBuilder BgColor(uint rgb) { _ctrl.BgColor = rgb; return this; }
    /// <summary>Marks background transparent.</summary>
    public ControlBuilder BgTransparent(bool transparent = true) { _ctrl.BgTransparent = transparent; return this; }
    /// <summary>Sets input placeholder text.</summary>
    public ControlBuilder Placeholder(string text) { _ctrl.Placeholder = text; return this; }
    /// <summary>Sets tooltip text.</summary>
    public ControlBuilder Tooltip(string text) { _ctrl.Tooltip = text; return this; }
    /// <summary>Sets corner border radius.</summary>
    public ControlBuilder BorderRadius(ushort radius) { _ctrl.BorderRadius = radius; return this; }
    /// <summary>Sets border RGB color (<c>0xRRGGBB</c>).</summary>
    public ControlBuilder BorderColor(uint rgb) { _ctrl.BorderColor = rgb; return this; }
    /// <summary>Sets gradient target RGB color and angle.</summary>
    public ControlBuilder Gradient(uint toRgb, ushort angleDeg = 0) { _ctrl.GradientTo = toRgb; _ctrl.GradientAngle = angleDeg; return this; }
    /// <summary>Sets image source and fit mode.</summary>
    public ControlBuilder Src(string src, ImageFit fit = ImageFit.Contain) { _ctrl.Src = src; _ctrl.Fit = fit; return this; }
    /// <summary>Sets numeric range and initial value (slider/progress).</summary>
    public ControlBuilder Range(int min, int max, int value = 0) { _ctrl.Min = min; _ctrl.Max = max; _ctrl.Value = value; return this; }
    /// <summary>Sets initial numeric value.</summary>
    public ControlBuilder Value(int value) { _ctrl.Value = value; return this; }
    /// <summary>Enables indeterminate marquee progress mode.</summary>
    public ControlBuilder Marquee(bool marquee = true) { _ctrl.Marquee = marquee; return this; }
    /// <summary>Sets initial disabled state.</summary>
    public ControlBuilder Disabled(bool disabled = true) { _ctrl.Disabled = disabled; return this; }
    /// <summary>Sets initial hidden state.</summary>
    public ControlBuilder Hidden(bool hidden = true) { _ctrl.Hidden = hidden; return this; }
    /// <summary>Sets flex grow weight.</summary>
    public ControlBuilder Flex(ushort flex) { _ctrl.Flex = flex; return this; }
    /// <summary>Sets minimum width and height in DLUs.</summary>
    public ControlBuilder MinSize(short minWidth, short minHeight) { _ctrl.MinWidth = minWidth; _ctrl.MinHeight = minHeight; return this; }
    /// <summary>Sets maximum width and height in DLUs.</summary>
    public ControlBuilder MaxSize(short maxWidth, short maxHeight) { _ctrl.MaxWidth = maxWidth; _ctrl.MaxHeight = maxHeight; return this; }
    /// <summary>Sets grid column span.</summary>
    public ControlBuilder ColSpan(byte span) { _ctrl.ColSpan = span; return this; }
    /// <summary>Sets outer margin.</summary>
    public ControlBuilder Margin(SpecEdges edges) { _ctrl.Margin = edges; return this; }

    /// <summary>Registers a click handler, auto-synthesizing a unique <see cref="SpecFunction"/>.</summary>
    public ControlBuilder OnClick(Action<ScriptBuilder> handler)
    {
        _ctrl.OnClick = CallbackAction.FromFunction(_registry.RegisterGenerated($"ctrl_{_ctrl.Id}_onClick", handler));
        return this;
    }
    /// <summary>Binds a named click handler function.</summary>
    public ControlBuilder OnClick(string functionName) { _ctrl.OnClick = CallbackAction.FromFunction(functionName); return this; }
    /// <summary>Binds a portable <c>$script</c> click handler.</summary>
    public ControlBuilder OnClickScript(string code, IDictionary<string, object?>? bindings = null)
    {
        _ctrl.OnClick = CallbackAction.FromScript(new ScriptBlock(code, bindings));
        return this;
    }

    /// <summary>Registers a change handler, auto-synthesizing a unique <see cref="SpecFunction"/>.</summary>
    public ControlBuilder OnChange(Action<ScriptBuilder> handler)
    {
        _ctrl.OnChange = CallbackAction.FromFunction(_registry.RegisterGenerated($"ctrl_{_ctrl.Id}_onChange", handler));
        return this;
    }
    /// <summary>Binds a named change handler function.</summary>
    public ControlBuilder OnChange(string functionName) { _ctrl.OnChange = CallbackAction.FromFunction(functionName); return this; }
    /// <summary>Binds a portable <c>$script</c> change handler.</summary>
    public ControlBuilder OnChangeScript(string code, IDictionary<string, object?>? bindings = null)
    {
        _ctrl.OnChange = CallbackAction.FromScript(new ScriptBlock(code, bindings));
        return this;
    }
}

/// <summary>Fluent builder for an installer or uninstaller <see cref="SpecSection"/> (including nested groups).</summary>
public sealed class SectionBuilder
{
    private readonly SpecSection _section;
    private readonly FunctionRegistry _registry;

    internal SectionBuilder(SpecSection section, FunctionRegistry registry)
    {
        _section = section;
        _registry = registry;
    }

    /// <summary>Sets the section identifier.</summary>
    public SectionBuilder Id(string id) { _section.Id = id; return this; }
    /// <summary>Sets the component description/tooltip.</summary>
    public SectionBuilder Description(string description) { _section.Description = description; return this; }
    /// <summary>Sets whether this section is selected by default.</summary>
    public SectionBuilder Selected(bool selected = true) { _section.Selected = selected; return this; }
    /// <summary>Marks this section as optional (deselected by default when <paramref name="optional"/> is <c>true</c>).</summary>
    public SectionBuilder Optional(bool optional = true) { _section.Selected = !optional; return this; }
    /// <summary>Marks this section as read-only (always installed).</summary>
    public SectionBuilder ReadOnly(bool readOnly = true) { _section.ReadOnly = readOnly; return this; }
    /// <summary>Displays the section name in bold.</summary>
    public SectionBuilder Bold(bool bold = true) { _section.Bold = bold; return this; }
    /// <summary>Hides the section from the component tree.</summary>
    public SectionBuilder Hidden(bool hidden = true) { _section.Hidden = hidden; return this; }
    /// <summary>Expands a section group by default.</summary>
    public SectionBuilder Expanded(bool expanded = true) { _section.Expanded = expanded; return this; }
    /// <summary>Adds extra estimated size in KiB.</summary>
    public SectionBuilder ExtraSizeKb(long kb) { _section.ExtraSizeKb = kb; return this; }
    /// <summary>Associates this section with one-based install type indices (<c>1..=32</c>).</summary>
    public SectionBuilder InstallTypes(params int[] indices)
    {
        foreach (var index in indices)
        {
            if (index is < 1 or > 32)
            {
                throw new ArgumentOutOfRangeException(nameof(indices), index, "Install type index must be 1..=32 (1-based).");
            }
            _section.InstallTypes.Add(index);
        }
        return this;
    }

    /// <summary>Adds a nested child section and marks this section as a group.</summary>
    public SectionBuilder Child(string name, Action<SectionBuilder> configure)
    {
        _section.Group = true;
        var child = new SpecSection { Name = name };
        configure(new SectionBuilder(child, _registry));
        _section.Children.Add(child);
        return this;
    }

    /// <summary>Adds a host file to be packaged.</summary>
    public SectionBuilder File(
        string source,
        string dest,
        OverwriteMode overwrite = OverwriteMode.On,
        bool reserve = false,
        bool noCompress = false,
        uint? compressLevel = null,
        uint? attributes = null)
    {
        _section.Files.Add(new FileEntrySpec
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

    /// <summary>Adds an inline UTF-8 text file (<c>inlineText</c>).</summary>
    public SectionBuilder FileText(
        string text,
        string dest,
        OverwriteMode overwrite = OverwriteMode.On,
        bool reserve = false,
        bool noCompress = false)
    {
        _section.Files.Add(new FileEntrySpec
        {
            InlineText = text,
            Dest = dest,
            Overwrite = overwrite,
            Reserve = reserve,
            NoCompress = noCompress,
        });
        return this;
    }

    /// <summary>Adds an inline binary file (<c>inlineBytes</c>).</summary>
    public SectionBuilder FileBytes(
        byte[] bytes,
        string dest,
        OverwriteMode overwrite = OverwriteMode.On,
        bool reserve = false,
        bool noCompress = false)
    {
        _section.Files.Add(new FileEntrySpec
        {
            InlineBytes = bytes,
            Dest = dest,
            Overwrite = overwrite,
            Reserve = reserve,
            NoCompress = noCompress,
        });
        return this;
    }

    /// <summary>Adds a base64-encoded inline binary file (<c>inlineBase64</c>).</summary>
    public SectionBuilder FileBase64(
        string base64Data,
        string dest,
        OverwriteMode overwrite = OverwriteMode.On,
        bool reserve = false,
        bool noCompress = false)
    {
        _section.Files.Add(new FileEntrySpec
        {
            InlineBase64 = base64Data,
            Dest = dest,
            Overwrite = overwrite,
            Reserve = reserve,
            NoCompress = noCompress,
        });
        return this;
    }

    /// <summary>Adds a recursive file glob.</summary>
    public SectionBuilder FilesGlob(
        string baseDir,
        IEnumerable<string> include,
        string destDir = "$INSTDIR",
        IEnumerable<string>? exclude = null,
        bool preserveStructure = true,
        bool failIfEmpty = true,
        OverwriteMode overwrite = OverwriteMode.On)
    {
        _section.FilesGlob.Add(new FileGlobSpec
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

    /// <summary>Adds a directory to create.</summary>
    public SectionBuilder Dir(string path) { _section.Dirs.Add(path); return this; }

    /// <summary>Adds a <c>REG_SZ</c> registry entry.</summary>
    public SectionBuilder RegStr(RegRoot root, string subkey, string name, string value, bool removeOnUninstall = true) =>
        AddReg(root, subkey, name, RegValueKind.Sz, value, removeOnUninstall);

    /// <summary>Adds a <c>REG_DWORD</c> registry entry.</summary>
    public SectionBuilder RegDword(RegRoot root, string subkey, string name, uint value, bool removeOnUninstall = true) =>
        AddReg(root, subkey, name, RegValueKind.Dword, value.ToString(System.Globalization.CultureInfo.InvariantCulture), removeOnUninstall);

    /// <summary>Adds an arbitrary registry entry.</summary>
    public SectionBuilder Reg(RegRoot root, string subkey, string name, RegValueKind kind, string value, bool removeOnUninstall = true) =>
        AddReg(root, subkey, name, kind, value, removeOnUninstall);

    /// <summary>Adds an INI file entry.</summary>
    public SectionBuilder IniStr(string file, string section, string key, string value, bool removeOnUninstall = true)
    {
        _section.Ini.Add(new IniEntrySpec
        {
            File = file,
            Section = section,
            Key = key,
            Value = value,
            RemoveOnUninstall = removeOnUninstall,
        });
        return this;
    }

    /// <summary>Adds a Windows shell shortcut.</summary>
    public SectionBuilder Shortcut(
        string link,
        string target,
        string? parameters = null,
        string? description = null,
        string? iconFile = null,
        ushort iconIndex = 0,
        ShowWindowCmd? showCmd = null,
        bool removeOnUninstall = true)
    {
        _section.Shortcuts.Add(new ShortcutSpec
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

    /// <summary>Adds a PATH environment variable entry.</summary>
    public SectionBuilder EnvPath(
        string dir,
        EnvScope scope = EnvScope.User,
        string name = "PATH",
        bool prepend = false,
        bool removeOnUninstall = true)
    {
        _section.EnvVars.Add(new EnvVarSpec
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

    /// <summary>Sets a plain environment variable.</summary>
    public SectionBuilder EnvVar(string name, string value, EnvScope scope = EnvScope.User, bool removeOnUninstall = true)
    {
        _section.EnvVars.Add(new EnvVarSpec
        {
            Scope = scope,
            Name = name,
            Value = value,
            RemoveOnUninstall = removeOnUninstall,
        });
        return this;
    }

    /// <summary>Appends strongly-typed VM statements to this section.</summary>
    public SectionBuilder Run(Action<ScriptBuilder> configure)
    {
        var sb = new ScriptBuilder(_registry);
        configure(sb);
        if (_section.Steps.Count == 0 && _section.Run is null && sb.SingleScript is not null)
        {
            _section.Run = sb.SingleScript;
            return this;
        }
        _section.Steps.AddRange(sb.Build());
        return this;
    }

    /// <summary>Appends a portable <c>$script</c> block to this section.</summary>
    public SectionBuilder RunScript(
        string code,
        IDictionary<string, object?>? bindings = null,
        IEnumerable<string>? parameters = null)
    {
        var block = new ScriptBlock(code, bindings, parameters);
        if (_section.Steps.Count == 0 && _section.Run is null)
        {
            _section.Run = block;
            return this;
        }
        string fnName = _registry.RegisterGeneratedScript("sec_script", block);
        _section.Steps.Add(new ScriptBuilder(_registry).Call(fnName).Build()[0]);
        return this;
    }

    private SectionBuilder AddReg(RegRoot root, string subkey, string name, RegValueKind kind, string value, bool removeOnUninstall)
    {
        _section.Registry.Add(new RegEntrySpec
        {
            Root = root,
            Subkey = subkey,
            Name = name,
            Kind = kind,
            Value = value,
            RemoveOnUninstall = removeOnUninstall,
        });
        return this;
    }
}

/// <summary>Fluent builder for <see cref="UpgradeSpec"/>.</summary>
public sealed class UpgradeBuilder
{
    private readonly UpgradeSpec _spec;
    internal UpgradeBuilder(UpgradeSpec spec) { _spec = spec; }

    /// <summary>Sets upgrade mode.</summary>
    public UpgradeBuilder Mode(UpgradeMode mode) { _spec.Mode = mode; return this; }
    /// <summary>Sets upgrade failure policy.</summary>
    public UpgradeBuilder OnFailure(UpgradeFailurePolicy policy) { _spec.OnFailure = policy; return this; }
    /// <summary>Enables or disables publisher signature verification.</summary>
    public UpgradeBuilder VerifyPublisher(bool verify = true) { _spec.VerifyPublisher = verify; return this; }
    /// <summary>Adds authorized signer SPKI hashes / thumbprints.</summary>
    public UpgradeBuilder AuthorizedKeys(params string[] keys) { _spec.AuthorizedKeys.AddRange(keys); return this; }
    /// <summary>Allows downgrading to older versions.</summary>
    public UpgradeBuilder AllowDowngrade(bool allow = true) { _spec.AllowDowngrade = allow; return this; }
    /// <summary>Sets minimum upgradeable version.</summary>
    public UpgradeBuilder MinUpgradeVersion(string version) { _spec.MinUpgradeVersion = version; return this; }
    /// <summary>Sets legacy migration policy.</summary>
    public UpgradeBuilder LegacyMigration(LegacyMigrationPolicy policy) { _spec.LegacyMigration = policy; return this; }
    /// <summary>Sets target executable for publisher signature verification.</summary>
    public UpgradeBuilder VerifyTarget(string path) { _spec.VerifyTarget = path; return this; }
    /// <summary>Adds process image names to close before upgrading.</summary>
    public UpgradeBuilder CloseProcesses(params string[] names) { _spec.CloseProcesses.AddRange(names); return this; }
    /// <summary>Overrides registry root and subkey for upgrade detection.</summary>
    public UpgradeBuilder Registry(RegRoot root, string subkey) { _spec.RegistryRoot = root; _spec.RegistryKey = subkey; return this; }
    /// <summary>Sets custom prompt message on upgrade failure.</summary>
    public UpgradeBuilder FailurePrompt(string prompt) { _spec.FailurePrompt = prompt; return this; }
    /// <summary>Sets graceful process close timeout in milliseconds.</summary>
    public UpgradeBuilder ProcessCloseTimeoutMs(uint ms) { _spec.ProcessCloseTimeoutMs = ms; return this; }
}

/// <summary>Fluent builder for <see cref="ArpSpec"/> (Add/Remove Programs).</summary>
public sealed class ArpBuilder
{
    private readonly ArpSpec _spec;
    internal ArpBuilder(ArpSpec spec) { _spec = spec; }

    /// <summary>Enables or disables ARP registration.</summary>
    public ArpBuilder Enabled(bool enabled = true) { _spec.Enabled = enabled; return this; }
    /// <summary>Overrides ARP registry root and subkey.</summary>
    public ArpBuilder Registry(RegRoot root, string key) { _spec.RegistryRoot = root; _spec.RegistryKey = key; return this; }
    /// <summary>Sets display name.</summary>
    public ArpBuilder DisplayName(string value) { _spec.DisplayName = value; return this; }
    /// <summary>Sets display version.</summary>
    public ArpBuilder DisplayVersion(string value) { _spec.DisplayVersion = value; return this; }
    /// <summary>Sets publisher name.</summary>
    public ArpBuilder Publisher(string value) { _spec.Publisher = value; return this; }
    /// <summary>Sets display icon path.</summary>
    public ArpBuilder DisplayIcon(string value) { _spec.DisplayIcon = value; return this; }
    /// <summary>Sets install location.</summary>
    public ArpBuilder InstallLocation(string value) { _spec.InstallLocation = value; return this; }
    /// <summary>Sets interactive uninstall command.</summary>
    public ArpBuilder UninstallString(string value) { _spec.UninstallString = value; return this; }
    /// <summary>Sets silent uninstall command.</summary>
    public ArpBuilder QuietUninstallString(string value) { _spec.QuietUninstallString = value; return this; }
    /// <summary>Sets info URL.</summary>
    public ArpBuilder UrlInfoAbout(string value) { _spec.UrlInfoAbout = value; return this; }
    /// <summary>Sets help URL.</summary>
    public ArpBuilder HelpLink(string value) { _spec.HelpLink = value; return this; }
    /// <summary>Sets update info URL.</summary>
    public ArpBuilder UrlUpdateInfo(string value) { _spec.UrlUpdateInfo = value; return this; }
    /// <summary>Sets contact text.</summary>
    public ArpBuilder Contact(string value) { _spec.Contact = value; return this; }
    /// <summary>Sets comments text.</summary>
    public ArpBuilder Comments(string value) { _spec.Comments = value; return this; }
    /// <summary>Sets estimated size in KiB.</summary>
    public ArpBuilder EstimatedSizeKb(ulong kb) { _spec.EstimatedSizeKb = kb; return this; }
    /// <summary>Sets <c>NoModify</c> flag.</summary>
    public ArpBuilder NoModify(bool value = true) { _spec.NoModify = value; return this; }
    /// <summary>Sets <c>NoRepair</c> flag.</summary>
    public ArpBuilder NoRepair(bool value = true) { _spec.NoRepair = value; return this; }
}

/// <summary>Fluent builder for <see cref="UninstallSpec"/>.</summary>
public sealed class UninstallBuilder
{
    private readonly UninstallSpec _spec;
    private readonly FunctionRegistry _registry;

    internal UninstallBuilder(UninstallSpec spec, FunctionRegistry registry)
    {
        _spec = spec;
        _registry = registry;
    }

    /// <summary>Enables or disables emitting an uninstaller.</summary>
    public UninstallBuilder Enabled(bool enabled = true) { _spec.Enabled = enabled; return this; }
    /// <summary>Enables or disables automatic uninstall tracking.</summary>
    public UninstallBuilder AutoUninstall(bool auto = true) { _spec.AutoUninstall = auto; return this; }
    /// <summary>Sets the uninstaller filename (relative to <c>$INSTDIR</c>).</summary>
    public UninstallBuilder Filename(string filename) { _spec.Filename = filename; return this; }
    /// <summary>Sets the uninstaller payload mode.</summary>
    public UninstallBuilder Payload(UninstallerPayloadMode mode) { _spec.Payload = mode; return this; }
    /// <summary>Sets whether <c>$INSTDIR</c> is deleted when empty after uninstall.</summary>
    public UninstallBuilder DeleteInstallDir(bool delete = true) { _spec.DeleteInstallDir = delete; return this; }

    /// <summary>Appends strongly-typed VM statements to the uninstaller.</summary>
    public UninstallBuilder Run(Action<ScriptBuilder> configure)
    {
        var sb = new ScriptBuilder(_registry);
        configure(sb);
        if (_spec.Steps.Count == 0 && _spec.Run is null && sb.SingleScript is not null)
        {
            _spec.Run = sb.SingleScript;
            return this;
        }
        _spec.Steps.AddRange(sb.Build());
        return this;
    }

    /// <summary>Appends a portable <c>$script</c> block to the uninstaller.</summary>
    public UninstallBuilder RunScript(
        string code,
        IDictionary<string, object?>? bindings = null,
        IEnumerable<string>? parameters = null)
    {
        var block = new ScriptBlock(code, bindings, parameters);
        if (_spec.Steps.Count == 0 && _spec.Run is null)
        {
            _spec.Run = block;
            return this;
        }
        string fnName = _registry.RegisterGeneratedScript("uninst_script", block);
        _spec.Steps.Add(new ScriptBuilder(_registry).Call(fnName).Build()[0]);
        return this;
    }

    /// <summary>Adds an uninstaller section.</summary>
    public UninstallBuilder Section(string name, Action<SectionBuilder> configure)
    {
        var sec = new SpecSection { Name = name };
        configure(new SectionBuilder(sec, _registry));
        _spec.Sections.Add(sec);
        return this;
    }

    /// <summary>Adds an uninstaller wizard page.</summary>
    public UninstallBuilder Page(PageKind kind, Action<ScreenBuilder>? configure = null)
    {
        var page = new SpecPage { Kind = kind };
        if (configure is not null) configure(new ScreenBuilder(page, _registry));
        _spec.Pages.Add(page);
        return this;
    }
}

/// <summary>Fluent builder for <see cref="SpecLanguage"/>.</summary>
public sealed class LanguageBuilder
{
    private readonly SpecLanguage _spec;
    internal LanguageBuilder(SpecLanguage spec) { _spec = spec; }

    /// <summary>Sets the display name.</summary>
    public LanguageBuilder Name(string name) { _spec.Name = name; return this; }
    /// <summary>Sets font override.</summary>
    public LanguageBuilder Font(string fontName, uint? fontSize = null)
    {
        _spec.FontName = fontName;
        _spec.FontSize = fontSize;
        return this;
    }
    /// <summary>Marks this language as right-to-left.</summary>
    public LanguageBuilder Rtl(bool rtl = true) { _spec.Rtl = rtl; return this; }
    /// <summary>Sets external language pack file path.</summary>
    public LanguageBuilder File(string path) { _spec.File = path; return this; }
    /// <summary>Sets a localized string override.</summary>
    public LanguageBuilder String(string key, string value) { _spec.Strings[key] = value; return this; }
}

/// <summary>Fluent builder for <see cref="SpecCallbacks"/>.</summary>
public sealed class CallbacksBuilder
{
    private readonly SpecCallbacks _callbacks;
    private readonly FunctionRegistry _registry;

    internal CallbacksBuilder(SpecCallbacks callbacks, FunctionRegistry registry)
    {
        _callbacks = callbacks;
        _registry = registry;
    }

    private CallbacksBuilder Set(Action<CallbackAction> assign, Action<ScriptBuilder> configure)
    {
        var sb = new ScriptBuilder(_registry);
        configure(sb);
        assign(sb.ToCallbackAction());
        return this;
    }

    /// <summary>Sets <c>onInit</c>.</summary>
    public CallbacksBuilder OnInit(Action<ScriptBuilder> handler) => Set(v => _callbacks.OnInit = v, handler);
    /// <summary>Sets <c>onInit</c> to a named function.</summary>
    public CallbacksBuilder OnInit(string functionName) { _callbacks.OnInit = CallbackAction.FromFunction(functionName); return this; }
    /// <summary>Sets <c>onInit</c> to a portable <c>$script</c> block.</summary>
    public CallbacksBuilder OnInitScript(string code, IDictionary<string, object?>? bindings = null) { _callbacks.OnInit = CallbackAction.FromScript(new ScriptBlock(code, bindings)); return this; }

    /// <summary>Sets <c>onInstSuccess</c>.</summary>
    public CallbacksBuilder OnInstSuccess(Action<ScriptBuilder> handler) => Set(v => _callbacks.OnInstSuccess = v, handler);
    /// <summary>Sets <c>onInstSuccess</c> to a named function.</summary>
    public CallbacksBuilder OnInstSuccess(string functionName) { _callbacks.OnInstSuccess = CallbackAction.FromFunction(functionName); return this; }
    /// <summary>Sets <c>onInstSuccess</c> to a portable <c>$script</c> block.</summary>
    public CallbacksBuilder OnInstSuccessScript(string code, IDictionary<string, object?>? bindings = null) { _callbacks.OnInstSuccess = CallbackAction.FromScript(new ScriptBlock(code, bindings)); return this; }

    /// <summary>Sets <c>onInstFailed</c>.</summary>
    public CallbacksBuilder OnInstFailed(Action<ScriptBuilder> handler) => Set(v => _callbacks.OnInstFailed = v, handler);
    /// <summary>Sets <c>onInstFailed</c> to a named function.</summary>
    public CallbacksBuilder OnInstFailed(string functionName) { _callbacks.OnInstFailed = CallbackAction.FromFunction(functionName); return this; }
    /// <summary>Sets <c>onInstFailed</c> to a portable <c>$script</c> block.</summary>
    public CallbacksBuilder OnInstFailedScript(string code, IDictionary<string, object?>? bindings = null) { _callbacks.OnInstFailed = CallbackAction.FromScript(new ScriptBlock(code, bindings)); return this; }

    /// <summary>Sets <c>onUserAbort</c>.</summary>
    public CallbacksBuilder OnUserAbort(Action<ScriptBuilder> handler) => Set(v => _callbacks.OnUserAbort = v, handler);
    /// <summary>Sets <c>onUserAbort</c> to a named function.</summary>
    public CallbacksBuilder OnUserAbort(string functionName) { _callbacks.OnUserAbort = CallbackAction.FromFunction(functionName); return this; }
    /// <summary>Sets <c>onUserAbort</c> to a portable <c>$script</c> block.</summary>
    public CallbacksBuilder OnUserAbortScript(string code, IDictionary<string, object?>? bindings = null) { _callbacks.OnUserAbort = CallbackAction.FromScript(new ScriptBlock(code, bindings)); return this; }

    /// <summary>Sets <c>onGuiInit</c>.</summary>
    public CallbacksBuilder OnGuiInit(Action<ScriptBuilder> handler) => Set(v => _callbacks.OnGuiInit = v, handler);
    /// <summary>Sets <c>onGuiInit</c> to a named function.</summary>
    public CallbacksBuilder OnGuiInit(string functionName) { _callbacks.OnGuiInit = CallbackAction.FromFunction(functionName); return this; }
    /// <summary>Sets <c>onGuiInit</c> to a portable <c>$script</c> block.</summary>
    public CallbacksBuilder OnGuiInitScript(string code, IDictionary<string, object?>? bindings = null) { _callbacks.OnGuiInit = CallbackAction.FromScript(new ScriptBlock(code, bindings)); return this; }

    /// <summary>Sets <c>onGuiEnd</c>.</summary>
    public CallbacksBuilder OnGuiEnd(Action<ScriptBuilder> handler) => Set(v => _callbacks.OnGuiEnd = v, handler);
    /// <summary>Sets <c>onGuiEnd</c> to a named function.</summary>
    public CallbacksBuilder OnGuiEnd(string functionName) { _callbacks.OnGuiEnd = CallbackAction.FromFunction(functionName); return this; }
    /// <summary>Sets <c>onGuiEnd</c> to a portable <c>$script</c> block.</summary>
    public CallbacksBuilder OnGuiEndScript(string code, IDictionary<string, object?>? bindings = null) { _callbacks.OnGuiEnd = CallbackAction.FromScript(new ScriptBlock(code, bindings)); return this; }

    /// <summary>Sets <c>onMouseOverSection</c>.</summary>
    public CallbacksBuilder OnMouseOverSection(Action<ScriptBuilder> handler) => Set(v => _callbacks.OnMouseOverSection = v, handler);
    /// <summary>Sets <c>onMouseOverSection</c> to a named function.</summary>
    public CallbacksBuilder OnMouseOverSection(string functionName) { _callbacks.OnMouseOverSection = CallbackAction.FromFunction(functionName); return this; }
    /// <summary>Sets <c>onMouseOverSection</c> to a portable <c>$script</c> block.</summary>
    public CallbacksBuilder OnMouseOverSectionScript(string code, IDictionary<string, object?>? bindings = null) { _callbacks.OnMouseOverSection = CallbackAction.FromScript(new ScriptBlock(code, bindings)); return this; }

    /// <summary>Sets <c>onVerifyInstDir</c>.</summary>
    public CallbacksBuilder OnVerifyInstDir(Action<ScriptBuilder> handler) => Set(v => _callbacks.OnVerifyInstDir = v, handler);
    /// <summary>Sets <c>onVerifyInstDir</c> to a named function.</summary>
    public CallbacksBuilder OnVerifyInstDir(string functionName) { _callbacks.OnVerifyInstDir = CallbackAction.FromFunction(functionName); return this; }
    /// <summary>Sets <c>onVerifyInstDir</c> to a portable <c>$script</c> block.</summary>
    public CallbacksBuilder OnVerifyInstDirScript(string code, IDictionary<string, object?>? bindings = null) { _callbacks.OnVerifyInstDir = CallbackAction.FromScript(new ScriptBlock(code, bindings)); return this; }

    /// <summary>Sets <c>onSelChange</c>.</summary>
    public CallbacksBuilder OnSelChange(Action<ScriptBuilder> handler) => Set(v => _callbacks.OnSelChange = v, handler);
    /// <summary>Sets <c>onSelChange</c> to a named function.</summary>
    public CallbacksBuilder OnSelChange(string functionName) { _callbacks.OnSelChange = CallbackAction.FromFunction(functionName); return this; }
    /// <summary>Sets <c>onSelChange</c> to a portable <c>$script</c> block.</summary>
    public CallbacksBuilder OnSelChangeScript(string code, IDictionary<string, object?>? bindings = null) { _callbacks.OnSelChange = CallbackAction.FromScript(new ScriptBlock(code, bindings)); return this; }

    /// <summary>Sets <c>onRebootFailed</c>.</summary>
    public CallbacksBuilder OnRebootFailed(Action<ScriptBuilder> handler) => Set(v => _callbacks.OnRebootFailed = v, handler);
    /// <summary>Sets <c>onRebootFailed</c> to a named function.</summary>
    public CallbacksBuilder OnRebootFailed(string functionName) { _callbacks.OnRebootFailed = CallbackAction.FromFunction(functionName); return this; }
    /// <summary>Sets <c>onRebootFailed</c> to a portable <c>$script</c> block.</summary>
    public CallbacksBuilder OnRebootFailedScript(string code, IDictionary<string, object?>? bindings = null) { _callbacks.OnRebootFailed = CallbackAction.FromScript(new ScriptBlock(code, bindings)); return this; }
}

package dev.rsis.sdk

@DslMarker
annotation class RsisDsl

/**
 * Top-level entry point for authoring an RSIS [InstallerSpec] in idiomatic Kotlin.
 */
fun rsisInstaller(name: String, block: InstallerBuilder.() -> Unit): InstallerSpec =
    InstallerBuilder(name).apply(block).build()

@RsisDsl
class CompressionBuilder {
    var codec: CompressionCodec = CompressionCodec.ZSTD
    var solid: Boolean = false
    var mode: CompressMode = CompressMode.AUTO
    var level: Int? = null
    var dictSizeMb: Int = 8
    var datablockOptimize: Boolean = true

    fun build(): CompressionSpec = CompressionSpec(
        codec = codec,
        solid = solid,
        mode = mode,
        level = level,
        dictSizeMb = dictSizeMb,
        datablockOptimize = datablockOptimize
    )
}

@RsisDsl
class VersionInfoBuilder {
    var productVersion: String? = null
    var fileVersion: String? = null
    var fileDescription: String? = null
    var companyName: String? = null
    var legalCopyright: String? = null
    var originalFilename: String? = null
    var productName: String? = null
    var comments: String? = null
    private val extraKeys = linkedMapOf<String, String>()

    fun extraKey(key: String, value: String) {
        extraKeys[key] = value
    }

    fun build(): VersionInfoSpec = VersionInfoSpec(
        productVersion = productVersion,
        fileVersion = fileVersion,
        fileDescription = fileDescription,
        companyName = companyName,
        legalCopyright = legalCopyright,
        originalFilename = originalFilename,
        productName = productName,
        comments = comments,
        extraKeys = LinkedHashMap(extraKeys)
    )
}

@RsisDsl
class BrandingBuilder {
    var text: String? = null
    var trim: BrandingTrim = BrandingTrim.NONE
    private val images = mutableListOf<BrandingImageSpec>()

    fun image(position: BrandingPosition, size: Int, padding: Int? = null, dialogUnits: Boolean = false) {
        images.add(BrandingImageSpec(position, size, padding, dialogUnits))
    }

    fun build(): BrandingSpec = BrandingSpec(text, trim, images.toList())
}

@RsisDsl
class PeBuilder {
    var requestExecutionLevel: ExecutionLevel = ExecutionLevel.ADMIN
    var xpStyle: Boolean = true
    var dpiAware: DpiAware = DpiAware.NOT_SET
    var dpiAwareness: String? = null
    var longPathAware: LongPathAware = LongPathAware.NOT_SET
    var supportedOs: SupportedOsSpec = SupportedOsSpec.Default
    var maxVersionTested: String? = null
    var gdiScaling: Boolean = false
    var disableWindowFiltering: Boolean = false
    var segmentHeap: Boolean = false
    var activeCodePage: String? = null
    var icon: String? = null
    var uninstallIcon: String? = null
    var crcCheck: CrcCheck = CrcCheck.ON
    var allowSkipFiles: Boolean = true
    var dllCharacteristicsAdd: Int = 0
    var dllCharacteristicsRemove: Int = 0
    var subsystemVersion: Pair<Int, Int>? = null
    private val manifestAppends = mutableListOf<ManifestAppendSpec>()
    private val extraIcons = mutableListOf<ExtraIconSpec>()
    private var versionInfoBuilder: VersionInfoBuilder? = null
    private var brandingBuilder: BrandingBuilder? = null

    fun manifestAppend(xpath: String, xml: String) {
        manifestAppends.add(ManifestAppendSpec(xpath, xml))
    }

    fun extraIcon(resourceId: Int, path: String, langId: Int? = null) {
        extraIcons.add(ExtraIconSpec(resourceId, path, langId))
    }

    fun versionInfo(block: VersionInfoBuilder.() -> Unit) {
        val b = versionInfoBuilder ?: VersionInfoBuilder().also { versionInfoBuilder = it }
        b.apply(block)
    }

    fun branding(block: BrandingBuilder.() -> Unit) {
        val b = brandingBuilder ?: BrandingBuilder().also { brandingBuilder = it }
        b.apply(block)
    }

    fun build(): PeSpec = PeSpec(
        requestExecutionLevel = requestExecutionLevel,
        xpStyle = xpStyle,
        dpiAware = dpiAware,
        dpiAwareness = dpiAwareness,
        longPathAware = longPathAware,
        supportedOs = supportedOs,
        maxVersionTested = maxVersionTested,
        gdiScaling = gdiScaling,
        disableWindowFiltering = disableWindowFiltering,
        segmentHeap = segmentHeap,
        activeCodePage = activeCodePage,
        customManifestAppends = manifestAppends.toList(),
        versionInfo = versionInfoBuilder?.build(),
        icon = icon,
        uninstallIcon = uninstallIcon,
        extraIcons = extraIcons.toList(),
        branding = brandingBuilder?.build(),
        crcCheck = crcCheck,
        allowSkipFiles = allowSkipFiles,
        dllCharacteristicsAdd = dllCharacteristicsAdd,
        dllCharacteristicsRemove = dllCharacteristicsRemove,
        subsystemVersion = subsystemVersion
    )
}

@RsisDsl
class WelcomeBuilder {
    var title: String? = null
    var text: String? = null
    var nextButtonText: String? = null

    fun build(): WelcomePageSpec = WelcomePageSpec(title, text, nextButtonText)
}

@RsisDsl
class LicenseBuilder {
    var file: String? = null
    var text: String? = null
    var rtf: String? = null
    var langString: String? = null
    var forceSelection: LicenseForceSelectionSpec = LicenseForceSelectionSpec.Off
    var headerText: String? = null
    var buttonText: String? = null

    fun build(): LicensePageSpec = LicensePageSpec(
        file = file,
        text = text,
        rtf = rtf,
        langString = langString,
        forceSelection = forceSelection,
        headerText = headerText,
        buttonText = buttonText
    )
}

@RsisDsl
class StartMenuBuilder {
    var defaultFolder: String? = null
    var registryRoot: RegRoot? = null
    var registryKey: String? = null
    var registryValue: String? = null
    var disableCheckbox: Boolean = false
    var varName: String? = null

    fun build(): StartMenuSpec = StartMenuSpec(
        defaultFolder = defaultFolder,
        registryRoot = registryRoot,
        registryKey = registryKey,
        registryValue = registryValue,
        disableCheckbox = disableCheckbox,
        varName = varName
    )
}

@RsisDsl
class FinishBuilder {
    var title: String? = null
    var text: String? = null
    var run: String? = null
    var runParameters: String? = null
    var runText: String? = null
    var runChecked: Boolean = true
    var showReadme: String? = null
    var showReadmeText: String? = null
    var showReadmeChecked: Boolean = false
    var linkText: String? = null
    var linkLocation: String? = null
    var rebootSupport: Boolean = false

    fun build(): FinishPageSpec = FinishPageSpec(
        title = title,
        text = text,
        run = run,
        runParameters = runParameters,
        runText = runText,
        runChecked = runChecked,
        showReadme = showReadme,
        showReadmeText = showReadmeText,
        showReadmeChecked = showReadmeChecked,
        linkText = linkText,
        linkLocation = linkLocation,
        rebootSupport = rebootSupport
    )
}

@RsisDsl
class ControlBuilder(
    private val id: String,
    private val kind: CustomControlKind,
    private val registry: FunctionRegistry,
    private val isUninstall: Boolean
) {
    var x: Int = 0
    var y: Int = 0
    var width: Int = 0
    var height: Int = 0
    var text: String = ""
    var bindVar: String? = null
    var options: MutableList<String> = mutableListOf()
    var checked: Boolean = false
    var flags: Long = 0
    var fontName: String? = null
    var fontSize: Int = 0
    var bold: Boolean = false
    var color: Long? = null
    var bgColor: Long? = null
    var bgTransparent: Boolean = false
    var placeholder: String? = null
    var tooltip: String? = null
    var borderRadius: Int = 0
    var borderColor: Long? = null
    var gradientTo: Long? = null
    var gradientAngle: Int = 0
    var src: String? = null
    var fit: ImageFit = ImageFit.CONTAIN
    var value: Int = 0
    var min: Int = 0
    var max: Int = 0
    var marquee: Boolean = false
    var disabled: Boolean = false
    var hidden: Boolean = false
    var flex: Int = 0
    var minWidth: Int = 0
    var minHeight: Int = 0
    var maxWidth: Int = 0
    var maxHeight: Int = 0
    var colSpan: Int = 0
    var margin: Edges? = null
    private var onChangeHandler: CallbackHandler? = null
    private var onClickHandler: CallbackHandler? = null

    fun onChange(funcName: String) {
        onChangeHandler = CallbackHandler.FunctionRef(funcName)
    }

    fun onChange(body: ScriptBody) {
        onChangeHandler = CallbackHandler.Inline(body)
    }

    fun onChange(block: ScriptBuilder.() -> Unit) {
        onChangeHandler = CallbackHandler.Inline(
            ScriptBody.Statements(ScriptBuilder(registry, isUninstall).apply(block).build())
        )
    }

    fun onClick(funcName: String) {
        onClickHandler = CallbackHandler.FunctionRef(funcName)
    }

    fun onClick(body: ScriptBody) {
        onClickHandler = CallbackHandler.Inline(body)
    }

    fun onClick(block: ScriptBuilder.() -> Unit) {
        onClickHandler = CallbackHandler.Inline(
            ScriptBody.Statements(ScriptBuilder(registry, isUninstall).apply(block).build())
        )
    }

    fun build(): CustomControlSpec = CustomControlSpec(
        id = id,
        kind = kind,
        x = x,
        y = y,
        width = width,
        height = height,
        text = text,
        bindVar = bindVar,
        options = options.toList(),
        checked = checked,
        flags = flags,
        onChange = onChangeHandler,
        onClick = onClickHandler,
        fontName = fontName,
        fontSize = fontSize,
        bold = bold,
        color = color,
        bgColor = bgColor,
        bgTransparent = bgTransparent,
        placeholder = placeholder,
        tooltip = tooltip,
        borderRadius = borderRadius,
        borderColor = borderColor,
        gradientTo = gradientTo,
        gradientAngle = gradientAngle,
        src = src,
        fit = fit,
        value = value,
        min = min,
        max = max,
        marquee = marquee,
        disabled = disabled,
        hidden = hidden,
        flex = flex,
        minWidth = minWidth,
        minHeight = minHeight,
        maxWidth = maxWidth,
        maxHeight = maxHeight,
        colSpan = colSpan,
        margin = margin
    )
}

@RsisDsl
class LayoutContainerBuilder(
    private val type: LayoutContainerKind,
    private val registry: FunctionRegistry,
    private val isUninstall: Boolean,
    var id: String? = null,
    var gap: Int = 0,
    var padding: Edges? = null,
    var margin: Edges? = null,
    var align: LayoutAlign = LayoutAlign.STRETCH,
    var justify: LayoutJustify = LayoutJustify.START,
    var columns: Int = 0,
    var flex: Int = 0,
    var width: Int = 0,
    var height: Int = 0,
    var minWidth: Int = 0,
    var minHeight: Int = 0,
    var maxWidth: Int = 0,
    var maxHeight: Int = 0,
    var colSpan: Int = 0,
    var bgColor: Long? = null,
    var borderColor: Long? = null,
    var borderRadius: Int = 0,
    var gradientTo: Long? = null,
    var gradientAngle: Int = 0
) {
    private val children = mutableListOf<LayoutNode>()

    fun child(node: LayoutNode) {
        children.add(node)
    }

    private fun addContainer(
        kind: LayoutContainerKind,
        id: String? = null,
        gap: Int = 0,
        padding: Edges? = null,
        margin: Edges? = null,
        align: LayoutAlign = LayoutAlign.STRETCH,
        justify: LayoutJustify = LayoutJustify.START,
        columns: Int = 0,
        flex: Int = 0,
        width: Int = 0,
        height: Int = 0,
        minWidth: Int = 0,
        minHeight: Int = 0,
        maxWidth: Int = 0,
        maxHeight: Int = 0,
        colSpan: Int = 0,
        bgColor: Long? = null,
        borderColor: Long? = null,
        borderRadius: Int = 0,
        gradientTo: Long? = null,
        gradientAngle: Int = 0,
        block: LayoutContainerBuilder.() -> Unit = {}
    ): LayoutContainer {
        val node = LayoutContainerBuilder(
            kind, registry, isUninstall, id, gap, padding, margin, align, justify, columns, flex,
            width, height, minWidth, minHeight, maxWidth, maxHeight, colSpan,
            bgColor, borderColor, borderRadius, gradientTo, gradientAngle
        ).apply(block).build()
        children.add(node)
        return node
    }

    fun column(
        id: String? = null,
        gap: Int = 0,
        padding: Edges? = null,
        margin: Edges? = null,
        align: LayoutAlign = LayoutAlign.STRETCH,
        justify: LayoutJustify = LayoutJustify.START,
        flex: Int = 0,
        width: Int = 0,
        height: Int = 0,
        bgColor: Long? = null,
        borderColor: Long? = null,
        borderRadius: Int = 0,
        gradientTo: Long? = null,
        gradientAngle: Int = 0,
        block: LayoutContainerBuilder.() -> Unit = {}
    ): LayoutContainer = addContainer(
        LayoutContainerKind.COLUMN, id, gap, padding, margin, align, justify, 0, flex,
        width, height, 0, 0, 0, 0, 0, bgColor, borderColor, borderRadius, gradientTo, gradientAngle, block
    )

    fun row(
        id: String? = null,
        gap: Int = 0,
        padding: Edges? = null,
        margin: Edges? = null,
        align: LayoutAlign = LayoutAlign.STRETCH,
        justify: LayoutJustify = LayoutJustify.START,
        flex: Int = 0,
        width: Int = 0,
        height: Int = 0,
        bgColor: Long? = null,
        borderColor: Long? = null,
        borderRadius: Int = 0,
        gradientTo: Long? = null,
        gradientAngle: Int = 0,
        block: LayoutContainerBuilder.() -> Unit = {}
    ): LayoutContainer = addContainer(
        LayoutContainerKind.ROW, id, gap, padding, margin, align, justify, 0, flex,
        width, height, 0, 0, 0, 0, 0, bgColor, borderColor, borderRadius, gradientTo, gradientAngle, block
    )

    fun grid(
        columns: Int,
        id: String? = null,
        gap: Int = 0,
        padding: Edges? = null,
        margin: Edges? = null,
        align: LayoutAlign = LayoutAlign.STRETCH,
        justify: LayoutJustify = LayoutJustify.START,
        flex: Int = 0,
        block: LayoutContainerBuilder.() -> Unit = {}
    ): LayoutContainer = addContainer(
        LayoutContainerKind.GRID, id, gap, padding, margin, align, justify, columns, flex,
        block = block
    )

    fun stack(
        id: String? = null,
        padding: Edges? = null,
        margin: Edges? = null,
        flex: Int = 0,
        width: Int = 0,
        height: Int = 0,
        block: LayoutContainerBuilder.() -> Unit = {}
    ): LayoutContainer = addContainer(
        LayoutContainerKind.STACK, id, 0, padding, margin, flex = flex, width = width, height = height, block = block
    )

    fun card(
        id: String? = null,
        gap: Int = 0,
        padding: Edges? = null,
        margin: Edges? = null,
        align: LayoutAlign = LayoutAlign.STRETCH,
        justify: LayoutJustify = LayoutJustify.START,
        flex: Int = 0,
        width: Int = 0,
        height: Int = 0,
        colSpan: Int = 0,
        bgColor: Long? = null,
        borderColor: Long? = null,
        borderRadius: Int = 0,
        gradientTo: Long? = null,
        gradientAngle: Int = 0,
        block: LayoutContainerBuilder.() -> Unit = {}
    ): LayoutContainer = addContainer(
        LayoutContainerKind.CARD, id, gap, padding, margin, align, justify, 0, flex,
        width, height, 0, 0, 0, 0, colSpan, bgColor, borderColor, borderRadius, gradientTo, gradientAngle, block
    )

    fun spacer(flex: Int = 1, width: Int = 0, height: Int = 0): LayoutContainer =
        addContainer(LayoutContainerKind.SPACER, flex = flex, width = width, height = height)

    fun control(id: String, kind: CustomControlKind, block: ControlBuilder.() -> Unit = {}): CustomControlSpec {
        val spec = ControlBuilder(id, kind, registry, isUninstall).apply(block).build()
        children.add(spec)
        return spec
    }

    fun label(
        id: String,
        text: String,
        bold: Boolean = false,
        color: Long? = null,
        fontSize: Int = 0,
        fontName: String? = null,
        width: Int = 0,
        height: Int = 0,
        flex: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.LABEL) {
        this.text = text
        this.bold = bold
        this.color = color
        this.fontSize = fontSize
        this.fontName = fontName
        this.width = width
        this.height = height
        this.flex = flex
        block()
    }

    fun textInput(
        id: String,
        bindVar: String? = null,
        text: String = "",
        placeholder: String? = null,
        width: Int = 0,
        height: Int = 0,
        flex: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.TEXT_INPUT) {
        this.bindVar = bindVar
        this.text = text
        this.placeholder = placeholder
        this.width = width
        this.height = height
        this.flex = flex
        block()
    }

    fun passwordInput(
        id: String,
        bindVar: String? = null,
        placeholder: String? = null,
        width: Int = 0,
        height: Int = 0,
        flex: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.PASSWORD_INPUT) {
        this.bindVar = bindVar
        this.placeholder = placeholder
        this.width = width
        this.height = height
        this.flex = flex
        block()
    }

    fun checkbox(
        id: String,
        text: String,
        bindVar: String? = null,
        checked: Boolean = false,
        height: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.CHECKBOX) {
        this.text = text
        this.bindVar = bindVar
        this.checked = checked
        this.height = height
        block()
    }

    fun radioButton(
        id: String,
        text: String,
        bindVar: String? = null,
        checked: Boolean = false,
        height: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.RADIO_BUTTON) {
        this.text = text
        this.bindVar = bindVar
        this.checked = checked
        this.height = height
        block()
    }

    fun comboBox(
        id: String,
        options: List<String> = emptyList(),
        bindVar: String? = null,
        height: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.COMBO_BOX) {
        this.options = options.toMutableList()
        this.bindVar = bindVar
        this.height = height
        block()
    }

    fun dirPicker(
        id: String,
        bindVar: String? = null,
        text: String = "",
        height: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.DIR_PICKER) {
        this.bindVar = bindVar
        this.text = text
        this.height = height
        block()
    }

    fun filePicker(
        id: String,
        bindVar: String? = null,
        text: String = "",
        height: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.FILE_PICKER) {
        this.bindVar = bindVar
        this.text = text
        this.height = height
        block()
    }

    fun groupBox(id: String, text: String, height: Int = 0, block: ControlBuilder.() -> Unit = {}): CustomControlSpec =
        control(id, CustomControlKind.GROUP_BOX) {
            this.text = text
            this.height = height
            block()
        }

    fun button(
        id: String,
        text: String,
        width: Int = 0,
        height: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.BUTTON) {
        this.text = text
        this.width = width
        this.height = height
        block()
    }

    fun accentButton(
        id: String,
        text: String,
        width: Int = 0,
        height: Int = 0,
        borderRadius: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.ACCENT_BUTTON) {
        this.text = text
        this.width = width
        this.height = height
        this.borderRadius = borderRadius
        block()
    }

    fun link(id: String, text: String, height: Int = 0, block: ControlBuilder.() -> Unit = {}): CustomControlSpec =
        control(id, CustomControlKind.LINK) {
            this.text = text
            this.height = height
            block()
        }

    fun progressBar(
        id: String,
        value: Int = 0,
        min: Int = 0,
        max: Int = 100,
        height: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.PROGRESS_BAR) {
        this.value = value
        this.min = min
        this.max = max
        this.height = height
        block()
    }

    fun modernProgress(
        id: String,
        value: Int = 0,
        min: Int = 0,
        max: Int = 100,
        marquee: Boolean = false,
        height: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.MODERN_PROGRESS) {
        this.value = value
        this.min = min
        this.max = max
        this.marquee = marquee
        this.height = height
        block()
    }

    fun hLine(id: String, height: Int = 1, block: ControlBuilder.() -> Unit = {}): CustomControlSpec =
        control(id, CustomControlKind.H_LINE) {
            this.height = height
            block()
        }

    fun vLine(id: String, width: Int = 1, block: ControlBuilder.() -> Unit = {}): CustomControlSpec =
        control(id, CustomControlKind.V_LINE) {
            this.width = width
            block()
        }

    fun bitmap(id: String, src: String, width: Int = 0, height: Int = 0, block: ControlBuilder.() -> Unit = {}): CustomControlSpec =
        control(id, CustomControlKind.BITMAP) {
            this.src = src
            this.width = width
            this.height = height
            block()
        }

    fun icon(id: String, src: String, width: Int = 0, height: Int = 0, block: ControlBuilder.() -> Unit = {}): CustomControlSpec =
        control(id, CustomControlKind.ICON) {
            this.src = src
            this.width = width
            this.height = height
            block()
        }

    fun image(
        id: String,
        src: String,
        fit: ImageFit = ImageFit.CONTAIN,
        width: Int = 0,
        height: Int = 0,
        flex: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.IMAGE) {
        this.src = src
        this.fit = fit
        this.width = width
        this.height = height
        this.flex = flex
        block()
    }

    fun listBox(
        id: String,
        options: List<String> = emptyList(),
        bindVar: String? = null,
        height: Int = 0,
        flex: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.LIST_BOX) {
        this.options = options.toMutableList()
        this.bindVar = bindVar
        this.height = height
        this.flex = flex
        block()
    }

    fun richText(id: String, text: String = "", height: Int = 0, flex: Int = 0, block: ControlBuilder.() -> Unit = {}): CustomControlSpec =
        control(id, CustomControlKind.RICH_TEXT) {
            this.text = text
            this.height = height
            this.flex = flex
            block()
        }

    fun canvas(
        id: String,
        width: Int = 0,
        height: Int = 0,
        flex: Int = 0,
        borderRadius: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.CANVAS) {
        this.width = width
        this.height = height
        this.flex = flex
        this.borderRadius = borderRadius
        block()
    }

    fun slider(
        id: String,
        value: Int = 0,
        min: Int = 0,
        max: Int = 100,
        bindVar: String? = null,
        height: Int = 0,
        block: ControlBuilder.() -> Unit = {}
    ): CustomControlSpec = control(id, CustomControlKind.SLIDER) {
        this.value = value
        this.min = min
        this.max = max
        this.bindVar = bindVar
        this.height = height
        block()
    }

    fun build(): LayoutContainer = LayoutContainer(
        type = type,
        id = id,
        gap = gap,
        padding = padding,
        margin = margin,
        align = align,
        justify = justify,
        columns = columns,
        flex = flex,
        width = width,
        height = height,
        minWidth = minWidth,
        minHeight = minHeight,
        maxWidth = maxWidth,
        maxHeight = maxHeight,
        colSpan = colSpan,
        bgColor = bgColor,
        borderColor = borderColor,
        borderRadius = borderRadius,
        gradientTo = gradientTo,
        gradientAngle = gradientAngle,
        children = children.toList()
    )
}

@RsisDsl
class PageBuilder(
    private val kind: PageKind,
    private val registry: FunctionRegistry,
    private val isUninstall: Boolean
) {
    var dlgId: Int? = null
    var preFunc: String? = null
    var showFunc: String? = null
    var leaveFunc: String? = null
    var caption: String? = null
    var headerTitle: String? = null
    var headerSubtitle: String? = null
    var fullWindow: Boolean = false
    var finishRunChecked: Boolean? = null
    var finishReadmeChecked: Boolean? = null
    var finishLinkUrl: String? = null
    var backText: String? = null
    var nextText: String? = null
    var clickNextText: String? = null
    var cancelText: String? = null
    var dirVar: String? = null
    var license: LicensePageSpec? = null
    var flags: Long = 0
    var parms: MutableList<String> = mutableListOf()
    var layout: LayoutNode? = null
    private val controls = mutableListOf<CustomControlSpec>()
    private var onCreateHandler: CallbackHandler? = null
    private var onShowHandler: CallbackHandler? = null
    private var onLeaveHandler: CallbackHandler? = null

    private fun assignRootLayout(node: LayoutContainer): LayoutContainer {
        if (layout != null) {
            throw IllegalStateException(
                "PageBuilder already has a root layout container; nest additional containers inside the root layout."
            )
        }
        layout = node
        return node
    }

    fun column(
        id: String? = null,
        gap: Int = 0,
        padding: Edges? = null,
        margin: Edges? = null,
        align: LayoutAlign = LayoutAlign.STRETCH,
        justify: LayoutJustify = LayoutJustify.START,
        flex: Int = 0,
        width: Int = 0,
        height: Int = 0,
        bgColor: Long? = null,
        borderColor: Long? = null,
        borderRadius: Int = 0,
        gradientTo: Long? = null,
        gradientAngle: Int = 0,
        block: LayoutContainerBuilder.() -> Unit = {}
    ): LayoutContainer = assignRootLayout(
        LayoutContainerBuilder(
            LayoutContainerKind.COLUMN, registry, isUninstall, id, gap, padding, margin, align, justify,
            0, flex, width, height, 0, 0, 0, 0, 0, bgColor, borderColor, borderRadius, gradientTo, gradientAngle
        ).apply(block).build()
    )

    fun row(
        id: String? = null,
        gap: Int = 0,
        padding: Edges? = null,
        margin: Edges? = null,
        align: LayoutAlign = LayoutAlign.STRETCH,
        justify: LayoutJustify = LayoutJustify.START,
        flex: Int = 0,
        width: Int = 0,
        height: Int = 0,
        bgColor: Long? = null,
        borderColor: Long? = null,
        borderRadius: Int = 0,
        gradientTo: Long? = null,
        gradientAngle: Int = 0,
        block: LayoutContainerBuilder.() -> Unit = {}
    ): LayoutContainer = assignRootLayout(
        LayoutContainerBuilder(
            LayoutContainerKind.ROW, registry, isUninstall, id, gap, padding, margin, align, justify,
            0, flex, width, height, 0, 0, 0, 0, 0, bgColor, borderColor, borderRadius, gradientTo, gradientAngle
        ).apply(block).build()
    )

    fun grid(
        columns: Int,
        id: String? = null,
        gap: Int = 0,
        padding: Edges? = null,
        margin: Edges? = null,
        align: LayoutAlign = LayoutAlign.STRETCH,
        justify: LayoutJustify = LayoutJustify.START,
        flex: Int = 0,
        block: LayoutContainerBuilder.() -> Unit = {}
    ): LayoutContainer = assignRootLayout(
        LayoutContainerBuilder(
            LayoutContainerKind.GRID, registry, isUninstall, id, gap, padding, margin, align, justify, columns, flex
        ).apply(block).build()
    )

    fun stack(
        id: String? = null,
        padding: Edges? = null,
        margin: Edges? = null,
        flex: Int = 0,
        width: Int = 0,
        height: Int = 0,
        block: LayoutContainerBuilder.() -> Unit = {}
    ): LayoutContainer = assignRootLayout(
        LayoutContainerBuilder(
            LayoutContainerKind.STACK, registry, isUninstall, id, 0, padding, margin, flex = flex, width = width, height = height
        ).apply(block).build()
    )

    fun card(
        id: String? = null,
        gap: Int = 0,
        padding: Edges? = null,
        margin: Edges? = null,
        flex: Int = 0,
        width: Int = 0,
        height: Int = 0,
        bgColor: Long? = null,
        borderColor: Long? = null,
        borderRadius: Int = 0,
        gradientTo: Long? = null,
        gradientAngle: Int = 0,
        block: LayoutContainerBuilder.() -> Unit = {}
    ): LayoutContainer = assignRootLayout(
        LayoutContainerBuilder(
            LayoutContainerKind.CARD, registry, isUninstall, id, gap, padding, margin, flex = flex,
            width = width, height = height, bgColor = bgColor, borderColor = borderColor,
            borderRadius = borderRadius, gradientTo = gradientTo, gradientAngle = gradientAngle
        ).apply(block).build()
    )

    fun control(id: String, kind: CustomControlKind, block: ControlBuilder.() -> Unit = {}): CustomControlSpec {
        val spec = ControlBuilder(id, kind, registry, isUninstall).apply(block).build()
        controls.add(spec)
        return spec
    }

    fun onCreate(funcName: String) {
        onCreateHandler = CallbackHandler.FunctionRef(funcName)
    }

    fun onCreate(body: ScriptBody) {
        onCreateHandler = CallbackHandler.Inline(body)
    }

    fun onCreate(block: ScriptBuilder.() -> Unit) {
        onCreateHandler = CallbackHandler.Inline(
            ScriptBody.Statements(ScriptBuilder(registry, isUninstall).apply(block).build())
        )
    }

    fun onShow(funcName: String) {
        onShowHandler = CallbackHandler.FunctionRef(funcName)
    }

    fun onShow(body: ScriptBody) {
        onShowHandler = CallbackHandler.Inline(body)
    }

    fun onShow(block: ScriptBuilder.() -> Unit) {
        onShowHandler = CallbackHandler.Inline(
            ScriptBody.Statements(ScriptBuilder(registry, isUninstall).apply(block).build())
        )
    }

    fun onLeave(funcName: String) {
        onLeaveHandler = CallbackHandler.FunctionRef(funcName)
    }

    fun onLeave(body: ScriptBody) {
        onLeaveHandler = CallbackHandler.Inline(body)
    }

    fun onLeave(block: ScriptBuilder.() -> Unit) {
        onLeaveHandler = CallbackHandler.Inline(
            ScriptBody.Statements(ScriptBuilder(registry, isUninstall).apply(block).build())
        )
    }

    fun license(block: LicenseBuilder.() -> Unit) {
        license = LicenseBuilder().apply(block).build()
    }

    fun build(): SpecPage = SpecPage(
        kind = kind,
        dlgId = dlgId,
        preFunc = preFunc,
        showFunc = showFunc,
        leaveFunc = leaveFunc,
        onCreate = onCreateHandler,
        onShow = onShowHandler,
        onLeave = onLeaveHandler,
        caption = caption,
        headerTitle = headerTitle,
        headerSubtitle = headerSubtitle,
        fullWindow = fullWindow,
        finishRunChecked = finishRunChecked,
        finishReadmeChecked = finishReadmeChecked,
        finishLinkUrl = finishLinkUrl,
        backText = backText,
        nextText = nextText,
        clickNextText = clickNextText,
        cancelText = cancelText,
        dirVar = dirVar,
        license = license,
        flags = flags,
        parms = parms.toList(),
        controls = controls.toList(),
        layout = layout
    )
}

@RsisDsl
class UiBuilder(
    private val registry: FunctionRegistry,
    private val isUninstall: Boolean = false
) {
    var theme: UiTheme = UiTheme.MUI2
    var uiFile: String? = null
    var checkBitmap: String? = null
    var windowIcon: Boolean = true
    var headerBitmap: String? = null
    var headerBitmapRight: Boolean = false
    var welcomeBitmap: String? = null
    var unwelcomeBitmap: String? = null
    var bgColor: Long? = null
    var textColor: Long? = null
    var headerTransparentText: Boolean = false
    var windowSize: UiWindowSizeSpec? = null
    var resizable: Boolean = false
    var colorScheme: UiColorScheme = UiColorScheme.LIGHT
    var backdrop: UiBackdrop = UiBackdrop.NONE
    var cornerPreference: UiCornerPreference = UiCornerPreference.DEFAULT
    var accentColor: Long? = null
    var font: SpecFont? = null
    var bgGradient: SpecBgGradient? = null
    var bgFont: SpecBgFont? = null
    var installColors: InstallColorsSpec? = null
    var licenseBg: LicenseBgSpec? = null
    var progressSmooth: Boolean = false
    var progressColored: Boolean = false
    var caption: String? = null
    var uninstallCaption: String? = null
    var completedText: String? = null
    var buttonTexts: ButtonTextsSpec? = null
    var spaceTexts: SpaceTextsSpec? = null
    var fileErrorText: FileErrorTextSpec? = null
    var enableLastPageCancel: Boolean = false
    var uninstEnableLastPageCancel: Boolean = false
    private var welcomeBuilder: WelcomeBuilder? = null
    private var licenseBuilder: LicenseBuilder? = null
    private var startMenuBuilder: StartMenuBuilder? = null
    private var finishBuilder: FinishBuilder? = null
    private val pages = mutableListOf<SpecPage>()

    fun windowSize(width: Int, height: Int) {
        windowSize = UiWindowSizeSpec(width, height)
    }

    fun font(faceName: String, size: Int) {
        font = SpecFont(faceName, size)
    }

    fun welcome(block: WelcomeBuilder.() -> Unit) {
        val b = welcomeBuilder ?: WelcomeBuilder().also { welcomeBuilder = it }
        b.apply(block)
    }

    fun license(block: LicenseBuilder.() -> Unit) {
        val b = licenseBuilder ?: LicenseBuilder().also { licenseBuilder = it }
        b.apply(block)
    }

    fun startMenu(block: StartMenuBuilder.() -> Unit) {
        val b = startMenuBuilder ?: StartMenuBuilder().also { startMenuBuilder = it }
        b.apply(block)
    }

    fun finish(block: FinishBuilder.() -> Unit) {
        val b = finishBuilder ?: FinishBuilder().also { finishBuilder = it }
        b.apply(block)
    }

    fun page(kind: PageKind, block: PageBuilder.() -> Unit = {}) {
        pages.add(PageBuilder(kind, registry, isUninstall).apply(block).build())
    }

    fun screen(
        fullWindow: Boolean = false,
        headerTitle: String? = null,
        headerSubtitle: String? = null,
        caption: String? = null,
        block: PageBuilder.() -> Unit
    ) {
        pages.add(
            PageBuilder(PageKind.NATIVE_CUSTOM, registry, isUninstall).apply {
                this.fullWindow = fullWindow
                this.headerTitle = headerTitle
                this.headerSubtitle = headerSubtitle
                this.caption = caption
                block()
            }.build()
        )
    }

    fun build(): UiSpec = UiSpec(
        theme = theme,
        uiFile = uiFile,
        checkBitmap = checkBitmap,
        windowIcon = windowIcon,
        headerBitmap = headerBitmap,
        headerBitmapRight = headerBitmapRight,
        welcomeBitmap = welcomeBitmap,
        unwelcomeBitmap = unwelcomeBitmap,
        bgColor = bgColor,
        textColor = textColor,
        headerTransparentText = headerTransparentText,
        windowSize = windowSize,
        resizable = resizable,
        colorScheme = colorScheme,
        backdrop = backdrop,
        cornerPreference = cornerPreference,
        accentColor = accentColor,
        font = font,
        bgGradient = bgGradient,
        bgFont = bgFont,
        installColors = installColors,
        licenseBg = licenseBg,
        progressSmooth = progressSmooth,
        progressColored = progressColored,
        caption = caption,
        uninstallCaption = uninstallCaption,
        completedText = completedText,
        buttonTexts = buttonTexts,
        spaceTexts = spaceTexts,
        fileErrorText = fileErrorText,
        welcome = welcomeBuilder?.build(),
        license = licenseBuilder?.build(),
        startMenu = startMenuBuilder?.build(),
        finish = finishBuilder?.build(),
        pages = pages.toList(),
        enableLastPageCancel = enableLastPageCancel,
        uninstEnableLastPageCancel = uninstEnableLastPageCancel
    )
}

@RsisDsl
class SectionBuilder(
    private val name: String,
    private val registry: FunctionRegistry,
    private val isUninstall: Boolean
) {
    var id: String? = null
    var description: String? = null
    var selected: Boolean = true
    var readOnly: Boolean = false
    var bold: Boolean = false
    var hidden: Boolean = false
    var expanded: Boolean = false
    var group: Boolean = false
    var installTypes: MutableList<Int> = mutableListOf()
    var extraSizeKb: Long = 0
    private val children = mutableListOf<SpecSection>()
    private val files = mutableListOf<FileEntrySpec>()
    private val filesGlob = mutableListOf<FileGlobSpec>()
    private val dirs = mutableListOf<String>()
    private val registryEntries = mutableListOf<RegEntrySpec>()
    private val iniEntries = mutableListOf<IniEntrySpec>()
    private val shortcuts = mutableListOf<ShortcutSpec>()
    private val envVars = mutableListOf<EnvVarSpec>()
    private val statements = mutableListOf<Stmt>()
    private var scriptOverride: ScriptBody? = null

    fun section(name: String, block: SectionBuilder.() -> Unit) {
        children.add(SectionBuilder(name, registry, isUninstall).apply(block).build())
    }

    fun file(
        source: String,
        dest: String,
        overwrite: OverwriteMode = OverwriteMode.ON,
        reserve: Boolean = false,
        noCompress: Boolean = false,
        compressLevel: Int? = null,
        attributes: Long? = null
    ) {
        files.add(
            FileEntrySpec(
                source = source,
                dest = dest,
                overwrite = overwrite,
                reserve = reserve,
                noCompress = noCompress,
                compressLevel = compressLevel,
                attributes = attributes
            )
        )
    }

    fun inlineFile(
        text: String,
        dest: String,
        overwrite: OverwriteMode = OverwriteMode.ON,
        reserve: Boolean = false,
        noCompress: Boolean = false
    ) {
        files.add(
            FileEntrySpec(
                inlineText = text,
                dest = dest,
                overwrite = overwrite,
                reserve = reserve,
                noCompress = noCompress
            )
        )
    }

    fun inlineBytes(
        bytes: ByteArray,
        dest: String,
        overwrite: OverwriteMode = OverwriteMode.ON,
        reserve: Boolean = false,
        noCompress: Boolean = false
    ) {
        files.add(
            FileEntrySpec(
                inlineBytes = bytes,
                dest = dest,
                overwrite = overwrite,
                reserve = reserve,
                noCompress = noCompress
            )
        )
    }

    fun inlineBase64(
        base64: String,
        dest: String,
        overwrite: OverwriteMode = OverwriteMode.ON,
        reserve: Boolean = false,
        noCompress: Boolean = false
    ) {
        files.add(
            FileEntrySpec(
                inlineBase64 = base64,
                dest = dest,
                overwrite = overwrite,
                reserve = reserve,
                noCompress = noCompress
            )
        )
    }

    fun filesGlob(
        baseDir: String,
        include: List<String> = emptyList(),
        exclude: List<String> = emptyList(),
        destDir: String = "\$INSTDIR",
        preserveStructure: Boolean = true,
        failIfEmpty: Boolean = true,
        overwrite: OverwriteMode = OverwriteMode.ON,
        reserve: Boolean = false,
        noCompress: Boolean = false
    ) {
        filesGlob.add(
            FileGlobSpec(baseDir, include, exclude, destDir, preserveStructure, failIfEmpty, overwrite, reserve, noCompress)
        )
    }

    fun dir(path: String) {
        dirs.add(path)
    }

    fun reg(
        root: RegRoot,
        subkey: String,
        name: String,
        value: String,
        kind: RegValueKind = RegValueKind.SZ,
        removeOnUninstall: Boolean = true
    ) {
        registryEntries.add(RegEntrySpec(root, subkey, name, kind, value, removeOnUninstall))
    }

    fun ini(file: String, section: String, key: String, value: String, removeOnUninstall: Boolean = true) {
        iniEntries.add(IniEntrySpec(file, section, key, value, removeOnUninstall))
    }

    fun shortcut(
        link: String,
        target: String,
        parameters: String? = null,
        iconFile: String? = null,
        iconIndex: Int = 0,
        showCmd: ShowWindowCmd? = null,
        hotkey: Int = 0,
        description: String? = null,
        noWorkingDir: Boolean = false,
        removeOnUninstall: Boolean = true
    ) {
        shortcuts.add(
            ShortcutSpec(link, target, parameters, iconFile, iconIndex, showCmd, hotkey, description, noWorkingDir, removeOnUninstall)
        )
    }

    fun envVar(
        name: String,
        value: String,
        scope: EnvScope = EnvScope.USER,
        appendPath: Boolean = false,
        prependPath: Boolean = false,
        removeOnUninstall: Boolean = true
    ) {
        envVars.add(EnvVarSpec(scope, name, value, appendPath, prependPath, removeOnUninstall))
    }

    fun run(block: ScriptBuilder.() -> Unit) {
        if (scriptOverride != null) {
            throw IllegalStateException(
                "Cannot mix run { ... } statements with an existing \$script block in section '$name'."
            )
        }
        statements.addAll(ScriptBuilder(registry, isUninstall).apply(block).build())
    }

    fun run(script: ScriptBody) {
        when (script) {
            is ScriptBody.Statements -> {
                if (scriptOverride != null) {
                    throw IllegalStateException(
                        "Cannot mix statement steps with an existing \$script block in section '$name'."
                    )
                }
                statements.addAll(script.statements)
            }
            is ScriptBody.ScriptBlock -> {
                if (statements.isNotEmpty() || scriptOverride != null) {
                    throw IllegalStateException(
                        "Cannot assign a \$script block when section '$name' already has steps or another \$script block."
                    )
                }
                scriptOverride = script
            }
        }
    }

    fun steps(block: ScriptBuilder.() -> Unit) = run(block)
    fun steps(script: ScriptBody) = run(script)

    fun build(): SpecSection = SpecSection(
        id = id,
        name = name,
        description = description,
        selected = selected,
        readOnly = readOnly,
        bold = bold,
        hidden = hidden,
        expanded = expanded,
        group = group,
        children = children.toList(),
        installTypes = installTypes.toList(),
        extraSizeKb = extraSizeKb,
        files = files.toList(),
        filesGlob = filesGlob.toList(),
        dirs = dirs.toList(),
        registry = registryEntries.toList(),
        ini = iniEntries.toList(),
        shortcuts = shortcuts.toList(),
        envVars = envVars.toList(),
        steps = scriptOverride ?: if (statements.isNotEmpty()) ScriptBody.Statements(statements.toList()) else null
    )
}

@RsisDsl
class ArpBuilder {
    var enabled: Boolean = true
    var registryRoot: RegRoot? = null
    var registryKey: String? = null
    var displayName: String? = null
    var displayVersion: String? = null
    var publisher: String? = null
    var displayIcon: String? = null
    var installLocation: String? = null
    var uninstallString: String? = null
    var quietUninstallString: String? = null
    var urlInfoAbout: String? = null
    var helpLink: String? = null
    var urlUpdateInfo: String? = null
    var contact: String? = null
    var comments: String? = null
    var estimatedSizeKb: Long? = null
    var noModify: Boolean = true
    var noRepair: Boolean = true

    fun build(): ArpSpec = ArpSpec(
        enabled = enabled,
        registryRoot = registryRoot,
        registryKey = registryKey,
        displayName = displayName,
        displayVersion = displayVersion,
        publisher = publisher,
        displayIcon = displayIcon,
        installLocation = installLocation,
        uninstallString = uninstallString,
        quietUninstallString = quietUninstallString,
        urlInfoAbout = urlInfoAbout,
        helpLink = helpLink,
        urlUpdateInfo = urlUpdateInfo,
        contact = contact,
        comments = comments,
        estimatedSizeKb = estimatedSizeKb,
        noModify = noModify,
        noRepair = noRepair
    )
}

@RsisDsl
class UpgradeBuilder {
    var mode: UpgradeMode = UpgradeMode.NONE
    var onFailure: UpgradeFailurePolicy = UpgradeFailurePolicy.PROMPT
    var verifyPublisher: Boolean = true
    var authorizedKeys: MutableList<String> = mutableListOf()
    var allowDowngrade: Boolean = false
    var minUpgradeVersion: String? = null
    var legacyMigration: LegacyMigrationPolicy = LegacyMigrationPolicy.AUTO
    var verifyTarget: String? = null
    var registryRoot: RegRoot? = null
    var registryKey: String? = null
    var failurePrompt: String? = null
    var processCloseTimeoutMs: Int? = null
    private val processes = mutableListOf<String>()

    fun closeProcesses(vararg names: String) {
        processes.addAll(names)
    }

    fun build(): UpgradeSpec = UpgradeSpec(
        mode = mode,
        onFailure = onFailure,
        verifyPublisher = verifyPublisher,
        authorizedKeys = authorizedKeys.toList(),
        allowDowngrade = allowDowngrade,
        minUpgradeVersion = minUpgradeVersion,
        legacyMigration = legacyMigration,
        verifyTarget = verifyTarget,
        closeProcesses = processes.toList(),
        registryRoot = registryRoot,
        registryKey = registryKey,
        failurePrompt = failurePrompt,
        processCloseTimeoutMs = processCloseTimeoutMs
    )
}

@RsisDsl
class UninstallBuilder(private val registry: FunctionRegistry) {
    var enabled: Boolean = true
    var autoUninstall: Boolean = true
    var filename: String = "uninstall.exe"
    var payload: UninstallerPayloadMode = UninstallerPayloadMode.COMPACT
    var deleteInstallDir: Boolean = true
    private val statements = mutableListOf<Stmt>()
    private var scriptOverride: ScriptBody? = null
    private val sections = mutableListOf<SpecSection>()
    private val pages = mutableListOf<SpecPage>()

    fun run(block: ScriptBuilder.() -> Unit) {
        if (scriptOverride != null) {
            throw IllegalStateException(
                "Cannot mix run { ... } statements with an existing \$script block in uninstall."
            )
        }
        statements.addAll(ScriptBuilder(registry, isUninstall = true).apply(block).build())
    }

    fun run(script: ScriptBody) {
        when (script) {
            is ScriptBody.Statements -> {
                if (scriptOverride != null) {
                    throw IllegalStateException(
                        "Cannot mix statement steps with an existing \$script block in uninstall."
                    )
                }
                statements.addAll(script.statements)
            }
            is ScriptBody.ScriptBlock -> {
                if (statements.isNotEmpty() || scriptOverride != null) {
                    throw IllegalStateException(
                        "Cannot assign a \$script block when uninstall already has steps or another \$script block."
                    )
                }
                scriptOverride = script
            }
        }
    }

    fun section(name: String, block: SectionBuilder.() -> Unit) {
        sections.add(SectionBuilder(name, registry, isUninstall = true).apply(block).build())
    }

    fun page(kind: PageKind, block: PageBuilder.() -> Unit = {}) {
        pages.add(PageBuilder(kind, registry, isUninstall = true).apply(block).build())
    }

    fun build(): UninstallSpec = UninstallSpec(
        enabled = enabled,
        autoUninstall = autoUninstall,
        filename = filename,
        payload = payload,
        deleteInstallDir = deleteInstallDir,
        steps = scriptOverride ?: if (statements.isNotEmpty()) ScriptBody.Statements(statements.toList()) else null,
        sections = sections.toList(),
        pages = pages.toList()
    )
}

@RsisDsl
class CallbacksBuilder(
    private val registry: FunctionRegistry,
    private val isUninstall: Boolean
) {
    private var onInitHandler: CallbackHandler? = null
    private var onInstSuccessHandler: CallbackHandler? = null
    private var onInstFailedHandler: CallbackHandler? = null
    private var onUserAbortHandler: CallbackHandler? = null
    private var onGuiInitHandler: CallbackHandler? = null
    private var onGuiEndHandler: CallbackHandler? = null
    private var onMouseOverSectionHandler: CallbackHandler? = null
    private var onVerifyInstDirHandler: CallbackHandler? = null
    private var onSelChangeHandler: CallbackHandler? = null
    private var onRebootFailedHandler: CallbackHandler? = null

    private fun inline(block: ScriptBuilder.() -> Unit): CallbackHandler =
        CallbackHandler.Inline(ScriptBody.Statements(ScriptBuilder(registry, isUninstall).apply(block).build()))

    fun onInit(funcName: String) { onInitHandler = CallbackHandler.FunctionRef(funcName) }
    fun onInit(body: ScriptBody) { onInitHandler = CallbackHandler.Inline(body) }
    fun onInit(block: ScriptBuilder.() -> Unit) { onInitHandler = inline(block) }

    fun onInstSuccess(funcName: String) { onInstSuccessHandler = CallbackHandler.FunctionRef(funcName) }
    fun onInstSuccess(body: ScriptBody) { onInstSuccessHandler = CallbackHandler.Inline(body) }
    fun onInstSuccess(block: ScriptBuilder.() -> Unit) { onInstSuccessHandler = inline(block) }

    fun onInstFailed(funcName: String) { onInstFailedHandler = CallbackHandler.FunctionRef(funcName) }
    fun onInstFailed(body: ScriptBody) { onInstFailedHandler = CallbackHandler.Inline(body) }
    fun onInstFailed(block: ScriptBuilder.() -> Unit) { onInstFailedHandler = inline(block) }

    fun onUserAbort(funcName: String) { onUserAbortHandler = CallbackHandler.FunctionRef(funcName) }
    fun onUserAbort(body: ScriptBody) { onUserAbortHandler = CallbackHandler.Inline(body) }
    fun onUserAbort(block: ScriptBuilder.() -> Unit) { onUserAbortHandler = inline(block) }

    fun onGuiInit(funcName: String) { onGuiInitHandler = CallbackHandler.FunctionRef(funcName) }
    fun onGuiInit(body: ScriptBody) { onGuiInitHandler = CallbackHandler.Inline(body) }
    fun onGuiInit(block: ScriptBuilder.() -> Unit) { onGuiInitHandler = inline(block) }

    fun onGuiEnd(funcName: String) { onGuiEndHandler = CallbackHandler.FunctionRef(funcName) }
    fun onGuiEnd(body: ScriptBody) { onGuiEndHandler = CallbackHandler.Inline(body) }
    fun onGuiEnd(block: ScriptBuilder.() -> Unit) { onGuiEndHandler = inline(block) }

    fun onMouseOverSection(funcName: String) { onMouseOverSectionHandler = CallbackHandler.FunctionRef(funcName) }
    fun onMouseOverSection(body: ScriptBody) { onMouseOverSectionHandler = CallbackHandler.Inline(body) }
    fun onMouseOverSection(block: ScriptBuilder.() -> Unit) { onMouseOverSectionHandler = inline(block) }

    fun onVerifyInstDir(funcName: String) { onVerifyInstDirHandler = CallbackHandler.FunctionRef(funcName) }
    fun onVerifyInstDir(body: ScriptBody) { onVerifyInstDirHandler = CallbackHandler.Inline(body) }
    fun onVerifyInstDir(block: ScriptBuilder.() -> Unit) { onVerifyInstDirHandler = inline(block) }

    fun onSelChange(funcName: String) { onSelChangeHandler = CallbackHandler.FunctionRef(funcName) }
    fun onSelChange(body: ScriptBody) { onSelChangeHandler = CallbackHandler.Inline(body) }
    fun onSelChange(block: ScriptBuilder.() -> Unit) { onSelChangeHandler = inline(block) }

    fun onRebootFailed(funcName: String) { onRebootFailedHandler = CallbackHandler.FunctionRef(funcName) }
    fun onRebootFailed(body: ScriptBody) { onRebootFailedHandler = CallbackHandler.Inline(body) }
    fun onRebootFailed(block: ScriptBuilder.() -> Unit) { onRebootFailedHandler = inline(block) }

    fun build(): SpecCallbacks = SpecCallbacks(
        onInit = onInitHandler,
        onInstSuccess = onInstSuccessHandler,
        onInstFailed = onInstFailedHandler,
        onUserAbort = onUserAbortHandler,
        onGuiInit = onGuiInitHandler,
        onGuiEnd = onGuiEndHandler,
        onMouseOverSection = onMouseOverSectionHandler,
        onVerifyInstDir = onVerifyInstDirHandler,
        onSelChange = onSelChangeHandler,
        onRebootFailed = onRebootFailedHandler
    )
}

@RsisDsl
class LanguageBuilder(private val langId: Int) {
    var name: String? = null
    var fontName: String? = null
    var fontSize: Int? = null
    var rtl: Boolean = false
    var file: String? = null
    private val strings = linkedMapOf<String, String>()

    fun string(key: String, value: String) {
        strings[key] = value
    }

    fun build(): SpecLanguage = SpecLanguage(langId, name, fontName, fontSize, rtl, file, LinkedHashMap(strings))
}

@RsisDsl
class InstallerBuilder(var name: String) {
    var schemaVersion: Int = 1
    var id: String? = null
    var nameDa: String? = null
    var version: String? = null
    var publisher: String? = null
    var description: String? = null
    var outFile: String = "setup.exe"
    var arch: TargetArch = TargetArch.X64
    var installDir: String? = null
    var installDirAutoAppend: String? = null
    var installDirRegKey: InstallDirRegKeySpec? = null
    var sourceDateEpoch: Long? = null
    var baseDir: String? = null
    var silentInstall: SilentInstall = SilentInstall.NORMAL
    var silentUninstall: SilentUninstall = SilentUninstall.NORMAL
    var autoClose: Boolean = false
    var showInstDetails: ShowDetails = ShowDetails.HIDE
    var showUninstDetails: ShowDetails = ShowDetails.HIDE
    var allowRootDir: Boolean = false
    var fileBufSizeMb: Int? = null
    var customInstallTypeText: String? = null
    var noCustomInstallType: Boolean = false
    var componentsOnlyOnCustom: Boolean = false
    var autoUninstall: Boolean? = null

    private val functionRegistry = FunctionRegistry()
    private val compressionBuilder = CompressionBuilder()
    private val peBuilder = PeBuilder()
    private val uiBuilder = UiBuilder(functionRegistry, isUninstall = false)
    private val languages = mutableListOf<SpecLanguage>()
    private val langStrings = linkedMapOf<String, MutableMap<String, String>>()
    private val licenseLangStrings = linkedMapOf<String, MutableMap<String, String>>()
    private val installTypes = mutableListOf<String>()
    private val sections = mutableListOf<SpecSection>()
    private val files = mutableListOf<FileEntrySpec>()
    private val filesGlob = mutableListOf<FileGlobSpec>()
    private val dirs = mutableListOf<String>()
    private val registryEntries = mutableListOf<RegEntrySpec>()
    private val iniEntries = mutableListOf<IniEntrySpec>()
    private val shortcuts = mutableListOf<ShortcutSpec>()
    private val envVars = mutableListOf<EnvVarSpec>()
    private val statements = mutableListOf<Stmt>()
    private var scriptOverride: ScriptBody? = null
    private var arpBuilder: ArpBuilder? = null
    private var upgradeBuilder: UpgradeBuilder? = null
    private var uninstallBuilder: UninstallBuilder? = null
    private val variables = linkedMapOf<String, String>()
    private val callbacksBuilder = CallbacksBuilder(functionRegistry, isUninstall = false)
    private val uninstallCallbacksBuilder = CallbacksBuilder(functionRegistry, isUninstall = true)

    fun compression(block: CompressionBuilder.() -> Unit) {
        compressionBuilder.apply(block)
    }

    fun pe(block: PeBuilder.() -> Unit) {
        peBuilder.apply(block)
    }

    fun ui(block: UiBuilder.() -> Unit) {
        uiBuilder.apply(block)
    }

    fun arp(block: ArpBuilder.() -> Unit) {
        val b = arpBuilder ?: ArpBuilder().also { arpBuilder = it }
        b.apply(block)
    }

    fun upgrade(block: UpgradeBuilder.() -> Unit) {
        val b = upgradeBuilder ?: UpgradeBuilder().also { upgradeBuilder = it }
        b.apply(block)
    }

    fun uninstall(block: UninstallBuilder.() -> Unit) {
        val b = uninstallBuilder ?: UninstallBuilder(functionRegistry).also { uninstallBuilder = it }
        b.apply(block)
    }

    fun installDirRegKey(root: RegRoot, subkey: String, valueName: String, autoWrite: Boolean = true) {
        installDirRegKey = InstallDirRegKeySpec(root, subkey, valueName, autoWrite)
    }

    fun language(langId: Int, name: String? = null, rtl: Boolean = false, block: LanguageBuilder.() -> Unit = {}) {
        languages.add(
            LanguageBuilder(langId).apply {
                this.name = name
                this.rtl = rtl
                block()
            }.build()
        )
    }

    fun langString(name: String, langId: Int, value: String) {
        langStrings.getOrPut(name) { linkedMapOf() }[langId.toString()] = value
    }

    fun licenseLangString(name: String, langId: Int, value: String) {
        licenseLangStrings.getOrPut(name) { linkedMapOf() }[langId.toString()] = value
    }

    fun installType(name: String) {
        installTypes.add(name)
    }

    fun section(name: String, block: SectionBuilder.() -> Unit) {
        sections.add(SectionBuilder(name, functionRegistry, isUninstall = false).apply(block).build())
    }

    fun file(
        source: String,
        dest: String,
        overwrite: OverwriteMode = OverwriteMode.ON,
        reserve: Boolean = false,
        noCompress: Boolean = false,
        compressLevel: Int? = null,
        attributes: Long? = null
    ) {
        files.add(FileEntrySpec(source = source, dest = dest, overwrite = overwrite, reserve = reserve, noCompress = noCompress, compressLevel = compressLevel, attributes = attributes))
    }

    fun inlineFile(
        text: String,
        dest: String,
        overwrite: OverwriteMode = OverwriteMode.ON,
        reserve: Boolean = false,
        noCompress: Boolean = false
    ) {
        files.add(FileEntrySpec(inlineText = text, dest = dest, overwrite = overwrite, reserve = reserve, noCompress = noCompress))
    }

    fun inlineBytes(
        bytes: ByteArray,
        dest: String,
        overwrite: OverwriteMode = OverwriteMode.ON,
        reserve: Boolean = false,
        noCompress: Boolean = false
    ) {
        files.add(FileEntrySpec(inlineBytes = bytes, dest = dest, overwrite = overwrite, reserve = reserve, noCompress = noCompress))
    }

    fun inlineBase64(
        base64: String,
        dest: String,
        overwrite: OverwriteMode = OverwriteMode.ON,
        reserve: Boolean = false,
        noCompress: Boolean = false
    ) {
        files.add(FileEntrySpec(inlineBase64 = base64, dest = dest, overwrite = overwrite, reserve = reserve, noCompress = noCompress))
    }

    fun filesGlob(
        baseDir: String,
        include: List<String> = emptyList(),
        exclude: List<String> = emptyList(),
        destDir: String = "\$INSTDIR",
        preserveStructure: Boolean = true,
        failIfEmpty: Boolean = true,
        overwrite: OverwriteMode = OverwriteMode.ON,
        reserve: Boolean = false,
        noCompress: Boolean = false
    ) {
        filesGlob.add(FileGlobSpec(baseDir, include, exclude, destDir, preserveStructure, failIfEmpty, overwrite, reserve, noCompress))
    }

    fun dir(path: String) {
        dirs.add(path)
    }

    fun reg(
        root: RegRoot,
        subkey: String,
        name: String,
        value: String,
        kind: RegValueKind = RegValueKind.SZ,
        removeOnUninstall: Boolean = true
    ) {
        registryEntries.add(RegEntrySpec(root, subkey, name, kind, value, removeOnUninstall))
    }

    fun ini(file: String, section: String, key: String, value: String, removeOnUninstall: Boolean = true) {
        iniEntries.add(IniEntrySpec(file, section, key, value, removeOnUninstall))
    }

    fun shortcut(
        link: String,
        target: String,
        parameters: String? = null,
        iconFile: String? = null,
        iconIndex: Int = 0,
        showCmd: ShowWindowCmd? = null,
        hotkey: Int = 0,
        description: String? = null,
        noWorkingDir: Boolean = false,
        removeOnUninstall: Boolean = true
    ) {
        shortcuts.add(ShortcutSpec(link, target, parameters, iconFile, iconIndex, showCmd, hotkey, description, noWorkingDir, removeOnUninstall))
    }

    fun envVar(
        name: String,
        value: String,
        scope: EnvScope = EnvScope.USER,
        appendPath: Boolean = false,
        prependPath: Boolean = false,
        removeOnUninstall: Boolean = true
    ) {
        envVars.add(EnvVarSpec(scope, name, value, appendPath, prependPath, removeOnUninstall))
    }

    fun variable(name: String, value: String = "") {
        variables[name] = value
    }

    fun run(block: ScriptBuilder.() -> Unit) {
        if (scriptOverride != null) {
            throw IllegalStateException(
                "Cannot mix run { ... } statements with an existing \$script block in installer '$name'."
            )
        }
        statements.addAll(ScriptBuilder(functionRegistry, isUninstall = false).apply(block).build())
    }

    fun run(script: ScriptBody) {
        when (script) {
            is ScriptBody.Statements -> {
                if (scriptOverride != null) {
                    throw IllegalStateException(
                        "Cannot mix statement steps with an existing \$script block in installer '$name'."
                    )
                }
                statements.addAll(script.statements)
            }
            is ScriptBody.ScriptBlock -> {
                if (statements.isNotEmpty() || scriptOverride != null) {
                    throw IllegalStateException(
                        "Cannot assign a \$script block when installer '$name' already has steps or another \$script block."
                    )
                }
                scriptOverride = script
            }
        }
    }

    fun steps(block: ScriptBuilder.() -> Unit) = run(block)
    fun steps(script: ScriptBody) = run(script)

    fun function(name: String, params: List<String> = emptyList(), block: ScriptBuilder.() -> Unit) {
        val body = ScriptBuilder(functionRegistry, isUninstall = false).apply(block).build()
        functionRegistry.registerUserFunction(SpecFunction(name, params, ScriptBody.Statements(body)), isUninstall = false)
    }

    fun function(name: String, params: List<String> = emptyList(), body: ScriptBody) {
        functionRegistry.registerUserFunction(SpecFunction(name, params, body), isUninstall = false)
    }

    fun uninstallFunction(name: String, params: List<String> = emptyList(), block: ScriptBuilder.() -> Unit) {
        val body = ScriptBuilder(functionRegistry, isUninstall = true).apply(block).build()
        functionRegistry.registerUserFunction(SpecFunction(name, params, ScriptBody.Statements(body)), isUninstall = true)
    }

    fun uninstallFunction(name: String, params: List<String> = emptyList(), body: ScriptBody) {
        functionRegistry.registerUserFunction(SpecFunction(name, params, body), isUninstall = true)
    }

    fun callbacks(block: CallbacksBuilder.() -> Unit) {
        callbacksBuilder.apply(block)
    }

    fun uninstallCallbacks(block: CallbacksBuilder.() -> Unit) {
        uninstallCallbacksBuilder.apply(block)
    }

    fun build(): InstallerSpec = InstallerSpec(
        schemaVersion = schemaVersion,
        id = id,
        name = name,
        nameDa = nameDa,
        version = version,
        publisher = publisher,
        description = description,
        outFile = outFile,
        arch = arch,
        installDir = installDir,
        installDirAutoAppend = installDirAutoAppend,
        installDirRegKey = installDirRegKey,
        sourceDateEpoch = sourceDateEpoch,
        baseDir = baseDir,
        silentInstall = silentInstall,
        silentUninstall = silentUninstall,
        autoClose = autoClose,
        showInstDetails = showInstDetails,
        showUninstDetails = showUninstDetails,
        allowRootDir = allowRootDir,
        fileBufSizeMb = fileBufSizeMb,
        compression = compressionBuilder.build(),
        pe = peBuilder.build(),
        ui = uiBuilder.build(),
        languages = languages.toList(),
        langStrings = langStrings.entries.associateTo(LinkedHashMap()) { (k, v) -> k to LinkedHashMap(v) },
        licenseLangStrings = licenseLangStrings.entries.associateTo(LinkedHashMap()) { (k, v) -> k to LinkedHashMap(v) },
        installTypes = installTypes.toList(),
        customInstallTypeText = customInstallTypeText,
        noCustomInstallType = noCustomInstallType,
        componentsOnlyOnCustom = componentsOnlyOnCustom,
        sections = sections.toList(),
        files = files.toList(),
        filesGlob = filesGlob.toList(),
        dirs = dirs.toList(),
        registry = registryEntries.toList(),
        ini = iniEntries.toList(),
        shortcuts = shortcuts.toList(),
        envVars = envVars.toList(),
        steps = scriptOverride ?: if (statements.isNotEmpty()) ScriptBody.Statements(statements.toList()) else null,
        arp = arpBuilder?.build(),
        upgrade = upgradeBuilder?.build(),
        uninstall = uninstallBuilder?.build(),
        autoUninstall = autoUninstall,
        variables = LinkedHashMap(variables),
        functions = functionRegistry.installFunctions(),
        uninstallFunctions = functionRegistry.uninstallFunctions(),
        callbacks = callbacksBuilder.build(),
        uninstallCallbacks = uninstallCallbacksBuilder.build()
    )
}

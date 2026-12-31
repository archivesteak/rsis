package dev.rsis.sdk

/**
 * Edge insets (padding / margin) in DLUs: uniform scalar, `[vertical, horizontal]`,
 * or `[top, right, bottom, left]`.
 */
sealed class Edges {
    abstract fun toJsonValue(): Any

    data class Uniform(val value: Int) : Edges() {
        override fun toJsonValue(): Any = value
    }

    data class Symmetric(val vertical: Int, val horizontal: Int) : Edges() {
        override fun toJsonValue(): Any = listOf(vertical, horizontal)
    }

    data class Four(val top: Int, val right: Int, val bottom: Int, val left: Int) : Edges() {
        override fun toJsonValue(): Any = listOf(top, right, bottom, left)
    }

    companion object {
        fun all(value: Int): Edges = Uniform(value)
        fun symmetric(vertical: Int, horizontal: Int): Edges = Symmetric(vertical, horizontal)
        fun of(top: Int, right: Int, bottom: Int, left: Int): Edges = Four(top, right, bottom, left)
    }
}

sealed class ScriptBody {
    abstract fun toJsonValue(): Any

    data class Statements(val statements: List<Stmt>) : ScriptBody() {
        override fun toJsonValue(): Any = statements.map { it.toJsonMap() }
    }

    data class ScriptBlock(
        val script: String,
        val params: List<String> = emptyList(),
        val bindings: Map<String, Any?> = emptyMap()
    ) : ScriptBody() {
        override fun toJsonValue(): Any = linkedMapOf<String, Any?>().apply {
            put("\$script", script)
            if (params.isNotEmpty()) put("params", params)
            if (bindings.isNotEmpty()) put("bindings", LinkedHashMap(bindings))
        }
    }
}

/**
 * Callback handler slot: function name reference, typed statement list, or `$script` block.
 */
sealed class CallbackHandler {
    abstract fun toJsonValue(): Any

    data class FunctionRef(val name: String) : CallbackHandler() {
        override fun toJsonValue(): Any = name
    }

    data class Inline(val body: ScriptBody) : CallbackHandler() {
        override fun toJsonValue(): Any = body.toJsonValue()
    }
}

/**
 * Creates a portable `$script` block compiled by `rsis` (`preprocess_sdk_spec`).
 */
fun scriptBlock(
    code: String,
    params: List<String> = emptyList(),
    bindings: Map<String, Any?> = emptyMap()
): ScriptBody.ScriptBlock = ScriptBody.ScriptBlock(code, params, bindings)

data class SpecFunction(
    val name: String,
    val params: List<String> = emptyList(),
    val body: ScriptBody = ScriptBody.Statements(emptyList())
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf(
        "name" to name,
        "params" to params,
        "body" to body.toJsonValue()
    )
}

data class SpecCallbacks(
    val onInit: CallbackHandler? = null,
    val onInstSuccess: CallbackHandler? = null,
    val onInstFailed: CallbackHandler? = null,
    val onUserAbort: CallbackHandler? = null,
    val onGuiInit: CallbackHandler? = null,
    val onGuiEnd: CallbackHandler? = null,
    val onMouseOverSection: CallbackHandler? = null,
    val onVerifyInstDir: CallbackHandler? = null,
    val onSelChange: CallbackHandler? = null,
    val onRebootFailed: CallbackHandler? = null
) {
    fun isEmpty(): Boolean =
        onInit == null && onInstSuccess == null && onInstFailed == null && onUserAbort == null &&
            onGuiInit == null && onGuiEnd == null && onMouseOverSection == null &&
            onVerifyInstDir == null && onSelChange == null && onRebootFailed == null

    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        onInit?.let { put("onInit", it.toJsonValue()) }
        onInstSuccess?.let { put("onInstSuccess", it.toJsonValue()) }
        onInstFailed?.let { put("onInstFailed", it.toJsonValue()) }
        onUserAbort?.let { put("onUserAbort", it.toJsonValue()) }
        onGuiInit?.let { put("onGuiInit", it.toJsonValue()) }
        onGuiEnd?.let { put("onGuiEnd", it.toJsonValue()) }
        onMouseOverSection?.let { put("onMouseOverSection", it.toJsonValue()) }
        onVerifyInstDir?.let { put("onVerifyInstDir", it.toJsonValue()) }
        onSelChange?.let { put("onSelChange", it.toJsonValue()) }
        onRebootFailed?.let { put("onRebootFailed", it.toJsonValue()) }
    }
}

data class InstallDirRegKeySpec(
    val root: RegRoot,
    val subkey: String,
    val valueName: String,
    val autoWrite: Boolean = true
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf(
        "root" to root.wireValue,
        "subkey" to subkey,
        "valueName" to valueName,
        "autoWrite" to autoWrite
    )
}

data class CompressionSpec(
    val codec: CompressionCodec = CompressionCodec.ZSTD,
    val solid: Boolean = false,
    val mode: CompressMode = CompressMode.AUTO,
    val level: Int? = null,
    val dictSizeMb: Int = 8,
    val datablockOptimize: Boolean = true
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("codec", codec.wireValue)
        put("solid", solid)
        put("mode", mode.wireValue)
        level?.let { put("level", it) }
        put("dictSizeMb", dictSizeMb)
        put("datablockOptimize", datablockOptimize)
    }
}

sealed class SupportedOsSpec {
    abstract fun toJsonValue(): Any

    data object Default : SupportedOsSpec() {
        override fun toJsonValue(): Any = "default"
    }

    data object None : SupportedOsSpec() {
        override fun toJsonValue(): Any = "none"
    }

    data object All : SupportedOsSpec() {
        override fun toJsonValue(): Any = "all"
    }

    data class Explicit(val ids: List<String>) : SupportedOsSpec() {
        override fun toJsonValue(): Any = linkedMapOf("explicit" to ids)
    }
}

data class ManifestAppendSpec(
    val xpath: String,
    val xml: String
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf("xpath" to xpath, "xml" to xml)
}

data class VersionInfoSpec(
    val productVersion: String? = null,
    val fileVersion: String? = null,
    val fileDescription: String? = null,
    val companyName: String? = null,
    val legalCopyright: String? = null,
    val originalFilename: String? = null,
    val productName: String? = null,
    val comments: String? = null,
    val extraKeys: Map<String, String> = emptyMap()
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        productVersion?.let { put("productVersion", it) }
        fileVersion?.let { put("fileVersion", it) }
        fileDescription?.let { put("fileDescription", it) }
        companyName?.let { put("companyName", it) }
        legalCopyright?.let { put("legalCopyright", it) }
        originalFilename?.let { put("originalFilename", it) }
        productName?.let { put("productName", it) }
        comments?.let { put("comments", it) }
        if (extraKeys.isNotEmpty()) put("extraKeys", LinkedHashMap(extraKeys))
    }
}

data class ExtraIconSpec(
    val resourceId: Int,
    val path: String,
    val langId: Int? = null
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("resourceId", resourceId)
        put("path", path)
        langId?.let { put("langId", it) }
    }
}

data class BrandingImageSpec(
    val position: BrandingPosition,
    val size: Int,
    val padding: Int? = null,
    val dialogUnits: Boolean = false
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("position", position.wireValue)
        put("size", size)
        padding?.let { put("padding", it) }
        put("dialogUnits", dialogUnits)
    }
}

data class BrandingSpec(
    val text: String? = null,
    val trim: BrandingTrim = BrandingTrim.NONE,
    val images: List<BrandingImageSpec> = emptyList()
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        text?.let { put("text", it) }
        put("trim", trim.wireValue)
        if (images.isNotEmpty()) put("images", images.map { it.toJsonMap() })
    }
}

data class PeSpec(
    val requestExecutionLevel: ExecutionLevel = ExecutionLevel.ADMIN,
    val xpStyle: Boolean = true,
    val dpiAware: DpiAware = DpiAware.NOT_SET,
    val dpiAwareness: String? = null,
    val longPathAware: LongPathAware = LongPathAware.NOT_SET,
    val supportedOs: SupportedOsSpec = SupportedOsSpec.Default,
    val maxVersionTested: String? = null,
    val gdiScaling: Boolean = false,
    val disableWindowFiltering: Boolean = false,
    val segmentHeap: Boolean = false,
    val activeCodePage: String? = null,
    val customManifestAppends: List<ManifestAppendSpec> = emptyList(),
    val versionInfo: VersionInfoSpec? = null,
    val icon: String? = null,
    val uninstallIcon: String? = null,
    val extraIcons: List<ExtraIconSpec> = emptyList(),
    val branding: BrandingSpec? = null,
    val crcCheck: CrcCheck = CrcCheck.ON,
    val allowSkipFiles: Boolean = true,
    val dllCharacteristicsAdd: Int = 0,
    val dllCharacteristicsRemove: Int = 0,
    val subsystemVersion: Pair<Int, Int>? = null
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("requestExecutionLevel", requestExecutionLevel.wireValue)
        put("xpStyle", xpStyle)
        put("dpiAware", dpiAware.wireValue)
        dpiAwareness?.let { put("dpiAwareness", it) }
        put("longPathAware", longPathAware.wireValue)
        put("supportedOs", supportedOs.toJsonValue())
        maxVersionTested?.let { put("maxVersionTested", it) }
        put("gdiScaling", gdiScaling)
        put("disableWindowFiltering", disableWindowFiltering)
        put("segmentHeap", segmentHeap)
        activeCodePage?.let { put("activeCodePage", it) }
        if (customManifestAppends.isNotEmpty()) {
            put("customManifestAppends", customManifestAppends.map { it.toJsonMap() })
        }
        versionInfo?.let { put("versionInfo", it.toJsonMap()) }
        icon?.let { put("icon", it) }
        uninstallIcon?.let { put("uninstallIcon", it) }
        if (extraIcons.isNotEmpty()) put("extraIcons", extraIcons.map { it.toJsonMap() })
        branding?.let { put("branding", it.toJsonMap()) }
        put("crcCheck", crcCheck.wireValue)
        put("allowSkipFiles", allowSkipFiles)
        if (dllCharacteristicsAdd != 0) put("dllCharacteristicsAdd", dllCharacteristicsAdd)
        if (dllCharacteristicsRemove != 0) put("dllCharacteristicsRemove", dllCharacteristicsRemove)
        subsystemVersion?.let { put("subsystemVersion", listOf(it.first, it.second)) }
    }
}

data class UiWindowSizeSpec(val width: Int, val height: Int) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf("width" to width, "height" to height)
}

data class SpecFont(val faceName: String, val size: Int) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf("faceName" to faceName, "size" to size)
}

data class SpecBgGradient(val topRgb: Long, val bottomRgb: Long, val textRgb: Long? = null) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("topRgb", topRgb)
        put("bottomRgb", bottomRgb)
        textRgb?.let { put("textRgb", it) }
    }
}

data class SpecBgFont(
    val faceName: String,
    val height: Int = 40,
    val weight: Int = 700,
    val italic: Boolean = false,
    val underline: Boolean = false,
    val strikeOut: Boolean = false
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf(
        "faceName" to faceName,
        "height" to height,
        "weight" to weight,
        "italic" to italic,
        "underline" to underline,
        "strikeOut" to strikeOut
    )
}

sealed class InstallColorsSpec {
    abstract fun toJsonValue(): Any

    data object Windows : InstallColorsSpec() {
        override fun toJsonValue(): Any = "windows"
    }

    data class Custom(val foregroundRgb: Long, val backgroundRgb: Long) : InstallColorsSpec() {
        override fun toJsonValue(): Any = linkedMapOf(
            "custom" to linkedMapOf(
                "foregroundRgb" to foregroundRgb,
                "backgroundRgb" to backgroundRgb
            )
        )
    }
}

sealed class LicenseBgSpec {
    abstract fun toJsonValue(): Any

    data object Gray : LicenseBgSpec() {
        override fun toJsonValue(): Any = "gray"
    }

    data object Windows : LicenseBgSpec() {
        override fun toJsonValue(): Any = "windows"
    }

    data class Rgb(val rgb: Long) : LicenseBgSpec() {
        override fun toJsonValue(): Any = linkedMapOf("rgb" to rgb)
    }
}

data class ButtonTextsSpec(
    val back: String? = null,
    val next: String? = null,
    val cancel: String? = null,
    val close: String? = null,
    val install: String? = null,
    val uninstall: String? = null,
    val details: String? = null
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        back?.let { put("back", it) }
        next?.let { put("next", it) }
        cancel?.let { put("cancel", it) }
        close?.let { put("close", it) }
        install?.let { put("install", it) }
        uninstall?.let { put("uninstall", it) }
        details?.let { put("details", it) }
    }
}

sealed class SpaceTextsSpec {
    abstract fun toJsonValue(): Any

    data object Disabled : SpaceTextsSpec() {
        override fun toJsonValue(): Any = "disabled"
    }

    data class Custom(val required: String? = null, val available: String? = null) : SpaceTextsSpec() {
        override fun toJsonValue(): Any = linkedMapOf(
            "custom" to linkedMapOf<String, Any?>().apply {
                required?.let { put("required", it) }
                available?.let { put("available", it) }
            }
        )
    }
}

data class FileErrorTextSpec(val withIgnore: String? = null, val withoutIgnore: String? = null) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        withIgnore?.let { put("withIgnore", it) }
        withoutIgnore?.let { put("withoutIgnore", it) }
    }
}

data class WelcomePageSpec(
    val title: String? = null,
    val text: String? = null,
    val nextButtonText: String? = null
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        title?.let { put("title", it) }
        text?.let { put("text", it) }
        nextButtonText?.let { put("nextButtonText", it) }
    }
}

sealed class LicenseForceSelectionSpec {
    abstract fun toJsonValue(): Any

    data object Off : LicenseForceSelectionSpec() {
        override fun toJsonValue(): Any = "off"
    }

    data class Checkbox(val acceptText: String? = null) : LicenseForceSelectionSpec() {
        override fun toJsonValue(): Any = linkedMapOf(
            "checkbox" to linkedMapOf<String, Any?>().apply {
                acceptText?.let { put("acceptText", it) }
            }
        )
    }

    data class RadioButtons(val acceptText: String? = null, val declineText: String? = null) :
        LicenseForceSelectionSpec() {
        override fun toJsonValue(): Any = linkedMapOf(
            "radioButtons" to linkedMapOf<String, Any?>().apply {
                acceptText?.let { put("acceptText", it) }
                declineText?.let { put("declineText", it) }
            }
        )
    }
}

data class LicensePageSpec(
    val file: String? = null,
    val text: String? = null,
    val rtf: String? = null,
    val langString: String? = null,
    val forceSelection: LicenseForceSelectionSpec = LicenseForceSelectionSpec.Off,
    val headerText: String? = null,
    val buttonText: String? = null
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        file?.let { put("file", it) }
        text?.let { put("text", it) }
        rtf?.let { put("rtf", it) }
        langString?.let { put("langString", it) }
        put("forceSelection", forceSelection.toJsonValue())
        headerText?.let { put("headerText", it) }
        buttonText?.let { put("buttonText", it) }
    }
}

data class StartMenuSpec(
    val defaultFolder: String? = null,
    val registryRoot: RegRoot? = null,
    val registryKey: String? = null,
    val registryValue: String? = null,
    val disableCheckbox: Boolean = false,
    val varName: String? = null
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        defaultFolder?.let { put("defaultFolder", it) }
        registryRoot?.let { put("registryRoot", it.wireValue) }
        registryKey?.let { put("registryKey", it) }
        registryValue?.let { put("registryValue", it) }
        put("disableCheckbox", disableCheckbox)
        varName?.let { put("varName", it) }
    }
}

data class FinishPageSpec(
    val title: String? = null,
    val text: String? = null,
    val run: String? = null,
    val runParameters: String? = null,
    val runText: String? = null,
    val runChecked: Boolean = true,
    val showReadme: String? = null,
    val showReadmeText: String? = null,
    val showReadmeChecked: Boolean = false,
    val linkText: String? = null,
    val linkLocation: String? = null,
    val rebootSupport: Boolean = false
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        title?.let { put("title", it) }
        text?.let { put("text", it) }
        run?.let { put("run", it) }
        runParameters?.let { put("runParameters", it) }
        runText?.let { put("runText", it) }
        put("runChecked", runChecked)
        showReadme?.let { put("showReadme", it) }
        showReadmeText?.let { put("showReadmeText", it) }
        put("showReadmeChecked", showReadmeChecked)
        linkText?.let { put("linkText", it) }
        linkLocation?.let { put("linkLocation", it) }
        put("rebootSupport", rebootSupport)
    }
}

sealed class LayoutNode {
    abstract fun toJsonMap(): Map<String, Any?>
}

data class LayoutContainer(
    val type: LayoutContainerKind,
    val id: String? = null,
    val gap: Int = 0,
    val padding: Edges? = null,
    val margin: Edges? = null,
    val align: LayoutAlign = LayoutAlign.STRETCH,
    val justify: LayoutJustify = LayoutJustify.START,
    val columns: Int = 0,
    val flex: Int = 0,
    val width: Int = 0,
    val height: Int = 0,
    val minWidth: Int = 0,
    val minHeight: Int = 0,
    val maxWidth: Int = 0,
    val maxHeight: Int = 0,
    val colSpan: Int = 0,
    val bgColor: Long? = null,
    val borderColor: Long? = null,
    val borderRadius: Int = 0,
    val gradientTo: Long? = null,
    val gradientAngle: Int = 0,
    val children: List<LayoutNode> = emptyList()
) : LayoutNode() {
    override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("type", type.wireValue)
        id?.let { put("id", it) }
        if (gap != 0) put("gap", gap)
        padding?.let { put("padding", it.toJsonValue()) }
        margin?.let { put("margin", it.toJsonValue()) }
        put("align", align.wireValue)
        put("justify", justify.wireValue)
        if (columns != 0) put("columns", columns)
        if (flex != 0) put("flex", flex)
        if (width != 0) put("width", width)
        if (height != 0) put("height", height)
        if (minWidth != 0) put("minWidth", minWidth)
        if (minHeight != 0) put("minHeight", minHeight)
        if (maxWidth != 0) put("maxWidth", maxWidth)
        if (maxHeight != 0) put("maxHeight", maxHeight)
        if (colSpan != 0) put("colSpan", colSpan)
        bgColor?.let { put("bgColor", it) }
        borderColor?.let { put("borderColor", it) }
        if (borderRadius != 0) put("borderRadius", borderRadius)
        gradientTo?.let { put("gradientTo", it) }
        if (gradientAngle != 0) put("gradientAngle", gradientAngle)
        if (children.isNotEmpty()) put("children", children.map { it.toJsonMap() })
    }
}

data class CustomControlSpec(
    val id: String,
    val kind: CustomControlKind,
    val x: Int = 0,
    val y: Int = 0,
    val width: Int = 0,
    val height: Int = 0,
    val text: String = "",
    val bindVar: String? = null,
    val options: List<String> = emptyList(),
    val checked: Boolean = false,
    val flags: Long = 0,
    val onChange: CallbackHandler? = null,
    val onClick: CallbackHandler? = null,
    val fontName: String? = null,
    val fontSize: Int = 0,
    val bold: Boolean = false,
    val color: Long? = null,
    val bgColor: Long? = null,
    val bgTransparent: Boolean = false,
    val placeholder: String? = null,
    val tooltip: String? = null,
    val borderRadius: Int = 0,
    val borderColor: Long? = null,
    val gradientTo: Long? = null,
    val gradientAngle: Int = 0,
    val src: String? = null,
    val fit: ImageFit = ImageFit.CONTAIN,
    val value: Int = 0,
    val min: Int = 0,
    val max: Int = 0,
    val marquee: Boolean = false,
    val disabled: Boolean = false,
    val hidden: Boolean = false,
    val flex: Int = 0,
    val minWidth: Int = 0,
    val minHeight: Int = 0,
    val maxWidth: Int = 0,
    val maxHeight: Int = 0,
    val colSpan: Int = 0,
    val margin: Edges? = null
) : LayoutNode() {
    override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("id", id)
        put("kind", kind.wireValue)
        put("x", x)
        put("y", y)
        put("width", width)
        put("height", height)
        if (text.isNotEmpty()) put("text", text)
        bindVar?.let { put("bindVar", it) }
        if (options.isNotEmpty()) put("options", options)
        if (checked) put("checked", true)
        if (flags != 0L) put("flags", flags)
        onChange?.let { put("onChange", it.toJsonValue()) }
        onClick?.let { put("onClick", it.toJsonValue()) }
        fontName?.let { put("fontName", it) }
        if (fontSize != 0) put("fontSize", fontSize)
        if (bold) put("bold", true)
        color?.let { put("color", it) }
        bgColor?.let { put("bgColor", it) }
        if (bgTransparent) put("bgTransparent", true)
        placeholder?.let { put("placeholder", it) }
        tooltip?.let { put("tooltip", it) }
        if (borderRadius != 0) put("borderRadius", borderRadius)
        borderColor?.let { put("borderColor", it) }
        gradientTo?.let { put("gradientTo", it) }
        if (gradientAngle != 0) put("gradientAngle", gradientAngle)
        src?.let { put("src", it) }
        if (fit != ImageFit.CONTAIN) put("fit", fit.wireValue)
        if (value != 0) put("value", value)
        if (min != 0) put("min", min)
        if (max != 0) put("max", max)
        if (marquee) put("marquee", true)
        if (disabled) put("disabled", true)
        if (hidden) put("hidden", true)
        if (flex != 0) put("flex", flex)
        if (minWidth != 0) put("minWidth", minWidth)
        if (minHeight != 0) put("minHeight", minHeight)
        if (maxWidth != 0) put("maxWidth", maxWidth)
        if (maxHeight != 0) put("maxHeight", maxHeight)
        if (colSpan != 0) put("colSpan", colSpan)
        margin?.let { put("margin", it.toJsonValue()) }
    }
}

data class SpecPage(
    val kind: PageKind,
    val dlgId: Int? = null,
    val preFunc: String? = null,
    val showFunc: String? = null,
    val leaveFunc: String? = null,
    val onCreate: CallbackHandler? = null,
    val onShow: CallbackHandler? = null,
    val onLeave: CallbackHandler? = null,
    val caption: String? = null,
    val headerTitle: String? = null,
    val headerSubtitle: String? = null,
    val fullWindow: Boolean = false,
    val finishRunChecked: Boolean? = null,
    val finishReadmeChecked: Boolean? = null,
    val finishLinkUrl: String? = null,
    val backText: String? = null,
    val nextText: String? = null,
    val clickNextText: String? = null,
    val cancelText: String? = null,
    val dirVar: String? = null,
    val license: LicensePageSpec? = null,
    val flags: Long = 0,
    val parms: List<String> = emptyList(),
    val controls: List<CustomControlSpec> = emptyList(),
    val layout: LayoutNode? = null
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("kind", kind.wireValue)
        dlgId?.let { put("dlgId", it) }
        preFunc?.let { put("preFunc", it) }
        showFunc?.let { put("showFunc", it) }
        leaveFunc?.let { put("leaveFunc", it) }
        onCreate?.let { put("onCreate", it.toJsonValue()) }
        onShow?.let { put("onShow", it.toJsonValue()) }
        onLeave?.let { put("onLeave", it.toJsonValue()) }
        caption?.let { put("caption", it) }
        headerTitle?.let { put("headerTitle", it) }
        headerSubtitle?.let { put("headerSubtitle", it) }
        if (fullWindow) put("fullWindow", true)
        finishRunChecked?.let { put("finishRunChecked", it) }
        finishReadmeChecked?.let { put("finishReadmeChecked", it) }
        finishLinkUrl?.let { put("finishLinkUrl", it) }
        backText?.let { put("backText", it) }
        nextText?.let { put("nextText", it) }
        clickNextText?.let { put("clickNextText", it) }
        cancelText?.let { put("cancelText", it) }
        dirVar?.let { put("dirVar", it) }
        license?.let { put("license", it.toJsonMap()) }
        if (flags != 0L) put("flags", flags)
        if (parms.isNotEmpty()) put("parms", parms)
        if (controls.isNotEmpty()) put("controls", controls.map { it.toJsonMap() })
        layout?.let { put("layout", it.toJsonMap()) }
    }
}

data class UiSpec(
    val theme: UiTheme = UiTheme.MUI2,
    val uiFile: String? = null,
    val checkBitmap: String? = null,
    val windowIcon: Boolean = true,
    val headerBitmap: String? = null,
    val headerBitmapRight: Boolean = false,
    val welcomeBitmap: String? = null,
    val unwelcomeBitmap: String? = null,
    val bgColor: Long? = null,
    val textColor: Long? = null,
    val headerTransparentText: Boolean = false,
    val windowSize: UiWindowSizeSpec? = null,
    val resizable: Boolean = false,
    val colorScheme: UiColorScheme = UiColorScheme.LIGHT,
    val backdrop: UiBackdrop = UiBackdrop.NONE,
    val cornerPreference: UiCornerPreference = UiCornerPreference.DEFAULT,
    val accentColor: Long? = null,
    val font: SpecFont? = null,
    val bgGradient: SpecBgGradient? = null,
    val bgFont: SpecBgFont? = null,
    val installColors: InstallColorsSpec? = null,
    val licenseBg: LicenseBgSpec? = null,
    val progressSmooth: Boolean = false,
    val progressColored: Boolean = false,
    val caption: String? = null,
    val uninstallCaption: String? = null,
    val completedText: String? = null,
    val buttonTexts: ButtonTextsSpec? = null,
    val spaceTexts: SpaceTextsSpec? = null,
    val fileErrorText: FileErrorTextSpec? = null,
    val welcome: WelcomePageSpec? = null,
    val license: LicensePageSpec? = null,
    val startMenu: StartMenuSpec? = null,
    val finish: FinishPageSpec? = null,
    val pages: List<SpecPage> = emptyList(),
    val enableLastPageCancel: Boolean = false,
    val uninstEnableLastPageCancel: Boolean = false
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("theme", theme.wireValue)
        uiFile?.let { put("uiFile", it) }
        checkBitmap?.let { put("checkBitmap", it) }
        put("windowIcon", windowIcon)
        headerBitmap?.let { put("headerBitmap", it) }
        if (headerBitmapRight) put("headerBitmapRight", true)
        welcomeBitmap?.let { put("welcomeBitmap", it) }
        unwelcomeBitmap?.let { put("unwelcomeBitmap", it) }
        bgColor?.let { put("bgColor", it) }
        textColor?.let { put("textColor", it) }
        if (headerTransparentText) put("headerTransparentText", true)
        windowSize?.let { put("windowSize", it.toJsonMap()) }
        if (resizable) put("resizable", true)
        put("colorScheme", colorScheme.wireValue)
        put("backdrop", backdrop.wireValue)
        put("cornerPreference", cornerPreference.wireValue)
        accentColor?.let { put("accentColor", it) }
        font?.let { put("font", it.toJsonMap()) }
        bgGradient?.let { put("bgGradient", it.toJsonMap()) }
        bgFont?.let { put("bgFont", it.toJsonMap()) }
        installColors?.let { put("installColors", it.toJsonValue()) }
        licenseBg?.let { put("licenseBg", it.toJsonValue()) }
        if (progressSmooth) put("progressSmooth", true)
        if (progressColored) put("progressColored", true)
        caption?.let { put("caption", it) }
        uninstallCaption?.let { put("uninstallCaption", it) }
        completedText?.let { put("completedText", it) }
        buttonTexts?.let { put("buttonTexts", it.toJsonMap()) }
        spaceTexts?.let { put("spaceTexts", it.toJsonValue()) }
        fileErrorText?.let { put("fileErrorText", it.toJsonMap()) }
        welcome?.let { put("welcome", it.toJsonMap()) }
        license?.let { put("license", it.toJsonMap()) }
        startMenu?.let { put("startMenu", it.toJsonMap()) }
        finish?.let { put("finish", it.toJsonMap()) }
        if (pages.isNotEmpty()) put("pages", pages.map { it.toJsonMap() })
        if (enableLastPageCancel) put("enableLastPageCancel", true)
        if (uninstEnableLastPageCancel) put("uninstEnableLastPageCancel", true)
    }
}

data class FileEntrySpec(
    val source: String? = null,
    val inlineBytes: ByteArray? = null,
    val inlineText: String? = null,
    val inlineBase64: String? = null,
    val dest: String,
    val overwrite: OverwriteMode = OverwriteMode.ON,
    val reserve: Boolean = false,
    val noCompress: Boolean = false,
    val compressLevel: Int? = null,
    val attributes: Long? = null
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        source?.let { put("source", it) }
        inlineBytes?.let { put("inlineBytes", it) }
        inlineText?.let { put("inlineText", it) }
        inlineBase64?.let { put("inlineBase64", it) }
        put("dest", dest)
        put("overwrite", overwrite.wireValue)
        if (reserve) put("reserve", true)
        if (noCompress) put("noCompress", true)
        compressLevel?.let { put("compressLevel", it) }
        attributes?.let { put("attributes", it) }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is FileEntrySpec) return false
        return source == other.source &&
            inlineBytes.contentEquals(other.inlineBytes) &&
            inlineText == other.inlineText &&
            inlineBase64 == other.inlineBase64 &&
            dest == other.dest &&
            overwrite == other.overwrite &&
            reserve == other.reserve &&
            noCompress == other.noCompress &&
            compressLevel == other.compressLevel &&
            attributes == other.attributes
    }

    override fun hashCode(): Int {
        var result = source?.hashCode() ?: 0
        result = 31 * result + (inlineBytes?.contentHashCode() ?: 0)
        result = 31 * result + (inlineText?.hashCode() ?: 0)
        result = 31 * result + (inlineBase64?.hashCode() ?: 0)
        result = 31 * result + dest.hashCode()
        result = 31 * result + overwrite.hashCode()
        result = 31 * result + reserve.hashCode()
        result = 31 * result + noCompress.hashCode()
        result = 31 * result + (compressLevel ?: 0)
        result = 31 * result + (attributes?.hashCode() ?: 0)
        return result
    }
}

data class FileGlobSpec(
    val baseDir: String,
    val include: List<String> = emptyList(),
    val exclude: List<String> = emptyList(),
    val destDir: String = "\$INSTDIR",
    val preserveStructure: Boolean = true,
    val failIfEmpty: Boolean = true,
    val overwrite: OverwriteMode = OverwriteMode.ON,
    val reserve: Boolean = false,
    val noCompress: Boolean = false
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("baseDir", baseDir)
        if (include.isNotEmpty()) put("include", include)
        if (exclude.isNotEmpty()) put("exclude", exclude)
        put("destDir", destDir)
        put("preserveStructure", preserveStructure)
        put("failIfEmpty", failIfEmpty)
        put("overwrite", overwrite.wireValue)
        if (reserve) put("reserve", true)
        if (noCompress) put("noCompress", true)
    }
}

data class RegEntrySpec(
    val root: RegRoot,
    val subkey: String,
    val name: String,
    val kind: RegValueKind = RegValueKind.SZ,
    val value: String,
    val removeOnUninstall: Boolean = true
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf(
        "root" to root.wireValue,
        "subkey" to subkey,
        "name" to name,
        "kind" to kind.wireValue,
        "value" to value,
        "removeOnUninstall" to removeOnUninstall
    )
}

data class IniEntrySpec(
    val file: String,
    val section: String,
    val key: String,
    val value: String,
    val removeOnUninstall: Boolean = true
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf(
        "file" to file,
        "section" to section,
        "key" to key,
        "value" to value,
        "removeOnUninstall" to removeOnUninstall
    )
}

data class ShortcutSpec(
    val link: String,
    val target: String,
    val parameters: String? = null,
    val iconFile: String? = null,
    val iconIndex: Int = 0,
    val showCmd: ShowWindowCmd? = null,
    val hotkey: Int = 0,
    val description: String? = null,
    val noWorkingDir: Boolean = false,
    val removeOnUninstall: Boolean = true
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("link", link)
        put("target", target)
        parameters?.let { put("parameters", it) }
        iconFile?.let { put("iconFile", it) }
        if (iconIndex != 0) put("iconIndex", iconIndex)
        showCmd?.let { put("showCmd", it.wireValue) }
        if (hotkey != 0) put("hotkey", hotkey)
        description?.let { put("description", it) }
        if (noWorkingDir) put("noWorkingDir", true)
        put("removeOnUninstall", removeOnUninstall)
    }
}

data class EnvVarSpec(
    val scope: EnvScope = EnvScope.USER,
    val name: String,
    val value: String,
    val appendPath: Boolean = false,
    val prependPath: Boolean = false,
    val removeOnUninstall: Boolean = true
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf(
        "scope" to scope.wireValue,
        "name" to name,
        "value" to value,
        "appendPath" to appendPath,
        "prependPath" to prependPath,
        "removeOnUninstall" to removeOnUninstall
    )
}

data class SpecSection(
    val id: String? = null,
    val name: String,
    val description: String? = null,
    val selected: Boolean = true,
    val readOnly: Boolean = false,
    val bold: Boolean = false,
    val hidden: Boolean = false,
    val expanded: Boolean = false,
    val group: Boolean = false,
    val children: List<SpecSection> = emptyList(),
    val installTypes: List<Int> = emptyList(),
    val extraSizeKb: Long = 0,
    val files: List<FileEntrySpec> = emptyList(),
    val filesGlob: List<FileGlobSpec> = emptyList(),
    val dirs: List<String> = emptyList(),
    val registry: List<RegEntrySpec> = emptyList(),
    val ini: List<IniEntrySpec> = emptyList(),
    val shortcuts: List<ShortcutSpec> = emptyList(),
    val envVars: List<EnvVarSpec> = emptyList(),
    val steps: ScriptBody? = null
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        id?.let { put("id", it) }
        put("name", name)
        description?.let { put("description", it) }
        put("selected", selected)
        if (readOnly) put("readOnly", true)
        if (bold) put("bold", true)
        if (hidden) put("hidden", true)
        if (expanded) put("expanded", true)
        if (group) put("group", true)
        if (children.isNotEmpty()) put("children", children.map { it.toJsonMap() })
        if (installTypes.isNotEmpty()) put("installTypes", installTypes)
        if (extraSizeKb != 0L) put("extraSizeKb", extraSizeKb)
        if (files.isNotEmpty()) put("files", files.map { it.toJsonMap() })
        if (filesGlob.isNotEmpty()) put("filesGlob", filesGlob.map { it.toJsonMap() })
        if (dirs.isNotEmpty()) put("dirs", dirs)
        if (registry.isNotEmpty()) put("registry", registry.map { it.toJsonMap() })
        if (ini.isNotEmpty()) put("ini", ini.map { it.toJsonMap() })
        if (shortcuts.isNotEmpty()) put("shortcuts", shortcuts.map { it.toJsonMap() })
        if (envVars.isNotEmpty()) put("envVars", envVars.map { it.toJsonMap() })
        steps?.let { put("steps", it.toJsonValue()) }
    }
}

data class ArpSpec(
    val enabled: Boolean = true,
    val registryRoot: RegRoot? = null,
    val registryKey: String? = null,
    val displayName: String? = null,
    val displayVersion: String? = null,
    val publisher: String? = null,
    val displayIcon: String? = null,
    val installLocation: String? = null,
    val uninstallString: String? = null,
    val quietUninstallString: String? = null,
    val urlInfoAbout: String? = null,
    val helpLink: String? = null,
    val urlUpdateInfo: String? = null,
    val contact: String? = null,
    val comments: String? = null,
    val estimatedSizeKb: Long? = null,
    val noModify: Boolean = true,
    val noRepair: Boolean = true
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("enabled", enabled)
        registryRoot?.let { put("registryRoot", it.wireValue) }
        registryKey?.let { put("registryKey", it) }
        displayName?.let { put("displayName", it) }
        displayVersion?.let { put("displayVersion", it) }
        publisher?.let { put("publisher", it) }
        displayIcon?.let { put("displayIcon", it) }
        installLocation?.let { put("installLocation", it) }
        uninstallString?.let { put("uninstallString", it) }
        quietUninstallString?.let { put("quietUninstallString", it) }
        urlInfoAbout?.let { put("urlInfoAbout", it) }
        helpLink?.let { put("helpLink", it) }
        urlUpdateInfo?.let { put("urlUpdateInfo", it) }
        contact?.let { put("contact", it) }
        comments?.let { put("comments", it) }
        estimatedSizeKb?.let { put("estimatedSizeKb", it) }
        put("noModify", noModify)
        put("noRepair", noRepair)
    }
}

data class UpgradeSpec(
    val mode: UpgradeMode = UpgradeMode.NONE,
    val onFailure: UpgradeFailurePolicy = UpgradeFailurePolicy.PROMPT,
    val verifyPublisher: Boolean = true,
    val authorizedKeys: List<String> = emptyList(),
    val allowDowngrade: Boolean = false,
    val minUpgradeVersion: String? = null,
    val legacyMigration: LegacyMigrationPolicy = LegacyMigrationPolicy.AUTO,
    val verifyTarget: String? = null,
    val closeProcesses: List<String> = emptyList(),
    val registryRoot: RegRoot? = null,
    val registryKey: String? = null,
    val failurePrompt: String? = null,
    val processCloseTimeoutMs: Int? = null
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("mode", mode.wireValue)
        put("onFailure", onFailure.wireValue)
        put("verifyPublisher", verifyPublisher)
        if (authorizedKeys.isNotEmpty()) put("authorizedKeys", authorizedKeys)
        if (allowDowngrade) put("allowDowngrade", true)
        minUpgradeVersion?.let { put("minUpgradeVersion", it) }
        put("legacyMigration", legacyMigration.wireValue)
        verifyTarget?.let { put("verifyTarget", it) }
        if (closeProcesses.isNotEmpty()) put("closeProcesses", closeProcesses)
        registryRoot?.let { put("registryRoot", it.wireValue) }
        registryKey?.let { put("registryKey", it) }
        failurePrompt?.let { put("failurePrompt", it) }
        processCloseTimeoutMs?.let { put("processCloseTimeoutMs", it) }
    }
}

data class UninstallSpec(
    val enabled: Boolean = true,
    val autoUninstall: Boolean = true,
    val filename: String = "uninstall.exe",
    val payload: UninstallerPayloadMode = UninstallerPayloadMode.COMPACT,
    val deleteInstallDir: Boolean = true,
    val steps: ScriptBody? = null,
    val sections: List<SpecSection> = emptyList(),
    val pages: List<SpecPage> = emptyList()
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("enabled", enabled)
        put("autoUninstall", autoUninstall)
        put("filename", filename)
        put("payload", payload.wireValue)
        put("deleteInstallDir", deleteInstallDir)
        steps?.let { put("steps", it.toJsonValue()) }
        if (sections.isNotEmpty()) put("sections", sections.map { it.toJsonMap() })
        if (pages.isNotEmpty()) put("pages", pages.map { it.toJsonMap() })
    }
}

data class SpecLanguage(
    val langId: Int,
    val name: String? = null,
    val fontName: String? = null,
    val fontSize: Int? = null,
    val rtl: Boolean = false,
    val file: String? = null,
    val strings: Map<String, String> = emptyMap()
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("langId", langId)
        name?.let { put("name", it) }
        fontName?.let { put("fontName", it) }
        fontSize?.let { put("fontSize", it) }
        if (rtl) put("rtl", true)
        file?.let { put("file", it) }
        if (strings.isNotEmpty()) put("strings", LinkedHashMap(strings))
    }
}

/**
 * Canonical RSIS `InstallerSpec` matching `rsis-sdk/v1`.
 */
data class InstallerSpec(
    val schemaVersion: Int = 1,
    val id: String? = null,
    val name: String,
    val nameDa: String? = null,
    val version: String? = null,
    val publisher: String? = null,
    val description: String? = null,
    val outFile: String = "setup.exe",
    val arch: TargetArch = TargetArch.X64,
    val installDir: String? = null,
    val installDirAutoAppend: String? = null,
    val installDirRegKey: InstallDirRegKeySpec? = null,
    val sourceDateEpoch: Long? = null,
    val baseDir: String? = null,
    val silentInstall: SilentInstall = SilentInstall.NORMAL,
    val silentUninstall: SilentUninstall = SilentUninstall.NORMAL,
    val autoClose: Boolean = false,
    val showInstDetails: ShowDetails = ShowDetails.HIDE,
    val showUninstDetails: ShowDetails = ShowDetails.HIDE,
    val allowRootDir: Boolean = false,
    val fileBufSizeMb: Int? = null,
    val compression: CompressionSpec = CompressionSpec(),
    val pe: PeSpec = PeSpec(),
    val ui: UiSpec = UiSpec(),
    val languages: List<SpecLanguage> = emptyList(),
    val langStrings: Map<String, Map<String, String>> = emptyMap(),
    val licenseLangStrings: Map<String, Map<String, String>> = emptyMap(),
    val installTypes: List<String> = emptyList(),
    val customInstallTypeText: String? = null,
    val noCustomInstallType: Boolean = false,
    val componentsOnlyOnCustom: Boolean = false,
    val sections: List<SpecSection> = emptyList(),
    val files: List<FileEntrySpec> = emptyList(),
    val filesGlob: List<FileGlobSpec> = emptyList(),
    val dirs: List<String> = emptyList(),
    val registry: List<RegEntrySpec> = emptyList(),
    val ini: List<IniEntrySpec> = emptyList(),
    val shortcuts: List<ShortcutSpec> = emptyList(),
    val envVars: List<EnvVarSpec> = emptyList(),
    val steps: ScriptBody? = null,
    val arp: ArpSpec? = null,
    val upgrade: UpgradeSpec? = null,
    val uninstall: UninstallSpec? = null,
    val autoUninstall: Boolean? = null,
    val variables: Map<String, String> = emptyMap(),
    val functions: List<SpecFunction> = emptyList(),
    val uninstallFunctions: List<SpecFunction> = emptyList(),
    val callbacks: SpecCallbacks = SpecCallbacks(),
    val uninstallCallbacks: SpecCallbacks = SpecCallbacks()
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        put("schemaVersion", schemaVersion)
        id?.let { put("id", it) }
        put("name", name)
        nameDa?.let { put("nameDa", it) }
        version?.let { put("version", it) }
        publisher?.let { put("publisher", it) }
        description?.let { put("description", it) }
        put("outFile", outFile)
        put("arch", arch.wireValue)
        installDir?.let { put("installDir", it) }
        installDirAutoAppend?.let { put("installDirAutoAppend", it) }
        installDirRegKey?.let { put("installDirRegKey", it.toJsonMap()) }
        sourceDateEpoch?.let { put("sourceDateEpoch", it) }
        baseDir?.let { put("baseDir", it) }
        put("silentInstall", silentInstall.wireValue)
        put("silentUninstall", silentUninstall.wireValue)
        if (autoClose) put("autoClose", true)
        if (showInstDetails != ShowDetails.HIDE) put("showInstDetails", showInstDetails.wireValue)
        if (showUninstDetails != ShowDetails.HIDE) put("showUninstDetails", showUninstDetails.wireValue)
        if (allowRootDir) put("allowRootDir", true)
        fileBufSizeMb?.let { put("fileBufSizeMb", it) }
        put("compression", compression.toJsonMap())
        put("pe", pe.toJsonMap())
        put("ui", ui.toJsonMap())
        if (languages.isNotEmpty()) put("languages", languages.map { it.toJsonMap() })
        if (langStrings.isNotEmpty()) {
            put("langStrings", langStrings.entries.associateTo(LinkedHashMap()) { (k, v) -> k to LinkedHashMap(v) })
        }
        if (licenseLangStrings.isNotEmpty()) {
            put(
                "licenseLangStrings",
                licenseLangStrings.entries.associateTo(LinkedHashMap()) { (k, v) -> k to LinkedHashMap(v) }
            )
        }
        if (installTypes.isNotEmpty()) put("installTypes", installTypes)
        customInstallTypeText?.let { put("customInstallTypeText", it) }
        if (noCustomInstallType) put("noCustomInstallType", true)
        if (componentsOnlyOnCustom) put("componentsOnlyOnCustom", true)
        if (sections.isNotEmpty()) put("sections", sections.map { it.toJsonMap() })
        if (files.isNotEmpty()) put("files", files.map { it.toJsonMap() })
        if (filesGlob.isNotEmpty()) put("filesGlob", filesGlob.map { it.toJsonMap() })
        if (dirs.isNotEmpty()) put("dirs", dirs)
        if (registry.isNotEmpty()) put("registry", registry.map { it.toJsonMap() })
        if (ini.isNotEmpty()) put("ini", ini.map { it.toJsonMap() })
        if (shortcuts.isNotEmpty()) put("shortcuts", shortcuts.map { it.toJsonMap() })
        if (envVars.isNotEmpty()) put("envVars", envVars.map { it.toJsonMap() })
        steps?.let { put("steps", it.toJsonValue()) }
        arp?.let { put("arp", it.toJsonMap()) }
        upgrade?.let { put("upgrade", it.toJsonMap()) }
        uninstall?.let { put("uninstall", it.toJsonMap()) }
        autoUninstall?.let { put("autoUninstall", it) }
        if (variables.isNotEmpty()) put("variables", LinkedHashMap(variables))
        if (functions.isNotEmpty()) put("functions", functions.map { it.toJsonMap() })
        if (uninstallFunctions.isNotEmpty()) put("uninstallFunctions", uninstallFunctions.map { it.toJsonMap() })
        if (!callbacks.isEmpty()) put("callbacks", callbacks.toJsonMap())
        if (!uninstallCallbacks.isEmpty()) put("uninstallCallbacks", uninstallCallbacks.toJsonMap())
    }
}

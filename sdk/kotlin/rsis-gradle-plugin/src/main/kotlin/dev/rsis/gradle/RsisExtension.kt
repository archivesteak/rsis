package dev.rsis.gradle

import dev.rsis.sdk.CompressionCodec
import dev.rsis.sdk.CustomControlSpec
import dev.rsis.sdk.InstallerBuilder
import dev.rsis.sdk.InstallerSpec
import dev.rsis.sdk.LayoutContainer
import dev.rsis.sdk.LayoutNode
import dev.rsis.sdk.RsisBuildOptions
import dev.rsis.sdk.RsisCli
import dev.rsis.sdk.RsisDsl
import dev.rsis.sdk.SpecPage
import dev.rsis.sdk.SpecSection
import dev.rsis.sdk.TargetArch
import dev.rsis.sdk.UiBackdrop
import dev.rsis.sdk.UiColorScheme
import dev.rsis.sdk.UiCornerPreference
import dev.rsis.sdk.UiTheme
import dev.rsis.sdk.packaging.RsisAppDistribution
import dev.rsis.sdk.packaging.RsisPackager
import dev.rsis.sdk.packaging.RsisWindowsSettings
import org.gradle.api.Action
import org.gradle.api.file.Directory
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.ProjectLayout
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.provider.Provider
import org.gradle.api.tasks.TaskProvider
import java.io.File
import java.nio.file.Path
import java.nio.file.Paths
import javax.inject.Inject

/**
 * Mutable Gradle DSL builder for [RsisWindowsSettings].
 * Defaults to classic native Win32 MUI2 styling; Dark/Mica/Rounded corners are opt-in.
 */
@RsisDsl
class RsisWindowsSettingsBuilder {
    var perUserInstall: Boolean = true
    var menu: Boolean = true
    var menuGroup: String? = null
    var shortcut: Boolean = false
    var desktopShortcut: Boolean = false
    var dirChooser: Boolean = true
    var iconFile: Path? = null
    var licenseFile: Path? = null
    var upgradeUuid: String? = null
    var appId: String? = null
    var closeProcesses: MutableList<String> = mutableListOf()
    var arch: TargetArch = TargetArch.X64
    var compression: CompressionCodec = CompressionCodec.ZSTD
    var compressionLevel: Int? = null
    var uiTheme: UiTheme = UiTheme.MUI2
    var colorScheme: UiColorScheme = UiColorScheme.LIGHT
    var backdrop: UiBackdrop = UiBackdrop.NONE
    var cornerPreference: UiCornerPreference = UiCornerPreference.DEFAULT
    private var customizer: (InstallerBuilder.() -> Unit)? = null

    fun closeProcesses(vararg names: String) {
        closeProcesses.addAll(names)
    }

    fun customize(block: InstallerBuilder.() -> Unit) {
        val prev = customizer
        customizer = {
            prev?.invoke(this)
            block()
        }
    }

    fun build(): RsisWindowsSettings = RsisWindowsSettings(
        perUserInstall = perUserInstall,
        menu = menu,
        menuGroup = menuGroup,
        shortcut = shortcut,
        desktopShortcut = desktopShortcut,
        dirChooser = dirChooser,
        iconFile = iconFile,
        licenseFile = licenseFile,
        upgradeUuid = upgradeUuid,
        appId = appId,
        closeProcesses = closeProcesses.toList(),
        arch = arch,
        compression = compression,
        compressionLevel = compressionLevel,
        uiTheme = uiTheme,
        colorScheme = colorScheme,
        backdrop = backdrop,
        cornerPreference = cornerPreference,
        customizer = customizer
    )
}

/**
 * Gradle extension (`rsis { ... }`) for configuring RSIS installers in `build.gradle.kts`.
 *
 * Configuration-cache safe: holds no reference to `Project`; task inputs and serialized
 * request envelopes are materialized cleanly at configuration time, while [appImageDir]
 * preserves Gradle lazy task dependency inference (`builtBy`).
 */
@RsisDsl
abstract class RsisExtension @Inject constructor(
    private val layout: ProjectLayout,
    private val projectName: String
) {

    abstract val rsisPath: RegularFileProperty
    abstract val stubDir: DirectoryProperty
    abstract val stub: RegularFileProperty
    abstract val outputFile: RegularFileProperty
    abstract val baseDir: DirectoryProperty
    abstract val appImageDir: DirectoryProperty
    abstract val arch: Property<TargetArch>
    abstract val compressor: Property<CompressionCodec>
    abstract val solid: Property<Boolean>
    abstract val level: Property<Int>
    abstract val dictSize: Property<Int>
    abstract val reproducible: Property<Boolean>
    abstract val warningsAsErrors: Property<Boolean>

    private enum class ConfigMode { NONE, INSTALLER, APP_IMAGE, COMPOSE_DISTRIBUTION }

    private data class AppImageConfig(
        val mainExecutable: String,
        val appName: String,
        val packageVersion: String?,
        val vendor: String?,
        val description: String?,
        val copyright: String?,
        val settings: RsisWindowsSettings
    )

    private var configMode: ConfigMode = ConfigMode.NONE
    private var configuredBuilder: InstallerBuilder? = null
    private var appImageConfig: AppImageConfig? = null
    private var composeDistribution: RsisAppDistribution? = null
    private var resolvedDefaultVersion: String = "0.1.0"

    init {
        reproducible.convention(false)
        warningsAsErrors.convention(false)
        outputFile.convention(layout.buildDirectory.file("rsis/$projectName-setup.exe"))
        baseDir.convention(layout.projectDirectory)
    }

    internal fun resolveDefaultVersion(version: String) {
        resolvedDefaultVersion = version
    }

    /**
     * Author the installer specification directly using the `rsis-kotlin` [InstallerBuilder] DSL.
     */
    fun installer(name: String? = null, block: InstallerBuilder.() -> Unit) {
        if (configMode == ConfigMode.APP_IMAGE || configMode == ConfigMode.COMPOSE_DISTRIBUTION) {
            throw IllegalStateException(
                "RSIS extension is already configured with fromAppImage(...) or fromComposeDistribution(...). " +
                    "Do not mix installer { ... } with packager modes on the same extension."
            )
        }
        configMode = ConfigMode.INSTALLER
        val builder = configuredBuilder ?: InstallerBuilder(name ?: projectName).also {
            configuredBuilder = it
        }
        if (name != null) {
            builder.name = name
        }
        builder.apply(block)
    }

    /**
     * Java/Groovy-friendly overload for [installer].
     */
    fun installer(action: Action<InstallerBuilder>) {
        installer(null) { action.execute(this) }
    }

    /**
     * Configure the installer by packaging an app-image directory via [RsisPackager].
     *
     * Passing a Gradle [DirectoryProperty], `Provider<Directory>`, or [TaskProvider] preserves
     * automatic task dependency inference (`builtBy`) and Gradle Configuration Cache compatibility.
     */
    fun fromAppImage(
        appImageDir: Any,
        mainExecutable: String,
        appName: String = projectName,
        packageVersion: String? = null,
        vendor: String? = null,
        description: String? = null,
        copyright: String? = null,
        windowsBlock: RsisWindowsSettingsBuilder.() -> Unit = {}
    ) {
        if (configMode != ConfigMode.NONE) {
            throw IllegalStateException(
                "RSIS extension is already configured ($configMode). " +
                    "Do not mix installer { ... }, fromAppImage(...), and fromComposeDistribution(...) on the same extension."
            )
        }
        val settings = RsisWindowsSettingsBuilder().apply(windowsBlock).build()
        bindAppImageDir(appImageDir)
        configMode = ConfigMode.APP_IMAGE
        appImageConfig = AppImageConfig(
            mainExecutable = mainExecutable,
            appName = appName,
            packageVersion = packageVersion,
            vendor = vendor,
            description = description,
            copyright = copyright,
            settings = settings
        )
    }

    /**
     * Configure the installer from a pre-built [RsisAppDistribution] (e.g. Compose Multiplatform).
     */
    fun fromComposeDistribution(distribution: RsisAppDistribution) {
        if (configMode != ConfigMode.NONE) {
            throw IllegalStateException(
                "RSIS extension is already configured ($configMode). " +
                    "Do not mix installer { ... }, fromAppImage(...), and fromComposeDistribution(...) on the same extension."
            )
        }
        configMode = ConfigMode.COMPOSE_DISTRIBUTION
        composeDistribution = distribution
    }

    internal fun isConfigured(): Boolean = configMode != ConfigMode.NONE
    internal fun isAppImageMode(): Boolean = configMode == ConfigMode.APP_IMAGE

    internal fun buildRequestJsonOrEmpty(overrideOutFile: Path? = null): String {
        if (!isConfigured()) return ""
        return RsisCli.toSdkRequestJson(buildSpec(), buildOptions(overrideOutFile))
    }

    internal fun buildAppImageTemplateRequestJson(sentinelDir: Path): String {
        val cfg = appImageConfig ?: throw IllegalStateException("RSIS extension is not in APP_IMAGE mode.")
        val dist = RsisAppDistribution(
            appName = cfg.appName,
            packageVersion = cfg.packageVersion ?: resolvedDefaultVersion,
            vendor = cfg.vendor,
            description = cfg.description,
            copyright = cfg.copyright,
            appImageDir = sentinelDir,
            mainExecutable = cfg.mainExecutable,
            windows = cfg.settings
        )
        val spec = RsisPackager.createInstallerSpec(dist, outFileName = outputFile.orNull?.asFile?.name)
        return RsisCli.toSdkRequestJson(spec, buildOptions())
    }

    internal fun collectNonAppImageHostInputs(sentinelDir: Path): List<File> {
        val cfg = appImageConfig ?: return emptyList()
        val dist = RsisAppDistribution(
            appName = cfg.appName,
            packageVersion = cfg.packageVersion ?: resolvedDefaultVersion,
            vendor = cfg.vendor,
            description = cfg.description,
            copyright = cfg.copyright,
            appImageDir = sentinelDir,
            mainExecutable = cfg.mainExecutable,
            windows = cfg.settings
        )
        val spec = RsisPackager.createInstallerSpec(dist, outFileName = outputFile.orNull?.asFile?.name)
        val sentinelFile = sentinelDir.toAbsolutePath().normalize().toFile()
        return collectHostInputFilesForSpec(spec).filterNot { it.toPath().toAbsolutePath().normalize().toFile() == sentinelFile }
    }

    internal fun collectHostInputFiles(): List<File> {
        if (!isConfigured()) return emptyList()
        return collectHostInputFilesForSpec(buildSpec())
    }

    private fun collectHostInputFilesForSpec(spec: InstallerSpec): List<File> {
        val base = baseDir.orNull?.asFile?.toPath()
            ?: spec.baseDir?.let { Paths.get(it) }
            ?: layout.projectDirectory.asFile.toPath()
        val files = linkedSetOf<File>()

        fun addIfHostPath(raw: String?) {
            if (raw.isNullOrBlank() || raw.contains('$')) return
            val resolved = runCatching {
                val p = Paths.get(raw)
                if (p.isAbsolute) p else base.resolve(p).normalize()
            }.getOrNull() ?: return
            files.add(resolved.toFile())
        }

        fun visitSection(section: SpecSection) {
            section.files.forEach { addIfHostPath(it.source) }
            section.filesGlob.forEach { addIfHostPath(it.baseDir) }
            section.children.forEach(::visitSection)
        }

        fun visitLayout(node: LayoutNode?) {
            when (node) {
                is CustomControlSpec -> addIfHostPath(node.src)
                is LayoutContainer -> node.children.forEach(::visitLayout)
                null -> Unit
            }
        }

        fun visitPage(page: SpecPage) {
            addIfHostPath(page.license?.file)
            page.controls.forEach { addIfHostPath(it.src) }
            visitLayout(page.layout)
        }

        spec.files.forEach { addIfHostPath(it.source) }
        spec.filesGlob.forEach { addIfHostPath(it.baseDir) }
        spec.sections.forEach(::visitSection)
        spec.uninstall?.sections?.forEach(::visitSection)

        addIfHostPath(spec.pe.icon)
        addIfHostPath(spec.pe.uninstallIcon)
        spec.pe.extraIcons.forEach { addIfHostPath(it.path) }
        addIfHostPath(spec.ui.uiFile)
        addIfHostPath(spec.ui.checkBitmap)
        addIfHostPath(spec.ui.headerBitmap)
        addIfHostPath(spec.ui.welcomeBitmap)
        addIfHostPath(spec.ui.unwelcomeBitmap)
        addIfHostPath(spec.ui.license?.file)
        spec.ui.pages.forEach(::visitPage)
        spec.uninstall?.pages?.forEach(::visitPage)
        spec.languages.forEach { addIfHostPath(it.file) }

        return files.toList()
    }

    private fun resolveHostPath(path: Path): Path {
        val projectRoot = layout.projectDirectory.asFile.toPath()
        return if (path.isAbsolute) path.normalize() else projectRoot.resolve(path).normalize()
    }

    private fun resolveHostFile(file: File): File = resolveHostPath(file.toPath()).toFile()

    private fun bindAppImageDir(value: Any) {
        val projectRoot = layout.projectDirectory.asFile.toPath()
        when (value) {
            is Directory -> appImageDir.set(value)
            is DirectoryProperty -> appImageDir.set(value)
            is TaskProvider<*> -> {
                val mapped: Provider<File> = value.map { task ->
                    val outputs = task.outputs.files.files
                    outputs.singleOrNull()
                        ?: throw IllegalStateException(
                            "Task '${task.name}' must declare a single output directory to use with fromAppImage(taskProvider)."
                        )
                }
                appImageDir.set(layout.dir(mapped))
            }
            is Provider<*> -> {
                val mapped: Provider<File> = value.map { resolved ->
                    when (resolved) {
                        is Directory -> resolved.asFile
                        is File -> if (resolved.isAbsolute) resolved else projectRoot.resolve(resolved.toPath()).normalize().toFile()
                        is Path -> (if (resolved.isAbsolute) resolved else projectRoot.resolve(resolved)).normalize().toFile()
                        is String -> {
                            val p = Paths.get(resolved)
                            (if (p.isAbsolute) p else projectRoot.resolve(p)).normalize().toFile()
                        }
                        else -> {
                            val p = Paths.get(resolved.toString())
                            (if (p.isAbsolute) p else projectRoot.resolve(p)).normalize().toFile()
                        }
                    }
                }
                appImageDir.set(layout.dir(mapped))
            }
            is File -> appImageDir.set(resolveHostFile(value))
            is Path -> appImageDir.set(resolveHostPath(value).toFile())
            is String -> appImageDir.set(resolveHostPath(Paths.get(value)).toFile())
            else -> appImageDir.set(resolveHostPath(Paths.get(value.toString())).toFile())
        }
    }

    internal fun buildSpec(): InstallerSpec = when (configMode) {
        ConfigMode.INSTALLER -> configuredBuilder?.build()
            ?: throw IllegalStateException("RSIS installer builder was not initialized.")
        ConfigMode.APP_IMAGE -> {
            val cfg = appImageConfig ?: throw IllegalStateException("RSIS appImage config missing.")
            val dir = appImageDir.orNull?.asFile?.toPath()
                ?: throw IllegalStateException("RSIS appImageDir is not set.")
            val dist = RsisAppDistribution(
                appName = cfg.appName,
                packageVersion = cfg.packageVersion ?: resolvedDefaultVersion,
                vendor = cfg.vendor,
                description = cfg.description,
                copyright = cfg.copyright,
                appImageDir = dir,
                mainExecutable = cfg.mainExecutable,
                windows = cfg.settings
            )
            RsisPackager.createInstallerSpec(dist, outFileName = outputFile.orNull?.asFile?.name)
        }
        ConfigMode.COMPOSE_DISTRIBUTION -> {
            val dist = composeDistribution ?: throw IllegalStateException("RSIS compose distribution missing.")
            RsisPackager.createInstallerSpec(dist, outFileName = outputFile.orNull?.asFile?.name)
        }
        ConfigMode.NONE -> throw IllegalStateException(
            "RSIS installer is not configured. Call rsis { installer { ... } }, fromAppImage(...), or fromComposeDistribution(...)."
        )
    }

    internal fun buildOptions(overrideOutFile: Path? = null): RsisBuildOptions = RsisBuildOptions(
        rsisPath = rsisPath.orNull?.asFile?.toPath(),
        out = overrideOutFile ?: outputFile.orNull?.asFile?.toPath(),
        baseDir = baseDir.orNull?.asFile?.toPath(),
        stubDir = stubDir.orNull?.asFile?.toPath(),
        stub = stub.orNull?.asFile?.toPath(),
        arch = arch.orNull,
        compressor = compressor.orNull,
        solid = solid.orNull,
        level = level.orNull,
        dictSize = dictSize.orNull,
        reproducible = reproducible.getOrElse(false),
        warningsAsErrors = warningsAsErrors.getOrElse(false),
        sdkLanguage = "kotlin-gradle"
    )
}

package dev.rsis.gradle

import dev.rsis.sdk.CompressionCodec
import dev.rsis.sdk.InstallerBuilder
import dev.rsis.sdk.InstallerSpec
import dev.rsis.sdk.RsisBuildOptions
import dev.rsis.sdk.RsisCli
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
import org.gradle.api.Project
import org.gradle.api.file.Directory
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.provider.Provider
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import javax.inject.Inject

/**
 * Mutable Gradle DSL builder for [RsisWindowsSettings].
 */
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
    var colorScheme: UiColorScheme = UiColorScheme.SYSTEM
    var backdrop: UiBackdrop = UiBackdrop.MICA
    var cornerPreference: UiCornerPreference = UiCornerPreference.ROUND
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
 */
abstract class RsisExtension @Inject constructor(private val project: Project) {

    abstract val rsisPath: RegularFileProperty
    abstract val stubDir: DirectoryProperty
    abstract val stub: RegularFileProperty
    abstract val outputFile: RegularFileProperty
    abstract val baseDir: DirectoryProperty
    abstract val arch: Property<TargetArch>
    abstract val compressor: Property<CompressionCodec>
    abstract val solid: Property<Boolean>
    abstract val level: Property<Int>
    abstract val dictSize: Property<Int>
    abstract val reproducible: Property<Boolean>
    abstract val warningsAsErrors: Property<Boolean>

    private var specSupplier: (() -> InstallerSpec)? = null
    private var configuredBuilder: InstallerBuilder? = null

    init {
        reproducible.convention(false)
        warningsAsErrors.convention(false)
        outputFile.convention(project.layout.buildDirectory.file("rsis/${project.name}-setup.exe"))
        baseDir.convention(project.layout.projectDirectory)
    }

    /**
     * Author the installer specification directly using the `rsis-kotlin` [InstallerBuilder] DSL.
     */
    fun installer(name: String? = null, block: InstallerBuilder.() -> Unit) {
        specSupplier = null
        val builder = configuredBuilder ?: InstallerBuilder(name ?: project.name).also {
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
     */
    fun fromAppImage(
        appImageDir: Any,
        mainExecutable: String,
        appName: String = project.name,
        packageVersion: String = defaultProjectVersion(),
        vendor: String? = null,
        description: String? = null,
        copyright: String? = null,
        windowsBlock: RsisWindowsSettingsBuilder.() -> Unit = {}
    ) {
        val projectRoot = project.layout.projectDirectory.asFile.toPath()
        val settings = RsisWindowsSettingsBuilder().apply(windowsBlock).build()
        configuredBuilder = null
        specSupplier = {
            val resolvedDir = resolveDirPath(appImageDir, projectRoot)
            val dist = RsisAppDistribution(
                appName = appName,
                packageVersion = packageVersion,
                vendor = vendor,
                description = description,
                copyright = copyright,
                appImageDir = resolvedDir,
                mainExecutable = mainExecutable,
                windows = settings
            )
            RsisPackager.createInstallerSpec(dist, outFileName = outputFile.orNull?.asFile?.name)
        }
    }

    /**
     * Configure the installer from a pre-built [RsisAppDistribution] (e.g. Compose Multiplatform).
     */
    fun fromComposeDistribution(distribution: RsisAppDistribution) {
        configuredBuilder = null
        specSupplier = { RsisPackager.createInstallerSpec(distribution, outFileName = outputFile.orNull?.asFile?.name) }
    }

    internal fun isConfigured(): Boolean = specSupplier != null || configuredBuilder != null

    internal fun buildRequestJsonOrEmpty(overrideOutFile: Path? = null): String {
        if (!isConfigured()) return ""
        return RsisCli.toSdkRequestJson(buildSpec(), buildOptions(overrideOutFile))
    }

    internal fun collectHostInputFiles(): List<File> {
        if (!isConfigured()) return emptyList()
        val spec = buildSpec()
        val base = baseDir.orNull?.asFile?.toPath()
            ?: spec.baseDir?.let { Paths.get(it) }
            ?: project.layout.projectDirectory.asFile.toPath()
        val files = linkedSetOf<File>()

        fun addIfHostPath(raw: String?) {
            if (raw.isNullOrBlank() || raw.contains('$')) return
            val resolved = runCatching {
                val p = Paths.get(raw)
                if (p.isAbsolute) p else base.resolve(p).normalize()
            }.getOrNull() ?: return
            if (Files.exists(resolved)) {
                files.add(resolved.toFile())
            }
        }

        fun visitSection(section: SpecSection) {
            section.files.forEach { addIfHostPath(it.source) }
            section.filesGlob.forEach { addIfHostPath(it.baseDir) }
            section.children.forEach(::visitSection)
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

        return files.toList()
    }

    private fun resolveDirPath(value: Any, projectRoot: Path): Path = when (value) {
        is Path -> if (value.isAbsolute) value else projectRoot.resolve(value).normalize()
        is File -> if (value.isAbsolute) value.toPath() else projectRoot.resolve(value.toPath()).normalize()
        is Directory -> value.asFile.toPath()
        is Provider<*> -> resolveDirPath(value.get(), projectRoot)
        is String -> {
            val p = Paths.get(value)
            if (p.isAbsolute) p else projectRoot.resolve(p).normalize()
        }
        else -> {
            val p = Paths.get(value.toString())
            if (p.isAbsolute) p else projectRoot.resolve(p).normalize()
        }
    }

    internal fun buildSpec(): InstallerSpec =
        specSupplier?.invoke()
            ?: configuredBuilder?.build()
            ?: throw IllegalStateException(
                "RSIS installer is not configured. Call rsis { installer { ... } }, fromAppImage(...), or fromComposeDistribution(...)."
            )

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

    private fun defaultProjectVersion(): String {
        val v = project.version?.toString()?.trim().orEmpty()
        return if (v.isEmpty() || v == "unspecified") "0.1.0" else v
    }
}

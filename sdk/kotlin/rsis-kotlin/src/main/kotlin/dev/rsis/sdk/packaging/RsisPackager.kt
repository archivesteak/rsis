package dev.rsis.sdk.packaging

import dev.rsis.sdk.BuildReport
import dev.rsis.sdk.CompressionCodec
import dev.rsis.sdk.DpiAware
import dev.rsis.sdk.ExecutionLevel
import dev.rsis.sdk.InstallerBuilder
import dev.rsis.sdk.InstallerSpec
import dev.rsis.sdk.PageKind
import dev.rsis.sdk.RegRoot
import dev.rsis.sdk.RsisBuildOptions
import dev.rsis.sdk.RsisCli
import dev.rsis.sdk.TargetArch
import dev.rsis.sdk.UiBackdrop
import dev.rsis.sdk.UiColorScheme
import dev.rsis.sdk.UiCornerPreference
import dev.rsis.sdk.UiTheme
import dev.rsis.sdk.UpgradeMode
import dev.rsis.sdk.rsisInstaller
import java.nio.file.Path

/**
 * Target format descriptor compatible with raw Kotlin desktop packaging registries
 * (such as Compose Multiplatform Core).
 */
object RsisTargetFormat {
    const val ID: String = "rsis"
    const val FILE_EXT: String = ".exe"

    val id: String = ID
    val fileExt: String = FILE_EXT

    fun isCompatibleWith(osName: String = System.getProperty("os.name") ?: ""): Boolean =
        osName.lowercase().contains("win")
}

/**
 * Windows installer settings for raw Kotlin / Compose Multiplatform app-image packaging.
 */
data class RsisWindowsSettings(
    val perUserInstall: Boolean = true,
    val menu: Boolean = true,
    val menuGroup: String? = null,
    val shortcut: Boolean = false,
    val desktopShortcut: Boolean = false,
    val dirChooser: Boolean = true,
    val iconFile: Path? = null,
    val licenseFile: Path? = null,
    val upgradeUuid: String? = null,
    val appId: String? = null,
    val closeProcesses: List<String> = emptyList(),
    val arch: TargetArch = TargetArch.X64,
    val compression: CompressionCodec = CompressionCodec.ZSTD,
    val compressionLevel: Int? = null,
    val uiTheme: UiTheme = UiTheme.MUI2,
    val colorScheme: UiColorScheme = UiColorScheme.SYSTEM,
    val backdrop: UiBackdrop = UiBackdrop.MICA,
    val cornerPreference: UiCornerPreference = UiCornerPreference.ROUND,
    val customizer: (InstallerBuilder.() -> Unit)? = null
)

/**
 * Framework-agnostic distribution descriptor bundling a pre-built app-image directory into RSIS.
 */
data class RsisAppDistribution(
    val appName: String,
    val packageVersion: String,
    val vendor: String? = null,
    val description: String? = null,
    val copyright: String? = null,
    val appImageDir: Path,
    val mainExecutable: String,
    val windows: RsisWindowsSettings = RsisWindowsSettings()
)

/**
 * Zero-Gradle raw Kotlin packager turning an [RsisAppDistribution] into an RSIS [InstallerSpec]
 * or compiled Windows `.exe` installer.
 */
object RsisPackager {

    fun createInstallerSpec(
        distribution: RsisAppDistribution,
        outFileName: String? = null
    ): InstallerSpec {
        val win = distribution.windows
        val resolvedId = sanitizeAppId(
            win.appId
                ?: win.upgradeUuid
                ?: buildString {
                    if (!distribution.vendor.isNullOrBlank()) {
                        append(distribution.vendor).append('.')
                    }
                    append(distribution.appName)
                }
        )
        val versionQuad = normalizeVersionQuad(distribution.packageVersion)
        val safeFolderName = sanitizeFolderName(distribution.appName)
        val installRoot = if (win.perUserInstall) "\$LOCALAPPDATA" else "\$PROGRAMFILES64"
        val regRoot = if (win.perUserInstall) RegRoot.HKCU else RegRoot.HKLM
        val execLevel = if (win.perUserInstall) ExecutionLevel.USER else ExecutionLevel.ADMIN
        val effectiveOriginalFilename = outFileName?.takeIf { it.isNotBlank() } ?: "$safeFolderName-setup.exe"
        val resolvedIcon = win.iconFile?.toAbsolutePath()?.normalize()?.toString()
        val resolvedLicense = win.licenseFile?.toAbsolutePath()?.normalize()?.toString()
        val effectiveCloseProcesses = if (win.closeProcesses.isNotEmpty()) {
            win.closeProcesses
        } else if (distribution.mainExecutable.endsWith(".exe", ignoreCase = true)) {
            listOf(distribution.mainExecutable)
        } else {
            emptyList()
        }

        return rsisInstaller(distribution.appName) {
            id = resolvedId
            version = distribution.packageVersion
            publisher = distribution.vendor
            description = distribution.description
            arch = win.arch
            installDir = "$installRoot\\$safeFolderName"
            autoUninstall = true

            compression {
                codec = win.compression
                level = win.compressionLevel
            }

            pe {
                requestExecutionLevel = execLevel
                dpiAware = DpiAware.PER_MONITOR
                icon = resolvedIcon
                versionInfo {
                    productVersion = versionQuad
                    fileVersion = versionQuad
                    productName = distribution.appName
                    companyName = distribution.vendor
                    fileDescription = distribution.description ?: distribution.appName
                    legalCopyright = distribution.copyright
                    originalFilename = effectiveOriginalFilename
                }
            }

            upgrade {
                mode = UpgradeMode.REINSTALL
                if (effectiveCloseProcesses.isNotEmpty()) {
                    closeProcesses(*effectiveCloseProcesses.toTypedArray())
                }
            }

            arp {
                registryRoot = regRoot
                displayName = distribution.appName
                displayVersion = distribution.packageVersion
                publisher = distribution.vendor
                comments = distribution.description
                displayIcon = "\$INSTDIR\\${distribution.mainExecutable}"
                noModify = true
                noRepair = true
            }

            ui {
                theme = win.uiTheme
                colorScheme = win.colorScheme
                backdrop = win.backdrop
                cornerPreference = win.cornerPreference
                welcome {
                    title = "Install ${distribution.appName}"
                    text = distribution.description ?: "Setup will install ${distribution.appName} ${distribution.packageVersion}."
                }
                resolvedLicense?.let { licPath ->
                    license {
                        file = licPath
                    }
                }
                finish {
                    title = "${distribution.appName} Setup Complete"
                    run = "\$INSTDIR\\${distribution.mainExecutable}"
                    runText = "Launch ${distribution.appName}"
                }

                page(PageKind.WELCOME)
                if (win.licenseFile != null) {
                    page(PageKind.LICENSE)
                }
                if (win.dirChooser) {
                    page(PageKind.DIRECTORY)
                }
                page(PageKind.INST_FILES)
                page(PageKind.FINISH)
            }

            section("Application") {
                readOnly = true
                description = "${distribution.appName} runtime files"
                filesGlob(
                    baseDir = distribution.appImageDir.toString(),
                    include = listOf("**/*"),
                    destDir = "\$INSTDIR",
                    preserveStructure = true,
                    failIfEmpty = true
                )
                val targetExe = "\$INSTDIR\\${distribution.mainExecutable}"
                if (win.menu || win.shortcut) {
                    val menuDir = if (!win.menuGroup.isNullOrBlank()) {
                        "\$SMPROGRAMS\\${win.menuGroup}"
                    } else {
                        "\$SMPROGRAMS"
                    }
                    shortcut(
                        link = "$menuDir\\${distribution.appName}.lnk",
                        target = targetExe,
                        description = distribution.description ?: distribution.appName
                    )
                }
                if (win.desktopShortcut) {
                    shortcut(
                        link = "\$DESKTOP\\${distribution.appName}.lnk",
                        target = targetExe,
                        description = distribution.description ?: distribution.appName
                    )
                }
            }

            win.customizer?.invoke(this)
        }
    }

    fun packageDistribution(
        distribution: RsisAppDistribution,
        options: RsisBuildOptions = RsisBuildOptions()
    ): BuildReport {
        val spec = createInstallerSpec(distribution, outFileName = options.out?.fileName?.toString())
        val mergedOptions = options.copy(
            baseDir = options.baseDir ?: distribution.appImageDir,
            arch = options.arch ?: distribution.windows.arch
        )
        return RsisCli.build(spec, mergedOptions)
    }

    /**
     * Normalizes an arbitrary version string into a dotted quad `"major.minor.build.revision"`
     * with each component clamped to `0..65535` (Windows `VS_FIXEDFILEINFO` limits).
     */
    internal fun normalizeVersionQuad(version: String): String {
        val core = version.substringBefore('-').substringBefore('+')
        val parts = core.split('.')
            .mapNotNull { it.trim().toIntOrNull() }
            .filter { it >= 0 }
            .take(4)
            .map { it.coerceIn(0, 65535) }
            .toMutableList()
        while (parts.size < 4) parts.add(0)
        return parts.joinToString(".")
    }

    /**
     * Sanitizes a display name for use as a Windows installation subdirectory (removing
     * invalid path characters, control characters, and `$` variable sigils).
     */
    internal fun sanitizeFolderName(raw: String): String {
        val invalid = setOf('<', '>', ':', '"', '/', '\\', '|', '?', '*', '$')
        val cleaned = buildString {
            for (c in raw) {
                if (c.code >= 0x20 && c !in invalid) append(c)
            }
        }.trim().trimEnd('.')
        return cleaned.ifEmpty { "App" }
    }

    /**
     * Sanitizes an identifier to satisfy RSIS `spec.id` rules (`[A-Za-z0-9._-]`,
     * no leading/trailing/consecutive dots, max 255 chars).
     */
    internal fun sanitizeAppId(raw: String): String {
        val replaced = buildString {
            for (c in raw) {
                when {
                    c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '.' || c == '_' || c == '-' -> append(c)
                    c.isWhitespace() || c == '/' || c == '\\' || c == ':' -> append('.')
                    else -> append('-')
                }
            }
        }
        val collapsed = replaced.replace(Regex("\\.{2,}"), ".").trim('.').take(255).trim('.')
        return collapsed.ifEmpty { "com.rsis.app" }
    }
}

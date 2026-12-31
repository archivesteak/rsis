package dev.rsis.sdk.packaging

import dev.rsis.sdk.ExecutionLevel
import dev.rsis.sdk.PageKind
import dev.rsis.sdk.RegRoot
import dev.rsis.sdk.UpgradeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Paths

class PackagerTest {

    @Test
    fun targetFormatCompatibility() {
        assertEquals("rsis", RsisTargetFormat.id)
        assertEquals(".exe", RsisTargetFormat.fileExt)
        assertTrue(RsisTargetFormat.isCompatibleWith("Windows 11"))
        assertFalse(RsisTargetFormat.isCompatibleWith("Linux"))
    }

    @Test
    fun createsPerUserAndPerMachineSpecs() {
        val dist = RsisAppDistribution(
            appName = "Compose Demo",
            packageVersion = "2.4.1-beta1",
            vendor = "Acme Corp",
            description = "Sample desktop app",
            copyright = "Copyright Acme",
            appImageDir = Paths.get("C:/build/app-image"),
            mainExecutable = "ComposeDemo.exe",
            windows = RsisWindowsSettings(
                perUserInstall = true,
                menu = true,
                menuGroup = "Acme",
                desktopShortcut = true,
                dirChooser = true,
                customizer = {
                    variable("CHANNEL", "stable")
                }
            )
        )
        val spec = RsisPackager.createInstallerSpec(dist)
        assertEquals("Acme.Corp.Compose.Demo", spec.id)
        assertEquals("\$LOCALAPPDATA\\Compose Demo", spec.installDir)
        assertEquals(ExecutionLevel.USER, spec.pe.requestExecutionLevel)
        assertEquals("2.4.1.0", spec.pe.versionInfo?.productVersion)
        assertEquals(RegRoot.HKCU, spec.arp?.registryRoot)
        assertEquals(UpgradeMode.REINSTALL, spec.upgrade?.mode)
        assertEquals(listOf("ComposeDemo.exe"), spec.upgrade?.closeProcesses)
        assertEquals(true, spec.autoUninstall)
        assertTrue(spec.ui.pages.any { it.kind == PageKind.INST_FILES })
        assertTrue(spec.ui.pages.any { it.kind == PageKind.DIRECTORY })
        assertEquals(2, spec.sections.single().shortcuts.size)
        assertEquals("stable", spec.variables["CHANNEL"])

        val machineSpec = RsisPackager.createInstallerSpec(
            dist.copy(windows = dist.windows.copy(perUserInstall = false, dirChooser = false, menu = false, desktopShortcut = false))
        )
        assertEquals("\$PROGRAMFILES64\\Compose Demo", machineSpec.installDir)
        assertEquals(ExecutionLevel.ADMIN, machineSpec.pe.requestExecutionLevel)
        assertEquals(RegRoot.HKLM, machineSpec.arp?.registryRoot)
        assertFalse(machineSpec.ui.pages.any { it.kind == PageKind.DIRECTORY })
        assertTrue(machineSpec.sections.single().shortcuts.isEmpty())
    }

    @Test
    fun normalizesRelativeAssetsSanitizesInstallDirUsesOutFileNameAndClampsVersionQuad() {
        val dist = RsisAppDistribution(
            appName = "My:Bad*App\$Name",
            packageVersion = "1.99999.3.4",
            appImageDir = Paths.get("C:/build/app-image"),
            mainExecutable = "App.exe",
            windows = RsisWindowsSettings(
                iconFile = Paths.get("assets/app.ico"),
                licenseFile = Paths.get("assets/LICENSE.txt")
            )
        )
        val spec = RsisPackager.createInstallerSpec(dist, outFileName = "custom-installer.exe")
        assertEquals("\$LOCALAPPDATA\\MyBadAppName", spec.installDir)
        assertEquals("custom-installer.exe", spec.pe.versionInfo?.originalFilename)
        assertEquals("1.65535.3.4", spec.pe.versionInfo?.productVersion)
        assertTrue(Paths.get(spec.pe.icon!!).isAbsolute)
        assertTrue(Paths.get(spec.ui.license!!.file!!).isAbsolute)
    }

    @Test
    fun review4PackagerRelativeAppImageSanitizedShortcutsX86AndCustomizerMerge() {
        val dist = RsisAppDistribution(
            appName = "CON",
            packageVersion = "1.0.0",
            vendor = "Acme",
            appImageDir = Paths.get("relative/app-image"),
            mainExecutable = "bin\\MyApp.exe",
            windows = RsisWindowsSettings(
                perUserInstall = false,
                arch = dev.rsis.sdk.TargetArch.X86,
                menu = true,
                menuGroup = "../Acme:Tools/CON",
                desktopShortcut = true,
                customizer = {
                    // KT-004: customizing single fields must merge, NOT wipe prior pe/ui/pages!
                    pe { branding { text = "Custom Brand" } }
                    ui { resizable = true }
                }
            )
        )
        val spec = RsisPackager.createInstallerSpec(dist)
        // KT-002: relative appImageDir normalized to absolute
        assertTrue(Paths.get(spec.sections.single().filesGlob.single().baseDir).isAbsolute)
        // KT-003: reserved device name CON guarded, menuGroup sanitized without ..
        assertEquals("\$PROGRAMFILES32\\CON_", spec.installDir)
        val links = spec.sections.single().shortcuts.map { it.link }
        assertEquals(listOf("\$SMPROGRAMS\\AcmeTools\\CON_\\CON_.lnk", "\$DESKTOP\\CON_.lnk"), links)
        // KT-005: filename-only closeProcesses
        assertEquals(listOf("MyApp.exe"), spec.upgrade?.closeProcesses)
        // KT-004: customizer merged without losing prior PE versionInfo or UI pages
        assertEquals("Custom Brand", spec.pe.branding?.text)
        assertEquals("1.0.0.0", spec.pe.versionInfo?.productVersion)
        assertTrue(spec.ui.resizable)
        assertTrue(spec.ui.pages.any { it.kind == PageKind.INST_FILES })
    }

    @Test
    fun pass3SynKt04ShortcutCreatesDesktopShortcutAndClassicMui2Defaults() {
        // SYN-KT-04: Compose Multiplatform parity: menu = Start Menu, shortcut = Desktop
        val dist = RsisAppDistribution(
            appName = "ComposeApp",
            packageVersion = "1.0.0",
            appImageDir = Paths.get("C:/build/app-image"),
            mainExecutable = "ComposeApp.exe",
            windows = RsisWindowsSettings(
                menu = false,
                shortcut = true,
                desktopShortcut = false
            )
        )
        val spec = RsisPackager.createInstallerSpec(dist)
        val links = spec.sections.single().shortcuts.map { it.link }
        assertEquals(listOf("\$DESKTOP\\ComposeApp.lnk"), links)

        // Classic native Win32 MUI2 defaults (Dark/Mica/Rounded are opt-in)
        assertEquals(dev.rsis.sdk.UiColorScheme.LIGHT, spec.ui.colorScheme)
        assertEquals(dev.rsis.sdk.UiBackdrop.NONE, spec.ui.backdrop)
        assertEquals(dev.rsis.sdk.UiCornerPreference.DEFAULT, spec.ui.cornerPreference)
    }
}

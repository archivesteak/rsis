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
}

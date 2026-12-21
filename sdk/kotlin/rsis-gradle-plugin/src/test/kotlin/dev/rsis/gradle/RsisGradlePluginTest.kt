package dev.rsis.gradle

import dev.rsis.sdk.CompressionCodec
import dev.rsis.sdk.TargetArch
import org.gradle.testfixtures.ProjectBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RsisGradlePluginTest {

    @Test
    fun registersExtensionAndTasks() {
        val project = ProjectBuilder.builder().withName("DemoApp").build()
        project.pluginManager.apply("io.github.archivesteak.rsis")

        val ext = project.extensions.findByName("rsis") as? RsisExtension
        assertNotNull(ext)
        assertNotNull(project.tasks.findByName("buildRsisInstaller"))
        assertNotNull(project.tasks.findByName("validateRsisInstaller"))
        assertNotNull(project.tasks.findByName("dumpRsisIr"))
        assertNotNull(project.tasks.findByName("doctorRsis"))

        ext!!.arch.set(TargetArch.X64)
        ext.compressor.set(CompressionCodec.ZSTD)
        ext.installer {
            version = "1.2.3"
            autoUninstall = true
            section("Core") {
                inlineFile("hi", "\$INSTDIR\\hi.txt")
            }
        }

        val spec = ext.buildSpec()
        assertEquals("DemoApp", spec.name)
        assertEquals("1.2.3", spec.version)
        assertEquals(true, spec.autoUninstall)
        assertTrue(spec.sections.single().files.single().inlineText == "hi")
        assertEquals("kotlin-gradle", ext.buildOptions().sdkLanguage)
    }
}

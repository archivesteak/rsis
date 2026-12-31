package dev.rsis.gradle

import dev.rsis.sdk.CompressionCodec
import dev.rsis.sdk.RsisDsl
import dev.rsis.sdk.TargetArch
import org.gradle.testfixtures.ProjectBuilder
import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files
import java.nio.file.Paths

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

    @Test
    fun review4RejectsInvalidArchCompressorAndTracksAllAssetInputs() {
        val project = ProjectBuilder.builder().withName("AssetTrack").build()
        project.pluginManager.apply("io.github.archivesteak.rsis")
        val ext = project.extensions.getByType(RsisExtension::class.java)
        ext.installer {
            language(1033, name = "English") { file = "langs/en.nlf" }
            ui {
                screen {
                    column {
                        image("logo", src = "assets/logo.png")
                    }
                }
            }
        }
        val inputs = ext.collectHostInputFiles().map { it.name }.toSet()
        assertTrue("Expected en.nlf in inputs, got $inputs", "en.nlf" in inputs)
        assertTrue("Expected logo.png in inputs, got $inputs", "logo.png" in inputs)

        assertTrue(runCatching { parseTargetArchWire("sparc64") }.isFailure)
        assertTrue(runCatching { parseCompressorWire("bzip2") }.isFailure)
    }

    @Test
    fun pass3SynKt01And03DslAnnotationsDualModeRejectionAndDumpIrDefaultExtension() {
        // SYN-KT-03: @RsisDsl on RsisExtension and RsisWindowsSettingsBuilder
        assertTrue(RsisExtension::class.java.isAnnotationPresent(RsisDsl::class.java))
        assertTrue(RsisWindowsSettingsBuilder::class.java.isAnnotationPresent(RsisDsl::class.java))

        // SYN-KT-01: Reject mixing installer { ... } with fromAppImage(...)
        val project = ProjectBuilder.builder().withName("DualMode").build()
        project.pluginManager.apply("io.github.archivesteak.rsis")
        val ext = project.extensions.getByType(RsisExtension::class.java)
        ext.installer {
            section("Core") { inlineFile("a", "\$INSTDIR\\a.txt") }
        }
        val conflict = runCatching {
            ext.fromAppImage("app-image", mainExecutable = "App.exe")
        }
        assertTrue("Mixing installer and fromAppImage must throw", conflict.isFailure)

        // SYN-KT-01: dumpRsisIr defaults to ir.json when disasm=false, ir.txt when disasm=true
        val dumpTask = project.tasks.named("dumpRsisIr", RsisDumpIrTask::class.java).get()
        assertTrue(
            "Expected ir.json default output, got ${dumpTask.outputFile.get().asFile.name}",
            dumpTask.outputFile.get().asFile.name == "ir.json"
        )
        dumpTask.disasm.set(true)
        assertTrue(
            "Expected ir.txt output when disasm=true, got ${dumpTask.outputFile.get().asFile.name}",
            dumpTask.outputFile.get().asFile.name == "ir.txt"
        )
    }

    @Test
    fun pass3SynKt01ConfigurationCacheAndAppImageTaskDependencyInference() {
        val rsisBin = System.getenv("RSIS_BIN")?.takeIf { it.isNotBlank() }?.let(Paths::get)
            ?: Paths.get("..", "..", "..", "target", "debug", "rsis.exe").toAbsolutePath().normalize()
        if (!Files.isRegularFile(rsisBin)) {
            return
        }

        val testProjectDir = Files.createTempDirectory("rsis-gradle-cc-test")
        try {
            Files.writeString(testProjectDir.resolve("settings.gradle.kts"), "rootProject.name = \"CcDemo\"\n")
            val rsisEscaped = rsisBin.toString().replace("\\", "\\\\")
            Files.writeString(
                testProjectDir.resolve("build.gradle.kts"),
                """
                import org.gradle.api.DefaultTask
                import org.gradle.api.file.DirectoryProperty
                import org.gradle.api.tasks.OutputDirectory
                import org.gradle.api.tasks.TaskAction
                import java.nio.file.Files

                plugins {
                    id("io.github.archivesteak.rsis")
                }

                version = "2.1.0"

                abstract class ProduceAppImage : DefaultTask() {
                    @get:OutputDirectory
                    abstract val outDir: DirectoryProperty

                    @TaskAction
                    fun produce() {
                        val dir = outDir.get().asFile.toPath()
                        Files.createDirectories(dir)
                        Files.writeString(dir.resolve("CcDemo.exe"), "fake-exe")
                    }
                }

                val prepareAppImage = tasks.register<ProduceAppImage>("prepareAppImage") {
                    outDir.set(layout.buildDirectory.dir("staged-app"))
                }

                rsis {
                    rsisPath.set(file("$rsisEscaped"))
                    fromAppImage(
                        appImageDir = prepareAppImage.flatMap { it.outDir },
                        mainExecutable = "CcDemo.exe"
                    ) {
                        menu = true
                        shortcut = true
                    }
                }
                """.trimIndent() + "\n"
            )

            // Cold run: stores configuration cache AND automatically runs prepareAppImage via DirectoryProperty dependency!
            val firstRun = GradleRunner.create()
                .withProjectDir(testProjectDir.toFile())
                .withPluginClasspath()
                .withArguments("validateRsisInstaller", "dumpRsisIr", "--configuration-cache", "--stacktrace")
                .build()

            assertEquals(TaskOutcome.SUCCESS, firstRun.task(":prepareAppImage")?.outcome)
            assertEquals(TaskOutcome.SUCCESS, firstRun.task(":validateRsisInstaller")?.outcome)
            assertEquals(TaskOutcome.SUCCESS, firstRun.task(":dumpRsisIr")?.outcome)
            assertTrue(
                "Expected ir.json output file",
                Files.isRegularFile(testProjectDir.resolve("build/rsis/ir.json"))
            )
            assertTrue(
                "Expected Configuration Cache entry to be stored: ${firstRun.output}",
                firstRun.output.contains("Configuration cache entry stored", ignoreCase = true)
            )

            // Second run: reuses configuration cache cleanly!
            val secondRun = GradleRunner.create()
                .withProjectDir(testProjectDir.toFile())
                .withPluginClasspath()
                .withArguments("validateRsisInstaller", "dumpRsisIr", "--configuration-cache", "--stacktrace")
                .build()
            assertTrue(
                "Expected Configuration Cache entry to be reused: ${secondRun.output}",
                secondRun.output.contains("Reusing configuration cache", ignoreCase = true)
            )
        } finally {
            testProjectDir.toFile().deleteRecursively()
        }
    }
}

package dev.rsis.gradle

import dev.rsis.sdk.internal.JsonCodec
import org.gradle.api.Plugin
import org.gradle.api.Project

/**
 * Gradle plugin registering the `rsis` extension and `buildRsisInstaller`,
 * `validateRsisInstaller`, `dumpRsisIr`, and `doctorRsis` tasks.
 *
 * Configuration-cache safe: task providers capture only immutable serialized strings
 * and Gradle lazy properties — never `Project` or `RsisExtension`.
 */
class RsisGradlePlugin : Plugin<Project> {

    override fun apply(project: Project) {
        val extension = project.extensions.create(
            "rsis",
            RsisExtension::class.java,
            project.layout,
            project.name
        )

        val baseDirProvider = extension.baseDir.map { it.asFile.absolutePath }
        val archProvider = extension.arch.map { it.wireValue }
        val compressorProvider = extension.compressor.map { it.wireValue }
        val buildDirectory = project.layout.buildDirectory

        val buildTask = project.tasks.register("buildRsisInstaller", RsisBuildTask::class.java) { task ->
            task.requestJson.convention("")
            task.rsisPath.set(extension.rsisPath)
            task.stubDir.set(extension.stubDir)
            task.stub.set(extension.stub)
            task.baseDir.set(baseDirProvider)
            task.arch.set(archProvider)
            task.compressor.set(compressorProvider)
            task.solid.set(extension.solid)
            task.level.set(extension.level)
            task.dictSize.set(extension.dictSize)
            task.reproducible.set(extension.reproducible)
            task.warningsAsErrors.set(extension.warningsAsErrors)
            task.outputFile.set(extension.outputFile)
        }

        val validateTask = project.tasks.register("validateRsisInstaller", RsisValidateTask::class.java) { task ->
            task.requestJson.convention("")
            task.rsisPath.set(extension.rsisPath)
            task.baseDir.set(baseDirProvider)
            task.markerFile.convention(buildDirectory.file("rsis/validate.ok"))
        }

        val dumpIrTask = project.tasks.register("dumpRsisIr", RsisDumpIrTask::class.java) { task ->
            task.requestJson.convention("")
            task.rsisPath.set(extension.rsisPath)
            task.baseDir.set(baseDirProvider)
            val disasmProp = project.providers.gradleProperty("rsis.disasm")
                .map { it.equals("true", ignoreCase = true) || it == "1" }
                .orElse(false)
            task.disasm.convention(disasmProp)
            task.outputFile.convention(
                task.disasm.flatMap { isDisasm ->
                    buildDirectory.file(if (isDisasm) "rsis/ir.txt" else "rsis/ir.json")
                }
            )
        }

        project.tasks.register("doctorRsis", RsisDoctorTask::class.java) { task ->
            task.rsisPath.set(extension.rsisPath)
            task.stubDir.set(extension.stubDir)
        }

        project.afterEvaluate {
            val resolvedVersion = project.version?.toString()?.trim()
                ?.takeIf { it.isNotEmpty() && it != "unspecified" }
                ?: "0.1.0"
            extension.resolveDefaultVersion(resolvedVersion)

            if (!extension.isConfigured()) {
                return@afterEvaluate
            }

            if (extension.isAppImageMode()) {
                val sentinelPath = project.layout.projectDirectory.asFile.toPath()
                    .resolve("__RSIS_GRADLE_APP_IMAGE_DIR__")
                    .toAbsolutePath()
                    .normalize()
                val templateJson = extension.buildAppImageTemplateRequestJson(sentinelPath)
                val sentinelLiteral = JsonCodec.encode(sentinelPath.toString())
                val extraInputs = extension.collectNonAppImageHostInputs(sentinelPath)
                val appImageProp = extension.appImageDir
                val lazyRequestJson = appImageProp.map { dir ->
                    val actualLiteral = JsonCodec.encode(dir.asFile.toPath().toAbsolutePath().normalize().toString())
                    templateJson.replace(sentinelLiteral, actualLiteral)
                }

                buildTask.configure { task ->
                    task.requestJson.set(lazyRequestJson)
                    task.inputFiles.from(appImageProp)
                    task.inputFiles.from(extraInputs)
                }
                validateTask.configure { task ->
                    task.requestJson.set(lazyRequestJson)
                    task.inputFiles.from(appImageProp)
                    task.inputFiles.from(extraInputs)
                }
                dumpIrTask.configure { task ->
                    task.requestJson.set(lazyRequestJson)
                    task.inputFiles.from(appImageProp)
                    task.inputFiles.from(extraInputs)
                }
            } else {
                val frozenJson = extension.buildRequestJsonOrEmpty()
                val frozenInputs = extension.collectHostInputFiles()

                buildTask.configure { task ->
                    task.requestJson.set(frozenJson)
                    task.inputFiles.from(frozenInputs)
                }
                validateTask.configure { task ->
                    task.requestJson.set(frozenJson)
                    task.inputFiles.from(frozenInputs)
                }
                dumpIrTask.configure { task ->
                    task.requestJson.set(frozenJson)
                    task.inputFiles.from(frozenInputs)
                }
            }
        }
    }
}

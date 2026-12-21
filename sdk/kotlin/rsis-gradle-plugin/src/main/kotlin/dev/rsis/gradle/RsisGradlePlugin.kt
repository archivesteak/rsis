package dev.rsis.gradle

import org.gradle.api.Plugin
import org.gradle.api.Project

/**
 * Gradle plugin registering the `rsis` extension and `buildRsisInstaller`,
 * `validateRsisInstaller`, `dumpRsisIr`, and `doctorRsis` tasks.
 */
class RsisGradlePlugin : Plugin<Project> {

    override fun apply(project: Project) {
        val extension = project.extensions.create("rsis", RsisExtension::class.java, project)

        val requestJsonProvider = project.providers.provider {
            extension.buildRequestJsonOrEmpty()
        }
        val inputFilesProvider = project.providers.provider {
            extension.collectHostInputFiles()
        }
        val rsisPathProvider = extension.rsisPath.map { it.asFile.absolutePath }
        val stubDirProvider = extension.stubDir.map { it.asFile.absolutePath }
        val stubProvider = extension.stub.map { it.asFile.absolutePath }
        val baseDirProvider = extension.baseDir.map { it.asFile.absolutePath }
        val archProvider = extension.arch.map { it.wireValue }
        val compressorProvider = extension.compressor.map { it.wireValue }

        project.tasks.register("buildRsisInstaller", RsisBuildTask::class.java) { task ->
            task.requestJson.set(requestJsonProvider)
            task.inputFiles.from(inputFilesProvider)
            task.rsisPath.set(rsisPathProvider)
            task.stubDir.set(stubDirProvider)
            task.stub.set(stubProvider)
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

        project.tasks.register("validateRsisInstaller", RsisValidateTask::class.java) { task ->
            task.requestJson.set(requestJsonProvider)
            task.inputFiles.from(inputFilesProvider)
            task.rsisPath.set(rsisPathProvider)
            task.baseDir.set(baseDirProvider)
            task.markerFile.convention(project.layout.buildDirectory.file("rsis/validate.ok"))
        }

        project.tasks.register("dumpRsisIr", RsisDumpIrTask::class.java) { task ->
            task.requestJson.set(requestJsonProvider)
            task.inputFiles.from(inputFilesProvider)
            task.rsisPath.set(rsisPathProvider)
            task.baseDir.set(baseDirProvider)
            val disasmProp = project.providers.gradleProperty("rsis.disasm")
                .map { it.equals("true", ignoreCase = true) || it == "1" }
                .orElse(false)
            task.disasm.convention(disasmProp)
            task.outputFile.convention(project.layout.buildDirectory.file("rsis/ir.txt"))
        }

        project.tasks.register("doctorRsis", RsisDoctorTask::class.java) { task ->
            task.rsisPath.set(rsisPathProvider)
            task.stubDir.set(stubDirProvider)
        }
    }
}

package dev.rsis.gradle

import dev.rsis.sdk.CompressionCodec
import dev.rsis.sdk.RsisBuildOptions
import dev.rsis.sdk.RsisCli
import dev.rsis.sdk.RsisSdkException
import dev.rsis.sdk.TargetArch
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.nio.file.Files
import java.nio.file.Paths

internal fun parseTargetArchWire(raw: String): TargetArch =
    TargetArch.entries.firstOrNull { it.wireValue.equals(raw.trim(), ignoreCase = true) }
        ?: throw GradleException(
            "Invalid RSIS target architecture '$raw'. Expected one of: ${TargetArch.entries.joinToString { it.wireValue }}."
        )

internal fun parseCompressorWire(raw: String): CompressionCodec =
    CompressionCodec.entries.firstOrNull { it.wireValue.equals(raw.trim(), ignoreCase = true) }
        ?: throw GradleException(
            "Invalid RSIS compressor '$raw'. Expected one of: ${CompressionCodec.entries.joinToString { it.wireValue }}."
        )

internal fun buildOptionsFromProps(
    rsisPath: RegularFileProperty,
    stubDir: DirectoryProperty,
    stub: RegularFileProperty,
    baseDir: Property<String>,
    arch: Property<String>,
    compressor: Property<String>,
    solid: Property<Boolean>,
    level: Property<Int>,
    dictSize: Property<Int>,
    reproducible: Property<Boolean>,
    warningsAsErrors: Property<Boolean>,
    outFile: RegularFileProperty? = null
): RsisBuildOptions = RsisBuildOptions(
    rsisPath = rsisPath.orNull?.asFile?.toPath(),
    out = outFile?.orNull?.asFile?.toPath(),
    baseDir = baseDir.orNull?.takeIf { it.isNotBlank() }?.let(Paths::get),
    stubDir = stubDir.orNull?.asFile?.toPath(),
    stub = stub.orNull?.asFile?.toPath(),
    arch = arch.orNull?.takeIf { it.isNotBlank() }?.let(::parseTargetArchWire),
    compressor = compressor.orNull?.takeIf { it.isNotBlank() }?.let(::parseCompressorWire),
    solid = solid.orNull,
    level = level.orNull,
    dictSize = dictSize.orNull,
    reproducible = reproducible.getOrElse(false),
    warningsAsErrors = warningsAsErrors.getOrElse(false),
    sdkLanguage = "kotlin-gradle"
)

abstract class RsisBuildTask : DefaultTask() {

    @get:Input
    abstract val requestJson: Property<String>

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val inputFiles: ConfigurableFileCollection

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val rsisPath: RegularFileProperty

    @get:InputDirectory
    @get:Optional
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val stubDir: DirectoryProperty

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val stub: RegularFileProperty

    @get:Input @get:Optional abstract val baseDir: Property<String>
    @get:Input @get:Optional abstract val arch: Property<String>
    @get:Input @get:Optional abstract val compressor: Property<String>
    @get:Input @get:Optional abstract val solid: Property<Boolean>
    @get:Input @get:Optional abstract val level: Property<Int>
    @get:Input @get:Optional abstract val dictSize: Property<Int>
    @get:Input abstract val reproducible: Property<Boolean>
    @get:Input abstract val warningsAsErrors: Property<Boolean>

    @get:OutputFile
    abstract val outputFile: RegularFileProperty

    init {
        group = "distribution"
        description = "Builds the RSIS Windows installer executable."
        reproducible.convention(false)
        warningsAsErrors.convention(false)
    }

    @TaskAction
    fun runBuild() {
        val json = requestJson.get()
        if (json.isBlank()) {
            throw GradleException(
                "RSIS installer is not configured. Call rsis { installer { ... } }, fromAppImage(...), or fromComposeDistribution(...)."
            )
        }
        val outPath = outputFile.get().asFile.toPath()
        outPath.parent?.let { Files.createDirectories(it) }
        val options = buildOptionsFromProps(
            rsisPath, stubDir, stub, baseDir, arch, compressor, solid, level, dictSize,
            reproducible, warningsAsErrors, outputFile
        )
        val mergedJson = RsisCli.mergeOptionsIntoRequestJson(json, options)
        val report = try {
            RsisCli.buildRequest(mergedJson, options)
        } catch (e: RsisSdkException) {
            throw GradleException("RSIS installer build failed: ${e.message}", e)
        }
        report.warnings.forEach { logger.warn("RSIS warning: $it") }
        logger.lifecycle(
            "Built RSIS installer: {} ({} bytes, codec={}, target={}, sha256={})",
            report.outPath,
            report.totalSize,
            report.codec,
            report.target,
            report.bodySha256.take(12)
        )
    }
}

abstract class RsisValidateTask : DefaultTask() {

    @get:Input
    abstract val requestJson: Property<String>

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val inputFiles: ConfigurableFileCollection

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val rsisPath: RegularFileProperty

    @get:Input @get:Optional abstract val baseDir: Property<String>

    @get:OutputFile
    abstract val markerFile: RegularFileProperty

    init {
        group = "verification"
        description = "Validates the RSIS installer specification without compiling."
    }

    @TaskAction
    fun runValidate() {
        val json = requestJson.get()
        if (json.isBlank()) {
            throw GradleException(
                "RSIS installer is not configured. Call rsis { installer { ... } }, fromAppImage(...), or fromComposeDistribution(...)."
            )
        }
        val options = RsisBuildOptions(
            rsisPath = rsisPath.orNull?.asFile?.toPath(),
            baseDir = baseDir.orNull?.takeIf { it.isNotBlank() }?.let(Paths::get),
            sdkLanguage = "kotlin-gradle"
        )
        val report = try {
            RsisCli.validateRequest(json, options)
        } catch (e: RsisSdkException) {
            throw GradleException("RSIS validation invocation failed: ${e.message}", e)
        }
        if (!report.ok) {
            val details = buildString {
                append("RSIS installer validation failed")
                report.error?.let { append(": ").append(it) }
                if (report.diagnostics.isNotEmpty()) {
                    append('\n')
                    report.diagnostics.forEach { append("  - ").append(it).append('\n') }
                }
            }.trimEnd()
            throw GradleException(details)
        }
        val marker = markerFile.get().asFile.toPath()
        marker.parent?.let { Files.createDirectories(it) }
        Files.writeString(marker, "ok:${report.protocol}\n")
        logger.lifecycle("RSIS installer spec is valid (protocol={}).", report.protocol)
    }
}

abstract class RsisDumpIrTask : DefaultTask() {

    @get:Input
    abstract val requestJson: Property<String>

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val inputFiles: ConfigurableFileCollection

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val rsisPath: RegularFileProperty

    @get:Input @get:Optional abstract val baseDir: Property<String>

    @get:Input
    abstract val disasm: Property<Boolean>

    @get:OutputFile
    abstract val outputFile: RegularFileProperty

    init {
        group = "verification"
        description = "Lowers the RSIS installer spec and prints VM IR JSON or disassembly."
        disasm.convention(false)
    }

    @TaskAction
    fun runDumpIr() {
        val json = requestJson.get()
        if (json.isBlank()) {
            throw GradleException(
                "RSIS installer is not configured. Call rsis { installer { ... } }, fromAppImage(...), or fromComposeDistribution(...)."
            )
        }
        val options = RsisBuildOptions(
            rsisPath = rsisPath.orNull?.asFile?.toPath(),
            baseDir = baseDir.orNull?.takeIf { it.isNotBlank() }?.let(Paths::get),
            sdkLanguage = "kotlin-gradle"
        )
        val output = try {
            RsisCli.dumpIrRequest(json, options, disasm = disasm.getOrElse(false))
        } catch (e: RsisSdkException) {
            throw GradleException("RSIS dump-ir failed: ${e.message}", e)
        }
        val out = outputFile.get().asFile.toPath()
        out.parent?.let { Files.createDirectories(it) }
        Files.writeString(out, output)
        logger.lifecycle(output)
    }
}

abstract class RsisDoctorTask : DefaultTask() {

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val rsisPath: RegularFileProperty

    @get:InputDirectory
    @get:Optional
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val stubDir: DirectoryProperty

    init {
        group = "verification"
        description = "Checks the resolved RSIS compiler executable and available stub binaries."
        outputs.upToDateWhen { false }
    }

    @TaskAction
    fun runDoctor() {
        val exe = rsisPath.orNull?.asFile?.toPath()
        val stubs = stubDir.orNull?.asFile?.toPath()
        val report = try {
            RsisCli.doctor(exe, stubs)
        } catch (e: RsisSdkException) {
            throw GradleException("RSIS doctor failed: ${e.message}", e)
        }
        logger.lifecycle(
            "RSIS {} (protocol={}) executable={} stubsDir={} availableStubs={}",
            report.version,
            report.protocol,
            report.executable,
            report.stubsDir ?: "<none>",
            report.availableStubs.joinToString(", ")
        )
    }
}

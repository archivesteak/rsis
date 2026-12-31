package dev.rsis.sdk

import dev.rsis.sdk.internal.JsonCodec
import dev.rsis.sdk.internal.asJsonObject
import dev.rsis.sdk.internal.jsonBoolean
import dev.rsis.sdk.internal.jsonInt
import dev.rsis.sdk.internal.jsonList
import dev.rsis.sdk.internal.jsonLong
import dev.rsis.sdk.internal.jsonObject
import dev.rsis.sdk.internal.jsonString
import dev.rsis.sdk.internal.jsonStringList
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.concurrent.TimeUnit

const val RSIS_SDK_PROTOCOL: String = "rsis-sdk/v1"
const val RSIS_KOTLIN_SDK_VERSION: String = "0.1.0"

data class RsisBuildOptions(
    val rsisPath: Path? = null,
    val out: Path? = null,
    val baseDir: Path? = null,
    val stubDir: Path? = null,
    val stub: Path? = null,
    val arch: TargetArch? = null,
    val compressor: CompressionCodec? = null,
    val solid: Boolean? = null,
    val level: Int? = null,
    val dictSize: Int? = null,
    val reproducible: Boolean = false,
    val warningsAsErrors: Boolean = false,
    val allowBatchShim: Boolean = false,
    val timeoutMs: Long? = null,
    val sdkLanguage: String = "kotlin",
    val sdkVersion: String = RSIS_KOTLIN_SDK_VERSION
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
        out?.let { put("out", it.toString()) }
        baseDir?.let { put("baseDir", it.toString()) }
        stubDir?.let { put("stubDir", it.toString()) }
        stub?.let { put("stub", it.toString()) }
        arch?.let { put("arch", it.wireValue) }
        compressor?.let { put("compressor", it.wireValue) }
        solid?.let { put("solid", it) }
        level?.let { put("level", it) }
        dictSize?.let { put("dictSize", it) }
        put("reproducible", reproducible)
        put("warningsAsErrors", warningsAsErrors)
    }
}

data class ValidationDiagnostic(
    val path: String,
    val message: String
) {
    override fun toString(): String = if (path.isEmpty()) message else "$path: $message"
}

data class SectionCompileStats(
    val pageCount: Int,
    val sectionCount: Int,
    val functionCount: Int,
    val instructionCount: Int,
    val langCount: Int,
    val manifestUncompressedBytes: Long,
    val constCount: Int = 0,
    val codeTargetCount: Int = 0,
    val ctlColorsCount: Int = 0
)

data class BuildReport(
    val ok: Boolean,
    val frontend: String,
    val outPath: String,
    val target: String,
    val codec: String,
    val solid: Boolean,
    val stubSource: String,
    val totalSize: Long,
    val overlayOffset: Long,
    val overlaySize: Long,
    val payloadSize: Long,
    val uncompressedTotalSize: Long,
    val headerSha256: String,
    val bodySha256: String,
    val uniqueAssets: Int,
    val deduplicatedAssets: Int,
    val install: SectionCompileStats?,
    val uninstall: SectionCompileStats?,
    val warnings: List<String>,
    val echoes: List<String>,
    val rawJson: String,
    val protocol: String = RSIS_SDK_PROTOCOL
)

data class ValidationReport(
    val ok: Boolean,
    val protocol: String,
    val diagnostics: List<ValidationDiagnostic>,
    val error: String? = null
)

data class DumpIrReport(
    val protocol: String,
    val frontend: String,
    val target: String,
    val codec: String,
    val solid: Boolean,
    val uniqueAssets: Int,
    val deduplicatedAssets: Int,
    val installManifest: Map<String, Any?>,
    val uninstallManifest: Map<String, Any?>?,
    val warnings: List<String>,
    val echoes: List<String>,
    val rawJson: String
)

data class DoctorReport(
    val ok: Boolean,
    val version: String,
    val protocol: String,
    val executable: String,
    val stubsDir: String?,
    val availableStubs: List<String>,
    val supportedProtocols: List<String> = listOf(RSIS_SDK_PROTOCOL),
    val capabilities: Map<String, Boolean> = emptyMap()
)

class RsisSdkException(
    message: String,
    val exitCode: Int? = null,
    val diagnostics: List<ValidationDiagnostic> = emptyList(),
    val rawOutput: String? = null,
    cause: Throwable? = null
) : RuntimeException(formatMessage(message, diagnostics), cause) {
    companion object {
        private fun formatMessage(base: String, diagnostics: List<ValidationDiagnostic>): String =
            if (diagnostics.isEmpty()) {
                base
            } else {
                buildString {
                    append(base)
                    append('\n')
                    diagnostics.forEach { append("  - ").append(it).append('\n') }
                }.trimEnd()
            }
    }
}

/**
 * CLI bridge speaking the versioned `rsis-sdk/v1` wire protocol over stdin/stdout JSON.
 */
object RsisCli {

    /**
     * Resolves the `rsis` executable in exact `PROTOCOL.md` priority order:
     * 1. Explicit `rsisPath`
     * 2. `RSIS_BIN` environment variable
     * 3. `RSIS_EXECUTABLE` environment variable
     * 4. `rsis` (or `rsis.exe` on Windows) on `PATH`
     */
    fun resolveExecutable(
        rsisPath: Path? = null,
        env: Map<String, String> = System.getenv(),
        isWindows: Boolean = isWindowsHost()
    ): Path {
        if (rsisPath != null) {
            return rsisPath
        }
        val envBin = env["RSIS_BIN"]?.trim()?.takeIf { it.isNotEmpty() }
        if (envBin != null) {
            return Paths.get(envBin)
        }
        val envExec = env["RSIS_EXECUTABLE"]?.trim()?.takeIf { it.isNotEmpty() }
        if (envExec != null) {
            return Paths.get(envExec)
        }
        val pathVar = env["PATH"] ?: env["Path"] ?: ""
        val candidates = if (isWindows) listOf("rsis.exe", "rsis") else listOf("rsis")
        for (dir in pathVar.split(File.pathSeparatorChar)) {
            if (dir.isBlank()) continue
            for (name in candidates) {
                val candidate = runCatching { Paths.get(dir.trim(), name) }.getOrNull() ?: continue
                if (Files.isRegularFile(candidate) && (isWindows || Files.isExecutable(candidate))) {
                    return candidate
                }
            }
        }
        throw RsisSdkException(
            "Unable to locate RSIS executable. Pass rsisPath, set RSIS_BIN or RSIS_EXECUTABLE, or add rsis to PATH."
        )
    }

    /**
     * Serializes an `rsis-sdk/v1` `SdkRequest` JSON envelope.
     */
    fun toSdkRequestJson(
        spec: InstallerSpec,
        options: RsisBuildOptions = RsisBuildOptions(),
        pretty: Boolean = false
    ): String {
        val envelope = linkedMapOf<String, Any?>(
            "protocol" to RSIS_SDK_PROTOCOL,
            "sdk" to linkedMapOf(
                "language" to options.sdkLanguage,
                "version" to options.sdkVersion
            ),
            "options" to options.toJsonMap(),
            "spec" to spec.toJsonMap()
        )
        return JsonCodec.encode(envelope, pretty = pretty)
    }

    /**
     * Merges task/call-level [RsisBuildOptions] overrides into an existing serialized
     * `rsis-sdk/v1` request JSON string's `options` object.
     */
    fun mergeOptionsIntoRequestJson(requestJson: String, options: RsisBuildOptions): String {
        val root = LinkedHashMap(JsonCodec.parse(requestJson).asJsonObject())
        val existingOpts = (root["options"] as? Map<*, *>)
            ?.entries
            ?.associateTo(LinkedHashMap<String, Any?>()) { (k, v) -> k.toString() to v }
            ?: linkedMapOf()
        options.out?.let { existingOpts["out"] = it.toString() }
        options.baseDir?.let { existingOpts["baseDir"] = it.toString() }
        options.stubDir?.let { existingOpts["stubDir"] = it.toString() }
        options.stub?.let { existingOpts["stub"] = it.toString() }
        options.arch?.let { existingOpts["arch"] = it.wireValue }
        options.compressor?.let { existingOpts["compressor"] = it.wireValue }
        options.solid?.let { existingOpts["solid"] = it }
        options.level?.let { existingOpts["level"] = it }
        options.dictSize?.let { existingOpts["dictSize"] = it }
        if (options.reproducible) existingOpts["reproducible"] = true
        if (options.warningsAsErrors) existingOpts["warningsAsErrors"] = true
        root["options"] = existingOpts
        return JsonCodec.encode(root, pretty = false)
    }

    fun build(spec: InstallerSpec, options: RsisBuildOptions = RsisBuildOptions()): BuildReport =
        buildRequest(toSdkRequestJson(spec, options), options)

    fun buildRequest(requestJson: String, options: RsisBuildOptions = RsisBuildOptions()): BuildReport {
        val exe = resolveExecutable(options.rsisPath)
        val args = mutableListOf(exe.toString(), "sdk", "build", "--stdin")
        options.out?.let { args.addAll(listOf("-o", it.toString())) }
        options.baseDir?.let { args.addAll(listOf("--base-dir", it.toString())) }
        options.stubDir?.let { args.addAll(listOf("--stub-dir", it.toString())) }
        options.stub?.let { args.addAll(listOf("--stub", it.toString())) }
        options.arch?.let { args.addAll(listOf("--arch", it.wireValue)) }
        options.compressor?.let { args.addAll(listOf("--compressor", it.wireValue)) }
        options.solid?.let { args.add(if (it) "--solid" else "--no-solid") }
        options.level?.let { args.addAll(listOf("--level", it.toString())) }
        options.dictSize?.let { args.addAll(listOf("--dict-size", it.toString())) }
        if (options.reproducible) args.add("--reproducible")
        if (options.warningsAsErrors) args.add("--warnings-as-errors")

        val result = runProcess(
            args,
            requestJson,
            workingDir = null,
            allowBatchShim = options.allowBatchShim,
            timeoutMs = options.timeoutMs
        )
        val parsed = tryParseObject(result.stdout)

        if (result.exitCode != 0 || parsed?.jsonBoolean("ok") == false) {
            val errorMsg = parsed?.jsonString("error")
                ?: result.stderr.trim().ifEmpty { null }
                ?: "rsis sdk build failed with exit code ${result.exitCode}"
            val diagnostics = parseDiagnostics(parsed)
            throw RsisSdkException(
                message = errorMsg,
                exitCode = result.exitCode,
                diagnostics = diagnostics,
                rawOutput = result.stdout.ifEmpty { result.stderr }
            )
        }
        val obj = parsed ?: throw RsisSdkException(
            message = "rsis sdk build returned invalid JSON",
            exitCode = result.exitCode,
            rawOutput = result.stdout.ifEmpty { result.stderr }
        )
        return BuildReport(
            ok = obj.jsonBoolean("ok") ?: true,
            frontend = obj.jsonString("frontend") ?: "",
            outPath = obj.jsonString("out_path") ?: "",
            target = obj.jsonString("target") ?: "",
            codec = obj.jsonString("codec") ?: "",
            solid = obj.jsonBoolean("solid") ?: false,
            stubSource = obj.jsonString("stub_source") ?: "",
            totalSize = obj.jsonLong("total_size") ?: 0L,
            overlayOffset = obj.jsonLong("overlay_offset") ?: 0L,
            overlaySize = obj.jsonLong("overlay_size") ?: 0L,
            payloadSize = obj.jsonLong("payload_size") ?: 0L,
            uncompressedTotalSize = obj.jsonLong("uncompressed_total_size") ?: 0L,
            headerSha256 = obj.jsonString("header_sha256") ?: "",
            bodySha256 = obj.jsonString("body_sha256") ?: "",
            uniqueAssets = obj.jsonInt("unique_assets") ?: 0,
            deduplicatedAssets = obj.jsonInt("deduplicated_assets") ?: 0,
            install = obj.jsonObject("install")?.let(::parseSectionStats),
            uninstall = obj.jsonObject("uninstall")?.let(::parseSectionStats),
            warnings = obj.jsonStringList("warnings"),
            echoes = obj.jsonStringList("echoes"),
            rawJson = result.stdout,
            protocol = obj.jsonString("protocol") ?: RSIS_SDK_PROTOCOL
        )
    }

    fun validate(spec: InstallerSpec, options: RsisBuildOptions = RsisBuildOptions()): ValidationReport =
        validateRequest(toSdkRequestJson(spec, options), options)

    fun validateRequest(requestJson: String, options: RsisBuildOptions = RsisBuildOptions()): ValidationReport {
        val exe = resolveExecutable(options.rsisPath)
        val args = mutableListOf(exe.toString(), "sdk", "validate", "--stdin")
        options.baseDir?.let { args.addAll(listOf("--base-dir", it.toString())) }

        val result = runProcess(
            args,
            requestJson,
            workingDir = null,
            allowBatchShim = options.allowBatchShim,
            timeoutMs = options.timeoutMs
        )
        if (result.exitCode != 0 && result.exitCode != 1) {
            val parsed = tryParseObject(result.stdout)
            val msg = parsed?.jsonString("error")
                ?: result.stderr.trim().ifEmpty { "rsis sdk validate failed with exit code ${result.exitCode}" }
            throw RsisSdkException(
                message = msg,
                exitCode = result.exitCode,
                diagnostics = parseDiagnostics(parsed),
                rawOutput = result.stdout.ifEmpty { result.stderr }
            )
        }
        val parsed = tryParseObject(result.stdout) ?: throw RsisSdkException(
            message = result.stderr.trim().ifEmpty { "rsis sdk validate returned invalid JSON" },
            exitCode = result.exitCode,
            rawOutput = result.stdout.ifEmpty { result.stderr }
        )
        return ValidationReport(
            ok = parsed.jsonBoolean("ok") ?: (result.exitCode == 0),
            protocol = parsed.jsonString("protocol") ?: RSIS_SDK_PROTOCOL,
            diagnostics = parseDiagnostics(parsed),
            error = parsed.jsonString("error")
        )
    }

    fun dumpIr(
        spec: InstallerSpec,
        options: RsisBuildOptions = RsisBuildOptions(),
        disasm: Boolean = false
    ): String = dumpIrRequest(toSdkRequestJson(spec, options), options, disasm = disasm)

    fun dumpIrRequest(
        requestJson: String,
        options: RsisBuildOptions = RsisBuildOptions(),
        disasm: Boolean = false
    ): String {
        val exe = resolveExecutable(options.rsisPath)
        val args = mutableListOf(exe.toString(), "sdk", "dump-ir", "--stdin")
        options.baseDir?.let { args.addAll(listOf("--base-dir", it.toString())) }
        if (disasm) args.add("--disasm")

        val result = runProcess(
            args,
            requestJson,
            workingDir = null,
            allowBatchShim = options.allowBatchShim,
            timeoutMs = options.timeoutMs
        )
        if (result.exitCode != 0) {
            val parsed = tryParseObject(result.stdout)
            val msg = parsed?.jsonString("error")
                ?: result.stderr.trim().ifEmpty { "rsis sdk dump-ir failed with exit code ${result.exitCode}" }
            throw RsisSdkException(
                message = msg,
                exitCode = result.exitCode,
                diagnostics = parseDiagnostics(parsed),
                rawOutput = result.stdout.ifEmpty { result.stderr }
            )
        }
        return result.stdout
    }

    /**
     * Parses `rsis sdk dump-ir` JSON output into a typed [DumpIrReport].
     */
    fun dumpIrReport(
        spec: InstallerSpec,
        options: RsisBuildOptions = RsisBuildOptions()
    ): DumpIrReport = dumpIrReportRequest(toSdkRequestJson(spec, options), options)

    fun dumpIrReportRequest(
        requestJson: String,
        options: RsisBuildOptions = RsisBuildOptions()
    ): DumpIrReport {
        val raw = dumpIrRequest(requestJson, options, disasm = false)
        val obj = tryParseObject(raw) ?: throw RsisSdkException(
            message = "rsis sdk dump-ir returned invalid JSON",
            rawOutput = raw
        )
        return DumpIrReport(
            protocol = obj.jsonString("protocol") ?: RSIS_SDK_PROTOCOL,
            frontend = obj.jsonString("frontend") ?: "",
            target = obj.jsonString("target") ?: "",
            codec = obj.jsonString("codec") ?: "",
            solid = obj.jsonBoolean("solid") ?: false,
            uniqueAssets = obj.jsonInt("unique_assets") ?: 0,
            deduplicatedAssets = obj.jsonInt("deduplicated_assets") ?: 0,
            installManifest = obj.jsonObject("install_manifest") ?: emptyMap(),
            uninstallManifest = obj.jsonObject("uninstall_manifest"),
            warnings = obj.jsonStringList("warnings"),
            echoes = obj.jsonStringList("echoes"),
            rawJson = raw
        )
    }

    fun doctor(rsisPath: Path? = null, stubDir: Path? = null): DoctorReport {
        val exe = resolveExecutable(rsisPath)
        val args = mutableListOf(exe.toString(), "sdk", "doctor")
        stubDir?.let { args.addAll(listOf("--stub-dir", it.toString())) }

        val result = runProcess(args, stdinText = null, workingDir = null)
        if (result.exitCode != 0) {
            throw RsisSdkException(
                message = result.stderr.trim().ifEmpty { "rsis sdk doctor failed with exit code ${result.exitCode}" },
                exitCode = result.exitCode,
                rawOutput = result.stdout.ifEmpty { result.stderr }
            )
        }
        val parsed = tryParseObject(result.stdout) ?: throw RsisSdkException(
            message = "rsis sdk doctor returned invalid JSON",
            exitCode = result.exitCode,
            rawOutput = result.stdout
        )
        val capsRaw = parsed.jsonObject("capabilities") ?: emptyMap()
        val capabilities = LinkedHashMap<String, Boolean>().apply {
            capsRaw.forEach { (k, v) -> if (v is Boolean) put(k, v) }
        }
        val supportedProtocols = parsed.jsonStringList("supportedProtocols").ifEmpty {
            listOf(parsed.jsonString("protocol") ?: RSIS_SDK_PROTOCOL)
        }
        return DoctorReport(
            ok = parsed.jsonBoolean("ok") ?: true,
            version = parsed.jsonString("version") ?: "",
            protocol = parsed.jsonString("protocol") ?: RSIS_SDK_PROTOCOL,
            executable = parsed.jsonString("executable") ?: exe.toString(),
            stubsDir = parsed.jsonString("stubsDir"),
            availableStubs = parsed.jsonStringList("availableStubs"),
            supportedProtocols = supportedProtocols,
            capabilities = capabilities
        )
    }

    /**
     * Fetches the combined Draft 2020-12 JSON Schema from `rsis sdk schema`.
     */
    fun schema(rsisPath: Path? = null): String {
        val exe = resolveExecutable(rsisPath)
        val result = runProcess(listOf(exe.toString(), "sdk", "schema"), stdinText = null, workingDir = null)
        if (result.exitCode != 0) {
            throw RsisSdkException(
                message = result.stderr.trim().ifEmpty { "rsis sdk schema failed with exit code ${result.exitCode}" },
                exitCode = result.exitCode,
                rawOutput = result.stdout.ifEmpty { result.stderr }
            )
        }
        return result.stdout
    }

    private fun parseDiagnostics(obj: Map<String, Any?>?): List<ValidationDiagnostic> {
        val list = obj?.jsonList("diagnostics") ?: return emptyList()
        return list.mapNotNull { item ->
            val m = item as? Map<*, *> ?: return@mapNotNull null
            val path = m["path"] as? String ?: ""
            val message = m["message"] as? String ?: return@mapNotNull null
            ValidationDiagnostic(path, message)
        }
    }

    private fun parseSectionStats(obj: Map<String, Any?>): SectionCompileStats = SectionCompileStats(
        pageCount = obj.jsonInt("page_count") ?: 0,
        sectionCount = obj.jsonInt("section_count") ?: 0,
        functionCount = obj.jsonInt("function_count") ?: 0,
        instructionCount = obj.jsonInt("instruction_count") ?: 0,
        langCount = obj.jsonInt("lang_count") ?: 0,
        manifestUncompressedBytes = obj.jsonLong("manifest_uncompressed_bytes") ?: 0L,
        constCount = obj.jsonInt("const_count") ?: 0,
        codeTargetCount = obj.jsonInt("code_target_count") ?: 0,
        ctlColorsCount = obj.jsonInt("ctl_colors_count") ?: 0
    )

    private fun tryParseObject(text: String): Map<String, Any?>? {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return null
        return runCatching { JsonCodec.parse(trimmed).asJsonObject() }.getOrNull()
    }

    private fun isWindowsHost(): Boolean =
        System.getProperty("os.name")?.lowercase()?.contains("win") == true

    private data class ProcessOutput(val exitCode: Int, val stdout: String, val stderr: String)

    private fun runProcess(
        command: List<String>,
        stdinText: String?,
        workingDir: Path?,
        allowBatchShim: Boolean = false,
        timeoutMs: Long? = null
    ): ProcessOutput {
        val isBatchShim = isWindowsHost() && command.isNotEmpty() &&
            (command[0].endsWith(".cmd", ignoreCase = true) || command[0].endsWith(".bat", ignoreCase = true))
        val effectiveCommand = if (isBatchShim) {
            if (!allowBatchShim) {
                throw RsisSdkException(
                    "Refusing to execute Windows batch shim '${command[0]}' via cmd.exe. " +
                        "Provide a native rsis executable, or set allowBatchShim = true explicitly."
                )
            }
            val forbidden = charArrayOf('\r', '\n', '\u0000', '&', '|', '<', '>', '^', '%', '!', '"')
            for (arg in command) {
                if (arg.indexOfAny(forbidden) >= 0) {
                    throw RsisSdkException(
                        "Refusing to pass unsafe cmd.exe metacharacter in batch shim argument: '$arg'"
                    )
                }
            }
            val quotedJoined = command.joinToString(" ") { arg ->
                if (arg.isEmpty() || arg.any { it.isWhitespace() }) "\"$arg\"" else arg
            }
            listOf("cmd.exe", "/d", "/s", "/c", "\"$quotedJoined\"")
        } else {
            command
        }
        val pb = ProcessBuilder(effectiveCommand)
        if (workingDir != null && Files.isDirectory(workingDir)) {
            pb.directory(workingDir.toFile())
        }
        val proc = try {
            pb.start()
        } catch (e: Exception) {
            throw RsisSdkException("Failed to launch RSIS executable '${command.firstOrNull()}': ${e.message}", cause = e)
        }

        val stdoutBuf = StringBuilder()
        val stderrBuf = StringBuilder()
        val stdoutThread = Thread({
            proc.inputStream.bufferedReader(StandardCharsets.UTF_8).use { reader ->
                stdoutBuf.append(reader.readText())
            }
        }, "rsis-stdout-reader").apply { isDaemon = true; start() }
        val stderrThread = Thread({
            proc.errorStream.bufferedReader(StandardCharsets.UTF_8).use { reader ->
                stderrBuf.append(reader.readText())
            }
        }, "rsis-stderr-reader").apply { isDaemon = true; start() }

        try {
            proc.outputStream.use { out ->
                if (stdinText != null) {
                    out.write(stdinText.toByteArray(StandardCharsets.UTF_8))
                    out.flush()
                }
            }
        } catch (_: java.io.IOException) {
            // Child process may exit early on CLI/protocol error before reading all stdin.
        }

        val exitCode = try {
            if (timeoutMs != null) {
                if (!proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
                    proc.destroyForcibly()
                    proc.waitFor(5, TimeUnit.SECONDS)
                    throw RsisSdkException(
                        "RSIS command timed out after ${timeoutMs}ms: ${command.firstOrNull()}"
                    )
                }
                proc.exitValue()
            } else {
                proc.waitFor()
            }
        } catch (e: InterruptedException) {
            proc.destroyForcibly()
            Thread.currentThread().interrupt()
            throw RsisSdkException("Interrupted while waiting for RSIS executable", cause = e)
        }
        stdoutThread.join(5_000)
        stderrThread.join(5_000)
        return ProcessOutput(exitCode, stdoutBuf.toString(), stderrBuf.toString())
    }
}

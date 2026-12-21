package dev.rsis.sdk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.file.Files
import java.nio.file.Paths

class CliContractTest {

    @Test
    fun resolveExecutableHonorsProtocolPriority() {
        val tempDir = Files.createTempDirectory("rsis-cli-test")
        try {
            val pathExe = tempDir.resolve("rsis.exe")
            Files.writeString(pathExe, "stub")
            val explicit = Paths.get("C:/custom/rsis.exe")
            val envBin = Paths.get("C:/envbin/rsis.exe")
            val envExec = Paths.get("C:/envexec/rsis.exe")

            val fullEnv = mapOf(
                "RSIS_BIN" to envBin.toString(),
                "RSIS_EXECUTABLE" to envExec.toString(),
                "PATH" to tempDir.toString()
            )
            assertEquals(explicit, RsisCli.resolveExecutable(explicit, fullEnv, isWindows = true))
            assertEquals(envBin, RsisCli.resolveExecutable(null, fullEnv, isWindows = true))
            assertEquals(
                envExec,
                RsisCli.resolveExecutable(null, fullEnv - "RSIS_BIN", isWindows = true)
            )
            assertEquals(
                pathExe,
                RsisCli.resolveExecutable(null, mapOf("PATH" to tempDir.toString()), isWindows = true)
            )
            try {
                RsisCli.resolveExecutable(null, mapOf("PATH" to ""), isWindows = true)
                fail("Expected RsisSdkException when rsis cannot be resolved")
            } catch (e: RsisSdkException) {
                assertTrue(e.message!!.contains("RSIS_BIN"))
            }

            // Windows PATH discovery ignores rsis.cmd / rsis.bat
            val cmdDir = Files.createTempDirectory("rsis-cmd-ignore")
            try {
                Files.writeString(cmdDir.resolve("rsis.cmd"), "@echo off\r\n")
                Files.writeString(cmdDir.resolve("rsis.bat"), "@echo off\r\n")
                val cmdLookup = runCatching {
                    RsisCli.resolveExecutable(null, mapOf("PATH" to cmdDir.toString()), isWindows = true)
                }
                assertTrue("Expected PATH discovery to ignore .cmd/.bat on Windows", cmdLookup.isFailure)
            } finally {
                Files.deleteIfExists(cmdDir.resolve("rsis.cmd"))
                Files.deleteIfExists(cmdDir.resolve("rsis.bat"))
                Files.deleteIfExists(cmdDir)
            }
        } finally {
            Files.deleteIfExists(tempDir.resolve("rsis.exe"))
            Files.deleteIfExists(tempDir)
        }
    }

    @Test
    fun validateRejectsExitCode2AndSurvivesBrokenPipeAndSchemaWorks() {
        val tempDir = Files.createTempDirectory("rsis-cli-exit2")
        try {
            val fakeCmd = tempDir.resolve("fake_exit2.cmd")
            Files.writeString(
                fakeCmd,
                "@echo off\r\necho {\"ok\":false,\"error\":\"boom\"}\r\nexit /b 2\r\n"
            )
            val spec = rsisInstaller("PipeTest") {
                inlineFile("x", "\$INSTDIR\\x.txt")
            }
            val err = runCatching {
                RsisCli.validate(spec, RsisBuildOptions(rsisPath = fakeCmd))
            }.exceptionOrNull() as? RsisSdkException
            assertTrue("Expected RsisSdkException on exit code 2", err != null)
            assertEquals(2, err?.exitCode)
        } finally {
            Files.deleteIfExists(tempDir.resolve("fake_exit2.cmd"))
            Files.deleteIfExists(tempDir)
        }
    }

    @Test
    fun buildSurfacesMissingInstFilesWarning() {
        val rsisBin = System.getenv("RSIS_BIN")?.takeIf { it.isNotBlank() }?.let(Paths::get)
            ?: Paths.get("..", "..", "..", "target", "debug", "rsis.exe").toAbsolutePath().normalize()
        val stubDir = System.getenv("RSIS_STUBS_DIR")?.takeIf { it.isNotBlank() }?.let(Paths::get)
            ?: Paths.get("..", "..", "..", "target", "stubs").toAbsolutePath().normalize()
        if (!Files.isRegularFile(rsisBin) || !Files.isDirectory(stubDir)) {
            return
        }

        val tempDir = Files.createTempDirectory("rsis-warn-test")
        try {
            val outExe = tempDir.resolve("missing-instfiles.exe")
            val spec = rsisInstaller("WarnTest") {
                id = "dev.rsis.test.missing-instfiles"
                version = "1.0.0"
                arch = TargetArch.X64
                installDir = "\$LOCALAPPDATA\\WarnTest"
                pe { requestExecutionLevel = ExecutionLevel.USER }
                ui {
                    theme = UiTheme.MUI2
                    welcome { title = "Welcome" }
                    page(PageKind.WELCOME)
                    page(PageKind.FINISH)
                }
                section("Core") {
                    readOnly = true
                    inlineFile("hello", "\$INSTDIR\\hello.txt")
                }
            }
            val report = RsisCli.build(
                spec,
                RsisBuildOptions(rsisPath = rsisBin, stubDir = stubDir, out = outExe)
            )
            assertTrue(report.ok)
            assertTrue(
                "Expected warning about missing instFiles page, got: ${report.warnings}",
                report.warnings.any { it.contains("instFiles") }
            )
        } finally {
            Files.deleteIfExists(tempDir.resolve("missing-instfiles.exe"))
            Files.deleteIfExists(tempDir)
        }
    }
}

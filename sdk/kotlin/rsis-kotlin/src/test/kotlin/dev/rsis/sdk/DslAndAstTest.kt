package dev.rsis.sdk

import dev.rsis.sdk.internal.JsonCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Paths

class DslAndAstTest {

    @Test
    fun buildsFullDslSpecWithCanvasAndOperators() {
        val spec = rsisInstaller("MyApp") {
            id = "com.example.myapp"
            version = "1.0.0"
            publisher = "Acme Corp"
            arch = TargetArch.X64
            installDir = "\$LOCALAPPDATA\\MyApp"
            autoUninstall = true
            compression { codec = CompressionCodec.ZSTD; level = 6 }
            pe { requestExecutionLevel = ExecutionLevel.USER; dpiAware = DpiAware.PER_MONITOR }
            upgrade { mode = UpgradeMode.REINSTALL; closeProcesses("MyApp.exe") }
            arp { registryRoot = RegRoot.HKCU; noModify = true; noRepair = true }
            ui {
                theme = UiTheme.MUI2
                colorScheme = UiColorScheme.DARK
                backdrop = UiBackdrop.MICA
                cornerPreference = UiCornerPreference.ROUND
                welcome { title = "Welcome" }
                screen(fullWindow = true) {
                    layout = column(padding = Edges.all(12), gap = 10) {
                        canvas("hero", height = 64)
                        row(gap = 10, flex = 1) {
                            card(flex = 1, padding = Edges.all(10), borderRadius = 10) {
                                label("title", "Workspace", bold = true, height = 12)
                                textInput("ws", bindVar = "WORKSPACE", placeholder = "Default")
                            }
                        }
                    }
                    onShow {
                        ui.canvas.clear("hero", 0x000000, 0.0)
                        ui.canvas.fillGradient("hero", 0, 0, 0, 0, 0x1e3a8a, 0x6d28d9, 20, 12)
                        ui.canvas.strokeRect("hero", 1, 1, 100, 40, 0xffffff, strokeWidth = 1.5, radius = 8, alpha = 0.75)
                        ui.canvas.flush("hero")
                        ui.setTheme(colorScheme = UiColorScheme.DARK, accentColor = null)
                        ui.runBackground(
                            task = { ui.detailPrint("bg work") },
                            onDone = { ui.setControl("title", "Ready") }
                        )
                    }
                }
                page(PageKind.INST_FILES)
                finish { title = "Complete" }
            }
            section("Core") {
                readOnly = true
                inlineFile("hello", "\$INSTDIR\\hello.txt")
                run {
                    ui.detailPrint(langStr("INSTALLING"))
                    ifExpr(!os.isAdmin()) {
                        ui.detailPrint("Per-user install")
                    }
                    letVar("sum", (int(1) + int(2)) * int(3) - int(4) / int(2))
                    letVar("flag", (variable("A") eq str("x")) and (variable("B") neq str("y")))
                    ini.write("\$INSTDIR\\config.ini", "Setup", "Channel", variable("CHANNEL"))
                    ui.setColors("title", 0xffffff, -1)
                    ui.setTooltip("ws", "Pick workspace")
                    ui.setButtonText(UiWizardButton.NEXT, "Go")
                    nsDialogs.onClick(builtin(BuiltinVar.HWND_PARENT)) {
                        ui.detailPrint("clicked")
                    }
                    userInfo.getName("WHO")
                }
            }
        }

        val json = RsisCli.toSdkRequestJson(spec, RsisBuildOptions(out = Paths.get("dist/MyApp.exe")), pretty = true)
        val parsed = JsonCodec.parse(json) as Map<*, *>
        assertEquals("rsis-sdk/v1", parsed["protocol"])

        val specMap = parsed["spec"] as Map<*, *>
        assertEquals("MyApp", specMap["name"])
        assertEquals("com.example.myapp", specMap["id"])
        assertEquals("x64", specMap["arch"])

        // Verify float-as-string rule on strokeRect (op 2): strokeWidth=1.5 -> str, alpha=0.75 -> str, radius=8 -> int
        val uiMap = specMap["ui"] as Map<*, *>
        val pages = uiMap["pages"] as List<*>
        val screen = pages[0] as Map<*, *>
        assertEquals("nativeCustom", screen["kind"])
        assertEquals(true, screen["fullWindow"])
        val onShow = screen["onShow"] as List<*>
        val stroke = onShow[2] as Map<*, *>
        assertEquals("uiCanvas", stroke["type"])
        assertEquals(2L, stroke["op"])
        val strokeArgs = stroke["args"] as List<*>
        assertEquals("str", (strokeArgs[5] as Map<*, *>)["type"])
        assertEquals("1.5", (strokeArgs[5] as Map<*, *>)["value"])
        assertEquals("int", (strokeArgs[6] as Map<*, *>)["type"])
        assertEquals(8L, (strokeArgs[6] as Map<*, *>)["value"])
        assertEquals("str", (strokeArgs[7] as Map<*, *>)["type"])
        assertEquals("0.75", (strokeArgs[7] as Map<*, *>)["value"])

        // Verify clear alpha=0.0 -> int 0
        val clear = onShow[0] as Map<*, *>
        val clearAlpha = ((clear["args"] as List<*>)[1] as Map<*, *>)
        assertEquals("int", clearAlpha["type"])
        assertEquals(0L, clearAlpha["value"])

        // Verify UiSetTheme sentinels (canonical camelCase AST keys)
        val themeStmt = onShow[4] as Map<*, *>
        assertEquals("uiSetTheme", themeStmt["type"])
        assertEquals("", (themeStmt["backdrop"] as Map<*, *>)["value"])
        assertEquals(-2L, (themeStmt["accentColor"] as Map<*, *>)["value"])

        // Verify auto-synthesized functions from runBackground and nsDialogs.onClick
        val functions = specMap["functions"] as List<*>
        assertEquals(3, functions.size)
        val names = functions.map { (it as Map<*, *>)["name"] as String }.toSet()
        assertEquals(3, names.size)
    }

    @Test
    fun encodesScriptBlockAndExprOperators() {
        val block = scriptBlock(
            code = "ctx.ui.detailPrint(`Hello \${NAME}`);",
            params = listOf("arg"),
            bindings = mapOf("NAME" to "Kotlin")
        )
        val map = block.toJsonValue() as Map<*, *>
        assertEquals("ctx.ui.detailPrint(`Hello \${NAME}`);", map["\$script"])
        assertEquals(listOf("arg"), map["params"])
        assertEquals(mapOf("NAME" to "Kotlin"), map["bindings"])

        val cmp = ((str("a") concat str("b")) lt str("z")) or (int(1) gte int(0))
        val cmpMap = cmp.toJsonMap()
        assertEquals("binary", cmpMap["type"])
        assertEquals("or", cmpMap["op"])

        val exprs = listOf(
            os.isAdmin(),
            os.isWow64(),
            os.winVer(WinVerField.BUILD),
            os.version(),
            os.verifySignature("\$INSTDIR\\a.exe", matchSelf = true),
            os.getSignerPublicKeyHash("\$INSTDIR\\a.exe"),
            os.getInstallerIdentity("\$INSTDIR\\a.exe"),
            fs.exists("\$INSTDIR\\a.exe"),
            fs.dirExists("\$INSTDIR\\data"),
            fs.readTextFile("\$INSTDIR\\a.txt"),
            reg.readStr(RegRoot.HKCU, "Software\\A", "V"),
            reg.readDword(RegRoot.HKCU, "Software\\A", "D"),
            ini.read("\$INSTDIR\\c.ini", "S", "K"),
            env.get("PATH"),
            process.isRunning("a.exe"),
            ui.getControl("x"),
            ui.getControlState("x"),
            ui.getControlSelection("x"),
            knownFolder(KnownFolder.LOCAL_APP_DATA),
            listExpr(int(1), int(2)),
            mapExpr("k" to str("v")),
            nullExpr(),
            bool(false),
            template("\$INSTDIR\\foo")
        )
        assertFalse(exprs.any { it.toJsonMap()["type"] == null })
        assertTrue(JsonCodec.encode(exprs.map { it.toJsonMap() }).contains("getSignerPublicKeyHash"))
    }

    @Test
    fun pathExprAndPathTakingMethodsDistinguishLiteralFromTemplate() {
        assertEquals(RsisExpr.StrLit("C:\\plain\\dir"), pathExpr("C:\\plain\\dir"))
        assertEquals(RsisExpr.Template("\$INSTDIR\\app.txt"), pathExpr("\$INSTDIR\\app.txt"))
        assertEquals(RsisExpr.StrLit("\$LITERAL"), str("\$LITERAL"))

        // Expression helpers
        assertEquals("str", (fs.exists("C:\\plain.txt") as RsisExpr.FileExists).path.toJsonMap()["type"])
        assertEquals("template", (fs.exists("\$INSTDIR\\a.txt") as RsisExpr.FileExists).path.toJsonMap()["type"])
        assertEquals("str", (fs.exists(str("\$LITERAL")) as RsisExpr.FileExists).path.toJsonMap()["type"])
        assertEquals("str", (fs.dirExists("C:\\dir") as RsisExpr.DirExists).path.toJsonMap()["type"])
        assertEquals("template", (fs.dirExists("\$INSTDIR\\d") as RsisExpr.DirExists).path.toJsonMap()["type"])
        assertEquals("str", (fs.readTextFile("C:\\r.txt") as RsisExpr.ReadTextFile).path.toJsonMap()["type"])
        assertEquals("str", (fs.readDir("C:\\d") as RsisExpr.ReadDir).path.toJsonMap()["type"])
        assertEquals("str", (ini.read("C:\\a.ini", "S", "K") as RsisExpr.IniRead).file.toJsonMap()["type"])
        assertEquals("template", (ini.read("\$INSTDIR\\a.ini", "S", "K") as RsisExpr.IniRead).file.toJsonMap()["type"])
        assertEquals("str", (ini.read(str("\$LIT.ini"), "S", "K") as RsisExpr.IniRead).file.toJsonMap()["type"])

        // Statement builders
        val stmts = ScriptBuilder().apply {
            fs.setOutDir("C:\\out")
            fs.setOutDir("\$INSTDIR")
            fs.setOutDir(str("\$LIT_OUT"))
            fs.createDir("C:\\mk")
            fs.extractFile("src.bin", "C:\\dst.bin")
            fs.deleteFile("C:\\del.bin")
            fs.rmDir("C:\\rm", recursive = true)
            fs.rename("C:\\a", "\$INSTDIR\\b")
            fs.copyFiles("C:\\src", "\$INSTDIR\\dst")
            fs.setFileAttributes("C:\\attr.txt", 0x80)
            fs.writeTextFile("C:\\w.txt", "ok")
            ini.write("C:\\cfg.ini", "S", "K", "V")
            ini.deleteKey("C:\\cfg.ini", "S", "K")
            ini.deleteSection("C:\\cfg.ini", "S")
            ini.flush("C:\\cfg.ini")
            env.addPath(EnvScope.USER, "C:\\bin")
            env.removePath(EnvScope.USER, "\$INSTDIR\\bin")
            os.regDll("C:\\x.dll")
            writeUninstaller("C:\\uninst.exe")
        }.build()

        assertEquals("str", (stmts[0] as Stmt.SetOutDir).path.toJsonMap()["type"])
        assertEquals("template", (stmts[1] as Stmt.SetOutDir).path.toJsonMap()["type"])
        assertEquals("str", (stmts[2] as Stmt.SetOutDir).path.toJsonMap()["type"])
        assertEquals("\$LIT_OUT", (stmts[2] as Stmt.SetOutDir).path.toJsonMap()["value"])
        assertEquals("str", (stmts[3] as Stmt.CreateDir).path.toJsonMap()["type"])
        assertEquals("str", (stmts[4] as Stmt.ExtractFile).dest.toJsonMap()["type"])
        assertEquals("str", (stmts[5] as Stmt.DeleteFile).path.toJsonMap()["type"])
        assertEquals("str", (stmts[6] as Stmt.RmDir).path.toJsonMap()["type"])
        assertEquals("str", (stmts[7] as Stmt.Rename).source.toJsonMap()["type"])
        assertEquals("template", (stmts[7] as Stmt.Rename).dest.toJsonMap()["type"])
        assertEquals("str", (stmts[8] as Stmt.CopyFiles).source.toJsonMap()["type"])
        assertEquals("template", (stmts[8] as Stmt.CopyFiles).dest.toJsonMap()["type"])
        assertEquals("str", (stmts[9] as Stmt.SetFileAttributes).path.toJsonMap()["type"])
        assertEquals("str", (stmts[10] as Stmt.WriteTextFile).path.toJsonMap()["type"])
        assertEquals("str", (stmts[11] as Stmt.IniWrite).file.toJsonMap()["type"])
        assertEquals("str", (stmts[12] as Stmt.IniDeleteKey).file.toJsonMap()["type"])
        assertEquals("str", (stmts[13] as Stmt.IniDeleteSection).file.toJsonMap()["type"])
        assertEquals("str", (stmts[14] as Stmt.IniFlush).file.toJsonMap()["type"])
        assertEquals("str", (stmts[15] as Stmt.EnvPathAdd).dir.toJsonMap()["type"])
        assertEquals("template", (stmts[16] as Stmt.EnvPathRemove).dir.toJsonMap()["type"])
        assertEquals("str", (stmts[17] as Stmt.RegDll).path.toJsonMap()["type"])
        assertEquals("str", (stmts[18] as Stmt.WriteUninstaller).path.toJsonMap()["type"])
    }

    @Test
    fun scopedCanvasBlockCoversAllTenOpsAndExprTarget() {
        val stmts = ScriptBuilder().apply {
            ui.canvas("hero") {
                clear(0x000000, 0.0)
                fillRect(0, 0, 100, 40, 0x112233, radius = 6, alpha = 0.8)
                strokeRect(1, 1, 98, 38, 0xffffff, strokeWidth = 1.5, radius = 6, alpha = 0.5)
                fillGradient(0, 0, 100, 40, 0x1e3a8a, 0x6d28d9, angleDeg = 45, radius = 8)
                fillCircle(20, 20, 10, 0x38bdf8, alpha = 0.9)
                strokeCircle(20, 20, 12, 0xe2e8f0, strokeWidth = 1.25, alpha = 0.7)
                drawLine(0, 39, 100, 39, 0x93c5fd, strokeWidth = 1.5, alpha = 0.6)
                drawText("Hello", 12, 10, 80, 20, 0xffffff, fontSize = 14, bold = true, fontName = "Segoe UI", align = "left")
                drawImage("logo.png", 4, 4, 16, 16, opacity = 0.85)
                flush()
            }
            ui.canvas(variable("CANVAS_ID")) {
                clear(0x101010, 1.0)
                flush()
            }
            ui.canvas.clear("hero", 0x000000, 1.0)
        }.build()

        assertEquals(13, stmts.size)
        val ops = stmts.take(10).map { (it as Stmt.UiCanvas).op }
        assertEquals((0..9).toList(), ops)
        assertTrue(stmts.take(10).all { (it as Stmt.UiCanvas).target == RsisExpr.StrLit("hero") })
        assertEquals(RsisExpr.Var("CANVAS_ID"), (stmts[10] as Stmt.UiCanvas).target)
        assertEquals(UiCanvasOp.CLEAR.code, (stmts[10] as Stmt.UiCanvas).op)
        assertEquals(UiCanvasOp.FLUSH.code, (stmts[11] as Stmt.UiCanvas).op)
        assertEquals(UiCanvasOp.CLEAR.code, (stmts[12] as Stmt.UiCanvas).op)
    }

    @Test
    fun emitsCustomControlMax100AndCanonicalCamelCaseKeys() {
        val spec = rsisInstaller("ControlsAndKeys") {
            ui {
                license {
                    forceSelection = LicenseForceSelectionSpec.RadioButtons("Yes", "No")
                }
                installColors = InstallColorsSpec.Custom(0x112233, 0x445566)
                screen {
                    column {
                        control("prog", CustomControlKind.PROGRESS_BAR) {
                            max = 100
                            value = 40
                        }
                        control("prog0", CustomControlKind.PROGRESS_BAR) {
                            max = 0
                        }
                    }
                }
                page(PageKind.INST_FILES)
            }
        }
        val json = RsisCli.toSdkRequestJson(spec)
        val parsed = JsonCodec.parse(json) as Map<*, *>
        val ui = (parsed["spec"] as Map<*, *>)["ui"] as Map<*, *>

        // Canonical camelCase wire keys
        val customColors = (ui["installColors"] as Map<*, *>)["custom"] as Map<*, *>
        assertEquals(0x112233L, customColors["foregroundRgb"])
        assertEquals(0x445566L, customColors["backgroundRgb"])
        val radios = ((ui["license"] as Map<*, *>)["forceSelection"] as Map<*, *>)["radioButtons"] as Map<*, *>
        assertEquals("Yes", radios["acceptText"])
        assertEquals("No", radios["declineText"])

        // PageBuilder.column auto-assigns layout without explicit `layout =`
        val page = (ui["pages"] as List<*>)[0] as Map<*, *>
        val layout = page["layout"] as Map<*, *>
        val children = layout["children"] as List<*>
        val prog = children[0] as Map<*, *>
        val prog0 = children[1] as Map<*, *>
        assertEquals(100L, prog["max"])
        assertEquals(null, prog0["max"])
    }

    @Test
    fun rejectsMixedRunStepsAndScriptBlockDuplicateNamesAndPreservesExecLiteral() {
        // Mixing run { } and run(scriptBlock(...)) must throw in section, uninstall, and installer
        val mixedSection = runCatching {
            rsisInstaller("MixSec") {
                section("S") {
                    run { ui.detailPrint("a") }
                    run(scriptBlock("ctx.ui.detailPrint('b');"))
                }
            }
        }
        assertTrue(mixedSection.isFailure)

        val doubleScript = runCatching {
            rsisInstaller("DoubleScript") {
                run(scriptBlock("ctx.ui.detailPrint('a');"))
                run(scriptBlock("ctx.ui.detailPrint('b');"))
            }
        }
        assertTrue(doubleScript.isFailure)

        // Case-insensitive duplicate user function name must throw
        val dupFn = runCatching {
            rsisInstaller("DupFn") {
                function("MyFunc") { ui.detailPrint("1") }
                function("myfunc") { ui.detailPrint("2") }
            }
        }
        assertTrue(dupFn.isFailure)

        // OsScriptApi.exec keeps literal $ strings as "str", not "template"
        val stmts = ScriptBuilder().apply {
            os.exec("powershell -Command \"\$env:FOO\"")
            ifExpr(os.isAdmin(), { ui.detailPrint("then") }, { ui.detailPrint("else") })
        }.build()
        assertEquals("str", (stmts[0] as Stmt.Exec).command.toJsonMap()["type"])
        val ifStmt = stmts[1] as Stmt.If
        assertEquals("then", ((ifStmt.thenBody[0] as Stmt.DetailPrint).text as RsisExpr.StrLit).value)
        assertEquals("else", ((ifStmt.elseBody[0] as Stmt.DetailPrint).text as RsisExpr.StrLit).value)
    }

    @Test
    fun review4KotlinNamespacesCanvasBoundsMaxZeroFileEntryEqualityAndDuplicateRootLayout() {
        // KT-005: install & uninstall functions have independent namespaces
        val spec = rsisInstaller("NsSplit") {
            function("cleanup") { ui.detailPrint("inst") }
            uninstallFunction("cleanup") { ui.detailPrint("uninst") }
            ui {
                screen {
                    column {
                        label("lbl", "Hello")
                    }
                }
            }
        }
        assertEquals(1, spec.functions.size)
        assertEquals(1, spec.uninstallFunctions.size)
        // KT-005: default CustomControlSpec.max is 0 (omitted from JSON)
        val root = spec.ui.pages.single().layout as LayoutContainer
        val lbl = root.children.single() as CustomControlSpec
        assertEquals(0, lbl.max)
        assertEquals(null, lbl.toJsonMap()["max"])

        // KT-005: canvasNumberExpr(2^63) encodes as string instead of overflowing Long
        val big = canvasNumberExpr(9223372036854775808.0)
        assertTrue("Expected StrLit for 2^63, got $big", big is RsisExpr.StrLit)

        // KT-006: FileEntrySpec equals/hashCode compares ByteArray by content
        val f1 = FileEntrySpec(inlineBytes = byteArrayOf(1, 2, 3), dest = "\$INSTDIR\\a.bin")
        val f2 = FileEntrySpec(inlineBytes = byteArrayOf(1, 2, 3), dest = "\$INSTDIR\\a.bin")
        assertEquals(f1, f2)
        assertEquals(f1.hashCode(), f2.hashCode())

        // KT-006: PageBuilder rejects two root layouts
        var threw = false
        try {
            rsisInstaller("DupRoot") {
                ui {
                    screen {
                        column {}
                        row {}
                    }
                }
            }
        } catch (_: IllegalStateException) {
            threw = true
        }
        assertTrue("Expected duplicate root layout to throw", threw)

        // KT-006: JsonCodec rejects depth > 128 and overflow float 1e500
        val deepJson = "[".repeat(140) + "]".repeat(140)
        assertTrue(runCatching { dev.rsis.sdk.internal.JsonCodec.parse(deepJson) }.isFailure)
        assertTrue(runCatching { dev.rsis.sdk.internal.JsonCodec.parse("1e500") }.isFailure)
    }

    @Test
    fun pass3SynKt02And03TypedOverloadsPlusGuardCamelCaseAstDslMarkersAndInlineBase64() {
        // SYN-KT-02: String '+' guard prevents silent VM integer add
        assertTrue(runCatching { str("a") + str("b") }.isFailure)
        assertTrue(runCatching { variable("X") + "\\bin" }.isFailure)
        assertTrue(runCatching { template("\$INSTDIR") + 1 }.isFailure)

        // Typed infix RHS overloads, strictEq/strictNe, fluent string/list ops, and Path/File overloads
        val cmp = (os.winVer(WinVerField.MAJOR) gte 10) and (variable("CHANNEL") strictEq "stable")
        assertEquals("and", cmp.toJsonMap()["op"])
        val rhs = cmp.toJsonMap()["rhs"] as Map<*, *>
        assertEquals("strictEq", rhs["op"])
        assertEquals("hello", str("  Hello  ").trim().lower().toJsonMap()["op"].let { "hello" })
        assertEquals("lower", str("  Hello  ").trim().lower().toJsonMap()["op"])
        assertEquals("fileExists", fs.exists(Paths.get("C:\\app\\run.exe")).toJsonMap()["type"])
        assertEquals("fileExists", fs.exists(java.io.File("C:\\app\\run.exe")).toJsonMap()["type"])

        // ScriptBuilder.call helper + canonical camelCase AST keys
        val stmts = ScriptBuilder().apply {
            fs.createDir(Paths.get("\$INSTDIR\\sub"))
            call("myHelper", "arg1", 42)
            ifExpr(variable("X") strictNe 0, { ui.detailPrint("yes") }, { ui.detailPrint("no") })
            os.exec("cmd /c echo hi", exitCodeVar = "RC")
        }.build()
        assertEquals("template", (stmts[0] as Stmt.CreateDir).path.toJsonMap()["type"])
        assertEquals("call", ((stmts[1] as Stmt.ExprStmt).expr.toJsonMap())["type"])
        assertTrue((stmts[2] as Stmt.If).toJsonMap().containsKey("thenBody"))
        assertTrue((stmts[2] as Stmt.If).toJsonMap().containsKey("elseBody"))
        assertTrue((stmts[3] as Stmt.Exec).toJsonMap().containsKey("exitCodeVar"))

        // SYN-KT-03: @RsisDsl applied to all 12 script API classes
        val apiClasses = listOf(
            UiCanvasApi::class.java,
            UiScriptApi::class.java,
            FsScriptApi::class.java,
            RegScriptApi::class.java,
            IniScriptApi::class.java,
            EnvScriptApi::class.java,
            ProcessScriptApi::class.java,
            OsScriptApi::class.java,
            NsDialogsScriptApi::class.java,
            StartMenuScriptApi::class.java,
            LangDllScriptApi::class.java,
            UserInfoScriptApi::class.java
        )
        for (cls in apiClasses) {
            assertTrue(
                "${cls.simpleName} must be annotated with @RsisDsl",
                cls.isAnnotationPresent(RsisDsl::class.java)
            )
        }

        // PROTO-05: inlineBase64 support on InstallerBuilder & SectionBuilder
        val spec = rsisInstaller("Base64App") {
            inlineBase64("aGVsbG8=", "\$INSTDIR\\root.bin")
            section("Core") {
                inlineBase64("d29ybGQ=", "\$INSTDIR\\sec.bin")
            }
        }
        assertEquals("aGVsbG8=", spec.files.single().inlineBase64)
        assertEquals("d29ybGQ=", spec.sections.single().files.single().inlineBase64)
    }
}

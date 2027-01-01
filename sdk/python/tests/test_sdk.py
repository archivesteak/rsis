"""Comprehensive unit and live-CLI integration tests for the RSIS Python SDK."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import rsis
from rsis import (
    ACCENT_SYSTEM,
    ACCENT_UNCHANGED,
    Arch,
    Backdrop,
    BuiltinVar,
    CanvasOp,
    ColorScheme,
    CompressionCodec,
    ControlKind,
    CornerPreference,
    EnvScope,
    ExecutionLevel,
    Expr,
    Installer,
    KnownFolder,
    LayoutAlign,
    LayoutJustify,
    NsDialogOp,
    OverwriteMode,
    PageKind,
    RegRoot,
    RegValueKind,
    RsisSdkError,
    ScriptBuilder,
    ShowWindowCmd,
    StartMenuOp,
    UiControlAction,
    UpgradeFailurePolicy,
    UpgradeMode,
    UserInfoOp,
    WinVerField,
    WizardButton,
    WizardButtonAction,
    discover_rsis,
    doctor,
    expr,
    script_block,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_RSIS_EXE = REPO_ROOT / "target" / "debug" / "rsis.exe"


def _find_live_rsis() -> Path | None:
    if DEFAULT_RSIS_EXE.is_file():
        return DEFAULT_RSIS_EXE
    try:
        return Path(discover_rsis())
    except RsisSdkError:
        return None


class TestExpr(unittest.TestCase):
    def test_coercion_and_operators(self) -> None:
        self.assertEqual(rsis.to_expr(None).to_dict(), {"type": "null"})
        self.assertEqual(rsis.to_expr(True).to_dict(), {"type": "bool", "value": True})
        self.assertEqual(rsis.to_expr(42).to_dict(), {"type": "int", "value": 42})
        self.assertEqual(rsis.to_expr("hi").to_dict(), {"type": "str", "value": "hi"})
        self.assertEqual(
            rsis.to_expr([1, "a"]).to_dict(),
            {"type": "list", "items": [{"type": "int", "value": 1}, {"type": "str", "value": "a"}]},
        )
        self.assertEqual(
            rsis.to_expr({"k": True}).to_dict(),
            {"type": "map", "entries": {"k": {"type": "bool", "value": True}}},
        )

        x = expr.var("x")
        self.assertEqual((~x).to_dict()["op"], "not")
        self.assertEqual((-x).to_dict()["op"], "neg")
        self.assertEqual((x == 5).to_dict()["op"], "eq")
        self.assertEqual((x != "z").to_dict()["op"], "ne")
        self.assertEqual((x < 10).to_dict()["op"], "lt")
        self.assertEqual((x <= 10).to_dict()["op"], "le")
        self.assertEqual((x > 1).to_dict()["op"], "gt")
        self.assertEqual((x >= 1).to_dict()["op"], "ge")
        self.assertEqual((x + 2).to_dict()["op"], "add")
        self.assertEqual((2 + x).to_dict()["lhs"], {"type": "int", "value": 2})
        self.assertEqual((x - 1).to_dict()["op"], "sub")
        self.assertEqual((3 - x).to_dict()["op"], "sub")
        self.assertEqual((x * 4).to_dict()["op"], "mul")
        self.assertEqual((4 * x).to_dict()["op"], "mul")
        self.assertEqual((x / 2).to_dict()["op"], "div")
        self.assertEqual((8 / x).to_dict()["op"], "div")
        self.assertEqual((x % 3).to_dict()["op"], "mod")
        self.assertEqual((9 % x).to_dict()["op"], "mod")
        self.assertEqual((x & True).to_dict()["op"], "and")
        self.assertEqual((x | False).to_dict()["op"], "or")
        self.assertEqual(
            x[0].to_dict(),
            {"type": "index", "target": {"type": "var", "name": "x"}, "index": {"type": "int", "value": 0}},
        )

        with self.assertRaises(TypeError):
            bool(x)
        with self.assertRaises(TypeError):
            hash(x)
        with self.assertRaises(TypeError):
            Expr.int_(True)

    def test_constructors_and_methods(self) -> None:
        self.assertEqual(expr.null().to_dict(), {"type": "null"})
        self.assertEqual(expr.bool_(False).to_dict(), {"type": "bool", "value": False})
        self.assertEqual(expr.int_(7).to_dict(), {"type": "int", "value": 7})
        self.assertEqual(expr.str_("abc").to_dict(), {"type": "str", "value": "abc"})
        self.assertEqual(expr.template("$INSTDIR\\app.exe").to_dict()["type"], "template")
        self.assertEqual(expr.builtin(BuiltinVar.INST_DIR).to_dict(), {"type": "builtin", "id": "instDir"})
        self.assertEqual(
            expr.known_folder(KnownFolder.LOCAL_APP_DATA).to_dict(),
            {"type": "knownFolder", "id": "localAppData"},
        )
        self.assertEqual(expr.lang_str("TITLE").to_dict(), {"type": "langStr", "name": "TITLE"})
        self.assertEqual(expr.is_admin().to_dict(), {"type": "isAdmin"})
        self.assertEqual(expr.is_wow64().to_dict(), {"type": "isWow64"})
        self.assertEqual(expr.win_ver(WinVerField.BUILD).to_dict(), {"type": "getWinVer", "field": "build"})
        self.assertEqual(expr.os_version().to_dict(), {"type": "getOsVersion"})
        self.assertEqual(expr.file_exists("a").to_dict()["type"], "fileExists")
        self.assertEqual(expr.dir_exists("d").to_dict()["type"], "dirExists")
        self.assertEqual(expr.file_size("a").to_dict()["type"], "getFileSize")
        self.assertEqual(expr.full_path("a", short_name=True).to_dict()["shortName"], True)
        self.assertEqual(expr.read_text_file("a").to_dict()["type"], "readTextFile")
        self.assertEqual(expr.read_dir("d").to_dict()["type"], "readDir")
        self.assertEqual(expr.get_env("PATH").to_dict()["type"], "getEnv")
        self.assertEqual(expr.expand_env("%TEMP%").to_dict()["type"], "expandEnv")
        self.assertEqual(expr.reg_read_str(RegRoot.HKCU, "Software\\App", "Ver").to_dict()["asDword"], False)
        self.assertEqual(expr.reg_read_dword(RegRoot.HKCU, "Software\\App", "Flag").to_dict()["asDword"], True)
        self.assertEqual(expr.ini_read("a.ini", "sec", "k").to_dict()["type"], "iniRead")
        self.assertEqual(expr.process_running("app.exe").to_dict()["type"], "processRunning")
        self.assertEqual(expr.ui_get_control("btn").to_dict()["type"], "uiGetControl")
        self.assertEqual(expr.ui_get_state("chk").to_dict()["action"], int(UiControlAction.GET_STATE))
        self.assertEqual(expr.ui_get_selection("cmb").to_dict()["action"], int(UiControlAction.GET_SELECTION))
        self.assertEqual(expr.ui_send_message("box", 1, 2, 3).to_dict()["type"], "uiSendMessage")
        self.assertEqual(
            expr.verify_signature("a.exe", match_self=True, spki_sha256=["abc"], thumbprints=["def"], require_timestamp=True).to_dict()["type"],
            "verifySignature",
        )
        self.assertEqual(expr.signer_spki("a.exe").to_dict()["type"], "getSignerPublicKeyHash")
        self.assertEqual(expr.signer_thumbprint("a.exe").to_dict()["type"], "getSignerThumbprint")
        self.assertEqual(expr.installer_identity("a.exe").to_dict()["type"], "getInstallerIdentity")

    def test_path_and_to_path_expr(self) -> None:
        self.assertEqual(
            rsis.path("$INSTDIR\\a.ini").to_dict(),
            {"type": "template", "value": "$INSTDIR\\a.ini"},
        )
        self.assertEqual(
            expr.path("plain.txt").to_dict(),
            {"type": "str", "value": "plain.txt"},
        )
        self.assertEqual(
            expr.to_path_expr("$INSTDIR\\a.ini").to_dict(),
            {"type": "template", "value": "$INSTDIR\\a.ini"},
        )
        self.assertEqual(
            expr.to_path_expr("plain.txt").to_dict(),
            {"type": "str", "value": "plain.txt"},
        )
        self.assertEqual(
            expr.to_path_expr(Path("$INSTDIR") / "a.ini").to_dict(),
            {"type": "template", "value": os.path.join("$INSTDIR", "a.ini")},
        )
        self.assertEqual(
            expr.to_path_expr(Path("plain.txt")).to_dict(),
            {"type": "str", "value": "plain.txt"},
        )
        self.assertEqual(
            expr.to_path_expr(expr.str_("$LITERAL")).to_dict(),
            {"type": "str", "value": "$LITERAL"},
        )

        # Verify expr path-taking helpers auto-template `$` and preserve explicit str_
        self.assertEqual(expr.file_exists("$INSTDIR\\a").to_dict()["path"]["type"], "template")
        self.assertEqual(expr.file_exists("plain.txt").to_dict()["path"]["type"], "str")
        self.assertEqual(expr.file_exists(expr.str_("$LITERAL")).to_dict()["path"]["type"], "str")
        self.assertEqual(expr.dir_exists("$INSTDIR\\d").to_dict()["path"]["type"], "template")
        self.assertEqual(expr.file_size("$INSTDIR\\a").to_dict()["path"]["type"], "template")
        self.assertEqual(expr.full_path("$INSTDIR\\a").to_dict()["path"]["type"], "template")
        self.assertEqual(expr.read_text_file("$INSTDIR\\a").to_dict()["path"]["type"], "template")
        self.assertEqual(expr.read_dir("$INSTDIR\\d").to_dict()["path"]["type"], "template")
        self.assertEqual(expr.ini_read("$INSTDIR\\a.ini", "s", "k").to_dict()["file"]["type"], "template")
        self.assertEqual(expr.ini_read(expr.str_("$LIT.ini"), "s", "k").to_dict()["file"]["type"], "str")

        s = expr.var("s")
        self.assertEqual(s.len().to_dict()["op"], "len")
        self.assertEqual(s.lower().to_dict()["op"], "lower")
        self.assertEqual(s.upper().to_dict()["op"], "upper")
        self.assertEqual(s.trim().to_dict()["op"], "trim")
        self.assertEqual(s.contains("x").to_dict()["op"], "contains")
        self.assertEqual(s.starts_with("a").to_dict()["op"], "startsWith")
        self.assertEqual(s.ends_with("z").to_dict()["op"], "endsWith")
        self.assertEqual(s.replace("a", "b").to_dict()["op"], "replace")
        self.assertEqual(s.split(",").to_dict()["op"], "split")
        self.assertEqual(s.join("-").to_dict()["op"], "join")
        self.assertEqual(s.concat("!", "?").to_dict()["op"], "concat")
        self.assertEqual(expr.concat("a", "b").to_dict()["op"], "concat")


class TestScriptBuilder(unittest.TestCase):
    def test_control_flow_and_errors(self) -> None:
        ctx = ScriptBuilder()
        with ctx.if_(~expr.is_admin()):
            ctx.let("mode", "user")
        with ctx.elif_(expr.var("force") == 1):
            ctx.set("mode", "forced")
        with ctx.else_():
            ctx.set("mode", "admin")

        with ctx.for_each("item", ["a", "b"]):
            ctx.detail_print(expr.var("item"))
            ctx.continue_()

        with ctx.while_(expr.var("n") > 0):
            ctx.break_()

        with ctx.try_("err"):
            ctx.throw("boom")
        with ctx.catch():
            ctx.abort(expr.var("err"))

        ctx.assert_(True, "ok")
        ctx.ret(0)
        ctx.quit()
        ctx.reboot()
        ctx.sleep(10)
        ctx.reg_dll("$INSTDIR\\foo.dll", unregister=True)
        ctx.write_uninstaller("$INSTDIR\\uninstall.exe")

        stmts = ctx.to_list()
        self.assertEqual(stmts[0]["type"], "if")
        self.assertEqual(stmts[0]["elseBody"][0]["type"], "if")
        self.assertEqual(stmts[0]["elseBody"][0]["elseBody"][0]["type"], "set")
        self.assertEqual(stmts[1]["type"], "forEach")
        self.assertEqual(stmts[2]["type"], "while")
        self.assertEqual(stmts[3]["type"], "try")
        self.assertEqual(stmts[3]["catchVar"], "err")
        self.assertEqual(len(stmts[3]["catchBody"]), 1)

        bad = ScriptBuilder()
        with self.assertRaises(RuntimeError):
            with bad.else_():
                pass
        with self.assertRaises(RuntimeError):
            with bad.catch():
                pass

    def test_ui_canvas_float_encoding_and_all_namespaces(self) -> None:
        inst = Installer("NsTest")
        inst.function("my_helper", lambda c: c.ret(1))
        with inst.run() as ctx:
            # All 16 UiControlState actions (0..=15)
            ctx.ui.set_enabled("c", True)
            ctx.ui.set_visible("c", False)
            ctx.ui.get_state("c", "st")
            ctx.ui.set_state("c", True)
            ctx.ui.set_colors("c", 0xFFFFFF, -1)
            ctx.ui.set_font("c", "Segoe UI", 10, 600)
            ctx.ui.add_item("c", "Item 1")
            ctx.ui.get_selection("c", "sel")
            ctx.ui.set_image("c", "logo.png")
            ctx.ui.get_text("c", "txt")
            ctx.ui.set_text("c", "Hello")
            ctx.ui.set_bounds("c", 1, 2, 30, 12, True)
            ctx.ui.set_placeholder("c", "Type...")
            ctx.ui.set_progress("c", 50, 100)
            ctx.ui.set_marquee("c", True, 25)
            ctx.ui.set_tooltip("c", "Tip")

            # Wizard buttons & theme sentinels
            ctx.ui.set_next_enabled(False)
            ctx.ui.set_back_visible(False)
            ctx.ui.set_cancel_text("Quit")
            ctx.ui.set_theme(color_scheme=ColorScheme.DARK, backdrop=Backdrop.MICA, corner=CornerPreference.ROUND, accent_color=ACCENT_UNCHANGED)
            ctx.ui.set_theme(accent_color=ACCENT_SYSTEM)
            ctx.ui.set_header("Title", "Sub")
            ctx.ui.set_branding_text("Brand")
            ctx.ui.set_window_title("Win")
            ctx.ui.message_box("Msg", flags=0, silent_default=1, result_var="mb")
            ctx.ui.run_background(lambda c: c.sleep(5), lambda c: c.ui.detail_print("done"))

            # All 10 Canvas ops (0..=9) including whole & fractional floats
            cv = ctx.ui.canvas
            cv.clear("cv", 0x101828, 1.0)
            cv.fill_rect("cv", 0, 0, 100, 40, 0x203040, 8.0, 0.75)
            cv.stroke_rect("cv", 1, 1, 98, 38, 0x38BDF8, 1.5, 8, 0.9)
            cv.fill_gradient("cv", 0, 0, 100, 40, 0x0F172A, 0x1E293B, 45, 6)
            cv.fill_circle("cv", 20, 20, 10.5, 0x38BDF8, 0.85)
            cv.stroke_circle("cv", 20, 20, 12, 0xFFFFFF, 1.25, 0.5)
            cv.draw_line("cv", 10, 10, 90, 30, 0x94A3B8, 0.00001, 1.0)
            cv.draw_text("cv", "Hello", 10, 10, 80, 20, 0xFFFFFF, 14, True, "Segoe UI", "left")
            cv.draw_image("cv", "img.png", 0, 0, 16, 16, 0.6)
            cv.flush("cv")

            # Remaining namespaces
            ctx.fs.set_out_dir("$INSTDIR")
            ctx.fs.create_dir("$INSTDIR\\data")
            ctx.fs.extract_file("a.txt", "$INSTDIR\\a.txt", overwrite=OverwriteMode.ON)
            ctx.fs.delete_file("$INSTDIR\\old.txt")
            ctx.fs.rm_dir("$INSTDIR\\tmp", recursive=True)
            ctx.fs.rename("$INSTDIR\\a.txt", "$INSTDIR\\b.txt")
            ctx.fs.copy_files("$INSTDIR\\b.txt", "$INSTDIR\\c.txt", silent=True, files_only=True)
            ctx.fs.set_file_attributes("$INSTDIR\\c.txt", 0)
            ctx.fs.write_text_file("$INSTDIR\\data\\out.txt", "ok")
            ctx.reg.write(RegRoot.HKCU, "Software\\Test", "Key", "Val", kind=RegValueKind.SZ)
            ctx.reg.delete_value(RegRoot.HKCU, "Software\\Test", "Key")
            ctx.reg.delete_key(RegRoot.HKCU, "Software\\Test", only_if_empty=True)
            ctx.ini.write("$INSTDIR\\app.ini", "s", "k", "v")
            ctx.ini.delete_key("$INSTDIR\\app.ini", "s", "k")
            ctx.ini.delete_section("$INSTDIR\\app.ini", "s")
            ctx.ini.flush("$INSTDIR\\app.ini")
            ctx.env.set("MY_VAR", "1", scope=EnvScope.USER)
            ctx.env.delete("MY_VAR", scope=EnvScope.USER)
            ctx.env.path_add("$INSTDIR", scope=EnvScope.USER, prepend=False)
            ctx.env.path_remove("$INSTDIR", scope=EnvScope.USER)
            ctx.process.kill("dummy.exe")
            ctx.process.exec("cmd /c echo hi", wait=True, exit_code_var="rc")
            ctx.process.shell_exec("open", "notepad.exe", show_cmd=ShowWindowCmd.SHOW_NORMAL)
            ctx.ns_dialogs.create(1018)
            ctx.ns_dialogs.on_click("btn", lambda c: c.detail_print("clicked"))
            ctx.ns_dialogs.show()
            ctx.start_menu.init("MyApp")
            ctx.start_menu.show(result_var="sm")
            ctx.lang_dll.dialog("Title", result_var="lang")
            ctx.user_info.get_account_type(result_var="acct")

        spec = inst.to_spec()
        steps = spec["steps"]
        actions = [s["action"] for s in steps if s["type"] == "uiControlState"]
        self.assertEqual(actions, list(range(16)))

        canvas_stmts = [s for s in steps if s["type"] == "uiCanvas"]
        self.assertEqual([s["op"] for s in canvas_stmts], list(range(10)))
        # Verify float-as-string rule: 1.0 -> int 1, 0.75 -> str "0.75", 1.5 -> str "1.5", 1e-5 -> str "0.00001"
        self.assertEqual(canvas_stmts[0]["args"][1], {"type": "int", "value": 1})
        self.assertEqual(canvas_stmts[1]["args"][5], {"type": "int", "value": 8})
        self.assertEqual(canvas_stmts[1]["args"][6], {"type": "str", "value": "0.75"})
        self.assertEqual(canvas_stmts[2]["args"][5], {"type": "str", "value": "1.5"})
        self.assertEqual(canvas_stmts[6]["args"][5], {"type": "str", "value": "0.00001"})

        with self.assertRaises(ValueError):
            ScriptBuilder().ui.canvas.clear("cv", 0, float("nan"))
        with self.assertRaises(ValueError):
            ScriptBuilder().ui.canvas.clear("cv", 0, float("inf"))

        theme_stmts = [s for s in steps if s["type"] == "uiSetTheme"]
        self.assertEqual(theme_stmts[0]["accentColor"], {"type": "int", "value": -2})
        self.assertEqual(theme_stmts[1]["accentColor"], {"type": "int", "value": -1})

        # Ensure background + nsDialogs synthesized unique SpecFunction entries without colliding with my_helper
        fn_names = [f["name"] for f in spec["functions"]]
        self.assertIn("my_helper", fn_names)
        self.assertEqual(len(fn_names), len(set(fn_names)))
        self.assertGreaterEqual(len(fn_names), 4)

    def test_script_path_auto_templating_and_scoped_canvas(self) -> None:
        ctx = ScriptBuilder()
        ctx.fs.set_out_dir("$INSTDIR")
        ctx.fs.create_dir("$INSTDIR\\data")
        ctx.fs.extract_file("a.txt", "$INSTDIR\\a.txt")
        ctx.fs.delete_file(expr.str_("$LITERAL.txt"))
        ctx.fs.rm_dir("$INSTDIR\\data", recursive=True)
        ctx.fs.rename("$INSTDIR\\a.txt", "plain.txt")
        ctx.fs.copy_files("plain.txt", "$INSTDIR\\b.txt")
        ctx.fs.set_file_attributes("$INSTDIR\\b.txt", 0)
        ctx.fs.write_text_file("$INSTDIR\\out.txt", "$NOT_A_PATH_LITERAL")
        ctx.ini.write("$INSTDIR\\app.ini", "s", "k", "v")
        ctx.ini.delete_key("$INSTDIR\\app.ini", "s", "k")
        ctx.ini.delete_section("$INSTDIR\\app.ini", "s")
        ctx.ini.flush("$INSTDIR\\app.ini")
        ctx.env.path_add("$INSTDIR\\bin")
        ctx.env.path_remove("$INSTDIR\\bin")
        ctx.reg_dll("$INSTDIR\\foo.dll")
        ctx.write_uninstaller("$INSTDIR\\uninstall.exe")

        stmts = ctx.to_list()
        self.assertEqual(stmts[0]["path"]["type"], "template")
        self.assertEqual(stmts[1]["path"]["type"], "template")
        self.assertEqual(stmts[2]["dest"]["type"], "template")
        self.assertEqual(stmts[3]["path"], {"type": "str", "value": "$LITERAL.txt"})
        self.assertEqual(stmts[4]["path"]["type"], "template")
        self.assertEqual(stmts[5]["source"]["type"], "template")
        self.assertEqual(stmts[5]["dest"]["type"], "str")
        self.assertEqual(stmts[6]["source"]["type"], "str")
        self.assertEqual(stmts[6]["dest"]["type"], "template")
        self.assertEqual(stmts[7]["path"]["type"], "template")
        self.assertEqual(stmts[8]["path"]["type"], "template")
        self.assertEqual(stmts[8]["content"]["type"], "str")
        self.assertEqual(stmts[9]["file"]["type"], "template")
        self.assertEqual(stmts[10]["file"]["type"], "template")
        self.assertEqual(stmts[11]["file"]["type"], "template")
        self.assertEqual(stmts[12]["file"]["type"], "template")
        self.assertEqual(stmts[13]["dir"]["type"], "template")
        self.assertEqual(stmts[14]["dir"]["type"], "template")
        self.assertEqual(stmts[15]["path"]["type"], "template")
        self.assertEqual(stmts[16]["path"]["type"], "template")

        cctx = ScriptBuilder()
        with cctx.ui.canvas.target("hero") as cv:
            (
                cv.clear(0x0B1220, 1.0)
                .fill_rect(0, 0, 100, 40, 0x1E293B, 6, 0.8)
                .stroke_rect(1, 1, 98, 38, 0x38BDF8, 1.5, 6, 0.9)
                .fill_gradient(0, 0, 100, 40, 0x0F172A, 0x1E293B, 90, 6)
                .fill_circle(20, 20, 10, 0x38BDF8, 0.9)
                .stroke_circle(20, 20, 12, 0xFFFFFF, 1.25, 0.5)
                .draw_line(0, 20, 100, 20, 0x334155, 1.25, 0.75)
                .draw_text("Hi", 8, 8, 80, 20, 0xF8FAFC, 14, True)
                .draw_image("logo.png", 0, 0, 16, 16, 0.75)
                .flush()
            )
        scoped_handle = cctx.ui.canvas.for_target("badge")
        scoped_handle.clear(0x000000).flush()
        # Existing unscoped API remains intact
        cctx.ui.canvas.clear("legacy", 0xFFFFFF)

        c_stmts = cctx.to_list()
        self.assertEqual([s["op"] for s in c_stmts[:10]], list(range(10)))
        self.assertTrue(all(s["target"] == {"type": "str", "value": "hero"} for s in c_stmts[:10]))
        self.assertEqual(c_stmts[2]["args"][5], {"type": "str", "value": "1.5"})
        self.assertEqual([s["op"] for s in c_stmts[10:12]], [int(CanvasOp.CLEAR), int(CanvasOp.FLUSH)])
        self.assertTrue(all(s["target"] == {"type": "str", "value": "badge"} for s in c_stmts[10:12]))
        self.assertEqual(c_stmts[12]["target"], {"type": "str", "value": "legacy"})


class TestInstallerAndUiDsl(unittest.TestCase):
    def test_fluent_and_context_manager_synthesis(self) -> None:
        inst = (
            Installer(
                "SynthApp",
                id="dev.rsis.synth",
                version="2.0.0",
                publisher="RSIS",
                auto_uninstall=True,
            )
            .compression(codec=CompressionCodec.ZSTD, level=5)
            .pe(request_execution_level=ExecutionLevel.USER)
            .ui(color_scheme=ColorScheme.DARK, backdrop=Backdrop.MICA)
            .upgrade(mode=UpgradeMode.IN_PLACE, on_failure=UpgradeFailurePolicy.IGNORE, verify_publisher=False)
            .vars(CHANNEL="beta")
        )

        with inst.section("Core", read_only=True) as core:
            core.inline_file("hello", "$INSTDIR\\hello.txt")
            with core.child("Docs", optional=True) as docs:
                docs.inline_file("docs", "$INSTDIR\\docs.txt")
            core.run(script_block("ctx.ui.detailPrint(`Ch=${CH}`);", bindings={"CH": "beta"}))

        with inst.screen(full_window=True, header_title="Welcome") as screen:
            with screen.on_show() as ctx:
                ctx.ui.canvas.clear("hero", 0x0B1220, 1.0)
                ctx.ui.canvas.flush("hero")
            with screen.column(padding=12, gap=10, align=LayoutAlign.STRETCH) as col:
                with col.card(padding=(10, 14), gap=8, justify=LayoutJustify.SPACE_BETWEEN) as card:
                    card.canvas("hero", height=48)
                    with card.row(gap=8) as row:
                        row.text_input("tok", bind_var="CHANNEL", on_change=lambda c: c.detail_print("chg"))
                        btn = row.accent_button("go", "Go")
                        with btn.on_click() as ctx:
                            ctx.ui.set_window_title("Clicked")
                col.spacer(flex=1)

        inst.inst_files_page()
        with inst.on_init() as ctx:
            ctx.ui.detail_print("init")

        spec = inst.to_spec()
        self.assertEqual(spec["sections"][0]["group"], True)
        self.assertEqual(spec["sections"][0]["children"][0]["selected"], False)
        self.assertEqual(spec["sections"][0]["run"]["$script"], "ctx.ui.detailPrint(`Ch=${CH}`);")
        self.assertEqual(spec["sections"][0]["run"]["bindings"], {"CH": "beta"})

        page = spec["ui"]["pages"][0]
        self.assertEqual(page["kind"], "nativeCustom")
        self.assertIn("showFunc", page)
        self.assertIn("onChange", page["layout"]["children"][0]["children"][1]["children"][0])
        self.assertIn("onClick", page["layout"]["children"][0]["children"][1]["children"][1])

        fn_names = [f["name"] for f in spec["functions"]]
        self.assertEqual(len(fn_names), 3)
        self.assertEqual(len(set(fn_names)), 3)


class TestCliDiscovery(unittest.TestCase):
    def test_discovery_priority(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "explicit.exe"
            p2 = Path(td) / "env_bin.exe"
            p3 = Path(td) / "env_exec.exe"
            for p in (p1, p2, p3):
                p.write_bytes(b"MZ")

            env = {"RSIS_BIN": str(p2), "RSIS_EXECUTABLE": str(p3)}
            with mock.patch.dict(os.environ, env, clear=False):
                self.assertEqual(discover_rsis(p1), str(p1))
                self.assertEqual(discover_rsis(), str(p2))

            with mock.patch.dict(os.environ, {"RSIS_BIN": "", "RSIS_EXECUTABLE": str(p3)}, clear=False):
                self.assertEqual(discover_rsis(), str(p3))

            with mock.patch.dict(os.environ, {"RSIS_BIN": "", "RSIS_EXECUTABLE": ""}, clear=False):
                with mock.patch("shutil.which", return_value="C:\\bin\\rsis.exe"):
                    self.assertEqual(discover_rsis(), "C:\\bin\\rsis.exe")

            with mock.patch.dict(os.environ, {"RSIS_BIN": "", "RSIS_EXECUTABLE": ""}, clear=False):
                with mock.patch("shutil.which", return_value=None):
                    with self.assertRaises(RsisSdkError):
                        discover_rsis()

    def test_request_envelope(self) -> None:
        inst = Installer("EnvApp", version="1.0.0")
        req = inst.to_sdk_request(out="dist/a.exe", arch=Arch.X64, compressor="zstd", level=6, reproducible=True)
        self.assertEqual(req["protocol"], "rsis-sdk/v1")
        self.assertEqual(req["sdk"]["language"], "python")
        self.assertEqual(req["options"]["out"], "dist/a.exe")
        self.assertEqual(req["options"]["arch"], "x64")
        self.assertEqual(req["options"]["reproducible"], True)
        self.assertEqual(req["spec"]["name"], "EnvApp")


class TestLiveRsisCli(unittest.TestCase):
    def setUp(self) -> None:
        self.rsis_exe = _find_live_rsis()
        if self.rsis_exe is None:
            self.skipTest("rsis executable not found")

    def _sample_installer(self, out_file: Path) -> Installer:
        inst = (
            Installer(
                "PySdkLiveTest",
                id="dev.rsis.pysdk.test",
                version="1.0.0",
                publisher="RSIS",
                out_file=out_file,
                arch=Arch.X64,
                auto_uninstall=True,
            )
            .compression(codec=CompressionCodec.ZSTD, level=3)
            .pe(request_execution_level=ExecutionLevel.USER)
            .ui(color_scheme=ColorScheme.DARK, backdrop=Backdrop.MICA)
            .vars(GREETING="Hello from Python SDK")
        )
        with inst.section("Core", read_only=True) as core:
            core.inline_file("payload text\n", "$INSTDIR\\payload.txt")
            with core.run() as ctx:
                with ctx.if_(~expr.is_admin()):
                    ctx.ui.detail_print("User mode")
                ctx.fs.create_dir(expr.template("$INSTDIR\\data"))
                ctx.fs.write_text_file(expr.template("$INSTDIR\\data\\hello.txt"), expr.var("GREETING"))
        with inst.section("Scripted") as sec2:
            sec2.run(
                script_block(
                    "ctx.fs.writeTextFile(ctx.instDir + '\\\\script.txt', TAG);",
                    bindings={"TAG": "portable-script-ok"},
                )
            )
        with inst.screen(full_window=True, header_title="PySDK") as screen:
            with screen.on_show() as ctx:
                ctx.ui.canvas.clear("hero", 0x0F172A, 1.0)
                ctx.ui.canvas.stroke_rect("hero", 2, 2, 200, 40, 0x38BDF8, 1.5, 8, 0.85)
                ctx.ui.canvas.flush("hero")
            with screen.column(padding=12, gap=8) as col:
                with col.card(padding=10, gap=6) as card:
                    card.canvas("hero", height=44)
                    card.accent_button("ok_btn", "OK", on_click=lambda c: c.ui.set_window_title("Ready"))
        inst.inst_files_page()
        return inst

    def test_doctor_validate_dump_ir_and_build(self) -> None:
        doc = doctor(rsis_path=self.rsis_exe)
        self.assertTrue(doc.ok)
        self.assertEqual(doc.protocol, "rsis-sdk/v1")
        self.assertGreater(len(doc.available_stubs), 0)

        with tempfile.TemporaryDirectory() as td:
            out_exe = Path(td) / "live-setup.exe"
            inst = self._sample_installer(out_exe)

            val = inst.validate(rsis_path=self.rsis_exe)
            self.assertTrue(val.ok, msg=f"Validation failed: {val.diagnostics} {val.error}")

            ir_json = inst.dump_ir(rsis_path=self.rsis_exe)
            self.assertIsInstance(ir_json, dict)
            self.assertEqual(ir_json["frontend"], "sdk:python")

            disasm = inst.dump_ir(rsis_path=self.rsis_exe, disasm=True)
            self.assertIsInstance(disasm, str)
            self.assertGreater(len(disasm), 20)

            rep = inst.build(rsis_path=self.rsis_exe)
            self.assertTrue(rep.ok)
            self.assertEqual(rep.frontend, "sdk:python")
            self.assertTrue(out_exe.is_file())
            self.assertGreater(rep.total_size, 0)

    def test_invalid_spec_diagnostics(self) -> None:
        bad = Installer("")
        val = bad.validate(rsis_path=self.rsis_exe)
        self.assertFalse(val.ok)
        self.assertGreater(len(val.diagnostics), 0)

        with self.assertRaises(RsisSdkError) as ctx_err:
            bad.build(rsis_path=self.rsis_exe)
        self.assertGreater(len(ctx_err.exception.diagnostics), 0)

    def test_missing_inst_files_page_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_exe = Path(td) / "no-instfiles.exe"
            inst = (
                Installer(
                    "NoInstFilesWarn",
                    id="dev.rsis.pysdk.warn",
                    version="1.0.0",
                    out_file=out_exe,
                    arch=Arch.X64,
                )
                .pe(request_execution_level=ExecutionLevel.USER)
                .welcome_page()
                .finish_page()
            )
            with inst.section("Core") as core:
                core.inline_file("hello", "$INSTDIR\\hello.txt")

            rep = inst.build(rsis_path=self.rsis_exe)
            self.assertTrue(rep.ok)
            self.assertTrue(
                any("instFiles" in w for w in rep.warnings),
                msg=f"Expected missing-instFiles warning in BuildReport.warnings, got: {rep.warnings}",
            )


class TestRegressions(unittest.TestCase):
    def test_mixing_steps_and_script_block_rejected(self) -> None:
        inst = Installer("MixTest")
        inst.run(script_block("ctx.ui.detailPrint('a');"))
        with self.assertRaises(ValueError):
            inst.run(script_block("ctx.ui.detailPrint('b');"))
        with self.assertRaises(ValueError):
            with inst.run():
                pass

        inst2 = Installer("MixTest2")
        with inst2.run() as ctx:
            ctx.ui.detail_print("a")
        with self.assertRaises(ValueError):
            inst2.run(script_block("ctx.ui.detailPrint('b');"))

    def test_case_insensitive_function_registry_and_extend_rewrite(self) -> None:
        from rsis.script import FunctionRegistry

        reg = FunctionRegistry()
        reg.add_named("MyFunc", [])
        with self.assertRaises(ValueError):
            reg.add_named("myfunc", [])

        other = FunctionRegistry()
        other.add_named("__rsis_cb_1", [])
        other.add_named(
            "caller",
            [
                {"type": "uiRunAsync", "taskFunc": "__rsis_cb_1"},
                {
                    "type": "nsDialog",
                    "dialogOp": "onClick",
                    "args": [{"type": "int", "value": 1}, {"type": "str", "value": "__rsis_cb_1"}],
                },
            ],
        )
        reg.add_named("__RSIS_CB_1", [])
        reg.extend_from(other)
        entries = {e["name"]: e for e in reg.to_list()}
        self.assertIn("caller", entries)
        renamed = entries["caller"]["body"][0]["taskFunc"]
        self.assertNotEqual(renamed, "__rsis_cb_1")
        self.assertIn(renamed, entries)
        self.assertEqual(entries["caller"]["body"][1]["args"][1]["value"], renamed)

    def test_expr_to_dict_is_deep_and_cli_rejects_nan_and_accepts_bare_rsis_bin(self) -> None:
        node = expr.list_(expr.str_("a"))
        copied = node.to_dict()
        copied["items"][0]["value"] = "mutated"
        self.assertEqual(node.to_dict()["items"][0]["value"], "a")

        with mock.patch.dict(os.environ, {"RSIS_BIN": "rsis", "RSIS_EXECUTABLE": ""}, clear=False):
            with mock.patch("shutil.which", return_value=r"C:\bin\rsis.exe"):
                self.assertEqual(discover_rsis(), r"C:\bin\rsis.exe")

        with self.assertRaises(ValueError):
            from rsis.cli import _run_cli

            _run_cli(["dummy"], payload={"x": float("nan")})

        with tempfile.TemporaryDirectory() as td:
            if os.name == "nt":
                fake_cmd = Path(td) / "fake_exit2.cmd"
                fake_cmd.write_text(
                    '@echo off\r\necho {"ok":false,"error":"boom"}\r\nexit /b 2\r\n',
                    encoding="utf-8",
                )
            else:
                fake_cmd = Path(td) / "fake_exit2.sh"
                fake_cmd.write_text(
                    '#!/bin/sh\necho \'{"ok":false,"error":"boom"}\'\nexit 2\n',
                    encoding="utf-8",
                )
                os.chmod(fake_cmd, 0o755)
            with self.assertRaises(RsisSdkError) as ctx_err:
                Installer("Exit2").validate(rsis_path=fake_cmd)
            self.assertEqual(ctx_err.exception.exit_code, 2)

    def test_review4_py_001_and_py_002_regressions(self) -> None:
        from rsis.script import FunctionRegistry

        # PY-001: set_theme(accent_color=None) -> -2; reset_accent=True -> -1
        sb = ScriptBuilder()
        sb.ui.set_theme(color_scheme=ColorScheme.DARK, accent_color=None)
        sb.ui.set_theme(reset_accent=True)
        stmts = sb.to_list()
        self.assertEqual(stmts[0]["accentColor"], {"type": "int", "value": -2})
        self.assertEqual(stmts[1]["accentColor"], {"type": "int", "value": -1})

        # PY-001: extend_from rewrites Expr::Call references inside expressions
        reg = FunctionRegistry()
        reg.add_named("__rsis_cb_1", [])
        other = FunctionRegistry()
        other.add_named("__rsis_cb_1", [])
        other.add_named(
            "caller",
            [{"type": "let", "name": "x", "value": expr.call("__rsis_cb_1", 1).to_dict()}],
        )
        reg.extend_from(other)
        entries = {e["name"]: e for e in reg.to_list()}
        renamed_call = entries["caller"]["body"][0]["value"]["func"]
        self.assertNotEqual(renamed_call, "__rsis_cb_1")
        self.assertIn(renamed_call, entries)

        # PY-001: i64 bounds on Expr.int_ and to_canvas_expr
        with self.assertRaises(ValueError):
            Expr.int_(1 << 63)
        self.assertEqual(expr.to_canvas_expr(1e20).to_dict()["type"], "str")

        # PY-001: verify_signature / signer_spki / signer_thumbprint / installer_identity / shell_exec auto-template
        self.assertEqual(expr.verify_signature("$INSTDIR\\a.exe").to_dict()["path"]["type"], "template")
        self.assertEqual(expr.signer_spki("$INSTDIR\\a.exe").to_dict()["path"]["type"], "template")
        self.assertEqual(expr.signer_thumbprint("$INSTDIR\\a.exe").to_dict()["path"]["type"], "template")
        self.assertEqual(expr.installer_identity("$INSTDIR\\a.exe").to_dict()["path"]["type"], "template")
        sh = ScriptBuilder().process.shell_exec("open", "$INSTDIR\\a.exe").to_list()
        self.assertEqual(sh[0]["file"]["type"], "template")

        # PY-001: file() default dest includes basename, ui() merges repeated calls, Control max defaults 0
        inst = Installer("MergeApp")
        inst.file("dist/app.exe")
        inst.ui(color_scheme=ColorScheme.DARK).ui(backdrop=Backdrop.MICA)
        with inst.screen() as sc:
            lbl = sc.label("lbl", "Hi")
            self.assertEqual(lbl.to_dict()["max"], 0)
        spec = inst.to_spec()
        self.assertEqual(spec["files"][0]["dest"], "$INSTDIR\\app.exe")
        self.assertEqual(spec["ui"]["colorScheme"], "dark")
        self.assertEqual(spec["ui"]["backdrop"], "mica")

        # PY-001: uninstall_run rejects mixing steps and $script
        inst_u = Installer("UninstMix")
        inst_u.uninstall_run(script_block("ctx.ui.detailPrint('u');"))
        with self.assertRaises(ValueError):
            with inst_u.uninstall_run():
                pass

        # PY-002: whitespace-only RSIS_BIN falls through to RSIS_EXECUTABLE
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "rsis.exe"
            p.write_bytes(b"MZ")
            with mock.patch.dict(os.environ, {"RSIS_BIN": "   ", "RSIS_EXECUTABLE": str(p)}, clear=False):
                self.assertEqual(discover_rsis(), str(p))

    def test_pass3_syn_py_01_to_04_regressions(self) -> None:
        from rsis import (
            Branding,
            FinishPage,
            ProgramReport,
            SectionReport,
            VersionInfo,
            WelcomePage,
            schema,
        )

        # SYN-PY-02: Expr '+' guard against silent integer addition on strings
        x = expr.var("x")
        with self.assertRaises(TypeError):
            _ = x + "\\bin"
        with self.assertRaises(TypeError):
            _ = "prefix-" + x
        with self.assertRaises(TypeError):
            _ = expr.str_("a") + expr.str_("b")
        with self.assertRaises(TypeError):
            _ = expr.template("$INSTDIR") + 1
        with self.assertRaises(TypeError):
            _ = expr.get_env("PATH") + 1
        # Numeric addition on unknown vars & ints still works, plus explicit .add() and strict_eq/ne
        self.assertEqual((x + 1).to_dict()["op"], "add")
        self.assertEqual(x.add(2).to_dict()["op"], "add")
        self.assertEqual(x.strict_eq(5).to_dict()["op"], "strictEq")
        self.assertEqual(x.strict_ne(5).to_dict()["op"], "strictNe")

        # SYN-PY-03: typed UI/PE dataclasses, repeat config merge, inline_base64, on_uninst_*
        inst = (
            Installer("TypedApp", version="1.0.0")
            .compression(codec=CompressionCodec.ZSTD, level=5)
            .compression(solid=True)
            .pe(request_execution_level=ExecutionLevel.USER)
            .pe(
                version_info=VersionInfo(product_name="TypedApp", company_name="RSIS"),
                branding=Branding(text="Typed Brand"),
            )
            .ui(
                welcome=WelcomePage(title="Welcome", text="Hello"),
                finish=FinishPage(title="Done", run="$INSTDIR\\app.exe"),
            )
            .arp(display_name="TypedApp")
            .arp(help_link="https://example.com/help")
            .upgrade(mode=UpgradeMode.IN_PLACE)
            .upgrade(verify_publisher=False)
            .uninstall(enabled=True)
            .uninstall(delete_install_dir=False)
        )
        inst.inline_base64("aGVsbG8=", "$INSTDIR\\hello.bin")
        with inst.on_uninst_init() as uctx:
            uctx.reg.write_dword(RegRoot.HKCU, "Software\\TypedApp", "Uninstalled", 1)

        with inst.screen(header_title="Custom") as sc:
            with sc.on_create() as cctx:
                cctx.ui.detail_print("create")
            with sc.on_leave() as lctx:
                lctx.ui.detail_print("leave")

        spec = inst.to_spec()
        self.assertEqual(spec["compression"]["level"], 5)
        self.assertEqual(spec["compression"]["solid"], True)
        self.assertEqual(spec["pe"]["requestExecutionLevel"], "user")
        self.assertEqual(spec["pe"]["versionInfo"]["productName"], "TypedApp")
        self.assertEqual(spec["pe"]["branding"]["text"], "Typed Brand")
        self.assertEqual(spec["ui"]["welcome"]["title"], "Welcome")
        self.assertEqual(spec["ui"]["finish"]["run"], "$INSTDIR\\app.exe")
        self.assertEqual(spec["arp"]["displayName"], "TypedApp")
        self.assertEqual(spec["arp"]["helpLink"], "https://example.com/help")
        self.assertEqual(spec["upgrade"]["mode"], "inPlace")
        self.assertEqual(spec["upgrade"]["verifyPublisher"], False)
        self.assertEqual(spec["uninstall"]["deleteInstallDir"], False)
        self.assertEqual(spec["files"][0]["inlineBase64"], "aGVsbG8=")
        self.assertIn("onInit", spec["uninstallCallbacks"])
        # SYN-PY-04: canonical preFunc/leaveFunc emitted on Page
        page = spec["ui"]["pages"][0]
        self.assertIn("preFunc", page)
        self.assertIn("leaveFunc", page)
        self.assertNotIn("onCreate", page)
        self.assertNotIn("onLeave", page)
        self.assertIs(ProgramReport, SectionReport)

        # Live CLI checks if rsis binary available: protocol, doctor capabilities, schema(out=...)
        rsis_exe = _find_live_rsis()
        if rsis_exe is not None:
            doc = doctor(rsis_path=rsis_exe)
            self.assertIn("rsis-sdk/v1", doc.supported_protocols)
            self.assertTrue(doc.capabilities.get("inlineBase64"))
            with tempfile.TemporaryDirectory() as td:
                out_schema = Path(td) / "schema.json"
                sch = schema(rsis_path=rsis_exe, out=out_schema)
                self.assertIsInstance(sch, dict)
                self.assertTrue(out_schema.is_file())
                self.assertIn("$defs", sch)
                val = inst.validate(rsis_path=rsis_exe)
                self.assertTrue(val.ok, msg=f"validate failed: {val.diagnostics} {val.error}")


if __name__ == "__main__":
    unittest.main()

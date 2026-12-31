package rsis

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repoRootDir() string {
	return filepath.Clean(filepath.Join("..", ".."))
}

func defaultTestRsisBin() string {
	exeName := "rsis"
	if os.PathSeparator == '\\' {
		exeName = "rsis.exe"
	}
	root := repoRootDir()
	debugBin := filepath.Join(root, "target", "debug", exeName)
	if _, err := os.Stat(debugBin); err == nil {
		return debugBin
	}
	releaseBin := filepath.Join(root, "target", "release", exeName)
	if _, err := os.Stat(releaseBin); err == nil {
		return releaseBin
	}
	return debugBin
}

func defaultTestStubsDir() string {
	return filepath.Join(repoRootDir(), "target", "stubs")
}

func testRsisPath(t *testing.T) string {
	t.Helper()
	if envBin := os.Getenv("RSIS_BIN"); envBin != "" {
		if _, err := os.Stat(envBin); err == nil {
			return envBin
		}
	}
	bin := defaultTestRsisBin()
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("rsis binary not found at %s (set RSIS_BIN to override): %v", bin, err)
	}
	return bin
}

func testStubsDir() string {
	if envDir := os.Getenv("RSIS_STUBS_DIR"); envDir != "" {
		return envDir
	}
	return defaultTestStubsDir()
}

func TestEdgesJSON(t *testing.T) {
	cases := []struct {
		name string
		in   *Edges
		want string
	}{
		{"scalar", EdgeAll(8), "8"},
		{"pair", EdgePair(6, 12), "[6,12]"},
		{"quad", EdgeQuad(1, 2, 3, 4), "[1,2,3,4]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.in)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(b) != tc.want {
				t.Fatalf("got %s, want %s", b, tc.want)
			}
			var decoded Edges
			if err := json.Unmarshal(b, &decoded); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			re, err := json.Marshal(decoded)
			if err != nil {
				t.Fatalf("remarshal: %v", err)
			}
			if string(re) != tc.want {
				t.Fatalf("roundtrip got %s, want %s", re, tc.want)
			}
		})
	}
}

func TestByteArrayNotBase64(t *testing.T) {
	entry := FileEntrySpec{
		Dest:        "$INSTDIR\\raw.bin",
		InlineBytes: ByteArrayPtr([]byte{0, 65, 255}),
	}
	b, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	if !strings.Contains(s, `"inlineBytes":[0,65,255]`) {
		t.Fatalf("expected integer JSON array for inlineBytes, got %s", s)
	}
	var decoded FileEntrySpec
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.InlineBytes == nil || len(*decoded.InlineBytes) != 3 || (*decoded.InlineBytes)[0] != 0 || (*decoded.InlineBytes)[1] != 65 || (*decoded.InlineBytes)[2] != 255 {
		t.Fatalf("unexpected decoded bytes: %v", decoded.InlineBytes)
	}
}

func TestFloatExprRule(t *testing.T) {
	whole := FloatExpr(12.0)
	wb, _ := json.Marshal(whole)
	if string(wb) != `{"type":"int","value":12}` {
		t.Fatalf("whole float got %s", wb)
	}
	negZero := FloatExpr(math.Copysign(0, -1))
	nb, _ := json.Marshal(negZero)
	if string(nb) != `{"type":"int","value":0}` {
		t.Fatalf("-0.0 got %s", nb)
	}
	frac := FloatExpr(1.5)
	fb, _ := json.Marshal(frac)
	if string(fb) != `{"type":"str","value":"1.5"}` {
		t.Fatalf("fractional float got %s", fb)
	}
	if _, err := TryFloatExpr(math.NaN()); err == nil {
		t.Fatal("expected error for NaN")
	}
	if _, err := TryFloatExpr(math.Inf(1)); err == nil {
		t.Fatal("expected error for +Inf")
	}
}

func TestFalsyLiteralsAndExprCombinators(t *testing.T) {
	exprs := map[string]struct {
		expr Expr
		want string
	}{
		"null":  {Null(), `{"type":"null"}`},
		"false": {Bool(false), `{"type":"bool","value":false}`},
		"zero":  {Int(0), `{"type":"int","value":0}`},
		"empty": {Str(""), `{"type":"str","value":""}`},
	}
	for name, tc := range exprs {
		b, err := json.Marshal(tc.expr)
		if err != nil {
			t.Fatalf("%s marshal: %v", name, err)
		}
		if string(b) != tc.want {
			t.Fatalf("%s got %s, want %s", name, b, tc.want)
		}
	}

	// Ensure all major expression constructors serialize & roundtrip cleanly.
	all := []Expr{
		Template("$INSTDIR\\app.exe"),
		Var("FOO"),
		Builtin(BuiltinInstDir),
		KnownFolder(FolderAppData),
		LangStr("MSG_WELCOME"),
		List(Int(1), Str("two")),
		Map(map[string]Expr{"k": Bool(true)}),
		IsAdmin(),
		IsWow64(),
		WinVer(WinVerBuild),
		OSVersion(),
		FileExists(Str("a")),
		DirExists(Str("b")),
		FileSize(Str("c")),
		FullPath(Str("d"), true),
		ReadTextFile(Str("e")),
		ReadDir(Str("f")),
		GetEnv(Str("PATH")),
		ExpandEnv(Str("%TEMP%")),
		RegReadStr(RegHKCU, Str("Software\\X"), Str("V")),
		RegReadDword(RegHKLM, Str("Software\\X"), Str("D")),
		IniRead(Str("a.ini"), Str("s"), Str("k")),
		ProcessRunning(Str("app.exe")),
		UIGetControl(Str("btn")),
		UIGetState(UIGetControl(Str("chk"))),
		UIGetSelection(UIGetControl(Str("cmb"))),
		UIGetText(UIGetControl(Str("txt"))),
		UISendMessage(UIGetControl(Str("txt")), Int(0x000C), Int(0), Str("hi")),
		VerifySignature(Str("app.exe"), VerifySignatureOptions{MatchSelf: true, RequireTimestamp: true}),
		SignerSPKI(Str("app.exe")),
		SignerThumbprint(Str("app.exe")),
		InstallerIdentity(Str("app.exe")),
		Not(Bool(true)),
		Neg(Int(5)),
		Eq(Int(1), Int(1)),
		Ne(Int(1), Int(2)),
		Lt(Int(1), Int(2)),
		Le(Int(1), Int(1)),
		Gt(Int(2), Int(1)),
		Ge(Int(2), Int(2)),
		StrEq(Str("a"), Str("a")),
		StrEqCI(Str("a"), Str("A")),
		And(Bool(true), Bool(false)),
		Or(Bool(false), Bool(true)),
		Add(Int(1), Int(2)),
		Sub(Int(3), Int(1)),
		Mul(Int(2), Int(3)),
		Div(Int(6), Int(2)),
		Concat(Str("a"), Str("b")),
		StrLen(Str("abc")),
		StrLower(Str("ABC")),
		StrUpper(Str("abc")),
		StrTrim(Str(" a ")),
		StrContains(Str("abc"), Str("b")),
		StrReplace(Str("abc"), Str("b"), Str("x")),
		StrSplit(Str("a,b"), Str(",")),
		ListLen(List(Int(1))),
		ListJoin(List(Str("a"), Str("b")), Str(",")),
		ListContains(List(Str("a")), Str("a")),
		Index(List(Int(10)), Int(0)),
	}
	b, err := json.Marshal(all)
	if err != nil {
		t.Fatalf("marshal all exprs: %v", err)
	}
	var back []Expr
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal all exprs: %v", err)
	}
	if len(back) != len(all) {
		t.Fatalf("got %d exprs, want %d", len(back), len(all))
	}
}

func TestPathAndCanvasID(t *testing.T) {
	cases := []struct {
		name string
		expr Expr
		want string
	}{
		{"path_template", Path(`$INSTDIR\a.ini`), `{"type":"template","value":"$INSTDIR\\a.ini"}`},
		{"path_plain", Path("plain.txt"), `{"type":"str","value":"plain.txt"}`},
		{"str_literal_dollar", Str("$LITERAL"), `{"type":"str","value":"$LITERAL"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.expr)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(b) != tc.want {
				t.Fatalf("got %s, want %s", b, tc.want)
			}
		})
	}

	sb := NewScript()
	sb.CanvasID("hero", func(c *CanvasBuilder) {
		c.Clear(0x181825, 1.0).Flush()
	})
	stmts := sb.Build()
	if len(stmts) != 2 {
		t.Fatalf("got %d canvas stmts, want 2", len(stmts))
	}
	for i, st := range stmts {
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatalf("marshal stmt %d: %v", i, err)
		}
		s := string(raw)
		if !strings.Contains(s, `"target":{"type":"str","value":"hero"}`) {
			t.Fatalf("stmt %d missing direct str target: %s", i, s)
		}
		if strings.Contains(s, "uiGetControl") {
			t.Fatalf("stmt %d unexpectedly wrapped target in uiGetControl: %s", i, s)
		}
	}
}

func TestCanvasAndUIActionsAndScriptBlock(t *testing.T) {
	sb := NewScript()
	sb.CanvasID("hero_canvas", func(c *CanvasBuilder) {
		c.Clear(0x181825, 1.0)
		c.FillRect(0, 0, 200, 80, 0x313244, 12, 0.9)
		c.StrokeRect(1, 1, 198, 78, 0x89B4FA, 1.5, 12, 1.0)
		c.FillGradient(0, 0, 200, 80, 0x1E1E2E, 0x313244, 135, 10)
		c.FillCircle(24, 40, 12.5, 0xA6E3A1, 0.85)
		c.StrokeCircle(24, 40, 16, 0xCBA6F7, 2.25, 1.0)
		c.DrawLine(48, 40, 180, 40, 0x585B70, 1.5, 0.75)
		c.DrawText("Hello RSIS", 48, 18, 140, 24, 0xCDD6F4, 14.5, true, "Segoe UI", "left")
		c.DrawImage("logo.png", 8, 8, 16, 16, 0.95)
		c.Flush()
	})
	// All 16 UiControlState actions (0..=15).
	ctrl := UIGetControl(Str("status"))
	sb.UISetEnabled(ctrl, Bool(true)).
		UISetVisible(ctrl, Bool(true)).
		UIGetState(ctrl, "s_state").
		UISetState(ctrl, Bool(true)).
		UISetColors(ctrl, Int(0xCDD6F4), Int(-1)).
		UISetFont(ctrl, Str("Segoe UI"), Int(10), Int(600)).
		UIAddItem(ctrl, Str("Item 1")).
		UIGetSelection(ctrl, "s_sel").
		UISetImage(ctrl, Str("logo.png")).
		UIGetText(ctrl, "s_txt").
		UISetText(ctrl, Str("Ready")).
		UISetBounds(ctrl, Int(10), Int(10), Int(100), Int(20), Bool(false)).
		UISetPlaceholder(ctrl, Str("Enter text")).
		UISetProgress(ctrl, Int(50), Int(100)).
		UISetMarquee(ctrl, Bool(false), Int(30)).
		UISetTooltip(ctrl, Str("Tooltip")).
		UISetNextText(Str("Continue")).
		UISetBackEnabled(Bool(true)).
		UISetCancelVisible(Bool(true)).
		UISetTheme(Str(ThemeUnchanged), Str("mica"), Str("round"), Int(AccentUnchanged)).
		UISetTheme(Str("dark"), Str(""), Str(""), Int(AccentSystem)).
		NsDialogCreate(Int(1018), "dlg").
		NsDialogShow().
		StartMenuInit(Str("MyApp")).
		StartMenuShow("sm").
		LangDialog(nil, "lang").
		UserInfoAccountType("acct").
		UserInfoOriginalAccountType("oacct").
		UserInfoName("uname")

	stmts := sb.Build()
	raw, err := json.Marshal(stmts)
	if err != nil {
		t.Fatalf("marshal stmts: %v", err)
	}
	s := string(raw)
	for _, want := range []string{
		`"type":"uiCanvas"`,
		`"value":"1.5"`,
		`"value":"12.5"`,
		`"value":"14.5"`,
		`"value":"2.25"`,
		`"value":"0.95"`,
		`"op":9`,
		`"action":15`,
		`"accentColor":{"type":"int","value":-2}`,
		`"accentColor":{"type":"int","value":-1}`,
		`"dialogOp":"create"`,
		`"menuOp":"show"`,
		`"type":"langDialog"`,
		`"infoOp":"getAccountType"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s in JSON: %s", want, s)
		}
	}

	// Verify ScriptBlock marshaling.
	block := NewScriptBlock(`ctx.ui.detailPrint(GREETING);`, map[string]any{"GREETING": "hi"}, "extra")
	bb, err := json.Marshal(block)
	if err != nil {
		t.Fatalf("marshal ScriptBlock: %v", err)
	}
	if !strings.Contains(string(bb), `"$script":"ctx.ui.detailPrint(GREETING);"`) ||
		!strings.Contains(string(bb), `"bindings":{"GREETING":"hi"}`) ||
		!strings.Contains(string(bb), `"params":["extra"]`) {
		t.Fatalf("unexpected ScriptBlock JSON: %s", bb)
	}
}

func TestAutoSynthesizedCallbacksNoCollision(t *testing.T) {
	b := NewInstaller("SynthTest").
		// Deliberately occupy the first synthesized name to verify collision avoidance.
		Function("__rsis_screen_show_1", nil, func(s *ScriptBuilder) {
			s.DetailPrint(Str("user fn"))
		}).
		Screen(PageKindNativeCustom, func(sc *ScreenBuilder) {
			sc.Header("Title", "Subtitle").
				OnShow(func(s *ScriptBuilder) {
					s.DetailPrint(Str("on show"))
					s.UIRunBackground(
						func(task *ScriptBuilder) { task.DetailPrint(Str("bg task")) },
						func(done *ScriptBuilder) { done.DetailPrint(Str("bg done")) },
					)
				}).
				Layout(LayoutColumn, func(l *LayoutBuilder) {
					l.Padding(8).Gap(6).
						Control("btn", ControlAccentButton, func(c *ControlBuilder) {
							c.Text("Run").OnClick(func(s *ScriptBuilder) {
								s.DetailPrint(Str("clicked"))
							})
						}).
						Control("txt", ControlTextInput, func(c *ControlBuilder) {
							c.OnChange(func(s *ScriptBuilder) {
								s.DetailPrint(Str("changed"))
							})
						})
				})
		}).
		Screen(PageKindInstFiles)

	spec := b.BuildSpec()
	// Expect user fn + screen_show + bg_task + bg_done + ctrl_click + ctrl_change = 6 functions.
	if len(spec.Functions) != 6 {
		t.Fatalf("got %d functions, want 6: %+v", len(spec.Functions), spec.Functions)
	}
	seen := map[string]bool{}
	for _, fn := range spec.Functions {
		if seen[fn.Name] {
			t.Fatalf("duplicate function name %q", fn.Name)
		}
		seen[fn.Name] = true
	}
	if spec.UI.Pages[0].ShowFunc == "__rsis_screen_show_1" {
		t.Fatalf("synthesized ShowFunc collided with user function __rsis_screen_show_1")
	}
}

func TestResolveRsisExecutablePriority(t *testing.T) {
	t.Setenv("RSIS_BIN", `C:\from-rsis-bin\rsis.exe`)
	t.Setenv("RSIS_EXECUTABLE", `C:\from-rsis-exec\rsis.exe`)

	if got, err := ResolveRsisExecutable(`C:\explicit\rsis.exe`); err != nil || got != `C:\explicit\rsis.exe` {
		t.Fatalf("explicit priority failed: got %q, err %v", got, err)
	}
	if got, err := ResolveRsisExecutable(""); err != nil || got != `C:\from-rsis-bin\rsis.exe` {
		t.Fatalf("RSIS_BIN priority failed: got %q, err %v", got, err)
	}
	t.Setenv("RSIS_BIN", "")
	if got, err := ResolveRsisExecutable(""); err != nil || got != `C:\from-rsis-exec\rsis.exe` {
		t.Fatalf("RSIS_EXECUTABLE priority failed: got %q, err %v", got, err)
	}
}

func TestUnionTypesRoundtrip(t *testing.T) {
	spec := NewInstaller("UnionsApp").
		Arch(ArchX64).
		Version("1.2.3").
		Publisher("RSIS Tests").
		InstallDirRegKey(RegHKCU, `Software\RSIS\UnionsApp`, "InstallDir", true).
		LangString("GREETING", LangEnglishUS, "Hello").
		Language(LangEnglishUS, func(l *LanguageBuilder) {
			l.Name("English").String("CUSTOM", "Value")
		}).
		Compression(func(c *CompressionBuilder) {
			c.Codec(CodecZstd).Solid(false).Level(6).DictSizeMb(8).DatablockOptimize(true)
		}).
		PE(func(p *PeBuilder) {
			p.RequestExecutionLevel(ExecLevelUser).
				DpiAware(DpiAwarePerMonitor).
				LongPathAware(LongPathTrue).
				SupportedOS(SupportedOSExplicit("win10", "win11")).
				VersionInfo(VersionInfoSpec{ProductVersion: "1.2.3.0", CompanyName: "RSIS"}).
				Branding(BrandingSpec{Text: "RSIS", Trim: BrandingTrimCenter}).
				SubsystemVersion(6, 1)
		}).
		UI(func(u *UiBuilder) {
			u.Theme(ThemeMUI2).
				ColorScheme(ColorSchemeDark).
				Backdrop(BackdropMica).
				CornerPreference(CornerRound).
				AccentColor(0x89B4FA).
				InstallColors(InstallColorsCustom(0xCDD6F4, 0x1E1E2E)).
				LicenseBg(LicenseBgRGB(0x181825)).
				SpaceTexts(SpaceTextsCustom("Need: ", "Free: ")).
				License(LicensePageSpec{
					Text:           "MIT",
					ForceSelection: LicenseForceCheckbox("I accept"),
				})
		}).
		BuildSpec()

	raw, err := ToSDKRequestJSON(spec)
	if err != nil {
		t.Fatalf("ToSDKRequestJSON: %v", err)
	}
	var req SDKRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("unmarshal SDKRequest: %v", err)
	}
	if req.Protocol != ProtocolVersion || req.SDK == nil || req.SDK.Language != "go" {
		t.Fatalf("unexpected envelope metadata: %+v", req)
	}
	if req.Spec.LangStrings["GREETING"]["1033"] != "Hello" {
		t.Fatalf("langStrings mismatch: %+v", req.Spec.LangStrings)
	}
	if req.Spec.UI.InstallColors.ForegroundRGB != 0xCDD6F4 || req.Spec.UI.InstallColors.BackgroundRGB != 0x1E1E2E {
		t.Fatalf("installColors mismatch: %+v", req.Spec.UI.InstallColors)
	}
	if req.Spec.UI.LicenseBg.Mode != "rgb" || req.Spec.UI.LicenseBg.RGB != 0x181825 {
		t.Fatalf("licenseBg mismatch: %+v", req.Spec.UI.LicenseBg)
	}
	if req.Spec.UI.License.ForceSelection.Mode != "checkbox" || *req.Spec.UI.License.ForceSelection.AcceptText != "I accept" {
		t.Fatalf("forceSelection mismatch: %+v", req.Spec.UI.License.ForceSelection)
	}
	if req.Spec.PE.SupportedOS.Mode != "explicit" || len(req.Spec.PE.SupportedOS.Explicit) != 2 {
		t.Fatalf("supportedOs mismatch: %+v", req.Spec.PE.SupportedOS)
	}
}

func TestLiveCLIWorkflow(t *testing.T) {
	exe := testRsisPath(t)
	ctx := context.Background()
	tmp := t.TempDir()
	outExe := filepath.Join(tmp, "sdk-test-setup.exe")

	opts := RunOptions{
		RsisPath: exe,
		StubDir:  testStubsDir(),
	}

	// 1. Doctor
	doc, err := Doctor(ctx, opts)
	if err != nil {
		t.Fatalf("Doctor failed: %v", err)
	}
	if !doc.Ok || doc.Protocol != ProtocolVersion || len(doc.AvailableStubs) == 0 {
		t.Fatalf("unexpected DoctorReport: %+v", doc)
	}

	// 2. Validate invalid spec (empty name)
	invalidSpec := NewInstaller("").BuildSpec()
	invalidRep, err := Validate(ctx, invalidSpec, opts)
	if err != nil {
		t.Fatalf("Validate(invalid) returned unexpected transport error: %v", err)
	}
	if invalidRep.Ok || len(invalidRep.Diagnostics) == 0 {
		t.Fatalf("expected invalid ValidationReport with diagnostics, got %+v", invalidRep)
	}

	// 3. Build invalid spec -> typed *SDKError with Diagnostics
	_, err = Build(ctx, invalidSpec, opts)
	var sdkErr *SDKError
	if !errors.As(err, &sdkErr) {
		t.Fatalf("expected *SDKError, got %T: %v", err, err)
	}
	if len(sdkErr.Diagnostics) == 0 {
		t.Fatalf("expected diagnostics on *SDKError, got %+v", sdkErr)
	}

	// 4. Valid rich installer spec
	installer := NewInstaller("RSISGoTestApp").
		ID("dev.rsis.go.sdktest").
		Version("1.0.0").
		Publisher("RSIS").
		Description("RSIS Go SDK live integration test").
		OutFile(outExe).
		Arch(ArchX64).
		InstallDir(`$LOCALAPPDATA\RSISGoTestApp`).
		SourceDateEpoch(1700000000).
		AutoUninstall(true).
		Variable("GREETING", "Hello from Go SDK").
		Variable("USER_NOTE", "default").
		LangString("TITLE", LangEnglishUS, "RSIS Go Test").
		Language(LangEnglishUS).
		PE(func(p *PeBuilder) {
			p.RequestExecutionLevel(ExecLevelUser).DpiAware(DpiAwarePerMonitor)
		}).
		Upgrade(func(u *UpgradeBuilder) {
			u.Mode(UpgradeInPlace).OnFailure(UpgradeOnFailurePrompt).VerifyPublisher(false)
		}).
		ARP(func(a *ArpBuilder) {
			a.Enabled(true).DisplayName("RSIS Go Test App").Publisher("RSIS")
		}).
		Uninstall(func(u *UninstallBuilder) {
			u.Enabled(true).AutoUninstall(true).DeleteInstallDir(true)
		}).
		UI(func(u *UiBuilder) {
			u.Theme(ThemeMUI2).
				ColorScheme(ColorSchemeDark).
				Backdrop(BackdropMica).
				CornerPreference(CornerRound).
				AccentColor(0x89B4FA).
				Screen(PageKindNativeCustom, func(sc *ScreenBuilder) {
					sc.Header("Go SDK Hero", "Canvas & Flex Card").
						OnShow(func(s *ScriptBuilder) {
							s.CanvasID("hero", func(c *CanvasBuilder) {
								c.Clear(0x181825, 1.0).
									FillGradient(0, 0, 260, 60, 0x1E1E2E, 0x313244, 135, 8).
									StrokeRect(0.5, 0.5, 259, 59, 0x89B4FA, 1.5, 8, 0.9).
									DrawText("RSIS Go SDK", 14, 16, 200, 24, 0xCDD6F4, 14.5, true, "Segoe UI", "left").
									Flush()
							})
						}).
						Layout(LayoutColumn, func(l *LayoutBuilder) {
							l.Padding(8).Gap(6).
								Card(func(card *LayoutBuilder) {
									card.PaddingHV(8, 10).BgColor(0x252538).BorderRadius(6).
										Control("hero", ControlCanvas, func(c *ControlBuilder) {
											c.Height(40)
										}).
										Control("note", ControlTextInput, func(c *ControlBuilder) {
											c.BindVar("USER_NOTE").Placeholder("Optional note").
												OnChange(func(s *ScriptBuilder) {
													s.DetailPrint(Str("Note updated"))
												})
										})
								})
						})
				}).
				Screen(PageKindInstFiles)
		}).
		FileText(`$INSTDIR\hello.txt`, "Hello text payload\n").
		FileBytes(`$INSTDIR\data.bin`, []byte{0xDE, 0xAD, 0xBE, 0xEF}).
		Section("Core", func(sec *SectionBuilder) {
			sec.ID("core").
				Dir(`$INSTDIR\data`).
				IniStr(`$INSTDIR\config.ini`, "app", "source", "go-sdk").
				Steps(func(s *ScriptBuilder) {
					s.WriteTextFile(Template(`$INSTDIR\data\greeting.txt`), Var("GREETING"))
				}).
				RunScript(NewScriptBlock(`ctx.ui.detailPrint("script:" + TAG);`, map[string]any{"TAG": "ok"}))
		}).
		OnInit(func(s *ScriptBuilder) {
			s.DetailPrint(Str("Go SDK init"))
		}).
		OnInstSuccess(func(s *ScriptBuilder) {
			s.DetailPrint(Str("Go SDK success"))
		})

	spec := installer.BuildSpec()

	// Validate
	valRep, err := Validate(ctx, spec, opts)
	if err != nil {
		t.Fatalf("Validate(valid) failed: %v", err)
	}
	if !valRep.Ok {
		t.Fatalf("expected valid spec, got diagnostics: %+v (error=%q)", valRep.Diagnostics, valRep.Error)
	}

	// DumpIR & Disasm
	ir, err := DumpIR(ctx, spec, opts)
	if err != nil {
		t.Fatalf("DumpIR failed: %v", err)
	}
	if ir.Protocol != ProtocolVersion || ir.Frontend != "sdk:go" || ir.InstallAssetCount < 2 {
		t.Fatalf("unexpected DumpIRReport: %+v", ir)
	}
	disasm, err := DumpIRDisasm(ctx, spec, opts)
	if err != nil {
		t.Fatalf("DumpIRDisasm failed: %v", err)
	}
	if strings.TrimSpace(disasm) == "" {
		t.Fatal("expected non-empty disassembly")
	}

	// Build
	buildRep, err := Build(ctx, spec, opts)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if !buildRep.Ok || buildRep.Frontend != "sdk:go" || buildRep.TotalSize <= 0 || len(buildRep.HeaderSHA256) != 64 {
		t.Fatalf("unexpected BuildReport: %+v", buildRep)
	}
	if info, err := os.Stat(outExe); err != nil || info.Size() == 0 {
		t.Fatalf("expected compiled installer at %s: %v", outExe, err)
	}

	// 5. Missing instFiles warning surfaces in BuildReport.Warnings
	warnExe := filepath.Join(tmp, "sdk-warn-setup.exe")
	warnSpec := NewInstaller("RSISGoWarnApp").
		OutFile(warnExe).
		InstallDir(`$LOCALAPPDATA\RSISGoWarnApp`).
		Screen(PageKindWelcome).
		Section("Core", func(sec *SectionBuilder) {
			sec.FileText(`$INSTDIR\a.txt`, "hi")
		}).
		BuildSpec()
	warnRep, err := Build(ctx, warnSpec, opts)
	if err != nil {
		t.Fatalf("Build(warnSpec) failed: %v", err)
	}
	foundInstFilesWarn := false
	for _, w := range warnRep.Warnings {
		if strings.Contains(w, "instFiles") {
			foundInstFilesWarn = true
			break
		}
	}
	if !foundInstFilesWarn {
		t.Fatalf("expected missing-instFiles warning in BuildReport.Warnings, got %v", warnRep.Warnings)
	}
}

func TestRegressionsCanonicalKeysBOMExit2SchemaAndConflicts(t *testing.T) {
	// 1. Canonical camelCase wire keys + int32 DlgID
	dlgID := int32(70000)
	spec := NewInstaller("Canonical").
		UI(func(u *UiBuilder) {
			u.InstallColors(InstallColorsCustom(0x112233, 0x445566)).
				License(LicensePageSpec{
					ForceSelection: LicenseForceRadioButtons("Yes", "No"),
				}).
				Page(PageSpec{Kind: PageKindCustom, DlgID: &dlgID})
		}).
		BuildSpec()
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(raw)
	for _, want := range []string{`"foregroundRgb"`, `"backgroundRgb"`, `"acceptText":"Yes"`, `"declineText":"No"`, `"dlgId":70000`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing canonical key %s in %s", want, s)
		}
	}

	// 2. BOM stripping helper
	bomJSON := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"ok":false,"error":"bom-err"}`)...)
	sdkErr := parseFailureError("validate", 2, bomJSON, nil, nil)
	if sdkErr.Message != "bom-err" {
		t.Fatalf("expected BOM-stripped error 'bom-err', got %q", sdkErr.Message)
	}

	// 3. Validate rejects exit code 2 even when stdout contains JSON
	tmp := t.TempDir()
	fakeCmd := filepath.Join(tmp, "exit2.cmd")
	if err := os.WriteFile(fakeCmd, []byte("@echo off\r\necho {\"ok\":true,\"protocol\":\"rsis-sdk/v1\"}\r\nexit /b 2\r\n"), 0o755); err != nil {
		t.Fatalf("write fake cmd: %v", err)
	}
	if _, err := Validate(context.Background(), NewInstaller("Exit2").BuildSpec(), RunOptions{RsisPath: fakeCmd}); err == nil {
		t.Fatal("expected Validate to fail on exit code 2")
	}

	// 4. Case-insensitive duplicate user function records sticky error (zero panic!)
	dup := NewInstaller("Dup").
		Function("MyFunc", nil, func(s *ScriptBuilder) {}).
		Function("myfunc", nil, func(s *ScriptBuilder) {})
	if dup.Err() == nil {
		t.Fatal("SYN-GO-01: expected sticky error on case-insensitive duplicate function name")
	}
	if _, err := dup.ToSDKRequestJSON(); err == nil {
		t.Fatal("SYN-GO-01: ToSDKRequestJSON must surface sticky duplicate-function error")
	}

	// 5. Double RunScript records sticky error (zero panic!)
	doubleRun := NewInstaller("DoubleRun").
		RunScript(NewScriptBlock("ctx.ui.detailPrint('a');", nil)).
		RunScript(NewScriptBlock("ctx.ui.detailPrint('b');", nil))
	if doubleRun.Err() == nil {
		t.Fatal("SYN-GO-01: expected sticky error on double RunScript")
	}
	if _, err := doubleRun.TryBuildSpec(); err == nil {
		t.Fatal("SYN-GO-01: TryBuildSpec must surface sticky double-RunScript error")
	}

	// 5b. Non-finite FloatExpr and CanvasBuilder float record error without panicking
	nanExpr := FloatExpr(math.NaN())
	if nanExpr.Err() == nil {
		t.Fatal("SYN-GO-01: FloatExpr(NaN) must record deferred error instead of panicking")
	}
	if _, err := json.Marshal(nanExpr); err == nil {
		t.Fatal("SYN-GO-01: json.Marshal(FloatExpr(NaN)) must fail")
	}
	nanInst := NewInstaller("NanCanvas").Steps(func(s *ScriptBuilder) {
		s.CanvasID("hero", func(c *CanvasBuilder) {
			c.Clear(0x000000, math.Inf(1))
		})
	})
	if nanInst.Err() == nil {
		t.Fatal("SYN-GO-01: CanvasBuilder non-finite float must propagate sticky error to InstallerBuilder")
	}

	// 5c. SYN-GO-02..04: InlineText/InlineBytes/InlineBase64, Callbacks(), Ptr[T], multi-RunOptions merge, StrictEq/StrictNe
	ergo := NewInstaller("ErgoGo").
		InlineText("hello world", `$INSTDIR\hello.txt`).
		InlineBytes([]byte{1, 2, 3}, `$INSTDIR\bytes.bin`).
		InlineBase64("aGVsbG8=", `$INSTDIR\b64.txt`).
		Callbacks(func(cb *CallbacksBuilder) {
			cb.OnInit(func(s *ScriptBuilder) {
				s.DetailPrint(Str("via CallbacksBuilder"))
			})
			cb.OnGuiEndFunc("cleanupGui")
		}).
		OnUserAbortFunc("handleAbort").
		Section("Core", func(sec *SectionBuilder) {
			sec.InlineText("sec text", `$INSTDIR\sec.txt`).
				Steps(func(s *ScriptBuilder) {
					s.If(StrictEq(Var("A"), Int(1)), func(t *ScriptBuilder) {
						t.ShellExecWith(Str("open"), Path(`$INSTDIR\app.exe`), ShellExecOptions{Wait: true})
					})
					s.CanvasID("c", func(c *CanvasBuilder) {
						c.DrawTextStyled("Hi", 0, 0, 100, 20, 0xFFFFFF, DrawTextOptions{Bold: true})
					})
				})
		})
	if ergo.Err() != nil {
		t.Fatalf("unexpected sticky error on ergo installer: %v", ergo.Err())
	}
	ergoSpec := ergo.BuildSpec()
	if ergoSpec.Files[0].Dest != `$INSTDIR\hello.txt` || *ergoSpec.Files[0].InlineText != "hello world" {
		t.Fatalf("SYN-GO-02: InlineText mismatch: %+v", ergoSpec.Files[0])
	}
	if ergoSpec.Files[2].Dest != `$INSTDIR\b64.txt` || *ergoSpec.Files[2].InlineBase64 != "aGVsbG8=" {
		t.Fatalf("SYN-GO-02: InlineBase64 mismatch: %+v", ergoSpec.Files[2])
	}
	if ergoSpec.Callbacks == nil || ergoSpec.Callbacks.OnInit == nil || ergoSpec.Callbacks.OnUserAbort.FuncName != "handleAbort" {
		t.Fatalf("SYN-GO-03: Callbacks mismatch: %+v", ergoSpec.Callbacks)
	}
	// Multi-RunOptions merge (no longer silently dropping opts[1:])
	mergedReqRaw, err := ergo.ToSDKRequestJSON(
		RunOptions{Arch: ArchX64, Level: Ptr(uint32(5))},
		RunOptions{Out: "dist/out.exe", Solid: Ptr(true)},
	)
	if err != nil {
		t.Fatalf("ToSDKRequestJSON multi-opts: %v", err)
	}
	mergedStr := string(mergedReqRaw)
	if !strings.Contains(mergedStr, `"arch": "x64"`) ||
		!strings.Contains(mergedStr, `"out": "dist/out.exe"`) ||
		!strings.Contains(mergedStr, `"solid": true`) ||
		!strings.Contains(mergedStr, `"level": 5`) {
		t.Fatalf("SYN-GO-04: RunOptions merge dropped fields: %s", mergedStr)
	}

	// 6. StepsRaw preserves prior $script in Run instead of dropping it
	sec := NewInstaller("Preserve").
		Section("S", func(sb *SectionBuilder) {
			sb.spec.Steps = StepsFromScript(NewScriptBlock("ctx.ui.detailPrint('first');", nil))
			sb.StepsRaw(NewScript().DetailPrint(Str("second")).Build()...)
		}).
		BuildSpec().Sections[0]
	if sec.Run == nil || sec.Run.Script == nil || sec.Steps == nil || len(sec.Steps.Stmts) != 1 {
		t.Fatalf("expected StepsRaw to preserve prior $script in Run, got steps=%+v run=%+v", sec.Steps, sec.Run)
	}

	// 7. Live Schema() and Doctor() capabilities
	exe := testRsisPath(t)
	schemaStr, err := Schema(context.Background(), RunOptions{RsisPath: exe})
	if err != nil {
		t.Fatalf("Schema failed: %v", err)
	}
	if !strings.Contains(schemaStr, "$schema") {
		t.Fatalf("expected JSON Schema output, got %.120s", schemaStr)
	}
	doc, err := Doctor(context.Background(), RunOptions{RsisPath: exe})
	if err != nil {
		t.Fatalf("Doctor failed: %v", err)
	}
	if !doc.Capabilities["inlineBase64"] || len(doc.SupportedProtocols) == 0 {
		t.Fatalf("PROTO-06: expected Doctor capabilities & supportedProtocols, got %+v", doc)
	}
}

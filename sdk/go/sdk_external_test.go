package rsis_test

import (
	"encoding/json"
	"strings"
	"testing"

	rsis "github.com/archivesteak/rsis/sdk/go"
)

func TestReview4ExternalUninstallCallbacksEmptyBytesAndSharedSynth(t *testing.T) {
	// GO-001: UninstallCallbacks is callable from an external package without naming unexported types.
	spec := rsis.NewInstaller("ExternalApp").
		ARP(func(a *rsis.ArpBuilder) {
			// GO-002: uint64 EstimatedSizeKb supports > 4 TiB values
			a.EstimatedSizeKb(uint64(1) << 33)
		}).
		FileBytes(`$INSTDIR\empty.bin`, []byte{}).
		UninstallCallbacks(func(cb *rsis.CallbacksBuilder) {
			cb.OnInit(func(s *rsis.ScriptBuilder) {
				s.DetailPrint(rsis.Str("uninst init"))
			})
		}).
		BuildSpec()

	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(raw)
	if !strings.Contains(s, `"inlineBytes":[]`) {
		t.Fatalf("GO-002: empty FileBytes must serialize as \"inlineBytes\":[], got %s", s)
	}
	if !strings.Contains(s, `"estimatedSizeKb":8589934592`) {
		t.Fatalf("GO-002: uint64 EstimatedSizeKb missing, got %s", s)
	}
	if spec.UninstallCallbacks == nil || spec.UninstallCallbacks.OnInit == nil {
		t.Fatal("GO-001: UninstallCallbacks.OnInit not populated")
	}

	// GO-002: standalone ScriptBuilder shares one synthesizer across sibling If/Else branches
	sb := rsis.NewScript()
	sb.IfElse(
		rsis.Bool(true),
		func(t *rsis.ScriptBuilder) {
			t.UIRunBackground(func(bg *rsis.ScriptBuilder) { bg.DetailPrint(rsis.Str("a")) }, nil)
		},
		func(e *rsis.ScriptBuilder) {
			e.UIRunBackground(func(bg *rsis.ScriptBuilder) { bg.DetailPrint(rsis.Str("b")) }, nil)
		},
	)
	fns := sb.SynthesizedFunctions()
	if len(fns) != 2 || fns[0].Name == fns[1].Name {
		t.Fatalf("GO-002: expected 2 distinct synthesized bg functions, got %+v", fns)
	}

	// GO-002: standalone LayoutBuilder preserves synthesized control OnClick functions
	lb := rsis.NewLayout(rsis.LayoutColumn).
		Control("btn", rsis.ControlButton, func(c *rsis.ControlBuilder) {
			c.Text("Go").OnClick(func(s *rsis.ScriptBuilder) {
				s.DetailPrint(rsis.Str("clicked"))
			})
		})
	if len(lb.SynthesizedFunctions()) != 1 {
		t.Fatalf("GO-002: standalone LayoutBuilder must retain control callback, got %+v", lb.SynthesizedFunctions())
	}

	// GO-003: ResolveRsisExecutable trims whitespace-only explicitPath
	t.Setenv("RSIS_BIN", `C:\from-env\rsis.exe`)
	got, err := rsis.ResolveRsisExecutable("   \t ")
	if err != nil || got != `C:\from-env\rsis.exe` {
		t.Fatalf("GO-003: expected whitespace explicitPath to fall through to RSIS_BIN, got %q (%v)", got, err)
	}
}

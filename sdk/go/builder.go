package rsis

import (
	"context"
	"fmt"
	"strconv"
)

// InstallerBuilder fluently builds a complete RSIS InstallerSpec.
// Construction errors (such as duplicate function names, duplicate RunScript calls,
// or non-finite canvas floats) are accumulated as sticky errors instead of panicking;
// inspect them with Err() / TryBuildSpec(), or let Build/Validate/DumpIR/ToSDKRequestJSON
// return them automatically.
type InstallerBuilder struct {
	spec        InstallerSpec
	synth       *funcSynthesizer
	uninstSynth *funcSynthesizer
	errs        *errSink
}

// NewInstaller creates a new InstallerBuilder with schemaVersion 1 and the given name.
func NewInstaller(name string) *InstallerBuilder {
	errs := &errSink{}
	b := &InstallerBuilder{
		spec: InstallerSpec{
			SchemaVersion: 1,
			Name:          name,
		},
		errs: errs,
	}
	b.synth = newFuncSynthesizerWithErrs(&b.spec.Functions, errs)
	b.uninstSynth = newFuncSynthesizerWithErrs(&b.spec.UninstallFunctions, errs)
	return b
}

// Err returns any sticky builder errors recorded while configuring this installer.
func (b *InstallerBuilder) Err() error {
	return b.errs.err()
}

// TryBuildSpec returns the finalized InstallerSpec along with any sticky builder error.
func (b *InstallerBuilder) TryBuildSpec() (InstallerSpec, error) {
	if err := b.Err(); err != nil {
		return InstallerSpec{}, err
	}
	return b.spec, nil
}

// BuildSpec returns the finalized InstallerSpec. Call Err() or TryBuildSpec() to check
// for sticky builder errors before compiling.
func (b *InstallerBuilder) BuildSpec() InstallerSpec {
	return b.spec
}

// Build compiles the installer via rsis sdk build.
func (b *InstallerBuilder) Build(ctx context.Context, opts ...RunOptions) (*BuildReport, error) {
	if err := b.Err(); err != nil {
		return nil, err
	}
	return Build(ctx, b.spec, opts...)
}

// Validate validates the installer via rsis sdk validate.
func (b *InstallerBuilder) Validate(ctx context.Context, opts ...RunOptions) (*ValidationReport, error) {
	if err := b.Err(); err != nil {
		return nil, err
	}
	return Validate(ctx, b.spec, opts...)
}

// DumpIR returns the compiled VM IR JSON report via rsis sdk dump-ir.
func (b *InstallerBuilder) DumpIR(ctx context.Context, opts ...RunOptions) (*DumpIRReport, error) {
	if err := b.Err(); err != nil {
		return nil, err
	}
	return DumpIR(ctx, b.spec, opts...)
}

// DumpIRDisasm returns the human-readable VmModule disassembly via rsis sdk dump-ir --disasm.
func (b *InstallerBuilder) DumpIRDisasm(ctx context.Context, opts ...RunOptions) (string, error) {
	if err := b.Err(); err != nil {
		return "", err
	}
	return DumpIRDisasm(ctx, b.spec, opts...)
}

// ToSDKRequestJSON serializes this installer inside an rsis-sdk/v1 wire envelope.
func (b *InstallerBuilder) ToSDKRequestJSON(opts ...RunOptions) ([]byte, error) {
	if err := b.Err(); err != nil {
		return nil, err
	}
	return ToSDKRequestJSON(b.spec, opts...)
}

// --- Top-Level Metadata ---

func (b *InstallerBuilder) ID(id string) *InstallerBuilder                     { b.spec.ID = id; return b }
func (b *InstallerBuilder) NameDa(name string) *InstallerBuilder                 { b.spec.NameDa = name; return b }
func (b *InstallerBuilder) Version(v string) *InstallerBuilder                   { b.spec.Version = v; return b }
func (b *InstallerBuilder) Publisher(p string) *InstallerBuilder                 { b.spec.Publisher = p; return b }
func (b *InstallerBuilder) Description(d string) *InstallerBuilder               { b.spec.Description = d; return b }
func (b *InstallerBuilder) OutFile(path string) *InstallerBuilder                { b.spec.OutFile = path; return b }
func (b *InstallerBuilder) Arch(arch TargetArch) *InstallerBuilder               { b.spec.Arch = arch; return b }
func (b *InstallerBuilder) InstallDir(dir string) *InstallerBuilder              { b.spec.InstallDir = dir; return b }
func (b *InstallerBuilder) InstallDirAutoAppend(s string) *InstallerBuilder      { b.spec.InstallDirAutoAppend = s; return b }
func (b *InstallerBuilder) SourceDateEpoch(epoch int64) *InstallerBuilder        { b.spec.SourceDateEpoch = i64Ptr(epoch); return b }
func (b *InstallerBuilder) BaseDir(dir string) *InstallerBuilder                 { b.spec.BaseDir = dir; return b }
func (b *InstallerBuilder) SilentInstall(m SilentInstall) *InstallerBuilder      { b.spec.SilentInstall = m; return b }
func (b *InstallerBuilder) SilentUninstall(m SilentUninstall) *InstallerBuilder  { b.spec.SilentUninstall = m; return b }
func (b *InstallerBuilder) AutoClose(v bool) *InstallerBuilder                   { b.spec.AutoClose = boolPtr(v); return b }
func (b *InstallerBuilder) ShowInstDetails(m ShowDetails) *InstallerBuilder      { b.spec.ShowInstDetails = m; return b }
func (b *InstallerBuilder) ShowUninstDetails(m ShowDetails) *InstallerBuilder    { b.spec.ShowUninstDetails = m; return b }
func (b *InstallerBuilder) AllowRootDir(v bool) *InstallerBuilder                { b.spec.AllowRootDir = boolPtr(v); return b }
func (b *InstallerBuilder) FileBufSizeMb(mb uint32) *InstallerBuilder            { b.spec.FileBufSizeMb = u32Ptr(mb); return b }
func (b *InstallerBuilder) AutoUninstall(v bool) *InstallerBuilder               { b.spec.AutoUninstall = boolPtr(v); return b }
func (b *InstallerBuilder) CustomInstallTypeText(s string) *InstallerBuilder     { b.spec.CustomInstallTypeText = s; return b }
func (b *InstallerBuilder) NoCustomInstallType(v bool) *InstallerBuilder         { b.spec.NoCustomInstallType = boolPtr(v); return b }
func (b *InstallerBuilder) ComponentsOnlyOnCustom(v bool) *InstallerBuilder      { b.spec.ComponentsOnlyOnCustom = boolPtr(v); return b }

func (b *InstallerBuilder) InstallDirRegKey(root RegRoot, subkey, valueName string, autoWrite ...bool) *InstallerBuilder {
	k := &InstallDirRegKeySpec{
		Root:      root,
		Subkey:    subkey,
		ValueName: valueName,
	}
	if len(autoWrite) > 0 {
		k.AutoWrite = boolPtr(autoWrite[0])
	}
	b.spec.InstallDirRegKey = k
	return b
}

// --- Nested Configuration Builders ---

// Compression configures CompressionSpec via a fluent CompressionBuilder.
func (b *InstallerBuilder) Compression(fn func(*CompressionBuilder)) *InstallerBuilder {
	cb := &CompressionBuilder{}
	if b.spec.Compression != nil {
		cb.spec = *b.spec.Compression
	}
	if fn != nil {
		fn(cb)
	}
	cp := cb.Build()
	b.spec.Compression = &cp
	return b
}

// CompressionSpec sets CompressionSpec directly.
func (b *InstallerBuilder) CompressionSpec(c CompressionSpec) *InstallerBuilder {
	b.spec.Compression = &c
	return b
}

// PE configures PeSpec via a fluent PeBuilder.
func (b *InstallerBuilder) PE(fn func(*PeBuilder)) *InstallerBuilder {
	pb := &PeBuilder{}
	if b.spec.PE != nil {
		pb.spec = *b.spec.PE
	}
	if fn != nil {
		fn(pb)
	}
	cp := pb.Build()
	b.spec.PE = &cp
	return b
}

// UI configures UiSpec via a fluent UiBuilder.
func (b *InstallerBuilder) UI(fn func(*UiBuilder)) *InstallerBuilder {
	ub := newUiBuilderWithSynth(b.spec.UI, b.synth)
	if fn != nil {
		fn(ub)
	}
	cp := ub.Build()
	b.spec.UI = &cp
	return b
}

// Upgrade configures UpgradeSpec via a fluent UpgradeBuilder.
func (b *InstallerBuilder) Upgrade(fn func(*UpgradeBuilder)) *InstallerBuilder {
	ub := &UpgradeBuilder{}
	if b.spec.Upgrade != nil {
		ub.spec = *b.spec.Upgrade
	}
	if fn != nil {
		fn(ub)
	}
	cp := ub.Build()
	b.spec.Upgrade = &cp
	return b
}

// ARP configures ArpSpec via a fluent ArpBuilder.
func (b *InstallerBuilder) ARP(fn func(*ArpBuilder)) *InstallerBuilder {
	ab := &ArpBuilder{}
	if b.spec.ARP != nil {
		ab.spec = *b.spec.ARP
	}
	if fn != nil {
		fn(ab)
	}
	cp := ab.Build()
	b.spec.ARP = &cp
	return b
}

// Uninstall configures UninstallSpec via a fluent UninstallBuilder.
func (b *InstallerBuilder) Uninstall(fn func(*UninstallBuilder)) *InstallerBuilder {
	ub := newUninstallBuilderWithSynth(b.spec.Uninstall, b.uninstSynth)
	if fn != nil {
		fn(ub)
	}
	cp := ub.Build()
	b.spec.Uninstall = &cp
	return b
}

// --- Variables & Localization ---

func (b *InstallerBuilder) Variable(name, defaultValue string) *InstallerBuilder {
	if b.spec.Variables == nil {
		b.spec.Variables = map[string]string{}
	}
	b.spec.Variables[name] = defaultValue
	return b
}

func (b *InstallerBuilder) Variables(vars map[string]string) *InstallerBuilder {
	for k, v := range vars {
		b.Variable(k, v)
	}
	return b
}

// LangString sets a localized string using decimal LANGID string keys (e.g. 1033 -> "1033").
func (b *InstallerBuilder) LangString(name string, langID uint16, value string) *InstallerBuilder {
	if b.spec.LangStrings == nil {
		b.spec.LangStrings = map[string]map[string]string{}
	}
	if b.spec.LangStrings[name] == nil {
		b.spec.LangStrings[name] = map[string]string{}
	}
	b.spec.LangStrings[name][strconv.FormatUint(uint64(langID), 10)] = value
	return b
}

// LangStringMap sets localized strings for a key using decimal LANGID string keys.
func (b *InstallerBuilder) LangStringMap(name string, entries map[string]string) *InstallerBuilder {
	if b.spec.LangStrings == nil {
		b.spec.LangStrings = map[string]map[string]string{}
	}
	if b.spec.LangStrings[name] == nil {
		b.spec.LangStrings[name] = map[string]string{}
	}
	for k, v := range entries {
		b.spec.LangStrings[name][k] = v
	}
	return b
}

// LicenseLangString sets a localized license file/string entry using decimal LANGID string keys.
func (b *InstallerBuilder) LicenseLangString(name string, langID uint16, value string) *InstallerBuilder {
	if b.spec.LicenseLangStrings == nil {
		b.spec.LicenseLangStrings = map[string]map[string]string{}
	}
	if b.spec.LicenseLangStrings[name] == nil {
		b.spec.LicenseLangStrings[name] = map[string]string{}
	}
	b.spec.LicenseLangStrings[name][strconv.FormatUint(uint64(langID), 10)] = value
	return b
}

// Language adds a supported language declaration.
func (b *InstallerBuilder) Language(langID uint16, fn ...func(*LanguageBuilder)) *InstallerBuilder {
	lb := &LanguageBuilder{spec: LanguageSpec{LangID: langID}}
	if len(fn) > 0 && fn[0] != nil {
		fn[0](lb)
	}
	b.spec.Languages = append(b.spec.Languages, lb.Build())
	return b
}

// InstallType appends an install type label (max 32).
func (b *InstallerBuilder) InstallType(name string) *InstallerBuilder {
	b.spec.InstallTypes = append(b.spec.InstallTypes, name)
	return b
}

// --- Top-Level Payload, Registry, INI, Shortcuts, Env ---

func (b *InstallerBuilder) File(source, dest string) *InstallerBuilder {
	b.spec.Files = append(b.spec.Files, FileEntrySpec{Source: source, Dest: dest})
	return b
}

func (b *InstallerBuilder) FileSpec(entry FileEntrySpec) *InstallerBuilder {
	b.spec.Files = append(b.spec.Files, entry)
	return b
}

// InlineText embeds UTF-8 text content directly into dest using (content, dest) order,
// consistent with File(source, dest) and all other RSIS SDKs.
func (b *InstallerBuilder) InlineText(content, dest string) *InstallerBuilder {
	b.spec.Files = append(b.spec.Files, FileEntrySpec{InlineText: strPtr(content), Dest: dest})
	return b
}

// InlineBytes embeds raw bytes directly into dest using (data, dest) order,
// consistent with File(source, dest) and all other RSIS SDKs.
func (b *InstallerBuilder) InlineBytes(data []byte, dest string) *InstallerBuilder {
	b.spec.Files = append(b.spec.Files, FileEntrySpec{InlineBytes: ByteArrayPtr(data), Dest: dest})
	return b
}

// InlineBase64 embeds base64-encoded bytes directly into dest using (base64Data, dest) order.
func (b *InstallerBuilder) InlineBase64(base64Data, dest string) *InstallerBuilder {
	b.spec.Files = append(b.spec.Files, FileEntrySpec{InlineBase64: strPtr(base64Data), Dest: dest})
	return b
}

// Deprecated: FileText takes (dest, content), inverted relative to File(source, dest).
// Prefer InlineText(content, dest) for unambiguous (source/content, dest) ordering.
func (b *InstallerBuilder) FileText(dest, content string) *InstallerBuilder {
	b.spec.Files = append(b.spec.Files, FileEntrySpec{InlineText: strPtr(content), Dest: dest})
	return b
}

// Deprecated: FileBytes takes (dest, data), inverted relative to File(source, dest).
// Prefer InlineBytes(data, dest) for unambiguous (source/data, dest) ordering.
func (b *InstallerBuilder) FileBytes(dest string, data []byte) *InstallerBuilder {
	b.spec.Files = append(b.spec.Files, FileEntrySpec{InlineBytes: ByteArrayPtr(data), Dest: dest})
	return b
}

func (b *InstallerBuilder) FilesGlob(glob FileGlobSpec) *InstallerBuilder {
	b.spec.FilesGlob = append(b.spec.FilesGlob, glob)
	return b
}

func (b *InstallerBuilder) Dir(path string) *InstallerBuilder {
	b.spec.Dirs = append(b.spec.Dirs, path)
	return b
}

func (b *InstallerBuilder) RegStr(root RegRoot, subkey, name, value string) *InstallerBuilder {
	b.spec.Registry = append(b.spec.Registry, RegEntrySpec{
		Root: root, Subkey: subkey, Name: name, Kind: RegKindSZ, Value: value,
	})
	return b
}

func (b *InstallerBuilder) RegDword(root RegRoot, subkey, name, value string) *InstallerBuilder {
	b.spec.Registry = append(b.spec.Registry, RegEntrySpec{
		Root: root, Subkey: subkey, Name: name, Kind: RegKindDword, Value: value,
	})
	return b
}

func (b *InstallerBuilder) RegEntry(entry RegEntrySpec) *InstallerBuilder {
	b.spec.Registry = append(b.spec.Registry, entry)
	return b
}

func (b *InstallerBuilder) IniStr(file, section, key, value string) *InstallerBuilder {
	b.spec.Ini = append(b.spec.Ini, IniEntrySpec{
		File: file, Section: section, Key: key, Value: value,
	})
	return b
}

func (b *InstallerBuilder) IniEntry(entry IniEntrySpec) *InstallerBuilder {
	b.spec.Ini = append(b.spec.Ini, entry)
	return b
}

func (b *InstallerBuilder) Shortcut(link, target string, opts ...func(*ShortcutSpec)) *InstallerBuilder {
	sc := ShortcutSpec{Link: link, Target: target}
	for _, opt := range opts {
		if opt != nil {
			opt(&sc)
		}
	}
	b.spec.Shortcuts = append(b.spec.Shortcuts, sc)
	return b
}

func (b *InstallerBuilder) EnvSet(scope EnvScope, name, value string) *InstallerBuilder {
	b.spec.EnvVars = append(b.spec.EnvVars, EnvVarSpec{
		Scope: scope, Name: name, Value: value,
	})
	return b
}

func (b *InstallerBuilder) EnvPath(scope EnvScope, dir string, prepend ...bool) *InstallerBuilder {
	ev := EnvVarSpec{
		Scope: scope,
		Name:  "PATH",
		Value: dir,
	}
	if len(prepend) > 0 && prepend[0] {
		ev.PrependPath = boolPtr(true)
	} else {
		ev.AppendPath = boolPtr(true)
	}
	b.spec.EnvVars = append(b.spec.EnvVars, ev)
	return b
}

func (b *InstallerBuilder) EnvVar(entry EnvVarSpec) *InstallerBuilder {
	b.spec.EnvVars = append(b.spec.EnvVars, entry)
	return b
}

// --- Sections & Screens ---

func (b *InstallerBuilder) Section(name string, fn func(*SectionBuilder)) *InstallerBuilder {
	sb := newSectionWithSynth(name, b.synth)
	if fn != nil {
		fn(sb)
	}
	b.spec.Sections = append(b.spec.Sections, sb.Build())
	return b
}

// Screen appends a page to ui.pages via ScreenBuilder.
// Remember: when ui.pages is non-empty, include PageKindInstFiles so sections execute.
func (b *InstallerBuilder) Screen(kind PageKind, fn ...func(*ScreenBuilder)) *InstallerBuilder {
	return b.UI(func(u *UiBuilder) {
		u.Screen(kind, fn...)
	})
}

// Page appends a raw PageSpec to ui.pages.
func (b *InstallerBuilder) Page(p PageSpec) *InstallerBuilder {
	return b.UI(func(u *UiBuilder) {
		u.Page(p)
	})
}

// --- Steps, Functions & Lifecycle Callbacks ---

func (b *InstallerBuilder) Steps(fn func(*ScriptBuilder)) *InstallerBuilder {
	if fn == nil {
		return b
	}
	sub := newScriptWithSynth(b.synth)
	fn(sub)
	b.appendSteps(sub.Build())
	return b
}

func (b *InstallerBuilder) StepsRaw(stmts ...Stmt) *InstallerBuilder {
	b.appendSteps(stmts)
	return b
}

func (b *InstallerBuilder) RunScript(sb *ScriptBlock) *InstallerBuilder {
	if b.spec.Run != nil {
		b.errs.add(fmt.Errorf("rsis: InstallerBuilder.RunScript called twice; only one $script block is allowed per run slot"))
		return b
	}
	b.spec.Run = StepsFromScript(sb)
	return b
}

func (b *InstallerBuilder) appendSteps(stmts []Stmt) {
	if len(stmts) == 0 {
		return
	}
	if b.spec.Steps == nil {
		b.spec.Steps = StepsFromStmts(stmts...)
		return
	}
	if b.spec.Steps.Script != nil {
		if b.spec.Run != nil {
			b.errs.add(fmt.Errorf("rsis: cannot append statement steps when both Steps($script) and Run are already set"))
			return
		}
		// Preserve script block in Run and put native statements in Steps.
		b.spec.Run = b.spec.Steps
		b.spec.Steps = StepsFromStmts(stmts...)
		return
	}
	b.spec.Steps.Stmts = append(b.spec.Steps.Stmts, stmts...)
}

func (b *InstallerBuilder) Function(name string, params []string, fn func(*ScriptBuilder)) *InstallerBuilder {
	b.synth.reserveUser(name)
	sub := newScriptWithSynth(b.synth)
	if fn != nil {
		fn(sub)
	}
	b.spec.Functions = append(b.spec.Functions, SpecFunction{
		Name:   name,
		Params: params,
		Body:   StepsFromStmts(sub.Build()...),
	})
	return b
}

func (b *InstallerBuilder) FunctionScript(name string, sb *ScriptBlock) *InstallerBuilder {
	b.synth.reserveUser(name)
	var params []string
	if sb != nil {
		params = sb.Params
	}
	b.spec.Functions = append(b.spec.Functions, SpecFunction{
		Name:   name,
		Params: params,
		Body:   StepsFromScript(sb),
	})
	return b
}

func (b *InstallerBuilder) FunctionSpec(fn SpecFunction) *InstallerBuilder {
	b.synth.reserveUser(fn.Name)
	b.spec.Functions = append(b.spec.Functions, fn)
	return b
}

func (b *InstallerBuilder) UninstallFunction(name string, params []string, fn func(*ScriptBuilder)) *InstallerBuilder {
	b.uninstSynth.reserveUser(name)
	sub := newScriptWithSynth(b.uninstSynth)
	if fn != nil {
		fn(sub)
	}
	b.spec.UninstallFunctions = append(b.spec.UninstallFunctions, SpecFunction{
		Name:   name,
		Params: params,
		Body:   StepsFromStmts(sub.Build()...),
	})
	return b
}

func (b *InstallerBuilder) UninstallFunctionScript(name string, sb *ScriptBlock) *InstallerBuilder {
	b.uninstSynth.reserveUser(name)
	var params []string
	if sb != nil {
		params = sb.Params
	}
	b.spec.UninstallFunctions = append(b.spec.UninstallFunctions, SpecFunction{
		Name:   name,
		Params: params,
		Body:   StepsFromScript(sb),
	})
	return b
}

func (b *InstallerBuilder) ensureCallbacks() *CallbacksSpec {
	if b.spec.Callbacks == nil {
		b.spec.Callbacks = &CallbacksSpec{}
	}
	return b.spec.Callbacks
}

func (b *InstallerBuilder) ensureUninstCallbacks() *CallbacksSpec {
	if b.spec.UninstallCallbacks == nil {
		b.spec.UninstallCallbacks = &CallbacksSpec{}
	}
	return b.spec.UninstallCallbacks
}

func (b *InstallerBuilder) callbackFromFn(fn func(*ScriptBuilder)) *CallbackAction {
	if fn == nil {
		return nil
	}
	sub := newScriptWithSynth(b.synth)
	fn(sub)
	return CallStmts(sub.Build()...)
}

func (b *InstallerBuilder) OnInit(fn func(*ScriptBuilder)) *InstallerBuilder {
	b.ensureCallbacks().OnInit = b.callbackFromFn(fn)
	return b
}
func (b *InstallerBuilder) OnInitScript(sb *ScriptBlock) *InstallerBuilder {
	b.ensureCallbacks().OnInit = CallScript(sb)
	return b
}
func (b *InstallerBuilder) OnInitFunc(name string) *InstallerBuilder {
	b.ensureCallbacks().OnInit = CallFunc(name)
	return b
}
func (b *InstallerBuilder) OnInstSuccess(fn func(*ScriptBuilder)) *InstallerBuilder {
	b.ensureCallbacks().OnInstSuccess = b.callbackFromFn(fn)
	return b
}
func (b *InstallerBuilder) OnInstSuccessScript(sb *ScriptBlock) *InstallerBuilder {
	b.ensureCallbacks().OnInstSuccess = CallScript(sb)
	return b
}
func (b *InstallerBuilder) OnInstSuccessFunc(name string) *InstallerBuilder {
	b.ensureCallbacks().OnInstSuccess = CallFunc(name)
	return b
}
func (b *InstallerBuilder) OnInstFailed(fn func(*ScriptBuilder)) *InstallerBuilder {
	b.ensureCallbacks().OnInstFailed = b.callbackFromFn(fn)
	return b
}
func (b *InstallerBuilder) OnInstFailedScript(sb *ScriptBlock) *InstallerBuilder {
	b.ensureCallbacks().OnInstFailed = CallScript(sb)
	return b
}
func (b *InstallerBuilder) OnInstFailedFunc(name string) *InstallerBuilder {
	b.ensureCallbacks().OnInstFailed = CallFunc(name)
	return b
}
func (b *InstallerBuilder) OnUserAbort(fn func(*ScriptBuilder)) *InstallerBuilder {
	b.ensureCallbacks().OnUserAbort = b.callbackFromFn(fn)
	return b
}
func (b *InstallerBuilder) OnUserAbortScript(sb *ScriptBlock) *InstallerBuilder {
	b.ensureCallbacks().OnUserAbort = CallScript(sb)
	return b
}
func (b *InstallerBuilder) OnUserAbortFunc(name string) *InstallerBuilder {
	b.ensureCallbacks().OnUserAbort = CallFunc(name)
	return b
}
func (b *InstallerBuilder) OnGuiInit(fn func(*ScriptBuilder)) *InstallerBuilder {
	b.ensureCallbacks().OnGuiInit = b.callbackFromFn(fn)
	return b
}
func (b *InstallerBuilder) OnGuiInitScript(sb *ScriptBlock) *InstallerBuilder {
	b.ensureCallbacks().OnGuiInit = CallScript(sb)
	return b
}
func (b *InstallerBuilder) OnGuiInitFunc(name string) *InstallerBuilder {
	b.ensureCallbacks().OnGuiInit = CallFunc(name)
	return b
}
func (b *InstallerBuilder) OnGuiEnd(fn func(*ScriptBuilder)) *InstallerBuilder {
	b.ensureCallbacks().OnGuiEnd = b.callbackFromFn(fn)
	return b
}
func (b *InstallerBuilder) OnGuiEndScript(sb *ScriptBlock) *InstallerBuilder {
	b.ensureCallbacks().OnGuiEnd = CallScript(sb)
	return b
}
func (b *InstallerBuilder) OnGuiEndFunc(name string) *InstallerBuilder {
	b.ensureCallbacks().OnGuiEnd = CallFunc(name)
	return b
}
func (b *InstallerBuilder) OnMouseOverSection(fn func(*ScriptBuilder)) *InstallerBuilder {
	b.ensureCallbacks().OnMouseOverSection = b.callbackFromFn(fn)
	return b
}
func (b *InstallerBuilder) OnMouseOverSectionScript(sb *ScriptBlock) *InstallerBuilder {
	b.ensureCallbacks().OnMouseOverSection = CallScript(sb)
	return b
}
func (b *InstallerBuilder) OnMouseOverSectionFunc(name string) *InstallerBuilder {
	b.ensureCallbacks().OnMouseOverSection = CallFunc(name)
	return b
}
func (b *InstallerBuilder) OnVerifyInstDir(fn func(*ScriptBuilder)) *InstallerBuilder {
	b.ensureCallbacks().OnVerifyInstDir = b.callbackFromFn(fn)
	return b
}
func (b *InstallerBuilder) OnVerifyInstDirScript(sb *ScriptBlock) *InstallerBuilder {
	b.ensureCallbacks().OnVerifyInstDir = CallScript(sb)
	return b
}
func (b *InstallerBuilder) OnVerifyInstDirFunc(name string) *InstallerBuilder {
	b.ensureCallbacks().OnVerifyInstDir = CallFunc(name)
	return b
}
func (b *InstallerBuilder) OnSelChange(fn func(*ScriptBuilder)) *InstallerBuilder {
	b.ensureCallbacks().OnSelChange = b.callbackFromFn(fn)
	return b
}
func (b *InstallerBuilder) OnSelChangeScript(sb *ScriptBlock) *InstallerBuilder {
	b.ensureCallbacks().OnSelChange = CallScript(sb)
	return b
}
func (b *InstallerBuilder) OnSelChangeFunc(name string) *InstallerBuilder {
	b.ensureCallbacks().OnSelChange = CallFunc(name)
	return b
}
func (b *InstallerBuilder) OnRebootFailed(fn func(*ScriptBuilder)) *InstallerBuilder {
	b.ensureCallbacks().OnRebootFailed = b.callbackFromFn(fn)
	return b
}
func (b *InstallerBuilder) OnRebootFailedScript(sb *ScriptBlock) *InstallerBuilder {
	b.ensureCallbacks().OnRebootFailed = CallScript(sb)
	return b
}
func (b *InstallerBuilder) OnRebootFailedFunc(name string) *InstallerBuilder {
	b.ensureCallbacks().OnRebootFailed = CallFunc(name)
	return b
}

// Callbacks fluently configures installer lifecycle callbacks via CallbacksBuilder.
func (b *InstallerBuilder) Callbacks(fn func(*CallbacksBuilder)) *InstallerBuilder {
	if fn != nil {
		fn(&CallbacksBuilder{spec: b.ensureCallbacks(), synth: b.synth})
	}
	return b
}
// CallbacksBuilder fluently configures installer or uninstaller lifecycle callbacks.
type CallbacksBuilder struct {
	spec  *CallbacksSpec
	synth *funcSynthesizer
}

func (c *CallbacksBuilder) Spec() *CallbacksSpec {
	return c.spec
}

func (c *CallbacksBuilder) callbackFromFn(fn func(*ScriptBuilder)) *CallbackAction {
	if fn == nil {
		return nil
	}
	sub := newScriptWithSynth(c.synth)
	fn(sub)
	return CallStmts(sub.Build()...)
}

func (c *CallbacksBuilder) OnInit(fn func(*ScriptBuilder)) *CallbacksBuilder {
	c.spec.OnInit = c.callbackFromFn(fn)
	return c
}
func (c *CallbacksBuilder) OnInitScript(sb *ScriptBlock) *CallbacksBuilder {
	c.spec.OnInit = CallScript(sb)
	return c
}
func (c *CallbacksBuilder) OnInitFunc(name string) *CallbacksBuilder {
	c.spec.OnInit = CallFunc(name)
	return c
}
func (c *CallbacksBuilder) OnInstSuccess(fn func(*ScriptBuilder)) *CallbacksBuilder {
	c.spec.OnInstSuccess = c.callbackFromFn(fn)
	return c
}
func (c *CallbacksBuilder) OnInstSuccessScript(sb *ScriptBlock) *CallbacksBuilder {
	c.spec.OnInstSuccess = CallScript(sb)
	return c
}
func (c *CallbacksBuilder) OnInstSuccessFunc(name string) *CallbacksBuilder {
	c.spec.OnInstSuccess = CallFunc(name)
	return c
}
func (c *CallbacksBuilder) OnInstFailed(fn func(*ScriptBuilder)) *CallbacksBuilder {
	c.spec.OnInstFailed = c.callbackFromFn(fn)
	return c
}
func (c *CallbacksBuilder) OnInstFailedScript(sb *ScriptBlock) *CallbacksBuilder {
	c.spec.OnInstFailed = CallScript(sb)
	return c
}
func (c *CallbacksBuilder) OnInstFailedFunc(name string) *CallbacksBuilder {
	c.spec.OnInstFailed = CallFunc(name)
	return c
}
func (c *CallbacksBuilder) OnUserAbort(fn func(*ScriptBuilder)) *CallbacksBuilder {
	c.spec.OnUserAbort = c.callbackFromFn(fn)
	return c
}
func (c *CallbacksBuilder) OnUserAbortScript(sb *ScriptBlock) *CallbacksBuilder {
	c.spec.OnUserAbort = CallScript(sb)
	return c
}
func (c *CallbacksBuilder) OnUserAbortFunc(name string) *CallbacksBuilder {
	c.spec.OnUserAbort = CallFunc(name)
	return c
}
func (c *CallbacksBuilder) OnGuiInit(fn func(*ScriptBuilder)) *CallbacksBuilder {
	c.spec.OnGuiInit = c.callbackFromFn(fn)
	return c
}
func (c *CallbacksBuilder) OnGuiInitScript(sb *ScriptBlock) *CallbacksBuilder {
	c.spec.OnGuiInit = CallScript(sb)
	return c
}
func (c *CallbacksBuilder) OnGuiInitFunc(name string) *CallbacksBuilder {
	c.spec.OnGuiInit = CallFunc(name)
	return c
}
func (c *CallbacksBuilder) OnGuiEnd(fn func(*ScriptBuilder)) *CallbacksBuilder {
	c.spec.OnGuiEnd = c.callbackFromFn(fn)
	return c
}
func (c *CallbacksBuilder) OnGuiEndScript(sb *ScriptBlock) *CallbacksBuilder {
	c.spec.OnGuiEnd = CallScript(sb)
	return c
}
func (c *CallbacksBuilder) OnGuiEndFunc(name string) *CallbacksBuilder {
	c.spec.OnGuiEnd = CallFunc(name)
	return c
}
func (c *CallbacksBuilder) OnMouseOverSection(fn func(*ScriptBuilder)) *CallbacksBuilder {
	c.spec.OnMouseOverSection = c.callbackFromFn(fn)
	return c
}
func (c *CallbacksBuilder) OnMouseOverSectionScript(sb *ScriptBlock) *CallbacksBuilder {
	c.spec.OnMouseOverSection = CallScript(sb)
	return c
}
func (c *CallbacksBuilder) OnMouseOverSectionFunc(name string) *CallbacksBuilder {
	c.spec.OnMouseOverSection = CallFunc(name)
	return c
}
func (c *CallbacksBuilder) OnVerifyInstDir(fn func(*ScriptBuilder)) *CallbacksBuilder {
	c.spec.OnVerifyInstDir = c.callbackFromFn(fn)
	return c
}
func (c *CallbacksBuilder) OnVerifyInstDirScript(sb *ScriptBlock) *CallbacksBuilder {
	c.spec.OnVerifyInstDir = CallScript(sb)
	return c
}
func (c *CallbacksBuilder) OnVerifyInstDirFunc(name string) *CallbacksBuilder {
	c.spec.OnVerifyInstDir = CallFunc(name)
	return c
}
func (c *CallbacksBuilder) OnSelChange(fn func(*ScriptBuilder)) *CallbacksBuilder {
	c.spec.OnSelChange = c.callbackFromFn(fn)
	return c
}
func (c *CallbacksBuilder) OnSelChangeScript(sb *ScriptBlock) *CallbacksBuilder {
	c.spec.OnSelChange = CallScript(sb)
	return c
}
func (c *CallbacksBuilder) OnSelChangeFunc(name string) *CallbacksBuilder {
	c.spec.OnSelChange = CallFunc(name)
	return c
}
func (c *CallbacksBuilder) OnRebootFailed(fn func(*ScriptBuilder)) *CallbacksBuilder {
	c.spec.OnRebootFailed = c.callbackFromFn(fn)
	return c
}
func (c *CallbacksBuilder) OnRebootFailedScript(sb *ScriptBlock) *CallbacksBuilder {
	c.spec.OnRebootFailed = CallScript(sb)
	return c
}
func (c *CallbacksBuilder) OnRebootFailedFunc(name string) *CallbacksBuilder {
	c.spec.OnRebootFailed = CallFunc(name)
	return c
}

func (b *InstallerBuilder) UninstallCallbacks(fn func(*CallbacksBuilder)) *InstallerBuilder {
	if fn != nil {
		fn(&CallbacksBuilder{spec: b.ensureUninstCallbacks(), synth: b.uninstSynth})
	}
	return b
}

// --- SectionBuilder ---

// SectionBuilder fluently constructs a SectionSpec.
type SectionBuilder struct {
	spec  SectionSpec
	synth *funcSynthesizer
	errs  *errSink
}

func NewSection(name string) *SectionBuilder {
	return &SectionBuilder{spec: SectionSpec{Name: name}, errs: &errSink{}}
}

func newSectionWithSynth(name string, synth *funcSynthesizer) *SectionBuilder {
	var errs *errSink
	if synth != nil && synth.errs != nil {
		errs = synth.errs
	} else {
		errs = &errSink{}
	}
	return &SectionBuilder{spec: SectionSpec{Name: name}, synth: synth, errs: errs}
}

func (s *SectionBuilder) Err() error         { return s.errs.err() }
func (s *SectionBuilder) Build() SectionSpec { return s.spec }

func (s *SectionBuilder) ID(id string) *SectionBuilder            { s.spec.ID = id; return s }
func (s *SectionBuilder) Description(d string) *SectionBuilder    { s.spec.Description = d; return s }
func (s *SectionBuilder) Selected(v bool) *SectionBuilder         { s.spec.Selected = boolPtr(v); return s }
func (s *SectionBuilder) ReadOnly(v bool) *SectionBuilder         { s.spec.ReadOnly = boolPtr(v); return s }
func (s *SectionBuilder) Bold(v bool) *SectionBuilder             { s.spec.Bold = boolPtr(v); return s }
func (s *SectionBuilder) Hidden(v bool) *SectionBuilder           { s.spec.Hidden = boolPtr(v); return s }
func (s *SectionBuilder) Expanded(v bool) *SectionBuilder         { s.spec.Expanded = boolPtr(v); return s }
func (s *SectionBuilder) Group(v bool) *SectionBuilder            { s.spec.Group = boolPtr(v); return s }
func (s *SectionBuilder) InstallTypes(idx ...int) *SectionBuilder { s.spec.InstallTypes = append(s.spec.InstallTypes, idx...); return s }
func (s *SectionBuilder) ExtraSizeKb(kb int64) *SectionBuilder    { s.spec.ExtraSizeKb = kb; return s }

func (s *SectionBuilder) Child(name string, fn func(*SectionBuilder)) *SectionBuilder {
	sub := newSectionWithSynth(name, s.synth)
	if fn != nil {
		fn(sub)
	}
	s.spec.Children = append(s.spec.Children, sub.Build())
	return s
}

func (s *SectionBuilder) File(source, dest string) *SectionBuilder {
	s.spec.Files = append(s.spec.Files, FileEntrySpec{Source: source, Dest: dest})
	return s
}

func (s *SectionBuilder) FileSpec(entry FileEntrySpec) *SectionBuilder {
	s.spec.Files = append(s.spec.Files, entry)
	return s
}

// InlineText embeds UTF-8 text content directly into dest using (content, dest) order,
// consistent with File(source, dest) and all other RSIS SDKs.
func (s *SectionBuilder) InlineText(content, dest string) *SectionBuilder {
	s.spec.Files = append(s.spec.Files, FileEntrySpec{InlineText: strPtr(content), Dest: dest})
	return s
}

// InlineBytes embeds raw bytes directly into dest using (data, dest) order,
// consistent with File(source, dest) and all other RSIS SDKs.
func (s *SectionBuilder) InlineBytes(data []byte, dest string) *SectionBuilder {
	s.spec.Files = append(s.spec.Files, FileEntrySpec{InlineBytes: ByteArrayPtr(data), Dest: dest})
	return s
}

// InlineBase64 embeds base64-encoded bytes directly into dest using (base64Data, dest) order.
func (s *SectionBuilder) InlineBase64(base64Data, dest string) *SectionBuilder {
	s.spec.Files = append(s.spec.Files, FileEntrySpec{InlineBase64: strPtr(base64Data), Dest: dest})
	return s
}

// Deprecated: FileText takes (dest, content), inverted relative to File(source, dest).
// Prefer InlineText(content, dest) for unambiguous (source/content, dest) ordering.
func (s *SectionBuilder) FileText(dest, content string) *SectionBuilder {
	s.spec.Files = append(s.spec.Files, FileEntrySpec{InlineText: strPtr(content), Dest: dest})
	return s
}

// Deprecated: FileBytes takes (dest, data), inverted relative to File(source, dest).
// Prefer InlineBytes(data, dest) for unambiguous (source/data, dest) ordering.
func (s *SectionBuilder) FileBytes(dest string, data []byte) *SectionBuilder {
	s.spec.Files = append(s.spec.Files, FileEntrySpec{InlineBytes: ByteArrayPtr(data), Dest: dest})
	return s
}

func (s *SectionBuilder) FilesGlob(glob FileGlobSpec) *SectionBuilder {
	s.spec.FilesGlob = append(s.spec.FilesGlob, glob)
	return s
}

func (s *SectionBuilder) Dir(path string) *SectionBuilder {
	s.spec.Dirs = append(s.spec.Dirs, path)
	return s
}

func (s *SectionBuilder) RegStr(root RegRoot, subkey, name, value string) *SectionBuilder {
	s.spec.Registry = append(s.spec.Registry, RegEntrySpec{
		Root: root, Subkey: subkey, Name: name, Kind: RegKindSZ, Value: value,
	})
	return s
}

func (s *SectionBuilder) RegDword(root RegRoot, subkey, name, value string) *SectionBuilder {
	s.spec.Registry = append(s.spec.Registry, RegEntrySpec{
		Root: root, Subkey: subkey, Name: name, Kind: RegKindDword, Value: value,
	})
	return s
}

func (s *SectionBuilder) RegEntry(entry RegEntrySpec) *SectionBuilder {
	s.spec.Registry = append(s.spec.Registry, entry)
	return s
}

func (s *SectionBuilder) IniStr(file, section, key, value string) *SectionBuilder {
	s.spec.Ini = append(s.spec.Ini, IniEntrySpec{
		File: file, Section: section, Key: key, Value: value,
	})
	return s
}

func (s *SectionBuilder) IniEntry(entry IniEntrySpec) *SectionBuilder {
	s.spec.Ini = append(s.spec.Ini, entry)
	return s
}

func (s *SectionBuilder) Shortcut(link, target string, opts ...func(*ShortcutSpec)) *SectionBuilder {
	sc := ShortcutSpec{Link: link, Target: target}
	for _, opt := range opts {
		if opt != nil {
			opt(&sc)
		}
	}
	s.spec.Shortcuts = append(s.spec.Shortcuts, sc)
	return s
}

func (s *SectionBuilder) EnvSet(scope EnvScope, name, value string) *SectionBuilder {
	s.spec.EnvVars = append(s.spec.EnvVars, EnvVarSpec{
		Scope: scope, Name: name, Value: value,
	})
	return s
}

func (s *SectionBuilder) EnvPath(scope EnvScope, dir string, prepend ...bool) *SectionBuilder {
	ev := EnvVarSpec{Scope: scope, Name: "PATH", Value: dir}
	if len(prepend) > 0 && prepend[0] {
		ev.PrependPath = boolPtr(true)
	} else {
		ev.AppendPath = boolPtr(true)
	}
	s.spec.EnvVars = append(s.spec.EnvVars, ev)
	return s
}

func (s *SectionBuilder) EnvVar(entry EnvVarSpec) *SectionBuilder {
	s.spec.EnvVars = append(s.spec.EnvVars, entry)
	return s
}

func (s *SectionBuilder) Steps(fn func(*ScriptBuilder)) *SectionBuilder {
	if fn == nil {
		return s
	}
	sub := newScriptWithSynth(s.synth)
	fn(sub)
	stmts := sub.Build()
	if s.spec.Steps == nil {
		s.spec.Steps = StepsFromStmts(stmts...)
	} else if s.spec.Steps.Script != nil {
		if s.spec.Run != nil {
			s.errs.add(fmt.Errorf("rsis: cannot append statement steps when both Steps($script) and Run are already set on section"))
			return s
		}
		s.spec.Run = s.spec.Steps
		s.spec.Steps = StepsFromStmts(stmts...)
	} else {
		s.spec.Steps.Stmts = append(s.spec.Steps.Stmts, stmts...)
	}
	return s
}

func (s *SectionBuilder) StepsRaw(stmts ...Stmt) *SectionBuilder {
	if len(stmts) == 0 {
		return s
	}
	if s.spec.Steps == nil {
		s.spec.Steps = StepsFromStmts(stmts...)
	} else if s.spec.Steps.Script != nil {
		if s.spec.Run != nil {
			s.errs.add(fmt.Errorf("rsis: cannot append statement steps when both Steps($script) and Run are already set on section"))
			return s
		}
		s.spec.Run = s.spec.Steps
		s.spec.Steps = StepsFromStmts(stmts...)
	} else {
		s.spec.Steps.Stmts = append(s.spec.Steps.Stmts, stmts...)
	}
	return s
}

func (s *SectionBuilder) RunScript(sb *ScriptBlock) *SectionBuilder {
	if s.spec.Run != nil {
		s.errs.add(fmt.Errorf("rsis: SectionBuilder.RunScript called twice; only one $script block is allowed per run slot"))
		return s
	}
	s.spec.Run = StepsFromScript(sb)
	return s
}

// --- CompressionBuilder ---

type CompressionBuilder struct {
	spec CompressionSpec
}

func (c *CompressionBuilder) Build() CompressionSpec                  { return c.spec }
func (c *CompressionBuilder) Codec(codec CompressionCodec) *CompressionBuilder { c.spec.Codec = codec; return c }
func (c *CompressionBuilder) Solid(v bool) *CompressionBuilder        { c.spec.Solid = boolPtr(v); return c }
func (c *CompressionBuilder) Mode(m CompressMode) *CompressionBuilder { c.spec.Mode = m; return c }
func (c *CompressionBuilder) Level(lvl uint32) *CompressionBuilder    { c.spec.Level = u32Ptr(lvl); return c }
func (c *CompressionBuilder) DictSizeMb(mb uint32) *CompressionBuilder { c.spec.DictSizeMb = u32Ptr(mb); return c }
func (c *CompressionBuilder) DatablockOptimize(v bool) *CompressionBuilder { c.spec.DatablockOptimize = boolPtr(v); return c }

// --- PeBuilder ---

type PeBuilder struct {
	spec PeSpec
}

func (p *PeBuilder) Build() PeSpec                                    { return p.spec }
func (p *PeBuilder) RequestExecutionLevel(l ExecutionLevel) *PeBuilder { p.spec.RequestExecutionLevel = l; return p }
func (p *PeBuilder) XpStyle(v bool) *PeBuilder                        { p.spec.XpStyle = boolPtr(v); return p }
func (p *PeBuilder) DpiAware(d DpiAware) *PeBuilder                   { p.spec.DpiAware = d; return p }
func (p *PeBuilder) DpiAwareness(s string) *PeBuilder                 { p.spec.DpiAwareness = s; return p }
func (p *PeBuilder) LongPathAware(l LongPathAware) *PeBuilder         { p.spec.LongPathAware = l; return p }
func (p *PeBuilder) SupportedOS(s *SupportedOS) *PeBuilder            { p.spec.SupportedOS = s; return p }
func (p *PeBuilder) MaxVersionTested(v string) *PeBuilder             { p.spec.MaxVersionTested = v; return p }
func (p *PeBuilder) GdiScaling(v bool) *PeBuilder                     { p.spec.GdiScaling = boolPtr(v); return p }
func (p *PeBuilder) DisableWindowFiltering(v bool) *PeBuilder         { p.spec.DisableWindowFiltering = boolPtr(v); return p }
func (p *PeBuilder) SegmentHeap(v bool) *PeBuilder                    { p.spec.SegmentHeap = boolPtr(v); return p }
func (p *PeBuilder) ActiveCodePage(acp string) *PeBuilder             { p.spec.ActiveCodePage = acp; return p }
func (p *PeBuilder) ManifestAppend(xpath, xml string) *PeBuilder {
	p.spec.CustomManifestAppends = append(p.spec.CustomManifestAppends, ManifestAppendSpec{XPath: xpath, XML: xml})
	return p
}
func (p *PeBuilder) VersionInfo(v VersionInfoSpec) *PeBuilder         { p.spec.VersionInfo = &v; return p }
func (p *PeBuilder) Icon(path string) *PeBuilder                      { p.spec.Icon = path; return p }
func (p *PeBuilder) UninstallIcon(path string) *PeBuilder             { p.spec.UninstallIcon = path; return p }
func (p *PeBuilder) ExtraIcon(id uint16, path string, langID ...uint16) *PeBuilder {
	ei := ExtraIconSpec{ResourceID: id, Path: path}
	if len(langID) > 0 {
		ei.LangID = u16Ptr(langID[0])
	}
	p.spec.ExtraIcons = append(p.spec.ExtraIcons, ei)
	return p
}
func (p *PeBuilder) Branding(b BrandingSpec) *PeBuilder               { p.spec.Branding = &b; return p }
func (p *PeBuilder) BrandingText(text string) *PeBuilder {
	if p.spec.Branding == nil {
		p.spec.Branding = &BrandingSpec{}
	}
	p.spec.Branding.Text = text
	return p
}
func (p *PeBuilder) CrcCheck(c CrcCheck) *PeBuilder                   { p.spec.CrcCheck = c; return p }
func (p *PeBuilder) AllowSkipFiles(v bool) *PeBuilder                 { p.spec.AllowSkipFiles = boolPtr(v); return p }
func (p *PeBuilder) DllCharacteristicsAdd(mask uint16) *PeBuilder     { p.spec.DllCharacteristicsAdd = mask; return p }
func (p *PeBuilder) DllCharacteristicsRemove(mask uint16) *PeBuilder  { p.spec.DllCharacteristicsRemove = mask; return p }
func (p *PeBuilder) SubsystemVersion(major, minor uint16) *PeBuilder  { v := [2]uint16{major, minor}; p.spec.SubsystemVersion = &v; return p }

// --- UpgradeBuilder ---

type UpgradeBuilder struct {
	spec UpgradeSpec
}

func (u *UpgradeBuilder) Build() UpgradeSpec                                 { return u.spec }
func (u *UpgradeBuilder) Mode(m UpgradeMode) *UpgradeBuilder                 { u.spec.Mode = m; return u }
func (u *UpgradeBuilder) OnFailure(p UpgradeFailurePolicy) *UpgradeBuilder   { u.spec.OnFailure = p; return u }
func (u *UpgradeBuilder) VerifyPublisher(v bool) *UpgradeBuilder             { u.spec.VerifyPublisher = boolPtr(v); return u }
func (u *UpgradeBuilder) AuthorizedKeys(keys ...string) *UpgradeBuilder      { u.spec.AuthorizedKeys = append(u.spec.AuthorizedKeys, keys...); return u }
func (u *UpgradeBuilder) AllowDowngrade(v bool) *UpgradeBuilder              { u.spec.AllowDowngrade = boolPtr(v); return u }
func (u *UpgradeBuilder) MinUpgradeVersion(v string) *UpgradeBuilder         { u.spec.MinUpgradeVersion = v; return u }
func (u *UpgradeBuilder) LegacyMigration(p LegacyMigrationPolicy) *UpgradeBuilder { u.spec.LegacyMigration = p; return u }
func (u *UpgradeBuilder) VerifyTarget(t string) *UpgradeBuilder              { u.spec.VerifyTarget = t; return u }
func (u *UpgradeBuilder) CloseProcesses(names ...string) *UpgradeBuilder     { u.spec.CloseProcesses = append(u.spec.CloseProcesses, names...); return u }
func (u *UpgradeBuilder) RegistryKey(root RegRoot, key string) *UpgradeBuilder { u.spec.RegistryRoot = root; u.spec.RegistryKey = key; return u }
func (u *UpgradeBuilder) FailurePrompt(msg string) *UpgradeBuilder           { u.spec.FailurePrompt = msg; return u }
func (u *UpgradeBuilder) ProcessCloseTimeoutMs(ms uint32) *UpgradeBuilder    { u.spec.ProcessCloseTimeoutMs = u32Ptr(ms); return u }

// --- ArpBuilder ---

type ArpBuilder struct {
	spec ArpSpec
}

func (a *ArpBuilder) Build() ArpSpec                                  { return a.spec }
func (a *ArpBuilder) Enabled(v bool) *ArpBuilder                      { a.spec.Enabled = boolPtr(v); return a }
func (a *ArpBuilder) RegistryKey(root RegRoot, key string) *ArpBuilder { a.spec.RegistryRoot = root; a.spec.RegistryKey = key; return a }
func (a *ArpBuilder) DisplayName(s string) *ArpBuilder                { a.spec.DisplayName = s; return a }
func (a *ArpBuilder) DisplayVersion(s string) *ArpBuilder             { a.spec.DisplayVersion = s; return a }
func (a *ArpBuilder) Publisher(s string) *ArpBuilder                  { a.spec.Publisher = s; return a }
func (a *ArpBuilder) DisplayIcon(s string) *ArpBuilder                { a.spec.DisplayIcon = s; return a }
func (a *ArpBuilder) InstallLocation(s string) *ArpBuilder            { a.spec.InstallLocation = s; return a }
func (a *ArpBuilder) UninstallString(s string) *ArpBuilder            { a.spec.UninstallString = s; return a }
func (a *ArpBuilder) QuietUninstallString(s string) *ArpBuilder       { a.spec.QuietUninstallString = s; return a }
func (a *ArpBuilder) URLInfoAbout(s string) *ArpBuilder               { a.spec.URLInfoAbout = s; return a }
func (a *ArpBuilder) HelpLink(s string) *ArpBuilder                   { a.spec.HelpLink = s; return a }
func (a *ArpBuilder) URLUpdateInfo(s string) *ArpBuilder              { a.spec.URLUpdateInfo = s; return a }
func (a *ArpBuilder) Contact(s string) *ArpBuilder                    { a.spec.Contact = s; return a }
func (a *ArpBuilder) Comments(s string) *ArpBuilder                   { a.spec.Comments = s; return a }
func (a *ArpBuilder) EstimatedSizeKb(kb uint64) *ArpBuilder           { a.spec.EstimatedSizeKb = u64Ptr(kb); return a }
func (a *ArpBuilder) NoModify(v bool) *ArpBuilder                     { a.spec.NoModify = boolPtr(v); return a }
func (a *ArpBuilder) NoRepair(v bool) *ArpBuilder                     { a.spec.NoRepair = boolPtr(v); return a }

// --- UninstallBuilder ---

type UninstallBuilder struct {
	spec  UninstallSpec
	synth *funcSynthesizer
	errs  *errSink
}

func newUninstallBuilderWithSynth(spec *UninstallSpec, synth *funcSynthesizer) *UninstallBuilder {
	var errs *errSink
	if synth != nil && synth.errs != nil {
		errs = synth.errs
	} else {
		errs = &errSink{}
	}
	if spec == nil {
		return &UninstallBuilder{spec: UninstallSpec{}, synth: synth, errs: errs}
	}
	return &UninstallBuilder{spec: *spec, synth: synth, errs: errs}
}

func (u *UninstallBuilder) Err() error                                        { return u.errs.err() }
func (u *UninstallBuilder) Build() UninstallSpec                              { return u.spec }
func (u *UninstallBuilder) Enabled(v bool) *UninstallBuilder                  { u.spec.Enabled = boolPtr(v); return u }
func (u *UninstallBuilder) AutoUninstall(v bool) *UninstallBuilder            { u.spec.AutoUninstall = boolPtr(v); return u }
func (u *UninstallBuilder) Filename(f string) *UninstallBuilder               { u.spec.Filename = f; return u }
func (u *UninstallBuilder) Payload(m UninstallerPayloadMode) *UninstallBuilder { u.spec.Payload = m; return u }
func (u *UninstallBuilder) DeleteInstallDir(v bool) *UninstallBuilder         { u.spec.DeleteInstallDir = boolPtr(v); return u }

func (u *UninstallBuilder) Steps(fn func(*ScriptBuilder)) *UninstallBuilder {
	if fn == nil {
		return u
	}
	sub := newScriptWithSynth(u.synth)
	fn(sub)
	stmts := sub.Build()
	if u.spec.Steps == nil {
		u.spec.Steps = StepsFromStmts(stmts...)
	} else if u.spec.Steps.Script != nil {
		if u.spec.Run != nil {
			u.errs.add(fmt.Errorf("rsis: cannot append statement steps when both Steps($script) and Run are already set on uninstall"))
			return u
		}
		u.spec.Run = u.spec.Steps
		u.spec.Steps = StepsFromStmts(stmts...)
	} else {
		u.spec.Steps.Stmts = append(u.spec.Steps.Stmts, stmts...)
	}
	return u
}

func (u *UninstallBuilder) RunScript(sb *ScriptBlock) *UninstallBuilder {
	if u.spec.Run != nil {
		u.errs.add(fmt.Errorf("rsis: UninstallBuilder.RunScript called twice; only one $script block is allowed per run slot"))
		return u
	}
	u.spec.Run = StepsFromScript(sb)
	return u
}

func (u *UninstallBuilder) Section(name string, fn func(*SectionBuilder)) *UninstallBuilder {
	sb := newSectionWithSynth(name, u.synth)
	if fn != nil {
		fn(sb)
	}
	u.spec.Sections = append(u.spec.Sections, sb.Build())
	return u
}

func (u *UninstallBuilder) Screen(kind PageKind, fn ...func(*ScreenBuilder)) *UninstallBuilder {
	sb := newScreenWithSynth(kind, u.synth)
	if len(fn) > 0 && fn[0] != nil {
		fn[0](sb)
	}
	u.spec.Pages = append(u.spec.Pages, sb.Build())
	return u
}

func (u *UninstallBuilder) Page(p PageSpec) *UninstallBuilder {
	u.spec.Pages = append(u.spec.Pages, p)
	return u
}

// --- LanguageBuilder ---

type LanguageBuilder struct {
	spec LanguageSpec
}

func (l *LanguageBuilder) Build() LanguageSpec                   { return l.spec }
func (l *LanguageBuilder) Name(name string) *LanguageBuilder     { l.spec.Name = name; return l }
func (l *LanguageBuilder) Font(face string, size uint32) *LanguageBuilder {
	l.spec.FontName = face
	l.spec.FontSize = u32Ptr(size)
	return l
}
func (l *LanguageBuilder) RTL(v bool) *LanguageBuilder           { l.spec.RTL = boolPtr(v); return l }
func (l *LanguageBuilder) File(path string) *LanguageBuilder     { l.spec.File = path; return l }
func (l *LanguageBuilder) String(key, value string) *LanguageBuilder {
	if l.spec.Strings == nil {
		l.spec.Strings = map[string]string{}
	}
	l.spec.Strings[key] = value
	return l
}

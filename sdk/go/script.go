package rsis

import (
	"encoding/json"
	"errors"
	"fmt"
)

type errSink struct {
	errs []error
}

func (s *errSink) add(err error) {
	if s != nil && err != nil {
		s.errs = append(s.errs, err)
	}
}

func (s *errSink) err() error {
	if s == nil || len(s.errs) == 0 {
		return nil
	}
	return errors.Join(s.errs...)
}

// Stmt represents a typed RSIS VM statement AST node.
// It serializes as an internally tagged JSON object with a "type" field.
type Stmt struct {
	Type   string
	Fields map[string]any
}

func makeStmt(typ string, fields map[string]any) Stmt {
	if fields == nil {
		fields = map[string]any{}
	}
	return Stmt{Type: typ, Fields: fields}
}

func (s Stmt) MarshalJSON() ([]byte, error) {
	if s.Type == "" {
		return nil, fmt.Errorf("rsis: Stmt has empty type")
	}
	m := make(map[string]any, len(s.Fields)+1)
	for k, v := range s.Fields {
		m[k] = v
	}
	m["type"] = s.Type
	return json.Marshal(m)
}

func (s *Stmt) UnmarshalJSON(data []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	typVal, ok := raw["type"]
	if !ok {
		return fmt.Errorf("rsis: Stmt missing \"type\" field")
	}
	typ, ok := typVal.(string)
	if !ok || typ == "" {
		return fmt.Errorf("rsis: Stmt \"type\" must be a non-empty string")
	}
	delete(raw, "type")
	*s = Stmt{Type: typ, Fields: raw}
	return nil
}

// funcSynthesizer allocates collision-free names for inline callbacks & background tasks.
type funcSynthesizer struct {
	target    *[]SpecFunction
	counters  map[string]int
	usedNames map[string]bool
	errs      *errSink
}

func newFuncSynthesizer(target *[]SpecFunction) *funcSynthesizer {
	return newFuncSynthesizerWithErrs(target, &errSink{})
}

func newFuncSynthesizerWithErrs(target *[]SpecFunction, errs *errSink) *funcSynthesizer {
	if errs == nil {
		errs = &errSink{}
	}
	return &funcSynthesizer{
		target:    target,
		counters:  map[string]int{},
		usedNames: map[string]bool{},
		errs:      errs,
	}
}

func foldASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func (fs *funcSynthesizer) reserve(name string) {
	if fs != nil && name != "" {
		fs.usedNames[foldASCII(name)] = true
	}
}

func (fs *funcSynthesizer) reserveUser(name string) {
	if fs == nil || name == "" {
		return
	}
	key := foldASCII(name)
	if fs.usedNames[key] || fs.existsInTarget(name) {
		fs.errs.add(fmt.Errorf("rsis: duplicate function name %q (function names are ASCII case-insensitive)", name))
		return
	}
	fs.usedNames[key] = true
}

func (fs *funcSynthesizer) nextName(prefix string) string {
	for {
		fs.counters[prefix]++
		candidate := fmt.Sprintf("__rsis_%s_%d", prefix, fs.counters[prefix])
		key := foldASCII(candidate)
		if !fs.usedNames[key] && !fs.existsInTarget(candidate) {
			fs.usedNames[key] = true
			return candidate
		}
	}
}

func (fs *funcSynthesizer) existsInTarget(name string) bool {
	if fs.target == nil {
		return false
	}
	key := foldASCII(name)
	for _, fn := range *fs.target {
		if foldASCII(fn.Name) == key {
			return true
		}
	}
	return false
}

func (fs *funcSynthesizer) addFunc(prefix string, params []string, body *StepList) string {
	name := fs.nextName(prefix)
	if fs.target != nil {
		*fs.target = append(*fs.target, SpecFunction{
			Name:   name,
			Params: params,
			Body:   body,
		})
	}
	return name
}

// ScriptBuilder fluently constructs VM statement lists covering every Stmt variant.
type ScriptBuilder struct {
	stmts    []Stmt
	synth    *funcSynthesizer
	localFns []SpecFunction
	errs     *errSink
}

// NewScript creates a standalone ScriptBuilder.
func NewScript() *ScriptBuilder {
	return &ScriptBuilder{stmts: []Stmt{}, errs: &errSink{}}
}

func newScriptWithSynth(synth *funcSynthesizer) *ScriptBuilder {
	var errs *errSink
	if synth != nil && synth.errs != nil {
		errs = synth.errs
	} else {
		errs = &errSink{}
	}
	return &ScriptBuilder{stmts: []Stmt{}, synth: synth, errs: errs}
}

func (b *ScriptBuilder) ensureSynth() *funcSynthesizer {
	if b.synth == nil {
		b.synth = newFuncSynthesizerWithErrs(&b.localFns, b.errs)
	}
	return b.synth
}

func (b *ScriptBuilder) recordErr(err error) {
	if b.errs == nil {
		b.errs = &errSink{}
	}
	b.errs.add(err)
}

// Err returns any accumulated sticky builder errors (e.g. non-finite canvas floats).
func (b *ScriptBuilder) Err() error {
	return b.errs.err()
}

// Build returns a copy of the accumulated statements.
func (b *ScriptBuilder) Build() []Stmt {
	out := make([]Stmt, len(b.stmts))
	copy(out, b.stmts)
	return out
}

// SynthesizedFunctions returns any helper functions synthesized when used standalone.
func (b *ScriptBuilder) SynthesizedFunctions() []SpecFunction {
	out := make([]SpecFunction, len(b.localFns))
	copy(out, b.localFns)
	return out
}

// Emit appends one or more raw Stmt nodes.
func (b *ScriptBuilder) Emit(stmts ...Stmt) *ScriptBuilder {
	b.stmts = append(b.stmts, stmts...)
	return b
}

// --- Variables & Control Flow ---

func (b *ScriptBuilder) Let(name string, value Expr) *ScriptBuilder {
	return b.Emit(makeStmt("let", map[string]any{"name": name, "value": value}))
}

func (b *ScriptBuilder) Set(name string, value Expr) *ScriptBuilder {
	return b.Emit(makeStmt("set", map[string]any{"name": name, "value": value}))
}

func (b *ScriptBuilder) ExprStmt(expr Expr) *ScriptBuilder {
	return b.Emit(makeStmt("expr", map[string]any{"expr": expr}))
}

func (b *ScriptBuilder) child(fn func(*ScriptBuilder)) []Stmt {
	if fn == nil {
		return []Stmt{}
	}
	sub := newScriptWithSynth(b.ensureSynth())
	fn(sub)
	return sub.Build()
}

func (b *ScriptBuilder) If(cond Expr, thenFn func(*ScriptBuilder)) *ScriptBuilder {
	return b.IfElse(cond, thenFn, nil)
}

func (b *ScriptBuilder) IfElse(cond Expr, thenFn, elseFn func(*ScriptBuilder)) *ScriptBuilder {
	thenBody := b.child(thenFn)
	elseBody := b.child(elseFn)
	return b.Emit(makeStmt("if", map[string]any{
		"cond":     cond,
		"thenBody": thenBody,
		"elseBody": elseBody,
	}))
}

func (b *ScriptBuilder) ForEach(itemVar string, iterable Expr, bodyFn func(*ScriptBuilder)) *ScriptBuilder {
	return b.Emit(makeStmt("forEach", map[string]any{
		"itemVar":  itemVar,
		"iterable": iterable,
		"body":     b.child(bodyFn),
	}))
}

func (b *ScriptBuilder) While(cond Expr, bodyFn func(*ScriptBuilder)) *ScriptBuilder {
	return b.Emit(makeStmt("while", map[string]any{
		"cond": cond,
		"body": b.child(bodyFn),
	}))
}

func (b *ScriptBuilder) TryCatch(tryFn func(*ScriptBuilder), catchVar string, catchFn func(*ScriptBuilder)) *ScriptBuilder {
	fields := map[string]any{
		"tryBody":   b.child(tryFn),
		"catchBody": b.child(catchFn),
	}
	if catchVar != "" {
		fields["catchVar"] = catchVar
	}
	return b.Emit(makeStmt("try", fields))
}

func (b *ScriptBuilder) Throw(value Expr) *ScriptBuilder {
	return b.Emit(makeStmt("throw", map[string]any{"value": value}))
}

func (b *ScriptBuilder) Return(value ...Expr) *ScriptBuilder {
	fields := map[string]any{}
	if len(value) > 0 {
		fields["value"] = value[0]
	}
	return b.Emit(makeStmt("return", fields))
}

func (b *ScriptBuilder) Break() *ScriptBuilder {
	return b.Emit(makeStmt("break", nil))
}

func (b *ScriptBuilder) Continue() *ScriptBuilder {
	return b.Emit(makeStmt("continue", nil))
}

// --- Files & Directories ---

func (b *ScriptBuilder) SetOutDir(path Expr) *ScriptBuilder {
	return b.Emit(makeStmt("setOutDir", map[string]any{"path": path}))
}

func (b *ScriptBuilder) CreateDir(path Expr) *ScriptBuilder {
	return b.Emit(makeStmt("createDir", map[string]any{"path": path}))
}

// ExtractFileOptions controls optional flags on ExtractFile.
type ExtractFileOptions struct {
	Overwrite  OverwriteMode
	Reserve    bool
	NoCompress bool
}

func (b *ScriptBuilder) ExtractFile(source string, dest Expr, opts ...ExtractFileOptions) *ScriptBuilder {
	ow := OverwriteOn
	var reserve, noCompress bool
	if len(opts) > 0 {
		if opts[0].Overwrite != "" {
			ow = opts[0].Overwrite
		}
		reserve = opts[0].Reserve
		noCompress = opts[0].NoCompress
	}
	return b.Emit(makeStmt("extractFile", map[string]any{
		"source":     source,
		"dest":       dest,
		"overwrite":  ow,
		"reserve":    reserve,
		"noCompress": noCompress,
	}))
}

func (b *ScriptBuilder) DeleteFile(path Expr, rebootOK ...bool) *ScriptBuilder {
	r := false
	if len(rebootOK) > 0 {
		r = rebootOK[0]
	}
	return b.Emit(makeStmt("deleteFile", map[string]any{"path": path, "rebootOk": r}))
}

func (b *ScriptBuilder) RmDir(path Expr, recursive bool, rebootOK ...bool) *ScriptBuilder {
	r := false
	if len(rebootOK) > 0 {
		r = rebootOK[0]
	}
	return b.Emit(makeStmt("rmDir", map[string]any{
		"path":      path,
		"recursive": recursive,
		"rebootOk":  r,
	}))
}

func (b *ScriptBuilder) Rename(source, dest Expr, rebootOK ...bool) *ScriptBuilder {
	r := false
	if len(rebootOK) > 0 {
		r = rebootOK[0]
	}
	return b.Emit(makeStmt("rename", map[string]any{
		"source":   source,
		"dest":     dest,
		"rebootOk": r,
	}))
}

func (b *ScriptBuilder) CopyFiles(source, dest Expr, silent bool, filesOnly bool) *ScriptBuilder {
	return b.Emit(makeStmt("copyFiles", map[string]any{
		"source":    source,
		"dest":      dest,
		"silent":    silent,
		"filesOnly": filesOnly,
	}))
}

func (b *ScriptBuilder) SetFileAttributes(path Expr, attributes uint32) *ScriptBuilder {
	return b.Emit(makeStmt("setFileAttributes", map[string]any{
		"path":       path,
		"attributes": attributes,
	}))
}

func (b *ScriptBuilder) WriteTextFile(path, content Expr) *ScriptBuilder {
	return b.Emit(makeStmt("writeTextFile", map[string]any{
		"path":    path,
		"content": content,
	}))
}

// --- Registry ---

func (b *ScriptBuilder) RegWrite(root RegRoot, subkey, name Expr, kind RegValueKind, value Expr) *ScriptBuilder {
	return b.Emit(makeStmt("regWrite", map[string]any{
		"root":   root,
		"subkey": subkey,
		"name":   name,
		"kind":   kind,
		"value":  value,
	}))
}

func (b *ScriptBuilder) RegDeleteValue(root RegRoot, subkey, name Expr) *ScriptBuilder {
	return b.Emit(makeStmt("regDeleteValue", map[string]any{
		"root":   root,
		"subkey": subkey,
		"name":   name,
	}))
}

func (b *ScriptBuilder) RegDeleteKey(root RegRoot, subkey Expr, onlyIfEmpty bool) *ScriptBuilder {
	return b.Emit(makeStmt("regDeleteKey", map[string]any{
		"root":        root,
		"subkey":      subkey,
		"onlyIfEmpty": onlyIfEmpty,
	}))
}

// --- INI ---

func (b *ScriptBuilder) IniWrite(file, section, key, value Expr) *ScriptBuilder {
	return b.Emit(makeStmt("iniWrite", map[string]any{
		"file":    file,
		"section": section,
		"key":     key,
		"value":   value,
	}))
}

func (b *ScriptBuilder) IniDeleteKey(file, section, key Expr) *ScriptBuilder {
	return b.Emit(makeStmt("iniDeleteKey", map[string]any{
		"file":    file,
		"section": section,
		"key":     key,
	}))
}

func (b *ScriptBuilder) IniDeleteSection(file, section Expr) *ScriptBuilder {
	return b.Emit(makeStmt("iniDeleteSection", map[string]any{
		"file":    file,
		"section": section,
	}))
}

func (b *ScriptBuilder) IniFlush(file Expr) *ScriptBuilder {
	return b.Emit(makeStmt("iniFlush", map[string]any{"file": file}))
}

// --- Shortcuts & Environment Variables ---

func (b *ScriptBuilder) CreateShortcut(shortcut ShortcutSpec) *ScriptBuilder {
	return b.Emit(makeStmt("createShortcut", map[string]any{"shortcut": shortcut}))
}

func (b *ScriptBuilder) EnvSet(scope EnvScope, name, value Expr) *ScriptBuilder {
	return b.Emit(makeStmt("envSet", map[string]any{
		"scope": scope,
		"name":  name,
		"value": value,
	}))
}

func (b *ScriptBuilder) EnvDelete(scope EnvScope, name Expr) *ScriptBuilder {
	return b.Emit(makeStmt("envDelete", map[string]any{
		"scope": scope,
		"name":  name,
	}))
}

func (b *ScriptBuilder) EnvPathAdd(scope EnvScope, dir Expr, prepend ...bool) *ScriptBuilder {
	p := false
	if len(prepend) > 0 {
		p = prepend[0]
	}
	return b.Emit(makeStmt("envPathAdd", map[string]any{
		"scope":   scope,
		"dir":     dir,
		"prepend": p,
	}))
}

func (b *ScriptBuilder) EnvPathRemove(scope EnvScope, dir Expr) *ScriptBuilder {
	return b.Emit(makeStmt("envPathRemove", map[string]any{
		"scope": scope,
		"dir":   dir,
	}))
}

// --- Process Execution & System ---

func (b *ScriptBuilder) Exec(command Expr, wait bool, exitCodeVar ...string) *ScriptBuilder {
	fields := map[string]any{
		"command": command,
		"wait":    wait,
	}
	if len(exitCodeVar) > 0 && exitCodeVar[0] != "" {
		fields["exitCodeVar"] = exitCodeVar[0]
	}
	return b.Emit(makeStmt("exec", fields))
}

// ShellExecOptions configures optional ShellExecWith arguments ergonomically.
type ShellExecOptions struct {
	Params  *Expr
	ShowCmd ShowWindowCmd
	Wait    bool
}

// ShellExecWith invokes ShellExecute using an ergonomic options struct.
func (b *ScriptBuilder) ShellExecWith(verb, file Expr, opts ...ShellExecOptions) *ScriptBuilder {
	var o ShellExecOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	return b.ShellExec(verb, file, o.Params, o.ShowCmd, o.Wait)
}

func (b *ScriptBuilder) ShellExec(verb, file Expr, params *Expr, showCmd ShowWindowCmd, wait bool) *ScriptBuilder {
	if showCmd == "" {
		showCmd = SWShowNormal
	}
	fields := map[string]any{
		"verb":    verb,
		"file":    file,
		"showCmd": showCmd,
		"wait":    wait,
	}
	if params != nil {
		fields["params"] = *params
	}
	return b.Emit(makeStmt("shellExec", fields))
}

func (b *ScriptBuilder) ProcessKill(name Expr) *ScriptBuilder {
	return b.Emit(makeStmt("processKill", map[string]any{"name": name}))
}

func (b *ScriptBuilder) RegDll(path Expr, unregister bool) *ScriptBuilder {
	return b.Emit(makeStmt("regDll", map[string]any{
		"path":       path,
		"unregister": unregister,
	}))
}

func (b *ScriptBuilder) Sleep(ms Expr) *ScriptBuilder {
	return b.Emit(makeStmt("sleep", map[string]any{"ms": ms}))
}

// --- UI, Wizard & Messaging ---

func (b *ScriptBuilder) DetailPrint(text Expr) *ScriptBuilder {
	return b.Emit(makeStmt("detailPrint", map[string]any{"text": text}))
}

// MessageBoxOptions configures optional silent default and result variable capture.
type MessageBoxOptions struct {
	SilentDefault *int32
	ResultVar     string
}

func (b *ScriptBuilder) MessageBox(flags uint32, text Expr, opts ...MessageBoxOptions) *ScriptBuilder {
	fields := map[string]any{
		"flags": flags,
		"text":  text,
	}
	if len(opts) > 0 {
		if opts[0].SilentDefault != nil {
			fields["silentDefault"] = *opts[0].SilentDefault
		}
		if opts[0].ResultVar != "" {
			fields["resultVar"] = opts[0].ResultVar
		}
	}
	return b.Emit(makeStmt("messageBox", fields))
}

func (b *ScriptBuilder) UISetControl(id, value Expr) *ScriptBuilder {
	return b.Emit(makeStmt("uiSetControl", map[string]any{"id": id, "value": value}))
}

func (b *ScriptBuilder) UISetNextEnabled(enabled Expr) *ScriptBuilder {
	return b.Emit(makeStmt("uiSetNextEnabled", map[string]any{"enabled": enabled}))
}

func (b *ScriptBuilder) UISetHeader(title, subtitle Expr) *ScriptBuilder {
	return b.Emit(makeStmt("uiSetHeader", map[string]any{"title": title, "subtitle": subtitle}))
}

func (b *ScriptBuilder) UIControlState(target Expr, action uint8, args []Expr, resultVar string) *ScriptBuilder {
	if args == nil {
		args = []Expr{}
	}
	fields := map[string]any{
		"target": target,
		"action": action,
		"args":   args,
	}
	if resultVar != "" {
		fields["resultVar"] = resultVar
	}
	return b.Emit(makeStmt("uiControlState", fields))
}

// UiControlState action helpers (0..=15).
func (b *ScriptBuilder) UISetEnabled(target, enabled Expr) *ScriptBuilder {
	return b.UIControlState(target, UIActionSetEnabled, []Expr{enabled}, "")
}

func (b *ScriptBuilder) UISetVisible(target, visible Expr) *ScriptBuilder {
	return b.UIControlState(target, UIActionSetVisible, []Expr{visible}, "")
}

func (b *ScriptBuilder) UIGetState(target Expr, resultVar string) *ScriptBuilder {
	return b.UIControlState(target, UIActionGetState, nil, resultVar)
}

func (b *ScriptBuilder) UISetState(target, checked Expr) *ScriptBuilder {
	return b.UIControlState(target, UIActionSetState, []Expr{checked}, "")
}

func (b *ScriptBuilder) UISetColors(target, fgRGB, bgRGB Expr) *ScriptBuilder {
	return b.UIControlState(target, UIActionSetColors, []Expr{fgRGB, bgRGB}, "")
}

func (b *ScriptBuilder) UISetFont(target, face, sizePt, weight Expr) *ScriptBuilder {
	return b.UIControlState(target, UIActionSetFont, []Expr{face, sizePt, weight}, "")
}

func (b *ScriptBuilder) UIAddItem(target, text Expr) *ScriptBuilder {
	return b.UIControlState(target, UIActionAddItem, []Expr{text}, "")
}

func (b *ScriptBuilder) UIGetSelection(target Expr, resultVar string) *ScriptBuilder {
	return b.UIControlState(target, UIActionGetSelection, nil, resultVar)
}

func (b *ScriptBuilder) UISetImage(target, resourceOrPath Expr) *ScriptBuilder {
	return b.UIControlState(target, UIActionSetImage, []Expr{resourceOrPath}, "")
}

func (b *ScriptBuilder) UIGetText(target Expr, resultVar string) *ScriptBuilder {
	return b.UIControlState(target, UIActionGetText, nil, resultVar)
}

func (b *ScriptBuilder) UISetText(target, text Expr) *ScriptBuilder {
	return b.UIControlState(target, UIActionSetText, []Expr{text}, "")
}

func (b *ScriptBuilder) UISetBounds(target, x, y, w, h, rawPx Expr) *ScriptBuilder {
	return b.UIControlState(target, UIActionSetBounds, []Expr{x, y, w, h, rawPx}, "")
}

func (b *ScriptBuilder) UISetPlaceholder(target, text Expr) *ScriptBuilder {
	return b.UIControlState(target, UIActionSetPlaceholder, []Expr{text}, "")
}

func (b *ScriptBuilder) UISetProgress(target, value Expr, max ...Expr) *ScriptBuilder {
	args := []Expr{value}
	if len(max) > 0 {
		args = append(args, max[0])
	}
	return b.UIControlState(target, UIActionSetProgress, args, "")
}

func (b *ScriptBuilder) UISetMarquee(target, enabled Expr, speedMs ...Expr) *ScriptBuilder {
	speed := Int(30)
	if len(speedMs) > 0 {
		speed = speedMs[0]
	}
	return b.UIControlState(target, UIActionSetMarquee, []Expr{enabled, speed}, "")
}

func (b *ScriptBuilder) UISetTooltip(target, text Expr) *ScriptBuilder {
	return b.UIControlState(target, UIActionSetTooltip, []Expr{text}, "")
}

// UIWizardButton manipulates Next (0), Back (1), or Cancel (2) wizard buttons.
func (b *ScriptBuilder) UIWizardButton(which, action uint8, value Expr) *ScriptBuilder {
	return b.Emit(makeStmt("uiWizardButton", map[string]any{
		"which":  which,
		"action": action,
		"value":  value,
	}))
}

func (b *ScriptBuilder) UISetNextVisible(visible Expr) *ScriptBuilder {
	return b.UIWizardButton(UIButtonNext, UIButtonActionVisible, visible)
}

func (b *ScriptBuilder) UISetNextText(text Expr) *ScriptBuilder {
	return b.UIWizardButton(UIButtonNext, UIButtonActionText, text)
}

func (b *ScriptBuilder) UISetBackEnabled(enabled Expr) *ScriptBuilder {
	return b.UIWizardButton(UIButtonBack, UIButtonActionEnabled, enabled)
}

func (b *ScriptBuilder) UISetBackVisible(visible Expr) *ScriptBuilder {
	return b.UIWizardButton(UIButtonBack, UIButtonActionVisible, visible)
}

func (b *ScriptBuilder) UISetBackText(text Expr) *ScriptBuilder {
	return b.UIWizardButton(UIButtonBack, UIButtonActionText, text)
}

func (b *ScriptBuilder) UISetCancelEnabled(enabled Expr) *ScriptBuilder {
	return b.UIWizardButton(UIButtonCancel, UIButtonActionEnabled, enabled)
}

func (b *ScriptBuilder) UISetCancelVisible(visible Expr) *ScriptBuilder {
	return b.UIWizardButton(UIButtonCancel, UIButtonActionVisible, visible)
}

func (b *ScriptBuilder) UISetCancelText(text Expr) *ScriptBuilder {
	return b.UIWizardButton(UIButtonCancel, UIButtonActionText, text)
}

// UISetTheme updates the window theme at runtime. Use ThemeUnchanged ("") and
// AccentUnchanged (-2) / AccentSystem (-1) sentinels from PROTOCOL.md Section 7.
func (b *ScriptBuilder) UISetTheme(colorScheme, backdrop, corner Expr, accentColor Expr) *ScriptBuilder {
	return b.Emit(makeStmt("uiSetTheme", map[string]any{
		"colorScheme": colorScheme,
		"backdrop":    backdrop,
		"corner":      corner,
		"accentColor": accentColor,
	}))
}

func (b *ScriptBuilder) UISendMessage(target, msg, wParam, lParam Expr, resultVar ...string) *ScriptBuilder {
	fields := map[string]any{
		"target": target,
		"msg":    msg,
		"wParam": wParam,
		"lParam": lParam,
	}
	if len(resultVar) > 0 && resultVar[0] != "" {
		fields["resultVar"] = resultVar[0]
	}
	return b.Emit(makeStmt("uiSendMessage", fields))
}

// UIRunAsync dispatches existing named VM functions asynchronously.
func (b *ScriptBuilder) UIRunAsync(taskFunc string, onDoneFunc ...string) *ScriptBuilder {
	fields := map[string]any{
		"taskFunc": taskFunc,
	}
	if len(onDoneFunc) > 0 && onDoneFunc[0] != "" {
		fields["onDoneFunc"] = onDoneFunc[0]
	}
	return b.Emit(makeStmt("uiRunAsync", fields))
}

// UIRunBackground synthesizes collision-free VM functions for taskFn and optional onDoneFn
// and emits a uiRunAsync statement invoking them.
func (b *ScriptBuilder) UIRunBackground(taskFn func(*ScriptBuilder), onDoneFn ...func(*ScriptBuilder)) *ScriptBuilder {
	synth := b.ensureSynth()
	taskSub := newScriptWithSynth(synth)
	if taskFn != nil {
		taskFn(taskSub)
	}
	taskName := synth.addFunc("bg_task", nil, StepsFromStmts(taskSub.Build()...))

	var doneName string
	if len(onDoneFn) > 0 && onDoneFn[0] != nil {
		doneSub := newScriptWithSynth(synth)
		onDoneFn[0](doneSub)
		doneName = synth.addFunc("bg_done", nil, StepsFromStmts(doneSub.Build()...))
	}
	return b.UIRunAsync(taskName, doneName)
}

func (b *ScriptBuilder) SetBrandingText(text Expr) *ScriptBuilder {
	return b.Emit(makeStmt("setBrandingText", map[string]any{"text": text}))
}

func (b *ScriptBuilder) SetWindowTitle(title Expr) *ScriptBuilder {
	return b.Emit(makeStmt("setWindowTitle", map[string]any{"title": title}))
}

// --- Direct2D Canvas ---

// Canvas emits Direct2D drawing commands targeting a canvas control ID expression
// (for example Str("hero_canvas")). Do not pass UIGetControl(...), which evaluates
// to the control's text value rather than its ID. Prefer CanvasID for static IDs.
func (b *ScriptBuilder) Canvas(target Expr, fn func(*CanvasBuilder)) *ScriptBuilder {
	cb := &CanvasBuilder{script: b, target: target}
	if fn != nil {
		fn(cb)
	}
	return b
}

// CanvasID emits Direct2D drawing commands targeting the canvas control with the
// given ID string.
func (b *ScriptBuilder) CanvasID(controlID string, fn func(*CanvasBuilder)) *ScriptBuilder {
	return b.Canvas(Str(controlID), fn)
}

// CanvasBuilder encodes all 10 Direct2D UiCanvas ops (0..=9), honoring the float-as-string rule.
type CanvasBuilder struct {
	script *ScriptBuilder
	target Expr
}

func (c *CanvasBuilder) floatArg(f float64) Expr {
	e, err := TryFloatExpr(f)
	if err != nil {
		c.script.recordErr(err)
		return Expr{err: err}
	}
	return e
}

// RawOp appends an arbitrary uiCanvas opcode with raw Expr arguments.
func (c *CanvasBuilder) RawOp(op uint8, args ...Expr) *CanvasBuilder {
	if args == nil {
		args = []Expr{}
	}
	for _, a := range args {
		if a.err != nil {
			c.script.recordErr(a.err)
		}
	}
	c.script.Emit(makeStmt("uiCanvas", map[string]any{
		"target": c.target,
		"op":     op,
		"args":   args,
	}))
	return c
}

// Clear (op 0): [color, alpha]
func (c *CanvasBuilder) Clear(color uint32, alpha float64) *CanvasBuilder {
	return c.RawOp(CanvasOpClear, Int(int64(color)), c.floatArg(alpha))
}

func (c *CanvasBuilder) ClearExpr(color, alpha Expr) *CanvasBuilder {
	return c.RawOp(CanvasOpClear, color, alpha)
}

// FillRect (op 1): [x, y, w, h, color, radius, alpha]
func (c *CanvasBuilder) FillRect(x, y, w, h float64, color uint32, radius, alpha float64) *CanvasBuilder {
	return c.RawOp(CanvasOpFillRect,
		c.floatArg(x), c.floatArg(y), c.floatArg(w), c.floatArg(h),
		Int(int64(color)), c.floatArg(radius), c.floatArg(alpha),
	)
}

func (c *CanvasBuilder) FillRectExpr(x, y, w, h, color, radius, alpha Expr) *CanvasBuilder {
	return c.RawOp(CanvasOpFillRect, x, y, w, h, color, radius, alpha)
}

// StrokeRect (op 2): [x, y, w, h, color, strokeWidth, radius, alpha]
func (c *CanvasBuilder) StrokeRect(x, y, w, h float64, color uint32, strokeWidth, radius, alpha float64) *CanvasBuilder {
	return c.RawOp(CanvasOpStrokeRect,
		c.floatArg(x), c.floatArg(y), c.floatArg(w), c.floatArg(h),
		Int(int64(color)), c.floatArg(strokeWidth), c.floatArg(radius), c.floatArg(alpha),
	)
}

func (c *CanvasBuilder) StrokeRectExpr(x, y, w, h, color, strokeWidth, radius, alpha Expr) *CanvasBuilder {
	return c.RawOp(CanvasOpStrokeRect, x, y, w, h, color, strokeWidth, radius, alpha)
}

// FillGradient (op 3): [x, y, w, h, fromColor, toColor, angleDeg, radius]
func (c *CanvasBuilder) FillGradient(x, y, w, h float64, fromColor, toColor uint32, angleDeg, radius float64) *CanvasBuilder {
	return c.RawOp(CanvasOpFillGradient,
		c.floatArg(x), c.floatArg(y), c.floatArg(w), c.floatArg(h),
		Int(int64(fromColor)), Int(int64(toColor)),
		c.floatArg(angleDeg), c.floatArg(radius),
	)
}

func (c *CanvasBuilder) FillGradientExpr(x, y, w, h, fromColor, toColor, angleDeg, radius Expr) *CanvasBuilder {
	return c.RawOp(CanvasOpFillGradient, x, y, w, h, fromColor, toColor, angleDeg, radius)
}

// FillCircle (op 4): [cx, cy, r, color, alpha]
func (c *CanvasBuilder) FillCircle(cx, cy, r float64, color uint32, alpha float64) *CanvasBuilder {
	return c.RawOp(CanvasOpFillCircle,
		c.floatArg(cx), c.floatArg(cy), c.floatArg(r),
		Int(int64(color)), c.floatArg(alpha),
	)
}

func (c *CanvasBuilder) FillCircleExpr(cx, cy, r, color, alpha Expr) *CanvasBuilder {
	return c.RawOp(CanvasOpFillCircle, cx, cy, r, color, alpha)
}

// StrokeCircle (op 5): [cx, cy, r, color, strokeWidth, alpha]
func (c *CanvasBuilder) StrokeCircle(cx, cy, r float64, color uint32, strokeWidth, alpha float64) *CanvasBuilder {
	return c.RawOp(CanvasOpStrokeCircle,
		c.floatArg(cx), c.floatArg(cy), c.floatArg(r),
		Int(int64(color)), c.floatArg(strokeWidth), c.floatArg(alpha),
	)
}

func (c *CanvasBuilder) StrokeCircleExpr(cx, cy, r, color, strokeWidth, alpha Expr) *CanvasBuilder {
	return c.RawOp(CanvasOpStrokeCircle, cx, cy, r, color, strokeWidth, alpha)
}

// DrawLine (op 6): [x1, y1, x2, y2, color, strokeWidth, alpha]
func (c *CanvasBuilder) DrawLine(x1, y1, x2, y2 float64, color uint32, strokeWidth, alpha float64) *CanvasBuilder {
	return c.RawOp(CanvasOpDrawLine,
		c.floatArg(x1), c.floatArg(y1), c.floatArg(x2), c.floatArg(y2),
		Int(int64(color)), c.floatArg(strokeWidth), c.floatArg(alpha),
	)
}

func (c *CanvasBuilder) DrawLineExpr(x1, y1, x2, y2, color, strokeWidth, alpha Expr) *CanvasBuilder {
	return c.RawOp(CanvasOpDrawLine, x1, y1, x2, y2, color, strokeWidth, alpha)
}

// DrawTextOptions configures optional typography parameters for DrawTextStyled.
type DrawTextOptions struct {
	FontSize float64
	Bold     bool
	FontName string
	Align    string
}

// DrawTextStyled (op 7) draws text using ergonomic defaultable options.
func (c *CanvasBuilder) DrawTextStyled(text string, x, y, w, h float64, color uint32, opts ...DrawTextOptions) *CanvasBuilder {
	o := DrawTextOptions{FontSize: 14, FontName: "Segoe UI", Align: "left"}
	if len(opts) > 0 {
		if opts[0].FontSize != 0 {
			o.FontSize = opts[0].FontSize
		}
		o.Bold = opts[0].Bold
		if opts[0].FontName != "" {
			o.FontName = opts[0].FontName
		}
		if opts[0].Align != "" {
			o.Align = opts[0].Align
		}
	}
	return c.DrawText(text, x, y, w, h, color, o.FontSize, o.Bold, o.FontName, o.Align)
}

// DrawText (op 7): [text, x, y, w, h, color, fontSize, bold, fontName, align]
func (c *CanvasBuilder) DrawText(text string, x, y, w, h float64, color uint32, fontSize float64, bold bool, fontName, align string) *CanvasBuilder {
	if fontName == "" {
		fontName = "Segoe UI"
	}
	if align == "" {
		align = "left"
	}
	return c.RawOp(CanvasOpDrawText,
		Str(text),
		c.floatArg(x), c.floatArg(y), c.floatArg(w), c.floatArg(h),
		Int(int64(color)), c.floatArg(fontSize), Bool(bold),
		Str(fontName), Str(align),
	)
}

func (c *CanvasBuilder) DrawTextExpr(text, x, y, w, h, color, fontSize, bold, fontName, align Expr) *CanvasBuilder {
	return c.RawOp(CanvasOpDrawText, text, x, y, w, h, color, fontSize, bold, fontName, align)
}

// DrawImage (op 8): [src, x, y, w, h, opacity]
func (c *CanvasBuilder) DrawImage(src string, x, y, w, h, opacity float64) *CanvasBuilder {
	return c.RawOp(CanvasOpDrawImage,
		Str(src), c.floatArg(x), c.floatArg(y), c.floatArg(w), c.floatArg(h), c.floatArg(opacity),
	)
}

func (c *CanvasBuilder) DrawImageExpr(src, x, y, w, h, opacity Expr) *CanvasBuilder {
	return c.RawOp(CanvasOpDrawImage, src, x, y, w, h, opacity)
}

// Flush (op 9): []
func (c *CanvasBuilder) Flush() *CanvasBuilder {
	return c.RawOp(CanvasOpFlush)
}

// --- Plugin Operations: NsDialogs, StartMenu, LangDialog, UserInfo ---

func (b *ScriptBuilder) NsDialog(op NsDialogOp, args []Expr, resultVar string) *ScriptBuilder {
	if args == nil {
		args = []Expr{}
	}
	fields := map[string]any{
		"dialogOp": op,
		"args":     args,
	}
	if resultVar != "" {
		fields["resultVar"] = resultVar
	}
	return b.Emit(makeStmt("nsDialog", fields))
}

func (b *ScriptBuilder) NsDialogCreate(dlgID Expr, resultVar string) *ScriptBuilder {
	return b.NsDialog(NsDialogCreate, []Expr{dlgID}, resultVar)
}

func (b *ScriptBuilder) NsDialogCreateControl(args []Expr, resultVar string) *ScriptBuilder {
	return b.NsDialog(NsDialogCreateControl, args, resultVar)
}

func (b *ScriptBuilder) NsDialogSetRTL(rtl Expr) *ScriptBuilder {
	return b.NsDialog(NsDialogSetRTL, []Expr{rtl}, "")
}

func (b *ScriptBuilder) NsDialogShow() *ScriptBuilder {
	return b.NsDialog(NsDialogShow, nil, "")
}

func (b *ScriptBuilder) NsDialogOnClick(ctrl Expr, funcName string) *ScriptBuilder {
	return b.NsDialog(NsDialogOnClick, []Expr{ctrl, Str(funcName)}, "")
}

func (b *ScriptBuilder) NsDialogOnChange(ctrl Expr, funcName string) *ScriptBuilder {
	return b.NsDialog(NsDialogOnChange, []Expr{ctrl, Str(funcName)}, "")
}

func (b *ScriptBuilder) NsDialogOnNotify(ctrl Expr, funcName string) *ScriptBuilder {
	return b.NsDialog(NsDialogOnNotify, []Expr{ctrl, Str(funcName)}, "")
}

func (b *ScriptBuilder) NsDialogOnBack(funcName string) *ScriptBuilder {
	return b.NsDialog(NsDialogOnBack, []Expr{Str(funcName)}, "")
}

func (b *ScriptBuilder) NsDialogSetUserData(ctrl, data Expr) *ScriptBuilder {
	return b.NsDialog(NsDialogSetUserData, []Expr{ctrl, data}, "")
}

func (b *ScriptBuilder) NsDialogGetUserData(ctrl Expr, resultVar string) *ScriptBuilder {
	return b.NsDialog(NsDialogGetUserData, []Expr{ctrl}, resultVar)
}

func (b *ScriptBuilder) NsDialogCreateTimer(funcName string, intervalMs Expr) *ScriptBuilder {
	return b.NsDialog(NsDialogCreateTimer, []Expr{Str(funcName), intervalMs}, "")
}

func (b *ScriptBuilder) NsDialogKillTimer(funcName string) *ScriptBuilder {
	return b.NsDialog(NsDialogKillTimer, []Expr{Str(funcName)}, "")
}

func (b *ScriptBuilder) NsDialogSelectFile(mode, initial, filter Expr, resultVar string) *ScriptBuilder {
	return b.NsDialog(NsDialogSelectFileDialog, []Expr{mode, initial, filter}, resultVar)
}

func (b *ScriptBuilder) NsDialogSelectFolder(title, initial Expr, resultVar string) *ScriptBuilder {
	return b.NsDialog(NsDialogSelectFolderDialog, []Expr{title, initial}, resultVar)
}

func (b *ScriptBuilder) StartMenu(op StartMenuOp, args []Expr, resultVar string) *ScriptBuilder {
	if args == nil {
		args = []Expr{}
	}
	fields := map[string]any{
		"menuOp": op,
		"args":   args,
	}
	if resultVar != "" {
		fields["resultVar"] = resultVar
	}
	return b.Emit(makeStmt("startMenu", fields))
}

func (b *ScriptBuilder) StartMenuInit(args ...Expr) *ScriptBuilder {
	return b.StartMenu(StartMenuInit, args, "")
}

func (b *ScriptBuilder) StartMenuShow(resultVar string) *ScriptBuilder {
	return b.StartMenu(StartMenuShow, nil, resultVar)
}

func (b *ScriptBuilder) LangDialog(args []Expr, resultVar string) *ScriptBuilder {
	if args == nil {
		args = []Expr{}
	}
	fields := map[string]any{"args": args}
	if resultVar != "" {
		fields["resultVar"] = resultVar
	}
	return b.Emit(makeStmt("langDialog", fields))
}

func (b *ScriptBuilder) UserInfo(op UserInfoOp, resultVar string) *ScriptBuilder {
	fields := map[string]any{"infoOp": op}
	if resultVar != "" {
		fields["resultVar"] = resultVar
	}
	return b.Emit(makeStmt("userInfo", fields))
}

func (b *ScriptBuilder) UserInfoAccountType(resultVar string) *ScriptBuilder {
	return b.UserInfo(UserInfoGetAccountType, resultVar)
}

func (b *ScriptBuilder) UserInfoOriginalAccountType(resultVar string) *ScriptBuilder {
	return b.UserInfo(UserInfoGetOriginalAccountType, resultVar)
}

func (b *ScriptBuilder) UserInfoName(resultVar string) *ScriptBuilder {
	return b.UserInfo(UserInfoGetName, resultVar)
}

// --- Lifecycle & Assertions ---

func (b *ScriptBuilder) Abort(message ...Expr) *ScriptBuilder {
	fields := map[string]any{}
	if len(message) > 0 {
		fields["message"] = message[0]
	}
	return b.Emit(makeStmt("abort", fields))
}

func (b *ScriptBuilder) Quit() *ScriptBuilder {
	return b.Emit(makeStmt("quit", nil))
}

func (b *ScriptBuilder) Reboot() *ScriptBuilder {
	return b.Emit(makeStmt("reboot", nil))
}

func (b *ScriptBuilder) WriteUninstaller(path Expr) *ScriptBuilder {
	return b.Emit(makeStmt("writeUninstaller", map[string]any{"path": path}))
}

func (b *ScriptBuilder) Assert(cond, message Expr) *ScriptBuilder {
	return b.Emit(makeStmt("assert", map[string]any{"cond": cond, "message": message}))
}

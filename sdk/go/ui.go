package rsis

// UiBuilder fluently configures UiSpec.
type UiBuilder struct {
	spec  UiSpec
	synth *funcSynthesizer
}

// NewUiBuilder creates a standalone UiBuilder.
func NewUiBuilder() *UiBuilder {
	return &UiBuilder{spec: UiSpec{}}
}

func newUiBuilderWithSynth(spec *UiSpec, synth *funcSynthesizer) *UiBuilder {
	if spec == nil {
		return &UiBuilder{spec: UiSpec{}, synth: synth}
	}
	return &UiBuilder{spec: *spec, synth: synth}
}

// Build returns the configured UiSpec.
func (u *UiBuilder) Build() UiSpec {
	return u.spec
}

func (u *UiBuilder) Theme(t UiTheme) *UiBuilder                      { u.spec.Theme = t; return u }
func (u *UiBuilder) UiFile(path string) *UiBuilder                   { u.spec.UiFile = path; return u }
func (u *UiBuilder) CheckBitmap(path string) *UiBuilder              { u.spec.CheckBitmap = path; return u }
func (u *UiBuilder) WindowIcon(v bool) *UiBuilder                    { u.spec.WindowIcon = boolPtr(v); return u }
func (u *UiBuilder) HeaderBitmap(path string) *UiBuilder             { u.spec.HeaderBitmap = path; return u }
func (u *UiBuilder) HeaderBitmapRight(v bool) *UiBuilder             { u.spec.HeaderBitmapRight = boolPtr(v); return u }
func (u *UiBuilder) WelcomeBitmap(path string) *UiBuilder            { u.spec.WelcomeBitmap = path; return u }
func (u *UiBuilder) UnwelcomeBitmap(path string) *UiBuilder          { u.spec.UnwelcomeBitmap = path; return u }
func (u *UiBuilder) BgColor(rgb uint32) *UiBuilder                   { u.spec.BgColor = u32Ptr(rgb); return u }
func (u *UiBuilder) TextColor(rgb uint32) *UiBuilder                 { u.spec.TextColor = u32Ptr(rgb); return u }
func (u *UiBuilder) HeaderTransparentText(v bool) *UiBuilder         { u.spec.HeaderTransparentText = boolPtr(v); return u }
func (u *UiBuilder) WindowSize(w, h int16) *UiBuilder                { u.spec.WindowSize = &WindowSizeSpec{Width: w, Height: h}; return u }
func (u *UiBuilder) Resizable(v bool) *UiBuilder                     { u.spec.Resizable = boolPtr(v); return u }
func (u *UiBuilder) ColorScheme(s UiColorScheme) *UiBuilder          { u.spec.ColorScheme = s; return u }
func (u *UiBuilder) Backdrop(b UiBackdrop) *UiBuilder                { u.spec.Backdrop = b; return u }
func (u *UiBuilder) CornerPreference(c UiCornerPreference) *UiBuilder { u.spec.CornerPreference = c; return u }
func (u *UiBuilder) AccentColor(rgb uint32) *UiBuilder               { u.spec.AccentColor = u32Ptr(rgb); return u }
func (u *UiBuilder) Font(face string, size uint32) *UiBuilder        { u.spec.Font = &FontSpec{FaceName: face, Size: size}; return u }
func (u *UiBuilder) BgGradient(g BgGradientSpec) *UiBuilder          { u.spec.BgGradient = &g; return u }
func (u *UiBuilder) BgFont(f BgFontSpec) *UiBuilder                  { u.spec.BgFont = &f; return u }
func (u *UiBuilder) InstallColors(c *InstallColors) *UiBuilder       { u.spec.InstallColors = c; return u }
func (u *UiBuilder) LicenseBg(b *LicenseBg) *UiBuilder               { u.spec.LicenseBg = b; return u }
func (u *UiBuilder) ProgressSmooth(v bool) *UiBuilder                { u.spec.ProgressSmooth = boolPtr(v); return u }
func (u *UiBuilder) ProgressColored(v bool) *UiBuilder               { u.spec.ProgressColored = boolPtr(v); return u }
func (u *UiBuilder) Caption(s string) *UiBuilder                     { u.spec.Caption = s; return u }
func (u *UiBuilder) UninstallCaption(s string) *UiBuilder            { u.spec.UninstallCaption = s; return u }
func (u *UiBuilder) CompletedText(s string) *UiBuilder               { u.spec.CompletedText = s; return u }
func (u *UiBuilder) ButtonTexts(b ButtonTextsSpec) *UiBuilder        { u.spec.ButtonTexts = &b; return u }
func (u *UiBuilder) SpaceTexts(s *SpaceTexts) *UiBuilder             { u.spec.SpaceTexts = s; return u }
func (u *UiBuilder) FileErrorText(f FileErrorTextSpec) *UiBuilder    { u.spec.FileErrorText = &f; return u }
func (u *UiBuilder) Welcome(w WelcomePageSpec) *UiBuilder            { u.spec.Welcome = &w; return u }
func (u *UiBuilder) License(l LicensePageSpec) *UiBuilder            { u.spec.License = &l; return u }
func (u *UiBuilder) StartMenu(s StartMenuSpec) *UiBuilder            { u.spec.StartMenu = &s; return u }
func (u *UiBuilder) Finish(f FinishPageSpec) *UiBuilder              { u.spec.Finish = &f; return u }
func (u *UiBuilder) EnableLastPageCancel(v bool) *UiBuilder          { u.spec.EnableLastPageCancel = boolPtr(v); return u }
func (u *UiBuilder) UninstEnableLastPageCancel(v bool) *UiBuilder    { u.spec.UninstEnableLastPageCancel = boolPtr(v); return u }

// Screen appends a wizard page or custom screen configured via ScreenBuilder.
// Remember: when ui.pages is non-empty, include PageKindInstFiles so sections execute.
func (u *UiBuilder) Screen(kind PageKind, fn ...func(*ScreenBuilder)) *UiBuilder {
	sb := newScreenWithSynth(kind, u.synth)
	if len(fn) > 0 && fn[0] != nil {
		fn[0](sb)
	}
	u.spec.Pages = append(u.spec.Pages, sb.Build())
	return u
}

// Page appends a raw PageSpec.
func (u *UiBuilder) Page(p PageSpec) *UiBuilder {
	u.spec.Pages = append(u.spec.Pages, p)
	return u
}

// ScreenBuilder fluently constructs a PageSpec (wizard page or nativeCustom screen).
type ScreenBuilder struct {
	page     PageSpec
	synth    *funcSynthesizer
	localFns []SpecFunction
}

// NewScreen creates a standalone ScreenBuilder.
func NewScreen(kind PageKind) *ScreenBuilder {
	return &ScreenBuilder{page: PageSpec{Kind: kind}}
}

func newScreenWithSynth(kind PageKind, synth *funcSynthesizer) *ScreenBuilder {
	return &ScreenBuilder{page: PageSpec{Kind: kind}, synth: synth}
}

func (s *ScreenBuilder) ensureSynth() *funcSynthesizer {
	if s.synth == nil {
		s.synth = newFuncSynthesizer(&s.localFns)
	}
	return s.synth
}

// SynthesizedFunctions returns callbacks synthesized when used standalone.
func (s *ScreenBuilder) SynthesizedFunctions() []SpecFunction {
	out := make([]SpecFunction, len(s.localFns))
	copy(out, s.localFns)
	return out
}

// Build finalizes and returns the PageSpec.
func (s *ScreenBuilder) Build() PageSpec {
	p := s.page
	if p.Kind == "" {
		if len(p.Controls) > 0 || p.Layout != nil {
			p.Kind = PageKindNativeCustom
		} else if p.OnCreate != nil {
			p.Kind = PageKindCustom
		}
	}
	return p
}

func (s *ScreenBuilder) DlgID(id int32) *ScreenBuilder          { s.page.DlgID = &id; return s }
func (s *ScreenBuilder) PreFunc(name string) *ScreenBuilder     { s.page.PreFunc = name; return s }
func (s *ScreenBuilder) ShowFunc(name string) *ScreenBuilder    { s.page.ShowFunc = name; return s }
func (s *ScreenBuilder) LeaveFunc(name string) *ScreenBuilder   { s.page.LeaveFunc = name; return s }
func (s *ScreenBuilder) Caption(v string) *ScreenBuilder        { s.page.Caption = v; return s }
func (s *ScreenBuilder) HeaderTitle(v string) *ScreenBuilder    { s.page.HeaderTitle = v; return s }
func (s *ScreenBuilder) HeaderSubtitle(v string) *ScreenBuilder { s.page.HeaderSubtitle = v; return s }
func (s *ScreenBuilder) Header(title, subtitle string) *ScreenBuilder {
	s.page.HeaderTitle = title
	s.page.HeaderSubtitle = subtitle
	return s
}
func (s *ScreenBuilder) FullWindow(v bool) *ScreenBuilder          { s.page.FullWindow = boolPtr(v); return s }
func (s *ScreenBuilder) FinishRunChecked(v bool) *ScreenBuilder    { s.page.FinishRunChecked = boolPtr(v); return s }
func (s *ScreenBuilder) FinishReadmeChecked(v bool) *ScreenBuilder { s.page.FinishReadmeChecked = boolPtr(v); return s }
func (s *ScreenBuilder) FinishLinkURL(url string) *ScreenBuilder   { s.page.FinishLinkURL = url; return s }
func (s *ScreenBuilder) BackText(v string) *ScreenBuilder          { s.page.BackText = v; return s }
func (s *ScreenBuilder) NextText(v string) *ScreenBuilder          { s.page.NextText = v; return s }
func (s *ScreenBuilder) ClickNextText(v string) *ScreenBuilder     { s.page.ClickNextText = v; return s }
func (s *ScreenBuilder) CancelText(v string) *ScreenBuilder        { s.page.CancelText = v; return s }
func (s *ScreenBuilder) DirVar(v string) *ScreenBuilder            { s.page.DirVar = v; return s }
func (s *ScreenBuilder) License(l LicensePageSpec) *ScreenBuilder  { s.page.License = &l; return s }
func (s *ScreenBuilder) Flags(f uint32) *ScreenBuilder             { s.page.Flags = f; return s }
func (s *ScreenBuilder) Parms(p ...string) *ScreenBuilder          { s.page.Parms = append(s.page.Parms, p...); return s }

// OnCreate attaches inline VM statements to run before showing the page.
func (s *ScreenBuilder) OnCreate(fn func(*ScriptBuilder)) *ScreenBuilder {
	if fn == nil {
		return s
	}
	sub := newScriptWithSynth(s.ensureSynth())
	fn(sub)
	s.page.OnCreate = StepsFromStmts(sub.Build()...)
	return s
}

// OnCreateScript attaches a portable $script block as the page creator handler.
func (s *ScreenBuilder) OnCreateScript(sb *ScriptBlock) *ScreenBuilder {
	s.page.OnCreate = StepsFromScript(sb)
	return s
}

// OnShow auto-synthesizes a unique SpecFunction for the inline callback and assigns ShowFunc.
func (s *ScreenBuilder) OnShow(fn func(*ScriptBuilder)) *ScreenBuilder {
	if fn == nil {
		return s
	}
	synth := s.ensureSynth()
	sub := newScriptWithSynth(synth)
	fn(sub)
	s.page.ShowFunc = synth.addFunc("screen_show", nil, StepsFromStmts(sub.Build()...))
	return s
}

// OnShowScript auto-synthesizes a unique SpecFunction backed by a portable $script block.
func (s *ScreenBuilder) OnShowScript(sb *ScriptBlock) *ScreenBuilder {
	if sb == nil {
		return s
	}
	synth := s.ensureSynth()
	s.page.ShowFunc = synth.addFunc("screen_show", sb.Params, StepsFromScript(sb))
	return s
}

// OnShowFunc assigns an existing named function to ShowFunc.
func (s *ScreenBuilder) OnShowFunc(name string) *ScreenBuilder {
	s.page.ShowFunc = name
	return s
}

// OnLeave attaches inline VM statements to run when leaving the page.
func (s *ScreenBuilder) OnLeave(fn func(*ScriptBuilder)) *ScreenBuilder {
	if fn == nil {
		return s
	}
	sub := newScriptWithSynth(s.ensureSynth())
	fn(sub)
	s.page.OnLeave = StepsFromStmts(sub.Build()...)
	return s
}

// OnLeaveScript attaches a portable $script block as the page leave handler.
func (s *ScreenBuilder) OnLeaveScript(sb *ScriptBlock) *ScreenBuilder {
	s.page.OnLeave = StepsFromScript(sb)
	return s
}

// Control adds a free-positioned custom control to the screen.
func (s *ScreenBuilder) Control(id string, kind CustomControlKind, fn ...func(*ControlBuilder)) *ScreenBuilder {
	cb := newControlWithSynth(id, kind, s.ensureSynth())
	if len(fn) > 0 && fn[0] != nil {
		fn[0](cb)
	}
	s.page.Controls = append(s.page.Controls, cb.Build())
	return s
}

// Layout sets the root declarative auto-layout container for the screen.
func (s *ScreenBuilder) Layout(kind LayoutNodeKind, fn ...func(*LayoutBuilder)) *ScreenBuilder {
	lb := newLayoutWithSynth(kind, s.ensureSynth())
	if len(fn) > 0 && fn[0] != nil {
		fn[0](lb)
	}
	node := ContainerNode(lb.Build())
	s.page.Layout = &node
	return s
}

// LayoutBuilder fluently builds a LayoutContainer tree.
type LayoutBuilder struct {
	c        LayoutContainer
	synth    *funcSynthesizer
	localFns []SpecFunction
}

// NewLayout creates a standalone LayoutBuilder.
func NewLayout(kind LayoutNodeKind) *LayoutBuilder {
	return &LayoutBuilder{c: LayoutContainer{Type: kind}}
}

func newLayoutWithSynth(kind LayoutNodeKind, synth *funcSynthesizer) *LayoutBuilder {
	return &LayoutBuilder{c: LayoutContainer{Type: kind}, synth: synth}
}

func (l *LayoutBuilder) ensureSynth() *funcSynthesizer {
	if l.synth == nil {
		l.synth = newFuncSynthesizer(&l.localFns)
	}
	return l.synth
}

// SynthesizedFunctions returns callbacks synthesized when used standalone.
func (l *LayoutBuilder) SynthesizedFunctions() []SpecFunction {
	out := make([]SpecFunction, len(l.localFns))
	copy(out, l.localFns)
	return out
}

func (l *LayoutBuilder) Build() LayoutContainer {
	return l.c
}

func (l *LayoutBuilder) ID(id string) *LayoutBuilder             { l.c.ID = id; return l }
func (l *LayoutBuilder) Gap(gap int16) *LayoutBuilder            { l.c.Gap = gap; return l }
func (l *LayoutBuilder) Padding(all int16) *LayoutBuilder        { l.c.Padding = EdgeAll(all); return l }
func (l *LayoutBuilder) PaddingHV(v, h int16) *LayoutBuilder     { l.c.Padding = EdgePair(v, h); return l }
func (l *LayoutBuilder) PaddingTRBL(t, r, b, left int16) *LayoutBuilder { l.c.Padding = EdgeQuad(t, r, b, left); return l }
func (l *LayoutBuilder) PaddingEdges(e *Edges) *LayoutBuilder    { l.c.Padding = e; return l }
func (l *LayoutBuilder) Margin(all int16) *LayoutBuilder         { l.c.Margin = EdgeAll(all); return l }
func (l *LayoutBuilder) MarginHV(v, h int16) *LayoutBuilder      { l.c.Margin = EdgePair(v, h); return l }
func (l *LayoutBuilder) MarginTRBL(t, r, b, left int16) *LayoutBuilder { l.c.Margin = EdgeQuad(t, r, b, left); return l }
func (l *LayoutBuilder) MarginEdges(e *Edges) *LayoutBuilder     { l.c.Margin = e; return l }
func (l *LayoutBuilder) Align(a LayoutAlign) *LayoutBuilder      { l.c.Align = a; return l }
func (l *LayoutBuilder) Justify(j LayoutJustify) *LayoutBuilder  { l.c.Justify = j; return l }
func (l *LayoutBuilder) Columns(n uint8) *LayoutBuilder          { l.c.Columns = n; return l }
func (l *LayoutBuilder) Flex(f uint16) *LayoutBuilder            { l.c.Flex = f; return l }
func (l *LayoutBuilder) Width(w int16) *LayoutBuilder            { l.c.Width = w; return l }
func (l *LayoutBuilder) Height(h int16) *LayoutBuilder           { l.c.Height = h; return l }
func (l *LayoutBuilder) Size(w, h int16) *LayoutBuilder          { l.c.Width = w; l.c.Height = h; return l }
func (l *LayoutBuilder) MinSize(w, h int16) *LayoutBuilder       { l.c.MinWidth = w; l.c.MinHeight = h; return l }
func (l *LayoutBuilder) MaxSize(w, h int16) *LayoutBuilder       { l.c.MaxWidth = w; l.c.MaxHeight = h; return l }
func (l *LayoutBuilder) ColSpan(n uint8) *LayoutBuilder          { l.c.ColSpan = n; return l }
func (l *LayoutBuilder) BgColor(rgb uint32) *LayoutBuilder       { l.c.BgColor = u32Ptr(rgb); return l }
func (l *LayoutBuilder) BorderColor(rgb uint32) *LayoutBuilder   { l.c.BorderColor = u32Ptr(rgb); return l }
func (l *LayoutBuilder) BorderRadius(r uint16) *LayoutBuilder    { l.c.BorderRadius = r; return l }
func (l *LayoutBuilder) Gradient(toRGB uint32, angle uint16) *LayoutBuilder {
	l.c.GradientTo = u32Ptr(toRGB)
	l.c.GradientAngle = angle
	return l
}

func (l *LayoutBuilder) addContainer(kind LayoutNodeKind, fn func(*LayoutBuilder)) *LayoutBuilder {
	child := newLayoutWithSynth(kind, l.ensureSynth())
	if fn != nil {
		fn(child)
	}
	l.c.Children = append(l.c.Children, ContainerNode(child.Build()))
	return l
}

func (l *LayoutBuilder) Column(fn func(*LayoutBuilder)) *LayoutBuilder { return l.addContainer(LayoutColumn, fn) }
func (l *LayoutBuilder) Row(fn func(*LayoutBuilder)) *LayoutBuilder    { return l.addContainer(LayoutRow, fn) }
func (l *LayoutBuilder) Grid(cols uint8, fn func(*LayoutBuilder)) *LayoutBuilder {
	return l.addContainer(LayoutGrid, func(sub *LayoutBuilder) {
		sub.Columns(cols)
		if fn != nil {
			fn(sub)
		}
	})
}
func (l *LayoutBuilder) Stack(fn func(*LayoutBuilder)) *LayoutBuilder { return l.addContainer(LayoutStack, fn) }
func (l *LayoutBuilder) Card(fn func(*LayoutBuilder)) *LayoutBuilder  { return l.addContainer(LayoutCard, fn) }
func (l *LayoutBuilder) Spacer(flex uint16) *LayoutBuilder {
	return l.addContainer(LayoutSpacer, func(sub *LayoutBuilder) {
		sub.Flex(flex)
	})
}

// Control appends a leaf CustomControl child node.
func (l *LayoutBuilder) Control(id string, kind CustomControlKind, fn ...func(*ControlBuilder)) *LayoutBuilder {
	cb := newControlWithSynth(id, kind, l.ensureSynth())
	if len(fn) > 0 && fn[0] != nil {
		fn[0](cb)
	}
	l.c.Children = append(l.c.Children, ControlNode(cb.Build()))
	return l
}

// ChildNode appends a pre-built LayoutNode.
func (l *LayoutBuilder) ChildNode(n LayoutNode) *LayoutBuilder {
	l.c.Children = append(l.c.Children, n)
	return l
}

// ControlBuilder fluently constructs a CustomControl.
type ControlBuilder struct {
	ctrl     CustomControl
	synth    *funcSynthesizer
	localFns []SpecFunction
}

// NewControl creates a standalone ControlBuilder.
func NewControl(id string, kind CustomControlKind) *ControlBuilder {
	return &ControlBuilder{ctrl: CustomControl{ID: id, Kind: kind}}
}

func newControlWithSynth(id string, kind CustomControlKind, synth *funcSynthesizer) *ControlBuilder {
	return &ControlBuilder{ctrl: CustomControl{ID: id, Kind: kind}, synth: synth}
}

func (c *ControlBuilder) ensureSynth() *funcSynthesizer {
	if c.synth == nil {
		c.synth = newFuncSynthesizer(&c.localFns)
	}
	return c.synth
}

// SynthesizedFunctions returns callbacks synthesized when used standalone.
func (c *ControlBuilder) SynthesizedFunctions() []SpecFunction {
	out := make([]SpecFunction, len(c.localFns))
	copy(out, c.localFns)
	return out
}

func (c *ControlBuilder) Build() CustomControl {
	return c.ctrl
}

func (c *ControlBuilder) Bounds(x, y, w, h int16) *ControlBuilder {
	c.ctrl.X = x
	c.ctrl.Y = y
	c.ctrl.Width = w
	c.ctrl.Height = h
	return c
}
func (c *ControlBuilder) Width(w int16) *ControlBuilder          { c.ctrl.Width = w; return c }
func (c *ControlBuilder) Height(h int16) *ControlBuilder         { c.ctrl.Height = h; return c }
func (c *ControlBuilder) Text(t string) *ControlBuilder          { c.ctrl.Text = t; return c }
func (c *ControlBuilder) BindVar(v string) *ControlBuilder       { c.ctrl.BindVar = v; return c }
func (c *ControlBuilder) Options(opts ...string) *ControlBuilder { c.ctrl.Options = append(c.ctrl.Options, opts...); return c }
func (c *ControlBuilder) Checked(v bool) *ControlBuilder         { c.ctrl.Checked = boolPtr(v); return c }
func (c *ControlBuilder) Flags(f uint32) *ControlBuilder         { c.ctrl.Flags = f; return c }
func (c *ControlBuilder) OnClickFunc(name string) *ControlBuilder { c.ctrl.OnClick = name; return c }
func (c *ControlBuilder) OnChangeFunc(name string) *ControlBuilder { c.ctrl.OnChange = name; return c }
func (c *ControlBuilder) Font(name string, size uint16) *ControlBuilder {
	c.ctrl.FontName = name
	c.ctrl.FontSize = size
	return c
}
func (c *ControlBuilder) Bold(v bool) *ControlBuilder           { c.ctrl.Bold = boolPtr(v); return c }
func (c *ControlBuilder) Color(rgb uint32) *ControlBuilder      { c.ctrl.Color = u32Ptr(rgb); return c }
func (c *ControlBuilder) BgColor(rgb uint32) *ControlBuilder    { c.ctrl.BgColor = u32Ptr(rgb); return c }
func (c *ControlBuilder) BgTransparent(v bool) *ControlBuilder  { c.ctrl.BgTransparent = boolPtr(v); return c }
func (c *ControlBuilder) Placeholder(s string) *ControlBuilder  { c.ctrl.Placeholder = s; return c }
func (c *ControlBuilder) Tooltip(s string) *ControlBuilder      { c.ctrl.Tooltip = s; return c }
func (c *ControlBuilder) BorderRadius(r uint16) *ControlBuilder { c.ctrl.BorderRadius = r; return c }
func (c *ControlBuilder) BorderColor(rgb uint32) *ControlBuilder { c.ctrl.BorderColor = u32Ptr(rgb); return c }
func (c *ControlBuilder) Gradient(toRGB uint32, angle uint16) *ControlBuilder {
	c.ctrl.GradientTo = u32Ptr(toRGB)
	c.ctrl.GradientAngle = angle
	return c
}
func (c *ControlBuilder) Src(s string) *ControlBuilder        { c.ctrl.Src = s; return c }
func (c *ControlBuilder) Fit(f ImageFit) *ControlBuilder      { c.ctrl.Fit = f; return c }
func (c *ControlBuilder) Value(v int32) *ControlBuilder       { c.ctrl.Value = v; return c }
func (c *ControlBuilder) Range(min, max int32) *ControlBuilder { c.ctrl.Min = min; c.ctrl.Max = max; return c }
func (c *ControlBuilder) Marquee(v bool) *ControlBuilder      { c.ctrl.Marquee = boolPtr(v); return c }
func (c *ControlBuilder) Disabled(v bool) *ControlBuilder     { c.ctrl.Disabled = boolPtr(v); return c }
func (c *ControlBuilder) Hidden(v bool) *ControlBuilder       { c.ctrl.Hidden = boolPtr(v); return c }
func (c *ControlBuilder) Flex(f uint16) *ControlBuilder       { c.ctrl.Flex = f; return c }
func (c *ControlBuilder) MinSize(w, h int16) *ControlBuilder  { c.ctrl.MinWidth = w; c.ctrl.MinHeight = h; return c }
func (c *ControlBuilder) MaxSize(w, h int16) *ControlBuilder  { c.ctrl.MaxWidth = w; c.ctrl.MaxHeight = h; return c }
func (c *ControlBuilder) ColSpan(n uint8) *ControlBuilder     { c.ctrl.ColSpan = n; return c }
func (c *ControlBuilder) Margin(all int16) *ControlBuilder    { c.ctrl.Margin = EdgeAll(all); return c }
func (c *ControlBuilder) MarginHV(v, h int16) *ControlBuilder { c.ctrl.Margin = EdgePair(v, h); return c }
func (c *ControlBuilder) MarginTRBL(t, r, b, left int16) *ControlBuilder {
	c.ctrl.Margin = EdgeQuad(t, r, b, left)
	return c
}

// OnClick auto-synthesizes a unique SpecFunction and assigns it to OnClick.
func (c *ControlBuilder) OnClick(fn func(*ScriptBuilder)) *ControlBuilder {
	if fn == nil {
		return c
	}
	synth := c.ensureSynth()
	sub := newScriptWithSynth(synth)
	fn(sub)
	c.ctrl.OnClick = synth.addFunc("ctrl_click", nil, StepsFromStmts(sub.Build()...))
	return c
}

// OnClickScript auto-synthesizes a unique SpecFunction backed by a portable $script block.
func (c *ControlBuilder) OnClickScript(sb *ScriptBlock) *ControlBuilder {
	if sb == nil {
		return c
	}
	synth := c.ensureSynth()
	c.ctrl.OnClick = synth.addFunc("ctrl_click", sb.Params, StepsFromScript(sb))
	return c
}

// OnChange auto-synthesizes a unique SpecFunction and assigns it to OnChange.
func (c *ControlBuilder) OnChange(fn func(*ScriptBuilder)) *ControlBuilder {
	if fn == nil {
		return c
	}
	synth := c.ensureSynth()
	sub := newScriptWithSynth(synth)
	fn(sub)
	c.ctrl.OnChange = synth.addFunc("ctrl_change", nil, StepsFromStmts(sub.Build()...))
	return c
}

// OnChangeScript auto-synthesizes a unique SpecFunction backed by a portable $script block.
func (c *ControlBuilder) OnChangeScript(sb *ScriptBlock) *ControlBuilder {
	if sb == nil {
		return c
	}
	synth := c.ensureSynth()
	c.ctrl.OnChange = synth.addFunc("ctrl_change", sb.Params, StepsFromScript(sb))
	return c
}

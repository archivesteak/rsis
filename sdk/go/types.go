package rsis

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// ByteArray marshals as a JSON array of integers (0..255) rather than base64,
// matching Rust serde's representation of Vec<u8> for FileEntrySpec.inlineBytes.
type ByteArray []byte

// ByteArrayPtr returns a non-nil pointer to a copy of b as a ByteArray so even
// an empty slice serializes as "inlineBytes": [] rather than being omitted.
func ByteArrayPtr(b []byte) *ByteArray {
	cp := make([]byte, len(b))
	copy(cp, b)
	ba := ByteArray(cp)
	return &ba
}

func (b ByteArray) MarshalJSON() ([]byte, error) {
	if b == nil {
		return []byte("null"), nil
	}
	nums := make([]int, len(b))
	for i, v := range b {
		nums[i] = int(v)
	}
	return json.Marshal(nums)
}

func (b *ByteArray) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*b = nil
		return nil
	}
	var nums []uint8
	if err := json.Unmarshal(trimmed, &nums); err != nil {
		return fmt.Errorf("rsis: ByteArray expects array of uint8: %w", err)
	}
	*b = ByteArray(nums)
	return nil
}

// Edges represents padding or margin insets in Win32 dialog units (DLUs).
// Serializes as a scalar int16, a 2-tuple [vertical, horizontal], or a 4-tuple [top, right, bottom, left].
type Edges struct {
	values []int16
}

// EdgeAll creates uniform edge insets.
func EdgeAll(v int16) *Edges {
	return &Edges{values: []int16{v}}
}

// EdgePair creates [vertical, horizontal] edge insets.
func EdgePair(vertical, horizontal int16) *Edges {
	return &Edges{values: []int16{vertical, horizontal}}
}

// EdgeQuad creates [top, right, bottom, left] edge insets.
func EdgeQuad(top, right, bottom, left int16) *Edges {
	return &Edges{values: []int16{top, right, bottom, left}}
}

// Values returns a copy of the underlying 1, 2, or 4 edge values.
func (e *Edges) Values() []int16 {
	if e == nil {
		return nil
	}
	out := make([]int16, len(e.values))
	copy(out, e.values)
	return out
}

func (e Edges) MarshalJSON() ([]byte, error) {
	switch len(e.values) {
	case 0:
		return []byte("0"), nil
	case 1:
		return json.Marshal(e.values[0])
	case 2, 4:
		return json.Marshal(e.values)
	default:
		return nil, fmt.Errorf("rsis: Edges must have 1, 2, or 4 elements, got %d", len(e.values))
	}
}

func (e *Edges) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		e.values = nil
		return nil
	}
	if trimmed[0] == '[' {
		var arr []int16
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return fmt.Errorf("rsis: invalid Edges array: %w", err)
		}
		if len(arr) != 2 && len(arr) != 4 {
			return fmt.Errorf("rsis: Edges array must have 2 or 4 items, got %d", len(arr))
		}
		e.values = arr
		return nil
	}
	var single int16
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return fmt.Errorf("rsis: invalid Edges scalar: %w", err)
	}
	e.values = []int16{single}
	return nil
}

// ScriptBlock carries a portable $script JS source block compiled by rsis sdk.
type ScriptBlock struct {
	Code     string         `json:"$script"`
	Params   []string       `json:"params,omitempty"`
	Bindings map[string]any `json:"bindings,omitempty"`
}

// NewScriptBlock creates a portable $script block compiled by RSIS during preprocessing.
func NewScriptBlock(code string, bindings map[string]any, params ...string) *ScriptBlock {
	sb := &ScriptBlock{
		Code: code,
	}
	if len(bindings) > 0 {
		b := make(map[string]any, len(bindings))
		for k, v := range bindings {
			b[k] = v
		}
		sb.Bindings = b
	}
	if len(params) > 0 {
		p := make([]string, len(params))
		copy(p, params)
		sb.Params = p
	}
	return sb
}

// CallbackAction represents a function name string, inline []Stmt, or portable *ScriptBlock.
type CallbackAction struct {
	FuncName string
	Stmts    []Stmt
	Script   *ScriptBlock
}

// CallFunc references a named function in Functions or UninstallFunctions.
func CallFunc(name string) *CallbackAction {
	return &CallbackAction{FuncName: name}
}

// CallStmts embeds inline VM statements.
func CallStmts(stmts ...Stmt) *CallbackAction {
	copied := make([]Stmt, len(stmts))
	copy(copied, stmts)
	return &CallbackAction{Stmts: copied}
}

// CallScript embeds a portable $script block.
func CallScript(sb *ScriptBlock) *CallbackAction {
	return &CallbackAction{Script: sb}
}

// IsEmpty reports whether no action is configured.
func (c *CallbackAction) IsEmpty() bool {
	if c == nil {
		return true
	}
	return c.FuncName == "" && len(c.Stmts) == 0 && c.Script == nil
}

func (c CallbackAction) MarshalJSON() ([]byte, error) {
	if c.Script != nil {
		return json.Marshal(c.Script)
	}
	if c.FuncName != "" {
		return json.Marshal(c.FuncName)
	}
	if c.Stmts != nil {
		return json.Marshal(c.Stmts)
	}
	return []byte("null"), nil
}

func (c *CallbackAction) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*c = CallbackAction{}
		return nil
	}
	switch trimmed[0] {
	case '"':
		var name string
		if err := json.Unmarshal(trimmed, &name); err != nil {
			return err
		}
		*c = CallbackAction{FuncName: name}
		return nil
	case '[':
		var stmts []Stmt
		if err := json.Unmarshal(trimmed, &stmts); err != nil {
			return err
		}
		*c = CallbackAction{Stmts: stmts}
		return nil
	case '{':
		var sb ScriptBlock
		if err := json.Unmarshal(trimmed, &sb); err != nil {
			return err
		}
		*c = CallbackAction{Script: &sb}
		return nil
	default:
		return fmt.Errorf("rsis: unexpected CallbackAction JSON token %q", string(trimmed[0]))
	}
}

// StepList holds either native []Stmt or a portable *ScriptBlock (used for steps, run, and function body).
type StepList struct {
	Stmts  []Stmt
	Script *ScriptBlock
}

// StepsFromStmts creates a StepList from native VM statements.
func StepsFromStmts(stmts ...Stmt) *StepList {
	copied := make([]Stmt, len(stmts))
	copy(copied, stmts)
	return &StepList{Stmts: copied}
}

// StepsFromScript creates a StepList from a portable $script block.
func StepsFromScript(sb *ScriptBlock) *StepList {
	return &StepList{Script: sb}
}

func (s StepList) MarshalJSON() ([]byte, error) {
	if s.Script != nil {
		return json.Marshal(s.Script)
	}
	if s.Stmts == nil {
		return []byte("[]"), nil
	}
	return json.Marshal(s.Stmts)
}

func (s *StepList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = StepList{}
		return nil
	}
	if trimmed[0] == '{' {
		var sb ScriptBlock
		if err := json.Unmarshal(trimmed, &sb); err != nil {
			return err
		}
		*s = StepList{Script: &sb}
		return nil
	}
	var stmts []Stmt
	if err := json.Unmarshal(trimmed, &stmts); err != nil {
		return err
	}
	*s = StepList{Stmts: stmts}
	return nil
}

// InstallColors configures installation log listbox colors.
type InstallColors struct {
	Windows       bool
	ForegroundRGB uint32
	BackgroundRGB uint32
}

// InstallColorsWindows uses standard Windows system colors.
func InstallColorsWindows() *InstallColors {
	return &InstallColors{Windows: true}
}

// InstallColorsCustom sets custom 0xRRGGBB foreground and background colors.
func InstallColorsCustom(foregroundRGB, backgroundRGB uint32) *InstallColors {
	return &InstallColors{
		ForegroundRGB: foregroundRGB,
		BackgroundRGB: backgroundRGB,
	}
}

func (c InstallColors) MarshalJSON() ([]byte, error) {
	if c.Windows {
		return json.Marshal("windows")
	}
	return json.Marshal(map[string]any{
		"custom": map[string]uint32{
			"foregroundRgb": c.ForegroundRGB,
			"backgroundRgb": c.BackgroundRGB,
		},
	})
}

func (c *InstallColors) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		if s != "windows" {
			return fmt.Errorf("rsis: unknown InstallColors string %q", s)
		}
		*c = InstallColors{Windows: true}
		return nil
	}
	var wrap struct {
		Custom struct {
			ForegroundRGB *uint32 `json:"foreground_rgb"`
			BackgroundRGB *uint32 `json:"background_rgb"`
			ForegroundAlt *uint32 `json:"foregroundRgb"`
			BackgroundAlt *uint32 `json:"backgroundRgb"`
		} `json:"custom"`
	}
	if err := json.Unmarshal(trimmed, &wrap); err != nil {
		return err
	}
	var fg, bg uint32
	if wrap.Custom.ForegroundRGB != nil {
		fg = *wrap.Custom.ForegroundRGB
	} else if wrap.Custom.ForegroundAlt != nil {
		fg = *wrap.Custom.ForegroundAlt
	}
	if wrap.Custom.BackgroundRGB != nil {
		bg = *wrap.Custom.BackgroundRGB
	} else if wrap.Custom.BackgroundAlt != nil {
		bg = *wrap.Custom.BackgroundAlt
	}
	*c = InstallColors{ForegroundRGB: fg, BackgroundRGB: bg}
	return nil
}

// LicenseBg configures the license RichEdit control background.
type LicenseBg struct {
	Mode string // "gray" | "windows" | "rgb"
	RGB  uint32
}

func LicenseBgGray() *LicenseBg            { return &LicenseBg{Mode: "gray"} }
func LicenseBgWindows() *LicenseBg         { return &LicenseBg{Mode: "windows"} }
func LicenseBgRGB(rgb uint32) *LicenseBg   { return &LicenseBg{Mode: "rgb", RGB: rgb} }

func (l LicenseBg) MarshalJSON() ([]byte, error) {
	switch l.Mode {
	case "gray", "windows":
		return json.Marshal(l.Mode)
	case "rgb":
		return json.Marshal(map[string]uint32{"rgb": l.RGB})
	default:
		return json.Marshal("gray")
	}
}

func (l *LicenseBg) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*l = LicenseBg{Mode: s}
		return nil
	}
	var obj struct {
		RGB uint32 `json:"rgb"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}
	*l = LicenseBg{Mode: "rgb", RGB: obj.RGB}
	return nil
}

// SpaceTexts overrides disk space labels.
type SpaceTexts struct {
	Disabled  bool
	Required  *string
	Available *string
}

func SpaceTextsDisabled() *SpaceTexts { return &SpaceTexts{Disabled: true} }

func SpaceTextsCustom(required, available string) *SpaceTexts {
	st := &SpaceTexts{}
	if required != "" {
		st.Required = strPtr(required)
	}
	if available != "" {
		st.Available = strPtr(available)
	}
	return st
}

func (s SpaceTexts) MarshalJSON() ([]byte, error) {
	if s.Disabled {
		return json.Marshal("disabled")
	}
	inner := map[string]*string{}
	if s.Required != nil {
		inner["required"] = s.Required
	}
	if s.Available != nil {
		inner["available"] = s.Available
	}
	return json.Marshal(map[string]any{"custom": inner})
}

func (s *SpaceTexts) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return err
		}
		if str != "disabled" {
			return fmt.Errorf("rsis: unknown SpaceTexts string %q", str)
		}
		*s = SpaceTexts{Disabled: true}
		return nil
	}
	var wrap struct {
		Custom struct {
			Required  *string `json:"required"`
			Available *string `json:"available"`
		} `json:"custom"`
	}
	if err := json.Unmarshal(trimmed, &wrap); err != nil {
		return err
	}
	*s = SpaceTexts{Required: wrap.Custom.Required, Available: wrap.Custom.Available}
	return nil
}

// LicenseForceSelection configures license acceptance enforcement.
type LicenseForceSelection struct {
	Mode        string // "off" | "checkbox" | "radioButtons"
	AcceptText  *string
	DeclineText *string
}

func LicenseForceOff() *LicenseForceSelection {
	return &LicenseForceSelection{Mode: "off"}
}

func LicenseForceCheckbox(acceptText string) *LicenseForceSelection {
	l := &LicenseForceSelection{Mode: "checkbox"}
	if acceptText != "" {
		l.AcceptText = strPtr(acceptText)
	}
	return l
}

func LicenseForceRadioButtons(acceptText, declineText string) *LicenseForceSelection {
	l := &LicenseForceSelection{Mode: "radioButtons"}
	if acceptText != "" {
		l.AcceptText = strPtr(acceptText)
	}
	if declineText != "" {
		l.DeclineText = strPtr(declineText)
	}
	return l
}

func (l LicenseForceSelection) MarshalJSON() ([]byte, error) {
	switch l.Mode {
	case "", "off":
		return json.Marshal("off")
	case "checkbox":
		inner := map[string]*string{}
		if l.AcceptText != nil {
			inner["acceptText"] = l.AcceptText
		}
		return json.Marshal(map[string]any{"checkbox": inner})
	case "radioButtons":
		inner := map[string]*string{}
		if l.AcceptText != nil {
			inner["acceptText"] = l.AcceptText
		}
		if l.DeclineText != nil {
			inner["declineText"] = l.DeclineText
		}
		return json.Marshal(map[string]any{"radioButtons": inner})
	default:
		return nil, fmt.Errorf("rsis: unknown LicenseForceSelection mode %q", l.Mode)
	}
}

func (l *LicenseForceSelection) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*l = LicenseForceSelection{Mode: s}
		return nil
	}
	var raw map[string]struct {
		AcceptText    *string `json:"accept_text"`
		AcceptAlt     *string `json:"acceptText"`
		DeclineText   *string `json:"decline_text"`
		DeclineAlt    *string `json:"declineText"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	for k, v := range raw {
		out := LicenseForceSelection{Mode: k}
		if v.AcceptText != nil {
			out.AcceptText = v.AcceptText
		} else {
			out.AcceptText = v.AcceptAlt
		}
		if v.DeclineText != nil {
			out.DeclineText = v.DeclineText
		} else {
			out.DeclineText = v.DeclineAlt
		}
		*l = out
		return nil
	}
	return fmt.Errorf("rsis: empty LicenseForceSelection object")
}

// SupportedOS configures the PE manifest supportedOS entries.
type SupportedOS struct {
	Mode     string // "default" | "none" | "all" | "explicit"
	Explicit []string
}

func SupportedOSDefault() *SupportedOS { return &SupportedOS{Mode: "default"} }
func SupportedOSNone() *SupportedOS    { return &SupportedOS{Mode: "none"} }
func SupportedOSAll() *SupportedOS     { return &SupportedOS{Mode: "all"} }
func SupportedOSExplicit(osList ...string) *SupportedOS {
	cp := make([]string, len(osList))
	copy(cp, osList)
	return &SupportedOS{Mode: "explicit", Explicit: cp}
}

func (s SupportedOS) MarshalJSON() ([]byte, error) {
	switch s.Mode {
	case "", "default", "none", "all":
		if s.Mode == "" {
			return json.Marshal("default")
		}
		return json.Marshal(s.Mode)
	case "explicit":
		list := s.Explicit
		if list == nil {
			list = []string{}
		}
		return json.Marshal(map[string][]string{"explicit": list})
	default:
		return nil, fmt.Errorf("rsis: unknown SupportedOS mode %q", s.Mode)
	}
}

func (s *SupportedOS) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return err
		}
		*s = SupportedOS{Mode: str}
		return nil
	}
	var obj struct {
		Explicit []string `json:"explicit"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}
	*s = SupportedOS{Mode: "explicit", Explicit: obj.Explicit}
	return nil
}

// LayoutNode is the untagged union of a LayoutContainer or a leaf CustomControl.
type LayoutNode struct {
	Container *LayoutContainer
	Control   *CustomControl
}

// ContainerNode wraps a LayoutContainer as a LayoutNode.
func ContainerNode(c LayoutContainer) LayoutNode {
	return LayoutNode{Container: &c}
}

// ControlNode wraps a CustomControl as a LayoutNode.
func ControlNode(c CustomControl) LayoutNode {
	return LayoutNode{Control: &c}
}

func (n LayoutNode) MarshalJSON() ([]byte, error) {
	if n.Container != nil {
		return json.Marshal(n.Container)
	}
	if n.Control != nil {
		return json.Marshal(n.Control)
	}
	return []byte("null"), nil
}

func (n *LayoutNode) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*n = LayoutNode{}
		return nil
	}
	var probe struct {
		Type *string `json:"type"`
		Kind *string `json:"kind"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return err
	}
	if probe.Type != nil {
		var c LayoutContainer
		if err := json.Unmarshal(trimmed, &c); err != nil {
			return err
		}
		*n = LayoutNode{Container: &c}
		return nil
	}
	var ctrl CustomControl
	if err := json.Unmarshal(trimmed, &ctrl); err != nil {
		return err
	}
	*n = LayoutNode{Control: &ctrl}
	return nil
}

// SDKMetadata identifies the calling language SDK in SdkRequest.
type SDKMetadata struct {
	Language string `json:"language"`
	Version  string `json:"version,omitempty"`
}

// SDKBuildOptions carries compiler invocation options inside SdkRequest.
type SDKBuildOptions struct {
	Out              string           `json:"out,omitempty"`
	BaseDir          string           `json:"baseDir,omitempty"`
	StubDir          string           `json:"stubDir,omitempty"`
	Stub             string           `json:"stub,omitempty"`
	Arch             TargetArch       `json:"arch,omitempty"`
	Compressor       CompressionCodec `json:"compressor,omitempty"`
	Solid            *bool            `json:"solid,omitempty"`
	Level            *uint32          `json:"level,omitempty"`
	DictSize         *uint32          `json:"dictSize,omitempty"`
	Reproducible     bool             `json:"reproducible"`
	WarningsAsErrors bool             `json:"warningsAsErrors"`
}

// SDKRequest is the versioned rsis-sdk/v1 wire envelope.
type SDKRequest struct {
	Protocol string           `json:"protocol"`
	SDK      *SDKMetadata     `json:"sdk,omitempty"`
	Options  *SDKBuildOptions `json:"options,omitempty"`
	Spec     InstallerSpec    `json:"spec"`
}

// InstallerSpec is the canonical RSIS declarative installer specification.
type InstallerSpec struct {
	SchemaVersion          int                          `json:"schemaVersion,omitempty"`
	ID                     string                       `json:"id,omitempty"`
	Name                   string                       `json:"name"`
	NameDa                 string                       `json:"nameDa,omitempty"`
	Version                string                       `json:"version,omitempty"`
	Publisher              string                       `json:"publisher,omitempty"`
	Description            string                       `json:"description,omitempty"`
	OutFile                string                       `json:"outFile,omitempty"`
	Arch                   TargetArch                   `json:"arch,omitempty"`
	InstallDir             string                       `json:"installDir,omitempty"`
	InstallDirAutoAppend   string                       `json:"installDirAutoAppend,omitempty"`
	InstallDirRegKey       *InstallDirRegKeySpec        `json:"installDirRegKey,omitempty"`
	SourceDateEpoch        *int64                       `json:"sourceDateEpoch,omitempty"`
	BaseDir                string                       `json:"baseDir,omitempty"`
	SilentInstall          SilentInstall                `json:"silentInstall,omitempty"`
	SilentUninstall        SilentUninstall              `json:"silentUninstall,omitempty"`
	AutoClose              *bool                        `json:"autoClose,omitempty"`
	ShowInstDetails        ShowDetails                  `json:"showInstDetails,omitempty"`
	ShowUninstDetails      ShowDetails                  `json:"showUninstDetails,omitempty"`
	AllowRootDir           *bool                        `json:"allowRootDir,omitempty"`
	FileBufSizeMb          *uint32                      `json:"fileBufSizeMb,omitempty"`
	Compression            *CompressionSpec             `json:"compression,omitempty"`
	PE                     *PeSpec                      `json:"pe,omitempty"`
	UI                     *UiSpec                      `json:"ui,omitempty"`
	Languages              []LanguageSpec               `json:"languages,omitempty"`
	LangStrings            map[string]map[string]string `json:"langStrings,omitempty"`
	LicenseLangStrings     map[string]map[string]string `json:"licenseLangStrings,omitempty"`
	InstallTypes           []string                     `json:"installTypes,omitempty"`
	CustomInstallTypeText  string                       `json:"customInstallTypeText,omitempty"`
	NoCustomInstallType    *bool                        `json:"noCustomInstallType,omitempty"`
	ComponentsOnlyOnCustom *bool                        `json:"componentsOnlyOnCustom,omitempty"`
	Sections               []SectionSpec                `json:"sections,omitempty"`
	Files                  []FileEntrySpec              `json:"files,omitempty"`
	FilesGlob              []FileGlobSpec               `json:"filesGlob,omitempty"`
	Dirs                   []string                     `json:"dirs,omitempty"`
	Registry               []RegEntrySpec               `json:"registry,omitempty"`
	Ini                    []IniEntrySpec               `json:"ini,omitempty"`
	Shortcuts              []ShortcutSpec               `json:"shortcuts,omitempty"`
	EnvVars                []EnvVarSpec                 `json:"envVars,omitempty"`
	Steps                  *StepList                    `json:"steps,omitempty"`
	Run                    *StepList                    `json:"run,omitempty"`
	ARP                    *ArpSpec                     `json:"arp,omitempty"`
	Upgrade                *UpgradeSpec                 `json:"upgrade,omitempty"`
	Uninstall              *UninstallSpec               `json:"uninstall,omitempty"`
	AutoUninstall          *bool                        `json:"autoUninstall,omitempty"`
	Variables              map[string]string            `json:"variables,omitempty"`
	Functions              []SpecFunction               `json:"functions,omitempty"`
	UninstallFunctions     []SpecFunction               `json:"uninstallFunctions,omitempty"`
	Callbacks              *CallbacksSpec               `json:"callbacks,omitempty"`
	UninstallCallbacks     *CallbacksSpec               `json:"uninstallCallbacks,omitempty"`
}

// InstallDirRegKeySpec pre-populates $INSTDIR from a registry value.
type InstallDirRegKeySpec struct {
	Root      RegRoot `json:"root"`
	Subkey    string  `json:"subkey"`
	ValueName string  `json:"valueName"`
	AutoWrite *bool   `json:"autoWrite,omitempty"`
}

// CompressionSpec controls installer payload compression.
type CompressionSpec struct {
	Codec             CompressionCodec `json:"codec,omitempty"`
	Solid             *bool            `json:"solid,omitempty"`
	Mode              CompressMode     `json:"mode,omitempty"`
	Level             *uint32          `json:"level,omitempty"`
	DictSizeMb        *uint32          `json:"dictSizeMb,omitempty"`
	DatablockOptimize *bool            `json:"datablockOptimize,omitempty"`
}

// PeSpec configures PE headers, manifest, icons, version info, and branding.
type PeSpec struct {
	RequestExecutionLevel   ExecutionLevel       `json:"requestExecutionLevel,omitempty"`
	XpStyle                 *bool                `json:"xpStyle,omitempty"`
	DpiAware                DpiAware             `json:"dpiAware,omitempty"`
	DpiAwareness            string               `json:"dpiAwareness,omitempty"`
	LongPathAware           LongPathAware        `json:"longPathAware,omitempty"`
	SupportedOS             *SupportedOS         `json:"supportedOs,omitempty"`
	MaxVersionTested        string               `json:"maxVersionTested,omitempty"`
	GdiScaling              *bool                `json:"gdiScaling,omitempty"`
	DisableWindowFiltering  *bool                `json:"disableWindowFiltering,omitempty"`
	SegmentHeap             *bool                `json:"segmentHeap,omitempty"`
	ActiveCodePage          string               `json:"activeCodePage,omitempty"`
	CustomManifestAppends   []ManifestAppendSpec `json:"customManifestAppends,omitempty"`
	VersionInfo             *VersionInfoSpec     `json:"versionInfo,omitempty"`
	Icon                    string               `json:"icon,omitempty"`
	UninstallIcon           string               `json:"uninstallIcon,omitempty"`
	ExtraIcons              []ExtraIconSpec      `json:"extraIcons,omitempty"`
	Branding                *BrandingSpec        `json:"branding,omitempty"`
	CrcCheck                CrcCheck             `json:"crcCheck,omitempty"`
	AllowSkipFiles          *bool                `json:"allowSkipFiles,omitempty"`
	DllCharacteristicsAdd   uint16               `json:"dllCharacteristicsAdd,omitempty"`
	DllCharacteristicsRemove uint16              `json:"dllCharacteristicsRemove,omitempty"`
	SubsystemVersion        *[2]uint16           `json:"subsystemVersion,omitempty"`
}

// ManifestAppendSpec appends custom XML into the PE application manifest.
type ManifestAppendSpec struct {
	XPath string `json:"xpath"`
	XML   string `json:"xml"`
}

// VersionInfoSpec configures the Win32 VS_VERSIONINFO resource.
type VersionInfoSpec struct {
	ProductVersion   string            `json:"productVersion,omitempty"`
	FileVersion      string            `json:"fileVersion,omitempty"`
	FileDescription  string            `json:"fileDescription,omitempty"`
	CompanyName      string            `json:"companyName,omitempty"`
	LegalCopyright   string            `json:"legalCopyright,omitempty"`
	OriginalFilename string            `json:"originalFilename,omitempty"`
	ProductName      string            `json:"productName,omitempty"`
	Comments         string            `json:"comments,omitempty"`
	ExtraKeys        map[string]string `json:"extraKeys,omitempty"`
}

// ExtraIconSpec embeds an additional PE icon resource.
type ExtraIconSpec struct {
	ResourceID uint16  `json:"resourceId"`
	Path       string  `json:"path"`
	LangID     *uint16 `json:"langId,omitempty"`
}

// BrandingSpec configures branding text and outer-dialog image slots.
type BrandingSpec struct {
	Text   string              `json:"text,omitempty"`
	Trim   BrandingTrim        `json:"trim,omitempty"`
	Images []BrandingImageSpec `json:"images,omitempty"`
}

// BrandingImageSpec defines a single outer-dialog branding image slot.
type BrandingImageSpec struct {
	Position    BrandingPosition `json:"position"`
	Size        uint16           `json:"size"`
	Padding     *uint16          `json:"padding,omitempty"`
	DialogUnits *bool            `json:"dialogUnits,omitempty"`
}

// UiSpec configures the installer wizard appearance and pages.
type UiSpec struct {
	Theme                      UiTheme            `json:"theme,omitempty"`
	UiFile                     string             `json:"uiFile,omitempty"`
	CheckBitmap                string             `json:"checkBitmap,omitempty"`
	WindowIcon                 *bool              `json:"windowIcon,omitempty"`
	HeaderBitmap               string             `json:"headerBitmap,omitempty"`
	HeaderBitmapRight          *bool              `json:"headerBitmapRight,omitempty"`
	WelcomeBitmap              string             `json:"welcomeBitmap,omitempty"`
	UnwelcomeBitmap            string             `json:"unwelcomeBitmap,omitempty"`
	BgColor                    *uint32            `json:"bgColor,omitempty"`
	TextColor                  *uint32            `json:"textColor,omitempty"`
	HeaderTransparentText      *bool              `json:"headerTransparentText,omitempty"`
	WindowSize                 *WindowSizeSpec    `json:"windowSize,omitempty"`
	Resizable                  *bool              `json:"resizable,omitempty"`
	ColorScheme                UiColorScheme      `json:"colorScheme,omitempty"`
	Backdrop                   UiBackdrop         `json:"backdrop,omitempty"`
	CornerPreference           UiCornerPreference `json:"cornerPreference,omitempty"`
	AccentColor                *uint32            `json:"accentColor,omitempty"`
	Font                       *FontSpec          `json:"font,omitempty"`
	BgGradient                 *BgGradientSpec    `json:"bgGradient,omitempty"`
	BgFont                     *BgFontSpec        `json:"bgFont,omitempty"`
	InstallColors              *InstallColors     `json:"installColors,omitempty"`
	LicenseBg                  *LicenseBg         `json:"licenseBg,omitempty"`
	ProgressSmooth             *bool              `json:"progressSmooth,omitempty"`
	ProgressColored            *bool              `json:"progressColored,omitempty"`
	Caption                    string             `json:"caption,omitempty"`
	UninstallCaption           string             `json:"uninstallCaption,omitempty"`
	CompletedText              string             `json:"completedText,omitempty"`
	ButtonTexts                *ButtonTextsSpec   `json:"buttonTexts,omitempty"`
	SpaceTexts                 *SpaceTexts        `json:"spaceTexts,omitempty"`
	FileErrorText              *FileErrorTextSpec `json:"fileErrorText,omitempty"`
	Welcome                    *WelcomePageSpec   `json:"welcome,omitempty"`
	License                    *LicensePageSpec   `json:"license,omitempty"`
	StartMenu                  *StartMenuSpec     `json:"startMenu,omitempty"`
	Finish                     *FinishPageSpec    `json:"finish,omitempty"`
	Pages                      []PageSpec         `json:"pages,omitempty"`
	EnableLastPageCancel       *bool              `json:"enableLastPageCancel,omitempty"`
	UninstEnableLastPageCancel *bool              `json:"uninstEnableLastPageCancel,omitempty"`
}

// WindowSizeSpec sets the outer dialog size in Win32 dialog units.
type WindowSizeSpec struct {
	Width  int16 `json:"width"`
	Height int16 `json:"height"`
}

// FontSpec overrides dialog font face and size.
type FontSpec struct {
	FaceName string `json:"faceName"`
	Size     uint32 `json:"size"`
}

// BgGradientSpec sets full-screen background gradient window colors.
type BgGradientSpec struct {
	TopRGB    uint32  `json:"topRgb"`
	BottomRGB uint32  `json:"bottomRgb"`
	TextRGB   *uint32 `json:"textRgb,omitempty"`
}

// BgFontSpec configures the background gradient window font.
type BgFontSpec struct {
	FaceName  string `json:"faceName"`
	Height    *int32 `json:"height,omitempty"`
	Weight    *int32 `json:"weight,omitempty"`
	Italic    *bool  `json:"italic,omitempty"`
	Underline *bool  `json:"underline,omitempty"`
	StrikeOut *bool  `json:"strikeOut,omitempty"`
}

// ButtonTextsSpec overrides global wizard button labels.
type ButtonTextsSpec struct {
	Back      string `json:"back,omitempty"`
	Next      string `json:"next,omitempty"`
	Cancel    string `json:"cancel,omitempty"`
	Close     string `json:"close,omitempty"`
	Install   string `json:"install,omitempty"`
	Uninstall string `json:"uninstall,omitempty"`
	Details   string `json:"details,omitempty"`
}

// FileErrorTextSpec overrides file extraction error dialog text.
type FileErrorTextSpec struct {
	WithIgnore    string `json:"withIgnore,omitempty"`
	WithoutIgnore string `json:"withoutIgnore,omitempty"`
}

// WelcomePageSpec configures the welcome wizard page.
type WelcomePageSpec struct {
	Title          string `json:"title,omitempty"`
	Text           string `json:"text,omitempty"`
	NextButtonText string `json:"nextButtonText,omitempty"`
}

// LicensePageSpec configures a license agreement page.
type LicensePageSpec struct {
	File           string                 `json:"file,omitempty"`
	Text           string                 `json:"text,omitempty"`
	RTF            string                 `json:"rtf,omitempty"`
	LangString     string                 `json:"langString,omitempty"`
	ForceSelection *LicenseForceSelection `json:"forceSelection,omitempty"`
	HeaderText     string                 `json:"headerText,omitempty"`
	ButtonText     string                 `json:"buttonText,omitempty"`
}

// StartMenuSpec configures native Start Menu folder selection.
type StartMenuSpec struct {
	DefaultFolder   string  `json:"defaultFolder,omitempty"`
	RegistryRoot    RegRoot `json:"registryRoot,omitempty"`
	RegistryKey     string  `json:"registryKey,omitempty"`
	RegistryValue   string  `json:"registryValue,omitempty"`
	DisableCheckbox *bool   `json:"disableCheckbox,omitempty"`
	VarName         string  `json:"varName,omitempty"`
}

// FinishPageSpec configures the finish wizard page.
type FinishPageSpec struct {
	Title             string `json:"title,omitempty"`
	Text              string `json:"text,omitempty"`
	Run               string `json:"run,omitempty"`
	RunParameters     string `json:"runParameters,omitempty"`
	RunText           string `json:"runText,omitempty"`
	RunChecked        *bool  `json:"runChecked,omitempty"`
	ShowReadme        string `json:"showReadme,omitempty"`
	ShowReadmeText    string `json:"showReadmeText,omitempty"`
	ShowReadmeChecked *bool  `json:"showReadmeChecked,omitempty"`
	LinkText          string `json:"linkText,omitempty"`
	LinkLocation      string `json:"linkLocation,omitempty"`
	RebootSupport     *bool  `json:"rebootSupport,omitempty"`
}

// PageSpec defines a wizard page or custom screen.
type PageSpec struct {
	Kind                PageKind         `json:"kind,omitempty"`
	DlgID               *int32           `json:"dlgId,omitempty"`
	PreFunc             string           `json:"preFunc,omitempty"`
	ShowFunc            string           `json:"showFunc,omitempty"`
	LeaveFunc           string           `json:"leaveFunc,omitempty"`
	OnCreate            *StepList        `json:"onCreate,omitempty"`
	OnShow              *CallbackAction  `json:"onShow,omitempty"`
	OnLeave             *StepList        `json:"onLeave,omitempty"`
	Caption             string           `json:"caption,omitempty"`
	HeaderTitle         string           `json:"headerTitle,omitempty"`
	HeaderSubtitle      string           `json:"headerSubtitle,omitempty"`
	FullWindow          *bool            `json:"fullWindow,omitempty"`
	FinishRunChecked    *bool            `json:"finishRunChecked,omitempty"`
	FinishReadmeChecked *bool            `json:"finishReadmeChecked,omitempty"`
	FinishLinkURL       string           `json:"finishLinkUrl,omitempty"`
	BackText            string           `json:"backText,omitempty"`
	NextText            string           `json:"nextText,omitempty"`
	ClickNextText       string           `json:"clickNextText,omitempty"`
	CancelText          string           `json:"cancelText,omitempty"`
	DirVar              string           `json:"dirVar,omitempty"`
	License             *LicensePageSpec `json:"license,omitempty"`
	Flags               uint32           `json:"flags,omitempty"`
	Parms               []string         `json:"parms,omitempty"`
	Controls            []CustomControl  `json:"controls,omitempty"`
	Layout              *LayoutNode      `json:"layout,omitempty"`
}

// LayoutContainer defines a declarative auto-layout container node.
type LayoutContainer struct {
	Type          LayoutNodeKind `json:"type"`
	ID            string         `json:"id,omitempty"`
	Gap           int16          `json:"gap,omitempty"`
	Padding       *Edges         `json:"padding,omitempty"`
	Margin        *Edges         `json:"margin,omitempty"`
	Align         LayoutAlign    `json:"align,omitempty"`
	Justify       LayoutJustify  `json:"justify,omitempty"`
	Columns       uint8          `json:"columns,omitempty"`
	Flex          uint16         `json:"flex,omitempty"`
	Width         int16          `json:"width,omitempty"`
	Height        int16          `json:"height,omitempty"`
	MinWidth      int16          `json:"minWidth,omitempty"`
	MinHeight     int16          `json:"minHeight,omitempty"`
	MaxWidth      int16          `json:"maxWidth,omitempty"`
	MaxHeight     int16          `json:"maxHeight,omitempty"`
	ColSpan       uint8          `json:"colSpan,omitempty"`
	BgColor       *uint32        `json:"bgColor,omitempty"`
	BorderColor   *uint32        `json:"borderColor,omitempty"`
	BorderRadius  uint16         `json:"borderRadius,omitempty"`
	GradientTo    *uint32        `json:"gradientTo,omitempty"`
	GradientAngle uint16         `json:"gradientAngle,omitempty"`
	Children      []LayoutNode   `json:"children,omitempty"`
}

// CustomControl defines a native custom dialog control.
type CustomControl struct {
	ID            string            `json:"id"`
	Kind          CustomControlKind `json:"kind"`
	X             int16             `json:"x,omitempty"`
	Y             int16             `json:"y,omitempty"`
	Width         int16             `json:"width,omitempty"`
	Height        int16             `json:"height,omitempty"`
	Text          string            `json:"text,omitempty"`
	BindVar       string            `json:"bindVar,omitempty"`
	Options       []string          `json:"options,omitempty"`
	Checked       *bool             `json:"checked,omitempty"`
	Flags         uint32            `json:"flags,omitempty"`
	OnChange      string            `json:"onChange,omitempty"`
	OnClick       string            `json:"onClick,omitempty"`
	FontName      string            `json:"fontName,omitempty"`
	FontSize      uint16            `json:"fontSize,omitempty"`
	Bold          *bool             `json:"bold,omitempty"`
	Color         *uint32           `json:"color,omitempty"`
	BgColor       *uint32           `json:"bgColor,omitempty"`
	BgTransparent *bool             `json:"bgTransparent,omitempty"`
	Placeholder   string            `json:"placeholder,omitempty"`
	Tooltip       string            `json:"tooltip,omitempty"`
	BorderRadius  uint16            `json:"borderRadius,omitempty"`
	BorderColor   *uint32           `json:"borderColor,omitempty"`
	GradientTo    *uint32           `json:"gradientTo,omitempty"`
	GradientAngle uint16            `json:"gradientAngle,omitempty"`
	Src           string            `json:"src,omitempty"`
	Fit           ImageFit          `json:"fit,omitempty"`
	Value         int32             `json:"value,omitempty"`
	Min           int32             `json:"min,omitempty"`
	Max           int32             `json:"max,omitempty"`
	Marquee       *bool             `json:"marquee,omitempty"`
	Disabled      *bool             `json:"disabled,omitempty"`
	Hidden        *bool             `json:"hidden,omitempty"`
	Flex          uint16            `json:"flex,omitempty"`
	MinWidth      int16             `json:"minWidth,omitempty"`
	MinHeight     int16             `json:"minHeight,omitempty"`
	MaxWidth      int16             `json:"maxWidth,omitempty"`
	MaxHeight     int16             `json:"maxHeight,omitempty"`
	ColSpan       uint8             `json:"colSpan,omitempty"`
	Margin        *Edges            `json:"margin,omitempty"`
}

// SectionSpec defines a selectable installation section or section group.
type SectionSpec struct {
	ID           string          `json:"id,omitempty"`
	Name         string          `json:"name"`
	Description  string          `json:"description,omitempty"`
	Selected     *bool           `json:"selected,omitempty"`
	ReadOnly     *bool           `json:"readOnly,omitempty"`
	Bold         *bool           `json:"bold,omitempty"`
	Hidden       *bool           `json:"hidden,omitempty"`
	Expanded     *bool           `json:"expanded,omitempty"`
	Group        *bool           `json:"group,omitempty"`
	Children     []SectionSpec   `json:"children,omitempty"`
	InstallTypes []int           `json:"installTypes,omitempty"`
	ExtraSizeKb  int64           `json:"extraSizeKb,omitempty"`
	Files        []FileEntrySpec `json:"files,omitempty"`
	FilesGlob    []FileGlobSpec  `json:"filesGlob,omitempty"`
	Dirs         []string        `json:"dirs,omitempty"`
	Registry     []RegEntrySpec  `json:"registry,omitempty"`
	Ini          []IniEntrySpec  `json:"ini,omitempty"`
	Shortcuts    []ShortcutSpec  `json:"shortcuts,omitempty"`
	EnvVars      []EnvVarSpec    `json:"envVars,omitempty"`
	Steps        *StepList       `json:"steps,omitempty"`
	Run          *StepList       `json:"run,omitempty"`
}

// FileEntrySpec specifies a file packed from disk, raw bytes, base64, or inline UTF-8 text.
type FileEntrySpec struct {
	Source        string        `json:"source,omitempty"`
	InlineBytes   *ByteArray    `json:"inlineBytes,omitempty"`
	InlineBase64  *string       `json:"inlineBase64,omitempty"`
	InlineText    *string       `json:"inlineText,omitempty"`
	Dest          string        `json:"dest"`
	Overwrite     OverwriteMode `json:"overwrite,omitempty"`
	Reserve       *bool         `json:"reserve,omitempty"`
	NoCompress    *bool         `json:"noCompress,omitempty"`
	CompressLevel *uint32       `json:"compressLevel,omitempty"`
	Attributes    *uint32       `json:"attributes,omitempty"`
}

// FileGlobSpec specifies a glob pattern packing multiple files.
type FileGlobSpec struct {
	BaseDir           string        `json:"baseDir"`
	Include           []string      `json:"include,omitempty"`
	Exclude           []string      `json:"exclude,omitempty"`
	DestDir           string        `json:"destDir,omitempty"`
	PreserveStructure *bool         `json:"preserveStructure,omitempty"`
	FailIfEmpty       *bool         `json:"failIfEmpty,omitempty"`
	Overwrite         OverwriteMode `json:"overwrite,omitempty"`
	Reserve           *bool         `json:"reserve,omitempty"`
	NoCompress        *bool         `json:"noCompress,omitempty"`
}

// RegEntrySpec specifies a declarative registry entry.
type RegEntrySpec struct {
	Root              RegRoot      `json:"root"`
	Subkey            string       `json:"subkey"`
	Name              string       `json:"name"`
	Kind              RegValueKind `json:"kind,omitempty"`
	Value             string       `json:"value"`
	RemoveOnUninstall *bool        `json:"removeOnUninstall,omitempty"`
}

// IniEntrySpec specifies a declarative INI file entry.
type IniEntrySpec struct {
	File              string `json:"file"`
	Section           string `json:"section"`
	Key               string `json:"key"`
	Value             string `json:"value"`
	RemoveOnUninstall *bool  `json:"removeOnUninstall,omitempty"`
}

// ShortcutSpec specifies a Windows shell link (.lnk) entry.
type ShortcutSpec struct {
	Link              string        `json:"link"`
	Target            string        `json:"target"`
	Parameters        string        `json:"parameters,omitempty"`
	IconFile          string        `json:"iconFile,omitempty"`
	IconIndex         uint16        `json:"iconIndex,omitempty"`
	ShowCmd           ShowWindowCmd `json:"showCmd,omitempty"`
	Hotkey            uint16        `json:"hotkey,omitempty"`
	Description       string        `json:"description,omitempty"`
	NoWorkingDir      *bool         `json:"noWorkingDir,omitempty"`
	RemoveOnUninstall *bool         `json:"removeOnUninstall,omitempty"`
}

// EnvVarSpec specifies a declarative environment variable or PATH entry.
type EnvVarSpec struct {
	Scope             EnvScope `json:"scope,omitempty"`
	Name              string   `json:"name"`
	Value             string   `json:"value"`
	AppendPath        *bool    `json:"appendPath,omitempty"`
	PrependPath       *bool    `json:"prependPath,omitempty"`
	RemoveOnUninstall *bool    `json:"removeOnUninstall,omitempty"`
}

// ArpSpec configures Windows Add/Remove Programs (Uninstall) metadata.
type ArpSpec struct {
	Enabled              *bool   `json:"enabled,omitempty"`
	RegistryRoot         RegRoot `json:"registryRoot,omitempty"`
	RegistryKey          string  `json:"registryKey,omitempty"`
	DisplayName          string  `json:"displayName,omitempty"`
	DisplayVersion       string  `json:"displayVersion,omitempty"`
	Publisher            string  `json:"publisher,omitempty"`
	DisplayIcon          string  `json:"displayIcon,omitempty"`
	InstallLocation      string  `json:"installLocation,omitempty"`
	UninstallString      string  `json:"uninstallString,omitempty"`
	QuietUninstallString string  `json:"quietUninstallString,omitempty"`
	URLInfoAbout         string  `json:"urlInfoAbout,omitempty"`
	HelpLink             string  `json:"helpLink,omitempty"`
	URLUpdateInfo        string  `json:"urlUpdateInfo,omitempty"`
	Contact              string  `json:"contact,omitempty"`
	Comments             string  `json:"comments,omitempty"`
	EstimatedSizeKb      *uint64 `json:"estimatedSizeKb,omitempty"`
	NoModify             *bool   `json:"noModify,omitempty"`
	NoRepair             *bool   `json:"noRepair,omitempty"`
}

// UpgradeSpec configures declarative upgrade, downgrade, and process-close rules.
type UpgradeSpec struct {
	Mode                  UpgradeMode           `json:"mode,omitempty"`
	OnFailure             UpgradeFailurePolicy  `json:"onFailure,omitempty"`
	VerifyPublisher       *bool                 `json:"verifyPublisher,omitempty"`
	AuthorizedKeys        []string              `json:"authorizedKeys,omitempty"`
	AllowDowngrade        *bool                 `json:"allowDowngrade,omitempty"`
	MinUpgradeVersion     string                `json:"minUpgradeVersion,omitempty"`
	LegacyMigration       LegacyMigrationPolicy `json:"legacyMigration,omitempty"`
	VerifyTarget          string                `json:"verifyTarget,omitempty"`
	CloseProcesses        []string              `json:"closeProcesses,omitempty"`
	RegistryRoot          RegRoot               `json:"registryRoot,omitempty"`
	RegistryKey           string                `json:"registryKey,omitempty"`
	FailurePrompt         string                `json:"failurePrompt,omitempty"`
	ProcessCloseTimeoutMs *uint32               `json:"processCloseTimeoutMs,omitempty"`
}

// UninstallSpec configures the embedded uninstaller and automatic cleanup.
type UninstallSpec struct {
	Enabled          *bool                  `json:"enabled,omitempty"`
	AutoUninstall    *bool                  `json:"autoUninstall,omitempty"`
	Filename         string                 `json:"filename,omitempty"`
	Payload          UninstallerPayloadMode `json:"payload,omitempty"`
	DeleteInstallDir *bool                  `json:"deleteInstallDir,omitempty"`
	Steps            *StepList              `json:"steps,omitempty"`
	Run              *StepList              `json:"run,omitempty"`
	Sections         []SectionSpec          `json:"sections,omitempty"`
	Pages            []PageSpec             `json:"pages,omitempty"`
}

// LanguageSpec declares a supported installer language and its string overrides.
type LanguageSpec struct {
	LangID   uint16            `json:"langId"`
	Name     string            `json:"name,omitempty"`
	FontName string            `json:"fontName,omitempty"`
	FontSize *uint32           `json:"fontSize,omitempty"`
	RTL      *bool             `json:"rtl,omitempty"`
	File     string            `json:"file,omitempty"`
	Strings  map[string]string `json:"strings,omitempty"`
}

// SpecFunction declares a named VM function (native AST or $script body).
type SpecFunction struct {
	Name   string    `json:"name"`
	Params []string  `json:"params,omitempty"`
	Body   *StepList `json:"body"`
}

// CallbacksSpec defines lifecycle callback hooks for installer or uninstaller.
type CallbacksSpec struct {
	OnInit             *CallbackAction `json:"onInit,omitempty"`
	OnInstSuccess      *CallbackAction `json:"onInstSuccess,omitempty"`
	OnInstFailed       *CallbackAction `json:"onInstFailed,omitempty"`
	OnUserAbort        *CallbackAction `json:"onUserAbort,omitempty"`
	OnGuiInit          *CallbackAction `json:"onGuiInit,omitempty"`
	OnGuiEnd           *CallbackAction `json:"onGuiEnd,omitempty"`
	OnMouseOverSection *CallbackAction `json:"onMouseOverSection,omitempty"`
	OnVerifyInstDir    *CallbackAction `json:"onVerifyInstDir,omitempty"`
	OnSelChange        *CallbackAction `json:"onSelChange,omitempty"`
	OnRebootFailed     *CallbackAction `json:"onRebootFailed,omitempty"`
}

// Ptr returns a pointer to a copy of v (useful for optional struct fields and RunOptions).
func Ptr[T any](v T) *T { return &v }

func boolPtr(v bool) *bool    { return &v }
func strPtr(v string) *string { return &v }
func u16Ptr(v uint16) *uint16 { return &v }
func u32Ptr(v uint32) *uint32 { return &v }
func u64Ptr(v uint64) *uint64 { return &v }
func i32Ptr(v int32) *int32   { return &v }
func i64Ptr(v int64) *int64   { return &v }

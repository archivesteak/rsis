package rsis

// ProtocolVersion is the wire protocol version spoken by rsis sdk subcommands.
const ProtocolVersion = "rsis-sdk/v1"

// SDKVersion is the version reported in the SdkRequest metadata envelope.
const SDKVersion = "0.1.0"

// TargetArch selects the target Windows CPU architecture.
type TargetArch string

const (
	ArchX86   TargetArch = "x86"
	ArchX64   TargetArch = "x64"
	ArchARM64 TargetArch = "arm64"
)

// CompressionCodec selects the payload compression algorithm.
type CompressionCodec string

const (
	CodecNone CompressionCodec = "none"
	CodecZstd CompressionCodec = "zstd"
	CodecLZMA CompressionCodec = "lzma"
)

// CompressMode controls compression behavior.
type CompressMode string

const (
	CompressModeAuto  CompressMode = "auto"
	CompressModeForce CompressMode = "force"
	CompressModeOff   CompressMode = "off"
)

// SilentInstall controls default installer silence mode.
type SilentInstall string

const (
	SilentInstallNormal    SilentInstall = "normal"
	SilentInstallSilent    SilentInstall = "silent"
	SilentInstallSilentLog SilentInstall = "silentLog"
)

// SilentUninstall controls default uninstaller silence mode.
type SilentUninstall string

const (
	SilentUninstallNormal SilentUninstall = "normal"
	SilentUninstallSilent SilentUninstall = "silent"
)

// ShowDetails controls installation/uninstallation log visibility.
type ShowDetails string

const (
	ShowDetailsHide      ShowDetails = "hide"
	ShowDetailsShow      ShowDetails = "show"
	ShowDetailsNeverShow ShowDetails = "neverShow"
)

// ExecutionLevel controls the UAC requestedExecutionLevel manifest entry.
type ExecutionLevel string

const (
	ExecLevelNone    ExecutionLevel = "none"
	ExecLevelUser    ExecutionLevel = "user"
	ExecLevelHighest ExecutionLevel = "highest"
	ExecLevelAdmin   ExecutionLevel = "admin"
)

// DpiAware controls the dpiAware manifest setting.
type DpiAware string

const (
	DpiAwareNotSet     DpiAware = "notSet"
	DpiAwareFalse      DpiAware = "false"
	DpiAwareTrue       DpiAware = "true"
	DpiAwarePerMonitor DpiAware = "perMonitor"
	DpiAwareExplorer   DpiAware = "explorer"
)

// LongPathAware controls the longPathAware manifest setting.
type LongPathAware string

const (
	LongPathNotSet LongPathAware = "notSet"
	LongPathFalse  LongPathAware = "false"
	LongPathTrue   LongPathAware = "true"
)

// CrcCheck controls installer integrity CRC verification.
type CrcCheck string

const (
	CrcCheckOn    CrcCheck = "on"
	CrcCheckOff   CrcCheck = "off"
	CrcCheckForce CrcCheck = "force"
)

// BrandingTrim controls branding text whitespace trimming.
type BrandingTrim string

const (
	BrandingTrimNone   BrandingTrim = "none"
	BrandingTrimLeft   BrandingTrim = "left"
	BrandingTrimRight  BrandingTrim = "right"
	BrandingTrimCenter BrandingTrim = "center"
)

// BrandingPosition places an outer-dialog branding image slot.
type BrandingPosition string

const (
	BrandingPosTop    BrandingPosition = "top"
	BrandingPosLeft   BrandingPosition = "left"
	BrandingPosBottom BrandingPosition = "bottom"
	BrandingPosRight  BrandingPosition = "right"
)

// UiTheme selects the installer UI style.
type UiTheme string

const (
	ThemeClassic UiTheme = "classic"
	ThemeMUI2    UiTheme = "mui2"
	ThemeSilent  UiTheme = "silent"
)

// UiColorScheme selects the window light/dark scheme.
type UiColorScheme string

const (
	ColorSchemeLight  UiColorScheme = "light"
	ColorSchemeDark   UiColorScheme = "dark"
	ColorSchemeSystem UiColorScheme = "system"
)

// UiBackdrop selects the Windows 11 DWM backdrop material.
type UiBackdrop string

const (
	BackdropNone    UiBackdrop = "none"
	BackdropMica    UiBackdrop = "mica"
	BackdropMicaAlt UiBackdrop = "micaAlt"
	BackdropAcrylic UiBackdrop = "acrylic"
)

// UiCornerPreference selects the DWM window corner rounding preference.
type UiCornerPreference string

const (
	CornerDefault    UiCornerPreference = "default"
	CornerRound      UiCornerPreference = "round"
	CornerRoundSmall UiCornerPreference = "roundSmall"
	CornerSquare     UiCornerPreference = "square"
)

// PageKind identifies a wizard page or custom screen kind.
type PageKind string

const (
	PageKindLicense       PageKind = "license"
	PageKindComponents    PageKind = "components"
	PageKindDirectory     PageKind = "directory"
	PageKindInstFiles     PageKind = "instFiles"
	PageKindUninstConfirm PageKind = "uninstConfirm"
	PageKindCompleted     PageKind = "completed"
	PageKindCustom        PageKind = "custom"
	PageKindWelcome       PageKind = "welcome"
	PageKindFinish        PageKind = "finish"
	PageKindNativeCustom  PageKind = "nativeCustom"
)

// LayoutNodeKind identifies a declarative auto-layout container kind.
type LayoutNodeKind string

const (
	LayoutColumn LayoutNodeKind = "column"
	LayoutRow    LayoutNodeKind = "row"
	LayoutGrid   LayoutNodeKind = "grid"
	LayoutStack  LayoutNodeKind = "stack"
	LayoutSpacer LayoutNodeKind = "spacer"
	LayoutCard   LayoutNodeKind = "card"
)

// LayoutAlign controls cross-axis alignment inside a layout container.
type LayoutAlign string

const (
	AlignStart   LayoutAlign = "start"
	AlignCenter  LayoutAlign = "center"
	AlignEnd     LayoutAlign = "end"
	AlignStretch LayoutAlign = "stretch"
)

// LayoutJustify controls main-axis justification inside a layout container.
type LayoutJustify string

const (
	JustifyStart        LayoutJustify = "start"
	JustifyCenter       LayoutJustify = "center"
	JustifyEnd          LayoutJustify = "end"
	JustifySpaceBetween LayoutJustify = "spaceBetween"
	JustifySpaceAround  LayoutJustify = "spaceAround"
)

// CustomControlKind identifies a native custom control kind.
type CustomControlKind string

const (
	ControlLabel          CustomControlKind = "label"
	ControlTextInput      CustomControlKind = "textInput"
	ControlPasswordInput  CustomControlKind = "passwordInput"
	ControlCheckbox       CustomControlKind = "checkbox"
	ControlRadioButton    CustomControlKind = "radioButton"
	ControlComboBox       CustomControlKind = "comboBox"
	ControlDirPicker      CustomControlKind = "dirPicker"
	ControlFilePicker     CustomControlKind = "filePicker"
	ControlGroupBox       CustomControlKind = "groupBox"
	ControlButton         CustomControlKind = "button"
	ControlLink           CustomControlKind = "link"
	ControlProgressBar    CustomControlKind = "progressBar"
	ControlHLine          CustomControlKind = "hLine"
	ControlVLine          CustomControlKind = "vLine"
	ControlBitmap         CustomControlKind = "bitmap"
	ControlIcon           CustomControlKind = "icon"
	ControlListBox        CustomControlKind = "listBox"
	ControlRichText       CustomControlKind = "richText"
	ControlCard           CustomControlKind = "card"
	ControlAccentButton   CustomControlKind = "accentButton"
	ControlModernProgress CustomControlKind = "modernProgress"
	ControlImage          CustomControlKind = "image"
	ControlCanvas         CustomControlKind = "canvas"
	ControlSlider         CustomControlKind = "slider"
)

// ImageFit controls image scaling inside an image control.
type ImageFit string

const (
	FitContain ImageFit = "contain"
	FitCover   ImageFit = "cover"
	FitStretch ImageFit = "stretch"
)

// OverwriteMode controls file overwrite behavior during extraction.
type OverwriteMode string

const (
	OverwriteOn      OverwriteMode = "on"
	OverwriteOff     OverwriteMode = "off"
	OverwriteTry     OverwriteMode = "try"
	OverwriteIfNewer OverwriteMode = "ifNewer"
	OverwriteIfDiff  OverwriteMode = "ifDiff"
)

// RegRoot identifies a Windows registry hive (including wow64 view variants).
type RegRoot string

const (
	RegHKCR     RegRoot = "HKCR"
	RegHKCU     RegRoot = "HKCU"
	RegHKLM     RegRoot = "HKLM"
	RegHKU      RegRoot = "HKU"
	RegHKPD     RegRoot = "HKPD"
	RegHKCC     RegRoot = "HKCC"
	RegHKDD     RegRoot = "HKDD"
	RegSHCTX    RegRoot = "SHCTX"
	RegHKCR32   RegRoot = "HKCR32"
	RegHKCR64   RegRoot = "HKCR64"
	RegHKCRANY  RegRoot = "HKCRANY"
	RegHKCU32   RegRoot = "HKCU32"
	RegHKCU64   RegRoot = "HKCU64"
	RegHKCUANY  RegRoot = "HKCUANY"
	RegHKLM32   RegRoot = "HKLM32"
	RegHKLM64   RegRoot = "HKLM64"
	RegHKLMANY  RegRoot = "HKLMANY"
	RegSHCTX32  RegRoot = "SHCTX32"
	RegSHCTX64  RegRoot = "SHCTX64"
	RegSHCTXANY RegRoot = "SHCTXANY"
)

// RegValueKind identifies a Windows registry value type.
type RegValueKind string

const (
	RegKindSZ       RegValueKind = "sz"
	RegKindExpandSZ RegValueKind = "expandSz"
	RegKindDword    RegValueKind = "dword"
	RegKindQword    RegValueKind = "qword"
	RegKindBinary   RegValueKind = "binary"
	RegKindMultiSZ  RegValueKind = "multiSz"
	RegKindNone     RegValueKind = "none"
)

// ShowWindowCmd selects the Win32 ShowWindow command for shortcuts and ShellExecute.
type ShowWindowCmd string

const (
	SWHide            ShowWindowCmd = "hide"
	SWShowNormal      ShowWindowCmd = "showNormal"
	SWShowMinimized   ShowWindowCmd = "showMinimized"
	SWShowMaximized   ShowWindowCmd = "showMaximized"
	SWShowNoActivate  ShowWindowCmd = "showNoActivate"
	SWShow            ShowWindowCmd = "show"
	SWMinimize        ShowWindowCmd = "minimize"
	SWShowMinNoActive ShowWindowCmd = "showMinNoActive"
	SWShowNA          ShowWindowCmd = "showNa"
	SWRestore         ShowWindowCmd = "restore"
	SWShowDefault     ShowWindowCmd = "showDefault"
	SWForceMinimize   ShowWindowCmd = "forceMinimize"
)

// EnvScope selects user or machine environment variable scope.
type EnvScope string

const (
	EnvUser    EnvScope = "user"
	EnvMachine EnvScope = "machine"
)

// UpgradeMode configures declarative upgrade handling.
type UpgradeMode string

const (
	UpgradeNone      UpgradeMode = "none"
	UpgradeReinstall UpgradeMode = "reinstall"
	UpgradeInPlace   UpgradeMode = "inPlace"
)

// UpgradeFailurePolicy controls behavior when upgrade verification fails.
type UpgradeFailurePolicy string

const (
	UpgradeOnFailurePrompt UpgradeFailurePolicy = "prompt"
	UpgradeOnFailureAbort  UpgradeFailurePolicy = "abort"
	UpgradeOnFailureIgnore UpgradeFailurePolicy = "ignore"
)

// LegacyMigrationPolicy controls migration from unsigned/legacy installations.
type LegacyMigrationPolicy string

const (
	LegacyMigrationAuto   LegacyMigrationPolicy = "auto"
	LegacyMigrationBlock  LegacyMigrationPolicy = "block"
	LegacyMigrationPrompt LegacyMigrationPolicy = "prompt"
	LegacyMigrationAllow  LegacyMigrationPolicy = "allow"
)

// UninstallerPayloadMode selects how the embedded uninstaller is packaged.
type UninstallerPayloadMode string

const (
	UninstPayloadCompact    UninstallerPayloadMode = "compact"
	UninstPayloadStandalone UninstallerPayloadMode = "standalone"
)

// KnownFolderID identifies a Windows known folder reference inside VM expressions.
type KnownFolderID string

const (
	FolderWinDir             KnownFolderID = "winDir"
	FolderSysDir             KnownFolderID = "sysDir"
	FolderSMPrograms         KnownFolderID = "smPrograms"
	FolderSMStartup          KnownFolderID = "smStartup"
	FolderDesktop            KnownFolderID = "desktop"
	FolderStartMenu          KnownFolderID = "startMenu"
	FolderQuickLaunch        KnownFolderID = "quickLaunch"
	FolderDocuments          KnownFolderID = "documents"
	FolderSendTo             KnownFolderID = "sendTo"
	FolderRecent             KnownFolderID = "recent"
	FolderFavorites          KnownFolderID = "favorites"
	FolderMusic              KnownFolderID = "music"
	FolderPictures           KnownFolderID = "pictures"
	FolderVideos             KnownFolderID = "videos"
	FolderNetHood            KnownFolderID = "netHood"
	FolderFonts              KnownFolderID = "fonts"
	FolderTemplates          KnownFolderID = "templates"
	FolderAppData            KnownFolderID = "appData"
	FolderLocalAppData       KnownFolderID = "localAppData"
	FolderPrintHood          KnownFolderID = "printHood"
	FolderInternetCache      KnownFolderID = "internetCache"
	FolderCookies            KnownFolderID = "cookies"
	FolderHistory            KnownFolderID = "history"
	FolderProfile            KnownFolderID = "profile"
	FolderAdminTools         KnownFolderID = "adminTools"
	FolderResources          KnownFolderID = "resources"
	FolderResourcesLocalized KnownFolderID = "resourcesLocalized"
	FolderCDBurnArea         KnownFolderID = "cdBurnArea"
	FolderUserAppData        KnownFolderID = "userAppData"
	FolderUserLocalAppData   KnownFolderID = "userLocalAppData"
	FolderUserTemplates      KnownFolderID = "userTemplates"
	FolderUserStartMenu      KnownFolderID = "userStartMenu"
	FolderUserSMPrograms     KnownFolderID = "userSmPrograms"
	FolderUserDesktop        KnownFolderID = "userDesktop"
	FolderCommonLocalAppData KnownFolderID = "commonLocalAppData"
	FolderCommonProgramData  KnownFolderID = "commonProgramData"
	FolderCommonTemplates    KnownFolderID = "commonTemplates"
	FolderCommonStartMenu    KnownFolderID = "commonStartMenu"
	FolderCommonSMPrograms   KnownFolderID = "commonSmPrograms"
	FolderCommonDesktop      KnownFolderID = "commonDesktop"
	FolderProgramFiles       KnownFolderID = "programFiles"
	FolderProgramFiles32     KnownFolderID = "programFiles32"
	FolderProgramFiles64     KnownFolderID = "programFiles64"
	FolderCommonFiles        KnownFolderID = "commonFiles"
	FolderCommonFiles32      KnownFolderID = "commonFiles32"
	FolderCommonFiles64      KnownFolderID = "commonFiles64"
	FolderDownloads          KnownFolderID = "downloads"
)

// BuiltinVarID identifies a built-in installer VM variable.
type BuiltinVarID string

const (
	BuiltinInstDir              BuiltinVarID = "instDir"
	BuiltinOutDir               BuiltinVarID = "outDir"
	BuiltinOrigOutDir           BuiltinVarID = "origOutDir"
	BuiltinExeDir               BuiltinVarID = "exeDir"
	BuiltinExePath              BuiltinVarID = "exePath"
	BuiltinExeFile              BuiltinVarID = "exeFile"
	BuiltinTempDir              BuiltinVarID = "tempDir"
	BuiltinPluginsDir           BuiltinVarID = "pluginsDir"
	BuiltinLanguage             BuiltinVarID = "language"
	BuiltinCmdLine              BuiltinVarID = "cmdLine"
	BuiltinHwndParent           BuiltinVarID = "hwndParent"
	BuiltinClickText            BuiltinVarID = "clickText"
	BuiltinAppName              BuiltinVarID = "appName"
	BuiltinSilent               BuiltinVarID = "silent"
	BuiltinRebootFlag           BuiltinVarID = "rebootFlag"
	BuiltinErrorFlag            BuiltinVarID = "errorFlag"
	BuiltinAbortFlag            BuiltinVarID = "abortFlag"
	BuiltinInstDirError         BuiltinVarID = "instDirError"
	BuiltinShellContextAllUsers BuiltinVarID = "shellContextAllUsers"
	BuiltinRegView              BuiltinVarID = "regView"
	BuiltinOverwriteMode        BuiltinVarID = "overwriteMode"
	BuiltinDetailsPrint         BuiltinVarID = "detailsPrint"
	BuiltinAllowSkipFiles       BuiltinVarID = "allowSkipFiles"
	BuiltinAutoClose            BuiltinVarID = "autoClose"
	BuiltinCurrentPage          BuiltinVarID = "currentPage"
)

// UnaryOp identifies a unary VM expression operator.
type UnaryOp string

const (
	UnaryNeg    UnaryOp = "neg"
	UnaryNot    UnaryOp = "not"
	UnaryBitNot UnaryOp = "bitNot"
	UnaryToInt  UnaryOp = "toInt"
	UnaryToStr  UnaryOp = "toStr"
)

// BinaryOp identifies a binary VM expression operator.
type BinaryOp string

const (
	BinAdd     BinaryOp = "add"
	BinSub     BinaryOp = "sub"
	BinMul     BinaryOp = "mul"
	BinDiv     BinaryOp = "div"
	BinMod     BinaryOp = "mod"
	BinBitAnd  BinaryOp = "bitAnd"
	BinBitOr   BinaryOp = "bitOr"
	BinBitXor  BinaryOp = "bitXor"
	BinShl     BinaryOp = "shl"
	BinSar     BinaryOp = "sar"
	BinShr     BinaryOp = "shr"
	BinEq       BinaryOp = "eq"
	BinNe       BinaryOp = "ne"
	BinStrictEq BinaryOp = "strictEq"
	BinStrictNe BinaryOp = "strictNe"
	BinLt       BinaryOp = "lt"
	BinLe      BinaryOp = "le"
	BinGt      BinaryOp = "gt"
	BinGe      BinaryOp = "ge"
	BinStrEq   BinaryOp = "strEq"
	BinStrNe   BinaryOp = "strNe"
	BinStrEqCI BinaryOp = "strEqCi"
	BinStrNeCI BinaryOp = "strNeCi"
	BinAnd     BinaryOp = "and"
	BinOr      BinaryOp = "or"
	BinConcat  BinaryOp = "concat"
)

// StrOpKind identifies a string operation inside Expr{Type:"strOp"}.
type StrOpKind string

const (
	StrOpLen        StrOpKind = "len"
	StrOpSlice      StrOpKind = "slice"
	StrOpLower      StrOpKind = "lower"
	StrOpUpper      StrOpKind = "upper"
	StrOpTrim       StrOpKind = "trim"
	StrOpContains   StrOpKind = "contains"
	StrOpStartsWith StrOpKind = "startsWith"
	StrOpEndsWith   StrOpKind = "endsWith"
	StrOpReplace    StrOpKind = "replace"
	StrOpSplit      StrOpKind = "split"
	StrOpIndexOf    StrOpKind = "indexOf"
)

// ListOpKind identifies a list/map operation inside Expr{Type:"listOp"}.
type ListOpKind string

const (
	ListOpLen       ListOpKind = "len"
	ListOpPush      ListOpKind = "push"
	ListOpPop       ListOpKind = "pop"
	ListOpJoin      ListOpKind = "join"
	ListOpContains  ListOpKind = "contains"
	ListOpMapKeys   ListOpKind = "mapKeys"
	ListOpMapHas    ListOpKind = "mapHas"
	ListOpMapDelete ListOpKind = "mapDelete"
)

// WinVerField identifies a Windows version field queried by WinVer.
type WinVerField string

const (
	WinVerMajor       WinVerField = "major"
	WinVerMinor       WinVerField = "minor"
	WinVerBuild       WinVerField = "build"
	WinVerServicePack WinVerField = "servicePack"
	WinVerProduct     WinVerField = "product"
	WinVerNtddiMajMin WinVerField = "ntddiMajMin"
)

// NsDialogOp identifies an nsDialogs VM operation.
type NsDialogOp string

const (
	NsDialogCreate             NsDialogOp = "create"
	NsDialogCreateControl      NsDialogOp = "createControl"
	NsDialogSetRTL             NsDialogOp = "setRtl"
	NsDialogShow               NsDialogOp = "show"
	NsDialogOnClick            NsDialogOp = "onClick"
	NsDialogOnChange           NsDialogOp = "onChange"
	NsDialogOnNotify           NsDialogOp = "onNotify"
	NsDialogOnBack             NsDialogOp = "onBack"
	NsDialogSetUserData        NsDialogOp = "setUserData"
	NsDialogGetUserData        NsDialogOp = "getUserData"
	NsDialogCreateTimer        NsDialogOp = "createTimer"
	NsDialogKillTimer          NsDialogOp = "killTimer"
	NsDialogSelectFileDialog   NsDialogOp = "selectFileDialog"
	NsDialogSelectFolderDialog NsDialogOp = "selectFolderDialog"
)

// StartMenuOp identifies a StartMenu VM operation.
type StartMenuOp string

const (
	StartMenuInit StartMenuOp = "init"
	StartMenuShow StartMenuOp = "show"
)

// UserInfoOp identifies a UserInfo VM operation.
type UserInfoOp string

const (
	UserInfoGetAccountType         UserInfoOp = "getAccountType"
	UserInfoGetOriginalAccountType UserInfoOp = "getOriginalAccountType"
	UserInfoGetName                UserInfoOp = "getName"
)

// UiControlState action opcodes (0..=15) matching PROTOCOL.md Section 7.
const (
	UIActionSetEnabled     uint8 = 0
	UIActionSetVisible     uint8 = 1
	UIActionGetState       uint8 = 2
	UIActionSetState       uint8 = 3
	UIActionSetColors      uint8 = 4
	UIActionSetFont        uint8 = 5
	UIActionAddItem        uint8 = 6
	UIActionGetSelection   uint8 = 7
	UIActionSetImage       uint8 = 8
	UIActionGetText        uint8 = 9
	UIActionSetText        uint8 = 10
	UIActionSetBounds      uint8 = 11
	UIActionSetPlaceholder uint8 = 12
	UIActionSetProgress    uint8 = 13
	UIActionSetMarquee     uint8 = 14
	UIActionSetTooltip     uint8 = 15
)

// UiWizardButton target IDs (0..=2).
const (
	UIButtonNext   uint8 = 0
	UIButtonBack   uint8 = 1
	UIButtonCancel uint8 = 2
)

// UiWizardButton action opcodes (0..=2).
const (
	UIButtonActionEnabled uint8 = 0
	UIButtonActionVisible uint8 = 1
	UIButtonActionText    uint8 = 2
)

// UiCanvas opcodes (0..=9) matching PROTOCOL.md Section 7.
const (
	CanvasOpClear        uint8 = 0
	CanvasOpFillRect     uint8 = 1
	CanvasOpStrokeRect   uint8 = 2
	CanvasOpFillGradient uint8 = 3
	CanvasOpFillCircle   uint8 = 4
	CanvasOpStrokeCircle uint8 = 5
	CanvasOpDrawLine     uint8 = 6
	CanvasOpDrawText     uint8 = 7
	CanvasOpDrawImage    uint8 = 8
	CanvasOpFlush        uint8 = 9
)

// UiSetTheme sentinel constants.
const (
	ThemeUnchanged  string = ""
	AccentUnchanged int64  = -2
	AccentSystem    int64  = -1
)

// Common Win32 MessageBox flags.
const (
	MBOK              uint32 = 0x00000000
	MBOKCancel        uint32 = 0x00000001
	MBAbortRetryIgnore uint32 = 0x00000002
	MBYesNoCancel     uint32 = 0x00000003
	MBYesNo           uint32 = 0x00000004
	MBRetryCancel     uint32 = 0x00000005
	MBIconError       uint32 = 0x00000010
	MBIconQuestion    uint32 = 0x00000020
	MBIconWarning     uint32 = 0x00000030
	MBIconInformation uint32 = 0x00000040
)

// Common Windows LANGID constants for LangString and Language declarations.
const (
	LangEnglishUS          uint16 = 1033
	LangGerman             uint16 = 1031
	LangFrench             uint16 = 1036
	LangSpanish            uint16 = 3082
	LangJapanese           uint16 = 1041
	LangChineseSimplified  uint16 = 2052
	LangChineseTraditional uint16 = 1028
	LangKorean             uint16 = 1042
	LangRussian            uint16 = 1049
	LangPortugueseBrazil   uint16 = 1046
	LangItalian            uint16 = 1040
	LangDutch              uint16 = 1043
	LangPolish             uint16 = 1045
	LangArabic             uint16 = 1025
	LangHebrew             uint16 = 1037
)

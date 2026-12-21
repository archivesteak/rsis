"""Canonical RSIS SDK string and integer enumerations (rsis-sdk/v1)."""

from __future__ import annotations

from enum import Enum, IntEnum


class _StrEnum(str, Enum):
    """Python 3.10-compatible string enum."""

    def __str__(self) -> str:
        return self.value


class Arch(_StrEnum):
    X86 = "x86"
    X64 = "x64"
    ARM64 = "arm64"


class CompressionCodec(_StrEnum):
    NONE = "none"
    ZSTD = "zstd"
    LZMA = "lzma"


class CompressMode(_StrEnum):
    AUTO = "auto"
    FORCE = "force"
    OFF = "off"


class OverwriteMode(_StrEnum):
    ON = "on"
    OFF = "off"
    TRY = "try"
    IF_NEWER = "ifNewer"
    IF_DIFF = "ifDiff"


class SilentInstall(_StrEnum):
    NORMAL = "normal"
    SILENT = "silent"
    SILENT_LOG = "silentLog"


class SilentUninstall(_StrEnum):
    NORMAL = "normal"
    SILENT = "silent"


class ShowDetails(_StrEnum):
    HIDE = "hide"
    SHOW = "show"
    NEVER_SHOW = "neverShow"


class ExecutionLevel(_StrEnum):
    NONE = "none"
    USER = "user"
    HIGHEST = "highest"
    ADMIN = "admin"


class DpiAware(_StrEnum):
    NOT_SET = "notSet"
    FALSE = "false"
    TRUE = "true"
    PER_MONITOR = "perMonitor"
    EXPLORER = "explorer"


class LongPathAware(_StrEnum):
    NOT_SET = "notSet"
    FALSE = "false"
    TRUE = "true"


class CrcCheck(_StrEnum):
    ON = "on"
    OFF = "off"
    FORCE = "force"


class BrandingTrim(_StrEnum):
    NONE = "none"
    LEFT = "left"
    RIGHT = "right"
    CENTER = "center"


class BrandingPosition(_StrEnum):
    TOP = "top"
    LEFT = "left"
    BOTTOM = "bottom"
    RIGHT = "right"


class UiTheme(_StrEnum):
    CLASSIC = "classic"
    MUI2 = "mui2"
    SILENT = "silent"


class ColorScheme(_StrEnum):
    LIGHT = "light"
    DARK = "dark"
    SYSTEM = "system"


class Backdrop(_StrEnum):
    NONE = "none"
    MICA = "mica"
    MICA_ALT = "micaAlt"
    ACRYLIC = "acrylic"


class CornerPreference(_StrEnum):
    DEFAULT = "default"
    ROUND = "round"
    ROUND_SMALL = "roundSmall"
    SQUARE = "square"


class PageKind(_StrEnum):
    LICENSE = "license"
    COMPONENTS = "components"
    DIRECTORY = "directory"
    INST_FILES = "instFiles"
    UNINST_CONFIRM = "uninstConfirm"
    COMPLETED = "completed"
    CUSTOM = "custom"
    WELCOME = "welcome"
    FINISH = "finish"
    NATIVE_CUSTOM = "nativeCustom"


class LayoutKind(_StrEnum):
    COLUMN = "column"
    ROW = "row"
    GRID = "grid"
    STACK = "stack"
    SPACER = "spacer"
    CARD = "card"


class LayoutAlign(_StrEnum):
    START = "start"
    CENTER = "center"
    END = "end"
    STRETCH = "stretch"


class LayoutJustify(_StrEnum):
    START = "start"
    CENTER = "center"
    END = "end"
    SPACE_BETWEEN = "spaceBetween"
    SPACE_AROUND = "spaceAround"


class ControlKind(_StrEnum):
    LABEL = "label"
    TEXT_INPUT = "textInput"
    PASSWORD_INPUT = "passwordInput"
    CHECKBOX = "checkbox"
    RADIO_BUTTON = "radioButton"
    COMBO_BOX = "comboBox"
    DIR_PICKER = "dirPicker"
    FILE_PICKER = "filePicker"
    GROUP_BOX = "groupBox"
    BUTTON = "button"
    LINK = "link"
    PROGRESS_BAR = "progressBar"
    H_LINE = "hLine"
    V_LINE = "vLine"
    BITMAP = "bitmap"
    ICON = "icon"
    LIST_BOX = "listBox"
    RICH_TEXT = "richText"
    CARD = "card"
    ACCENT_BUTTON = "accentButton"
    MODERN_PROGRESS = "modernProgress"
    IMAGE = "image"
    CANVAS = "canvas"
    SLIDER = "slider"


class ImageFit(_StrEnum):
    CONTAIN = "contain"
    COVER = "cover"
    STRETCH = "stretch"


class RegRoot(_StrEnum):
    HKCR = "HKCR"
    HKCU = "HKCU"
    HKLM = "HKLM"
    HKU = "HKU"
    HKPD = "HKPD"
    HKCC = "HKCC"
    HKDD = "HKDD"
    SHCTX = "SHCTX"
    HKCR32 = "HKCR32"
    HKCR64 = "HKCR64"
    HKCRANY = "HKCRANY"
    HKCU32 = "HKCU32"
    HKCU64 = "HKCU64"
    HKCUANY = "HKCUANY"
    HKLM32 = "HKLM32"
    HKLM64 = "HKLM64"
    HKLMANY = "HKLMANY"
    SHCTX32 = "SHCTX32"
    SHCTX64 = "SHCTX64"
    SHCTXANY = "SHCTXANY"


class RegValueKind(_StrEnum):
    SZ = "sz"
    EXPAND_SZ = "expandSz"
    DWORD = "dword"
    QWORD = "qword"
    BINARY = "binary"
    MULTI_SZ = "multiSz"
    NONE = "none"


class EnvScope(_StrEnum):
    USER = "user"
    MACHINE = "machine"


class ShowWindowCmd(_StrEnum):
    HIDE = "hide"
    SHOW_NORMAL = "showNormal"
    SHOW_MINIMIZED = "showMinimized"
    SHOW_MAXIMIZED = "showMaximized"
    SHOW_NO_ACTIVATE = "showNoActivate"
    SHOW = "show"
    MINIMIZE = "minimize"
    SHOW_MIN_NO_ACTIVE = "showMinNoActive"
    SHOW_NA = "showNa"
    RESTORE = "restore"
    SHOW_DEFAULT = "showDefault"
    FORCE_MINIMIZE = "forceMinimize"


class UpgradeMode(_StrEnum):
    NONE = "none"
    REINSTALL = "reinstall"
    IN_PLACE = "inPlace"


class UpgradeFailurePolicy(_StrEnum):
    PROMPT = "prompt"
    ABORT = "abort"
    IGNORE = "ignore"


class LegacyMigrationPolicy(_StrEnum):
    AUTO = "auto"
    BLOCK = "block"
    PROMPT = "prompt"
    ALLOW = "allow"


class UninstallerPayloadMode(_StrEnum):
    COMPACT = "compact"
    STANDALONE = "standalone"


class BuiltinVar(_StrEnum):
    INST_DIR = "instDir"
    OUT_DIR = "outDir"
    ORIG_OUT_DIR = "origOutDir"
    EXE_DIR = "exeDir"
    EXE_PATH = "exePath"
    EXE_FILE = "exeFile"
    TEMP_DIR = "tempDir"
    PLUGINS_DIR = "pluginsDir"
    LANGUAGE = "language"
    CMD_LINE = "cmdLine"
    HWND_PARENT = "hwndParent"
    CLICK_TEXT = "clickText"
    APP_NAME = "appName"
    SILENT = "silent"
    REBOOT_FLAG = "rebootFlag"
    ERROR_FLAG = "errorFlag"
    ABORT_FLAG = "abortFlag"
    INST_DIR_ERROR = "instDirError"
    SHELL_CONTEXT_ALL_USERS = "shellContextAllUsers"
    REG_VIEW = "regView"
    OVERWRITE_MODE = "overwriteMode"
    DETAILS_PRINT = "detailsPrint"
    ALLOW_SKIP_FILES = "allowSkipFiles"
    AUTO_CLOSE = "autoClose"
    CURRENT_PAGE = "currentPage"


class KnownFolder(_StrEnum):
    WIN_DIR = "winDir"
    SYS_DIR = "sysDir"
    SM_PROGRAMS = "smPrograms"
    SM_STARTUP = "smStartup"
    DESKTOP = "desktop"
    START_MENU = "startMenu"
    QUICK_LAUNCH = "quickLaunch"
    DOCUMENTS = "documents"
    SEND_TO = "sendTo"
    RECENT = "recent"
    FAVORITES = "favorites"
    MUSIC = "music"
    PICTURES = "pictures"
    VIDEOS = "videos"
    NET_HOOD = "netHood"
    FONTS = "fonts"
    TEMPLATES = "templates"
    APP_DATA = "appData"
    LOCAL_APP_DATA = "localAppData"
    PRINT_HOOD = "printHood"
    INTERNET_CACHE = "internetCache"
    COOKIES = "cookies"
    HISTORY = "history"
    PROFILE = "profile"
    ADMIN_TOOLS = "adminTools"
    RESOURCES = "resources"
    RESOURCES_LOCALIZED = "resourcesLocalized"
    CD_BURN_AREA = "cdBurnArea"
    USER_APP_DATA = "userAppData"
    USER_LOCAL_APP_DATA = "userLocalAppData"
    USER_TEMPLATES = "userTemplates"
    USER_START_MENU = "userStartMenu"
    USER_SM_PROGRAMS = "userSmPrograms"
    USER_DESKTOP = "userDesktop"
    COMMON_LOCAL_APP_DATA = "commonLocalAppData"
    COMMON_PROGRAM_DATA = "commonProgramData"
    COMMON_TEMPLATES = "commonTemplates"
    COMMON_START_MENU = "commonStartMenu"
    COMMON_SM_PROGRAMS = "commonSmPrograms"
    COMMON_DESKTOP = "commonDesktop"
    PROGRAM_FILES = "programFiles"
    PROGRAM_FILES32 = "programFiles32"
    PROGRAM_FILES64 = "programFiles64"
    COMMON_FILES = "commonFiles"
    COMMON_FILES32 = "commonFiles32"
    COMMON_FILES64 = "commonFiles64"
    DOWNLOADS = "downloads"


class WinVerField(_StrEnum):
    MAJOR = "major"
    MINOR = "minor"
    BUILD = "build"
    SERVICE_PACK = "servicePack"
    PRODUCT = "product"
    NTDDI_MAJ_MIN = "ntddiMajMin"


class NsDialogOp(_StrEnum):
    CREATE = "create"
    CREATE_CONTROL = "createControl"
    SET_RTL = "setRtl"
    SHOW = "show"
    ON_CLICK = "onClick"
    ON_CHANGE = "onChange"
    ON_NOTIFY = "onNotify"
    ON_BACK = "onBack"
    SET_USER_DATA = "setUserData"
    GET_USER_DATA = "getUserData"
    CREATE_TIMER = "createTimer"
    KILL_TIMER = "killTimer"
    SELECT_FILE_DIALOG = "selectFileDialog"
    SELECT_FOLDER_DIALOG = "selectFolderDialog"


class StartMenuOp(_StrEnum):
    INIT = "init"
    SHOW = "show"


class UserInfoOp(_StrEnum):
    GET_ACCOUNT_TYPE = "getAccountType"
    GET_ORIGINAL_ACCOUNT_TYPE = "getOriginalAccountType"
    GET_NAME = "getName"


class UiControlAction(IntEnum):
    SET_ENABLED = 0
    SET_VISIBLE = 1
    GET_STATE = 2
    SET_STATE = 3
    SET_COLORS = 4
    SET_FONT = 5
    ADD_ITEM = 6
    GET_SELECTION = 7
    SET_IMAGE = 8
    GET_TEXT = 9
    SET_TEXT = 10
    SET_BOUNDS = 11
    SET_PLACEHOLDER = 12
    SET_PROGRESS = 13
    SET_MARQUEE = 14
    SET_TOOLTIP = 15


class WizardButton(IntEnum):
    NEXT = 0
    BACK = 1
    CANCEL = 2


class WizardButtonAction(IntEnum):
    ENABLED = 0
    VISIBLE = 1
    TEXT = 2


class CanvasOp(IntEnum):
    CLEAR = 0
    FILL_RECT = 1
    STROKE_RECT = 2
    FILL_GRADIENT = 3
    FILL_CIRCLE = 4
    STROKE_CIRCLE = 5
    DRAW_LINE = 6
    DRAW_TEXT = 7
    DRAW_IMAGE = 8
    FLUSH = 9


# Sentinel constants for `uiSetTheme.accent_color`.
ACCENT_UNCHANGED = -2
ACCENT_SYSTEM = -1

# Sentinel constants for `uiControlState` action 4 (`setColors`).
COLOR_DEFAULT = -1
COLOR_TRANSPARENT = -1

__all__ = [
    "ACCENT_SYSTEM",
    "ACCENT_UNCHANGED",
    "Arch",
    "Backdrop",
    "BrandingPosition",
    "BrandingTrim",
    "BuiltinVar",
    "COLOR_DEFAULT",
    "COLOR_TRANSPARENT",
    "CanvasOp",
    "ColorScheme",
    "CompressMode",
    "CompressionCodec",
    "ControlKind",
    "CornerPreference",
    "CrcCheck",
    "DpiAware",
    "EnvScope",
    "ExecutionLevel",
    "ImageFit",
    "KnownFolder",
    "LayoutAlign",
    "LayoutJustify",
    "LayoutKind",
    "LegacyMigrationPolicy",
    "LongPathAware",
    "NsDialogOp",
    "OverwriteMode",
    "PageKind",
    "RegRoot",
    "RegValueKind",
    "ShowDetails",
    "ShowWindowCmd",
    "SilentInstall",
    "SilentUninstall",
    "StartMenuOp",
    "UiControlAction",
    "UiTheme",
    "UninstallerPayloadMode",
    "UpgradeFailurePolicy",
    "UpgradeMode",
    "UserInfoOp",
    "WinVerField",
    "WizardButton",
    "WizardButtonAction",
]

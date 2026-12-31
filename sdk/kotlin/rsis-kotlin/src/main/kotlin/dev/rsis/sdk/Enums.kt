package dev.rsis.sdk

/**
 * Target Windows CPU architecture (`spec.arch` / `options.arch`).
 */
enum class TargetArch(val wireValue: String) {
    X86("x86"),
    X64("x64"),
    ARM64("arm64")
}

enum class CompressionCodec(val wireValue: String) {
    NONE("none"),
    ZSTD("zstd"),
    LZMA("lzma")
}

enum class CompressMode(val wireValue: String) {
    AUTO("auto"),
    FORCE("force"),
    OFF("off")
}

enum class ExecutionLevel(val wireValue: String) {
    NONE("none"),
    USER("user"),
    HIGHEST("highest"),
    ADMIN("admin")
}

enum class DpiAware(val wireValue: String) {
    NOT_SET("notSet"),
    FALSE("false"),
    TRUE("true"),
    PER_MONITOR("perMonitor"),
    EXPLORER("explorer")
}

enum class LongPathAware(val wireValue: String) {
    NOT_SET("notSet"),
    FALSE("false"),
    TRUE("true")
}

enum class CrcCheck(val wireValue: String) {
    ON("on"),
    OFF("off"),
    FORCE("force")
}

enum class BrandingTrim(val wireValue: String) {
    NONE("none"),
    LEFT("left"),
    RIGHT("right"),
    CENTER("center")
}

enum class BrandingPosition(val wireValue: String) {
    TOP("top"),
    LEFT("left"),
    BOTTOM("bottom"),
    RIGHT("right")
}

enum class UiTheme(val wireValue: String) {
    CLASSIC("classic"),
    MUI2("mui2"),
    SILENT("silent")
}

enum class UiColorScheme(val wireValue: String) {
    LIGHT("light"),
    DARK("dark"),
    SYSTEM("system")
}

enum class UiBackdrop(val wireValue: String) {
    NONE("none"),
    MICA("mica"),
    MICA_ALT("micaAlt"),
    ACRYLIC("acrylic")
}

enum class UiCornerPreference(val wireValue: String) {
    DEFAULT("default"),
    ROUND("round"),
    ROUND_SMALL("roundSmall"),
    SQUARE("square")
}

enum class PageKind(val wireValue: String) {
    LICENSE("license"),
    COMPONENTS("components"),
    DIRECTORY("directory"),
    INST_FILES("instFiles"),
    UNINST_CONFIRM("uninstConfirm"),
    COMPLETED("completed"),
    CUSTOM("custom"),
    WELCOME("welcome"),
    FINISH("finish"),
    NATIVE_CUSTOM("nativeCustom")
}

enum class LayoutContainerKind(val wireValue: String) {
    COLUMN("column"),
    ROW("row"),
    GRID("grid"),
    STACK("stack"),
    SPACER("spacer"),
    CARD("card")
}

enum class LayoutAlign(val wireValue: String) {
    START("start"),
    CENTER("center"),
    END("end"),
    STRETCH("stretch")
}

enum class LayoutJustify(val wireValue: String) {
    START("start"),
    CENTER("center"),
    END("end"),
    SPACE_BETWEEN("spaceBetween"),
    SPACE_AROUND("spaceAround")
}

enum class CustomControlKind(val wireValue: String) {
    LABEL("label"),
    TEXT_INPUT("textInput"),
    PASSWORD_INPUT("passwordInput"),
    CHECKBOX("checkbox"),
    RADIO_BUTTON("radioButton"),
    COMBO_BOX("comboBox"),
    DIR_PICKER("dirPicker"),
    FILE_PICKER("filePicker"),
    GROUP_BOX("groupBox"),
    BUTTON("button"),
    LINK("link"),
    PROGRESS_BAR("progressBar"),
    H_LINE("hLine"),
    V_LINE("vLine"),
    BITMAP("bitmap"),
    ICON("icon"),
    LIST_BOX("listBox"),
    RICH_TEXT("richText"),
    CARD("card"),
    ACCENT_BUTTON("accentButton"),
    MODERN_PROGRESS("modernProgress"),
    IMAGE("image"),
    CANVAS("canvas"),
    SLIDER("slider")
}

enum class ImageFit(val wireValue: String) {
    CONTAIN("contain"),
    COVER("cover"),
    STRETCH("stretch")
}

enum class OverwriteMode(val wireValue: String) {
    ON("on"),
    OFF("off"),
    TRY("try"),
    IF_NEWER("ifNewer"),
    IF_DIFF("ifDiff")
}

enum class RegRoot(val wireValue: String) {
    HKCR("HKCR"),
    HKCU("HKCU"),
    HKLM("HKLM"),
    HKU("HKU"),
    HKPD("HKPD"),
    HKCC("HKCC"),
    HKDD("HKDD"),
    SHCTX("SHCTX"),
    HKCR32("HKCR32"),
    HKCR64("HKCR64"),
    HKCRANY("HKCRANY"),
    HKCU32("HKCU32"),
    HKCU64("HKCU64"),
    HKCUANY("HKCUANY"),
    HKLM32("HKLM32"),
    HKLM64("HKLM64"),
    HKLMANY("HKLMANY"),
    SHCTX32("SHCTX32"),
    SHCTX64("SHCTX64"),
    SHCTXANY("SHCTXANY")
}

enum class RegValueKind(val wireValue: String) {
    SZ("sz"),
    EXPAND_SZ("expandSz"),
    DWORD("dword"),
    QWORD("qword"),
    BINARY("binary"),
    MULTI_SZ("multiSz"),
    NONE("none")
}

enum class EnvScope(val wireValue: String) {
    USER("user"),
    MACHINE("machine")
}

enum class ShowWindowCmd(val wireValue: String) {
    HIDE("hide"),
    SHOW_NORMAL("showNormal"),
    SHOW_MINIMIZED("showMinimized"),
    SHOW_MAXIMIZED("showMaximized"),
    SHOW_NO_ACTIVATE("showNoActivate"),
    SHOW("show"),
    MINIMIZE("minimize"),
    SHOW_MIN_NO_ACTIVE("showMinNoActive"),
    SHOW_NA("showNa"),
    RESTORE("restore"),
    SHOW_DEFAULT("showDefault"),
    FORCE_MINIMIZE("forceMinimize")
}

enum class SilentInstall(val wireValue: String) {
    NORMAL("normal"),
    SILENT("silent"),
    SILENT_LOG("silentLog")
}

enum class SilentUninstall(val wireValue: String) {
    NORMAL("normal"),
    SILENT("silent")
}

enum class ShowDetails(val wireValue: String) {
    HIDE("hide"),
    SHOW("show"),
    NEVER_SHOW("neverShow")
}

enum class UpgradeMode(val wireValue: String) {
    NONE("none"),
    REINSTALL("reinstall"),
    IN_PLACE("inPlace")
}

enum class UpgradeFailurePolicy(val wireValue: String) {
    PROMPT("prompt"),
    ABORT("abort"),
    IGNORE("ignore")
}

enum class LegacyMigrationPolicy(val wireValue: String) {
    AUTO("auto"),
    BLOCK("block"),
    PROMPT("prompt"),
    ALLOW("allow")
}

enum class UninstallerPayloadMode(val wireValue: String) {
    COMPACT("compact"),
    STANDALONE("standalone")
}

enum class BuiltinVar(val wireValue: String) {
    INST_DIR("instDir"),
    OUT_DIR("outDir"),
    ORIG_OUT_DIR("origOutDir"),
    EXE_DIR("exeDir"),
    EXE_PATH("exePath"),
    EXE_FILE("exeFile"),
    TEMP_DIR("tempDir"),
    PLUGINS_DIR("pluginsDir"),
    LANGUAGE("language"),
    CMD_LINE("cmdLine"),
    HWND_PARENT("hwndParent"),
    CLICK_TEXT("clickText"),
    APP_NAME("appName"),
    SILENT("silent"),
    REBOOT_FLAG("rebootFlag"),
    ERROR_FLAG("errorFlag"),
    ABORT_FLAG("abortFlag"),
    INST_DIR_ERROR("instDirError"),
    SHELL_CONTEXT_ALL_USERS("shellContextAllUsers"),
    REG_VIEW("regView"),
    OVERWRITE_MODE("overwriteMode"),
    DETAILS_PRINT("detailsPrint"),
    ALLOW_SKIP_FILES("allowSkipFiles"),
    AUTO_CLOSE("autoClose"),
    CURRENT_PAGE("currentPage")
}

enum class KnownFolder(val wireValue: String) {
    WIN_DIR("winDir"),
    SYS_DIR("sysDir"),
    SM_PROGRAMS("smPrograms"),
    SM_STARTUP("smStartup"),
    DESKTOP("desktop"),
    START_MENU("startMenu"),
    QUICK_LAUNCH("quickLaunch"),
    DOCUMENTS("documents"),
    SEND_TO("sendTo"),
    RECENT("recent"),
    FAVORITES("favorites"),
    MUSIC("music"),
    PICTURES("pictures"),
    VIDEOS("videos"),
    NET_HOOD("netHood"),
    FONTS("fonts"),
    TEMPLATES("templates"),
    APP_DATA("appData"),
    LOCAL_APP_DATA("localAppData"),
    PRINT_HOOD("printHood"),
    INTERNET_CACHE("internetCache"),
    COOKIES("cookies"),
    HISTORY("history"),
    PROFILE("profile"),
    ADMIN_TOOLS("adminTools"),
    RESOURCES("resources"),
    RESOURCES_LOCALIZED("resourcesLocalized"),
    CD_BURN_AREA("cdBurnArea"),
    USER_APP_DATA("userAppData"),
    USER_LOCAL_APP_DATA("userLocalAppData"),
    USER_TEMPLATES("userTemplates"),
    USER_START_MENU("userStartMenu"),
    USER_SM_PROGRAMS("userSmPrograms"),
    USER_DESKTOP("userDesktop"),
    COMMON_LOCAL_APP_DATA("commonLocalAppData"),
    COMMON_PROGRAM_DATA("commonProgramData"),
    COMMON_TEMPLATES("commonTemplates"),
    COMMON_START_MENU("commonStartMenu"),
    COMMON_SM_PROGRAMS("commonSmPrograms"),
    COMMON_DESKTOP("commonDesktop"),
    PROGRAM_FILES("programFiles"),
    PROGRAM_FILES_32("programFiles32"),
    PROGRAM_FILES_64("programFiles64"),
    COMMON_FILES("commonFiles"),
    COMMON_FILES_32("commonFiles32"),
    COMMON_FILES_64("commonFiles64"),
    DOWNLOADS("downloads")
}

enum class WinVerField(val wireValue: String) {
    MAJOR("major"),
    MINOR("minor"),
    BUILD("build"),
    SERVICE_PACK("servicePack"),
    PRODUCT("product"),
    NTDDI_MAJ_MIN("ntddiMajMin")
}

enum class UnaryOp(val wireValue: String) {
    NEG("neg"),
    NOT("not"),
    BIT_NOT("bitNot"),
    TO_INT("toInt"),
    TO_STR("toStr")
}

enum class BinaryOp(val wireValue: String) {
    ADD("add"),
    SUB("sub"),
    MUL("mul"),
    DIV("div"),
    MOD("mod"),
    BIT_AND("bitAnd"),
    BIT_OR("bitOr"),
    BIT_XOR("bitXor"),
    SHL("shl"),
    SAR("sar"),
    SHR("shr"),
    EQ("eq"),
    NE("ne"),
    STRICT_EQ("strictEq"),
    STRICT_NE("strictNe"),
    LT("lt"),
    LE("le"),
    GT("gt"),
    GE("ge"),
    STR_EQ("strEq"),
    STR_NE("strNe"),
    STR_EQ_CI("strEqCi"),
    STR_NE_CI("strNeCi"),
    AND("and"),
    OR("or"),
    CONCAT("concat")
}

enum class StrOp(val wireValue: String) {
    LEN("len"),
    SLICE("slice"),
    LOWER("lower"),
    UPPER("upper"),
    TRIM("trim"),
    CONTAINS("contains"),
    STARTS_WITH("startsWith"),
    ENDS_WITH("endsWith"),
    REPLACE("replace"),
    SPLIT("split"),
    INDEX_OF("indexOf")
}

enum class ListOp(val wireValue: String) {
    LEN("len"),
    PUSH("push"),
    POP("pop"),
    JOIN("join"),
    CONTAINS("contains"),
    MAP_KEYS("mapKeys"),
    MAP_HAS("mapHas"),
    MAP_DELETE("mapDelete")
}

enum class NsDialogOp(val wireValue: String) {
    CREATE("create"),
    CREATE_CONTROL("createControl"),
    SET_RTL("setRtl"),
    SHOW("show"),
    ON_CLICK("onClick"),
    ON_CHANGE("onChange"),
    ON_NOTIFY("onNotify"),
    ON_BACK("onBack"),
    SET_USER_DATA("setUserData"),
    GET_USER_DATA("getUserData"),
    CREATE_TIMER("createTimer"),
    KILL_TIMER("killTimer"),
    SELECT_FILE_DIALOG("selectFileDialog"),
    SELECT_FOLDER_DIALOG("selectFolderDialog")
}

enum class StartMenuOp(val wireValue: String) {
    INIT("init"),
    SHOW("show")
}

enum class UserInfoOp(val wireValue: String) {
    GET_ACCOUNT_TYPE("getAccountType"),
    GET_ORIGINAL_ACCOUNT_TYPE("getOriginalAccountType"),
    GET_NAME("getName")
}

enum class UiControlStateAction(val code: Int) {
    SET_ENABLED(0),
    SET_VISIBLE(1),
    GET_STATE(2),
    SET_STATE(3),
    SET_COLORS(4),
    SET_FONT(5),
    ADD_ITEM(6),
    GET_SELECTION(7),
    SET_IMAGE(8),
    GET_TEXT(9),
    SET_TEXT(10),
    SET_BOUNDS(11),
    SET_PLACEHOLDER(12),
    SET_PROGRESS(13),
    SET_MARQUEE(14),
    SET_TOOLTIP(15)
}

enum class UiWizardButton(val code: Int) {
    NEXT(0),
    BACK(1),
    CANCEL(2)
}

enum class UiWizardButtonAction(val code: Int) {
    ENABLED(0),
    VISIBLE(1),
    TEXT(2)
}

enum class UiCanvasOp(val code: Int) {
    CLEAR(0),
    FILL_RECT(1),
    STROKE_RECT(2),
    FILL_GRADIENT(3),
    FILL_CIRCLE(4),
    STROKE_CIRCLE(5),
    DRAW_LINE(6),
    DRAW_TEXT(7),
    DRAW_IMAGE(8),
    FLUSH(9)
}

/**
 * Common Win32 MessageBox flags and return codes.
 */
object MessageBoxFlags {
    const val MB_OK: Long = 0x00000000L
    const val MB_OKCANCEL: Long = 0x00000001L
    const val MB_ABORTRETRYIGNORE: Long = 0x00000002L
    const val MB_YESNOCANCEL: Long = 0x00000003L
    const val MB_YESNO: Long = 0x00000004L
    const val MB_RETRYCANCEL: Long = 0x00000005L
    const val MB_ICONERROR: Long = 0x00000010L
    const val MB_ICONQUESTION: Long = 0x00000020L
    const val MB_ICONWARNING: Long = 0x00000030L
    const val MB_ICONINFORMATION: Long = 0x00000040L
    const val MB_DEFBUTTON1: Long = 0x00000000L
    const val MB_DEFBUTTON2: Long = 0x00000100L
    const val MB_DEFBUTTON3: Long = 0x00000200L
    const val MB_TOPMOST: Long = 0x00040000L

    const val IDOK: Int = 1
    const val IDCANCEL: Int = 2
    const val IDABORT: Int = 3
    const val IDRETRY: Int = 4
    const val IDIGNORE: Int = 5
    const val IDYES: Int = 6
    const val IDNO: Int = 7
}

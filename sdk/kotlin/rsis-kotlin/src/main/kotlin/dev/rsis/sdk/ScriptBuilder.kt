package dev.rsis.sdk

/**
 * Typed RSIS VM statement AST matching `rsis-sdk/v1` (`Stmt`).
 */
sealed class Stmt {
    abstract fun toJsonMap(): Map<String, Any?>

    data class Let(val name: String, val value: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "let",
            "name" to name,
            "value" to value.toJsonMap()
        )
    }

    data class SetVar(val name: String, val value: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "set",
            "name" to name,
            "value" to value.toJsonMap()
        )
    }

    data class ExprStmt(val expr: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "expr",
            "expr" to expr.toJsonMap()
        )
    }

    data class If(
        val cond: RsisExpr,
        val thenBody: List<Stmt>,
        val elseBody: List<Stmt> = emptyList()
    ) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "if",
            "cond" to cond.toJsonMap(),
            "thenBody" to thenBody.map { it.toJsonMap() },
            "elseBody" to elseBody.map { it.toJsonMap() }
        )
    }

    data class ForEach(val itemVar: String, val iterable: RsisExpr, val body: List<Stmt>) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "forEach",
            "itemVar" to itemVar,
            "iterable" to iterable.toJsonMap(),
            "body" to body.map { it.toJsonMap() }
        )
    }

    data class While(val cond: RsisExpr, val body: List<Stmt>) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "while",
            "cond" to cond.toJsonMap(),
            "body" to body.map { it.toJsonMap() }
        )
    }

    data class TryCatch(
        val tryBody: List<Stmt>,
        val catchVar: String? = null,
        val catchBody: List<Stmt> = emptyList()
    ) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "try")
            put("tryBody", tryBody.map { it.toJsonMap() })
            catchVar?.let { put("catchVar", it) }
            put("catchBody", catchBody.map { it.toJsonMap() })
        }
    }

    data class Throw(val value: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "throw", "value" to value.toJsonMap())
    }

    data class Return(val value: RsisExpr? = null) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "return")
            value?.let { put("value", it.toJsonMap()) }
        }
    }

    data object Break : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "break")
    }

    data object Continue : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "continue")
    }

    data class SetOutDir(val path: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "setOutDir", "path" to path.toJsonMap())
    }

    data class CreateDir(val path: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "createDir", "path" to path.toJsonMap())
    }

    data class ExtractFile(
        val source: String,
        val dest: RsisExpr,
        val overwrite: OverwriteMode = OverwriteMode.ON,
        val reserve: Boolean = false,
        val noCompress: Boolean = false
    ) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "extractFile",
            "source" to source,
            "dest" to dest.toJsonMap(),
            "overwrite" to overwrite.wireValue,
            "reserve" to reserve,
            "noCompress" to noCompress
        )
    }

    data class DeleteFile(val path: RsisExpr, val rebootOk: Boolean = false) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "deleteFile",
            "path" to path.toJsonMap(),
            "rebootOk" to rebootOk
        )
    }

    data class RmDir(val path: RsisExpr, val recursive: Boolean = false, val rebootOk: Boolean = false) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "rmDir",
            "path" to path.toJsonMap(),
            "recursive" to recursive,
            "rebootOk" to rebootOk
        )
    }

    data class Rename(val source: RsisExpr, val dest: RsisExpr, val rebootOk: Boolean = false) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "rename",
            "source" to source.toJsonMap(),
            "dest" to dest.toJsonMap(),
            "rebootOk" to rebootOk
        )
    }

    data class CopyFiles(
        val source: RsisExpr,
        val dest: RsisExpr,
        val silent: Boolean = false,
        val filesOnly: Boolean = false
    ) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "copyFiles",
            "source" to source.toJsonMap(),
            "dest" to dest.toJsonMap(),
            "silent" to silent,
            "filesOnly" to filesOnly
        )
    }

    data class SetFileAttributes(val path: RsisExpr, val attributes: Long) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "setFileAttributes",
            "path" to path.toJsonMap(),
            "attributes" to attributes
        )
    }

    data class WriteTextFile(val path: RsisExpr, val content: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "writeTextFile",
            "path" to path.toJsonMap(),
            "content" to content.toJsonMap()
        )
    }

    data class RegWrite(
        val root: RegRoot,
        val subkey: RsisExpr,
        val name: RsisExpr,
        val kind: RegValueKind,
        val value: RsisExpr
    ) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "regWrite",
            "root" to root.wireValue,
            "subkey" to subkey.toJsonMap(),
            "name" to name.toJsonMap(),
            "kind" to kind.wireValue,
            "value" to value.toJsonMap()
        )
    }

    data class RegDeleteValue(val root: RegRoot, val subkey: RsisExpr, val name: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "regDeleteValue",
            "root" to root.wireValue,
            "subkey" to subkey.toJsonMap(),
            "name" to name.toJsonMap()
        )
    }

    data class RegDeleteKey(val root: RegRoot, val subkey: RsisExpr, val onlyIfEmpty: Boolean = false) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "regDeleteKey",
            "root" to root.wireValue,
            "subkey" to subkey.toJsonMap(),
            "onlyIfEmpty" to onlyIfEmpty
        )
    }

    data class IniWrite(val file: RsisExpr, val section: RsisExpr, val key: RsisExpr, val value: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "iniWrite",
            "file" to file.toJsonMap(),
            "section" to section.toJsonMap(),
            "key" to key.toJsonMap(),
            "value" to value.toJsonMap()
        )
    }

    data class IniDeleteKey(val file: RsisExpr, val section: RsisExpr, val key: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "iniDeleteKey",
            "file" to file.toJsonMap(),
            "section" to section.toJsonMap(),
            "key" to key.toJsonMap()
        )
    }

    data class IniDeleteSection(val file: RsisExpr, val section: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "iniDeleteSection",
            "file" to file.toJsonMap(),
            "section" to section.toJsonMap()
        )
    }

    data class IniFlush(val file: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "iniFlush", "file" to file.toJsonMap())
    }

    data class CreateShortcut(val shortcut: ShortcutSpec) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "createShortcut",
            "shortcut" to shortcut.toJsonMap()
        )
    }

    data class EnvSet(val scope: EnvScope, val name: RsisExpr, val value: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "envSet",
            "scope" to scope.wireValue,
            "name" to name.toJsonMap(),
            "value" to value.toJsonMap()
        )
    }

    data class EnvDelete(val scope: EnvScope, val name: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "envDelete",
            "scope" to scope.wireValue,
            "name" to name.toJsonMap()
        )
    }

    data class EnvPathAdd(val scope: EnvScope, val dir: RsisExpr, val prepend: Boolean = false) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "envPathAdd",
            "scope" to scope.wireValue,
            "dir" to dir.toJsonMap(),
            "prepend" to prepend
        )
    }

    data class EnvPathRemove(val scope: EnvScope, val dir: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "envPathRemove",
            "scope" to scope.wireValue,
            "dir" to dir.toJsonMap()
        )
    }

    data class Exec(val command: RsisExpr, val wait: Boolean = true, val exitCodeVar: String? = null) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "exec")
            put("command", command.toJsonMap())
            put("wait", wait)
            exitCodeVar?.let { put("exitCodeVar", it) }
        }
    }

    data class ShellExec(
        val verb: RsisExpr,
        val file: RsisExpr,
        val params: RsisExpr? = null,
        val showCmd: ShowWindowCmd = ShowWindowCmd.SHOW_NORMAL,
        val wait: Boolean = false
    ) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "shellExec")
            put("verb", verb.toJsonMap())
            put("file", file.toJsonMap())
            params?.let { put("params", it.toJsonMap()) }
            put("showCmd", showCmd.wireValue)
            put("wait", wait)
        }
    }

    data class ProcessKill(val name: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "processKill", "name" to name.toJsonMap())
    }

    data class RegDll(val path: RsisExpr, val unregister: Boolean = false) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "regDll",
            "path" to path.toJsonMap(),
            "unregister" to unregister
        )
    }

    data class Sleep(val ms: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "sleep", "ms" to ms.toJsonMap())
    }

    data class DetailPrint(val text: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "detailPrint", "text" to text.toJsonMap())
    }

    data class MessageBox(
        val flags: Long,
        val text: RsisExpr,
        val silentDefault: Int? = null,
        val resultVar: String? = null
    ) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "messageBox")
            put("flags", flags)
            put("text", text.toJsonMap())
            silentDefault?.let { put("silentDefault", it) }
            resultVar?.let { put("resultVar", it) }
        }
    }

    data class UiSetControl(val id: RsisExpr, val value: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "uiSetControl",
            "id" to id.toJsonMap(),
            "value" to value.toJsonMap()
        )
    }

    data class UiSetNextEnabled(val enabled: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "uiSetNextEnabled",
            "enabled" to enabled.toJsonMap()
        )
    }

    data class UiSetHeader(val title: RsisExpr, val subtitle: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "uiSetHeader",
            "title" to title.toJsonMap(),
            "subtitle" to subtitle.toJsonMap()
        )
    }

    data class UiControlState(
        val target: RsisExpr,
        val action: Int,
        val args: List<RsisExpr> = emptyList(),
        val resultVar: String? = null
    ) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "uiControlState")
            put("target", target.toJsonMap())
            put("action", action)
            put("args", args.map { it.toJsonMap() })
            resultVar?.let { put("resultVar", it) }
        }
    }

    data class UiWizardButtonStmt(val which: Int, val action: Int, val value: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "uiWizardButton",
            "which" to which,
            "action" to action,
            "value" to value.toJsonMap()
        )
    }

    data class UiCanvas(val target: RsisExpr, val op: Int, val args: List<RsisExpr> = emptyList()) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "uiCanvas",
            "target" to target.toJsonMap(),
            "op" to op,
            "args" to args.map { it.toJsonMap() }
        )
    }

    data class UiSetTheme(
        val colorScheme: RsisExpr,
        val backdrop: RsisExpr,
        val corner: RsisExpr,
        val accentColor: RsisExpr
    ) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "uiSetTheme",
            "colorScheme" to colorScheme.toJsonMap(),
            "backdrop" to backdrop.toJsonMap(),
            "corner" to corner.toJsonMap(),
            "accentColor" to accentColor.toJsonMap()
        )
    }

    data class UiSendMessage(
        val target: RsisExpr,
        val msg: RsisExpr,
        val wParam: RsisExpr = RsisExpr.IntLit(0),
        val lParam: RsisExpr = RsisExpr.IntLit(0),
        val resultVar: String? = null
    ) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "uiSendMessage")
            put("target", target.toJsonMap())
            put("msg", msg.toJsonMap())
            put("wParam", wParam.toJsonMap())
            put("lParam", lParam.toJsonMap())
            resultVar?.let { put("resultVar", it) }
        }
    }

    data class UiRunAsync(val taskFunc: String, val onDoneFunc: String? = null) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "uiRunAsync")
            put("taskFunc", taskFunc)
            onDoneFunc?.let { put("onDoneFunc", it) }
        }
    }

    data class SetBrandingText(val text: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "setBrandingText",
            "text" to text.toJsonMap()
        )
    }

    data class SetWindowTitle(val title: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "setWindowTitle",
            "title" to title.toJsonMap()
        )
    }

    data class NsDialog(
        val dialogOp: NsDialogOp,
        val args: List<RsisExpr> = emptyList(),
        val resultVar: String? = null
    ) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "nsDialog")
            put("dialogOp", dialogOp.wireValue)
            put("args", args.map { it.toJsonMap() })
            resultVar?.let { put("resultVar", it) }
        }
    }

    data class StartMenu(
        val menuOp: StartMenuOp,
        val args: List<RsisExpr> = emptyList(),
        val resultVar: String? = null
    ) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "startMenu")
            put("menuOp", menuOp.wireValue)
            put("args", args.map { it.toJsonMap() })
            resultVar?.let { put("resultVar", it) }
        }
    }

    data class LangDialog(val args: List<RsisExpr> = emptyList(), val resultVar: String? = null) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "langDialog")
            put("args", args.map { it.toJsonMap() })
            resultVar?.let { put("resultVar", it) }
        }
    }

    data class UserInfo(val infoOp: UserInfoOp, val resultVar: String? = null) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "userInfo")
            put("infoOp", infoOp.wireValue)
            resultVar?.let { put("resultVar", it) }
        }
    }

    data class Abort(val message: RsisExpr? = null) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            put("type", "abort")
            message?.let { put("message", it.toJsonMap()) }
        }
    }

    data object Quit : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "quit")
    }

    data object Reboot : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "reboot")
    }

    data class WriteUninstaller(val path: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "writeUninstaller",
            "path" to path.toJsonMap()
        )
    }

    data class Assert(val cond: RsisExpr, val message: RsisExpr) : Stmt() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "assert",
            "cond" to cond.toJsonMap(),
            "message" to message.toJsonMap()
        )
    }
}

/**
 * Tracks declared and auto-synthesized VM functions with collision-free naming.
 */
class FunctionRegistry {
    private val installFuncs = mutableListOf<SpecFunction>()
    private val uninstallFuncs = mutableListOf<SpecFunction>()
    private val installReservedNames = mutableSetOf<String>()
    private val uninstallReservedNames = mutableSetOf<String>()
    private var synthCounter = 0

    private fun foldAscii(name: String): String = buildString(name.length) {
        for (c in name) {
            append(if (c in 'A'..'Z') (c.code + 32).toChar() else c)
        }
    }

    private fun reservedSet(isUninstall: Boolean): MutableSet<String> =
        if (isUninstall) uninstallReservedNames else installReservedNames

    fun registerUserFunction(fn: SpecFunction, isUninstall: Boolean) {
        val key = foldAscii(fn.name)
        if (!reservedSet(isUninstall).add(key)) {
            val scope = if (isUninstall) "uninstall" else "install"
            throw IllegalArgumentException(
                "Duplicate RSIS $scope function name '${fn.name}' (function names are ASCII case-insensitive)."
            )
        }
        targetList(isUninstall).add(fn)
    }

    fun reserveName(name: String, isUninstall: Boolean = false) {
        reservedSet(isUninstall).add(foldAscii(name))
    }

    fun synthesize(prefix: String, params: List<String> = emptyList(), body: ScriptBody, isUninstall: Boolean): String {
        val reserved = reservedSet(isUninstall)
        var name: String
        do {
            synthCounter++
            name = "__rsis_${prefix}_$synthCounter"
        } while (foldAscii(name) in reserved)
        reserved.add(foldAscii(name))
        targetList(isUninstall).add(SpecFunction(name = name, params = params, body = body))
        return name
    }

    fun installFunctions(): List<SpecFunction> = installFuncs.toList()
    fun uninstallFunctions(): List<SpecFunction> = uninstallFuncs.toList()

    private fun targetList(isUninstall: Boolean): MutableList<SpecFunction> =
        if (isUninstall) uninstallFuncs else installFuncs
}

/**
 * Direct2D canvas drawing helper supporting all 10 `UiCanvas` operations (`0..=9`).
 * Fractional finite floats are encoded as strings per `rsis-sdk/v1`.
 */
typealias ScopedCanvasBuilder = CanvasBuilder

@RsisDsl
class CanvasBuilder(
    private val target: RsisExpr,
    private val emit: (Stmt) -> Unit
) {
    fun clear(color: Any, alpha: Number = 1.0) {
        emit(Stmt.UiCanvas(target, UiCanvasOp.CLEAR.code, listOf(toExpr(color), canvasNumberExpr(alpha))))
    }

    fun fillRect(
        x: Number,
        y: Number,
        w: Number,
        h: Number,
        color: Any,
        radius: Number = 0,
        alpha: Number = 1.0
    ) {
        emit(
            Stmt.UiCanvas(
                target,
                UiCanvasOp.FILL_RECT.code,
                listOf(
                    canvasNumberExpr(x), canvasNumberExpr(y), canvasNumberExpr(w), canvasNumberExpr(h),
                    toExpr(color), canvasNumberExpr(radius), canvasNumberExpr(alpha)
                )
            )
        )
    }

    fun strokeRect(
        x: Number,
        y: Number,
        w: Number,
        h: Number,
        color: Any,
        strokeWidth: Number = 1.0,
        radius: Number = 0,
        alpha: Number = 1.0
    ) {
        emit(
            Stmt.UiCanvas(
                target,
                UiCanvasOp.STROKE_RECT.code,
                listOf(
                    canvasNumberExpr(x), canvasNumberExpr(y), canvasNumberExpr(w), canvasNumberExpr(h),
                    toExpr(color), canvasNumberExpr(strokeWidth), canvasNumberExpr(radius), canvasNumberExpr(alpha)
                )
            )
        )
    }

    fun fillGradient(
        x: Number,
        y: Number,
        w: Number,
        h: Number,
        fromColor: Any,
        toColor: Any,
        angleDeg: Number = 0,
        radius: Number = 0
    ) {
        emit(
            Stmt.UiCanvas(
                target,
                UiCanvasOp.FILL_GRADIENT.code,
                listOf(
                    canvasNumberExpr(x), canvasNumberExpr(y), canvasNumberExpr(w), canvasNumberExpr(h),
                    toExpr(fromColor), toExpr(toColor), canvasNumberExpr(angleDeg), canvasNumberExpr(radius)
                )
            )
        )
    }

    fun fillCircle(cx: Number, cy: Number, r: Number, color: Any, alpha: Number = 1.0) {
        emit(
            Stmt.UiCanvas(
                target,
                UiCanvasOp.FILL_CIRCLE.code,
                listOf(canvasNumberExpr(cx), canvasNumberExpr(cy), canvasNumberExpr(r), toExpr(color), canvasNumberExpr(alpha))
            )
        )
    }

    fun strokeCircle(
        cx: Number,
        cy: Number,
        r: Number,
        color: Any,
        strokeWidth: Number = 1.0,
        alpha: Number = 1.0
    ) {
        emit(
            Stmt.UiCanvas(
                target,
                UiCanvasOp.STROKE_CIRCLE.code,
                listOf(
                    canvasNumberExpr(cx), canvasNumberExpr(cy), canvasNumberExpr(r),
                    toExpr(color), canvasNumberExpr(strokeWidth), canvasNumberExpr(alpha)
                )
            )
        )
    }

    fun drawLine(
        x1: Number,
        y1: Number,
        x2: Number,
        y2: Number,
        color: Any,
        strokeWidth: Number = 1.0,
        alpha: Number = 1.0
    ) {
        emit(
            Stmt.UiCanvas(
                target,
                UiCanvasOp.DRAW_LINE.code,
                listOf(
                    canvasNumberExpr(x1), canvasNumberExpr(y1), canvasNumberExpr(x2), canvasNumberExpr(y2),
                    toExpr(color), canvasNumberExpr(strokeWidth), canvasNumberExpr(alpha)
                )
            )
        )
    }

    fun drawText(
        text: Any,
        x: Number,
        y: Number,
        w: Number,
        h: Number,
        color: Any,
        fontSize: Number = 14,
        bold: Boolean = false,
        fontName: String = "Segoe UI",
        align: String = "left"
    ) {
        emit(
            Stmt.UiCanvas(
                target,
                UiCanvasOp.DRAW_TEXT.code,
                listOf(
                    toExpr(text), canvasNumberExpr(x), canvasNumberExpr(y), canvasNumberExpr(w), canvasNumberExpr(h),
                    toExpr(color), canvasNumberExpr(fontSize), bool(bold), str(fontName), str(align)
                )
            )
        )
    }

    fun drawImage(src: Any, x: Number, y: Number, w: Number, h: Number, opacity: Number = 1.0) {
        emit(
            Stmt.UiCanvas(
                target,
                UiCanvasOp.DRAW_IMAGE.code,
                listOf(
                    toExpr(src), canvasNumberExpr(x), canvasNumberExpr(y),
                    canvasNumberExpr(w), canvasNumberExpr(h), canvasNumberExpr(opacity)
                )
            )
        )
    }

    fun flush() {
        emit(Stmt.UiCanvas(target, UiCanvasOp.FLUSH.code, emptyList()))
    }
}

/**
 * Target-parameterized canvas API exposed as `ui.canvas` inside `ScriptBuilder`.
 */
@RsisDsl
class UiCanvasApi(private val emit: (Stmt) -> Unit) {
    fun clear(target: Any, color: Any, alpha: Number = 1.0) {
        CanvasBuilder(toExpr(target), emit).clear(color, alpha)
    }

    fun fillRect(
        target: Any,
        x: Number,
        y: Number,
        w: Number,
        h: Number,
        color: Any,
        radius: Number = 0,
        alpha: Number = 1.0
    ) {
        CanvasBuilder(toExpr(target), emit).fillRect(x, y, w, h, color, radius, alpha)
    }

    fun strokeRect(
        target: Any,
        x: Number,
        y: Number,
        w: Number,
        h: Number,
        color: Any,
        strokeWidth: Number = 1.0,
        radius: Number = 0,
        alpha: Number = 1.0
    ) {
        CanvasBuilder(toExpr(target), emit).strokeRect(x, y, w, h, color, strokeWidth, radius, alpha)
    }

    fun fillGradient(
        target: Any,
        x: Number,
        y: Number,
        w: Number,
        h: Number,
        fromColor: Any,
        toColor: Any,
        angleDeg: Number = 0,
        radius: Number = 0
    ) {
        CanvasBuilder(toExpr(target), emit).fillGradient(x, y, w, h, fromColor, toColor, angleDeg, radius)
    }

    fun fillCircle(target: Any, cx: Number, cy: Number, r: Number, color: Any, alpha: Number = 1.0) {
        CanvasBuilder(toExpr(target), emit).fillCircle(cx, cy, r, color, alpha)
    }

    fun strokeCircle(
        target: Any,
        cx: Number,
        cy: Number,
        r: Number,
        color: Any,
        strokeWidth: Number = 1.0,
        alpha: Number = 1.0
    ) {
        CanvasBuilder(toExpr(target), emit).strokeCircle(cx, cy, r, color, strokeWidth, alpha)
    }

    fun drawLine(
        target: Any,
        x1: Number,
        y1: Number,
        x2: Number,
        y2: Number,
        color: Any,
        strokeWidth: Number = 1.0,
        alpha: Number = 1.0
    ) {
        CanvasBuilder(toExpr(target), emit).drawLine(x1, y1, x2, y2, color, strokeWidth, alpha)
    }

    fun drawText(
        target: Any,
        text: Any,
        x: Number,
        y: Number,
        w: Number,
        h: Number,
        color: Any,
        fontSize: Number = 14,
        bold: Boolean = false,
        fontName: String = "Segoe UI",
        align: String = "left"
    ) {
        CanvasBuilder(toExpr(target), emit)
            .drawText(text, x, y, w, h, color, fontSize, bold, fontName, align)
    }

    fun drawImage(target: Any, src: Any, x: Number, y: Number, w: Number, h: Number, opacity: Number = 1.0) {
        CanvasBuilder(toExpr(target), emit).drawImage(src, x, y, w, h, opacity)
    }

    fun flush(target: Any) {
        CanvasBuilder(toExpr(target), emit).flush()
    }

    operator fun invoke(target: Any, block: CanvasBuilder.() -> Unit) {
        CanvasBuilder(toExpr(target), emit).apply(block)
    }

    /** Low-level raw canvas op emission (0..=9). */
    fun rawOp(target: Any, op: Int, vararg args: Any?) {
        emit(Stmt.UiCanvas(toExpr(target), op, args.map(::toCanvasExpr)))
    }
}

@RsisDsl
class UiScriptApi(
    private val emit: (Stmt) -> Unit,
    private val registry: FunctionRegistry,
    private val isUninstall: Boolean
) : UiExprApi() {
    val canvas: UiCanvasApi = UiCanvasApi(emit)

    fun canvas(target: String, block: ScopedCanvasBuilder.() -> Unit) {
        ScopedCanvasBuilder(toExpr(target), emit).apply(block)
    }

    fun canvas(target: RsisExpr, block: ScopedCanvasBuilder.() -> Unit) {
        ScopedCanvasBuilder(target, emit).apply(block)
    }

    fun canvas(target: Any, block: ScopedCanvasBuilder.() -> Unit) {
        ScopedCanvasBuilder(toExpr(target), emit).apply(block)
    }

    fun detailPrint(text: Any) {
        emit(Stmt.DetailPrint(toExpr(text)))
    }

    fun messageBox(
        text: Any,
        flags: Long = MessageBoxFlags.MB_OK,
        silentDefault: Int? = null,
        resultVar: String? = null
    ) {
        emit(Stmt.MessageBox(flags, toExpr(text), silentDefault, resultVar))
    }

    fun setControl(id: Any, value: Any?) {
        emit(Stmt.UiSetControl(toExpr(id), toExpr(value)))
    }

    fun setNextEnabled(enabled: Any) {
        emit(Stmt.UiSetNextEnabled(toExpr(enabled)))
    }

    fun setHeader(title: Any, subtitle: Any = "") {
        emit(Stmt.UiSetHeader(toExpr(title), toExpr(subtitle)))
    }

    fun setBrandingText(text: Any) {
        emit(Stmt.SetBrandingText(toExpr(text)))
    }

    fun setWindowTitle(title: Any) {
        emit(Stmt.SetWindowTitle(toExpr(title)))
    }

    // All 16 UiControlState actions (0..=15)
    fun controlState(
        target: Any,
        action: UiControlStateAction,
        vararg args: Any?,
        resultVar: String? = null
    ) {
        emit(Stmt.UiControlState(toExpr(target), action.code, args.map(::toExpr), resultVar))
    }

    fun controlState(
        target: Any,
        action: Int,
        vararg args: Any?,
        resultVar: String? = null
    ) {
        emit(Stmt.UiControlState(toExpr(target), action, args.map(::toExpr), resultVar))
    }

    fun setEnabled(target: Any, enabled: Any) =
        controlState(target, UiControlStateAction.SET_ENABLED, enabled)

    fun setVisible(target: Any, visible: Any) =
        controlState(target, UiControlStateAction.SET_VISIBLE, visible)

    fun getStateInto(target: Any, resultVar: String) =
        controlState(target, UiControlStateAction.GET_STATE, resultVar = resultVar)

    fun setState(target: Any, checked: Any) =
        controlState(target, UiControlStateAction.SET_STATE, checked)

    fun setColors(target: Any, fgRgb: Any = -1, bgRgb: Any = -1) =
        controlState(target, UiControlStateAction.SET_COLORS, fgRgb, bgRgb)

    fun setFont(target: Any, face: Any, sizePt: Any, weight: Any = 400) =
        controlState(target, UiControlStateAction.SET_FONT, face, sizePt, weight)

    fun addItem(target: Any, text: Any) =
        controlState(target, UiControlStateAction.ADD_ITEM, text)

    fun getSelectionInto(target: Any, resultVar: String) =
        controlState(target, UiControlStateAction.GET_SELECTION, resultVar = resultVar)

    fun setImage(target: Any, resourceOrPath: Any) =
        controlState(target, UiControlStateAction.SET_IMAGE, resourceOrPath)

    fun getTextInto(target: Any, resultVar: String) =
        controlState(target, UiControlStateAction.GET_TEXT, resultVar = resultVar)

    fun setText(target: Any, text: Any) =
        controlState(target, UiControlStateAction.SET_TEXT, text)

    fun setBounds(target: Any, x: Any, y: Any, w: Any, h: Any, rawPx: Boolean = false) =
        controlState(target, UiControlStateAction.SET_BOUNDS, x, y, w, h, rawPx)

    fun setPlaceholder(target: Any, text: Any) =
        controlState(target, UiControlStateAction.SET_PLACEHOLDER, text)

    fun setProgress(target: Any, value: Any, max: Any? = null) {
        if (max != null) {
            controlState(target, UiControlStateAction.SET_PROGRESS, value, max)
        } else {
            controlState(target, UiControlStateAction.SET_PROGRESS, value)
        }
    }

    fun setMarquee(target: Any, enabled: Any, speedMs: Any = 30) =
        controlState(target, UiControlStateAction.SET_MARQUEE, enabled, speedMs)

    fun setTooltip(target: Any, text: Any) =
        controlState(target, UiControlStateAction.SET_TOOLTIP, text)

    // Wizard button actions (0..=2)
    fun wizardButton(which: UiWizardButton, action: UiWizardButtonAction, value: Any) {
        emit(Stmt.UiWizardButtonStmt(which.code, action.code, toExpr(value)))
    }

    fun wizardButton(which: Int, action: Int, value: Any) {
        emit(Stmt.UiWizardButtonStmt(which, action, toExpr(value)))
    }

    fun setButtonEnabled(which: UiWizardButton, enabled: Any) =
        wizardButton(which, UiWizardButtonAction.ENABLED, enabled)

    fun setButtonVisible(which: UiWizardButton, visible: Any) =
        wizardButton(which, UiWizardButtonAction.VISIBLE, visible)

    fun setButtonText(which: UiWizardButton, text: Any) =
        wizardButton(which, UiWizardButtonAction.TEXT, text)

    /**
     * Runtime theme switcher honoring `rsis-sdk/v1` sentinels:
     * `""` keeps colorScheme/backdrop/corner unchanged;
     * `-2` keeps accent unchanged, `-1` resets to Windows system accent.
     */
    fun setTheme(
        colorScheme: UiColorScheme? = null,
        backdrop: UiBackdrop? = null,
        corner: UiCornerPreference? = null,
        accentColor: Long? = -2L,
        resetAccent: Boolean = false
    ) {
        val accent = when {
            resetAccent -> -1L
            accentColor == null -> -2L
            else -> accentColor
        }
        emit(
            Stmt.UiSetTheme(
                colorScheme = str(colorScheme?.wireValue ?: ""),
                backdrop = str(backdrop?.wireValue ?: ""),
                corner = str(corner?.wireValue ?: ""),
                accentColor = int(accent)
            )
        )
    }

    fun setThemeRaw(
        colorScheme: Any = "",
        backdrop: Any = "",
        corner: Any = "",
        accentColor: Any = -2
    ) {
        emit(
            Stmt.UiSetTheme(
                colorScheme = toExpr(colorScheme),
                backdrop = toExpr(backdrop),
                corner = toExpr(corner),
                accentColor = toExpr(accentColor)
            )
        )
    }

    fun sendMessage(
        target: Any,
        msg: Any,
        wParam: Any = 0,
        lParam: Any = 0,
        resultVar: String? = null
    ) {
        emit(Stmt.UiSendMessage(toExpr(target), toExpr(msg), toExpr(wParam), toExpr(lParam), resultVar))
    }

    fun runBackground(taskFunc: String, onDoneFunc: String? = null) {
        emit(Stmt.UiRunAsync(taskFunc, onDoneFunc))
    }

    fun runBackground(
        task: ScriptBuilder.() -> Unit,
        onDone: (ScriptBuilder.() -> Unit)? = null
    ) {
        val taskStmts = ScriptBuilder(registry, isUninstall).apply(task).build()
        val taskName = registry.synthesize("bg_task", body = ScriptBody.Statements(taskStmts), isUninstall = isUninstall)
        val doneName = onDone?.let {
            val doneStmts = ScriptBuilder(registry, isUninstall).apply(it).build()
            registry.synthesize("bg_done", body = ScriptBody.Statements(doneStmts), isUninstall = isUninstall)
        }
        emit(Stmt.UiRunAsync(taskName, doneName))
    }
}

@RsisDsl
class FsScriptApi(private val emit: (Stmt) -> Unit) : FsExprApi() {
    fun setOutDir(path: String) = emit(Stmt.SetOutDir(pathExpr(path)))
    fun setOutDir(path: java.nio.file.Path) = emit(Stmt.SetOutDir(pathExpr(path.toString())))
    fun setOutDir(path: java.io.File) = emit(Stmt.SetOutDir(pathExpr(path.path)))
    fun setOutDir(path: RsisExpr) = emit(Stmt.SetOutDir(path))

    fun createDir(path: String) = emit(Stmt.CreateDir(pathExpr(path)))
    fun createDir(path: java.nio.file.Path) = emit(Stmt.CreateDir(pathExpr(path.toString())))
    fun createDir(path: java.io.File) = emit(Stmt.CreateDir(pathExpr(path.path)))
    fun createDir(path: RsisExpr) = emit(Stmt.CreateDir(path))

    fun extractFile(
        source: String,
        dest: Any,
        overwrite: OverwriteMode = OverwriteMode.ON,
        reserve: Boolean = false,
        noCompress: Boolean = false
    ) = emit(Stmt.ExtractFile(source, toPathExpr(dest), overwrite, reserve, noCompress))

    fun deleteFile(path: String, rebootOk: Boolean = false) = emit(Stmt.DeleteFile(pathExpr(path), rebootOk))
    fun deleteFile(path: java.nio.file.Path, rebootOk: Boolean = false) = emit(Stmt.DeleteFile(pathExpr(path.toString()), rebootOk))
    fun deleteFile(path: java.io.File, rebootOk: Boolean = false) = emit(Stmt.DeleteFile(pathExpr(path.path), rebootOk))
    fun deleteFile(path: RsisExpr, rebootOk: Boolean = false) = emit(Stmt.DeleteFile(path, rebootOk))

    fun rmDir(path: String, recursive: Boolean = false, rebootOk: Boolean = false) =
        emit(Stmt.RmDir(pathExpr(path), recursive, rebootOk))
    fun rmDir(path: java.nio.file.Path, recursive: Boolean = false, rebootOk: Boolean = false) =
        emit(Stmt.RmDir(pathExpr(path.toString()), recursive, rebootOk))
    fun rmDir(path: java.io.File, recursive: Boolean = false, rebootOk: Boolean = false) =
        emit(Stmt.RmDir(pathExpr(path.path), recursive, rebootOk))
    fun rmDir(path: RsisExpr, recursive: Boolean = false, rebootOk: Boolean = false) =
        emit(Stmt.RmDir(path, recursive, rebootOk))

    fun rename(source: Any, dest: Any, rebootOk: Boolean = false) =
        emit(Stmt.Rename(toPathExpr(source), toPathExpr(dest), rebootOk))

    fun copyFiles(source: Any, dest: Any, silent: Boolean = false, filesOnly: Boolean = false) =
        emit(Stmt.CopyFiles(toPathExpr(source), toPathExpr(dest), silent, filesOnly))

    fun setFileAttributes(path: String, attributes: Long) =
        emit(Stmt.SetFileAttributes(pathExpr(path), attributes))
    fun setFileAttributes(path: java.nio.file.Path, attributes: Long) =
        emit(Stmt.SetFileAttributes(pathExpr(path.toString()), attributes))
    fun setFileAttributes(path: java.io.File, attributes: Long) =
        emit(Stmt.SetFileAttributes(pathExpr(path.path), attributes))
    fun setFileAttributes(path: RsisExpr, attributes: Long) =
        emit(Stmt.SetFileAttributes(path, attributes))

    fun writeTextFile(path: Any, content: Any) =
        emit(Stmt.WriteTextFile(toPathExpr(path), toExpr(content)))
}

@RsisDsl
class RegScriptApi(private val emit: (Stmt) -> Unit) : RegExprApi() {
    fun write(root: RegRoot, subkey: Any, name: Any, kind: RegValueKind, value: Any) =
        emit(Stmt.RegWrite(root, toExpr(subkey), toExpr(name), kind, toExpr(value)))

    fun writeStr(root: RegRoot, subkey: Any, name: Any, value: Any) =
        write(root, subkey, name, RegValueKind.SZ, value)

    fun writeExpandStr(root: RegRoot, subkey: Any, name: Any, value: Any) =
        write(root, subkey, name, RegValueKind.EXPAND_SZ, value)

    fun writeDword(root: RegRoot, subkey: Any, name: Any, value: Any) =
        write(root, subkey, name, RegValueKind.DWORD, value)

    fun writeQword(root: RegRoot, subkey: Any, name: Any, value: Any) =
        write(root, subkey, name, RegValueKind.QWORD, value)

    fun writeBinary(root: RegRoot, subkey: Any, name: Any, value: Any) =
        write(root, subkey, name, RegValueKind.BINARY, value)

    fun writeMultiSz(root: RegRoot, subkey: Any, name: Any, value: Any) =
        write(root, subkey, name, RegValueKind.MULTI_SZ, value)

    fun deleteValue(root: RegRoot, subkey: Any, name: Any) =
        emit(Stmt.RegDeleteValue(root, toExpr(subkey), toExpr(name)))

    fun deleteKey(root: RegRoot, subkey: Any, onlyIfEmpty: Boolean = false) =
        emit(Stmt.RegDeleteKey(root, toExpr(subkey), onlyIfEmpty))
}

@RsisDsl
class IniScriptApi(private val emit: (Stmt) -> Unit) : IniExprApi() {
    fun write(file: Any, section: Any, key: Any, value: Any) =
        emit(Stmt.IniWrite(toPathExpr(file), toExpr(section), toExpr(key), toExpr(value)))

    fun deleteKey(file: Any, section: Any, key: Any) =
        emit(Stmt.IniDeleteKey(toPathExpr(file), toExpr(section), toExpr(key)))

    fun deleteSection(file: Any, section: Any) =
        emit(Stmt.IniDeleteSection(toPathExpr(file), toExpr(section)))

    fun flush(file: String) = emit(Stmt.IniFlush(pathExpr(file)))
    fun flush(file: java.nio.file.Path) = emit(Stmt.IniFlush(pathExpr(file.toString())))
    fun flush(file: java.io.File) = emit(Stmt.IniFlush(pathExpr(file.path)))
    fun flush(file: RsisExpr) = emit(Stmt.IniFlush(file))
}

@RsisDsl
class EnvScriptApi(private val emit: (Stmt) -> Unit) : EnvExprApi() {
    fun set(scope: EnvScope, name: Any, value: Any) =
        emit(Stmt.EnvSet(scope, toExpr(name), toExpr(value)))

    fun delete(scope: EnvScope, name: Any) =
        emit(Stmt.EnvDelete(scope, toExpr(name)))

    fun addPath(scope: EnvScope, dir: Any, prepend: Boolean = false) =
        emit(Stmt.EnvPathAdd(scope, toPathExpr(dir), prepend))

    fun removePath(scope: EnvScope, dir: Any) =
        emit(Stmt.EnvPathRemove(scope, toPathExpr(dir)))
}

@RsisDsl
class ProcessScriptApi(private val emit: (Stmt) -> Unit) : ProcessExprApi() {
    fun kill(name: String) = emit(Stmt.ProcessKill(str(name)))
    fun kill(name: RsisExpr) = emit(Stmt.ProcessKill(name))
}

@RsisDsl
class OsScriptApi(private val emit: (Stmt) -> Unit) : OsExprApi() {
    fun exec(command: Any, wait: Boolean = true, exitCodeVar: String? = null) =
        emit(Stmt.Exec(toExpr(command), wait, exitCodeVar))

    fun shellExec(
        verb: Any,
        file: Any,
        params: Any? = null,
        showCmd: ShowWindowCmd = ShowWindowCmd.SHOW_NORMAL,
        wait: Boolean = false
    ) = emit(Stmt.ShellExec(toExpr(verb), toPathExpr(file), params?.let(::toExpr), showCmd, wait))

    fun regDll(path: String, unregister: Boolean = false) = emit(Stmt.RegDll(pathExpr(path), unregister))
    fun regDll(path: java.nio.file.Path, unregister: Boolean = false) = emit(Stmt.RegDll(pathExpr(path.toString()), unregister))
    fun regDll(path: java.io.File, unregister: Boolean = false) = emit(Stmt.RegDll(pathExpr(path.path), unregister))
    fun regDll(path: RsisExpr, unregister: Boolean = false) = emit(Stmt.RegDll(path, unregister))

    fun sleep(ms: Int) = emit(Stmt.Sleep(int(ms)))
    fun sleep(ms: Long) = emit(Stmt.Sleep(int(ms)))
    fun sleep(ms: RsisExpr) = emit(Stmt.Sleep(ms))
}

@RsisDsl
class NsDialogsScriptApi(
    private val emit: (Stmt) -> Unit,
    private val registry: FunctionRegistry,
    private val isUninstall: Boolean
) {
    fun call(op: NsDialogOp, vararg args: Any?, resultVar: String? = null) =
        emit(Stmt.NsDialog(op, args.map(::toExpr), resultVar))

    fun create(dlgId: Any = 1018, resultVar: String? = null) =
        call(NsDialogOp.CREATE, dlgId, resultVar = resultVar)

    fun createControl(vararg args: Any?, resultVar: String? = null) =
        call(NsDialogOp.CREATE_CONTROL, *args, resultVar = resultVar)

    fun setRtl(rtl: Any) = call(NsDialogOp.SET_RTL, rtl)
    fun show() = call(NsDialogOp.SHOW)

    fun onClick(hwnd: Any, funcName: String) = call(NsDialogOp.ON_CLICK, hwnd, funcName)
    fun onClick(hwnd: Any, handler: ScriptBuilder.() -> Unit) {
        val stmts = ScriptBuilder(registry, isUninstall).apply(handler).build()
        val fn = registry.synthesize("nsd_click", body = ScriptBody.Statements(stmts), isUninstall = isUninstall)
        onClick(hwnd, fn)
    }

    fun onChange(hwnd: Any, funcName: String) = call(NsDialogOp.ON_CHANGE, hwnd, funcName)
    fun onChange(hwnd: Any, handler: ScriptBuilder.() -> Unit) {
        val stmts = ScriptBuilder(registry, isUninstall).apply(handler).build()
        val fn = registry.synthesize("nsd_change", body = ScriptBody.Statements(stmts), isUninstall = isUninstall)
        onChange(hwnd, fn)
    }

    fun onNotify(hwnd: Any, funcName: String) = call(NsDialogOp.ON_NOTIFY, hwnd, funcName)
    fun onBack(funcName: String) = call(NsDialogOp.ON_BACK, funcName)
    fun setUserData(hwnd: Any, value: Any?) = call(NsDialogOp.SET_USER_DATA, hwnd, value)
    fun getUserData(hwnd: Any, resultVar: String) = call(NsDialogOp.GET_USER_DATA, hwnd, resultVar = resultVar)
    fun createTimer(funcName: String, intervalMs: Any) = call(NsDialogOp.CREATE_TIMER, funcName, intervalMs)
    fun killTimer(funcName: String) = call(NsDialogOp.KILL_TIMER, funcName)
    fun selectFileDialog(vararg args: Any?, resultVar: String? = null) =
        call(NsDialogOp.SELECT_FILE_DIALOG, *args, resultVar = resultVar)

    fun selectFolderDialog(vararg args: Any?, resultVar: String? = null) =
        call(NsDialogOp.SELECT_FOLDER_DIALOG, *args, resultVar = resultVar)
}

@RsisDsl
class StartMenuScriptApi(private val emit: (Stmt) -> Unit) {
    fun init(vararg args: Any?, resultVar: String? = null) =
        emit(Stmt.StartMenu(StartMenuOp.INIT, args.map(::toExpr), resultVar))

    fun show(vararg args: Any?, resultVar: String? = null) =
        emit(Stmt.StartMenu(StartMenuOp.SHOW, args.map(::toExpr), resultVar))
}

@RsisDsl
class LangDllScriptApi(private val emit: (Stmt) -> Unit) {
    fun dialog(vararg args: Any?, resultVar: String? = null) =
        emit(Stmt.LangDialog(args.map(::toExpr), resultVar))
}

@RsisDsl
class UserInfoScriptApi(private val emit: (Stmt) -> Unit) {
    fun getAccountType(resultVar: String? = null) =
        emit(Stmt.UserInfo(UserInfoOp.GET_ACCOUNT_TYPE, resultVar))

    fun getOriginalAccountType(resultVar: String? = null) =
        emit(Stmt.UserInfo(UserInfoOp.GET_ORIGINAL_ACCOUNT_TYPE, resultVar))

    fun getName(resultVar: String? = null) =
        emit(Stmt.UserInfo(UserInfoOp.GET_NAME, resultVar))
}

/**
 * Idiomatic Kotlin builder for RSIS VM statement bodies.
 */
@RsisDsl
class ScriptBuilder(
    internal val registry: FunctionRegistry = FunctionRegistry(),
    internal val isUninstall: Boolean = false
) {
    private val stmts = mutableListOf<Stmt>()
    private val emitter: (Stmt) -> Unit = { stmts.add(it) }

    val ui: UiScriptApi = UiScriptApi(emitter, registry, isUninstall)
    val fs: FsScriptApi = FsScriptApi(emitter)
    val reg: RegScriptApi = RegScriptApi(emitter)
    val ini: IniScriptApi = IniScriptApi(emitter)
    val env: EnvScriptApi = EnvScriptApi(emitter)
    val process: ProcessScriptApi = ProcessScriptApi(emitter)
    val os: OsScriptApi = OsScriptApi(emitter)
    val nsDialogs: NsDialogsScriptApi = NsDialogsScriptApi(emitter, registry, isUninstall)
    val startMenu: StartMenuScriptApi = StartMenuScriptApi(emitter)
    val langDll: LangDllScriptApi = LangDllScriptApi(emitter)
    val userInfo: UserInfoScriptApi = UserInfoScriptApi(emitter)

    fun stmt(stmt: Stmt) {
        stmts.add(stmt)
    }

    /** Returns a VM variable reference expression (`RsisExpr.Var`), shadowing `InstallerBuilder.variable`. */
    fun variable(name: String): RsisExpr = RsisExpr.Var(name)

    fun letVar(name: String, value: Any?) {
        stmts.add(Stmt.Let(name, toExpr(value)))
    }

    fun setVar(name: String, value: Any?) {
        stmts.add(Stmt.SetVar(name, toExpr(value)))
    }

    fun expr(value: RsisExpr) {
        stmts.add(Stmt.ExprStmt(value))
    }

    /** Calls a declared VM function as a statement. */
    fun call(func: String, vararg args: Any?) {
        stmts.add(Stmt.ExprStmt(RsisExpr.Call(func, args.map(::toExpr))))
    }

    fun ifExpr(
        cond: RsisExpr,
        thenBlock: ScriptBuilder.() -> Unit
    ) {
        val thenStmts = ScriptBuilder(registry, isUninstall).apply(thenBlock).build()
        stmts.add(Stmt.If(cond, thenStmts, emptyList()))
    }

    fun ifExpr(
        cond: RsisExpr,
        thenBlock: ScriptBuilder.() -> Unit,
        elseBlock: (ScriptBuilder.() -> Unit)?
    ) {
        val thenStmts = ScriptBuilder(registry, isUninstall).apply(thenBlock).build()
        val elseStmts = elseBlock?.let { ScriptBuilder(registry, isUninstall).apply(it).build() } ?: emptyList()
        stmts.add(Stmt.If(cond, thenStmts, elseStmts))
    }

    fun forEach(itemVar: String, iterable: RsisExpr, body: ScriptBuilder.() -> Unit) {
        val bodyStmts = ScriptBuilder(registry, isUninstall).apply(body).build()
        stmts.add(Stmt.ForEach(itemVar, iterable, bodyStmts))
    }

    fun whileExpr(cond: RsisExpr, body: ScriptBuilder.() -> Unit) {
        val bodyStmts = ScriptBuilder(registry, isUninstall).apply(body).build()
        stmts.add(Stmt.While(cond, bodyStmts))
    }

    fun tryCatch(
        tryBlock: ScriptBuilder.() -> Unit,
        catchVar: String? = null,
        catchBlock: ScriptBuilder.() -> Unit
    ) {
        val tryStmts = ScriptBuilder(registry, isUninstall).apply(tryBlock).build()
        val catchStmts = ScriptBuilder(registry, isUninstall).apply(catchBlock).build()
        stmts.add(Stmt.TryCatch(tryStmts, catchVar, catchStmts))
    }

    fun throwExpr(value: Any) {
        stmts.add(Stmt.Throw(toExpr(value)))
    }

    fun returnExpr(value: Any? = null) {
        stmts.add(Stmt.Return(value?.let(::toExpr)))
    }

    fun breakLoop() {
        stmts.add(Stmt.Break)
    }

    fun continueLoop() {
        stmts.add(Stmt.Continue)
    }

    fun createShortcut(shortcut: ShortcutSpec) {
        stmts.add(Stmt.CreateShortcut(shortcut))
    }

    fun abort(message: Any? = null) {
        stmts.add(Stmt.Abort(message?.let(::toExpr)))
    }

    fun quit() {
        stmts.add(Stmt.Quit)
    }

    fun reboot() {
        stmts.add(Stmt.Reboot)
    }

    fun writeUninstaller(path: String) {
        stmts.add(Stmt.WriteUninstaller(pathExpr(path)))
    }

    fun writeUninstaller(path: java.nio.file.Path) {
        stmts.add(Stmt.WriteUninstaller(pathExpr(path.toString())))
    }

    fun writeUninstaller(path: java.io.File) {
        stmts.add(Stmt.WriteUninstaller(pathExpr(path.path)))
    }

    fun writeUninstaller(path: RsisExpr) {
        stmts.add(Stmt.WriteUninstaller(path))
    }

    fun assert(cond: RsisExpr, message: Any) {
        stmts.add(Stmt.Assert(cond, toExpr(message)))
    }

    fun build(): List<Stmt> = stmts.toList()
}

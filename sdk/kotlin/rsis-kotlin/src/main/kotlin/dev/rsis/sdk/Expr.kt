package dev.rsis.sdk

import java.math.BigDecimal
import kotlin.math.floor

/**
 * Typed RSIS VM expression AST matching `rsis-sdk/v1` (`Expr`).
 */
sealed class RsisExpr {
    abstract fun toJsonMap(): Map<String, Any?>

    operator fun not(): RsisExpr = Unary(UnaryOp.NOT, this)
    operator fun unaryMinus(): RsisExpr = Unary(UnaryOp.NEG, this)
    operator fun plus(other: RsisExpr): RsisExpr = Binary(BinaryOp.ADD, this, other)
    operator fun minus(other: RsisExpr): RsisExpr = Binary(BinaryOp.SUB, this, other)
    operator fun times(other: RsisExpr): RsisExpr = Binary(BinaryOp.MUL, this, other)
    operator fun div(other: RsisExpr): RsisExpr = Binary(BinaryOp.DIV, this, other)
    operator fun rem(other: RsisExpr): RsisExpr = Binary(BinaryOp.MOD, this, other)
    operator fun get(index: RsisExpr): RsisExpr = Index(this, index)

    infix fun eq(other: RsisExpr): RsisExpr = Binary(BinaryOp.EQ, this, other)
    infix fun neq(other: RsisExpr): RsisExpr = Binary(BinaryOp.NE, this, other)
    infix fun lt(other: RsisExpr): RsisExpr = Binary(BinaryOp.LT, this, other)
    infix fun lte(other: RsisExpr): RsisExpr = Binary(BinaryOp.LE, this, other)
    infix fun gt(other: RsisExpr): RsisExpr = Binary(BinaryOp.GT, this, other)
    infix fun gte(other: RsisExpr): RsisExpr = Binary(BinaryOp.GE, this, other)
    infix fun and(other: RsisExpr): RsisExpr = Binary(BinaryOp.AND, this, other)
    infix fun or(other: RsisExpr): RsisExpr = Binary(BinaryOp.OR, this, other)
    infix fun concat(other: RsisExpr): RsisExpr = Binary(BinaryOp.CONCAT, this, other)

    infix fun strEq(other: RsisExpr): RsisExpr = Binary(BinaryOp.STR_EQ, this, other)
    infix fun strNe(other: RsisExpr): RsisExpr = Binary(BinaryOp.STR_NE, this, other)
    infix fun strEqCi(other: RsisExpr): RsisExpr = Binary(BinaryOp.STR_EQ_CI, this, other)
    infix fun strNeCi(other: RsisExpr): RsisExpr = Binary(BinaryOp.STR_NE_CI, this, other)
    infix fun bitAnd(other: RsisExpr): RsisExpr = Binary(BinaryOp.BIT_AND, this, other)
    infix fun bitOr(other: RsisExpr): RsisExpr = Binary(BinaryOp.BIT_OR, this, other)
    infix fun bitXor(other: RsisExpr): RsisExpr = Binary(BinaryOp.BIT_XOR, this, other)
    infix fun shl(other: RsisExpr): RsisExpr = Binary(BinaryOp.SHL, this, other)
    infix fun sar(other: RsisExpr): RsisExpr = Binary(BinaryOp.SAR, this, other)
    infix fun shr(other: RsisExpr): RsisExpr = Binary(BinaryOp.SHR, this, other)

    fun bitNot(): RsisExpr = Unary(UnaryOp.BIT_NOT, this)
    fun toIntExpr(): RsisExpr = Unary(UnaryOp.TO_INT, this)
    fun toStrExpr(): RsisExpr = Unary(UnaryOp.TO_STR, this)

    data object NullLit : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "null")
    }

    data class BoolLit(val value: Boolean) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "bool", "value" to value)
    }

    data class IntLit(val value: Long) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "int", "value" to value)
    }

    data class StrLit(val value: String) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "str", "value" to value)
    }

    data class Template(val value: String) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "template", "value" to value)
    }

    data class Var(val name: String) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "var", "name" to name)
    }

    data class Builtin(val id: BuiltinVar) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "builtin", "id" to id.wireValue)
    }

    data class KnownFolderExpr(val id: KnownFolder) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "knownFolder", "id" to id.wireValue)
    }

    data class LangStr(val name: String) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "langStr", "name" to name)
    }

    data class ListLit(val items: List<RsisExpr>) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "list",
            "items" to items.map { it.toJsonMap() }
        )
    }

    data class MapLit(val entries: Map<String, RsisExpr>) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "map",
            "entries" to entries.entries.associateTo(LinkedHashMap()) { (k, v) -> k to v.toJsonMap() }
        )
    }

    data class Unary(val op: UnaryOp, val expr: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "unary",
            "op" to op.wireValue,
            "expr" to expr.toJsonMap()
        )
    }

    data class Binary(val op: BinaryOp, val lhs: RsisExpr, val rhs: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "binary",
            "op" to op.wireValue,
            "lhs" to lhs.toJsonMap(),
            "rhs" to rhs.toJsonMap()
        )
    }

    data class Index(val target: RsisExpr, val index: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "index",
            "target" to target.toJsonMap(),
            "index" to index.toJsonMap()
        )
    }

    data class Call(val func: String, val args: List<RsisExpr>) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "call",
            "func" to func,
            "args" to args.map { it.toJsonMap() }
        )
    }

    data class StrOpExpr(val op: StrOp, val args: List<RsisExpr>) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "strOp",
            "op" to op.wireValue,
            "args" to args.map { it.toJsonMap() }
        )
    }

    data class ListOpExpr(val op: ListOp, val args: List<RsisExpr>) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "listOp",
            "op" to op.wireValue,
            "args" to args.map { it.toJsonMap() }
        )
    }

    data class FileExists(val path: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "fileExists", "path" to path.toJsonMap())
    }

    data class DirExists(val path: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "dirExists", "path" to path.toJsonMap())
    }

    data class GetFileSize(val path: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "getFileSize", "path" to path.toJsonMap())
    }

    data class GetFullPath(val path: RsisExpr, val shortName: Boolean = false) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "getFullPath",
            "path" to path.toJsonMap(),
            "short_name" to shortName
        )
    }

    data class ReadTextFile(val path: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "readTextFile", "path" to path.toJsonMap())
    }

    data class ReadDir(val path: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "readDir", "path" to path.toJsonMap())
    }

    data class GetEnv(val name: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "getEnv", "name" to name.toJsonMap())
    }

    data class ExpandEnv(val input: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "expandEnv", "input" to input.toJsonMap())
    }

    data class RegRead(
        val root: RegRoot,
        val subkey: RsisExpr,
        val name: RsisExpr,
        val asDword: Boolean = false
    ) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "regRead",
            "root" to root.wireValue,
            "subkey" to subkey.toJsonMap(),
            "name" to name.toJsonMap(),
            "as_dword" to asDword
        )
    }

    data class IniRead(val file: RsisExpr, val section: RsisExpr, val key: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "iniRead",
            "file" to file.toJsonMap(),
            "section" to section.toJsonMap(),
            "key" to key.toJsonMap()
        )
    }

    data object IsAdmin : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "isAdmin")
    }

    data object IsWow64 : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "isWow64")
    }

    data class GetWinVer(val field: WinVerField) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "getWinVer", "field" to field.wireValue)
    }

    data object GetOsVersion : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf("type" to "getOsVersion")
    }

    data class VerifySignature(
        val path: RsisExpr,
        val matchSelf: Boolean = false,
        val spkiSha256: List<RsisExpr> = emptyList(),
        val thumbprints: List<RsisExpr> = emptyList(),
        val requireTimestamp: Boolean = false
    ) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "verifySignature",
            "path" to path.toJsonMap(),
            "match_self" to matchSelf,
            "spki_sha256" to spkiSha256.map { it.toJsonMap() },
            "thumbprints" to thumbprints.map { it.toJsonMap() },
            "require_timestamp" to requireTimestamp
        )
    }

    data class GetSignerPublicKeyHash(val path: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "getSignerPublicKeyHash",
            "path" to path.toJsonMap()
        )
    }

    data class GetSignerThumbprint(val path: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "getSignerThumbprint",
            "path" to path.toJsonMap()
        )
    }

    data class GetInstallerIdentity(val path: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "getInstallerIdentity",
            "path" to path.toJsonMap()
        )
    }

    data class ProcessRunning(val name: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "processRunning",
            "name" to name.toJsonMap()
        )
    }

    data class UiGetControl(val id: RsisExpr) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "uiGetControl",
            "id" to id.toJsonMap()
        )
    }

    data class UiControlStateExpr(
        val target: RsisExpr,
        val action: Int,
        val args: List<RsisExpr> = emptyList()
    ) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "uiControlState",
            "target" to target.toJsonMap(),
            "action" to action,
            "args" to args.map { it.toJsonMap() }
        )
    }

    data class UiSendMessageExpr(
        val target: RsisExpr,
        val msg: RsisExpr,
        val wParam: RsisExpr = IntLit(0),
        val lParam: RsisExpr = IntLit(0)
    ) : RsisExpr() {
        override fun toJsonMap(): Map<String, Any?> = linkedMapOf(
            "type" to "uiSendMessage",
            "target" to target.toJsonMap(),
            "msg" to msg.toJsonMap(),
            "w_param" to wParam.toJsonMap(),
            "l_param" to lParam.toJsonMap()
        )
    }
}

fun nullExpr(): RsisExpr = RsisExpr.NullLit
fun bool(value: Boolean): RsisExpr = RsisExpr.BoolLit(value)
fun int(value: Int): RsisExpr = RsisExpr.IntLit(value.toLong())
fun int(value: Long): RsisExpr = RsisExpr.IntLit(value)
fun str(value: String): RsisExpr = RsisExpr.StrLit(value)
fun template(value: String): RsisExpr = RsisExpr.Template(value)
/** Encodes a path string as `template` when it contains `$`, or literal `str` otherwise. */
fun pathExpr(value: String): RsisExpr = if ('$' in value) template(value) else str(value)
fun variable(name: String): RsisExpr = RsisExpr.Var(name)
fun builtin(id: BuiltinVar): RsisExpr = RsisExpr.Builtin(id)
fun knownFolder(id: KnownFolder): RsisExpr = RsisExpr.KnownFolderExpr(id)
fun langStr(name: String): RsisExpr = RsisExpr.LangStr(name)
fun listExpr(vararg items: RsisExpr): RsisExpr = RsisExpr.ListLit(items.toList())
fun listExpr(items: List<RsisExpr>): RsisExpr = RsisExpr.ListLit(items)
fun mapExpr(vararg entries: Pair<String, RsisExpr>): RsisExpr = RsisExpr.MapLit(linkedMapOf(*entries))
fun mapExpr(entries: Map<String, RsisExpr>): RsisExpr = RsisExpr.MapLit(LinkedHashMap(entries))
fun callExpr(func: String, vararg args: RsisExpr): RsisExpr = RsisExpr.Call(func, args.toList())
fun strOp(op: StrOp, vararg args: RsisExpr): RsisExpr = RsisExpr.StrOpExpr(op, args.toList())
fun listOp(op: ListOp, vararg args: RsisExpr): RsisExpr = RsisExpr.ListOpExpr(op, args.toList())

/**
 * Converts a Kotlin value or `RsisExpr` into an `RsisExpr`.
 * Strings become `template` when they contain `$`? No — keep explicit and predictable:
 * strings become `StrLit`, matching `rsis-sdk/v1` typed AST semantics (use `template(...)`
 * explicitly for `$INSTDIR`-style expansion inside expressions).
 */
internal fun toExpr(value: Any?): RsisExpr = when (value) {
    null -> RsisExpr.NullLit
    is RsisExpr -> value
    is Boolean -> RsisExpr.BoolLit(value)
    is Byte -> RsisExpr.IntLit(value.toLong())
    is Short -> RsisExpr.IntLit(value.toLong())
    is Int -> RsisExpr.IntLit(value.toLong())
    is Long -> RsisExpr.IntLit(value)
    is Float -> canvasNumberExpr(value)
    is Double -> canvasNumberExpr(value)
    is String -> RsisExpr.StrLit(value)
    else -> throw IllegalArgumentException("Cannot convert ${value::class.java.name} to RsisExpr")
}

/**
 * Encodes a numeric canvas argument honoring the `rsis-sdk/v1` float-as-string rule:
 * whole finite numbers encode as `int`, fractional finite floats encode as `str`.
 */
fun canvasNumberExpr(value: Number): RsisExpr = when (value) {
    is Byte, is Short, is Int, is Long -> RsisExpr.IntLit(value.toLong())
    else -> {
        val d = value.toDouble()
        if (!d.isFinite()) {
            throw IllegalArgumentException("Canvas numeric value must be finite, got $value")
        }
        if (d == floor(d) && d >= Long.MIN_VALUE.toDouble() && d <= Long.MAX_VALUE.toDouble()) {
            RsisExpr.IntLit(d.toLong())
        } else {
            val formatted = BigDecimal.valueOf(d).stripTrailingZeros().toPlainString()
            RsisExpr.StrLit(formatted)
        }
    }
}

internal fun toCanvasExpr(value: Any?): RsisExpr = when (value) {
    is RsisExpr -> value
    is Number -> canvasNumberExpr(value)
    else -> toExpr(value)
}

internal fun toPathExpr(value: Any): RsisExpr = when (value) {
    is RsisExpr -> value
    is String -> pathExpr(value)
    else -> throw IllegalArgumentException("Expected String or RsisExpr path, got ${value::class.java.name}")
}

open class OsExprApi {
    fun isAdmin(): RsisExpr = RsisExpr.IsAdmin
    fun isWow64(): RsisExpr = RsisExpr.IsWow64
    fun winVer(field: WinVerField = WinVerField.MAJOR): RsisExpr = RsisExpr.GetWinVer(field)
    fun version(): RsisExpr = RsisExpr.GetOsVersion
    fun verifySignature(
        path: Any,
        matchSelf: Boolean = false,
        spkiSha256: List<Any> = emptyList(),
        thumbprints: List<Any> = emptyList(),
        requireTimestamp: Boolean = false
    ): RsisExpr = RsisExpr.VerifySignature(
        path = toPathExpr(path),
        matchSelf = matchSelf,
        spkiSha256 = spkiSha256.map(::toExpr),
        thumbprints = thumbprints.map(::toExpr),
        requireTimestamp = requireTimestamp
    )
    fun getSignerPublicKeyHash(path: Any): RsisExpr = RsisExpr.GetSignerPublicKeyHash(toPathExpr(path))
    fun getSignerThumbprint(path: Any): RsisExpr = RsisExpr.GetSignerThumbprint(toPathExpr(path))
    fun getInstallerIdentity(path: Any): RsisExpr = RsisExpr.GetInstallerIdentity(toPathExpr(path))
}

open class FsExprApi {
    fun exists(path: Any): RsisExpr = RsisExpr.FileExists(toPathExpr(path))
    fun dirExists(path: Any): RsisExpr = RsisExpr.DirExists(toPathExpr(path))
    fun fileSize(path: Any): RsisExpr = RsisExpr.GetFileSize(toPathExpr(path))
    fun fullPath(path: Any, shortName: Boolean = false): RsisExpr =
        RsisExpr.GetFullPath(toPathExpr(path), shortName)
    fun readTextFile(path: Any): RsisExpr = RsisExpr.ReadTextFile(toPathExpr(path))
    fun readDir(path: Any): RsisExpr = RsisExpr.ReadDir(toPathExpr(path))
}

open class RegExprApi {
    fun readStr(root: RegRoot, subkey: Any, name: Any): RsisExpr =
        RsisExpr.RegRead(root, toExpr(subkey), toExpr(name), asDword = false)
    fun readDword(root: RegRoot, subkey: Any, name: Any): RsisExpr =
        RsisExpr.RegRead(root, toExpr(subkey), toExpr(name), asDword = true)
}

open class IniExprApi {
    fun read(file: Any, section: Any, key: Any): RsisExpr =
        RsisExpr.IniRead(toPathExpr(file), toExpr(section), toExpr(key))
}

open class EnvExprApi {
    fun get(name: Any): RsisExpr = RsisExpr.GetEnv(toExpr(name))
    fun expand(input: Any): RsisExpr = RsisExpr.ExpandEnv(toExpr(input))
}

open class ProcessExprApi {
    fun isRunning(name: Any): RsisExpr = RsisExpr.ProcessRunning(toExpr(name))
}

open class UiExprApi {
    fun getControl(id: Any): RsisExpr = RsisExpr.UiGetControl(toExpr(id))
    fun getControlState(target: Any): RsisExpr =
        RsisExpr.UiControlStateExpr(toExpr(target), UiControlStateAction.GET_STATE.code)
    fun getControlSelection(target: Any): RsisExpr =
        RsisExpr.UiControlStateExpr(toExpr(target), UiControlStateAction.GET_SELECTION.code)
    fun getControlText(target: Any): RsisExpr =
        RsisExpr.UiControlStateExpr(toExpr(target), UiControlStateAction.GET_TEXT.code)
    fun sendMessageExpr(
        target: Any,
        msg: Any,
        wParam: Any = 0,
        lParam: Any = 0
    ): RsisExpr = RsisExpr.UiSendMessageExpr(toExpr(target), toExpr(msg), toExpr(wParam), toExpr(lParam))
}

@Suppress("ClassName")
object os : OsExprApi()

@Suppress("ClassName")
object fs : FsExprApi()

@Suppress("ClassName")
object reg : RegExprApi()

@Suppress("ClassName")
object ini : IniExprApi()

@Suppress("ClassName")
object env : EnvExprApi()

@Suppress("ClassName")
object process : ProcessExprApi()

@Suppress("ClassName")
object ui : UiExprApi()

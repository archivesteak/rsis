package dev.rsis.sdk

import java.io.File
import java.math.BigDecimal
import java.nio.file.Path
import kotlin.math.floor

private fun isStringLikeExpr(expr: RsisExpr): Boolean = when (expr) {
    is RsisExpr.StrLit,
    is RsisExpr.Template,
    is RsisExpr.LangStr,
    is RsisExpr.KnownFolderExpr,
    is RsisExpr.ReadTextFile,
    is RsisExpr.GetEnv,
    is RsisExpr.ExpandEnv,
    is RsisExpr.GetFullPath,
    is RsisExpr.IniRead,
    is RsisExpr.GetOsVersion,
    is RsisExpr.GetSignerPublicKeyHash,
    is RsisExpr.GetSignerThumbprint,
    is RsisExpr.GetInstallerIdentity,
    is RsisExpr.UiGetControl -> true
    is RsisExpr.Unary -> expr.op == UnaryOp.TO_STR
    is RsisExpr.Binary -> expr.op == BinaryOp.CONCAT
    is RsisExpr.StrOpExpr -> expr.op != StrOp.LEN && expr.op != StrOp.CONTAINS &&
        expr.op != StrOp.STARTS_WITH && expr.op != StrOp.ENDS_WITH &&
        expr.op != StrOp.INDEX_OF && expr.op != StrOp.SPLIT
    else -> false
}

/**
 * Typed RSIS VM expression AST matching `rsis-sdk/v1` (`Expr`).
 */
sealed class RsisExpr {
    abstract fun toJsonMap(): Map<String, Any?>

    operator fun not(): RsisExpr = Unary(UnaryOp.NOT, this)
    operator fun unaryMinus(): RsisExpr = Unary(UnaryOp.NEG, this)
    operator fun plus(other: RsisExpr): RsisExpr {
        if (isStringLikeExpr(this) || isStringLikeExpr(other)) {
            throw IllegalArgumentException(
                "RsisExpr '+' performs VM integer addition, not string concatenation. " +
                    "Use 'concat' or template(...) for strings, or add(...) for explicit integer addition."
            )
        }
        return Binary(BinaryOp.ADD, this, other)
    }
    operator fun plus(other: Int): RsisExpr = plus(IntLit(other.toLong()))
    operator fun plus(other: Long): RsisExpr = plus(IntLit(other))
    operator fun plus(other: String): RsisExpr {
        throw IllegalArgumentException(
            "RsisExpr '+' performs VM integer addition, not string concatenation (got String \"$other\"). " +
                "Use 'expr concat \"$other\"' or template(...) instead."
        )
    }
    operator fun minus(other: RsisExpr): RsisExpr = Binary(BinaryOp.SUB, this, other)
    operator fun minus(other: Int): RsisExpr = Binary(BinaryOp.SUB, this, IntLit(other.toLong()))
    operator fun minus(other: Long): RsisExpr = Binary(BinaryOp.SUB, this, IntLit(other))
    operator fun times(other: RsisExpr): RsisExpr = Binary(BinaryOp.MUL, this, other)
    operator fun times(other: Int): RsisExpr = Binary(BinaryOp.MUL, this, IntLit(other.toLong()))
    operator fun times(other: Long): RsisExpr = Binary(BinaryOp.MUL, this, IntLit(other))
    operator fun div(other: RsisExpr): RsisExpr = Binary(BinaryOp.DIV, this, other)
    operator fun div(other: Int): RsisExpr = Binary(BinaryOp.DIV, this, IntLit(other.toLong()))
    operator fun div(other: Long): RsisExpr = Binary(BinaryOp.DIV, this, IntLit(other))
    operator fun rem(other: RsisExpr): RsisExpr = Binary(BinaryOp.MOD, this, other)
    operator fun rem(other: Int): RsisExpr = Binary(BinaryOp.MOD, this, IntLit(other.toLong()))
    operator fun rem(other: Long): RsisExpr = Binary(BinaryOp.MOD, this, IntLit(other))
    operator fun get(index: RsisExpr): RsisExpr = Index(this, index)
    operator fun get(index: Int): RsisExpr = Index(this, IntLit(index.toLong()))
    operator fun get(index: String): RsisExpr = Index(this, StrLit(index))

    infix fun add(other: RsisExpr): RsisExpr = Binary(BinaryOp.ADD, this, other)
    infix fun add(other: Int): RsisExpr = Binary(BinaryOp.ADD, this, IntLit(other.toLong()))
    infix fun add(other: Long): RsisExpr = Binary(BinaryOp.ADD, this, IntLit(other))

    infix fun eq(other: RsisExpr): RsisExpr = Binary(BinaryOp.EQ, this, other)
    infix fun eq(other: Int): RsisExpr = Binary(BinaryOp.EQ, this, IntLit(other.toLong()))
    infix fun eq(other: Long): RsisExpr = Binary(BinaryOp.EQ, this, IntLit(other))
    infix fun eq(other: String): RsisExpr = Binary(BinaryOp.EQ, this, StrLit(other))
    infix fun eq(other: Boolean): RsisExpr = Binary(BinaryOp.EQ, this, BoolLit(other))

    infix fun neq(other: RsisExpr): RsisExpr = Binary(BinaryOp.NE, this, other)
    infix fun neq(other: Int): RsisExpr = Binary(BinaryOp.NE, this, IntLit(other.toLong()))
    infix fun neq(other: Long): RsisExpr = Binary(BinaryOp.NE, this, IntLit(other))
    infix fun neq(other: String): RsisExpr = Binary(BinaryOp.NE, this, StrLit(other))
    infix fun neq(other: Boolean): RsisExpr = Binary(BinaryOp.NE, this, BoolLit(other))

    infix fun strictEq(other: RsisExpr): RsisExpr = Binary(BinaryOp.STRICT_EQ, this, other)
    infix fun strictEq(other: Int): RsisExpr = Binary(BinaryOp.STRICT_EQ, this, IntLit(other.toLong()))
    infix fun strictEq(other: Long): RsisExpr = Binary(BinaryOp.STRICT_EQ, this, IntLit(other))
    infix fun strictEq(other: String): RsisExpr = Binary(BinaryOp.STRICT_EQ, this, StrLit(other))
    infix fun strictEq(other: Boolean): RsisExpr = Binary(BinaryOp.STRICT_EQ, this, BoolLit(other))

    infix fun strictNe(other: RsisExpr): RsisExpr = Binary(BinaryOp.STRICT_NE, this, other)
    infix fun strictNe(other: Int): RsisExpr = Binary(BinaryOp.STRICT_NE, this, IntLit(other.toLong()))
    infix fun strictNe(other: Long): RsisExpr = Binary(BinaryOp.STRICT_NE, this, IntLit(other))
    infix fun strictNe(other: String): RsisExpr = Binary(BinaryOp.STRICT_NE, this, StrLit(other))
    infix fun strictNe(other: Boolean): RsisExpr = Binary(BinaryOp.STRICT_NE, this, BoolLit(other))

    infix fun lt(other: RsisExpr): RsisExpr = Binary(BinaryOp.LT, this, other)
    infix fun lt(other: Int): RsisExpr = Binary(BinaryOp.LT, this, IntLit(other.toLong()))
    infix fun lt(other: Long): RsisExpr = Binary(BinaryOp.LT, this, IntLit(other))
    infix fun lt(other: String): RsisExpr = Binary(BinaryOp.LT, this, StrLit(other))

    infix fun lte(other: RsisExpr): RsisExpr = Binary(BinaryOp.LE, this, other)
    infix fun lte(other: Int): RsisExpr = Binary(BinaryOp.LE, this, IntLit(other.toLong()))
    infix fun lte(other: Long): RsisExpr = Binary(BinaryOp.LE, this, IntLit(other))
    infix fun lte(other: String): RsisExpr = Binary(BinaryOp.LE, this, StrLit(other))

    infix fun gt(other: RsisExpr): RsisExpr = Binary(BinaryOp.GT, this, other)
    infix fun gt(other: Int): RsisExpr = Binary(BinaryOp.GT, this, IntLit(other.toLong()))
    infix fun gt(other: Long): RsisExpr = Binary(BinaryOp.GT, this, IntLit(other))
    infix fun gt(other: String): RsisExpr = Binary(BinaryOp.GT, this, StrLit(other))

    infix fun gte(other: RsisExpr): RsisExpr = Binary(BinaryOp.GE, this, other)
    infix fun gte(other: Int): RsisExpr = Binary(BinaryOp.GE, this, IntLit(other.toLong()))
    infix fun gte(other: Long): RsisExpr = Binary(BinaryOp.GE, this, IntLit(other))
    infix fun gte(other: String): RsisExpr = Binary(BinaryOp.GE, this, StrLit(other))

    infix fun and(other: RsisExpr): RsisExpr = Binary(BinaryOp.AND, this, other)
    infix fun and(other: Boolean): RsisExpr = Binary(BinaryOp.AND, this, BoolLit(other))
    infix fun or(other: RsisExpr): RsisExpr = Binary(BinaryOp.OR, this, other)
    infix fun or(other: Boolean): RsisExpr = Binary(BinaryOp.OR, this, BoolLit(other))
    infix fun concat(other: RsisExpr): RsisExpr = Binary(BinaryOp.CONCAT, this, other)
    infix fun concat(other: String): RsisExpr = Binary(BinaryOp.CONCAT, this, StrLit(other))

    infix fun strEq(other: RsisExpr): RsisExpr = Binary(BinaryOp.STR_EQ, this, other)
    infix fun strEq(other: String): RsisExpr = Binary(BinaryOp.STR_EQ, this, StrLit(other))
    infix fun strNe(other: RsisExpr): RsisExpr = Binary(BinaryOp.STR_NE, this, other)
    infix fun strNe(other: String): RsisExpr = Binary(BinaryOp.STR_NE, this, StrLit(other))
    infix fun strEqCi(other: RsisExpr): RsisExpr = Binary(BinaryOp.STR_EQ_CI, this, other)
    infix fun strEqCi(other: String): RsisExpr = Binary(BinaryOp.STR_EQ_CI, this, StrLit(other))
    infix fun strNeCi(other: RsisExpr): RsisExpr = Binary(BinaryOp.STR_NE_CI, this, other)
    infix fun strNeCi(other: String): RsisExpr = Binary(BinaryOp.STR_NE_CI, this, StrLit(other))
    infix fun bitAnd(other: RsisExpr): RsisExpr = Binary(BinaryOp.BIT_AND, this, other)
    infix fun bitAnd(other: Int): RsisExpr = Binary(BinaryOp.BIT_AND, this, IntLit(other.toLong()))
    infix fun bitAnd(other: Long): RsisExpr = Binary(BinaryOp.BIT_AND, this, IntLit(other))
    infix fun bitOr(other: RsisExpr): RsisExpr = Binary(BinaryOp.BIT_OR, this, other)
    infix fun bitOr(other: Int): RsisExpr = Binary(BinaryOp.BIT_OR, this, IntLit(other.toLong()))
    infix fun bitOr(other: Long): RsisExpr = Binary(BinaryOp.BIT_OR, this, IntLit(other))
    infix fun bitXor(other: RsisExpr): RsisExpr = Binary(BinaryOp.BIT_XOR, this, other)
    infix fun bitXor(other: Int): RsisExpr = Binary(BinaryOp.BIT_XOR, this, IntLit(other.toLong()))
    infix fun bitXor(other: Long): RsisExpr = Binary(BinaryOp.BIT_XOR, this, IntLit(other))
    infix fun shl(other: RsisExpr): RsisExpr = Binary(BinaryOp.SHL, this, other)
    infix fun shl(other: Int): RsisExpr = Binary(BinaryOp.SHL, this, IntLit(other.toLong()))
    infix fun sar(other: RsisExpr): RsisExpr = Binary(BinaryOp.SAR, this, other)
    infix fun sar(other: Int): RsisExpr = Binary(BinaryOp.SAR, this, IntLit(other.toLong()))
    infix fun shr(other: RsisExpr): RsisExpr = Binary(BinaryOp.SHR, this, other)
    infix fun shr(other: Int): RsisExpr = Binary(BinaryOp.SHR, this, IntLit(other.toLong()))

    fun bitNot(): RsisExpr = Unary(UnaryOp.BIT_NOT, this)
    fun toIntExpr(): RsisExpr = Unary(UnaryOp.TO_INT, this)
    fun toStrExpr(): RsisExpr = Unary(UnaryOp.TO_STR, this)

    // Fluent string / list / map operations
    fun strLen(): RsisExpr = StrOpExpr(StrOp.LEN, listOf(this))
    fun slice(start: RsisExpr, end: RsisExpr? = null): RsisExpr =
        StrOpExpr(StrOp.SLICE, if (end != null) listOf(this, start, end) else listOf(this, start))
    fun slice(start: Int, end: Int? = null): RsisExpr =
        slice(IntLit(start.toLong()), end?.let { IntLit(it.toLong()) })
    fun lower(): RsisExpr = StrOpExpr(StrOp.LOWER, listOf(this))
    fun upper(): RsisExpr = StrOpExpr(StrOp.UPPER, listOf(this))
    fun trim(): RsisExpr = StrOpExpr(StrOp.TRIM, listOf(this))
    fun contains(needle: RsisExpr): RsisExpr = StrOpExpr(StrOp.CONTAINS, listOf(this, needle))
    fun contains(needle: String): RsisExpr = contains(StrLit(needle))
    fun startsWith(prefix: RsisExpr): RsisExpr = StrOpExpr(StrOp.STARTS_WITH, listOf(this, prefix))
    fun startsWith(prefix: String): RsisExpr = startsWith(StrLit(prefix))
    fun endsWith(suffix: RsisExpr): RsisExpr = StrOpExpr(StrOp.ENDS_WITH, listOf(this, suffix))
    fun endsWith(suffix: String): RsisExpr = endsWith(StrLit(suffix))
    fun replace(from: RsisExpr, to: RsisExpr): RsisExpr = StrOpExpr(StrOp.REPLACE, listOf(this, from, to))
    fun replace(from: String, to: String): RsisExpr = replace(StrLit(from), StrLit(to))
    fun split(sep: RsisExpr): RsisExpr = StrOpExpr(StrOp.SPLIT, listOf(this, sep))
    fun split(sep: String): RsisExpr = split(StrLit(sep))
    fun indexOf(needle: RsisExpr): RsisExpr = StrOpExpr(StrOp.INDEX_OF, listOf(this, needle))
    fun indexOf(needle: String): RsisExpr = indexOf(StrLit(needle))

    fun listLen(): RsisExpr = ListOpExpr(ListOp.LEN, listOf(this))
    fun join(sep: RsisExpr): RsisExpr = ListOpExpr(ListOp.JOIN, listOf(this, sep))
    fun join(sep: String): RsisExpr = join(StrLit(sep))
    fun listContains(item: RsisExpr): RsisExpr = ListOpExpr(ListOp.CONTAINS, listOf(this, item))
    fun listContains(item: String): RsisExpr = listContains(StrLit(item))
    fun mapKeys(): RsisExpr = ListOpExpr(ListOp.MAP_KEYS, listOf(this))
    fun mapHas(key: RsisExpr): RsisExpr = ListOpExpr(ListOp.MAP_HAS, listOf(this, key))
    fun mapHas(key: String): RsisExpr = mapHas(StrLit(key))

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
            "shortName" to shortName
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
            "asDword" to asDword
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
            "matchSelf" to matchSelf,
            "spkiSha256" to spkiSha256.map { it.toJsonMap() },
            "thumbprints" to thumbprints.map { it.toJsonMap() },
            "requireTimestamp" to requireTimestamp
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
            "wParam" to wParam.toJsonMap(),
            "lParam" to lParam.toJsonMap()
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
        if (d == floor(d) && d >= -9223372036854775808.0 && d < 9223372036854775808.0) {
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
    is Path -> pathExpr(value.toString())
    is File -> pathExpr(value.path)
    else -> throw IllegalArgumentException("Expected String, Path, File, or RsisExpr path, got ${value::class.java.name}")
}

open class OsExprApi {
    fun isAdmin(): RsisExpr = RsisExpr.IsAdmin
    fun isWow64(): RsisExpr = RsisExpr.IsWow64
    fun winVer(field: WinVerField = WinVerField.MAJOR): RsisExpr = RsisExpr.GetWinVer(field)
    fun version(): RsisExpr = RsisExpr.GetOsVersion
    fun verifySignature(
        path: String,
        matchSelf: Boolean = false,
        spkiSha256: List<Any> = emptyList(),
        thumbprints: List<Any> = emptyList(),
        requireTimestamp: Boolean = false
    ): RsisExpr = verifySignature(pathExpr(path), matchSelf, spkiSha256, thumbprints, requireTimestamp)

    fun verifySignature(
        path: Path,
        matchSelf: Boolean = false,
        spkiSha256: List<Any> = emptyList(),
        thumbprints: List<Any> = emptyList(),
        requireTimestamp: Boolean = false
    ): RsisExpr = verifySignature(pathExpr(path.toString()), matchSelf, spkiSha256, thumbprints, requireTimestamp)

    fun verifySignature(
        path: File,
        matchSelf: Boolean = false,
        spkiSha256: List<Any> = emptyList(),
        thumbprints: List<Any> = emptyList(),
        requireTimestamp: Boolean = false
    ): RsisExpr = verifySignature(pathExpr(path.path), matchSelf, spkiSha256, thumbprints, requireTimestamp)

    fun verifySignature(
        path: RsisExpr,
        matchSelf: Boolean = false,
        spkiSha256: List<Any> = emptyList(),
        thumbprints: List<Any> = emptyList(),
        requireTimestamp: Boolean = false
    ): RsisExpr = RsisExpr.VerifySignature(
        path = path,
        matchSelf = matchSelf,
        spkiSha256 = spkiSha256.map(::toExpr),
        thumbprints = thumbprints.map(::toExpr),
        requireTimestamp = requireTimestamp
    )

    fun getSignerPublicKeyHash(path: String): RsisExpr = RsisExpr.GetSignerPublicKeyHash(pathExpr(path))
    fun getSignerPublicKeyHash(path: Path): RsisExpr = RsisExpr.GetSignerPublicKeyHash(pathExpr(path.toString()))
    fun getSignerPublicKeyHash(path: File): RsisExpr = RsisExpr.GetSignerPublicKeyHash(pathExpr(path.path))
    fun getSignerPublicKeyHash(path: RsisExpr): RsisExpr = RsisExpr.GetSignerPublicKeyHash(path)

    fun getSignerThumbprint(path: String): RsisExpr = RsisExpr.GetSignerThumbprint(pathExpr(path))
    fun getSignerThumbprint(path: Path): RsisExpr = RsisExpr.GetSignerThumbprint(pathExpr(path.toString()))
    fun getSignerThumbprint(path: File): RsisExpr = RsisExpr.GetSignerThumbprint(pathExpr(path.path))
    fun getSignerThumbprint(path: RsisExpr): RsisExpr = RsisExpr.GetSignerThumbprint(path)

    fun getInstallerIdentity(path: String): RsisExpr = RsisExpr.GetInstallerIdentity(pathExpr(path))
    fun getInstallerIdentity(path: Path): RsisExpr = RsisExpr.GetInstallerIdentity(pathExpr(path.toString()))
    fun getInstallerIdentity(path: File): RsisExpr = RsisExpr.GetInstallerIdentity(pathExpr(path.path))
    fun getInstallerIdentity(path: RsisExpr): RsisExpr = RsisExpr.GetInstallerIdentity(path)
}

open class FsExprApi {
    fun exists(path: String): RsisExpr = RsisExpr.FileExists(pathExpr(path))
    fun exists(path: Path): RsisExpr = RsisExpr.FileExists(pathExpr(path.toString()))
    fun exists(path: File): RsisExpr = RsisExpr.FileExists(pathExpr(path.path))
    fun exists(path: RsisExpr): RsisExpr = RsisExpr.FileExists(path)

    fun dirExists(path: String): RsisExpr = RsisExpr.DirExists(pathExpr(path))
    fun dirExists(path: Path): RsisExpr = RsisExpr.DirExists(pathExpr(path.toString()))
    fun dirExists(path: File): RsisExpr = RsisExpr.DirExists(pathExpr(path.path))
    fun dirExists(path: RsisExpr): RsisExpr = RsisExpr.DirExists(path)

    fun fileSize(path: String): RsisExpr = RsisExpr.GetFileSize(pathExpr(path))
    fun fileSize(path: Path): RsisExpr = RsisExpr.GetFileSize(pathExpr(path.toString()))
    fun fileSize(path: File): RsisExpr = RsisExpr.GetFileSize(pathExpr(path.path))
    fun fileSize(path: RsisExpr): RsisExpr = RsisExpr.GetFileSize(path)

    fun fullPath(path: String, shortName: Boolean = false): RsisExpr = RsisExpr.GetFullPath(pathExpr(path), shortName)
    fun fullPath(path: Path, shortName: Boolean = false): RsisExpr = RsisExpr.GetFullPath(pathExpr(path.toString()), shortName)
    fun fullPath(path: File, shortName: Boolean = false): RsisExpr = RsisExpr.GetFullPath(pathExpr(path.path), shortName)
    fun fullPath(path: RsisExpr, shortName: Boolean = false): RsisExpr = RsisExpr.GetFullPath(path, shortName)

    fun readTextFile(path: String): RsisExpr = RsisExpr.ReadTextFile(pathExpr(path))
    fun readTextFile(path: Path): RsisExpr = RsisExpr.ReadTextFile(pathExpr(path.toString()))
    fun readTextFile(path: File): RsisExpr = RsisExpr.ReadTextFile(pathExpr(path.path))
    fun readTextFile(path: RsisExpr): RsisExpr = RsisExpr.ReadTextFile(path)

    fun readDir(path: String): RsisExpr = RsisExpr.ReadDir(pathExpr(path))
    fun readDir(path: Path): RsisExpr = RsisExpr.ReadDir(pathExpr(path.toString()))
    fun readDir(path: File): RsisExpr = RsisExpr.ReadDir(pathExpr(path.path))
    fun readDir(path: RsisExpr): RsisExpr = RsisExpr.ReadDir(path)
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
    fun get(name: String): RsisExpr = RsisExpr.GetEnv(str(name))
    fun get(name: RsisExpr): RsisExpr = RsisExpr.GetEnv(name)
    fun expand(input: String): RsisExpr = RsisExpr.ExpandEnv(str(input))
    fun expand(input: RsisExpr): RsisExpr = RsisExpr.ExpandEnv(input)
}

open class ProcessExprApi {
    fun isRunning(name: String): RsisExpr = RsisExpr.ProcessRunning(str(name))
    fun isRunning(name: RsisExpr): RsisExpr = RsisExpr.ProcessRunning(name)
}

open class UiExprApi {
    fun getControl(id: String): RsisExpr = RsisExpr.UiGetControl(str(id))
    fun getControl(id: RsisExpr): RsisExpr = RsisExpr.UiGetControl(id)
    fun getControlState(target: String): RsisExpr =
        RsisExpr.UiControlStateExpr(str(target), UiControlStateAction.GET_STATE.code)
    fun getControlState(target: RsisExpr): RsisExpr =
        RsisExpr.UiControlStateExpr(target, UiControlStateAction.GET_STATE.code)
    fun getControlSelection(target: String): RsisExpr =
        RsisExpr.UiControlStateExpr(str(target), UiControlStateAction.GET_SELECTION.code)
    fun getControlSelection(target: RsisExpr): RsisExpr =
        RsisExpr.UiControlStateExpr(target, UiControlStateAction.GET_SELECTION.code)
    fun getControlText(target: String): RsisExpr =
        RsisExpr.UiControlStateExpr(str(target), UiControlStateAction.GET_TEXT.code)
    fun getControlText(target: RsisExpr): RsisExpr =
        RsisExpr.UiControlStateExpr(target, UiControlStateAction.GET_TEXT.code)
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

package dev.rsis.sdk.internal

import java.math.BigDecimal
import java.math.BigInteger

/**
 * Zero-dependency RFC 8259 JSON encoder and decoder used by `rsis-kotlin`.
 */
object JsonCodec {

    fun encode(value: Any?, pretty: Boolean = false): String {
        val sb = StringBuilder(256)
        writeValue(sb, value, pretty, 0)
        return sb.toString()
    }

    fun parse(input: String): Any? {
        val text = if (input.startsWith('\uFEFF')) input.substring(1) else input
        val parser = Parser(text)
        val value = parser.parseValue()
        parser.skipWhitespace()
        if (!parser.isAtEnd()) {
            throw parser.error("Unexpected trailing character '${parser.peek()}'")
        }
        return value
    }

    private fun writeValue(sb: StringBuilder, value: Any?, pretty: Boolean, depth: Int) {
        when (value) {
            null -> sb.append("null")
            is Boolean -> sb.append(if (value) "true" else "false")
            is Byte -> sb.append(value.toInt())
            is Short -> sb.append(value.toInt())
            is Int -> sb.append(value)
            is Long -> sb.append(value)
            is BigInteger -> sb.append(value.toString())
            is BigDecimal -> sb.append(value.toString())
            is Float -> {
                if (!value.isFinite()) {
                    throw IllegalArgumentException("Non-finite Float cannot be encoded as JSON: $value")
                }
                sb.append(value.toString())
            }
            is Double -> {
                if (!value.isFinite()) {
                    throw IllegalArgumentException("Non-finite Double cannot be encoded as JSON: $value")
                }
                sb.append(value.toString())
            }
            is Char -> writeString(sb, value.toString())
            is String -> writeString(sb, value)
            is ByteArray -> {
                sb.append('[')
                for (i in value.indices) {
                    if (i > 0) sb.append(if (pretty) ", " else ",")
                    sb.append(value[i].toInt() and 0xFF)
                }
                sb.append(']')
            }
            is IntArray -> writeCollection(sb, value.toList(), pretty, depth)
            is LongArray -> writeCollection(sb, value.toList(), pretty, depth)
            is DoubleArray -> writeCollection(sb, value.toList(), pretty, depth)
            is BooleanArray -> writeCollection(sb, value.toList(), pretty, depth)
            is Array<*> -> writeCollection(sb, value.asList(), pretty, depth)
            is Collection<*> -> writeCollection(sb, value, pretty, depth)
            is Map<*, *> -> writeObject(sb, value, pretty, depth)
            else -> throw IllegalArgumentException("Unsupported JSON value type: ${value::class.java.name}")
        }
    }

    private fun writeCollection(sb: StringBuilder, items: Collection<*>, pretty: Boolean, depth: Int) {
        if (items.isEmpty()) {
            sb.append("[]")
            return
        }
        sb.append('[')
        var index = 0
        for (item in items) {
            if (index > 0) sb.append(',')
            if (pretty) {
                sb.append('\n')
                appendIndent(sb, depth + 1)
            }
            writeValue(sb, item, pretty, depth + 1)
            index++
        }
        if (pretty) {
            sb.append('\n')
            appendIndent(sb, depth)
        }
        sb.append(']')
    }

    private fun writeObject(sb: StringBuilder, map: Map<*, *>, pretty: Boolean, depth: Int) {
        if (map.isEmpty()) {
            sb.append("{}")
            return
        }
        sb.append('{')
        var index = 0
        for ((k, v) in map) {
            val key = k?.toString()
                ?: throw IllegalArgumentException("JSON object key must not be null")
            if (index > 0) sb.append(',')
            if (pretty) {
                sb.append('\n')
                appendIndent(sb, depth + 1)
            }
            writeString(sb, key)
            sb.append(if (pretty) ": " else ":")
            writeValue(sb, v, pretty, depth + 1)
            index++
        }
        if (pretty) {
            sb.append('\n')
            appendIndent(sb, depth)
        }
        sb.append('}')
    }

    private fun writeString(sb: StringBuilder, value: String) {
        sb.append('"')
        var i = 0
        while (i < value.length) {
            val c = value[i]
            when {
                c.isHighSurrogate() -> {
                    if (i + 1 >= value.length || !value[i + 1].isLowSurrogate()) {
                        throw IllegalArgumentException("Lone high UTF-16 surrogate cannot be encoded as JSON at index $i")
                    }
                    sb.append(c).append(value[i + 1])
                    i++
                }
                c.isLowSurrogate() -> {
                    throw IllegalArgumentException("Lone low UTF-16 surrogate cannot be encoded as JSON at index $i")
                }
                c == '"' -> sb.append("\\\"")
                c == '\\' -> sb.append("\\\\")
                c == '\b' -> sb.append("\\b")
                c == '\u000C' -> sb.append("\\f")
                c == '\n' -> sb.append("\\n")
                c == '\r' -> sb.append("\\r")
                c == '\t' -> sb.append("\\t")
                c.code < 0x20 -> {
                    val hex = c.code.toString(16).padStart(4, '0')
                    sb.append("\\u").append(hex)
                }
                else -> sb.append(c)
            }
            i++
        }
        sb.append('"')
    }

    private fun appendIndent(sb: StringBuilder, depth: Int) {
        for (i in 0 until depth) {
            sb.append("  ")
        }
    }

    private class Parser(private val s: String) {
        private var pos = 0
        private var depth = 0

        companion object {
            private const val MAX_DEPTH = 128
        }

        fun isAtEnd(): Boolean = pos >= s.length

        fun peek(): Char = s[pos]

        fun skipWhitespace() {
            while (pos < s.length) {
                when (s[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }

        fun error(message: String): IllegalArgumentException =
            IllegalArgumentException("JSON parse error at offset $pos: $message")

        fun parseValue(): Any? {
            skipWhitespace()
            if (isAtEnd()) throw error("Unexpected end of input")
            return when (val c = peek()) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw error("Unexpected character '$c'")
            }
        }

        private fun parseLiteral(expected: String, result: Any?): Any? {
            if (!s.startsWith(expected, pos)) {
                throw error("Expected '$expected'")
            }
            pos += expected.length
            return result
        }

        private fun parseObject(): LinkedHashMap<String, Any?> {
            depth++
            if (depth > MAX_DEPTH) throw error("Maximum JSON nesting depth ($MAX_DEPTH) exceeded")
            try {
                pos++ // '{'
                val map = LinkedHashMap<String, Any?>()
                skipWhitespace()
                if (!isAtEnd() && peek() == '}') {
                    pos++
                    return map
                }
                while (true) {
                    skipWhitespace()
                    if (isAtEnd() || peek() != '"') {
                        throw error("Expected string key in object")
                    }
                    val key = parseString()
                    skipWhitespace()
                    if (isAtEnd() || peek() != ':') {
                        throw error("Expected ':' after object key '$key'")
                    }
                    pos++ // ':'
                    val value = parseValue()
                    map[key] = value
                    skipWhitespace()
                    if (isAtEnd()) throw error("Unterminated object")
                    when (val ch = peek()) {
                        ',' -> pos++
                        '}' -> {
                            pos++
                            return map
                        }
                        else -> throw error("Expected ',' or '}' in object, found '$ch'")
                    }
                }
            } finally {
                depth--
            }
        }

        private fun parseArray(): ArrayList<Any?> {
            depth++
            if (depth > MAX_DEPTH) throw error("Maximum JSON nesting depth ($MAX_DEPTH) exceeded")
            try {
                pos++ // '['
                val list = ArrayList<Any?>()
                skipWhitespace()
                if (!isAtEnd() && peek() == ']') {
                    pos++
                    return list
                }
                while (true) {
                    list.add(parseValue())
                    skipWhitespace()
                    if (isAtEnd()) throw error("Unterminated array")
                    when (val ch = peek()) {
                        ',' -> pos++
                        ']' -> {
                            pos++
                            return list
                        }
                        else -> throw error("Expected ',' or ']' in array, found '$ch'")
                    }
                }
            } finally {
                depth--
            }
        }

        private fun parseString(): String {
            pos++ // opening '"'
            val sb = StringBuilder()
            while (pos < s.length) {
                val c = s[pos++]
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> {
                        if (pos >= s.length) throw error("Unterminated escape sequence")
                        when (val esc = s[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> sb.append(parseUnicodeEscape())
                            else -> throw error("Invalid escape sequence '\\$esc'")
                        }
                    }
                    c.code < 0x20 -> throw error("Unescaped control character 0x${c.code.toString(16)}")
                    else -> sb.append(c)
                }
            }
            throw error("Unterminated string")
        }

        private fun parseUnicodeEscape(): Char {
            if (pos + 4 > s.length) throw error("Incomplete \\uXXXX escape")
            var code = 0
            for (i in 0 until 4) {
                val d = s[pos++].digitToIntOrNull(16)
                    ?: throw error("Invalid hex digit in \\uXXXX escape")
                code = (code shl 4) or d
            }
            return code.toChar()
        }

        private fun parseNumber(): Number {
            val start = pos
            if (s[pos] == '-') pos++
            if (isAtEnd()) throw error("Invalid number")
            when (s[pos]) {
                '0' -> pos++
                in '1'..'9' -> {
                    pos++
                    while (pos < s.length && s[pos] in '0'..'9') pos++
                }
                else -> throw error("Invalid number")
            }
            var isFloat = false
            if (pos < s.length && s[pos] == '.') {
                isFloat = true
                pos++
                if (isAtEnd() || s[pos] !in '0'..'9') {
                    throw error("Expected digit after decimal point")
                }
                while (pos < s.length && s[pos] in '0'..'9') pos++
            }
            if (pos < s.length && (s[pos] == 'e' || s[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < s.length && (s[pos] == '+' || s[pos] == '-')) pos++
                if (isAtEnd() || s[pos] !in '0'..'9') {
                    throw error("Expected digit in exponent")
                }
                while (pos < s.length && s[pos] in '0'..'9') pos++
            }
            val token = s.substring(start, pos)
            return if (isFloat) {
                val d = token.toDouble()
                if (!d.isFinite()) {
                    throw error("JSON number out of finite floating-point range: '$token'")
                }
                d
            } else {
                token.toLongOrNull() ?: BigInteger(token)
            }
        }
    }
}

@Suppress("UNCHECKED_CAST")
internal fun Any?.asJsonObject(): Map<String, Any?> =
    this as? Map<String, Any?>
        ?: throw IllegalArgumentException("Expected JSON object, got ${this?.let { it::class.simpleName } ?: "null"}")

internal fun Map<String, Any?>.jsonString(key: String): String? =
    this[key] as? String

internal fun Map<String, Any?>.jsonBoolean(key: String): Boolean? =
    this[key] as? Boolean

internal fun Map<String, Any?>.jsonLong(key: String): Long? = when (val v = this[key]) {
    is Long -> v
    is Int -> v.toLong()
    is Short -> v.toLong()
    is Byte -> v.toLong()
    is BigInteger -> runCatching { v.longValueExact() }.getOrNull()
    else -> null
}

internal fun Map<String, Any?>.jsonInt(key: String): Int? =
    jsonLong(key)?.toInt()

@Suppress("UNCHECKED_CAST")
internal fun Map<String, Any?>.jsonObject(key: String): Map<String, Any?>? =
    this[key] as? Map<String, Any?>

internal fun Map<String, Any?>.jsonList(key: String): List<Any?>? =
    this[key] as? List<Any?>

internal fun Map<String, Any?>.jsonStringList(key: String): List<String> =
    (this[key] as? List<*>)?.mapNotNull { it as? String } ?: emptyList()

package dev.rsis.sdk

import dev.rsis.sdk.internal.JsonCodec
import dev.rsis.sdk.internal.jsonLong
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class JsonCodecTest {

    @Test
    fun roundTripNestedStructures() {
        val input = linkedMapOf<String, Any?>(
            "str" to "hello \"world\"\n\\path\t\u0007",
            "int" to 42L,
            "neg" to -7L,
            "float" to 1.5,
            "boolTrue" to true,
            "boolFalse" to false,
            "nil" to null,
            "bytes" to byteArrayOf(0, 127, -1),
            "list" to listOf(1, "two", mapOf("k" to "v"))
        )
        val encoded = JsonCodec.encode(input, pretty = true)
        val parsed = JsonCodec.parse("\uFEFF$encoded") as Map<*, *>
        assertEquals("hello \"world\"\n\\path\t\u0007", parsed["str"])
        assertEquals(42L, parsed["int"])
        assertEquals(-7L, parsed["neg"])
        assertEquals(1.5, parsed["float"])
        assertEquals(true, parsed["boolTrue"])
        assertEquals(false, parsed["boolFalse"])
        assertNull(parsed["nil"])
        assertEquals(listOf(0L, 127L, 255L), parsed["bytes"])
        val list = parsed["list"] as List<*>
        assertEquals(3, list.size)
        assertEquals("v", (list[2] as Map<*, *>)["k"])
    }

    @Test
    fun rejectsNonFiniteFloatsAndInvalidJson() {
        try {
            JsonCodec.encode(Double.NaN)
            fail("Expected NaN rejection")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        try {
            JsonCodec.parse("{ \"a\": 1 } trailing")
            fail("Expected trailing garbage rejection")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        try {
            JsonCodec.parse("{\"a\": 01}")
            fail("Expected leading zero rejection")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        try {
            JsonCodec.encode("\uD83D")
            fail("Expected lone high surrogate rejection")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        try {
            JsonCodec.encode("\uDE00")
            fail("Expected lone low surrogate rejection")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        val hugeInt = JsonCodec.parse("{\"big\": 999999999999999999999999999999}") as Map<*, *>
        assertTrue(hugeInt["big"] is java.math.BigInteger)
        assertEquals("{\"big\":999999999999999999999999999999}", JsonCodec.encode(hugeInt))
        val parsedFloat = JsonCodec.parse("{\"f\": 1.9}") as Map<*, *>
        assertNull((parsedFloat as Map<String, Any?>).jsonLong("f"))
        assertTrue(JsonCodec.encode(emptyMap<String, Any?>()) == "{}")
    }
}

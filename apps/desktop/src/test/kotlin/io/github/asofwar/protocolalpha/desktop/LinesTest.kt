package io.github.asofwar.protocolalpha.desktop

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LinesTest {
    /** Test-only key bytes (CLAUDE.md §6.11). */
    private val key = ByteArray(32) { 0x41 }

    private fun parse(text: String): Answer? = text.encodeToByteArray().let { AnswerParser.parse(it, it.size) }

    @Test
    fun requestWithoutParams() {
        assertEquals("{\"id\":7,\"method\":\"hello\"}\n", requestLine(7, "hello").decodeToString())
    }

    @Test
    fun requestWithParamsAndSecrets() {
        val line = requestLine(
            3,
            "profile_build",
            params = mapOf("view" to buildJsonObject { put("mtu", 1380) }, "name" to JsonPrimitive("Дом \"1\"")),
            secrets = mapOf("private_key_b64" to key, "psk_b64" to null),
        )
        assertEquals('\n'.code.toByte(), line.last())
        val json = Json.parseToJsonElement(line.decodeToString()).jsonObject
        assertEquals(3, json["id"]!!.jsonPrimitive.content.toInt())
        val params = json["params"]!!.jsonObject
        assertEquals("Дом \"1\"", params["name"]!!.jsonPrimitive.content)
        assertEquals(1380, params["view"]!!.jsonObject["mtu"]!!.jsonPrimitive.content.toInt())
        assertContentEquals(key, params.secret("private_key_b64"))
        assertNull(params["psk_b64"], "a missing key is left out")
    }

    @Test
    fun requestWithSecretsOnly() {
        val line = requestLine(1, "key_public", secrets = mapOf("private_key_b64" to key)).decodeToString()
        assertEquals("{\"id\":1,\"method\":\"key_public\",\"params\":{\"private_key_b64\":\"${b64(key)}\"}}\n", line)
    }

    @Test
    fun negativeSecretsMustUseTheirFields() {
        assertFailsWith<IllegalArgumentException> {
            requestLine(1, "x", params = mapOf("data_b64" to JsonPrimitive("leak")))
        }
        assertFailsWith<IllegalArgumentException> { requestLine(1, "x", secrets = mapOf("data" to key)) }
    }

    @Test
    fun answerSecretsLeaveTheJson() {
        val answer = assertNotNull(
            parse("{\"id\":4,\"result\":{\"private_key_b64\" : \"${b64(key)}\",\"public_key\":\"cHVi\",\"psk_b64\":null}}"),
        )
        assertEquals(4, answer.id)
        val result = assertNotNull(answer.result)
        assertEquals(JsonPrimitive(""), result["private_key_b64"], "the key never becomes a String")
        assertEquals(JsonNull, result["psk_b64"])
        assertEquals("cHVi", result.stringOrNull("public_key"))
        assertContentEquals(key, answer.takeSecret("private_key_b64"))
        assertNull(answer.takeSecret("private_key_b64"), "handed over once")
        assertNull(answer.takeSecret("psk_b64"))
        assertTrue(!answer.toString().contains(b64(key)))
    }

    @Test
    fun nestedObjectsAndEscapesSurvive() {
        val answer = assertNotNull(
            parse(
                "{\"id\":1,\"result\":{\"view\":{\"https_path\":\"/a\\\"b\",\"addresses\":[\"10.0.0.2/32\"]}," +
                    "\"private_key_b64\":\"${b64(key)}\"}}",
            ),
        )
        val view = answer.result!!["view"]!!.jsonObject
        assertEquals("/a\"b", view.stringOrNull("https_path"))
        assertContentEquals(key, answer.takeSecret("private_key_b64"))
    }

    @Test
    fun eventsAndErrors() {
        val event = assertNotNull(parse("{\"event\":\"state\",\"state\":{\"state\":\"down\"}}"))
        assertEquals("state", event.event)
        assertNull(event.id)
        val error = assertNotNull(parse("{\"id\":9,\"error\":\"no such profile\"}"))
        assertEquals("no such profile", error.error)
        assertNull(error.result)
    }

    @Test
    fun closeWipesUntakenSecrets() {
        val secret = key.copyOf()
        val answer = Answer(JsonObject(emptyMap()), mutableMapOf("data_b64" to secret))
        answer.close()
        assertTrue(secret.all { it == 0.toByte() })
        assertNull(answer.takeSecret("data_b64"))
    }

    @Test
    fun negativeMalformedLinesAreNull() {
        for (text in listOf(
            "",
            "garbage",
            "[1,2]",
            "\"text\"",
            "{\"id\":1,\"result\":{\"a\":\"unterminated}}",
            "{\"id\":1,\"result\":{}} trailing",
            // A secret that is not plain base64: escaped, wrong alphabet, bad padding.
            "{\"id\":1,\"result\":{\"data_b64\":\"\\u0041AAA\"}}",
            "{\"id\":1,\"result\":{\"data_b64\":\"AA AA\"}}",
            "{\"id\":1,\"result\":{\"data_b64\":\"A===\"}}",
            "{\"id\":1,\"result\":{\"data_b64\":\"Ж\"}}",
            // The same secret twice: which one counts would be a guess.
            "{\"id\":1,\"result\":{\"data_b64\":\"AAAA\",\"data_b64\":\"AAAA\"}}",
        )) {
            assertNull(parse(text), text)
        }
    }

    @Test
    fun lineReaderSplitsJoinsAndWipes() {
        val (client, server) = MemoryLink.pair()
        server.write("first\r\nsec".encodeToByteArray(), 0, 10)
        server.write("ond\nrest".encodeToByteArray(), 0, 8)
        server.close()
        val reader = LineReader(client, max = 64)
        assertEquals("first", String(reader.buf, 0, assertNotNull(reader.nextLine())))
        reader.consume()
        assertEquals("second", String(reader.buf, 0, assertNotNull(reader.nextLine())))
        reader.consume()
        assertEquals("rest", String(reader.buf, 0, 4), "the next bytes moved to the front")
        assertTrue(reader.buf.copyOfRange(4, 64).all { it == 0.toByte() }, "no trace of consumed lines")
        assertNull(reader.nextLine(), "an unfinished last line is dropped")
    }

    @Test
    fun negativeLineReaderRefusesLongLines() {
        val (client, server) = MemoryLink.pair()
        server.write(ByteArray(65) { 'x'.code.toByte() }, 0, 65)
        assertFailsWith<LineTooLongException> { LineReader(client, max = 64).nextLine() }
    }
}

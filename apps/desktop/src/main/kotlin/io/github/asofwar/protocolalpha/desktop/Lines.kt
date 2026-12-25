package io.github.asofwar.protocolalpha.desktop

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import java.util.Base64

// The JSON lines of the control channel. Keys travel in `*_b64` fields
// (crates/alpha-cli/src/service/protocol.rs). A Java String cannot be wiped, so
// those fields never become one: requests are assembled as bytes, and answers
// are scanned for `*_b64` values, which are decoded straight into byte arrays
// and cut out of the line before the rest is parsed as JSON. Every buffer that
// held a key is wiped after use (CLAUDE.md §6.4).

/** Suffix of the fields that carry keys or profiles, in base64. */
internal const val SECRET_SUFFIX = "_b64"

/**
 * Splits the stream of a [Link] into lines in one fixed buffer of [max] bytes,
 * as the service does: no growing buffer leaves pieces of a profile behind, and
 * every consumed line is zeroed.
 */
internal class LineReader(private val link: Link, max: Int = ServiceProtocol.MAX_LINE) {
    /** The buffer; a line found by [nextLine] starts at index 0. */
    val buf = ByteArray(max)
    private var filled = 0

    /**
     * Waits for a full line and returns its length without the newline (and
     * without a `\r` before it); null at the end of the stream, where an
     * unfinished last line is dropped. Throws [LineTooLongException].
     */
    fun nextLine(): Int? {
        var scanned = 0
        while (true) {
            for (i in scanned until filled) {
                if (buf[i] == '\n'.code.toByte()) {
                    return if (i > 0 && buf[i - 1] == '\r'.code.toByte()) i - 1 else i
                }
            }
            scanned = filled
            if (filled == buf.size) throw LineTooLongException()
            val n = link.read(buf, filled, buf.size - filled)
            if (n < 0) return null
            filled += n
        }
    }

    /** Drops the line returned by [nextLine] (and its line ending), zeroing it. */
    fun consume() {
        var end = 0
        while (end < filled && buf[end] != '\n'.code.toByte()) end++
        val used = minOf(end + 1, filled)
        System.arraycopy(buf, used, buf, 0, filled - used)
        val rest = filled - used
        buf.fill(0, rest, filled)
        filled = rest
    }

    /** Zeroes the whole buffer; for when the connection ends. */
    fun wipe() {
        buf.fill(0)
        filled = 0
    }
}

/**
 * Builds one request line, `{"id":…,"method":…,"params":{…}}` and a newline;
 * the params as in [objectBytes]. The caller wipes the result after writing it.
 */
internal fun requestLine(
    id: Long,
    method: String,
    params: Map<String, JsonElement> = emptyMap(),
    secrets: Map<String, ByteArray?> = emptyMap(),
    arrays: Map<String, List<ByteArray>> = emptyMap(),
): ByteArray {
    val head = "{\"id\":$id,\"method\":${JsonPrimitive(method)}"
    if (params.isEmpty() && arrays.isEmpty() && secrets.values.all { it == null }) {
        return "$head}\n".encodeToByteArray()
    }
    val body = objectBytes(params, secrets, arrays)
    try {
        return join(listOf("$head,\"params\":".encodeToByteArray(), body, "}\n".encodeToByteArray()))
    } finally {
        body.fill(0)
    }
}

/**
 * A JSON object as bytes. [params] hold no secrets; each non-null entry of
 * [secrets] goes in as base64 without passing through a String; [arrays] are
 * lists of objects made here before. The caller wipes the result and the
 * items; the base64 copies made here are wiped before returning.
 */
internal fun objectBytes(
    params: Map<String, JsonElement>,
    secrets: Map<String, ByteArray?> = emptyMap(),
    arrays: Map<String, List<ByteArray>> = emptyMap(),
): ByteArray {
    val parts = ArrayList<ByteArray>()
    val encoded = ArrayList<ByteArray>()
    var separator = "{"
    fun key(name: String) {
        parts += "$separator${JsonPrimitive(name)}:".encodeToByteArray()
        separator = ","
    }
    try {
        for ((name, value) in params) {
            require(!name.endsWith(SECRET_SUFFIX)) { "secret field among plain params" }
            key(name)
            parts += value.toString().encodeToByteArray()
        }
        for ((name, value) in secrets) {
            if (value == null) continue
            require(name.endsWith(SECRET_SUFFIX)) { "secret field without the base64 suffix" }
            key(name)
            val b64 = Base64.getEncoder().encode(value)
            encoded += b64
            parts += QUOTE
            parts += b64
            parts += QUOTE
        }
        for ((name, items) in arrays) {
            key(name)
            parts += "[".encodeToByteArray()
            items.forEachIndexed { i, item ->
                if (i > 0) parts += ",".encodeToByteArray()
                parts += item
            }
            parts += "]".encodeToByteArray()
        }
        parts += (if (separator == "{") "{}" else "}").encodeToByteArray()
        return join(parts)
    } finally {
        for (b64 in encoded) b64.fill(0)
    }
}

/** Measured first, so the result is allocated once at its final size. */
private fun join(parts: List<ByteArray>): ByteArray {
    val out = ByteArray(parts.sumOf { it.size })
    var at = 0
    for (part in parts) {
        System.arraycopy(part, 0, out, at, part.size)
        at += part.size
    }
    return out
}

private val QUOTE = "\"".encodeToByteArray()

/**
 * One line from the service: an answer (`id` with `result` or `error`) or an
 * event (`event`). [json] is the line without its secrets: every `*_b64` string
 * is empty there and its decoded bytes are in the secrets, which
 * [takeSecret] hands over and [close] wipes.
 */
class Answer internal constructor(
    /** The line without secrets. */
    val json: JsonObject,
    private val secrets: MutableMap<String, ByteArray>,
) : AutoCloseable {
    /** The request id this answers; null for events and for errors about unreadable requests. */
    val id: Long? = (json["id"] as? JsonPrimitive)?.longOrNull

    /** The event name, such as `state`, or null for an answer. */
    val event: String? = (json["event"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

    /** The error text of a failed call, safe to show. */
    val error: String? = (json["error"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

    /** The result of a successful call. */
    val result: JsonObject? = json["result"] as? JsonObject

    /**
     * Hands over the decoded bytes of the secret field [name] (such as
     * `data_b64`); null when it was missing or JSON `null`. The caller wipes them.
     */
    fun takeSecret(name: String): ByteArray? = synchronized(secrets) { secrets.remove(name) }

    /** Wipes the secrets nobody took. */
    override fun close() {
        synchronized(secrets) {
            for (bytes in secrets.values) bytes.fill(0)
            secrets.clear()
        }
    }

    override fun toString(): String = "Answer(id=$id, event=$event, error=${error != null}, secrets=<redacted>)"
}

/** Reads the lines of the service. */
internal object AnswerParser {
    private val json = Json { isLenient = false }

    /**
     * Parses the first [len] bytes of [line]; null for anything that is not a
     * JSON object, or whose secret fields are not plain base64 strings. Never
     * throws.
     */
    fun parse(line: ByteArray, len: Int): Answer? {
        val secrets = HashMap<String, ByteArray>()
        val out = ByteArray(len)
        try {
            val outLen = redact(line, len, out, secrets) ?: return wipeAndNull(secrets)
            val obj = runCatching { json.parseToJsonElement(String(out, 0, outLen, Charsets.UTF_8)) }
                .getOrNull() as? JsonObject ?: return wipeAndNull(secrets)
            return Answer(obj, secrets)
        } finally {
            out.fill(0)
        }
    }

    private fun wipeAndNull(secrets: MutableMap<String, ByteArray>): Answer? {
        for (bytes in secrets.values) bytes.fill(0)
        secrets.clear()
        return null
    }

    /**
     * Copies [line] into [out] with the content of every `*_b64` string value
     * left out and decoded into [secrets]. Only JSON strings need care here:
     * the parser that reads [out] afterwards checks the rest of the syntax.
     * Returns the length written, or null on a malformed or ambiguous line.
     */
    private fun redact(line: ByteArray, len: Int, out: ByteArray, secrets: MutableMap<String, ByteArray>): Int? {
        var i = 0
        var o = 0
        // The key of the value that comes next, when it names a secret field.
        var secretKey: String? = null
        var afterKey = false
        while (i < len) {
            val b = line[i]
            if (b != QUOTE_BYTE) {
                if (afterKey && !isSpace(b) && b != COLON) {
                    // A value other than a string (null, a number, an object).
                    afterKey = false
                    secretKey = null
                }
                out[o++] = b
                i++
                continue
            }
            val end = stringEnd(line, i, len) ?: return null
            if (!afterKey && isKey(line, end + 1, len)) {
                secretKey = plainKey(line, i + 1, end)?.takeIf { it.endsWith(SECRET_SUFFIX) }
                afterKey = true
                System.arraycopy(line, i, out, o, end + 1 - i)
                o += end + 1 - i
            } else {
                val key = secretKey
                if (afterKey && key != null) {
                    val bytes = decodeBase64(line, i + 1, end) ?: return null
                    if (secrets.put(key, bytes) != null) return null
                    out[o++] = QUOTE_BYTE
                    out[o++] = QUOTE_BYTE
                } else {
                    System.arraycopy(line, i, out, o, end + 1 - i)
                    o += end + 1 - i
                }
                afterKey = false
                secretKey = null
            }
            i = end + 1
        }
        return o
    }

    /** Index of the quote that closes the string opening at [start]. */
    private fun stringEnd(line: ByteArray, start: Int, len: Int): Int? {
        var i = start + 1
        while (i < len) {
            when (line[i]) {
                BACKSLASH -> i += 2
                QUOTE_BYTE -> return i
                else -> i++
            }
        }
        return null
    }

    /** True when the next non-space byte from [from] is a colon. */
    private fun isKey(line: ByteArray, from: Int, len: Int): Boolean {
        var i = from
        while (i < len && isSpace(line[i])) i++
        return i < len && line[i] == COLON
    }

    /** The key between [from] and [to] when it has no escapes; secret keys never do. */
    private fun plainKey(line: ByteArray, from: Int, to: Int): String? {
        for (i in from until to) if (line[i] == BACKSLASH) return null
        return String(line, from, to - from, Charsets.UTF_8)
    }

    /** Decodes standard base64 between [from] and [to]; null for anything else. */
    private fun decodeBase64(line: ByteArray, from: Int, to: Int): ByteArray? {
        for (i in from until to) {
            val c = line[i].toInt().toChar()
            if (!(c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '+' || c == '/' || c == '=')) return null
        }
        val text = line.copyOfRange(from, to)
        return try {
            Base64.getDecoder().decode(text)
        } catch (e: IllegalArgumentException) {
            null
        } finally {
            text.fill(0)
        }
    }

    private fun isSpace(b: Byte) = b == SPACE || b == TAB || b == LF || b == CR

    private const val QUOTE_BYTE = '"'.code.toByte()
    private const val BACKSLASH = '\\'.code.toByte()
    private const val COLON = ':'.code.toByte()
    private const val SPACE = ' '.code.toByte()
    private const val TAB = '\t'.code.toByte()
    private const val LF = '\n'.code.toByte()
    private const val CR = '\r'.code.toByte()
}

/** A string field of [this], or null when missing, `null` or not a string. */
internal fun JsonObject.stringOrNull(key: String): String? =
    (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

/** True when [key] holds the JSON value `false`; a missing field or a string is not it. */
internal fun JsonObject.isFalse(key: String): Boolean =
    (this[key] as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull == false

/** True when [key] is missing or JSON `null`. */
internal fun JsonObject.isNullOrMissing(key: String): Boolean = this[key] == null || this[key] is JsonNull

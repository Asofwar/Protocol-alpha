package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.Padding
import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TransportMode
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

// Strict readers for the JSON the Rust core sends over JNI. They behave the
// same with Android's org.json and with the org.json of the JVM unit tests:
// no implicit conversions (Android's getString() turns a number into a
// string), and no message of the parser is passed on, since org.json quotes
// the input in its messages.

/** JSON without the expected shape; [path] names the field, never its value. */
internal class JsonShapeException(val path: String) :
    Exception("`$path` is missing or has the wrong type")

/** Parses [text] as a JSON object. */
internal fun parseJsonObject(text: String): JSONObject =
    try {
        JSONObject(text)
    } catch (e: JSONException) {
        throw JsonShapeException("<root>")
    }

/** The value of [key], or `null` when it is missing or JSON `null`. */
internal fun JSONObject.fieldValue(key: String): Any? {
    val value = opt(key)
    return if (value == null || JSONObject.NULL == value) null else value
}

/** A string or `null`. */
internal fun JSONObject.fieldStringOrNull(key: String, path: String = key): String? =
    when (val value = fieldValue(key)) {
        null -> null
        is String -> value
        else -> throw JsonShapeException(path)
    }

/** A string that must be there. */
internal fun JSONObject.fieldString(key: String, path: String = key): String =
    fieldStringOrNull(key, path) ?: throw JsonShapeException(path)

/** A whole number or `null`; fractions and numbers beyond [Long] are rejected. */
internal fun JSONObject.fieldLongOrNull(key: String, path: String = key): Long? =
    when (val value = fieldValue(key)) {
        null -> null
        is Int -> value.toLong()
        is Long -> value
        else -> throw JsonShapeException(path)
    }

/** A whole number that must be there. */
internal fun JSONObject.fieldLong(key: String, path: String = key): Long =
    fieldLongOrNull(key, path) ?: throw JsonShapeException(path)

/** A whole number in the [Int] range, or `null`. */
internal fun JSONObject.fieldIntOrNull(key: String, path: String = key): Int? {
    val value = fieldLongOrNull(key, path) ?: return null
    if (value < Int.MIN_VALUE || value > Int.MAX_VALUE) throw JsonShapeException(path)
    return value.toInt()
}

/** A nested object that must be there. */
internal fun JSONObject.fieldObject(key: String, path: String = key): JSONObject =
    fieldValue(key) as? JSONObject ?: throw JsonShapeException(path)

/**
 * An array of strings. A missing or `null` field is an empty list unless
 * [required] (the Rust side has `#[serde(default)]` on the optional lists).
 */
internal fun JSONObject.fieldStringList(
    key: String,
    path: String = key,
    required: Boolean = false,
): List<String> {
    val value = fieldValue(key)
        ?: if (required) throw JsonShapeException(path) else return emptyList()
    if (value !is JSONArray) throw JsonShapeException(path)
    return List(value.length()) { i -> value.opt(i) as? String ?: throw JsonShapeException("$path[$i]") }
}

/** Rejects fields outside [allowed], as `#[serde(deny_unknown_fields)]` does. */
internal fun JSONObject.checkFields(allowed: Set<String>, prefix: String = "") {
    val keys = keys()
    while (keys.hasNext()) {
        val key = keys.next()
        if (key !in allowed) throw JsonShapeException(prefix + key)
    }
}

/** `padding` in the profile (`interface.padding` in the TOML). */
internal fun paddingName(padding: Padding): String = when (padding) {
    Padding.NONE -> "none"
    Padding.BUCKET -> "bucket"
    Padding.RANDOM -> "random"
}

internal fun paddingOf(name: String): Padding? = Padding.entries.firstOrNull { paddingName(it) == name }

/** `peer.transport` in the profile. */
internal fun transportModeName(mode: TransportMode): String = when (mode) {
    TransportMode.UDP -> "udp"
    TransportMode.HTTPS -> "https"
    TransportMode.AUTO -> "auto"
}

internal fun transportModeOf(name: String): TransportMode? =
    TransportMode.entries.firstOrNull { transportModeName(it) == name }

/** Transport in events and counters: `udp` or `https`. */
internal fun transportOf(name: String): Transport? = when (name) {
    "udp" -> Transport.UDP
    "https" -> Transport.HTTPS
    else -> null
}

/** A transport field that must be there and be known. */
internal fun JSONObject.fieldTransport(key: String, path: String = key): Transport =
    transportOf(fieldString(key, path)) ?: throw JsonShapeException(path)

/** A transport field that may be `null`, but not unknown. */
internal fun JSONObject.fieldTransportOrNull(key: String, path: String = key): Transport? =
    fieldStringOrNull(key, path)?.let { transportOf(it) ?: throw JsonShapeException(path) }

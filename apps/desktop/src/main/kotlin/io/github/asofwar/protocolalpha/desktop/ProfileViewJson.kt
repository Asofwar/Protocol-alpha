package io.github.asofwar.protocolalpha.desktop

import io.github.asofwar.protocolalpha.tunnel.api.Padding
import io.github.asofwar.protocolalpha.tunnel.api.PeerProfile
import io.github.asofwar.protocolalpha.tunnel.api.ProfileError
import io.github.asofwar.protocolalpha.tunnel.api.TransportMode
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

/**
 * [TunnelProfile] as the `view` of the service's `profile_parse` and
 * `profile_build`: `ProfileView` in `crates/alpha-cli/src/profile.rs`, field
 * for field, the same JSON the Android app passes over JNI (`ProfileJson` in
 * `:tunnel`). It holds everything except the secret keys and the name.
 */
internal object ProfileViewJson {
    private val PROFILE_FIELDS =
        setOf("addresses", "dns", "mtu", "padding", "included_apps", "excluded_apps", "peer")
    private val PEER_FIELDS = setOf(
        "public_key", "endpoint", "https_endpoint", "https_path", "transport", "allowed_ips",
        "keepalive", "pq_public_key", "https_ca_der",
    )

    /** Encodes [profile] without its name and secret keys. */
    fun encode(profile: TunnelProfile): JsonObject {
        val peer = profile.peer
        return buildJsonObject {
            put("addresses", strings(profile.addresses))
            put("dns", strings(profile.dns))
            put("mtu", profile.mtu)
            put("padding", profile.padding?.let(::paddingName))
            put("included_apps", strings(profile.includedApps))
            put("excluded_apps", strings(profile.excludedApps))
            put(
                "peer",
                buildJsonObject {
                    put("public_key", peer.publicKey)
                    put("endpoint", peer.endpoint)
                    put("https_endpoint", peer.httpsEndpoint)
                    put("https_path", peer.httpsPath)
                    put("transport", peer.transport?.let(::transportModeName))
                    put("allowed_ips", strings(peer.allowedIps))
                    put("keepalive", peer.keepalive)
                    // Only when set, as on Android; the core reads a missing
                    // field and `null` alike.
                    peer.pqPublicKey?.let { put("pq_public_key", it) }
                    peer.httpsCaDer?.let { put("https_ca_der", it) }
                },
            )
        }
    }

    /**
     * Builds the profile [name] from the service's [view] and key arrays,
     * which the new profile takes over without copies. Throws [ProfileError]
     * for JSON the service never writes; the message names the field only.
     */
    fun decode(
        name: String,
        view: JsonObject,
        privateKey: ByteArray,
        psk: ByteArray?,
        pqPrivateKey: ByteArray?,
    ): TunnelProfile {
        view.checkFields(PROFILE_FIELDS, "")
        val peer = view["peer"] as? JsonObject ?: throw shape("peer")
        peer.checkFields(PEER_FIELDS, "peer.")
        return TunnelProfile(
            name = name,
            privateKey = privateKey,
            addresses = view.stringList("addresses", "addresses", required = true),
            dns = view.stringList("dns", "dns"),
            mtu = view.intOrNull("mtu", "mtu"),
            padding = view.optString("padding", "padding")?.let { paddingOf(it) ?: throw shape("padding") },
            peer = PeerProfile(
                publicKey = peer.optString("public_key", "peer.public_key") ?: throw shape("peer.public_key"),
                psk = psk,
                endpoint = peer.optString("endpoint", "peer.endpoint"),
                httpsEndpoint = peer.optString("https_endpoint", "peer.https_endpoint"),
                httpsPath = peer.optString("https_path", "peer.https_path"),
                httpsCaDer = peer.optString("https_ca_der", "peer.https_ca_der"),
                transport = peer.optString("transport", "peer.transport")
                    ?.let { transportModeOf(it) ?: throw shape("peer.transport") },
                allowedIps = peer.stringList("allowed_ips", "peer.allowed_ips", required = true),
                keepalive = peer.intOrNull("keepalive", "peer.keepalive"),
                pqPublicKey = peer.optString("pq_public_key", "peer.pq_public_key"),
            ),
            includedApps = view.stringList("included_apps", "included_apps"),
            excludedApps = view.stringList("excluded_apps", "excluded_apps"),
            pqPrivateKey = pqPrivateKey,
        )
    }

    private fun strings(list: List<String>) = JsonArray(list.map(::JsonPrimitive))

    private fun shape(path: String) = ProfileError("unexpected profile from the service: `$path`")

    private fun JsonObject.checkFields(allowed: Set<String>, prefix: String) {
        for (key in keys) if (key !in allowed) throw shape(prefix + key)
    }

    private fun JsonObject.value(key: String): JsonElement? = this[key]?.takeUnless { it is JsonNull }

    private fun JsonObject.optString(key: String, path: String): String? = when (val v = value(key)) {
        null -> null
        is JsonPrimitive -> if (v.isString) v.content else throw shape(path)
        else -> throw shape(path)
    }

    private fun JsonObject.intOrNull(key: String, path: String): Int? = when (val v = value(key)) {
        null -> null
        is JsonPrimitive -> {
            val n = if (v.isString) null else v.longOrNull
            if (n == null || n < Int.MIN_VALUE || n > Int.MAX_VALUE) throw shape(path)
            n.toInt()
        }
        else -> throw shape(path)
    }

    private fun JsonObject.stringList(key: String, path: String, required: Boolean = false): List<String> {
        val v = value(key) ?: if (required) throw shape(path) else return emptyList()
        if (v !is JsonArray) throw shape(path)
        return v.mapIndexed { i, item ->
            (item as? JsonPrimitive)?.takeIf { it.isString }?.content ?: throw shape("$path[$i]")
        }
    }
}

/** `padding` in the profile. */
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

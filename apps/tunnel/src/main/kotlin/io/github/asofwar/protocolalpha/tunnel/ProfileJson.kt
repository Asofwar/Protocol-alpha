package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.PeerProfile
import io.github.asofwar.protocolalpha.tunnel.api.ProfileError
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import org.json.JSONArray
import org.json.JSONObject

/**
 * [TunnelProfile] as the JSON that crosses JNI: `ProfileView` in
 * `crates/alpha-cli/src/profile.rs`, field for field.
 *
 * The JSON holds everything except the secret keys and the name. The secret
 * keys (X25519 private key, ML-KEM seed, PSK) cross JNI as byte arrays that
 * both sides wipe (CLAUDE.md §6.4); the name is the app's label for the
 * tunnel, and the core gets it apart from the profile, only for the
 * connection journal.
 */
internal object ProfileJson {
    private val PROFILE_FIELDS =
        setOf("addresses", "dns", "mtu", "padding", "included_apps", "excluded_apps", "peer")
    private val PEER_FIELDS = setOf(
        "public_key", "endpoint", "https_endpoint", "https_path", "transport", "allowed_ips",
        "keepalive", "pq_public_key", "https_ca_der",
    )

    /** Encodes [profile] without its name and private keys. */
    fun encode(profile: TunnelProfile): String {
        val peer = profile.peer
        val peerJson = JSONObject()
            .put("public_key", peer.publicKey)
            .put("endpoint", peer.endpoint.orJsonNull())
            .put("https_endpoint", peer.httpsEndpoint.orJsonNull())
            .put("https_path", peer.httpsPath.orJsonNull())
            .put("transport", peer.transport?.let(::transportModeName).orJsonNull())
            .put("allowed_ips", peer.allowedIps.toJsonArray())
            .put("keepalive", peer.keepalive.orJsonNull())
        // Only when set, so a profile without ML-KEM keys keeps the JSON it had
        // before; the core reads a missing field and `null` alike.
        peer.pqPublicKey?.let { peerJson.put("pq_public_key", it) }
        peer.httpsCaDer?.let { peerJson.put("https_ca_der", it) }
        return JSONObject()
            .put("addresses", profile.addresses.toJsonArray())
            .put("dns", profile.dns.toJsonArray())
            .put("mtu", profile.mtu.orJsonNull())
            .put("padding", profile.padding?.let(::paddingName).orJsonNull())
            .put("included_apps", profile.includedApps.toJsonArray())
            .put("excluded_apps", profile.excludedApps.toJsonArray())
            .put("peer", peerJson)
            .toString()
    }

    /**
     * Builds the profile [name] from the core's [json] and key arrays. The
     * arrays are taken over as they are, not copied. Throws [ProfileError]
     * for JSON the core never writes; the message names the field only.
     */
    fun decode(
        name: String,
        json: String,
        privateKey: ByteArray,
        psk: ByteArray?,
        pqPrivateKey: ByteArray?,
    ): TunnelProfile =
        try {
            val root = parseJsonObject(json)
            root.checkFields(PROFILE_FIELDS)
            val peer = root.fieldObject("peer")
            peer.checkFields(PEER_FIELDS, "peer.")
            TunnelProfile(
                name = name,
                privateKey = privateKey,
                addresses = root.fieldStringList("addresses", required = true),
                dns = root.fieldStringList("dns"),
                mtu = root.fieldIntOrNull("mtu"),
                padding = root.fieldStringOrNull("padding")
                    ?.let { paddingOf(it) ?: throw JsonShapeException("padding") },
                peer = PeerProfile(
                    publicKey = peer.fieldString("public_key", "peer.public_key"),
                    psk = psk,
                    endpoint = peer.fieldStringOrNull("endpoint", "peer.endpoint"),
                    httpsEndpoint = peer.fieldStringOrNull("https_endpoint", "peer.https_endpoint"),
                    httpsPath = peer.fieldStringOrNull("https_path", "peer.https_path"),
                    httpsCaDer = peer.fieldStringOrNull("https_ca_der", "peer.https_ca_der"),
                    transport = peer.fieldStringOrNull("transport", "peer.transport")
                        ?.let { transportModeOf(it) ?: throw JsonShapeException("peer.transport") },
                    allowedIps = peer.fieldStringList(
                        "allowed_ips", "peer.allowed_ips", required = true,
                    ),
                    keepalive = peer.fieldIntOrNull("keepalive", "peer.keepalive"),
                    pqPublicKey = peer.fieldStringOrNull("pq_public_key", "peer.pq_public_key"),
                ),
                includedApps = root.fieldStringList("included_apps"),
                excludedApps = root.fieldStringList("excluded_apps"),
                pqPrivateKey = pqPrivateKey,
            )
        } catch (e: JsonShapeException) {
            throw ProfileError("unexpected profile from the core: ${e.message}")
        }

    private fun Any?.orJsonNull(): Any = this ?: JSONObject.NULL

    private fun List<String>.toJsonArray(): JSONArray {
        val array = JSONArray()
        for (item in this) array.put(item)
        return array
    }
}

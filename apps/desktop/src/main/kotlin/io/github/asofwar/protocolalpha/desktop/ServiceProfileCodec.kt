package io.github.asofwar.protocolalpha.desktop

import io.github.asofwar.protocolalpha.tunnel.api.KEY_LEN
import io.github.asofwar.protocolalpha.tunnel.api.KeyPair
import io.github.asofwar.protocolalpha.tunnel.api.PQ_SEED_LEN
import io.github.asofwar.protocolalpha.tunnel.api.ProfileCodec
import io.github.asofwar.protocolalpha.tunnel.api.ProfileError
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/**
 * [ProfileCodec] backed by the service's key and profile calls
 * (`crates/alpha-cli/src/service/codec.rs`), so keys and profiles follow the
 * rules of `alpha check-config` here too, as on Android with its JNI bridge.
 *
 * Calls block until the service answers; they run on the connection for quick
 * calls, never behind a slow `up`. A profile the service rejects throws
 * [ProfileError] with the service's message, which names the field and never a
 * key. An unreachable service throws [ServiceUnavailableException].
 */
class ServiceProfileCodec(private val connection: ServiceConnection) : ProfileCodec {
    override fun generateKeyPair(): KeyPair = keyPair("key_generate", "private_key_b64", "public_key", KEY_LEN)

    override fun publicKeyOf(privateKey: ByteArray): String =
        publicOf("key_public", "private_key_b64", privateKey, "public_key")

    override fun generatePqKeyPair(): KeyPair =
        keyPair("pq_key_generate", "pq_private_key_b64", "pq_public_key", PQ_SEED_LEN)

    override fun pqPublicKeyOf(pqPrivateKey: ByteArray): String =
        publicOf("pq_key_public", "pq_private_key_b64", pqPrivateKey, "pq_public_key")

    override fun parseProfile(name: String, toml: String): TunnelProfile {
        val text = toml.encodeToByteArray()
        try {
            // The service refuses it too, but a line over its limit would cost the connection.
            if (text.size > ServiceProtocol.MAX_PROFILE_LEN) throw ProfileError("profile too large")
            call("profile_parse", secrets = mapOf("profile_b64" to text)).use { answer ->
                val view = answer.result!!["view"] as? JsonObject
                val privateKey = answer.takeSecret("private_key_b64")
                val psk = answer.takeSecret("psk_b64")
                val pqPrivateKey = answer.takeSecret("pq_private_key_b64")
                val keys = listOf(privateKey, psk, pqPrivateKey)
                if (view == null || privateKey == null || privateKey.size != KEY_LEN ||
                    (psk != null && psk.size != KEY_LEN) || (pqPrivateKey != null && pqPrivateKey.size != PQ_SEED_LEN)
                ) {
                    wipe(keys)
                    throw ProfileError("unexpected profile from the service")
                }
                // The profile owns the arrays from here; they are wiped only if it is not built.
                return try {
                    ProfileViewJson.decode(name, view, privateKey, psk, pqPrivateKey)
                } catch (e: Throwable) {
                    wipe(keys)
                    throw e
                }
            }
        } finally {
            text.fill(0)
        }
    }

    override fun toToml(profile: TunnelProfile): String {
        val bytes = buildProfile(profile)
        try {
            // The interface returns a String, which cannot be wiped; the bytes can.
            return bytes.decodeToString()
        } finally {
            bytes.fill(0)
        }
    }

    /**
     * Checks [profile] and returns its TOML, keys included, as bytes the caller
     * wipes: what `up` sends to the service, without a String in between.
     */
    fun buildProfile(profile: TunnelProfile): ByteArray =
        call(
            "profile_build",
            params = mapOf("view" to ProfileViewJson.encode(profile)),
            secrets = mapOf(
                "private_key_b64" to profile.privateKey,
                "psk_b64" to profile.peer.psk,
                "pq_private_key_b64" to profile.pqPrivateKey,
            ),
        ).use { answer ->
            answer.takeSecret("profile_b64") ?: throw ProfileError("unexpected answer from the service")
        }

    private fun keyPair(method: String, secretField: String, publicField: String, length: Int): KeyPair =
        call(method).use { answer ->
            val privateKey = answer.takeSecret(secretField)
            val publicKey = answer.result!!.stringOrNull(publicField)
            if (privateKey == null || privateKey.size != length || publicKey == null) {
                privateKey?.fill(0)
                throw ProfileError("unexpected key from the service")
            }
            KeyPair(privateKey, publicKey)
        }

    private fun publicOf(method: String, secretField: String, key: ByteArray, publicField: String): String =
        call(method, secrets = mapOf(secretField to key)).use { answer ->
            answer.result!!.stringOrNull(publicField) ?: throw ProfileError("unexpected key from the service")
        }

    /** Calls [method], turning the service's refusal into [ProfileError]. */
    private fun call(
        method: String,
        params: Map<String, JsonElement> = emptyMap(),
        secrets: Map<String, ByteArray?> = emptyMap(),
    ): Answer =
        try {
            connection.callBlocking(method, params, secrets)
        } catch (e: ServiceCallException) {
            throw ProfileError(e.message ?: "rejected by the service")
        }

    private fun wipe(keys: List<ByteArray?>) {
        for (key in keys) key?.fill(0)
    }
}

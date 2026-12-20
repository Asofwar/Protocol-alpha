package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.KEY_LEN
import io.github.asofwar.protocolalpha.tunnel.api.PeerProfile
import io.github.asofwar.protocolalpha.tunnel.api.ProfileError
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import org.json.JSONObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue

class NativeProfileCodecTest {
    private val profileJson = """
        {"addresses":["10.77.0.2/32"],"dns":["1.1.1.1"],"mtu":null,"padding":"bucket",
         "included_apps":[],"excluded_apps":[],
         "peer":{"public_key":"c2VydmVyLXB1YmxpYy1rZXktYmFzZTY0LXRlc3Q=",
                 "endpoint":"203.0.113.10:51820","https_endpoint":null,"https_path":null,
                 "transport":null,"allowed_ips":["0.0.0.0/0"],"keepalive":25}}
    """.trimIndent()

    /** Stands in for libalpha_android.so; records what it was given. */
    private class FakeBridge(
        var parsed: () -> Array<Any?> = { error("not set") },
        var publicKey: (ByteArray) -> String = { "cHVibGlj" },
    ) : CodecBridge {
        val generated = ByteArray(KEY_LEN) { 0x11 }
        var tomlArgs: Triple<String, ByteArray, ByteArray?>? = null

        override fun generatePrivateKey(): ByteArray = generated

        override fun publicKeyOf(privateKey: ByteArray): String = publicKey(privateKey)

        override fun parseProfile(toml: String): Array<Any?> = parsed()

        override fun toToml(profileJson: String, privateKey: ByteArray, psk: ByteArray?): String {
            tomlArgs = Triple(profileJson, privateKey, psk)
            if (privateKey.size != KEY_LEN) throw IllegalArgumentException("private key must be 32 bytes")
            return "[interface]\n"
        }
    }

    private fun ByteArray.isWiped() = all { it == 0.toByte() }

    @Test
    fun generateKeyPairPairsTheKeyWithItsPublicKey() {
        val bridge = FakeBridge()
        val pair = NativeProfileCodec(bridge).generateKeyPair()
        assertSame(bridge.generated, pair.privateKey)
        assertEquals("cHVibGlj", pair.publicKey)
    }

    @Test
    fun generateKeyPairWipesTheKeyWhenThePublicKeyFails() {
        val bridge = FakeBridge(publicKey = { throw IllegalArgumentException("private key must be 32 bytes") })
        assertFailsWith<ProfileError> { NativeProfileCodec(bridge).generateKeyPair() }
        assertTrue(bridge.generated.isWiped())
    }

    @Test
    fun publicKeyOfTurnsRejectionsIntoProfileError() {
        val bridge = FakeBridge(publicKey = { throw IllegalArgumentException("private key must be 32 bytes") })
        val error = assertFailsWith<ProfileError> { NativeProfileCodec(bridge).publicKeyOf(ByteArray(3)) }
        assertEquals("private key must be 32 bytes", error.message)
    }

    @Test
    fun parseProfileKeepsTheCoreArrays() {
        val privateKey = ByteArray(KEY_LEN) { 0x41 }
        val psk = ByteArray(KEY_LEN) { 0x42 }
        val bridge = FakeBridge(parsed = { arrayOf(profileJson, privateKey, psk) })
        val profile = NativeProfileCodec(bridge).parseProfile("home", "toml")
        assertEquals("home", profile.name)
        assertSame(privateKey, profile.privateKey)
        assertSame(psk, profile.peer.psk)
        assertEquals(listOf("1.1.1.1"), profile.dns)
        assertEquals(25, profile.peer.keepalive)
        assertTrue(!privateKey.isWiped())
    }

    @Test
    fun parseProfileAcceptsAProfileWithoutPsk() {
        val bridge = FakeBridge(parsed = { arrayOf(profileJson, ByteArray(KEY_LEN) { 1 }, null) })
        assertEquals(null, NativeProfileCodec(bridge).parseProfile("home", "toml").peer.psk)
    }

    @Test
    fun parseProfileTurnsRejectionsIntoProfileError() {
        val bridge = FakeBridge(parsed = { throw IllegalArgumentException("interface.mtu must be at least 576") })
        val error = assertFailsWith<ProfileError> { NativeProfileCodec(bridge).parseProfile("home", "toml") }
        assertEquals("interface.mtu must be at least 576", error.message)
    }

    @Test
    fun parseProfileWipesKeysOfAnUnexpectedAnswer() {
        fun key() = ByteArray(KEY_LEN) { 0x41 }
        val answers = listOf<Array<Any?>>(
            arrayOf(profileJson, key()),
            arrayOf(null, key(), key()),
            arrayOf(profileJson, "not a key", key()),
            arrayOf(profileJson, key(), "not a key"),
            arrayOf(profileJson, key(), key(), null),
        )
        for (answer in answers) {
            assertFailsWith<ProfileError> {
                NativeProfileCodec(FakeBridge(parsed = { answer })).parseProfile("x", "t")
            }
            assertTrue(answer.filterIsInstance<ByteArray>().all { it.isWiped() })
        }
    }

    @Test
    fun parseProfileWipesKeysWhenTheJsonIsRejected() {
        val privateKey = ByteArray(KEY_LEN) { 0x41 }
        val psk = ByteArray(KEY_LEN) { 0x42 }
        val bridge = FakeBridge(parsed = { arrayOf("""{"addresses":[]}""", privateKey, psk) })
        assertFailsWith<ProfileError> { NativeProfileCodec(bridge).parseProfile("x", "t") }
        assertTrue(privateKey.isWiped() && psk.isWiped())
    }

    @Test
    fun toTomlPassesTheProfileJsonAndItsKeys() {
        val bridge = FakeBridge()
        val profile = TunnelProfile(
            name = "home",
            privateKey = ByteArray(KEY_LEN) { 0x41 },
            addresses = listOf("10.77.0.2/32"),
            peer = PeerProfile(publicKey = "pk", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0")),
        )
        assertEquals("[interface]\n", NativeProfileCodec(bridge).toToml(profile))
        val (json, privateKey, psk) = bridge.tomlArgs!!
        assertEquals("pk", JSONObject(json).getJSONObject("peer").getString("public_key"))
        assertSame(profile.privateKey, privateKey)
        assertEquals(null, psk)
    }

    @Test
    fun toTomlTurnsRejectionsIntoProfileError() {
        val profile = TunnelProfile(
            name = "home",
            privateKey = ByteArray(5),
            addresses = listOf("10.77.0.2/32"),
            peer = PeerProfile(publicKey = "pk", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0")),
        )
        val error = assertFailsWith<ProfileError> { NativeProfileCodec(FakeBridge()).toToml(profile) }
        assertEquals("private key must be 32 bytes", error.message)
    }
}

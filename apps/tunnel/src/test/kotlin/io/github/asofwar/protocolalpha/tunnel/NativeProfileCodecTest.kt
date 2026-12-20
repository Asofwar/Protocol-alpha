package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.KEY_LEN
import io.github.asofwar.protocolalpha.tunnel.api.PQ_SEED_LEN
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

    private class TomlArgs(
        val json: String,
        val privateKey: ByteArray,
        val psk: ByteArray?,
        val pqPrivateKey: ByteArray?,
    )

    /** Stands in for libalpha_android.so; records what it was given. */
    private class FakeBridge(
        var parsed: () -> Array<Any?> = { error("not set") },
        var publicKey: (ByteArray) -> String = { "cHVibGlj" },
        var pqPublicKey: (ByteArray) -> String = { "cHEtcHVibGlj" },
    ) : CodecBridge {
        val generated = ByteArray(KEY_LEN) { 0x11 }
        val generatedPq = ByteArray(PQ_SEED_LEN) { 0x22 }
        var tomlArgs: TomlArgs? = null

        override fun generatePrivateKey(): ByteArray = generated

        override fun publicKeyOf(privateKey: ByteArray): String = publicKey(privateKey)

        override fun generatePqPrivateKey(): ByteArray = generatedPq

        override fun pqPublicKeyOf(pqPrivateKey: ByteArray): String = pqPublicKey(pqPrivateKey)

        override fun parseProfile(toml: String): Array<Any?> = parsed()

        override fun toToml(
            profileJson: String,
            privateKey: ByteArray,
            psk: ByteArray?,
            pqPrivateKey: ByteArray?,
        ): String {
            tomlArgs = TomlArgs(profileJson, privateKey, psk, pqPrivateKey)
            if (privateKey.size != KEY_LEN) throw IllegalArgumentException("private key must be 32 bytes")
            if (pqPrivateKey != null && pqPrivateKey.size != PQ_SEED_LEN) {
                throw IllegalArgumentException("ML-KEM private key must be 64 bytes")
            }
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
    fun generatePqKeyPairPairsTheSeedWithItsPublicKey() {
        val bridge = FakeBridge()
        val pair = NativeProfileCodec(bridge).generatePqKeyPair()
        assertSame(bridge.generatedPq, pair.privateKey)
        assertEquals("cHEtcHVibGlj", pair.publicKey)
        assertTrue(!bridge.generatedPq.isWiped())
    }

    @Test
    fun generatePqKeyPairWipesTheSeedWhenThePublicKeyFails() {
        val bridge = FakeBridge(pqPublicKey = { throw IllegalArgumentException("ML-KEM private key must be 64 bytes") })
        assertFailsWith<ProfileError> { NativeProfileCodec(bridge).generatePqKeyPair() }
        assertTrue(bridge.generatedPq.isWiped())
    }

    @Test
    fun pqPublicKeyOfTurnsRejectionsIntoProfileError() {
        var given: ByteArray? = null
        val bridge = FakeBridge(
            pqPublicKey = {
                given = it
                throw IllegalArgumentException("ML-KEM private key must be 64 bytes")
            },
        )
        val seed = ByteArray(32)
        val error = assertFailsWith<ProfileError> { NativeProfileCodec(bridge).pqPublicKeyOf(seed) }
        assertEquals("ML-KEM private key must be 64 bytes", error.message)
        assertSame(seed, given)
    }

    @Test
    fun parseProfileKeepsTheCoreArrays() {
        val privateKey = ByteArray(KEY_LEN) { 0x41 }
        val psk = ByteArray(KEY_LEN) { 0x42 }
        val pqPrivateKey = ByteArray(PQ_SEED_LEN) { 0x43 }
        val bridge = FakeBridge(parsed = { arrayOf(profileJson, privateKey, psk, pqPrivateKey) })
        val profile = NativeProfileCodec(bridge).parseProfile("home", "toml")
        assertEquals("home", profile.name)
        assertSame(privateKey, profile.privateKey)
        assertSame(psk, profile.peer.psk)
        assertSame(pqPrivateKey, profile.pqPrivateKey)
        assertEquals(listOf("1.1.1.1"), profile.dns)
        assertEquals(25, profile.peer.keepalive)
        assertTrue(!privateKey.isWiped() && !pqPrivateKey.isWiped())
    }

    @Test
    fun parseProfileAcceptsAProfileWithoutPskAndPqKey() {
        val bridge = FakeBridge(parsed = { arrayOf(profileJson, ByteArray(KEY_LEN) { 1 }, null, null) })
        val profile = NativeProfileCodec(bridge).parseProfile("home", "toml")
        assertEquals(null, profile.peer.psk)
        assertEquals(null, profile.pqPrivateKey)
        assertEquals(null, profile.peer.pqPublicKey)
    }

    @Test
    fun parseProfileReadsTheServerPqKey() {
        val json = JSONObject(profileJson)
        json.getJSONObject("peer").put("pq_public_key", "cHEtc2VydmVy")
        val pqPrivateKey = ByteArray(PQ_SEED_LEN) { 0x43 }
        val bridge = FakeBridge(parsed = { arrayOf(json.toString(), ByteArray(KEY_LEN) { 1 }, null, pqPrivateKey) })
        val profile = NativeProfileCodec(bridge).parseProfile("home", "toml")
        assertEquals("cHEtc2VydmVy", profile.peer.pqPublicKey)
        assertSame(pqPrivateKey, profile.pqPrivateKey)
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
            // The three parts of a library from before the ML-KEM keys.
            arrayOf(profileJson, key(), key()),
            arrayOf(null, key(), key(), key()),
            arrayOf(profileJson, "not a key", key(), key()),
            arrayOf(profileJson, key(), "not a key", key()),
            arrayOf(profileJson, key(), key(), "not a key"),
            arrayOf(profileJson, key(), key(), key(), null),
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
        val pqPrivateKey = ByteArray(PQ_SEED_LEN) { 0x43 }
        val bridge = FakeBridge(parsed = { arrayOf("""{"addresses":[]}""", privateKey, psk, pqPrivateKey) })
        assertFailsWith<ProfileError> { NativeProfileCodec(bridge).parseProfile("x", "t") }
        assertTrue(privateKey.isWiped() && psk.isWiped() && pqPrivateKey.isWiped())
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
        val args = bridge.tomlArgs!!
        assertEquals("pk", JSONObject(args.json).getJSONObject("peer").getString("public_key"))
        assertSame(profile.privateKey, args.privateKey)
        assertEquals(null, args.psk)
        assertEquals(null, args.pqPrivateKey)
    }

    @Test
    fun toTomlPassesThePqKeys() {
        val bridge = FakeBridge()
        val profile = TunnelProfile(
            name = "home",
            privateKey = ByteArray(KEY_LEN) { 0x41 },
            addresses = listOf("10.77.0.2/32"),
            peer = PeerProfile(
                publicKey = "pk",
                endpoint = "192.0.2.1:51820",
                allowedIps = listOf("0.0.0.0/0"),
                pqPublicKey = "cHEtc2VydmVy",
            ),
            pqPrivateKey = ByteArray(PQ_SEED_LEN) { 0x43 },
        )
        NativeProfileCodec(bridge).toToml(profile)
        val args = bridge.tomlArgs!!
        assertEquals("cHEtc2VydmVy", JSONObject(args.json).getJSONObject("peer").getString("pq_public_key"))
        assertSame(profile.pqPrivateKey, args.pqPrivateKey)
        // The profile still owns its keys: toToml neither copies nor wipes them.
        assertTrue(!profile.pqPrivateKey!!.isWiped())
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
        val shortSeed = profile.copy(privateKey = ByteArray(KEY_LEN), pqPrivateKey = ByteArray(5))
        val pqError = assertFailsWith<ProfileError> { NativeProfileCodec(FakeBridge()).toToml(shortSeed) }
        assertEquals("ML-KEM private key must be 64 bytes", pqError.message)
    }
}

package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.KEY_LEN
import io.github.asofwar.protocolalpha.tunnel.api.PQ_SEED_LEN
import io.github.asofwar.protocolalpha.tunnel.api.Padding
import io.github.asofwar.protocolalpha.tunnel.api.PeerProfile
import io.github.asofwar.protocolalpha.tunnel.api.ProfileError
import io.github.asofwar.protocolalpha.tunnel.api.TransportMode
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import org.json.JSONObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class ProfileJsonTest {
    private fun key(fill: Int) = ByteArray(KEY_LEN) { fill.toByte() }

    private fun seed(fill: Int) = ByteArray(PQ_SEED_LEN) { fill.toByte() }

    // Stands in for a 1184-byte ML-KEM-768 public key in base64.
    private val serverPqKey = "cHEtc2VydmVy" + "A".repeat(1568)

    private fun profile() = TunnelProfile(
        name = "home",
        privateKey = key(0x41),
        addresses = listOf("10.77.0.2/32", "fd00:77::2/128"),
        dns = listOf("1.1.1.1"),
        mtu = 1280,
        padding = Padding.RANDOM,
        peer = PeerProfile(
            publicKey = "c2VydmVyLXB1YmxpYy1rZXktYmFzZTY0LXRlc3Q=",
            psk = key(0x42),
            endpoint = "203.0.113.10:51820",
            httpsEndpoint = "vpn.example.com:443",
            httpsPath = "/secret-path",
            transport = TransportMode.AUTO,
            allowedIps = listOf("0.0.0.0/0", "::/0"),
            keepalive = 25,
            pqPublicKey = serverPqKey,
        ),
        excludedApps = listOf("com.example.bank"),
        pqPrivateKey = seed(0x43),
    )

    // What serde_json writes for `ProfileView` (crates/alpha-cli/src/profile.rs).
    private val rustJson = """
        {"addresses":["10.77.0.2/32"],"dns":[],"mtu":null,"padding":null,
         "included_apps":["org.example.browser"],"excluded_apps":[],
         "peer":{"public_key":"c2VydmVyLXB1YmxpYy1rZXktYmFzZTY0LXRlc3Q=",
                 "endpoint":null,"https_endpoint":"vpn.example.com","https_path":null,
                 "transport":"https","allowed_ips":["10.77.0.0/24"],"keepalive":null}}
    """.trimIndent()

    @Test
    fun encodeWritesTheFieldsOfProfileView() {
        val json = JSONObject(ProfileJson.encode(profile()))
        assertEquals(
            setOf("addresses", "dns", "mtu", "padding", "included_apps", "excluded_apps", "peer"),
            json.keys().asSequence().toSet(),
        )
        val peer = json.getJSONObject("peer")
        assertEquals(
            setOf(
                "public_key", "endpoint", "https_endpoint", "https_path", "transport",
                "allowed_ips", "keepalive", "pq_public_key",
            ),
            peer.keys().asSequence().toSet(),
        )
        assertEquals(serverPqKey, peer.get("pq_public_key"))
        assertEquals("random", json.get("padding"))
        assertEquals(1280, json.get("mtu"))
        assertEquals("auto", peer.get("transport"))
        assertEquals(25, peer.get("keepalive"))
        assertEquals("::/0", peer.getJSONArray("allowed_ips").get(1))
    }

    @Test
    fun encodeLeavesOutNameAndKeys() {
        val text = ProfileJson.encode(profile())
        assertFalse("home" in text)
        assertFalse("private_key" in text)
        assertFalse("psk" in text)
        // 0x41 = 'A', 0x42 = 'B', 0x43 = 'C': base64 of the keys starts with QUFB / QkJC / Q0ND.
        assertFalse("QUFB" in text)
        assertFalse("QkJC" in text)
        assertFalse("Q0ND" in text)
    }

    @Test
    fun encodeWritesAbsentValuesAsNull() {
        val bare = TunnelProfile(
            name = "bare",
            privateKey = key(1),
            addresses = listOf("10.0.0.2/32"),
            peer = PeerProfile(publicKey = "pk", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0")),
        )
        val json = JSONObject(ProfileJson.encode(bare))
        assertTrue(json.isNull("mtu"))
        assertTrue(json.isNull("padding"))
        assertEquals(0, json.getJSONArray("dns").length())
        val peer = json.getJSONObject("peer")
        for (field in listOf("https_endpoint", "https_path", "transport", "keepalive")) {
            assertTrue(peer.isNull(field), field)
        }
        // Without an ML-KEM key the field is left out, as before T-21.
        assertFalse(peer.has("pq_public_key"))
        assertFalse(peer.has("https_ca_der"))
    }

    @Test
    fun roundTripKeepsEveryField() {
        val original = profile()
        val decoded = ProfileJson.decode(
            original.name, ProfileJson.encode(original), original.privateKey, original.peer.psk,
            original.pqPrivateKey,
        )
        assertEquals(original, decoded)
        assertSame(original.pqPrivateKey, decoded.pqPrivateKey)
        assertEquals(serverPqKey, decoded.peer.pqPublicKey)
    }

    @Test
    fun roundTripWithoutPqKeys() {
        val original = profile().copy(
            pqPrivateKey = null,
            peer = profile().peer.copy(pqPublicKey = null),
        )
        val decoded = ProfileJson.decode(
            original.name, ProfileJson.encode(original), original.privateKey, original.peer.psk, null,
        )
        assertEquals(original, decoded)
        assertEquals(null, decoded.pqPrivateKey)
        assertEquals(null, decoded.peer.pqPublicKey)
    }

    @Test
    fun decodeReadsRustOutputAndTakesTheKeyArrays() {
        val privateKey = key(7)
        val decoded = ProfileJson.decode("office", rustJson, privateKey, null, null)
        assertEquals("office", decoded.name)
        assertSame(privateKey, decoded.privateKey)
        assertEquals(listOf("org.example.browser"), decoded.includedApps)
        assertEquals(emptyList(), decoded.excludedApps)
        assertEquals(null, decoded.mtu)
        assertEquals(null, decoded.padding)
        assertEquals(TransportMode.HTTPS, decoded.peer.transport)
        assertEquals("vpn.example.com", decoded.peer.httpsEndpoint)
        assertEquals(null, decoded.peer.endpoint)
        assertEquals(null, decoded.peer.psk)
        assertEquals(null, decoded.peer.pqPublicKey)
        assertEquals(null, decoded.pqPrivateKey)
    }

    @Test
    fun httpsCaSurvivesJniRoundTripAndCopy() {
        val der = "dGVzdENB"
        val json = mutated { it.getJSONObject("peer").put("https_ca_der", der) }
        val profile = ProfileJson.decode("office", json, key(7), null, null).copy(name = "work")
        assertEquals(der, JSONObject(ProfileJson.encode(profile)).getJSONObject("peer").getString("https_ca_der"))
        val withNull = mutated { it.getJSONObject("peer").put("https_ca_der", JSONObject.NULL) }
        assertEquals(null, ProfileJson.decode("office", withNull, key(7), null, null).peer.httpsCaDer)
    }

    @Test
    fun decodeReadsThePqKeys() {
        val pqPrivateKey = seed(9)
        val withKey = mutated { it.getJSONObject("peer").put("pq_public_key", serverPqKey) }
        val decoded = ProfileJson.decode("office", withKey, key(7), null, pqPrivateKey)
        assertEquals(serverPqKey, decoded.peer.pqPublicKey)
        assertSame(pqPrivateKey, decoded.pqPrivateKey)
        // serde_json writes `None` as `null` unless the field is skipped.
        val withNull = mutated { it.getJSONObject("peer").put("pq_public_key", JSONObject.NULL) }
        assertEquals(null, ProfileJson.decode("office", withNull, key(7), null, null).peer.pqPublicKey)
    }

    @Test
    fun decodeTreatsMissingOptionalListsAsEmpty() {
        val json = JSONObject(rustJson)
        json.remove("dns")
        json.remove("included_apps")
        json.remove("excluded_apps")
        val decoded = ProfileJson.decode("x", json.toString(), key(1), null, null)
        assertEquals(emptyList(), decoded.dns)
        assertEquals(emptyList(), decoded.includedApps)
    }

    private fun assertRejected(json: String, field: String) {
        val error = assertFailsWith<ProfileError> { ProfileJson.decode("x", json, key(1), null, null) }
        assertTrue(field in (error.message ?: ""), "message should name $field: ${error.message}")
    }

    private fun mutated(change: (JSONObject) -> Unit): String {
        val json = JSONObject(rustJson)
        change(json)
        return json.toString()
    }

    @Test
    fun decodeRejectsUnknownFields() {
        assertRejected(mutated { it.put("name", "x") }, "name")
        assertRejected(mutated { it.getJSONObject("peer").put("psk", "QkJC") }, "peer.psk")
        // The ML-KEM seed never travels in the JSON.
        assertRejected(mutated { it.put("pq_private_key", "Q0ND") }, "pq_private_key")
        assertRejected(mutated { it.getJSONObject("peer").put("pq_private_key", "Q0ND") }, "peer.pq_private_key")
    }

    @Test
    fun decodeRejectsMissingRequiredFields() {
        assertRejected(mutated { it.remove("addresses") }, "addresses")
        assertRejected(mutated { it.remove("peer") }, "peer")
        assertRejected(mutated { it.getJSONObject("peer").remove("public_key") }, "peer.public_key")
        assertRejected(mutated { it.getJSONObject("peer").remove("allowed_ips") }, "peer.allowed_ips")
    }

    @Test
    fun decodeRejectsWrongTypes() {
        assertRejected(mutated { it.put("mtu", "1380") }, "mtu")
        assertRejected(mutated { it.put("mtu", 1380.5) }, "mtu")
        assertRejected(mutated { it.put("mtu", 1L shl 40) }, "mtu")
        assertRejected(mutated { it.put("addresses", "10.0.0.2/32") }, "addresses")
        assertRejected(mutated { it.getJSONObject("peer").put("keepalive", "25") }, "peer.keepalive")
        assertRejected(mutated { it.getJSONObject("peer").put("public_key", 42) }, "peer.public_key")
        assertRejected(mutated { it.getJSONObject("peer").put("pq_public_key", 42) }, "peer.pq_public_key")
        assertRejected(mutated { it.getJSONObject("peer").put("https_ca_der", 42) }, "peer.https_ca_der")
        assertRejected(mutated { it.put("peer", "server") }, "peer")
    }

    @Test
    fun decodeRejectsNonStringListItems() {
        val json = rustJson.replace("\"allowed_ips\":[\"10.77.0.0/24\"]", "\"allowed_ips\":[\"10.77.0.0/24\",7]")
        assertRejected(json, "peer.allowed_ips[1]")
        assertRejected(rustJson.replace("\"dns\":[]", "\"dns\":[null]"), "dns[0]")
    }

    @Test
    fun decodeRejectsUnknownEnumValues() {
        assertRejected(mutated { it.put("padding", "huge") }, "padding")
        assertRejected(mutated { it.getJSONObject("peer").put("transport", "quic") }, "peer.transport")
    }

    @Test
    fun decodeRejectsMalformedJsonWithoutQuotingIt() {
        val secretLooking = "{\"addresses\": [\"QUFBQUFBQUFB\" "
        val error = assertFailsWith<ProfileError> { ProfileJson.decode("x", secretLooking, key(1), null, null) }
        assertFalse("QUFB" in (error.message ?: ""))
        assertFailsWith<ProfileError> { ProfileJson.decode("x", "[]", key(1), null, null) }
        assertFailsWith<ProfileError> { ProfileJson.decode("x", "", key(1), null, null) }
    }
}

package io.github.asofwar.protocolalpha.tunnel.api

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TunnelProfileTest {
    private fun key(fill: Int) = ByteArray(KEY_LEN) { fill.toByte() }

    private fun seed(fill: Int) = ByteArray(PQ_SEED_LEN) { fill.toByte() }

    // Stands in for a 1184-byte ML-KEM-768 public key in base64 (1580 chars).
    private val serverPqKey = "cHEtc2VydmVy" + "A".repeat(1568)

    private fun profile() = TunnelProfile(
        name = "home",
        privateKey = key(0x41),
        addresses = listOf("10.77.0.2/32"),
        dns = listOf("1.1.1.1"),
        peer = PeerProfile(
            publicKey = "c2VydmVyLXB1YmxpYy1rZXktYmFzZTY0LXRlc3Q=",
            psk = key(0x42),
            endpoint = "203.0.113.10:51820",
            httpsPath = "/secret-path",
            allowedIps = listOf("0.0.0.0/0"),
            pqPublicKey = serverPqKey,
        ),
        pqPrivateKey = seed(0x43),
    )

    @Test
    fun toStringHidesKeysAndPath() {
        val text = profile().toString()
        assertTrue("<redacted>" in text)
        assertFalse("secret-path" in text)
        // 0x41 = 'A', 0x42 = 'B', 0x43 = 'C': neither raw bytes nor base64 of the keys appear.
        assertFalse("QUFB" in text)
        assertFalse("QkJC" in text)
        assertFalse("Q0ND" in text)
        assertFalse("[65, 65" in text)
        assertFalse("[66, 66" in text)
        assertFalse("[67, 67" in text)
        assertTrue("pqPrivateKey=<redacted>" in text)
    }

    @Test
    fun httpsCaIsPartOfThePeerButNeverPrinted() {
        val plain = profile().peer.copy(httpsEndpoint = "gate.example.org:8443")
        val ca = "dGVzdENB"
        val peer = plain.copy(httpsCaDer = ca)
        assertNull(plain.httpsCaDer)
        assertNotEquals(plain, peer)
        assertEquals(peer, peer.copy())
        assertFalse(ca in peer.toString())
        assertFalse(ca in profile().copy(peer = peer).toString())
    }

    @Test
    fun toStringShortensThePqPublicKey() {
        val text = profile().peer.toString()
        assertFalse(serverPqKey in text)
        assertTrue("pqPublicKey=cHEtc2Vy...(1580 chars)" in text, text)
        assertTrue("pqPublicKey=null" in profile().peer.copy(pqPublicKey = null).toString())
        assertTrue("pqPrivateKey=null" in profile().copy(pqPrivateKey = null).toString())
    }

    @Test
    fun pqKeysAreOptional() {
        // Callers written before the ML-KEM keys still compile and get none.
        val plain = TunnelProfile(
            name = "plain",
            privateKey = key(1),
            addresses = listOf("10.77.0.2/32"),
            peer = PeerProfile(publicKey = "pk", allowedIps = listOf("0.0.0.0/0")),
        )
        assertNull(plain.pqPrivateKey)
        assertNull(plain.peer.pqPublicKey)
        plain.wipe()
        assertNull(plain.copy().pqPrivateKey)
    }

    @Test
    fun keyPairToStringHidesPrivateKey() {
        val text = KeyPair(key(0x41), "cHVibGlj").toString()
        assertFalse("[65, 65" in text)
        assertTrue("cHVibGlj" in text)
    }

    @Test
    fun wipeZeroesEveryKey() {
        val p = profile()
        p.wipe()
        assertContentEquals(ByteArray(KEY_LEN), p.privateKey)
        assertContentEquals(ByteArray(KEY_LEN), p.peer.psk)
        assertContentEquals(ByteArray(PQ_SEED_LEN), p.pqPrivateKey)
        // The public key is not a secret and stays.
        assertEquals(serverPqKey, p.peer.pqPublicKey)
    }

    @Test
    fun copyDoesNotShareKeys() {
        val p = profile()
        val c = p.copy(name = "work")
        assertNotSame(p.privateKey, c.privateKey)
        assertNotSame(p.peer.psk, c.peer.psk)
        assertNotSame(p.pqPrivateKey, c.pqPrivateKey)
        p.wipe()
        assertContentEquals(key(0x41), c.privateKey)
        assertContentEquals(key(0x42), c.peer.psk)
        assertContentEquals(seed(0x43), c.pqPrivateKey)
        assertEquals(serverPqKey, c.peer.pqPublicKey)
        assertEquals("work", c.name)
    }

    @Test
    fun copyCopiesAGivenPqKey() {
        val given = seed(0x44)
        val c = profile().copy(pqPrivateKey = given)
        assertNotSame(given, c.pqPrivateKey)
        given.fill(0)
        assertContentEquals(seed(0x44), c.pqPrivateKey)
    }

    @Test
    fun equalityComparesKeyContents() {
        assertEquals(profile(), profile())
        assertEquals(profile().hashCode(), profile().hashCode())
        assertNotEquals(profile(), profile().copy(privateKey = key(0x43)))
        val noPsk = profile().copy(peer = profile().peer.copy(psk = null))
        assertNotEquals(profile(), noPsk)
        assertNotEquals(noPsk, profile())
        assertEquals(noPsk, noPsk.copy())
    }

    @Test
    fun equalityComparesPqKeys() {
        assertNotEquals(profile(), profile().copy(pqPrivateKey = seed(0x44)))
        val noPq = profile().copy(pqPrivateKey = null)
        assertNotEquals(profile(), noPq)
        assertNotEquals(noPq, profile())
        assertEquals(noPq, noPq.copy())
        // The private seed stays out of the hash, the public key does not.
        assertEquals(profile().hashCode(), noPq.hashCode())
        val peer = profile().peer
        val noPqPeer = peer.copy(pqPublicKey = null)
        assertNotEquals(peer, noPqPeer)
        assertNotEquals(noPqPeer, peer)
        assertEquals(peer.hashCode(), peer.copy().hashCode())
        assertNotEquals(peer.hashCode(), noPqPeer.hashCode())
        assertNotEquals(peer, peer.copy(pqPublicKey = serverPqKey.replace('A', 'B')))
    }
}

class TunnelStateTest {
    @Test
    fun statesCarryTheTunnelName() {
        val states = listOf(
            TunnelState.Connecting("home"),
            TunnelState.Up("home", Transport.HTTPS),
            TunnelState.Error("home", "handshake timed out"),
        )
        for (state in states) {
            assertTrue("home" in state.toString())
        }
        assertEquals(TunnelState.Error(null, "no profile").name, null)
        assertEquals(null, TunnelStats.EMPTY.endpoint)
    }
}

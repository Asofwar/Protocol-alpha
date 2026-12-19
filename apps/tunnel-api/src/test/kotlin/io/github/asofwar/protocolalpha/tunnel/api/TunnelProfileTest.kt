package io.github.asofwar.protocolalpha.tunnel.api

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotSame
import kotlin.test.assertTrue

class TunnelProfileTest {
    private fun key(fill: Int) = ByteArray(KEY_LEN) { fill.toByte() }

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
        ),
    )

    @Test
    fun toStringHidesKeysAndPath() {
        val text = profile().toString()
        assertTrue("<redacted>" in text)
        assertFalse("secret-path" in text)
        // 0x41 = 'A', 0x42 = 'B': neither raw bytes nor base64 of the keys appear.
        assertFalse("QUFB" in text)
        assertFalse("QkJC" in text)
        assertFalse("[65, 65" in text)
        assertFalse("[66, 66" in text)
    }

    @Test
    fun keyPairToStringHidesPrivateKey() {
        val text = KeyPair(key(0x41), "cHVibGlj").toString()
        assertFalse("[65, 65" in text)
        assertTrue("cHVibGlj" in text)
    }

    @Test
    fun wipeZeroesBothKeys() {
        val p = profile()
        p.wipe()
        assertContentEquals(ByteArray(KEY_LEN), p.privateKey)
        assertContentEquals(ByteArray(KEY_LEN), p.peer.psk)
    }

    @Test
    fun copyDoesNotShareKeys() {
        val p = profile()
        val c = p.copy(name = "work")
        assertNotSame(p.privateKey, c.privateKey)
        assertNotSame(p.peer.psk, c.peer.psk)
        p.wipe()
        assertContentEquals(key(0x41), c.privateKey)
        assertContentEquals(key(0x42), c.peer.psk)
        assertEquals("work", c.name)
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

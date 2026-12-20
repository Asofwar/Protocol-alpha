package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.KEY_LEN
import io.github.asofwar.protocolalpha.tunnel.api.PQ_SEED_LEN
import io.github.asofwar.protocolalpha.tunnel.api.PeerProfile
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import kotlin.test.Test
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class ProfileHolderTest {
    private fun profile(name: String) = TunnelProfile(
        name = name,
        privateKey = ByteArray(KEY_LEN) { 0x41 },
        addresses = listOf("10.77.0.2/32"),
        peer = PeerProfile(
            publicKey = "pk",
            psk = ByteArray(KEY_LEN) { 0x42 },
            endpoint = "192.0.2.1:51820",
            allowedIps = listOf("0.0.0.0/0"),
        ),
        pqPrivateKey = ByteArray(PQ_SEED_LEN) { 0x43 },
    )

    private fun TunnelProfile.isWiped() =
        privateKey.all { it == 0.toByte() } && peer.psk!!.all { it == 0.toByte() } &&
            pqPrivateKey!!.all { it == 0.toByte() }

    @Test
    fun takeHandsTheProfileOverOnce() {
        val holder = ProfileHolder()
        val profile = profile("a")
        holder.put(profile)
        assertSame(profile, holder.take())
        assertNull(holder.take())
        assertTrue(!profile.isWiped())
    }

    @Test
    fun putWipesTheProfileItReplaces() {
        val holder = ProfileHolder()
        val first = profile("a")
        val second = profile("b")
        holder.put(first)
        holder.put(second)
        assertTrue(first.isWiped())
        assertSame(second, holder.take())
        assertTrue(!second.isWiped())
    }

    @Test
    fun puttingTheSameProfileAgainKeepsIt() {
        val holder = ProfileHolder()
        val profile = profile("a")
        holder.put(profile)
        holder.put(profile)
        assertTrue(!profile.isWiped())
    }

    @Test
    fun clearWipes() {
        val holder = ProfileHolder()
        val profile = profile("a")
        holder.put(profile)
        holder.clear()
        assertTrue(profile.isWiped())
        assertNull(holder.take())
    }
}

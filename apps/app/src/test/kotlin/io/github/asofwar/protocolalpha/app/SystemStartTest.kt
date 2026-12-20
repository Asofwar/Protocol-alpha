package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.tunnel.api.PeerProfile
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import io.github.asofwar.protocolalpha.ui.InMemoryTunnelStore
import io.github.asofwar.protocolalpha.ui.JsonSettingsStore
import io.github.asofwar.protocolalpha.ui.TunnelEntry
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlinx.coroutines.test.runTest

class SystemStartTest {
    private val home = TunnelEntry("a1", "Home", "203.0.113.1:51820")
    private val work = TunnelEntry("b2", "Work", "203.0.113.2:51820")

    @Test
    fun picksTheTunnelStartedLast() {
        assertEquals("b2", systemStartTunnel("b2", listOf(home, work)))
    }

    @Test
    fun fallsBackToTheFirstTunnel() {
        assertEquals("a1", systemStartTunnel(null, listOf(home, work)))
        assertEquals("a1", systemStartTunnel("deleted", listOf(home, work)))
    }

    @Test
    fun startsNothingWithoutTunnels() {
        assertNull(systemStartTunnel(null, emptyList()))
        assertNull(systemStartTunnel("a1", emptyList()))
    }

    @Test
    fun providerLoadsTheLastTunnel() = runTest {
        val store = InMemoryTunnelStore()
        val settings = JsonSettingsStore(null)
        store.create(profile("Home")).id
        val work = store.create(profile("Work")).id
        settings.update { it.copy(lastTunnelId = work) }

        val loaded = LastTunnelProvider(store, settings).profileForSystemStart()
        assertEquals("Work", loaded?.name)
        loaded?.wipe()
    }

    @Test
    fun providerGivesNothingWithoutTunnels() = runTest {
        assertNull(LastTunnelProvider(InMemoryTunnelStore(), JsonSettingsStore(null)).profileForSystemStart())
    }

    private fun profile(name: String) = TunnelProfile(
        name = name,
        privateKey = ByteArray(32) { 7 },
        addresses = listOf("10.77.0.2/32"),
        peer = PeerProfile(publicKey = "server", endpoint = "203.0.113.1:51820", allowedIps = listOf("0.0.0.0/0")),
    )
}

package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.app.TilePolicy.Click
import io.github.asofwar.protocolalpha.app.TilePolicy.Mode
import io.github.asofwar.protocolalpha.app.TilePolicy.Status
import io.github.asofwar.protocolalpha.app.TilePolicy.View
import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.ui.TunnelEntry
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class TilePolicyTest {
    private val home = TunnelEntry("a1", "Home", "203.0.113.1:51820")
    private val work = TunnelEntry("b2", "Work", "203.0.113.2:51820")
    private val tunnels = listOf(home, work)

    @Test
    fun showsTheRunningTunnel() {
        assertEquals(View(Mode.ACTIVE, "Work", Status.UP), TilePolicy.view(TunnelState.Up("Work", Transport.UDP), tunnels, "a1"))
        assertEquals(View(Mode.ACTIVE, "Home", Status.CONNECTING), TilePolicy.view(TunnelState.Connecting("Home"), tunnels, "b2"))
    }

    @Test
    fun showsTheTunnelATapWouldStart() {
        assertEquals(View(Mode.INACTIVE, "Work", Status.DOWN), TilePolicy.view(TunnelState.Down, tunnels, "b2"))
        assertEquals(View(Mode.INACTIVE, "Home", Status.DOWN), TilePolicy.view(TunnelState.Down, tunnels, null))
        assertEquals(View(Mode.INACTIVE, "Home", Status.DOWN), TilePolicy.view(TunnelState.Down, tunnels, "deleted"))
    }

    @Test
    fun showsAnErrorOnlyForThatTunnel() {
        assertEquals(View(Mode.INACTIVE, "Work", Status.ERROR), TilePolicy.view(TunnelState.Error("Work", "x"), tunnels, "b2"))
        assertEquals(View(Mode.INACTIVE, "Work", Status.DOWN), TilePolicy.view(TunnelState.Error("Home", "x"), tunnels, "b2"))
        assertEquals(View(Mode.INACTIVE, "Work", Status.DOWN), TilePolicy.view(TunnelState.Error(null, "x"), tunnels, "b2"))
    }

    @Test
    fun isUnavailableWithoutTunnels() {
        assertEquals(View(Mode.UNAVAILABLE, null, null), TilePolicy.view(TunnelState.Down, emptyList(), "a1"))
        assertEquals(Click.OpenApp, TilePolicy.click(TunnelState.Down, emptyList(), "a1", vpnAllowed = true))
    }

    @Test
    fun tapStopsWhatRuns() {
        assertEquals(Click.Stop, TilePolicy.click(TunnelState.Up("Work", Transport.HTTPS), tunnels, "a1", vpnAllowed = true))
        assertEquals(Click.Stop, TilePolicy.click(TunnelState.Connecting("Home"), tunnels, "a1", vpnAllowed = false))
        // Also a tunnel the list no longer knows by that name.
        assertEquals(Click.Stop, TilePolicy.click(TunnelState.Up("Renamed", Transport.UDP), tunnels, "a1", vpnAllowed = true))
    }

    @Test
    fun tapStartsTheLastTunnelOnlyWithVpnConsent() {
        assertEquals(Click.Start("b2"), TilePolicy.click(TunnelState.Down, tunnels, "b2", vpnAllowed = true))
        assertEquals(Click.Start("a1"), TilePolicy.click(TunnelState.Error("Work", "x"), tunnels, null, vpnAllowed = true))
        assertEquals(Click.OpenApp, TilePolicy.click(TunnelState.Down, tunnels, "b2", vpnAllowed = false))
    }

    @Test
    fun runningIdComesFromTheName() {
        assertEquals("b2", runningTunnelId(TunnelState.Up("Work", Transport.UDP), tunnels))
        assertEquals("a1", runningTunnelId(TunnelState.Connecting("Home"), tunnels))
        assertNull(runningTunnelId(TunnelState.Up("Unknown", Transport.UDP), tunnels))
        assertNull(runningTunnelId(TunnelState.Down, tunnels))
        assertNull(runningTunnelId(TunnelState.Error("Home", "x"), tunnels))
    }
}

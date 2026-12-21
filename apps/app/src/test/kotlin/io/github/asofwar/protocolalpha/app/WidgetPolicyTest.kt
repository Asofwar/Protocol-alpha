package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.ui.TunnelEntry
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WidgetPolicyTest {
    private val home = TunnelEntry("a1", "Home", "203.0.113.1:51820")
    private val work = TunnelEntry("b2", "Work", "203.0.113.2:51820")
    private val both = listOf(home, work)
    private val down = widgetModel(TunnelState.Down, both, "b2", true)
    private val running = widgetModel(TunnelState.Up("Work", Transport.UDP), both, "a1", true)

    @Test
    fun opensTheAppWithoutPermissionOrProfiles() {
        assertNull(widgetModel(TunnelState.Down, both, "b2", false).button)
        assertNull(widgetModel(TunnelState.Down, emptyList(), "a1", true).button)
        assertNull(widgetModel(TunnelState.Connecting("Missing"), both, "b2", true).button)
    }

    @Test
    fun followsTheTileAndTracksTheTargetEvenDuringConnection() {
        assertEquals(WidgetButton("b2", true), down.button)
        assertEquals(WidgetButton("b2", false), running.button)
        assertEquals("Work", running.view.tunnelName)
        val starting = widgetModel(TunnelState.Connecting("Home"), both, "b2", true)
        assertEquals(WidgetButton("a1", false), starting.button)
        val failed = widgetModel(TunnelState.Error("Home", "private error"), both, "deleted", true)
        assertEquals(TilePolicy.Status.ERROR, failed.view.status)
        assertEquals(WidgetButton("a1", true), failed.button)
    }

    @Test
    fun onlyAnInstalledWidgetCanSendAFullySpecifiedAction() {
        val ids = intArrayOf(3, 7)
        assertEquals(WidgetButton("b2", false), running.command(7, ids, "b2", false, locked = false))
        assertNull(running.command(0, ids, "b2", false, locked = false))
        assertNull(running.command(4, ids, "b2", false, locked = false))
        assertNull(running.command(3, intArrayOf(), "b2", false, locked = false))
        assertNull(running.command(3, ids, null, false, locked = false))
        assertNull(running.command(3, ids, "b2", null, locked = false))
        assertNull(running.command(3, ids, "b2", false, locked = true))
        assertNull(down.command(3, ids, "b2", false, locked = false))
    }

    @Test
    fun refusesStaleButtonsAndLockedDevices() {
        assertTrue(down.accepts("b2", true, locked = false))
        assertTrue(running.accepts("b2", false, locked = false))
        assertFalse(running.accepts("b2", false, locked = true))
        assertFalse(down.accepts("a1", true, locked = false))
        assertFalse(running.accepts("a1", false, locked = false))
        assertFalse(running.accepts("b2", true, locked = false))
        assertFalse(running.accepts(null, false, locked = false))
        assertFalse(widgetModel(TunnelState.Down, both, "b2", false).accepts("b2", true, false))
    }
}

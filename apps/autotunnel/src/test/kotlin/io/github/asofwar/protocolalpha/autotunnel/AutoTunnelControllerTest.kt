package io.github.asofwar.protocolalpha.autotunnel

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AutoTunnelControllerTest {
    private val settings = AutoTunnelSettings(
        enabled = true,
        onWifi = true,
        onMobile = true,
        trustedWifi = listOf("Home"),
        wifiStopDelayMillis = 10_000,
    )
    private val tunnels = listOf(TunnelRule("vpn"), TunnelRule("work", listOf("Office")))

    private val home = Network(NetworkKind.WIFI, ssid = "Home")
    private val office = Network(NetworkKind.WIFI, ssid = "Office")
    private val cafe = Network(NetworkKind.WIFI, ssid = "Cafe")
    private val mobile = Network(NetworkKind.MOBILE)

    private fun controller(s: AutoTunnelSettings = settings) = AutoTunnelController(s, tunnels)

    @Test
    fun startsOnUntrustedAndDoesNotRepeatStart() {
        val c = controller()
        assertEquals(listOf<Action>(Action.Start("vpn")), c.onNetworksChanged(0, listOf(cafe)))
        assertEquals(emptyList(), c.onNetworksChanged(1, listOf(cafe)))
        assertEquals("vpn", c.running)
    }

    @Test
    fun switchesTunnelWhenMappedNetworkAppears() {
        val c = controller()
        c.onNetworksChanged(0, listOf(cafe))
        assertEquals(listOf<Action>(Action.Start("work")), c.onNetworksChanged(1, listOf(office)))
    }

    @Test
    fun trustedWifiStopsOnlyAfterDelay() {
        val c = controller()
        c.onNetworksChanged(0, listOf(mobile))
        assertEquals(listOf<Action>(Action.ScheduleTimer(10_000)), c.onNetworksChanged(0, listOf(home)))
        assertEquals(emptyList(), c.onTimer(5_000), "early timer does nothing")
        assertEquals(listOf<Action>(Action.Stop), c.onTimer(10_000))
        assertEquals(null, c.running)
        assertEquals(emptyList(), c.onTimer(20_000))
    }

    @Test
    fun leavingHomeStartsTheTunnelAndComingBackWaits() {
        val c = controller(settings.copy(trustedWifi = emptyList(), exactWifi = listOf("Home")))
        assertEquals(emptyList(), c.onNetworksChanged(0, listOf(home, mobile)))
        assertEquals(listOf<Action>(Action.Start("vpn")), c.onNetworksChanged(1, listOf(mobile)))
        assertEquals(listOf<Action>(Action.ScheduleTimer(10_010)), c.onNetworksChanged(10, listOf(home)))
        assertEquals(emptyList(), c.onTimer(10_009))
        assertEquals(listOf<Action>(Action.Stop), c.onTimer(10_010))
        assertEquals(listOf<Action>(Action.Start("vpn")), c.onNetworksChanged(10_011, listOf(cafe)))
    }

    @Test
    fun flappingWifiCancelsTheStop() {
        val c = controller()
        c.onNetworksChanged(0, listOf(mobile))
        c.onNetworksChanged(0, listOf(home))
        // Home drops and the phone is on mobile data again: the stop is cancelled.
        assertEquals(listOf<Action>(Action.CancelTimer), c.onNetworksChanged(3_000, listOf(mobile)))
        // Back on Home: a fresh full wait.
        assertEquals(listOf<Action>(Action.ScheduleTimer(14_000)), c.onNetworksChanged(4_000, listOf(home)))
        assertEquals(emptyList(), c.onTimer(10_000))
        assertEquals(listOf<Action>(Action.Stop), c.onTimer(14_000))
    }

    @Test
    fun zeroDelayStopsAtOnce() {
        val c = controller(settings.copy(wifiStopDelayMillis = 0))
        c.onNetworksChanged(0, listOf(cafe))
        assertEquals(listOf<Action>(Action.Stop), c.onNetworksChanged(1, listOf(home)))
    }

    @Test
    fun otherReasonsStopAtOnce() {
        val c = controller(settings.copy(onMobile = false))
        c.onNetworksChanged(0, listOf(cafe))
        assertEquals(listOf<Action>(Action.Stop), c.onNetworksChanged(1, listOf(mobile)))
    }

    @Test
    fun manualToggleHoldsUntilANewNetwork() {
        val c = controller()
        c.onNetworksChanged(0, listOf(cafe))
        // User turns the tunnel off by hand on the untrusted cafe Wi-Fi.
        assertEquals(emptyList(), c.onManualToggle(null))
        assertTrue(c.overridden)
        assertEquals(emptyList(), c.onNetworksChanged(1, listOf(cafe)))
        // Losing the network for a moment does not end the override.
        assertEquals(emptyList(), c.onNetworksChanged(2, emptyList()))
        assertEquals(emptyList(), c.onNetworksChanged(3, listOf(cafe)))
        assertTrue(c.overridden)
        // A different network does.
        assertEquals(listOf<Action>(Action.Start("vpn")), c.onNetworksChanged(4, listOf(mobile)))
        assertFalse(c.overridden)
    }

    @Test
    fun manualToggleCancelsPendingStop() {
        val c = controller()
        c.onNetworksChanged(0, listOf(cafe))
        c.onNetworksChanged(1, listOf(home))
        assertEquals(listOf<Action>(Action.CancelTimer), c.onManualToggle("vpn"))
        assertEquals(emptyList(), c.onTimer(20_000))
        assertEquals("vpn", c.running)
    }

    @Test
    fun accessPointChangeEndsOverrideOnlyWithBssidRules() {
        val apA = Network(NetworkKind.WIFI, ssid = "Cafe", bssid = "aa:aa:aa:aa:aa:01")
        val apB = Network(NetworkKind.WIFI, ssid = "Cafe", bssid = "aa:aa:aa:aa:aa:02")

        val byName = controller()
        byName.onNetworksChanged(0, listOf(apA))
        byName.onManualToggle(null)
        assertEquals(emptyList(), byName.onNetworksChanged(1, listOf(apB)))
        assertTrue(byName.overridden)

        val byBssid = AutoTunnelController(settings, tunnels + TunnelRule("ap", listOf("bb:bb:bb:bb:bb:bb")))
        byBssid.onNetworksChanged(0, listOf(apA))
        byBssid.onManualToggle(null)
        assertEquals(listOf<Action>(Action.Start("vpn")), byBssid.onNetworksChanged(1, listOf(apB)))
        assertFalse(byBssid.overridden)
    }

    @Test
    fun manualToggleIgnoredWhileDisabled() {
        val c = controller(settings.copy(enabled = false))
        assertEquals(emptyList(), c.onNetworksChanged(0, listOf(cafe)))
        assertEquals(emptyList(), c.onManualToggle("vpn"))
        assertFalse(c.overridden)
    }

    @Test
    fun enablingDropsOverrideAndActs() {
        val c = controller()
        c.onNetworksChanged(0, listOf(cafe))
        c.onManualToggle(null)
        c.onSettingsChanged(1, settings.copy(enabled = false), tunnels)
        assertEquals(listOf<Action>(Action.Start("vpn")), c.onSettingsChanged(2, settings, tunnels))
    }

    @Test
    fun backendReportDoesNotTriggerActionsButNextEventRetries() {
        val c = controller()
        c.onNetworksChanged(0, listOf(cafe))
        // The start failed; the backend reports no tunnel.
        c.onTunnelChanged(null)
        assertEquals(listOf<Action>(Action.Start("vpn")), c.onNetworksChanged(1, listOf(cafe)))
    }

    @Test
    fun nothingToStopWhenAlreadyDown() {
        val c = controller()
        assertEquals(emptyList(), c.onNetworksChanged(0, listOf(home)))
    }
}

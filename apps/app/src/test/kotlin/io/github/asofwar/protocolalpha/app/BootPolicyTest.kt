package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.app.BootPolicy.Decision
import io.github.asofwar.protocolalpha.app.BootPolicy.Trigger
import io.github.asofwar.protocolalpha.ui.AppSettings
import io.github.asofwar.protocolalpha.ui.AutoTunnelPrefs
import io.github.asofwar.protocolalpha.ui.TunnelEntry
import kotlin.test.Test
import kotlin.test.assertEquals

class BootPolicyTest {
    private val home = TunnelEntry("a1", "Home", "203.0.113.1:51820")
    private val work = TunnelEntry("b2", "Work", "203.0.113.2:51820")
    private val tunnels = listOf(home, work)
    private val auto = AppSettings(autoTunnel = AutoTunnelPrefs(enabled = true))

    @Test
    fun nothingByDefault() {
        assertEquals(Decision.Nothing, BootPolicy.decide(Trigger.BOOT, AppSettings(), tunnels, vpnAllowed = true))
        assertEquals(Decision.Nothing, BootPolicy.decide(Trigger.UPDATE, AppSettings(), tunnels, vpnAllowed = true))
    }

    @Test
    fun autoTunnelingComesBackAfterBootAndUpdate() {
        assertEquals(Decision.AutoTunnel(), BootPolicy.decide(Trigger.BOOT, auto, tunnels, vpnAllowed = true))
        assertEquals(Decision.AutoTunnel(), BootPolicy.decide(Trigger.UPDATE, auto, tunnels, vpnAllowed = true))
        // It wins over start on boot: its rules pick the tunnel.
        val both = auto.copy(startOnBoot = true, lastTunnelId = "b2")
        assertEquals(Decision.AutoTunnel(), BootPolicy.decide(Trigger.BOOT, both, tunnels, vpnAllowed = true))
    }

    @Test
    fun startOnBootStartsTheLastTunnel() {
        val settings = AppSettings(startOnBoot = true, lastTunnelId = "b2")
        assertEquals(Decision.StartTunnel("b2"), BootPolicy.decide(Trigger.BOOT, settings, tunnels, vpnAllowed = true))
        // The last one is gone: the first of the list, as for always-on VPN.
        val gone = settings.copy(lastTunnelId = "deleted")
        assertEquals(Decision.StartTunnel("a1"), BootPolicy.decide(Trigger.BOOT, gone, tunnels, vpnAllowed = true))
    }

    @Test
    fun startOnBootDoesNothingAfterAnUpdateOrWithoutTunnels() {
        val settings = AppSettings(startOnBoot = true, lastTunnelId = "b2")
        assertEquals(Decision.Nothing, BootPolicy.decide(Trigger.UPDATE, settings, tunnels, vpnAllowed = true))
        assertEquals(Decision.Nothing, BootPolicy.decide(Trigger.BOOT, settings, emptyList(), vpnAllowed = true))
    }

    @Test
    fun anUpdateBringsBackTheTunnelItInterrupted() {
        val last = AppSettings(lastTunnelId = "a1")
        fun after(trigger: Trigger, id: String?, settings: AppSettings = last, vpn: Boolean = true) =
            BootPolicy.decide(trigger, settings, tunnels, vpnAllowed = vpn, interrupted = id)
        assertEquals(Decision.StartTunnel("b2"), after(Trigger.UPDATE, "b2"))
        assertEquals(Decision.Nothing, after(Trigger.UPDATE, null, last.copy(startOnBoot = true)))
        assertEquals(Decision.Nothing, after(Trigger.UPDATE, "deleted"))
        assertEquals(Decision.Nothing, after(Trigger.UPDATE, "b2", vpn = false))
        // The rules may want no tunnel here, but the user did.
        assertEquals(Decision.AutoTunnel(resume = "b2"), after(Trigger.UPDATE, "b2", auto))
        assertEquals(Decision.AutoTunnel(), after(Trigger.UPDATE, "deleted", auto))
        // A reboot is not an update: the settings decide.
        assertEquals(Decision.Nothing, after(Trigger.BOOT, "b2"))
        assertEquals(Decision.AutoTunnel(), after(Trigger.BOOT, "b2", auto))
    }

    @Test
    fun nothingWithoutVpnConsent() {
        val settings = auto.copy(startOnBoot = true, lastTunnelId = "b2")
        assertEquals(Decision.Nothing, BootPolicy.decide(Trigger.BOOT, settings, tunnels, vpnAllowed = false))
        assertEquals(Decision.Nothing, BootPolicy.decide(Trigger.UPDATE, settings, tunnels, vpnAllowed = false))
        val lastOnly = AppSettings(startOnBoot = true, lastTunnelId = "b2")
        assertEquals(Decision.Nothing, BootPolicy.decide(Trigger.BOOT, lastOnly, tunnels, vpnAllowed = false))
    }
}

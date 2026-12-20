package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.ui.AppSettings
import io.github.asofwar.protocolalpha.ui.TunnelEntry

/** What [BootReceiver] does after a reboot or an update of the app. */
internal object BootPolicy {
    /** Why the receiver runs. */
    enum class Trigger {
        /** `BOOT_COMPLETED`: the device started and the user unlocked it once. */
        BOOT,

        /** `MY_PACKAGE_REPLACED`: an update of the app ended its process. */
        UPDATE,
    }

    /** What to bring back. */
    sealed interface Decision {
        /** Nothing to do. */
        data object Nothing : Decision

        /** Start the auto-tunnel service; it picks the tunnel by its rules. */
        data object AutoTunnel : Decision

        /** Start this tunnel. */
        data class StartTunnel(val tunnelId: String) : Decision
    }

    /**
     * Decides after [trigger]:
     * - nothing without the user's VPN consent ([vpnAllowed]): no tunnel can
     *   start, and Android refuses the foreground service type then;
     * - auto-tunneling comes back whenever it is on, after a boot and after an
     *   update alike: it is a standing mode, and the list screen shows it as on;
     * - otherwise, after a boot only and with [AppSettings.startOnBoot], the
     *   tunnel started last (or the first one, as for always-on VPN). An update
     *   brings no tunnel back: the app does not know whether one was up.
     */
    fun decide(trigger: Trigger, settings: AppSettings, tunnels: List<TunnelEntry>, vpnAllowed: Boolean): Decision {
        if (!vpnAllowed) return Decision.Nothing
        if (settings.autoTunnel.enabled) return Decision.AutoTunnel
        if (trigger != Trigger.BOOT || !settings.startOnBoot) return Decision.Nothing
        val id = systemStartTunnel(settings.lastTunnelId, tunnels) ?: return Decision.Nothing
        return Decision.StartTunnel(id)
    }
}

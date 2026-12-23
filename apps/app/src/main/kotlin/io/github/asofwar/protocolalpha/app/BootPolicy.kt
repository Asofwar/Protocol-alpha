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

        /**
         * Start the auto-tunnel service; it picks the tunnel by its rules.
         * Tunnel [resume] comes back first, as if the user started it by hand:
         * the rules hold off until the next network.
         */
        data class AutoTunnel(val resume: String? = null) : Decision

        /** Start this tunnel. */
        data class StartTunnel(val tunnelId: String) : Decision
    }

    /**
     * Decides after [trigger]:
     * - nothing without the user's VPN consent ([vpnAllowed]): no tunnel can
     *   start, and Android refuses the foreground service type then;
     * - auto-tunneling comes back whenever it is on, after a boot and after an
     *   update alike: it is a standing mode, and the list screen shows it as on.
     *   With it, after an update, comes the tunnel that was [interrupted]: the
     *   user may have started it where the rules want none;
     * - otherwise, after a boot only and with [AppSettings.startOnBoot], the
     *   tunnel started last (or the first one, as for always-on VPN);
     * - after an update, the tunnel that it [interrupted], if it still exists.
     */
    fun decide(
        trigger: Trigger,
        settings: AppSettings,
        tunnels: List<TunnelEntry>,
        vpnAllowed: Boolean,
        interrupted: String? = null,
    ): Decision {
        if (!vpnAllowed) return Decision.Nothing
        val resume = tunnels.firstOrNull { trigger == Trigger.UPDATE && it.id == interrupted }?.id
        if (settings.autoTunnel.enabled) return Decision.AutoTunnel(resume)
        val id = when (trigger) {
            Trigger.BOOT -> if (settings.startOnBoot) systemStartTunnel(settings.lastTunnelId, tunnels) else null
            Trigger.UPDATE -> resume
        }
        return if (id == null) Decision.Nothing else Decision.StartTunnel(id)
    }
}

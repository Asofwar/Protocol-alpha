package io.github.asofwar.protocolalpha.autotunnel

/** What the platform should do on behalf of auto-tunneling. */
sealed interface Action {
    /** Bring up the tunnel with this id, stopping any other tunnel first. */
    data class Start(val tunnelId: String) : Action

    /** Stop the running tunnel. */
    data object Stop : Action

    /**
     * Call [AutoTunnelController.onTimer] at [atMillis] on the same clock as the
     * `now` arguments. Replaces any timer asked for earlier.
     */
    data class ScheduleTimer(val atMillis: Long) : Action

    /** Drop the timer asked for earlier, if any. */
    data object CancelTimer : Action
}

/**
 * Stateful auto-tunneling, in the same sans-IO style as `alpha-core`: it reads no
 * clock and touches no OS API. The platform feeds it events with the current time
 * from a monotonic clock and carries out the returned [Action]s.
 *
 * On top of [decide] it adds:
 * - **manual override:** after the user toggles a tunnel by hand, auto-tunneling
 *   leaves the tunnels alone until the device joins a different network. Losing the
 *   network for a while does not count, and coming back to the same network keeps
 *   the user's choice. When some rule names an access point address, moving to
 *   another access point counts as a different network;
 * - **stop delay:** a trusted Wi-Fi must stay connected for
 *   [AutoTunnelSettings.wifiStopDelayMillis] before the tunnel stops, so flapping
 *   Wi-Fi does not toggle it.
 */
class AutoTunnelController(
    settings: AutoTunnelSettings = AutoTunnelSettings(),
    tunnels: List<TunnelRule> = emptyList(),
) {
    /** Current settings. */
    var settings: AutoTunnelSettings = settings
        private set

    /** Current tunnels in list order. */
    var tunnels: List<TunnelRule> = tunnels
        private set

    /** Connected networks as last reported. */
    var networks: List<Network> = emptyList()
        private set

    /** Id of the tunnel that is up, as last reported or started; null when none. */
    var running: String? = null
        private set

    /** True while a manual toggle holds off auto-tunneling. */
    val overridden: Boolean get() = override != null

    private var override: Override? = null
    private var pendingStop: PendingStop? = null

    /** The network on which the user toggled by hand. */
    private class Override(val identity: NetworkIdentity?)

    /** A stop waiting for the trusted Wi-Fi to stay connected. */
    private class PendingStop(val identity: NetworkIdentity?, val atMillis: Long)

    /** The set of connected networks changed. */
    fun onNetworksChanged(nowMillis: Long, networks: List<Network>): List<Action> {
        this.networks = networks
        val current = override
        if (current != null) {
            val identity = currentIdentity()
            // No network is a pause, not a new network: keep the user's choice.
            if (identity != null && identity != current.identity) override = null
        }
        return evaluate(nowMillis)
    }

    /** Settings or the tunnel list changed. Turning auto-tunneling on drops any override. */
    fun onSettingsChanged(nowMillis: Long, settings: AutoTunnelSettings, tunnels: List<TunnelRule>): List<Action> {
        if (settings.enabled && !this.settings.enabled) override = null
        this.settings = settings
        this.tunnels = tunnels
        return evaluate(nowMillis)
    }

    /**
     * The tunnel backend reports which tunnel is up (null when none), for example
     * after a start failed or the OS revoked the VPN. This is not a manual toggle and
     * does not trigger actions: the next network event decides again.
     */
    fun onTunnelChanged(running: String?) {
        this.running = running
    }

    /** The user started or stopped a tunnel by hand; [running] is the result. */
    fun onManualToggle(running: String?): List<Action> {
        this.running = running
        if (!settings.enabled) return emptyList()
        override = Override(currentIdentity())
        return cancelPendingStop()
    }

    /** A timer asked for with [Action.ScheduleTimer] fired. */
    fun onTimer(nowMillis: Long): List<Action> = evaluate(nowMillis)

    private fun currentIdentity(): NetworkIdentity? {
        val usesBssid = WifiPatternList(settings.trustedWifi, settings.useWildcards).usesBssid ||
            tunnels.any { WifiPatternList(it.wifiEntries, settings.useWildcards).usesBssid }
        return NetworkIdentity.of(activeNetwork(networks, settings.treatUnusableWifiAsMobile), usesBssid)
    }

    private fun evaluate(nowMillis: Long): List<Action> {
        if (override != null) return cancelPendingStop()
        val target = decide(activeNetwork(networks, settings.treatUnusableWifiAsMobile), settings, tunnels)
        return when (target) {
            Target.Keep -> cancelPendingStop()
            is Target.On -> {
                val actions = cancelPendingStop().toMutableList()
                if (running != target.tunnelId) {
                    running = target.tunnelId
                    actions += Action.Start(target.tunnelId)
                }
                actions
            }
            is Target.Off -> stopFor(nowMillis, target.reason)
        }
    }

    private fun stopFor(nowMillis: Long, reason: OffReason): List<Action> {
        if (running == null) return cancelPendingStop()
        val delay = settings.wifiStopDelayMillis
        if (reason != OffReason.TRUSTED_WIFI || delay <= 0) {
            running = null
            return cancelPendingStop() + Action.Stop
        }
        val identity = currentIdentity()
        val pending = pendingStop
        return when {
            pending == null || pending.identity != identity -> {
                // A new trusted network starts its own wait.
                val at = nowMillis + delay
                pendingStop = PendingStop(identity, at)
                listOf(Action.ScheduleTimer(at))
            }
            nowMillis >= pending.atMillis -> {
                pendingStop = null
                running = null
                listOf(Action.Stop)
            }
            else -> emptyList()
        }
    }

    private fun cancelPendingStop(): List<Action> {
        if (pendingStop == null) return emptyList()
        pendingStop = null
        return listOf(Action.CancelTimer)
    }
}

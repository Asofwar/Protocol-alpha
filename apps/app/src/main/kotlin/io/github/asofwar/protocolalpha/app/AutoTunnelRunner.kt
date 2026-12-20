package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.autotunnel.Action
import io.github.asofwar.protocolalpha.autotunnel.AutoTunnelController
import io.github.asofwar.protocolalpha.autotunnel.AutoTunnelSettings
import io.github.asofwar.protocolalpha.autotunnel.Network
import io.github.asofwar.protocolalpha.autotunnel.TunnelRule
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.ui.TunnelEntry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.debounce
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch

/**
 * Id of the tunnel that [state] reports as starting or up, looked up by name
 * in [tunnels] (the backend knows only names); null when none is.
 */
internal fun runningTunnelId(state: TunnelState, tunnels: List<TunnelEntry>): String? {
    val name = when (state) {
        is TunnelState.Connecting -> state.name
        is TunnelState.Up -> state.name
        TunnelState.Down, is TunnelState.Error -> return null
    }
    return tunnels.firstOrNull { it.name == name }?.id
}

/**
 * Runs the `:autotunnel` engine ([AutoTunnelController]) on live inputs: it
 * turns flows of networks, settings, the running tunnel and manual toggles
 * into events, one at a time, and carries out the engine's actions.
 *
 * Plain Kotlin, so the same code runs in the auto-tunnel service and in JVM
 * tests with virtual time. It adds what the engine leaves to the platform:
 * - **debouncing:** Android reports a new network in several callbacks
 *   (capabilities, validation, the Wi-Fi name), so a network list counts
 *   only once it has been stable for [debounceMillis];
 * - **the first decision waits for the networks:** settings alone, before the
 *   first network list, would look like "no network" and could stop a tunnel;
 * - **timers:** [Action.ScheduleTimer] becomes a coroutine that fires once
 *   [clock] has reached the time, even if `delay` measured a different clock;
 * - **failed starts:** when [Actions.start] cannot start a tunnel, the engine
 *   learns that none runs, so the next event tries again.
 */
internal class AutoTunnelRunner(
    /** Monotonic milliseconds, the engine's clock (`SystemClock.elapsedRealtime`). */
    private val clock: () -> Long,
    private val actions: Actions,
    private val debounceMillis: Long = NETWORK_DEBOUNCE_MILLIS,
) {
    /** What auto-tunneling does to the tunnels. */
    interface Actions {
        /** Starts tunnel [tunnelId], replacing a running one; false when it could not. */
        suspend fun start(tunnelId: String): Boolean

        /** Stops the running tunnel. */
        suspend fun stop()
    }

    /** The engine's view of the settings and tunnels. */
    data class Config(val settings: AutoTunnelSettings, val tunnels: List<TunnelRule>)

    /** The engine, for tests. */
    internal val controller = AutoTunnelController()

    private sealed interface Event {
        data class Networks(val networks: List<Network>) : Event
        data class Settings(val config: Config) : Event
        data class Running(val tunnelId: String?) : Event
        data class Manual(val tunnelId: String?) : Event
        data class Timer(val generation: Long) : Event
    }

    // State of run(); touched only by its event loop.
    private var networksKnown = false
    private var pendingConfig: Config? = null
    private var pendingManual: Event.Manual? = null
    private var timer: Job? = null
    private var timerGeneration = 0L

    /**
     * Follows the inputs until cancelled. [manualToggles] carries the id of
     * the tunnel the user started by hand, or null after a manual stop.
     */
    @OptIn(FlowPreview::class)
    suspend fun run(
        networks: Flow<List<Network>>,
        config: Flow<Config>,
        running: Flow<String?>,
        manualToggles: Flow<String?>,
    ) {
        coroutineScope {
            val events = Channel<Event>(Channel.UNLIMITED)
            // The running tunnel first: decisions need to know what runs.
            launch { running.distinctUntilChanged().collect { events.send(Event.Running(it)) } }
            launch { config.distinctUntilChanged().collect { events.send(Event.Settings(it)) } }
            launch { manualToggles.collect { events.send(Event.Manual(it)) } }
            launch {
                networks.debounce(debounceMillis).distinctUntilChanged().collect { events.send(Event.Networks(it)) }
            }
            for (event in events) {
                for (action in handle(event)) perform(this, action, events)
            }
        }
    }

    private fun handle(event: Event): List<Action> {
        val now = clock()
        return when (event) {
            is Event.Networks -> if (networksKnown) {
                controller.onNetworksChanged(now, event.networks)
            } else {
                firstNetworks(now, event.networks)
            }
            is Event.Settings -> if (networksKnown) {
                controller.onSettingsChanged(now, event.config.settings, event.config.tunnels)
            } else {
                pendingConfig = event.config
                emptyList()
            }
            is Event.Running -> {
                controller.onTunnelChanged(event.tunnelId)
                emptyList()
            }
            is Event.Manual -> if (networksKnown) {
                controller.onManualToggle(event.tunnelId)
            } else {
                pendingManual = event
                emptyList()
            }
            // A timer cancelled or replaced after it fired is stale.
            is Event.Timer -> if (event.generation == timerGeneration && timer != null) {
                timer = null
                controller.onTimer(now)
            } else {
                emptyList()
            }
        }
    }

    /** The first network list: settings and a manual toggle that waited for it apply now. */
    private fun firstNetworks(now: Long, networks: List<Network>): List<Action> {
        networksKnown = true
        var actions = controller.onNetworksChanged(now, networks)
        pendingConfig?.let { actions = actions + controller.onSettingsChanged(now, it.settings, it.tunnels) }
        pendingConfig = null
        val manual = pendingManual ?: return actions
        pendingManual = null
        // The user's choice wins over what the rules would have done meanwhile;
        // the engine's state follows the toggle, so their actions are dropped.
        return controller.onManualToggle(manual.tunnelId)
    }

    private suspend fun perform(scope: CoroutineScope, action: Action, events: Channel<Event>) {
        when (action) {
            is Action.Start -> if (!actions.start(action.tunnelId)) controller.onTunnelChanged(null)
            Action.Stop -> actions.stop()
            is Action.ScheduleTimer -> {
                timer?.cancel()
                val generation = ++timerGeneration
                val at = action.atMillis
                timer = scope.launch {
                    var left = at - clock()
                    while (left > 0) {
                        delay(left)
                        left = at - clock()
                    }
                    events.send(Event.Timer(generation))
                }
            }
            Action.CancelTimer -> {
                timer?.cancel()
                timer = null
                timerGeneration++
            }
        }
    }

    companion object {
        /**
         * How long the network list must stay the same before it counts. A new
         * Wi-Fi is reported unvalidated first and validated about a second
         * later; WG Tunnel settles for half a second.
         */
        const val NETWORK_DEBOUNCE_MILLIS: Long = 1_000
    }
}

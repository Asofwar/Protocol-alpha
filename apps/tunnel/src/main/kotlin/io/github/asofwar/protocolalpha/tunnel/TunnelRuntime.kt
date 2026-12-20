package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext

/**
 * Tunnel state shared by [AndroidTunnelBackend] and [AlphaVpnService] in one
 * process. Only one tunnel runs at a time (one VPN per user on Android).
 */
internal object TunnelRuntime {
    /** What the UI sees through [AndroidTunnelBackend.state]. */
    val state: MutableStateFlow<TunnelState> = MutableStateFlow(TunnelState.Down)

    /** The profile on its way from [AndroidTunnelBackend.start] to the service. */
    val profiles: ProfileHolder = ProfileHolder()

    /** Handle of the running tunnel for its counters; `0` when there is none. */
    @Volatile
    var handle: Long = 0L

    /** The service between its `onCreate` and `onDestroy`. */
    @Volatile
    var service: AlphaVpnService? = null

    /**
     * Runs starts, stops and state changes one at a time and off the main
     * thread: they block on JNI (`startTunnel`, `stopTunnel`).
     */
    val controlDispatcher: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(1)

    // A failure nobody expected must not crash the app from a background
    // thread; it ends the tunnel state instead. No message: it may hold anything.
    private val lastResort = CoroutineExceptionHandler { _, _ ->
        state.value = TunnelState.Error(null, TunnelEvent.UNKNOWN_ERROR)
    }

    /** Scope of the work on [controlDispatcher]. */
    val control: CoroutineScope = CoroutineScope(SupervisorJob() + controlDispatcher + lastResort)

    /** Scope of the event loops, which block in `nextEvent`. */
    val events: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + lastResort)

    /** Stops the tunnel and returns once the state is [TunnelState.Down]. */
    suspend fun stop() {
        withContext(controlDispatcher) {
            profiles.clear()
            val running = service
            if (running != null) running.stopByApp() else state.value = TunnelState.Down
        }
    }
}

package io.github.asofwar.protocolalpha.desktop

import io.github.asofwar.protocolalpha.tunnel.api.JournalException
import io.github.asofwar.protocolalpha.tunnel.api.JournalPage
import io.github.asofwar.protocolalpha.tunnel.api.JournalSource
import io.github.asofwar.protocolalpha.tunnel.api.ProfileError
import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TunnelBackend
import io.github.asofwar.protocolalpha.tunnel.api.TunnelProfile
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import io.github.asofwar.protocolalpha.tunnel.api.TunnelStats
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.IOException

/**
 * [TunnelBackend] over `alpha service`: the service runs the tunnel with
 * administrator rights, this backend asks it to (`up`, `down`) and mirrors its
 * state events. The profile goes as TOML built by the service itself
 * (`profile_build`), so it is checked by the same rules as `alpha check-config`
 * and never passes through a String here.
 *
 * [control] carries `up`, `down` and the state events; [data] the quick calls
 * (`profile_build`, `status` for the counters), so neither waits behind a slow
 * stop of the previous tunnel.
 */
class ServiceTunnelBackend(
    private val control: ServiceConnection,
    private val data: ServiceConnection,
    private val codec: ServiceProfileCodec,
    scope: CoroutineScope,
    private val statsPollMillis: Long = 1_000,
) : TunnelBackend, JournalSource {
    private val stateFlow = MutableStateFlow<TunnelState>(TunnelState.Down)

    @Volatile
    private var lastStats = TunnelStats.EMPTY

    override val state: StateFlow<TunnelState> = stateFlow.asStateFlow()

    init {
        // Consume both initial snapshots before the first command can report an
        // error. An unavailable service takes precedence over its cached state.
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            control.events.collect { event -> stateOf(event)?.let { stateFlow.value = it } }
        }
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            control.status.collect { status ->
                // The tunnel may still run in the service, or may have died
                // with it: say neither, say that the service is gone.
                if (status is ServiceStatus.Unavailable) {
                    stateFlow.value = TunnelState.Error(null, DesktopStrings.unavailable(status.reason))
                    lastStats = TunnelStats.EMPTY
                }
            }
        }
        scope.launch { pollStats() }
    }

    override suspend fun start(profile: TunnelProfile) {
        val toml = try {
            codec.buildProfile(profile)
        } catch (e: ProfileError) {
            stateFlow.value = TunnelState.Error(profile.name, e.message ?: DesktopStrings.FAILED)
            return
        } catch (e: IOException) {
            stateFlow.value = TunnelState.Error(profile.name, messageOf(e))
            return
        }
        try {
            control.call(
                "up",
                params = mapOf("name" to JsonPrimitive(profile.name)),
                secrets = mapOf("profile_b64" to toml),
            ).close()
            // The service switched to `connecting` before it answered; the
            // state event is on its way and moves [state] on.
        } catch (e: IOException) {
            stateFlow.value = TunnelState.Error(profile.name, messageOf(e))
        } finally {
            toml.fill(0)
        }
    }

    override suspend fun stop() {
        try {
            control.call("down").close()
            stateFlow.value = TunnelState.Down
            lastStats = TunnelStats.EMPTY
        } catch (e: IOException) {
            val name = when (val current = stateFlow.value) {
                TunnelState.Down -> null
                is TunnelState.Connecting -> current.name
                is TunnelState.Up -> current.name
                is TunnelState.Error -> current.name
            }
            stateFlow.value = TunnelState.Error(name, messageOf(e))
        }
    }

    /** The counters of the last poll; the screens ask every second on the UI thread. */
    override fun stats(): TunnelStats = lastStats

    override suspend fun readJournal(after: Long): JournalPage {
        val text = callJournal("journal", mapOf("after" to JsonPrimitive(after)))
        return JournalPage.parse(text) ?: throw JournalException(DesktopStrings.FAILED)
    }

    override suspend fun clearJournal() {
        callJournal("journal_clear")
    }

    private suspend fun callJournal(method: String, params: Map<String, JsonPrimitive> = emptyMap()): String = try {
        data.call(method, params).use { it.result.toString() }
    } catch (e: ServiceCallException) {
        val old = e.message == ServiceProtocol.UNKNOWN_METHOD
        throw JournalException(if (old) DesktopStrings.OLD_SERVICE else messageOf(e))
    } catch (e: IOException) {
        throw JournalException(messageOf(e))
    }

    private suspend fun pollStats() {
        while (true) {
            val current = stateFlow.value
            lastStats = if (current is TunnelState.Up || current is TunnelState.Connecting) {
                try {
                    data.call("status").use { answer -> statsOf(answer.result!!["stats"] as? JsonObject) }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    TunnelStats.EMPTY
                }
            } else {
                TunnelStats.EMPTY
            }
            delay(statsPollMillis)
        }
    }

    private fun messageOf(e: IOException): String = when (e) {
        is ServiceUnavailableException -> DesktopStrings.unavailable(e.reason)
        // The service's errors name a state or a field, never a key.
        is ServiceCallException -> e.message ?: DesktopStrings.FAILED
        else -> DesktopStrings.FAILED
    }

    internal companion object {
        /** The tunnel state in a `state` event or a `status` answer; null for one this app does not know. */
        fun stateOf(json: JsonObject): TunnelState? {
            val name = json.stringOrNull("name")
            return when (json.stringOrNull("state")) {
                "down" -> TunnelState.Down
                "connecting" -> name?.let { TunnelState.Connecting(it) }
                "up" -> {
                    val transport = transportOf(json.stringOrNull("transport")) ?: return null
                    name?.let { TunnelState.Up(it, transport, dnsApplied = !json.isFalse("dns_applied")) }
                }
                "error" -> TunnelState.Error(name, json.stringOrNull("message") ?: DesktopStrings.FAILED)
                else -> null
            }
        }

        /** The counters of a `status` answer. */
        fun statsOf(json: JsonObject?): TunnelStats {
            if (json == null) return TunnelStats.EMPTY
            fun long(key: String) = (json[key] as? JsonPrimitive)?.takeUnless { it.isString }?.longOrNull
            return TunnelStats(
                rxBytes = long("rx_bytes") ?: 0,
                txBytes = long("tx_bytes") ?: 0,
                lastHandshakeMs = long("last_handshake_ms"),
                transport = transportOf(json.stringOrNull("transport")),
                endpoint = json.stringOrNull("endpoint"),
            )
        }

        private fun transportOf(name: String?): Transport? = when (name) {
            "udp" -> Transport.UDP
            "https" -> Transport.HTTPS
            else -> null
        }
    }
}

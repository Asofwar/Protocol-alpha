package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState

/**
 * One event of a running tunnel, as `NativeBridge.nextEvent` reports it
 * (`TunnelEvent` of `alpha_cli::client`).
 */
internal sealed interface TunnelEvent {
    /** No session with the server yet, or the session was lost. */
    data object Connecting : TunnelEvent

    /** A session with the server is established on [transport]. */
    data class Up(val transport: Transport) : TunnelEvent

    /** The session moved from [from] to [to] (SPEC.md §12.8). */
    data class TransportChanged(val from: Transport?, val to: Transport) : TunnelEvent

    /** The handshake in progress sent Init number [attempt] without an answer yet. */
    data class HandshakeRetry(val attempt: Long) : TunnelEvent

    /**
     * The tunnel stopped; the last event of a tunnel. [error] is safe to show,
     * `null` after a requested stop.
     */
    data class Stopped(val error: String?) : TunnelEvent

    companion object {
        /** Shown when the core reports a failure without a usable message. */
        const val UNKNOWN_ERROR: String = "the tunnel stopped because of an error"

        /**
         * Parses one event; `null` for malformed JSON or a type this version
         * does not know, which the caller skips.
         */
        fun parse(json: String): TunnelEvent? =
            try {
                parseOrThrow(json)
            } catch (e: JsonShapeException) {
                null
            }

        private fun parseOrThrow(json: String): TunnelEvent? {
            val event = parseJsonObject(json)
            return when (event.fieldString("type")) {
                "connecting" -> Connecting
                "up" -> Up(event.fieldTransport("transport"))
                "transport_changed" ->
                    TransportChanged(event.fieldTransportOrNull("from"), event.fieldTransport("to"))
                "handshake_retry" -> HandshakeRetry(event.fieldLong("attempt"))
                // A stop is never dropped: losing it would leave the UI on a
                // dead tunnel. A message of the wrong type becomes a generic one.
                "stopped" -> Stopped(
                    when (val error = event.fieldValue("error")) {
                        null -> null
                        is String -> error.ifBlank { UNKNOWN_ERROR }
                        else -> UNKNOWN_ERROR
                    },
                )
                else -> null
            }
        }
    }
}

/** The state of the tunnel [name] after [event]. */
internal fun TunnelState.after(event: TunnelEvent, name: String): TunnelState = when (event) {
    TunnelEvent.Connecting -> TunnelState.Connecting(name)
    is TunnelEvent.Up -> TunnelState.Up(name, event.transport)
    // Before the first session a transport switch is not visible in the state.
    is TunnelEvent.TransportChanged -> if (this is TunnelState.Up) TunnelState.Up(name, event.to) else this
    is TunnelEvent.HandshakeRetry -> this
    is TunnelEvent.Stopped -> event.error?.let { TunnelState.Error(name, it) } ?: TunnelState.Down
}

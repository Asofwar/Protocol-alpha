package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.TunnelStats

/** Counters of `NativeBridge.tunnelStats` (`TunnelStats` of `alpha_cli::client`). */
internal object StatsJson {
    /**
     * Parses the counters; `null` for malformed JSON. Fields this version
     * does not know are ignored: counters are only shown, never written back.
     */
    fun parse(json: String): TunnelStats? =
        try {
            val stats = parseJsonObject(json)
            val rx = stats.fieldLong("rx_bytes")
            val tx = stats.fieldLong("tx_bytes")
            if (rx < 0 || tx < 0) {
                null
            } else {
                TunnelStats(
                    rxBytes = rx,
                    txBytes = tx,
                    lastHandshakeMs = stats.fieldLongOrNull("last_handshake_ms"),
                    transport = stats.fieldTransportOrNull("transport"),
                    endpoint = stats.fieldStringOrNull("endpoint"),
                )
            }
        } catch (e: JsonShapeException) {
            null
        }
}

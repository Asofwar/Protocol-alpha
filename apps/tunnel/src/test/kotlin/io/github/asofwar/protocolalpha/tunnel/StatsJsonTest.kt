package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TunnelStats
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class StatsJsonTest {
    @Test
    fun parsesFullCounters() {
        val json = """
            {"rx_bytes":5000000000,"tx_bytes":1234,"last_handshake_ms":1766150000000,
             "transport":"https","endpoint":"198.51.100.7:443"}
        """.trimIndent()
        assertEquals(
            TunnelStats(5_000_000_000, 1234, 1_766_150_000_000, Transport.HTTPS, "198.51.100.7:443"),
            StatsJson.parse(json),
        )
    }

    @Test
    fun parsesCountersWithoutSession() {
        val json = """{"rx_bytes":0,"tx_bytes":0,"last_handshake_ms":null,"transport":null,"endpoint":null}"""
        assertEquals(TunnelStats.EMPTY, StatsJson.parse(json))
        assertEquals(TunnelStats.EMPTY, StatsJson.parse("""{"rx_bytes":0,"tx_bytes":0}"""))
    }

    @Test
    fun ignoresFieldsItDoesNotKnow() {
        val json = """{"rx_bytes":1,"tx_bytes":2,"transport":"udp","handshakes":9}"""
        assertEquals(TunnelStats(1, 2, null, Transport.UDP, null), StatsJson.parse(json))
    }

    @Test
    fun rejectsMalformedCounters() {
        assertNull(StatsJson.parse(""))
        assertNull(StatsJson.parse("[1,2]"))
        assertNull(StatsJson.parse("""{"tx_bytes":2}"""))
        assertNull(StatsJson.parse("""{"rx_bytes":"1","tx_bytes":2}"""))
        assertNull(StatsJson.parse("""{"rx_bytes":1.5,"tx_bytes":2}"""))
        assertNull(StatsJson.parse("""{"rx_bytes":-1,"tx_bytes":2}"""))
        assertNull(StatsJson.parse("""{"rx_bytes":99999999999999999999,"tx_bytes":2}"""))
        assertNull(StatsJson.parse("""{"rx_bytes":1,"tx_bytes":2,"transport":"quic"}"""))
        assertNull(StatsJson.parse("""{"rx_bytes":1,"tx_bytes":2,"endpoint":443}"""))
    }
}

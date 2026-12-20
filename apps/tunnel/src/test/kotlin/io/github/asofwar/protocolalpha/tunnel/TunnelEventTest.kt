package io.github.asofwar.protocolalpha.tunnel

import io.github.asofwar.protocolalpha.tunnel.api.Transport
import io.github.asofwar.protocolalpha.tunnel.api.TunnelState
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class TunnelEventTest {
    @Test
    fun parsesEveryEventOfTheContract() {
        assertEquals(TunnelEvent.Connecting, TunnelEvent.parse("""{"type":"connecting"}"""))
        assertEquals(TunnelEvent.Up(Transport.UDP), TunnelEvent.parse("""{"type":"up","transport":"udp"}"""))
        assertEquals(
            TunnelEvent.TransportChanged(Transport.UDP, Transport.HTTPS),
            TunnelEvent.parse("""{"type":"transport_changed","from":"udp","to":"https"}"""),
        )
        assertEquals(
            TunnelEvent.HandshakeRetry(3),
            TunnelEvent.parse("""{"type":"handshake_retry","attempt":3}"""),
        )
        assertEquals(TunnelEvent.Stopped(null), TunnelEvent.parse("""{"type":"stopped","error":null}"""))
        assertEquals(
            TunnelEvent.Stopped("server unreachable"),
            TunnelEvent.parse("""{"type":"stopped","error":"server unreachable"}"""),
        )
    }

    @Test
    fun skipsUnknownAndMalformedEvents() {
        assertNull(TunnelEvent.parse("""{"type":"rekeyed"}"""))
        assertNull(TunnelEvent.parse("""{"kind":"up"}"""))
        assertNull(TunnelEvent.parse("""{"type":7}"""))
        assertNull(TunnelEvent.parse("""{"type":"up""""))
        assertNull(TunnelEvent.parse("""["up"]"""))
        assertNull(TunnelEvent.parse(""))
    }

    @Test
    fun skipsEventsWithMissingOrUnknownFields() {
        assertNull(TunnelEvent.parse("""{"type":"up"}"""))
        assertNull(TunnelEvent.parse("""{"type":"up","transport":"quic"}"""))
        assertNull(TunnelEvent.parse("""{"type":"up","transport":null}"""))
        assertNull(TunnelEvent.parse("""{"type":"transport_changed","from":"udp"}"""))
        assertNull(TunnelEvent.parse("""{"type":"handshake_retry"}"""))
        assertNull(TunnelEvent.parse("""{"type":"handshake_retry","attempt":"3"}"""))
        assertNull(TunnelEvent.parse("""{"type":"handshake_retry","attempt":1.5}"""))
    }

    @Test
    fun neverDropsAStop() {
        assertEquals(TunnelEvent.Stopped(null), TunnelEvent.parse("""{"type":"stopped"}"""))
        assertEquals(
            TunnelEvent.Stopped(TunnelEvent.UNKNOWN_ERROR),
            TunnelEvent.parse("""{"type":"stopped","error":42}"""),
        )
        assertEquals(
            TunnelEvent.Stopped(TunnelEvent.UNKNOWN_ERROR),
            TunnelEvent.parse("""{"type":"stopped","error":"  "}"""),
        )
    }

    @Test
    fun mapsEventsToStates() {
        val name = "home"
        val connecting = TunnelState.Connecting(name)
        val upUdp = TunnelState.Up(name, Transport.UDP)
        assertEquals(connecting, TunnelState.Down.after(TunnelEvent.Connecting, name))
        assertEquals(upUdp, connecting.after(TunnelEvent.Up(Transport.UDP), name))
        // The session was lost.
        assertEquals(connecting, upUdp.after(TunnelEvent.Connecting, name))
        assertEquals(
            TunnelState.Up(name, Transport.HTTPS),
            upUdp.after(TunnelEvent.TransportChanged(Transport.UDP, Transport.HTTPS), name),
        )
        // Before the first session a switch is not visible.
        assertEquals(
            connecting,
            connecting.after(TunnelEvent.TransportChanged(Transport.UDP, Transport.HTTPS), name),
        )
        assertEquals(connecting, connecting.after(TunnelEvent.HandshakeRetry(2), name))
        assertEquals(upUdp, upUdp.after(TunnelEvent.HandshakeRetry(2), name))
        assertEquals(TunnelState.Down, upUdp.after(TunnelEvent.Stopped(null), name))
        assertEquals(
            TunnelState.Error(name, "server unreachable"),
            connecting.after(TunnelEvent.Stopped("server unreachable"), name),
        )
    }

    @Test
    fun followsATunnelThroughItsLife() {
        val events = listOf(
            """{"type":"connecting"}""",
            """{"type":"handshake_retry","attempt":2}""",
            """{"type":"up","transport":"udp"}""",
            """{"type":"something_new","value":1}""",
            """{"type":"transport_changed","from":"udp","to":"https"}""",
            """{"type":"stopped","error":"UDP and HTTPS both failed"}""",
        )
        val states = events.runningFold<String, TunnelState>(TunnelState.Down) { state, json ->
            TunnelEvent.parse(json)?.let { state.after(it, "home") } ?: state
        }
        assertEquals(
            listOf(
                TunnelState.Down,
                TunnelState.Connecting("home"),
                TunnelState.Connecting("home"),
                TunnelState.Up("home", Transport.UDP),
                TunnelState.Up("home", Transport.UDP),
                TunnelState.Up("home", Transport.HTTPS),
                TunnelState.Error("home", "UDP and HTTPS both failed"),
            ),
            states,
        )
    }
}

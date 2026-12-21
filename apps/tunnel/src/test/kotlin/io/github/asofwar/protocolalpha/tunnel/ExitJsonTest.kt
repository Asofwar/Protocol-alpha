package io.github.asofwar.protocolalpha.tunnel

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class ExitJsonTest {
    private val ok = """{"ip":"2001:db8::5","country":"SE","tcp_ms":42}"""

    @Test
    fun strictResults() {
        val exit = assertNotNull(ExitJson.parse(ok, true))
        assertEquals(42L, exit.tcpMs)
        assertEquals("Швеция", exit.country)
        assertEquals("2001:db8::5", exit.ip)
        assertNotNull(ExitJson.parse(ok.replace("2001:db8::5", "203.0.113.7"), false))
        assertNull(ExitJson.parse(ok, false))
        for (bad in listOf(
            "{}", "broken", ok.dropLast(1), ok.replace("42", "-1"), ok.replace("42", "10001"),
            ok.replace("42", "1.2"), ok.replace("SE", "sek"), ok.replace("2001:db8::5", "a.test"),
            ok.replace("2001:db8::5", "::1"), ok.replace("42", "42,\"extra\":1"),
        )) assertNull(ExitJson.parse(bad, true))
    }

    @Test
    fun aReconnectedOrDifferentProfileGetsNoPreviousResult() {
        var handle = 4L
        var running: String? = "Work"
        fun check(block: () -> Unit) = ExitJson.check("Work", true, { handle }, { running }) { id, family ->
            assertEquals(4L, id)
            assertEquals(6, family)
            block()
            ok
        }
        assertNotNull(check {})
        assertNull(check { handle = 5L })
        handle = 4L
        assertNull(check { running = "Home" })
        assertNull(check { error("wrong profile") })
        running = "Work"
        handle = 0
        assertNull(check { error("no tunnel") })
    }
}

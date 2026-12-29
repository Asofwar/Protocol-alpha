package io.github.asofwar.protocolalpha.ui

import io.github.asofwar.protocolalpha.tunnel.api.JournalEntry
import io.github.asofwar.protocolalpha.tunnel.api.JournalLevel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class JournalTextTest {
    private fun entry(code: String, vararg values: Pair<String, String>, count: Long = 1, lastMs: Long = 1_000) =
        JournalEntry(1, 1_000, lastMs, count, JournalLevel.INFO, "Дом", code, mapOf(*values))

    @Test
    fun everyCodeOfTheCoreHasWords() {
        // The codes in docs/desktop-service.md.
        val codes = listOf(
            "service_started", "service_stopped", "start", "connecting", "no_answer", "connected", "moved", "lost",
            "offline", "network_changed", "https_on", "https_connected", "https_failed", "https_lost",
            "https_no_address", "dns_not_applied", "send_failed", "failed", "retry", "stopped",
        )
        for (code in codes) {
            val title = journalLine(entry(code)).title
            assertEquals(code, diagnosticRows(listOf(entry(code))).single().tag)
            assertTrue(title != code && title.any { it in 'а'..'я' }, "$code: $title")
        }
        val reasons = listOf("host", "dns", "timeout", "tcp", "certificate", "tls", "status", "no_http2", "protocol")
        val titles = reasons.map { journalLine(entry("https_failed", "reason" to it)).title }
        assertEquals(reasons.size, titles.toSet().size, "each reason reads differently")
    }

    @Test
    fun eventsInWords() {
        assertEquals(
            JournalLine("Подключено по UDP", listOf("203.0.113.10:51820")),
            journalLine(entry("connected", "transport" to "udp", "server" to "203.0.113.10:51820")),
        )
        assertEquals(
            JournalLine("Ищем сервер", listOf("UDP: 203.0.113.10:51820", "HTTPS: vpn.example.com:443")),
            journalLine(entry("connecting", "udp" to "203.0.113.10:51820", "https" to "vpn.example.com:443")),
        )
        assertEquals("Перешли с UDP на HTTPS", journalLine(entry("moved", "from" to "udp", "to" to "https")).title)
        assertEquals("Следующая попытка через 30 с", journalLine(entry("retry", "delay_secs" to "30")).title)
        assertEquals("Туннель включён системой", journalLine(entry("start", "restored" to "true")).title)
        assertEquals("Туннель включён", journalLine(entry("start", "restored" to "false")).title)
        val refused = journalLine(entry("https_failed", "reason" to "tcp", "detail" to "Connection refused (os error 111)"))
        val cause = "Сервер выключен, порт закрыт или до сервера нет сети."
        assertEquals(
            JournalLine("HTTPS: не удалось соединиться с сервером", listOf(cause, "Connection refused (os error 111)")),
            refused,
        )
        assertTrue("404" in journalLine(entry("https_failed", "reason" to "status", "status" to "404")).title)
    }

    @Test
    fun negativeAnUnknownCodeIsShownAsItIs() {
        assertEquals(
            JournalLine("from_the_future", listOf("a: 1, b: 2")),
            journalLine(entry("from_the_future", "a" to "1", "b" to "2")),
        )
        assertEquals(JournalLine("from_the_future"), journalLine(entry("from_the_future")))
    }

    @Test
    fun repeatsAreCounted() {
        assertNull(journalRepeats(entry("no_answer")))
        val text = journalRepeats(entry("no_answer", count = 12, lastMs = 61_000))
        assertTrue(text!!.startsWith("Всего раз: 12, последний "), text)
    }

    @Test
    fun theTextForWhoeverHelps() {
        val lines = journalText(
            listOf(
                entry("no_answer", "transport" to "udp", "server" to "203.0.113.10:51820", count = 3, lastMs = 5_000),
                entry("stopped").copy(tunnel = null),
            ),
            "0.1.1",
        ).trimEnd().lines()
        assertEquals("Protocol Alpha 0.1.1, журнал подключений", lines[0])
        assertTrue("[Дом] Сервер не отвечает по UDP. 203.0.113.10:51820. " in lines[1], lines[1])
        assertTrue("(Всего раз: 3" in lines[1] && lines[1].endsWith("{no_answer}"), lines[1])
        assertTrue(lines[2].endsWith("  Туннель выключен {stopped}"), lines[2])
        assertEquals(3, lines.size)
    }
}

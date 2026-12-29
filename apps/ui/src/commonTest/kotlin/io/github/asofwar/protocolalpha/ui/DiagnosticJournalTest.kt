package io.github.asofwar.protocolalpha.ui

import io.github.asofwar.protocolalpha.tunnel.api.JournalEntry
import io.github.asofwar.protocolalpha.tunnel.api.JournalLevel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DiagnosticJournalTest {
    private fun event(
        time: Long,
        code: String,
        vararg data: Pair<String, String>,
        name: String? = "Мой дом",
        level: JournalLevel = JournalLevel.INFO,
    ) = JournalEntry(time, time, time, 1, level, name, code, mapOf(*data))

    @Test
    fun aCutShowsTheObservedCauseAndTheScheduledWait() {
        val cut = event(
            123, "https_lost", "framing" to "h2", "reason" to "write_timeout", "retry_ms" to "2000",
            "server" to "host.example:443", level = JournalLevel.WARN,
        )
        val line = journalLine(cut)
        assertTrue(line.title.contains("отправ"), line.title)
        assertTrue(line.details.contains("host.example:443"))
        assertTrue(line.details.any { "HTTP/2" in it })
        assertTrue(line.details.any { "2 с" in it })
        val old = journalLine(event(0, "https_lost", "server" to "old.example"))
        assertEquals(JournalLine("Соединение HTTPS оборвалось", listOf("old.example")), old)
    }

    @Test
    fun androidStopReasonsAreVisibleWithoutTheProfileName() {
        val rows = diagnosticRows(
            listOf(
                event(1, "stopped", "reason" to "permission_revoked", level = JournalLevel.WARN),
                event(2, "stopped", "reason" to "service_destroyed", level = JournalLevel.WARN),
                event(3, "stopped", "reason" to "replaced"),
                event(4, "stopped", "reason" to "requested"),
                event(5, "stopped", "reason" to "private detail"),
                event(6, "stopped"),
            ),
        )
        assertEquals(listOf("stopped.permission_revoked", "stopped.service_destroyed"),
            rows.filtered("", problemsOnly = true).map { it.tag })
        assertEquals("Android отозвал разрешение на подключение", rows[0].line.title)
        assertEquals("Служба Android завершилась при работающем туннеле", rows[1].line.title)
        assertEquals("stopped.replaced", rows[2].tag)
        assertEquals("stopped.requested", rows[3].tag)
        assertTrue(rows[2].line.title != rows[3].line.title)
        assertEquals(rows[4].line.title, rows[5].line.title)
        assertEquals("Туннель выключен", rows[5].line.title)
        val report = diagnosticText(rows, "test")
        assertFalse("private" in report || "Мой дом" in report)
    }

    @Test
    fun aReportSharesOnlyRecognizedFactsAndKeepsTheTwoProfilesApart() {
        val rows = diagnosticRows(
            listOf(
                event(1, "connecting", "https" to "secret.example:443"),
                event(2, "https_failed", "reason" to "status", "status" to "503", "detail" to "/private"),
                event(3, "https_lost", "server" to "192.0.2.1:8443", "reason" to "invalid_record",
                    "framing" to "h2", "retry_ms" to "2000", level = JournalLevel.WARN),
                event(4, "connected", "transport" to "udp", name = "Резерв"),
                event(5, "failed", "error" to "secret token", name = "Резерв", level = JournalLevel.ERROR),
                event(6, "https_connected", "framing" to "websocket"),
                event(7, "future-secret", "newValue" to "private value"),
                event(8, "retry", "delay_secs" to "1\nPRIVATE"),
                event(9, "https_failed", "status" to "private", "reason" to "private"),
                event(10, "moved", "from" to "secret", "to" to "https"),
            ),
        )
        val report = diagnosticText(rows, "0.1.3")
        for (secret in listOf("Мой дом", "Резерв", "192.0.2", "secret", "private", "example")) {
            assertFalse(report.contains(secret, ignoreCase = true), report)
        }
        for (fact in listOf("0.1.3", "Профиль 1", "Профиль 2", "503", "WARN", "ERROR", "HTTP/2", "invalid_record", ".003")) {
            assertTrue(fact in report, report)
        }
        assertEquals(listOf(3L, 5L), rows.filtered("", true).map { it.seq })
        assertEquals(3L, rows.filtered("  InVaLid  ", false).single().seq)
        assertEquals(6L, rows.filtered("WebSocket", false).single().seq)
        assertTrue(rows.filtered("WebSocket", true).isEmpty())
        assertTrue("снова" in rows[5].line.title)
        assertFalse("снова" in rows[3].line.title)
        assertTrue(rows[3].line.title.contains("UDP"))
    }

    @Test
    fun aCertificateFailureShowsOnlyItsKnownCause() {
        fun failure(issue: String, reason: String = "certificate") = event(
            1, "https_failed", "reason" to reason, "certificate_issue" to issue,
            "detail" to "invalid peer certificate: private.example",
        )
        val cases = mapOf(
            "unknown_issuer" to "Издатель сертификата неизвестен",
            "expired" to "Срок действия сертификата истёк",
            "not_yet_valid" to "Срок действия сертификата ещё не наступил",
            "name_mismatch" to "Сертификат выдан для другого адреса",
            "revoked" to "Сертификат отозван",
        )
        for ((issue, message) in cases) {
            val row = diagnosticRows(listOf(failure(issue))).single()
            assertEquals("https_failed.certificate.$issue", row.tag)
            assertTrue(message in row.text())
            assertFalse("private" in row.text())
        }
        val unknown = diagnosticRows(listOf(failure("private.example"))).single()
        assertEquals("https_failed.certificate", unknown.tag)
        assertFalse("private" in unknown.text())
        assertFalse("unknown_issuer" in diagnosticRows(listOf(failure("unknown_issuer", "tcp"))).single().text())
    }

    @Test
    fun aSystemMessageCanExplainTheFailureWithoutSharingItsContents() {
        val rows = diagnosticRows(
            listOf(
                event(1, "https_failed", "reason" to "tcp", "detail" to "Connection refused (os error 111)"),
                event(2, "send_failed", "error" to "Network is unreachable (os error 101)"),
                event(3, "failed", "error" to "Permission denied (os error 13)"),
            ),
        )
        val report = diagnosticText(rows, "0.1.3")
        assertFalse("os error" in report)
        for (meaning in listOf("отклонено", "Сеть недоступна", "доступе")) {
            assertTrue(meaning in report, report)
        }
    }

    @Test
    fun missingRepliesCanPrecedeSessionExpiryByMinutes() {
        val warning = event(1000, "no_answer", "transport" to "udp").copy(count = 2, lastMs = 104000)
        val lost = event(157994, "lost", "transport" to "udp")
        val up = event(164995, "connected", "transport" to "udp")
        val rows = diagnosticRows(listOf(warning, lost, up))
        val details = rows.last().line.details
        assertTrue("С первого сообщения «Сервер не отвечает» — 2 мин 43,995 с" in details, details.toString())
        assertTrue("Без активной сессии — 7,001 с" in details)
        assertFalse("Длительность перерыва" in rows.last().text())

        val short = diagnosticRows(listOf(warning, up)).last().text()
        assertTrue("2 мин 43,995 с" in short)
        assertFalse("Без активной сессии" in short || "восстановлена" in short)
        val channel = diagnosticRows(listOf(warning, event(100000, "https_lost"), event(107008, "https_connected"), up))
        assertTrue("Без канала HTTPS — 7,008 с" in channel[2].text())
        assertFalse("С первого сообщения" in channel[2].text())
        assertTrue("С первого сообщения" in channel[3].text())
    }

    @Test
    fun aWarningDoesNotCarryIntoAnotherConnection() {
        val warning = event(5000, "no_answer")
        val up = event(7000, "connected")
        for (boundary in listOf("start", "moved", "stopped", "failed", "service_started", "service_stopped", "connected")) {
            val rows = diagnosticRows(listOf(warning, event(6000, boundary), up))
            assertFalse("С первого сообщения" in rows.last().text(), boundary)
        }
        for (other in listOf(up.copy(tunnel = "Работа"), up.copy(timeMs = 1000), up.copy(count = 2))) {
            assertFalse("С первого сообщения" in diagnosticRows(listOf(warning, other)).last().text())
        }
    }

    @Test
    fun recoveryNeedsAnEarlierLossOfTheSameSession() {
        val down = event(5, "lost", "transport" to "udp")
        val up = event(1005, "connected", "transport" to "udp")
        val recovered = diagnosticRows(listOf(down, up)).last()
        assertTrue("восстановлена" in recovered.line.title)
        assertTrue(recovered.line.details.any { "1 с" in it })
        for (boundary in listOf("start", "stopped", "failed", "service_started", "service_stopped")) {
            val next = diagnosticRows(listOf(down, event(6, boundary), up)).last()
            assertFalse("восстановлена" in next.line.title)
        }
        val earlier = diagnosticRows(listOf(down, up.copy(timeMs = 2))).last()
        assertFalse("Без активной сессии" in earlier.text())
    }

    @Test
    fun anonymousCopyAndSaveUseOnlyTheSelectedRows() = kotlinx.coroutines.test.runTest {
        val platform = FakePlatform(FakePlatform.DESKTOP)
        val controller = AppController(this, InMemoryTunnelStore(), FakeBackend(), FakeCodec(), JsonSettingsStore(null), platform)
        val rows = diagnosticRows(listOf(event(1, "offline"), event(2, "connected", "transport" to "https")))
        val selected = rows.filtered("offline", false)
        controller.copyDiagnostics(selected)
        controller.saveDiagnostics(selected)
        kotlinx.coroutines.yield()
        val text = requireNotNull(platform.copied)
        assertTrue("offline" in text)
        assertFalse("connected" in text || "Мой дом" in text)
        assertEquals("protocol-alpha-diagnostics.txt" to text, platform.savedFile)
    }
}

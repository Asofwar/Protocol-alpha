package io.github.asofwar.protocolalpha.ui

import io.github.asofwar.protocolalpha.tunnel.api.JournalEntry
import io.github.asofwar.protocolalpha.tunnel.api.JournalLevel
import io.github.asofwar.protocolalpha.tunnel.api.JournalTime

/** Safe to display or share. No original profile name, addresses or error strings. */
internal data class DiagnosticRow(
    val seq: Long,
    val day: String,
    val clock: String,
    val level: JournalLevel,
    val profile: String?,
    val tag: String,
    val line: JournalLine,
    val repeats: String?,
) {
    fun text(): String = listOfNotNull(
        day, clock, level.name, profile, tag, line.title, *line.details.toTypedArray(), repeats,
    ).joinToString(" · ")
}

private val events = setOf(
    "service_started", "service_stopped", "start", "connecting", "no_answer", "connected",
    "moved", "lost", "offline", "network_changed", "https_on", "https_connected",
    "https_failed", "https_lost", "https_no_address", "dns_not_applied", "send_failed",
    "failed", "retry", "stopped",
)
private val stops = setOf("permission_revoked", "service_destroyed", "replaced", "requested")
private val failures = setOf("host", "dns", "timeout", "tcp", "certificate", "tls", "status", "no_http2", "protocol")
private val certificateIssues = setOf("unknown_issuer", "expired", "not_yet_valid", "name_mismatch", "revoked")
private val losses = setOf(
    "address_lost", "queue_closed", "write_failed", "write_timeout", "request_closed",
    "read_failed", "invalid_record", "stream_ended",
)

// Never fall back to serializing unknown fields from a newer service.
private fun JournalEntry.safeValues(): Map<String, String> = values.filter { (key, value) ->
    when (key) {
        "reason" -> when (code) {
            "https_failed" -> value in failures
            "https_lost" -> value in losses
            "stopped" -> value in stops
            else -> false
        }
        "certificate_issue" -> code == "https_failed" && values["reason"] == "certificate" && value in certificateIssues
        "transport", "from", "to" -> value == "udp" || value == "https"
        "framing" -> value == "h2" || value == "websocket"
        "restored" -> value == "true" || value == "false"
        "status" -> value.length == 3 && value.toIntOrNull() in 100..599
        "delay_secs", "retry_ms" -> value.length in 1..8 && value.all { it in '0'..'9' }
        else -> false
    }
}

// Match system phrases only. An error may also contain the endpoint or path.
private fun systemCause(entry: JournalEntry): String? {
    val text = when (entry.code) {
        "send_failed", "failed" -> entry.values["error"]
        "https_failed" -> entry.values["detail"].takeIf { entry.values["reason"] == "tcp" }
        else -> null
    }?.lowercase() ?: return null
    return when {
        "connection refused" in text || "отверг запрос" in text -> "Соединение отклонено."
        "network is unreachable" in text || "сеть недоступна" in text -> "Сеть недоступна."
        "no route to host" in text -> "Нет маршрута до сервера."
        "permission denied" in text || "отказано в доступе" in text -> "Система отказала в доступе."
        "connection reset" in text -> "Соединение сброшено."
        "timed out" in text -> "Истекло время ожидания ответа."
        else -> null
    }
}

private fun elapsedTime(ms: Long): String {
    if (ms < 1000) return "$ms мс"
    val minutes = if (ms < 60_000) "" else "${ms / 60_000} мин "
    val fraction = if (ms % 1000 == 0L) "" else "," + (ms % 1000).toString().padStart(3, '0')
    return "$minutes${ms / 1000 % 60}$fraction с"
}

/** Follow the transport and the authenticated session separately. A TLS connection alone
 * does not establish the tunnel. Run on the complete timeline before applying filters. */
internal fun diagnosticRows(entries: List<JournalEntry>): List<DiagnosticRow> {
    val names = mutableMapOf<String, String>()
    val channel = mutableMapOf<String, Long>()
    val session = mutableMapOf<String, Long>()
    val unanswered = mutableMapOf<String, Long>()

    fun describe(entry: JournalEntry): JournalLine {
        if (entry.code == "unknown") return JournalLine("Неизвестное событие")
        val line = journalLine(entry)
        if (entry.code == "service_started" || entry.code == "service_stopped") {
            channel.clear()
            session.clear()
            unanswered.clear()
        }
        val name = entry.tunnel ?: return line
        when (entry.code) {
            "start", "stopped", "failed", "moved" -> {
                channel.remove(name)
                session.remove(name)
                unanswered.remove(name)
            }
            // The first missed handshake can precede expiry of the active session by minutes.
            "no_answer" -> if (name !in unanswered) unanswered[name] = entry.timeMs
            "lost" -> session[name] = entry.lastMs
            "https_lost" -> channel[name] = entry.lastMs
            "connected", "https_connected" -> {
                val https = entry.code == "https_connected"
                val cut = (if (https) channel else session).remove(name)
                val warning = if (https) null else unanswered.remove(name)
                // A folded row can span several reconnects. Its duration is ambiguous.
                if (entry.count != 1L) return line
                fun since(time: Long?) = time?.takeIf { it in 0..entry.timeMs }?.let { elapsedTime(entry.timeMs - it) }
                val waited = since(warning)?.let { "С первого сообщения «Сервер не отвечает» — $it" }
                val elapsed = since(cut)
                if (elapsed == null) return if (waited == null) line else line.copy(details = line.details + waited)
                if (https) return JournalLine("Канал HTTPS снова доступен", line.details + "Без канала HTTPS — $elapsed")
                return JournalLine(
                    "Связь восстановлена",
                    listOf(line.title) + line.details + listOfNotNull(waited, "Без активной сессии — $elapsed"),
                )
            }
        }
        return line
    }

    return entries.map { entry ->
        val name = entry.tunnel?.let { names.getOrPut(it) { "Профиль ${names.size + 1}" } }
        val safe = entry.copy(
            tunnel = name,
            code = entry.code.takeIf { it in events } ?: "unknown",
            values = entry.safeValues(),
        )
        DiagnosticRow(
            entry.seq, JournalTime.day(entry.timeMs),
            JournalTime.clock(entry.timeMs) + "." + entry.timeMs.mod(1000).toString().padStart(3, '0'),
            entry.level, name,
            listOfNotNull(safe.code, safe.values["reason"], safe.values["certificate_issue"]).joinToString("."),
            describe(safe).let { line -> systemCause(entry)?.let { line.copy(details = listOf(it)) } ?: line },
            journalRepeats(entry),
        )
    }
}

internal fun List<DiagnosticRow>.filtered(query: String, problemsOnly: Boolean): List<DiagnosticRow> {
    val term = query.trim()
    return filter {
        (!problemsOnly || it.level != JournalLevel.INFO) &&
            (term.isEmpty() || it.text().contains(term, ignoreCase = true))
    }
}

internal fun diagnosticText(rows: List<DiagnosticRow>, appVersion: String): String = buildString {
    appendLine("${Strings.APP_NAME} $appVersion · Диагностика · местное время")
    for (row in rows) appendLine(row.text())
}

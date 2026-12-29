package io.github.asofwar.protocolalpha.ui

import io.github.asofwar.protocolalpha.tunnel.api.JournalEntry
import io.github.asofwar.protocolalpha.tunnel.api.JournalTime

/** An event of the connection journal in words. */
data class JournalLine(
    /** What happened. */
    val title: String,
    /** Addresses, the likely cause and the error of the system, one per line; may be empty. */
    val details: List<String> = emptyList(),
)

/**
 * [entry] in words. The codes and their values are listed in
 * docs/desktop-service.md; an unknown code, from a newer core, is shown as it is.
 */
fun journalLine(entry: JournalEntry): JournalLine {
    val v = entry.values
    fun line(title: String, vararg details: String?) = JournalLine(title, details.filterNotNull().filter { it.isNotBlank() })
    return when (entry.code) {
        "service_started" -> line("Служба запущена", v["version"]?.let { "Версия $it" })
        "service_stopped" -> line("Служба остановлена")
        "start" -> line(if (v["restored"] == "true") "Туннель включён системой" else "Туннель включён")
        "connecting" -> line("Ищем сервер", v["udp"]?.let { "UDP: $it" }, v["https"]?.let { "HTTPS: $it" })
        "no_answer" -> line(
            "Сервер не отвечает по ${transport(v["transport"])}",
            v["server"],
            if (v["transport"] == "https") Strings.JOURNAL_SILENT_HTTPS else Strings.JOURNAL_SILENT_UDP,
        )
        "connected" -> line("Подключено по ${transport(v["transport"])}", v["server"])
        "moved" -> line("Перешли с ${transport(v["from"])} на ${transport(v["to"])}", v["server"])
        "lost" -> line("Связь с сервером по ${transport(v["transport"])} пропала")
        "offline" -> line("Нет сети до сервера", Strings.JOURNAL_OFFLINE)
        "network_changed" -> line("Сеть сменилась, подключаемся заново")
        "https_on" -> line("UDP не проходит, пробуем HTTPS")
        "https_connected" -> line("Соединение HTTPS установлено", v["server"], v["framing"]?.let(::framing))
        "https_failed" -> httpsFailure(v)
        "https_lost" -> httpsLoss(v)
        "https_no_address" -> line("Не найден адрес сервера HTTPS", v["host"], Strings.JOURNAL_NO_ADDRESS)
        "dns_not_applied" -> line("DNS из профиля не применён", Strings.JOURNAL_DNS)
        "send_failed" -> line("Система не даёт отправить данные серверу", v["error"])
        "failed" -> line("Туннель остановился с ошибкой", v["error"])
        "retry" -> line("Следующая попытка через ${v["delay_secs"] ?: "?"} ${Strings.SECONDS}")
        "stopped" -> when (v["reason"]) {
            "permission_revoked" -> line(
                "Android отозвал разрешение на подключение",
                "Так бывает после отключения в настройках Android или запуска другого туннеля.",
            )
            "service_destroyed" -> line("Служба Android завершилась при работающем туннеле")
            "replaced" -> line("Туннель остановлен перед новым подключением")
            "requested" -> line("Туннель выключен по запросу приложения")
            else -> line("Туннель выключен")
        }
        else -> line(entry.code, v.entries.joinToString(", ") { "${it.key}: ${it.value}" })
    }
}

private fun httpsLoss(v: Map<String, String>): JournalLine {
    val title = when (v["reason"]) {
        "address_lost" -> "Устройство потеряло сетевой адрес"
        "queue_closed" -> "Очередь отправки закрылась"
        "write_failed" -> "Не удалось отправить сообщение WebSocket"
        "write_timeout" -> "Истекло время ожидания отправки"
        "request_closed" -> "Закрылась отправка данных по HTTP/2"
        "read_failed" -> "Не удалось прочитать данные HTTPS"
        "invalid_record" -> "В потоке HTTP/2 неверная длина записи"
        "stream_ended" -> "Входящий поток HTTPS завершился"
        else -> "Соединение HTTPS оборвалось"
    }
    val delay = v["retry_ms"]?.toLongOrNull()?.takeIf { it >= 0 }
    return JournalLine(
        title,
        listOfNotNull(
            v["server"]?.takeIf { it.isNotBlank() },
            v["framing"]?.let(::framing),
            delay?.let { "Повторная попытка через ${journalInterval(it)}" },
        ),
    )
}

internal fun journalInterval(ms: Long): String =
    if (ms % 1000 == 0L) "${ms / 1000} с" else "$ms мс"

private fun httpsFailure(v: Map<String, String>): JournalLine {
    val (title, cause) = when (v["reason"]) {
        "host" -> "неверный адрес сервера" to "Проверьте адрес HTTPS в профиле."
        "dns" -> "не найден адрес сервера" to Strings.JOURNAL_NO_ADDRESS
        "timeout" -> "сервер не ответил вовремя" to null
        "tcp" -> "не удалось соединиться с сервером" to "Сервер выключен, порт закрыт или до сервера нет сети."
        "certificate" -> "сертификат сервера не принят" to when (v["certificate_issue"]) {
            "unknown_issuer" -> "Издатель сертификата неизвестен. Проверьте сертификат в профиле и цепочку сертификатов на сервере."
            "expired" -> "Срок действия сертификата истёк. Проверьте дату на устройстве."
            "not_yet_valid" -> "Срок действия сертификата ещё не наступил. Проверьте дату на устройстве."
            "name_mismatch" -> "Сертификат выдан для другого адреса. Проверьте адрес сервера в профиле."
            "revoked" -> "Сертификат отозван. На сервере нужен новый сертификат."
            else -> "Проверьте адрес сервера, сертификат в профиле и дату на устройстве."
        }
        "tls" -> "не удалось установить защищённое соединение" to null
        "status" -> "сервер ответил кодом ${v["status"] ?: "?"}" to
            "По этому адресу отвечает сайт, а не туннель. Возможно, профиль устарел."
        "no_http2" -> "сервер не поддерживает HTTP/2" to null
        "protocol" -> "ошибка обмена с сервером" to null
        else -> "не удалось подключиться" to null
    }
    return JournalLine("HTTPS: $title", listOfNotNull(cause, v["detail"]?.takeIf { it.isNotBlank() }))
}

private fun transport(name: String?): String = when (name) {
    "udp" -> Strings.TRANSPORT_UDP
    "https" -> Strings.TRANSPORT_HTTPS
    else -> name ?: "?"
}

private fun framing(name: String): String = when (name) {
    "h2" -> "HTTP/2"
    "websocket" -> "WebSocket"
    else -> name
}

/** How often and until when [entry] was repeated, or null for a single event. */
fun journalRepeats(entry: JournalEntry): String? {
    if (entry.count < 2) return null
    val sameDay = JournalTime.day(entry.timeMs) == JournalTime.day(entry.lastMs)
    val last = if (sameDay) JournalTime.clock(entry.lastMs) else "${JournalTime.day(entry.lastMs)} ${JournalTime.clock(entry.lastMs)}"
    return "${Strings.JOURNAL_TIMES}: ${entry.count}, ${Strings.JOURNAL_LAST} $last"
}

/**
 * The journal as text to send to whoever helps: one event per line, the oldest
 * first, with its code, which stays the same in every language.
 */
fun journalText(entries: List<JournalEntry>, appVersion: String): String = buildString {
    appendLine("${Strings.APP_NAME} $appVersion, ${Strings.JOURNAL.lowercase()}")
    for (entry in entries) {
        val line = journalLine(entry)
        append(JournalTime.day(entry.timeMs)).append(' ').append(JournalTime.clock(entry.timeMs)).append("  ")
        entry.tunnel?.let { append('[').append(it).append("] ") }
        append(line.title)
        for (detail in line.details) append(". ").append(detail.removeSuffix("."))
        journalRepeats(entry)?.let { append(" (").append(it).append(')') }
        append(" {").append(entry.code).appendLine("}")
    }
}

import Foundation

/// Build the timeline before filtering so a search cannot change the duration
/// or join unrelated sessions. The same lines are used for display and sharing.
struct DiagnosticLine: Identifiable {
    let id: String
    let time: String
    let level: Diagnostic.Level
    let tag: String
    let title: String
    let details: [String]
    let elapsed: UInt64?

    var text: String {
        ([time, level.rawValue.uppercased(), tag, title] + details).joined(separator: " · ")
    }

    private static func interval(_ ms: UInt64) -> String {
        if ms < 1000 { return localized("\(ms) мс", "\(ms) ms") }
        let minutes = ms / 60_000
        let seconds = ms / 1000 % 60
        let prefix = minutes == 0 ? "" : localized("\(minutes) мин ", "\(minutes) min ")
        let fraction = ms % 1000 == 0 ? "" : localized(",", ".") + String(format: "%03d", Int(ms % 1000))
        return prefix + "\(seconds)" + fraction + localized(" с", " s")
    }

    static func timeline(_ rows: [Diagnostic]) -> [DiagnosticLine] {
        let clock = DateFormatter()
        clock.locale = Locale(identifier: "en_US_POSIX")
        clock.dateFormat = "dd.MM.yyyy HH:mm:ss.SSS"
        func stamp(_ ms: UInt64) -> String { clock.string(from: Date(timeIntervalSince1970: Double(ms) / 1000)) }
        var channel: UInt64?
        var session: UInt64?
        var unanswered: UInt64?
        return rows.map { row in
            var cut: UInt64?
            var warning: UInt64?
            switch row.code {
            case .no_answer: unanswered = unanswered ?? row.time_ms
            case .lost: session = row.last_ms
            case .https_lost: channel = row.last_ms
            case .https_connected: cut = channel; channel = nil
            case .connected:
                cut = session
                warning = unanswered
                session = nil
                unanswered = nil
            case .start, .moved, .stopped, .failed, .service_started, .service_stopped:
                session = nil
                channel = nil
                unanswered = nil
            default:
                if row.seq == 0 && row.code != .exit_failed {
                    session = nil
                    channel = nil
                    unanswered = nil
                }
            }
            let issue = row.code == .https_failed && row.reason == .certificate ? row.certificate_issue : nil
            let tag = [row.code.rawValue, row.reason?.rawValue, issue?.rawValue].compactMap { $0 }.joined(separator: ".")
            var title = row.code.title
            var parts: [String] = []
            if let reason = row.reason { parts.append(issue?.message ?? reason.message) }
            if let transport = row.transport { parts.append(transport.rawValue.uppercased()) }
            if let status = row.status { parts.append("HTTP \(status)") }
            if let framing = row.framing { parts.append(framing == .h2 ? "HTTP/2" : "WebSocket") }
            if let ms = row.retry_ms { parts.append(localized("Повтор через \(ms) мс", "Retry in \(ms) ms")) }
            if row.count > 1 {
                let last = stamp(row.last_ms)
                parts.append(localized("Всего \(row.count), последний раз \(last)", "Count \(row.count), last at \(last)"))
            }
            if let warning, row.count == 1, row.time_ms >= warning {
                let wait = interval(row.time_ms - warning)
                parts.append(localized("С первого сообщения «Сервер не отвечает» — \(wait)",
                                       "Since the first “Server not responding” warning — \(wait)"))
            }
            var elapsed: UInt64?
            if let cut, row.count == 1, row.time_ms >= cut {
                let ms = row.time_ms - cut
                elapsed = ms
                title = row.code == .https_connected
                    ? localized("Канал HTTPS снова доступен", "HTTPS channel restored")
                    : localized("Связь восстановлена", "Connection restored")
                let duration = interval(ms)
                parts.append(row.code == .https_connected
                    ? localized("Без канала HTTPS — \(duration)", "Without HTTPS — \(duration)")
                    : localized("Без активной сессии — \(duration)", "Without an active session — \(duration)"))
            }
            return DiagnosticLine(id: row.id, time: stamp(row.time_ms), level: row.level, tag: tag,
                                  title: title, details: parts, elapsed: elapsed)
        }
    }

    static func filter(_ lines: [DiagnosticLine], query: String, problems: Bool) -> [DiagnosticLine] {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        return lines.filter {
            (!problems || $0.level != .info) && (term.isEmpty || $0.text.localizedCaseInsensitiveContains(term))
        }
    }

    static func report(_ lines: [DiagnosticLine]) -> String {
        let header = localized("Protocol Alpha · Диагностика · местное время", "Protocol Alpha · Diagnostics · local time")
        return ([header] + lines.map(\.text)).joined(separator: "\n")
    }
}

private extension Diagnostic.Code {
    var title: String {
        switch self {
        case .service_started: localized("Служба запущена", "Service started")
        case .service_stopped: localized("Служба остановлена", "Service stopped")
        case .start: localized("Включение туннеля", "Starting tunnel")
        case .connecting: localized("Подключение к серверу", "Connecting to server")
        case .no_answer: localized("Сервер не отвечает", "Server not responding")
        case .connected: localized("Связь установлена", "Connected")
        case .moved: localized("Смена транспорта", "Transport changed")
        case .lost: localized("Связь с сервером пропала", "Connection lost")
        case .offline: localized("Нет сети до сервера", "Server unreachable")
        case .network_changed: localized("Сеть сменилась, подключаемся заново", "Network changed, reconnecting")
        case .https_on: localized("UDP не проходит, пробуем HTTPS", "UDP unavailable, trying HTTPS")
        case .https_connected: localized("Соединение HTTPS установлено", "HTTPS connected")
        case .https_failed: localized("Не удалось подключиться по HTTPS", "HTTPS connection failed")
        case .https_lost: localized("Соединение HTTPS оборвалось", "HTTPS connection lost")
        case .https_no_address: localized("Не найден адрес сервера HTTPS", "HTTPS server address unavailable")
        case .dns_not_applied: localized("DNS из профиля не применён", "Profile DNS settings not applied")
        case .send_failed: localized("Не удалось отправить пакет", "Could not send packet")
        case .failed: localized("Туннель остановился с ошибкой", "Tunnel stopped with an error")
        case .retry: localized("Повторное подключение", "Reconnecting")
        case .stopped: localized("Туннель выключен", "Tunnel stopped")
        case .profile_unavailable: localized("Не удалось открыть профиль", "Could not open profile")
        case .start_failed: localized("Не удалось запустить туннель", "Tunnel failed to start")
        case .settings_failed: localized("Не удалось настроить сеть для туннеля", "Could not apply tunnel network settings")
        case .pump_failed: localized("Прервался обмен пакетами с iOS", "Packet exchange with iOS stopped")
        case .worker_stopped: localized("Ядро остановило туннель", "Tunnel worker stopped")
        case .control_failed: localized("Нет связи с ядром приложения", "Lost contact with the tunnel worker")
        case .exit_failed: localized("Проверка выхода не удалась", "Exit check failed")
        case .user_stopped: localized("Туннель выключен пользователем", "Tunnel turned off by user")
        case .no_network: localized("iOS отключила туннель из-за потери сети", "iOS stopped the tunnel after losing network access")
        case .network_change_stop: localized("При смене сети туннель остановился", "Tunnel stopped after a network change")
        case .sleep: localized("iPhone перешёл в режим сна", "iPhone went to sleep")
        case .superseded: localized("iOS переключилась на другое подключение", "iOS switched to another connection")
        case .idle_timeout: localized("Истекло время ожидания при простое", "Idle timeout")
        case .configuration_disabled: localized("Конфигурация отключена или удалена", "Configuration disabled or removed")
        case .configuration_failed: localized("iOS отклонила настройки подключения", "iOS rejected the connection settings")
        case .provider_failed: localized("Ошибка расширения туннеля", "Tunnel extension failed")
        case .connection_failed: localized("iOS не удалось установить соединение", "iOS could not connect")
        case .app_update: localized("Туннель остановлен на время обновления", "Tunnel stopped for an update")
        }
    }
}

private extension Diagnostic.CertificateIssue {
    var message: String? {
        switch self {
        case .unknown_issuer:
            localized("Издатель сертификата неизвестен. Проверьте сертификат в профиле и цепочку сертификатов на сервере.",
                      "Unknown certificate issuer. Check the certificate in the profile and the server’s certificate chain.")
        case .expired:
            localized("Срок действия сертификата истёк. Проверьте дату на устройстве.",
                      "The certificate has expired. Check the date on your device.")
        case .not_yet_valid:
            localized("Срок действия сертификата ещё не наступил. Проверьте дату на устройстве.",
                      "The certificate is not valid yet. Check the date on your device.")
        case .name_mismatch:
            localized("Сертификат выдан для другого адреса. Проверьте адрес сервера в профиле.",
                      "The certificate is for a different address. Check the server address in the profile.")
        case .revoked:
            localized("Сертификат отозван. На сервере нужен новый сертификат.",
                      "The certificate was revoked. The server needs a new certificate.")
        case .unknown: nil
        }
    }
}

private extension Diagnostic.Reason {
    var message: String {
        switch self {
        case .host: localized("Проверьте имя сервера", "Check the server name")
        case .dns: localized("DNS не вернул адрес сервера", "DNS did not return a server address")
        case .timeout: localized("Истекло время ожидания ответа", "Response timed out")
        case .tcp: localized("Не удалось подключиться по TCP", "Could not connect over TCP")
        case .certificate: localized("Сертификат сервера не прошёл проверку", "Server certificate verification failed")
        case .tls: localized("Ошибка согласования TLS", "TLS handshake failed")
        case .status: localized("Сервер отклонил запрос", "Server rejected the request")
        case .no_http2: localized("Сервер не поддерживает HTTP/2", "Server does not support HTTP/2")
        case .protocolError: localized("Ошибка обмена с сервером", "Protocol error")
        case .address_lost: localized("Устройство потеряло сетевой адрес", "Device lost its network address")
        case .queue_closed: localized("Очередь отправки закрылась", "Send queue closed")
        case .write_failed: localized("Не удалось отправить сообщение WebSocket", "WebSocket write failed")
        case .write_timeout: localized("Истекло время ожидания отправки", "Write timed out")
        case .request_closed: localized("Отправка по HTTP/2 прервалась", "HTTP/2 request closed")
        case .read_failed: localized("Не удалось прочитать данные HTTPS", "HTTPS read failed")
        case .invalid_record: localized("В потоке HTTP/2 неверная длина записи", "Invalid record length in HTTP/2 stream")
        case .stream_ended: localized("Входящий поток HTTPS завершился", "Incoming HTTPS stream ended")
        case .unknown: localized("Причину определить не удалось", "Cause unknown")
        }
    }
}

import Foundation

/// The private J reply and the local extension events share this schema.
/// No free-form strings, addresses, profile names or identifying keys.
struct Diagnostic: Codable, Identifiable, Equatable {
    enum Level: String, Codable { case info, warn, error }
    enum Code: String, Codable {
        case service_started, service_stopped, start, connecting, no_answer, connected, moved, lost
        case offline, network_changed, https_on, https_connected, https_failed, https_lost
        case https_no_address, dns_not_applied, send_failed, failed, retry, stopped
        case profile_unavailable, start_failed, settings_failed, pump_failed, worker_stopped, control_failed, exit_failed
        case user_stopped, no_network, network_change_stop, sleep, superseded, idle_timeout, configuration_disabled
        case configuration_failed, provider_failed, connection_failed, app_update
    }
    enum Reason: String, Codable {
        case host, dns, timeout, tcp, certificate, tls, status, no_http2
        case protocolError = "protocol"
        case address_lost, queue_closed, write_failed, write_timeout, request_closed
        case read_failed, invalid_record, stream_ended, unknown
    }
    enum CertificateIssue: String, Codable {
        case unknown_issuer, expired, not_yet_valid, name_mismatch, revoked, unknown
    }
    enum Framing: String, Codable { case h2, websocket }

    let seq: UInt64
    let time_ms: UInt64
    let last_ms: UInt64
    let count: UInt64
    let level: Level
    let code: Code
    let reason: Reason?
    let certificate_issue: CertificateIssue?
    let transport: Transport?
    let framing: Framing?
    let retry_ms: UInt64?
    let status: UInt16?

    // Sequence numbers start over on a new control socket. The first timestamp
    // stays unchanged when the core folds another occurrence into this record.
    var id: String { "\(time_ms).\(seq).\(code.rawValue)" }
}

extension Diagnostic {
    init(_ code: Code, _ level: Level, at date: Date = Date()) {
        let now = UInt64(max(0, date.timeIntervalSince1970 * 1000))
        self.init(seq: 0, time_ms: now, last_ms: now, count: 1, level: level, code: code,
                  reason: nil, certificate_issue: nil, transport: nil, framing: nil, retry_ms: nil, status: nil)
    }
}

// Decode each item independently across app upgrades. An unknown value
// must never become display text or conceal the surrounding known events.
private struct DiagnosticItem: Decodable {
    let row: Diagnostic?

    init(from decoder: Decoder) {
        row = try? Diagnostic(from: decoder)
    }
}

extension Diagnostic {
    static func batch(_ data: Data) -> [Diagnostic] {
        let items = try? JSONDecoder().decode([DiagnosticItem].self, from: data)
        return items?.compactMap(\.row) ?? []
    }
}

/// A single small snapshot shared with the app even after the extension exits.
struct DiagnosticHistory {
    private(set) var rows: [Diagnostic] = []
    private static let limit = 32
    private static let byteLimit = 4000

    init() {}

    init(_ data: Data) throws {
        guard data.count <= Self.byteLimit else { throw AlphaError.storage }
        let items = try PropertyListDecoder().decode([DiagnosticItem].self, from: data)
        guard items.count <= Self.limit else { throw AlphaError.storage }
        rows = items.compactMap(\.row)
        guard items.isEmpty || !rows.isEmpty else { throw AlphaError.storage }
    }

    mutating func append(_ changes: [Diagnostic]) {
        for row in changes {
            if let index = rows.firstIndex(where: { $0.id == row.id }) {
                rows[index] = row
            } else {
                rows.append(row)
                if rows.count > Self.limit { rows.removeFirst() }
            }
        }
    }

    func encoded() throws -> Data {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        var snapshot = rows[...]
        while true {
            let bytes = try encoder.encode(Array(snapshot))
            if bytes.count <= Self.byteLimit { return bytes }
            guard snapshot.count > 1 else { throw AlphaError.storage }
            snapshot = snapshot.dropFirst()
        }
    }
}

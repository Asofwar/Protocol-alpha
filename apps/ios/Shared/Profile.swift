import Foundation

enum AlphaError: Error {
    case input, apps, route, mtu, startup, exit
    case storage, file, unavailable, invitation, camera, name, duplicateName, inUse

    init(core: String) {
        switch core {
        case "input": self = .input
        case "apps": self = .apps
        case "route": self = .route
        case "mtu": self = .mtu
        case "exit": self = .exit
        default: self = .startup
        }
    }
}

/// The only profile attributes a list or a system preference needs.
struct Profile: Identifiable, Hashable {
    let id: UUID
    let name: String
    let server: String

    init(id: UUID = UUID(), name: String, server: String = "") throws {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 64, trimmed.utf8.count <= 256,
              !trimmed.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
        else { throw AlphaError.name }
        self.id = id
        self.name = trimmed
        self.server = server
    }

    func hasName(_ candidate: String) -> Bool {
        name.caseInsensitiveCompare(candidate) == .orderedSame
    }

    func requireUniqueName(in profiles: [Profile]) throws {
        if profiles.contains(where: { $0.id != id && $0.hasName(name) }) {
            throw AlphaError.duplicateName
        }
    }
}

/// A read-only view of validated settings. No keys or private HTTPS path cross into the UI.
struct ProfileInfo: Decodable {
    let addresses: [String]
    let dns: [String]
    let mtu: UInt16
    let allowedIPs: [String]
    let endpoint: String?
    let httpsEndpoint: String?
    let transport: Transport
    let pq: Bool

    enum CodingKeys: String, CodingKey {
        case addresses, dns, mtu, endpoint, transport, pq
        case allowedIPs = "allowed_ips"
        case httpsEndpoint = "https_endpoint"
    }

    var modes: [Transport] {
        if endpoint == nil { return [.https] }
        if httpsEndpoint == nil { return [.udp] }
        return [.auto, .udp, .https]
    }

    func server(for mode: Transport) -> String {
        mode == .https ? httpsEndpoint ?? "" : endpoint ?? ""
    }

    var settings: ProfileSettings {
        ProfileSettings(mtu: mtu, dns: dns, transport: transport, allowedIPs: allowedIPs)
    }
}

enum Transport: String, Codable { case udp, https, auto }

/// Editing an existing profile delegates the merge, including the secrets, to Rust.
struct ProfileSettings: Encodable, Equatable {
    var mtu: UInt16
    var dns: [String]
    var transport: Transport
    var allowedIPs: [String]

    enum CodingKeys: String, CodingKey {
        case mtu, dns, transport
        case allowedIPs = "allowed_ips"
    }
}

struct TunnelStats: Codable {
    let received: UInt64
    let sent: UInt64
    let lastHandshake: UInt64?
    let transport: Transport?
    let endpoint: String?

    enum CodingKeys: String, CodingKey {
        case received = "rx_bytes"
        case sent = "tx_bytes"
        case lastHandshake = "last_handshake_ms"
        case transport, endpoint
    }
}

struct ExitInfo: Codable {
    let ip: String
    let country: String
    let latency: UInt64

    enum CodingKeys: String, CodingKey {
        case ip, country
        case latency = "tcp_ms"
    }
}

/// One new session ID per provider start. A reply from an old session must not update the new one.
struct LiveStatus: Codable {
    let profileID: UUID
    let sessionID: UUID
    let stats: TunnelStats
    let exit: ExitInfo?
}

enum Operation: UInt8 {
    case stats = 84  // T
    case ipv4 = 52   // 4
    case ipv6 = 54   // 6
}

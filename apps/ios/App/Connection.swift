import NetworkExtension

/// The system can report connected as soon as the virtual interface is up.
/// Present the session as ready only after the protocol has selected a transport.
struct Connection {
    private(set) var id: UUID?
    private(set) var status = NEVPNStatus.disconnected
    private(set) var generation = UUID()
    private(set) var current: LiveStatus?
    private(set) var result: ExitInfo?

    var active: UUID? {
        switch status {
        case .connecting, .connected, .reasserting, .disconnecting: id
        default: nil
        }
    }

    mutating func observe(_ id: UUID?, status: NEVPNStatus) {
        guard self.id != id || self.status != status else { return }
        self.id = id
        self.status = status
        generation = UUID()
        current = nil
        result = nil
    }

    mutating func received(_ update: LiveStatus, for token: UUID, operation: Operation) -> Bool {
        guard token == generation, update.profileID == active, status == .connected else { return false }
        if operation == .stats {
            if current?.sessionID != update.sessionID || current?.stats.transport != update.stats.transport {
                result = nil
            }
        } else {
            // The probe can itself be the first packet that triggers a handshake.
            guard update.sessionID == current?.sessionID, update.stats.transport != nil,
                  current?.stats.transport == nil || update.stats.transport == current?.stats.transport,
                  let exit = update.exit else { return false }
            result = exit
        }
        current = update
        return true
    }

    mutating func clearResult() { result = nil }

    mutating func unavailable() {
        current = nil
        result = nil
    }
}

extension NETunnelProviderManager {
    var profileID: UUID? {
        guard let config = protocolConfiguration as? NETunnelProviderProtocol,
              let raw = config.providerConfiguration?["profileID"] as? String else { return nil }
        return UUID(uuidString: raw)
    }
}

/// Network Extension may deliver a nil reply or disappear during a switch.
/// Resolve each request once, including late replies after a timeout.
@MainActor
final class StatusRequest {
    private var pending: CheckedContinuation<LiveStatus?, Never>?

    func send(_ op: Operation, via session: NETunnelProviderSession) async -> LiveStatus? {
        await withCheckedContinuation { callback in
            pending = callback
            do {
                try session.sendProviderMessage(Data([op.rawValue])) { data in
                    Task { @MainActor in self.finish(data) }
                }
            } catch {
                finish(nil)
                return
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 15) { self.finish(nil) }
        }
    }

    private func finish(_ data: Data?) {
        guard let callback = pending else { return }
        pending = nil
        let status = data.flatMap { try? JSONDecoder().decode(LiveStatus.self, from: $0) }
        callback.resume(returning: status)
    }
}

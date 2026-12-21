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

/// Each message owns its reply stream. Late or repeated callbacks cannot
/// complete a different poll, even if the same request object is reused.
@MainActor
final class StatusRequest {
    func send(_ op: Operation, via session: NETunnelProviderSession) async -> LiveStatus? {
        await send(op) { bytes, reply in
            try session.sendProviderMessage(bytes, responseHandler: reply)
        }
    }

    func send(_ op: Operation,
              waitForTimeout: @escaping @Sendable () async throws -> Void = { try await Task.sleep(for: .seconds(15)) },
              transmit: (Data, @escaping @Sendable (Data?) -> Void) throws -> Void) async -> LiveStatus? {
        guard !Task.isCancelled else { return nil }
        let (replies, reply) = AsyncStream<Data>.makeStream(bufferingPolicy: .bufferingOldest(1))
        do {
            try transmit(Data([op.rawValue])) { data in
                if let data { reply.yield(data) }
                reply.finish()
            }
        } catch {
            reply.finish()
            return nil
        }

        let deadline = Task {
            try? await waitForTimeout()
            reply.finish()
        }
        defer { deadline.cancel() }

        // Cancelling the owner also ends a suspended next(). Check cancellation
        // separately when a response was already buffered.
        var iterator = replies.makeAsyncIterator()
        guard let bytes = await iterator.next(), !Task.isCancelled else { return nil }
        return try? JSONDecoder().decode(LiveStatus.self, from: bytes)
    }
}

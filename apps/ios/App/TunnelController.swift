import Combine
import NetworkExtension

@MainActor
final class TunnelController: ObservableObject {
    let store = ProfileStore()
    @Published private(set) var profiles = [Profile]()
    @Published private(set) var connection = Connection()
    @Published private(set) var busy = false
    @Published private(set) var checking: Operation?
    @Published var issue: AlphaError?

    private var manager: NETunnelProviderManager?
    private var polling = false

    private func loadManager() async throws {
        let all = try await NETunnelProviderManager.loadAllFromPreferences()
        guard let name = Bundle.main.bundleIdentifier else { throw AlphaError.startup }
        manager = all.first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == name + ".PacketTunnel"
        }
        observe()
    }

    func observe() {
        let wasStarting = connection.status == .connecting
        connection.observe(manager?.profileID, status: manager?.connection.status ?? .disconnected)
        if wasStarting && connection.status == .disconnected && !busy { issue = .startup }
    }

    func resume() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            profiles = try await store.list()
            try await loadManager()
        } catch {
            issue = error as? AlphaError ?? .startup
        }
    }

    func add(_ bytes: ProfileBytes, name: String) async throws {
        guard !busy else { throw AlphaError.inUse }
        busy = true
        defer { busy = false }
        let added = try await store.add(bytes, name: name)
        profiles.append(added)
        profiles.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    func edit(_ id: UUID, name: String, settings: ProfileSettings) async throws {
        guard !busy else { throw AlphaError.inUse }
        busy = true
        defer { busy = false }
        try await loadManager()
        guard connection.active != id else { throw AlphaError.inUse }
        try await store.update(id, name: name, settings: settings)
        profiles = try await store.list()
    }

    func remove(_ id: UUID) async throws {
        guard !busy else { throw AlphaError.inUse }
        busy = true
        defer { busy = false }
        try await loadManager()
        guard connection.active != id else { throw AlphaError.inUse }
        if let manager, manager.profileID == id {
            try await manager.removeFromPreferences()
            self.manager = nil
            observe()
        }
        try await store.remove(id)
        profiles.removeAll { $0.id == id }
    }

    func toggle(_ profile: Profile, on: Bool) async {
        guard !busy, profiles.contains(where: { $0.id == profile.id }) else { return }
        busy = true
        defer { busy = false; observe() }
        do {
            try await loadManager()
            if on {
                if connection.active == profile.id { return }
                // Check that the next profile is available before disconnecting the previous one.
                _ = try await store.inspect(profile.id)
                try await stopCurrent()
                try await start(profile.id)
            } else if connection.active == profile.id {
                try await stopCurrent()
            }
        } catch {
            issue = error as? AlphaError ?? .startup
        }
    }

    private func stopCurrent() async throws {
        guard let manager, connection.active != nil else { return }
        manager.connection.stopVPNTunnel()
        for _ in 0..<80 {
            observe()
            if connection.active == nil { return }
            try await Task.sleep(for: .milliseconds(125))
        }
        throw AlphaError.startup
    }

    private func start(_ id: UUID) async throws {
        guard let bundle = Bundle.main.bundleIdentifier else { throw AlphaError.startup }
        let manager = manager ?? NETunnelProviderManager()
        let config = NETunnelProviderProtocol()
        config.providerBundleIdentifier = bundle + ".PacketTunnel"
        config.providerConfiguration = ["profileID": id.uuidString]
        config.serverAddress = "Protocol Alpha"
        config.enforceRoutes = true
        manager.localizedDescription = "Protocol Alpha"
        manager.protocolConfiguration = config
        manager.isEnabled = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        guard manager.profileID == id, let session = manager.connection as? NETunnelProviderSession
        else { throw AlphaError.startup }
        self.manager = manager
        try session.startTunnel()
        for _ in 0..<32 {
            observe()
            if connection.active == id { return }
            try await Task.sleep(for: .milliseconds(125))
        }
        throw AlphaError.startup
    }

    func refresh(_ operation: Operation = .stats) async {
        observe()
        guard !busy, checking == nil, operation != .stats || !polling, connection.status == .connected,
              let session = manager?.connection as? NETunnelProviderSession else { return }
        defer {
            if operation == .stats { polling = false } else { checking = nil }
        }
        if operation == .stats {
            polling = true
        } else {
            checking = operation
            connection.clearResult()
        }
        let token = connection.generation
        let status = await StatusRequest().send(operation, via: session)
        observe()
        guard token == connection.generation else { return }
        if let status, connection.received(status, for: token, operation: operation) { return }
        if operation == .stats { connection.unavailable() } else { issue = .exit }
    }
}

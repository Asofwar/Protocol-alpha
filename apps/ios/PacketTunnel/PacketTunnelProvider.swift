import NetworkExtension

/// All lifecycle state and packet callbacks run on state. Blocking control
/// requests (including the optional exit check) never stall the data path.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let state = DispatchQueue(label: "Alpha.tunnel", qos: .userInitiated)
    private let requests = DispatchQueue(label: "Alpha.control")
    private let journal = DispatchQueue(label: "Alpha.diagnostics", qos: .utility)
    private var sessionID: UUID?
    private var profileID: UUID?
    private var pendingStart: (@Sendable (Error?) -> Void)?
    private var link: CoreLink?
    private var pump: PacketPump?
    private var health: DispatchSourceTimer?

    // Only the lifecycle queue orders records. No Keychain I/O on packet
    // callbacks or on the queue that checks the health of the worker.
    private func record(_ rows: [Diagnostic]) {
        guard !rows.isEmpty else { return }
        journal.async { try? Vault.appendDiagnostics(rows) }
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping @Sendable (Error?) -> Void) {
        state.async {
            guard self.sessionID == nil else { completionHandler(AlphaError.startup); return }
            guard let config = self.protocolConfiguration as? NETunnelProviderProtocol,
                  let value = config.providerConfiguration?["profileID"] as? String,
                  let profile = UUID(uuidString: value)
            else {
                self.record([Diagnostic(.configuration_failed, .error)])
                self.journal.async { completionHandler(AlphaError.startup) }
                return
            }
            self.record([Diagnostic(.start, .info)])
            let session = UUID()
            self.sessionID = session
            self.profileID = profile
            self.pendingStart = completionHandler
            self.requests.async { self.prepare(profile, session) }
        }
    }

    private func prepare(_ profile: UUID, _ session: UUID) {
        var stage = Diagnostic.Code.profile_unavailable
        do {
            let (link, info) = try autoreleasepool {
                try CoreLink.open(Vault.read(profile))
            }
            guard state.sync(execute: {
                guard sessionID == session else { return false }
                self.link = link
                return true
            }) else { return }
            // Resolve HTTPS using the existing network before installing tunnel DNS.
            stage = .start_failed
            let remote = try link.start()
            stage = .settings_failed
            let settings = try info.networkSettings(remote: remote)
            state.async {
                guard self.sessionID == session else { return }
                self.setTunnelNetworkSettings(settings) { error in
                    self.state.async {
                        guard self.sessionID == session else { return }
                        guard error == nil else { self.fail(session, .settings_failed); return }
                        self.activate(link, info.mtu, session)
                    }
                }
            }
        } catch {
            state.async { [stage] in self.fail(session, stage) }
        }
    }

    private func activate(_ link: CoreLink, _ mtu: UInt16, _ session: UUID) {
        let relay = PacketPump(link: link, mtu: mtu, flow: packetFlow, queue: state) { [weak self] in
            self?.fail(session, .pump_failed)
        }
        pump = relay
        relay.start()

        // Detect a stopped worker even with the main app suspended.
        let timer = DispatchSource.makeTimerSource(queue: requests)
        timer.schedule(deadline: .now(), repeating: 2)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            do {
                let rows = try link.diagnostics()
                if !rows.isEmpty {
                    self.state.async {
                        guard self.sessionID == session else { return }
                        self.record(rows)
                    }
                }
                if try link.workerStopped() {
                    self.state.async { self.fail(session, .worker_stopped) }
                }
            } catch {
                self.state.async { self.fail(session, .control_failed) }
            }
        }
        health = timer
        timer.activate()
        let started = pendingStart
        pendingStart = nil
        started?(nil)
    }

    private func fail(_ session: UUID, _ code: Diagnostic.Code) {
        guard sessionID == session else { return }
        record([Diagnostic(code, .error)])
        let running = pendingStart == nil
        shutdown()
        if running { cancelTunnelWithError(AlphaError.startup) }
    }

    private func shutdown() {
        sessionID = nil
        profileID = nil
        health?.cancel()
        health = nil
        pump?.stop()
        pump = nil
        link?.interrupt()
        link = nil
        let interrupted = pendingStart
        pendingStart = nil
        if let interrupted { journal.async { interrupted(AlphaError.startup) } }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {
        state.async {
            if self.sessionID != nil { self.record([Diagnostic(stop: reason)]) }
            self.shutdown()
            self.journal.async { completionHandler() }
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: (@Sendable (Data?) -> Void)?) {
        state.async {
            guard messageData.count == 1, let code = messageData.first, let op = Operation(rawValue: code),
                  let session = self.sessionID, let profile = self.profileID,
                  self.pendingStart == nil, let link = self.link
            else { completionHandler?(nil); return }
            self.requests.async {
                do {
                    let exit = op == .stats ? nil : try link.probe(op)
                    let status = try LiveStatus(profileID: profile, sessionID: session, stats: link.stats(), exit: exit)
                    let data = try JSONEncoder().encode(status)
                    self.state.async { completionHandler?(self.sessionID == session ? data : nil) }
                } catch AlphaError.exit {
                    // An unreachable exit check does not stop a working tunnel.
                    self.state.async {
                        if self.sessionID == session { self.record([Diagnostic(.exit_failed, .warn)]) }
                        completionHandler?(nil)
                    }
                } catch {
                    self.state.async {
                        self.fail(session, .control_failed)
                        completionHandler?(nil)
                    }
                }
            }
        }
    }
}

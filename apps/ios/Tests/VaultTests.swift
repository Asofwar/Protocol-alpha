import NetworkExtension
import Security
import XCTest
@testable import Alpha

final class VaultTests: XCTestCase {
    /// Security.framework alone is replaced. Queries, decoding and edits use
    /// the shipping code, including the Rust profile parser and editor.
    private final class Items {
        var rows: [String: Vault.Item] = [:]
        var malformed: [Any] = []
        var group: String? = "test.shared"
        var locked = false
        var rejectWrite = false
        var updates = 0
        var dataWrites = 0
        var reads = 0

        var keychain: Vault.Keychain {
            Vault.Keychain(group: group, match: match, add: add, update: update, remove: remove)
        }

        func match(_ query: Vault.Item) -> (OSStatus, Any?) {
            XCTAssertEqual(query[kSecAttrAccessGroup as String] as? String, "test.shared")
            let diagnostics = query[kSecAttrAccount as String] as? String == "journal"
            XCTAssertEqual(query[kSecAttrService as String] as? String,
                           diagnostics ? "ProtocolAlpha.diagnostics" : "ProtocolAlpha.profiles")
            if locked { return (errSecInteractionNotAllowed, nil) }
            if let account = query[kSecAttrAccount as String] as? String {
                reads += 1
                XCTAssertEqual(query[kSecReturnData as String] as? Bool, true)
                guard let row = rows[account] else { return (errSecItemNotFound, nil) }
                return (errSecSuccess, row[kSecValueData as String])
            }
            XCTAssertEqual(query[kSecReturnAttributes as String] as? Bool, true)
            XCTAssertNil(query[kSecReturnData as String])
            let metadata = rows.values.map { $0.filter { $0.key != kSecValueData as String } }
            let values = malformed + metadata
            return values.isEmpty ? (errSecItemNotFound, nil) : (errSecSuccess, values)
        }

        func add(_ item: Vault.Item) -> OSStatus {
            guard let account = item[kSecAttrAccount as String] as? String else { return errSecItemNotFound }
            XCTAssertEqual(item[kSecAttrSynchronizable as String] as? Bool, false)
            XCTAssertEqual(item[kSecAttrAccessible as String] as? String,
                           kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
            if rejectWrite { return errSecInteractionNotAllowed }
            if rows[account] != nil { return errSecDuplicateItem }
            rows[account] = item
            return errSecSuccess
        }

        func update(_ query: Vault.Item, _ fields: Vault.Item) -> OSStatus {
            updates += 1
            if fields[kSecValueData as String] != nil { dataWrites += 1 }
            guard let account = query[kSecAttrAccount as String] as? String, rows[account] != nil
            else { return errSecItemNotFound }
            if rejectWrite { return errSecInteractionNotAllowed }
            rows[account]?.merge(fields) { _, new in new }
            return errSecSuccess
        }

        func remove(_ query: Vault.Item) -> OSStatus {
            guard let account = query[kSecAttrAccount as String] as? String,
                  rows.removeValue(forKey: account) != nil else { return errSecItemNotFound }
            return errSecSuccess
        }
    }

    private func source(peerExtra: String = "") throws -> ProfileBytes {
        func key() -> String {
            Data((0..<32).map { _ in UInt8.random(in: 0...255) }).base64EncodedString()
        }
        return try ProfileBytes(Data("""
        [interface]
        private_key = "\(key())"
        address = ["10.0.0.2/32"]
        mtu = 1380
        [[peer]]
        public_key = "\(key())"
        endpoint = "192.0.2.1:51820"
        allowed_ips = ["0.0.0.0/0"]
        \(peerExtra)
        """.utf8))
    }

    func testNextRecordRepairsCorruptHistoryButNeverReplacesLockedData() throws {
        let items = Items()
        let keychain = items.keychain
        try Vault.appendDiagnostics([Diagnostic(.start, .info)], using: keychain)
        items.rows["journal"]?[kSecValueData as String] = Data("corrupt".utf8)
        XCTAssertThrowsError(try Vault.diagnostics(using: keychain))
        let event = Diagnostic(.control_failed, .error)
        try Vault.appendDiagnostics([event], using: keychain)
        XCTAssertEqual(try Vault.diagnostics(using: keychain), [event])
        items.locked = true
        XCTAssertThrowsError(try Vault.appendDiagnostics([Diagnostic(.offline, .warn)], using: keychain))
        items.locked = false
        XCTAssertEqual(try Vault.diagnostics(using: keychain), [event])
    }

    func testSystemStopReasonsDifferFromManualStops() {
        XCTAssertEqual(Diagnostic(stop: .userInitiated).level, .info)
        XCTAssertEqual(Diagnostic(stop: .userInitiated).code, .user_stopped)
        XCTAssertEqual(Diagnostic(stop: .noNetworkAvailable).code, .no_network)
        XCTAssertEqual(Diagnostic(stop: .unrecoverableNetworkChange).code, .network_change_stop)
        XCTAssertEqual(Diagnostic(stop: .superceded).code, .superseded)
        XCTAssertEqual(Diagnostic(stop: .connectionFailed).level, .error)
        XCTAssertEqual(Diagnostic(stop: .none).code, .stopped)
    }

    func testDiagnosticsAreSeparateBoundedAndClearableWithAnActiveProfile() throws {
        let items = Items()
        let keychain = items.keychain
        let profile = try Profile(name: "local")
        try Vault.add(profile, content: source(), using: keychain)
        XCTAssertTrue(try Vault.diagnostics(using: keychain).isEmpty)
        try Vault.appendDiagnostics([], using: keychain)
        XCTAssertEqual(items.rows.count, 1)
        let first = Diagnostic(.start, .info)
        let second = Diagnostic(.pump_failed, .error)
        try Vault.appendDiagnostics([first], using: keychain)
        try Vault.appendDiagnostics([second], using: keychain)
        XCTAssertEqual(try Vault.diagnostics(using: keychain), [first, second])
        XCTAssertEqual(items.rows["journal"]?[kSecAttrService as String] as? String, "ProtocolAlpha.diagnostics")

        items.rejectWrite = true
        XCTAssertThrowsError(try Vault.appendDiagnostics([Diagnostic(.offline, .warn)], using: keychain))
        XCTAssertEqual(try Vault.diagnostics(using: keychain), [first, second])
        items.locked = true
        XCTAssertThrowsError(try Vault.diagnostics(using: keychain))
        items.locked = false
        try Vault.clearDiagnostics(using: keychain)
        try Vault.clearDiagnostics(using: keychain)
        XCTAssertEqual(try Vault.list(using: keychain), [profile])
        XCTAssertTrue(try Vault.diagnostics(using: keychain).isEmpty)
    }

    func testEditKeepsPrivateRootInTheProfileOnly() throws {
        // Test vector: a public DER certificate for an ephemeral test CA. No signing key is stored.
        let root =
            "MIIBWzCCAQGgAwIBAgIJAJ2M3D0RbH5qMAoGCCqGSM49BAMCMB4xHDAaBgNVBAMTE0FscGhhIGlPUyBUZXN0IFJv" +
            "b3QwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMB4xHDAaBgNVBAMTE0FscGhhIGlPUyBUZXN0IFJv" +
            "b3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQRhJCY+pMH78Le0Fd1fgknP5BnA7jEYP4LIi8vTZfTBHGi2J87" +
            "DgYBYSb5C3VmTTQTqxMABY1n2LX8oIoUOL8yoyYwJDASBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIC" +
            "BDAKBggqhkjOPQQDAgNIADBFAiEA4gad3U4xZLklMaC2xqDB5FhRsg6PWOk1GuKpgt5g4CYCIBQLwwR3g9932EL1" +
            "HesjRFQYUiteQxjviRi5ZI3Msrxv"
        let items = Items()
        let bytes = try source(peerExtra: """
        https_endpoint = "alpha.example.com:8443"
        https_ca_der = "\(root)"
        """)
        defer { bytes.erase() }
        let info = try CoreLink.inspect(bytes)
        XCTAssertFalse(String(reflecting: info).contains(root))
        let profile = try Profile(name: "Home", server: info.server(for: info.transport))
        try Vault.add(profile, content: bytes, using: items.keychain)
        var settings = info.settings
        settings.transport = .https
        try Vault.update(profile, settings: settings, using: items.keychain)
        XCTAssertEqual(items.dataWrites, 1)
        XCTAssertTrue(try Vault.list(using: items.keychain).first?.server == "alpha.example.com:8443")
        let saved = try Vault.read(profile.id, using: items.keychain)
        defer { saved.erase() }
        XCTAssertNotNil(saved.data.range(of: Data(root.utf8)))
        XCTAssertEqual(try CoreLink.inspect(saved).settings, settings)
    }

    func testDamagedMetadataCannotHideOtherProfiles() throws {
        let items = Items()
        let first = try Profile(name: "Profile 1")
        let second = try Profile(name: "Profile 2")
        XCTAssertTrue(try Vault.list(using: items.keychain).isEmpty)
        for profile in [second, first] {
            try Vault.add(profile, content: source(), using: items.keychain)
        }
        items.malformed = [
            42,
            [kSecAttrAccount as String: "bad", kSecAttrLabel as String: "Invalid"],
            [kSecAttrAccount as String: UUID().uuidString],
            [kSecAttrAccount as String: UUID().uuidString, kSecAttrLabel as String: "\n"]
        ]
        XCTAssertEqual(try Vault.list(using: items.keychain), [first, second])
        XCTAssertEqual(items.reads, 0)
        try Vault.remove(first.id, using: items.keychain)
        XCTAssertEqual(try Vault.list(using: items.keychain), [second])
        XCTAssertThrowsError(try Vault.read(first.id, using: items.keychain))
    }

    func testAccessAndSaveFailuresDoNotDiscardTheInputOrOverwriteAnotherItem() throws {
        let items = Items()
        let profile = try Profile(name: "Home")
        let bytes = try source()
        items.group = "$(AppIdentifierPrefix)unresolved"
        XCTAssertThrowsError(try Vault.add(profile, content: bytes, using: items.keychain))
        items.group = "test.shared"
        items.rejectWrite = true
        XCTAssertThrowsError(try Vault.add(profile, content: bytes, using: items.keychain))
        items.rejectWrite = false
        try Vault.add(profile, content: bytes, using: items.keychain)
        XCTAssertThrowsError(try Vault.add(profile, content: source(), using: items.keychain))
        items.locked = true
        XCTAssertThrowsError(try Vault.list(using: items.keychain))
        XCTAssertThrowsError(try Vault.read(profile.id, using: items.keychain))
        items.locked = false
        XCTAssertEqual(try CoreLink.inspect(Vault.read(profile.id, using: items.keychain)).mtu, 1380)
        bytes.erase()
        XCTAssertThrowsError(try Vault.add(Profile(name: "Erased"), content: bytes, using: items.keychain))
    }

    func testAtomicEditAndRustRejectionLeaveTheLastGoodProfileReadable() throws {
        let items = Items()
        let profile = try Profile(name: "Before", server: "192.0.2.1:51820")
        try Vault.add(profile, content: source(), using: items.keychain)
        let renamed = try Profile(id: profile.id, name: "After", server: profile.server)
        func saved() throws -> ProfileSettings {
            try CoreLink.inspect(Vault.read(profile.id, using: items.keychain)).settings
        }
        let original = try saved()
        var changed = original
        changed.mtu = 1
        XCTAssertThrowsError(try Vault.update(renamed, settings: changed, using: items.keychain))
        XCTAssertEqual(items.updates, 0)
        changed.mtu = 1320
        items.rejectWrite = true
        XCTAssertThrowsError(try Vault.update(renamed, settings: changed, using: items.keychain))
        XCTAssertEqual(try Vault.list(using: items.keychain), [profile])
        XCTAssertEqual(try saved(), original)
        items.rejectWrite = false
        try Vault.update(renamed, settings: original, using: items.keychain)
        XCTAssertEqual(try Vault.list(using: items.keychain), [renamed])
        XCTAssertEqual(items.dataWrites, 1)
        try Vault.update(renamed, settings: changed, using: items.keychain)
        XCTAssertEqual(items.dataWrites, 2)
        XCTAssertEqual(try saved(), changed)
    }
}

import Foundation
import Security

/// One generic password per profile. Selection uses an opaque UUID. Network
/// Extension preferences never contain the profile or its keys.
enum Vault {
    typealias Item = [String: Any]

    /// Keep Security.framework at the boundary so tests can exercise the real
    /// queries and profile validation without provisioning a shared access group.
    struct Keychain {
        let group: String?
        let match: (Item) -> (OSStatus, Any?)
        let add: (Item) -> OSStatus
        let update: (Item, Item) -> OSStatus
        let remove: (Item) -> OSStatus

        static var device: Keychain {
            Keychain(
                group: Bundle.main.object(forInfoDictionaryKey: "AlphaKeychainGroup") as? String,
                match: { query in
                    var value: CFTypeRef?
                    let status = SecItemCopyMatching(query as CFDictionary, &value)
                    return (status, value)
                },
                add: { SecItemAdd($0 as CFDictionary, nil) },
                update: { SecItemUpdate($0 as CFDictionary, $1 as CFDictionary) },
                remove: { SecItemDelete($0 as CFDictionary) }
            )
        }
    }

    private static func query(_ keychain: Keychain, _ id: UUID? = nil) throws -> Item {
        guard let group = keychain.group, !group.isEmpty, !group.contains("$") else { throw AlphaError.storage }
        var query: Item = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessGroup as String: group,
            kSecAttrService as String: "ProtocolAlpha.profiles",
            kSecAttrSynchronizable as String: false
        ]
        if let id { query[kSecAttrAccount as String] = id.uuidString }
        return query
    }

    static func list(using keychain: Keychain = .device) throws -> [Profile] {
        var query = try query(keychain)
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        query[kSecReturnAttributes as String] = true
        let (status, value) = keychain.match(query)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let entries = value as? [Any] else { throw AlphaError.storage }
        // A damaged record stays untouched. Do not hide unrelated profiles or
        // read their private data while building the list.
        return entries.compactMap { entry -> Profile? in
            guard let item = entry as? Item, let raw = item[kSecAttrAccount as String] as? String,
                  let id = UUID(uuidString: raw), id.uuidString == raw,
                  let name = item[kSecAttrLabel as String] as? String else { return nil }
            let server = item[kSecAttrComment as String] as? String ?? ""
            return try? Profile(id: id, name: name, server: server)
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    static func read(_ id: UUID, using keychain: Keychain = .device) throws -> ProfileBytes {
        var query = try query(keychain, id)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecReturnData as String] = true
        let (status, value) = keychain.match(query)
        guard status == errSecSuccess, let data = value as? Data else { throw AlphaError.storage }
        return try ProfileBytes(data)
    }

    static func add(_ profile: Profile, content: ProfileBytes, using keychain: Keychain = .device) throws {
        guard !content.data.isEmpty else { throw AlphaError.input }
        var item = try query(keychain, profile.id)
        item[kSecAttrLabel as String] = profile.name
        item[kSecAttrComment as String] = profile.server
        item[kSecValueData as String] = content.data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard keychain.add(item) == errSecSuccess else { throw AlphaError.storage }
    }

    static func update(_ profile: Profile, settings: ProfileSettings, using keychain: Keychain = .device) throws {
        let bytes = try read(profile.id, using: keychain)
        defer { bytes.erase() }
        let current = try CoreLink.inspect(bytes)
        var fields: Item = [
            kSecAttrLabel as String: profile.name,
            kSecAttrComment as String: current.server(for: settings.transport)
        ]
        let replacement = current.settings == settings ? nil : try CoreLink.updated(bytes, settings: settings)
        defer {
            fields[kSecValueData as String] = nil
            replacement?.erase()
        }
        if let replacement { fields[kSecValueData as String] = replacement.data }
        // One atomic update leaves the original item usable if validation or storage fails.
        guard keychain.update(try query(keychain, profile.id), fields) == errSecSuccess else {
            throw AlphaError.storage
        }
    }

    static func remove(_ id: UUID, using keychain: Keychain = .device) throws {
        guard keychain.remove(try query(keychain, id)) == errSecSuccess else { throw AlphaError.storage }
    }
}

extension Vault {
    // A distinct service keeps journal data out of profile listings and makes
    // clearing the journal independent of any saved or running profile.
    private static func journalQuery(_ keychain: Keychain) throws -> Item {
        var item = try query(keychain)
        item[kSecAttrService as String] = "ProtocolAlpha.diagnostics"
        item[kSecAttrAccount as String] = "journal"
        return item
    }

    private static func snapshot(_ keychain: Keychain) throws -> Data? {
        var query = try journalQuery(keychain)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecReturnData as String] = true
        let (status, value) = keychain.match(query)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = value as? Data else { throw AlphaError.storage }
        return data
    }

    static func diagnostics(using keychain: Keychain = .device) throws -> [Diagnostic] {
        guard let data = try snapshot(keychain) else { return [] }
        return try DiagnosticHistory(data).rows
    }

    /// Only the extension writes, on one serial queue. Re-read on changes so
    /// a clear from the app cannot be undone by a cached snapshot.
    static func appendDiagnostics(_ rows: [Diagnostic], using keychain: Keychain = .device) throws {
        guard !rows.isEmpty else { return }
        let existing = try snapshot(keychain)
        // A locked Keychain throws above. Only a successfully read, damaged
        // snapshot may be replaced when a new event arrives.
        var history = existing.flatMap { try? DiagnosticHistory($0) } ?? DiagnosticHistory()
        history.append(rows)
        var item = try journalQuery(keychain)
        let bytes = try history.encoded()
        if existing == nil {
            item[kSecValueData as String] = bytes
            item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            guard keychain.add(item) == errSecSuccess else { throw AlphaError.storage }
        } else {
            let status = keychain.update(item, [kSecValueData as String: bytes])
            // If cleared during this update, discard the stale write.
            guard status == errSecSuccess || status == errSecItemNotFound else { throw AlphaError.storage }
        }
    }

    static func clearDiagnostics(using keychain: Keychain = .device) throws {
        let status = keychain.remove(try journalQuery(keychain))
        guard status == errSecSuccess || status == errSecItemNotFound else { throw AlphaError.storage }
    }
}

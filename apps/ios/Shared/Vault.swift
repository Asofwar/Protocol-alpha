import Foundation
import Security

/// One generic password per profile. Selection uses an opaque UUID. Network
/// Extension preferences never contain the profile or its keys.
enum Vault {
    private static func query(_ id: UUID? = nil) throws -> [String: Any] {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "AlphaKeychainGroup") as? String,
              !group.isEmpty, !group.contains("$") else { throw AlphaError.storage }
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessGroup as String: group,
            kSecAttrService as String: "ProtocolAlpha.profiles",
            kSecAttrSynchronizable as String: false
        ]
        if let id { query[kSecAttrAccount as String] = id.uuidString }
        return query
    }

    static func list() throws -> [Profile] {
        var query = try query()
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        query[kSecReturnAttributes as String] = true
        var value: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &value)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let entries = value as? [[String: Any]] else {
            throw AlphaError.storage
        }
        return try entries.map { item in
            guard let raw = item[kSecAttrAccount as String] as? String,
                  let id = UUID(uuidString: raw), let name = item[kSecAttrLabel as String] as? String
            else { throw AlphaError.storage }
            let server = item[kSecAttrComment as String] as? String ?? ""
            return try Profile(id: id, name: name, server: server)
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    static func read(_ id: UUID) throws -> ProfileBytes {
        var query = try query(id)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecReturnData as String] = true
        var value: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &value) == errSecSuccess, let data = value as? Data
        else { throw AlphaError.storage }
        return try ProfileBytes(data)
    }

    static func add(_ profile: Profile, content: ProfileBytes) throws {
        var item = try query(profile.id)
        item[kSecAttrLabel as String] = profile.name
        item[kSecAttrComment as String] = profile.server
        item[kSecValueData as String] = content.data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw AlphaError.storage }
    }

    static func update(_ profile: Profile, settings: ProfileSettings) throws {
        let bytes = try read(profile.id)
        let current = try CoreLink.inspect(bytes)
        var fields: [String: Any] = [
            kSecAttrLabel as String: profile.name,
            kSecAttrComment as String: current.server(for: settings.transport)
        ]
        let replacement = current.settings == settings ? nil : try CoreLink.updated(bytes, settings: settings)
        if let replacement { fields[kSecValueData as String] = replacement.data }
        // One atomic update leaves the original item usable if validation or storage fails.
        guard SecItemUpdate(try query(profile.id) as CFDictionary, fields as CFDictionary) == errSecSuccess
        else { throw AlphaError.storage }
    }

    static func remove(_ id: UUID) throws {
        guard SecItemDelete(try query(id) as CFDictionary) == errSecSuccess else { throw AlphaError.storage }
    }
}

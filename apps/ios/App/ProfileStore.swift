import Foundation

/// Serialize reads and atomic writes off the main actor. SwiftUI receives
/// names, settings and counters only.
actor ProfileStore {
    func list() throws -> [Profile] { try Vault.list() }

    func inspect(_ id: UUID) throws -> ProfileInfo {
        try CoreLink.inspect(Vault.read(id))
    }

    func add(_ bytes: ProfileBytes, name: String) throws -> Profile {
        let info = try CoreLink.inspect(bytes)
        let profile = try Profile(name: name, server: info.server(for: info.transport))
        try unique(profile)
        try Vault.add(profile, content: bytes)
        return profile
    }

    func update(_ id: UUID, name: String, settings: ProfileSettings) throws {
        let profile = try Profile(id: id, name: name)
        try unique(profile)
        try Vault.update(profile, settings: settings)
    }

    func remove(_ id: UUID) throws { try Vault.remove(id) }

    private func unique(_ profile: Profile) throws {
        guard try !Vault.list().contains(where: { existing in
            existing.id != profile.id && existing.name.caseInsensitiveCompare(profile.name) == .orderedSame
        }) else { throw AlphaError.name }
    }

    func preview(_ bytes: ProfileBytes) throws -> ProfileInfo {
        try CoreLink.inspect(bytes)
    }

    func file(_ url: URL) throws -> ProfileBytes {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var data = Data()
        do {
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true, (values.fileSize ?? 0) <= ProfileBytes.limit else {
                throw AlphaError.file
            }
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            // File size can change after the metadata check.
            while var chunk = try handle.read(upToCount: ProfileBytes.limit + 1 - data.count), !chunk.isEmpty {
                defer { chunk.resetBytes(in: chunk.indices) }
                data.append(chunk)
                guard data.count <= ProfileBytes.limit else { throw AlphaError.file }
            }
            return try ProfileBytes(data)
        } catch {
            data.resetBytes(in: data.indices)
            throw AlphaError.file
        }
    }
}

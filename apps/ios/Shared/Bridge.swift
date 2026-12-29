import Darwin
import Foundation

/// Keep the TOML out of view models and logs. Swift/OS frameworks can make
/// their own copies. Wipe the buffer we own as soon as we are done with it.
final class ProfileBytes {
    static let limit = 64 * 1024
    private(set) var data: Data

    init(_ data: Data) throws {
        guard !data.isEmpty, data.count <= Self.limit else { throw AlphaError.input }
        self.data = data
    }

    deinit { erase() }

    func erase() {
        data.resetBytes(in: data.indices)
        data.removeAll(keepingCapacity: false)
    }
}

/// One private socket pair per channel. Control calls run serially off the main thread.
/// Each descriptor stays open until the last in-flight operation releases the link.
final class CoreLink {
    let packet: Int32
    private let control: Int32

    private init() throws {
        let pair = alpha_ios_open()
        guard pair >= 0 else { throw AlphaError.startup }
        control = Int32(truncatingIfNeeded: pair >> 32)
        packet = Int32(truncatingIfNeeded: pair)
        var on: Int32 = 1
        var timeout = timeval(tv_sec: 20, tv_usec: 0)
        for fd in [control, packet] {
            guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout.size(ofValue: on))) == 0
            else { throw AlphaError.startup }
        }
        for option in [SO_SNDTIMEO, SO_RCVTIMEO] {
            guard setsockopt(control, SOL_SOCKET, option, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout))) == 0
            else { throw AlphaError.startup }
        }
    }

    deinit {
        Darwin.close(control)
        Darwin.close(packet)
    }

    /// Stop the Rust worker also when a pending command is blocked waiting for a reply.
    func interrupt() {
        shutdown(control, SHUT_RDWR)
    }

    static func open(_ profile: ProfileBytes) throws -> (CoreLink, ProfileInfo) {
        let link = try CoreLink()
        try link.writeFrame(profile.data)
        return (link, try link.reply(ProfileInfo.self))
    }

    static func inspect(_ profile: ProfileBytes) throws -> ProfileInfo {
        try open(profile).1
    }

    static func updated(_ profile: ProfileBytes, settings: ProfileSettings) throws -> ProfileBytes {
        let (link, _) = try open(profile)
        try link.writeFrame(Data("U".utf8))
        try link.writeFrame(JSONEncoder().encode(settings))
        var data = try link.readFrame()
        guard data.starts(with: "[interface]".utf8) else {
            defer { data.resetBytes(in: data.indices) }
            throw link.error(from: data) ?? .input
        }
        return try ProfileBytes(data)
    }

    private struct Ready: Decodable {
        let ok: Bool
        let remote_ip: String
    }
    private struct Event: Decodable { let type: String }
    private struct Failure: Decodable { let error: String }

    func start() throws -> String {
        try writeFrame(Data("S".utf8))
        let ready = try reply(Ready.self)
        guard ready.ok, !ready.remote_ip.isEmpty else { throw AlphaError.startup }
        return ready.remote_ip
    }

    func diagnostics() throws -> [Diagnostic] {
        try writeFrame(Data("J".utf8))
        let data = try readFrame()
        // A future diagnostic field must never stop a healthy tunnel.
        return (try? JSONDecoder().decode([Diagnostic].self, from: data)) ?? []
    }

    func workerStopped() throws -> Bool {
        // Drain a bounded number per tick. The Rust queue holds at most 64 events.
        for _ in 0..<64 {
            try writeFrame(Data("E".utf8))
            guard let event = try reply(Event?.self) else { break }
            if event.type == "stopped" { return true }
        }
        return false
    }

    func stats() throws -> TunnelStats {
        try writeFrame(Data([Operation.stats.rawValue]))
        return try reply(TunnelStats.self)
    }

    func probe(_ op: Operation) throws -> ExitInfo {
        guard op != .stats else { throw AlphaError.exit }
        try writeFrame(Data([op.rawValue]))
        return try reply(ExitInfo.self)
    }

    private func error(from data: Data) -> AlphaError? {
        guard let failure = try? JSONDecoder().decode(Failure.self, from: data) else { return nil }
        return AlphaError(core: failure.error)
    }

    private func reply<T: Decodable>(_ type: T.Type) throws -> T {
        let data = try readFrame()
        do { return try JSONDecoder().decode(type, from: data) }
        catch { throw self.error(from: data) ?? .startup }
    }

    private func writeFrame(_ data: Data) throws {
        guard !data.isEmpty, data.count <= ProfileBytes.limit else { throw AlphaError.input }
        var length = UInt32(data.count).bigEndian
        try withUnsafeBytes(of: &length) { try writeAll($0) }
        try data.withUnsafeBytes { try writeAll($0) }
    }

    private func writeAll(_ bytes: UnsafeRawBufferPointer) throws {
        guard let start = bytes.baseAddress else { throw AlphaError.startup }
        var at = 0
        while at < bytes.count {
            let n = Darwin.send(control, start.advanced(by: at), bytes.count - at, 0)
            if n < 0 && errno == EINTR { continue }
            guard n > 0 else { throw AlphaError.startup }
            at += n
        }
    }

    private func readFrame() throws -> Data {
        var length: UInt32 = 0
        try withUnsafeMutableBytes(of: &length) { try readAll($0) }
        let count = Int(UInt32(bigEndian: length))
        guard count > 0, count <= ProfileBytes.limit else { throw AlphaError.startup }
        var data = Data(count: count)
        do {
            try data.withUnsafeMutableBytes { try readAll($0) }
            return data
        } catch {
            data.resetBytes(in: data.indices)
            throw error
        }
    }

    private func readAll(_ bytes: UnsafeMutableRawBufferPointer) throws {
        guard let start = bytes.baseAddress else { throw AlphaError.startup }
        var at = 0
        while at < bytes.count {
            let n = Darwin.recv(control, start.advanced(by: at), bytes.count - at, 0)
            if n < 0 && errno == EINTR { continue }
            guard n > 0 else { throw AlphaError.startup }
            at += n
        }
    }
}

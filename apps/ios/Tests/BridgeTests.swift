import Foundation
import XCTest
@testable import Alpha

final class BridgeTests: XCTestCase {
    // Fixture keys are generated per test. No session starts and the endpoint is never contacted.
    private func profile(extra: String = "") throws -> ProfileBytes {
        func key() -> String {
            Data((0..<32).map { _ in UInt8.random(in: 0...255) }).base64EncodedString()
        }
        return try ProfileBytes(Data("""
        [interface]
        address = ["10.1.0.2/32", "fd00::2/128"]
        private_key = "\(key())"
        \(extra)
        [[peer]]
        public_key = "\(key())"
        psk = "\(key())"
        allowed_ips = ["0.0.0.0/0", "::/0"]
        endpoint = "[2001:db8::1]:4040"
        https_endpoint = "alpha.example.com"
        https_path = "/\(UUID().uuidString)"
        """.utf8))
    }

    func testInspectAndEditWithoutTunnelOrAccount() throws {
        let source = try profile()
        let info = try CoreLink.inspect(source)
        XCTAssertEqual(info.endpoint, "[2001:db8::1]:4040")
        XCTAssertEqual(info.httpsEndpoint, "alpha.example.com")
        XCTAssertEqual(info.modes, [.auto, .udp, .https])
        XCTAssertEqual(info.transport, .auto)
        XCTAssertFalse(info.pq)
        let settings = ProfileSettings(mtu: 1320, dns: ["fd00::53"], transport: .https, allowedIPs: ["fd00::/64"])
        let edited = try CoreLink.updated(source, settings: settings)
        let checked = try CoreLink.inspect(edited)
        XCTAssertEqual(checked.settings, settings)
        XCTAssertEqual(checked.addresses, info.addresses)
        XCTAssertEqual(try CoreLink.inspect(source).transport, .auto)
        source.erase()
        XCTAssertTrue(source.data.isEmpty)
    }

    func testRejectTruncationOversizeAndAndroidRules() throws {
        XCTAssertThrowsError(try ProfileBytes(Data()))
        XCTAssertThrowsError(try ProfileBytes(Data(count: ProfileBytes.limit + 1)))
        XCTAssertThrowsError(try CoreLink.inspect(ProfileBytes(Data("[interface]".utf8))))
        let filtered = try profile(extra: "included_apps = [\"com.example.bank\"]")
        XCTAssertThrowsError(try CoreLink.inspect(filtered)) { error in
            XCTAssertEqual(error as? AlphaError, .apps)
        }
        let invalid = try profile(extra: "mtu = 1279")
        XCTAssertThrowsError(try CoreLink.inspect(invalid)) { error in
            XCTAssertEqual(error as? AlphaError, .mtu)
        }
    }

    func testProfileIdentityAndName() throws {
        let id = UUID()
        XCTAssertEqual(try Profile(id: id, name: "  Стокгольм ").name, "Стокгольм")
        XCTAssertThrowsError(try Profile(name: "  "))
        XCTAssertThrowsError(try Profile(name: "A\nB"))
        XCTAssertThrowsError(try Profile(name: String(repeating: "ф", count: 65)))
    }

    func testDecodeNonSecretRuntimeReplies() throws {
        let json = Data(#"{"rx_bytes":20,"tx_bytes":55,"last_handshake_ms":123,"transport":"udp","endpoint":null}"#.utf8)
        let stats = try JSONDecoder().decode(TunnelStats.self, from: json)
        XCTAssertEqual(stats.sent, 55)
        XCTAssertEqual(stats.received, 20)
        XCTAssertEqual(stats.transport, .udp)
        let result = Data(#"{"ip":"2001:db8::2","country":"SE","tcp_ms":11}"#.utf8)
        XCTAssertEqual(try JSONDecoder().decode(ExitInfo.self, from: result).latency, 11)
    }
}

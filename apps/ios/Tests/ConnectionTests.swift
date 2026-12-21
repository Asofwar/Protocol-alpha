import NetworkExtension
import SwiftUI
import XCTest
@testable import Alpha

final class ConnectionTests: XCTestCase {
    func testProfileRowFitsCompactAndWidePhonesWithLargeText() async throws {
        try await MainActor.run {
            let model = TunnelController()
            let profiles = [
                try Profile(name: "Дом", server: "alpha.example"),
                try Profile(name: "Стокгольм через Москву · основной маршрут",
                            server: "[2001:db8:f012:abcd::1234]:51820")
            ]
            for width in [CGFloat(320), CGFloat(430)] {
                for scale in [DynamicTypeSize.large, .accessibility3] {
                    for profile in profiles {
                        let row = ProfileRow(profile: profile) {}
                            .environmentObject(model)
                            .environment(\.dynamicTypeSize, scale)
                        let host = UIHostingController(rootView: row)
                        // Leave space for grouped list margins and row insets.
                        let available = width - 64
                        let size = host.sizeThatFits(in: CGSize(width: available, height: 1_500))
                        XCTAssertGreaterThanOrEqual(size.height, 44)
                        XCTAssertLessThan(size.height, 1_500)
                        XCTAssertLessThanOrEqual(size.width, available + 1)
                    }
                }
            }
        }
    }

    private func status(_ profile: UUID, _ session: UUID, transport: Transport = .https, probe: Bool = false) -> LiveStatus {
        let stats = TunnelStats(received: 44, sent: 20, lastHandshake: 15, transport: transport, endpoint: nil)
        let exit = probe ? ExitInfo(ip: "2001:db8::1", country: "SE", latency: 7) : nil
        return LiveStatus(profileID: profile, sessionID: session, stats: stats, exit: exit)
    }

    func testSwitchRejectsLateResultsAndClearsTheExit() {
        let first = UUID(), second = UUID(), session = UUID()
        var state = Connection()
        state.observe(first, status: .connected)
        let tag = state.generation
        let probe = status(first, session, probe: true)
        XCTAssertTrue(state.received(status(first, session), for: tag, operation: .stats))
        XCTAssertTrue(state.received(probe, for: tag, operation: .ipv6))
        XCTAssertEqual(state.result?.country, "SE")
        state.observe(second, status: .connected)
        XCTAssertNil(state.result)
        XCTAssertFalse(state.received(probe, for: tag, operation: .ipv6))
        XCTAssertFalse(state.received(probe, for: state.generation, operation: .ipv6))
        XCTAssertNil(state.current)
        state.observe(second, status: .disconnected)
        XCTAssertNil(state.active)
    }

    func testProbeCanStartTheFirstHandshake() {
        let profile = UUID(), session = UUID()
        var state = Connection()
        state.observe(profile, status: .connected)
        let tag = state.generation
        let stats = TunnelStats(received: 0, sent: 0, lastHandshake: nil, transport: nil, endpoint: nil)
        let idle = LiveStatus(profileID: profile, sessionID: session, stats: stats, exit: nil)
        XCTAssertTrue(state.received(idle, for: tag, operation: .stats))
        XCTAssertTrue(state.received(status(profile, session, probe: true), for: tag, operation: .ipv6))
        XCTAssertEqual(state.result?.country, "SE")
    }

    func testSessionAndTransportChangesNeverReuseThePreviousExit() {
        let profile = UUID(), session = UUID()
        var state = Connection()
        state.observe(profile, status: .connected)
        let tag = state.generation
        XCTAssertTrue(state.received(status(profile, session), for: tag, operation: .stats))
        XCTAssertFalse(state.received(status(profile, UUID(), probe: true), for: tag, operation: .ipv4))
        XCTAssertTrue(state.received(status(profile, session, probe: true), for: tag, operation: .ipv6))
        XCTAssertTrue(state.received(status(profile, session, transport: .udp), for: tag, operation: .stats))
        XCTAssertNil(state.result)
        state.observe(profile, status: .reasserting)
        state.observe(profile, status: .connected)
        XCTAssertFalse(state.received(status(profile, session), for: tag, operation: .stats))
    }
}

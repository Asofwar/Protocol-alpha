import NetworkExtension
import XCTest
@testable import Alpha

final class RoutesTests: XCTestCase {
    private func make(_ addresses: [String], _ routes: [String], dns: [String] = []) throws -> NEPacketTunnelNetworkSettings {
        try ProfileInfo(addresses: addresses, dns: dns, mtu: 1350, allowedIPs: routes, endpoint: nil,
                        httpsEndpoint: "alpha.example.com", transport: .https, pq: false)
            .networkSettings(remote: "2001:db8::1")
    }

    func testDualStackMasksAndDefaultRoutes() throws {
        let plan = try make(["10.2.3.4/32", "fd00::2/128"], ["0.0.0.0/0", "::/0"], dns: ["10.2.3.1"])
        XCTAssertEqual(plan.tunnelRemoteAddress, "2001:db8::1")
        XCTAssertEqual(plan.mtu?.intValue, 1350)
        XCTAssertEqual(plan.ipv4Settings?.subnetMasks, ["255.255.255.255"])
        XCTAssertEqual(plan.ipv4Settings?.includedRoutes?.first?.destinationSubnetMask, "0.0.0.0")
        XCTAssertEqual(plan.ipv6Settings?.networkPrefixLengths.first?.intValue, 128)
        XCTAssertEqual(plan.ipv6Settings?.includedRoutes?.first?.destinationNetworkPrefixLength.intValue, 0)
        XCTAssertEqual(plan.dnsSettings?.servers, ["10.2.3.1"])
        XCTAssertEqual(plan.dnsSettings?.matchDomains, [""])
    }

    func testSplitAndMissingAddressNeverBecomeFullTunnel() throws {
        let plan = try make(["10.2.3.4/23"], ["10.2.3.0/26"])
        XCTAssertEqual(plan.ipv4Settings?.subnetMasks, ["255.255.254.0"])
        XCTAssertEqual(plan.ipv4Settings?.includedRoutes?.first?.destinationSubnetMask, "255.255.255.192")
        XCTAssertNil(plan.ipv6Settings)
        XCTAssertNil(plan.dnsSettings)
        XCTAssertThrowsError(try make(["10.2.3.4/32"], ["::/0"]))
        XCTAssertThrowsError(try make(["fd00::2/128"], ["fd00::/129"]))
        XCTAssertThrowsError(try make(["fd00::2/128"], []))
    }
}

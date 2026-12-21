import Network
import NetworkExtension

/// Rust normalizes the route network addresses and leaves the host bits
/// in the interface addresses intact. Convert only the prefixes Apple needs.
private struct Prefix {
    let address: String
    let length: Int
    let ipv6: Bool

    init(_ text: String) throws {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let host = parts.first, let bits = parts.last,
              let length = Int(bits), length >= 0 else { throw AlphaError.route }
        address = String(host)
        if IPv4Address(address) != nil && length <= 32 {
            ipv6 = false
        } else if IPv6Address(address) != nil && length <= 128 {
            ipv6 = true
        } else {
            throw AlphaError.route
        }
        self.length = length
    }

    var mask: String {
        let bits = UInt32.max << (32 - length)
        return [24, 16, 8, 0].map { String((bits >> $0) & 255) }.joined(separator: ".")
    }
}

extension ProfileInfo {
    func networkSettings(remote: String) throws -> NEPacketTunnelNetworkSettings {
        let addresses = try addresses.map(Prefix.init)
        let routes = try allowedIPs.map(Prefix.init)
        let v4 = addresses.filter { !$0.ipv6 }
        let v6 = addresses.filter(\.ipv6)
        let routes4 = routes.filter { !$0.ipv6 }
        let routes6 = routes.filter(\.ipv6)
        guard !addresses.isEmpty, !routes.isEmpty,
              routes4.isEmpty || !v4.isEmpty, routes6.isEmpty || !v6.isEmpty
        else { throw AlphaError.route }
        let result = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remote)
        result.mtu = NSNumber(value: mtu)
        if !v4.isEmpty {
            let ipv4 = NEIPv4Settings(addresses: v4.map(\.address), subnetMasks: v4.map(\.mask))
            ipv4.includedRoutes = routes4.map { NEIPv4Route(destinationAddress: $0.address, subnetMask: $0.mask) }
            result.ipv4Settings = ipv4
        }
        if !v6.isEmpty {
            let ipv6 = NEIPv6Settings(addresses: v6.map(\.address),
                                      networkPrefixLengths: v6.map { NSNumber(value: $0.length) })
            ipv6.includedRoutes = routes6.map {
                NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.length))
            }
            result.ipv6Settings = ipv6
        }
        if !dns.isEmpty {
            let resolvers = NEDNSSettings(servers: dns)
            resolvers.matchDomains = [""]
            resolvers.matchDomainsNoSearch = true
            result.dnsSettings = resolvers
        }
        return result
    }
}

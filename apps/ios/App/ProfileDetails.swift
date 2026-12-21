import SwiftUI

struct ProfileSections: View {
    let info: ProfileInfo

    var body: some View {
        Section(localized("Сервер", "Server")) {
            LabeledContent(localized("Режим", "Mode"), value: info.transport.title)
            if let udp = info.endpoint { LabeledContent("UDP", value: udp).privacySensitive() }
            if let https = info.httpsEndpoint { LabeledContent("HTTPS", value: https).privacySensitive() }
            LabeledContent(localized("Аутентификация", "Authentication"),
                           value: info.pq ? "X25519 + ML-KEM" : "X25519")
        }
        Section(localized("Сеть", "Network")) {
            addresses(localized("Адреса", "Addresses"), info.addresses)
            LabeledContent("MTU", value: String(info.mtu))
            if !info.dns.isEmpty { addresses("DNS", info.dns) }
            addresses(localized("Маршруты", "Routes"), info.allowedIPs)
        }
        .privacySensitive()
    }

    @ViewBuilder private func addresses(_ label: String, _ values: [String]) -> some View {
        if values.count <= 3 {
            LabeledContent(label, value: values.joined(separator: "\n"))
        } else {
            DisclosureGroup(label + " (\(values.count))") {
                ForEach(values.indices, id: \.self) { Text(values[$0]) }
            }
        }
    }
}

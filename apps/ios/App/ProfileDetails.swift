import SwiftUI

struct ProfileDetails: View {
    let profile: Profile
    @EnvironmentObject private var model: TunnelController
    let removed: () -> Void
    @State private var info: ProfileInfo?
    @State private var editing = false
    @State private var removing = false

    private var active: Bool { model.connection.active == profile.id }

    var body: some View {
        List {
            Section {
                HStack {
                    Text(localized("Подключение", "Connection"))
                    Spacer()
                    ProfileToggle(profile: profile)
                }
            }
            if active {
                if let stats = model.connection.current?.stats {
                    traffic(stats)
                    exitCheck
                } else {
                    ProgressView(localized("Подключение…", "Connecting…"))
                }
            }
            if let info { ProfileSections(info: info) }
            if !active {
                Section {
                    Button(localized("Удалить профиль", "Delete profile"), role: .destructive) { removing = true }
                        .disabled(model.busy)
                }
            }
        }
        .navigationTitle(profile.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if !active && info != nil {
                ToolbarItem(placement: .primaryAction) {
                    Button(localized("Изменить", "Edit")) { editing = true }.disabled(model.busy)
                }
            }
        }
        .task(id: profile.id) { await load() }
        .sheet(isPresented: $editing, onDismiss: { Task { await load() } }) {
            if let info { ProfileEditor(profile: profile, info: info) }
        }
        .confirmationDialog(localized("Удалить профиль и ключи с iPhone?", "Delete this profile and its keys?"),
                            isPresented: $removing, titleVisibility: .visible) {
            Button(localized("Удалить", "Delete"), role: .destructive) {
                Task {
                    do {
                        try await model.remove(profile.id)
                        removed()
                    } catch { model.issue = error as? AlphaError ?? .storage }
                }
            }
            Button(localized("Отмена", "Cancel"), role: .cancel) {}
        }
    }

    private func load() async {
        do { info = try await model.store.inspect(profile.id) }
        catch { model.issue = error as? AlphaError ?? .storage }
    }

    private func traffic(_ stats: TunnelStats) -> some View {
        Section(localized("Сеанс", "Session")) {
            LabeledContent(localized("Состояние", "Status"),
                           value: stats.transport?.title ?? localized("Подключение…", "Connecting…"))
            if let last = stats.lastHandshake {
                LabeledContent(localized("Обмен ключами", "Handshake")) {
                    Text(Date(timeIntervalSince1970: Double(last) / 1000), style: .relative)
                }
            }
            LabeledContent(localized("Получено", "Received"), value: size(stats.received))
            LabeledContent(localized("Отправлено", "Sent"), value: size(stats.sent))
        }
        .monospacedDigit()
    }

    private func size(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
    }

    private var exitCheck: some View {
        Section {
            if let result = model.connection.result {
                LabeledContent("IP", value: result.ip).privacySensitive()
                LabeledContent(localized("Страна", "Country"),
                               value: Locale.current.localizedString(forRegionCode: result.country) ?? result.country)
                LabeledContent(localized("Задержка TCP", "TCP latency"),
                               value: "\(result.latency) " + localized("мс", "ms"))
            }
            probe(.ipv4, "IPv4")
            probe(.ipv6, "IPv6")
        } header: {
            Text(localized("Выход в интернет", "Internet exit"))
        } footer: {
            Text(localized("По нажатию Alpha свяжется с Cloudflare через выбранный профиль. Другие сайты могут видеть другой адрес.",
                           "This contacts Cloudflare through the selected profile. Other sites may see a different address."))
        }
    }

    private func probe(_ op: Operation, _ family: String) -> some View {
        Button {
            Task { await model.refresh(op) }
        } label: {
            HStack {
                Text(localized("Проверить ", "Check ") + family)
                Spacer()
                if model.checking == op { ProgressView() }
            }
        }
        .disabled(model.checking != nil || model.busy)
    }
}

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

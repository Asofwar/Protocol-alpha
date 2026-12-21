import SwiftUI

struct ProfileEditor: View {
    let profile: Profile
    let info: ProfileInfo

    @EnvironmentObject private var model: TunnelController
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var mode: Transport
    @State private var mtu: String
    @State private var dns: String
    @State private var routes: String
    @State private var issue: AlphaError?

    init(profile: Profile, info: ProfileInfo) {
        self.profile = profile
        self.info = info
        _name = State(initialValue: profile.name)
        _mode = State(initialValue: info.transport)
        _mtu = State(initialValue: String(info.mtu))
        _dns = State(initialValue: info.dns.joined(separator: "\n"))
        _routes = State(initialValue: info.allowedIPs.joined(separator: "\n"))
    }

    var body: some View {
        NavigationStack {
            Form {
                Section(localized("Профиль", "Profile")) {
                    TextField(localized("Имя", "Name"), text: $name)
                    Picker(localized("Режим", "Mode"), selection: $mode) {
                        ForEach(info.modes, id: \.self) { Text($0.title).tag($0) }
                    }
                    .disabled(info.modes.count == 1)
                    LabeledContent("MTU") {
                        TextField("MTU", text: $mtu)
                            .multilineTextAlignment(.trailing)
                            .keyboardType(.numberPad)
                    }
                }
                Section("DNS") {
                    TextField(localized("Адреса DNS-серверов", "DNS server addresses"), text: $dns, axis: .vertical)
                        .lineLimit(1...5)
                }
                Section {
                    TextField(localized("Подсети", "Networks"), text: $routes, axis: .vertical)
                        .lineLimit(3...10)
                } header: {
                    Text(localized("Маршруты", "Routes"))
                } footer: {
                    Text(localized("Укажите подсети через запятую или по одной на строке. Для всего трафика нужны 0.0.0.0/0 и ::/0.",
                                   "Separate networks with commas or line breaks. Use 0.0.0.0/0 and ::/0 for all traffic."))
                }
            }
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .disabled(model.busy)
            .navigationTitle(localized("Изменить профиль", "Edit profile"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(localized("Отмена", "Cancel")) { dismiss() }
                        .disabled(model.busy)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(localized("Сохранить", "Save")) { Task { await save() } }
                        .disabled(model.busy || model.connection.active == profile.id)
                }
            }
        }
        .interactiveDismissDisabled(model.busy)
        .alert(item: $issue) { $0.alert }
    }

    private func save() async {
        guard let count = UInt16(mtu) else { issue = .input; return }
        func entries(_ value: String) -> [String] {
            value.split { $0 == "," || $0.isWhitespace }.map(String.init)
        }
        let settings = ProfileSettings(mtu: count, dns: entries(dns), transport: mode, allowedIPs: entries(routes))
        do {
            try await model.edit(profile.id, name: name, settings: settings)
            dismiss()
        } catch { issue = error as? AlphaError ?? .storage }
    }
}

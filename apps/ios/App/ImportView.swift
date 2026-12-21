import SwiftUI

enum ImportSource: Identifiable {
    case file(URL), camera, link

    var id: Int {
        switch self {
        case .file: 0
        case .camera: 1
        case .link: 2
        }
    }
}

struct ImportView: View {
    let source: ImportSource
    @EnvironmentObject private var model: TunnelController
    @Environment(\.dismiss) private var dismiss
    @State private var input = ""
    @State private var invitation: Invitation?
    @State private var pending: ProfileBytes?
    @State private var info: ProfileInfo?
    @State private var name = ""
    @State private var issue: AlphaError?
    @State private var working = false
    @State private var claimed = false
    @State private var discard = false
    @State private var scanError: AlphaError?

    var body: some View {
        NavigationStack {
            Group {
                if working {
                    ProgressView(localized("Получаем настройки…", "Reading settings…"))
                } else if let info {
                    Form {
                        nameField
                        ProfileSections(info: info)
                    }
                } else if let invitation {
                    confirmation(invitation)
                } else {
                    switch source {
                    case .file:
                        ContentUnavailableView(localized("Профиль не загружен", "Profile not loaded"),
                                               systemImage: "doc.badge.ellipsis")
                    case .camera:
                        if let scanError {
                            ContentUnavailableView {
                                Label(localized("QR-код не принят", "Could not use this QR code"), systemImage: "qrcode")
                            } description: {
                                Text(scanError.message)
                            } actions: {
                                Button(localized("Сканировать ещё раз", "Scan again")) { self.scanError = nil }
                            }
                        } else {
                            Scanner(receive: scan)
                        }
                    case .link:
                        pasteLink
                    }
                }
            }
            .navigationTitle(localized("Добавить профиль", "Add profile"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(localized("Отмена", "Cancel")) {
                        if claimed { discard = true } else { dismiss() }
                    }
                    .disabled(working)
                }
                if info != nil {
                    ToolbarItem(placement: .confirmationAction) {
                        Button(localized("Сохранить", "Save")) { Task { await save() } }
                            .disabled(working || model.busy)
                    }
                }
            }
            .confirmationDialog(localized("Ссылка уже использована. Удалить полученные настройки?",
                                          "The link was used. Discard these settings?"),
                                isPresented: $discard, titleVisibility: .visible) {
                Button(localized("Удалить", "Discard"), role: .destructive) { dismiss() }
                Button(localized("Отмена", "Cancel"), role: .cancel) {}
            }
        }
        .interactiveDismissDisabled(working || claimed)
        .alert(item: $issue) { $0.alert }
        .task {
            guard case .file(let url) = source else { return }
            working = true
            defer { working = false }
            do {
                let bytes = try await model.store.file(url)
                try await preview(bytes, title: url.deletingPathExtension().lastPathComponent)
            } catch { issue = error as? AlphaError ?? .file }
        }
        .onDisappear {
            pending?.erase()
            input = ""
            invitation = nil
        }
    }

    private var nameField: some View {
        Section(localized("Имя профиля", "Profile name")) {
            TextField(localized("Имя", "Name"), text: $name)
                .autocorrectionDisabled()
        }
    }

    private var pasteLink: some View {
        Form {
            Section {
                SecureField(localized("Ссылка из панели Alpha", "Link from the Alpha panel"), text: $input)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .onSubmit(parse)
                Button(localized("Проверить ссылку", "Check link"), action: parse)
                    .disabled(input.isEmpty)
            } footer: {
                Text(localized("Вставьте ссылку целиком. Сначала вы увидите адрес сервера.",
                               "Paste the entire link. You can check the server address before continuing."))
            }
        }
    }

    private func confirmation(_ invitation: Invitation) -> some View {
        Form {
            Section {
                Text(invitation.domain).font(.headline).fixedSize(horizontal: false, vertical: true)
            } header: {
                Text(localized("Проверьте адрес сервера", "Check the server"))
            } footer: {
                Text(localized("После получения новых ключей старый профиль отключится. Ссылка действует один раз.",
                               "Receiving new keys will disable the old profile. The link works only once."))
            }
            nameField
            Button(localized("Получить профиль", "Get profile")) { Task { await claim(invitation) } }
                .disabled(model.busy || working)
        }
    }

    private func scan(_ text: String) {
        if text.hasPrefix("https://") {
            input = text
            parse()
            return
        }
        working = true
        Task {
            defer { working = false }
            do { try await preview(ProfileBytes(Data(text.utf8)), title: "Alpha") }
            catch { scanError = error as? AlphaError ?? .input }
        }
    }

    private func parse() {
        defer { input = "" }
        do {
            let ticket = try Invitation(input)
            name = suggestedName(ticket.domain)
            invitation = ticket
        } catch {
            if case .camera = source { scanError = .invitation } else { issue = .invitation }
        }
    }

    private func suggestedName(_ title: String) -> String {
        let candidate = (try? Profile(name: title))?.name ?? "Alpha"
        var result = candidate
        var suffix = 2
        while duplicate(result) {
            result = String(candidate.prefix(48)) + " \(suffix)"
            suffix += 1
        }
        return result
    }

    private func duplicate(_ value: String) -> Bool {
        model.profiles.contains { $0.name.caseInsensitiveCompare(value) == .orderedSame }
    }

    private func preview(_ bytes: ProfileBytes, title: String) async throws {
        let view = try await model.store.preview(bytes)
        name = suggestedName(title)
        pending = bytes
        info = view
    }

    private func claim(_ ticket: Invitation) async {
        guard !working, invitation === ticket else { return }
        working = true
        defer { working = false }
        do {
            let profile = try Profile(name: name)
            guard !duplicate(profile.name) else { throw AlphaError.name }
            invitation = nil
            let bytes = try await ticket.receive()
            try await preview(bytes, title: profile.name)
            claimed = true
            try await model.add(bytes, name: name)
            dismiss()
        } catch { issue = error as? AlphaError ?? .invitation }
    }

    private func save() async {
        guard let pending, !working else { return }
        working = true
        defer { working = false }
        do {
            try await model.add(pending, name: name)
            dismiss()
        } catch { issue = error as? AlphaError ?? .storage }
    }
}

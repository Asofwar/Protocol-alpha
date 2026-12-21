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

@MainActor
struct ImportView: View {
    let source: ImportSource
    @EnvironmentObject private var model: TunnelController
    @Environment(\.dismiss) private var dismiss
    @State private var state = ImportState()
    @State private var input = ""
    @State private var name = ""
    @State private var issue: AlphaError?
    @State private var discard = false

    var body: some View {
        NavigationStack {
            content
                .navigationTitle(localized("Добавить профиль", "Add profile"))
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(localized("Отмена", "Cancel")) {
                            if state.claimed { discard = true } else { dismiss() }
                        }
                        .disabled(state.working)
                    }
                    if case .ready = state.phase {
                        ToolbarItem(placement: .confirmationAction) {
                            Button(localized("Сохранить", "Save")) { Task { await save() } }
                                .disabled(model.busy)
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
        .interactiveDismissDisabled(state.working || state.claimed)
        .alert(item: $issue) { $0.alert }
        .task {
            guard case .file(let url) = source, case .input = state.phase else { return }
            name = suggestedName(url.deletingPathExtension().lastPathComponent)
            await state.load({ try await model.store.file(url) }, preview: preview)
        }
        .onDisappear {
            state.close()
            input = ""
        }
    }

    @ViewBuilder private var content: some View {
        switch state.phase {
        case .input:
            switch source {
            case .file: ProgressView()
            case .camera: Scanner { text in Task { await scan(text) } }
            case .link: pasteLink
            }
        case .confirm(let ticket, let retry): confirmation(ticket, retry: retry)
        case .requesting: ProgressView(localized("Получаем профиль…", "Getting profile…"))
        case .reading: ProgressView(localized("Проверяем настройки…", "Checking settings…"))
        case .saving: ProgressView(localized("Сохраняем профиль…", "Saving profile…"))
        case .ready(let info):
            Form {
                if state.claimed {
                    Section(localized("Профиль получен", "Profile received")) {
                        Text(localized("Сохраните профиль, пока открыто это окно. Ссылка больше не нужна.",
                                       "Save this profile before closing the sheet. You no longer need the link."))
                    }
                }
                nameField
                ProfileSections(info: info)
            }
        case .sourceError(let error):
            sourceError(error)
        case .rejected(let failure):
            ContentUnavailableView(
                failure == .expired ? localized("Ссылка больше не действует", "Link expired or already used")
                                    : localized("Не удалось получить профиль", "Could not get the profile"),
                systemImage: "link",
                description: Text(localized("Попросите новую ссылку у администратора сервера.",
                                            "Ask the server administrator for a new link.")))
        case .unreadable(.startup):
            ContentUnavailableView {
                Label(localized("Не удалось проверить профиль", "Could not check the profile"), systemImage: "doc")
            } description: {
                Text(localized("Профиль уже на iPhone. Повторите проверку, пока окно открыто.",
                               "The profile is in memory. Try again before closing this sheet."))
            } actions: {
                Button(localized("Повторить проверку", "Check again")) {
                    Task { await state.retryPreview(preview) }
                }
            }
        case .unreadable(let error):
            ContentUnavailableView(
                localized("Не удалось прочитать полученный профиль", "Could not read the received profile"),
                systemImage: "doc.badge.ellipsis",
                description: Text(error.message + "\n" + localized(
                    "Ссылка уже использована. Попросите новую после исправления профиля.",
                    "The link was used. Ask for a new one once the profile is fixed.")))
        case .closed: EmptyView()
        }
    }

    @ViewBuilder private func sourceError(_ error: AlphaError) -> some View {
        switch source {
        case .file:
            ContentUnavailableView(localized("Профиль не загружен", "Profile not loaded"),
                                   systemImage: "doc.badge.ellipsis", description: Text(error.message))
        case .camera:
            ContentUnavailableView {
                Label(localized("QR-код не принят", "Could not use this QR code"), systemImage: "qrcode")
            } description: {
                Text(error.message)
            } actions: {
                Button(localized("Сканировать ещё раз", "Scan again"), action: state.retryInput)
            }
        case .link:
            ContentUnavailableView {
                Label(localized("Некорректная ссылка", "Invalid link"), systemImage: "link")
            } description: {
                Text(localized("Скопируйте ссылку из панели Alpha целиком.", "Copy the full link from the Alpha panel."))
            } actions: {
                Button(localized("Вставить другую ссылку", "Enter another link"), action: state.retryInput)
            }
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

    private func confirmation(_ invitation: Invitation, retry: Bool) -> some View {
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
            if retry {
                Section(localized("Нет ответа от сервера", "No response from the server")) {
                    Text(localized("Проверьте сеть и повторите запрос. Если сервер уже принял код, понадобится новая ссылка.",
                                   "Check your connection and retry. If the server already accepted the code, you will need a new link."))
                }
            }
            Button(retry ? localized("Повторить запрос", "Retry request") : localized("Получить профиль", "Get profile")) {
                Task { await claim(invitation) }
            }
            .disabled(model.busy)
        }
    }

    private func scan(_ text: String) async {
        guard case .input = state.phase else { return }
        if text.hasPrefix("https://") {
            input = text
            parse()
            return
        }
        name = suggestedName("Alpha")
        await state.load({ try ProfileBytes(Data(text.utf8)) }, preview: preview)
    }

    private func parse() {
        defer { input = "" }
        guard case .input = state.phase else { return }
        state.offer(input)
        if case .confirm(let ticket, _) = state.phase { name = suggestedName(ticket.domain) }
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

    private func preview(_ bytes: ProfileBytes) async throws -> ProfileInfo {
        try await model.store.preview(bytes)
    }

    private func claim(_ ticket: Invitation) async {
        guard case .confirm(let offered, _) = state.phase, offered === ticket else { return }
        guard let profile = try? Profile(name: name), !duplicate(profile.name) else {
            issue = .name
            return
        }
        name = profile.name
        await state.claim(ticket, preview: preview)
        if case .ready = state.phase { await save() }
    }

    private func save() async {
        do {
            let saved = try await state.save { try await model.add($0, name: name) }
            if saved { dismiss() }
        } catch { issue = error as? AlphaError ?? .storage }
    }
}

import SwiftUI
import NetworkExtension
import UniformTypeIdentifiers

@main
struct AlphaApp: App {
    @StateObject private var model = TunnelController()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            ProfileList()
                .environmentObject(model)
                .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange).receive(on: DispatchQueue.main)) { _ in
                    model.observe()
                }
                .task(id: phase) {
                    guard phase == .active else { return }
                    await model.resume()
                    while !Task.isCancelled {
                        await model.refresh()
                        do { try await Task.sleep(for: .seconds(2)) } catch { return }
                    }
                }
        }
    }
}

private struct ProfileList: View {
    @EnvironmentObject private var model: TunnelController
    @State private var path = [UUID]()
    @State private var source: ImportSource?
    @State private var chooseFile = false

    var body: some View {
        NavigationStack(path: $path) {
            List {
                if model.profiles.isEmpty {
                    Section {
                        VStack(spacing: 10) {
                            Image(systemName: "shield.lefthalf.filled")
                                .font(.system(size: 52))
                                .foregroundStyle(.blue)
                                .accessibilityHidden(true)
                            Text(localized("Добавьте профиль", "Add a profile")).font(.title2.bold())
                            Text(localized("Используйте настройки, которые выдал администратор сервера.",
                                           "Use the settings provided by your server administrator."))
                                .foregroundStyle(.secondary)
                        }
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 24)
                        .listRowBackground(Color.clear)
                    }
                    Section { actions }
                } else {
                    ForEach(model.profiles) { profile in
                        ProfileRow(profile: profile) { path.append(profile.id) }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(localized("Профили", "Profiles"))
            .navigationDestination(for: UUID.self) { id in
                if let profile = model.profiles.first(where: { $0.id == id }) {
                    ProfileDetails(profile: profile) { path.removeAll { $0 == profile.id } }
                }
            }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    NavigationLink { DiagnosticsView() } label: {
                        Label(localized("Журнал", "Journal"), systemImage: "list.bullet.rectangle")
                    }
                }
                if model.busy {
                    ToolbarItem(placement: .primaryAction) { ProgressView() }
                } else if !model.profiles.isEmpty {
                    ToolbarItem(placement: .primaryAction) {
                        Menu { actions } label: {
                            Label(localized("Добавить профиль", "Add profile"), systemImage: "plus.circle.fill")
                                .font(.title2)
                        }
                    }
                }
            }
            .refreshable { await model.resume() }
        }
        .fileImporter(isPresented: $chooseFile, allowedContentTypes: [.data]) { result in
            do { source = .file(try result.get()) }
            catch CocoaError.userCancelled { return }
            catch { model.issue = .file }
        }
        .sheet(item: $source) { ImportView(source: $0) }
        .alert(item: $model.issue) { $0.alert }
    }

    @ViewBuilder private var actions: some View {
        Button { source = .camera } label: {
            Label(localized("Сканировать QR-код", "Scan QR code"), systemImage: "qrcode.viewfinder")
        }
        Button { chooseFile = true } label: {
            Label(localized("Из файла", "From file"), systemImage: "doc")
        }
        Button { source = .link } label: {
            Label(localized("По приглашению", "From invitation"), systemImage: "link")
        }
    }
}

struct ProfileRow: View {
    let profile: Profile
    let open: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Button(action: open) {
                ProfileLabel(profile: profile)
            }
            .buttonStyle(.plain)
            .accessibilityHint(Text(localized("Открыть настройки профиля", "Open profile details")))
            ProfileToggle(profile: profile)
        }
    }
}

private struct ProfileLabel: View {
    @EnvironmentObject private var model: TunnelController
    let profile: Profile

    var body: some View {
        let selected = model.connection.active == profile.id
        let transport = selected ? model.connection.current?.stats.transport : nil
        HStack(spacing: 12) {
            Image(systemName: transport != nil ? "checkmark.shield.fill" : "shield.fill")
                .font(.title2)
                .foregroundStyle(transport != nil ? Color.green : (selected ? .orange : .secondary))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 5) {
                    Text(profile.name).font(.headline).lineLimit(2)
                    Image(systemName: "chevron.forward").font(.caption2.bold())
                        .foregroundStyle(.tertiary).accessibilityHidden(true)
                }
                Text(caption(selected: selected, transport: transport))
                    .font(.subheadline).foregroundStyle(.secondary).lineLimit(2)
                    .privacySensitive()
            }
            Spacer(minLength: 0)
        }
        .multilineTextAlignment(.leading)
        .frame(minHeight: 52)
        .padding(.vertical, 4)
        .contentShape(Rectangle())
    }

    private func caption(selected: Bool, transport: Transport?) -> String {
        if !selected { return profile.server }
        if model.connection.status == .disconnecting { return localized("Отключение…", "Disconnecting…") }
        guard let transport else { return localized("Подключение…", "Connecting…") }
        return localized("Подключено", "Connected") + " · " + transport.title
    }
}

struct ProfileToggle: View {
    @EnvironmentObject private var model: TunnelController
    let profile: Profile

    var body: some View {
        Toggle(profile.name, isOn: Binding(
            get: { model.connection.active == profile.id },
            set: { value in Task { await model.toggle(profile, on: value) } }
        ))
        .labelsHidden()
        .toggleStyle(.switch)
        .fixedSize()
        .disabled(model.busy || model.connection.status == .disconnecting)
        .accessibilityLabel(Text(profile.name))
    }
}

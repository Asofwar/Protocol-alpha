import SwiftUI
import UIKit

private actor JournalAccess {
    func read() throws -> [Diagnostic] { try Vault.diagnostics() }
    func clear() throws { try Vault.clearDiagnostics() }
}

struct DiagnosticsView: View {
    @Environment(\.scenePhase) private var phase
    @State private var journal = JournalAccess()
    @State private var entries: [Diagnostic]?
    @State private var lines: [DiagnosticLine] = []
    @State private var query = ""
    @State private var problems = false
    @State private var issue: String?
    @State private var confirmClear = false
    @State private var copied: String?

    var body: some View {
        let shown = DiagnosticLine.filter(lines, query: query, problems: problems)
        let report = DiagnosticLine.report(shown)
        List {
            Section {
                Toggle(localized("Только проблемы", "Problems only"), isOn: $problems)
            } footer: {
                Text(localized("В отчёте \(shown.count) из \(lines.count). Имена профилей и адреса скрыты.",
                               "Report includes \(shown.count) of \(lines.count). Profile names and addresses are hidden."))
            }
            if let issue { Text(issue).foregroundStyle(.red) }
            if shown.isEmpty {
                if issue == nil, let entries {
                    Text(entries.isEmpty
                         ? localized("Включите туннель, чтобы увидеть события.", "Turn on a tunnel to see events.")
                         : localized("Совпадений нет. Измените запрос или фильтр.", "No matches. Try another search or filter."))
                        .foregroundStyle(.secondary)
                } else if entries == nil && issue == nil {
                    ProgressView()
                }
            } else {
                ForEach(shown.reversed()) { line in record(line) }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(localized("Диагностика", "Diagnostics"))
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $query, prompt: localized("Поиск по тексту или коду", "Search by text or code"))
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                ShareLink(item: report) {
                    Label(localized("Поделиться отчётом", "Share report"), systemImage: "square.and.arrow.up")
                }.disabled(shown.isEmpty)
                Menu {
                    Button { copy(report, id: "report") } label: {
                        Label(localized("Скопировать отчёт", "Copy report"), systemImage: "doc.on.doc")
                    }.disabled(shown.isEmpty)
                    Button(role: .destructive) { confirmClear = true } label: {
                        Label(localized("Очистить журнал", "Clear journal"), systemImage: "trash")
                    }.disabled(lines.isEmpty && issue == nil)
                } label: {
                    Label(localized("Действия", "Actions"), systemImage: copied == "report" ? "checkmark" : "ellipsis.circle")
                }
            }
        }
        .confirmationDialog(localized("Удалить все записи журнала, включая скрытые фильтром?",
                                      "Delete all entries, including those hidden by the filter?"),
                            isPresented: $confirmClear, titleVisibility: .visible) {
            Button(localized("Удалить все записи", "Delete all entries"), role: .destructive) {
                Task {
                    do {
                        try await journal.clear()
                        await reload()
                    } catch { issue = localized("Не удалось очистить журнал.", "Could not clear the journal.") }
                }
            }
        }
        .task(id: phase) {
            guard phase == .active else { return }
            while !Task.isCancelled {
                await reload()
                do { try await Task.sleep(for: .seconds(2)) } catch { return }
            }
        }
        .task(id: copied) {
            guard copied != nil else { return }
            do { try await Task.sleep(for: .seconds(2)) } catch { return }
            copied = nil
        }
    }

    private func reload() async {
        do {
            let rows = try await journal.read()
            if rows != entries {
                lines = DiagnosticLine.timeline(rows)
                entries = rows
            }
            issue = nil
        } catch { issue = localized("Не удалось прочитать журнал.", "Could not read the journal.") }
    }

    private func copy(_ text: String, id: String) {
        UIPasteboard.general.string = text
        copied = id
    }

    private func record(_ line: DiagnosticLine) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Circle().fill(line.level == .error ? Color.red : line.level == .warn ? .orange : .blue)
                    .frame(width: 8, height: 8)
                Text(line.level.rawValue.uppercased()).bold()
                Text(line.time).monospacedDigit().foregroundStyle(.secondary)
                Spacer(minLength: 0)
                Button { copy(line.text, id: line.id) } label: {
                    Label(localized("Скопировать запись", "Copy entry"),
                          systemImage: copied == line.id ? "checkmark" : "doc.on.doc")
                        .labelStyle(.iconOnly).font(.body).frame(minWidth: 44, minHeight: 44)
                }.buttonStyle(.borderless)
            }.font(.caption)
            Text(line.title).font(.headline)
            if !line.details.isEmpty {
                Text(line.details.joined(separator: " · ")).font(.subheadline).foregroundStyle(.secondary)
            }
            Text(line.tag).font(.caption.monospaced()).foregroundStyle(.secondary)
        }
        .padding(.bottom, 6)
    }
}

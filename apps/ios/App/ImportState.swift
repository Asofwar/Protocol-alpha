import Foundation
import Observation

/// One sheet owns one import. The scanner, network and Keychain can finish
/// after the UI changes, so only the current step can accept their result.
@MainActor @Observable
final class ImportState {
    enum Phase {
        case input, requesting, reading, saving, closed
        case confirm(Invitation, retry: Bool)
        case ready(ProfileInfo)
        case sourceError(AlphaError)
        case rejected(Invitation.Failure)
        case unreadable(AlphaError)
    }

    typealias Preview = (ProfileBytes) async throws -> ProfileInfo

    private(set) var phase: Phase = .input
    private(set) var claimed = false
    @ObservationIgnored private var pending: ProfileBytes?

    var working: Bool {
        switch phase {
        case .requesting, .reading, .saving: true
        default: false
        }
    }

    func offer(_ link: String) {
        guard case .input = phase else { return }
        do { phase = .confirm(try Invitation(link), retry: false) }
        catch { phase = .sourceError(.invitation) }
    }

    func retryInput() {
        if case .sourceError = phase { phase = .input }
    }

    func load(_ source: () async throws -> ProfileBytes, preview: Preview) async {
        guard case .input = phase else { return }
        phase = .reading
        do { await inspect(try await source(), preview: preview) }
        catch {
            guard case .reading = phase else { return }
            phase = .sourceError(error as? AlphaError ?? .file)
        }
    }

    func claim(_ ticket: Invitation, using download: Invitation.Download = Invitation.download,
               preview: Preview) async {
        guard case .confirm(let offered, _) = phase, offered === ticket else { return }
        phase = .requesting
        do {
            let bytes = try await ticket.receive(using: download)
            guard case .requesting = phase else { bytes.erase(); return }
            claimed = true
            phase = .reading
            await inspect(bytes, preview: preview)
        } catch {
            guard case .requesting = phase else { ticket.discard(); return }
            if error is URLError { phase = .confirm(ticket, retry: true) }
            else { phase = .rejected(error as? Invitation.Failure ?? .response) }
        }
    }

    private func inspect(_ bytes: ProfileBytes, preview: Preview) async {
        guard case .reading = phase else { bytes.erase(); return }
        do {
            let info = try await preview(bytes)
            guard case .reading = phase else { bytes.erase(); return }
            pending = bytes
            phase = .ready(info)
        } catch {
            guard case .reading = phase else { bytes.erase(); return }
            let issue = error as? AlphaError ?? .input
            phase = claimed ? .unreadable(issue) : .sourceError(issue)
            if claimed && issue == .startup {
                // A local worker may fail to start even with a valid profile.
                pending = bytes
            } else {
                bytes.erase()
                claimed = false
            }
        }
    }

    func retryPreview(_ preview: Preview) async {
        guard case .unreadable(.startup) = phase, let pending else { return }
        self.pending = nil
        phase = .reading
        await inspect(pending, preview: preview)
    }

    func save(_ add: (ProfileBytes) async throws -> Void) async throws -> Bool {
        guard case .ready(let info) = phase, let pending else { return false }
        phase = .saving
        self.pending = nil
        do {
            try await add(pending)
            pending.erase()
            guard case .saving = phase else { return false }
            close()
            return true
        } catch {
            guard case .saving = phase else { pending.erase(); return false }
            self.pending = pending
            phase = .ready(info)
            throw error
        }
    }

    func close() {
        // A writer that still owns the buffer will erase it when it returns.
        if case .confirm(let ticket, _) = phase { ticket.discard() }
        pending?.erase()
        pending = nil
        claimed = false
        phase = .closed
    }
}

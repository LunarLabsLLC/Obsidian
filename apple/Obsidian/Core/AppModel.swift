import Foundation
import ObsidianVault
import SwiftUI

struct ToastMessage: Equatable, Identifiable {
    let id = UUID()
    let text: String
    var failure = false
}

struct LoginDraft: Equatable, Identifiable {
    var id: String { itemId ?? "new-login" }
    var itemId: String?
    var title = ""
    var username = ""
    var password = ""
    var url = ""
    var note = ""

    static func from(_ detail: ItemDetailView) -> LoginDraft {
        var draft = LoginDraft(itemId: detail.summary.itemId)
        draft.title = detail.summary.title
        for field in detail.fields where !field.concealed {
            switch field.name {
            case "username": draft.username = field.value ?? ""
            case "url": draft.url = field.value ?? ""
            case "note": draft.note = field.value ?? ""
            default: break
            }
        }
        return draft
    }
}

@MainActor
final class AppModel: ObservableObject {
    enum Phase: Equatable {
        case welcome
        case creating
        case recoveryKey(String)
        case locked
        case open
    }

    @Published var phase: Phase = .welcome
    @Published var items: [ItemSummaryView] = []
    @Published var query = ""
    @Published var selected: ItemSummaryView?
    @Published var detail: ItemDetailView?
    @Published var editing: LoginDraft?
    @Published var toast: ToastMessage?
    @Published var failure: String?
    @Published var busy = false
    @Published var revealed: [String: String] = [:]
    @Published var obscured = false

    let session: VaultSession
    let biometry: Biometry?

    init(session: VaultSession) {
        self.session = session
        biometry = Biometry.available()
        phase = session.exists ? .locked : .welcome
    }

    var biometricUnlockReady: Bool {
        biometry != nil && session.biometricUnlockReady
    }

    func createVault(password: String, withBiometrics: Bool) async {
        failure = nil
        await work { [session] in
            let recoveryKey = try session.create(password: password)
            return recoveryKey
        } then: { [weak self] recoveryKey in
            guard let self else { return }
            if withBiometrics {
                await enrolBiometrics(password: password)
            }
            phase = .recoveryKey(recoveryKey)
        }
    }

    func finishRecoveryKey() async {
        await work { [session] in
            try session.confirmRecoveryKey()
        } then: { [weak self] _ in
            self?.phase = .open
            await self?.refresh()
        }
    }

    func unlock(password: String) async {
        failure = nil
        await work { [session] in
            try session.unlock(password: password)
        } then: { [weak self] _ in
            await self?.opened()
        }
    }

    func unlockWithBiometrics() async {
        guard let biometry else { return }
        failure = nil
        do {
            try await session.unlockWithBiometrics(reason: "Unlock your Obsidian vault")
            await opened()
        } catch DeviceKeyError.Cancelled {
            return
        } catch {
            failure = Messages.describe(error, biometry: biometry)
        }
    }

    private func opened() async {
        if let pending = (try? session.pendingRecoveryKey()) ?? nil {
            phase = .recoveryKey(pending)
            return
        }
        phase = .open
        await refresh()
    }

    func lockIfOpen() {
        guard phase == .open else { return }
        lock()
    }

    func lock() {
        session.lock()
        items = []
        detail = nil
        selected = nil
        query = ""
        editing = nil
        revealed = [:]
        failure = nil
        toast = nil
        phase = .locked
    }

    func refresh() async {
        let query = query
        await work { [session] in
            try session.items(query: query)
        } then: { [weak self] items in
            self?.items = items
            if let selected = self?.selected, !items.contains(where: { $0.itemId == selected.itemId }) {
                self?.selected = nil
                self?.detail = nil
            }
        }
    }

    func open(_ item: ItemSummaryView) async {
        selected = item
        revealed = [:]
        await work { [session] in
            try session.item(vaultId: item.vaultId, itemId: item.itemId)
        } then: { [weak self] detail in
            self?.detail = detail
        }
    }

    func copy(field: String, of item: ItemSummaryView, label: String) async {
        await work { [session] in
            try session.value(vaultId: item.vaultId, itemId: item.itemId, field: field)
        } then: { [weak self] value in
            Clipboard.copy(value)
            self?.show(Messages.copied(label))
        }
    }

    func toggleReveal(field: String, of item: ItemSummaryView) async {
        if revealed.removeValue(forKey: field) != nil { return }
        let session = session
        let value = await Task.detached {
            try? session.value(vaultId: item.vaultId, itemId: item.itemId, field: field)
        }.value
        guard let value else {
            show(Messages.revealFailed(field), failure: true)
            return
        }
        revealed[field] = value
    }

    func newLogin() {
        editing = LoginDraft()
    }

    func editSelected() {
        guard let detail else { return }
        editing = LoginDraft.from(detail)
    }

    func save(_ draft: LoginDraft) async {
        failure = nil
        await work { [session] in
            let input = LoginInput(
                vaultId: try session.personalVaultId(),
                itemId: draft.itemId,
                title: draft.title,
                username: draft.username,
                password: draft.password.isEmpty ? nil : Data(draft.password.utf8),
                url: draft.url,
                note: draft.note
            )
            return try session.saveLogin(input)
        } then: { [weak self] itemId in
            guard let self else { return }
            editing = nil
            await refresh()
            if draft.itemId != nil, let saved = items.first(where: { $0.itemId == itemId }) {
                await open(saved)
            }
            show(Messages.saved(draft.title))
        }
    }

    func enrolBiometrics(password: String) async {
        guard let biometry else { return }
        do {
            _ = try session.enrolBiometrics(password: password)
        } catch {
            session.forgetBiometrics()
            show(Messages.biometryFailed(biometry), failure: true)
        }
    }

    func strength(of password: String) -> PasswordStrength {
        session.strength(of: password)
    }

    func accepts(_ password: String) -> Bool {
        let strength = strength(of: password)
        return strength == .strong || strength == .veryStrong
    }

    func show(_ text: String, failure: Bool = false) {
        toast = ToastMessage(text: text, failure: failure)
    }

    private func work<Value: Sendable>(
        _ run: @escaping @Sendable () throws -> Value,
        then finish: @escaping (Value) async -> Void
    ) async {
        busy = true
        defer { busy = false }
        let biometry = biometry
        let result = await Task.detached { Result { try run() } }.value
        switch result {
        case .success(let value):
            await finish(value)
        case .failure(let error):
            failure = Messages.describe(error, biometry: biometry)
        }
    }
}

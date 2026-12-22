import Combine
import CryptoKit
import Foundation
import ObsidianVault
import SwiftUI

struct ToastMessage: Equatable, Identifiable {
    let id = UUID()
    let text: String
    var failure = false
    var stays = false
}

struct LoginDraft: Equatable, Identifiable {
    var id: String { itemId ?? "new-login" }
    var itemId: String?
    var title = ""
    var username = ""
    var password = ""
    var url = ""
    var note = ""

    static func from(_ detail: ItemView) -> LoginDraft {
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
        case newPassword
        case open
    }

    @Published var phase: Phase = .welcome
    @Published var items: [ItemSummary] = []
    @Published var query = ""
    @Published var selected: ItemSummary?
    @Published var detail: ItemView?
    @Published var editing: LoginDraft?
    @Published var toast: ToastMessage?
    @Published var failure: String?
    @Published var fieldFailure: String?
    @Published var enteringKey = false
    @Published var busy = false
    @Published var revealed: [String: String] = [:]
    @Published var loaded = false

    let session: any Vault
    private let currentBiometry: () -> Biometry?
    var biometry: Biometry? { currentBiometry() }
    @Published private(set) var changingBiometricUnlock = false
    @Published private(set) var restoring = false
    private(set) var restoreWork: Task<Void, Never>?
    private var restoreUnseen = false

    @Published private(set) var generation = 0
    private(set) var recoveryKey: SymmetricKey?
    private var holder = -1
    private var biometricsOff: String?
    @Published private(set) var authenticating = false
    private var offered = false
    private var locking: AnyCancellable?
    private var biometricChangeError: String?

    init(
        session: any Vault,
        watchDeviceLock: Bool = true,
        biometry: @autoclosure @escaping () -> Biometry? = Biometry.available()
    ) {
        self.session = session
        currentBiometry = biometry
        phase = session.exists ? .locked : .welcome
        guard watchDeviceLock else { return }
        locking = Locking.deviceLocked
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                MainActor.assumeIsolated { self?.lock() }
            }
    }

    var biometricUnlockReady: Bool {
        biometry != nil && biometricUnlockConfigured
    }

    var biometricUnlockConfigured: Bool { session.biometricUnlockReady }

    var recoveryUnlockReady: Bool {
        session.recoveryUnlockReady
    }

    func createVault(password: String, withBiometrics: Bool) async {
        failure = nil
        let era = generation
        await work(era) { [session] in
            try session.create(password: password)
        } then: { [weak self] recoveryKey in
            guard let self else { return }
            claim(era)
            if withBiometrics {
                await enrolBiometrics(password: password)
            }
            guard era == generation else { return }
            phase = .recoveryKey(recoveryKey)
        }
    }

    func finishRecoveryKey() async {
        let era = generation
        await work(era) { [session] in
            try session.confirmRecoveryKey()
        } then: { [weak self] _ in
            guard let self, era == generation else { return }
            await enter()
        }
    }

    func unlock(password: String) async {
        clearFailures()
        let era = generation
        await work(era) { [session] in
            try session.unlock(password: password)
        } then: { [weak self] _ in
            guard let self else { return }
            claim(era)
            await opened(era)
        } failed: { [weak self] error in
            guard let self else { return }
            if case ObsidianError.WrongCredential = error {
                fieldFailure = Messages.wrongPassword(recoveryKey: recoveryUnlockReady)
            } else {
                failure = Messages.describe(error, biometry: biometry)
            }
        }
    }

    func useRecoveryKey(_ entering: Bool) {
        clearFailures()
        enteringKey = entering
    }

    func unlock(recoveryKey typed: String) async {
        guard !busy else { return }
        clearFailures()
        let key = SymmetricKey(data: Data(typed.utf8))
        let era = generation
        await work(era) { [session] in
            try key.withUnsafeBytes { try session.unlock(recoveryKey: Data($0)) }
        } then: { [weak self] _ in
            guard let self else { return }
            claim(era)
            recoveryKey = key
            enteringKey = false
            phase = .newPassword
        } failed: { [weak self] error in
            switch error {
            case ObsidianError.RecoveryKeyMistyped, ObsidianError.InvalidInput:
                self?.fieldFailure = Messages.recoveryKeyMistyped
            case ObsidianError.WrongCredential:
                self?.fieldFailure = Messages.recoveryKeyOfAnotherVault
            default:
                self?.failure = Messages.recoveryUnlockFailed
            }
        }
    }

    func setMasterPassword(_ password: String) async {
        guard phase == .newPassword, !busy, let recoveryKey else { return }
        clearFailures()
        busy = true
        let era = generation
        var deviceKey: DeviceKey?
        var keyGone = false
        do {
            deviceKey = try await session.deviceKey(reason: "Save your new master password")
        } catch DeviceKeyError.Invalidated {
            keyGone = true
        } catch {
            guard era == generation else { return }
            busy = false
            failure = Messages.passwordNotChanged(error, biometry: biometry)
            return
        }
        guard era == generation else {
            release()
            return
        }
        guard keyGone else {
            await save(password, with: recoveryKey, deviceKey: deviceKey)
            return
        }
        let reason = Messages.biometricsOff(biometry ?? Biometry.installed(), enrolled: session.biometricsEnrolled)
        await work(era) { [session] in
            try recoveryKey.withUnsafeBytes { try session.removeBiometrics(recoveryKey: Data($0)) }
        } then: { [weak self] _ in
            guard let self, era == generation else { return }
            biometricsOff = reason
            await save(password, with: recoveryKey, deviceKey: nil)
        } failed: { [weak self] error in
            self?.failure = Messages.passwordNotChanged(error, biometry: self?.biometry)
        }
    }

    private func save(_ password: String, with recoveryKey: SymmetricKey, deviceKey: DeviceKey?) async {
        let era = generation
        let off = biometricsOff
        await work(era) { [session] in
            try recoveryKey.withUnsafeBytes {
                try session.setMasterPassword(password, recoveryKey: Data($0), deviceKey: deviceKey)
            }
        } then: { [weak self] _ in
            let notice = self?.restoreNotice()
            await self?.leaveNewPassword()
            guard let self, era == generation else { return }
            show(
                [Messages.passwordChanged, off, notice].compactMap { $0 }.joined(separator: " "),
                stays: off != nil || notice != nil
            )
        } failed: { [weak self] error in
            self?.failure = [Messages.passwordNotChanged(error, biometry: self?.biometry), off]
                .compactMap { $0 }
                .joined(separator: " ")
        }
    }

    func skipNewPassword() async {
        guard phase == .newPassword, !busy else { return }
        await leaveNewPassword()
    }

    private func leaveNewPassword() async {
        recoveryKey = nil
        biometricsOff = nil
        clearFailures()
        await enter()
    }

    private func clearFailures() {
        failure = nil
        fieldFailure = nil
    }

    func offerBiometrics() async {
        guard phase == .locked, !offered, !authenticating, biometricUnlockReady else { return }
        offered = true
        await unlockWithBiometrics()
    }

    func unlockWithBiometrics() async {
        guard let biometry else { return }
        clearFailures()
        let era = generation
        authenticating = true
        defer { authenticating = false }
        do {
            try await session.unlockWithBiometrics(reason: "Unlock your Obsidian vault")
            guard era == generation else {
                release()
                return
            }
            claim(era)
            await opened(era)
        } catch DeviceKeyError.Cancelled {
            return
        } catch {
            guard era == generation else { return }
            failure = Messages.describe(error, biometry: biometry)
        }
    }

    private func opened(_ era: Int) async {
        let pending: String?
        do {
            pending = try session.pendingRecoveryKey()
        } catch {
            let reason = Messages.describe(error, biometry: biometry)
            lock()
            failure = reason
            return
        }
        guard era == generation else { return }
        if let pending {
            phase = .recoveryKey(pending)
            return
        }
        await enter()
    }

    private func enter() async {
        phase = .open
        if let notice = restoreNotice() { show(notice, stays: true) }
        await refresh()
    }

    private func restoreNotice() -> String? {
        defer { restoreUnseen = false }
        return restoreUnseen ? Messages.restoreUnseen : nil
    }

    func lock() {
        session.lock()
        generation += 1
        if restoring {
            restoring = false
            restoreUnseen = true
        }
        dropRestore()
        holder = -1
        offered = false
        items = []
        detail = nil
        selected = nil
        query = ""
        editing = nil
        revealed = [:]
        loaded = false
        recoveryKey = nil
        biometricsOff = nil
        biometricChangeError = nil
        enteringKey = false
        clearFailures()
        toast = nil
        busy = false
        phase = session.exists ? .locked : .welcome
    }

    func sceneLeftForeground() {
        lock()
    }

    func cameBackToForeground() async {
        await offerBiometrics()
    }

    func refresh() async {
        let era = generation
        let query = query
        await work(era) { [session] in
            try session.items(query: query)
        } then: { [weak self] items in
            guard let self, era == generation else { return }
            self.items = items
            loaded = true
            if let selected, !items.contains(where: { $0.itemId == selected.itemId }) {
                self.selected = nil
                detail = nil
                revealed = [:]
            }
        }
    }

    func open(_ item: ItemSummary) async {
        selected = item
        revealed = [:]
        let era = generation
        await work(era) { [session] in
            try session.item(vaultId: item.vaultId, itemId: item.itemId)
        } then: { [weak self] detail in
            guard let self, era == generation, selected?.itemId == item.itemId else { return }
            self.detail = detail
        }
    }

    func copy(field: String, of item: ItemSummary, label: String) async {
        let era = generation
        await work(era) { [session] in
            try session.value(vaultId: item.vaultId, itemId: item.itemId, field: field)
        } then: { [weak self] value in
            guard let self, era == generation else { return }
            Clipboard.copy(value)
            show(Messages.copied(label))
        }
    }

    func toggleReveal(field: String, of item: ItemSummary) async {
        if revealed.removeValue(forKey: field) != nil { return }
        let era = generation
        await work(era) { [session] in
            try session.value(vaultId: item.vaultId, itemId: item.itemId, field: field)
        } then: { [weak self] value in
            guard let self, era == generation, selected?.itemId == item.itemId else { return }
            revealed[field] = value
        }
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
        let era = generation
        await work(era) { [session] in
            let input = LoginInput(
                vaultId: try session.personalVaultId(),
                itemId: draft.itemId,
                title: draft.title,
                username: draft.username,
                password: draft.password.isEmpty ? nil : Data(draft.password.utf8),
                website: draft.url,
                note: draft.note
            )
            return try session.saveLogin(input)
        } then: { [weak self] itemId in
            guard let self, era == generation else { return }
            editing = nil
            await refresh()
            guard era == generation else { return }
            if draft.itemId != nil, let saved = items.first(where: { $0.itemId == itemId }) {
                await open(saved)
            }
            guard era == generation else { return }
            show(Messages.saved(draft.title))
        }
    }

    func enrolBiometrics(password: String) async {
        guard let biometry else { return }
        let era = generation
        do {
            _ = try session.enrolBiometrics(password: password)
        } catch {
            guard era == generation else { return }
            show(Messages.biometryFailed(biometry), failure: true)
        }
    }

    func changeBiometricUnlock(enabled: Bool, password: String, era: Int) async -> String? {
        guard era == generation, phase == .open, !changingBiometricUnlock,
              !password.isEmpty, enabled != biometricUnlockConfigured else { return nil }
        if enabled, biometry == nil {
            return "Biometric unlock is unavailable on this device."
        }

        changingBiometricUnlock = true
        biometricChangeError = nil
        defer { changingBiometricUnlock = false }
        await work(era) { [session] in
            if enabled {
                _ = try session.enrolBiometrics(password: password)
            } else {
                try session.removeBiometrics(password: password)
            }
            return true
        } then: { (_: Bool) in
        } failed: { [weak self] error in
            guard let self else { return }
            biometricChangeError = Self.biometricChangeFailure(
                enabled: enabled, error: error, biometry: biometry
            )
        }
        return biometricChangeError
    }

    private static func biometricChangeFailure(enabled: Bool, error: Error, biometry: Biometry?) -> String {
        if case ObsidianError.WrongCredential = error {
            return "That master password is incorrect."
        }
        if case VaultSessionError.biometricKeyCleanupFailed = error {
            return Messages.describe(error, biometry: biometry)
        }
        if case DeviceKeyError.Cancelled = error {
            return enabled
                ? "Biometric unlock was not turned on. The system confirmation was cancelled."
                : "Biometric unlock was not turned off."
        }
        if case DeviceKeyError.Unavailable = error {
            return enabled
                ? "Biometric unlock was not turned on. Biometrics are unavailable on this device."
                : "Biometric unlock was not turned off. Try again."
        }
        return enabled
            ? "Obsidian could not turn on biometric unlock. Try again."
            : "Obsidian could not turn off biometric unlock. Try again."
    }

    func makeBackup() async -> Result<SealedBackup, BackupRefusal>? {
        guard phase == .open else { return nil }
        let era = generation
        let result = await Task.detached { [session] in
            Result { try session.createBackup() }
        }.value
        guard era == generation else {
            release()
            return nil
        }
        switch result {
        case .success(let bytes):
            return .success(SealedBackup(bytes: bytes, generation: era))
        case .failure(ObsidianError.NoRecoveryKey):
            return .failure(.noRecoveryKey)
        case .failure(ObsidianError.RecoveryKeyUnconfirmedElsewhere):
            return .failure(.recoveryKeyUnconfirmedElsewhere)
        case .failure(ObsidianError.NotAllowed):
            let pending = try? session.pendingRecoveryKey()
            return .failure(pending == nil ? .notMade : .unconfirmedRecoveryKey)
        case .failure:
            return .failure(.notMade)
        }
    }

    func canOpenBackup() async -> Bool? {
        await Task.detached { [session] () -> Bool? in
            do {
                try session.refuseLinkedRestore()
                return true
            } catch RestoreRefusal.linked {
                return false
            } catch {
                return nil
            }
        }.value
    }

    func readBackup(_ url: URL, era: Int) async -> Result<PickedBackup, RestoreRefusal>? {
        guard phase == .open, era == generation else { return nil }
        let result = await Task.detached {
            Result { try PickedBackup.read(url) }
        }.value
        guard era == generation else { return nil }
        return result.mapError { _ in RestoreRefusal.unreadable }
    }

    func openBackup(_ file: Data, recoveryKey typed: String) async -> Result<RestoreReview, RestoreRefusal>? {
        let key = SymmetricKey(data: Data(typed.utf8))
        let result = await restoreStep { session -> RestoreReview in
            try session.refuseLinkedRestore()
            let preview = try key.withUnsafeBytes {
                try session.previewRestore(file: file, recoveryKey: Data($0))
            }
            return RestoreReview(preview)
        }
        return result?.mapError { RestoreRefusal.of($0, otherwise: .notOpened) }
    }

    func addBackup(ticket: String) async -> Result<BackupAddition, RestoreRefusal>? {
        guard phase == .open, !restoring else { return nil }
        restoring = true
        let era = generation
        let result = await restoreStep { session -> BackupAddition in
            try session.refuseLinkedRestore()
            do {
                return .added(RestoreCounts(try session.applyRestore(ticket: ticket)))
            } catch ObsidianError.RestoreOutdated {
                return .outdated(RestoreReview(try session.recountRestore(ticket: ticket)))
            }
        }
        guard let result, era == generation else { return nil }
        if case .success(.added) = result { query = "" }
        await refresh()
        guard era == generation else { return nil }
        restoring = false
        if let notice = restoreNotice() {
            show(notice, stays: true)
            dropRestore()
        } else if case .failure = result {
            dropRestore()
        }
        return result.mapError { RestoreRefusal.of($0, otherwise: .notAdded) }
    }

    func dropRestore() {
        guard !restoring else {
            restoreUnseen = true
            return
        }
        guard let running = restoreWork else { return }
        restoreWork = Task.detached { [session] in
            try? session.cancelRestore()
            await running.value
            try? session.cancelRestore()
        }
    }

    private func restoreStep<Value: Sendable>(
        _ run: @escaping @Sendable (any Vault) throws -> Value
    ) async -> Result<Value, Error>? {
        guard phase == .open else { return nil }
        let era = generation
        let previous = restoreWork
        let step = Task.detached { [session] () async -> Result<Value, Error> in
            _ = await previous?.value
            return Result { try run(session) }
        }
        restoreWork = Task.detached { _ = await step.value }
        let result = await step.value
        guard era == generation else { return nil }
        if session.isLocked {
            lock()
            return nil
        }
        return result
    }

    func strength(of password: String) -> PasswordStrength {
        session.strength(of: password)
    }

    func accepts(_ password: String) -> Bool {
        let strength = strength(of: password)
        return strength == .strong || strength == .veryStrong
    }

    func show(_ text: String, failure: Bool = false, stays: Bool = false) {
        toast = ToastMessage(text: text, failure: failure, stays: stays)
    }

    private func claim(_ era: Int) {
        guard era == generation else { return }
        holder = era
    }

    private func release() {
        guard holder != generation, !session.isLocked else { return }
        session.lock()
    }

    private func work<Value: Sendable>(
        _ era: Int,
        _ run: @escaping @Sendable () throws -> Value,
        then finish: @escaping (Value) async -> Void,
        failed: ((Error) -> Void)? = nil
    ) async {
        busy = true
        let biometry = biometry
        let result = await Task.detached { Result { try run() } }.value
        guard era == generation else {
            release()
            return
        }
        busy = false
        switch result {
        case .success(let value):
            await finish(value)
        case .failure(let error):
            if let failed {
                failed(error)
                return
            }
            let text = Messages.describe(error, biometry: biometry)
            if phase == .open {
                show(text, failure: true)
            } else {
                failure = text
            }
        }
    }
}

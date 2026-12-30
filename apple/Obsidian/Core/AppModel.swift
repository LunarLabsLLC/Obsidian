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
    var copied = false
}

struct LoginDraft: Equatable, Identifiable, CustomReflectable {
    let id = UUID()
    let vaultId: String
    var itemId: String?

    var title = ""
    var username = ""
    var password = ""
    private(set) var savedPassword = false
    private(set) var keepsPassword = false
    var url = ""
    var note = ""

    var customMirror: Mirror { Mirror(self, children: [:]) }
    var heading: String { itemId == nil ? "New login" : "Edit login" }

    private static let savedDot = "\u{2219}"
    static let savedDots = String(repeating: savedDot, count: 12)

    var removesPassword: Bool { savedPassword && !keepsPassword && password.isEmpty }

    var passwordField: String {
        get { keepsPassword ? Self.savedDots : password }
        set { typePassword(newValue) }
    }

    mutating func typePassword(_ typed: String, over shown: String? = nil) {
        guard !typed.hasSameBytes(as: passwordField), !keepsPassword || !typed.hasSameBytes(as: shown) else { return }
        keepsPassword = false
        password = savedPassword && shown == nil
            ? typed.trimmingCharacters(in: CharacterSet(charactersIn: Self.savedDot))
            : typed
    }

    mutating func recordWrite(of written: LoginDraft, as itemId: String) {
        self.itemId = itemId
        savedPassword = written.keepsPassword || !written.password.isEmpty
    }

    static func from(_ detail: ItemView) -> LoginDraft {
        var draft = LoginDraft(vaultId: detail.summary.vaultId, itemId: detail.summary.itemId)
        draft.title = detail.summary.title
        draft.savedPassword = detail.fields.contains { $0.name == "password" }
        draft.keepsPassword = draft.savedPassword
        for field in detail.fields.reversed() where !field.concealed {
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

private extension String {
    func hasSameBytes(as other: String?) -> Bool {
        other.map { utf8.elementsEqual($0.utf8) } ?? false
    }
}

private extension ItemSummary {
    func matchesDestination(of other: ItemSummary?) -> Bool {
        vaultId == other?.vaultId && itemId == other?.itemId
    }
}

@MainActor
final class AppModel: ObservableObject {
    enum Phase: Equatable, CustomReflectable {
        case welcome
        case creating
        case recoveryKey(String)
        case locked
        case newPassword
        case open

        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .enum) }
    }

    enum SyncState: Equatable {
        case ready
        case synced
        case maintenance(String?)
        case failed

        var isMaintenance: Bool {
            if case .maintenance = self { return true }
            return false
        }
    }

    struct SyncLink: Equatable {
        let account: String
        let server: String

        init?(_ status: SyncStatus) {
            guard status.registered, let server = status.serverUrl,
                  !server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
            account = status.accountId
            self.server = server
        }

        var host: String {
            guard let url = URL(string: server), let name = url.host() else { return server }
            return url.port.map { "\(name):\($0)" } ?? name
        }

        var groupedAccount: String {
            stride(from: 0, to: account.count, by: 4)
                .map { String(account.dropFirst($0).prefix(4)) }
                .joined(separator: " ")
        }
    }

    @Published var phase: Phase = .welcome
    @Published private(set) var vaults: [VaultView] = []
    @Published private(set) var accountName: String?
    @Published private(set) var selectedVaultId: String?
    @Published var items: [ItemSummary] = []
    @Published private(set) var flags: [[String]: SecurityCheck] = [:]
    @Published var query = "" {
        didSet {
            if query != oldValue { itemsRequest += 1 }
        }
    }
    @Published var selected: ItemSummary? {
        didSet {
            detailRequest += 1
            detail = nil
            conceal()
            copied = nil
        }
    }
    @Published var copied: String?
    @Published var detail: ItemView?
    @Published var editing: LoginDraft? {
        didSet {
            editorRevision += 1
            if editing?.keepsPassword != oldValue?.keepsPassword { conceal() }
            guard editing?.id != oldValue?.id else { return }
            savedDraft = editing
            generator = nil
            departure = nil
        }
    }
    @Published var generator: PasswordGenerator?
    @Published var departure: EditorDeparture?
    @Published var naming: NameDraft?
    @Published private(set) var savingName = false
    @Published var toast: ToastMessage?
    @Published var failure: String?
    @Published var fieldFailure: String?
    @Published var enteringKey = false
    @Published var busy = false
    @Published var revealed: [String: String] = [:]
    @Published var loaded = false
    @Published private(set) var syncState: SyncState?
    @Published private(set) var syncing = false

    private(set) var syncLink: SyncLink?
    private var syncWork: Task<Bool, Never>?
    private var syncRequest = 0
    private var maintenanceAnnouncementPending = false
    private var editorRevision = 0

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
    private var itemsRequest = 0
    private var flagsWork: Task<Void, Never>?
    private var detailRequest = 0
    private var detailRead = 0
    private var revealRequest = 0
    private var rowCopyRequest = 0
    private var pendingWork = 0
    @Published private(set) var savingLogin = false
    private var savedDraft: LoginDraft?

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
        await work(era, opensVault: true) { [session] in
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
            await enterVault(era)
        }
    }

    func unlock(password: String) async {
        guard !busy else { return }
        clearFailures()
        let era = generation
        await work(era, opensVault: true) { [session] in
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
        await work(era, opensVault: true) { [session] in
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
        await enterVault(generation)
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
        guard let biometry, !busy, !authenticating else { return }
        clearFailures()
        let era = generation
        do {
            authenticating = true
            defer { authenticating = false }
            guard await waitForSyncToDrain(era) else { return }
            try await session.unlockWithBiometrics(reason: "Unlock your Obsidian vault")
        } catch DeviceKeyError.Cancelled {
            return
        } catch {
            guard era == generation else { return }
            failure = Messages.describe(error, biometry: biometry)
            return
        }
        guard era == generation else {
            release()
            return
        }
        claim(era)
        await opened(era)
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
        await enterVault(era)
    }

    private func enterVault(_ era: Int) async {
        phase = .open
        if let notice = restoreNotice() { show(notice, stays: true) }
        await refresh()
        guard era == generation else { return }
        await syncNow()
    }

    func syncNow() async {
        await sync()
    }

    func turnOnSync(serverUrl: String, invite: Data? = nil) async {
        await sync(serverUrl: serverUrl, invite: invite)
    }

    private func sync(serverUrl: String? = nil, invite: Data? = nil) async {
        let era = generation
        guard phase == .open, !Task.isCancelled else { return }
        let previous = syncWork
        guard previous == nil || serverUrl != nil else { return }
        syncRequest += 1
        let request = syncRequest
        let task = Task {
            defer {
                if request == syncRequest {
                    syncWork = nil
                    if era == generation { syncing = false }
                }
            }
            if let previous { _ = await previous.value }
            guard !Task.isCancelled else { return false }
            return await performSync(serverUrl: serverUrl, invite: invite, era: era, request: request)
        }
        syncWork = task
        syncing = true
        let refreshNeeded = await withTaskCancellationHandler {
            await task.value
        } onCancel: {
            task.cancel()
        }
        if refreshNeeded, era == generation { await refresh() }
    }

    private func performSync(serverUrl: String?, invite: Data?, era: Int, request: Int) async -> Bool {
        guard era == generation else { return false }
        let before: SyncStatus
        do {
            before = try await Task.detached { [session] in try session.syncStatus() }.value
        } catch {
            guard era == generation else { return false }
            if session.isLocked {
                lock()
            } else if serverUrl != nil {
                show(Messages.syncLinkFailure(error), failure: true)
            }
            return false
        }
        guard era == generation, !Task.isCancelled else { return false }
        let link = SyncLink(before)
        setSyncLink(link)
        guard serverUrl != nil || link != nil else { return false }

        let result = await Task.detached { [session] in
            Result<SyncNowOutcome, Error> {
                if let serverUrl {
                    return try session.turnOnSync(serverUrl: serverUrl, invite: invite)
                }
                return try session.syncNow()
            }
        }.value
        guard era == generation else { return false }
        if session.isLocked {
            lock()
            return false
        }
        if let serverUrl, case .failure(let error) = result {
            let differentServer = before.serverUrl.map { $0 != serverUrl } ?? false
            show(Messages.syncLinkFailure(error, differentServer: differentServer), failure: true)
        }

        let after: SyncStatus
        do {
            after = try await Task.detached { [session] in try session.syncStatus() }.value
        } catch {
            guard era == generation else { return false }
            if session.isLocked {
                lock()
            } else if serverUrl != nil, case .success = result {
                show(Messages.syncLinkFailure(error), failure: true)
            }
            return false
        }
        guard era == generation else { return false }
        let current = SyncLink(after)
        setSyncLink(current)
        guard let current, current.account == before.accountId,
              current.server == (serverUrl ?? link?.server) else { return false }
        guard serverUrl != nil || request == syncRequest else { return true }

        switch result {
        case .success(.maintenance(let banner)):
            if syncState?.isMaintenance != true { maintenanceAnnouncementPending = true }
            let message = banner.flatMap {
                $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0
            }
            syncState = .maintenance(message)
        case .success(.synced):
            maintenanceAnnouncementPending = false
            syncState = .synced
        case .failure:
            maintenanceAnnouncementPending = false
            syncState = .failed
        }
        return true
    }

    private func setSyncLink(_ link: SyncLink?) {
        guard syncLink != link else { return }
        syncLink = link
        maintenanceAnnouncementPending = false
        syncState = link.map { _ in .ready }
    }

    func takeMaintenanceAnnouncement(era: Int) -> Bool {
        guard era == generation, phase == .open, maintenanceAnnouncementPending else { return false }
        maintenanceAnnouncementPending = false
        return true
    }

    private func restoreNotice() -> String? {
        defer { restoreUnseen = false }
        return restoreUnseen ? Messages.restoreUnseen : nil
    }

    func lock() {
        session.lock()
        generation += 1
        setSyncLink(nil)
        syncing = false
        if restoring {
            restoring = false
            restoreUnseen = true
        }
        dropRestore()
        holder = -1
        offered = false
        vaults = []
        accountName = nil
        selectedVaultId = nil
        items = []
        flagsWork?.cancel()
        flags = [:]
        selected = nil
        query = ""
        editing = nil
        loaded = false
        pendingWork = 0
        savingLogin = false
        naming = nil
        savingName = false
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

    func selectVault(_ vaultId: String?) async {
        guard phase == .open, !savingLogin, selectedVaultId != vaultId, editing == nil else { return }
        if let vaultId, !vaults.contains(where: { $0.id == vaultId }) { return }

        itemsRequest += 1
        selectedVaultId = vaultId
        query = ""
        items = []
        selected = nil
        loaded = false
        toast = nil
        clearFailures()
        await refresh()
    }

    func refresh() async {
        guard phase == .open, !Task.isCancelled else { return }
        itemsRequest += 1
        let request = itemsRequest
        let query = query
        let vaultId = selectedVaultId
        await work(generation, tracksBusy: !loaded) { [session] in
            let vaults = try session.vaults()
            let accountName = try session.accountName()
            let scope = vaults.contains { $0.id == vaultId } ? vaultId : nil
            let matches = try session.items(query: query)
            let items = scope.map { id in matches.filter { $0.vaultId == id } } ?? matches
            return (vaults: vaults, accountName: accountName, scope: scope, items: items)
        } then: { [weak self] result in
            guard let self else { return }
            if vaults != result.vaults { vaults = result.vaults }
            if accountName != result.accountName { accountName = result.accountName }
            if selectedVaultId != result.scope { selectedVaultId = result.scope }
            items = result.items
            loaded = true
            if let selected, !items.contains(where: { $0.matchesDestination(of: selected) }) {
                self.selected = nil
            }
            refreshFlags()
        } whileCurrent: {
            self.itemsRequest == request && !Task.isCancelled
        }
        guard itemsRequest == request, !Task.isCancelled, let selected else { return }
        await loadDetail(of: selected)
    }

    private func refreshFlags() {
        let era = generation
        let previous = flagsWork
        previous?.cancel()
        flagsWork = Task { [weak self, session] in
            await previous?.value
            guard let self, !Task.isCancelled else { return }
            await work(era, tracksBusy: false) {
                try session.flaggedItems()
            } then: { [weak self] flagged in
                self?.flags = Dictionary(
                    flagged.map { ([$0.vaultId, $0.itemId], $0.check) }, uniquingKeysWith: { first, _ in first }
                )
            } failed: { [weak self] _ in
                self?.flags = [:]
            } whileCurrent: {
                !Task.isCancelled
            }
        }
    }

    func open(_ item: ItemSummary) async {
        guard phase == .open, items.contains(where: { $0.matchesDestination(of: item) }) else { return }
        selected = item
        await loadDetail(of: item)
    }

    private func loadDetail(of item: ItemSummary) async {
        detailRead += 1
        let read = detailRead
        let request = detailRequest
        let reveal = revealRequest
        let shown = Array(revealed.keys)
        await work(generation, tracksBusy: detail == nil) { [session] in
            let detail = try session.item(vaultId: item.vaultId, itemId: item.itemId)
            let values = shown.map { field in
                (field, try? session.value(vaultId: item.vaultId, itemId: item.itemId, field: field))
            }
            return (detail: detail, values: values)
        } then: { [weak self] result in
            guard let self, result.detail.summary.matchesDestination(of: item) else { return }
            if detail != result.detail { detail = result.detail }
            guard revealRequest == reveal else { return }
            for (field, value) in result.values where revealed[field] != nil && revealed[field] != value {
                revealed[field] = value
            }
        } whileCurrent: {
            self.detailRequest == request && self.detailRead == read
        }
    }

    func copyAccount() {
        guard phase == .open, let syncLink else { return }
        Clipboard.copy(syncLink.account)
        showCopied(Messages.copied("Account ID"))
    }

    func copy(field: String, of item: ItemSummary, label: String, quietly: Bool = false) async {
        guard phase == .open, item.matchesDestination(of: detail?.summary) else { return }
        let request = detailRequest
        await work(generation) { [session] in
            try session.value(vaultId: item.vaultId, itemId: item.itemId, field: field)
        } then: { [weak self] value in
            guard let self else { return }
            Clipboard.copy(value)
            copied = field
            if quietly {
                toast = nil
                postAnnouncement(Messages.copied(label))
            } else {
                showCopied(Messages.copied(label))
            }
        } whileCurrent: {
            self.detailRequest == request
        }
    }

    func copyPassword(of item: ItemSummary) async {
        guard phase == .open, item.kind == "login", items.contains(item) else { return }
        rowCopyRequest += 1
        let request = rowCopyRequest
        await work(generation) { [session] () -> String? in
            let detail = try session.item(vaultId: item.vaultId, itemId: item.itemId)
            guard let password = detail.password else { return nil }
            return try session.value(vaultId: item.vaultId, itemId: item.itemId, field: detail.key(of: password))
        } then: { [weak self] value in
            guard let self else { return }
            guard let value else {
                show(Messages.noPassword(item.title))
                return
            }
            Clipboard.copy(value)
            showCopied(Messages.copied("\(item.title) password"))
        } whileCurrent: {
            self.rowCopyRequest == request && self.items.contains(item)
        }
    }

    func toggleReveal(field: String, of item: ItemSummary) async {
        guard item.matchesDestination(of: detail?.summary) else { return }
        await toggleReveal(field, vaultId: item.vaultId, itemId: item.itemId)
    }

    func toggleSavedPassword() async {
        guard let draft = editing, draft.keepsPassword, let itemId = draft.itemId else { return }
        await toggleReveal("password", vaultId: draft.vaultId, itemId: itemId)
    }

    private func toggleReveal(_ field: String, vaultId: String, itemId: String) async {
        guard phase == .open, revealed.removeValue(forKey: field) == nil else { return }
        let request = revealRequest
        await work(generation) { [session] in
            try session.value(vaultId: vaultId, itemId: itemId, field: field)
        } then: { [weak self] value in
            self?.revealed[field] = value
        } whileCurrent: {
            self.revealRequest == request
        }
    }

    func conceal() {
        revealRequest += 1
        revealed = [:]
    }

    func newLogin() {
        guard phase == .open, editing == nil, !savingLogin else { return }
        let destination = vaults.first { vault in
            selectedVaultId.map { vault.id == $0 } ?? vault.personal
        }
        guard let destination else { return }
        editing = LoginDraft(vaultId: destination.id, itemId: nil)
    }

    func editSelected() {
        guard phase == .open, editing == nil, !savingLogin, let detail else { return }
        editing = LoginDraft.from(detail)
    }

    var draftChanged: Bool { editing != savedDraft }

    func leaveEditor(switchingTo vault: String? = nil, then proceed: (() -> Void)? = nil) {
        guard editing != nil else {
            proceed?()
            return
        }
        guard proceed == nil || !savingLogin else { return }
        let next = EditorDeparture(vault: vault, proceed: proceed)
        if draftChanged {
            departure = next
        } else {
            discardDraft(for: next)
        }
    }

    func discardDraft(for departure: EditorDeparture) {
        guard editing != nil else { return }
        editing = nil
        failure = nil
        departure.proceed?()
    }

    func generatePassword(_ options: PasswordGenerator.Options = PasswordGenerator.Options()) {
        guard phase == .open, editing != nil, !savingLogin else { return }
        conceal()
        var made = (try? session.makePassword(
            length: options.length, uppercase: options.uppercase, digits: options.digits, symbols: options.symbols
        )) ?? Data()
        generator = PasswordGenerator(options: options, password: made.isEmpty ? nil : SymmetricKey(data: made))
        made.resetBytes(in: made.startIndex..<made.endIndex)
    }

    func useGeneratedPassword() {
        guard editing != nil, !savingLogin, let password = generator?.text else { return }
        editing?.passwordField = password
        generator = nil
    }

    func save(_ draft: LoginDraft) async {
        guard phase == .open, !savingLogin, !Task.isCancelled, editing == draft else { return }
        savingLogin = true
        failure = nil
        let era = generation
        let selection = detailRequest
        defer {
            if era == generation { savingLogin = false }
        }
        var revision: Int
        var written: Bool
        repeat {
            guard let latest = editing, latest.id == draft.id else { return }
            revision = editorRevision
            written = await write(latest, era: era, selection: selection)
        } while !written && revision != editorRevision
    }

    private func write(_ draft: LoginDraft, era: Int, selection: Int) async -> Bool {
        let revision = editorRevision
        let saved = draft.itemId == nil ? nil : savedDraft
        let opened = saved.map {
            OpenedLogin(title: $0.title, username: $0.username, website: $0.url, note: $0.note)
        }
        let keepsStored = draft.password.isEmpty
            ? !draft.removesPassword
            : draft.password.hasSameBytes(as: saved?.password)
        var written = false
        await work(era, finishWhenStale: true) { [session] in
            let input = LoginInput(
                vaultId: draft.vaultId,
                itemId: draft.itemId,
                title: draft.title,
                username: draft.username,
                password: keepsStored ? nil : Data(draft.password.utf8),
                website: draft.url,
                note: draft.note,
                opened: opened
            )
            return try session.saveLogin(input)
        } then: { [weak self] itemId in
            written = true
            guard let self else { return }
            let closesEditor = revision == editorRevision && !Task.isCancelled
            if closesEditor {
                editing = nil
            } else if editing?.id == draft.id {
                savedDraft = draft
                savedDraft?.recordWrite(of: draft, as: itemId)
                editing?.recordWrite(of: draft, as: itemId)
            }
            let closedRevision = editorRevision
            let outdated = !closesEditor && detail?.summary.vaultId == draft.vaultId
                && detail?.summary.itemId == itemId
            if outdated { detail = nil }
            await refresh()
            guard closesEditor, era == generation, closedRevision == editorRevision else { return }
            if draft.itemId != nil, selection == detailRequest,
               let saved = items.first(where: { $0.vaultId == draft.vaultId && $0.itemId == itemId }) {
                await open(saved)
            }
            guard era == generation, closedRevision == editorRevision else { return }
            show(Messages.saved(draft.title))
        } whileCurrent: {
            self.editorRevision == revision && !Task.isCancelled
        }
        return written
    }

    var renamableVault: VaultView? { vaults.first { $0.id == selectedVaultId && !$0.organisation } }

    func renameVault() {
        guard phase == .open, naming == nil, let vault = renamableVault else { return }
        naming = NameDraft(subject: .vault(vault.id), name: vault.name, icon: vault.shownIcon)
    }

    func changeName() {
        guard phase == .open, naming == nil else { return }
        naming = NameDraft(subject: .account, name: accountName ?? "")
    }

    func saveName() async {
        guard phase == .open, !savingName, let draft = naming, draft.savable else { return }
        guard draft.changed else {
            naming = nil
            return
        }
        savingName = true
        naming?.refusal = nil
        let era = generation
        defer {
            if era == generation { savingName = false }
        }
        guard await waitForSyncToDrain(era) else { return }
        await work(era) { [session] () throws -> Void in
            switch draft.subject {
            case .vault(let id):
                try session.editVault(id, name: draft.newName, icon: draft.newIcon)
            case .account:
                if let name = draft.newName { try session.setAccountName(name) }
            }
        } then: { [weak self] _ in
            guard let self else { return }
            await refresh()
            guard era == generation else { return }
            naming = nil
        } failed: { [weak self] error in
            switch (error, draft.subject) {
            case (ObsidianError.NameTooLong, _): self?.naming?.refusal = .tooLong
            case (ObsidianError.NotFound, .vault): self?.naming?.refusal = .deleted
            default: self?.naming?.refusal = .notSaved
            }
        }
        if naming?.refusal == .deleted { await refresh() }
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

    private func showCopied(_ text: String) {
        toast = ToastMessage(text: text, copied: true)
    }

    private func claim(_ era: Int) {
        guard era == generation else { return }
        holder = era
    }

    private func release() {
        guard holder != generation, !session.isLocked else { return }
        session.lock()
    }

    private func waitForSyncToDrain(_ era: Int) async -> Bool {
        if let syncWork { _ = await syncWork.value }
        return era == generation && !Task.isCancelled
    }

    private func work<Value: Sendable>(
        _ era: Int,
        tracksBusy: Bool = true,
        opensVault: Bool = false,
        finishWhenStale: Bool = false,
        _ run: @escaping @Sendable () throws -> Value,
        then finish: @escaping (Value) async -> Void,
        failed: ((Error) -> Void)? = nil,
        whileCurrent: () -> Bool = { true }
    ) async {
        guard era == generation, whileCurrent() else { return }
        if tracksBusy {
            pendingWork += 1
            busy = true
        }
        func finishTracking() {
            guard era == generation, tracksBusy else { return }
            pendingWork -= 1
            busy = pendingWork > 0
        }
        if opensVault, !(await waitForSyncToDrain(era)) {
            finishTracking()
            return
        }

        let biometry = biometry
        var result: Result<Value, Error>
        while true {
            let active = syncWork
            result = await Task.detached { Result { try run() } }.value
            guard era == generation else {
                if opensVault { release() }
                return
            }
            guard case .failure(let error) = result, case ObsidianError.Busy = error,
                  let active = syncWork ?? active, whileCurrent() else { break }
            _ = await active.value
            guard era == generation, whileCurrent(), !Task.isCancelled else {
                finishTracking()
                return
            }
        }

        finishTracking()
        switch result {
        case .success(let value):
            if finishWhenStale || whileCurrent() { await finish(value) }
        case .failure(let error):
            guard whileCurrent() else { return }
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

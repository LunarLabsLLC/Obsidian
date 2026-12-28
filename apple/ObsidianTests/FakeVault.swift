import Foundation
import ObsidianVault

@testable import Obsidian

final class FakeVault: Vault, @unchecked Sendable {
    static let recoveryKey = "AAAA-BBBB-CCCC-DDDD"

    var created: Bool
    private let syncGate = NSLock()
    private var lockedState = true
    private var syncActive = false
    private var unlockAttempts = 0

    var locked: Bool {
        get { syncGate.withLock { lockedState } }
        set { syncGate.withLock { lockedState = newValue } }
    }

    var unlockCalls: Int { syncGate.withLock { unlockAttempts } }
    var enrolled = false
    var pending: String?
    var rated: PasswordStrength = .veryStrong
    var during: (() -> Void)?
    var duringBiometrics: (() async -> Void)?
    var duringDeviceKey: (() async -> Void)?
    var duringRemoval: (() -> Void)?
    var beforeItems: (@Sendable (String) throws -> Void)?
    var onSaveBusy: (() -> Void)?
    var deviceKeyError: DeviceKeyError?
    var failure: ObsidianError?
    var removalFailure: ObsidianError?
    var valueFailure: ObsidianError?
    var passwords: [String] = []
    var queries: [String] = []
    var flagged: [FlaggedItemView] = []
    var flagFailure: ObsidianError?
    var duringFlags: (@Sendable () -> Void)?
    private var flagReadCount = 0
    var flagReads: Int { syncGate.withLock { flagReadCount } }

    var catalog = [VaultView(id: "vault-1", name: "Personal", personal: true)]
    var savedName: String?
    private var order: [String] = []
    private var stored: [String: LoginInput] = [:]
    private var next = 1

    init(created: Bool = false) {
        self.created = created
    }

    func savedPassword(_ itemId: String) -> String? {
        syncGate.withLock { stored[itemId]?.password.map { String(decoding: $0, as: UTF8.self) } }
    }

    func seed(_ titles: [String], vaultId: String = "vault-1") {
        for title in titles {
            _ = try? storeLogin(
                LoginInput(
                    vaultId: vaultId,
                    itemId: nil,
                    title: title,
                    username: "\(title.lowercased())@example.com",
                    password: Data("secret of \(title)".utf8),
                    website: "https://\(title.lowercased()).example.com",
                    note: ""
                )
            )
        }
    }

    var exists: Bool { created }
    var isLocked: Bool { locked }
    var biometricUnlockReady: Bool { enrolled }
    var biometricsEnrolled = true
    var recoveryUnlockReady: Bool { created }

    func create(password: String) throws -> String {
        created = true
        pending = FakeVault.recoveryKey
        interrupted()
        locked = false
        return FakeVault.recoveryKey
    }

    func pendingRecoveryKey() throws -> String? {
        pending
    }

    func confirmRecoveryKey() throws {
        pending = nil
    }

    func unlock(password: String) throws {
        try beginUnlock()
        interrupted()
        if let failure { throw failure }
        locked = false
    }

    func unlock(recoveryKey: Data) throws {
        try beginUnlock()
        interrupted()
        if let failure { throw failure }
        locked = false
        pending = nil
    }

    private func beginUnlock() throws {
        try syncGate.withLock {
            unlockAttempts += 1
            if syncActive {
                throw lockedState ? ObsidianError.Busy : ObsidianError.AlreadyUnlocked
            }
        }
    }

    func deviceKey(reason: String) async throws -> DeviceKey? {
        if let hook = duringDeviceKey {
            duringDeviceKey = nil
            await hook()
        }
        guard enrolled else { return nil }
        if let deviceKeyError { throw deviceKeyError }
        return nil
    }

    func removeBiometrics(password: String) throws {
        if let failure { throw failure }
        try removeBiometrics(recoveryKey: Data())
    }

    func removeBiometrics(recoveryKey: Data) throws {
        duringRemoval?()
        if let removalFailure { throw removalFailure }
        enrolled = false
    }

    func setMasterPassword(_ password: String, recoveryKey: Data, deviceKey: DeviceKey?) throws {
        interrupted()
        if let failure { throw failure }
        passwords.append(password)
    }

    func unlockWithBiometrics(reason: String) async throws {
        try beginUnlock()
        if let hook = duringBiometrics {
            duringBiometrics = nil
            await hook()
        }
        locked = false
    }

    func enrolBiometrics(password: String) throws -> ProtectionLevel? {
        if let failure { throw failure }
        enrolled = true
        return nil
    }

    func forgetBiometrics() {
        enrolled = false
    }

    func lock() {
        locked = true
        heldTicket = nil
    }

    func vaults() throws -> [VaultView] {
        guard !locked else { throw ObsidianError.Locked }
        return catalog
    }

    func accountName() throws -> String? {
        guard !locked else { throw ObsidianError.Locked }
        return savedName
    }

    func personalVaultId() throws -> String {
        guard let personal = catalog.first(where: { $0.personal }) else {
            throw VaultSessionError.noPersonalVault
        }
        return personal.id
    }

    func items(query: String) throws -> [ItemSummary] {
        try checkSyncAccess()
        interrupted()
        try beforeItems?(query)
        return syncGate.withLock {
            queries.append(query)
            let wanted = query.trimmingCharacters(in: .whitespaces).lowercased()
            return order.compactMap { id in
                guard let input = stored[id] else { return nil }
                guard wanted.isEmpty || input.title.lowercased().contains(wanted) else { return nil }
                return summary(id: id, input: input)
            }
        }
    }

    func flaggedItems() throws -> [FlaggedItemView] {
        try checkSyncAccess()
        syncGate.withLock { flagReadCount += 1 }
        duringFlags?()
        if let flagFailure { throw flagFailure }
        return flagged
    }

    func item(vaultId: String, itemId: String) throws -> ItemView {
        try checkSyncAccess()
        interrupted()
        guard let input = syncGate.withLock({ stored[itemId] }), input.vaultId == vaultId else {
            throw VaultSessionError.noValue
        }
        var fields = [ItemFieldView(name: "username", kind: "text", concealed: false, value: input.username)]
        if input.password != nil {
            fields.append(ItemFieldView(name: "password", kind: "password", concealed: true, value: nil))
        }
        return ItemView(summary: summary(id: itemId, input: input), fields: fields)
    }

    func value(vaultId: String, itemId: String, field: String) throws -> String {
        try checkSyncAccess()
        interrupted()
        guard syncGate.withLock({ stored[itemId]?.vaultId }) == vaultId else { throw VaultSessionError.noValue }
        if let valueFailure { throw valueFailure }
        return "\(field) of \(itemId)"
    }

    @discardableResult
    func saveLogin(_ input: LoginInput) throws -> String {
        do {
            try checkSyncAccess()
        } catch ObsidianError.Busy {
            onSaveBusy?()
            throw ObsidianError.Busy
        }
        interrupted()
        return try storeLogin(input)
    }

    private func checkSyncAccess() throws {
        try syncGate.withLock {
            if syncActive {
                throw lockedState ? ObsidianError.Locked : ObsidianError.Busy
            }
        }
    }

    private func storeLogin(_ input: LoginInput) throws -> String {
        try syncGate.withLock {
            let id = input.itemId ?? "item-\(next)"
            if input.itemId != nil, stored[id]?.vaultId != input.vaultId {
                throw VaultSessionError.noValue
            }
            if stored[id] == nil {
                order.append(id)
                next += 1
            }
            stored[id] = LoginInput(
                vaultId: input.vaultId,
                itemId: id,
                title: input.title,
                username: input.username,
                password: (input.password ?? stored[id]?.password).flatMap { $0.isEmpty ? nil : $0 },
                website: input.website,
                note: input.note
            )
            return id
        }
    }

    var backup = Data()
    var restore: RestorePreview?
    private(set) var previews = 0
    private(set) var applied = 0
    private let holding = NSLock()
    private var held: String?
    private(set) var heldTicket: String? {
        get { holding.withLock { held } }
        set { holding.withLock { held = newValue } }
    }

    func createBackup() throws -> Data {
        interrupted()
        if let failure { throw failure }
        if pending != nil { throw ObsidianError.NotAllowed }
        return backup
    }

    func previewRestore(file: Data, recoveryKey: Data) throws -> RestorePreview {
        previews += 1
        interrupted()
        if let failure { throw failure }
        guard let restore else { throw ObsidianError.BackupUnopened }
        heldTicket = restore.ticket
        return restore
    }

    func recountRestore(ticket: String) throws -> RestorePreview {
        guard let restore, heldTicket == ticket else { throw ObsidianError.NoPendingRestore }
        return restore
    }

    func cancelRestore() throws {
        heldTicket = nil
    }

    func applyRestore(ticket: String) throws -> RestoreSummary {
        interrupted()
        if let failure { throw failure }
        let summary = try recountRestore(ticket: ticket).summary
        heldTicket = nil
        applied += 1
        return summary
    }

    var syncServerUrl: String?
    var syncRegistered = false
    var syncAccountId = "00000000000000000000000000000000"
    var syncOutcome: SyncNowOutcome = .synced
    var syncFailure: ObsidianError?
    var duringSync: (() -> Void)?
    var syncCalls = 0
    var serverInfoResponse = SyncServerInfo(signupMode: .open, breachSource: nil)

    func strength(of password: String) -> PasswordStrength {
        rated
    }

    var generated: [PasswordGenerator.Options] = []

    func makePassword(length: Int, uppercase: Bool, digits: Bool, symbols: Bool) throws -> Data {
        if let failure { throw failure }
        generated.append(
            PasswordGenerator.Options(length: length, uppercase: uppercase, digits: digits, symbols: symbols)
        )
        return Data("made-\(generated.count)-\(length)".utf8)
    }

    func syncStatus() throws -> SyncStatus {
        try syncGate.withLock {
            guard !lockedState else { throw ObsidianError.Locked }
            return SyncStatus(
                accountId: syncAccountId,
                serverUrl: syncServerUrl,
                registered: syncRegistered,
                vaults: []
            )
        }
    }

    func syncNow() throws -> SyncNowOutcome {
        try syncResult()
    }

    func turnOnSync(serverUrl: String, invite: Data? = nil) throws -> SyncNowOutcome {
        try syncResult(serverUrl: serverUrl)
    }

    private func syncResult(serverUrl: String? = nil) throws -> SyncNowOutcome {
        let (outcome, failure, hook) = try syncGate.withLock {
            guard !lockedState else { throw ObsidianError.Locked }
            guard !syncActive else { throw ObsidianError.Busy }
            if let serverUrl, let pinned = syncServerUrl, pinned != serverUrl {
                throw ObsidianError.NotAllowed
            }
            if serverUrl == nil { syncCalls += 1 }
            syncActive = true
            return (syncOutcome, syncFailure, duringSync)
        }
        defer { syncGate.withLock { syncActive = false } }
        hook?()
        if let failure { throw failure }
        if let serverUrl {
            syncGate.withLock {
                syncServerUrl = serverUrl
                syncRegistered = true
            }
        }
        return outcome
    }

    func serverInfo(serverUrl: String) throws -> SyncServerInfo {
        serverInfoResponse
    }

    func accountId() throws -> String? {
        exists ? "00000000000000000000000000000000" : nil
    }

    func createAccount(password: String, server: String?) throws -> AccountCreated {
        interrupted()
        if let failure { throw failure }
        created = true
        locked = false
        pending = FakeVault.recoveryKey
        heldSecretKey = FakeVault.secretKey
        unfinishedSignUp = server
        hasLocalPassword = false
        return AccountCreated(accountId: "00000000000000000000000000000000", secretKey: FakeVault.secretKey)
    }

    static let secretKey = Data("S1-00000-00000-00000-00000-00000-00000".utf8)
    static let signInPage = URL(string: "https://portal.lunarlabs.dev/connect/obsidian?state=fake")!

    var linkedServer: String?
    var unfinishedSignUp: String?
    var hasLocalPassword = true
    var heldSecretKey: Data?
    var entersAs: Result<HostedAccount, ObsidianError> = .success(.new)
    var signInAnswers: [ObsidianError?] = []
    var signUpAnswers: [ObsidianError?] = []
    var checked: Result<CheckedServer, ObsidianError> = .failure(.SyncTransport)
    var kit: Result<RecoveryKitView, ObsidianError> = .failure(.InvalidInput)
    private(set) var returned: [String] = []
    private(set) var signIns: [SignInCall] = []
    private(set) var signUps: [SignInCall] = []
    private(set) var signInsStarted = 0
    private(set) var signInsCancelled = 0

    struct SignInCall: Equatable {
        let server: String
        var account: String?
        let secretKey: String
        let password: String
    }

    func secretKey() throws -> Data {
        guard let heldSecretKey else { throw VaultSessionError.noSecretKey }
        return heldSecretKey
    }

    func check(server: String) throws -> CheckedServer {
        try checked.get()
    }

    func startSignIn() throws -> URL {
        signInsStarted += 1
        return FakeVault.signInPage
    }

    func finishSignIn(returnUrl: Data) throws -> HostedAccount {
        returned.append(String(decoding: returnUrl, as: UTF8.self))
        return try entersAs.get()
    }

    func cancelSignIn() {
        signInsCancelled += 1
    }

    func readKit(_ payload: Data) throws -> RecoveryKitView {
        try kit.get()
    }

    func signUpHosted(secretKey: Data, password: String) throws {
        try signUp(SignInCall(server: builtInServerUrl(), secretKey: text(secretKey), password: password))
    }

    func signInHosted(secretKey: Data, password: String) throws {
        try signIn(SignInCall(server: builtInServerUrl(), secretKey: text(secretKey), password: password))
    }

    private func text(_ data: Data) -> String {
        String(decoding: data, as: UTF8.self)
    }

    private func signUp(_ call: SignInCall) throws {
        signUps.append(call)
        interrupted()
        if !signUpAnswers.isEmpty, let refusal = signUpAnswers.removeFirst() { throw refusal }
        link(call.server)
    }

    private func signIn(_ call: SignInCall) throws {
        signIns.append(call)
        interrupted()
        if !signInAnswers.isEmpty, let refusal = signInAnswers.removeFirst() { throw refusal }
        created = true
        locked = false
        heldSecretKey = Data(call.secretKey.utf8)
        link(call.server)
    }

    private func link(_ server: String) {
        syncServerUrl = server
        syncRegistered = true
        linkedServer = server
        unfinishedSignUp = nil
    }

    func unlock(secretKey: Data, password: String) throws {
        try beginUnlock()
        if let failure { throw failure }
        locked = false
    }

    func signUpServer(
        serverUrl: String,
        email: String?,
        secretKey: Data,
        password: String
    ) throws -> AccountSignUpResult {
        try signUp(SignInCall(server: serverUrl, secretKey: text(secretKey), password: password))
        return AccountSignUpResult(
            serverUrl: serverUrl,
            accountId: "00000000000000000000000000000000",
            email: email
        )
    }

    func signInServer(
        serverUrl: String,
        accountId: String,
        secretKey: Data,
        password: String
    ) throws -> String {
        try signIn(
            SignInCall(server: serverUrl, account: accountId, secretKey: text(secretKey), password: password)
        )
        return serverUrl
    }

    var deletionStatus = AccountDeletionStatusView(dueAtUnixSeconds: nil, blockingOrgs: [])

    func accountDeletionStatus() throws -> AccountDeletionStatusView {
        deletionStatus
    }

    func scheduleAccountDeletion(secretKey: Data, password: String) throws -> AccountDeletionStatusView {
        deletionStatus
    }

    func cancelAccountDeletion() throws {
        deletionStatus = AccountDeletionStatusView(
            dueAtUnixSeconds: nil,
            blockingOrgs: deletionStatus.blockingOrgs
        )
    }

    var recoveries: [RecoveryClaimView] = []
    var emergencies: [EmergencyRequestView] = []

    func recoveryClaims() throws -> [RecoveryClaimView] {
        recoveries
    }

    func cancelRecovery(claimId: String) throws {
        recoveries.removeAll { $0.id == claimId }
    }

    func emergencyRequests() throws -> [EmergencyRequestView] {
        emergencies
    }

    func denyEmergencyRequest(grantId: String) throws {
        emergencies.removeAll { $0.grantId == grantId }
    }

    private func interrupted() {
        guard let hook = during else { return }
        during = nil
        hook()
    }

    private func summary(id: String, input: LoginInput) -> ItemSummary {
        ItemSummary(
            vaultId: input.vaultId,
            itemId: id,
            kind: "login",
            title: input.title,
            subtitle: input.username,
            host: input.website,
            updatedUnixSeconds: 1_765_000_000
        )
    }
}

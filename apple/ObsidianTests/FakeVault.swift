import Foundation
import ObsidianVault

final class FakeVault: Vault, @unchecked Sendable {
    static let recoveryKey = "AAAA-BBBB-CCCC-DDDD"

    var created: Bool
    var locked = true
    var enrolled = false
    var pending: String?
    var rated: PasswordStrength = .veryStrong
    var during: (() -> Void)?
    var duringBiometrics: (() async -> Void)?
    var duringDeviceKey: (() async -> Void)?
    var duringRemoval: (() -> Void)?
    var deviceKeyError: DeviceKeyError?
    var failure: ObsidianError?
    var removalFailure: ObsidianError?
    var passwords: [String] = []
    var queries: [String] = []

    private let vault = "vault-1"
    private var order: [String] = []
    private var stored: [String: LoginInput] = [:]
    private var next = 1

    init(created: Bool = false) {
        self.created = created
    }

    func seed(_ titles: [String]) {
        for title in titles {
            _ = try? saveLogin(
                LoginInput(
                    vaultId: vault,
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
        interrupted()
        if let failure { throw failure }
        locked = false
    }

    func unlock(recoveryKey: Data) throws {
        interrupted()
        if let failure { throw failure }
        locked = false
        pending = nil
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

    func personalVaultId() throws -> String {
        vault
    }

    func items(query: String) throws -> [ItemSummary] {
        interrupted()
        queries.append(query)
        let wanted = query.trimmingCharacters(in: .whitespaces).lowercased()
        return order.compactMap { id in
            guard let input = stored[id] else { return nil }
            guard wanted.isEmpty || input.title.lowercased().contains(wanted) else { return nil }
            return summary(id: id, input: input)
        }
    }

    func item(vaultId: String, itemId: String) throws -> ItemView {
        interrupted()
        guard let input = stored[itemId] else { throw VaultSessionError.noValue }
        return ItemView(
            summary: summary(id: itemId, input: input),
            fields: [
                ItemFieldView(name: "username", kind: "text", concealed: false, value: input.username),
                ItemFieldView(name: "password", kind: "password", concealed: true, value: nil),
            ]
        )
    }

    func value(vaultId: String, itemId: String, field: String) throws -> String {
        interrupted()
        guard stored[itemId] != nil else { throw VaultSessionError.noValue }
        return "\(field) of \(itemId)"
    }

    @discardableResult
    func saveLogin(_ input: LoginInput) throws -> String {
        interrupted()
        let id = input.itemId ?? "item-\(next)"
        if stored[id] == nil {
            order.append(id)
            next += 1
        }
        stored[id] = LoginInput(
            vaultId: vault,
            itemId: id,
            title: input.title,
            username: input.username,
            password: input.password,
            website: input.website,
            note: input.note
        )
        return id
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
    var syncOutcome: SyncNowOutcome = .synced
    var serverInfoResponse = SyncServerInfo(signupMode: .open, breachSource: nil)

    func strength(of password: String) -> PasswordStrength {
        rated
    }

    func syncStatus() throws -> SyncStatus {
        SyncStatus(
            accountId: "00000000000000000000000000000000",
            serverUrl: syncServerUrl,
            registered: syncRegistered,
            vaults: []
        )
    }

    func syncNow() throws -> SyncNowOutcome {
        syncOutcome
    }

    func turnOnSync(serverUrl: String, invite: Data? = nil) throws -> SyncNowOutcome {
        syncServerUrl = serverUrl
        syncRegistered = true
        return syncOutcome
    }

    func serverInfo(serverUrl: String) throws -> SyncServerInfo {
        serverInfoResponse
    }

    func accountId() throws -> String? {
        exists ? "00000000000000000000000000000000" : nil
    }

    func createAccount(password: String) throws -> AccountCreated {
        created = true
        locked = false
        return AccountCreated(
            accountId: "00000000000000000000000000000000",
            secretKey: Data("S1-00000-00000-00000-00000-00000-00000".utf8)
        )
    }

    func unlock(secretKey: Data, password: String) throws {
        if let failure { throw failure }
        locked = false
    }

    func signUpServer(
        serverUrl: String,
        email: String?,
        secretKey: Data,
        password: String
    ) throws -> AccountSignUpResult {
        syncServerUrl = serverUrl
        syncRegistered = true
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
        created = true
        locked = false
        syncServerUrl = serverUrl
        syncRegistered = true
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
            vaultId: vault,
            itemId: id,
            kind: "login",
            title: input.title,
            subtitle: input.username,
            host: input.website,
            updatedUnixSeconds: 1_765_000_000
        )
    }
}

import Foundation
import Security

public enum VaultSessionError: Error, Equatable {
    case noRecoveryKey
    case noPersonalVault
    case noValue
    case biometricKeyCleanupFailed
}

extension ItemSummary: Identifiable {
    public var id: String { itemId }
}

extension VaultView: Identifiable {}

public final class VaultSession: Vault, @unchecked Sendable {
    public let directory: URL
    public let service: String
    private let store: ObsidianStore
    private let keys: any UnlockKeys
    private let transport: any SyncTransport

    public convenience init(
        directory: URL,
        service: String = "gg.scala.obsidian",
        transport: any SyncTransport = HttpSyncTransport()
    ) throws {
        try self.init(
            directory: directory,
            service: service,
            transport: transport,
            keys: UnlockKeyStore(service: service),
            store: ObsidianStore(path: directory.appendingPathComponent("vault.sqlite").path)
        )
    }

    init(
        directory: URL,
        service: String,
        transport: any SyncTransport,
        keys: any UnlockKeys,
        store: ObsidianStore
    ) throws {
        self.directory = directory
        self.service = service
        self.transport = transport
        self.keys = keys
        self.store = store
        try VaultSession.prepare(directory)
    }

    public static func reset(directory: URL, service: String) {
        UnlockKeyStore(service: service).remove()
        try? FileManager.default.removeItem(at: directory)
    }

    public static func defaultDirectory() -> URL {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return support.appendingPathComponent("gg.scala.obsidian", isDirectory: true)
    }

    public var exists: Bool {
        store.exists()
    }

    public var isLocked: Bool {
        store.isLocked()
    }

    public var biometricUnlockReady: Bool {
        guard let methods = try? store.unlockMethods() else { return false }
        return methods.deviceKey
    }

    public var biometricsEnrolled: Bool {
        Biometry.available() != nil
    }

    public var recoveryUnlockReady: Bool {
        guard let methods = try? store.unlockMethods() else { return false }
        return methods.recoveryKey
    }

    public var protection: ProtectionLevel? {
        try? store.deviceProtection()
    }

    public func create(password: String) throws -> String {
        try store.createWithPendingRecoveryKey(
            protection: .password(password: Data(password.utf8), profile: .standard)
        )
        guard let recoveryKey = try pendingRecoveryKey() else { throw VaultSessionError.noRecoveryKey }
        return recoveryKey
    }

    public func accountId() throws -> String? {
        try store.accountId()
    }

    public func createAccount(password: String) throws -> AccountCreated {
        try store.createAccount(password: Data(password.utf8), profile: .standard)
    }

    public func pendingRecoveryKey() throws -> String? {
        try store.pendingNewRecoveryKey()?.grouped()
    }

    public func confirmRecoveryKey() throws {
        try store.finishNewRecoveryKey(saved: true)
    }

    public func unlock(password: String) throws {
        try store.unlock(credential: .password(password: Data(password.utf8)))
    }

    public func unlock(secretKey: Data, password: String) throws {
        try store.unlock(credential: .account(secretKey: secretKey, password: Data(password.utf8)))
    }

    public func unlock(recoveryKey: Data) throws {
        try store.unlock(credential: .recoveryKey(recoveryKey: recoveryKey))
        try? confirmRecoveryKey()
    }

    public func unlockWithBiometrics(reason: String) async throws {
        let key = try await keys.load(reason: reason)
        try store.unlock(credential: .device(key: key))
    }

    public func deviceKey(reason: String) async throws -> DeviceKey? {
        guard biometricUnlockReady else { return nil }
        return try await keys.load(reason: reason)
    }

    public func removeBiometrics(password: String) throws {
        let enrolled = biometricUnlockReady
        do {
            try store.removeDevice(credential: .password(password: Data(password.utf8)), transport: transport)
        } catch {
            guard enrolled, (try? store.unlockMethods().deviceKey) == false else { throw error }
        }
        let status = keys.remove()
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw VaultSessionError.biometricKeyCleanupFailed
        }
    }

    public func removeBiometrics(recoveryKey: Data) throws {
        try store.removeDevice(credential: .recoveryKey(recoveryKey: recoveryKey), transport: nil)
        keys.remove()
    }

    public func setMasterPassword(_ password: String, recoveryKey: Data, deviceKey: DeviceKey?) throws {
        try store.setMasterPassword(
            credential: .recoveryKey(recoveryKey: recoveryKey),
            password: Data(password.utf8),
            profile: .standard,
            mayHaveLeaked: false,
            recoveryKey: nil,
            key: deviceKey,
            transport: nil
        )
    }

    public func enrolBiometrics(password: String) throws -> ProtectionLevel? {
        guard try !store.unlockMethods().deviceKey else { throw ObsidianError.AlreadyExists }
        let key = try keys.create()
        do {
            try store.enrolDevice(
                key: key,
                credential: .password(password: Data(password.utf8)),
                transport: transport
            )
        } catch {
            let enrolled = try? store.unlockMethods().deviceKey
            if enrolled == false { keys.remove() }
            guard enrolled == true else { throw error }
        }
        return try? store.deviceProtection()
    }

    public func forgetBiometrics() {
        keys.remove()
    }

    public func lock() {
        store.lock()
    }

    public func vaults() throws -> [VaultView] {
        try store.vaults()
    }

    public func accountName() throws -> String? {
        try store.accountName()
    }

    public func editVault(_ vaultId: String, name: String?, icon: VaultIcon?) throws {
        guard let name = try name ?? store.vaults().first(where: { $0.id == vaultId })?.name else {
            throw ObsidianError.NotFound
        }
        try store.editVault(vaultId: vaultId, name: name, icon: icon)
    }

    public func setAccountName(_ name: String) throws {
        try store.setAccountName(name: name)
    }

    public func personalVaultId() throws -> String {
        guard let personal = try vaults().first(where: { $0.personal }) else {
            throw VaultSessionError.noPersonalVault
        }
        return personal.id
    }

    public func items(query: String = "") throws -> [ItemSummary] {
        try store.items(query: query.isEmpty ? nil : query)
    }

    public func flaggedItems() throws -> [FlaggedItemView] {
        try store.flaggedItems()
    }

    public func item(vaultId: String, itemId: String) throws -> ItemView {
        try store.item(vaultId: vaultId, itemId: itemId)
    }

    public func value(vaultId: String, itemId: String, field: String) throws -> String {
        let bytes = try store.revealField(vaultId: vaultId, itemId: itemId, fieldName: field)
        guard let text = String(data: bytes, encoding: .utf8) else { throw VaultSessionError.noValue }
        return text
    }

    @discardableResult
    public func saveLogin(_ input: LoginInput) throws -> String {
        try store.saveLogin(input: input)
    }

    public func createBackup() throws -> Data {
        try store.createBackup()
    }

    public func previewRestore(file: Data, recoveryKey: Data) throws -> RestorePreview {
        try store.previewRestore(file: file, recoveryKey: recoveryKey)
    }

    public func recountRestore(ticket: String) throws -> RestorePreview {
        try store.recountRestore(ticket: ticket)
    }

    public func cancelRestore() throws {
        try store.cancelRestore()
    }

    public func applyRestore(ticket: String) throws -> RestoreSummary {
        try store.applyRestore(ticket: ticket, transport: transport)
    }

    public func strength(of password: String) -> PasswordStrength {
        passwordStrength(password: Data(password.utf8))
    }

    public func makePassword(length: Int, uppercase: Bool, digits: Bool, symbols: Bool) throws -> Data {
        try generatePassword(length: UInt32(length), uppercase: uppercase, digits: digits, symbols: symbols)
    }

    public func syncStatus() throws -> SyncStatus {
        try store.syncStatus()
    }

    public func syncNow() throws -> SyncNowOutcome {
        try store.syncNow(transport: transport)
    }

    public func turnOnSync(serverUrl: String, invite: Data? = nil) throws -> SyncNowOutcome {
        try store.turnOnSync(serverUrl: serverUrl, invite: invite, transport: transport)
    }

    public func serverInfo(serverUrl: String) throws -> SyncServerInfo {
        try syncServerInfo(serverUrl: serverUrl, transport: transport)
    }

    public func signUpServer(
        serverUrl: String,
        email: String? = nil,
        secretKey: Data,
        password: String
    ) throws -> AccountSignUpResult {
        try store.signUpServer(
            serverUrl: serverUrl,
            email: email,
            secretKey: secretKey,
            password: Data(password.utf8),
            transport: transport
        )
    }

    public func signInServer(
        serverUrl: String,
        accountId: String,
        secretKey: Data,
        password: String
    ) throws -> String {
        try store.signInServer(
            serverUrl: serverUrl,
            accountId: accountId,
            secretKey: secretKey,
            password: Data(password.utf8),
            profile: .standard,
            transport: transport
        )
    }

    public func accountDeletionStatus() throws -> AccountDeletionStatusView {
        try store.accountDeletionStatus(transport: transport)
    }

    public func scheduleAccountDeletion(
        secretKey: Data,
        password: String
    ) throws -> AccountDeletionStatusView {
        try store.scheduleAccountDeletion(
            secretKey: secretKey,
            password: Data(password.utf8),
            transport: transport
        )
    }

    public func cancelAccountDeletion() throws {
        try store.cancelAccountDeletion(transport: transport)
    }

    public func recoveryClaims() throws -> [RecoveryClaimView] {
        try store.recoveryClaims(transport: transport)
    }

    public func cancelRecovery(claimId: String) throws {
        try store.cancelRecovery(claimId: claimId, transport: transport)
    }

    public func emergencyRequests() throws -> [EmergencyRequestView] {
        try store.emergencyRequests(transport: transport)
    }

    public func denyEmergencyRequest(grantId: String) throws {
        try store.denyEmergencyRequest(grantId: grantId, transport: transport)
    }

    private static func prepare(_ directory: URL) throws {
        let manager = FileManager.default
        if !manager.fileExists(atPath: directory.path) {
            try manager.createDirectory(at: directory, withIntermediateDirectories: true, attributes: nil)
        }
        var excluded = URLResourceValues()
        excluded.isExcludedFromBackup = true
        var target = directory
        try? target.setResourceValues(excluded)
        #if os(iOS)
        try? manager.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: directory.path
        )
        #endif
    }
}

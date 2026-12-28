import Foundation

public protocol Vault: Sendable {
    var exists: Bool { get }
    var isLocked: Bool { get }
    var biometricUnlockReady: Bool { get }
    var biometricsEnrolled: Bool { get }
    var recoveryUnlockReady: Bool { get }
    var hasLocalPassword: Bool { get }
    var linkedServer: String? { get }
    var unfinishedSignUp: String? { get }

    func create(password: String) throws -> String
    func accountId() throws -> String?
    func createAccount(password: String, server: String?) throws -> AccountCreated
    func secretKey() throws -> Data
    func pendingRecoveryKey() throws -> String?
    func confirmRecoveryKey() throws
    func unlock(password: String) throws
    func unlock(secretKey: Data, password: String) throws
    func unlock(recoveryKey: Data) throws
    func unlockWithBiometrics(reason: String) async throws
    func deviceKey(reason: String) async throws -> DeviceKey?
    func removeBiometrics(password: String) throws
    func removeBiometrics(recoveryKey: Data) throws
    func setMasterPassword(_ password: String, recoveryKey: Data, deviceKey: DeviceKey?) throws
    func enrolBiometrics(password: String) throws -> ProtectionLevel?
    func forgetBiometrics()
    func lock()
    func vaults() throws -> [VaultView]
    func accountName() throws -> String?
    func personalVaultId() throws -> String
    func items(query: String) throws -> [ItemSummary]
    func flaggedItems() throws -> [FlaggedItemView]
    func item(vaultId: String, itemId: String) throws -> ItemView
    func value(vaultId: String, itemId: String, field: String) throws -> String
    @discardableResult func saveLogin(_ input: LoginInput) throws -> String
    func createBackup() throws -> Data
    func previewRestore(file: Data, recoveryKey: Data) throws -> RestorePreview
    func recountRestore(ticket: String) throws -> RestorePreview
    func cancelRestore() throws
    func applyRestore(ticket: String) throws -> RestoreSummary
    func strength(of password: String) -> PasswordStrength
    func makePassword(length: Int, uppercase: Bool, digits: Bool, symbols: Bool) throws -> Data
    func syncStatus() throws -> SyncStatus
    func syncNow() throws -> SyncNowOutcome
    func turnOnSync(serverUrl: String, invite: Data?) throws -> SyncNowOutcome
    func serverInfo(serverUrl: String) throws -> SyncServerInfo
    func check(server: String) throws -> CheckedServer
    func startSignIn() throws -> URL
    func finishSignIn(returnUrl: Data) throws -> HostedAccount
    func cancelSignIn()
    func readKit(_ payload: Data) throws -> RecoveryKitView
    func signUpHosted(secretKey: Data, password: String) throws
    func signInHosted(secretKey: Data, password: String) throws
    func signUpServer(
        serverUrl: String,
        email: String?,
        secretKey: Data,
        password: String
    ) throws -> AccountSignUpResult
    func signInServer(
        serverUrl: String,
        accountId: String,
        secretKey: Data,
        password: String
    ) throws -> String
    func accountDeletionStatus() throws -> AccountDeletionStatusView
    func scheduleAccountDeletion(secretKey: Data, password: String) throws -> AccountDeletionStatusView
    func cancelAccountDeletion() throws
    func recoveryClaims() throws -> [RecoveryClaimView]
    func cancelRecovery(claimId: String) throws
    func emergencyRequests() throws -> [EmergencyRequestView]
    func denyEmergencyRequest(grantId: String) throws
}

import Foundation

public protocol Vault: Sendable {
    var exists: Bool { get }
    var isLocked: Bool { get }
    var biometricUnlockReady: Bool { get }

    func create(password: String) throws -> String
    func pendingRecoveryKey() throws -> String?
    func confirmRecoveryKey() throws
    func unlock(password: String) throws
    func unlockWithBiometrics(reason: String) async throws
    func enrolBiometrics(password: String) throws -> ProtectionLevel?
    func forgetBiometrics()
    func lock()
    func personalVaultId() throws -> String
    func items(query: String) throws -> [ItemSummary]
    func item(vaultId: String, itemId: String) throws -> ItemView
    func value(vaultId: String, itemId: String, field: String) throws -> String
    @discardableResult func saveLogin(_ input: LoginInput) throws -> String
    func strength(of password: String) -> PasswordStrength
}

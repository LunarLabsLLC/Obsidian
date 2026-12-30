import CryptoKit
import Foundation
import LocalAuthentication
import Security

public enum Biometry: Equatable {
    case faceID
    case touchID
    case opticID

    public var name: String {
        switch self {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        }
    }

    public static func available() -> Biometry? {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return nil }
        return kind(of: context)
    }

    public static func installed() -> Biometry? {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return kind(of: context)
    }

    private static func kind(of context: LAContext) -> Biometry? {
        switch context.biometryType {
        case .faceID: return .faceID
        case .touchID: return .touchID
        case .opticID: return .opticID
        default: return nil
        }
    }
}

final class KeychainUnlockKey: WrappingKey, @unchecked Sendable {
    private let key: SymmetricKey

    init(_ key: SymmetricKey) {
        self.key = key
    }

    func wrap(aad: Data, key plaintext: Data) throws -> Data {
        do {
            return try ChaChaPoly.seal(plaintext, using: key, authenticating: aad).combined
        } catch {
            throw DeviceKeyError.Failed
        }
    }

    func unwrap(aad: Data, wrapped: Data) throws -> SecretBytes {
        do {
            return try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: wrapped), using: key, authenticating: aad)
        } catch {
            throw DeviceKeyError.Failed
        }
    }

    func protectionLevel() throws -> ProtectionLevel {
        .keychain
    }
}

protocol UnlockKeys: Sendable {
    func create() throws -> DeviceKey
    func load(reason: String) async throws -> DeviceKey
    @discardableResult func remove() -> OSStatus
}

public struct UnlockKeyStore: UnlockKeys {
    public let service: String
    private let account = "device-unlock-key"

    public init(service: String) {
        self.service = service
    }

    public func create() throws -> DeviceKey {
        remove()
        let key = SymmetricKey(size: .bits256)
        var query = baseQuery()
        query[kSecAttrAccessControl as String] = try accessControl()
        query[kSecAttrSynchronizable as String] = false
        query[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw Self.reason(forStatus: status) }
        return .wrapping(key: KeychainUnlockKey(key))
    }

    public func load(reason: String) async throws -> DeviceKey {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        do {
            _ = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        } catch {
            throw Self.reason(for: error)
        }
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data, data.count == 32 else {
            throw Self.reason(forStatus: status)
        }
        return .wrapping(key: KeychainUnlockKey(SymmetricKey(data: data)))
    }

    @discardableResult
    public func remove() -> OSStatus {
        SecItemDelete(baseQuery() as CFDictionary)
    }

    private func baseQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        #if os(iOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        return query
    }

    private func accessControl() throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .biometryCurrentSet,
            &error
        ) else {
            throw error.map { $0.takeRetainedValue() as Error } ?? DeviceKeyError.Failed
        }
        return access
    }

    static func reason(forStatus status: OSStatus) -> DeviceKeyError {
        switch status {
        case errSecUserCanceled: return .Cancelled
        case errSecInteractionNotAllowed, errSecAuthFailed: return .Unavailable
        case errSecItemNotFound: return .Invalidated
        default: return .Failed
        }
    }

    static func reason(for error: Error) -> DeviceKeyError {
        if let error = error as? DeviceKeyError { return error }
        if let error = error as? LAError {
            switch error.code {
            case .userCancel, .systemCancel, .appCancel, .userFallback: return .Cancelled
            case .biometryNotEnrolled, .passcodeNotSet: return .Invalidated
            case .biometryNotAvailable, .notInteractive, .biometryLockout: return .Unavailable
            default: return .Failed
            }
        }
        return reason(forStatus: OSStatus(truncatingIfNeeded: (error as NSError).code))
    }
}

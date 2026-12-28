import Foundation
import Security

struct SecretKeyStore {
    let service: String
    private let account = "account-secret-key"

    init(service: String) {
        self.service = service
    }

    func save(_ secretKey: Data) throws {
        remove()
        var query = UnlockKeyStore.item(service: service, account: account)
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        query[kSecAttrSynchronizable as String] = false
        query[kSecValueData as String] = secretKey
        guard SecItemAdd(query as CFDictionary, nil) == errSecSuccess else {
            throw VaultSessionError.secretKeyNotSaved
        }
    }

    func load() throws -> Data {
        var query = UnlockKeyStore.item(service: service, account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let data = result as? Data else {
            throw VaultSessionError.noSecretKey
        }
        return data
    }

    func remove() {
        SecItemDelete(UnlockKeyStore.item(service: service, account: account) as CFDictionary)
    }
}

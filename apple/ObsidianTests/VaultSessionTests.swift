import ObsidianVault
import XCTest

@testable import Obsidian

final class VaultSessionTests: XCTestCase {
    private var directory: URL!
    private var session: VaultSession!

    override func setUpWithError() throws {
        directory = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("obsidian-tests-\(UUID().uuidString)", isDirectory: true)
        session = try VaultSession(directory: directory, service: "gg.scala.obsidian.tests")
    }

    override func tearDownWithError() throws {
        session.lock()
        session = nil
        try? FileManager.default.removeItem(at: directory)
    }

    private func create() throws -> String {
        XCTAssertFalse(session.exists)
        let recoveryKey = try session.create(password: "long master password")
        XCTAssertTrue(session.exists)
        XCTAssertFalse(session.isLocked)
        return recoveryKey
    }

    private func saveLogin(title: String, username: String, password: String?, url: String) throws -> String {
        try session.saveLogin(
            LoginInput(
                vaultId: try session.personalVaultId(),
                itemId: nil,
                title: title,
                username: username,
                password: password.map { Data($0.utf8) },
                website: url,
                note: ""
            )
        )
    }

    func testCreateReturnsARecoveryKeyInFourteenGroups() throws {
        let recoveryKey = try create()
        XCTAssertEqual(recoveryKey.count, 69)
        XCTAssertEqual(recoveryKey.split(separator: "-").count, 14)
    }

    func testWrongMasterPasswordDoesNotUnlock() throws {
        _ = try create()
        session.lock()
        XCTAssertTrue(session.isLocked)
        XCTAssertThrowsError(try session.unlock(password: "not the password")) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.WrongCredential)
        }
        XCTAssertTrue(session.isLocked)
        try session.unlock(password: "long master password")
        XCTAssertFalse(session.isLocked)
    }

    func testSavedLoginIsListedSearchedAndCopied() throws {
        _ = try create()
        let mail = try saveLogin(
            title: "Example Mail",
            username: "mara@example.com",
            password: "mail password",
            url: "https://mail.example.com"
        )
        _ = try saveLogin(
            title: "Calder Works",
            username: "mara",
            password: "works password",
            url: "https://calder.example.org"
        )

        let items = try session.items()
        XCTAssertEqual(items.count, 2)
        let listed = try XCTUnwrap(items.first { $0.itemId == mail })
        XCTAssertEqual(listed.title, "Example Mail")
        XCTAssertEqual(listed.subtitle, "mara@example.com")
        XCTAssertEqual(listed.host, "mail.example.com")

        XCTAssertEqual(try session.items(query: "calder").map(\.title), ["Calder Works"])
        XCTAssertTrue(try session.items(query: "nothing here").isEmpty)

        let detail = try session.item(vaultId: listed.vaultId, itemId: mail)
        let secret = try XCTUnwrap(detail.fields.first { $0.name == "password" })
        XCTAssertTrue(secret.concealed)
        XCTAssertNil(secret.value)
        XCTAssertEqual(
            try session.value(vaultId: listed.vaultId, itemId: mail, field: "password"),
            "mail password"
        )
    }

    func testOnlyLoginsThatShareAPasswordAreFlaggedAsReused() throws {
        _ = try create()
        let shared = try ["Example Mail", "Shop Example"].map { title in
            try saveLogin(title: title, username: "mara", password: "shared password", url: "")
        }
        _ = try saveLogin(title: "Calder Works", username: "mara", password: "works password", url: "")

        let flagged = try session.flaggedItems()
        XCTAssertEqual(Set(flagged.map(\.itemId)), Set(shared))
        XCTAssertTrue(flagged.allSatisfy { $0.check == .reused })
    }

    func testEditingALoginKeepsItsIdAndDropsClearedFields() throws {
        _ = try create()
        let id = try saveLogin(
            title: "Example Mail",
            username: "mara@example.com",
            password: "mail password",
            url: "https://mail.example.com"
        )
        let vaultId = try session.personalVaultId()
        let saved = try session.saveLogin(
            LoginInput(
                vaultId: vaultId,
                itemId: id,
                title: "Example Mail",
                username: "mara@example.com",
                password: Data("rotated".utf8),
                website: "",
                note: "the shared family account"
            )
        )
        XCTAssertEqual(saved, id)
        let detail = try session.item(vaultId: vaultId, itemId: id)
        XCTAssertFalse(detail.fields.contains { $0.name == "url" })
        XCTAssertEqual(detail.fields.first { $0.name == "note" }?.value, "the shared family account")
        XCTAssertEqual(try session.value(vaultId: vaultId, itemId: id, field: "password"), "rotated")
    }

    func testAVaultAndTheAccountTakeNewNamesThatStayAfterALock() throws {
        _ = try create()
        let personal = try session.personalVaultId()
        try session.editVault(personal, name: " Homelab ", icon: nil)
        try session.editVault(personal, name: nil, icon: .plane)
        for name in [nil, "Lab"] as [String?] {
            let deleted = String(repeating: "9", count: personal.count)
            XCTAssertThrowsError(try session.editVault(deleted, name: name, icon: .plane)) { error in
                XCTAssertEqual(error as? ObsidianError, ObsidianError.NotFound)
            }
        }
        try session.setAccountName("Mara Demo")
        let endless = String(repeating: "Mara ", count: 200)
        XCTAssertThrowsError(try session.editVault(personal, name: endless, icon: .home)) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.NameTooLong)
        }
        XCTAssertThrowsError(try session.setAccountName(endless)) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.NameTooLong)
        }
        session.lock()
        try session.unlock(password: "long master password")
        let vault = try XCTUnwrap(session.vaults().first)
        XCTAssertEqual(vault.name, "Homelab")
        XCTAssertEqual(vault.icon, .plane)
        XCTAssertEqual(try session.accountName(), "Mara Demo")
        try session.setAccountName(" ")
        XCTAssertNil(try session.accountName())
    }

    func testALoginNeedsATitle() throws {
        _ = try create()
        XCTAssertThrowsError(
            try session.saveLogin(
                LoginInput(
                    vaultId: try session.personalVaultId(),
                    itemId: nil,
                    title: "   ",
                    username: "mara",
                    password: Data("secret".utf8),
                    website: "",
                    note: ""
                )
            )
        ) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.InvalidInput)
        }
        XCTAssertTrue(try session.items().isEmpty)
    }

    func testALoginIsNotSavedIntoAnUnknownVault() throws {
        _ = try create()
        let id = try saveLogin(title: "Example Mail", username: "mara", password: "secret", url: "")
        let deleted = String(repeating: "9", count: try session.personalVaultId().count)
        for itemId in [nil, id] as [String?] {
            XCTAssertThrowsError(
                try session.saveLogin(
                    LoginInput(
                        vaultId: deleted,
                        itemId: itemId,
                        title: "Updated mail",
                        username: "mara",
                        password: nil,
                        website: "",
                        note: ""
                    )
                )
            ) { error in
                XCTAssertEqual(error as? ObsidianError, ObsidianError.NotFound)
            }
        }
        XCTAssertEqual(try session.items().map(\.title), ["Example Mail"])
    }

    func testALockedVaultRefusesReads() throws {
        _ = try create()
        _ = try saveLogin(title: "Example Mail", username: "mara", password: "secret", url: "")
        session.lock()
        XCTAssertThrowsError(try session.items()) { error in
            XCTAssertEqual(error as? ObsidianError, ObsidianError.Locked)
        }
    }

    func testPasswordStrengthComesFromTheCore() throws {
        _ = try create()
        XCTAssertEqual(session.strength(of: "7 chars"), .weak)
        XCTAssertEqual(session.strength(of: "a long memorable passphrase"), .veryStrong)
    }

    func testBiometricUnlockIsOffUntilADeviceKeyIsEnrolled() throws {
        _ = try create()
        XCTAssertFalse(session.biometricUnlockReady)
    }

    func testTheRecoveryKeyStaysPendingUntilItIsConfirmed() throws {
        let recoveryKey = try create()
        XCTAssertEqual(try session.pendingRecoveryKey(), recoveryKey)

        session.lock()
        try session.unlock(password: "long master password")
        XCTAssertEqual(
            try session.pendingRecoveryKey(),
            recoveryKey,
            "a killed app would have lost an unconfirmed recovery key"
        )

        try session.confirmRecoveryKey()
        XCTAssertNil(try session.pendingRecoveryKey())
    }

    func testTheCoreRefusesEveryPasswordTheMeterDoesNotRateGood() throws {
        let weak = "password1234"
        let strength = session.strength(of: weak)
        XCTAssertNotEqual(strength, .strong)
        XCTAssertNotEqual(strength, .veryStrong)
        XCTAssertThrowsError(try session.create(password: weak)) { error in
            guard case ObsidianError.PasswordTooWeak = error else {
                return XCTFail("the core refused it as \(error), not as a weak password")
            }
        }
        XCTAssertFalse(session.exists)
    }

    private func refuses(_ password: String) -> Bool {
        do {
            try session.unlock(password: password)
            return false
        } catch {
            return error as? ObsidianError == .WrongCredential
        }
    }

    func testAForgottenPasswordIsReplacedWithTheRecoveryKey() throws {
        let typed = RecoveryKeyText.symbols(try create().lowercased())
        _ = try saveLogin(title: "Example Mail", username: "mara", password: "secret", url: "")
        session.lock()
        XCTAssertTrue(session.recoveryUnlockReady)

        try session.unlock(recoveryKey: Data(typed.utf8))
        XCTAssertNil(try session.pendingRecoveryKey(), "a key that just opened the vault was not confirmed")
        try session.setMasterPassword("another long password", recoveryKey: Data(typed.utf8), deviceKey: nil)
        session.lock()

        XCTAssertTrue(refuses("long master password"), "the old password still opens the vault")
        try session.unlock(password: "another long password")
        XCTAssertEqual(try session.items().map(\.title), ["Example Mail"])
        session.lock()
        try session.unlock(recoveryKey: Data(typed.utf8))
        XCTAssertFalse(session.isLocked, "the Recovery Key stopped opening the vault")
    }

    func testAMistypedRecoveryKeyAndAnotherVaultsKeyAreToldApart() throws {
        let typed = RecoveryKeyText.symbols(try create())
        session.lock()
        let mistyped = (typed.first == "A" ? "B" : "A") + typed.dropFirst()
        XCTAssertThrowsError(try session.unlock(recoveryKey: Data(mistyped.utf8))) { error in
            XCTAssertEqual(error as? ObsidianError, .RecoveryKeyMistyped)
        }

        let elsewhere = directory.appendingPathExtension("other")
        defer { try? FileManager.default.removeItem(at: elsewhere) }
        let other = try VaultSession(directory: elsewhere, service: "gg.scala.obsidian.tests.other")
        let foreign = RecoveryKeyText.symbols(try other.create(password: "long master password"))
        XCTAssertThrowsError(try session.unlock(recoveryKey: Data(foreign.utf8))) { error in
            XCTAssertEqual(error as? ObsidianError, .WrongCredential)
        }
        XCTAssertTrue(session.isLocked)
    }

    func testPasswordRemovalClearsTheBiometricSlotEvenWhenItsKeyIsMissing() throws {
        guard Biometry.available() != nil else {
            throw XCTSkip("this device has no enrolled biometrics")
        }
        _ = try create()
        _ = try session.enrolBiometrics(password: "long master password")

        XCTAssertThrowsError(try session.removeBiometrics(password: "incorrect password"))
        XCTAssertTrue(session.biometricUnlockReady)

        session.forgetBiometrics()
        try session.removeBiometrics(password: "long master password")
        XCTAssertFalse(session.biometricUnlockReady)
        session.lock()
        try session.unlock(password: "long master password")
        XCTAssertFalse(session.isLocked)
    }

    func testAVaultThatLostItsBiometricKeyTakesANewPasswordOnceTheSlotIsRemoved() throws {
        guard Biometry.available() != nil else {
            throw XCTSkip("this device has no enrolled biometrics")
        }
        let typed = Data(RecoveryKeyText.symbols(try create()).utf8)
        _ = try session.enrolBiometrics(password: "long master password")
        session.forgetBiometrics()
        session.lock()

        try session.unlock(recoveryKey: typed)
        XCTAssertThrowsError(
            try session.setMasterPassword("another long password", recoveryKey: typed, deviceKey: nil)
        )
        XCTAssertTrue(session.biometricUnlockReady)
        try session.removeBiometrics(recoveryKey: typed)
        XCTAssertFalse(session.biometricUnlockReady, "the vault still offers biometric unlock")
        session.lock()
        try session.unlock(password: "long master password")
        session.lock()

        try session.unlock(recoveryKey: typed)
        try session.removeBiometrics(recoveryKey: typed)
        try session.setMasterPassword("another long password", recoveryKey: typed, deviceKey: nil)
        session.lock()
        XCTAssertTrue(refuses("long master password"))
        try session.unlock(password: "another long password")
        XCTAssertFalse(session.isLocked)
    }
}

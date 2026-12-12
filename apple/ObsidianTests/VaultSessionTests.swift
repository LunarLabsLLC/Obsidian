import ObsidianVault
import XCTest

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
}

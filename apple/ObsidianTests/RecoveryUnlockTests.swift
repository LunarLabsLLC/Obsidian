import ObsidianVault
import XCTest

@testable import Obsidian

@MainActor
final class RecoveryUnlockTests: XCTestCase {
    private let fake = FakeVault(created: true)
    private lazy var model = AppModel(session: fake, watchDeviceLock: false, biometry: .faceID)

    func testARecoveryKeyUnlockAsksForANewPasswordAndKeepsTheKeyForThatStepOnly() async {
        model.useRecoveryKey(true)
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        XCTAssertEqual(model.phase, .newPassword)
        XCTAssertFalse(model.enteringKey)
        XCTAssertNotNil(model.recoveryKey)

        await model.setMasterPassword("another long password")
        XCTAssertEqual(fake.passwords, ["another long password"])
        XCTAssertEqual(model.phase, .open)
        XCTAssertEqual(model.toast?.text, "Master password changed.")
        XCTAssertNil(model.recoveryKey, "the key outlived the save")
    }

    func testSkippingOpensTheVaultAndDropsTheKey() async {
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        await model.skipNewPassword()
        XCTAssertEqual(model.phase, .open)
        XCTAssertTrue(fake.passwords.isEmpty)
        XCTAssertNil(model.recoveryKey, "the key outlived the skip")
    }

    func testLeavingTheForegroundDropsTheKeyAndWhatWasTyped() async {
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        let shown = model.generation
        model.sceneLeftForeground()
        XCTAssertEqual(model.phase, .locked)
        XCTAssertNil(model.recoveryKey, "the key outlived the foreground")
        XCTAssertNotEqual(model.generation, shown, "the unlock screen kept its typed text")

        model.useRecoveryKey(true)
        model.sceneLeftForeground()
        XCTAssertFalse(model.enteringKey)
    }

    func testEachRefusedKeyNamesItsCause() async {
        for (error, text) in [
            (ObsidianError.RecoveryKeyMistyped, Messages.recoveryKeyMistyped),
            (ObsidianError.WrongCredential, Messages.recoveryKeyOfAnotherVault),
        ] {
            fake.failure = error
            await model.unlock(recoveryKey: FakeVault.recoveryKey)
            XCTAssertEqual(model.fieldFailure, text)
            XCTAssertNil(model.failure)
            XCTAssertNil(model.recoveryKey)
        }
        fake.failure = .Storage
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        XCTAssertEqual(model.failure, Messages.recoveryUnlockFailed)
        XCTAssertNil(model.fieldFailure)
        XCTAssertEqual(model.phase, .locked)
    }

    func testAWrongPasswordPointsAtTheRecoveryKey() async {
        fake.failure = .WrongCredential
        await model.unlock(password: "not the password")
        XCTAssertEqual(model.fieldFailure, Messages.wrongPassword(recoveryKey: true))
        XCTAssertTrue(Messages.wrongPassword(recoveryKey: true).contains("Recovery Key"))
        XCTAssertFalse(Messages.wrongPassword(recoveryKey: false).contains("Recovery Key"))
    }

    func testAFailedSaveStaysOnTheStepAndSaysThePasswordDidNotChange() async {
        fake.enrolled = true
        await model.unlock(recoveryKey: FakeVault.recoveryKey)

        fake.deviceKeyError = .Cancelled
        await model.setMasterPassword("another long password")
        XCTAssertEqual(
            model.failure,
            "Your master password was not changed. Confirm with Face ID to save it."
        )

        fake.deviceKeyError = .Invalidated
        await model.setMasterPassword("another long password")
        XCTAssertTrue(model.failure?.contains("which was reset on this device") == true)

        fake.deviceKeyError = nil
        fake.failure = .Storage
        await model.setMasterPassword("another long password")
        XCTAssertEqual(model.failure, "Your master password was not changed. Try again.")

        XCTAssertTrue(fake.passwords.isEmpty)
        XCTAssertEqual(model.phase, .newPassword)
        XCTAssertFalse(model.busy)
        XCTAssertNotNil(model.recoveryKey, "a retry needs the key")
    }

    func testTypedKeysAreNormalisedAndGrouped() {
        XCTAssertEqual(RecoveryKeyText.symbols(" ab-cd\n oil u!\u{200B}9"), "ABCD0119")
        XCTAssertEqual(RecoveryKeyText.grouped("abcd"), "ABCD")
        XCTAssertEqual(RecoveryKeyText.grouped("abcde"), "ABCD-\u{200B}E")
        let long = RecoveryKeyText.grouped(String(repeating: "7", count: 80))
        XCTAssertEqual(RecoveryKeyText.symbols(long).count, 56)
        XCTAssertEqual(long.split(separator: "-").count, 14)
    }

    func testOnlyACorrectionInsideTheKeyWaitsToBeRegrouped() {
        let key = RecoveryKeyText.grouped("ABCDEFGHJ")
        XCTAssertTrue(RecoveryKeyText.correcting(key, to: key.replacingOccurrences(of: "F", with: "")))
        XCTAssertTrue(RecoveryKeyText.correcting(key, to: key.replacingOccurrences(of: "F", with: "FX")))
        XCTAssertFalse(RecoveryKeyText.correcting("AAAA", to: "AAAAA"))
        XCTAssertFalse(RecoveryKeyText.correcting(key, to: String(key.dropLast())))
        XCTAssertFalse(RecoveryKeyText.correcting("", to: key))
        XCTAssertFalse(RecoveryKeyText.correcting(key, to: "ABCDJ"))
    }
}

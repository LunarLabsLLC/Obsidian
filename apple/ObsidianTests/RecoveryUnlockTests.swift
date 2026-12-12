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

        fake.deviceKeyError = .Unavailable
        await model.setMasterPassword("another long password")
        XCTAssertEqual(
            model.failure,
            "Your master password was not changed. Saving it needs Face ID, which is unavailable right now."
        )
        XCTAssertTrue(fake.enrolled, "a refused prompt turned biometric unlock off")

        fake.deviceKeyError = nil
        fake.failure = .Storage
        await model.setMasterPassword("another long password")
        XCTAssertEqual(model.failure, "Your master password was not changed. Try again.")

        XCTAssertTrue(fake.passwords.isEmpty)
        XCTAssertEqual(model.phase, .newPassword)
        XCTAssertFalse(model.busy)
        XCTAssertNotNil(model.recoveryKey, "a retry needs the key")
    }

    func testALostBiometricKeyIsRemovedBeforeThePasswordIsSet() async {
        fake.enrolled = true
        fake.deviceKeyError = .Invalidated
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        await model.setMasterPassword("another long password")

        XCTAssertEqual(fake.passwords, ["another long password"])
        XCTAssertFalse(model.biometricUnlockReady, "biometric unlock is still offered")
        XCTAssertEqual(model.phase, .open)
        XCTAssertEqual(model.toast?.text, """
            Master password changed. Face ID unlock was turned off because its key is no longer on this device. \
            That happens when Face ID or the passcode on this device changes.
            """)
    }

    func testOnlyAMissingEnrolmentIsNamedAsTheReason() async {
        fake.enrolled = true
        fake.biometricsEnrolled = false
        fake.deviceKeyError = .Invalidated
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        await model.setMasterPassword("another long password")
        XCTAssertEqual(
            model.toast?.text,
            """
            Master password changed. Face ID unlock was turned off because Face ID or the passcode on this device \
            changed.
            """
        )
        XCTAssertEqual(model.toast?.stays, true, "the notice would leave on its own")

        model.show("Username copied.")
        XCTAssertEqual(model.toast?.stays, false)
    }

    func testARefusedRemovalChangesNothingAndAFailedSaveSaysWhatChanged() async {
        fake.enrolled = true
        fake.deviceKeyError = .Invalidated
        fake.removalFailure = .NoMasterPassword
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        await model.setMasterPassword("another long password")
        XCTAssertEqual(model.failure, Messages.passwordNotChanged(ObsidianError.NoMasterPassword, biometry: .faceID))
        XCTAssertTrue(model.biometricUnlockReady)
        XCTAssertTrue(fake.passwords.isEmpty)

        fake.removalFailure = nil
        fake.failure = .Storage
        await model.setMasterPassword("another long password")
        XCTAssertEqual(
            model.failure,
            """
            Your master password was not changed. Try again. \
            Face ID unlock was turned off because its key is no longer on this device. \
            That happens when Face ID or the passcode on this device changes.
            """
        )
        XCTAssertFalse(model.biometricUnlockReady)
        XCTAssertEqual(model.phase, .newPassword)

        fake.failure = nil
        await model.setMasterPassword("another long password")
        XCTAssertEqual(fake.passwords, ["another long password"])
        XCTAssertEqual(model.toast?.text, """
            Master password changed. Face ID unlock was turned off because its key is no longer on this device. \
            That happens when Face ID or the passcode on this device changes.
            """)
    }

    func testEditsKeepTheCaretAndNeverPushACharacterOut() {
        var text = ""
        var caret = 0
        func edit(_ range: NSRange, _ replacement: String) {
            (text, caret) = RecoveryKeyText.replacing(range, of: text, with: replacement)
        }
        for character in "abcdefghj" { edit(NSRange(location: caret, length: 0), String(character)) }
        XCTAssertEqual(text, RecoveryKeyText.grouped("ABCDEFGHJ"))
        XCTAssertEqual(caret, (text as NSString).length)

        edit(NSRange(location: 4, length: 0), "x")
        XCTAssertEqual(text, RecoveryKeyText.grouped("ABCDXEFGHJ"))
        XCTAssertEqual(caret, 7)
        edit(NSRange(location: 5, length: 1), "")
        XCTAssertEqual(text, RecoveryKeyText.grouped("ABCXEFGHJ"), "deleting a hyphen did nothing")
        XCTAssertEqual(caret, 3)

        text = RecoveryKeyText.grouped(String(repeating: "7", count: 55) + "9")
        let full = text
        edit(NSRange(location: 2, length: 0), "x")
        XCTAssertEqual(text, full, "a full key lost its last character")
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

import ObsidianVault
import XCTest

@testable import Obsidian

@MainActor
final class LockRaceTests: XCTestCase {
    private func model(_ fake: FakeVault) -> AppModel {
        AppModel(session: fake, watchDeviceLock: false, biometry: .faceID)
    }

    private func lockWhileWorking(_ model: AppModel) -> () -> Void {
        {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { model.lock() }
            }
        }
    }

    func testALockDuringAPasswordUnlockLeavesTheVaultLocked() async {
        let fake = FakeVault(created: true)
        let model = model(fake)
        fake.during = lockWhileWorking(model)

        await model.unlock(password: "long master password")

        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked, "the stale unlock left the core unlocked")
        XCTAssertTrue(model.items.isEmpty)
    }

    func testBiometricSettingsRequireThePasswordBeforeChangingTheConfiguredState() async {
        let fake = FakeVault(created: true)
        let model = model(fake)
        await model.unlock(password: "long master password")
        let era = model.generation

        let empty = await model.changeBiometricUnlock(enabled: true, password: "", era: era)
        XCTAssertNil(empty)
        XCTAssertFalse(model.biometricUnlockConfigured)
        XCTAssertFalse(fake.enrolled)

        fake.failure = .WrongCredential
        let refusedEnable = await model.changeBiometricUnlock(enabled: true, password: "wrong", era: era)
        XCTAssertEqual(refusedEnable, "That master password is incorrect.")
        XCTAssertFalse(model.biometricUnlockConfigured)
        XCTAssertFalse(fake.enrolled)

        fake.failure = .Locked
        let blocked = await model.changeBiometricUnlock(enabled: true, password: "long master password", era: era)
        XCTAssertEqual(blocked, "Obsidian could not turn on biometric unlock. Try again.")
        XCTAssertFalse(fake.enrolled)

        fake.failure = nil
        let enabled = await model.changeBiometricUnlock(enabled: true, password: "long master password", era: era)
        XCTAssertNil(enabled)
        XCTAssertTrue(model.biometricUnlockConfigured)
        XCTAssertTrue(fake.enrolled)

        fake.failure = .WrongCredential
        let refusedDisable = await model.changeBiometricUnlock(enabled: false, password: "wrong", era: era)
        XCTAssertEqual(refusedDisable, "That master password is incorrect.")
        XCTAssertTrue(model.biometricUnlockConfigured)
        XCTAssertTrue(fake.enrolled)

        fake.failure = nil
        let disabled = await model.changeBiometricUnlock(enabled: false, password: "long master password", era: era)
        XCTAssertNil(disabled)
        XCTAssertFalse(model.biometricUnlockConfigured)
        XCTAssertFalse(fake.enrolled)
        XCTAssertFalse(model.changingBiometricUnlock)
    }

    func testBiometricUnlockStaysOffWhenTheSensorIsUnavailable() async {
        let fake = FakeVault(created: true)
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")

        let error = await model.changeBiometricUnlock(
            enabled: true, password: "long master password", era: model.generation
        )

        XCTAssertEqual(error, "Biometric unlock is unavailable on this device.")
        XCTAssertFalse(model.biometricUnlockConfigured)
        XCTAssertFalse(model.biometricUnlockReady)
        XCTAssertFalse(fake.enrolled)
    }

    func testConfiguredBiometricUnlockCanBeRemovedWhenBiometricsAreUnavailable() async {
        let fake = FakeVault(created: true)
        fake.enrolled = true
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        XCTAssertTrue(model.biometricUnlockConfigured)
        XCTAssertFalse(model.biometricUnlockReady)

        let error = await model.changeBiometricUnlock(
            enabled: false, password: "long master password", era: model.generation
        )

        XCTAssertNil(error)
        XCTAssertFalse(model.biometricUnlockConfigured)
        XCTAssertFalse(fake.enrolled)
    }

    func testALockDuringABiometricSettingsChangeLeavesTheVaultLocked() async {
        let fake = FakeVault(created: true)
        fake.enrolled = true
        let model = model(fake)
        await model.unlock(password: "long master password")
        fake.duringRemoval = lockWhileWorking(model)
        fake.removalFailure = .WrongCredential

        let error = await model.changeBiometricUnlock(
            enabled: false, password: "long master password", era: model.generation
        )

        XCTAssertNil(error)
        XCTAssertTrue(model.biometricUnlockConfigured)
        XCTAssertTrue(fake.enrolled)
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked)
        XCTAssertFalse(model.changingBiometricUnlock)
    }

    func testALockDuringABiometricUnlockLeavesTheVaultLocked() async {
        let fake = FakeVault(created: true)
        fake.enrolled = true
        let model = model(fake)
        fake.duringBiometrics = { @MainActor in model.lock() }

        await model.unlockWithBiometrics()

        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked, "the stale biometric unlock left the core unlocked")
        XCTAssertTrue(model.items.isEmpty)
    }

    func testBackgroundingDuringABiometricUnlockLeavesTheVaultLocked() async {
        let fake = FakeVault(created: true)
        fake.enrolled = true
        let model = model(fake)
        fake.duringBiometrics = { @MainActor in model.sceneLeftForeground() }

        await model.unlockWithBiometrics()

        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked, "the scene left the foreground and the vault stayed unlocked")
        XCTAssertTrue(model.items.isEmpty)
    }

    func testALockDuringCreateNeverShowsTheRecoveryKey() async {
        let fake = FakeVault()
        let model = model(fake)
        fake.during = lockWhileWorking(model)

        await model.createVault(password: "long master password", withBiometrics: false)

        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked, "the stale create left the core unlocked")
    }

    func testALockDuringARevealDropsTheValue() async {
        let fake = FakeVault(created: true)
        fake.seed(["Example Mail"])
        let model = model(fake)
        await model.unlock(password: "long master password")
        let item = model.items[0]
        await model.open(item)
        fake.during = lockWhileWorking(model)

        await model.toggleReveal(field: "password", of: item)

        XCTAssertTrue(model.revealed.isEmpty, "a revealed value survived the lock")
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked)
    }

    func testALockDuringACopyDropsTheValue() async {
        let fake = FakeVault(created: true)
        fake.seed(["Example Mail"])
        let model = model(fake)
        await model.unlock(password: "long master password")
        let item = model.items[0]
        await model.open(item)
        fake.during = lockWhileWorking(model)

        await model.copy(field: "password", of: item, label: "Password")

        XCTAssertNil(model.toast, "the copy announced a value after the lock")
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked)
    }

    func testARowCopiesItsPasswordWithoutOpeningTheItem() async {
        let fake = FakeVault(created: true)
        fake.seed(["Example Mail"])
        let model = model(fake)
        await model.unlock(password: "long master password")

        await model.copyPassword(of: model.items[0])

        XCTAssertEqual(model.toast?.text, Messages.copied("Example Mail password"))
        XCTAssertNil(model.selected)
        XCTAssertNil(model.detail)
    }

    func testALockDuringARowCopyDropsTheValue() async {
        let fake = FakeVault(created: true)
        fake.seed(["Example Mail"])
        let model = model(fake)
        await model.unlock(password: "long master password")
        let item = model.items[0]
        fake.during = lockWhileWorking(model)

        await model.copyPassword(of: item)

        XCTAssertNil(model.toast, "the copy announced a value after the lock")
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked)
    }

    func testARevealOfOneItemNeverShowsUnderAnother() async {
        let fake = FakeVault(created: true)
        fake.seed(["Example Mail", "Calder Works"])
        let model = model(fake)
        await model.unlock(password: "long master password")
        let first = model.items[0]
        let second = model.items[1]
        await model.open(first)
        fake.during = {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { model.selected = second }
            }
        }

        await model.toggleReveal(field: "password", of: first)

        XCTAssertTrue(model.revealed.isEmpty, "item A's value showed under item B")
    }

    func testAnOpenDetailNeverLandsUnderAnotherItem() async {
        let fake = FakeVault(created: true)
        fake.seed(["Example Mail", "Calder Works"])
        let model = model(fake)
        await model.unlock(password: "long master password")
        let first = model.items[0]
        let second = model.items[1]
        fake.during = {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { model.selected = second }
            }
        }

        await model.open(first)

        XCTAssertNil(model.detail, "item A's detail landed while item B was selected")
    }

    func testALockDuringARecoveryKeyUnlockLeavesTheVaultLocked() async {
        let fake = FakeVault(created: true)
        let model = model(fake)
        fake.during = lockWhileWorking(model)

        await model.unlock(recoveryKey: FakeVault.recoveryKey)

        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked, "the stale Recovery Key unlock left the core unlocked")
        XCTAssertNil(model.recoveryKey, "the Recovery Key was kept after the lock")
    }

    func testALockWhileTheNewPasswordIsSavedOpensNothing() async {
        let fake = FakeVault(created: true)
        let model = model(fake)
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        XCTAssertEqual(model.phase, .newPassword)
        fake.during = lockWhileWorking(model)

        await model.setMasterPassword("another long password")

        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked)
        XCTAssertNil(model.toast, "a save the lock overtook was announced")
        XCTAssertNil(model.recoveryKey)
    }

    func testALockDuringTheBiometricPromptNeverSavesThePassword() async {
        let fake = FakeVault(created: true)
        fake.enrolled = true
        let model = model(fake)
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        fake.duringDeviceKey = { @MainActor in model.lock() }

        await model.setMasterPassword("another long password")

        XCTAssertTrue(fake.passwords.isEmpty, "the password was saved after the lock")
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked)
    }

    func testALockDuringTheBiometricRemovalNeverSavesThePassword() async {
        let fake = FakeVault(created: true)
        fake.enrolled = true
        fake.deviceKeyError = .Invalidated
        let model = model(fake)
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        fake.duringRemoval = lockWhileWorking(model)

        await model.setMasterPassword("another long password")

        XCTAssertTrue(fake.passwords.isEmpty, "the password was saved after the lock")
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked)
        XCTAssertNil(model.toast)
        XCTAssertNil(model.recoveryKey)
    }

    func testALockDuringTheLostKeyPromptRemovesNothing() async {
        let fake = FakeVault(created: true)
        fake.enrolled = true
        fake.deviceKeyError = .Invalidated
        let model = model(fake)
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        fake.duringDeviceKey = { @MainActor in model.lock() }

        await model.setMasterPassword("another long password")

        XCTAssertTrue(fake.enrolled, "biometric unlock was removed after the lock")
        XCTAssertTrue(fake.passwords.isEmpty)
        XCTAssertTrue(fake.locked)
    }

    func testAnUnlockDuringTheBiometricPromptIsLeftAloneByTheOldSave() async {
        let fake = FakeVault(created: true)
        fake.enrolled = true
        let model = model(fake)
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        fake.duringDeviceKey = { @MainActor in
            model.lock()
            await model.unlock(password: "long master password")
        }

        await model.setMasterPassword("another long password")

        XCTAssertTrue(fake.passwords.isEmpty, "the old step changed the password of the new session")
        XCTAssertEqual(model.phase, .open)
        XCTAssertFalse(fake.locked, "the old step locked the new session")
    }

    func testALockWhileTheListLoadsAfterASkipLeavesTheVaultLocked() async {
        let fake = FakeVault(created: true)
        fake.seed(["Example Mail"])
        let model = model(fake)
        await model.unlock(recoveryKey: FakeVault.recoveryKey)
        fake.during = lockWhileWorking(model)

        await model.skipNewPassword()

        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked)
        XCTAssertTrue(model.items.isEmpty, "the skip listed items after the lock")
    }
}

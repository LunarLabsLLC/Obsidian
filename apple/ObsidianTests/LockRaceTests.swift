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
        fake.during = lockWhileWorking(model)

        await model.copy(field: "password", of: item, label: "Password")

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
}

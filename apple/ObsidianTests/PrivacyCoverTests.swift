import XCTest

@testable import Obsidian

@MainActor
final class PrivacyCoverTests: XCTestCase {
    private func openVault() async -> (PrivacyCoverState, AppModel, FakeVault) {
        let fake = FakeVault(created: true)
        fake.seed(["Example Mail"])
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        return (PrivacyCoverState(), model, fake)
    }

    func testTheAppSwitcherCoversTheOpenVaultAndReturnLeavesItOpen() async throws {
        #if !os(iOS)
        throw XCTSkip("the app switcher is an iOS scene")
        #else
        var (cover, model, fake) = await openVault()
        XCTAssertEqual(model.phase, .open)
        XCTAssertEqual(model.items.map(\.title), ["Example Mail"])

        XCTAssertEqual(cover.apply(.inactive, to: model), .stay)
        XCTAssertTrue(cover.covers(phase: model.phase, enteringKey: model.enteringKey, scene: .inactive))
        XCTAssertTrue(
            PrivacyCoverRule.covers(phase: model.phase, scene: .inactive),
            "the editor sheet dropped its cover in the app switcher"
        )
        XCTAssertEqual(model.phase, .open)
        XCTAssertFalse(fake.locked)
        XCTAssertEqual(model.items.map(\.title), ["Example Mail"])

        XCTAssertEqual(cover.apply(.active, to: model), .stay)
        XCTAssertFalse(cover.covers(phase: model.phase, scene: .active))
        XCTAssertFalse(PrivacyCoverRule.covers(phase: model.phase, scene: .active))
        XCTAssertEqual(model.phase, .open)
        XCTAssertFalse(fake.locked, "returning from the app switcher locked the vault")
        XCTAssertEqual(model.items.map(\.title), ["Example Mail"])
        #endif
    }

    func testAnOpenEditorStillLocksWhenTheSceneBackgrounds() async throws {
        #if !os(iOS)
        throw XCTSkip("scene backgrounding is an iOS scene")
        #else
        var (cover, model, fake) = await openVault()
        model.newLogin()
        XCTAssertNotNil(model.editing)

        XCTAssertEqual(cover.apply(.inactive, to: model), .stay)
        XCTAssertFalse(fake.locked)
        XCTAssertNotNil(model.editing, "the app switcher dropped the draft")
        XCTAssertTrue(cover.covers(phase: model.phase, scene: .inactive))

        XCTAssertEqual(cover.apply(.background, to: model), .lock)
        XCTAssertTrue(fake.locked)
        XCTAssertNil(model.editing, "the draft outlived the background lock")
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(cover.covers(phase: model.phase, scene: .background))
        #endif
    }

    func testTheSwitcherCoversATypedRecoveryKeyAndLeavesItInPlace() async throws {
        #if !os(iOS)
        throw XCTSkip("the app switcher is an iOS scene")
        #else
        let model = AppModel(session: FakeVault(created: true), watchDeviceLock: false, biometry: nil)
        model.useRecoveryKey(true)
        var cover = PrivacyCoverState()

        XCTAssertEqual(cover.apply(.inactive, to: model), .stay)
        XCTAssertTrue(model.enteringKey)
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(cover.covers(phase: model.phase, enteringKey: true, scene: .inactive))

        XCTAssertEqual(cover.apply(.active, to: model), .stay)
        XCTAssertTrue(model.enteringKey, "the app switcher cleared the Recovery Key")
        XCTAssertFalse(cover.covers(phase: model.phase, enteringKey: true, scene: .active))
        #endif
    }

    func testBackgroundingKeepsTheCoverUpWhileTheVaultLocks() async throws {
        #if !os(iOS)
        throw XCTSkip("scene backgrounding is an iOS scene")
        #else
        var (cover, model, fake) = await openVault()
        XCTAssertEqual(cover.apply(.inactive, to: model), .stay)
        XCTAssertTrue(cover.covers(phase: model.phase, scene: .inactive))
        XCTAssertTrue(
            cover.covers(phase: model.phase, scene: .background),
            "the background snapshot would include the open vault"
        )

        XCTAssertEqual(cover.apply(.background, to: model), .lock)
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(fake.locked)
        XCTAssertTrue(model.items.isEmpty)
        XCTAssertTrue(cover.covers(phase: model.phase, scene: .background))

        XCTAssertEqual(cover.apply(.inactive, to: model), .stay)
        XCTAssertEqual(model.phase, .locked)
        XCTAssertEqual(cover.apply(.active, to: model), .offerBiometrics)
        await model.cameBackToForeground()
        XCTAssertEqual(model.phase, .locked, "returning from the background opened the vault")
        XCTAssertFalse(cover.covers(phase: model.phase, scene: .active))
        XCTAssertEqual(cover.apply(.active, to: model), .stay)
        #endif
    }

    func testTheMacLeavesTheSceneAlone() async throws {
        #if os(iOS)
        throw XCTSkip("iOS is covered by its own test")
        #else
        var (cover, model, fake) = await openVault()
        XCTAssertEqual(cover.apply(.inactive, to: model), .stay)
        XCTAssertFalse(cover.covers(phase: model.phase, scene: .inactive))
        XCTAssertEqual(cover.apply(.background, to: model), .stay)
        XCTAssertEqual(model.phase, .open)
        XCTAssertFalse(fake.locked)
        XCTAssertFalse(cover.covers(phase: model.phase, scene: .background))
        XCTAssertEqual(cover.apply(.active, to: model), .stay)
        #endif
    }
}

import ObsidianVault
import XCTest

@testable import Obsidian

@MainActor
final class NameDraftTests: XCTestCase {
    private let tooLong = "This name is too long. Use a shorter one."

    private func openModel(_ fake: FakeVault, vault: String? = "homelab") async -> AppModel {
        fake.catalog.append(VaultView(id: "homelab", name: "Homelab", personal: false, icon: .server))
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        await model.selectVault(vault)
        return model
    }

    func testAVaultNeedsANameAndTheAccountDoesNot() {
        var vault = NameDraft(subject: .vault("homelab"), name: "Homelab", icon: .server)
        XCTAssertTrue(vault.savable)
        XCTAssertFalse(vault.changed)
        vault.name = " \n"
        XCTAssertEqual(vault.error, "Give the vault a name.")
        XCTAssertFalse(vault.savable)

        var account = NameDraft(subject: .account, name: "Mara Demo")
        account.name = ""
        XCTAssertNil(account.error)
        XCTAssertTrue(account.removesName)
        XCTAssertTrue(account.savable)

        let unnamed = NameDraft(subject: .account, name: "")
        XCTAssertFalse(unnamed.removesName)
        XCTAssertFalse(unnamed.savable)
    }

    func testATooLongNameStaysAsTypedAndCannotBeSavedAgainUntilItChanges() {
        for subject in [NameDraft.Subject.vault("homelab"), .account] {
            var draft = NameDraft(subject: subject, name: "Homelab")
            draft.name = "A name that is too long"
            draft.refusal = .tooLong
            XCTAssertEqual(draft.error, tooLong)
            XCTAssertFalse(draft.savable)
            XCTAssertEqual(draft.name, "A name that is too long")
            draft.name = "Lab"
            XCTAssertNil(draft.error)
            XCTAssertTrue(draft.savable)
        }
    }

    func testOnlyAnOpenVaultCanBeRenamed() async {
        let model = await openModel(FakeVault(created: true), vault: nil)
        model.renameVault()
        XCTAssertNil(model.naming)
        await model.selectVault("homelab")
        model.renameVault()
        XCTAssertEqual(model.naming, NameDraft(subject: .vault("homelab"), name: "Homelab", icon: .server))
    }

    func testANameAndAnIconAreSavedTogetherAndShownAtOnce() async {
        let fake = FakeVault(created: true)
        let model = await openModel(fake)
        model.renameVault()
        model.naming?.name = "Lab"
        model.naming?.icon = .plane
        XCTAssertTrue(fake.nameEdits.isEmpty)
        fake.during = { [weak model] in
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { XCTAssertEqual(model?.savingName, true) }
            }
        }
        await model.saveName()
        XCTAssertEqual(fake.nameEdits, [.init(vaultId: "homelab", name: "Lab", icon: .plane)])
        XCTAssertNil(model.naming)
        XCTAssertFalse(model.savingName)
        XCTAssertEqual(model.scope(for: "homelab").name, "Lab")
        XCTAssertEqual(model.glyph(for: "homelab"), .vaultTravel)
    }

    func testAnUntouchedIconIsNotSentAndAnUnchangedNameIsNotSaved() async {
        let fake = FakeVault(created: true)
        let model = await openModel(fake)
        model.renameVault()
        await model.saveName()
        XCTAssertNil(model.naming)
        XCTAssertTrue(fake.nameEdits.isEmpty)
        model.renameVault()
        model.naming?.name = "Lab"
        await model.saveName()
        XCTAssertEqual(fake.nameEdits, [.init(vaultId: "homelab", name: "Lab")])
        XCTAssertEqual(model.glyph(for: "homelab"), .vaultServers)
    }

    func testARefusedNameKeepsWhatWasTyped() async {
        let fake = FakeVault(created: true)
        let model = await openModel(fake)
        for (failure, refusal) in [(ObsidianError.NameTooLong, NameDraft.Refusal.tooLong), (.NotFound, .notSaved)] {
            fake.nameFailure = failure
            model.renameVault()
            model.naming?.name = "Lab"
            model.naming?.icon = .plane
            await model.saveName()
            XCTAssertEqual(model.naming?.refusal, refusal)
            XCTAssertEqual(model.naming?.name, "Lab")
            XCTAssertEqual(model.naming?.icon, .plane)
            XCTAssertFalse(model.savingName)
            XCTAssertNil(model.toast)
            model.naming = nil
        }
        XCTAssertEqual(model.scope(for: "homelab").name, "Homelab")
    }

    func testTheAccountNameIsSetChangedAndRemoved() async {
        let fake = FakeVault(created: true)
        let model = await openModel(fake, vault: nil)
        for name in ["Mara Demo", "Mara", ""] {
            model.changeName()
            XCTAssertEqual(model.naming?.name, model.accountName ?? "")
            model.naming?.name = name
            await model.saveName()
            XCTAssertNil(model.naming)
            XCTAssertEqual(model.accountName, name.isEmpty ? nil : name)
        }
        model.changeName()
        await model.saveName()
        XCTAssertNotNil(model.naming)
        XCTAssertEqual(fake.nameEdits.map(\.name), ["Mara Demo", "Mara", ""])
    }

    func testALockDropsTheDraftAndALateAnswerChangesNothing() async {
        let fake = FakeVault(created: true)
        let model = await openModel(fake)
        model.renameVault()
        model.naming?.name = "Lab"
        fake.during = { [weak model] in
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { model?.lock() }
            }
        }
        await model.saveName()
        XCTAssertEqual(model.phase, .locked)
        XCTAssertNil(model.naming)
        XCTAssertFalse(model.savingName)
        XCTAssertNil(model.failure)
    }
}

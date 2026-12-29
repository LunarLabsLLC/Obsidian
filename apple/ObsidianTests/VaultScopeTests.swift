import Dispatch
import ObsidianVault
import XCTest

@testable import Obsidian

@MainActor
final class VaultScopeTests: XCTestCase {
    private let workVault = VaultView(id: "work", name: "Work", personal: false)

    private func openModel(_ fake: FakeVault) async -> AppModel {
        fake.catalog.append(workVault)
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        return model
    }

    func testAnEmptyCatalogVaultCanBeSelectedSearchedAndUsedForNewLogins() async throws {
        let fake = FakeVault(created: true)
        fake.seed(["Personal mail"])
        let model = await openModel(fake)
        XCTAssertEqual(model.vaults.map(\.id), fake.catalog.map(\.id))
        XCTAssertNil(model.selectedVaultId)
        model.newLogin()
        XCTAssertEqual(model.editing?.vaultId, try fake.personalVaultId())
        model.leaveEditor()
        await model.selectVault(workVault.id)
        XCTAssertTrue(model.loaded)
        XCTAssertTrue(model.items.isEmpty)

        await model.selectVault("missing")
        XCTAssertEqual(model.selectedVaultId, workVault.id)
        model.newLogin()
        XCTAssertEqual(model.editing?.vaultId, workVault.id)
        model.editing?.title = "Work mail"
        await model.save(try XCTUnwrap(model.editing))
        fake.seed(["Work calendar"], vaultId: workVault.id)

        model.query = "mail"
        await model.refresh()
        XCTAssertEqual(model.items.map(\.title), ["Work mail"])
        let workItem = try XCTUnwrap(model.items.first)
        await model.open(workItem)
        await model.toggleReveal(field: "password", of: workItem)
        XCTAssertFalse(model.revealed.isEmpty)

        await model.selectVault(nil)
        XCTAssertEqual(model.query, "")
        XCTAssertNil(model.selected)
        XCTAssertNil(model.detail)
        XCTAssertTrue(model.revealed.isEmpty)
        XCTAssertEqual(Set(model.items.map(\.title)), ["Personal mail", "Work mail", "Work calendar"])
    }

    func testVaultIconsAndTheAccountNameFollowTheVaultAndLeaveWithTheLock() async {
        let fake = FakeVault(created: true)
        let icons: [(VaultIcon?, IconGlyph)] = [
            (.home, .vaultHome), (.briefcase, .vaultWork), (.people, .vaultFamily), (.server, .vaultServers),
            (.plane, .vaultTravel), (.vault, .navVault), (nil, .navVault),
        ]
        fake.catalog += icons.enumerated().map { index, choice in
            VaultView(id: "chosen-\(index)", name: "Vault \(index)", personal: false, icon: choice.0)
        }
        fake.savedName = "Mara Demo"
        let model = await openModel(fake)
        for (index, choice) in icons.enumerated() {
            XCTAssertEqual(model.glyph(for: "chosen-\(index)"), choice.1)
        }
        XCTAssertEqual(model.glyph(for: "vault-1"), .vaultHome)
        XCTAssertEqual(model.accountName, "Mara Demo")

        fake.catalog[0] = VaultView(id: "vault-1", name: "Personal", personal: true, icon: .plane)
        fake.savedName = nil
        await model.refresh()
        XCTAssertEqual(model.glyph(for: "vault-1"), .vaultTravel)
        XCTAssertNil(model.accountName)

        fake.savedName = "Mara"
        await model.refresh()
        XCTAssertEqual(model.accountName, "Mara")
        model.lock()
        XCTAssertNil(model.accountName)
        XCTAssertTrue(model.vaults.isEmpty)
    }

    func testInitialsComeFromTheFirstTwoWords() {
        for (name, initials) in [
            ("Mara Demo", "MD"), ("mara.demo@example.com", "MD"), ("Mara", "M"), ("mara van demo", "MV"),
            ("\u{1F98A} Ines", "\u{1F98A}I"), ("--", "?"),
        ] {
            XCTAssertEqual(AccountRow.initials(of: name), initials)
        }
    }

    func testAnEditFromAllItemsSavesBackToTheOriginalVault() async throws {
        let fake = FakeVault(created: true)
        fake.seed(["Work mail"], vaultId: workVault.id)
        let model = await openModel(fake)
        let original = try XCTUnwrap(model.items.first)
        await model.open(original)
        model.editSelected()
        XCTAssertEqual(model.editing?.vaultId, workVault.id)
        model.editing?.title = "Updated mail"
        await model.save(try XCTUnwrap(model.editing))

        XCTAssertEqual(model.items.map(\.itemId), [original.itemId])
        XCTAssertEqual(model.detail?.summary.vaultId, workVault.id)
        XCTAssertEqual(model.detail?.summary.title, "Updated mail")
    }

    func testSavingIntoADeletedVaultSaysSoAndKeepsTheText() async throws {
        for (existing, refreshed) in [(false, false), (false, true), (true, false), (true, true)] {
            let fake = FakeVault(created: true)
            fake.seed(["Work mail"], vaultId: workVault.id)
            let model = await openModel(fake)
            await model.selectVault(workVault.id)
            if existing {
                await model.open(try XCTUnwrap(model.items.first))
                model.editSelected()
            } else {
                model.newLogin()
            }
            model.editing?.title = "Updated mail"
            model.editing?.passwordField = "typed password"
            let draft = try XCTUnwrap(model.editing)
            fake.catalog.removeLast()
            if refreshed { await model.refresh() }

            for _ in 1...2 {
                model.toast = nil
                await model.save(draft)
                XCTAssertEqual(model.toast?.text, "Obsidian could not finish that. Try again.")
                XCTAssertEqual(model.toast?.failure, true)
                XCTAssertEqual(model.editing, draft)
                XCTAssertFalse(model.savingLogin)
            }
            XCTAssertEqual(try fake.items(query: "").map(\.title), ["Work mail"])
        }
    }

    func testScopeChangeRequiresDiscardAndInvalidatesTheOldDraft() async throws {
        let fake = FakeVault(created: true)
        let model = await openModel(fake)
        model.newLogin()
        var old = try XCTUnwrap(model.editing)
        old.title = "Discarded login"

        await model.selectVault(workVault.id)
        XCTAssertNil(model.selectedVaultId)
        XCTAssertEqual(model.editing?.id, old.id)
        model.leaveEditor()
        await model.selectVault(workVault.id)
        XCTAssertNil(model.editing)
        model.newLogin()
        let current = try XCTUnwrap(model.editing)
        await model.save(old)
        XCTAssertEqual(model.editing?.id, current.id)
        model.leaveEditor()
        await model.selectVault(nil)
        XCTAssertTrue(model.items.isEmpty)
    }

    func testTheDraftAndTheSearchOutliveTheOpenVault() async {
        let fake = FakeVault(created: true)
        fake.seed(["Personal mail", "Router"])
        let model = await openModel(fake)
        await model.selectVault(workVault.id)
        model.newLogin()
        model.editing?.title = "Work mail"
        model.editing?.note = "Unfinished"
        let draft = model.editing
        model.query = "mail"
        fake.catalog.removeLast()

        await model.refresh()

        XCTAssertNil(model.selectedVaultId)
        XCTAssertEqual(model.editing, draft)
        XCTAssertEqual(model.query, "mail")
        XCTAssertEqual(model.items.map(\.title), ["Personal mail"])
    }

    func testAnOlderSearchIsDroppedEvenWhenTheQueryReturnsToTheSameText() async {
        let fake = FakeVault(created: true)
        fake.seed(["Personal mail"])
        let model = await openModel(fake)
        model.query = "missing"
        fake.during = {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated {
                    model.query = "mail"
                    model.query = "missing"
                }
            }
        }
        await model.refresh()
        XCTAssertEqual(model.items.map(\.title), ["Personal mail"])
        XCTAssertFalse(model.busy)
    }

    func testDetailFromBeforeAScopeRoundTripIsDropped() async throws {
        let fake = FakeVault(created: true)
        fake.seed(["Personal mail"])
        let model = await openModel(fake)
        let personal = try XCTUnwrap(model.items.first)
        let workVaultId = workVault.id
        let switched = DispatchSemaphore(value: 0)
        fake.during = {
            Task { @MainActor in
                await model.selectVault(workVaultId)
                XCTAssertTrue(model.items.isEmpty)
                await model.open(personal)
                XCTAssertNil(model.selected)
                await model.selectVault(nil)
                switched.signal()
            }
            XCTAssertEqual(switched.wait(timeout: .now() + 5), .success)
        }

        await model.open(personal)
        XCTAssertNil(fake.during)
        XCTAssertNil(model.selected)
        XCTAssertEqual(model.items.map(\.itemId), [personal.itemId])
        XCTAssertNil(model.detail)
        XCTAssertFalse(model.busy)
    }

    func testLockDropsALateSearchAndReopensInAllItems() async {
        let fake = FakeVault(created: true)
        fake.seed(["Personal mail"])
        let model = await openModel(fake)
        await model.selectVault(workVault.id)
        model.newLogin()
        model.query = "mail"
        fake.during = {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { model.lock() }
            }
        }
        await model.refresh()
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(model.vaults.isEmpty)
        XCTAssertTrue(model.items.isEmpty)
        XCTAssertNil(model.selectedVaultId)
        XCTAssertNil(model.editing)
        XCTAssertEqual(model.query, "")

        await model.unlock(password: "long master password")
        XCTAssertEqual(model.vaults.map(\.id), fake.catalog.map(\.id))
        XCTAssertNil(model.selectedVaultId)
        XCTAssertEqual(model.items.map(\.title), ["Personal mail"])
    }
}

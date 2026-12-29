import Combine
import ObsidianVault
import XCTest

@testable import Obsidian

@MainActor
final class AppModelSyncTests: XCTestCase {
    private let server = "https://sync.example.com"

    private func linkedVault() -> FakeVault {
        let vault = FakeVault(created: true)
        vault.syncRegistered = true
        vault.syncServerUrl = server
        return vault
    }

    private func opened(_ vault: FakeVault) async -> AppModel {
        let model = AppModel(session: vault, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        return model
    }

    private func pauseSync(_ vault: FakeVault, starting operation: @escaping @MainActor () async -> Void) async throws
        -> (Task<Void, Never>, DispatchSemaphore)
    {
        let started = expectation(description: "Native sync started")
        let resume = DispatchSemaphore(value: 0)
        vault.duringSync = {
            started.fulfill()
            _ = resume.wait(timeout: .now() + 10)
        }
        let task = Task { await operation() }
        let running = await XCTWaiter.fulfillment(of: [started], timeout: 5)
        if running != .completed {
            resume.signal()
            await task.value
        }
        return try XCTUnwrap(running == .completed ? (task, resume) : nil, "Native sync did not start")
    }

    func testOpeningLoadsLocalItemsWithoutSyncingAnIncompleteLink() async {
        let links: [(Bool, String?)] = [(false, nil), (false, server), (true, nil), (true, " ")]
        for (registered, url) in links {
            let vault = FakeVault(created: true)
            vault.syncRegistered = registered
            vault.syncServerUrl = url
            vault.seed(["Local login"])

            let model = await opened(vault)
            await model.syncNow()

            XCTAssertEqual(model.items.map(\.title), ["Local login"])
            XCTAssertNil(model.syncState)
            XCTAssertEqual(vault.syncCalls, 0)
        }
    }

    func testMaintenanceReplacesTheMessageAndAnnouncesOnlyOnEntry() async throws {
        let vault = linkedVault()
        let message = "<strong>Updates</strong>\nBack at noon."
        vault.syncOutcome = .maintenance(banner: message)
        let model = await opened(vault)
        let era = model.generation

        XCTAssertEqual(vault.syncCalls, 1)
        XCTAssertEqual(model.syncState, .maintenance(message))
        XCTAssertTrue(model.takeMaintenanceAnnouncement(era: era))

        for banner in [" \n\t", nil] as [String?] {
            vault.syncOutcome = .maintenance(banner: banner)
            await model.syncNow()

            XCTAssertEqual(model.syncState, .maintenance(nil))
            XCTAssertFalse(model.takeMaintenanceAnnouncement(era: era))
        }

        model.newLogin()
        model.editing?.title = "Saved during maintenance"
        let draft = try XCTUnwrap(model.editing)
        await model.save(draft)
        XCTAssertEqual(model.items.map(\.title), [draft.title])
        XCTAssertEqual(model.syncState, .maintenance(nil))
        XCTAssertEqual(vault.syncCalls, 3)

        vault.syncOutcome = .synced
        await model.syncNow()
        XCTAssertEqual(model.syncState, .synced)

        vault.syncOutcome = .maintenance(banner: nil)
        await model.syncNow()
        XCTAssertTrue(model.takeMaintenanceAnnouncement(era: era))
    }

    func testTurningOnSyncUsesTheSameMaintenanceOutcome() async {
        let vault = FakeVault(created: true)
        vault.syncOutcome = .maintenance(banner: "Scheduled update")
        let model = await opened(vault)

        await model.turnOnSync(serverUrl: server)
        XCTAssertEqual(model.syncState, .maintenance("Scheduled update"))

        vault.syncOutcome = .maintenance(banner: nil)
        await model.turnOnSync(serverUrl: server)
        XCTAssertEqual(model.syncState, .maintenance(nil))
        XCTAssertEqual(vault.syncCalls, 0)
    }

    func testSyncErrorsClearMaintenanceAndRefreshTheCurrentQueryWithoutDroppingTheDraft() async {
        let errors: [ObsidianError] = [.SyncTransport, .SyncHttp(status: 503)]
        for error in errors {
            let vault = linkedVault()
            vault.syncOutcome = .maintenance(banner: "Old message")
            vault.seed(["Local login"])
            let model = await opened(vault)
            let era = model.generation
            model.newLogin()
            model.editing?.title = "Unfinished login"
            let draft = model.editing
            model.query = "remote"
            vault.syncFailure = error
            vault.duringSync = { [unowned vault] in vault.seed(["Remote login", "Other login"]) }

            await model.syncNow()

            XCTAssertEqual(model.syncState, .failed)
            XCTAssertEqual(model.items.map(\.title), ["Remote login"])
            XCTAssertEqual(vault.queries.last, "remote")
            XCTAssertEqual(model.editing, draft)
            XCTAssertFalse(model.takeMaintenanceAnnouncement(era: era))
        }
    }

    func testANameSavedDuringASyncWaitsAndKeepsTheNameFromAnotherDevice() async throws {
        let vault = linkedVault()
        let model = await opened(vault)
        await model.selectVault("vault-1")
        model.renameVault()
        model.naming?.icon = .plane
        let (sync, resume) = try await pauseSync(vault) { await model.syncNow() }
        vault.catalog[0].name = "Home base"
        let save = Task { await model.saveName() }
        for _ in 0..<100 where !model.savingName {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(model.savingName)
        XCTAssertTrue(vault.nameEdits.isEmpty)
        XCTAssertEqual(model.naming?.icon, .plane)

        resume.signal()
        await sync.value
        await save.value

        XCTAssertEqual(vault.nameAttempts, 1)
        XCTAssertEqual(vault.nameEdits, [.init(vaultId: "vault-1", icon: .plane)])
        XCTAssertNil(model.naming)
        XCTAssertEqual(model.vaults.first?.name, "Home base")
        XCTAssertEqual(model.glyph(for: "vault-1"), .vaultTravel)
    }

    func testANameSavedDuringASyncSeesThatItDeletedTheVault() async throws {
        let vault = linkedVault()
        vault.catalog.append(VaultView(id: "homelab", name: "Homelab", personal: false))
        let model = await opened(vault)
        await model.selectVault("homelab")
        model.renameVault()
        model.naming?.name = "Lab"
        let (sync, resume) = try await pauseSync(vault) { await model.syncNow() }
        let save = Task { await model.saveName() }
        for _ in 0..<100 where !model.savingName {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(model.savingName)
        XCTAssertNil(model.naming?.notice)
        vault.catalog.removeLast()

        resume.signal()
        await sync.value
        await save.value

        XCTAssertEqual(model.naming?.notice, "This vault was deleted.")
        XCTAssertEqual(model.naming?.name, "Lab")
        XCTAssertFalse(model.savingName)
        XCTAssertNil(model.selectedVaultId)
        XCTAssertEqual(model.vaults, vault.catalog)
        XCTAssertTrue(vault.nameEdits.isEmpty)
    }

    func testASyncLeavesTheTypedNameAlone() async {
        let vault = linkedVault()
        let model = await opened(vault)
        model.changeName()
        model.naming?.name = "Mara"
        vault.duringSync = { [unowned vault] in vault.savedName = "Mara Demo" }

        await model.syncNow()

        XCTAssertEqual(model.accountName, "Mara Demo")
        XCTAssertEqual(model.naming?.name, "Mara")
        await model.saveName()
        XCTAssertEqual(model.accountName, "Mara")
    }

    func testSyncRefreshesTheCatalogWithoutChangingScopeQueryOrDraft() async {
        let vault = linkedVault()
        let work = VaultView(id: "work", name: "Work", personal: false)
        let shared = VaultView(id: "shared", name: "Shared", personal: false)
        vault.catalog.append(work)
        let model = await opened(vault)
        await model.selectVault(work.id)
        model.newLogin()
        model.editing?.title = "Unfinished work login"
        let draft = model.editing
        model.query = "remote"
        vault.duringSync = { [unowned vault] in
            vault.catalog.append(shared)
            vault.seed(["Remote work"], vaultId: work.id)
            vault.seed(["Remote shared"], vaultId: shared.id)
        }

        await model.syncNow()

        XCTAssertEqual(model.vaults.map(\.id), [vault.catalog[0].id, work.id, shared.id])
        XCTAssertEqual(model.selectedVaultId, work.id)
        XCTAssertEqual(model.query, "remote")
        XCTAssertEqual(model.items.map(\.title), ["Remote work"])
        XCTAssertEqual(model.editing, draft)
    }

    func testRetryKeepsMaintenanceVisibleAndAReplyCannotCrossLockAndReopen() async throws {
        let vault = linkedVault()
        vault.seed(["Local login"])
        vault.syncOutcome = .maintenance(banner: "Original")
        let model = await opened(vault)
        let oldEra = model.generation
        vault.syncOutcome = .maintenance(banner: "Late")
        let (retry, resume) = try await pauseSync(vault) { await model.syncNow() }

        XCTAssertTrue(model.syncing)
        XCTAssertFalse(model.busy)
        XCTAssertEqual(model.syncState, .maintenance("Original"))
        await model.syncNow()
        XCTAssertEqual(vault.syncCalls, 2)

        model.lock()
        XCTAssertNil(model.syncState)
        XCTAssertFalse(model.syncing)
        XCTAssertFalse(model.takeMaintenanceAnnouncement(era: oldEra))

        vault.duringSync = nil
        vault.syncOutcome = .synced
        let unlockStarted = expectation(description: "Unlock requested")
        let unlock = Task {
            unlockStarted.fulfill()
            await model.unlock(password: "long master password")
        }
        let requested = await XCTWaiter.fulfillment(of: [unlockStarted], timeout: 5)
        XCTAssertEqual(requested, .completed)
        XCTAssertTrue(model.busy)
        XCTAssertTrue(vault.isLocked)
        XCTAssertEqual(vault.unlockCalls, 1)

        resume.signal()
        await retry.value
        await unlock.value
        XCTAssertEqual(vault.unlockCalls, 2)
        XCTAssertEqual(model.syncState, .synced)
        XCTAssertEqual(model.items.map(\.title), ["Local login"])
        XCTAssertFalse(model.takeMaintenanceAnnouncement(era: model.generation))
    }

    func testQuickRelockCanOfferBiometricsWhileThePreviousAutoSyncDrains() async throws {
        let vault = linkedVault()
        vault.enrolled = true
        vault.syncOutcome = .maintenance(banner: "Previous session")
        let model = AppModel(session: vault, watchDeviceLock: false, biometry: .faceID)
        let (first, resume) = try await pauseSync(vault) { await model.offerBiometrics() }
        XCTAssertEqual(model.phase, .open)
        XCTAssertFalse(model.authenticating)

        model.lock()
        vault.duringSync = nil
        vault.syncOutcome = .synced
        let offeredAgain = expectation(description: "Biometrics offered after relock")
        let second = Task {
            offeredAgain.fulfill()
            await model.offerBiometrics()
        }
        let requested = await XCTWaiter.fulfillment(of: [offeredAgain], timeout: 5)
        XCTAssertEqual(requested, .completed)
        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(model.authenticating)
        XCTAssertEqual(vault.unlockCalls, 1)

        resume.signal()
        await first.value
        await second.value
        XCTAssertEqual(vault.unlockCalls, 2)
        XCTAssertEqual(vault.syncCalls, 2)
        XCTAssertEqual(model.phase, .open)
        XCTAssertEqual(model.syncState, .synced)
        XCTAssertFalse(model.authenticating)
    }

    func testSaveWaitingOnAnActiveRetryIsAppliedOnceAfterSyncReleasesTheStore() async throws {
        let vault = linkedVault()
        vault.syncOutcome = .maintenance(banner: nil)
        let model = await opened(vault)
        model.newLogin()
        model.editing?.title = "Local edit"
        let draft = try XCTUnwrap(model.editing)
        let saveBlocked = expectation(description: "Store was busy on save")
        vault.onSaveBusy = { saveBlocked.fulfill() }
        let (retry, resume) = try await pauseSync(vault) { await model.syncNow() }
        let save = Task { await model.save(draft) }
        let blocked = await XCTWaiter.fulfillment(of: [saveBlocked], timeout: 5)
        resume.signal()
        await retry.value
        await save.value

        XCTAssertEqual(blocked, .completed)
        XCTAssertNil(model.editing)
        XCTAssertEqual(model.items.map(\.title), [draft.title])
        XCTAssertEqual(model.syncState, .maintenance(nil))
    }

    func testASaveWaitingOnASyncThatDeletesTheVaultIsReported() async throws {
        let vault = linkedVault()
        let work = VaultView(id: "work", name: "Work", personal: false)
        vault.catalog.append(work)
        let model = await opened(vault)
        await model.selectVault(work.id)
        model.newLogin()
        model.editing?.title = "Local edit"
        let draft = try XCTUnwrap(model.editing)
        let saveBlocked = expectation(description: "Store was busy on save")
        vault.onSaveBusy = { saveBlocked.fulfill() }
        let (sync, resume) = try await pauseSync(vault) { await model.syncNow() }
        let save = Task { await model.save(draft) }
        let blocked = await XCTWaiter.fulfillment(of: [saveBlocked], timeout: 5)
        vault.catalog.removeLast()
        resume.signal()
        await sync.value
        await save.value

        XCTAssertEqual(blocked, .completed)
        XCTAssertEqual(model.vaults, vault.catalog)
        XCTAssertEqual(model.toast?.text, "Obsidian could not finish that. Try again.")
        XCTAssertEqual(model.toast?.failure, true)
        XCTAssertEqual(model.editing, draft)
        XCTAssertFalse(model.savingLogin)
        XCTAssertTrue(model.items.isEmpty)
    }

    func testQueuedSaveWritesTheNewerTextAndLeavesAReplacementDraftIntact() async throws {
        for replace in [false, true] {
            let vault = linkedVault()
            let model = await opened(vault)
            model.newLogin()
            model.editing?.title = "Submitted"
            let draft = try XCTUnwrap(model.editing)
            let saveBlocked = expectation(description: "Store was busy on save")
            vault.onSaveBusy = { saveBlocked.fulfill() }
            let (retry, resume) = try await pauseSync(vault) { await model.syncNow() }

            let submitted = draft
            let save = Task { await model.save(submitted) }
            let blocked = await XCTWaiter.fulfillment(of: [saveBlocked], timeout: 5)
            if replace {
                model.editing = LoginDraft(vaultId: submitted.vaultId, itemId: nil, title: submitted.title)
            } else {
                model.editing?.title = "Newer edit"
            }
            let remaining = model.editing
            resume.signal()
            await retry.value
            await save.value

            XCTAssertEqual(blocked, .completed)
            XCTAssertFalse(model.savingLogin)
            if replace {
                XCTAssertEqual(model.editing, remaining)
                XCTAssertTrue(model.items.isEmpty)
                XCTAssertNil(model.toast)
            } else {
                XCTAssertNil(model.editing)
                XCTAssertEqual(model.items.map(\.title), ["Newer edit"])
                XCTAssertEqual(model.toast?.text, "Newer edit saved.")
            }
        }
    }

    func testAnEditTypedOnDuringASyncIsSavedAsItIsOnceTheSyncEnds() async throws {
        let titles = [("Newer edit", "Newer edit saved."), (" ", "Give this item a title before you save it.")]
        for (title, message) in titles {
            let vault = linkedVault()
            vault.seed(["Stored"])
            let model = await opened(vault)
            await model.open(try XCTUnwrap(model.items.first))
            model.editSelected()
            model.editing?.title = "Submitted"
            let submitted = try XCTUnwrap(model.editing)
            let saveBlocked = expectation(description: "Store was busy on save")
            vault.onSaveBusy = { saveBlocked.fulfill() }
            let (sync, resume) = try await pauseSync(vault) { await model.syncNow() }
            let save = Task { await model.save(submitted) }
            let blocked = await XCTWaiter.fulfillment(of: [saveBlocked], timeout: 5)
            model.editing?.title = title
            model.editing?.passwordField = "typed password"
            let newer = model.editing
            resume.signal()
            await sync.value
            await save.value

            XCTAssertEqual(blocked, .completed)
            XCTAssertEqual(model.toast?.text, message)
            XCTAssertFalse(model.savingLogin)
            let saved = title == "Newer edit"
            XCTAssertEqual(model.editing, saved ? nil : newer)
            XCTAssertEqual(model.items.map(\.title), [saved ? title : "Stored"])
            let itemId = try XCTUnwrap(model.items.first?.itemId)
            XCTAssertEqual(vault.savedPassword(itemId), saved ? "typed password" : "secret of Stored")
        }
    }

    func testASyncUpdatesTheOpenLoginAndLeavesAShownPasswordShown() async throws {
        let vault = linkedVault()
        vault.seed(["Stored"])
        let model = await opened(vault)
        let item = try XCTUnwrap(model.items.first)
        await model.open(item)
        await model.toggleReveal(field: "password", of: item)
        var change = try XCTUnwrap(vault.savedLogin(item.itemId))
        change.title = "Changed elsewhere"
        try vault.saveLogin(change)

        await model.syncNow()

        XCTAssertEqual(model.detail?.summary.title, "Changed elsewhere")
        XCTAssertNotNil(model.revealed["password"])
    }

    func testClosingTheEditorDropsAQueuedSave() async throws {
        let vault = linkedVault()
        let model = await opened(vault)
        model.newLogin()
        model.editing?.title = "Submitted"
        let submitted = try XCTUnwrap(model.editing)
        let saveBlocked = expectation(description: "Store was busy on save")
        vault.onSaveBusy = { saveBlocked.fulfill() }
        let (sync, resume) = try await pauseSync(vault) { await model.syncNow() }
        let save = Task { await model.save(submitted) }
        let blocked = await XCTWaiter.fulfillment(of: [saveBlocked], timeout: 5)
        model.discardDraft(for: EditorDeparture(vault: nil, proceed: nil))
        resume.signal()
        await sync.value
        await save.value

        XCTAssertEqual(blocked, .completed)
        XCTAssertNil(model.editing)
        XCTAssertTrue(model.items.isEmpty)
        XCTAssertNil(model.toast)
        XCTAssertFalse(model.savingLogin)
    }

    func testNewerDraftUsesTheItemIDFromAnAlreadyStartedCreate() async throws {
        let vault = FakeVault(created: true)
        let work = VaultView(id: "work", name: "Work", personal: false)
        vault.catalog.append(work)
        let model = await opened(vault)
        await model.selectVault(work.id)
        model.newLogin()
        model.editing?.title = "Submitted"
        let submitted = try XCTUnwrap(model.editing)
        let started = expectation(description: "Native save started")
        let resume = DispatchSemaphore(value: 0)
        vault.during = {
            started.fulfill()
            _ = resume.wait(timeout: .now() + 10)
        }
        let save = Task { await model.save(submitted) }
        let running = await XCTWaiter.fulfillment(of: [started], timeout: 5)
        guard running == .completed else {
            resume.signal()
            await save.value
            return XCTFail("Native save did not start")
        }

        var newer = submitted
        newer.title = "Newer edit"
        newer.username = "newer@example.com"
        model.editing = newer
        resume.signal()
        await save.value

        XCTAssertEqual(model.items.map(\.title), [submitted.title])
        let savedID = try XCTUnwrap(model.items.first?.itemId)
        XCTAssertEqual(model.items.first?.vaultId, work.id)
        newer.itemId = savedID
        XCTAssertEqual(model.editing, newer)
        XCTAssertTrue(model.draftChanged)
        XCTAssertNil(model.toast)

        let revised = try XCTUnwrap(model.editing)
        await model.save(revised)

        XCTAssertNil(model.editing)
        XCTAssertEqual(model.items.map(\.itemId), [savedID])
        XCTAssertEqual(model.items.map(\.title), [newer.title])
        XCTAssertEqual(model.items.map(\.subtitle), [newer.username])
    }

    func testRefusedQueuedRelinkKeepsTheOriginalBannerRegardlessOfTheRetryOutcome() async throws {
        let outcomes: [SyncNowOutcome] = [.maintenance(banner: "Late"), .synced]
        for outcome in outcomes {
            let vault = linkedVault()
            vault.syncOutcome = .maintenance(banner: "Original")
            let model = await opened(vault)
            var states: [AppModel.SyncState?] = []
            let observation = model.$syncState.sink { states.append($0) }
            defer { observation.cancel() }
            vault.syncOutcome = outcome
            let linkRequested = expectation(description: "Link requested")
            let (retry, resume) = try await pauseSync(vault) { await model.syncNow() }

            let link = Task {
                linkRequested.fulfill()
                await model.turnOnSync(serverUrl: "https://another.example.com")
            }
            let requested = await XCTWaiter.fulfillment(of: [linkRequested], timeout: 5)
            XCTAssertEqual(requested, .completed)
            XCTAssertEqual(model.syncState, .maintenance("Original"))
            XCTAssertNil(model.toast)

            resume.signal()
            await retry.value
            await link.value
            XCTAssertEqual(vault.syncCalls, 2)
            XCTAssertEqual(model.syncState, .maintenance("Original"), "Superseded reply: \(outcome)")
            XCTAssertEqual(states, [.maintenance("Original")], "Superseded reply: \(outcome)")
            XCTAssertEqual(vault.syncServerUrl, server)
            XCTAssertEqual(model.toast?.text, "This vault is already pinned to a different sync server.")
            XCTAssertEqual(model.toast?.failure, true)
            XCTAssertTrue(model.takeMaintenanceAnnouncement(era: model.generation))
        }
    }

    func testRejectedInitialLinkReportsTheActualServerError() async {
        let vault = FakeVault(created: true)
        vault.syncFailure = .SyncHttp(status: 403)
        let model = await opened(vault)

        await model.turnOnSync(serverUrl: server)

        XCTAssertNil(model.syncState)
        XCTAssertNil(vault.syncServerUrl)
        XCTAssertEqual(model.toast?.text, "The sync server returned HTTP 403.")
        XCTAssertEqual(model.toast?.failure, true)
    }

    func testStaleSearchErrorsDoNotReplaceTheLatestResultOrToast() async {
        let vault = FakeVault(created: true)
        vault.seed(["Older login", "Newer login"])
        let model = await opened(vault)
        let started = expectation(description: "Older search started")
        let first = DispatchSemaphore(value: 1)
        defer { first.signal() }
        let resume = DispatchSemaphore(value: 0)
        vault.beforeItems = { _ in
            guard first.wait(timeout: .now()) == .success else { return }
            started.fulfill()
            _ = resume.wait(timeout: .now() + 10)
            throw ObsidianError.InvalidInput
        }

        model.query = "newer"
        let old = Task { await model.refresh() }
        let running = await XCTWaiter.fulfillment(of: [started], timeout: 5)
        guard running == .completed else {
            resume.signal()
            await old.value
            return XCTFail("Older search did not start")
        }

        await model.refresh()
        model.show("Current message")
        resume.signal()
        await old.value

        XCTAssertEqual(model.items.map(\.title), ["Newer login"])
        XCTAssertEqual(model.toast?.text, "Current message")
    }

    func testAnAlreadyCancelledRefreshDoesNotInvalidateTheLiveRequest() async {
        let vault = FakeVault(created: true)
        vault.seed(["Local login", "Remote login"])
        let model = await opened(vault)
        let started = expectation(description: "Current search started")
        let first = DispatchSemaphore(value: 1)
        defer { first.signal() }
        let resume = DispatchSemaphore(value: 0)
        vault.beforeItems = { _ in
            guard first.wait(timeout: .now()) == .success else { return }
            started.fulfill()
            _ = resume.wait(timeout: .now() + 10)
        }

        model.query = "remote"
        let live = Task { await model.refresh() }
        let running = await XCTWaiter.fulfillment(of: [started], timeout: 5)
        guard running == .completed else {
            resume.signal()
            await live.value
            return XCTFail("Current search did not start")
        }

        let cancelled = Task { await model.refresh() }
        cancelled.cancel()
        await cancelled.value
        resume.signal()
        await live.value

        XCTAssertEqual(model.items.map(\.title), ["Remote login"])
    }

    func testLateRepliesAreDiscardedAfterUnlinkOrAnAccountOrServerChange() async {
        for change: (FakeVault) -> Void in [
            { $0.syncRegistered = false },
            { $0.syncAccountId = "another account" },
            { $0.syncServerUrl = "https://another.example.com" },
        ] {
            let vault = linkedVault()
            vault.syncOutcome = .maintenance(banner: "Original")
            let model = await opened(vault)
            vault.syncOutcome = .maintenance(banner: "Late")
            vault.duringSync = { [unowned vault] in change(vault) }

            await model.syncNow()

            XCTAssertEqual(model.syncState, vault.syncRegistered ? .ready : nil)
            XCTAssertFalse(model.takeMaintenanceAnnouncement(era: model.generation))
        }
    }
}

import ObsidianVault
import XCTest

@testable import Obsidian

@MainActor
final class OpenLoginTests: XCTestCase {
    private var directory: URL!
    private var session: VaultSession!
    private var itemId = ""

    private let fields: [WritableKeyPath<LoginDraft, String>] = [\.title, \.username, \.url, \.note, \.passwordField]
    private let old = ["Old", "old", "old.example", "old note", "old password"]
    private let remote = ["Remote", "remote", "remote.example", "remote note", "remote password"]

    override func tearDown() async throws {
        session?.lock()
        session = nil
        if let directory { try? FileManager.default.removeItem(at: directory) }
    }

    private func openLogin() async throws -> AppModel {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("obsidian-tests-\(UUID().uuidString)", isDirectory: true)
        session = try VaultSession(directory: directory, service: "gg.scala.obsidian.tests")
        _ = try session.create(password: "long master password")
        try session.confirmRecoveryKey()
        itemId = ""
        itemId = try saveElsewhere(old)
        session.lock()
        let model = AppModel(session: session, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        await model.open(try XCTUnwrap(model.items.first))
        return model
    }

    @discardableResult
    private func saveElsewhere(_ values: [String]) throws -> String {
        try session.saveLogin(
            LoginInput(
                vaultId: session.personalVaultId(),
                itemId: itemId.isEmpty ? nil : itemId,
                title: values[0],
                username: values[1],
                password: Data(values[4].utf8),
                website: values[2],
                note: values[3]
            )
        )
    }

    private func values(_ view: ItemView?) throws -> [String] {
        let view = try XCTUnwrap(view)
        let shown = ["username", "url", "note"].map { name in view.fields.first { $0.name == name }?.value ?? "" }
        let password = try session.value(vaultId: view.summary.vaultId, itemId: itemId, field: "password")
        return [view.summary.title] + shown + [password]
    }

    private func stored() throws -> [String] {
        try values(session.item(vaultId: session.personalVaultId(), itemId: itemId))
    }

    private func save(_ model: AppModel, typing change: (inout LoginDraft) -> Void) async throws {
        let submitted = try XCTUnwrap(model.editing)
        let save = Task { await model.save(submitted) }
        while !model.savingLogin { await Task.yield() }
        change(&model.editing!)
        await save.value
        XCTAssertNotNil(model.editing)
    }

    private func rereading(
        _ fake: FakeVault, interruptedAt read: Int, by step: @escaping @MainActor (AppModel, [ItemSummary]) async -> Void
    ) async throws -> AppModel {
        fake.seed(["Example Mail", "Example Bank"])
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        let items = model.items
        await model.open(try XCTUnwrap(items.first))
        await model.toggleReveal(field: "password", of: try XCTUnwrap(items.first))
        XCTAssertNotNil(model.revealed["password"])
        let finished = expectation(description: "interrupted")
        interrupt(fake, at: read) {
            await step(model, items)
            finished.fulfill()
        }
        await model.refresh()
        await fulfillment(of: [finished], timeout: 5)
        return model
    }

    private nonisolated func interrupt(
        _ fake: FakeVault, at read: Int, by step: @escaping @MainActor () async -> Void
    ) {
        fake.during = {
            guard read == 1 else { return self.interrupt(fake, at: read - 1, by: step) }
            let done = DispatchSemaphore(value: 0)
            Task { @MainActor in
                await step()
                done.signal()
            }
            done.wait()
        }
    }

    func testAChangeFromAnotherDeviceShowsOnTheOpenLoginAndInItsEditor() async throws {
        let model = try await openLogin()
        await model.toggleReveal(field: "password", of: try XCTUnwrap(model.selected))
        XCTAssertEqual(model.revealed["password"], "old password")
        try saveElsewhere(remote)

        await model.refresh()

        XCTAssertEqual(try values(model.detail), remote)
        XCTAssertEqual(model.revealed["password"], "remote password")
        model.editSelected()
        XCTAssertEqual(fields.dropLast().map { model.editing?[keyPath: $0] }, remote.dropLast())
        model.editing?.note = "typed"
        await model.save(try XCTUnwrap(model.editing))
        XCTAssertEqual(try stored(), ["Remote", "remote", "remote.example", "typed", "remote password"])
    }

    func testASaveKeepsWhatAnotherDeviceChangedWhileTheEditorWasOpen() async throws {
        for refreshed in [false, true] {
            for (index, field) in fields.enumerated() {
                let model = try await openLogin()
                model.editSelected()
                model.editing?[keyPath: field] = "typed"
                try saveElsewhere(remote)
                if refreshed { await model.refresh() }
                XCTAssertEqual(model.editing?[keyPath: field], "typed")

                await model.save(try XCTUnwrap(model.editing))

                var merged = remote
                if field != \.url { merged[index] = "typed" }
                XCTAssertNil(model.editing)
                XCTAssertEqual(try stored(), merged)
                XCTAssertEqual(try values(model.detail), merged)
                let second = model.detail?.fields.first { $0.name == "website-2" }?.value
                XCTAssertEqual(second, field == \.url ? "typed" : nil)
                try await tearDown()
            }
        }
    }

    func testCancellingShowsWhatAnotherDeviceChanged() async throws {
        let model = try await openLogin()
        model.editSelected()
        try saveElsewhere(remote)
        await model.refresh()
        model.leaveEditor()

        XCTAssertNil(model.editing)
        XCTAssertEqual(try values(model.detail), remote)
    }

    func testTypingBackToTheOpenedTextAfterAWriteIsSaved() async throws {
        let model = try await openLogin()
        model.editSelected()
        model.editing?.title = "Written"
        try await save(model) { $0.title = "Old" }
        XCTAssertEqual(try stored()[0], "Written")

        await model.save(try XCTUnwrap(model.editing))

        XCTAssertEqual(try stored(), old)
    }

    func testAWrittenPasswordIsNotWrittenAgainOverANewerOne() async throws {
        let model = try await openLogin()
        model.editSelected()
        model.editing?.passwordField = "typed password"
        try await save(model) { $0.note = "typed" }
        XCTAssertEqual(try stored()[4], "typed password")
        try saveElsewhere(remote)

        await model.save(try XCTUnwrap(model.editing))

        XCTAssertNil(model.editing)
        XCTAssertEqual(try stored(), ["Remote", "remote", "remote.example", "typed", "remote password"])
    }

    func testAPasswordThatOnlyLooksLikeTheWrittenOneIsWritten() async throws {
        let model = try await openLogin()
        model.editSelected()
        model.editing?.passwordField = "caf\u{e9}"
        try await save(model) { $0.note = "typed" }
        XCTAssertEqual(Array(try stored()[4].utf8), Array("caf\u{e9}".utf8))

        model.editing?.passwordField = "cafe\u{301}"
        await model.save(try XCTUnwrap(model.editing))

        XCTAssertNil(model.editing)
        XCTAssertEqual(Array(try stored()[4].utf8), Array("cafe\u{301}".utf8))
    }

    func testAPasswordFromAFailedSaveIsWrittenTheNextTime() async throws {
        for typed in ["typed password", ""] {
            let model = try await openLogin()
            model.editSelected()
            model.editing?.passwordField = "written password"
            try await save(model) { $0.note = "typed" }
            model.editing?.passwordField = typed
            model.editing?.title = ""
            await model.save(try XCTUnwrap(model.editing))
            XCTAssertEqual(try stored()[4], "written password")

            model.editing?.title = "Old"
            await model.save(try XCTUnwrap(model.editing))

            XCTAssertNil(model.editing)
            let vaultId = try session.personalVaultId()
            XCTAssertEqual((try? session.value(vaultId: vaultId, itemId: itemId, field: "password")) ?? "", typed)
            try await tearDown()
        }
    }

    func testAPasswordHiddenDuringARereadStaysHidden() async throws {
        let model = try await rereading(FakeVault(created: true), interruptedAt: 3) { model, items in
            await model.toggleReveal(field: "password", of: items[0])
        }

        XCTAssertNotNil(model.detail)
        XCTAssertTrue(model.revealed.isEmpty)
    }

    func testALateRereadDoesNotReturnToAnOlderLogin() async throws {
        let closed = try await rereading(FakeVault(created: true), interruptedAt: 2) { model, _ in
            model.selected = nil
        }
        XCTAssertNil(closed.detail)

        let switched = try await rereading(FakeVault(created: true), interruptedAt: 2) { model, items in
            await model.open(items[1])
        }
        XCTAssertEqual(switched.detail?.summary, switched.items[1])

        let fake = FakeVault(created: true)
        let newer = try await rereading(fake, interruptedAt: 3) { model, items in
            _ = try? fake.saveLogin(
                LoginInput(
                    vaultId: items[0].vaultId, itemId: items[0].itemId, title: "Newer", username: "newer",
                    password: nil, website: "", note: ""
                )
            )
            await model.refresh()
        }
        XCTAssertEqual(newer.detail?.summary.title, "Newer")
    }
}

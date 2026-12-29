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
                merged[index] = "typed"
                XCTAssertNil(model.editing)
                XCTAssertEqual(try stored(), merged)
                XCTAssertEqual(try values(model.detail), merged)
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
        let submitted = try XCTUnwrap(model.editing)
        let save = Task { await model.save(submitted) }
        while !model.savingLogin { await Task.yield() }
        model.editing?.title = "Old"
        await save.value
        XCTAssertEqual(try stored()[0], "Written")

        await model.save(try XCTUnwrap(model.editing))

        XCTAssertEqual(try stored(), old)
    }
}

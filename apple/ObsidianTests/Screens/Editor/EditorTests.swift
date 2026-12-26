import ObsidianVault
import XCTest

@testable import Obsidian

@MainActor
final class EditorTests: XCTestCase {
    private func opened(_ fake: FakeVault) async -> AppModel {
        fake.seed(["Example Mail", "Calder Works"])
        let model = AppModel(session: fake, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        return model
    }

    func testTheGeneratorUsesTheCoreAndHidesEveryNewPassword() async {
        let fake = FakeVault(created: true)
        let model = await opened(fake)
        model.generatePassword()
        XCTAssertNil(model.generator, "a password was made without a draft")

        model.newLogin()
        model.generatePassword()
        XCTAssertEqual(fake.generated, [PasswordGenerator.Options()])
        XCTAssertEqual(model.generator?.text, "made-1-20")
        XCTAssertEqual(model.generator?.revealed, false)

        model.generator?.revealed = true
        model.generatePassword(PasswordGenerator.Options(length: 32, symbols: false))
        XCTAssertEqual(fake.generated.last, PasswordGenerator.Options(length: 32, symbols: false))
        XCTAssertEqual(model.generator?.text, "made-2-32")
        XCTAssertEqual(model.generator?.revealed, false)
        XCTAssertEqual(model.editing?.password, "")
    }

    func testAGeneratedPasswordReachesTheDraftAndIsForgotten() async {
        let model = await opened(FakeVault(created: true))
        model.newLogin()
        model.editing?.title = "Example Mail"
        let id = model.editing?.id
        model.generatePassword()

        model.useGeneratedPassword()

        XCTAssertEqual(model.editing?.id, id)
        XCTAssertEqual(model.editing?.title, "Example Mail")
        XCTAssertEqual(model.editing?.password, "made-1-20")
        XCTAssertNil(model.generator)
    }

    func testTheSavedPasswordIsKeptReplacedOrRemoved() async throws {
        let fake = FakeVault(created: true)
        let model = await opened(fake)
        let item = try XCTUnwrap(model.items.first { $0.title == "Example Mail" })
        await model.open(item)

        model.editSelected()
        XCTAssertEqual(model.editing?.passwordField, LoginDraft.savedDots)
        XCTAssertFalse(model.draftChanged)
        model.generatePassword()
        model.generator = nil
        XCTAssertEqual(model.editing?.passwordField, LoginDraft.savedDots)
        model.editing?.username = "mara"
        await model.save(try XCTUnwrap(model.editing))
        XCTAssertEqual(fake.savedPassword(item.itemId), "secret of Example Mail")

        model.editSelected()
        model.generatePassword()
        model.useGeneratedPassword()
        let made = try XCTUnwrap(model.editing?.password)
        XCTAssertFalse(made.isEmpty)
        await model.save(try XCTUnwrap(model.editing))
        XCTAssertEqual(fake.savedPassword(item.itemId), made)

        model.editSelected()
        model.editing?.passwordField = ""
        XCTAssertEqual(model.editing?.removesPassword, true)
        XCTAssertTrue(model.draftChanged)
        model.discardDraft(for: EditorDeparture(vault: nil, proceed: nil))
        XCTAssertEqual(fake.savedPassword(item.itemId), made)

        model.editSelected()
        model.editing?.passwordField = ""
        await model.save(try XCTUnwrap(model.editing))
        XCTAssertNil(fake.savedPassword(item.itemId))

        model.editSelected()
        XCTAssertEqual(model.editing?.passwordField, "")
        XCTAssertEqual(model.editing?.removesPassword, false)
    }

    func testAFailedGenerationLeavesTheDraftAloneAndCanBeRetried() async {
        let fake = FakeVault(created: true)
        let model = await opened(fake)
        model.newLogin()
        model.editing?.password = "typed before"
        fake.failure = .InvalidInput
        model.generatePassword()
        XCTAssertNotNil(model.generator)
        XCTAssertNil(model.generator?.text)
        model.useGeneratedPassword()
        XCTAssertEqual(model.editing?.password, "typed before")

        fake.failure = nil
        model.generatePassword()
        XCTAssertEqual(model.generator?.text, "made-1-20")
    }

    func testLockingBackgroundingAndClosingForgetTheGeneratedPassword() async {
        let leave: [(AppModel) -> Void] = [
            { $0.lock() },
            { $0.sceneLeftForeground() },
            { $0.leaveEditor() },
        ]
        for close in leave {
            let model = await opened(FakeVault(created: true))
            model.newLogin()
            model.generatePassword()
            XCTAssertNotNil(model.generator?.text)
            close(model)
            XCTAssertNil(model.generator)
            XCTAssertNil(model.editing)
        }
    }

    func testCopyingFromTheListKeepsTheDraftAndTheGenerator() async throws {
        let model = await opened(FakeVault(created: true))
        await model.open(model.items[0])
        model.editSelected()
        model.editing?.username = "changed@example.com"
        model.generatePassword()
        let draft = try XCTUnwrap(model.editing)

        await model.copyPassword(of: model.items[1])

        XCTAssertEqual(model.toast?.text, Messages.copied("\(model.items[1].title) password"))
        XCTAssertEqual(model.editing, draft)
        XCTAssertEqual(model.generator?.text, "made-1-20")
        XCTAssertFalse(model.savingLogin)
    }

    func testAChangedDraftAsksBeforeAnotherActionAndAnUnchangedOneCloses() async throws {
        let model = await opened(FakeVault(created: true))
        var done = 0
        model.leaveEditor { done += 1 }
        XCTAssertEqual(done, 1)

        model.newLogin()
        model.leaveEditor { done += 1 }
        XCTAssertEqual(done, 2)
        XCTAssertNil(model.editing)

        model.newLogin()
        model.editing?.title = "Unfinished"
        let draft = model.editing
        model.leaveEditor(switchingTo: "Work") { done += 1 }
        XCTAssertEqual(done, 2, "the action ran before the question was answered")
        XCTAssertEqual(model.editing, draft)
        let departure = try XCTUnwrap(model.departure)
        XCTAssertEqual(departure.vault, "Work")

        model.discardDraft(for: departure)
        XCTAssertEqual(done, 3)
        XCTAssertNil(model.editing)
        XCTAssertNil(model.departure)
    }

    #if os(iOS)
    func testThePhonePagesFollowTheVaultAndCloseFromTheTop() async throws {
        let model = await opened(FakeVault(created: true))
        XCTAssertEqual(model.openPages(settings: false), [])
        XCTAssertEqual(model.openPages(settings: true), [.settings])

        model.newLogin()
        XCTAssertEqual(model.openPages(settings: false), [.editor])
        model.closePages(missingFrom: [])
        XCTAssertNil(model.editing)

        await model.open(try XCTUnwrap(model.items.first))
        model.editSelected()
        model.generatePassword()
        XCTAssertEqual(model.openPages(settings: false), [.item, .editor, .generator])

        model.closePages(missingFrom: [.item, .editor])
        XCTAssertNil(model.generator)
        XCTAssertNotNil(model.editing)

        model.editing?.title = "Unfinished"
        model.closePages(missingFrom: [.item])
        XCTAssertEqual(model.editing?.title, "Unfinished", "a changed draft was dropped without asking")

        model.discardDraft(for: EditorDeparture(vault: nil, proceed: nil))
        model.closePages(missingFrom: [])
        XCTAssertNil(model.selected)
        XCTAssertEqual(model.openPages(settings: false), [])
    }
    #endif

    func testALockAnswersTheDiscardQuestion() async throws {
        let model = await opened(FakeVault(created: true))
        model.newLogin()
        model.editing?.title = "Unfinished"
        var ran = false
        model.leaveEditor { ran = true }
        let departure = try XCTUnwrap(model.departure)
        model.lock()
        XCTAssertNil(model.departure)
        model.discardDraft(for: departure)
        XCTAssertFalse(ran, "a stale question acted after the lock")
    }

    func testTheSliderCoversEveryLengthAndStopsAtTheEnds() {
        XCTAssertEqual(LengthSlider.length(at: -1), 8)
        XCTAssertEqual(LengthSlider.length(at: 0), 8)
        XCTAssertEqual(LengthSlider.length(at: 12.0 / 56), 20)
        XCTAssertEqual(LengthSlider.length(at: 1), 64)
        XCTAssertEqual(LengthSlider.length(at: 2), 64)
    }

    #if os(macOS)
    func testQuittingOnlyAsksAboutAChangedDraft() async {
        let model = await opened(FakeVault(created: true))
        let guardian = QuitGuard()
        guardian.model = model
        XCTAssertEqual(guardian.applicationShouldTerminate(.shared), .terminateNow)
        model.newLogin()
        XCTAssertEqual(guardian.applicationShouldTerminate(.shared), .terminateNow)
    }
    #endif
}

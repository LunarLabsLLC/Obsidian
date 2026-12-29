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

    private func editing(_ fake: FakeVault) async throws -> (model: AppModel, itemId: String) {
        let model = await opened(fake)
        let item = try XCTUnwrap(model.items.first { $0.title == "Example Mail" })
        await model.open(item)
        model.editSelected()
        return (model, item.itemId)
    }

    func testSavingALoginMovedToTrashElsewhereSaysSoAndKeepsTheText() async throws {
        for refreshed in [false, true] {
            let fake = FakeVault(created: true)
            let (model, itemId) = try await editing(fake)
            model.editing?.title = "Updated mail"
            model.editing?.passwordField = "typed password"
            let draft = try XCTUnwrap(model.editing)
            fake.trashed = [itemId]
            if refreshed { await model.refresh() }

            await model.save(draft)

            XCTAssertEqual(model.toast?.text, "Obsidian could not finish that. Try again.")
            XCTAssertEqual(model.toast?.failure, true)
            XCTAssertEqual(model.editing, draft)
            XCTAssertFalse(model.savingLogin)
            XCTAssertEqual(fake.savedPassword(itemId), "secret of Example Mail")
        }
    }

    func testTypingBackToTheOldTextWhileItIsReplacedStaysUnsaved() async throws {
        let fake = FakeVault(created: true)
        let (model, _) = try await editing(fake)
        let opened = try XCTUnwrap(model.editing)
        model.editing?.title = "Updated mail"
        fake.during = {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { model.editing?.title = opened.title }
            }
        }

        await model.save(try XCTUnwrap(model.editing))

        XCTAssertTrue(model.items.contains { $0.title == "Updated mail" })
        XCTAssertEqual(model.editing, opened)
        XCTAssertTrue(model.draftChanged)
    }

    func testAFieldChangedOrClearedDuringAWriteIsSavedAsShownTheNextTime() async throws {
        let fields: [WritableKeyPath<LoginDraft, String>] = [\.username, \.passwordField, \.url, \.note]
        for existing in [false, true] {
            for field in fields {
                for newer in ["", "newer"] {
                    let fake = FakeVault(created: true)
                    let model: AppModel
                    if existing {
                        model = try await editing(fake).model
                    } else {
                        model = await opened(fake)
                        model.newLogin()
                    }
                    model.editing?.title = "Written"
                    for field in fields { model.editing?[keyPath: field] = "first" }
                    fake.during = {
                        DispatchQueue.main.sync {
                            MainActor.assumeIsolated { model.editing?[keyPath: field] = newer }
                        }
                    }
                    await model.save(try XCTUnwrap(model.editing))

                    let shown = try XCTUnwrap(model.editing)
                    let itemId = try XCTUnwrap(shown.itemId)
                    XCTAssertEqual(shown[keyPath: field], newer)
                    XCTAssertEqual(shown.removesPassword, field == \.passwordField && newer.isEmpty)
                    XCTAssertTrue(model.draftChanged)
                    XCTAssertEqual(fake.savedLogin(itemId)?.username, "first")
                    XCTAssertEqual(fake.savedPassword(itemId), "first")

                    await model.save(shown)

                    let label = "\(existing) \(field) \(newer)"
                    XCTAssertNil(model.editing, label)
                    XCTAssertEqual(model.items.count, existing ? 2 : 3, label)
                    let saved = try XCTUnwrap(fake.savedLogin(itemId))
                    XCTAssertEqual(saved.username, shown.username, label)
                    XCTAssertEqual(fake.savedPassword(itemId) ?? "", shown.passwordField, label)
                    XCTAssertEqual(saved.website, shown.url, label)
                    XCTAssertEqual(saved.note, shown.note, label)
                }
            }
        }
    }

    func testAnUntouchedSavedPasswordStaysWhenAnotherFieldChangesDuringAWrite() async throws {
        let fake = FakeVault(created: true)
        let (model, itemId) = try await editing(fake)
        model.editing?.title = "Written"
        fake.during = {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { model.editing?.username = "newer" }
            }
        }
        await model.save(try XCTUnwrap(model.editing))

        XCTAssertEqual(model.editing?.passwordField, LoginDraft.savedDots)
        await model.save(try XCTUnwrap(model.editing))

        XCTAssertNil(model.editing)
        XCTAssertEqual(fake.savedLogin(itemId)?.username, "newer")
        XCTAssertEqual(fake.savedPassword(itemId), "secret of Example Mail")
    }

    func testTypingBackToWhatWasWrittenLeavesNothingToSave() async throws {
        let fake = FakeVault(created: true)
        let model = await opened(fake)
        model.newLogin()
        model.editing?.title = "Written"
        model.editing?.passwordField = "first"
        fake.during = {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { model.editing?.passwordField = "" }
            }
        }
        await model.save(try XCTUnwrap(model.editing))

        XCTAssertTrue(model.draftChanged)
        model.editing?.passwordField = "first"
        XCTAssertFalse(model.draftChanged)
    }

    private func savingWhileTyping(
        _ fake: FakeVault, closing: Bool, readable: Bool
    ) async throws -> (model: AppModel, item: ItemSummary) {
        let (model, _) = try await editing(fake)
        let item = try XCTUnwrap(model.selected)
        let leave = EditorDeparture(vault: nil, proceed: nil)
        await model.toggleSavedPassword()
        model.editing?.title = "Written"
        model.editing?.username = "written"
        if !readable { fake.itemFailure = .NotAllowed }
        fake.during = {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated {
                    model.editing?.username = "newer"
                    if closing { model.discardDraft(for: leave) }
                }
            }
        }
        await model.save(try XCTUnwrap(model.editing))
        if !closing {
            XCTAssertEqual(model.editing?.username, "newer")
            XCTAssertNotNil(model.revealed["password"])
            model.discardDraft(for: leave)
        }
        XCTAssertNil(model.editing)
        XCTAssertEqual(fake.savedLogin(item.itemId)?.username, "written")
        return (model, item)
    }

    func testDiscardingNewerTextShowsAndEditsWhatWasWritten() async throws {
        for closing in [false, true] {
            let fake = FakeVault(created: true)
            let (model, item) = try await savingWhileTyping(fake, closing: closing, readable: true)

            XCTAssertEqual(model.detail?.summary.title, "Written")
            XCTAssertEqual(model.detail?.fields.first { $0.name == "username" }?.value, "written")
            model.editSelected()
            XCTAssertEqual(model.editing?.title, "Written")
            XCTAssertEqual(model.editing?.username, "written")
            model.editing?.username = "next"
            await model.save(try XCTUnwrap(model.editing))

            XCTAssertEqual(fake.savedLogin(item.itemId)?.title, "Written")
            XCTAssertEqual(fake.savedLogin(item.itemId)?.username, "next")
            XCTAssertEqual(fake.savedPassword(item.itemId), "secret of Example Mail")
        }
    }

    func testAnUnreadableLoginAfterAWriteOffersNoOldValuesToEdit() async throws {
        for closing in [false, true] {
            let fake = FakeVault(created: true)
            let (model, item) = try await savingWhileTyping(fake, closing: closing, readable: false)

            XCTAssertNil(model.detail)
            XCTAssertEqual(model.toast?.failure, true)
            model.editSelected()
            XCTAssertNil(model.editing)

            fake.itemFailure = nil
            await model.open(item)
            model.editSelected()
            XCTAssertEqual(model.editing?.title, "Written")
            XCTAssertEqual(model.editing?.username, "written")
        }
    }

    func testADraftThatReplacesAnotherDuringItsWriteStaysItsOwn() async throws {
        let fake = FakeVault(created: true)
        let (model, itemId) = try await editing(fake)
        let written = try XCTUnwrap(model.selected)
        var replacement = LoginDraft(vaultId: written.vaultId, itemId: nil)
        replacement.title = "Another login"
        model.editing?.title = "Written"
        fake.during = {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { model.editing = replacement }
            }
        }

        await model.save(try XCTUnwrap(model.editing))

        XCTAssertEqual(fake.savedLogin(itemId)?.title, "Written")
        XCTAssertEqual(model.editing, replacement)
        XCTAssertFalse(model.draftChanged)
        await model.save(try XCTUnwrap(model.editing))
        XCTAssertEqual(fake.savedLogin(itemId)?.title, "Written")
        XCTAssertTrue(model.items.contains { $0.title == "Another login" && $0.itemId != itemId })
    }

    func testARefusedSaveIsReportedEvenWhileTyping() async throws {
        let fake = FakeVault(created: true)
        let (model, itemId) = try await editing(fake)
        model.editing?.title = "Updated mail"
        fake.trashed = [itemId]
        fake.during = {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { model.editing?.title = "Newer mail" }
            }
        }

        await model.save(try XCTUnwrap(model.editing))

        XCTAssertEqual(model.toast?.text, "Obsidian could not finish that. Try again.")
        XCTAssertEqual(model.editing?.title, "Newer mail")
        XCTAssertFalse(model.savingLogin)
    }

    func testShowingTheSavedPasswordIsNotAnEdit() async throws {
        let fake = FakeVault(created: true)
        let (model, itemId) = try await editing(fake)
        XCTAssertTrue(model.revealed.isEmpty)

        await model.toggleSavedPassword()
        let shown = try XCTUnwrap(model.revealed["password"])
        XCTAssertEqual(shown, "password of \(itemId)")
        model.editing?.typePassword(shown, over: shown)
        model.editing?.typePassword(LoginDraft.savedDots, over: shown)
        XCTAssertEqual(model.editing?.password, "")
        XCTAssertFalse(model.draftChanged)

        await model.save(try XCTUnwrap(model.editing))
        XCTAssertEqual(fake.savedPassword(itemId), "secret of Example Mail")
        XCTAssertTrue(model.revealed.isEmpty)
    }

    func testTypingInAShownPasswordChangesTheRealText() async throws {
        let fake = FakeVault(created: true)
        let (model, itemId) = try await editing(fake)
        await model.toggleSavedPassword()
        let shown = try XCTUnwrap(model.revealed["password"])

        model.editing?.typePassword(shown + "1", over: shown)
        model.editing?.typePassword(shown, over: shown)
        model.editing?.typePassword(shown + "2", over: shown)
        XCTAssertTrue(model.revealed.isEmpty)
        XCTAssertTrue(model.draftChanged)
        await model.toggleSavedPassword()
        XCTAssertTrue(model.revealed.isEmpty)

        await model.save(try XCTUnwrap(model.editing))
        XCTAssertEqual(fake.savedPassword(itemId), "password of \(itemId)2")
    }

    func testAShownPasswordIsDroppedWhenItIsHiddenOrLeft() async throws {
        let leave: [@MainActor (AppModel) async -> Void] = [
            { await $0.toggleSavedPassword() },
            { $0.leaveEditor() },
            { $0.generatePassword() },
            { $0.lock() },
            { $0.sceneLeftForeground() },
        ]
        for (step, close) in leave.enumerated() {
            let (model, _) = try await editing(FakeVault(created: true))
            await model.toggleSavedPassword()
            XCTAssertNotNil(model.revealed["password"])
            await close(model)
            XCTAssertTrue(model.revealed.isEmpty, "step \(step) kept the password")
        }
    }

    func testAPasswordReadAfterTheEditorClosedIsDropped() async throws {
        let fake = FakeVault(created: true)
        let (model, _) = try await editing(fake)
        fake.during = {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { model.leaveEditor() }
            }
        }
        await model.toggleSavedPassword()
        XCTAssertNil(model.editing)
        XCTAssertTrue(model.revealed.isEmpty)
    }

    func testAFailedReadKeepsTheDotsAndALoginWithoutAPasswordReadsNothing() async throws {
        let fake = FakeVault(created: true)
        let (model, itemId) = try await editing(fake)
        fake.valueFailure = .InvalidInput
        await model.toggleSavedPassword()
        XCTAssertTrue(model.revealed.isEmpty)
        XCTAssertNotNil(model.toast)
        XCTAssertEqual(model.editing?.passwordField, LoginDraft.savedDots)

        fake.valueFailure = nil
        model.editing?.passwordField = ""
        await model.save(try XCTUnwrap(model.editing))
        XCTAssertNil(fake.savedPassword(itemId))
        model.editSelected()
        await model.toggleSavedPassword()
        XCTAssertTrue(model.revealed.isEmpty)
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

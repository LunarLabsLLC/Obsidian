#if os(iOS)
import SwiftUI
import XCTest

@testable import Obsidian

@MainActor
final class EditorRenderingTests: XCTestCase {
    private func openedVault() async -> AppModel {
        let vault = FakeVault(created: true)
        vault.seed(["Example Mail", "Calder Works"])
        let model = AppModel(session: vault, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        return model
    }

    private func openItem(in model: AppModel) async throws {
        await model.open(try XCTUnwrap(model.items.first { $0.title == "Example Mail" }))
    }

    private func phone(_ model: AppModel) async throws -> UIWindow {
        let window = try await hostedWindow(RootView().environmentObject(model).environment(\.horizontalSizeClass, .compact))
        window.makeKeyAndVisible()
        return window
    }

    private func assertShows(
        _ texts: [String],
        hides hidden: [String] = [],
        in window: UIWindow,
        _ model: AppModel,
        _ step: String,
        line: UInt = #line
    ) async throws {
        try await Task.sleep(for: .seconds(1.5))
        let screen = try recognizedText(in: snapshot(of: window, named: step))
        let missing = texts.filter { text in !screen.contains { $0.localizedCaseInsensitiveContains(text) } }
        let extra = hidden.filter { text in screen.contains { $0.localizedCaseInsensitiveContains(text) } }
        XCTAssertTrue(
            missing.isEmpty && extra.isEmpty,
            """
            step "\(step)" misses \(missing) and still shows \(extra); \
            model.selected: \(model.selected?.title ?? "nil"), \
            model.editing: \(model.editing.map { "\($0.heading) \($0.title)" } ?? "nil"), \
            model.generator: \(model.generator == nil ? "nil" : "open"); on screen: \(screen)
            """,
            line: line
        )
    }

    private func assertEditorPages(in window: UIWindow, _ model: AppModel, heading: String, save: String) async throws {
        try await assertShows(
            ["Cancel", heading, "Notes", save], hides: ["Copy password"], in: window, model, "editor"
        )
        model.generatePassword()
        try await assertShows(["Generator", "Length", "Uppercase letters"], hides: [save], in: window, model, "generator")
        model.useGeneratedPassword()
        try await assertShows(
            [save], hides: ["Saving removes", "Uppercase letters"], in: window, model, "editor after generator"
        )
        model.leaveEditor()
        model.discardDraft(for: try XCTUnwrap(model.departure, "a changed draft closed without asking"))
    }

    func testThePhoneOpensAnItemFromTheListAndEditsIt() async throws {
        let model = await openedVault()
        let window = try await phone(model)
        try await assertShows(["All items", "Calder Works"], hides: ["Copy password"], in: window, model, "list")

        try await openItem(in: model)
        try await assertShows(["Copy password"], hides: ["Changed", "Calder Works"], in: window, model, "item")

        model.editSelected()
        try await assertEditorPages(in: window, model, heading: "Edit login", save: "Save changes")
        try await assertShows(["Copy password"], hides: ["Save changes"], in: window, model, "item after discard")

        model.selected = nil
        try await assertShows(["Calder Works"], hides: ["Copy password"], in: window, model, "list after item")
    }

    func testTheSavedPasswordShowsAsDotsThatTypingReplaces() async throws {
        let model = await openedVault()
        try await openItem(in: model)
        let window = try await phone(model)
        model.editSelected()
        try await assertShows(["Save changes"], hides: ["Saving removes"], in: window, model, "saved password")

        let field = try XCTUnwrap(secureField(in: window))
        XCTAssertEqual(field.text, LoginDraft.savedDots)

        XCTAssertTrue(field.becomeFirstResponder())
        field.insertText("n")
        try await Task.sleep(for: .seconds(0.5))
        XCTAssertEqual(model.editing?.password, "n")
        XCTAssertEqual(field.text, "n")

        field.deleteBackward()
        XCTAssertEqual(model.editing?.password, "")
        try await assertShows(["Saving removes the saved password"], in: window, model, "removed password")
    }

    func testTheSavedPasswordCanBeShownAndHidden() async throws {
        let model = await openedVault()
        try await openItem(in: model)
        let window = try await phone(model)
        model.editSelected()
        try await assertShows(["Save changes"], hides: ["password of"], in: window, model, "dots")

        await model.toggleSavedPassword()
        try await assertShows(["password of"], hides: ["Saving removes"], in: window, model, "shown password")
        XCTAssertFalse(model.draftChanged)

        await model.toggleSavedPassword()
        try await assertShows(["Save changes"], hides: ["password of"], in: window, model, "hidden password")
        XCTAssertEqual(secureField(in: window)?.text, LoginDraft.savedDots)
        XCTAssertFalse(model.draftChanged)
    }

    private func secureField(in view: UIView) -> UITextField? {
        if let field = view as? UITextField, field.isSecureTextEntry { return field }
        for child in view.subviews {
            if let field = secureField(in: child) { return field }
        }
        return nil
    }

    func testThePhoneEditsAnItemThatWasOpenBeforeTheFirstRender() async throws {
        let model = await openedVault()
        try await openItem(in: model)
        let window = try await phone(model)
        try await assertShows(["Copy password"], hides: ["Changed"], in: window, model, "item")

        model.editSelected()
        try await assertEditorPages(in: window, model, heading: "Edit login", save: "Save changes")
        try await assertShows(["Copy password"], hides: ["Save changes"], in: window, model, "item after discard")
    }

    func testThePhoneAddsALoginFromTheList() async throws {
        let model = await openedVault()
        let window = try await phone(model)
        try await assertShows(["Calder Works"], hides: ["Save login"], in: window, model, "list")

        model.newLogin()
        model.editing?.title = "Git Forge"
        try await assertEditorPages(in: window, model, heading: "New login", save: "Save login")
        try await assertShows(["Calder Works"], hides: ["Save login"], in: window, model, "list after discard")
    }

    func testTheTabletEditsBesideTheList() async throws {
        let model = await openedVault()
        try await openItem(in: model)
        let window = try await hostedWindow(
            RootView().environmentObject(model).environment(\.horizontalSizeClass, .regular),
            size: CGSize(width: 1180, height: 820)
        )
        window.makeKeyAndVisible()
        model.editSelected()
        try await assertShows(
            ["All items", "Calder Works", "Cancel", "Save changes"], in: window, model, "tablet editor"
        )

        model.generatePassword()
        try await assertShows(["All items", "Generator", "Use password"], in: window, model, "tablet generator")
    }
}
#endif

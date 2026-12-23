#if os(iOS)
import SwiftUI
import XCTest

@testable import Obsidian

@MainActor
final class EditorRenderingTests: XCTestCase {
    private func openedVault() async throws -> AppModel {
        let vault = FakeVault(created: true)
        vault.seed(["Example Mail", "Calder Works"])
        let model = AppModel(session: vault, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")
        await model.open(try XCTUnwrap(model.items.first { $0.title == "Example Mail" }))
        return model
    }

    private func assertShows(_ texts: [String], hides hidden: [String] = [], in window: UIWindow, _ name: String) async throws {
        try await Task.sleep(for: .seconds(1.5))
        let screen = try recognizedText(in: snapshot(of: window, named: name))
        for text in texts {
            XCTAssertTrue(
                screen.contains { $0.localizedCaseInsensitiveContains(text) }, "\(name) does not show \(text): \(screen)"
            )
        }
        for text in hidden {
            XCTAssertFalse(
                screen.contains { $0.localizedCaseInsensitiveContains(text) }, "\(name) still shows \(text): \(screen)"
            )
        }
    }

    func testThePhoneOpensTheEditorAndTheGeneratorAsPages() async throws {
        let model = try await openedVault()
        let window = try hostedWindow(RootView().environmentObject(model).environment(\.horizontalSizeClass, .compact))
        window.makeKeyAndVisible()
        try await assertShows(["Copy password"], hides: ["Changed"], in: window, "item")

        model.editSelected()
        try await assertShows(["Cancel", "Edit login", "Notes", "Save changes"], in: window, "editor")

        model.generatePassword()
        try await assertShows(["Generator", "Length", "Use password"], hides: ["Save changes"], in: window, "generator")

        model.useGeneratedPassword()
        try await assertShows(["Save changes"], hides: ["Leave this empty"], in: window, "editor-after-generator")

        model.leaveEditor()
        model.discardDraft(for: try XCTUnwrap(model.departure))
        try await assertShows(["Copy password"], in: window, "item-after-discard")
    }

    func testTheTabletEditsBesideTheList() async throws {
        let model = try await openedVault()
        let window = try hostedWindow(
            RootView().environmentObject(model).environment(\.horizontalSizeClass, .regular),
            size: CGSize(width: 1180, height: 820)
        )
        window.makeKeyAndVisible()
        model.editSelected()
        try await assertShows(["All items", "Calder Works", "Cancel", "Save changes"], in: window, "tablet-editor")

        model.generatePassword()
        try await assertShows(["All items", "Generator", "Use password"], in: window, "tablet-generator")
    }
}
#endif

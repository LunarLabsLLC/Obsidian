#if os(iOS)
import SwiftUI
import XCTest

@testable import Obsidian

@MainActor
final class AppearanceTests: XCTestCase {
    func testTheChoiceIsRememberedAndSystemIsTheDefault() throws {
        let suite = "appearance-\(UUID().uuidString)"
        let store = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { store.removePersistentDomain(forName: suite) }
        XCTAssertEqual(AppStorage(wrappedValue: Appearance.system, Appearance.key, store: store).wrappedValue, .system)
        AppStorage(wrappedValue: Appearance.system, Appearance.key, store: store).wrappedValue = .dark
        XCTAssertEqual(AppStorage(wrappedValue: Appearance.system, Appearance.key, store: store).wrappedValue, .dark)
    }

    func testTheWholeWindowFollowsTheChoice() async throws {
        let window = try await hostedWindow(EmptyView())
        for appearance in [Appearance.dark, .light, .system] {
            let anchor = WindowAppearance.Anchor()
            anchor.appearance = appearance
            window.addSubview(anchor)
            XCTAssertEqual(window.overrideUserInterfaceStyle, appearance.style)
            anchor.removeFromSuperview()
        }
    }
}
#endif

import XCTest

@testable import Obsidian

final class KeyboardIdleTests: XCTestCase {
    private let suite = "KeyboardIdleTests"

    override func tearDown() {
        UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
        super.tearDown()
    }

    private func defaults() -> UserDefaults {
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        return defaults
    }

    func testTheUiTestArgumentIsTheLaunchFlag() {
        XCTAssertEqual(KeyboardIdle.uiTestArgument, "-obsidian-ui-test")
    }

    func testAUiTestTurnsMinimizationBackOffWhenTheSystemEnablesIt() {
        let stored = defaults()
        stored.set(true, forKey: KeyboardIdle.minimizationKey)
        let first = KeyboardIdle.apply(
            stored,
            arguments: [KeyboardIdle.uiTestArgument],
            editorSheetOpen: true,
            hardwareKeyboardAvailabilityChanged: true
        )
        XCTAssertFalse(first.animationsEnabled)
        XCTAssertFalse(first.automaticMinimization)
        XCTAssertEqual(stored.object(forKey: KeyboardIdle.minimizationKey) as? Bool, false)

        stored.set(true, forKey: KeyboardIdle.minimizationKey)
        let again = KeyboardIdle.apply(
            stored,
            arguments: [KeyboardIdle.uiTestArgument],
            editorSheetOpen: true,
            hardwareKeyboardAvailabilityChanged: true
        )
        XCTAssertFalse(again.automaticMinimization)
        XCTAssertEqual(stored.object(forKey: KeyboardIdle.minimizationKey) as? Bool, false)
    }

    func testAnOpenEditorAndAKeyboardFlapDoNotArmMinimization() {
        let duringTest = KeyboardIdle.gate(
            uiTest: true,
            systemMinimization: true,
            editorSheetOpen: true,
            hardwareKeyboardAvailabilityChanged: false
        )
        XCTAssertFalse(duringTest.animationsEnabled)
        XCTAssertFalse(duringTest.automaticMinimization)

        let afterTyping = KeyboardIdle.gate(
            uiTest: true,
            systemMinimization: true,
            editorSheetOpen: false,
            hardwareKeyboardAvailabilityChanged: true
        )
        XCTAssertFalse(afterTyping.animationsEnabled)
        XCTAssertFalse(afterTyping.automaticMinimization)
    }

    func testANormalLaunchLeavesMinimizationAndAnimationsAlone() {
        let stored = defaults()
        stored.set(true, forKey: KeyboardIdle.minimizationKey)
        let decided = KeyboardIdle.apply(
            stored,
            arguments: [],
            editorSheetOpen: true,
            hardwareKeyboardAvailabilityChanged: true
        )
        XCTAssertTrue(decided.animationsEnabled)
        XCTAssertTrue(decided.automaticMinimization)
        XCTAssertEqual(stored.object(forKey: KeyboardIdle.minimizationKey) as? Bool, true)
        let sheet = KeyboardIdle.gate(
            uiTest: false,
            systemMinimization: false,
            editorSheetOpen: true,
            hardwareKeyboardAvailabilityChanged: true
        )
        XCTAssertTrue(sheet.animationsEnabled)
        XCTAssertFalse(sheet.automaticMinimization)

        let idle = KeyboardIdle.gate(
            uiTest: false,
            systemMinimization: false,
            editorSheetOpen: false,
            hardwareKeyboardAvailabilityChanged: false
        )
        XCTAssertTrue(idle.animationsEnabled)
        XCTAssertFalse(idle.automaticMinimization)
    }
}

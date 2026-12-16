import Foundation

enum KeyboardIdle {
    static let uiTestArgument = "-obsidian-ui-test"
    static let minimizationKey = "AutomaticMinimizationEnabled"

    struct Gate: Equatable {
        var animationsEnabled: Bool
        var automaticMinimization: Bool
    }

    static func isUITest(_ arguments: [String]) -> Bool {
        arguments.contains(uiTestArgument)
    }

    static func gate(
        uiTest: Bool,
        systemMinimization: Bool,
        editorSheetOpen: Bool,
        hardwareKeyboardAvailabilityChanged: Bool
    ) -> Gate {
        if uiTest {
            return Gate(animationsEnabled: false, automaticMinimization: false)
        }
        let unchanged = Gate(animationsEnabled: true, automaticMinimization: systemMinimization)
        if editorSheetOpen || hardwareKeyboardAvailabilityChanged {
            return unchanged
        }
        return unchanged
    }

    @discardableResult
    static func apply(
        _ defaults: UserDefaults,
        arguments: [String],
        editorSheetOpen: Bool,
        hardwareKeyboardAvailabilityChanged: Bool
    ) -> Gate {
        let system = defaults.object(forKey: minimizationKey) as? Bool ?? true
        let decided = gate(
            uiTest: isUITest(arguments),
            systemMinimization: system,
            editorSheetOpen: editorSheetOpen,
            hardwareKeyboardAvailabilityChanged: hardwareKeyboardAvailabilityChanged
        )
        guard isUITest(arguments) else { return decided }
        if defaults.object(forKey: minimizationKey) as? Bool != decided.automaticMinimization {
            defaults.set(decided.automaticMinimization, forKey: minimizationKey)
        }
        return decided
    }
}

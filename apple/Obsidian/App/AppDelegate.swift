#if os(iOS)
import UIKit

final class AppDelegate: NSObject, UIApplicationDelegate {
    private var keyboardIdle: [NSObjectProtocol] = []

    deinit {
        for token in keyboardIdle {
            NotificationCenter.default.removeObserver(token)
        }
    }

    func application(
        _: UIApplication,
        didFinishLaunchingWithOptions _: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        guard KeyboardIdle.isUITest(ProcessInfo.processInfo.arguments) else { return true }
        enforceKeyboardIdle(hardwareKeyboardAvailabilityChanged: false)
        let names = [
            UserDefaults.didChangeNotification,
            UIResponder.keyboardWillChangeFrameNotification,
            UITextField.textDidChangeNotification,
            UITextView.textDidChangeNotification,
        ]
        keyboardIdle = names.map { name in
            NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                self?.enforceKeyboardIdle(hardwareKeyboardAvailabilityChanged: true)
            }
        }
        return true
    }

    func application(
        _ application: UIApplication,
        shouldAllowExtensionPointIdentifier identifier: UIApplication.ExtensionPointIdentifier
    ) -> Bool {
        identifier != .keyboard
    }

    private func enforceKeyboardIdle(hardwareKeyboardAvailabilityChanged: Bool) {
        let gate = KeyboardIdle.apply(
            .standard,
            arguments: ProcessInfo.processInfo.arguments,
            editorSheetOpen: false,
            hardwareKeyboardAvailabilityChanged: hardwareKeyboardAvailabilityChanged
        )
        UIView.setAnimationsEnabled(gate.animationsEnabled)
    }
}
#endif

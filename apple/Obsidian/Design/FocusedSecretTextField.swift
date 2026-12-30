#if os(iOS)
import ObsidianVault
import SwiftUI
import UIKit

struct FocusedSecretTextField: UIViewRepresentable, PrintsNoSecrets {
    @Binding var text: String
    @Binding var focused: Bool
    let label: String
    let prompt: String?
    let promptFont: UIFont
    let promptTracking: CGFloat
    let revealed: Bool
    let submit: (() -> Void)?
    @Environment(\.palette) private var palette
    @ScaledMetric(relativeTo: .subheadline) private var size = TypeStyle.secret.spec.size

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    func makeUIView(context: Context) -> UITextField {
        let view = UITextField()
        view.delegate = context.coordinator
        view.addTarget(context.coordinator, action: #selector(Coordinator.updateText), for: .editingChanged)
        view.keyboardType = .asciiCapable
        view.autocapitalizationType = .none
        view.autocorrectionType = .no
        view.writingToolsBehavior = .none
        view.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return view
    }

    func updateUIView(_ view: UITextField, context: Context) {
        let coordinator = context.coordinator
        coordinator.field = self
        view.isEnabled = context.environment.isEnabled
        view.font = .monospacedSystemFont(ofSize: size, weight: .regular)
        view.textColor = UIColor(palette.textPrimary)
        view.accessibilityLabel = label
        view.attributedPlaceholder = prompt.map {
            NSAttributedString(string: $0, attributes: [
                .font: promptFont,
                .kern: promptTracking,
                .foregroundColor: UIColor(palette.textSecondary),
            ])
        }
        if view.isSecureTextEntry == revealed {
            let selection = view.selectedTextRange
            view.isSecureTextEntry = !revealed
            view.text = text
            view.selectedTextRange = selection
        } else if view.text != text {
            view.text = text
        }

        guard focused != view.isFirstResponder else { return }
        DispatchQueue.main.async {
            let wantsFocus = coordinator.field.focused
            if wantsFocus, !view.isFirstResponder { view.becomeFirstResponder() }
            if !wantsFocus, view.isFirstResponder { view.resignFirstResponder() }
        }
    }

    final class Coordinator: NSObject, UITextFieldDelegate {
        var field: FocusedSecretTextField

        init(_ field: FocusedSecretTextField) {
            self.field = field
        }

        @objc func updateText(_ view: UITextField) {
            field.text = view.text ?? ""
        }

        func textFieldDidBeginEditing(_ view: UITextField) {
            field.focused = true
        }

        func textFieldDidEndEditing(_ view: UITextField) {
            field.focused = false
        }

        func textFieldShouldReturn(_ view: UITextField) -> Bool {
            field.submit?()
            return false
        }
    }
}
#endif

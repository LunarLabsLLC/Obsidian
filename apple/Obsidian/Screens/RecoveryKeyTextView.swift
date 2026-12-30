#if os(iOS)
import ObsidianVault
import SwiftUI

struct RecoveryKeyTextView: UIViewRepresentable, PrintsNoSecrets {
    @Binding var text: String
    @Binding var focused: Bool
    let size: CGFloat
    let color: Color
    let hint: String
    let submit: () -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    func makeUIView(context: Context) -> UITextView {
        let view = UITextView()
        view.delegate = context.coordinator
        view.isScrollEnabled = false
        view.backgroundColor = .clear
        view.textContainerInset = .zero
        view.textContainer.lineFragmentPadding = 0
        view.keyboardType = .asciiCapable
        view.returnKeyType = .go
        view.autocapitalizationType = .allCharacters
        view.autocorrectionType = .no
        view.spellCheckingType = .no
        view.smartDashesType = .no
        view.smartQuotesType = .no
        view.smartInsertDeleteType = .no
        view.inlinePredictionType = .no
        view.writingToolsBehavior = .none
        view.accessibilityLabel = "Recovery Key"
        view.accessibilityIdentifier = "recovery-key-field"
        view.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return view
    }

    func updateUIView(_ view: UITextView, context: Context) {
        context.coordinator.field = self
        context.coordinator.editable = context.environment.isEnabled
        view.font = .monospacedSystemFont(ofSize: size, weight: .regular)
        view.textColor = UIColor(color)
        view.accessibilityHint = hint
        if view.text != text { view.text = text }
        guard focused != view.isFirstResponder else { return }
        DispatchQueue.main.async {
            let wanted = context.coordinator.field.focused
            if wanted, !view.isFirstResponder { view.becomeFirstResponder() }
            if !wanted, view.isFirstResponder { view.resignFirstResponder() }
        }
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView: UITextView, context: Context) -> CGSize? {
        guard let width = proposal.width, width.isFinite else { return nil }
        let lines = (uiView.font?.lineHeight ?? size) * 3
        let fitting = uiView.sizeThatFits(CGSize(width: width, height: .greatestFiniteMagnitude))
        return CGSize(width: width, height: max(fitting.height, lines.rounded(.up)))
    }

    final class Coordinator: NSObject, UITextViewDelegate {
        var field: RecoveryKeyTextView
        var editable = true

        init(_ field: RecoveryKeyTextView) {
            self.field = field
        }

        func textView(_ view: UITextView, shouldChangeTextIn range: NSRange, replacementText: String) -> Bool {
            guard editable else { return false }
            guard replacementText != "\n" else {
                field.submit()
                return false
            }
            let edit = RecoveryKeyText.replacing(range, of: view.text, with: replacementText)
            view.text = edit.text
            view.selectedRange = NSRange(location: edit.caret, length: 0)
            field.text = edit.text
            return false
        }

        func textViewDidChange(_ view: UITextView) {
            guard view.markedTextRange == nil else { return }
            view.text = RecoveryKeyText.grouped(view.text)
            field.text = view.text
        }

        func textViewDidBeginEditing(_ view: UITextView) {
            field.focused = true
        }

        func textViewDidEndEditing(_ view: UITextView) {
            field.focused = false
        }
    }
}
#endif

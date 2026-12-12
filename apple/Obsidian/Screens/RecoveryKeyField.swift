import SwiftUI

struct RecoveryKeyField: View {
    @Binding var text: String
    var invalid = false
    let submit: () -> Void
    @FocusState private var focused: Bool
    @Environment(\.palette) private var palette
    @Environment(\.dynamicTypeSize) private var typeSize

    private var count: Int {
        RecoveryKeyText.symbols(text).count
    }

    private var spokenCount: String {
        "\(count) of \(RecoveryKeyText.length) characters"
    }

    private var hintLayout: AnyLayout {
        typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Space.x4))
            : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: Space.x12))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.x4) {
            FieldLabel(text: "Recovery Key")
            InputBox(invalid: invalid) {
                TextField(
                    "",
                    text: $text,
                    prompt: Text(Messages.recoveryKeyPrompt),
                    axis: .vertical
                )
                .lineLimit(3...)
                .textStyle(.secret)
                .textFieldStyle(.plain)
                .labelsHidden()
                .padding(.trailing, Space.x12)
                .accessibilityLabel("Recovery Key")
                .accessibilityHint("\(Messages.recoveryKeyHint) \(spokenCount)")
                .accessibilityIdentifier("recovery-key-field")
                #if os(iOS)
                .textInputAutocapitalization(.characters)
                .keyboardType(.asciiCapable)
                .textContentType(nil)
                .onReceive(NotificationCenter.default.publisher(for: UITextView.textDidBeginEditingNotification)) {
                    guard let view = $0.object as? UITextView else { return }
                    DispatchQueue.main.async {
                        guard view.selectedRange == NSRange(location: 0, length: 0) else { return }
                        view.selectedRange = NSRange(location: view.text.utf16.count, length: 0)
                    }
                }
                #endif
                .autocorrectionDisabled()
                .writingToolsBehavior(.disabled)
                .focused($focused)
                .onChange(of: focused) { _, focused in
                    if !focused, count <= RecoveryKeyText.length { text = RecoveryKeyText.grouped(text) }
                }
                .onSubmit(submit)
                .onChange(of: text) { old, new in
                    let returned = new.count == old.count + 1 && new.contains("\n")
                    guard returned || !RecoveryKeyText.correcting(old, to: new) else { return }
                    text = RecoveryKeyText.grouped(new)
                    if returned { submit() }
                }
            }
            hintLayout {
                Text(Messages.recoveryKeyHint)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text("\(count) / \(RecoveryKeyText.length)")
                    .monospacedDigit()
                    .fixedSize()
            }
            .textStyle(.bodySmall)
            .foregroundStyle(palette.textSecondary)
            .accessibilityHidden(true)
        }
        .onChange(of: count) { _, count in
            guard count == RecoveryKeyText.length else { return }
            Task { await announce(spokenCount) }
        }
    }
}

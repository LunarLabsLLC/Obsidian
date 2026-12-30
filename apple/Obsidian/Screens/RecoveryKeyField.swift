import ObsidianVault
import SwiftUI

struct RecoveryKeyField: View, PrintsNoSecrets {
    @Binding var text: String
    @Binding var focused: Bool
    var error: String?
    let submit: () -> Void
    @ScaledMetric(relativeTo: TypeStyle.secret.spec.relative) private var size = TypeStyle.secret.spec.size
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
        VStack(alignment: .leading, spacing: Space.x8) {
            FieldLabel(text: "Recovery Key")
            InputBox(invalid: error != nil, focused: focused) {
                input.padding(.trailing, Space.x12)
            }
            if let error {
                FieldError(text: error)
                    .accessibilityIdentifier("unlock-error")
            }
            hintLayout {
                Text(Messages.recoveryKeyHint)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text("\(RecoveryKeyText.length) / \(RecoveryKeyText.length)")
                    .fixedSize()
                    .hidden()
                    .overlay(alignment: typeSize.isAccessibilitySize ? .leading : .trailing) {
                        Text("\(count) / \(RecoveryKeyText.length)")
                            .fixedSize()
                    }
                    .monospacedDigit()
            }
            .textStyle(.support)
            .foregroundStyle(palette.textSecondary)
            .accessibilityHidden(true)
        }
        .onChange(of: count) { _, count in
            guard count == RecoveryKeyText.length else { return }
            Task { await announce(spokenCount) }
        }
    }

    #if os(iOS)
    private var input: some View {
        RecoveryKeyTextView(
            text: $text,
            focused: $focused,
            size: size,
            color: palette.textPrimary,
            hint: "\(Messages.recoveryKeyHint) \(spokenCount)",
            submit: submit
        )
        .overlay(alignment: .topLeading) {
            if text.isEmpty {
                Text(Messages.recoveryKeyPrompt)
                    .textStyle(.secret)
                    .foregroundStyle(palette.textTertiary)
                    .allowsHitTesting(false)
                    .accessibilityHidden(true)
            }
        }
    }
    #else
    @FocusState private var editing: Bool

    private var input: some View {
        TextField("", text: $text, prompt: Text(Messages.recoveryKeyPrompt), axis: .vertical)
            .lineLimit(3...)
            .textStyle(.secret)
            .textFieldStyle(.plain)
            .labelsHidden()
            .accessibilityLabel("Recovery Key")
            .accessibilityHint("\(Messages.recoveryKeyHint) \(spokenCount)")
            .accessibilityIdentifier("recovery-key-field")
            .autocorrectionDisabled()
            .writingToolsBehavior(.disabled)
            .focused($editing)
            .onChange(of: focused) { editing = focused }
            .onChange(of: editing) {
                focused = editing
                if !editing, count <= RecoveryKeyText.length { text = RecoveryKeyText.grouped(text) }
            }
            .onSubmit(submit)
            .onChange(of: text) { old, new in
                guard !RecoveryKeyText.correcting(old, to: new) else { return }
                text = RecoveryKeyText.grouped(new)
            }
    }
    #endif
}

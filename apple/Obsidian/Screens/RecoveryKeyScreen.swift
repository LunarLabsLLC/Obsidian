import ObsidianVault
import SwiftUI

struct RecoveryKeyScreen: View {
    let recoveryKey: String
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @State private var tail = ""
    @State private var wrong = false

    private var matches: Bool {
        RecoveryKeyCheck.tail(tail, matches: recoveryKey)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.x20) {
                VStack(alignment: .leading, spacing: Space.x4) {
                    Text("Your Recovery Key")
                        .textStyle(.display)
                        .foregroundStyle(palette.textPrimary)
                    Text("Write it down or keep it in a safe place. It opens this vault without your master password, and Obsidian shows it only once.")
                        .textStyle(.body)
                        .foregroundStyle(palette.textSecondary)
                }

                Text(recoveryKey)
                    .textStyle(.secret)
                    .foregroundStyle(palette.textPrimary)
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(Space.x16)
                    .background(palette.inset, in: .rect(cornerRadius: Radius.lg))
                    .overlay {
                        RoundedRectangle(cornerRadius: Radius.lg)
                            .stroke(palette.borderDefault, lineWidth: 1)
                    }
                    .accessibilityIdentifier("recovery-key")

                Button {
                    Clipboard.copy(recoveryKey)
                    model.show(Messages.copied("Recovery Key"))
                } label: {
                    Text("Copy Recovery Key")
                }
                .buttonStyle(QuietButtonStyle())

                VStack(alignment: .leading, spacing: Space.x4) {
                    FieldLabel(text: "Last four characters of the Recovery Key")
                    PlainField(label: "Last four characters of the Recovery Key", text: $tail)
                        .frame(maxWidth: 160)
                        .accessibilityIdentifier("key-tail")
                    Text("Open the copy you saved and type its last four characters. This confirms the copy is readable.")
                        .textStyle(.bodySmall)
                        .foregroundStyle(palette.textSecondary)
                    if wrong {
                        Text("That does not match your Recovery Key. Check the last group of the key.")
                            .textStyle(.bodySmall)
                            .foregroundStyle(palette.danger)
                            .accessibilityIdentifier("key-tail-error")
                    }
                }

                Button("Confirm") {
                    guard matches else {
                        wrong = true
                        return
                    }
                    wrong = false
                    Task { await model.finishRecoveryKey() }
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(tail.count < 4 || model.busy)
                .accessibilityIdentifier("confirm-key")
            }
            .padding(.horizontal, Space.x24)
            .padding(.vertical, Space.x32)
            .frame(maxWidth: Size.flowColumnWide)
            .frame(maxWidth: .infinity)
        }
    }
}

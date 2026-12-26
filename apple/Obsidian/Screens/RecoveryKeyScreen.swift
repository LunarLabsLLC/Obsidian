import ObsidianVault
import SwiftUI

struct RecoveryKeyScreen: View {
    let recoveryKey: String
    @State private var checking = false

    var body: some View {
        if checking {
            RecoveryKeyConfirmStep(recoveryKey: recoveryKey) { checking = false }
        } else {
            RecoveryKeyShowStep(recoveryKey: recoveryKey) { checking = true }
        }
    }
}

private struct RecoveryKeyShowStep: View {
    let recoveryKey: String
    let next: () -> Void
    @EnvironmentObject private var model: AppModel
    @State private var kit: AccountKit?

    var body: some View {
        FlowScroll(error: nil) {
            VStack(alignment: .leading, spacing: Space.x20) {
                FlowHeading(
                    title: kit == nil ? "Save your Recovery Key" : "Save your recovery kit",
                    text: """
                    Write it down or store it somewhere only you can reach. \
                    Obsidian shows it each time you unlock until you confirm you saved it, \
                    and not again after that.
                    """,
                    takesFocus: true,
                    alignment: .leading
                )

                if let kit {
                    labelled("Account ID", KeyBox(text: kit.accountId, spoken: kit.accountId))
                    labelled("Secret Key", KeyBox(text: kit.secretKey, spoken: kit.secretKey))
                    labelled("Recovery Key", recoveryKeyBox)
                } else {
                    recoveryKeyBox

                    Button {
                        Clipboard.copy(recoveryKey)
                        model.show(Messages.copied("Recovery Key"))
                    } label: {
                        Text("Copy Recovery Key")
                    }
                    .buttonStyle(TextButtonStyle())
                }

                Banner(
                    text: "The Recovery Key alone opens this vault. It is how you get back in if you forget your master password."
                )
            }
            .padding(.horizontal, Space.x24)
            .padding(.vertical, Space.x32)
            .frame(maxWidth: Size.flowColumnWide)
            .frame(maxWidth: .infinity)
        } actions: {
            Button("I saved it, continue", action: next)
                .buttonStyle(PrimaryButtonStyle())
                .accessibilityIdentifier("key-saved")
        }
        .onAppear { kit = model.accountKit }
    }

    private var recoveryKeyBox: some View {
        KeyBox(text: RecoveryKeyText.grouped(recoveryKey), spoken: recoveryKey)
            .accessibilityIdentifier("recovery-key")
    }

    private func labelled(_ label: String, _ box: some View) -> some View {
        VStack(alignment: .leading, spacing: Space.x8) {
            FieldLabel(text: label)
            box
        }
    }
}

private struct KeyBox: View {
    let text: String
    let spoken: String
    @Environment(\.palette) private var palette

    var body: some View {
        Text(text)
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
            .accessibilityLabel(spoken)
    }
}

private struct RecoveryKeyConfirmStep: View {
    let recoveryKey: String
    let back: () -> Void
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var tail = ""
    @State private var wrong = false
    @FocusState private var focused: Bool

    var body: some View {
        FlowScroll(error: wrong ? Messages.recoveryKeyTailWrong : nil) {
            VStack(alignment: .leading, spacing: Space.x20) {
                FlowHeading(
                    title: "Check your Recovery Key",
                    text: "Open the copy you saved and enter the last four characters. This confirms the copy is readable.",
                    takesFocus: true,
                    alignment: .leading
                )

                VStack(alignment: .leading, spacing: Space.x8) {
                    FieldLabel(text: "Last four characters of the Recovery Key")
                    PlainField(
                        label: "Last four characters of the Recovery Key",
                        text: $tail,
                        invalid: wrong,
                        focus: $focused
                    )
                        .frame(maxWidth: 160)
                        .onSubmit(confirm)
                        .onChange(of: tail) { wrong = false }
                        .accessibilityIdentifier("key-tail")
                    if wrong {
                        FieldError(text: Messages.recoveryKeyTailWrong)
                            .accessibilityIdentifier("key-tail-error")
                    }
                }
            }
            .padding(.horizontal, Space.x24)
            .padding(.vertical, Space.x32)
            .frame(maxWidth: Size.flowColumnWide, alignment: .leading)
            .frame(maxWidth: .infinity)
        } actions: {
            if let failure = model.failure {
                Banner(text: failure, failure: true) { model.failure = nil }
                    .accessibilityIdentifier("sign-up-failure")
            }
            Button(action: confirm) {
                BusyLabel(text: "Confirm", busyText: "Confirming", busy: model.busy)
            }
            .buttonStyle(PrimaryButtonStyle(busy: model.busy))
            .disabled(tail.count < 4 || model.busy)
            .accessibilityIdentifier("confirm-key")

            Button("Show the key again", action: back)
                .buttonStyle(TextButtonStyle())
                .keyboardShortcut(.cancelAction)
                .disabled(model.busy)
                .accessibilityIdentifier("show-key")
        }
    }

    private func confirm() {
        guard tail.count >= 4, !model.busy else { return }
        wrong = !RecoveryKeyCheck.tail(tail, matches: recoveryKey)
        guard wrong else {
            Task { await model.finishRecoveryKey() }
            return
        }
        if typeSize.isAccessibilitySize { focused = false }
    }
}

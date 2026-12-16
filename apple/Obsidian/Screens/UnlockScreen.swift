import SwiftUI

struct UnlockScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var password = ""
    @State private var recoveryKey = ""
    @State private var keyFocused = false
    @FocusState private var passwordFocused: Bool

    private var inlineError: String? {
        model.fieldFailure ?? (model.enteringKey ? nil : model.failure)
    }

    private var keyReady: Bool {
        RecoveryKeyText.symbols(recoveryKey).count == RecoveryKeyText.length && !model.busy
    }

    var body: some View {
        FlowScroll(error: inlineError) {
            VStack(spacing: Space.x20) {
                Padlock(size: 48)
                if model.enteringKey {
                    keyForm
                } else {
                    passwordForm
                }
            }
            .padding(.horizontal, Space.x24)
            .padding(.top, Space.x48)
            .padding(.bottom, Space.x32)
            .frame(maxWidth: Size.flowColumnWide)
            .frame(maxWidth: .infinity)
        }
        .onChange(of: inlineError) { _, error in
            guard error != nil else { return }
            if typeSize.isAccessibilitySize {
                keyFocused = false
                passwordFocused = false
            } else if model.fieldFailure != nil {
                keyFocused = model.enteringKey
                passwordFocused = !model.enteringKey
            }
        }
        .safeAreaInset(edge: .bottom) {
            ActionBar {
                if model.enteringKey {
                    keyActions
                } else {
                    passwordActions
                }
            }
        }
    }

    @ViewBuilder
    private var passwordForm: some View {
        FlowHeading(title: "Unlock Obsidian", text: "This device only")

        VStack(alignment: .leading, spacing: Space.x8) {
            FieldLabel(text: "Master password")
            SecretField(
                label: "Master password",
                text: $password,
                invalid: model.fieldFailure != nil,
                focus: $passwordFocused
            ) {
                unlock()
            }
            if let inlineError {
                FieldError(text: inlineError)
                    .accessibilityIdentifier("unlock-error")
            }
        }

        Text("This device unlocks without a connection.")
            .textStyle(.bodySmall)
            .foregroundStyle(palette.textSecondary)
    }

    @ViewBuilder
    private var keyForm: some View {
        FlowHeading(
            title: "Unlock with your Recovery Key",
            text: "Enter the Recovery Key you saved when you created this vault.",
            takesFocus: true
        )

        RecoveryKeyField(text: $recoveryKey, focused: $keyFocused, error: inlineError) {
            unlockWithKey()
        }
        .disabled(model.busy)
        .onChange(of: recoveryKey) {
            model.fieldFailure = nil
            model.failure = nil
        }
    }

    @ViewBuilder
    private var passwordActions: some View {
        Button {
            unlock()
        } label: {
            BusyLabel(text: "Unlock", busyText: "Unlocking", busy: model.busy)
        }
        .buttonStyle(PrimaryButtonStyle(busy: model.busy))
        .disabled(password.isEmpty || model.busy)
        .accessibilityIdentifier("unlock")

        if model.biometricUnlockReady, let biometry = model.biometry {
            Button("Unlock with \(biometry.name)") {
                Task { await model.unlockWithBiometrics() }
            }
            .buttonStyle(TextButtonStyle())
            .disabled(model.busy)
            .accessibilityIdentifier("unlock-biometry")
        }

        if model.recoveryUnlockReady {
            Button("Use Recovery Key") {
                model.useRecoveryKey(true)
            }
            .buttonStyle(TextButtonStyle())
            .disabled(model.busy)
            .accessibilityIdentifier("use-recovery-key")
        }
    }

    @ViewBuilder
    private var keyActions: some View {
        if let failure = model.failure {
            Banner(text: failure, failure: true) { model.failure = nil }
        }
        Button {
            unlockWithKey()
        } label: {
            BusyLabel(text: "Unlock", busyText: "Unlocking", busy: model.busy)
        }
        .buttonStyle(PrimaryButtonStyle(busy: model.busy))
        .disabled(!keyReady)
        .accessibilityIdentifier("unlock-key")

        Button("Use master password") {
            model.useRecoveryKey(false)
            passwordFocused = true
        }
        .buttonStyle(TextButtonStyle())
        .keyboardShortcut(.cancelAction)
        .disabled(model.busy)
        .accessibilityIdentifier("use-password")
    }

    private func unlock() {
        let password = password
        guard !password.isEmpty else { return }
        Task { await model.unlock(password: password) }
    }

    private func unlockWithKey() {
        guard keyReady else { return }
        let key = RecoveryKeyText.symbols(recoveryKey)
        Task { await model.unlock(recoveryKey: key) }
    }
}

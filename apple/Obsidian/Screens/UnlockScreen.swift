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
        ScrollViewReader { scroll in
            ScrollView {
                VStack(spacing: Space.x20) {
                    BrandMark(size: 48)
                    if model.enteringKey {
                        keyForm
                    } else {
                        passwordForm
                    }
                }
                .padding(.horizontal, Space.x24)
                .padding(.top, Space.x48)
                .padding(.bottom, Space.x32)
                .frame(maxWidth: model.enteringKey ? Size.flowColumnWide : Size.flowColumn)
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
                scroll.scrollTo("inline-error", anchor: .bottom)
            }
            .onScrollGeometryChange(for: CGFloat.self) { geometry in
                geometry.contentInsets.bottom
            } action: { _, _ in
                guard inlineError != nil else { return }
                scroll.scrollTo("inline-error", anchor: .bottom)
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

        VStack(alignment: .leading, spacing: Space.x4) {
            FieldLabel(text: "Master password")
            SecretField(label: "Master password", text: $password, invalid: model.fieldFailure != nil) {
                unlock()
            }
            .focused($passwordFocused)
            errorLine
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

        VStack(alignment: .leading, spacing: Space.x4) {
            RecoveryKeyField(text: $recoveryKey, focused: $keyFocused, invalid: model.fieldFailure != nil) {
                unlockWithKey()
            }
            .disabled(model.busy)
            .onChange(of: recoveryKey) {
                model.fieldFailure = nil
                model.failure = nil
            }
            errorLine
        }
    }

    @ViewBuilder
    private var errorLine: some View {
        if let inlineError {
            FieldError(text: inlineError)
                .accessibilityIdentifier("unlock-error")
                .id("inline-error")
        }
    }

    @ViewBuilder
    private var passwordActions: some View {
        Button {
            unlock()
        } label: {
            BusyLabel(text: "Unlock", busyText: "Unlocking", busy: model.busy)
        }
        .buttonStyle(PrimaryButtonStyle())
        .disabled(password.isEmpty || model.busy)
        .accessibilityIdentifier("unlock")

        if model.biometricUnlockReady, let biometry = model.biometry {
            Button("Unlock with \(biometry.name)") {
                Task { await model.unlockWithBiometrics() }
            }
            .buttonStyle(QuietButtonStyle())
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
        .buttonStyle(PrimaryButtonStyle())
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

import ObsidianVault
import SwiftUI
#if os(iOS)
import UIKit
#endif

struct UnlockScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var password = ""
    @State private var recoveryKey = ""
    @State private var keyFocused = false
    #if os(iOS)
    @State private var passwordFocused = false
    @Environment(\.verticalSizeClass) private var verticalSizeClass
    #else
    @FocusState private var passwordFocused: Bool
    #endif
    @State private var usePassword = false

    private var inlineError: String? {
        model.fieldFailure ?? (model.enteringKey ? nil : model.failure)
    }

    private var keyReady: Bool {
        RecoveryKeyText.symbols(recoveryKey).count == RecoveryKeyText.length && !model.busy
    }

    private var deviceFirst: Bool {
        model.biometricUnlockReady && !usePassword && inlineError == nil
    }

    private var typing: Bool {
        passwordFocused && !typeSize.isAccessibilitySize
    }

    private var landscapePhone: Bool {
        #if os(iOS)
        UIDevice.current.userInterfaceIdiom == .phone && verticalSizeClass == .compact && !typeSize.isAccessibilitySize
        #else
        false
        #endif
    }

    var body: some View {
        Group {
            if model.enteringKey {
                keyScreen
            } else {
                Stage(
                    tagline: "This device only",
                    padlock: (phone: 120, wide: landscapePhone ? 96 : 112),
                    wordmark: (phone: 184, wide: 184),
                    column: Size.flowColumnWide,
                    title: "Unlock Obsidian",
                    error: inlineError,
                    compact: typing,
                    sideBySide: landscapePhone
                ) { wide, compactLandscape in
                    if deviceFirst {
                        deviceActions(wide: wide)
                    } else {
                        passwordActions(row: typing && (!wide || compactLandscape), compactLandscape: compactLandscape)
                    }
                }
            }
        }
        .onChange(of: inlineError) { _, error in
            guard error != nil else { return }
            usePassword = true
            if typeSize.isAccessibilitySize {
                keyFocused = false
                passwordFocused = false
            } else if model.fieldFailure != nil {
                keyFocused = model.enteringKey
                passwordFocused = !model.enteringKey
            }
        }
        .onChange(of: model.authenticating) { _, authenticating in
            if !authenticating, model.phase == .locked { usePassword = true }
        }
    }

    private var keyScreen: some View {
        FlowScroll(error: inlineError) {
            VStack(spacing: Space.x20) {
                Padlock(size: 48)
                keyForm
            }
            .padding(.horizontal, Space.x24)
            .padding(.top, Space.x48)
            .padding(.bottom, Space.x32)
            .frame(maxWidth: Size.flowColumnWide)
            .frame(maxWidth: .infinity)
        }
        .safeAreaInset(edge: .bottom) {
            ActionBar {
                keyActions
            }
        }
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

    private var passwordField: SecretField {
        var field = SecretField(
            label: "Master password",
            text: $password,
            prompt: "Master password",
            invalid: model.fieldFailure != nil,
            submit: unlock
        )
        #if os(iOS)
        field.nativeFocus = $passwordFocused
        #else
        field.focus = $passwordFocused
        #endif
        return field
    }

    private func passwordActions(row: Bool, compactLandscape: Bool) -> some View {
        VStack(spacing: Space.x16) {
            VStack(alignment: .leading, spacing: Space.x8) {
                if typeSize.isAccessibilitySize {
                    FieldLabel(text: "Master password")
                }
                passwordField
                    .fixedSize(horizontal: false, vertical: true)
                if let inlineError {
                    FieldError(text: inlineError)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("unlock-error")
                }
            }

            if compactLandscape && model.recoveryUnlockReady {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: Space.x8) {
                        unlockAction
                        recoveryAction(inset: Space.x8)
                            .fixedSize()
                    }
                    VStack(spacing: Space.x16) {
                        unlockAction
                        recoveryAction()
                    }
                }
                biometryAction()
            } else if row {
                unlockAction
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 0) {
                        biometryAction(inset: Space.x8)
                            .fixedSize()
                        recoveryAction(inset: Space.x8)
                            .fixedSize()
                    }
                    VStack(spacing: Space.x16) {
                        biometryAction()
                        recoveryAction()
                    }
                }
            } else {
                unlockAction
                biometryAction()
                recoveryAction()
            }
        }
    }

    private var unlockAction: some View {
        Button {
            unlock()
        } label: {
            BusyLabel(text: "Unlock", busyText: "Unlocking", busy: model.busy)
        }
        .buttonStyle(PrimaryButtonStyle(busy: model.busy))
        .disabled(model.busy)
        .accessibilityIdentifier("unlock")
    }

    @ViewBuilder
    private func biometryAction(inset: CGFloat = Space.x16) -> some View {
        if model.biometricUnlockReady, let biometry = model.biometry {
            Button("Unlock with \(biometry.name)") {
                Task { await model.unlockWithBiometrics() }
            }
            .buttonStyle(TextButtonStyle(inset: inset))
            .disabled(model.busy)
            .accessibilityIdentifier("unlock-biometry")
        }
    }

    @ViewBuilder
    private func deviceActions(wide: Bool) -> some View {
        VStack(spacing: Space.x16) {
            if !wide { deviceChoices }
            if let biometry = model.biometry {
                Button {
                    Task { await model.unlockWithBiometrics() }
                } label: {
                    BusyLabel(text: "Unlock with \(biometry.name)", busyText: "Unlocking", busy: model.busy)
                }
                .buttonStyle(PrimaryButtonStyle(icon: .system(biometry.symbol), busy: model.busy))
                .disabled(model.busy)
                .accessibilityIdentifier("unlock-biometry")
            }
            if wide { deviceChoices }
        }
    }

    @ViewBuilder
    private var deviceChoices: some View {
        Button("Use master password") {
            usePassword = true
            Task { passwordFocused = true }
        }
        .buttonStyle(TextButtonStyle())
        .disabled(model.busy)
        .accessibilityIdentifier("use-password")

        recoveryAction()
    }

    @ViewBuilder
    private func recoveryAction(inset: CGFloat = Space.x16) -> some View {
        if model.recoveryUnlockReady {
            Button("Use Recovery Key") {
                model.useRecoveryKey(true)
            }
            .buttonStyle(TextButtonStyle(inset: inset))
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
            usePassword = true
            passwordFocused = true
        }
        .buttonStyle(TextButtonStyle())
        .keyboardShortcut(.cancelAction)
        .disabled(model.busy)
        .accessibilityIdentifier("use-password")
    }

    private func unlock() {
        let password = password
        guard !password.isEmpty else {
            passwordFocused = true
            return
        }
        Task { await model.unlock(password: password) }
    }

    private func unlockWithKey() {
        guard keyReady else { return }
        let key = RecoveryKeyText.symbols(recoveryKey)
        Task { await model.unlock(recoveryKey: key) }
    }
}

private extension Biometry {
    var symbol: String {
        switch self {
        case .faceID: return "faceid"
        case .touchID: return "touchid"
        case .opticID: return "opticid"
        }
    }
}

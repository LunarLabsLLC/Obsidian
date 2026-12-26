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

    private var inlineError: String? {
        model.fieldFailure ?? (model.enteringKey ? nil : model.failure)
    }

    private var keyReady: Bool {
        RecoveryKeyText.symbols(recoveryKey).count == RecoveryKeyText.length && !model.busy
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
                stage
            }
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
    }

    private var stage: some View {
        #if os(iOS)
        Stage(
            tagline: model.linkedServerName ?? "This device only",
            padlock: (phone: 104, wide: landscapePhone ? 96 : 104),
            wordmark: (phone: 168, wide: 168),
            gap: (phone: Space.x20, wide: Space.x20),
            taglineStyle: .support,
            lead: 0.28,
            foot: Space.x4,
            anchored: true,
            wave: (width: 1.56, shift: -0.0392),
            title: "Unlock Obsidian",
            error: inlineError,
            compact: typing,
            sideBySide: landscapePhone
        ) { _, compactLandscape in
            passwordActions(compactLandscape: compactLandscape)
        }
        #else
        Stage(
            tagline: model.linkedServerName ?? "This device only",
            padlock: (phone: 112, wide: 112),
            wordmark: (phone: 184, wide: 184),
            gap: (phone: Space.x20, wide: Space.x20),
            title: "Unlock Obsidian",
            error: inlineError,
            compact: typing
        ) { _, compactLandscape in
            passwordActions(compactLandscape: compactLandscape)
        }
        #endif
    }

    #if os(macOS)
    private let actionGap = Space.x16
    private let linkStyle = TypeStyle.titleSmall
    #else
    private let actionGap = Space.x8
    private let linkStyle = TypeStyle.linkAction
    #endif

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
        } actions: {
            keyActions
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

    private func passwordActions(compactLandscape: Bool) -> some View {
        VStack(spacing: actionGap) {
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
            } else {
                unlockAction
                #if os(macOS)
                VStack(spacing: 0) {
                    biometryAction()
                    recoveryAction()
                }
                .padding(.top, -Space.x4)
                #else
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 0) {
                        biometryAction(inset: Space.x8)
                            .fixedSize()
                        recoveryAction(inset: Space.x8)
                            .fixedSize()
                    }
                    VStack(spacing: Space.x8) {
                        biometryAction()
                        recoveryAction()
                    }
                }
                #endif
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
            Button {
                Task { await model.unlockWithBiometrics() }
            } label: {
                #if os(macOS)
                HStack(spacing: Space.x8) {
                    Icon(.stateBiometric, size: Size.iconRow)
                    Text("Unlock with \(biometry.name)")
                }
                #else
                Text("Use \(biometry.name)")
                #endif
            }
            .buttonStyle(TextButtonStyle(inset: inset, style: linkStyle))
            .disabled(model.busy)
            .accessibilityIdentifier("unlock-biometry")
        }
    }

    @ViewBuilder
    private func recoveryAction(inset: CGFloat = Space.x16) -> some View {
        if model.recoveryUnlockReady {
            Button("Use Recovery Key") {
                model.useRecoveryKey(true)
            }
            .buttonStyle(TextButtonStyle(inset: inset, style: linkStyle))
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

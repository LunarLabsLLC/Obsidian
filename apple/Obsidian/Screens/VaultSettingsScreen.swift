import SwiftUI

struct VaultSettingsScreen: View {
    var sheet = false
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var scenePhase
    @State private var requested: Bool?
    @State private var password = ""
    @State private var failure: String?
    @State private var submitting = false

    private var unlockLabel: String {
        if let biometry = model.biometry {
            return "Unlock with \(biometry.name)"
        }
        return "Biometric unlock"
    }

    var body: some View {
        if sheet {
            NavigationStack {
                content
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Done", action: { dismiss() })
                                .disabled(submitting)
                        }
                    }
            }
            #if os(macOS)
            .frame(minWidth: Size.flowColumnWide, minHeight: Size.flowColumn)
            #else
            .presentationDetents([.medium, .large])
            #endif
            .interactiveDismissDisabled(submitting)
        } else {
            content
        }
    }

    private var content: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.x16) {
                Toggle(isOn: Binding(
                    get: { model.biometricUnlockConfigured },
                    set: { enabled in
                        requested = enabled
                        failure = nil
                    }
                )) {
                    Text(unlockLabel)
                        .textStyle(.body)
                        .foregroundStyle(palette.textPrimary)
                }
                .tint(palette.accent)
                .disabled(requested != nil || model.changingBiometricUnlock
                    || (!model.biometricUnlockConfigured && model.biometry == nil))
                .accessibilityIdentifier("biometric-unlock")

                Text("Your master password still unlocks the vault.")
                    .textStyle(.bodySmall)
                    .foregroundStyle(palette.textSecondary)

                if model.biometry == nil {
                    Text("Biometrics are currently unavailable on this device.")
                        .textStyle(.bodySmall)
                        .foregroundStyle(palette.textSecondary)
                }

                if let requested {
                    confirmation(enabled: requested)
                }

                if let failure {
                    FieldError(text: failure)
                }
            }
            .padding(Space.x24)
            .frame(maxWidth: Size.flowColumnWide)
            .frame(maxWidth: .infinity)
        }
        .background(palette.surface)
        .navigationTitle("Settings")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .overlay {
            if PrivacyCoverRule.covers(phase: model.phase, scene: scenePhase) {
                PrivacyCover()
            }
        }
        .onDisappear(perform: clear)
        .onChange(of: model.generation) { _, _ in clear() }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active { password = "" }
        }
    }

    private func confirmation(enabled: Bool) -> some View {
        VStack(alignment: .leading, spacing: Space.x12) {
            Text(enabled
                ? "Enter your master password to turn it on."
                : "Enter your master password to turn it off.")
                .textStyle(.body)
                .foregroundStyle(palette.textSecondary)
            VStack(alignment: .leading, spacing: Space.x8) {
                FieldLabel(text: "Master password")
                SecretField(label: "Master password", text: $password, invalid: failure != nil, submit: confirm)
                    .disabled(submitting)
            }
            HStack(spacing: Space.x12) {
                Button("Cancel", action: clear)
                    .buttonStyle(TextButtonStyle())
                    .disabled(submitting)
                    .accessibilityIdentifier("cancel-biometric-unlock")
                Button(action: confirm) {
                    BusyLabel(
                        text: enabled ? "Turn on" : "Turn off",
                        busyText: "Confirming",
                        busy: submitting
                    )
                }
                .buttonStyle(PrimaryButtonStyle(busy: submitting))
                .disabled(password.isEmpty || submitting)
                .accessibilityIdentifier("confirm-biometric-unlock")
            }
        }
    }

    private func confirm() {
        guard let requested, !password.isEmpty, !submitting else { return }
        let typed = password
        let era = model.generation
        password = ""
        failure = nil
        submitting = true
        Task {
            let message = await model.changeBiometricUnlock(enabled: requested, password: typed, era: era)
            submitting = false
            guard era == model.generation else { return }
            guard self.requested == requested else {
                if let message { model.show(message, failure: true) }
                return
            }
            if model.biometricUnlockConfigured == requested {
                clear()
            }
            failure = message
        }
    }

    private func clear() {
        requested = nil
        password = ""
        failure = nil
    }
}

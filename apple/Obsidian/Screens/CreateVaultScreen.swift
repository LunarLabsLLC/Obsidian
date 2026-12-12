import ObsidianVault
import SwiftUI

struct CreateVaultScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @State private var password = ""
    @State private var repeated = ""
    @State private var withBiometrics = true

    private var mismatched: Bool {
        !repeated.isEmpty && password != repeated
    }

    private var ready: Bool {
        model.accepts(password) && password == repeated && !model.busy
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.x20) {
                VStack(alignment: .leading, spacing: Space.x4) {
                    Text("Create your vault")
                        .textStyle(.display)
                        .foregroundStyle(palette.textPrimary)
                    Text("Your master password unlocks this vault on this device. It is never sent anywhere.")
                        .textStyle(.body)
                        .foregroundStyle(palette.textSecondary)
                }

                VStack(alignment: .leading, spacing: Space.x4) {
                    FieldLabel(text: "Master password")
                    SecretField(label: "Master password", text: $password)
                    if !password.isEmpty {
                        let strength = model.strength(of: password)
                        Text(Messages.strength(strength))
                            .textStyle(.label)
                            .foregroundStyle(model.accepts(password) ? palette.success : palette.warning)
                            .accessibilityLabel("Password strength: \(Messages.strength(strength))")
                            .accessibilityIdentifier("password-strength")
                        if !model.accepts(password) {
                            Text(Messages.passwordRefused(strength))
                                .textStyle(.bodySmall)
                                .foregroundStyle(palette.textSecondary)
                                .accessibilityIdentifier("password-rule")
                        }
                    }
                    Text(Messages.passwordRule)
                        .textStyle(.bodySmall)
                        .foregroundStyle(palette.textSecondary)
                }

                VStack(alignment: .leading, spacing: Space.x4) {
                    FieldLabel(text: "Repeat master password")
                    SecretField(label: "Repeat master password", text: $repeated) {
                        if ready { create() }
                    }
                    if mismatched {
                        Text("The two passwords are different.")
                            .textStyle(.bodySmall)
                            .foregroundStyle(palette.danger)
                    }
                }

                if let biometry = model.biometry {
                    Toggle("Also unlock with \(biometry.name)", isOn: $withBiometrics)
                        .textStyle(.body)
                        .foregroundStyle(palette.textPrimary)
                        .accessibilityIdentifier("use-biometry")
                }

                Banner(text: "Obsidian shows a Recovery Key next. It is the only way back into this vault if you forget your master password.")

                if let failure = model.failure {
                    Banner(text: failure, failure: true) { model.failure = nil }
                }

                Button {
                    create()
                } label: {
                    if model.busy {
                        ProgressView()
                    } else {
                        Text("Create vault")
                    }
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(!ready)
                .accessibilityIdentifier("create")

                Button("Back") {
                    model.phase = .welcome
                }
                .buttonStyle(QuietButtonStyle())
                .disabled(model.busy)
            }
            .padding(.horizontal, Space.x24)
            .padding(.vertical, Space.x32)
            .frame(maxWidth: Size.flowColumnWide)
            .frame(maxWidth: .infinity)
        }
    }

    private func create() {
        let password = password
        let withBiometrics = withBiometrics && model.biometry != nil
        Task { await model.createVault(password: password, withBiometrics: withBiometrics) }
    }
}

import SwiftUI

struct UnlockScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @State private var password = ""

    var body: some View {
        VStack(spacing: Space.x20) {
            Spacer()
            BrandMark(size: 48)
            VStack(spacing: Space.x4) {
                Text("Unlock Obsidian")
                    .textStyle(.display)
                    .foregroundStyle(palette.textPrimary)
                Text("This device only")
                    .textStyle(.body)
                    .foregroundStyle(palette.textSecondary)
            }

            VStack(alignment: .leading, spacing: Space.x4) {
                FieldLabel(text: "Master password")
                SecretField(label: "Master password", text: $password) {
                    unlock()
                }
                if let failure = model.failure {
                    Text(failure)
                        .textStyle(.bodySmall)
                        .foregroundStyle(palette.danger)
                        .accessibilityIdentifier("unlock-error")
                }
            }

            VStack(spacing: Space.x8) {
                Button {
                    unlock()
                } label: {
                    if model.busy {
                        ProgressView()
                    } else {
                        Text("Unlock")
                    }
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
            }

            Text("This device unlocks without a connection.")
                .textStyle(.bodySmall)
                .foregroundStyle(palette.textSecondary)
            Spacer()
        }
        .padding(.horizontal, Space.x24)
        .padding(.vertical, Space.x32)
        .frame(maxWidth: Size.flowColumn)
        .task {
            if model.biometricUnlockReady {
                await model.unlockWithBiometrics()
            }
        }
    }

    private func unlock() {
        let password = password
        guard !password.isEmpty else { return }
        Task { await model.unlock(password: password) }
    }
}

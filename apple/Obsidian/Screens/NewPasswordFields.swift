import ObsidianVault
import SwiftUI

struct NewPasswordFields: View {
    let label: String
    @Binding var password: String
    @Binding var repeated: String
    let submit: () -> Void
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette

    private var repeatLabel: String {
        "Repeat \(label.lowercased())"
    }

    private var mismatched: Bool {
        !repeated.isEmpty && password != repeated
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.x4) {
            FieldLabel(text: label)
            SecretField(label: label, text: $password)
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
            } else {
                Text(Messages.passwordRule)
                    .textStyle(.bodySmall)
                    .foregroundStyle(palette.textSecondary)
                    .accessibilityIdentifier("password-rule")
            }
        }

        VStack(alignment: .leading, spacing: Space.x4) {
            FieldLabel(text: repeatLabel)
            SecretField(label: repeatLabel, text: $repeated, invalid: mismatched, submit: submit)
            if mismatched {
                FieldError(text: "The two passwords are different.")
            }
        }
    }
}

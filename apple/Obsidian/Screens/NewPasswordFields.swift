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

    static func mismatch(_ password: String, _ repeated: String) -> String? {
        repeated.isEmpty || password == repeated ? nil : "The two passwords are different."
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
            let mismatch = Self.mismatch(password, repeated)
            SecretField(label: repeatLabel, text: $repeated, invalid: mismatch != nil, submit: submit)
            if let mismatch {
                FieldError(text: mismatch)
                    .accessibilityIdentifier("password-mismatch")
            }
        }
    }
}

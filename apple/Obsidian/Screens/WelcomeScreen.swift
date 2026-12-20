import SwiftUI

struct WelcomeScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette

    var body: some View {
        Stage(
            tagline: "Your secrets. Your control.",
            padlock: (phone: 120, wide: 144),
            wordmark: (phone: 184, wide: 208),
            column: Size.flowColumn
        ) { _, _ in
            VStack(spacing: Space.x12) {
                Button("Create a vault") {
                    model.phase = .creating
                }
                .buttonStyle(PrimaryButtonStyle())
                .accessibilityIdentifier("create-vault")

                Text("The vault is created and encrypted on this device. Nothing is sent to a server.")
                    .textStyle(.support)
                    .foregroundStyle(palette.textSecondary)
                    .multilineTextAlignment(.center)
            }
        }
    }
}

import SwiftUI

struct WelcomeScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette

    var body: some View {
        VStack(spacing: Space.x20) {
            Spacer()
            BrandMark(size: 56)
            VStack(spacing: Space.x4) {
                Text("Obsidian")
                    .textStyle(.display)
                    .foregroundStyle(palette.textPrimary)
                Text("Your secrets. Your control.")
                    .textStyle(.bodyLarge)
                    .foregroundStyle(palette.textSecondary)
            }
            Spacer()
            VStack(spacing: Space.x8) {
                Button("Create a vault") {
                    model.phase = .creating
                }
                .buttonStyle(PrimaryButtonStyle())
                .accessibilityIdentifier("create-vault")

                Text("The vault is created and encrypted on this device. Nothing is sent to a server.")
                    .textStyle(.bodySmall)
                    .foregroundStyle(palette.textSecondary)
                    .multilineTextAlignment(.center)
            }
        }
        .padding(.horizontal, Space.x24)
        .padding(.vertical, Space.x32)
        .frame(maxWidth: Size.flowColumn)
    }
}

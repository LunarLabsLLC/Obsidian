import SwiftUI

struct WelcomeScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette

    #if os(macOS)
    private let taglineStyle = TypeStyle.tagline
    private let welcomeGap = (phone: Space.x12, wide: Space.x24)
    #else
    private let taglineStyle = TypeStyle.flowBody
    private let welcomeGap = (phone: Space.x12, wide: Space.x12)
    #endif

    var body: some View {
        Stage(
            tagline: "Your secrets. Your control.",
            padlock: (phone: 120, wide: 144),
            wordmark: (phone: 184, wide: 208),
            gap: welcomeGap,
            taglineStyle: taglineStyle,
            foot: Space.x20
        ) { wide, _ in
            VStack(spacing: wide ? Space.x12 : Space.x16) {
                Button("Create a vault") {
                    model.phase = .creating
                }
                .buttonStyle(PrimaryButtonStyle())
                .accessibilityIdentifier("create-vault")

                #if os(iOS)
                Text("The vault is created and encrypted on this device. Nothing is sent to a server.")
                    .textStyle(.support)
                    .foregroundStyle(palette.textSecondary)
                    .multilineTextAlignment(.center)
                #endif
            }
        }
    }
}

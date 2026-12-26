import SwiftUI
#if os(iOS)
import UIKit
#endif

struct WelcomeScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette

    #if os(macOS)
    private let taglineStyle = TypeStyle.tagline
    private let welcomeGap = (phone: Space.x12, wide: Space.x24)
    private let onPad = false
    private let foot = Space.x20
    #else
    private let taglineStyle = TypeStyle.flowBody
    private let welcomeGap = (phone: Space.x12, wide: Space.x12)
    private var onPad: Bool { UIDevice.current.userInterfaceIdiom == .pad }
    private var foot: CGFloat { onPad ? Space.x16 : Space.x2 }
    @Environment(\.dynamicTypeSize) private var typeSize
    #endif

    var body: some View {
        Stage(
            tagline: "Your secrets. Your control.",
            padlock: (phone: 120, wide: onPad ? 120 : 144),
            wordmark: (phone: 184, wide: onPad ? 184 : 208),
            gap: welcomeGap,
            taglineStyle: taglineStyle,
            foot: foot,
            anchored: onPad
        ) { _, _ in
            #if os(macOS)
            Button("Create a vault") {
                model.phase = .creating
            }
            .buttonStyle(PrimaryButtonStyle())
            .accessibilityIdentifier("create-vault")
            #else
            VStack(spacing: 0) {
                if model.usesMoonstead {
                    moonstead
                } else {
                    selfHosted
                }
                note("Server: \(ServerName.shown(model.server))")
                    .accessibilityIdentifier("server")
                Button("Change Instance URL") { model.changeInstance() }
                    .buttonStyle(TextButtonStyle(style: .titleSmall))
                    .padding(.top, typeSize.isAccessibilitySize ? 0 : -Space.x12)
                    .accessibilityIdentifier("change-instance")
            }
            #endif
        }
    }

    #if os(iOS)
    @ViewBuilder
    private var moonstead: some View {
        Button("Continue with Moonstead") {
            Task { await model.continueWithMoonstead() }
        }
        .buttonStyle(PrimaryButtonStyle(icon: .actionOpen))
        .accessibilityIdentifier("continue-with-moonstead")
        note("Log in or create an account. It opens in your browser.")
            .padding(.top, Space.x12)
            .padding(.bottom, Space.x32)
    }

    @ViewBuilder
    private var selfHosted: some View {
        Button("Create an account") { model.createAccount() }
            .buttonStyle(PrimaryButtonStyle())
            .accessibilityIdentifier("create-account")
        Button("Log in") { model.logIn() }
            .buttonStyle(TextButtonStyle(style: .linkAction))
            .padding(.top, Space.x8)
            .padding(.bottom, Space.x12)
            .accessibilityIdentifier("log-in")
    }

    private func note(_ text: String) -> some View {
        Text(text)
            .textStyle(.support)
            .foregroundStyle(palette.textSecondary)
            .multilineTextAlignment(.center)
    }
    #endif
}

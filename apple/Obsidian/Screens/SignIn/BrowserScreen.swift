#if os(iOS)
import SwiftUI

struct BrowserScreen: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        SignInPage(
            title: "Continue with Moonstead",
            text: "Log in to your Moonstead account in your browser. Obsidian continues by itself when you are done."
        ) {
            Task { await model.cancelBrowser() }
        } content: {
            VStack(spacing: Space.x12) {
                if model.browserFailed {
                    Banner(text: Messages.moonsteadSilent, failure: true, notice: true)
                        .accessibilityIdentifier("sign-in-notice")
                }
                AccountPasswordNotice()
            }
            .padding(.top, Space.x16)
        } action: {
            Button(model.browserFailed ? "Try again" : "Waiting for Moonstead") {
                Task { await model.askMoonstead() }
            }
            .buttonStyle(PrimaryButtonStyle(icon: .actionOpen, keepsIcon: true))
            .disabled(!model.browserFailed)
            .accessibilityIdentifier("ask-moonstead")
        }
    }
}
#endif

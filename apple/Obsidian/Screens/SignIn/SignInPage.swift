#if os(iOS)
import SwiftUI
import UIKit

struct SignInPage<Content: View, Action: View>: View {
    let title: String
    var subtitle: String?
    let text: String
    var back = "Cancel"
    var typing = false
    let close: () -> Void
    @ViewBuilder var content: Content
    @ViewBuilder var action: Action
    @AccessibilityFocusState private var focused: Bool
    @Environment(\.palette) private var palette

    private var onPad: Bool { UIDevice.current.userInterfaceIdiom == .pad }

    var body: some View {
        EditorPage(pushed: !onPad, narrow: onPad, typing: typing) {
            BackLink(title: back, label: back, action: close)
        } content: {
            Text(title)
                .textStyle(.pageTitle)
                .foregroundStyle(palette.textPrimary)
                .accessibilityAddTraits(.isHeader)
                .accessibilityFocused($focused)
            if let subtitle {
                Text(subtitle)
                    .textStyle(.fieldLabel)
                    .foregroundStyle(palette.textSecondary)
                    .padding(.top, Space.x8)
                    .accessibilityIdentifier("sign-in-server")
            }
            SignInText(text)
                .padding(.top, subtitle == nil ? Space.x16 : Space.x8)
            content
        } action: {
            action
        }
        .onAppear { focused = true }
    }
}

struct SignInText: View {
    let text: String
    @Environment(\.palette) private var palette

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .textStyle(.support)
            .foregroundStyle(palette.textSecondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

struct AccountPasswordNotice: View {
    var body: some View {
        Banner(text: "Your Moonstead account password never unlocks your vault.", notice: true)
    }
}
#endif

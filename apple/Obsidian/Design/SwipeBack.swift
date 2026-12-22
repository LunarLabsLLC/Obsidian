#if os(iOS)
import SwiftUI
import UIKit

struct SwipeBack: UIViewControllerRepresentable {
    func makeUIViewController(context _: Context) -> Controller { Controller() }

    func updateUIViewController(_: Controller, context _: Context) {}

    final class Controller: UIViewController, UIGestureRecognizerDelegate {
        override func viewDidAppear(_ animated: Bool) {
            super.viewDidAppear(animated)
            navigationController?.interactivePopGestureRecognizer?.delegate = self
            navigationController?.interactivePopGestureRecognizer?.isEnabled = true
        }

        func gestureRecognizerShouldBegin(_: UIGestureRecognizer) -> Bool {
            guard let navigationController, let top = navigationController.topViewController else { return false }
            return navigationController.viewControllers.count > 1 && !top.navigationItem.hidesBackButton
        }
    }
}

struct BackLink: View {
    let title: String
    let action: () -> Void
    @Environment(\.palette) private var palette

    var body: some View {
        Button(action: action) {
            HStack(spacing: Space.x4) {
                Icon(.chevronLeft)
                Text(title)
                    .textStyle(.backLink)
                    .lineLimit(1)
            }
            .padding(.trailing, Space.x12)
            .frame(minHeight: Size.touch)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .foregroundStyle(palette.link)
        .accessibilityLabel("Back to \(title)")
        .accessibilityIdentifier("back")
    }
}
#endif

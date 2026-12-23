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
#endif

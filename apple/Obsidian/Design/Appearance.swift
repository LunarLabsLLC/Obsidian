#if os(iOS)
import SwiftUI
import UIKit

enum Appearance: String, CaseIterable {
    static let key = "appearance"

    case system, light, dark

    var name: String { rawValue.capitalized }

    var glyph: IconGlyph {
        switch self {
        case .system: .themeSystem
        case .light: .themeLight
        case .dark: .themeDark
        }
    }

    var style: UIUserInterfaceStyle {
        switch self {
        case .system: .unspecified
        case .light: .light
        case .dark: .dark
        }
    }
}

struct WindowAppearance: UIViewRepresentable {
    let appearance: Appearance

    func makeUIView(context _: Context) -> Anchor { Anchor() }

    func updateUIView(_ view: Anchor, context _: Context) { view.appearance = appearance }

    final class Anchor: UIView {
        var appearance = Appearance.system {
            didSet { apply() }
        }

        override func didMoveToWindow() {
            super.didMoveToWindow()
            apply()
        }

        private func apply() {
            guard let window, window.overrideUserInterfaceStyle != appearance.style else { return }
            window.overrideUserInterfaceStyle = appearance.style
        }
    }
}
#endif

import CoreText
import SwiftUI
#if os(iOS)
import UIKit

typealias PlatformFont = UIFont
#else
import AppKit

typealias PlatformFont = NSFont
#endif

enum AppFont {
    static func register() {
        for file in Bundle.main.urls(forResourcesWithExtension: "ttf", subdirectory: nil) ?? [] {
            CTFontManagerRegisterFontsForURL(file as CFURL, .process, nil)
        }
    }
}

extension Font.Weight {
    var bolder: Font.Weight {
        self == .regular ? .semibold : .bold
    }

    fileprivate var face: (inter: String, system: PlatformFont.Weight) {
        switch self {
        case .medium: ("Inter-Medium", .medium)
        case .semibold: ("Inter-SemiBold", .semibold)
        case .bold: ("Inter-Bold", .bold)
        default: ("Inter-Regular", .regular)
        }
    }
}

extension PlatformFont {
    static func app(size: CGFloat, weight: Font.Weight, mono: Bool = false) -> PlatformFont {
        let face = weight.face
        if mono { return monospacedSystemFont(ofSize: size, weight: face.system) }
        return PlatformFont(name: face.inter, size: size) ?? systemFont(ofSize: size, weight: face.system)
    }

    var naturalLine: CGFloat {
        #if os(iOS)
        lineHeight
        #else
        ascender - descender + leading
        #endif
    }
}

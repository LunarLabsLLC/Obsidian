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

    fileprivate var face: (inter: String, axis: Int, system: PlatformFont.Weight) {
        switch self {
        case .medium: ("Inter-Medium", 500, .medium)
        case .semibold: ("Inter-SemiBold", 600, .semibold)
        case .bold: ("Inter-Bold", 700, .bold)
        default: ("Inter-Regular", 400, .regular)
        }
    }
}

extension PlatformFont {
    static func app(size: CGFloat, weight: Font.Weight, mono: Bool = false) -> PlatformFont {
        let face = weight.face
        if mono {
            return separateCharacters(size: size, axis: face.axis)
                ?? monospacedSystemFont(ofSize: size, weight: face.system)
        }
        return PlatformFont(name: face.inter, size: size) ?? systemFont(ofSize: size, weight: face.system)
    }

    private static func separateCharacters(size: CGFloat, axis: Int) -> PlatformFont? {
        guard let font = PlatformFont(name: "JetBrainsMono-Regular", size: size) else { return nil }
        let weightTag = 0x7767_6874
        let joined: [CFString: Any] = [kCTFontOpenTypeFeatureTag: "calt", kCTFontOpenTypeFeatureValue: 0]
        let attributes: [CFString: Any] = [
            kCTFontVariationAttribute: [weightTag: axis],
            kCTFontFeatureSettingsAttribute: [joined],
        ]
        let descriptor = CTFontDescriptorCreateWithAttributes(attributes as CFDictionary)
        return CTFontCreateCopyWithAttributes(font as CTFont, size, nil, descriptor) as PlatformFont
    }

    var naturalLine: CGFloat {
        #if os(iOS)
        lineHeight
        #else
        ascender - descender + leading
        #endif
    }
}

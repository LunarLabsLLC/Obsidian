import SwiftUI
#if os(iOS)
import UIKit
#endif

struct Palette {
    let canvas: Color
    let surface: Color
    let raised: Color
    let overlay: Color
    let inset: Color
    let hover: Color
    let selected: Color
    let textPrimary: Color
    let textSecondary: Color
    let textTertiary: Color
    let textDisabled: Color
    let textOnAccent: Color
    let textOnSuccess: Color
    let link: Color
    let borderSubtle: Color
    let borderDefault: Color
    let borderStrong: Color
    let borderFocus: Color
    let accent: Color
    let accentHover: Color
    let accentPressed: Color
    let cap: Color
    let success: Color
    let warning: Color
    let danger: Color
    let dangerSurface: Color
    let neutralSurface: Color
    let neutralBorder: Color
    let neutralText: Color
    let databaseTile: Color
    let databaseTileText: Color

    static let obsidian = Palette(
        canvas: .hex(0x211B30),
        surface: .hex(0x29233A),
        raised: .hex(0x302940),
        overlay: .hex(0x403652),
        inset: .hex(0x211B30),
        hover: .hex(0x302940),
        selected: .hex(0x49336E),
        textPrimary: .hex(0xFAF9FC),
        textSecondary: .hex(0xC1BBD1),
        textTertiary: .hex(0xC1BBD1),
        textDisabled: .hex(0xC1BBD1),
        textOnAccent: .hex(0xFFFFFF),
        textOnSuccess: .hex(0x211B30),
        link: .hex(0xD2B9FF),
        borderSubtle: .hex(0x463D59),
        borderDefault: .hex(0x463D59),
        borderStrong: .hex(0xA099B4),
        borderFocus: .hex(0xB38BFF),
        accent: .hex(0x8B55EB),
        accentHover: .hex(0x7340CB),
        accentPressed: .hex(0x5426A0),
        cap: .hex(0x6330B5),
        success: .hex(0x82F9D9),
        warning: .hex(0xFFE07C),
        danger: .hex(0xFF906B),
        dangerSurface: .hex(0x211B30),
        neutralSurface: .hex(0x373642),
        neutralBorder: .hex(0x463D59),
        neutralText: .hex(0xD6D2E9),
        databaseTile: .hex(0x1E3456),
        databaseTileText: .hex(0xADCCFF)
    )

    static let snow = Palette(
        canvas: .hex(0xF6F5F8),
        surface: .hex(0xFFFFFF),
        raised: .hex(0xFAF8FF),
        overlay: .hex(0xFFFFFF),
        inset: .hex(0xF6F5F8),
        hover: .hex(0xF6F5F8),
        selected: .hex(0xF1E9FF),
        textPrimary: .hex(0x17151D),
        textSecondary: .hex(0x63606E),
        textTertiary: .hex(0x63606E),
        textDisabled: .hex(0x63606E),
        textOnAccent: .hex(0xFFFFFF),
        textOnSuccess: .hex(0xFFFFFF),
        link: .hex(0x5520A6),
        borderSubtle: .hex(0xE9E7ED),
        borderDefault: .hex(0xE9E7ED),
        borderStrong: .hex(0x817B89),
        borderFocus: .hex(0x6A30C4),
        accent: .hex(0x5B24B0),
        accentHover: .hex(0x4F1D9D),
        accentPressed: .hex(0x34106C),
        cap: .hex(0x34106C),
        success: .hex(0x04796B),
        warning: .hex(0x8A5200),
        danger: .hex(0x952204),
        dangerSurface: .hex(0xF6F5F8),
        neutralSurface: .hex(0xEFEDF4),
        neutralBorder: .hex(0xE9E7ED),
        neutralText: .hex(0x4F4B5C),
        databaseTile: .hex(0xDCE9FF),
        databaseTileText: .hex(0x244787)
    )

    static func of(_ scheme: ColorScheme) -> Palette {
        scheme == .dark ? .obsidian : .snow
    }
}

extension Color {
    static func hex(_ value: UInt32) -> Color {
        Color(
            .sRGB,
            red: Double((value >> 16) & 0xFF) / 255,
            green: Double((value >> 8) & 0xFF) / 255,
            blue: Double(value & 0xFF) / 255,
            opacity: 1
        )
    }
}

private struct PaletteKey: EnvironmentKey {
    static let defaultValue = Palette.obsidian
}

extension EnvironmentValues {
    var palette: Palette {
        get { self[PaletteKey.self] }
        set { self[PaletteKey.self] = newValue }
    }
}

enum Space {
    static let x2: CGFloat = 2
    static let x4: CGFloat = 4
    static let x8: CGFloat = 8
    static let x12: CGFloat = 12
    static let x16: CGFloat = 16
    static let x20: CGFloat = 20
    static let x24: CGFloat = 24
    static let x32: CGFloat = 32
    static let x40: CGFloat = 40
    static let x48: CGFloat = 48
}

enum Radius {
    static let sm: CGFloat = 4
    static let md: CGFloat = 6
    static let lg: CGFloat = 8
    static let xl: CGFloat = 12
    static let field: CGFloat = 14
    static let key: CGFloat = 16
    static let window: CGFloat = 10
    #if os(macOS)
    static let search: CGFloat = 12
    #else
    static let search: CGFloat = 16
    #endif
}

enum Size {
    static let touch: CGFloat = 44
    static let row: CGFloat = 60
    static let key: CGFloat = 52
    static let field: CGFloat = 52
    static let tallField: CGFloat = 56
    static let thumb: CGFloat = 20
    static let cap: CGFloat = 60
    static let focusRing: CGFloat = 3
    static let focusOutset: CGFloat = 5
    static let meterBar: CGFloat = 6
    static let iconBold: CGFloat = 0.25
    static let iconSm: CGFloat = 14
    static let iconError: CGFloat = 16
    static let iconRow: CGFloat = 18
    static let icon: CGFloat = 20
    static let iconCopy: CGFloat = 22
    static let iconLg: CGFloat = 24
    static let compactKey: CGFloat = 44
    static let compactCap: CGFloat = 48
    static let flowColumn: CGFloat = 360
    static let flowColumnWide: CGFloat = 440
    static let detailColumn: CGFloat = 608
    static let settingsColumn: CGFloat = 656
    static let settingsRow: CGFloat = 56
    static let sidebarRail: CGFloat = 56
    static let sidebarColumn: CGFloat = 248
    static let windowBar: CGFloat = 38
    #if os(macOS)
    static let stageTop: CGFloat = 16
    static let listButton: CGFloat = 36
    static let itemRow: CGFloat = 60
    static let fieldRow: CGFloat = 88
    static let tileRow: CGFloat = 40
    static let tileHead: CGFloat = 76
    static let rowInset: CGFloat = 32
    static let searchBar: CGFloat = 44
    static let searchCap: CGFloat = 56
    static let tileGap: CGFloat = 20
    #else
    static let stageTop: CGFloat = 100
    static let listButton: CGFloat = 44
    static let itemRow: CGFloat = 71
    static let fieldRow: CGFloat = 80
    static let tileRow: CGFloat = 44
    static let tileHead: CGFloat = 64
    static let rowInset: CGFloat = 20
    static let searchBar: CGFloat = 48
    static let searchCap: CGFloat = 60
    static let tileGap: CGFloat = 16
    static let barPadlock: CGFloat = 36.4
    #endif

    #if os(iOS)
    @MainActor
    static var barBottom: CGFloat {
        let window = UIApplication.shared.connectedScenes.compactMap { ($0 as? UIWindowScene)?.keyWindow }.first
        let indicator = window?.safeAreaInsets.bottom ?? 0
        if indicator >= 30 { return Space.x2 }
        return indicator > 0 ? Space.x8 : Space.x12
    }

    @MainActor
    static var actionBar: CGFloat { 1 + Space.x16 + key + barBottom }
    #endif

    static func listColumn(in width: CGFloat, dragged: CGFloat? = nil) -> CGFloat {
        #if os(macOS)
        min(420, max(300, dragged ?? min(416, width * 0.35)))
        #else
        min(399, max(320, width * 0.45))
        #endif
    }

    static func detailGutter(in width: CGFloat) -> CGFloat {
        min(72, max(Space.x24, width * 0.093))
    }
}

enum Motion {
    static let fast = 0.12
    static let base = 0.18
    static let copied = Duration.milliseconds(1600)
    static let standard = Animation.timingCurve(0.2, 0, 0, 1, duration: base)
    static let reduced = Animation.linear(duration: fast)
}

enum TypeStyle: CaseIterable {
    case caption, label, bodySmall, body, bodyLarge, titleSmall, title, heading, display, secret, fileName
    case stepTitle, flowBody, action, quietAction, fieldLabel, support, receiptTitle, keyText, lastFour
    case tagline, linkAction, listTitle, listOrder, rowTitle, rowDetail, itemTitle, itemPlace, valueLabel, value
    case dots, generatedDots, note, pageTitle, sectionTitle, backLink, windowTitle, settingTitle

    var spec: (size: CGFloat, weight: Font.Weight, tracking: CGFloat, mono: Bool, relative: Font.TextStyle) {
        switch self {
        case .caption: return (11, .medium, -0.02, false, .caption)
        case .label: return (12, .medium, -0.02, false, .caption)
        case .bodySmall: return (13, .regular, -0.018, false, .footnote)
        case .body: return (14, .regular, -0.017, false, .subheadline)
        case .bodyLarge: return (16, .regular, -0.015, false, .body)
        case .titleSmall: return (14, .semibold, -0.017, false, .subheadline)
        case .title: return (16, .semibold, -0.015, false, .body)
        case .heading: return (20, .semibold, -0.01, false, .title3)
        case .display: return (28, .semibold, -0.014, false, .largeTitle)
        case .secret, .fileName: return (14, .regular, 0, true, .subheadline)
        case .stepTitle: return (28, .bold, -0.021, false, .title)
        case .flowBody: return (16, .regular, -0.015, false, .body)
        case .action: return (17, .semibold, -0.02, false, .body)
        case .quietAction: return (15, .medium, -0.016, false, .subheadline)
        case .fieldLabel: return (14, .medium, -0.017, false, .subheadline)
        case .support: return (14, .regular, -0.017, false, .subheadline)
        case .receiptTitle: return (17, .bold, -0.014, false, .body)
        case .generatedDots: return (16, .medium, 0.094, true, .body)
        case .keyText: return (15, .medium, 0, true, .subheadline)
        case .lastFour: return (28, .semibold, 0.393, true, .title)
        case .tagline: return (18, .regular, -0.013, false, .body)
        case .linkAction: return (16, .semibold, -0.015, false, .body)
        case .listOrder: return (16, .semibold, -0.02, false, .body)
        case .value: return (17, .medium, -0.014, false, .body)
        case .pageTitle: return (26, .bold, -0.045, false, .title)
        case .sectionTitle: return (20, .bold, -0.04, false, .title3)
        case .settingTitle: return (16, .medium, -0.015, false, .body)
        case .windowTitle: return (13, .medium, -0.018, false, .footnote)
        #if os(macOS)
        case .listTitle: return (26, .semibold, -0.03, false, .title)
        case .rowTitle: return (15, .semibold, -0.016, false, .subheadline)
        case .rowDetail: return (14, .regular, -0.017, false, .subheadline)
        case .itemTitle: return (36, .semibold, -0.04, false, .largeTitle)
        case .itemPlace: return (15, .medium, -0.016, false, .subheadline)
        case .valueLabel: return (14, .regular, -0.017, false, .subheadline)
        case .note: return (16, .medium, -0.015, false, .body)
        case .dots: return (17, .medium, 0.118, false, .body)
        case .backLink: return (15, .medium, -0.016, false, .subheadline)
        #else
        case .listTitle: return (32, .bold, -0.05, false, .largeTitle)
        case .rowTitle: return (17, .semibold, -0.014, false, .body)
        case .rowDetail: return (15, .regular, -0.016, false, .subheadline)
        case .itemTitle: return (28, .bold, -0.05, false, .title)
        case .itemPlace: return (14, .medium, -0.017, false, .subheadline)
        case .valueLabel: return (14, .medium, -0.017, false, .subheadline)
        case .note: return (16, .regular, -0.015, false, .body)
        case .dots: return (17.6, .medium, 0.114, false, .body)
        case .backLink: return (17, .medium, -0.014, false, .body)
        #endif
        }
    }

    var line: CGFloat? {
        switch self {
        case .stepTitle: return 34
        case .flowBody, .action, .receiptTitle, .keyText, .note: return 24
        case .quietAction, .fieldLabel, .support: return 20
        case .lastFour: return 36
        case .tagline: return 27
        default: return nil
        }
    }
}

extension TypeStyle {
    func font(size: CGFloat, weight: Font.Weight? = nil, bold: Bool = false) -> PlatformFont {
        let weight = weight ?? spec.weight
        if self == .fileName { return .monospacedSystemFont(ofSize: size, weight: bold ? .semibold : .regular) }
        return PlatformFont.app(size: size, weight: bold ? weight.bolder : weight, mono: spec.mono)
    }
}

private struct Typography: ViewModifier {
    private let style: TypeStyle
    private let weight: Font.Weight?
    @ScaledMetric private var size: CGFloat
    @ScaledMetric private var line: CGFloat
    @Environment(\.legibilityWeight) private var legibility

    init(style: TypeStyle, weight: Font.Weight?) {
        self.style = style
        self.weight = weight
        _size = ScaledMetric(wrappedValue: style.spec.size, relativeTo: style.spec.relative)
        _line = ScaledMetric(wrappedValue: style.line ?? 0, relativeTo: style.spec.relative)
    }

    func body(content: Content) -> some View {
        let font = style.font(size: size, weight: weight, bold: legibility == .bold)
        return content
            .font(Font(font as CTFont))
            .tracking(style.spec.tracking * size)
            .lineSpacing(style.line == nil ? 0 : max(0, line - font.naturalLine))
    }
}

extension View {
    func textStyle(_ style: TypeStyle, weight: Font.Weight? = nil) -> some View {
        modifier(Typography(style: style, weight: weight))
    }
}

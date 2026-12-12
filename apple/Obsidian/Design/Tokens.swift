import SwiftUI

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
    let borderSubtle: Color
    let borderDefault: Color
    let borderStrong: Color
    let borderFocus: Color
    let accent: Color
    let accentPressed: Color
    let success: Color
    let warning: Color
    let danger: Color
    let dangerSurface: Color
    let neutralSurface: Color
    let neutralBorder: Color

    static let obsidian = Palette(
        canvas: .hex(0x0D0E10),
        surface: .hex(0x141518),
        raised: .hex(0x1B1D21),
        overlay: .hex(0x212328),
        inset: .hex(0x060607),
        hover: .hex(0x1B1D21),
        selected: .hex(0x292C32),
        textPrimary: .hex(0xEDECE8),
        textSecondary: .hex(0xAEB2B9),
        textTertiary: .hex(0x959AA2),
        textDisabled: .hex(0x5F636B),
        textOnAccent: .hex(0x0D0E10),
        borderSubtle: .hex(0x212328),
        borderDefault: .hex(0x33363D),
        borderStrong: .hex(0x7A7E86),
        borderFocus: .hex(0x86BAFE),
        accent: .hex(0xEDECE8),
        accentPressed: .hex(0xD6D4CD),
        success: .hex(0x78D694),
        warning: .hex(0xF9BF60),
        danger: .hex(0xEE867B),
        dangerSurface: .hex(0x2B1310),
        neutralSurface: .hex(0x1B1D21),
        neutralBorder: .hex(0x33363D)
    )

    static let snow = Palette(
        canvas: .hex(0xF7F8F9),
        surface: .hex(0xFFFFFF),
        raised: .hex(0xFFFFFF),
        overlay: .hex(0xFFFFFF),
        inset: .hex(0xEFF0F2),
        hover: .hex(0xEFF0F2),
        selected: .hex(0xE3E5E8),
        textPrimary: .hex(0x0D0E10),
        textSecondary: .hex(0x4D5159),
        textTertiary: .hex(0x5F636B),
        textDisabled: .hex(0xAEB2B9),
        textOnAccent: .hex(0xFFFFFF),
        borderSubtle: .hex(0xE3E5E8),
        borderDefault: .hex(0xD2D5DA),
        borderStrong: .hex(0x7A7E86),
        borderFocus: .hex(0x0E5CAF),
        accent: .hex(0x0D0E10),
        accentPressed: .hex(0x000000),
        success: .hex(0x025D2D),
        warning: .hex(0x745004),
        danger: .hex(0x6C1614),
        dangerSurface: .hex(0xFFEDEB),
        neutralSurface: .hex(0xEFF0F2),
        neutralBorder: .hex(0xD2D5DA)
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
}

enum Size {
    static let touch: CGFloat = 44
    static let control: CGFloat = 40
    static let row: CGFloat = 60
    static let fieldRow: CGFloat = 60
    static let iconSm: CGFloat = 14
    static let icon: CGFloat = 20
    static let iconLg: CGFloat = 24
    static let tile: CGFloat = 28
    static let tileRow: CGFloat = 40
    static let tileHead: CGFloat = 56
    static let flowColumn: CGFloat = 360
    static let flowColumnWide: CGFloat = 440
    static let detailColumn: CGFloat = 720
    #if os(macOS)
    static let listColumn: CGFloat = 360
    #else
    static let listColumn: CGFloat = 380
    #endif
}

enum Motion {
    static let fast = 0.12
    static let base = 0.18
    static let standard = Animation.timingCurve(0.2, 0, 0, 1, duration: base)
    static let reduced = Animation.linear(duration: fast)
}

enum TypeStyle {
    case caption, label, bodySmall, body, bodyLarge, titleSmall, title, heading, display, secret

    var spec: (size: CGFloat, weight: Font.Weight, tracking: CGFloat, mono: Bool, relative: Font.TextStyle) {
        switch self {
        case .caption: return (11, .medium, 0.1, false, .caption)
        case .label: return (12, .medium, 0, false, .caption)
        case .bodySmall: return (13, .regular, 0, false, .footnote)
        case .body: return (14, .regular, 0, false, .subheadline)
        case .bodyLarge: return (16, .regular, 0, false, .body)
        case .titleSmall: return (14, .semibold, 0, false, .subheadline)
        case .title: return (16, .semibold, 0, false, .body)
        case .heading: return (20, .semibold, -0.2, false, .title3)
        case .display: return (28, .semibold, -0.4, false, .largeTitle)
        case .secret: return (14, .regular, 0, true, .subheadline)
        }
    }
}

private struct Typography: ViewModifier {
    private let style: TypeStyle
    @ScaledMetric private var size: CGFloat

    init(style: TypeStyle) {
        self.style = style
        _size = ScaledMetric(wrappedValue: style.spec.size, relativeTo: style.spec.relative)
    }

    func body(content: Content) -> some View {
        let spec = style.spec
        return content
            .font(.system(size: size, weight: spec.weight, design: spec.mono ? .monospaced : .default))
            .tracking(spec.tracking)
    }
}

extension View {
    func textStyle(_ style: TypeStyle) -> some View {
        modifier(Typography(style: style))
    }
}

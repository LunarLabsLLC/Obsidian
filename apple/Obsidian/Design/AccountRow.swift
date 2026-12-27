import SwiftUI

struct AccountRow: View {
    let name: String
    @Environment(\.palette) private var palette

    static func initials(of name: String) -> String {
        let letters = name.prefix { $0 != "@" }
            .split { ".-_".contains($0) || $0.isWhitespace }
            .prefix(2)
            .compactMap(\.first)
        return letters.isEmpty ? "?" : String(letters).uppercased()
    }

    #if os(macOS)
    private let sizes = (gap: Space.x12, height: CGFloat(37))
    private var tone: (back: Color, ink: Color) { (palette.selected, palette.textPrimary) }
    #else
    private let sizes = (gap: Space.x16, height: CGFloat(42))
    private let tone = (back: Color.hex(0xE5DFFC), ink: Color.hex(0x473584))
    #endif

    var body: some View {
        HStack(spacing: sizes.gap) {
            Text(Self.initials(of: name))
                .font(Font(PlatformFont.app(size: 13, weight: .bold) as CTFont))
                .tracking(-0.018 * 13)
                .foregroundStyle(tone.ink)
                .frame(width: 36, height: 36)
                .background(tone.back, in: .circle)
            Text(name)
                #if os(macOS)
                .textStyle(.bodySmall, weight: .semibold)
                #else
                .textStyle(.bodyLarge)
                #endif
                .foregroundStyle(palette.textPrimary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, minHeight: sizes.height, alignment: .leading)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Account: \(name)")
        .accessibilityIdentifier("account-name")
    }
}

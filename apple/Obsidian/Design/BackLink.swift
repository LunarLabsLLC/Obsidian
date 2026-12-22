import SwiftUI

struct BackLink: View {
    let title: String
    var label: String?
    var identifier = "back"
    let action: () -> Void
    @Environment(\.palette) private var palette

    #if os(macOS)
    private let gap = Space.x8
    #else
    private let gap = Space.x4
    #endif

    var body: some View {
        Button(action: action) {
            HStack(spacing: gap) {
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
        .accessibilityLabel(label ?? "Back to \(title)")
        .accessibilityIdentifier(identifier)
    }
}

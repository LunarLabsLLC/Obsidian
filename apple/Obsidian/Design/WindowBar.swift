#if os(macOS)
import SwiftUI

struct WindowBar: View {
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(spacing: Space.x8) {
            Padlock(size: Size.iconError)
            Text("Obsidian")
                .textStyle(.windowTitle)
                .foregroundStyle(palette.textSecondary)
        }
        .frame(maxWidth: .infinity)
        .frame(height: Size.windowBar)
        .background(palette.canvas)
        .overlay(alignment: .bottom) { Hairline() }
        .contentShape(.rect)
        .gesture(WindowDragGesture())
        .accessibilityHidden(true)
    }
}
#endif

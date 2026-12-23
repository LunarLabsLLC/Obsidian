#if os(iOS)
import SwiftUI

struct AppearanceScreen: View {
    @AppStorage(Appearance.key) private var appearance = Appearance.system
    @Environment(\.dismiss) private var dismiss
    @Environment(\.palette) private var palette

    var body: some View {
        SettingsPage(title: "Appearance", back: "Settings", close: { dismiss() }) {
            VStack(spacing: 0) {
                ForEach(Appearance.allCases, id: \.self) { choice in
                    row(choice)
                    if choice != Appearance.allCases.last { Hairline() }
                }
            }
            .padding(.top, Space.x24)
        }
        .background { SwipeBack() }
    }

    private func row(_ choice: Appearance) -> some View {
        Button {
            appearance = choice
        } label: {
            SettingRow(glyph: choice.glyph, title: choice.name) {
                if choice == appearance {
                    Icon(.actionConfirm)
                        .foregroundStyle(palette.textSecondary)
                        .padding(.trailing, Space.x4)
                }
            }
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(choice == appearance ? .isSelected : [])
        .accessibilityIdentifier("appearance-\(choice.rawValue)")
    }
}
#endif

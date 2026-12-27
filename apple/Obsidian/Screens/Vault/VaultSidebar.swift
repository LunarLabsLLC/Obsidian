#if os(macOS)
import ObsidianVault
import SwiftUI

struct VaultSidebar: View {
    let mode: VaultSidebarMode
    let showingSettings: Bool
    let toggle: () -> Void
    let select: (String?) -> Void
    let settings: () -> Void
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @AccessibilityFocusState private var spoken: VaultScope?
    @FocusState private var focused: VaultScope?

    private var rail: Bool { mode == .rail }
    private var inset: CGFloat { rail ? (Size.sidebarRail - Size.touch) / 2 : Space.x16 }

    var body: some View {
        VStack(spacing: 0) {
            brand
            ScrollView {
                VStack(spacing: 0) {
                    scopeRow(.all, glyph: .navAllItems)
                    if rail {
                        Hairline().padding(.vertical, Space.x8)
                    } else {
                        Text("Vaults")
                            .textStyle(.support)
                            .foregroundStyle(palette.textSecondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, Space.x12)
                            .padding(.top, Space.x24)
                            .padding(.bottom, Space.x8)
                            .accessibilityAddTraits(.isHeader)
                    }
                    ForEach(model.vaults) { vault in
                        scopeRow(VaultScope(id: vault.id, name: vault.name), glyph: model.glyph(for: vault.id))
                    }
                }
                .padding(.horizontal, inset)
            }
            .scrollBounceBehavior(.basedOnSize)
            VStack(spacing: 0) {
                row("Settings", glyph: .actionSettings, selected: showingSettings, action: settings)
                    .accessibilityIdentifier("vault-settings")
                row("Lock vault", glyph: .actionLock) { model.lock() }
                    .accessibilityIdentifier("lock")
                if rail {
                    row("Expand vault sidebar", glyph: .chevronRight, action: toggle)
                        .accessibilityIdentifier("toggle-vault-sidebar")
                } else if let name = model.accountName {
                    Hairline()
                        .padding(.vertical, Space.x8)
                    AccountRow(name: name)
                        .padding(.top, Space.x4)
                        .padding(.horizontal, Space.x4)
                }
            }
            .padding(.horizontal, inset)
            .padding(.vertical, Space.x16)
        }
        .background(palette.canvas)
        .overlay(alignment: .trailing) {
            if mode != .expanded {
                Rectangle().fill(palette.borderDefault).frame(width: 1)
            }
        }
        .onAppear {
            guard mode == .drawer else { return }
            let scope = model.scope(for: model.selectedVaultId)
            focused = scope
            spoken = scope
        }
    }

    @ViewBuilder
    private var brand: some View {
        if rail {
            Padlock(size: Space.x24 + Space.x4)
                .padding(.vertical, Space.x20)
        } else {
            HStack(spacing: Space.x8) {
                Padlock(size: Space.x24 + Space.x4 + Space.x2)
                Wordmark(width: 101)
                Spacer(minLength: 0)
                if mode == .drawer {
                    Button(action: toggle) { Icon(.actionClose) }
                        .buttonStyle(IconButtonStyle(size: Size.listButton))
                        .padding(.vertical, -Space.x4)
                        .accessibilityLabel("Close vault switcher")
                        .accessibilityIdentifier("toggle-vault-sidebar")
                }
            }
            .padding(.leading, Space.x24)
            .padding(.trailing, Space.x16)
            .padding(.top, Space.x24 + Space.x4)
            .padding(.bottom, Space.x24 + Space.x2)
        }
    }

    private func scopeRow(_ scope: VaultScope, glyph: IconGlyph) -> some View {
        row(scope.name, glyph: glyph, selected: !showingSettings && model.selectedVaultId == scope.id) {
            select(scope.id)
        }
        .accessibilityIdentifier(scope.id.map { "vault-scope-\($0)" } ?? "vault-all-items")
        .focused($focused, equals: scope)
        .accessibilityFocused($spoken, equals: scope)
    }

    private func row(
        _ name: String, glyph: IconGlyph, selected: Bool = false, action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            SidebarLabel(name: name, glyph: glyph, selected: selected, rail: rail)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(name)
        .accessibilityAddTraits(selected ? .isSelected : [])
        .help(name)
    }
}

private struct SidebarLabel: View {
    let name: String
    let glyph: IconGlyph
    let selected: Bool
    let rail: Bool
    @State private var hovering = false
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(spacing: Space.x12) {
            Icon(glyph)
                .foregroundStyle(selected ? palette.link : palette.textSecondary)
            if !rail {
                Text(name)
                    .textStyle(.quietAction)
                    .foregroundStyle(palette.textPrimary)
                    .lineLimit(2)
                    .multilineTextAlignment(.leading)
            }
        }
        .padding(.horizontal, Space.x12)
        .frame(maxWidth: .infinity, minHeight: Size.touch, alignment: rail ? .center : .leading)
        .background(selected ? palette.surface : hovering ? palette.hover : .clear, in: .rect(cornerRadius: Radius.xl))
        .contentShape(.rect)
        .onHover { hovering = $0 }
    }
}
#endif

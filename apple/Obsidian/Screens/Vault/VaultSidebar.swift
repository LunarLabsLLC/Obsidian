import ObsidianVault
import SwiftUI

struct VaultSidebar: View {
    let mode: VaultSidebarMode
    let toggle: () -> Void
    let select: (String?) -> Void
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var enabled
    @AccessibilityFocusState private var spoken: VaultScope?
    @FocusState private var focused: VaultScope?
    @State private var hovered: VaultScope?

    private var rail: Bool { mode == .rail }
    private var toggleLabel: String {
        switch mode {
        case .drawer: "Close vault switcher"
        case .rail: "Expand vault sidebar"
        default: "Collapse vault sidebar"
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(spacing: Space.x2) {
                    row(.all)
                    if rail {
                        Divider().padding(.vertical, Space.x8)
                    } else {
                        Text("Vaults")
                            .textStyle(.caption)
                            .foregroundStyle(palette.textTertiary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, Space.x8)
                            .padding(.top, Space.x16)
                            .padding(.bottom, Space.x8)
                            .accessibilityAddTraits(.isHeader)
                    }
                    ForEach(model.vaults) { vault in
                        row(VaultScope(id: vault.id, name: vault.name))
                    }
                }
                .padding(.horizontal, rail ? (Size.sidebarRail - Size.touch) / 2 : Space.x8)
                #if os(iOS)
                .padding(.top, Space.x24)
                #else
                .padding(.top, Space.x12)
                #endif
                .padding(.bottom, Space.x8)
            }
            Divider()
            Button(action: toggle) {
                if mode == .drawer {
                    Image(systemName: "xmark")
                } else {
                    Icon(rail ? .chevronRight : .chevronLeft)
                }
            }
            .buttonStyle(IconButtonStyle(size: Space.x48))
            .accessibilityLabel(toggleLabel)
            .accessibilityIdentifier("toggle-vault-sidebar")
            .help(toggleLabel)
            .padding(Space.x2)
            .frame(maxWidth: .infinity, alignment: rail ? .center : .trailing)
        }
        .background(palette.canvas)
        .overlay(alignment: .trailing) {
            Rectangle().fill(palette.borderDefault).frame(width: 1)
        }
        .onChange(of: enabled, initial: true) { wasEnabled, isEnabled in
            if mode == .drawer || (!wasEnabled && isEnabled) {
                let scope = model.scope(for: model.selectedVaultId)
                focused = scope
                spoken = scope
            }
        }
    }

    private func row(_ scope: VaultScope) -> some View {
        let selected = model.selectedVaultId == scope.id
        return Button {
            select(scope.id)
        } label: {
            HStack(spacing: Space.x8) {
                if let id = scope.id {
                    ToneTile(title: scope.name, key: id, size: Size.iconLg)
                } else {
                    Image(systemName: "square.grid.2x2")
                        .frame(width: Size.iconLg, height: Size.iconLg)
                }
                if !rail {
                    Text(scope.name)
                        #if os(iOS)
                        .textStyle(.bodyLarge)
                        #else
                        .textStyle(.body)
                        #endif
                        .fontWeight(selected ? .medium : .regular)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)
                }
            }
            .padding(.horizontal, Space.x8)
            .padding(.vertical, Space.x4)
            .frame(maxWidth: .infinity, minHeight: Size.touch, alignment: rail ? .center : .leading)
            .foregroundStyle(selected ? palette.textPrimary : palette.textSecondary)
            .background(selected ? palette.selected : hovered == scope ? palette.hover : .clear)
            .overlay(alignment: .leading) {
                if selected { palette.accent.frame(width: Space.x2) }
            }
            .clipShape(.rect(cornerRadius: Radius.sm))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .onHover { inside in
            if inside { hovered = scope } else if hovered == scope { hovered = nil }
        }
        .accessibilityLabel(scope.name)
        .accessibilityAddTraits(selected ? .isSelected : [])
        .accessibilityIdentifier(scope.id.map { "vault-scope-\($0)" } ?? "vault-all-items")
        .help(scope.name)
        .focused($focused, equals: scope)
        .accessibilityFocused($spoken, equals: scope)
    }
}

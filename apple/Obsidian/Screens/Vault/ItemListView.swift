import ObsidianVault
import SwiftUI

private extension ItemSummary {
    var rowID: [String] { [vaultId, itemId] }
    var account: String { subtitle.isEmpty ? title : "\(title), \(subtitle)" }
}

struct ItemListView: View {
    let pushes: Bool
    @Binding var showingSettings: Bool
    @Binding var arrangement: ItemArrangement
    let searchFocused: FocusState<Bool>.Binding
    #if os(macOS)
    var opener: DrawerButton?
    #endif
    let select: (String?) -> Void
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var scenePhase
    #if os(iOS)
    @Environment(\.verticalSizeClass) private var verticalSizeClass
    @Environment(\.dynamicTypeSize) private var typeSize
    #endif

    private var scopeName: String { model.scope(for: model.selectedVaultId).name }

    private var headerScrolls: Bool {
        #if os(iOS)
        verticalSizeClass == .compact || typeSize.isAccessibilitySize
        #else
        false
        #endif
    }

    var body: some View {
        VStack(spacing: 0) {
            #if os(macOS)
            search
                .padding(.horizontal, Space.x24)
                .padding(.top, Space.x20 + Space.x2)
                .background { searchShortcuts }
            #endif
            if !headerScrolls { header }
            ScrollView {
                if headerScrolls { header }
                rows
            }
            #if os(iOS)
            .scrollDismissesKeyboard(.immediately)
            #endif
        }
        .background(palette.surface)
        #if os(iOS)
        .modifier(ToastLayer(
            active: pushes && model.editing == nil && model.selected == nil && !showingSettings, gap: Space.x8
        ))
        .safeAreaInset(edge: .bottom, spacing: 0) {
            search
                .padding(.horizontal, Space.x20)
                .padding(.top, Space.x16)
                .padding(.bottom, searchFocused.wrappedValue ? Space.x12 : Size.barBottom)
                .background(palette.surface)
                .overlay(alignment: .top) { Hairline() }
        }
        #endif
    }

    private var search: some View {
        SearchAdd(
            query: $model.query,
            focus: searchFocused,
            prompt: model.selectedVaultId == nil ? "Search all items" : "Search \(scopeName)"
        ) { model.leaveEditor { model.newLogin() } }
    }

    #if os(macOS)
    private var searchShortcuts: some View {
        Group {
            Button("Search") { searchFocused.wrappedValue = true }
                .keyboardShortcut("/", modifiers: [])
            Button("Search") { searchFocused.wrappedValue = true }
                .keyboardShortcut("f")
        }
        .opacity(0)
        .accessibilityHidden(true)
        .disabled(searchFocused.wrappedValue || model.editing != nil)
    }

    private var header: some View {
        HStack(spacing: 0) {
            if let opener { opener }
            scopeMenu
            Spacer(minLength: Space.x8)
            filterMenu
            sortMenu
        }
        .frame(minHeight: Size.listButton)
        .padding(.leading, opener == nil ? Space.x24 + Space.x4 : Space.x16)
        .padding(.trailing, Space.x20)
        .padding(.top, Space.x24 + Space.x2)
        .padding(.bottom, Space.x20)
    }
    #else
    private var header: some View {
        VStack(spacing: Space.x8 + Space.x2) {
            HStack(spacing: Space.x8) {
                scopeMenu
                Spacer(minLength: 0)
                Button {
                    model.lock()
                } label: {
                    Icon(.actionLock)
                }
                .buttonStyle(IconButtonStyle(strong: true))
                .accessibilityLabel("Lock")
                .accessibilityIdentifier("lock")
            }
            HStack(spacing: 0) {
                Text(arrangement.order.heading)
                    .textStyle(.listOrder)
                    .foregroundStyle(palette.textSecondary)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: Space.x8)
                sortMenu
                filterMenu
            }
            .frame(minHeight: Size.touch)
        }
        .padding(.leading, Space.x20)
        .padding(.trailing, Space.x16)
        .padding(.top, Space.x8)
        .padding(.bottom, Space.x12)
    }
    #endif

    private var scopeMenu: some View {
        Menu {
            #if os(iOS)
            scopePicker
            if model.selectedVaultId != nil {
                Button {
                    searchFocused.wrappedValue = false
                    model.renameVault()
                } label: {
                    menuLabel("Rename vault", glyph: .actionEdit)
                }
                .accessibilityIdentifier("rename-vault")
            }
            #else
            if model.vaults.count > 1 { scopePicker }
            #endif
            Button { model.leaveEditor { showingSettings = true } } label: {
                menuLabel("Settings", glyph: .actionSettings)
            }
            .accessibilityIdentifier("vault-settings")
        } label: {
            HStack(spacing: Space.x8) {
                Text(scopeName)
                    .textStyle(.listTitle)
                    .foregroundStyle(palette.textPrimary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.6)
                #if os(macOS)
                Icon(.chevronDown, size: Size.iconRow)
                    .foregroundStyle(palette.textSecondary)
                #else
                Icon(.chevronDown)
                    .foregroundStyle(palette.textPrimary)
                #endif
            }
            .frame(minHeight: Size.listButton)
            .contentShape(.rect)
        }
        .modifier(QuietMenu())
        .accessibilityLabel(scopeName)
        .accessibilityHint("Choose a vault or open Settings")
        .accessibilityIdentifier("vault-menu")
    }

    private var scopePicker: some View {
        Picker("Vault", selection: Binding(get: { model.selectedVaultId }, set: { select($0) })) {
            menuLabel(VaultScope.all.name, glyph: .navAllItems).tag(String?.none)
            ForEach(model.vaults) { vault in
                menuLabel(vault.name, glyph: vault.shownIcon.glyph).tag(Optional(vault.id))
            }
        }
        .pickerStyle(.inline)
        .labelsHidden()
    }

    private func menuLabel(_ name: String, glyph: IconGlyph) -> some View {
        #if os(iOS)
        Label { Text(name) } icon: { glyph.menuIcon }
        #else
        Text(name)
        #endif
    }

    private var sortMenu: some View {
        Menu {
            Picker("Sort by", selection: $arrangement.order) {
                ForEach(ItemArrangement.Order.allCases, id: \.self) { order in
                    Text(order.name).tag(order)
                }
            }
            .pickerStyle(.inline)
        } label: {
            menuIcon(.actionSort)
        }
        .modifier(QuietMenu())
        .accessibilityLabel("Sort")
        .accessibilityValue(arrangement.order.name)
        .accessibilityIdentifier("sort-items")
    }

    private var filterMenu: some View {
        Menu {
            Picker("Show", selection: $arrangement.kind) {
                Text("All types").tag(String?.none)
                ForEach(ItemArrangement.kinds(in: model.items), id: \.self) { kind in
                    Text(Messages.kind(kind)).tag(Optional(kind))
                }
            }
            .pickerStyle(.inline)
        } label: {
            menuIcon(.actionFilter, active: arrangement.kind != nil)
        }
        .modifier(QuietMenu())
        .accessibilityLabel("Filter")
        .accessibilityValue(arrangement.kind.map(Messages.kind) ?? "All types")
        .accessibilityIdentifier("filter-items")
    }

    private func menuIcon(_ glyph: IconGlyph, active: Bool = false) -> some View {
        #if os(macOS)
        let ink = palette.textSecondary
        #else
        let ink = palette.textPrimary
        #endif
        return Icon(glyph)
            .foregroundStyle(active ? palette.link : ink)
            .frame(width: Size.listButton, height: Size.listButton)
            .contentShape(.rect)
    }

    private var rows: some View {
        let shown = arrangement(model.items)
        return LazyVStack(alignment: .leading, spacing: 0) {
            if case .maintenance(let message)? = model.syncState {
                Banner(text: Messages.maintenanceDetail, title: Messages.maintenanceTitle, message: message, warning: true)
                    .padding(.horizontal, Space.x20)
                    .padding(.bottom, Space.x12)
                    .accessibilityHidden(PrivacyCoverRule.covers(phase: model.phase, scene: scenePhase))
            }
            if !model.loaded, model.busy {
                ProgressView("Loading items…")
                    .frame(maxWidth: .infinity)
                    .padding(.top, Space.x48)
            } else if shown.isEmpty, model.loaded {
                emptyState
                    .frame(maxWidth: .infinity)
                    .padding(.top, Space.x48)
            } else {
                ForEach(shown, id: \.rowID) { item in
                    row(item, last: item.rowID == shown.last?.rowID)
                }
            }
        }
        .padding(.bottom, Space.x24)
    }

    private func row(_ item: ItemSummary, last: Bool) -> some View {
        let selected = !pushes && model.selected?.rowID == item.rowID
        return HStack(spacing: 0) {
            Button {
                model.leaveEditor { Task { await model.open(item) } }
            } label: {
                ItemRow(item: item, selected: selected, flag: model.flags[item.rowID])
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(selected ? .isSelected : [])
            .accessibilityIdentifier("item-\(item.title)")
            #if os(iOS)
            if item.kind == "login" {
                Button {
                    Task { await model.copyPassword(of: item) }
                } label: {
                    Icon(.actionCopy, size: Size.iconCopy)
                }
                .buttonStyle(IconButtonStyle())
                .accessibilityLabel("Copy password for \(item.account)")
                .accessibilityIdentifier("copy-row-\(item.title)")
                .padding(.trailing, Space.x12 - Space.x20)
            }
            #endif
        }
        .padding(.trailing, Size.rowInset)
        .background {
            if selected {
                RoundedRectangle(cornerRadius: Radius.field)
                    .fill(palette.selected)
                    .padding(.horizontal, Size.rowInset - Space.x12)
            }
        }
        #if os(iOS)
        .overlay(alignment: .bottom) {
            if !last {
                Hairline()
                    .padding(.leading, Size.rowInset + Size.tileRow + Space.x12)
                    .padding(.trailing, Size.rowInset)
            }
        }
        #else
        .contextMenu {
            if item.kind == "login" {
                Button("Copy password") {
                    Task { await model.copyPassword(of: item) }
                }
            }
        }
        #endif
    }

    @ViewBuilder
    private var emptyState: some View {
        if !model.items.isEmpty {
            EmptyStateView(title: "No items match the filter") {
                Button("Show all types") { arrangement.kind = nil }
                    .buttonStyle(TextButtonStyle())
                    .accessibilityIdentifier("clear-filter")
            }
        } else if model.query.isEmpty {
            EmptyStateView(
                title: model.vaults.count > 1 && model.selectedVaultId == nil
                    ? "No items yet" : "This vault is empty",
                text: "Logins you add are listed here, newest first."
            ) {
                Button("New login") {
                    model.leaveEditor { model.newLogin() }
                }
                .buttonStyle(PrimaryButtonStyle(icon: .actionAdd))
                .padding(.top, Space.x8)
                .accessibilityIdentifier("new-login-empty")
            }
        } else {
            EmptyStateView(
                title: "No items match “\(model.query)”",
                text: "Search looks at titles, usernames and websites."
            )
        }
    }
}

private struct QuietMenu: ViewModifier {
    func body(content: Content) -> some View {
        content
            .menuStyle(.button)
            .buttonStyle(.plain)
            .menuIndicator(.hidden)
            #if os(macOS)
            .fixedSize(horizontal: false, vertical: true)
            #endif
    }
}

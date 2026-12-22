import ObsidianVault
import SwiftUI

struct VaultScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var showingSettings = false
    @State private var columns: NavigationSplitViewVisibility = .all
    @State private var collapsed = false
    @State private var drawerOpen = false
    @State private var resumeSearch = false
    @FocusState private var searchFocused: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    @Environment(\.palette) private var palette
    #endif

    private var wide: Bool {
        #if os(iOS)
        return sizeClass == .regular
        #else
        return true
        #endif
    }

    private var tablet: Bool {
        #if os(iOS)
        true
        #else
        false
        #endif
    }

    private var showingDetail: Binding<Bool> {
        Binding(
            get: { model.selected != nil },
            set: { shown in
                if !shown {
                    model.selected = nil
                }
            }
        )
    }

    var body: some View {
        let era = model.generation
        GeometryReader { proxy in
            let mode = VaultSidebarMode.resolve(
                size: proxy.size, tablet: tablet, compact: !wide,
                collapsed: collapsed, vaultCount: model.vaults.count
            )
            HStack(spacing: 0) {
                if mode == .expanded || mode == .rail {
                    VaultSidebar(mode: mode, toggle: {
                        if proxy.size.width < VaultSidebarMode.expandedWidth {
                            openDrawer()
                        } else {
                            withAnimation(reduceMotion ? nil : Motion.standard) { collapsed.toggle() }
                        }
                    }, select: select)
                    .frame(width: mode == .rail ? Size.sidebarRail : Size.sidebarColumn)
                }
                navigation(mode: mode)
            }
            .disabled(drawerOpen)
            .allowsHitTesting(!drawerOpen)
            .accessibilityHidden(drawerOpen)
            .overlay {
                if drawerOpen {
                    Button(action: closeDrawer) {
                        Color.black.opacity(0.32).ignoresSafeArea()
                    }
                    .buttonStyle(.plain)
                    .focusable(false)
                    .keyboardShortcut(.cancelAction)
                    .accessibilityHidden(true)
                }
            }
            .overlay(alignment: .leading) {
                if drawerOpen {
                    VaultSidebar(mode: .drawer, toggle: closeDrawer, select: select)
                        .frame(width: min(300, max(0, proxy.size.width - Size.sidebarRail)))
                        .accessibilityAddTraits(.isModal)
                        .accessibilityAction(.escape) { closeDrawer() }
                        .transition(reduceMotion ? .opacity : .move(edge: .leading))
                }
            }
            .onChange(of: mode) {
                if drawerOpen { closeDrawer() }
            }
        }
        .onChange(of: model.selectedVaultId) {
            columns = .all
        }
        .onChange(of: wide) {
            if searchFocused && (wide || model.selected == nil) {
                Task { @MainActor in
                    await Task.yield()
                    searchFocused = true
                }
            }
        }
        .sheet(item: $model.editing) { draft in
            LoginEditorScreen(draft: draft)
                .modifier(ToastLayer(active: true))
                .overlay {
                    if PrivacyCoverRule.covers(phase: model.phase, scene: scenePhase) {
                        PrivacyCover()
                    }
                }
        }
        .task(id: model.query) {
            await model.refresh()
        }
        .onChange(of: scenePhase == .active && model.syncState?.isMaintenance == true, initial: true) { _, visible in
            guard visible, model.takeMaintenanceAnnouncement(era: era) else { return }
            postAnnouncement("\(Messages.maintenanceTitle). \(Messages.maintenanceDetail)", politely: true)
        }
    }

    private func openDrawer() {
        resumeSearch = searchFocused
        searchFocused = false
        withAnimation(reduceMotion ? Motion.reduced : Motion.standard) { drawerOpen = true }
    }

    private func closeDrawer() {
        withAnimation(reduceMotion ? Motion.reduced : Motion.standard) { drawerOpen = false }
    }

    private func select(_ id: String?) {
        if drawerOpen {
            if id != model.selectedVaultId { resumeSearch = false }
            closeDrawer()
        }
        guard id != model.selectedVaultId else { return }
        Task { await model.selectVault(id) }
    }

    private func list(mode: VaultSidebarMode) -> some View {
        ItemListView(
            pushes: !wide, showingSettings: $showingSettings,
            openSidebar: mode == .drawer ? openDrawer : nil,
            drawerOpen: drawerOpen, resumeSearch: resumeSearch, searchFocused: $searchFocused
        )
    }

    private var gapAboveCopy: CGFloat {
        (tablet && wide) || model.detail?.password != nil ? Size.actionBar + Space.x12 : Space.x32
    }

    @ViewBuilder
    private func navigation(mode: VaultSidebarMode) -> some View {
        if wide {
            NavigationSplitView(columnVisibility: $columns) {
                list(mode: mode)
                    .toolbar(removing: drawerOpen ? .sidebarToggle : nil)
                    .navigationSplitViewColumnWidth(
                        min: 300,
                        ideal: Size.listColumn,
                        max: 420
                    )
                    #if os(iOS)
                    .overlay(alignment: .trailing) {
                        Rectangle()
                            .fill(palette.borderDefault)
                            .frame(width: 1)
                            .ignoresSafeArea()
                    }
                    #endif
            } detail: {
                DetailPane()
            }
            .navigationSplitViewStyle(.balanced)
            .modifier(ToastLayer(active: model.editing == nil, gap: gapAboveCopy))
            .sheet(isPresented: $showingSettings) {
                VaultSettingsScreen(sheet: true)
            }
        } else {
            NavigationStack {
                list(mode: mode)
                    .navigationDestination(isPresented: $showingSettings) {
                        VaultSettingsScreen()
                    }
                    .navigationDestination(isPresented: showingDetail) {
                        DetailPane()
                            .modifier(ToastLayer(active: model.editing == nil, gap: gapAboveCopy))
                    }
            }
        }
    }
}

private struct DetailPane: View {
    @EnvironmentObject private var model: AppModel
    #if os(iOS)
    @Environment(\.palette) private var palette
    @Environment(\.colorScheme) private var colorScheme
    #endif

    var body: some View {
        if let detail = model.detail {
            ItemDetailScreen(detail: detail)
        } else if model.selected == nil {
            EmptyStateView(title: "No item selected")
                #if os(iOS)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(colorScheme == .dark ? palette.surface : .clear)
                #endif
        }
    }
}

private extension ItemSummary {
    var rowID: [String] { [vaultId, itemId] }
    var account: String { subtitle.isEmpty ? title : "\(title), \(subtitle)" }
}

struct ItemListView: View {
    let pushes: Bool
    @Binding var showingSettings: Bool
    let openSidebar: (() -> Void)?
    let drawerOpen: Bool
    let resumeSearch: Bool
    let searchFocused: FocusState<Bool>.Binding
    @AccessibilityFocusState private var openerFocused: Bool
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var scenePhase

    private var groups: [(String, [ItemSummary])] {
        guard model.query.isEmpty else { return [("", model.items)] }
        var order: [String] = []
        var found: [String: [ItemSummary]] = [:]
        for item in model.items {
            let group = Recency.of(item.updatedUnixSeconds)
            if found[group] == nil { order.append(group) }
            found[group, default: []].append(item)
        }
        return order.map { ($0, found[$0] ?? []) }
    }

    #if os(macOS)
    private var removedSearch: ToolbarDefaultItemKind? {
        guard #available(macOS 26, *), drawerOpen else { return nil }
        return .search
    }
    #endif

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 0) {
                if case .maintenance(let message)? = model.syncState {
                    Banner(text: Messages.maintenanceDetail, title: Messages.maintenanceTitle, message: message, warning: true)
                        .padding(.horizontal, Space.x16)
                        .padding(.bottom, Space.x12)
                        .accessibilityHidden(PrivacyCoverRule.covers(phase: model.phase, scene: scenePhase))
                }
                if !model.loaded, model.busy {
                    ProgressView("Loading items…")
                        .frame(maxWidth: .infinity)
                        .padding(.top, Space.x48)
                } else if model.items.isEmpty, model.loaded {
                    emptyState
                        .frame(maxWidth: .infinity)
                        .padding(.top, Space.x48)
                } else {
                    ForEach(groups, id: \.0) { group, items in
                        if !group.isEmpty {
                            Text(group)
                                .textStyle(.caption)
                                .foregroundStyle(palette.textTertiary)
                                .padding(.horizontal, Space.x16)
                                .padding(.top, Space.x12)
                                .padding(.bottom, Space.x4)
                        }
                        ForEach(items, id: \.rowID) { item in
                            let selected = !pushes && model.selected?.rowID == item.rowID
                            HStack(spacing: 0) {
                                Button {
                                    Task { await model.open(item) }
                                } label: {
                                    ItemRow(item: item)
                                }
                                .buttonStyle(.plain)
                                .accessibilityAddTraits(selected ? .isSelected : [])
                                .accessibilityIdentifier("item-\(item.title)")
                                if item.kind == "login" {
                                    Button {
                                        Task { await model.copyPassword(of: item) }
                                    } label: {
                                        Icon(.actionCopy)
                                    }
                                    .buttonStyle(IconButtonStyle())
                                    .accessibilityLabel("Copy password for \(item.account)")
                                    .accessibilityIdentifier("copy-row-\(item.title)")
                                    .padding(.trailing, Space.x8)
                                }
                            }
                            .background {
                                if selected { selection }
                            }
                        }
                    }
                }
            }
            .padding(.bottom, Space.x24)
        }
        .background(palette.surface)
        #if os(iOS)
        .scrollDismissesKeyboard(.immediately)
        .modifier(ToastLayer(active: pushes && model.editing == nil && model.selected == nil, gap: Space.x8))
        .safeAreaInset(edge: .bottom, spacing: 0) {
            SearchAdd(query: $model.query, focus: searchFocused) { model.newLogin() }
        }
        #else
        .searchable(text: $model.query, prompt: "Search")
        .searchFocused(searchFocused)
        .toolbar(removing: removedSearch)
        #endif
        .disabled(drawerOpen)
        .accessibilityHidden(drawerOpen)
        .navigationTitle(model.scope(for: model.selectedVaultId).name)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.large)
        #endif
        .toolbar {
            if !drawerOpen {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        showingSettings = true
                    } label: {
                        Icon(.actionSettings, size: Size.iconLg)
                    }
                    .accessibilityLabel("Settings")
                    .accessibilityIdentifier("vault-settings")
                }
                #if os(macOS)
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        model.newLogin()
                    } label: {
                        Icon(.actionAdd, size: Size.iconLg)
                    }
                    .accessibilityLabel("New login")
                    .accessibilityIdentifier("new-login")
                }
                #endif
                if let openSidebar {
                    ToolbarItem(placement: .navigation) {
                        Button(action: openSidebar) {
                            Image(systemName: "square.stack.3d.up")
                        }
                        .accessibilityLabel("Open vault switcher")
                        .accessibilityIdentifier("open-vault-sidebar")
                        .accessibilityFocused($openerFocused)
                    }
                }
                ToolbarItem(placement: .navigation) {
                    Button {
                        model.lock()
                    } label: {
                        Icon(.actionLock, size: Size.iconLg)
                    }
                    .accessibilityLabel("Lock")
                    .accessibilityIdentifier("lock")
                }
            }
        }
        .onChange(of: drawerOpen) {
            if drawerOpen {
                openerFocused = false
            } else if resumeSearch {
                searchFocused.wrappedValue = true
            } else if openSidebar != nil {
                openerFocused = true
            }
        }
    }

    private var selection: some View {
        RoundedRectangle(cornerRadius: Radius.xl)
            .fill(palette.selected)
            .padding(.horizontal, Space.x8)
            .overlay(alignment: .leading) {
                Capsule()
                    .fill(palette.borderFocus)
                    .frame(width: Space.x4, height: Space.x24)
            }
    }

    private var emptyState: some View {
        Group {
            if model.query.isEmpty {
                EmptyStateView(
                    title: model.vaults.count > 1 && model.selectedVaultId == nil
                        ? "No items yet" : "This vault is empty",
                    text: "Logins you add are listed here, newest first."
                ) {
                    Button {
                        model.newLogin()
                    } label: {
                        Text("New login")
                    }
                    .buttonStyle(PrimaryButtonStyle(icon: .glyph(.actionAdd)))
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
}

enum Recency {
    static func of(_ unixSeconds: UInt64, now: Date = Date()) -> String {
        let then = Date(timeIntervalSince1970: TimeInterval(unixSeconds))
        let calendar = Calendar.current
        if calendar.isDate(then, inSameDayAs: now) { return "Today" }
        let days = now.timeIntervalSince(then) / 86400
        if days < 7 { return "Last 7 days" }
        if days < 30 { return "Last 30 days" }
        if calendar.component(.year, from: then) == calendar.component(.year, from: now) {
            return "Earlier this year"
        }
        return "Older"
    }

    static func changed(_ unixSeconds: UInt64) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "d MMM yyyy, HH:mm"
        return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(unixSeconds)))
    }
}

import ObsidianVault
import SwiftUI

struct VaultScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var showingSettings = false
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    private var wide: Bool {
        #if os(iOS)
        return sizeClass == .regular
        #else
        return true
        #endif
    }

    private var gapAboveSearch: CGFloat {
        let systemInsetAboveSearch: CGFloat = 10
        guard #available(iOS 26, *) else { return Space.x32 }
        return Space.x8 - systemInsetAboveSearch
    }

    private var showingDetail: Binding<Bool> {
        Binding(
            get: { model.selected != nil },
            set: { shown in
                if !shown {
                    model.selected = nil
                    model.detail = nil
                }
            }
        )
    }

    var body: some View {
        Group {
            if wide {
                NavigationSplitView {
                    ItemListView(pushes: false, showingSettings: $showingSettings)
                        .navigationSplitViewColumnWidth(
                            min: 300,
                            ideal: Size.listColumn,
                            max: 420
                        )
                } detail: {
                    DetailPane()
                }
                .modifier(ToastLayer(active: model.editing == nil))
                .sheet(isPresented: $showingSettings) {
                    VaultSettingsScreen(sheet: true)
                }
            } else {
                NavigationStack {
                    ItemListView(pushes: true, showingSettings: $showingSettings)
                        .modifier(ToastLayer(active: model.editing == nil && model.selected == nil, gap: gapAboveSearch))
                        .navigationDestination(isPresented: $showingSettings) {
                            VaultSettingsScreen()
                        }
                        .navigationDestination(isPresented: showingDetail) {
                            DetailPane()
                                .modifier(ToastLayer(active: model.editing == nil))
                        }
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
    }
}

private struct DetailPane: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        if let detail = model.detail {
            ItemDetailScreen(detail: detail)
        } else if model.selected == nil {
            EmptyStateView(title: "No item selected")
        }
    }
}

struct ItemListView: View {
    let pushes: Bool
    @Binding var showingSettings: Bool
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette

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

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 0) {
                if model.items.isEmpty, model.loaded {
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
                        ForEach(items) { item in
                            Button {
                                Task { await model.open(item) }
                            } label: {
                                ItemRow(title: item.title, subtitle: item.subtitle)
                            }
                            .buttonStyle(.plain)
                            .background(model.selected?.itemId == item.itemId && !pushes ? palette.selected : .clear)
                            .accessibilityIdentifier("item-\(item.title)")
                        }
                    }
                }
            }
            .padding(.bottom, Space.x24)
        }
        .background(palette.surface)
        .searchable(text: $model.query, prompt: "Search")
        .navigationTitle("All items")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.large)
        #endif
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    showingSettings = true
                } label: {
                    Icon(.actionSettings, size: Size.iconLg)
                }
                .accessibilityLabel("Settings")
                .accessibilityIdentifier("vault-settings")
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    model.newLogin()
                } label: {
                    Icon(.actionAdd, size: Size.iconLg)
                }
                .accessibilityLabel("New login")
                .accessibilityIdentifier("new-login")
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

    private var emptyState: some View {
        Group {
            if model.query.isEmpty {
                EmptyStateView(
                    title: "This vault is empty",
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
